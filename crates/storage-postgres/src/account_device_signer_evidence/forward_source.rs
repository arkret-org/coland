//! Shared forward-only source from independently verified native Device roots.

use arkret_models_identity::AccountDeviceEventAuthorization;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use coland_storage::PreparedAccountDeviceForwardSource;

use super::*;

pub(super) fn now() -> arkret_canonical::Timestamp {
    arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
}

fn denied(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("device_unauthorized: {detail}"))
}

pub(crate) struct PreparedForwardDeviceSource {
    pub account: arkret_wire::AccountId,
    pub device: arkret_wire::DeviceId,
    pub payload: DeviceAuthorizePayload,
    pub endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    pub min_chain_cert_expires_at: Option<arkret_canonical::Timestamp>,
    pub authorization_event_id: arkret_wire::EventId,
    pub fact: arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    pub attested_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
}

pub(crate) async fn current_cut(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
) -> Result<Option<crate::pcr_device_status_reader::ConfirmedPcrDeviceStatusCut>, PgTransactionError>
{
    confirmed_pcr_device_status_cut_in_connection(
        conn,
        account,
        device,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(|error| match error {
        PgTransactionError::Storage(PersistenceError::SchemaViolation(detail)) => {
            PersistenceError::Conflict(format!(
                "temporarily_unavailable: forward current Device material is incomplete: {detail}"
            ))
            .into()
        }
        other => other,
    })
}

/// Caller holds the actual PCR authority writer lock. The complete original
/// source verifier proves role, lineage, Event bytes and the real Device key.
pub(crate) async fn prepare_context_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    attested_at: arkret_canonical::Timestamp,
) -> Result<Option<PreparedForwardDeviceSource>, PgTransactionError> {
    let producer = event
        .account_device_producer()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
        .ok_or_else(|| denied("forward source has no Account Device producer"))?;
    let cut = current_cut(conn, &producer.account_id, &producer.device_id)
        .await?
        .ok_or_else(|| denied("forward source lost its locked native cut"))?;
    if let Some(code) = cut.admission().error_code() {
        return Err(PersistenceError::Conflict(format!(
            "{}: forward source is not currently admitted",
            code.as_str()
        ))
        .into());
    }
    crate::member_state_admission::verify_forwarded_controller_target(
        conn,
        event,
        &producer.account_id,
        attested_at,
    )
    .await?;
    if matches!(
        event.kind,
        arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
    ) {
        use arkret_event_draft::EventPayloadExt as _;
        let recovery = if event.kind == arkret_wire::EventKind::MlsCommit {
            event
                .as_mls_commit()
                .map_err(|e| denied(&e.to_string()))?
                .recovery_binding()
                .cloned()
        } else {
            None
        };
        if let Some(r) = recovery {
            crate::security_transactions::federated_rekey::origin_entry(conn, event, &r).await?;
        } else {
            crate::content_recovery_fence::require_unfenced(
                conn,
                &arkret_wire::ActorId::account(producer.account_id.clone()),
            )
            .await?;
        }
    }
    let Some(fact) =
        crate::producer_signer_keys::prepare_local_account_device_source_in_connection(
            conn,
            event,
            attested_at,
        )
        .await?
    else {
        return Ok(None);
    };
    let accepted = cut
        .authority
        .authorization
        .as_ref()
        .ok_or_else(|| denied("forward source has no original authorization"))?;
    let payload = &accepted.payload;
    if accepted.event_id != fact.key.authorization_ref.event_id
        || accepted.source_commit_id != fact.key.authorization_ref.commit_id
        || cut.authority.authority_commit_id != fact.key.revision_anchor.commit_id
        || cut.authority.current_generation != Some(payload.authorized_device_generation)
    {
        return Err(denied("forward source differs from its exact native revision").into());
    }
    let endpoint_bundle =
        crate::endpoint_authority::by_id_in_connection(conn, &fact.endpoint_bundle_ref).await?;
    let min_chain_cert_expires_at = endpoint_bundle
        .bundle
        .capability_certificates
        .iter()
        .map(|c| c.expires_at)
        .min();
    let expires_at = (attested_at
        + jiff::SignedDuration::from_millis(
            arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
                .rule()
                .max_lifetime_ms
                .expect("endpoint liveness lifetime"),
        ))
    .min(
        payload
            .expires_at
            .unwrap_or(arkret_canonical::Timestamp::MAX),
    )
    .min(min_chain_cert_expires_at.unwrap_or(arkret_canonical::Timestamp::MAX));
    if expires_at <= attested_at || expires_at <= arkret_canonical::Timestamp::now() {
        return Err(denied("forward source deadline elapsed").into());
    }
    Ok(Some(PreparedForwardDeviceSource {
        account: producer.account_id,
        device: producer.device_id,
        payload: payload.clone(),
        endpoint_bundle,
        min_chain_cert_expires_at,
        authorization_event_id: accepted.event_id.clone(),
        fact,
        attested_at,
        expires_at,
    }))
}

impl PreparedForwardDeviceSource {
    pub(super) fn attestation(
        &self,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
    ) -> Result<PreparedAccountDeviceForwardSource, PgTransactionError> {
        let fact = &self.fact;
        let event_authorization = AccountDeviceEventAuthorization {
            event_id: fact.event_id.clone(),
            verification_method: fact.verification_method.clone(),
            destination_service_id: destination.clone(),
            forward_body_digest: body_digest.clone(),
            authorization_ref: fact.key.authorization_ref.clone(),
            revision: fact.key.revision_anchor.clone(),
            governance_generation: fact.key.governance_generation,
            accepted_at: fact.accepted_at,
        };
        if !event_authorization
            .forward_body_digest
            .as_str()
            .starts_with("sha256:")
            || event_authorization.authorization_ref.event_id != self.authorization_event_id
            || !matches!(
                &event_authorization.authorization_ref.stream_ref,
                arkret_wire::StreamRef::Realm { .. }
            )
            || event_authorization.authorization_ref.stream_position
                > event_authorization.revision.stream_position
            || (event_authorization.authorization_ref.commit_id
                == event_authorization.revision.commit_id
                && event_authorization.authorization_ref.stream_position
                    != event_authorization.revision.stream_position)
            || !arkret_wire::ProtocolTimeToleranceScenario::ContentFact
                .accepts_at(event_authorization.accepted_at, self.attested_at)
        {
            return Err(PersistenceError::SchemaViolation(
                "forward device event_authorization does not bind an exact covering original authorization source".into(),
            )
            .into());
        }
        Ok(PreparedAccountDeviceForwardSource {
            endpoint_bundle: self.endpoint_bundle.clone(),
            endpoint_bundle_ref: fact.endpoint_bundle_ref.clone(),
            account_id: self.account.clone(),
            device_id: self.device.clone(),
            device_authorize_event_id: self.authorization_event_id.clone(),
            attested_at: self.attested_at,
            expires_at: self.expires_at,
            min_chain_cert_expires_at: self.min_chain_cert_expires_at,
            event_authorization,
        })
    }
}

/// Prepare the locked forward liveness inputs and event authorization.
pub(crate) async fn prepare_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    destination: &arkret_wire::DidCoreId,
    body_digest: &arkret_wire::Hash,
    attested_at: arkret_canonical::Timestamp,
) -> Result<Option<PreparedAccountDeviceForwardSource>, PgTransactionError> {
    prepare_context_in_connection(conn, event, attested_at)
        .await?
        .map(|prepared| prepared.attestation(destination, body_digest))
        .transpose()
}

//! Durable immutable roots for ordinary account-device signer evidence.
//!
//! Retention verifies the complete historical Service/attestation closure and
//! an exact accepted PCR authorization Event/Commit. Issuing a *current*
//! keys/query row additionally requires the live same-cut generation/status
//! gate; this archive never upgrades an old root to current authority.

use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use arkret_wire::{AccountId, CommittedEventRef, DeviceId, SignerEvidenceRef};
use coland_storage::{
    AccountDeviceSignerEvidenceStore, ConflictCode, ForwardedProducerDeviceEvidence,
};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection;
use crate::{
    AsyncPgConnection, PersistenceError, PersistenceResult, PgPool, PgTransactionError, pg_conn,
};

pub(crate) mod forward_source;
mod owner_transfer;

fn retention_transaction_error(error: PgTransactionError) -> PersistenceError {
    match error {
        PgTransactionError::Diesel(error) => {
            let error = crate::persistence_query_error(error);
            if error.conflict_code() == Some(ConflictCode::TemporarilyUnavailable) {
                // Keep the original domain detail; SQL error classification
                // belongs to the shared PostgreSQL owner.
                PersistenceError::Conflict(format!(
                    "{}: account-device evidence retention lost its concurrent transaction cut",
                    ConflictCode::TemporarilyUnavailable,
                ))
            } else {
                error
            }
        }
        PgTransactionError::MlsApprovalShortfall(error) | PgTransactionError::Storage(error) => {
            error
        }
    }
}

#[cfg(test)]
mod retention_error_tests {
    use super::*;

    #[tokio::test]
    async fn aborted_postgres_retention_cut_is_retryable_without_reclassifying_denials() {
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = pg_conn(&database.pool()).await.unwrap();
        let result = conn
            .transaction::<(), PgTransactionError, _>(async |conn| {
                sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .execute(conn)
                    .await?;
                sql_query("DO $$ BEGIN RAISE EXCEPTION 'fixture concurrent cut' USING ERRCODE='40001'; END $$")
                    .execute(conn)
                    .await?;
                Ok(())
            })
            .await;
        let error = retention_transaction_error(result.expect_err("SQLSTATE 40001 abort"));
        assert_eq!(
            error.conflict_code(),
            Some(ConflictCode::TemporarilyUnavailable)
        );
        // The failed transaction has rolled back; its connection remains usable.
        sql_query("SELECT 1").execute(&mut *conn).await.unwrap();
        let denial = retention_transaction_error(PgTransactionError::Storage(
            PersistenceError::Conflict("device_revoked: current device is revoked".into()),
        ));
        assert_eq!(denial.conflict_code(), Some(ConflictCode::DeviceRevoked));
        let other = retention_transaction_error(PgTransactionError::Diesel(
            diesel::result::Error::NotFound,
        ));
        assert!(matches!(other, PersistenceError::Database(_)));
    }
}

#[derive(Clone)]
pub struct PgAccountDeviceSignerEvidenceArchive {
    pool: PgPool,
}

#[async_trait::async_trait]
impl AccountDeviceSignerEvidenceStore for PgAccountDeviceSignerEvidenceArchive {
    async fn prepare_owner_transfer_current(
        &self,
        component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<
        Option<(
            coland_storage::PreparedEndpointLivenessAttestation,
            CommittedEventRef,
        )>,
    > {
        owner_transfer::prepare(&self.pool, component).await
    }

    async fn retain_owner_transfer_current(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
        component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<SignerEvidenceRef> {
        owner_transfer::retain(&self.pool, evidence, authorization_ref, component).await
    }

    async fn prepare_non_managed_forward_current(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let Some(producer) = event
                .account_device_producer()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
            else {
                return Ok(None);
            };
            let first = confirmed_pcr_device_status_cut_in_connection(
                conn,
                &producer.account_id,
                &producer.device_id,
                arkret_canonical::Timestamp::now(),
            )
            .await?
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "device_unauthorized: forward origin PCR cut is unavailable".into(),
                )
            })?;
            crate::realm_authorization_cut::lock_realm_authorization_cut(
                conn,
                &first.authority.realm_id,
            )
            .await?;
            // Capture attested_at after the actual writer wait, never before it.
            forward_source::prepare_in_connection(
                conn,
                event,
                destination,
                body_digest,
                forward_source::now(),
            )
            .await
        })
        .await
        .map_err(retention_transaction_error)
    }

    async fn freeze_human_recovery_forward(
        &self,
        submission: &arkret_wire::MlsCommitSubmission,
        public: &arkret_models_kernel::authority_commit::MlsGroupStateMaterial,
        candidate: &arkret_models_kernel::content_history::ContentRecoverySource,
    ) -> PersistenceResult<arkret_models_kernel::content_history::ContentRecoverySource> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::security_transactions::federated_rekey::freeze_source(
                conn, submission, public, candidate,
            )
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn prepare_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        destination: &arkret_wire::DidCoreId,
        grant_scope: Option<&coland_storage::VerifiedAgentScopeEvidence>,
    ) -> PersistenceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        let event = crate::managed_forward_source::event(request)?;
        if event
            .account_device_producer()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
            .is_none()
        {
            return Ok(None);
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::managed_forward_source::lock_source(conn, event).await?;
            let at = forward_source::now();
            if event.kind == arkret_wire::EventKind::CapabilityGrant {
                crate::capability_grant_current_states::require_home_owned_grant(
                    conn,
                    event,
                    grant_scope,
                    at,
                )
                .await?;
            }
            let digest = crate::managed_forward_source::digest(request)?;
            forward_source::prepare_in_connection(conn, event, destination, &digest, at).await
        })
        .await
        .map_err(retention_transaction_error)
    }

    async fn retain_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
    ) -> PersistenceResult<SignerEvidenceRef> {
        request.validate().map_err(|error| {
            PersistenceError::Conflict(format!(
                "{}: {error}",
                error
                    .error_code()
                    .unwrap_or(arkret_wire::ErrorCode::SchemaViolation)
            ))
        })?;
        let event = crate::managed_forward_source::event(request)?;
        let evidence = crate::managed_forward_source::device(request)?;
        let producer_service_resolution = crate::managed_forward_source::resolutions(request)?;
        let bundles = match request {
            arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => v.endpoint_auth_bundles.as_slice(),
            arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => v.endpoint_auth_bundles.as_slice(),
            _ => &[],
        };
        let digest = crate::managed_forward_source::digest(request)?;
        let attestation = &evidence.endpoint_liveness_attestation;
        let source = &evidence.event_authorization;
        let producer = event
            .account_device_producer()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("forward request lacks Account Device".into())
            })?;
        let fallback_bundle;
        let bundles_slice = if bundles.is_empty() {
            fallback_bundle =
                [
                    crate::endpoint_authority::by_id(&self.pool, &attestation.endpoint_bundle_ref)
                        .await?,
                ];
            &fallback_bundle[..]
        } else {
            bundles
        };
        let fact = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
            (evidence, producer_service_resolution, bundles_slice),
            event,
            &producer.account_id.station_id,
            &source.destination_service_id,
            &digest,
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .digest_suite_code()
                .digest_suite(),
            attestation.attested_at,
        )
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
        .into_fact();
        let reference = coland_storage::forwarded_producer_device_evidence_ref(
            evidence,
            producer_service_resolution,
        )?;
        let body = serde_json::to_value(coland_storage::ForwardEvidenceArchive {
            evidence: evidence.clone(),
            producer_service_resolution: producer_service_resolution.clone(),
        })
        .map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            // The SDK-verified origin Account owns this first-forward private
            // copy. Fence it before the PCR, candidate Event or evidence row.
            crate::pcr_private_authority::require_active_account_owner(conn,&producer.account_id).await?;
            crate::managed_forward_source::lock_source(conn,event).await?;
            for final_check in [false,true] {
                let current=forward_source::prepare_in_connection(conn,event,&source.destination_service_id,&digest,attestation.attested_at).await?;
                let matches_current = current.as_ref().is_some_and(|prepared| {
                    prepared.endpoint_bundle_ref == attestation.endpoint_bundle_ref
                        && prepared.account_id == producer.account_id
                        && prepared.device_id == producer.device_id
                        && prepared.device_authorize_event_id == attestation.device_authorize_event_id
                        && prepared.attested_at == attestation.attested_at
                        && prepared.expires_at == attestation.expires_at
                        && &prepared.event_authorization == source
                });
                if !matches_current {
                    return Err(PersistenceError::Conflict("device_unauthorized: origin Device or managed current changed before durable publication".into()).into());
                }
                if !final_check {
                    crate::authority_commit::queue_event_in_connection(conn, event, attestation.attested_at).await?;
                    sql_query("INSERT INTO account_device_signer_evidence(evidence_ref,principal_id,station_id,device_id,authorization_event_id,authorization_commit_id,attested_at,evidence_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(evidence_ref) DO NOTHING")
                        .bind::<Text,_>(reference.as_ref()).bind::<Text,_>(producer.account_id.principal_id.as_str()).bind::<Text,_>(producer.account_id.station_id.as_str())
                        .bind::<Text,_>(producer.device_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.event_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str())
                        .bind::<Timestamptz,_>(attestation.attested_at).bind::<Jsonb,_>(&body).execute(&mut *conn).await?;
                    #[derive(QueryableByName)]
                    struct Stored { #[diesel(sql_type=Jsonb)] value:Value }
                    let stored=sql_query("SELECT evidence_json AS value FROM account_device_signer_evidence WHERE evidence_ref=$1 FOR SHARE")
                        .bind::<Text,_>(reference.as_ref()).get_result::<Stored>(&mut *conn).await?;
                    if stored.value!=body {
                        return Err(PersistenceError::Conflict("duplicate_conflict: origin forward source archive collision".into()).into());
                    }
                    bind_forward_original(conn, &reference, event).await?;
                }
            }
            Ok(())
        }).await.map_err(retention_transaction_error)?;
        Ok(reference)
    }

    async fn forwarded_bound_account_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        governance: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    > {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let stream = event
            .stream_ref()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if commit.event_ref != event.event_id
            || *commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != event_realm_id
            || commit.stream_ref != stream
        {
            return Ok(None);
        }
        let Some(producer) = event
            .account_device_producer()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
        else {
            return Ok(None);
        };
        let Some(digest) = commit.producer_signer_fact_digest.as_ref() else {
            return Ok(None);
        };
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query("SELECT evidence_json,authorization_commit_id FROM account_device_signer_evidence WHERE principal_id=$1 AND station_id=$2 AND device_id=$3 AND evidence_json #>> '{evidence,event_authorization,event_id}'=$4")
            .bind::<Text,_>(producer.account_id.principal_id.as_str())
            .bind::<Text,_>(producer.account_id.station_id.as_str())
            .bind::<Text,_>(producer.device_id.as_str())
            .bind::<Text,_>(event.event_id.as_str())
            .load::<ArchiveRow>(&mut conn).await.map_err(PersistenceError::database)?;
        for row in rows {
            let coland_storage::ForwardEvidenceArchive {
                evidence,
                producer_service_resolution,
            } = serde_json::from_value(row.evidence_json).map_err(PersistenceError::database)?;
            let attestation = &evidence.endpoint_liveness_attestation;
            let source = &evidence.event_authorization;
            if source.destination_service_id != *governance
                || source.authorization_ref.commit_id.as_str() != row.authorization_commit_id
            {
                continue;
            }
            let Ok(entry) =
                crate::endpoint_authority::by_id(&self.pool, &attestation.endpoint_bundle_ref)
                    .await
            else {
                continue;
            };
            // Verify at the retained issuance time, never with today's device key.
            // The verified governing Commit pins the exact accepted source digest.
            let fact = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
                (&evidence, &producer_service_resolution, std::slice::from_ref(&entry)),
                event,
                &producer.account_id.station_id,
                governance,
                &source.forward_body_digest,
                event_realm_id.digest_suite_code().digest_suite(),
                attestation.attested_at,
            )
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
            .into_fact();
            if fact
                .digest()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                == *digest
            {
                return Ok(Some(fact));
            }
        }
        Ok(None)
    }

    async fn get_forward(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<arkret_models_identity::ForwardAccountDeviceSignerEvidence>> {
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query("SELECT evidence_json,authorization_commit_id FROM account_device_signer_evidence WHERE evidence_ref=$1 AND principal_id=$2 AND station_id=$3 AND device_id=$4")
            .bind::<Text,_>(reference.as_ref()).bind::<Text,_>(account.principal_id.as_str())
            .bind::<Text,_>(account.station_id.as_str()).bind::<Text,_>(device.as_str())
            .get_result::<ArchiveRow>(&mut conn).await.optional().map_err(PersistenceError::database)?;
        row.map(|row| {
            let coland_storage::ForwardEvidenceArchive {
                evidence,
                producer_service_resolution,
            } = serde_json::from_value(row.evidence_json).map_err(PersistenceError::database)?;
            evidence
                .validate_binding(account, device, &producer_service_resolution)
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            if coland_storage::forwarded_producer_device_evidence_ref(
                &evidence,
                &producer_service_resolution,
            )? != *reference
                || evidence
                    .event_authorization
                    .authorization_ref
                    .commit_id
                    .as_str()
                    != row.authorization_commit_id
            {
                return Err(PersistenceError::Conflict(
                    "forward immutable archive differs from exact source reference".into(),
                ));
            }
            Ok(evidence)
        })
        .transpose()
    }

    async fn retain_forward_current(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
        evidence: &arkret_models_identity::ForwardAccountDeviceSignerEvidence,
        producer_service_resolution: &Option<
            arkret_models_identity::AuthenticatedServiceResolution,
        >,
    ) -> PersistenceResult<SignerEvidenceRef> {
        let producer = event
            .account_device_producer()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
            .ok_or_else(|| {
                PersistenceError::SchemaViolation(
                    "forward evidence requires an Account Device producer".into(),
                )
            })?;
        let attestation = &evidence.endpoint_liveness_attestation;
        let source = &evidence.event_authorization;
        let entry =
            crate::endpoint_authority::by_id(&self.pool, &attestation.endpoint_bundle_ref).await?;
        let suite = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .digest_suite_code()
            .digest_suite();
        let verified =
            arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
                (evidence, producer_service_resolution, std::slice::from_ref(&entry)),
                event,
                &producer.account_id.station_id,
                destination,
                body_digest,
                suite,
                attestation.attested_at,
            )
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let fact = verified.into_fact();
        let reference = coland_storage::forwarded_producer_device_evidence_ref(
            evidence,
            producer_service_resolution,
        )?;
        let body = serde_json::to_value(coland_storage::ForwardEvidenceArchive {
            evidence: evidence.clone(),
            producer_service_resolution: producer_service_resolution.clone(),
        })
        .map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let arkret_wire::StreamRef::Realm { realm_id } = &source.authorization_ref.stream_ref else {
                return Err(PersistenceError::SchemaViolation("forward source has no original PCR Realm stream".into()).into());
            };
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm_id).await?;

            if crate::realm_actor_device_authority::for_event_in_connection(conn, event, arkret_canonical::Timestamp::now()).await?.is_some() {
                return Err(PersistenceError::Conflict("invalid_request: this branch forbids managed producer provenance".into()).into());
            }

            let matches_prepared = |prepared: Option<&coland_storage::PreparedAccountDeviceForwardSource>| {
                prepared.is_some_and(|p| {
                    p.endpoint_bundle_ref == attestation.endpoint_bundle_ref
                        && p.account_id == producer.account_id
                        && p.device_id == producer.device_id
                        && p.device_authorize_event_id == attestation.device_authorize_event_id
                        && p.attested_at == attestation.attested_at
                        && p.expires_at == attestation.expires_at
                        && &p.event_authorization == source
                })
            };
            let prepared = forward_source::prepare_in_connection(
                conn, event, &source.destination_service_id, &source.forward_body_digest, attestation.attested_at,
            ).await?;
            if !matches_prepared(prepared.as_ref()) {
                return Err(PersistenceError::Conflict("forward origin source changed before issuance".into()).into());
            }
            // Source publication and its discoverable exact intent share the
            // producer's PCR lock. Recovery must see both or neither, even if
            // the caller crashes before retaining its transport wrapper.
            crate::authority_commit::queue_event_in_connection(conn, event, attestation.attested_at).await?;
            sql_query("INSERT INTO account_device_signer_evidence(evidence_ref,principal_id,station_id,device_id,authorization_event_id,authorization_commit_id,attested_at,evidence_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(evidence_ref) DO NOTHING")
                .bind::<Text,_>(reference.as_ref()).bind::<Text,_>(producer.account_id.principal_id.as_str())
                .bind::<Text,_>(producer.account_id.station_id.as_str()).bind::<Text,_>(producer.device_id.as_str())
                .bind::<Text,_>(fact.key.authorization_ref.event_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str())
                .bind::<Timestamptz,_>(attestation.attested_at).bind::<Jsonb,_>(&body).execute(&mut *conn).await?;
            let stored = sql_query("SELECT evidence_json,authorization_commit_id FROM account_device_signer_evidence WHERE evidence_ref=$1 FOR SHARE")
                .bind::<Text,_>(reference.as_ref()).get_result::<ArchiveRow>(&mut *conn).await?;
            if stored.evidence_json != body || stored.authorization_commit_id != fact.key.authorization_ref.commit_id.as_str() {
                return Err(PersistenceError::Conflict("forward origin immutable root collision".into()).into());
            }
            bind_forward_original(conn, &reference, event).await?;
            // Writer waits and physical expiry cannot publish a stale source.
            let final_source = forward_source::prepare_in_connection(
                conn, event, &source.destination_service_id, &source.forward_body_digest, attestation.attested_at,
            ).await?;
            if !matches_prepared(final_source.as_ref()) {
                return Err(PersistenceError::Conflict("forward origin source changed at its final writer".into()).into());
            }
            Ok(())
        }).await.map_err(retention_transaction_error)?;
        coland_storage::forwarded_producer_device_evidence_ref(
            evidence,
            producer_service_resolution,
        )
    }

    async fn retain_current(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
    ) -> PersistenceResult<SignerEvidenceRef> {
        PgAccountDeviceSignerEvidenceArchive::retain_current(self, evidence, authorization_ref)
            .await
    }

    async fn get(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<AccountDeviceSignerEvidence>> {
        PgAccountDeviceSignerEvidenceArchive::get(self, account, device, reference).await
    }
}

#[derive(QueryableByName)]
struct ArchiveRow {
    #[diesel(sql_type = Jsonb)]
    evidence_json: Value,
    #[diesel(sql_type = Text)]
    authorization_commit_id: String,
}

async fn bind_forward_original(
    conn: &mut AsyncPgConnection,
    reference: &SignerEvidenceRef,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    let written = sql_query("UPDATE account_device_signer_evidence s SET forward_event_pk=e.pk FROM canonical_events e WHERE s.evidence_ref=$1 AND e.id=$2 AND (s.forward_event_pk IS NULL OR s.forward_event_pk=e.pk)")
        .bind::<Text, _>(reference.as_ref())
        .bind::<diesel::sql_types::Binary, _>(event.event_id.token_bytes().to_vec())
        .execute(conn).await.map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: forward source differs from its exact original".into(),
        ));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct AcceptedAuthorizationRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = Jsonb)]
    payload: Value,
}

impl PgAccountDeviceSignerEvidenceArchive {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Retain the complete evidence before a usable row can be returned.
    /// The caller must still obtain one current PCR status/generation cut and
    /// compare the signed projection with that cut before disclosure.
    pub async fn retain(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
    ) -> PersistenceResult<SignerEvidenceRef> {
        self.retain_inner(evidence, authorization_ref, false).await
    }

    /// Current issuance must prove one complete PCR status and authority cut
    /// in the very transaction that retains its signed root.
    pub async fn retain_current(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
    ) -> PersistenceResult<SignerEvidenceRef> {
        if evidence
            .endpoint_liveness_attestation
            .owner_transfer_acceptance_intent_digest
            .is_some()
        {
            return Err(PersistenceError::SchemaViolation(
                "ordinary current evidence forbids owner-transfer consent material".into(),
            ));
        }
        self.retain_inner(evidence, authorization_ref, true).await
    }

    async fn retain_inner(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
        require_current: bool,
    ) -> PersistenceResult<SignerEvidenceRef> {
        let attestation = &evidence.endpoint_liveness_attestation;
        let entry =
            crate::endpoint_authority::by_id(&self.pool, &attestation.endpoint_bundle_ref).await?;
        let recovered = attestation
            .recover_device_projection(&entry)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let account = &recovered.account_id;
        let device = &recovered.device_id;
        let projection = &recovered.projection;
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_signer_evidence_with_bundle(
            evidence,
            &entry,
            account,
            device,
        )
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if authorization_ref.event_id != attestation.device_authorize_event_id {
            return Err(PersistenceError::SchemaViolation(
                "account-device evidence names another authorization Event".into(),
            ));
        }
        let reference = evidence
            .signer_evidence_ref()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let reference_json =
            serde_json::to_value(&reference).map_err(PersistenceError::database)?;
        let reference_text = reference_json.as_str().ok_or_else(|| {
            PersistenceError::SchemaViolation("signer evidence ref is not a string".into())
        })?;
        let body = serde_json::to_value(evidence).map_err(PersistenceError::database)?;
        let stream_ref = serde_json::to_value(&authorization_ref.stream_ref)
            .map_err(PersistenceError::database)?;
        let position = i64::try_from(authorization_ref.stream_position).map_err(|_| {
            PersistenceError::SchemaViolation("authorization position exceeds storage range".into())
        })?;
        let mut conn = pg_conn(&self.pool).await?;
        // Identical concurrent issuance can conflict at the immutable insert.
        // Restart only an aborted serialization cut, with the complete source
        // and current-device checks repeated from a fresh snapshot. Authority
        // denials and immutable collisions are never retried or upgraded.
        let mut retries = 0;
        loop {
            let result = conn.transaction::<(), PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            // The Event and Commit must be the exact accepted PCR source;
            // neither a caller-provided ref nor a devices mirror is enough.
            let accepted = sql_query(
                "SELECT rc.commit_id, ce.envelope->'payload' AS payload FROM stream_commits rc \
                 JOIN canonical_events ce ON ce.pk=rc.event_pk \
                 JOIN principal_resolutions pr ON pr.pcr_realm_id=rc.realm_id \
                 WHERE pr.principal_id=$1 AND pr.station_id=$2 \
                   AND rc.commit_id=$3 AND rc.stream_ref=$4 \
                   AND rc.stream_position=$5 AND ce.envelope->>'event_id'=$6 \
                   AND ce.kind='ak.device.authorize' AND ce.state='committed' \
                   AND ce.actor_id=$7 AND ce.realm_id=pr.pcr_realm_id \
                   AND ce.envelope->'payload'->>'device_id'=$8 \
                   AND ce.envelope->'payload'->>'authorized_device_generation'=$9",
            )
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .bind::<Text, _>(authorization_ref.commit_id.as_str())
            .bind::<Jsonb, _>(&stream_ref)
            .bind::<diesel::sql_types::BigInt, _>(position)
            .bind::<Text, _>(authorization_ref.event_id.as_str())
            .bind::<Text, _>(arkret_wire::ActorId::account(account.clone()).to_string())
            .bind::<Text, _>(device.as_str())
            .bind::<Text, _>(projection.authorized_device_generation.to_string())
            .get_result::<AcceptedAuthorizationRow>(&mut *conn)
            .await
            .optional()?
            .ok_or_else(|| PersistenceError::SchemaViolation(
                "account-device evidence has no exact accepted PCR authorization Commit".into(),
            ))?;
            if accepted.commit_id != authorization_ref.commit_id.as_str() {
                return Err(PersistenceError::SchemaViolation(
                    "account-device authorization Commit changed".into(),
                ).into());
            }
            let authorized: DeviceAuthorizePayload = serde_json::from_value(accepted.payload)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let expires_consistent = match (
                authorized.expires_at,
                projection.authorization_window.expires_at,
            ) {
                (None, None) => true,
                (Some(leaf_exp), Some(min_exp)) => min_exp <= leaf_exp,
                _ => false,
            };
            if authorized.device_id != *device
                || authorized.authorized_device_generation != projection.authorized_device_generation
                || authorized.device_public_key_did.as_str() != projection.device_signing_key_did.as_str()
                || authorized.hpke_key != projection.hpke_key
                || authorized.not_before != projection.authorization_window.not_before
                || !expires_consistent
            {
                return Err(PersistenceError::SchemaViolation(
                    "account-device attestation differs from accepted authorization payload".into(),
                ).into());
            }
            let resolved_bundle = crate::endpoint_authority::resolve_in_connection(
                conn,
                account,
                &authorization_ref.event_id,
                attestation.attested_at,
            )
            .await?;
            if resolved_bundle.endpoint_bundle_ref != attestation.endpoint_bundle_ref {
                return Err(PersistenceError::SchemaViolation(
                    "account-device endpoint_bundle_ref differs from accepted authorization".into(),
                ).into());
            }
            if require_current {
                let cut = confirmed_pcr_device_status_cut_in_connection(
                    conn,
                    account,
                    device,
                    attestation.attested_at,
                )
                .await?
                .ok_or_else(|| PersistenceError::Conflict(format!(
                    "{}: account-device current PCR cut is unavailable",
                    ConflictCode::TemporarilyUnavailable,
                )))?;
                if let Some(code) = cut.admission().error_code() {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: account-device is not active at the confirmed PCR cut",
                        code.as_str(),
                    )).into());
                }
                if cut.authority.authorization.as_ref().is_none_or(|current| {
                        current.source_commit_id.as_str() != authorization_ref.commit_id.as_str()
                            || current.event_id != authorization_ref.event_id
                    })
                    || cut.authority.current_generation != Some(projection.authorized_device_generation)
                {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: account-device attestation is not current at the confirmed PCR cut",
                        ConflictCode::TemporarilyUnavailable,
                    )).into());
                }
            }
            sql_query(
                "INSERT INTO account_device_signer_evidence \
                 (evidence_ref,principal_id,station_id,device_id,authorization_event_id,authorization_commit_id,attested_at,evidence_json) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(evidence_ref) DO NOTHING",
            )
            .bind::<Text, _>(reference_text)
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .bind::<Text, _>(device.as_str())
            .bind::<Text, _>(authorization_ref.event_id.as_str())
            .bind::<Text, _>(authorization_ref.commit_id.as_str())
            .bind::<Timestamptz, _>(attestation.attested_at)
            .bind::<Jsonb, _>(&body)
            .execute(&mut *conn)
            .await?;
            let stored = sql_query(
                "SELECT evidence_json,authorization_commit_id FROM account_device_signer_evidence \
                 WHERE evidence_ref=$1 AND principal_id=$2 AND station_id=$3 AND device_id=$4 FOR SHARE",
            )
            .bind::<Text, _>(reference_text)
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .bind::<Text, _>(device.as_str())
            .get_result::<ArchiveRow>(&mut *conn)
            .await
            .optional()?;
            if stored.is_none_or(|row| {
                row.evidence_json != body
                    || row.authorization_commit_id != authorization_ref.commit_id.as_str()
            }) {
                return Err(PersistenceError::Conflict(
                    "signer_evidence_ref_conflicts_with_immutable_root".into(),
                ).into());
            }
            Ok(())
        }).await;
            match result {
                Ok(()) => break,
                Err(error)
                    if retries < 2
                        && matches!(
                            &error,
                            PgTransactionError::Diesel(diesel::result::Error::DatabaseError(
                                diesel::result::DatabaseErrorKind::SerializationFailure,
                                _,
                            ))
                        ) =>
                {
                    retries += 1;
                }
                Err(error) => return Err(retention_transaction_error(error)),
            }
        }
        Ok(reference)
    }

    /// Exact scoped historical read. The caller must authorize the requesting
    /// member and Event before delivering this private retained root.
    pub async fn get(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<AccountDeviceSignerEvidence>> {
        let reference_json = serde_json::to_value(reference).map_err(PersistenceError::database)?;
        let reference_text = reference_json.as_str().ok_or_else(|| {
            PersistenceError::SchemaViolation("signer evidence ref is not a string".into())
        })?;
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT evidence_json,authorization_commit_id FROM account_device_signer_evidence \
             WHERE evidence_ref=$1 AND principal_id=$2 AND station_id=$3 AND device_id=$4",
        )
        .bind::<Text, _>(reference_text)
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .bind::<Text, _>(device.as_str())
        .get_result::<ArchiveRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| {
            let evidence: AccountDeviceSignerEvidence = serde_json::from_value(row.evidence_json)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            evidence
                .validate_binding(account, device)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if !evidence
                .matches_ref(reference)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
            {
                return Err(PersistenceError::SchemaViolation(
                    "stored account-device signer evidence ref differs".into(),
                ));
            }
            arkret_identity::account_device_signer_evidence::verify_historical_account_device_signer_evidence(
                &evidence, account, device,
            )
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            Ok(evidence)
        })
        .transpose()
    }
}

/// Retain the verified `producer_device_evidence` of a cross-Station
/// Account Device producer in the transaction that writes the Event's first
/// `StreamCommit`. The row is audit material only; the object is re-bound to
/// the exact producer and its content address before it is written.
pub(crate) async fn retain_forwarded_producer_evidence_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    retained: &ForwardedProducerDeviceEvidence,
) -> PersistenceResult<()> {
    let invalid = |message: &str| PersistenceError::SchemaViolation(message.to_owned());
    let producer = event
        .account_device_producer()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
        .ok_or_else(|| {
            invalid("forwarded producer evidence requires an Account Device producer")
        })?;
    if commit.event_ref != event.event_id
        || coland_storage::forwarded_producer_device_evidence_ref(
            &retained.evidence,
            &retained.producer_service_resolution,
        )? != retained.evidence_ref
    {
        return Err(invalid(
            "forwarded producer evidence does not bind its Commit or ref",
        ));
    }
    let entry = retained
        .endpoint_auth_bundle
        .as_ref()
        .ok_or_else(|| invalid("missing forwarded user endpoint proof"))?;
    let attestation = &retained.evidence.endpoint_liveness_attestation;
    if attestation.endpoint_bundle_ref != entry.endpoint_bundle_ref
        || entry.endpoint_bundle_ref != retained.producer_signer_fact.endpoint_bundle_ref
    {
        return Err(invalid("forwarded endpoint ID differs"));
    }
    let recovered = attestation
        .recover_device_projection(entry)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if recovered.account_id != producer.account_id || recovered.device_id != producer.device_id {
        return Err(invalid(
            "forwarded producer evidence attests another Account or device",
        ));
    }
    crate::endpoint_authority::retain_remote(
        conn,
        entry,
        &producer.account_id,
        &producer.device_id,
        &attestation.device_authorize_event_id,
        commit.committed_at,
    )
    .await
    .map_err(PgTransactionError::into_persistence)?;
    let reference_json =
        serde_json::to_value(&retained.evidence_ref).map_err(PersistenceError::database)?;
    let reference_text = reference_json
        .as_str()
        .ok_or_else(|| invalid("signer evidence ref is not a string"))?;
    let body = serde_json::to_value(coland_storage::ForwardEvidenceArchive {
        evidence: retained.evidence.clone(),
        producer_service_resolution: retained.producer_service_resolution.clone(),
    })
    .map_err(PersistenceError::database)?;
    sql_query(
        "INSERT INTO forwarded_producer_device_evidence \
         (commit_id,evidence_ref,principal_id,station_id,device_id,attested_at,evidence_json) \
         VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Text, _>(reference_text)
    .bind::<Text, _>(producer.account_id.principal_id.as_str())
    .bind::<Text, _>(producer.account_id.station_id.as_str())
    .bind::<Text, _>(producer.device_id.as_str())
    .bind::<Timestamptz, _>(attestation.attested_at)
    .bind::<Jsonb, _>(&body)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

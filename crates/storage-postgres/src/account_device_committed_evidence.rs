//! Original native Account Device roots, frozen with their acceptance Commit.
use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use arkret_wire::{DidCoreId, Event, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult, PreparedEndpointLivenessAttestation};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

fn rejected(message: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "failed_precondition: original native Account Device evidence: {message}"
    ))
}
#[derive(QueryableByName)]
struct JsonRow {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}
#[derive(QueryableByName)]
struct Archived {
    #[diesel(sql_type=Text)]
    evidence_ref: String,
    #[diesel(sql_type=Text)]
    authorization_commit_id: String,
    #[diesel(sql_type=Jsonb)]
    evidence_json: Value,
}

pub(crate) async fn prepare_core(
    conn: &mut AsyncPgConnection,
    event: &Event,
    fact: &AccountDeviceHistoricalSignerFact,
    at: arkret_canonical::Timestamp,
    station: &DidCoreId,
) -> PersistenceResult<PreparedEndpointLivenessAttestation> {
    let producer = event
        .account_device_producer()
        .map_err(rejected)?
        .ok_or_else(|| rejected("not an Account Device producer"))?;
    if &producer.account_id.station_id != station {
        return Err(rejected(
            "foreign Account requires its own native regular evidence; this Station cannot issue it",
        ));
    }
    // prepare_local_human_source already re-proved this exact authorization
    // under its PCR lock; fetch its immutable payload on the same connection.
    let row = sql_query("SELECT e.envelope->'payload' AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND c.commit_id=$2 AND e.state='committed' AND e.kind='ak.device.authorize'")
        .bind::<Text,_>(fact.key.authorization_ref.event_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str())
        .get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let payload: DeviceAuthorizePayload = serde_json::from_value(row.value).map_err(rejected)?;
    if payload.device_id != producer.device_id {
        return Err(rejected("source authorization addresses another Device"));
    }
    let endpoint_bundle =
        crate::endpoint_authority::by_id_in_connection(conn, &fact.endpoint_bundle_ref).await?;
    let min_chain_cert_expires_at = endpoint_bundle
        .bundle
        .capability_certificates
        .iter()
        .map(|c| c.expires_at)
        .min();
    let expires_at = (at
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
    if expires_at <= at {
        return Err(rejected("source authorization liveness window elapsed"));
    }
    Ok(PreparedEndpointLivenessAttestation {
        endpoint_bundle,
        endpoint_bundle_ref: fact.endpoint_bundle_ref.clone(),
        account_id: producer.account_id,
        device_id: producer.device_id,
        device_authorize_event_id: fact.key.authorization_ref.event_id.clone(),
        attested_at: at,
        expires_at,
        min_chain_cert_expires_at,
        owner_transfer_acceptance_intent_digest: None,
    })
}

pub(crate) fn validate(
    event: &Event,
    commit: &StreamCommit,
    fact: Option<&AccountDeviceHistoricalSignerFact>,
    evidence: Option<&AccountDeviceSignerEvidence>,
) -> PersistenceResult<()> {
    let producer = event.account_device_producer().map_err(rejected)?;
    let (Some(producer), Some(fact), Some(evidence)) = (producer, fact, evidence) else {
        if event.account_device_producer().map_err(rejected)?.is_none()
            && fact.is_none()
            && evidence.is_none()
        {
            return Ok(());
        }
        return Err(rejected("missing or surplus original regular root"));
    };
    crate::producer_signer_keys::validate_account_device_fact_binding(event, commit, Some(fact))?;
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_signer_evidence(
        evidence,
        &producer.account_id,
        &producer.device_id,
    )
    .map_err(rejected)?;
    let attestation = &evidence.endpoint_liveness_attestation;
    event
        .producer_proof
        .as_ref()
        .ok_or_else(|| rejected("producer proof absent"))?;
    // Historical roots retain the original authorization cut. The first
    // admission check also enforces live expiry before the evidence is retained.
    if attestation
        .owner_transfer_acceptance_intent_digest
        .is_some()
        || attestation.endpoint_bundle_ref != fact.endpoint_bundle_ref
        || attestation.device_authorize_event_id != fact.key.authorization_ref.event_id
        || !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
            .accepts_lifetime(attestation.attested_at, attestation.expires_at)
    {
        return Err(rejected(
            "regular root does not cover the original Commit and signer source",
        ));
    }
    Ok(())
}

pub(crate) async fn retain(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    fact: &AccountDeviceHistoricalSignerFact,
    evidence: &AccountDeviceSignerEvidence,
) -> PersistenceResult<()> {
    let attestation = &evidence.endpoint_liveness_attestation;
    let entry =
        crate::endpoint_authority::by_id_in_connection(conn, &attestation.endpoint_bundle_ref)
            .await?;
    let recovered = attestation
        .recover_device_projection(&entry)
        .map_err(rejected)?;
    let projection = &recovered.projection;
    let source = sql_query("SELECT e.envelope->'payload' AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND c.commit_id=$2 AND e.kind='ak.device.authorize' AND e.state='committed'")
        .bind::<Text,_>(fact.key.authorization_ref.event_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str()).get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let source: DeviceAuthorizePayload = serde_json::from_value(source.value).map_err(rejected)?;
    let expires_consistent = match (
        source.expires_at,
        projection.authorization_window.expires_at,
    ) {
        (None, None) => true,
        (Some(leaf_exp), Some(min_exp)) => min_exp <= leaf_exp,
        _ => false,
    };
    if recovered.signing_key_base64url != fact.key.public_key_base64url
        || recovered.device_id != fact.device_id
        || source.device_id != recovered.device_id
        || source.device_public_key_did.as_str() != projection.device_signing_key_did.as_str()
        || source.hpke_key != projection.hpke_key
        || source.authorized_device_generation != projection.authorized_device_generation
        || source.not_before != projection.authorization_window.not_before
        || !expires_consistent
        || (commit.committed_at < projection.authorization_window.not_before
            && (!entry.bundle.capability_certificates.is_empty()
                || !arkret_wire::ProtocolTimeToleranceScenario::DeviceWindow.accepts_at(
                    projection.authorization_window.not_before,
                    commit.committed_at,
                )))
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|end| commit.committed_at >= end)
    {
        return Err(rejected(
            "original root differs from accepted Device authorization",
        ));
    }
    let reference = evidence.signer_evidence_ref().map_err(rejected)?;
    let body = serde_json::to_value(evidence).map_err(rejected)?;
    sql_query("INSERT INTO account_device_signer_evidence(evidence_ref,principal_id,station_id,device_id,authorization_event_id,authorization_commit_id,attested_at,evidence_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(evidence_ref) DO NOTHING")
        .bind::<Text,_>(reference.as_ref()).bind::<Text,_>(recovered.account_id.principal_id.as_str()).bind::<Text,_>(recovered.account_id.station_id.as_str()).bind::<Text,_>(recovered.device_id.as_str()).bind::<Text,_>(attestation.device_authorize_event_id.as_str()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str()).bind::<Timestamptz,_>(attestation.attested_at).bind::<Jsonb,_>(&body).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let stored = sql_query("SELECT evidence_json AS value FROM account_device_signer_evidence WHERE evidence_ref=$1 AND authorization_commit_id=$2")
        .bind::<Text,_>(reference.as_ref()).bind::<Text,_>(fact.key.authorization_ref.commit_id.as_str()).get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if stored.value != body {
        return Err(rejected(
            "immutable root conflicts with its content address",
        ));
    }
    sql_query(
        "INSERT INTO account_device_committed_evidence(commit_id,evidence_ref) VALUES($1,$2)",
    )
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Text, _>(reference.as_ref())
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<Option<AccountDeviceSignerEvidence>> {
    let row = sql_query("SELECT e.evidence_ref,e.authorization_commit_id,e.evidence_json FROM account_device_committed_evidence a JOIN account_device_signer_evidence e ON e.evidence_ref=a.evidence_ref WHERE a.commit_id=$1")
        .bind::<Text,_>(commit.commit_id.as_str()).get_result::<Archived>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let row = if row.is_some() {
        row
    } else {
        sql_query("SELECT evidence_ref,authorization_commit_id,evidence_json FROM realm_account_device_evidence WHERE commit_id=$1")
            .bind::<Text,_>(commit.commit_id.as_str()).get_result::<Archived>(&mut *conn).await.optional().map_err(PersistenceError::database)?
    };
    match row {
        Some(row) => {
            let evidence: AccountDeviceSignerEvidence =
                serde_json::from_value(row.evidence_json).map_err(rejected)?;
            let source = crate::producer_signer_keys::producer_source_for_commit_in_connection(
                conn, event, commit,
            )
            .await?;
            let fact = source
                .as_ref()
                .and_then(|source| source.as_account_device())
                .ok_or_else(|| rejected("original Account Device signer fact absent"))?;
            if evidence.signer_evidence_ref().map_err(rejected)?.as_ref() != row.evidence_ref
                || fact.key.authorization_ref.commit_id.as_str() != row.authorization_commit_id
            {
                return Err(rejected(
                    "immutable root or original authorization address differs",
                ));
            }
            validate(event, commit, Some(fact), Some(&evidence))?;
            Ok(Some(evidence))
        }
        None => {
            validate(event, commit, None, None)?;
            Ok(None)
        }
    }
}

pub(crate) async fn retain_from_guard(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    fact: &AccountDeviceHistoricalSignerFact,
    guard: Option<&coland_storage::SelfProducerCommitGuard>,
) -> PersistenceResult<()> {
    if crate::security_transactions::local_rekey::private_pcr_fact(event, fact) {
        return Ok(());
    }
    if let Some(coland_storage::SelfProducerCommitGuard::HumanDeviceEvidence {
        selector,
        evidence,
    }) = guard
    {
        if selector.authorization_ref != fact.key.authorization_ref {
            return Err(rejected("root admission guard source differs"));
        }
        let proof = &evidence.endpoint_liveness_attestation;
        if !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation.accepts_window(
            proof.attested_at,
            proof.expires_at,
            commit.committed_at,
        ) {
            return Err(rejected("device liveness does not cover first admission"));
        }
        validate(event, commit, Some(fact), Some(evidence))?;
        retain(conn, commit, fact, evidence).await?;
    }
    Ok(())
}

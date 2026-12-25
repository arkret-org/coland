//! Original successor evidence acquisition uses the existing authenticated peer lookup.

use arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance;
use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_models_kernel::events_payloads::realm::RealmOwnerTransferPayload;
use arkret_wire::{Event, EventKind};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::OwnerTransferSuccessorSource;

use super::{AppState, temporarily_unavailable, wire_refusal};

pub(in crate::state) async fn received(
    state: &AppState,
    event: &Event,
    evidence: AccountDeviceSignerEvidence,
    at: arkret_canonical::Timestamp,
) -> ServiceResult<OwnerTransferSuccessorSource> {
    let payload = payload(event)?;
    let intent = payload
        .acceptance_intent(&event.scope_ref, &event.actor_id)
        .map_err(wire_refusal)?;
    let entry = state
        .endpoint_authority()
        .endpoint_auth_bundle_by_id(&evidence.endpoint_liveness_attestation.endpoint_bundle_ref)
        .await
        .map_err(|_| {
            temporarily_unavailable("successor endpoint authority bundle is unavailable")
        })?;
    arkret_identity::account_device_signer_evidence::verify_owner_transfer_successor_evidence(
        &evidence,
        &entry,
        &intent,
        &payload.successor_acceptance,
        at,
    )
    .map_err(|error| match error.error_code() {
        Some(arkret_wire::ErrorCode::EndpointRevokedOrFenced) => temporarily_unavailable(
            "successor current observation is unavailable at this acceptance instant",
        ),
        code => ServiceError::protocol(
            code.unwrap_or(arkret_wire::ErrorCode::SignatureInvalid),
            error.to_string(),
        ),
    })?;
    OwnerTransferSuccessorSource::for_event(event, evidence).map_err(Into::into)
}

fn payload(event: &Event) -> ServiceResult<RealmOwnerTransferPayload> {
    if event.kind != EventKind::RealmOwnerTransfer {
        return Err(ServiceError::SchemaViolation(
            "successor evidence is confined to owner transfer".into(),
        ));
    }
    let payload: RealmOwnerTransferPayload = serde_json::from_value(serde_json::Value::Object(
        event.payload.clone().into_iter().collect(),
    ))
    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    event
        .require_realm_id()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    Ok(payload)
}

pub(in crate::state) async fn acquire(
    state: &AppState,
    event: &Event,
) -> ServiceResult<OwnerTransferSuccessorSource> {
    let payload = payload(event)?;
    let intent = payload
        .acceptance_intent(&event.scope_ref, &event.actor_id)
        .map_err(wire_refusal)?;
    let author = event.actor_id.as_account_id().ok_or_else(|| {
        ServiceError::SchemaViolation("owner transfer requires an Account author".into())
    })?;
    if author.station_id != state.service_core_id() {
        return Err(ServiceError::protocol(
            arkret_wire::ErrorCode::Unauthenticated,
            "only the actual author OwnStation obtains successor evidence",
        ));
    }
    let component = RealmOwnerTransferAcceptance {
        intent,
        acceptance: payload.successor_acceptance,
    };
    let evidence =
        crate::routing::identity::keys::owner_transfer_successor_evidence(state, &component)
            .await?;
    received(state, event, evidence, arkret_canonical::Timestamp::now()).await
}

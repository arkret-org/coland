//! Both signatures commit to closed wire objects independently.
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupAuthorization as Authorization,
    ContentRecoveryScopeCleanupResponseBody as Response, ContentRecoveryScopeCleanupRetired,
    ContentRetiredScopeCleanup, ContentScopeRetirementDeliveryAttestation,
    ContentScopeRetirementState,
};
use arkret_wire::{CommittedEventRef, DidCoreId};
use coland_storage::{PersistenceResult, RecoveryScopeCleanupGovernor as Governor};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::unavailable;

fn signed<T: DeserializeOwned>(
    governor: &Governor<'_>,
    domain: &[u8],
    mut unsigned: Value,
) -> PersistenceResult<T> {
    let mut bytes = domain.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned).map_err(unavailable)?);
    let signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
        governor.method.as_str(),
        &(governor.sign)(&bytes),
    )
    .map_err(unavailable)?;
    unsigned["signature"] = json!(signature);
    serde_json::from_value(unsigned).map_err(unavailable)
}

pub(super) fn retire(
    auth: &Authorization,
    governor: &Governor<'_>,
    scope_cut: &CommittedEventRef,
    group_state: &arkret_wire::EventId,
    epoch: u64,
    terminal: Option<&CommittedEventRef>,
) -> PersistenceResult<ContentRetiredScopeCleanup> {
    let entry = &auth.inventory_entry;
    let state = if terminal.is_some() {
        ContentScopeRetirementState::Terminated
    } else {
        ContentScopeRetirementState::Removed
    };
    let mut body = json!({"state":state,"replacement":auth.replacement,"inventory_digest":auth.inventory_digest,
        "inventory_entry_digest":arkret_canonical::canonical_sha256(entry).map_err(unavailable)?,
        "request_digest":auth.intent_digest().map_err(unavailable)?,"effective_scope":entry.effective_scope,
        "genesis_event_ref":entry.genesis_event_ref,"governance_station_id":governor.service,
        "governance_generation":governor.generation,"scope_cut":scope_cut,"group_state_ref":group_state,
        "epoch":epoch.to_string(),"nonce_base64url":auth.nonce_base64url,
        "attested_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now()),"verification_method":governor.method});
    if let Some(terminal_ref) = terminal {
        let mut bytes = b"ak.mls.scope_terminal_source.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&json!({"effective_scope":entry.effective_scope,
            "genesis_event_ref":entry.genesis_event_ref,"terminal_event_ref":terminal_ref,"nonce_base64url":auth.nonce_base64url})).map_err(unavailable)?);
        body["terminal_source_digest"] = json!(arkret_canonical::sha256_digest(bytes));
    } else {
        body["remaining_old_leaf_count"] = json!(0);
    }
    let cleanup = ContentRetiredScopeCleanup {
        state,
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        retirement_proof: signed(governor, b"ak.mls.scope_retirement.v1\n", body)?,
    };
    cleanup.validate_shape().map_err(unavailable)?;
    Ok(cleanup)
}

pub(super) fn deliver(
    auth: &Authorization,
    recipient: &DidCoreId,
    cleanup: ContentRetiredScopeCleanup,
    governor: &Governor<'_>,
) -> PersistenceResult<Response> {
    let delivery_attestation: ContentScopeRetirementDeliveryAttestation = signed(
        governor,
        b"ak.mls.scope_retirement_delivery.v1\n",
        json!({
            "request_digest": auth.intent_digest().map_err(unavailable)?,
            "authorization_digest": arkret_canonical::canonical_sha256(auth).map_err(unavailable)?,
            "proof_digest":arkret_canonical::canonical_sha256(&cleanup.retirement_proof).map_err(unavailable)?,
            "recipient_service_id":recipient,"governance_station_id":governor.service,"governance_generation":governor.generation,
            "nonce_base64url":auth.nonce_base64url,"delivery_challenge_base64url":auth.delivery_challenge_base64url,
            "attested_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now()),
            "expires_at":arkret_canonical::format_timestamp_canonical(auth.expires_at.min(governor.assertion_expires_at)),
            "verification_method":governor.method
        }),
    )?;
    let response = Response::Retired(ContentRecoveryScopeCleanupRetired {
        cleanup,
        delivery_attestation,
    });
    response.validate_for_source(auth).map_err(unavailable)?;
    Ok(response)
}

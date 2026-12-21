//! Device possession, directory, and recovery-policy verification helpers.

use arkret_identifiers::EventId;
use arkret_models_crypto::DeviceStatus;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use coland_services::identity::{DeviceIdentity, FindDeviceQuery, RecoveryPolicyState};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::state::AppState;

pub(crate) fn policy_device_min_device_count(policy: &RecoveryPolicyState) -> Option<u32> {
    let policy: arkret_models_crypto::RecoveryPolicy =
        serde_json::from_value(policy.raw_payload.clone()).ok()?;
    policy.validate_shape().ok()?;
    policy.methods.iter().find_map(|method| match method {
        arkret_models_crypto::RecoveryMethod::DeviceQuorum {
            min_device_count, ..
        } => Some(*min_device_count),
        _ => None,
    })
}

pub fn validate_device_authorize_binding(
    _state: &AppState,
    payload: &DeviceAuthorizePayload,
    subject_account_id: &arkret_wire::AccountId,
) -> Result<(), &'static str> {
    arkret_signatures::verify_device_authorize_possession(payload, subject_account_id)
        .map_err(|_| "device_authorize_device_signature_invalid")
}

pub(crate) struct DeviceSigningDirectoryFacet {
    pub signing_key_did: Option<String>,
    pub hpke_key: Option<String>,
    pub trust_algorithms: Option<Vec<String>>,
    pub status: DeviceStatus,
    pub device_authorize_event_id: Option<EventId>,
    pub authorized_device_generation: Option<u64>,
}

/// Resolve the exact current accepted authorization, not merely an Active
/// directory label. Consumers must not extend this authority with a session
/// lifetime, a cached directory result, or a newly issued attestation TTL.
pub(crate) async fn current_device_authorization(
    state: &AppState,
    actor: &arkret_wire::ActorId,
    device_id: &arkret_wire::DeviceId,
    facet: &DeviceSigningDirectoryFacet,
) -> Result<Option<DeviceAuthorizePayload>, coland_services::ServiceError> {
    if !actor
        .as_account_id()
        .is_some_and(|account| account.station_id.as_str() == state.service_id())
        || facet.status != DeviceStatus::Active
    {
        return Ok(None);
    }
    let (Some(event_id), Some(generation)) = (
        facet.device_authorize_event_id.as_ref(),
        facet
            .authorized_device_generation
            .filter(|generation| *generation >= 1),
    ) else {
        return Ok(None);
    };
    let Some(event) = state
        .event_queries()
        .canonical_event(event_id.as_str())
        .await
        .map_err(|error| coland_services::ServiceError::internal(error.to_string()))?
    else {
        return Ok(None);
    };
    let Some(payload) = event.envelope.get("payload") else {
        return Ok(None);
    };
    let Ok(authorization) = serde_json::from_value::<DeviceAuthorizePayload>(payload.clone())
    else {
        return Ok(None);
    };
    if event.actor_id != actor.to_string() || authorization.device_id != *device_id {
        return Ok(None);
    }
    // Resolve all authority material before the final current-state gate;
    // no unrelated asynchronous lookup may extend its freshness window.
    let Ok(selector) = super::device_generation::active_device_revocation_gate_selector(
        state,
        actor.require_signing_principal_id()?.as_str(),
        device_id.as_str(),
    )
    .await
    else {
        return Ok(None);
    };
    let revocation_gate_active = state
        .device_credentials()
        .device_revocation_gate_status(&selector)
        .await?
        == coland_storage::DeviceRevocationGateStatus::Active;
    let authorization_binding_kind = match authorization.authorization_binding_kind {
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::RegistrationAnchor => "registration_anchor",
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::AcceptedDevice => "accepted_device",
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::Reconfirmation => "reconfirmation",
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::PcrRecovery => "pcr_recovery",
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::RealmManagedDelegation => "realm_managed_delegation",
    };
    let (verification_state, verification_source) =
        coland_services::identity::fold_device_verification_checkpoint(
            "verified",
            true,
            Some(authorization_binding_kind),
            false,
        );
    if coland_services::identity::evaluate_device_checkpoint_live_eligibility(
        coland_services::identity::DeviceCheckpointLiveFacts {
            lifecycle_active: facet.status == DeviceStatus::Active,
            verification_state,
            verification_source,
            revocation_gate_active,
            checkpoint_authorization_event_id: Some(event_id.as_str()),
            current_authorization_event_id: Some(selector.authorization_ref.event_id.as_str()),
            checkpoint_generation_ref: Some(generation),
            // `active_device_revocation_gate_selector` has already compared
            // this durable authorization generation with the current PCR
            // generation and returns no selector on a fence.
            current_generation_ref: Some(generation),
            checkpoint_signing_key: Some(authorization.device_public_key_did.as_str()),
            current_signing_key: facet.signing_key_did.as_deref(),
            checkpoint_hpke_key: Some(authorization.hpke_key.as_str()),
            current_hpke_key: facet.hpke_key.as_deref(),
        },
    )
    .is_err()
        || !device_authorization_is_effective_at(&authorization, arkret_canonical::Timestamp::now())
    {
        return Ok(None);
    }
    Ok(Some(authorization))
}

pub(crate) fn device_authorization_is_effective_at(
    authorization: &DeviceAuthorizePayload,
    at: arkret_canonical::Timestamp,
) -> bool {
    authorization.not_before <= at && authorization.expires_at.is_none_or(|expiry| at < expiry)
}

#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct ProjectedDevicePayload {
    #[serde(default)]
    pub device_public_key_did: Option<String>,
    #[serde(default)]
    pub hpke_key: Option<String>,
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub device_authorize_event_id: Option<String>,
    #[serde(default, rename = "authorized_device_generation")]
    pub authorized_device_generation: Option<u64>,
}

/// Read an accepted current PCR authorization with optional local display
/// metadata. Native recovery does not create an inventory authorization mirror.
pub(crate) async fn current_device_identity(
    state: &AppState,
    principal_id: &str,
    device_id: &str,
) -> Result<Option<DeviceIdentity>, coland_services::ServiceError> {
    use arkret_wire::{AccountId, ActorId, CommittedEventRef, DeviceId, DidCoreId};
    use coland_services::ServiceError;

    let principal = DidCoreId::new(principal_id.to_owned())
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let device = DeviceId::new(device_id.to_owned())
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let account = AccountId::new(principal, state.service_core_id().clone());
    let Some(history) = super::device_generation::load_confirmed_device_history(state, &account)
        .await
        .map_err(ServiceError::Conflict)?
    else {
        return Ok(None);
    };
    if history.current_authorization(&device).is_none() {
        return Ok(None);
    }
    let admission = state
        .device_credentials()
        .pcr_device_admission(&account, &device, arkret_canonical::Timestamp::now())
        .await?;
    if admission != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow {
        return Ok(None);
    }
    let selector = super::device_generation::active_device_revocation_gate_selector(
        state,
        principal_id,
        device_id,
    )
    .await?;
    let accepted = state
        .content_authority()
        .committed_event(&selector.authorization_ref.event_id)
        .await?
        .ok_or_else(|| ServiceError::SchemaViolation("accepted device Event is missing".into()))?;
    let reference = CommittedEventRef {
        event_id: accepted.event.event_id.clone(),
        commit_id: accepted.commit.commit_id.clone(),
        stream_ref: accepted.commit.stream_ref.clone(),
        stream_position: accepted.commit.stream_position,
    };
    let payload: DeviceAuthorizePayload = serde_json::from_value(
        serde_json::to_value(&accepted.event.payload)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
    )
    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if reference != selector.authorization_ref
        || accepted.commit.event_ref != accepted.event.event_id
        || accepted.event.kind != arkret_wire::EventKind::DeviceAuthorize
        || accepted.event.actor_id != ActorId::account(account)
        || payload.device_id != device
    {
        return Err(ServiceError::SchemaViolation(
            "accepted device authorization does not bind its exact PCR selector".into(),
        ));
    }
    let metadata = state
        .identities()
        .find_device(FindDeviceQuery {
            actor_id: principal_id.to_owned(),
            device_id: device_id.to_owned(),
        })
        .await?;
    let mut value = serde_json::to_value(&payload)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let fields = value.as_object_mut().ok_or_else(|| {
        ServiceError::SchemaViolation("device authorization is not an object".into())
    })?;
    fields.insert(
        "device_authorize_event_id".into(),
        serde_json::json!(reference.event_id),
    );
    fields.insert(
        "device_authorization_ref".into(),
        serde_json::json!(reference),
    );
    for key in ["last_seen_at", "last_key_upload_at"] {
        if let Some(item) = metadata.as_ref().and_then(|record| record.payload.get(key)) {
            fields.insert(key.to_owned(), item.clone());
        }
    }
    Ok(Some(DeviceIdentity {
        actor_id: principal_id.to_owned(),
        device_id: device_id.to_owned(),
        display_name: metadata
            .as_ref()
            .and_then(|record| record.display_name.clone()),
        verification_state: "verified".into(),
        payload: value,
        created_at: metadata
            .as_ref()
            .map_or(accepted.commit.committed_at, |record| record.created_at),
        updated_at: metadata
            .as_ref()
            .map_or(accepted.commit.committed_at, |record| {
                record.updated_at.max(accepted.commit.committed_at)
            }),
        revoked_at: None,
    }))
}

pub(crate) async fn current_device_identities(
    state: &AppState,
    principal_id: &str,
) -> Result<Vec<DeviceIdentity>, coland_services::ServiceError> {
    let account = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(principal_id.to_owned())
            .map_err(|error| coland_services::ServiceError::SchemaViolation(error.to_string()))?,
        state.service_core_id().clone(),
    );
    let Some(history) = super::device_generation::load_confirmed_device_history(state, &account)
        .await
        .map_err(coland_services::ServiceError::Conflict)?
    else {
        return Ok(Vec::new());
    };
    let mut devices = Vec::new();
    for device_id in history.current_device_ids() {
        if let Some(device) =
            current_device_identity(state, principal_id, device_id.as_str()).await?
        {
            devices.push(device);
        }
    }
    Ok(devices)
}

pub(crate) async fn resolve_device_signing_directory_facet(
    state: &AppState,
    principal_id: &str,
    device_id: &str,
) -> DeviceSigningDirectoryFacet {
    try_resolve_device_signing_directory_facet(state, principal_id, device_id)
        .await
        .unwrap_or_else(|error| {
            tracing::error!(%error, %principal_id, %device_id, "failed to resolve device signing directory facet");
            revoked_device_signing_directory_facet()
        })
}

pub(crate) async fn try_resolve_device_signing_directory_facet(
    state: &AppState,
    principal_id: &str,
    device_id: &str,
) -> Result<DeviceSigningDirectoryFacet, coland_services::ServiceError> {
    let record = match current_device_identity(state, principal_id, device_id).await? {
        Some(record) => record,
        None => return Ok(revoked_device_signing_directory_facet()),
    };
    if record.revoked_at.is_some() || record.verification_state != "verified" {
        return Ok(revoked_device_signing_directory_facet());
    }
    let payload: ProjectedDevicePayload =
        serde_json::from_value(record.payload.clone()).unwrap_or_default();
    let generation =
        crate::routing::identity::device_generation::current_device_generation(state, principal_id)
            .await?;
    let generation_usable = match generation {
        Some(generation) => payload.authorized_device_generation == Some(generation.current_ref),
        None => payload.authorized_device_generation.is_none(),
    };
    if !generation_usable {
        return Ok(DeviceSigningDirectoryFacet {
            authorized_device_generation: payload.authorized_device_generation,
            ..revoked_device_signing_directory_facet()
        });
    }
    let signing_key_did = payload
        .device_public_key_did
        .as_deref()
        .map(str::trim)
        .filter(|value| value.starts_with("did:key:"))
        .filter(|value| decode_ed25519_key(value, "multibase").is_ok())
        .map(ToOwned::to_owned);
    let hpke_key = payload
        .hpke_key
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let trust_algorithms = payload.algorithms.filter(|values| !values.is_empty());
    let device_authorize_event_id = payload
        .device_authorize_event_id
        .and_then(|value| EventId::new(value).ok());
    Ok(DeviceSigningDirectoryFacet {
        signing_key_did,
        hpke_key,
        trust_algorithms,
        status: DeviceStatus::Active,
        device_authorize_event_id,
        authorized_device_generation: payload.authorized_device_generation,
    })
}

fn revoked_device_signing_directory_facet() -> DeviceSigningDirectoryFacet {
    DeviceSigningDirectoryFacet {
        signing_key_did: None,
        hpke_key: None,
        trust_algorithms: None,
        status: DeviceStatus::Revoked,
        device_authorize_event_id: None,
        authorized_device_generation: None,
    }
}

pub(crate) fn decode_ed25519_key(material: &str, key_format: &str) -> Result<VerifyingKey, String> {
    let material = material.strip_prefix("did:key:").unwrap_or(material);
    let raw: Vec<u8> = match key_format {
        "multibase" => arkret_canonical::decode_ed25519_multibase(material)
            .map(|bytes| bytes.to_vec())
            .map_err(|error| error.to_string())?,
        "raw_base64url" => arkret_canonical::base64url_decode(material)
            .map_err(|error| format!("base64url decode: {error}"))?,
        other => return Err(format!("unsupported key_format `{other}`")),
    };
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes".to_owned())?;
    arkret_signatures::native_ed25519_key(&bytes)
        .map_err(|error| format!("invalid Ed25519 public key: {error}"))
}

pub(crate) fn ed25519_verify(key: &VerifyingKey, message: &[u8], signature_b64: &str) -> bool {
    let Ok(raw) = arkret_canonical::base64url_decode(signature_b64) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&raw) else {
        return false;
    };
    arkret_signatures::native_ed25519_key(key.as_bytes())
        .is_ok_and(|key| key.verify_strict(message, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn device_authorization_time_window_has_exact_inclusive_start_and_exclusive_expiry() {
        let start = "2026-09-01T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let ed_raw = [7u8; 32];
        let hpke_raw = [9u8; 32];
        let ed_did = format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(&ed_raw)
        );
        let hpke_multibase =
            arkret_canonical::encode_multibase_base58btc([&[0xec, 1][..], &hpke_raw].concat());
        let sig = arkret_canonical::base64url_encode([0u8; 64]);
        let mut authorization: DeviceAuthorizePayload = serde_json::from_value(json!({
            "account_generation_certificate": {
                "account_id": {
                    "principal_id": "ak:did_core:web:alice.example",
                    "station_id": "ak:did_core:web:station.example"
                },
                "device_generation": 1,
                "anchor_device_id": "ak:device:01904100-0000-7000-8000-a11ce0000001",
                "anchor_signing_key": arkret_canonical::base64url_encode(ed_raw),
                "anchor_hpke_key": arkret_canonical::base64url_encode(hpke_raw),
                "anchor_algorithms": ["ak.mls.v1"],
                "initial_recovery_policy": {
                    "policy_revision": 1,
                    "policy_digest": format!("sha256:{}", "0".repeat(64)),
                    "custody_mode": "self_custodial",
                    "methods": [],
                    "cooldown_ms": 0,
                    "not_before": "2026-09-01T00:00:00.000Z"
                },
                "previous_generation_cert_digest": null,
                "previous_policy_digest": null,
                "issued_at": "2026-09-01T00:00:00.000Z",
                "anchor_device_pop_signature": sig,
                "authority_proof": {
                    "method": "did_root",
                    "signer_kids": ["did:web:alice.example#root-1"],
                    "device_witnesses": [],
                    "signatures": [sig]
                }
            },
            "device_id": "ak:device:01904100-0000-7000-8000-a11ce0000001",
            "device_public_key_did": ed_did,
            "hpke_key": hpke_multibase,
            "algorithms": ["ak.mls.v1"],
            "device_key_algorithm": "Ed25519",
            "authorized_by": "ak:did_core:web:alice.example",
            "authorized_device_generation": 1,
            "not_before": "2026-09-01T00:00:00.000Z",
            "authorization_binding_kind": "registration_anchor",
            "device_signature": sig
        }))
        .unwrap();
        assert!(!device_authorization_is_effective_at(
            &authorization,
            start - jiff::SignedDuration::from_millis(1)
        ));
        assert!(device_authorization_is_effective_at(&authorization, start));
        assert!(device_authorization_is_effective_at(
            &authorization,
            start + jiff::SignedDuration::from_hours((1) * 24)
        ));
        let expiry = start + jiff::SignedDuration::from_secs(1);
        authorization.expires_at = Some(expiry);
        assert!(device_authorization_is_effective_at(
            &authorization,
            expiry - jiff::SignedDuration::from_millis(1)
        ));
        assert!(!device_authorization_is_effective_at(
            &authorization,
            expiry
        ));
        assert!(!device_authorization_is_effective_at(
            &authorization,
            expiry + jiff::SignedDuration::from_millis(1)
        ));
    }
}

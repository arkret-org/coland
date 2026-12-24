use arkret_event_draft::EventPayloadExt as _;

use super::super::*;

/// Enforce the closed device-authorization source model. Root-anchored
/// authorizations exist only inside the exact genesis/re-anchor unit passed by
/// the batch validator. Pairing requires a current, accepted authorizing
/// device; DID service/delegation state is never consulted.
pub(crate) async fn validate_device_authorization_binding(
    state: &AppState,
    object: &serde_json::Map<String, Value>,
    actor_id: &str,
    realm_bootstrap_contexts: &[RealmBootstrapBatchContext],
) -> Result<(), EventValidationError> {
    use arkret_models_kernel::events_payloads::device_identity::{
        DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    };

    let event = serde_json::from_value::<arkret_wire::Event>(Value::Object(object.clone()))
        .map_err(|error| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("invalid typed ak.device.authorize Event: {error}"),
            )
        })?;
    let payload: DeviceAuthorizePayload = event
        .typed_payload::<arkret_wire::event_spec::DeviceAuthorize>()
        .map_err(|error| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("invalid ak.device.authorize payload: {error}"),
            )
        })?;
    let Some(subject_account_id) = event.actor_id.as_account_id() else {
        return Err(device_authorization_invalid(
            "device authorization requires an account actor",
        ));
    };
    if subject_account_id.principal_id.as_str() != actor_id {
        return Err(device_authorization_invalid(
            "device authorization actor mismatch",
        ));
    }
    match (&payload.authorization_binding_kind, &payload.authorized_by) {
        (
            DeviceAuthorizationBindingKind::RegistrationAnchor
            | DeviceAuthorizationBindingKind::PcrRecovery,
            DeviceOrPrincipalRef::Principal(root),
        ) => {
            let staged = realm_bootstrap_contexts.iter().any(|context| {
                context.actor_id == event.actor_id.to_string()
                    && context.identity_anchor_event_id.is_some()
                    && context
                        .identity_anchor_candidate_device
                        .as_ref()
                        .is_some_and(|candidate| {
                            candidate.device_id == payload.device_id
                                && candidate.device_public_key_did == payload.device_public_key_did
                                && candidate.hpke_key == payload.hpke_key
                                && candidate.algorithms == payload.algorithms
                                && candidate.authorized_device_generation
                                    == payload.authorized_device_generation
                                && candidate.authorization_binding_kind
                                    == payload.authorization_binding_kind
                        })
            });
            if root.as_str() != actor_id || !staged {
                return Err(device_authorization_invalid(
                    "root_anchored authorization is outside a closed identity-anchor unit",
                ));
            }
        }
        (
            DeviceAuthorizationBindingKind::AcceptedDevice
            | DeviceAuthorizationBindingKind::Reconfirmation,
            DeviceOrPrincipalRef::DeviceId(authorizer),
        ) => {
            let proof_methods = event
                .producer_proof
                .iter()
                .map(|proof| proof.verification_method.as_str())
                .collect::<Vec<_>>();
            if proof_methods.is_empty()
                || proof_methods.iter().any(|method| {
                    crate::jws_verify::validate_verification_method_controller(actor_id, method)
                        .is_err()
                        || method.rsplit_once('#').map(|(_, fragment)| fragment)
                            != Some(authorizer.as_str())
                })
            {
                return Err(device_authorization_invalid(
                    "accepted_device authorization must be Event-signed by the declared authorizing device",
                ));
            }
            let record = crate::routing::identity::device_signing::current_device_identity(
                state,
                actor_id,
                authorizer.as_str(),
            )
            .await
            .map_err(|error| {
                event_validation_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    format!("authorizing device lookup failed: {error}"),
                )
            })?
            .ok_or_else(|| device_authorization_invalid("authorizing device is not accepted"))?;
            let current = crate::routing::identity::device_generation::current_device_generation(
                state, actor_id,
            )
            .await
            .map_err(|error| {
                event_validation_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    format!("device generation state unavailable: {error}"),
                )
            })?
            .ok_or_else(|| device_authorization_invalid("device generation is unavailable"))?;
            if record.verification_state != "verified"
                || record.revoked_at.is_some()
                || payload.authorized_device_generation != current.current_ref
                || record
                    .payload
                    .get("authorized_device_generation")
                    .and_then(Value::as_u64)
                    != Some(current.current_ref)
            {
                return Err(device_authorization_invalid(
                    "authorizing device is not active at the current generation",
                ));
            }
        }
        _ => {
            return Err(device_authorization_invalid(
                "device authorization binding is not a closed v1 variant",
            ));
        }
    }
    crate::routing::identity::device_signing::validate_device_authorize_binding(
        state,
        &payload,
        subject_account_id,
    )
    .map_err(device_authorization_invalid)
}

fn device_authorization_invalid(message: impl Into<String>) -> EventValidationError {
    event_validation_error(StatusCode::CONFLICT, "failed_precondition", message)
}

#[cfg(test)]
mod realm_device_enrollment_isolation_tests {
    use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
    use arkret_models_kernel::events_payloads::signature::SignatureMaterial;
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn candidate(as_account: bool) -> arkret_wire::Event {
        let realm = arkret_wire::RealmId::from_event_id(&arkret_identifiers::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x71; 32],
        ));
        // Start with a valid Account possession proof. A Bot has no independent
        // signing principal and cannot borrow this Account's enrollment.
        let mut payload: DeviceAuthorizePayload = serde_json::from_value(
            arkret_schema_conformance::registration_authorization_example().unwrap(),
        )
        .unwrap();
        let account = &payload
            .account_generation_certificate
            .as_ref()
            .unwrap()
            .account_id;
        let input = payload.device_possession_signature_input(account).unwrap();
        let key = SigningKey::from_bytes(&[2; 32]);
        payload.device_signature = SignatureMaterial::NonEmptyString(
            arkret_wire::NonEmptyString::new(arkret_canonical::base64url_encode(
                key.sign(&input).to_bytes(),
            ))
            .unwrap(),
        );
        arkret_signatures::verify_device_authorize_possession(&payload, account).unwrap();
        let (actor, scope) = if as_account {
            (
                arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                    arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkborrower").unwrap(),
                    account.station_id.clone(),
                )),
                arkret_wire::ScopeRef::Realm { realm_id: realm },
            )
        } else {
            let creation = arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x72; 32],
            );
            let bot = arkret_wire::RealmActorId::from_creation(realm.clone(), &creation);
            (
                arkret_wire::ActorId::realm(bot),
                arkret_wire::ScopeRef::RealmControl { realm_id: realm },
            )
        };
        arkret_wire::test_support::raw_event_for_actor_at(
            arkret_wire::EventKind::DeviceAuthorize.as_str(),
            scope,
            actor,
            serde_json::to_value(&payload).unwrap(),
            payload.not_before,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn ordinary_enrollment_never_accepts_realm_control_or_borrowed_account_identity() {
        let state = AppState::new(crate::config::AppConfig::test_default(), None);
        for (as_account, reason) in [
            (false, "device authorization requires an account actor"),
            (
                true,
                "root_anchored authorization is outside a closed identity-anchor unit",
            ),
        ] {
            let event = candidate(as_account);
            assert_eq!(event.actor_id.signing_principal_id().is_some(), as_account);
            let envelope = serde_json::to_value(&event)
                .unwrap()
                .as_object()
                .unwrap()
                .clone();
            let actor_id = event
                .actor_id
                .signing_principal_id()
                .map_or_else(|| event.actor_id.to_string(), ToString::to_string);
            let error = validate_device_authorization_binding(&state, &envelope, &actor_id, &[])
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::CONFLICT);
            assert_eq!(error.code, "failed_precondition");
            assert_eq!(error.message, reason);
        }
    }

    #[test]
    fn ordinary_enrollment_rejects_retired_realm_managed_delegation() {
        let mut payload = arkret_schema_conformance::registration_authorization_example().unwrap();
        payload["authorization_binding_kind"] = serde_json::json!("realm_managed_delegation");
        assert!(serde_json::from_value::<DeviceAuthorizePayload>(payload).is_err());
    }
}

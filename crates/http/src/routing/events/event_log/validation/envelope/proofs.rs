use arkret_event_draft::EventPayloadExt as _;

use super::*;
use crate::routing::events::event_log::submit::InternalEventAdmission;

fn root_anchor_event_public_key(
    signer_controller: &str,
) -> Result<arkret_signatures::PublicKeyMaterial, EventValidationError> {
    let multibase = signer_controller.strip_prefix("did:key:").ok_or_else(|| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "root-anchor update authority must use canonical did:key material",
        )
    })?;
    Ok(arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: multibase.to_owned(),
    })
}

fn did_key_from_ed25519_bytes(bytes: &[u8]) -> Result<arkret_wire::DidKey, EventValidationError> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "verified Event producer key is not Ed25519",
        )
    })?;
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&bytes);
    arkret_wire::DidKey::new(format!("did:key:{multibase}")).map_err(|error| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            format!("verified Event producer key is invalid: {error}"),
        )
    })
}

async fn verify_with_historical_signer_evidence(
    _state: &AppState,
    _event: &arkret_wire::Event,
    _proof: &arkret_wire::ProducerEventProof,
    _envelope_bytes: &[u8],
    _event_actor: &arkret_wire::ActorId,
    _signer: &arkret_wire::ActorId,
) -> Result<arkret_wire::DidKey, EventValidationError> {
    // The former selector used the retired governance dependency store. A
    // current signer key cannot prove which key signed a historical Event.
    // Reopen ordinary admission only after the accepted authority cut can
    // resolve the producer key and its authorization Event/Commit pair.
    Err(event_validation_error(
        StatusCode::CONFLICT,
        "dependency_missing",
        "accepted historical producer signer evidence is unavailable",
    ))
}

pub(crate) async fn validate_event_proofs(
    object: &serde_json::Map<String, Value>,
    state: &AppState,
    session: &SessionRecord,
    actor_id: &str,
    digest_suite: arkret_canonical::DigestSuite,
    // The SDK derives event_digest from the canonical unsigned envelope.
    envelope_bytes: &[u8],
    realm_bootstrap_contexts: &[RealmBootstrapBatchContext],
    internal_admission: Option<&InternalEventAdmission>,
) -> Result<arkret_wire::DidKey, EventValidationError> {
    let event_actor = serde_json::from_value::<arkret_wire::ActorId>(
        object.get("actor_id").cloned().ok_or_else(|| {
            event_validation_error(
                StatusCode::BAD_REQUEST,
                "param_missing",
                "actor_id is required",
            )
        })?,
    )
    .map_err(|error| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            format!("event actor_id is invalid: {error}"),
        )
    })?;
    let proof = object.get("producer_proof").ok_or_else(|| {
        event_validation_error(
            StatusCode::BAD_REQUEST,
            "param_missing",
            "producer_proof is required",
        )
    })?;
    // Durable Events always carry the SDK Event proof shape. Development mode
    // changes deployment trust roots, never the protocol transcript.
    // Device-identity B-model (device-lifecycle.md §5.4): a delegated-execution
    // envelope (`executed_by` present) is signed by the executing authority's
    // key, NOT by a key rooted in `actor_id`. When `executed_by` is set the
    // proof `verification_method` MUST be rooted in `executed_by` and the signature
    // is verified against the authority DID; the signed proof-binding transcript
    // still names `actor_id` (the record subject) per encoding.md §6. Absent
    // `executed_by`, the original actor_id rooting applies. The envelope-level
    // schema already requires `authorization_ref` whenever `executed_by` is
    // present, and the actor/executed_by DID validity + vm-DID==executed_by
    // checks ran earlier in this function.
    let typed_identity_anchor_event = if matches!(
        object.get("kind").and_then(Value::as_str),
        Some(kind)
            if kind == arkret_wire::EventKind::DeviceReanchor.as_str()
                || kind == arkret_wire::EventKind::DeviceAuthorize.as_str()
    ) {
        Some(
            serde_json::from_value::<arkret_wire::Event>(Value::Object(object.clone())).map_err(
                |error| {
                    event_validation_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "schema_violation",
                        format!("device authorization must be a typed SDK Event: {error}"),
                    )
                },
            )?,
        )
    } else {
        None
    };
    let typed_candidate = if typed_identity_anchor_event
        .as_ref()
        .is_some_and(|event| event.kind == arkret_wire::EventKind::DeviceAuthorize)
    {
        let event = typed_identity_anchor_event
            .as_ref()
            .expect("candidate branch requires a typed identity-anchor Event");
        let payload = event
            .typed_payload::<arkret_wire::event_spec::DeviceAuthorize>()
            .map_err(|error| {
                event_validation_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "schema_violation",
                    format!("invalid typed ak.device.authorize payload: {error}"),
                )
            })?;
        matches!(
            payload.authorization_binding_kind,
            arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::RegistrationAnchor
                | arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::PcrRecovery
        )
        .then_some(payload)
    } else {
        None
    };
    let root_anchored_candidate = realm_bootstrap_contexts.iter().find_map(|context| {
        let candidate = context.identity_anchor_candidate_device.as_ref()?;
        if context.actor_id != event_actor.to_string() {
            return None;
        }
        let event = typed_identity_anchor_event.as_ref()?;
        let matches_anchor = event.kind == arkret_wire::EventKind::DeviceReanchor
            && context.identity_anchor_event_id.as_deref() == Some(event.event_id.as_str())
            && candidate.authorization_binding_kind
                == arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind::PcrRecovery;
        let matches_authorize = typed_candidate.as_ref().is_some_and(|payload| {
            candidate.device_id == payload.device_id
                && candidate.device_public_key_did == payload.device_public_key_did
                && candidate.hpke_key == payload.hpke_key
                && candidate.algorithms == payload.algorithms
                && candidate.authorization_binding_kind == payload.authorization_binding_kind
        });
        (matches_anchor || matches_authorize).then(|| {
            (
                candidate.clone(),
                context.identity_anchor_resolution.clone(),
            )
        })
    });
    let signer = object
        .get("executed_by")
        .map(|value| serde_json::from_value::<arkret_wire::ActorId>(value.clone()))
        .transpose()
        .map_err(|_| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                "executed_by must be a full ActorId",
            )
        })?
        .unwrap_or_else(|| event_actor.clone());
    let ordinary_proof_root = signer
        .signing_principal_id()
        .ok_or_else(|| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                "keyless Ghost cannot sign an Event",
            )
        })?
        .to_string();
    let root_anchor_method = resolve_event_root_anchor_method(state, object, actor_id).await?;
    let proof_object = proof.as_object().ok_or_else(|| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "event producer_proof must be a JSON object",
        )
    })?;
    let typed_proof: arkret_wire::ProducerEventProof = serde_json::from_value(proof.clone())
        .map_err(|error| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("invalid Event producer proof: {error}"),
            )
        })?;
    typed_proof.ed25519_signature().map_err(|error| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            format!("invalid Event signature: {error}"),
        )
    })?;
    validate_event_audience_fields(proof_object, state, session)?;
    let verification_method_url = &typed_proof.verification_method;
    let method_root = verification_method_url
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .expect("DidUrl always carries a fragment");
    if let Some((candidate, staged_resolution)) = root_anchored_candidate.as_ref() {
        let resolution = if let Some(resolution) = staged_resolution.clone() {
            resolution
        } else {
            let resolution = state
                .projections()
                .snapshot()
                .principal_resolution_for_realm(
                    typed_identity_anchor_event
                        .as_ref()
                        .expect("candidate payload came from a typed Event")
                        .require_realm_id()
                        .map_err(|_| {
                            event_validation_error(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "schema_violation",
                                "device Event requires a PCR scope",
                            )
                        })?
                        .as_str(),
                )
                .cloned()
                .ok_or_else(|| {
                    event_validation_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        "candidate device Event proof requires the accepted PCR resolution",
                    )
                })?;
            let projection = serde_json::from_value::<
                arkret_models_identity::PrincipalResolutionProjection,
            >(resolution)
            .map_err(|error| {
                event_validation_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "schema_violation",
                    format!("stored PCR resolution is not the public SDK type: {error}"),
                )
            })?;
            arkret_models_identity::ResolutionCommitment {
                did: projection.did,
                method_history_head: projection.method_history_head,
                version_id: projection.version_id,
            }
        };
        if !arkret_wire::project_did_to_core_id(&resolution.did)
            .is_ok_and(|principal| principal.as_str() == actor_id)
        {
            return Err(event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "candidate device proof resolution does not project to actor_id",
            ));
        }
        let expected_method = format!("{}#{}", resolution.did, candidate.device_id);
        if verification_method_url.as_str() != expected_method {
            return Err(event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "candidate device Event proof must use initial_resolution.did#device_id",
            ));
        }
    }
    let signer_controller = if root_anchored_candidate.is_some() {
        // key-management.md §5.0.1: the founding/recovery device proof is
        // rooted in the verified resolution DID, not the stable core ID.
        // The exact DID + device fragment was checked above and the
        // candidate overlay below supplies its typed public key. Do not
        // run this proof through the ordinary actor CoreId rooting gate.
        method_root.to_owned()
    } else if let Some(expected_root_method) = root_anchor_method.as_deref() {
        if verification_method_url.as_str() != expected_root_method {
            return Err(event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "root-anchored Event proof must use the active update authority from the referenced DID entry",
            ));
        }
        method_root.to_owned()
    } else {
        let method_root = arkret_wire::Did::new(method_root.to_owned())
            .and_then(|did| arkret_wire::project_did_to_core_id(&did));
        let ordinary_proof_root_id = arkret_wire::DidCoreId::new(ordinary_proof_root.clone());
        if method_root.as_ref().ok() != ordinary_proof_root_id.as_ref().ok()
            || method_root.is_err()
            || ordinary_proof_root_id.is_err()
        {
            return Err(event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "proof verification method must be rooted in the proof signer (executed_by when present, else actor_id)",
            ));
        }
        ordinary_proof_root.clone()
    };
    let typed_event = serde_json::from_value::<arkret_wire::Event>(Value::Object(object.clone()))
        .map_err(|error| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            format!("producer Event is invalid: {error}"),
        )
    })?;
    let staged_applet_key = internal_admission.and_then(|admission| {
        admission.applet_formal_producer_signing_key(
            session,
            object,
            verification_method_url.as_str(),
        )
    });
    if root_anchored_candidate.is_none()
        && root_anchor_method.is_none()
        && staged_applet_key.is_none()
    {
        return verify_with_historical_signer_evidence(
            state,
            &typed_event,
            &typed_proof,
            envelope_bytes,
            &event_actor,
            &signer,
        )
        .await;
    }
    // Genesis and re-anchor authorize their candidate key in the same
    // atomic unit in which it first signs. The durable device
    // directory therefore cannot resolve it yet. Use a unit-local
    // overlay only after the anchor/payload/possession precheck has
    // succeeded; never reinterpret the did:key as the proof method.
    if let Some((candidate, _)) = root_anchored_candidate.as_ref() {
        let multibase = candidate
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| {
                event_validation_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "schema_violation",
                    "candidate device key must use did:key multibase encoding",
                )
            })?;
        let material = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        };
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            &typed_proof,
            envelope_bytes,
            &event_actor,
            &material,
            digest_suite,
        )
        .map_err(|error| {
            tracing::debug!(%error, "candidate device Event proof verification failed");
            event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "candidate device Event proof verification failed",
            )
        })?;
        return did_key_from_ed25519_bytes(&material.ed25519_bytes().map_err(|error| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("candidate device Event key is invalid: {error}"),
            )
        })?);
    }
    // account-lifecycle.md §2.1.2: PCR genesis is admitted before a
    // principal grant or device-directory projection exists. Its
    // create Event is authorized by the frozen DID entry's current
    // active update key, which `resolve_event_root_anchor_method`
    // selected and matched against this proof above. Verify that
    // did:key material directly with the strict SDK Event-proof
    // verifier; the ordinary principal-authorized path below requires
    // already-accepted PCR-scoped device evidence and therefore cannot
    // authorize this pre-grant root proof.
    if root_anchor_method.is_some() {
        let material = root_anchor_event_public_key(&signer_controller)?;
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            &typed_proof,
            envelope_bytes,
            &event_actor,
            &material,
            digest_suite,
        )
        .map_err(|error| {
            tracing::debug!(%error, "root-anchor Event proof verification failed");
            event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "root-anchor Event proof verification failed",
            )
        })?;
        return did_key_from_ed25519_bytes(&material.ed25519_bytes().map_err(|error| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("root-anchor Event key is invalid: {error}"),
            )
        })?);
    }
    if let Some(signing_key) = staged_applet_key {
        let material = root_anchor_event_public_key(signing_key.as_str())?;
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            &typed_proof,
            envelope_bytes,
            &event_actor,
            &material,
            digest_suite,
        )
        .map_err(|error| {
            tracing::debug!(%error, "staged Applet formal Event proof verification failed");
            event_validation_error(
                StatusCode::UNAUTHORIZED,
                "signature_invalid",
                "staged Applet formal Event proof is invalid",
            )
        })?;
        return Ok(signing_key.clone());
    }
    Err(event_validation_error(
        StatusCode::UNAUTHORIZED,
        "signature_invalid",
        "Event has no verified producer key",
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn state() -> AppState {
        AppState::new(
            crate::config::AppConfig {
                object_storage: crate::config::ObjectStorageConfig::local(
                    std::env::temp_dir().join("coland-event-proof-root-test"),
                ),
                did_resolver_allow_methods: vec!["key".to_owned()],
                ..crate::config::AppConfig::test_default()
            },
            None,
        )
    }

    fn session(actor: &str, state: &AppState) -> SessionRecord {
        let created_at = arkret_canonical::Timestamp::now();
        SessionRecord {
            account_pk: None,
            token_hash: "event-proof-root-test".to_owned(),
            actor: actor.to_owned(),
            endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
                device_id: "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
            },
            audience: state.service_id().clone(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: created_at + jiff::SignedDuration::from_mins(1),
            created_at,
            revoked_at: None,
        }
    }

    /// These fixtures never reach the signature check, so the envelope bytes
    /// only have to be non-empty.
    const ENVELOPE_BYTES: &[u8] = br#"{"kind":"ak.test.event"}"#;

    fn event_with_verification_method(actor: &str, verification_method: &str) -> Value {
        json!({
            "actor_id": arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new(actor).unwrap(), crate::test_event::station_id(),
            )),
            "producer_proof": {
                "verification_method": verification_method,
                "created_at": "2026-07-21T08:00:00.000Z",
                "signature": arkret_canonical::base64url_encode([0_u8; 64])
            }
        })
    }

    #[test]
    fn root_anchor_event_uses_the_frozen_did_key_material() {
        let key = "z6MkfixtureAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let material = root_anchor_event_public_key(&format!("did:key:{key}"))
            .expect("a frozen did:key update authority is valid root material");
        assert!(matches!(
            material,
            arkret_signatures::PublicKeyMaterial::Ed25519Multibase { value } if value == key
        ));
        assert!(root_anchor_event_public_key("did:webvh:fixture.example").is_err());
    }

    /// `did-usage-and-verification.md` §2.2 — a proof `verification_method` is a
    /// DID URL. The bare actor DID names no key at all, so it must be refused
    /// before any signature check; a look-alike root must be refused too.
    #[tokio::test]
    async fn rejects_a_bare_actor_did_as_proof_verification_method() {
        let state = state();
        let signer = "did:webvh:z6mkfixture:alice.example";
        let actor = crate::test_actor_id_str(signer).to_string();
        let session = session(&actor, &state);

        for (verification_method, expected_status) in [
            // DID without a fragment — the exact form the old `!=` disjunct let through
            (signer.to_owned(), StatusCode::UNPROCESSABLE_ENTITY),
            // trailing marker but still no fragment
            (format!("{signer}#"), StatusCode::UNPROCESSABLE_ENTITY),
            // a different webvh SCID, so it projects to a different core identity
            (
                "did:webvh:z6mkevil:alice.example#key-1".to_owned(),
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut event = event_with_verification_method(&actor, &verification_method);
            event["executed_by"] = event["actor_id"].clone();
            let error = validate_event_proofs(
                event.as_object().unwrap(),
                &state,
                &session,
                &actor,
                arkret_canonical::DigestSuite::Sha256,
                ENVELOPE_BYTES,
                &[],
                None,
            )
            .await
            .expect_err("proof verification method must be a DID URL rooted in the signer");
            assert_eq!(
                error.status, expected_status,
                "{verification_method}: {}",
                error.message
            );
        }
    }

    /// This deliberately incomplete fixture must reach full Event decoding
    /// only with a rooted DID URL and an unambiguous raw signature.
    #[tokio::test]
    async fn rooted_event_proof_rejects_legacy_fields_before_event_decode() {
        let state = state();
        let signer = "did:webvh:z6mkfixture:alice.example";
        let actor = crate::test_actor_id_str(signer).to_string();
        let session = session(&actor, &state);
        let mut event = event_with_verification_method(&actor, &format!("{signer}#key-1"));
        event["executed_by"] = event["actor_id"].clone();

        for (field, value) in [
            ("kind", json!("detached_jws")),
            (
                "event_digest",
                json!(arkret_canonical::sha256_digest(ENVELOPE_BYTES)),
            ),
            ("jws", json!("eyJhbGciOiJFZDI1NTE5In0..signature")),
            ("signature", json!("invalid")),
            ("", Value::Null),
        ] {
            let mut candidate = event.clone();
            if !field.is_empty() {
                candidate["producer_proof"][field] = value;
            }
            let error = validate_event_proofs(
                candidate.as_object().unwrap(),
                &state,
                &session,
                &actor,
                arkret_canonical::DigestSuite::Sha256,
                ENVELOPE_BYTES,
                &[],
                None,
            )
            .await
            .expect_err("incomplete Event cannot be admitted");
            assert_eq!(error.code, "schema_violation", "{field}: {}", error.message);
            assert_eq!(
                error.message.starts_with("producer Event is invalid:"),
                field.is_empty(),
                "{field}: {}",
                error.message,
            );
        }
    }
}

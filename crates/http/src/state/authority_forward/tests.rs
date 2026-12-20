use arkret_models_kernel::authority_commit::MlsGroupStateMaterial;
use arkret_wire::{AuthorityCommitStatus, AuthorityRejectionStatus, RealmId, ScopeRef};

use super::*;
use crate::routing::federation::outbox::PeerSubmitResponse;

pub(super) fn forwarded_request(seed: u8) -> PeerAuthoritySubmitRequestBody {
    use arkret_models_crypto::{
        AccountDeviceEventAuthorization, DeviceAuthorizationWindow, DeviceStatus,
        ForwardDeviceProjectionAttestationCore,
    };
    use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
    use arkret_signatures::webvh::{
        ServiceRegistrationInceptionInput, prepare_service_registration_inception,
    };
    use arkret_wire::{DeviceId, Did, DidKey, DidUrl, EventId, ServiceKind};

    let at = "2026-09-25T09:59:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let registration = ServiceRegistrationKey::new(
        ServiceKind::Station,
        CanonicalServiceUrl::new("https://relay-forwarder.example/").unwrap(),
    )
    .unwrap();
    let prepared = prepare_service_registration_inception(
        &mut rand::rng(),
        &ServiceRegistrationInceptionInput {
            provider_endpoint: &"https://identity.example/".parse().unwrap(),
            registration_key: &registration,
            also_known_as: &[],
            version_created_at: at - jiff::SignedDuration::from_hours((1) * 24),
            did_key_fragment: None,
        },
    )
    .unwrap();
    let origin_did = Did::new(prepared.did.clone()).unwrap();
    let origin = arkret_wire::project_did_to_core_id(&origin_did).unwrap();
    let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
        origin.clone(),
        "station".into(),
        serde_json::from_value(prepared.log_entry["state"].clone()).unwrap(),
        vec![prepared.log_entry.clone()],
        vec![],
        at,
    )
    .unwrap();
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [seed; 32],
    ));
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000085").unwrap();
    let holder = coland_test_support::device_authorization_history::DeviceHistoryFixture::new_with(
        origin_did,
        coland_test_support::device_authorization_history::DeviceHistoryFixtureOptions {
            founding_device_id: device.clone(),
            founding_device_signing_seed: [0x71; 32],
            created_at: at - jiff::SignedDuration::from_hours((1) * 24),
            founding_not_before: at - jiff::SignedDuration::from_hours((1) * 24),
            ..Default::default()
        },
    );
    let endpoint = holder.founding_endpoint();
    let event = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::RealmProfile.as_str(),
        ScopeRef::Realm { realm_id },
        holder.account.principal_id.clone(),
        origin,
        serde_json::json!({"name": format!("relay {seed}")}),
        at,
    )
    .unwrap();
    let event = coland_test_support::signed_event::sign_fixture_event(
        event,
        holder.did.as_str(),
        device.as_str(),
        [0x71; 32],
    );
    let producer = event.account_device_producer().unwrap().unwrap();
    let draft = PeerAuthorityForwardEventRequestBody {
        endpoint_auth_bundles: vec![endpoint.clone()],
        branch: arkret_models_kernel::authority_commit::AuthorityForwardBranch::AuthorityForward,
        event_submission: EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: None,
        content_backup_sources: None,
        producer_device_evidence: None,
        service_resolutions: vec![resolution.clone()],
        producer_agent_evidence: None,
        successor_device_evidence: None,
    };
    let body_digest =
        arkret_models_kernel::authority_commit::authority_forward_body_digest(&draft).unwrap();
    let source = &holder.commits[1];
    let source_event = &source.event_ref;
    let source_commit = source.commit_id.clone();
    let payload: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&holder.events[1].payload).unwrap()).unwrap();
    let device_public = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32])
        .verifying_key()
        .to_bytes();
    let core = ForwardDeviceProjectionAttestationCore {
        endpoint_auth_bundle_id: Some(endpoint.endpoint_auth_bundle_id.clone()),
        account_id: producer.account_id.clone(),
        device_id: device,
        device_signing_key_did: DidKey::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(&device_public)
        ))
        .unwrap(),
        hpke_key: payload.hpke_key,
        device_authorize_event_id: source_event.clone(),
        authorized_device_generation: 1,
        device_status: DeviceStatus::Active,
        authorization_window: DeviceAuthorizationWindow {
            not_before: at - jiff::SignedDuration::from_hours((1) * 24),
            expires_at: None,
        },
        attested_at: at,
        expires_at: at + jiff::SignedDuration::from_mins(5),
        event_authorization: AccountDeviceEventAuthorization {
            event_id: event.event_id.clone(),
            verification_method: event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            destination_service_id: DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
            forward_body_digest: body_digest,
            authorization_ref: arkret_wire::CommittedEventRef {
                event_id: source_event.clone(),
                commit_id: source_commit.clone(),
                stream_ref: source.stream_ref.clone(),
                stream_position: source.stream_position,
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: source_commit,
                stream_position: source.stream_position,
            },
            governance_generation: 0,
            accepted_at: source.committed_at,
        },
    };
    let evidence = arkret_models_identity::ForwardAccountDeviceSignerEvidence {
        device_projection_attestation:
            arkret_signatures::device_projection::sign_forward_device_projection_attestation(
                core,
                DidUrl::new(prepared.did_key_id.clone()).unwrap(),
                &ed25519_dalek::SigningKey::from_bytes(&prepared.did_key_seed),
            )
            .unwrap(),
        service_resolution_index: 0,
    };
    evidence
        .validate_binding(
            &producer.account_id,
            &producer.device_id,
            std::slice::from_ref(&resolution),
        )
        .unwrap();
    let request = PeerAuthorityForwardEventRequestBody {
        producer_device_evidence: Some(evidence),
        ..draft
    };
    request.validate().unwrap();
    PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request)
}

fn commit_event(request: &PeerAuthoritySubmitRequestBody) -> Event {
    let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) = request else {
        unreachable!("fixture forwards one ordinary Event")
    };
    request.event_submission.event.clone()
}

fn commit_for(request: &PeerAuthoritySubmitRequestBody) -> arkret_wire::StreamCommit {
    let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) = request else {
        unreachable!("fixture forwards one ordinary Event")
    };
    let event = &request.event_submission.event;
    let at = event.created_at;
    arkret_wire::StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: arkret_wire::StreamCommitId::from_digest([0x33; 32]),

        stream_ref: event.stream_ref().unwrap(),
        stream_position: 4,
        previous_commit_ref: Some(arkret_wire::StreamCommitId::from_digest([0x32; 32])),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            event.require_realm_id().expect("Realm fixture").event_id(),
        ),
        committed_at: at,
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new(
                "did:web:governance.example#station-signing",
            )
            .unwrap(),
            created_at: at,
            signature: arkret_wire::Base64UrlString::new("c2lnbmF0dXJl".to_owned()).unwrap(),
        },
    }
}

fn answer(status: u16, body: serde_json::Value) -> PeerSubmitResponse {
    PeerSubmitResponse {
        status,
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn forward_outcome(outcome: AuthoritySubmitResponseBody) -> serde_json::Value {
    serde_json::to_value(PeerAuthoritySubmitResponseBody::AuthorityForward(
        arkret_models_kernel::authority_commit::PeerAuthorityForwardResponseBody {
            branch:
                arkret_models_kernel::authority_commit::AuthorityForwardBranch::AuthorityForward,
            response_body:
                arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::Ordinary(
                    outcome,
                ),
        },
    ))
    .unwrap()
}

/// The governance Station's refusal as it is rendered on the wire.
fn problem(code: &str, reason: Option<&str>) -> serde_json::Value {
    let mut problem = arkret_wire::Problem::from_code(code, "refused by governance");
    if let Some(reason) = reason {
        problem = problem.with_extension("reason_code", serde_json::json!(reason));
    }
    serde_json::to_value(problem).unwrap()
}

#[test]
fn relayed_governance_refusals_keep_their_registered_codes() {
    let request = forwarded_request(0x41);
    for code in [
        "device_revoked",
        "device_revocation_pending",
        "device_generation_fenced",
        "device_unauthorized",
        "signature_invalid",
        "failed_precondition",
        "epoch_mismatch",
    ] {
        let error =
            relay_governance_response(&request, answer(409, problem(code, None))).unwrap_err();
        assert_eq!(
            error.conflict_code().map(ConflictCode::as_str),
            Some(code),
            "{error:?}"
        );
    }
    // A registered reason travels with its code, so a relayed pending
    // key-access Commit is still distinguishable from a plain precondition.
    assert_eq!(
        relay_governance_response(
            &request,
            answer(
                409,
                problem("failed_precondition", Some("epoch_update_required"))
            )
        )
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::EpochUpdateRequired)
    );
    assert!(matches!(
        relay_governance_response(&request, answer(422, problem("schema_violation", None))),
        Err(ServiceError::SchemaViolation(_))
    ));
    assert!(matches!(
        relay_governance_response(&request, answer(404, problem("not_found", None))),
        Err(ServiceError::NotFound(detail)) if detail == "refused by governance"
    ));
    for (status, body) in [
        (500, problem("internal_error", None)),
        (409, serde_json::json!({"code": "device_revoked"})),
    ] {
        assert_eq!(
            relay_governance_response(&request, answer(status, body))
                .unwrap_err()
                .conflict_code(),
            Some(ConflictCode::TemporarilyUnavailable)
        );
    }
}

#[test]
fn relayed_outcome_must_cover_the_forwarded_event() {
    let request = forwarded_request(0x42);
    let commit = commit_for(&request);
    let accepted = AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: commit.clone(),
    };
    assert_eq!(
        relay_governance_response(&request, answer(200, forward_outcome(accepted.clone())))
            .unwrap(),
        accepted
    );
    let rejected = AuthoritySubmitResponseBody::Rejected {
        status: AuthorityRejectionStatus::Rejected,
        reason_code: "capability_denied".to_owned(),
    };
    assert_eq!(
        relay_governance_response(&request, answer(200, forward_outcome(rejected.clone())))
            .unwrap(),
        rejected
    );
    let other = commit_for(&forwarded_request(0x43));
    let foreign = AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: other,
    };
    assert_eq!(
        relay_governance_response(&request, answer(200, forward_outcome(foreign)))
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::TemporarilyUnavailable),
        "a Commit for another Event is never relayed as this forward's outcome"
    );
}

fn blob_ref(bytes: &[u8]) -> String {
    format!("ak:blob:{}", arkret_canonical::sha256_digest(bytes))
}

#[test]
fn forwarded_mls_publication_matches_signed_genesis_and_commit_references() {
    let realm_id = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x5a; 32],
    ));
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let creator = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:genesis-creator.example").unwrap(),
        DidCoreId::new("ak:did_core:web:genesis-forwarder.example").unwrap(),
    ));
    let device =
        arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000085").unwrap();
    let binding =
        arkret_models_crypto::MlsGovernanceBindingPayload::realm(realm_id, None, 0, 0, 0).unwrap();
    let mut group =
        arkret_mls::ArkretMlsIdentity::new_test_human_device(creator.clone(), device.clone())
            .unwrap()
            .create_group_with_governance_binding(&scope, &binding)
            .unwrap();
    let (group_info, tree) = group.public_group_state_bytes().unwrap();
    let leaves =
        arkret_mls::validate_public_group_state(&group_info, &tree, group.group_id().as_str(), 0)
            .unwrap();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].actor_id, creator);
    let at = arkret_canonical::Timestamp::now();
    let payload = arkret_models_kernel::events_payloads::mls::MlsGenesisPayload {
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        group_info_ref: arkret_wire::BlobRef::new(blob_ref(&group_info)).unwrap(),
        ratchet_tree_ref: arkret_wire::BlobRef::new(blob_ref(&tree)).unwrap(),
        creator_leaf_authority:
            arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: leaves[0].signature_key.clone(),
                endpoint: arkret_wire::EndpointId::Device { device_id: device },
                // This transport test does not install or admit PCR authority.
                authorization_event_ref: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x5c; 32],
                ),
            },
        governance_binding: binding,
    };
    payload.validate().unwrap();
    let genesis = arkret_wire::test_support::raw_event_for_actor_at(
        arkret_wire::EventKind::MlsGenesis.as_str(),
        scope.clone(),
        creator.clone(),
        serde_json::to_value(payload).unwrap(),
        at,
    )
    .unwrap();
    let material = MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let mut ordinary = genesis.clone();
    ordinary.kind = arkret_wire::EventKind::RealmProfile;
    assert!(verify_mls_public_material(&ordinary, &material).is_err());
    assert!(
        verify_mls_public_material(
            &genesis,
            &MlsGroupStateMaterial::from_bytes(&group_info, b"wrong tree")
        )
        .is_err()
    );
    verify_mls_public_material(&genesis, &material).unwrap();

    let next_binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        genesis.require_realm_id().unwrap().clone(),
        Some(genesis.event_id.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let update = group
        .self_update_commit_with_governance_binding(&next_binding)
        .unwrap();
    let (next_info, next_tree) = group
        .pending_public_group_state_bytes(&update, &next_binding)
        .unwrap();
    let payload = arkret_models_crypto::MlsCommitPayload::new(
        genesis.event_id.clone(),
        0,
        &update,
        next_binding,
        arkret_wire::BlobRef::new(blob_ref(&next_info)).unwrap(),
        arkret_wire::BlobRef::new(blob_ref(&next_tree)).unwrap(),
    )
    .unwrap();
    let update_event = arkret_wire::test_support::raw_event_for_actor_at(
        arkret_wire::EventKind::MlsCommit.as_str(),
        scope,
        creator,
        serde_json::to_value(payload).unwrap(),
        at,
    )
    .unwrap();
    assert!(verify_mls_public_material(&update_event, &material).is_err());
    verify_mls_public_material(
        &update_event,
        &MlsGroupStateMaterial::from_bytes(&next_info, &next_tree),
    )
    .unwrap();
}

/// Exercise the actual Origin internal HTTP client. HTTP acceptance is never
/// an Agent evidence proof; refusal/malformed closed material cannot proceed.
#[tokio::test]
async fn agent_origin_registered_gate_http_refusal_and_malformed_success_never_mint_evidence() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for status in [503, 200] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = crate::config::AppConfig {
            seed_demo_data: false,
            development_mode: true,
            account_authority_url: Some(format!("http://{address}")),
            ..crate::config::AppConfig::test_default()
        };
        config.register_test_internal_authority_channel("public-fixture-edge-secret");
        let state = AppState::new(config, None);
        let principal = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
        let request = arkret_wire::RequestId::new_v7_at(1791165600000);
        let expected =
            arkret_models_identity::agent_signer_evidence::ControllerAccountGateIssuanceInput {
                request_id: request.clone(),
                principal_id: principal.clone(),
                agent_authority_id: state.service_core_id(),
            };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut buffer).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
                assert!(bytes.len() < 16384);
                if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
            assert!(
                headers.starts_with("POST /_coauth/internal/controller-gate-attestations HTTP/1.1")
            );
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("authorization: bearer public-fixture-edge-secret")
            );
            let length = headers
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            assert!(length < 8192);
            while bytes.len() < header_end + length {
                let n = stream.read(&mut buffer).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
            }
            let actual:arkret_models_identity::agent_signer_evidence::ControllerAccountGateIssuanceInput=serde_json::from_slice(&bytes[header_end..header_end+length]).unwrap();
            assert_eq!(actual, expected);
            let body = b"{}";
            let head = format!(
                "HTTP/1.1 {status} fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        });
        assert!(
            super::request_origin_controller_gate(&state, &principal, request)
                .await
                .is_err()
        );
        server.await.unwrap();
    }
}

#[test]
fn forwarded_target_original_gate_rejects_body_substitution_before_install() {
    let request = forwarded_request(0x73);
    let event = commit_event(&request);
    let commit = commit_for(&request);
    let full = arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
        event: event.clone(),
        commit: commit.clone(),
    });
    assert!(
        super::super::replica_anchor::validate_forward_scan_target(&full, &event, Some(&commit))
            .unwrap()
    );
    let mut changed = event.clone();
    changed.payload.insert(
        "name".into(),
        serde_json::json!("different coordinate-gate fixture"),
    );
    assert!(
        super::super::replica_anchor::validate_forward_scan_target(&full, &changed, Some(&commit))
            .is_err()
    );
}

#[test]
fn forwarded_target_original_gate_rejects_same_position_fork_before_install() {
    let request = forwarded_request(0x74);
    let event = commit_event(&request);
    let commit = commit_for(&request);
    let mut fork = commit.clone();
    fork.commit_id = arkret_wire::StreamCommitId::from_digest([0x76; 32]);
    fork.event_ref =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x77; 32]);
    let full = arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
        event: event.clone(),
        commit: fork,
    });
    assert!(
        super::super::replica_anchor::validate_forward_scan_target(&full, &event, Some(&commit))
            .is_err()
    );
}

#[test]
fn forwarded_target_original_gate_never_upgrades_withheld_target() {
    let request = forwarded_request(0x78);
    let event = commit_event(&request);
    let commit = commit_for(&request);
    let withheld =
        arkret_wire::CommittedEventView::Withheld(arkret_wire::CommittedEventWithheldView {
            commit: commit.clone(),
            event_disclosure: arkret_wire::EventDisclosure {
                status: arkret_wire::EventDisclosureStatus::Withheld,
            },
        });
    assert!(
        super::super::replica_anchor::validate_forward_scan_target(
            &withheld,
            &event,
            Some(&commit)
        )
        .is_err()
    );
}

#[test]
fn original_result_retry_requires_both_http_404_and_typed_not_found() {
    let problem = arkret_wire::Problem::new("not_found", 404, "missing complete original");
    let body = serde_json::to_vec(&problem).unwrap();
    for status in [200, 400, 401, 403, 404, 409, 429, 500, 503] {
        let error = relayed_refusal(status, &body);
        assert_eq!(is_original_result_miss(status, &error), status == 404);
    }
    for error in [
        ServiceError::Database("unavailable".into()),
        ServiceError::SchemaViolation("invalid".into()),
        ServiceError::Conflict("duplicate_conflict: changed complete unit".into()),
    ] {
        assert!(!is_original_result_miss(404, &error));
    }
}

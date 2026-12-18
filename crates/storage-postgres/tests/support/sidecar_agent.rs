//! Accepted Agent fixture material shared by the Sidecar authority matrix.
use arkret_wire::{AccountId, ActorId, DidCoreId, DidUrl, EventKind, RealmId};

use super::device_authorization_history;

/// Publish the controller's actual native recipient policy before provisioning.
pub(super) async fn history_custody(
    pool: &coland_storage_postgres::PgPool,
    principal: &super::pcr_genesis::PcrGenesisFixture,
) -> (
    arkret_wire::StreamCommit,
    coland_test_support::agent_origin::AgentHistoryCustody,
) {
    use coland_storage::{AuthorityCommitStore, RecoveryPolicyStore};
    use ed25519_dalek::Signer as _;
    let account = &principal.history.account;
    let realm = &principal.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let commits = coland_storage_postgres::PgAuthorityCommitStore { pool: pool.clone() };
    let policies = coland_storage_postgres::PgRecoveryPolicyStore { pool: pool.clone() };
    let mut head = commits
        .held_stream_head_commit(&arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await
        .unwrap()
        .unwrap();
    let policy = if let Some(accepted) = policies.get_active_for_account(account).await.unwrap() {
        serde_json::from_value::<arkret_models_crypto::RecoveryPolicy>(accepted.raw_payload)
            .unwrap()
    } else {
        let at = arkret_canonical::normalize_timestamp_canonical(
            head.committed_at + jiff::SignedDuration::from_secs(1),
        );
        let timestamp = arkret_canonical::format_timestamp_canonical(at);
        let expires = arkret_canonical::format_timestamp_canonical(
            at + jiff::SignedDuration::from_hours((3650) * 24),
        );
        let material =
            arkret_crypto::identity_root::derive_identity_recovery_key_material(&[149; 32], 0)
                .unwrap();
        let did = &principal.history.did;
        let method = &principal.history.device_verification_method;
        let seed = principal.history.founding_device_signing_seed;
        let mut policy: arkret_models_crypto::RecoveryPolicy = serde_json::from_value(serde_json::json!({
            "schema":"ak.schema.recovery_policy.v1",
            "policy_id":format!("ak:policy:{}",uuid::Uuid::now_v7()),
            "account_id":account,"policy_revision":1,"supersedes_id":null,
            "trust_domain":"ak:trust_domain:station.example","issued_at":timestamp,
            "signature_proof":{"verification_method":method,"signature_algorithm":"Ed25519","signature":"AA"},
            "methods":[{"kind":"recovery_unlock","keys":[{
                "verification_method":format!("{did}#recovery-proof-0"),
                "public_key_multibase":material.recovery_proof_public_key_multikey,
                "signature_algorithm":"Ed25519","not_before":timestamp,"expires_at":expires,
                "backup_hpke":{"key_agreement_ref":format!("{did}#backup-hpke-0"),
                    "key_agreement_algorithm":"X25519","public_key_multibase":material.backup_hpke_public_key_multikey,
                    "hpke_suites":["ak.hpke_x25519_aead_chacha20poly1305.v1"],"use":"backup_hpke",
                    "not_before":timestamp,"expires_at":expires}
            }]}]
        })).unwrap();
        policy.signature_proof.signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .sign(
                        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)
                            .unwrap(),
                    )
                    .to_bytes(),
            ))
            .unwrap();
        let event = device_authorization_history::sign_event(
            arkret_wire::test_support::raw_event_at(
                "ak.policy.set",
                arkret_wire::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                account.principal_id.clone(),
                account.station_id.clone(),
                serde_json::json!({"policy_id":policy.policy_id,"value":policy}),
                at,
            )
            .unwrap(),
            method.clone(),
            seed,
        );
        let commit = station_successor(&head, &event, &principal.history.station_did, 1);
        policies
            .commit_publication(coland_storage::RecoveryPolicyPublicationWrite {
                approval: None,
                commit: coland_storage::AuthorityCommitTransaction {
                    expected_authority: principal.unit.transactions[1].expected_authority.clone(),
                    event,
                    commit: commit.clone(),
                    producer_signer_fact: None,
                    content_backup_source: None,
                    mls_state: None,
                    welcomes: vec![],
                    recipient_queue_capacity: 0,
                },
                queued_at: commit.committed_at,
            })
            .await
            .unwrap();
        head = commit;
        policy
    };
    let recipient = policy
        .methods
        .iter()
        .find_map(|method| match method {
            arkret_models_crypto::RecoveryMethod::RecoveryUnlock { keys } => keys.first(),
            _ => None,
        })
        .unwrap();
    let custody = coland_test_support::agent_origin::AgentHistoryCustody {
        custodian_actor_id: ActorId::account(account.clone()),
        recovery_policy_ref: arkret_models_crypto::RecoveryPolicyRef {
            policy_id: policy.policy_id,
            policy_revision: policy.policy_revision,
        },
        recipient_key_ref: recipient.backup_hpke.key_agreement_ref.clone(),
    };
    (head, custody)
}

pub(super) fn station_successor(
    previous: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    offset_seconds: i64,
) -> arkret_wire::StreamCommit {
    let mut commit = previous.clone();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        format!("{}:{}:successor", event.event_id, previous.commit_id).as_bytes(),
    ));
    commit.stream_position = previous.stream_position + 1;
    commit.previous_commit_ref = Some(previous.commit_id.clone());
    commit.event_ref = event.event_id.clone();
    commit.committed_at = previous.committed_at + jiff::SignedDuration::from_secs(offset_seconds);
    commit.producer_signer_fact_digest = None;
    let identity =
        arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        DidUrl::new(format!("{station_did}#authority")).unwrap(),
        commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit
}

pub(super) fn station_genesis_commit(
    template: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    committed_at: arkret_canonical::Timestamp,
) -> arkret_wire::StreamCommit {
    let realm_id = RealmId::from_event_id(&event.event_id);
    let mut commit = template.clone();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        format!("{}:genesis", event.event_id).as_bytes(),
    ));
    commit.stream_ref = arkret_wire::StreamRef::Realm { realm_id };
    commit.stream_position = 0;
    commit.previous_commit_ref = None;
    commit.event_ref = event.event_id.clone();
    commit.governance_generation = 0;
    commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
    commit.committed_at = committed_at;
    commit.producer_signer_fact_digest = None;
    let identity =
        arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        DidUrl::new(format!("{station_did}#authority")).unwrap(),
        commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit
}

#[allow(clippy::too_many_arguments)]
pub(super) fn agent_provision_event(
    controller: &AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    agent_id: &DidCoreId,
    agent_pcr_id: &RealmId,
    _legacy_reference: &str,
    created_at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::AgentProvision.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        controller.principal_id.clone(),
        controller.station_id.clone(),
        serde_json::json!({
            "schema": "ak.schema.agent_provision.v1",
            "agent_id": agent_id,
            "controller_principal_id": controller.principal_id,
            "principal_control_realm_id": agent_pcr_id,
            "agent_slug": format!("sidecar-{}",uuid::Uuid::now_v7().simple()),
            "accountability_scope": "agent_operator",
            "requested_scope_digest": format!("sha256:{}", "b".repeat(64)),
            "selector_visibility": "private",
            "created_at": arkret_canonical::format_timestamp_canonical(created_at)
        }),
        created_at,
    )
    .unwrap();
    device_authorization_history::sign_event(event, method.clone(), seed)
}

pub(super) fn agent_control_event(
    controller: &device_authorization_history::DeviceHistoryFixture,
    agent: &AccountId,
    agent_pcr: &RealmId,
    authorization_ref: &str,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::AgentKeyAuthorize.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: agent_pcr.clone(),
        },
        ActorId::account(agent.clone()),
        payload,
        at,
    )
    .unwrap();
    event.executed_by = Some(ActorId::account(controller.account.clone()));
    event.authorization_ref =
        Some(arkret_wire::AuthorizationRef::new(authorization_ref.to_owned()).unwrap());
    device_authorization_history::sign_event(
        event,
        controller.device_verification_method.clone(),
        controller.founding_device_signing_seed,
    )
}

// Actual current-basis fixture; the caller supplies the already accepted Agent
// PCR control commit and the test uses the minimum registered runtime scope.
const AUTHORIZED_RUNTIME_SEED: [u8; 32] = [0x61; 32];

pub(super) fn runtime_key_authorization(
    agent_did: &arkret_wire::Did,
    controller: &AccountId,
    expected_control_commit_id: &arkret_wire::StreamCommitId,
    at: arkret_canonical::Timestamp,
) -> serde_json::Value {
    let mut payload = coland_test_support::agent_origin::agent_key_authorization(
        agent_did,
        &controller.principal_id,
        "runtime-1",
        AUTHORIZED_RUNTIME_SEED,
        Vec::new(),
        at,
    );
    payload["audience"] = serde_json::json!([controller.station_id]);
    payload["expected_control_commit_id"] = serde_json::json!(expected_control_commit_id);
    payload
}

/// Authorize this exact runtime scope with the actor's own key and the
/// controller's admitted founding Device, before the Event itself is signed.
pub(super) fn certify_runtime(
    authorization: &mut serde_json::Value,
    controller: &device_authorization_history::DeviceHistoryFixture,
) {
    use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
    use arkret_signatures::endpoint_auth::{
        capability_candidate_pop_input, countersign_endpoint_capability, sign_endpoint_input,
    };
    let payload: AgentKeyAuthorizePayload = serde_json::from_value(authorization.clone()).unwrap();
    let expires_at = payload.issued_at + jiff::SignedDuration::from_hours((7) * 24);
    let empty =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
    let mut cert = arkret_wire::EndpointCapabilityCert {
        account_id: controller.account.clone(),
        device_generation: controller.founding_endpoint().bundle.generation_entries[0]
            .certificate
            .device_generation,
        issuer_device_id: controller.founding_device_id.clone(),
        delegation_depth: 1,
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: payload.agent_id,
            key_id: arkret_wire::AgentKeyId::new(payload.key_id.as_str()).unwrap(),
            verification_method: payload.verification_method,
            signing_key: payload.public_key.key,
            agent_key_scope_digest: arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&payload.agent_key_scope).unwrap(),
            )
            .unwrap(),
        },
        not_before: payload.issued_at,
        expires_at,
        candidate_pop_signature: empty.clone(),
        issuer_signature: empty,
    };
    cert.candidate_pop_signature = sign_endpoint_input(
        &capability_candidate_pop_input(&cert).unwrap(),
        &AUTHORIZED_RUNTIME_SEED,
    )
    .unwrap();
    countersign_endpoint_capability(&mut cert, &controller.founding_device_signing_seed).unwrap();
    authorization["endpoint_capability_cert"] = serde_json::to_value(cert).unwrap();
    authorization["expires_at"] =
        serde_json::Value::String(arkret_canonical::format_timestamp_canonical(expires_at));
}

pub(super) fn first_runtime_key_claim(
    agent: &AccountId,
    controller: &AccountId,
    agent_pcr_id: &RealmId,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim {
    arkret_signatures::agent::build_agent_runtime_key_claim(
        &ed25519_dalek::SigningKey::from_bytes(&AUTHORIZED_RUNTIME_SEED),
        agent.clone(),
        controller.clone(),
        agent_pcr_id.clone(),
        None,
        at,
        at + jiff::SignedDuration::from_mins(5),
    )
    .unwrap()
}

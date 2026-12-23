//! Accepted Agent fixture material shared by the Sidecar authority matrix.
use arkret_wire::{AccountId, ActorId, DidCoreId, DidUrl, EventKind, RealmId};

use super::device_authorization_history;

/// Publish the controller's actual native recipient policy before provisioning.
pub async fn controller_recovery_recipient(
    pool: &coland_storage_postgres::PgPool,
    principal: &super::pcr_genesis::PcrGenesisFixture,
) -> (
    arkret_wire::StreamCommit,
    crate::agent_origin::ControllerRecoveryRecipient,
) {
    use coland_storage::RecoveryPolicyStore;
    use coland_storage::authority_ports::*;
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
        // An accepted runtime can already have advanced the endpoint ledger
        // beyond the controller PCR head. Publish at the current cut.
        let at = arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now()
                .max(head.committed_at + jiff::SignedDuration::from_millis(1)),
        );
        let policy = principal.history.initial_policy.clone();
        let method = &principal.history.device_verification_method;
        let seed = principal.history.founding_device_signing_seed;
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
        let commit = station_successor_at(&head, &event, &principal.history.station_did, at);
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
    let binding =
        crate::agent_origin::ControllerRecoveryRecipient::from_policy(&policy, head.committed_at);
    (head, binding)
}

pub fn station_successor(
    previous: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    offset_seconds: i64,
) -> arkret_wire::StreamCommit {
    station_successor_at(
        previous,
        event,
        station_did,
        previous.committed_at + jiff::SignedDuration::from_secs(offset_seconds),
    )
}

fn station_successor_at(
    previous: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    committed_at: arkret_canonical::Timestamp,
) -> arkret_wire::StreamCommit {
    let mut commit = previous.clone();
    commit.stream_position = previous.stream_position + 1;
    commit.previous_commit_ref = Some(previous.commit_id.clone());
    commit.event_ref = event.event_id.clone();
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

pub fn station_genesis_commit(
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

pub fn agent_provision_event(
    controller: &AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    agent_id: &DidCoreId,
    agent_pcr_id: &RealmId,
    created_at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::AgentProvision.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        controller.principal_id.clone(),
        controller.station_id.clone(),
        serde_json::to_value(crate::agent_origin::provision_payload(
            controller,
            agent_id,
            agent_pcr_id,
            &format!("sidecar-{}", uuid::Uuid::now_v7().simple()),
            created_at,
        ))
        .unwrap(),
        created_at,
    )
    .unwrap();
    device_authorization_history::sign_event(event, method.clone(), seed)
}

pub fn agent_control_event(
    controller: &device_authorization_history::DeviceHistoryFixture,
    agent: &AccountId,
    agent_pcr: &RealmId,
    authorization_ref: &str,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    agent_control_event_with_seed(
        controller,
        agent,
        agent_pcr,
        authorization_ref,
        payload,
        at,
        AUTHORIZED_RUNTIME_SEED,
    )
}

pub fn agent_control_event_with_seed(
    controller: &device_authorization_history::DeviceHistoryFixture,
    agent: &AccountId,
    agent_pcr: &RealmId,
    authorization_ref: &str,
    mut payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
    seed: [u8; 32],
) -> arkret_wire::Event {
    certify_runtime(&mut payload, controller, seed);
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

pub fn runtime_key_authorization(
    agent_did: &arkret_wire::Did,
    controller: &AccountId,
    expected_control_commit_id: &arkret_wire::StreamCommitId,
    at: arkret_canonical::Timestamp,
) -> serde_json::Value {
    runtime_key_authorization_with_seed(
        agent_did,
        controller,
        expected_control_commit_id,
        at,
        AUTHORIZED_RUNTIME_SEED,
    )
}

pub fn runtime_key_authorization_with_seed(
    agent_did: &arkret_wire::Did,
    controller: &AccountId,
    expected_control_commit_id: &arkret_wire::StreamCommitId,
    at: arkret_canonical::Timestamp,
    seed: [u8; 32],
) -> serde_json::Value {
    let mut payload = crate::agent_origin::agent_key_authorization(
        agent_did,
        &controller.principal_id,
        "runtime-1",
        seed,
        Vec::new(),
        at,
    );
    payload["audience"] = serde_json::json!([controller.station_id]);
    payload["expected_control_commit_id"] = serde_json::json!(expected_control_commit_id);
    payload
}

/// Authorize this exact runtime scope with the actor's own key and the
/// controller's admitted founding Device, before the Event itself is signed.
fn certify_runtime(
    authorization: &mut serde_json::Value,
    controller: &device_authorization_history::DeviceHistoryFixture,
    seed: [u8; 32],
) {
    use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
    use arkret_signatures::endpoint_auth::{
        capability_candidate_pop_input, countersign_endpoint_capability, sign_endpoint_input,
    };
    let payload: AgentKeyAuthorizePayload = serde_json::from_value(authorization.clone()).unwrap();
    let expires_at = payload
        .expires_at
        .unwrap_or_else(|| payload.issued_at + jiff::SignedDuration::from_hours(7 * 24));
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
        candidate_issued_at: payload.issued_at,
        not_before: payload.issued_at,
        expires_at,
        candidate_pop_signature: empty.clone(),
        issuer_signature: empty,
    };
    cert.candidate_pop_signature =
        sign_endpoint_input(&capability_candidate_pop_input(&cert).unwrap(), &seed).unwrap();
    countersign_endpoint_capability(&mut cert, &controller.founding_device_signing_seed).unwrap();
    authorization["endpoint_capability_certificate"] = serde_json::to_value(cert).unwrap();
    authorization["expires_at"] =
        serde_json::Value::String(arkret_canonical::format_timestamp_canonical(expires_at));
}

pub fn first_runtime_key_claim(
    agent: &AccountId,
    controller: &AccountId,
    agent_pcr_id: &RealmId,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim {
    first_runtime_key_claim_with_seed(agent, controller, agent_pcr_id, at, AUTHORIZED_RUNTIME_SEED)
}

pub fn first_runtime_key_claim_with_seed(
    agent: &AccountId,
    controller: &AccountId,
    agent_pcr_id: &RealmId,
    at: arkret_canonical::Timestamp,
    seed: [u8; 32],
) -> arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim {
    arkret_signatures::agent::build_agent_runtime_key_claim(
        &ed25519_dalek::SigningKey::from_bytes(&seed),
        agent.clone(),
        controller.clone(),
        agent_pcr_id.clone(),
        None,
        at,
        at + jiff::SignedDuration::from_mins(5),
    )
    .unwrap()
}

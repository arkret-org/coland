//! Real encrypted Agent scope custody shared by PostgreSQL integration fixtures.

use std::future::Future;
use std::pin::Pin;

use coland_storage::authority_ports::*;
use coland_storage_postgres::{PgAuthorityCommitStore, PgPersistenceStore};

use super::{device_authorization_history, historical_control_source};

#[inline(never)]
fn fixture_future<'a, T: 'a, F: Future<Output = T> + Send + 'a>(
    make: impl FnOnce() -> F,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(make())
}

fn fixture_step<T: Send + 'static>(
    future: impl Future<Output = T> + Send + 'static,
) -> Pin<Box<dyn Future<Output = T> + Send>> {
    struct CancelOnDrop(tokio::task::AbortHandle);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    // Allocate before entering another async state machine or spawning it.
    // Otherwise large caller futures are copied through nested poll frames.
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    fixture_future(|| async move {
        let task = tokio::spawn(future);
        // Cancelling a caller's timeout must also drop the original pending future.
        let _cancel = CancelOnDrop(task.abort_handle());
        task.await.expect("original fixture step task")
    })
}

pub struct DeliveryScopeVault {
    pub state: coland_http::state::AppState,
    pub config: coland_http::config::KeyStoreConfig,
    pub directory: std::path::PathBuf,
}
impl DeliveryScopeVault {
    pub fn reopen(&self) -> coland_http::state::AppState {
        self.state
            .clone()
            .with_verifier_private_keystore(std::sync::Arc::from(
                self.config
                    .open(coland_http::config::SERVICE_IDENTITY_KEYSTORE_APP)
                    .unwrap()
                    .unwrap(),
            ))
    }
}
impl Drop for DeliveryScopeVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
// Freeze supplementary native custody metadata before the controller signs.
fn deterministic_pairing_uuid(
    key: &arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload,
) -> uuid::Uuid {
    let digest = arkret_canonical::sha256_bytes(
        format!(
            "{}:{}:{}",
            key.agent_id,
            key.verification_method,
            key.issued_at.as_millisecond()
        )
        .as_bytes(),
    );
    let random: [u8; 10] = digest[..10].try_into().unwrap();
    uuid::Builder::from_unix_timestamp_millis(
        u64::try_from(key.issued_at.as_millisecond()).unwrap_or(0),
        &random,
    )
    .into_uuid()
}

pub fn native_pairing_instance(
    key: &arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload,
) -> (arkret_wire::OpaqueLocalId, arkret_canonical::Timestamp) {
    let uuid = deterministic_pairing_uuid(key);
    let allocated_at = arkret_canonical::normalize_timestamp_canonical(key.issued_at);
    (
        arkret_wire::OpaqueLocalId::new(format!("agent_runtime_approval:{uuid}")).unwrap(),
        allocated_at + jiff::SignedDuration::from_mins(5),
    )
}

pub fn bind_native_pairing_approval(
    payload: &mut serde_json::Value,
    _station: &arkret_wire::DidCoreId,
) {
    let key: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
        serde_json::from_value(payload.clone()).unwrap();
    *payload = serde_json::to_value(key).unwrap();
}

#[derive(Clone, Copy)]
pub struct DeliveryScopeFixture<'a> {
    pub pool: &'a coland_storage_postgres::PgPool,
    pub station: &'a historical_control_source::HistoricalControlStation,
    pub principal: &'a device_authorization_history::DeviceHistoryFixture,
    pub agent: &'a arkret_wire::AccountId,
    pub key_event: &'a arkret_wire::Event,
    pub scope: &'a arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    pub endpoint: &'a coland_storage::AgentEndpointGuard,
}

pub async fn retain_delivery_scope(
    fixture: DeliveryScopeFixture<'_>,
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    retain_delivery_scope_for_runtime(fixture, false).await
}

pub async fn retain_delivery_scope_for_runtime(
    fixture: DeliveryScopeFixture<'_>,
    activate_runtime: bool,
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    retain_delivery_scope_with_runtime_seed(fixture, activate_runtime, &[0x61; 32]).await
}

pub async fn retain_delivery_scope_with_runtime_seed(
    fixture: DeliveryScopeFixture<'_>,
    activate_runtime: bool,
    runtime_seed: &[u8; 32],
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    retain_delivery_scope_with_receipt_probe(fixture, activate_runtime, runtime_seed, None).await
}

pub async fn retain_delivery_scope_for_receipt_probe(
    fixture: DeliveryScopeFixture<'_>,
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    use crate::device_authorization_history::DeviceHistoryFixtureOptions;

    let other = crate::pcr_genesis::PcrGenesisFixture::new_with(
        fixture.station.did.clone(),
        DeviceHistoryFixtureOptions {
            local_id: "other-controller".into(),
            root_seed: [101; 32],
            next_root_seed: [102; 32],
            founding_device_id: device_authorization_history::device(97),
            founding_device_signing_seed: [103; 32],
            founding_device_hpke_seed: [104; 32],
            ..Default::default()
        },
    );
    assert_ne!(other.history.account, fixture.principal.account);
    Box::pin(other.admit_founding_device(&PgPersistenceStore::new(fixture.pool.clone())))
        .await
        .unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&other.history.founding_device_signing_seed);
    retain_delivery_scope_with_receipt_probe(fixture, true, &[0x61; 32], Some(signer)).await
}

async fn prepare_delivery_scope_custody(
    fixture: DeliveryScopeFixture<'_>,
    activate_runtime: bool,
    runtime_seed: &[u8; 32],
) -> Box<(
    DeliveryScopeVault,
    coland_storage::legacy_agent_pairing::AgentKeyPairRequestBody,
    coland_storage::AgentPairingCommitIntent,
    coland_storage::AgentPrincipalRecord,
    Option<coland_storage::AgentRuntimeActivation>,
)> {
    let DeliveryScopeFixture {
        pool,
        station,
        principal,
        agent,
        key_event,
        scope,
        endpoint,
    } = fixture;
    use std::sync::Arc;

    use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
    use base64::Engine as _;
    use coland_storage::legacy_agent_pairing::AgentKeyPairRequestBody;
    use coland_storage::{AgentStore as _, IdentityStoreRegistry as _};
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl as _;
    let directory =
        std::env::temp_dir().join(format!("arkret-delivery-vault-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&directory).unwrap();
    protect_owned_test_path(&directory, 0o700);
    let vault_path = directory.join("private-vault.enc");
    let values = std::collections::BTreeMap::from([
        (
            "COLAND_KEYSTORE_BACKEND".to_owned(),
            "encrypted_file".to_owned(),
        ),
        (
            "COLAND_KEYSTORE_PATH".to_owned(),
            vault_path.to_str().unwrap().to_owned(),
        ),
        (
            "COLAND_KEYSTORE_MASTER_KEY".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 32]>()),
        ),
    ]);
    let key_store_config = coland_http::config::KeyStoreConfig::from_values(&values).unwrap();
    let mut config = crate::app_config();
    config.public_base_url = "https://agent-delivery-cut.example/".to_owned();
    #[derive(diesel::QueryableByName)]
    struct Genesis {
        #[diesel(sql_type = Jsonb)]
        payload: serde_json::Value,
    }
    let mut connection = pool.get().await.unwrap();
    let genesis = diesel::sql_query("SELECT e.envelope->'payload' AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.state='committed' AND e.kind='ak.realm.create' AND c.realm_id=$1 AND c.stream_position=0")
        .bind::<Text, _>(endpoint.pcr_realm_id.as_str())
        .get_result::<Genesis>(&mut connection).await.unwrap();
    drop(connection);
    let genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(genesis.payload).unwrap();
    config.trust_domain = genesis.object.trust_domain;
    config.key_store = key_store_config.clone();
    let persistence = Arc::new(PgPersistenceStore::new(pool.clone()));
    let identity = station.install_runtime_identity(persistence.as_ref()).await;
    let verifier_store = key_store_config
        .open(coland_http::config::SERVICE_IDENTITY_KEYSTORE_APP)
        .unwrap()
        .unwrap();
    // Explicit first-owner provisioning, never an implicit request fallback.
    coland_http::config::provision_service_custody_key(&*verifier_store).unwrap();
    let state = crate::app_state_with_identity(config, persistence.clone(), identity, [83; 32])
        .with_verifier_private_keystore(Arc::from(verifier_store));
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            key_event,
        )
        .unwrap();
    let pairing_request_id = arkret_wire::OpaqueLocalId::new(format!(
        "agent_pairing_request:{}",
        deterministic_pairing_uuid(&key)
    ))
    .unwrap();
    let (approval_request_id, pairing_expires_at) = native_pairing_instance(&key);
    let now = arkret_canonical::Timestamp::now();
    let runtime_key = ed25519_dalek::SigningKey::from_bytes(runtime_seed);
    let runtime_digest = coland_storage::legacy_agent_pairing::agent_runtime_key_binding_digest(
        &key.agent_id,
        &pairing_request_id,
        &key.verification_method,
        &key.public_key,
        key.runtime_attestation.as_ref(),
    )
    .unwrap();
    use coland_storage::legacy_agent_pairing::{
        AgentRuntimeApprovalRequestBody, AgentRuntimeKeyAlgorithm, AgentRuntimeKeyPossessionProof,
        AgentRuntimeKeyPossessionProofKind,
    };
    let proof_created_at = arkret_canonical::normalize_timestamp_canonical(now);
    let proof_expires_at = arkret_canonical::normalize_timestamp_canonical(std::cmp::min(
        pairing_expires_at,
        proof_created_at + jiff::SignedDuration::from_secs(300),
    ));
    let mut proof = AgentRuntimeKeyPossessionProof {
        kind: AgentRuntimeKeyPossessionProofKind::AgentRuntimeKeyPossession,
        verification_method: key.verification_method.clone(),
        signature_algorithm: AgentRuntimeKeyAlgorithm::Ed25519,
        challenge: pairing_request_id.clone(),
        audience_id: station.core.clone(),
        created_at: proof_created_at,
        expires_at: proof_expires_at,
        runtime_key_binding_digest: runtime_digest.clone(),
        transcript_digest: arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
        signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
    };
    let transcript = proof.canonical_transcript_bytes("01234567").unwrap();
    proof.transcript_digest =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(&transcript)).unwrap();
    use ed25519_dalek::Signer as _;
    proof.signature = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        runtime_key.sign(&transcript).to_bytes(),
    ))
    .unwrap();
    let runtime = AgentRuntimeApprovalRequestBody {
        pairing_code: arkret_wire::NonEmptyString::new("01234567").unwrap(),
        pairing_request_id: pairing_request_id.clone(),
        agent_id: agent.principal_id.clone(),
        verification_method: key.verification_method.clone(),
        public_key: key.public_key.clone(),
        proof_of_possession: proof,
        runtime_attestation: key.runtime_attestation.clone(),
    };
    let store = coland_storage_postgres::PgAgentStore { pool: pool.clone() };
    let mut record = store
        .get(agent.principal_id.as_str())
        .await
        .unwrap()
        .unwrap();
    record.controller_account_pk = Some(
        persistence
            .accounts()
            .get(&principal.account)
            .await
            .unwrap()
            .unwrap()
            .pk,
    );
    record.pairing_request_id = Some(pairing_request_id.clone());
    record.pairing_code = Some("01234567".to_owned());
    record.pairing_expires_at = Some(pairing_expires_at);
    record.approval_request_id = Some(approval_request_id.clone());
    if activate_runtime {
        // Populate the original runtime approval material before creating its
        // durable intent. The receipt trigger requires the actual raw key
        // digest; a request body alone is not a verified runtime approval.
        assert!(runtime.public_key == key.public_key);
        assert_eq!(runtime.verification_method, key.verification_method);
        let verified_at = arkret_canonical::Timestamp::now();
        let validated = arkret_signatures::agent::validate_agent_runtime_public_key(
            &runtime.public_key,
            &runtime.verification_method,
        )
        .unwrap();
        assert_eq!(
            validated.public_key_digest,
            arkret_signatures::agent::agent_runtime_public_key_digest(&runtime.public_key).unwrap()
        );
        let proof = &runtime.proof_of_possession;
        assert_eq!(proof.audience_id, station.core);
        let signing_bytes = proof
            .validate_shape(
                &agent.principal_id,
                &pairing_request_id,
                &key.verification_method,
                &runtime.public_key,
                &runtime_digest,
                "01234567",
                pairing_expires_at,
                verified_at,
            )
            .unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&validated.raw_public_key)
            .unwrap()
            .verify_strict(
                &signing_bytes,
                &ed25519_dalek::Signature::from_slice(
                    &arkret_canonical::base64url_decode(proof.signature.as_str()).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let attestation = runtime
            .runtime_attestation
            .as_ref()
            .map(|value| serde_json::to_value(value).unwrap());
        record.runtime_public_key_digest = Some(validated.public_key_digest.to_string());
        record.runtime_attestation_digest = Some(
            arkret_signatures::agent::agent_runtime_attestation_digest(attestation.as_ref())
                .unwrap()
                .to_string(),
        );
        record.runtime_proof_verified_at = Some(verified_at);
    }
    record.runtime_key_request = Some(runtime);
    record.runtime_key_binding_digest = Some(runtime_digest.to_string());
    store.put(record.clone()).await.unwrap();
    let mut disclosure = AgentRequestedScopeDisclosure {
        schema: arkret_wire::SchemaId::AgentRequestedScopeDisclosureV1,
        request_id: arkret_wire::RequestId::new(format!(
            "ak:request:{}",
            pairing_request_id
                .as_str()
                .strip_prefix("agent_pairing_request:")
                .unwrap()
        ))
        .unwrap(),
        agent_id: agent.principal_id.clone(),
        controller_principal_id: principal.account.principal_id.clone(),
        requested_scope: scope.clone(),
        verifier_id: station.core.clone(),
        audience: arkret_wire::NonEmptyString::new("ak.gate.account.command.pair_agent_key.v1")
            .unwrap(),
        challenge: arkret_wire::NonEmptyString::new(pairing_request_id.as_str()).unwrap(),
        issued_at: now - jiff::SignedDuration::from_secs(1),
        expires_at: now + jiff::SignedDuration::from_secs(5),
        proofs: [
            arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosureProof {
                verification_method: principal.device_verification_method.clone(),
                created_at: now,
                signature: String::new(),
            },
        ],
    };
    disclosure.proofs[0].signature = arkret_canonical::base64url_encode(
        ed25519_dalek::Signer::sign(
            &ed25519_dalek::SigningKey::from_bytes(&principal.founding_device_signing_seed),
            &disclosure
                .canonical_proof_binding_bytes(&disclosure.proofs[0])
                .unwrap(),
        )
        .to_bytes(),
    );
    let body = AgentKeyPairRequestBody {
        pairing_request_id: pairing_request_id.clone(),
        approval_request_id: approval_request_id.clone(),
        requested_scope_disclosure: disclosure,
        authorize_event: arkret_wire::EventAdmissionSubmission::new(key_event.clone()),
    };
    let custody_state = state.clone();
    let custody_body = body.clone();
    let prepared = fixture_step(fixture_future(|| async move {
        Box::pin(custody_state.prepare_agent_scope_custody(&custody_body)).await
    }))
    .await
    .unwrap();
    let reference = prepared.reference.clone();
    let request_digest =
        arkret_canonical::sha256_digest(arkret_canonical::canonical_json_bytes(&body).unwrap());
    let intent = coland_storage::AgentPairingCommitIntent {
        agent_id: agent.principal_id.to_string(),
        approval_request_id: approval_request_id.clone(),
        runtime_key_binding_digest: runtime_digest.to_string(),
        pairing_request_id: pairing_request_id.clone(),
        request_digest: request_digest.clone(),
        authorize_event_id: key_event.event_id.to_string(),
        key_authorization_event: key_event.clone(),
        scope_custody_ref: Some(reference.clone()),
        prepared_scope_custody: Some(prepared.clone()),
    };
    let activation = if activate_runtime {
        let accepted = PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&key_event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert!(accepted.event == *key_event);
        assert_eq!(
            accepted.commit.commit_id,
            endpoint.authorization_ref.commit_id
        );
        let public_jwk = serde_json::to_value(&key.public_key).unwrap();
        // This key is read from accepted history, not from the mock issuer.
        let encoded_key = public_jwk["key"].as_str().unwrap();
        assert_eq!(
            encoded_key,
            arkret_canonical::base64url_encode(runtime_key.verifying_key().as_bytes())
        );
        let jwk = serde_json::json!({"kty":"OKP","crv":"Ed25519","x":encoded_key});
        let signer = arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
            agent.principal_id.clone(), key.verification_method.clone(),
            serde_json::from_value(jwk).unwrap(), accepted.commit.commit_id.clone(),
            accepted.commit.committed_at,
        ).unwrap();
        Some(coland_storage::AgentRuntimeActivation {
            agent_id: agent.principal_id.to_string(),
            approval_request_id,
            runtime_key_binding_digest: runtime_digest.to_string(),
            pairing_request_id,
            paired_request_digest: request_digest,
            authorized_event_ref: key_event.event_id.to_string(),
            authorized_verification_method: key.verification_method.to_string(),
            authorized_public_key_digest:
                arkret_signatures::agent::agent_runtime_public_key_digest(
                    &serde_json::to_value(&key.public_key).unwrap(),
                )
                .unwrap()
                .to_string(),
            frozen_authorize_event: key_event.clone(),
            scope_custody_ref: Some(reference.clone()),
            authorize_ref: endpoint.authorization_ref.clone(),
            status: arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
            authorized_key_event: key_event.clone(),
            signer_resolution_evidence_ref: Some(signer.signer_evidence_ref().unwrap()),
            current_signer_evidence: Some(signer),
            authorized_at: accepted.commit.committed_at,
        })
    } else {
        None
    };
    let vault = DeliveryScopeVault {
        state,
        config: key_store_config,
        directory,
    };
    Box::new((vault, body, intent, record, activation))
}

/// Return the original verified producer/PoP and prepared ciphertext before
/// the first receipt transaction. No receipt or runtime activation is accepted.
pub async fn prepare_delivery_scope_for_disconnect(
    fixture: DeliveryScopeFixture<'_>,
) -> Box<(
    DeliveryScopeVault,
    coland_storage::AgentPairingCommitIntent,
    coland_storage::AgentRuntimeActivation,
)> {
    let (vault, _body, intent, _record, activation) =
        *Box::pin(prepare_delivery_scope_custody(fixture, true, &[0x61; 32])).await;
    Box::new((vault, intent, activation.unwrap()))
}

async fn retain_delivery_scope_with_receipt_probe(
    fixture: DeliveryScopeFixture<'_>,
    activate_runtime: bool,
    runtime_seed: &[u8; 32],
    other_controller: Option<ed25519_dalek::SigningKey>,
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    let DeliveryScopeFixture {
        pool,
        principal,
        agent,
        key_event,
        endpoint,
        ..
    } = fixture;
    use coland_storage::AgentStore as _;
    use diesel::sql_types::{Jsonb, Text, Timestamptz};
    use diesel_async::RunQueryDsl as _;
    let (vault, body, intent, mut record, activation) = *Box::pin(prepare_delivery_scope_custody(
        fixture,
        activate_runtime,
        runtime_seed,
    ))
    .await;
    let state = vault.state.clone();
    let store = coland_storage_postgres::PgAgentStore { pool: pool.clone() };
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            key_event,
        )
        .unwrap();
    let pairing_request_id = body.pairing_request_id.clone();
    let approval_request_id = body.approval_request_id.clone();
    let (_, pairing_expires_at) = native_pairing_instance(&key);
    let runtime_digest = intent.runtime_key_binding_digest.clone();
    let request_digest = intent.request_digest.clone();
    let prepared = intent.prepared_scope_custody.as_ref().unwrap();
    let mut reference = prepared.reference.clone();
    let raw_key_digest = arkret_signatures::agent::agent_runtime_public_key_digest(
        &serde_json::to_value(&key.public_key).unwrap(),
    )
    .unwrap();
    if !activate_runtime {
        // Explicit trusted private-receipt import only. The command/binding
        // was actually verified above; this branch makes no serving-runtime,
        // production-pairing-writer, erasure or physical-completion claim.
        // Physical runtime consumers below use the real intent/activation API.
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("INSERT INTO agent_pairing_receipts(authorize_event_ref,agent_id,controller_principal_id,pairing_request_id,approval_request_id,runtime_key_binding_digest,request_digest,raw_key_digest,expires_at,activation_state,scope_custody_ref,encrypted_scope_custody) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10,$11)")
        .bind::<Text,_>(key_event.event_id.as_str()).bind::<Text,_>(agent.principal_id.as_str())
        .bind::<Text,_>(principal.account.principal_id.as_str()).bind::<Text,_>(pairing_request_id.as_str())
        .bind::<Text,_>(approval_request_id.as_str()).bind::<Text,_>(runtime_digest.as_str())
        .bind::<Text,_>(&request_digest).bind::<Text,_>(raw_key_digest.as_str())
        .bind::<Timestamptz,_>(pairing_expires_at)
        .bind::<Jsonb,_>(serde_json::to_value(&reference).unwrap())
        .bind::<Jsonb,_>(serde_json::to_value(&prepared.evidence).unwrap()).execute(&mut conn).await.unwrap();
        drop(conn);
    }
    if activate_runtime {
        if let Some(other) = other_controller {
            let owner =
                ed25519_dalek::SigningKey::from_bytes(&principal.founding_device_signing_seed);
            Box::pin(probe_disclosure_admission(
                &state, &store, &body, &intent, &owner, &other,
            ))
            .await;
            reference = probe_original_receipt_transaction(pool, &state, &body, &intent).await;
        } else {
            assert!(
                store
                    .put_pairing_commit_intent_if_compatible(&intent)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        let mut activation = activation.expect("the original live preparation verified PoP");
        activation.scope_custody_ref = Some(reference.clone());
        assert!(
            store
                .activate_runtime_if_current(&activation)
                .await
                .unwrap()
        );
        let current = store
            .get(agent.principal_id.as_str())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            current.authorized_event_ref.as_deref(),
            Some(key_event.event_id.as_str())
        );
        assert_eq!(
            current.authorized_verification_method.as_deref(),
            Some(key.verification_method.as_str())
        );
        assert!(current.current_signer_evidence.is_some());
        let receipt = store
            .pairing_receipt(key_event.event_id.as_str())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            receipt.request_digest,
            current.paired_request_digest.as_ref().unwrap().as_str()
        );
        assert_eq!(receipt.authorize_event_ref, key_event.event_id.as_str());
        assert_eq!(receipt.scope_custody_ref.as_ref(), Some(&reference));
        assert_eq!(
            serde_json::to_value(&receipt.outcome).unwrap()["activation_state"],
            "active"
        );
    } else {
        record.paired_pairing_request_id = Some(pairing_request_id);
        record.paired_request_digest = Some(request_digest);
        store.put(record).await.unwrap();
    }
    let cold = vault.reopen();
    let query_endpoint = endpoint.clone();
    let evidence = fixture_step(fixture_future(|| async move {
        Box::pin(cold.qualified_agent_scope_evidence(&query_endpoint)).await
    }))
    .await
    .unwrap();
    assert_eq!(
        (&evidence
            .legacy()
            .expect("legacy custody fixture")
            .custody_ref),
        &reference
    );
    assert_eq!(
        (&evidence.legacy().expect("legacy custody fixture").command)
            .authorize_event
            .event,
        *key_event
    );
    // A closed presentation window does not erase previously qualified custody.
    let wait = (&evidence.legacy().expect("legacy custody fixture").command)
        .requested_scope_disclosure
        .expires_at
        - arkret_canonical::Timestamp::now();
    if wait > jiff::SignedDuration::ZERO {
        tokio::time::sleep(
            std::time::Duration::try_from(wait).unwrap() + std::time::Duration::from_millis(2),
        )
        .await;
    }
    assert!(
        arkret_canonical::Timestamp::now()
            > (&evidence.legacy().expect("legacy custody fixture").command)
                .requested_scope_disclosure
                .expires_at
    );
    let reopened_state = vault.reopen();
    let query_endpoint = endpoint.clone();
    let reopened = fixture_step(fixture_future(|| async move {
        Box::pin(reopened_state.qualified_agent_scope_evidence(&query_endpoint)).await
    }))
    .await
    .unwrap();
    assert_eq!(
        (&reopened
            .legacy()
            .expect("legacy custody fixture")
            .custody_ref),
        (&evidence
            .legacy()
            .expect("legacy custody fixture")
            .custody_ref)
    );
    (vault, reopened)
}

pub fn protect_owned_test_path(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = mode;
        let identity = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        assert!(identity.status.success(), "actual test user SID lookup");
        let identity = String::from_utf8(identity.stdout).unwrap();
        let sid = identity.split(',').last().unwrap().trim().trim_matches('"');
        assert!(sid.starts_with("S-1-"), "test user SID is malformed");
        let grant = if path.is_dir() {
            format!("*{sid}:(OI)(CI)F")
        } else {
            format!("*{sid}:F")
        };
        let protection = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(grant)
            .output()
            .unwrap();
        assert!(
            protection.status.success(),
            "owned test ACL protection failed"
        );
    }
}

async fn probe_disclosure_admission(
    state: &coland_http::state::AppState,
    store: &coland_storage_postgres::PgAgentStore,
    body: &coland_storage::legacy_agent_pairing::AgentKeyPairRequestBody,
    intent: &coland_storage::AgentPairingCommitIntent,
    owner: &ed25519_dalek::SigningKey,
    other: &ed25519_dalek::SigningKey,
) {
    use arkret_signatures::agent::verify_requested_scope_disclosure_proof;
    use arkret_signatures::proof::PublicKeyMaterial;
    use coland_storage::AgentStore as _;

    assert_ne!(owner.verifying_key(), other.verifying_key());
    let original = &body.requested_scope_disclosure;
    let original_bytes = original
        .canonical_proof_binding_bytes(&original.proofs[0])
        .unwrap();
    let mut audience = body.clone();
    audience.requested_scope_disclosure.audience =
        arkret_wire::NonEmptyString::new("another.operation").unwrap();
    let mut expired = body.clone();
    let shift = jiff::SignedDuration::from_secs(60);
    expired.requested_scope_disclosure.issued_at = original.issued_at - shift;
    expired.requested_scope_disclosure.expires_at = original.expires_at - shift;
    expired.requested_scope_disclosure.proofs[0].created_at = original.proofs[0].created_at - shift;
    for (mut candidate, signer, rejection) in [
        (
            body.clone(),
            other,
            "requested scope controller proof is invalid",
        ),
        (
            audience,
            owner,
            "requested_scope_disclosure verifier or audience does not match this operation",
        ),
        (
            expired,
            owner,
            "requested_scope_disclosure presentation window is not active",
        ),
    ] {
        let disclosure = &mut candidate.requested_scope_disclosure;
        let bytes = disclosure
            .canonical_proof_binding_bytes(&disclosure.proofs[0])
            .unwrap();
        if signer.verifying_key() == other.verifying_key() {
            assert_eq!(bytes, original_bytes);
        }
        disclosure.proofs[0].signature = arkret_canonical::base64url_encode(
            ed25519_dalek::Signer::sign(signer, &bytes).to_bytes(),
        );
        verify_requested_scope_disclosure_proof(
            disclosure,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: signer.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        let error = Box::pin(state.prepare_agent_scope_custody(&candidate))
            .await
            .err()
            .expect("invalid admission must not prepare custody");
        assert_eq!(error.message.as_ref(), rejection);
        assert!(
            store
                .pairing_receipt(&intent.authorize_event_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(&intent.agent_id)
                .await
                .unwrap()
                .unwrap()
                .pending_pairing_commit_intent
                .is_none()
        );
    }
}

/// This probe uses the original verified producer/PoP and the real production
/// intent transaction. It is not the explicit imported-receipt branch.
async fn probe_original_receipt_transaction(
    pool: &coland_storage_postgres::PgPool,
    state: &coland_http::state::AppState,
    body: &coland_storage::legacy_agent_pairing::AgentKeyPairRequestBody,
    intent: &coland_storage::AgentPairingCommitIntent,
) -> coland_storage::AgentScopeCustodyRef {
    use coland_storage::AgentStore as _;
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl as _;
    use futures_util::FutureExt as _;
    let store = coland_storage_postgres::PgAgentStore { pool: pool.clone() };
    let second = state.prepare_agent_scope_custody(body).await.unwrap();
    let first = intent.prepared_scope_custody.as_ref().unwrap();
    assert_eq!(first.reference.key_ref, second.reference.key_ref);
    assert_ne!(first.evidence.nonce, second.evidence.nonce);
    let mut second_intent = intent.clone();
    second_intent.scope_custody_ref = Some(second.reference.clone());
    second_intent.prepared_scope_custody = Some(second.clone());
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let function = format!("scope_receipt_fault_{suffix}");
    let trigger = format!("scope_receipt_fault_{suffix}");
    assert!(!intent.authorize_event_id.contains("'"));
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(format!("CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.authorize_event_ref='{}' THEN RAISE EXCEPTION 'owned scope receipt fault' USING ERRCODE='40001'; END IF; RETURN NEW; END $$",intent.authorize_event_id))
        .execute(&mut conn).await.unwrap();
    diesel::sql_query(format!("CREATE TRIGGER {trigger} BEFORE UPDATE OF encrypted_scope_custody ON agent_pairing_receipts FOR EACH ROW EXECUTE FUNCTION {function}()"))
        .execute(&mut conn).await.unwrap();
    drop(conn);
    let attempted =
        std::panic::AssertUnwindSafe(store.put_pairing_commit_intent_if_compatible(intent))
            .catch_unwind()
            .await;
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(format!("DROP TRIGGER {trigger} ON agent_pairing_receipts"))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::sql_query(format!("DROP FUNCTION {function}()"))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let result = match attempted {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    assert!(result.is_err());
    assert!(
        store
            .pairing_receipt(&intent.authorize_event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get(&intent.agent_id)
            .await
            .unwrap()
            .unwrap()
            .pending_pairing_commit_intent
            .is_none()
    );
    let (left, right) = tokio::join!(
        store.put_pairing_commit_intent_if_compatible(intent),
        store.put_pairing_commit_intent_if_compatible(&second_intent),
    );
    let left = left.unwrap().unwrap();
    let right = right.unwrap().unwrap();
    let receipt = store
        .pairing_receipt(&intent.authorize_event_id)
        .await
        .unwrap()
        .unwrap();
    let winning_ref = receipt.scope_custody_ref.as_ref().unwrap();
    let winning_body = receipt.encrypted_scope_custody.as_ref().unwrap();
    assert!(
        (winning_ref == &first.reference && winning_body == &first.evidence)
            || (winning_ref == &second.reference && winning_body == &second.evidence)
    );
    for original in [&left, &right] {
        assert_eq!(
            original
                .pending_pairing_commit_intent
                .as_ref()
                .unwrap()
                .scope_custody_ref
                .as_ref(),
            Some(winning_ref)
        );
    }
    second
        .validate_first_winner(winning_ref, winning_body)
        .unwrap();
    let mut conflict = intent.clone();
    conflict.request_digest = format!("sha256:{}", "f".repeat(64));
    assert!(
        store
            .put_pairing_commit_intent_if_compatible(&conflict)
            .await
            .is_err()
    );
    let original = store
        .pairing_receipt(&intent.authorize_event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.scope_custody_ref.as_ref(), Some(winning_ref));
    assert_eq!(
        original.encrypted_scope_custody.as_ref(),
        Some(winning_body)
    );
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        value: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let count = diesel::sql_query(
        "SELECT count(*)::bigint AS value FROM agent_pairing_receipts WHERE authorize_event_ref=$1",
    )
    .bind::<Text, _>(&intent.authorize_event_id)
    .get_result::<Count>(&mut conn)
    .await
    .unwrap();
    assert_eq!(count.value, 1);
    winning_ref.clone()
}

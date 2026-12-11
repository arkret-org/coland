use arkret_models_collaboration::agent_operations::{
    AgentKeyPairActivationState, AgentKeyPairRequestBody, AgentRuntimeApprovalStatusRequestBody,
};
use arkret_models_collaboration::agent_scope::AgentRuntimeApprovalRequestBody;

use super::*;

const AGENT_CORE: &str = "ak:did_core:web:agent.example";
const AGENT_DID: &str = "did:web:agent.example";
const CONTROLLER_CORE: &str = "ak:did_core:web:controller.example";
const SERVICE_CORE: &str = "ak:did_core:webvh:z2dmjYwAPJzv5CZsnAzt8auVZRn1GfuxhpK2t3Q3K3rj4B1x";

fn service_pairing_test_state() -> AppState {
    AppState::new(
        crate::config::AppConfig::test_default(),
        coland_storage_postgres::Db { pool: None },
    )
}

async fn save_service_pairing_controller(state: &AppState, account_id: arkret_wire::AccountId) {
    state
        .identities()
        .save_account(coland_services::identity::AccountProfileState {
            pk: coland_storage::AccountPk(0),
            principal_id: account_id.principal_id.clone(),
            localpart: format!("controller-{}", account_id.station_id),
            account_id,
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn service_pairing_session_binds_the_exact_stored_controller_account() {
    let state = service_pairing_test_state();
    let controller_account = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        state.service_core_id(),
    );
    let other_account = arkret_wire::AccountId::new(
        controller_account.principal_id.clone(),
        DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    );
    save_service_pairing_controller(&state, other_account).await;
    save_service_pairing_controller(&state, controller_account.clone()).await;
    let device_id = "ak:device:01904100-0000-7000-8000-000000000002";
    let session = controller_service_session(&controller_account, device_id, &state)
        .await
        .expect("delegated pairing binds its controller Account");
    let account = state
        .identities()
        .account(&controller_account)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.account_pk, Some(account.pk));
    assert_eq!(
        session.human_device_id().map(String::as_str),
        Some(device_id)
    );
    assert_eq!(
        crate::routing::identity::session_actor::validated_session_actor(&state, &session)
            .await
            .expect("delegated context passes the ordinary exact Account gate"),
        arkret_wire::ActorId::account(controller_account),
    );
}

#[tokio::test]
async fn service_pairing_session_rejects_a_missing_controller_account() {
    let state = service_pairing_test_state();
    let controller_account = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        state.service_core_id(),
    );
    assert!(
        controller_service_session(&controller_account, "device", &state)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn service_pairing_session_rejects_the_same_controller_at_another_station() {
    let state = service_pairing_test_state();
    let controller_account = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    );
    save_service_pairing_controller(&state, controller_account.clone()).await;
    assert!(
        controller_service_session(&controller_account, "device", &state)
            .await
            .is_err()
    );
}

#[test]
fn deployment_bearer_does_not_select_agent_service_auth() {
    let mut request = Request::new();
    request.headers_mut().insert(
        "authorization",
        "Bearer shared-internal-channel-secret".parse().unwrap(),
    );
    assert!(!agent_service_signature_present(&request));

    request
        .headers_mut()
        .insert("signature-input", "sig1=()".parse().unwrap());
    assert!(!agent_service_signature_present(&request));

    request.headers_mut().remove("authorization");
    assert!(agent_service_signature_present(&request));
}

#[tokio::test]
async fn partial_service_claims_cannot_fall_back_to_a_session() {
    let state = service_pairing_test_state();
    for header in [
        "source-service-id",
        "destination-service-id",
        "source-trust-domain",
        "destination-trust-domain",
    ] {
        let mut request = Request::new();
        request
            .headers_mut()
            .insert(header, "untrusted".parse().unwrap());
        request
            .headers_mut()
            .insert("authorization", "Bearer session".parse().unwrap());
        assert!(
            agent_projection_service_authorized(
                &state,
                &mut request,
                GET_AGENT_SERVICE_OPERATION,
                false,
            )
            .await
            .is_err()
        );
        assert!(
            request
                .extensions()
                .get::<VerifiedAgentServiceOperation>()
                .is_none()
        );
    }
}

#[tokio::test]
async fn session_pop_is_not_an_account_authority_signature() {
    let state = service_pairing_test_state();
    let mut request = Request::new();
    request
        .headers_mut()
        .insert("authorization", "DPoP session".parse().unwrap());
    request
        .headers_mut()
        .insert("signature-input", "sig1=()".parse().unwrap());
    request
        .headers_mut()
        .insert("signature", "sig1=:AA==:".parse().unwrap());
    assert!(
        !agent_projection_service_authorized(
            &state,
            &mut request,
            GET_AGENT_SERVICE_OPERATION,
            false,
        )
        .await
        .unwrap()
    );
}

#[test]
fn account_authority_agent_service_claims_are_exactly_bound() {
    let validate = |source_service_id: &str,
                    destination_service_id: &str,
                    source_trust_domain: &str,
                    destination_trust_domain: &str,
                    operation: &str,
                    key_id: &str| {
        validate_agent_service_claims(
            "ak:did_core:web:station.example",
            "did:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            source_service_id,
            destination_service_id,
            source_trust_domain,
            destination_trust_domain,
            operation,
            key_id,
        )
    };
    assert!(
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#account-authority",
        )
        .is_ok()
    );
    for rejected in [
        validate(
            "ak:did_core:web:other.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#account-authority",
        ),
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:other.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#account-authority",
        ),
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:other.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#account-authority",
        ),
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:other.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#account-authority",
        ),
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            "ak.gate.account.command.pair_agent_key.v1",
            "did:web:station.example#account-authority",
        ),
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#service-key",
        ),
    ] {
        assert!(rejected.is_err());
    }
}

fn web_did(core_id: &str) -> String {
    core_id
        .strip_prefix("ak:did_core:web:")
        .map(|authority| format!("did:web:{authority}"))
        .expect("fixture uses a did:web Core identifier")
}

fn test_session(actor: &str) -> SessionRecord {
    SessionRecord {
        account_pk: None,
        token_hash: format!("test-session:{actor}"),
        actor: actor.to_owned(),
        endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
            device_id: "test-device".to_owned(),
        },
        audience: "did:web:coland.test".to_owned(),
        session_public_key: None,
        session_grant: None,
        expires_at: now() + chrono::Duration::minutes(5),
        created_at: now(),
        revoked_at: None,
    }
}

fn agent_record(agent_id: &str, controller_principal_id: &str) -> AgentPrincipalRecord {
    let created_at = chrono::DateTime::parse_from_rfc3339("2026-06-11T00:00:00.000Z")
        .expect("fixture timestamp")
        .with_timezone(&chrono::Utc);
    let controller_did = web_did(controller_principal_id);
    let mut record = AgentPrincipalRecord::new(
        agent_id.to_owned(),
        controller_principal_id.to_owned(),
        "ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M".to_owned(),
        arkret_wire::DidUrl::new(format!("{controller_did}#managed-controller")).unwrap(),
        AgentLifecycleState::Active,
        created_at,
    );
    record.display_name = Some("Test Agent".to_owned());
    record.provision_event_refs = Some(json!({ "did_binding_accepted": true }));
    record
}

fn pending_pairing_record(
    agent_id: &str,
    controller_principal_id: &str,
    requested_scope: Value,
    pairing_code: &str,
    pairing_expires_at: &str,
) -> AgentPrincipalRecord {
    let mut record = agent_record(agent_id, controller_principal_id);
    // Lifecycle intent is active from provisioning; the open bootstrap
    // handle drives runtime_state to pending_runtime_key (key-management.md
    // §3.6.1).
    record.state = AgentLifecycleState::Active;
    record.requested_scope = Some(requested_scope);
    record.pairing_request_id = Some(
        arkret_wire::OpaqueLocalId::new(
            "agent_pairing_request:01999999-0000-7000-8000-00000000feed",
        )
        .unwrap(),
    );
    record.approval_request_id = Some(
        arkret_wire::OpaqueLocalId::new(
            "agent_approval_request:01999999-0000-7000-8000-00000000beef",
        )
        .unwrap(),
    );
    record.pairing_code = Some(pairing_code.to_owned());
    record.pairing_expires_at = Some(
        chrono::DateTime::parse_from_rfc3339(pairing_expires_at)
            .expect("fixture pairing expiry")
            .with_timezone(&chrono::Utc),
    );
    record
}

fn requested_agent_scope() -> Value {
    let actions = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        "ak.self.committed_event.stream.subscribe.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.events.command.submit.v1",
        "ak.event.read",
        "ak.message.create",
    ])
    .unwrap();
    json!({
        "actions": actions,
        "resources": [
            {
                "kind": "realm",
                "realm_id": "ak:realm:AWRn2H80ZSW4qBxlHzdkMQbOwl5Ts8OnQRef8M3BJ93F"
            },
            { "kind": "service", "service_id": SERVICE_CORE }
        ]
    })
}

fn initial_submission(
    event: arkret_wire::Event,
    _actor_id: arkret_identifiers::DidCoreId,
) -> arkret_wire::EventAdmissionSubmission {
    arkret_wire::EventAdmissionSubmission::new(event)
}
fn key_authorize_envelope(
    record: &mut AgentPrincipalRecord,
    controller: &str,
    agent_id: &str,
    verification_method: &str,
    _public_key_digest: &str,
    service_id: &str,
    scope: Value,
) -> Value {
    let runtime_request =
        runtime_approval_request_body(&web_did(agent_id), verification_method, service_id);
    record.runtime_key_binding_digest = Some(
        runtime_request
            .proof_of_possession
            .runtime_key_binding_digest
            .as_str()
            .to_owned(),
    );
    record.runtime_public_key_digest = Some(
        arkret_signatures::agent::agent_runtime_public_key_digest(&runtime_request.public_key)
            .expect("runtime public key digest")
            .as_str()
            .to_owned(),
    );
    record.runtime_attestation_digest = Some(
        arkret_signatures::agent::agent_runtime_attestation_digest(None)
            .expect("runtime attestation digest")
            .as_str()
            .to_owned(),
    );
    record.runtime_proof_verified_at = Some(runtime_request.proof_of_possession.created_at);
    record.runtime_key_request = Some(runtime_request);
    let request_canonical_digest = pairing_request_binding_digest(
        record,
        controller,
        agent_id,
        verification_method,
        service_id,
    )
    .expect("pairing binding digest");
    json!({
        "event_id": "ak:event:AaWlxNyGs0FzlOCJpyhjSRcmOcoYvk0qQ4X91NlGuKSZ",
        "kind": "ak.agent.key.authorize",
        "actor_id": arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(agent_id).unwrap(),
            arkret_wire::DidCoreId::new(service_id).unwrap(),
        )),
        "executed_by": arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(controller).unwrap(),
            arkret_wire::DidCoreId::new(service_id).unwrap(),
        )),
        "authorization_ref": record.controller_authorization_ref.as_str(),
        "realm_id": record.principal_control_realm_id.as_str(),
        "payload": {
            "agent_id": agent_id,
            "key_id": "runtime-key-01999999000070008000000000000001",
            "verification_method": verification_method,
            "public_key": record.runtime_key_request.as_ref().unwrap().public_key,
            "accountable_principal_id": controller,
            "agent_key_scope": scope,
            "audience": [service_id],
            "issued_at": "2026-07-06T00:00:00.000Z",
            "expires_at": "2999-01-01T00:00:00.000Z",
            "approval_evidence": {
                "kind": "pairing_request",
                "request_canonical_digest": request_canonical_digest,
                "pairing_request_id": record.pairing_request_id.as_deref(),
                "approved_by": controller,
            },
        },
    })
}

fn runtime_approval_request_body(
    agent: &str,
    verification_method: &str,
    service_id: &str,
) -> AgentRuntimeApprovalRequestBody {
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let encoded_public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.verifying_key().as_bytes());
    let public_key = PublicKey {
        kty: arkret_wire::NonEmptyString::new("OKP").unwrap(),
        kid: arkret_wire::NonEmptyString::new(verification_method).unwrap(),
        algorithm: arkret_wire::NonEmptyString::new("Ed25519").unwrap(),
        key: arkret_wire::Base64UrlString::new(encoded_public_key).unwrap(),
        key_digest: None,
    };
    let agent_did = Did::new(agent.to_owned()).expect("agent DID");
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let pairing_request_id = arkret_wire::OpaqueLocalId::new(
        "agent_pairing_request:01999999-0000-7000-8000-00000000feed",
    )
    .unwrap();
    let verification_method = arkret_wire::DidUrl::new(verification_method).unwrap();
    let runtime_key_binding_digest =
        arkret_models_collaboration::agent_scope::agent_runtime_key_binding_digest(
            &agent_id,
            &pairing_request_id,
            &verification_method,
            &public_key,
            None,
        )
        .expect("runtime key binding digest");
    let created_at = chrono::Utc::now();
    let expires_at = created_at + chrono::Duration::minutes(5);
    let mut proof_of_possession =
        arkret_models_collaboration::agent_scope::AgentRuntimeKeyPossessionProof {
            kind: arkret_models_collaboration::agent_scope::AgentRuntimeKeyPossessionProofKind::AgentRuntimeKeyPossession,
            verification_method: verification_method.clone(),
            signature_algorithm: arkret_models_collaboration::agent_scope::AgentRuntimeKeyAlgorithm::Ed25519,
            challenge: pairing_request_id.clone(),
            audience_id: arkret_wire::DidCoreId::new(service_id).unwrap(),
            created_at,
            expires_at,
            runtime_key_binding_digest,
            transcript_digest: arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        };
    let transcript = proof_of_possession
        .canonical_transcript_bytes("01234567")
        .unwrap();
    proof_of_possession.transcript_digest =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(&transcript)).unwrap();
    proof_of_possession.signature = arkret_wire::Base64UrlString::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.sign(&transcript).to_bytes()),
    )
    .unwrap();
    AgentRuntimeApprovalRequestBody {
        pairing_code: arkret_wire::NonEmptyString::new("01234567").unwrap(),
        pairing_request_id,
        agent_id,
        verification_method,
        public_key,
        proof_of_possession,
        runtime_attestation: None,
    }
}

fn key_pair_request_body(
    agent: &str,
    verification_method: &str,
    service_id: &str,
) -> AgentKeyPairRequestBody {
    let request = runtime_approval_request_body(agent, verification_method, service_id);
    let agent_id = request.agent_id.clone();
    let agent_did = Did::new(agent).unwrap();
    let public_key = request.public_key.clone();
    let pairing_request_id = request.pairing_request_id.clone();
    let verification_method = request.verification_method.clone();
    let controller_principal_id =
        DidCoreId::new("ak:did_core:web:controller.example".to_owned()).unwrap();
    let requested_scope: AgentKeyScope = serde_json::from_value(requested_agent_scope()).unwrap();
    let requested_scope_disclosure = serde_json::from_value(json!({
        "schema": "ak.schema.agent_requested_scope_disclosure.v1",
        "request_id": "ak:request:01999999-0000-7000-8000-000000000099",
        "agent_id": agent_id.as_str(),
        "controller_principal_id": controller_principal_id.as_str(),
        "requested_scope": requested_scope,
        "verifier_id": service_id,
        "audience": "ak.gate.account.command.pair_agent_key.v1",
        "challenge": "pairing-challenge-0001",
        "issued_at": "2026-07-06T00:00:00.000Z",
        "expires_at": "2026-07-06T00:05:00.000Z",
        "proofs": [{
            "kind": "detached_jws",
            "verification_method": "did:web:controller.example#key-1",
            "payload_digest": format!("sha256:{}", "0".repeat(64)),
            "created_at": "2026-07-06T00:00:00.000Z",
            "jws": "eyJhbGciOiJFZDI1NTE5In0..c2ln"
        }]
    }))
    .unwrap();
    let authorize_event = crate::test_event::raw_event(
        "ak.agent.key.authorize",
        arkret_wire::ScopeRef::Realm {
            realm_id: arkret_identifiers::RealmId::new(
                "ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M",
            )
            .unwrap(),
        },
        crate::test_actor_id(&agent_did),
        1,
        arkret_identifiers::Hlc::new("01970e589d21-0004-a13f9c2e").unwrap(),
        json!({"agent_id":agent_id,"key_id":"runtime-key-01999999000070008000000000000001","verification_method":verification_method,
            "public_key":public_key,"accountable_principal_id":controller_principal_id,
            "agent_key_scope":requested_agent_scope(),"audience":[service_id],"issued_at":"2026-07-06T00:00:00.000Z",
            "expected_control_commit_id": arkret_wire::RealmCommitId::from_digest([42; 32])}),
    )
    .unwrap();
    AgentKeyPairRequestBody {
        pairing_request_id,
        approval_request_id: arkret_wire::OpaqueLocalId::new("agent_runtime_approval:01999999")
            .unwrap(),
        requested_scope_disclosure,
        authorize_event: initial_submission(authorize_event, agent_id),
    }
}

#[test]
fn agent_id_is_core_did_not_agent_typed_id() {
    validate_agent_id(AGENT_CORE).expect("Core DID-as-id must be accepted");
    assert!(validate_agent_id("ak:agent_principal:01999999-0000-7000-8000-00000000a001").is_err());
}

/// `key-management.md` §7.4.1 — the DID projects onto the Core
/// actor id through its method adapter; a core id concatenated with a
/// fragment is not a DID URL and never matches.
#[test]
fn verification_method_principal_projects_did_to_core_id() {
    assert_eq!(
        verification_method_principal("did:web:agent.example?versionId=1#key-1")
            .as_ref()
            .map(arkret_identifiers::DidCoreId::as_str),
        Some(AGENT_CORE)
    );
    assert_eq!(
        verification_method_principal(&format!("{AGENT_CORE}#key-1")),
        None
    );
}

#[test]
fn verification_method_accepts_runtime_key_labels_without_device_identity() {
    assert_eq!(
        verification_method_principal(&format!("{AGENT_DID}#runtime-pairing"))
            .as_ref()
            .map(arkret_identifiers::DidCoreId::as_str),
        Some(AGENT_CORE)
    );
}

fn bind_pairing_request_to_controller_device(
    body: &mut AgentKeyPairRequestBody,
    controller_principal_id: &str,
) {
    let device_id = "ak:device:01904100-0000-7000-8000-000000000002";
    let mut proof = body.requested_scope_disclosure.proofs[0].clone();
    proof.verification_method =
        arkret_wire::DidUrl::new(format!("{}#{device_id}", web_did(controller_principal_id)))
            .unwrap();
    body.authorize_event.event.executed_by = Some(arkret_wire::ActorId::service(
        crate::test_actor_id_str(&web_did(controller_principal_id)),
    ));
    body.authorize_event.event.producer_proof = Some(arkret_wire::ProducerEventProof {
        kind: proof.kind,
        verification_method: proof.verification_method,
        event_digest: proof.payload_digest,
        created_at: proof.created_at,
        domain: proof.domain,
        audience: proof.audience,
        proof_purpose: proof.proof_purpose,
        jws: proof.jws,
    });
}

#[test]
fn service_pairing_preserves_the_controller_device_bound_by_the_signed_submission() {
    let controller_principal_id = CONTROLLER_CORE;
    let mut body =
        key_pair_request_body(AGENT_DID, "did:web:agent.example#runtime-key", SERVICE_CORE);
    bind_pairing_request_to_controller_device(&mut body, controller_principal_id);

    let device_id = service_pairing_controller_device_id(&body, controller_principal_id)
        .expect("signed submission binds the service session device");

    assert_eq!(device_id, "ak:device:01904100-0000-7000-8000-000000000002");
}

/// The authorize Event is always signed by the controller itself: a device
/// key rooted in another principal's DID never binds the pairing.
#[test]
fn service_pairing_rejects_a_proof_rooted_in_another_controller() {
    let controller_principal_id = CONTROLLER_CORE;
    let mut body =
        key_pair_request_body(AGENT_DID, "did:web:agent.example#runtime-key", SERVICE_CORE);
    bind_pairing_request_to_controller_device(&mut body, controller_principal_id);
    let proof = body
        .authorize_event
        .event
        .producer_proof
        .as_mut()
        .expect("producer proof");
    proof.verification_method = arkret_wire::DidUrl::new(
        "did:web:other-controller.example#ak:device:01904100-0000-7000-8000-000000000002",
    )
    .unwrap();

    assert!(service_pairing_controller_device_id(&body, controller_principal_id).is_err());
}

#[test]
fn service_pairing_rejects_a_non_device_controller_proof() {
    let controller_principal_id = CONTROLLER_CORE;
    let mut body =
        key_pair_request_body(AGENT_DID, "did:web:agent.example#runtime-key", SERVICE_CORE);
    bind_pairing_request_to_controller_device(&mut body, controller_principal_id);
    let proof = body
        .authorize_event
        .event
        .producer_proof
        .as_mut()
        .expect("producer proof");
    proof.verification_method =
        arkret_wire::DidUrl::new(format!("{}#key-1", web_did(controller_principal_id))).unwrap();

    assert!(service_pairing_controller_device_id(&body, controller_principal_id).is_err());
}

#[test]
fn agent_view_projects_spec_shape_dropping_internal_columns() {
    let mut record = agent_record(
        "ak:did_core:web:agent.example",
        "ak:did_core:web:controller.example",
    );
    record.display_name = Some("Summary Assistant".to_owned());
    record.agent_slug = Some("summary".to_owned());
    let view = arkret_models_collaboration::agent_operations::AgentView {
        agent: agent_projection_from_record(&record, AgentRuntimeState::Ready),
        grants: Vec::new(),
        key_state: None,
    };
    assert_eq!(view.agent.lifecycle, AgentLifecycleState::Active);
    assert_eq!(view.agent.readiness.state, AgentReadinessState::Ready);
    let agent = serde_json::to_value(&view).expect("view serializes");
    assert_eq!(agent["agent"]["slug"], "summary");
    assert_eq!(agent["agent"]["lifecycle"], "active");
    assert_eq!(agent["agent"]["readiness"]["state"], "ready");
    assert_eq!(agent["agent"]["agent_id"], "ak:did_core:web:agent.example");
    // coland-internal columns MUST NOT leak into the protocol projection.
    assert!(agent["agent"].get("controller_principal_id").is_none());
}

#[test]
fn selector_slug_reservation_releases_only_terminal_agents() {
    let now = chrono::DateTime::parse_from_rfc3339("2026-07-07T00:00:00.000Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    // A keyed agent (authorized_event_ref set) reserves its slug for any
    // non-terminal lifecycle intent (key-management.md §3.6.1).
    let mut active = agent_record(AGENT_CORE, CONTROLLER_CORE);
    active.state = AgentLifecycleState::Active;
    active.authorized_event_ref =
        Some("ak:event:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5".to_owned());
    assert!(agent_record_reserves_selector_slug(&active, &now));

    let mut paused = active.clone();
    paused.state = AgentLifecycleState::Paused;
    assert!(agent_record_reserves_selector_slug(&paused, &now));

    // A never-keyed Agent is recoverable even after its handle expires.
    let pending_future = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2026-07-08T00:00:00.000Z",
    );
    assert!(agent_record_reserves_selector_slug(&pending_future, &now));

    let pending_expired = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2026-07-06T00:00:00.000Z",
    );
    assert!(agent_record_reserves_selector_slug(&pending_expired, &now));

    // Readiness and a missing/consumed handle cannot release a live identity.
    let mut bootstrap_lapsed = agent_record(AGENT_CORE, CONTROLLER_CORE);
    bootstrap_lapsed.state = AgentLifecycleState::Active;
    assert!(agent_record_reserves_selector_slug(&bootstrap_lapsed, &now));

    // Deactivation is terminal.
    let mut deactivated = active;
    deactivated.state = AgentLifecycleState::Deactivated;
    assert!(!agent_record_reserves_selector_slug(&deactivated, &now));
    let mut expired_paused = pending_expired.clone();
    expired_paused.state = AgentLifecycleState::Paused;
    assert!(agent_record_reserves_selector_slug(&expired_paused, &now));
    // Even retained future/open pairing fields must not reserve a terminal name.
    let mut terminal_pending = pending_future;
    terminal_pending.state = AgentLifecycleState::Deactivated;
    assert!(!agent_record_reserves_selector_slug(
        &terminal_pending,
        &now
    ));
}

#[test]
fn agent_pairing_token_decodes_compact_request_and_code() {
    let token = URL_SAFE_NO_PAD.encode(br#"{"r":"agent_pairing_request:0193","c":"01234567"}"#);

    assert!(is_agent_pairing_token_shape(&token));
    let decoded = decode_agent_pairing_token(&token).expect("decode token");

    assert_eq!(decoded["r"], json!("agent_pairing_request:0193"));
    assert_eq!(decoded["c"], json!("01234567"));
}

#[test]
fn agent_pairing_code_is_eight_ascii_decimal_digits() {
    for _ in 0..100 {
        let code = generate_pairing_code();
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }
}

#[test]
fn controller_binding_accepts_agent_controller() {
    let session = test_session(CONTROLLER_CORE);
    let record = agent_record(AGENT_CORE, CONTROLLER_CORE);

    ensure_agent_record_controller(&record, AGENT_CORE, &session)
        .expect("controller session must operate its agent");
}

#[test]
fn controller_binding_rejects_non_controller() {
    let session = test_session("ak:did_core:web:mallory.example");
    let record = agent_record(AGENT_CORE, CONTROLLER_CORE);

    let err = ensure_agent_record_controller(&record, AGENT_CORE, &session)
        .expect_err("non-controller session must be rejected");

    assert_eq!(err.wire_code(), "capability_denied");
}

#[test]
fn key_authorize_event_binds_pairing_transcript_and_scope() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        scope.clone(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        scope,
    );

    ensure_pairing_request_open(&record).expect("pending pairing should be open");
    ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect("matching authorize_event should pass");

    for (field, principal) in [("actor_id", agent), ("executed_by", controller)] {
        let mut wrong_station = envelope.clone();
        wrong_station[field]["account_id"]["station_id"] =
            json!("ak:did_core:web:other-station.example");
        let mut service_kind = envelope.clone();
        service_kind[field] = json!(arkret_wire::ActorId::service(
            arkret_wire::DidCoreId::new(principal).unwrap(),
        ));
        let mut scalar_principal = envelope.clone();
        scalar_principal[field] = json!(principal);
        for rejected in [wrong_station, service_kind, scalar_principal] {
            assert!(
                ensure_key_authorize_event_matches_request(
                    &rejected,
                    controller,
                    &record,
                    agent,
                    verification_method,
                    public_key_digest,
                    service_id,
                )
                .is_err(),
                "{field} must retain its exact Account authority: {rejected}",
            );
        }
    }
}

#[test]
fn key_pair_proof_of_possession_verifies_runtime_key() {
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let body = key_pair_request_body(AGENT_DID, verification_method, service_id);
    let mut record = pending_pairing_record(
        agent,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );

    let request = runtime_approval_request_body(AGENT_DID, verification_method, service_id);
    record.approval_request_id = Some(body.approval_request_id.clone());
    record.runtime_key_binding_digest = Some(
        request
            .proof_of_possession
            .runtime_key_binding_digest
            .as_str()
            .to_owned(),
    );
    record.runtime_proof_verified_at = Some(request.proof_of_possession.created_at);
    record.runtime_key_request = Some(request);
    verify_runtime_key_pair_proof_of_possession(&body, &record, agent, service_id)
        .expect("runtime PoP must verify");
}

#[test]
fn agent_key_state_projects_control_commit_id() {
    let record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let control_commit_id = arkret_wire::RealmCommitId::from_digest([42; 32]);

    let key_state = agent_key_state_from_record(
        &record,
        arkret_wire::AccountId::new(
            DidCoreId::new(CONTROLLER_CORE).unwrap(),
            crate::test_event::station_id(),
        ),
        Vec::new(),
        AgentRuntimeState::PendingRuntimeKey,
        control_commit_id.clone(),
    )
    .expect("key state projection");

    assert_eq!(key_state.control_commit_id, control_commit_id);
}

fn status_request_body(
    pairing_code: &str,
    agent_id: &str,
) -> AgentRuntimeApprovalStatusRequestBody {
    AgentRuntimeApprovalStatusRequestBody {
        pairing_request_id: arkret_wire::OpaqueLocalId::new(
            "agent_pairing_request:01999999-0000-7000-8000-00000000feed",
        )
        .unwrap(),
        pairing_code: arkret_wire::NonEmptyString::new(pairing_code).unwrap(),
        agent_id: DidCoreId::new(agent_id.to_owned()).unwrap(),
    }
}

fn status_now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-07-10T00:00:00.000Z")
        .unwrap()
        .with_timezone(&chrono::Utc)
}

#[test]
fn runtime_approval_status_reports_pending_request() {
    let mut record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    record.approval_request_id =
        Some(arkret_wire::OpaqueLocalId::new("agent_runtime_approval:01999999").unwrap());

    let outcome = agent_runtime_key_request_status_outcome(
        &record,
        &status_request_body("01234567", AGENT_CORE),
        status_now(),
    )
    .expect("pending status must resolve");

    assert_eq!(outcome.lifecycle, AgentLifecycleState::Active);
    assert_eq!(outcome.runtime_state, AgentRuntimeState::PendingRuntimeKey);
    assert_eq!(
        outcome.approval_request_id.as_deref(),
        Some("agent_runtime_approval:01999999")
    );
    assert!(outcome.authorized_event_ref.is_none());
    assert!(outcome.authorized_public_key_digest.is_none());
}

#[test]
fn runtime_approval_status_lazily_reports_expired_open_pairing() {
    let mut record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2026-07-09T00:00:00.000Z",
    );
    record.approval_request_id =
        Some(arkret_wire::OpaqueLocalId::new("agent_runtime_approval:01999999").unwrap());

    let outcome = agent_runtime_key_request_status_outcome(
        &record,
        &status_request_body("01234567", AGENT_CORE),
        status_now(),
    )
    .expect("expired status must resolve");

    assert_eq!(outcome.lifecycle, AgentLifecycleState::Active);
    assert_eq!(outcome.runtime_state, AgentRuntimeState::PairingExpired);
    assert!(outcome.approval_request_id.is_none());
    assert!(outcome.authorized_event_ref.is_none());
}

#[test]
fn runtime_approval_status_mismatch_is_indistinguishable_from_missing_record() {
    let record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let missing = agent_pairing_not_found();

    let wrong_code = agent_runtime_key_request_status_outcome(
        &record,
        &status_request_body("00000000", AGENT_CORE),
        status_now(),
    )
    .expect_err("wrong pairing code must fail closed");
    let wrong_principal = agent_runtime_key_request_status_outcome(
        &record,
        &status_request_body("01234567", "ak:did_core:web:intruder.example"),
        status_now(),
    )
    .expect_err("wrong principal must fail closed");

    assert_eq!(wrong_code.wire_code(), missing.wire_code());
    assert_eq!(wrong_principal.wire_code(), missing.wire_code());
    assert_eq!(wrong_code.to_string(), missing.to_string());
    assert_eq!(wrong_principal.to_string(), missing.to_string());
}

#[test]
fn key_pair_rejects_wrong_pairing_request_id() {
    let record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );

    let err = ensure_pairing_request_id_matches(
        &record,
        "agent_pairing_request:01999999-0000-7000-8000-00000000bad1",
    )
    .expect_err("wrong pairing request must fail closed");

    assert_eq!(err.wire_code(), "failed_precondition");
}

#[test]
fn key_authorize_event_rejects_wrong_stable_approval_identity() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        scope.clone(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        scope,
    );
    let mut mismatched_record = record.clone();
    mismatched_record.approval_request_id = Some(
        arkret_wire::OpaqueLocalId::new(
            "agent_runtime_approval:01904100-0000-7000-8000-000000000099",
        )
        .unwrap(),
    );

    let err = ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &mismatched_record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect_err("a different stable approval identity must change the expected digest");

    assert_eq!(err.wire_code(), "param_invalid");
    assert!(err.message.contains("request_canonical_digest"));
}

#[test]
fn key_authorize_event_rejects_wrong_controller_executor() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        scope.clone(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let envelope = key_authorize_envelope(
        &mut record,
        "ak:did_core:web:mallory.example",
        agent,
        verification_method,
        public_key_digest,
        service_id,
        scope,
    );

    let err = ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect_err("authorize_event executor must match authenticated controller");

    assert_eq!(err.wire_code(), "capability_denied");
    assert!(err.message.contains("executed_by"));
}

#[test]
fn key_authorize_event_rejects_wrong_approval_principal() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        scope.clone(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let mut envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        scope,
    );
    envelope["payload"]["approval_evidence"]["approved_by"] =
        json!("ak:did_core:web:mallory.example");

    let err = ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect_err("approval evidence must be issued by the authenticated controller");

    assert_eq!(err.wire_code(), "capability_denied");
    assert!(err.message.contains("approved_by"));
}

#[test]
fn key_authorize_event_rejects_expired_pairing() {
    let record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2000-01-01T00:00:00.000Z",
    );

    let err =
        ensure_pairing_request_open(&record).expect_err("expired pairing request must fail closed");

    assert_eq!(err.wire_code(), "failed_precondition");
    assert_eq!(
        err.reason_detail.as_deref(),
        Some("pairing request has expired")
    );
}

#[test]
fn key_authorize_event_accepts_an_independent_controller_scope_on_the_same_agent() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let expected_scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        expected_scope,
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let weaker_scope = json!({
        "actions": arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
            "ak.self.committed_event.stream.subscribe.v1"
        ]).unwrap(),
        "resources": [{ "kind": "service", "service_id": service_id }]
    });
    let envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        weaker_scope,
    );

    ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect("a complete narrower controller-authorized key must be accepted");

    let widened_scope = json!({
        "actions": arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
            "ak.reaction.add", "ak.self.committed_event.stream.subscribe.v1"
        ]).unwrap(),
        "resources": [{ "kind": "service", "service_id": service_id }]
    });
    let widened_envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        widened_scope,
    );
    ensure_key_authorize_event_matches_request(
        &widened_envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect("an explicit controller authorization can widen a new key on the same Agent");
    assert!(
        !envelope["payload"]["agent_key_scope"]["actions"]
            .as_array()
            .unwrap()
            .contains(&json!("ak.reaction.add"))
    );
    assert_eq!(record.requested_scope, Some(requested_agent_scope()));
}

#[test]
fn key_authorize_event_rejects_substituted_raw_authorization_key() {
    let controller = CONTROLLER_CORE;
    let agent = AGENT_CORE;
    let verification_method = "did:web:agent.example#runtime-key-1";
    let service_id = SERVICE_CORE;
    let public_key_digest =
        "sha256:b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092";
    let scope = requested_agent_scope();
    let mut record = pending_pairing_record(
        agent,
        controller,
        scope.clone(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    let mut envelope = key_authorize_envelope(
        &mut record,
        controller,
        agent,
        verification_method,
        public_key_digest,
        service_id,
        scope,
    );
    envelope["payload"]["public_key"]["key"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    let err = ensure_key_authorize_event_matches_request(
        &envelope,
        controller,
        &record,
        agent,
        verification_method,
        public_key_digest,
        service_id,
    )
    .expect_err("authorize_event public key digest must bind the raw authorization key");

    assert_eq!(err.wire_code(), "param_invalid");
    assert!(
        err.message
            .contains("raw key differs from frozen candidate")
    );
}

#[test]
fn pairing_terminal_decision_requires_coverage_and_exact_post_state() {
    let expected = ("key-new".to_owned(), "event-new".to_owned());
    let old = ("key-old".to_owned(), "event-old".to_owned());
    let empty = BTreeSet::new();
    let prior = [old.clone()].into_iter().collect();
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(false, &empty, &expected),
        None
    );
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(false, &prior, &expected),
        None
    );
    let exact = [expected.clone()].into_iter().collect();
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(true, &exact, &expected),
        Some(AgentKeyPairActivationState::Active)
    );
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(true, &empty, &expected),
        Some(AgentKeyPairActivationState::Cancelled),
        "covered then revoked"
    );
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(true, &prior, &expected),
        Some(AgentKeyPairActivationState::Cancelled),
        "covered then replaced"
    );
    let concurrent = [expected.clone(), old].into_iter().collect();
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(true, &concurrent, &expected),
        Some(AgentKeyPairActivationState::Cancelled),
        "an additional accepted key changes the approved authority basis"
    );
}

#[test]
fn accepted_lifecycle_rejects_stale_active_row_without_interlocking_pairing() {
    for accepted in [
        Some(AgentLifecycleState::Paused),
        Some(AgentLifecycleState::Deactivated),
        None,
    ] {
        assert!(
            validate_accepted_agent_action_lifecycle(AgentLifecycleState::Active, accepted)
                .is_err(),
            "a stale active local row cannot override accepted pause/terminal/missing state"
        );
    }
    assert!(
        validate_accepted_agent_action_lifecycle(
            AgentLifecycleState::Active,
            Some(AgentLifecycleState::Active)
        )
        .is_ok()
    );
    assert!(
        validate_accepted_agent_action_lifecycle(
            AgentLifecycleState::Paused,
            Some(AgentLifecycleState::Active)
        )
        .is_err(),
        "pending local pause intent remains a conservative deny"
    );
    let key = ("key".to_owned(), "event".to_owned());
    assert_eq!(
        projected_agent_lifecycle(
            AgentLifecycleState::Active,
            Some(AgentLifecycleState::Paused)
        )
        .unwrap(),
        AgentLifecycleState::Paused
    );
    assert_eq!(
        projected_agent_lifecycle(
            AgentLifecycleState::Active,
            Some(AgentLifecycleState::Deactivated)
        )
        .unwrap(),
        AgentLifecycleState::Deactivated
    );
    assert_eq!(
        projected_agent_lifecycle(
            AgentLifecycleState::Paused,
            Some(AgentLifecycleState::Active)
        )
        .unwrap(),
        AgentLifecycleState::Paused
    );
    let keys = [key.clone()].into_iter().collect();
    assert_eq!(
        pairing_outcome_for_accepted_snapshot(true, &keys, &key),
        Some(AgentKeyPairActivationState::Active),
        "pairing's accepted-key decision is independent of the active-action gate; paused may be ready"
    );
}

struct QualifiedAgentHistoryFixture {
    did: Did,
    initial: arkret_models_identity::ResolutionCommitment,
    controller: DidCoreId,
    realm: RealmId,
    digest: Hash,
    raw: Vec<Value>,
    update_seeds: Vec<[u8; 32]>,
}

impl QualifiedAgentHistoryFixture {
    fn new() -> Self {
        use arkret_signatures::webvh::{
            AgentBindingUpdateInput, AgentInceptionInput, prepare_agent_binding_update,
            prepare_agent_inception,
        };
        let update_seeds: Vec<[u8; 32]> = (0..6).map(|_| rand::random()).collect();
        let public = |index: usize| qualified_agent_update_public(&update_seeds[index]);
        let controller = DidCoreId::new(CONTROLLER_CORE).unwrap();
        let realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [17; 32],
        ));
        let digest = Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        let endpoint = url::Url::parse("https://qualified-agent.example").unwrap();
        let inception = prepare_agent_inception(&AgentInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "qualified-agent",
            controller_principal_id: &controller,
            version_created_at: "2026-07-01T00:00:00Z".parse().unwrap(),
            root_seed: &update_seeds[0],
            next_root_public_key_multibase: &public(1),
        })
        .unwrap();
        let did = Did::new(inception.did.clone()).unwrap();
        let initial = arkret_models_identity::ResolutionCommitment {
            did: did.clone(),
            method_history_head: arkret_canonical::canonical_sha256(&inception.log_entry).unwrap(),
            version_id: inception.version_id,
        };
        let mut raw = vec![inception.log_entry];
        let binding = prepare_agent_binding_update(&AgentBindingUpdateInput {
            did: did.as_str(),
            local_id: "qualified-agent",
            previous_entries: &raw,
            version_created_at: "2026-07-01T00:00:01Z".parse().unwrap(),
            current_root_seed: &update_seeds[1],
            next_root_public_key_multibase: &public(2),
            controller_principal_id: &controller,
            principal_control_realm_id: &realm,
            requested_scope_digest: &digest,
        })
        .unwrap();
        raw.push(binding.log_entry);
        Self {
            did,
            initial,
            controller,
            realm,
            digest,
            raw,
            update_seeds,
        }
    }

    fn append(&mut self, document: Value) {
        let index = self.raw.len();
        let next_public = qualified_agent_update_public(&self.update_seeds[index + 1]);
        let next = arkret_signatures::webvh::prepare_service_rotation(
            &arkret_signatures::webvh::ServiceRotationInput {
                did: self.did.as_str(),
                previous_entries: &self.raw,
                state: &document,
                current_update_seed: &self.update_seeds[index],
                next_update_public_key_multibase: &next_public,
                version_created_at: "2026-07-01T00:00:00Z"
                    .parse::<chrono::DateTime<chrono::Utc>>()
                    .unwrap()
                    + chrono::Duration::seconds(index as i64),
            },
        )
        .unwrap();
        self.raw.push(next.log_entry);
    }

    fn validate_at(&self, at: &str) -> Result<(), AppError> {
        let history = arkret_identity::verify_did_webvh_v1_chain(&self.did, &self.raw).unwrap();
        crate::routing::identity::agent_pcr::validate_agent_binding_history_at(
            &history,
            &self.initial,
            self.controller.as_str(),
            &self.realm,
            &crate::routing::identity::agent_pcr::controller_authorization_ref(&self.did).unwrap(),
            &self.digest,
            at.parse().unwrap(),
        )
    }
}

fn qualified_agent_update_public(seed: &[u8; 32]) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes();
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(&key);
    format!("z{}", bs58::encode(bytes).into_string())
}

#[test]
fn qualified_agent_history_uses_native_accepted_at_and_accepts_sequence_three() {
    let mut fixture = QualifiedAgentHistoryFixture::new();
    assert!(fixture.validate_at("2026-07-01T00:00:00.999Z").is_err());
    fixture.validate_at("2026-07-01T00:00:01Z").unwrap();
    fixture.append(fixture.raw[1]["state"].clone());
    fixture.validate_at("2026-07-01T00:00:02Z").unwrap();
    fixture.validate_at("2026-07-01T00:00:01.999Z").unwrap();
}

#[test]
fn qualified_agent_history_rejects_all_changed_create_locked_fields() {
    for (field, replacement) in [
        (
            "realm_id",
            Value::String(
                RealmId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [18; 32],
                ))
                .to_string(),
            ),
        ),
        (
            "controller_did",
            Value::String("ak:did_core:web:other-controller.example".into()),
        ),
        (
            "authorization_ref",
            Value::String("did:web:other-controller.example#managed-controller".into()),
        ),
        (
            "requested_scope_digest",
            Value::String(format!("sha256:{}", "b".repeat(64))),
        ),
    ] {
        let mut fixture = QualifiedAgentHistoryFixture::new();
        let mut document = fixture.raw[1]["state"].clone();
        document["service"][2]["serviceEndpoint"][field] = replacement;
        fixture.append(document);
        assert!(
            fixture.validate_at("2026-07-01T00:00:02Z").is_err(),
            "changed {field}"
        );
        // A later invalid binding does not rewrite previously accepted time.
        fixture.validate_at("2026-07-01T00:00:01Z").unwrap();
    }
}

#[test]
fn qualified_agent_history_rejects_binding_removal_and_change_then_restore() {
    let mut removed = QualifiedAgentHistoryFixture::new();
    let mut document = removed.raw[1]["state"].clone();
    document["service"].as_array_mut().unwrap().pop();
    removed.append(document);
    assert!(removed.validate_at("2026-07-01T00:00:02Z").is_err());

    let mut restored = QualifiedAgentHistoryFixture::new();
    let original = restored.raw[1]["state"].clone();
    let mut changed = original.clone();
    changed["service"][2]["serviceEndpoint"]["requested_scope_digest"] =
        Value::String(format!("sha256:{}", "b".repeat(64)));
    restored.append(changed);
    restored.append(original);
    assert!(restored.validate_at("2026-07-01T00:00:03Z").is_err());
}

#[test]
fn qualified_agent_history_rejects_substituted_genesis_pin_and_private_scope_digest() {
    let mut fixture = QualifiedAgentHistoryFixture::new();
    fixture.initial.method_history_head = format!("sha256:{}", "0".repeat(64));
    assert!(fixture.validate_at("2026-07-01T00:00:01Z").is_err());
    let mut fixture = QualifiedAgentHistoryFixture::new();
    fixture.digest = Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap();
    assert!(fixture.validate_at("2026-07-01T00:00:01Z").is_err());
}

#[test]
fn qualified_agent_history_rejects_unverified_native_signature() {
    let mut fixture = QualifiedAgentHistoryFixture::new();
    fixture.raw[1]["state"]["service"][2]["serviceEndpoint"]["requested_scope_digest"] =
        Value::String(format!("sha256:{}", "b".repeat(64)));
    assert!(arkret_identity::verify_did_webvh_v1_chain(&fixture.did, &fixture.raw).is_err());
}

#[tokio::test]
async fn qualified_agent_scope_rejects_service_row_without_accepted_pcr_source() {
    let state = service_pairing_test_state();
    let account = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        state.service_core_id(),
    );
    save_service_pairing_controller(&state, account.clone()).await;
    let mut record = pending_pairing_record(
        AGENT_CORE,
        CONTROLLER_CORE,
        requested_agent_scope(),
        "01234567",
        "2999-01-01T00:00:00.000Z",
    );
    record.provision_event_refs = Some(json!({
        "controller_authority": account,
        "pcr_genesis_accepted": true,
        "did_binding_accepted": true,
    }));
    let digest =
        crate::routing::identity::agent_pcr::requested_scope_digest_for_record(&record).unwrap();
    assert!(
        crate::routing::identity::agent_pcr::validate_agent_requested_scope_binding_at(
            &state,
            &record,
            &digest,
            chrono::Utc::now(),
        )
        .await
        .is_err()
    );
}

/// Native imported source fixture for vault I/O tests. The Agent history and
/// disclosure signature are genuinely verified; the two source refs are
/// structural imports, not a claim of full pairing HTTP admission.
pub(super) fn imported_scope_custody_fixture(
    service_id: &str,
) -> (
    AgentKeyPairRequestBody,
    coland_storage::AgentScopeAcceptedBinding,
    String,
) {
    use arkret_signatures::webvh::{AgentBindingUpdateInput, prepare_agent_binding_update};
    let mut fixture = QualifiedAgentHistoryFixture::new();
    let method = format!("{}#runtime", fixture.did);
    let mut command = key_pair_request_body(fixture.did.as_str(), &method, service_id);
    let controller_account = arkret_wire::AccountId::new(
        fixture.controller.clone(),
        DidCoreId::new(service_id).unwrap(),
    );
    let disclosure = &mut command.requested_scope_disclosure;
    disclosure.challenge =
        arkret_wire::NonEmptyString::new(command.pairing_request_id.as_str()).unwrap();
    disclosure.request_id = arkret_wire::RequestId::new(format!(
        "ak:request:{}",
        command
            .pairing_request_id
            .as_str()
            .strip_prefix("agent_pairing_request:")
            .unwrap()
    ))
    .unwrap();
    let digest = arkret_signatures::agent::agent_requested_scope_digest(
        &disclosure.agent_id,
        &disclosure.controller_principal_id,
        &disclosure.requested_scope,
    )
    .unwrap();
    fixture.digest = digest.clone();
    fixture.raw.truncate(1);
    let binding = prepare_agent_binding_update(&AgentBindingUpdateInput {
        did: fixture.did.as_str(),
        local_id: "qualified-agent",
        previous_entries: &fixture.raw,
        version_created_at: "2026-07-01T00:00:01Z".parse().unwrap(),
        current_root_seed: &fixture.update_seeds[1],
        next_root_public_key_multibase: &qualified_agent_update_public(&fixture.update_seeds[2]),
        controller_principal_id: &fixture.controller,
        principal_control_realm_id: &fixture.realm,
        requested_scope_digest: &digest,
    })
    .unwrap();
    fixture.raw.push(binding.log_entry);
    fixture.validate_at("2026-07-06T00:00:01Z").unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    disclosure.proofs[0].payload_digest = disclosure.payload_digest().unwrap();
    let transcript = disclosure
        .canonical_proof_binding_bytes(&disclosure.proofs[0])
        .unwrap();
    disclosure.proofs[0].jws =
        arkret_signatures::proof::sign_ed25519_detached_jws(&key, &transcript).unwrap();
    arkret_signatures::proof::verify_ed25519_detached_jws_payload_proof(
        &disclosure.proofs[0],
        &transcript,
        &arkret_signatures::proof::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    let event = &mut command.authorize_event.event;
    event.realm_id = fixture.realm.clone();
    event.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: fixture.realm.clone(),
    };
    event.actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        disclosure.agent_id.clone(),
        controller_account.station_id.clone(),
    ));
    event.executed_by = Some(arkret_wire::ActorId::account(controller_account.clone()));
    event.event_id = event
        .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let reference = |seed: u8| arkret_wire::CommittedEventRef {
        event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]),
        commit_id: arkret_wire::RealmCommitId::from_digest([seed; 32]),
        stream_ref: arkret_wire::CommitStreamRef::Realm {
            realm_id: fixture.realm.clone(),
        },
        stream_position: 0,
    };
    let accepted = coland_storage::AgentScopeAcceptedBinding {
        controller_account,
        initial_resolution: fixture.initial,
        binding_resolution: arkret_models_identity::ResolutionCommitment {
            did: fixture.did,
            version_id: binding.version_id,
            method_history_head: arkret_canonical::canonical_sha256(&fixture.raw[1]).unwrap(),
        },
        provision_ref: reference(92),
        pcr_genesis_ref: reference(93),
        requested_scope_digest: digest,
        verified_at: "2026-07-06T00:00:01Z".parse().unwrap(),
    };
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &command.authorize_event.event,
        )
        .unwrap();
    let runtime_binding =
        arkret_models_collaboration::agent_scope::agent_runtime_key_binding_digest(
            &payload.agent_id,
            &command.pairing_request_id,
            &payload.verification_method,
            &payload.public_key,
            payload.runtime_attestation.as_ref(),
        )
        .unwrap();
    (command, accepted, runtime_binding.to_string())
}

#[test]
fn agent_get_response_body_serializes_closed_0940_projection_kinds() {
    use arkret_models_collaboration::agent_operations::{
        AgentControllerProjectionKind, AgentControllerView, AgentGetResponseBody,
        AgentIssuerProjectionKind, AgentIssuerView, AgentRuntimeSelfProjectionKind,
        AgentRuntimeSelfView, AgentVerifiedBirth,
    };

    let mut record = agent_record(AGENT_CORE, CONTROLLER_CORE);
    record.display_name = Some("Summary Assistant".to_owned());
    record.agent_slug = Some("summary".to_owned());
    record.requested_scope = Some(requested_agent_scope());
    let controller_account_id = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        crate::test_event::station_id(),
    );
    let agent_account_id = arkret_wire::AccountId::new(
        DidCoreId::new(AGENT_CORE).unwrap(),
        crate::test_event::station_id(),
    );
    let realm_id = RealmId::new(record.principal_control_realm_id.clone()).unwrap();
    let control_commit_id = arkret_wire::RealmCommitId::from_digest([42; 32]);
    let key_state = agent_key_state_from_record(
        &record,
        controller_account_id.clone(),
        Vec::new(),
        AgentRuntimeState::Ready,
        control_commit_id.clone(),
    )
    .unwrap();

    let controller_body = AgentGetResponseBody::Controller(AgentControllerView {
        projection_kind: AgentControllerProjectionKind::Controller,
        agent: agent_projection_from_record(&record, AgentRuntimeState::Ready),
        grants: Vec::new(),
        key_state,
    });
    let controller_json = serde_json::to_value(&controller_body).unwrap();
    assert_eq!(controller_json["projection_kind"], "controller");
    assert_eq!(controller_json["agent"]["agent_id"], AGENT_CORE);

    let method = arkret_wire::DidUrl::new(format!("{AGENT_DID}#runtime-1")).unwrap();
    let auth_event_ref = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    let seed = [55; 32];
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let key_b64 = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        signing_key.verifying_key().as_bytes(),
    ))
    .unwrap();
    let jwk = arkret_signatures::jwk::JsonWebKey::ed25519(key_b64);
    let evidence =
        arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
            DidCoreId::new(AGENT_CORE).unwrap(),
            method.clone(),
            serde_json::from_value(serde_json::to_value(jwk).unwrap()).unwrap(),
            control_commit_id.clone(),
            chrono::Utc::now(),
        )
        .unwrap();
    let evidence_ref = evidence.signer_evidence_ref().unwrap();
    let compact_evidence =
        arkret_models_collaboration::agent_operations::KeyStateCurrentSignerEvidence {
            signer_resolution_evidence_ref: evidence_ref.clone(),
            authenticated_signer_evidence: evidence,
        };

    let runtime_self_body = AgentGetResponseBody::RuntimeSelf(AgentRuntimeSelfView {
        projection_kind: AgentRuntimeSelfProjectionKind::RuntimeSelf,
        agent_account_id: agent_account_id.clone(),
        principal_control_realm_id: realm_id.clone(),
        verification_method: method,
        authorized_event_ref: auth_event_ref.clone(),
        current_signer_evidence: compact_evidence.clone(),
        signer_resolution_evidence_ref: evidence_ref.clone(),
    });
    let runtime_self_json = serde_json::to_value(&runtime_self_body).unwrap();
    assert_eq!(runtime_self_json["projection_kind"], "runtime_self");
    assert!(runtime_self_json.get("key_state").is_none());
    assert!(runtime_self_json.get("grants").is_none());

    let mut auth_event = crate::test_event::raw_event(
        arkret_wire::EventKind::AgentKeyAuthorize.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        DidCoreId::new(AGENT_CORE).unwrap(),
        0,
        arkret_identifiers::Hlc::new("019041000000-0000-aabbccdd").unwrap(),
        json!({"ok": true}),
    )
    .unwrap();
    auth_event.event_id = auth_event_ref.clone();
    let sample_hash = |seed: u8| {
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&seed).unwrap()).unwrap()
    };
    let commit = arkret_wire::RealmCommit {
        commit_id: control_commit_id.clone(),
        realm_id: realm_id.clone(),
        stream_ref: arkret_wire::CommitStreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        stream_position: 1,
        previous_commit_ref: Some(arkret_wire::RealmCommitId::from_digest([1; 32])),
        governance_generation: 0,
        event_ref: auth_event_ref.clone(),
        authority_ref: arkret_wire::RealmCommitAuthorityRef::GenesisOrChangeEvent(
            auth_event_ref.clone(),
        ),
        committed_at: chrono::Utc::now(),
        producer_signer_fact_digest: Some(sample_hash(9)),
        signature: arkret_wire::DetachedObjectSignature {
            context: arkret_wire::DetachedSignatureContext::RealmCommit,
            signature_algorithm: arkret_wire::DetachedSignatureAlgorithm::Ed25519,
            verification_method: arkret_wire::DidUrl::new(
                "did:web:station.example#notary-key".to_owned(),
            )
            .unwrap(),
            signed_digest: sample_hash(8),
            created_at: chrono::Utc::now(),
            signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
        },
    };
    let issuer_body = AgentGetResponseBody::Issuer(AgentIssuerView {
        projection_kind: AgentIssuerProjectionKind::Issuer,
        agent_account_id,
        controller_account_id,
        principal_control_realm_id: realm_id,
        control_commit_id,
        lifecycle: AgentLifecycleState::Active,
        current_key_authorization: Box::new(arkret_wire::CommittedEventView::Full(
            arkret_wire::CommittedEventFullView {
                commit,
                event: auth_event,
            },
        )),
        current_signer_evidence: compact_evidence,
        signer_resolution_evidence_ref: evidence_ref,
        verified_birth: AgentVerifiedBirth {
            provision_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [11; 32],
            ),
            genesis_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [12; 32],
            ),
            requested_scope_digest: sample_hash(13),
        },
    });
    let issuer_json = serde_json::to_value(&issuer_body).unwrap();
    assert_eq!(issuer_json["projection_kind"], "issuer");
    assert!(issuer_json.get("key_state").is_none());
}

#[test]
fn agent_runtime_key_claim_verifies_pop_and_rejects_outer_expected_commit_id() {
    let station_id = crate::test_event::station_id();
    let agent_account_id =
        arkret_wire::AccountId::new(DidCoreId::new(AGENT_CORE).unwrap(), station_id.clone());
    let controller_account_id =
        arkret_wire::AccountId::new(DidCoreId::new(CONTROLLER_CORE).unwrap(), station_id);
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [21; 32],
    ));
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
    let now = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
        &signing_key,
        agent_account_id.clone(),
        controller_account_id,
        realm_id.clone(),
        None,
        now,
        now + chrono::Duration::seconds(300),
    )
    .unwrap();
    let (raw_pk, _) =
        arkret_signatures::agent::verify_agent_runtime_key_claim(&claim, now).unwrap();
    assert_eq!(raw_pk, signing_key.verifying_key().to_bytes());

    let authorize_event = crate::test_event::raw_event(
        arkret_wire::EventKind::AgentKeyAuthorize.as_str(),
        arkret_wire::ScopeRef::Realm { realm_id },
        DidCoreId::new(AGENT_CORE).unwrap(),
        0,
        arkret_identifiers::Hlc::new("019041000000-0000-aabbccdd").unwrap(),
        json!({"ok": true}),
    )
    .unwrap();
    let mut submission_json = serde_json::to_value(
        arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(authorize_event, claim),
    )
    .unwrap();
    assert!(
        serde_json::from_value::<arkret_wire::EventAdmissionSubmission>(submission_json.clone())
            .is_ok()
    );
    submission_json["expected_commit_id"] =
        json!(arkret_wire::RealmCommitId::from_digest([99; 32]));
    assert!(
        serde_json::from_value::<arkret_wire::EventAdmissionSubmission>(submission_json).is_err(),
        "outer expected_commit_id must be rejected on AgentKeyAuthorize EventAdmissionSubmission"
    );
}

use super::*;

const AGENT_CORE: &str = "ak:did_core:web:agent.example";
const AGENT_DID: &str = "did:web:agent.example";
const CONTROLLER_CORE: &str = "ak:did_core:web:controller.example";
const SERVICE_CORE: &str = "ak:did_core:webvh:z2dmjYwAPJzv5CZsnAzt8auVZRn1GfuxhpK2t3Q3K3rj4B1x";

fn controller_service_test_state() -> AppState {
    AppState::new(crate::config::AppConfig::test_default(), None)
}

async fn save_controller_service_controller(state: &AppState, account_id: arkret_wire::AccountId) {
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
            created_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .unwrap();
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
    let state = controller_service_test_state();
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
    let state = controller_service_test_state();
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
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            source_service_id,
            destination_service_id,
            source_trust_domain,
            destination_trust_domain,
            operation,
            key_id,
            &[3; 32],
            if key_id.ends_with("#service-key") {
                &[4; 32]
            } else {
                &[3; 32]
            },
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
    assert!(
        validate(
            "ak:did_core:web:issuer.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:issuer.example#dedicated-2026",
        )
        .is_ok()
    );
    assert_eq!(
        validate(
            "ak:did_core:web:station.example",
            "ak:did_core:web:station.example",
            "ak:trust_domain:authority.example",
            "ak:trust_domain:station.example",
            GET_AGENT_SERVICE_OPERATION,
            "did:web:station.example#service-key",
        )
        .unwrap_err()
        .http_status(),
        StatusCode::NOT_FOUND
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
            arkret_wire::ServiceOperationId::SELF_AGENT_READ_LIST_V1,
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
        issuer_clock: None,
        session_grant: None,
        expires_at: now() + jiff::SignedDuration::from_mins(5),
        created_at: now(),
        revoked_at: None,
    }
}

fn agent_record(agent_id: &str, controller_principal_id: &str) -> AgentPrincipalRecord {
    let created_at = "2026-06-11T00:00:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixture timestamp");
    let mut record = AgentPrincipalRecord::new(
        agent_id.to_owned(),
        controller_principal_id.to_owned(),
        "ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M".to_owned(),
        AgentLifecycleState::Active,
        created_at,
    );
    record.display_name = Some("Test Agent".to_owned());
    record.provision_event_refs = Some(json!({ "did_binding_accepted": true }));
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
#[test]
fn agent_id_is_core_did_not_agent_typed_id() {
    validate_agent_id(AGENT_CORE).expect("Core DID-as-id must be accepted");
    assert!(validate_agent_id("ak:agent_principal:01999999-0000-7000-8000-00000000a001").is_err());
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
        grants: Vec::new().into(),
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
fn agent_key_state_projects_control_commit_id() {
    let mut record = agent_record(AGENT_CORE, CONTROLLER_CORE);
    record.requested_scope = Some(requested_agent_scope());
    let control_commit_id = arkret_wire::StreamCommitId::from_digest([42; 32]);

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
    assert_eq!(
        serde_json::to_value(key_state.requested_scope).unwrap(),
        requested_agent_scope()
    );
}

#[test]
fn accepted_lifecycle_rejects_stale_active_row() {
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
}

#[tokio::test]
async fn qualified_agent_scope_rejects_service_row_without_accepted_pcr_source() {
    let state = controller_service_test_state();
    let account = arkret_wire::AccountId::new(
        DidCoreId::new(CONTROLLER_CORE).unwrap(),
        state.service_core_id(),
    );
    save_controller_service_controller(&state, account.clone()).await;
    let mut record = agent_record(AGENT_CORE, CONTROLLER_CORE);
    record.requested_scope = Some(requested_agent_scope());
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
            arkret_canonical::Timestamp::now(),
        )
        .await
        .is_err()
    );
}

#[test]
fn agent_get_response_body_serializes_closed_0940_projection_kinds() {
    use arkret_models_collaboration::agent_operations::{
        AgentControllerProjectionKind, AgentControllerView, AgentGetResponseBody,
        AgentIssuerProjectionKind, AgentIssuerView, AgentRuntimeSelfView, AgentVerifiedBirth,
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
    let control_commit_id = arkret_wire::StreamCommitId::from_digest([42; 32]);
    let key_state = agent_key_state_from_record(
        &record,
        controller_account_id.clone(),
        Vec::new(),
        AgentRuntimeState::Ready,
        control_commit_id.clone(),
    )
    .unwrap();

    let controller_body = AgentGetResponseBody::Controller(Box::new(AgentControllerView {
        projection_kind: AgentControllerProjectionKind::Controller,
        agent: agent_projection_from_record(&record, AgentRuntimeState::Ready),
        grants: Vec::new().into(),
        key_state: Box::new(key_state),
    }));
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
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
    let compact_evidence =
        arkret_models_collaboration::agent_operations::KeyStateCurrentSignerEvidence {
            authenticated_signer_evidence: evidence,
        };

    // A compact session coordinate is no longer a runtime self-check.
    let incomplete = serde_json::json!({
        "projection_kind":"runtime_self",
        "agent_account_id":agent_account_id,
        "principal_control_realm_id":realm_id,
        "verification_method":method,
        "authorized_event_id":auth_event_ref,
        "current_signer_evidence":compact_evidence,
    });
    assert!(serde_json::from_value::<AgentRuntimeSelfView>(incomplete).is_err());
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
    let commit = arkret_wire::StreamCommit {
        commit_id: control_commit_id.clone(),

        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        stream_position: 1,
        previous_commit_ref: Some(arkret_wire::StreamCommitId::from_digest([1; 32])),
        governance_generation: 0,
        event_ref: auth_event_ref.clone(),
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            auth_event_ref.clone(),
        ),
        committed_at: arkret_canonical::Timestamp::now(),
        producer_signer_fact_digest: Some(sample_hash(9)),
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new(
                "did:web:station.example#station-signing".to_owned(),
            )
            .unwrap(),
            created_at: arkret_canonical::Timestamp::now(),
            signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
        },
    };
    let issuer_body = AgentGetResponseBody::Issuer(Box::new(AgentIssuerView {
        projection_kind: AgentIssuerProjectionKind::Issuer,
        agent_account_id,
        controller_account_id,
        principal_control_realm_id: realm_id,
        control_commit_id,
        lifecycle: AgentLifecycleState::Active,
        current_key_authorization: Some(Box::new(arkret_wire::CommittedEventView::Full(
            arkret_wire::CommittedEventFullView {
                commit,
                event: auth_event,
            },
        ))),
        current_signer_evidence: Some(compact_evidence),
        current_effective_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
        ),
        evaluated_authorization: None,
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
    }));
    let issuer_json = serde_json::to_value(&issuer_body).unwrap();
    assert_eq!(issuer_json["projection_kind"], "issuer");
    assert!(issuer_json.get("signer_resolution_evidence_ref").is_none());
    assert!(
        issuer_json["current_signer_evidence"]
            .get("authenticated_signer_evidence")
            .is_some()
    );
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
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
        &signing_key,
        agent_account_id.clone(),
        controller_account_id,
        realm_id.clone(),
        now,
        now + jiff::SignedDuration::from_secs(300),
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
        json!(arkret_wire::StreamCommitId::from_digest([99; 32]));
    assert!(
        serde_json::from_value::<arkret_wire::EventAdmissionSubmission>(submission_json).is_err(),
        "outer expected_commit_id must be rejected on AgentKeyAuthorize EventAdmissionSubmission"
    );
}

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
        AgentRuntimeSelfView,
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

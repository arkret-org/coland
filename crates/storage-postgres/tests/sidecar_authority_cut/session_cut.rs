use super::*;

pub(super) fn content_session_request(
    fixture: &OwnedConsumerFixture,
    strand: Option<arkret_wire::StrandId>,
) -> coland_storage::AgentSessionAuthorityRequest {
    let agent = &fixture.agents[0];
    coland_storage::AgentSessionAuthorityRequest {
        issuance_budget: None,
        approval_evidence_refs: Vec::new(),
        agent_account_id: agent.account.clone(),
        controller_account_id: fixture.controller.history.account.clone(),
        agent_key_authorization_ref: agent.endpoint.authorization_ref.event_id.clone(),
        verification_method: agent.endpoint.verification_method.clone(),
        intent_digest: arkret_wire::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        requested_scope: vec![arkret_wire::CapabilityActionId::EVENT_READ.to_owned()],
        resource_scope: serde_json::from_value(match strand {
            Some(strand) => serde_json::json!({"realm_ids":[],"strand_ids":[strand],"track_names":[]}),
            None => serde_json::json!({"realm_ids":[fixture.head.event.require_realm_id().expect("Realm fixture")],"strand_ids":[],"track_names":[]}),
        }).unwrap(),
    }
}

pub(super) async fn content_session_source(
    pool: &coland_storage_postgres::PgPool,
    request: &coland_storage::AgentSessionAuthorityRequest,
) -> coland_storage::PersistenceResult<coland_storage::AgentSessionAuthorityView> {
    use coland_storage::CapabilityGrantCurrentStateStore;
    coland_storage_postgres::PgCapabilityGrantCurrentStateStore { pool: pool.clone() }
        .agent_session_authority(request, arkret_canonical::Timestamp::now())
        .await
}

pub(super) async fn expect_content_session_current_denial(
    pool: &coland_storage_postgres::PgPool,
    request: &coland_storage::AgentSessionAuthorityRequest,
) {
    let denied = content_session_source(pool, request).await.unwrap();
    assert!(denied.matches_request(request));
    assert!(denied.granted_scope.is_empty());
    assert!(!denied.approval_required);
    assert!(denied.capability_grant_refs.is_empty());
    assert!(denied.realm_ids.is_empty());
    assert!(denied.strand_ids.is_empty());
    assert!(denied.allowed_tracks.is_empty());
    assert!(denied.allowed_data_labels.is_empty());
    assert!(denied.allowed_endpoints.is_empty());
    assert!(denied.policy_refs.is_empty());
}

/// Eligibility and its incarnation come from accepted project membership.
pub(super) async fn project_agent_change(
    pool: &coland_storage_postgres::PgPool,
    previous: &coland_storage::AuthorityCommitTransaction,
    controller: &AccountId,
    agent: &AccountId,
    controller_join: Option<&arkret_wire::EventId>,
    at: arkret_canonical::Timestamp,
) -> coland_storage::EventCommitRequest {
    let mut payload = serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"});
    if let Some(join) = controller_join {
        payload["realm_id"] = serde_json::json!(previous.event.require_realm_id().unwrap());
        payload["membership"] = serde_json::json!("join");
        payload["agent_controller_binding"] = serde_json::json!({"controller_account_id":controller,"controller_membership_generation_event_id":join});
    }
    let request = ordinary_realm::next_request(
        previous,
        EventKind::MemberState,
        &controller.principal_id,
        payload,
        at.max(previous.commit.committed_at) + jiff::SignedDuration::from_millis(1),
    );
    let request = Box::pin(ordinary_realm::source_request(pool, request)).await;
    fixture_commit_step(pool, request.clone()).await.unwrap();
    request
}

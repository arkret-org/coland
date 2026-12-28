use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyScope,
};
use arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload;
use arkret_wire::{CapabilityActionId, ServiceOperationId};
use coland_storage::{
    AgentSessionAuthorityRequest, AuthorityCommitTransaction, CapabilityGrantCurrentStateStore,
};

use super::*;

#[tokio::test]
async fn private_reply_uses_current_controller_key_and_source_project_after_consume() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::PrivateWrite)
    }))
    .await;
}

#[tokio::test]
async fn native_private_reply_needs_no_project_context_attachment() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::NativePrivateWrite)
    }))
    .await;
}

fn reply_actions() -> Vec<String> {
    arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        CapabilityActionId::SIDECAR_WRITE,
    ])
    .unwrap()
}

/// The immutable provision has already been accepted with the read-only scope.
/// Only the controller's subsequent signed key authorization adds this action.
pub(super) fn enable_reply(scope: &mut AgentKeyScope) {
    assert!(
        !scope
            .actions
            .iter()
            .any(|action| action == CapabilityActionId::SIDECAR_WRITE)
    );
    scope.actions.extend(reply_actions());
    scope.actions =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(&scope.actions).unwrap();
    scope.resources.push(
        serde_json::from_value(serde_json::json!({
            "kind": "operation", "operation": ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        }))
        .unwrap(),
    );
}

pub(super) fn issue_request(
    owner: &AccountId,
    agent: &AccountId,
    project: &RealmId,
    authorization: &arkret_wire::Event,
) -> AgentSessionAuthorityRequest {
    let key = AgentKeyAuthorizePayload::try_from(authorization).unwrap();
    assert_eq!(authorization.actual_signer().as_account_id(), Some(owner));
    assert_eq!(&key.agent_id, &agent.principal_id);
    AgentSessionAuthorityRequest {
        issuance_budget: None,
        approval_evidence_refs: Vec::new(),
        agent_account_id: agent.clone(),
        controller_account_id: owner.clone(),
        agent_key_authorization_ref: authorization.event_id.clone(),
        verification_method: key.public_key.verification_method,
        intent_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(authorization).unwrap(),
        )
        .unwrap(),
        requested_scope: reply_actions(),
        resource_scope: serde_json::from_value(serde_json::json!({
            "realm_ids": [project], "strand_ids": [], "track_names": [],
        }))
        .unwrap(),
    }
}

pub(super) async fn check_consumed(
    pool: &coland_storage_postgres::PgPool,
    issue: &AgentSessionAuthorityRequest,
    main: &arkret_wire::StrandId,
    permission: &AuthorityCommitTransaction,
    add: &AuthorityCommitTransaction,
) {
    let store = coland_storage_postgres::PgCapabilityGrantCurrentStateStore { pool: pool.clone() };
    assert!(store.home_content_queries(issue).await.unwrap().is_none());
    let allowed = content_session_source(pool, issue).await.unwrap();
    assert!(allowed.matches_request(issue));
    assert_eq!(allowed.granted_scope, issue.requested_scope);
    assert_eq!(allowed.realm_ids, issue.resource_scope.realm_ids);
    assert!(allowed.strand_ids.is_empty());
    assert!(allowed.capability_grant_refs.is_empty());
    assert!(!allowed.approval_required);

    // Both the private Realm and its actual current main Strand resolve to S.
    // Neither is the source project, even with a fully effective runtime.
    let private = add.event.require_realm_id().unwrap();
    assert_ne!(issue.resource_scope.realm_ids[0], private);
    for selector in [
        serde_json::json!({"realm_ids":[private], "strand_ids":[], "track_names":[]}),
        serde_json::json!({"realm_ids":[], "strand_ids":[main], "track_names":[]}),
    ] {
        let mut wrong = issue.clone();
        wrong.resource_scope = serde_json::from_value(selector).unwrap();
        let error = store
            .home_content_queries(&wrong)
            .await
            .err()
            .expect("private selector accepted");
        assert_eq!(
            error.conflict_code(),
            Some(coland_storage::ConflictCode::CapabilityDenied)
        );
        expect_content_session_current_denial(pool, &wrong).await;
    }
    let mut wrong = issue.clone();
    wrong.verification_method = permission.commit.signature.verification_method.clone();
    assert_ne!(issue.verification_method, wrong.verification_method);
    assert!(content_session_source(pool, &wrong).await.is_err());

    // Withdraw only reply permission using the accepted revision and the same
    // generation. Neither key turnover nor a missing consume can explain denial.
    assert_eq!(permission.event.kind, EventKind::SidecarPermissionSet);
    let mut payload: SidecarPermissionSetPayload =
        serde_json::from_value(serde_json::to_value(&permission.event.payload).unwrap()).unwrap();
    assert!(payload.reply_allowed);
    payload.reply_allowed = false;
    payload.expected_commit_id = Some(permission.commit.commit_id.clone());
    crate::welcome_cases::submit_reply_permission(
        pool,
        add,
        permission.event.scope_ref.clone(),
        permission.event.actor_id.clone(),
        payload,
    )
    .await;
    expect_content_session_current_denial(pool, issue).await;
}

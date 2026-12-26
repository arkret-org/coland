//! Verify detached management votes at the exact business admission cut.
use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::operation_wire::{
    AgentPolicyOperation, AgentPolicyTarget, ManagementReviewRequirement, Policy,
};
use arkret_wire::{
    AccountId, ActorId, Event, EventKind, ManagementOperation, PolicyEffect, ScopeRef,
};
mod candidate;
use candidate::ManagementCandidate;
use coland_storage::{ApprovalHistoricalMethod, PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

pub(crate) mod applet;
use crate::management_review_pins as evidence;

fn refused(code: &str, detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("{code}: {detail}"))
}
fn invalid(e: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(e.to_string())
}
fn hidden() -> PersistenceError {
    PersistenceError::NotFound("management review not found".into())
}

#[derive(QueryableByName)]
struct JsonRow {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}

type PolicyRequirement = (arkret_wire::PolicyId, ManagementReviewRequirement);
struct ApprovalCut<'a> {
    candidate: ManagementCandidate<'a>,
    revisions: Value,
    requirements: Vec<PolicyRequirement>,
    issued_at: Timestamp,
    expires_at: Timestamp,
}
fn pinned_policy<'a>(
    pins: &'a Value,
    expected_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<&'a str> {
    pinned_policy_with_missing(pins, expected_commit_id, || {
        refused("signature_invalid", "management Policy revision differs")
    })
}

fn pinned_policy_for_observation<'a>(
    pins: &'a Value,
    expected_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<&'a str> {
    pinned_policy_with_missing(pins, expected_commit_id, || {
        refused("approval_required", "approval Policy is no longer current")
    })
}

fn pinned_policy_with_missing<'a>(
    pins: &'a Value,
    expected_commit_id: &arkret_wire::StreamCommitId,
    missing: impl FnOnce() -> PersistenceError,
) -> PersistenceResult<&'a str> {
    let mut matches = pins["policy_revisions"]
        .as_array()
        .ok_or_else(hidden)?
        .iter()
        .filter(|pin| pin["current_commit_id"].as_str() == Some(expected_commit_id.as_str()));
    let pin = matches.next().ok_or_else(missing)?;
    if matches.next().is_some() {
        return Err(refused(
            "signature_invalid",
            "ambiguous management Policy revision",
        ));
    }
    pin["policy_id"].as_str().ok_or_else(hidden)
}

/// The Agent Event branch retains its original controller and ownership rules.
/// Applet creation uses its actual operation candidate in the sibling module.
fn target<'a>(
    request: &ManagementCandidate<'a>,
) -> PersistenceResult<(&'a Event, AccountId, AccountId)> {
    request.validate().map_err(invalid)?;
    let event = request.event;
    arkret_event_draft::validate_event_for_submit(event).map_err(invalid)?;
    event
        .verify_event_id_matches_content_with_digest_suite(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .digest_suite_code()
                .digest_suite(),
        )
        .map_err(invalid)?;
    if request.effective_scope != event.scope_ref
        || request.effective_scope
            != (ScopeRef::Realm {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
        || event.executed_by.is_some()
        || request.requester_actor_id != event.actor_id
    {
        return Err(refused(
            "capability_denied",
            "review target must retain its exact controller, producer and Realm scope",
        ));
    }
    let controller = event.actor_id.as_account_id().ok_or_else(hidden)?.clone();
    let agent = match (request.management_operation, &event.kind) {
        (ManagementOperation::Join, EventKind::MemberState) => {
            let payload: arkret_models_kernel::governance::membership_invite::MembershipPayload =
                serde_json::from_value(json!(&event.payload)).map_err(invalid)?;
            let binding = payload
                .agent_controller_binding
                .as_ref()
                .ok_or_else(hidden)?;
            if payload.membership
                != arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join
                || binding.controller_account_id != controller
                || binding.controller_terminal_event_ref.is_some()
                || payload.membership_cause.is_some()
            {
                return Err(refused(
                    "capability_denied",
                    "review target is not an original controller Agent join",
                ));
            }
            payload
                .member_id
                .as_account_id()
                .ok_or_else(hidden)?
                .clone()
        }
        (ManagementOperation::Publish, EventKind::AgentInteractionSet) => {
            let payload: arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload = serde_json::from_value(json!(&event.payload)).map_err(invalid)?;
            if event.actor_id.as_account_id() != Some(&controller)
                || payload.interaction_mode
                    != arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public
            {
                return Err(refused(
                    "capability_denied",
                    "review target is not an original public intent",
                ));
            }
            payload.agent_account_id
        }
        _ => {
            return Err(refused(
                "unsupported_feature",
                "review target has no implemented management consumer",
            ));
        }
    };
    if agent == controller || agent.station_id != controller.station_id {
        return Err(refused(
            "capability_denied",
            "Agent review requires complete same-Station ownership",
        ));
    }
    Ok((event, controller, agent))
}

fn beneficiary(request: &ManagementCandidate<'_>) -> PersistenceResult<ActorId> {
    if applet::creation(request) {
        applet::beneficiary(request)
    } else if applet::native_event(request) {
        Ok(applet::event_target(request)?.actor_id.clone())
    } else {
        Ok(ActorId::account(target(request)?.2))
    }
}
/// The SDK evaluator remains the effect authority. This narrow supported
/// matcher selects *all* highest-priority review requirements of each Policy.
fn requirements(
    policies: &[Policy],
    event: &Event,
    controller: &AccountId,
    agent: &AccountId,
    operation: ManagementOperation,
    at: Timestamp,
) -> PersistenceResult<Vec<PolicyRequirement>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_kernel::governance::operation_wire::{
        PolicyResourceKind, PolicyResourceSelector,
    };
    let operation = match operation {
        ManagementOperation::Join => AgentPolicyOperation::Join,
        ManagementOperation::Publish => AgentPolicyOperation::Publish,
        _ => return Err(hidden()),
    };
    let resources = [PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: Some(event_realm_id.clone()),
        resource_ref: Some(event_realm_id.to_string()),
    }];
    let context = arkret_policy::agent_management::AgentManagementContext {
        realm_id: &event_realm_id,
        ownership: Some((controller, agent)),
        operation,
        content_action: None,
        resources: Some(&resources),
        at,
    };
    match arkret_policy::agent_management::evaluate_agent_management(Some(policies), &context)
        .map_err(invalid)?
    {
        PolicyEffect::Deny | PolicyEffect::Quarantine => {
            return Err(refused(
                "capability_denied",
                "management Policy rejects the candidate",
            ));
        }
        PolicyEffect::Allow => return Ok(Vec::new()),
        PolicyEffect::RequireReview => {}
    }
    let mut result = Vec::new();
    for policy in policies {
        if policy.not_before.is_some_and(|time| at < time)
            || policy.expires_at.is_some_and(|time| at >= time)
        {
            continue;
        }
        let matched = policy
            .rules
            .iter()
            .filter(|rule| {
                rule.agent_operations
                    .as_ref()
                    .is_some_and(|ops| ops.contains(&operation))
                    && match rule.agent_target.as_ref() {
                        Some(AgentPolicyTarget::All {}) => true,
                        Some(AgentPolicyTarget::Controller {
                            controller_account_id,
                        }) => controller_account_id == controller,
                        Some(AgentPolicyTarget::Agent { agent_account_id }) => {
                            agent_account_id == agent
                        }
                        None => false,
                    }
                    && rule.actions.is_none()
                    && rule.resources.as_ref().is_none_or(|selectors| {
                        selectors.iter().any(|s| {
                            s.kind == PolicyResourceKind::Realm
                                && s.realm_id.as_ref().is_none_or(|r| r == &event_realm_id)
                                && s.resource_ref
                                    .as_deref()
                                    .is_none_or(|r| r == event_realm_id.as_str())
                        })
                    })
            })
            .collect::<Vec<_>>();
        if let Some(priority) = matched.iter().map(|r| r.priority.unwrap_or_default()).max() {
            for rule in matched.iter().filter(|r| {
                r.priority.unwrap_or_default() == priority
                    && r.effect == PolicyEffect::RequireReview
            }) {
                result.push((
                    policy.id.clone(),
                    rule.review_requirement.clone().ok_or_else(|| {
                        refused("failed_precondition", "review Policy lacks its requirement")
                    })?,
                ));
            }
        } else if policy.default_effect == PolicyEffect::RequireReview {
            result.push((
                policy.id.clone(),
                policy.default_review_requirement.clone().ok_or_else(|| {
                    refused(
                        "failed_precondition",
                        "default review Policy lacks its requirement",
                    )
                })?,
            ));
        }
    }
    if result.is_empty() {
        return Err(refused(
            "failed_precondition",
            "review requirement selection is unavailable",
        ));
    }
    for (_, requirement) in &result {
        requirement.validate().map_err(invalid)?;
    }
    Ok(result)
}

/// Resolve the original candidate Device from the accepted PCR, never from a
/// request key or a previously issued boolean. The existing source verifier
/// locks that PCR and binds original Event bytes, scope, key, authorization,
/// governance generation and accepted source/current Commit coordinates.
async fn producer_pin(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: Timestamp,
) -> PersistenceResult<Value> {
    let producer = event
        .verify_producer_proof_self_consistency(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .digest_suite_code()
                .digest_suite(),
        )
        .map_err(invalid)?
        .ok_or_else(hidden)?;
    let selector = crate::device_revocations::current_device_binding_in_transaction(
        conn,
        &producer.account_id.principal_id,
        &producer.account_id.station_id,
        producer.device_id.as_str(),
    )
    .await?
    .ok_or_else(hidden)?;
    let fact = crate::producer_signer_keys::prepare_account_device_source_in_connection(
        conn, event, at, &selector,
    )
    .await?;
    // The source verifier acquired PCR current before the Device-instance lock,
    // matching the normal producer writer order.
    crate::device_revocations::lock_artifact_devices_in_transaction(conn, &[&selector]).await?;
    crate::ensure_gate_allowed_in_transaction(conn, &selector).await?;
    Ok(json!({"signer":fact,"scope":event.scope_ref,"original_proof":event.producer_proof}))
}

/// Read exact accepted controller/Agent and Policy facts under the Realm cut.
/// Full current documents and source revisions are retained, never service-row labels.
async fn pins(
    conn: &mut AsyncPgConnection,
    request: &ManagementCandidate<'_>,
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<(Value, Vec<PolicyRequirement>)> {
    if applet::creation(request) {
        return Box::pin(applet::pins(conn, request, at, current)).await;
    }
    if applet::native_event(request) {
        return Box::pin(applet::event_pins(conn, request, at, current)).await;
    }
    let (event, controller, agent) = target(request)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;
    cut.require_open_lifecycle(event)?;
    cut.require_governed_member(&event.kind)?;
    let producer = producer_pin(conn, event, at).await?;
    let joined = sql_query("SELECT jsonb_build_object('membership',m.membership,'current_commit_id',m.current_commit_id,'current_stream_position',m.current_stream_position,'event',e.envelope,'commit',c.commit_json) AS value FROM member_state_current_states m LEFT JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE m.realm_id=$1 AND m.member_id=$2 FOR SHARE OF m")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(ActorId::account(controller.clone()).to_string()).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(hidden)?;
    if joined.value["membership"] != "join" {
        return Err(hidden());
    }
    let generation = joined.value["event"]["event_id"].as_str().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "controller membership has no committed source Event",
        )
    })?;
    if request.management_operation == ManagementOperation::Join {
        let payload: arkret_models_kernel::governance::membership_invite::MembershipPayload =
            serde_json::from_value(json!(&event.payload)).map_err(invalid)?;
        if payload
            .agent_controller_binding
            .as_ref()
            .map(|b| b.controller_membership_generation_ref.as_str())
            != Some(generation)
        {
            return Err(refused(
                "failed_precondition",
                "controller joined generation changed",
            ));
        }
    } else if crate::agent_interaction_current_states::controller_in_connection(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &agent,
        at,
    )
    .await?
    .as_ref()
        != Some(&controller)
    {
        return Err(hidden());
    }
    let ownership = crate::agent_interaction_current_states::owned_provenance_in_connection(
        conn,
        &agent,
        &controller,
        at,
        true,
    )
    .await?
    .ok_or_else(hidden)?;
    let policies =
        crate::policy_current_states::read_scoped_agent_management_policies_in_connection(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    let required = requirements(
        &policies,
        event,
        &controller,
        &agent,
        request.management_operation,
        at,
    )?;
    let policy_pins = evidence::policy_revisions(conn, &policies).await?;
    let membership = evidence::membership(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &ActorId::account(agent.clone()),
    )
    .await?;
    let mode = sql_query("SELECT realm_id, current_key, agent_account_id, current_commit_id, current_stream_position, value FROM agent_interaction_current_states WHERE realm_id=$1 AND agent_account_id=$2 FOR SHARE")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(json!(agent)).get_result::<evidence::InteractionPin>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if request.management_operation == ManagementOperation::Publish {
        let payload: arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload =
            serde_json::from_value(json!(&event.payload)).map_err(invalid)?;
        let revision = mode
            .as_ref()
            .map(|row| row.current_commit_id.parse::<arkret_wire::StreamCommitId>())
            .transpose()
            .map_err(invalid)?;
        if revision != payload.expected_commit_id {
            return Err(refused(
                "commit_revision_mismatch",
                "public interaction CAS changed",
            ));
        }
    }
    Ok((
        json!({"producer":producer,"controller":controller,"agent":agent,"controller_join":joined.value,"ownership":ownership,"policies":policies,"policy_revisions":policy_pins,"candidate_membership":membership,"interaction":mode}),
        required,
    ))
}

async fn lock_current_account_realms(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    accounts: &[AccountId],
    current: Option<&coland_storage::ManagementReviewCurrent>,
    extra_realms: &[arkret_wire::RealmId],
) -> PersistenceResult<std::collections::BTreeMap<AccountId, arkret_wire::RealmId>> {
    let mut pcrs = std::collections::BTreeMap::new();
    let mut realms = std::collections::BTreeSet::from([realm.clone()]);
    realms.extend(extra_realms.iter().cloned());
    if let Some(event) = current.and_then(|current| current.applet_event.as_deref()) {
        realms.insert(event.realm_id.clone());
    }
    for account in accounts {
        let current = current.ok_or_else(|| {
            refused(
                "revision_unavailable",
                "management AA observations are unavailable",
            )
        })?;
        let mut observations = current
            .observations
            .iter()
            .filter(|observation| &observation.record().account_id == account);
        let observation = observations.next().ok_or_else(|| {
            refused(
                "revision_unavailable",
                "management participant changed after current preparation",
            )
        })?;
        if observations.next().is_some() {
            return Err(refused(
                "revision_unavailable",
                "management AA observation is not unique",
            ));
        }
        // This is a lock plan, not qualification: after locking, the accepted
        // PCR binding and its exact current AA receipt must prove the same PCR.
        let pcr = observation.record().principal_control_realm_id.clone();
        if account.station_id == current.station_id {
            realms.insert(pcr.clone());
        }
        pcrs.insert(account.clone(), pcr);
    }
    for held in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &held).await?;
    }
    Ok(pcrs)
}

pub(crate) async fn require_current_accounts(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    accounts: &[AccountId],
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<()> {
    let pcrs = lock_current_account_realms(conn, realm, accounts, Some(current), &[]).await?;
    for (account, pcr) in pcrs {
        if account.station_id == current.station_id
            && crate::human_account_identity::human_realm_in_connection(conn, &account).await?
                != pcr
        {
            return Err(refused(
                "revision_unavailable",
                "management human PCR changed during lock planning",
            ));
        }
        let mut observations = current
            .observations
            .iter()
            .filter(|observation| observation.record().account_id == account);
        let observation = observations.next();
        if observations.next().is_some() {
            return Err(refused(
                "revision_unavailable",
                "management AA observation is not unique",
            ));
        }
        if account.station_id == current.station_id {
            crate::human_account_identity::require_accepted_human_pcr_in_connection(
                conn, &account, &pcr,
            )
            .await?;
        }
        // For a foreign Account, the freshly authenticated origin AA record
        // and our exact durable receipt bind its private PCR coordinate. The
        // governing Realm still checks its own current administrator grant.
        let status =
            crate::human_account_identity::require_observed_account_status_binding_in_connection(
                conn,
                &account,
                &pcr,
                &current.station_id,
                observation,
            )
            .await?;
        if status == arkret_models_kernel::objects::account_status::AccountStatus::Active {
            // Preserve the original additional product-projection checks when
            // those mirrors exist; they never replace the native AA/PCR gate.
            crate::human_account_identity::require_current_human_account(
                conn,
                &account,
                &pcr,
                &current.station_id,
                observation,
            )
            .await?;
        }
    }
    Ok(())
}

fn current_account_is_active(
    account: &AccountId,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<bool> {
    let mut observations = current
        .observations
        .iter()
        .filter(|observation| &observation.record().account_id == account);
    let observation = observations.next().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "management AA observation is unavailable",
        )
    })?;
    if observations.next().is_some() {
        return Err(refused(
            "revision_unavailable",
            "management AA observation is not unique",
        ));
    }
    Ok(observation.record().status
        == arkret_models_kernel::objects::account_status::AccountStatus::Active)
}

pub(crate) fn require_active_caller(
    caller: &ActorId,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<()> {
    let Some(account) = caller.as_account_id() else {
        return Ok(());
    };
    if !current_account_is_active(account, current)? {
        return Err(refused(
            "capability_denied",
            "management caller Account is not current active",
        ));
    }
    Ok(())
}

/// Each selected Account must independently hold explicit current authority.
/// Root ownership alone cannot satisfy a management vote.
async fn require_administrator_basis(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    actor: &ActorId,
    at: Timestamp,
) -> PersistenceResult<Value> {
    crate::approval_admission::qualify_management_administrator(conn, scope, actor, at, false)
        .await?
        .ok_or_else(|| {
            refused(
                "capability_denied",
                "approver is not a current administrator",
            )
        })
}

async fn current_administrator(
    conn: &mut AsyncPgConnection,
    request: &ManagementCandidate<'_>,
    actor: &ActorId,
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<Value> {
    let account = actor.as_account_id().ok_or_else(hidden)?;
    if !current_account_is_active(account, current)? {
        return Err(refused(
            "capability_denied",
            "approver is not a current administrator",
        ));
    }
    let scope = &request.effective_scope;
    let basis = require_administrator_basis(conn, scope, actor, at).await?;
    require_current_accounts(
        conn,
        scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        std::slice::from_ref(account),
        current,
    )
    .await?;
    Ok(basis)
}

// Both prefetch and final qualification must select the same exact Actor
// from the winning group. Other operations, priorities and defaults may
// legitimately name this signing principal at another Station.
fn selected_approver(
    requirements: &[PolicyRequirement],
    policy_id: &str,
    principal: &arkret_wire::DidCoreId,
) -> PersistenceResult<ActorId> {
    ManagementReviewRequirement::selected_approver(
        requirements
            .iter()
            .filter(|(id, _)| id.as_str() == policy_id)
            .map(|(_, requirement)| requirement),
        principal,
    )
    .cloned()
    .map_err(|_| {
        refused(
            "capability_denied",
            "management approver or Policy version does not match",
        )
    })
}

/// Resolve only the accounts to observe. The write transaction reselects all
/// rules, versions, current qualifications and exact producer evidence.
pub(crate) async fn approval_accounts(
    conn: &mut AsyncPgConnection,
    event: &Event,
    signatures: &[arkret_wire::ApprovalSignature],
) -> PersistenceResult<Vec<AccountId>> {
    if signatures.len() > 64 {
        return Err(invalid("Event submission exceeds 64 approval signatures"));
    }
    let realm = event.require_realm_id().map_err(invalid)?;
    let mut accounts = std::collections::BTreeSet::new();
    if let Some(controller) = event.actor_id.as_account_id() {
        accounts.insert(controller.clone());
    }
    let Some((operation, scope)) =
        signatures
            .iter()
            .find_map(|vote| match &vote.input.approval_context {
                arkret_wire::ApprovalContext::Management {
                    management_operation,
                    effective_scope,
                    ..
                } => Some((*management_operation, effective_scope)),
                _ => None,
            })
    else {
        return Ok(accounts.into_iter().collect());
    };

    // Resolve the candidate once for every vote. Do not fetch AA observations
    // for unselected rosters, even as a fallback for an ambiguous principal.
    let at = Timestamp::now();
    let (policies, required) =
        if matches!(
            event.kind,
            EventKind::RealmActorCreate | EventKind::RealmGhostCreate
        ) {
            let (policies, _, required) =
                Box::pin(applet::select_current_creation(conn, event, at)).await?;
            (policies, required)
        } else if event.applet_id.is_some() {
            let registration = crate::managed_message_actor::registration(conn, event).await?;
            let (policies, _, required) = Box::pin(
                crate::applet_device_admission::select_management(conn, event, &registration, at),
            )
            .await?;
            (policies, required)
        } else {
            let candidate = ManagementCandidate {
                management_operation: operation,
                effective_scope: scope.clone(),
                requester_actor_id: event.actor_id.clone(),
                event,
            };
            let (_, controller, agent) = target(&candidate)?;
            let policies =
                crate::policy_current_states::read_scoped_agent_management_policies_in_connection(
                    conn, &realm,
                )
                .await?;
            let required = requirements(&policies, event, &controller, &agent, operation, at)?;
            (policies, required)
        };
    let revisions = evidence::policy_revisions(conn, &policies).await?;
    let pins = json!({"policy_revisions":revisions});
    for vote in signatures {
        let arkret_wire::ApprovalContext::Management {
            expected_commit_id,
            management_operation,
            effective_scope,
            ..
        } = &vote.input.approval_context
        else {
            continue;
        };
        if *management_operation != operation || effective_scope != scope {
            return Err(refused("signature_invalid", "management context differs"));
        }
        let principal =
            arkret_wire::project_did_to_core_id(&vote.input.approver_did).map_err(invalid)?;
        let id = pinned_policy_for_observation(&pins, expected_commit_id)?;
        let actor = selected_approver(&required, id, &principal)?;
        accounts.insert(actor.as_account_id().ok_or_else(hidden)?.clone());
    }
    Ok(accounts.into_iter().collect())
}

pub(crate) async fn accepted_management_votes(
    conn: &mut AsyncPgConnection,
    event: &Event,
    signatures: &[arkret_wire::ApprovalSignature],
    actor: &ActorId,
) -> PersistenceResult<bool> {
    let rows=sql_query("SELECT jsonb_build_object('vote',evidence,'qualifications',accepted_basis->'qualifications') AS value
        FROM event_approval_private_audit WHERE event_id=$1 AND event_digest=$2")
        .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(arkret_canonical::canonical_sha256(event).map_err(invalid)?)
        .load::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut approved = false;
    let mut expected = signatures.iter().map(|v| json!(v)).collect::<Vec<_>>();
    for row in rows {
        let Some(idx) = expected.iter().position(|s| s == &row.value["vote"]) else {
            return Ok(false);
        };
        expected.swap_remove(idx);
        approved |= row.value["qualifications"]
            .as_array()
            .is_some_and(|qualifications| {
                qualifications.iter().any(|basis| {
                    basis["approver_actor_id"] == json!(actor)
                        && !basis["management_policy_commit"].is_null()
                })
            });
    }
    Ok(approved && expected.is_empty())
}
async fn qualify(
    conn: &mut AsyncPgConnection,
    row: &ApprovalCut<'_>,
    methods: &[ApprovalHistoricalMethod],
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let request = &row.candidate;
    let beneficiary = beneficiary(request)?;
    let mut result = Vec::new();
    let mut principals = std::collections::BTreeSet::new();
    let mut nonces = std::collections::BTreeSet::new();
    for method in methods {
        let vote = &method.signature;
        let arkret_wire::ApprovalContext::Management {
            expected_commit_id, ..
        } = &vote.input.approval_context
        else {
            return Err(hidden());
        };
        let binding = arkret_signatures::approval_signature::ManagementApprovalBinding {
            expected_commit_id,
            management_operation: request.management_operation,
            effective_scope: &request.effective_scope,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
            requester_actor_id: &request.requester_actor_id,
            target_actor_id: (request.management_operation != ManagementOperation::MapGhost)
                .then_some(&beneficiary),
        };
        let control = method.native_control.as_ref().ok_or_else(|| {
            refused(
                "signature_invalid",
                "management approval needs authenticated native control history",
            )
        })?;
        crate::approval_admission::historical_key(method, "signature_invalid", at)?;
        if control.public_key() != &method.public_key
            || control.method() != &vote.proof.verification_method
            || control.principal()
                != &arkret_wire::project_did_to_core_id(&vote.input.approver_did)
                    .map_err(invalid)?
            || method
                .control_history
                .as_ref()
                .and_then(|v| v["verified_at"].as_str())
                != Some(
                    arkret_canonical::format_timestamp_canonical(vote.input.approved_at).as_str(),
                )
        {
            return Err(refused(
                "signature_invalid",
                "management approval history differs",
            ));
        }
        let required_action = match request.management_operation {
            ManagementOperation::Join if applet::native_event(&request) => {
                arkret_wire::CapabilityActionId::AppletJoin
            }
            ManagementOperation::Publish if applet::native_event(&request) => {
                arkret_wire::CapabilityActionId::AppletPublish
            }
            ManagementOperation::Join => arkret_wire::CapabilityActionId::AgentJoin,
            ManagementOperation::Publish => arkret_wire::CapabilityActionId::AgentPublish,
            ManagementOperation::CreateBot => arkret_wire::CapabilityActionId::AppletBotProvision,
            ManagementOperation::MapGhost => arkret_wire::CapabilityActionId::RealmGhostCreate,
        };
        let event = request.event;
        arkret_identity::principal_control::verify_native_control_management_event_approval(
            control,
            vote,
            event,
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            required_action,
            at,
            &binding,
        )
        .map_err(|_| {
            refused(
                "signature_invalid",
                "management approval does not bind original intent",
            )
        })?;
        if vote.input.action != required_action {
            return Err(refused("signature_invalid", "management action differs"));
        }
        let principal = control.principal();
        let policy_id = pinned_policy(&row.revisions, expected_commit_id)?;
        if !principals.insert((policy_id, principal.clone())) {
            return Err(refused(
                "duplicate_conflict",
                "duplicate management vote for one policy",
            ));
        }
        let selected_actor = selected_approver(&row.requirements, policy_id, principal)?;
        // A Realm Bot beneficiary has no independent DID. Check complete
        // actor identity and exclude every account of a signing principal.
        if [
            &request.requester_actor_id,
            event.actual_signer(),
            &beneficiary,
        ]
        .into_iter()
        .any(|actor| actor == &selected_actor || actor.signing_principal_id() == Some(principal))
        {
            return Err(refused(
                "capability_denied",
                "requester, producer and beneficiary cannot approve",
            ));
        }
        if !nonces.insert((principal.clone(), vote.input.nonce.as_str())) {
            return Err(refused(
                "duplicate_conflict",
                "management votes must use independent nonces",
            ));
        }
        let basis = current_administrator(conn, request, &selected_actor, at, current).await?;
        result.push(crate::approval_admission::QualifiedApproval{
            method:method.clone(),
            qualification_basis:json!({"management_policy_id":policy_id, "management_policy_commit":expected_commit_id,
                "approver_actor_id":selected_actor,"administrator_current":basis,"immutable_pins":row.revisions})
        });
    }
    Ok(result)
}

fn threshold_met(
    row: &ApprovalCut<'_>,
    qualified: &[crate::approval_admission::QualifiedApproval],
) -> PersistenceResult<bool> {
    for (policy, requirement) in &row.requirements {
        let mut distinct = std::collections::BTreeSet::new();
        for vote in qualified {
            if vote.qualification_basis["management_policy_id"].as_str() != Some(policy.as_str()) {
                continue;
            }
            let actor: ActorId =
                serde_json::from_value(vote.qualification_basis["approver_actor_id"].clone())
                    .map_err(invalid)?;
            if requirement.approver_actor_ids.contains(&actor) {
                distinct.insert(actor.require_signing_principal_id()?.clone());
            }
        }
        if distinct.len() < usize::try_from(requirement.min_approver_count).map_err(invalid)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) async fn require_approved_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    at: Timestamp,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let prepared = prepared.ok_or_else(|| {
        refused(
            "approval_required",
            "management review evidence is unavailable",
        )
    })?;
    if prepared.event_id != event.event_id
        || prepared.event_digest != arkret_canonical::canonical_sha256(event).map_err(invalid)?
        || prepared.committed_at != at
    {
        return Err(refused(
            "signature_invalid",
            "approval preparation differs from candidate",
        ));
    }
    let methods = prepared
        .methods
        .iter()
        .filter(|m| {
            matches!(
                m.signature.input.approval_context,
                arkret_wire::ApprovalContext::Management { .. }
            )
        })
        .cloned()
        .collect::<Vec<_>>();

    let first = methods
        .first()
        .ok_or_else(|| refused("approval_required", "missing management vote"))?;
    let arkret_wire::ApprovalContext::Management {
        management_operation,
        effective_scope,
        issued_at,
        expires_at,
        ..
    } = &first.signature.input.approval_context
    else {
        return Err(hidden());
    };
    let current = prepared.management_current.as_ref().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "current account observations unavailable",
        )
    })?;
    let requester_actor_id = if event.applet_id.is_some()
        && !crate::realm_actor_governance::targets_applet(event)
        && !matches!(
            event.kind,
            EventKind::RealmActorCreate | EventKind::RealmGhostCreate
        ) {
        ActorId::service(
            crate::managed_message_actor::registration(conn, event)
                .await?
                .service_id
                .clone(),
        )
    } else {
        event.actor_id.clone()
    };
    let candidate = ManagementCandidate {
        management_operation: *management_operation,
        effective_scope: effective_scope.clone(),
        requester_actor_id,
        event,
    };
    candidate.validate().map_err(invalid)?;
    let accounts = candidate
        .requester_actor_id
        .as_account_id()
        .cloned()
        .into_iter()
        .collect::<Vec<_>>();
    require_current_accounts(
        conn,
        &event.require_realm_id().map_err(invalid)?,
        &accounts,
        current,
    )
    .await?;
    require_active_caller(&candidate.requester_actor_id, current)?;
    let (revisions, requirements) = Box::pin(pins(conn, &candidate, at, current)).await?;
    let window = expires_at.as_millisecond() - issued_at.as_millisecond();
    if requirements.is_empty()
        || window <= 0
        || window > 86400000
        || requirements
            .iter()
            .any(|(_, r)| window as u64 > r.max_age_ms)
        || *expires_at <= at
        || *issued_at > at
        || crate::realm_actor_control::creation(event)?
            .map_or(*issued_at != event.created_at, |creation| {
                creation.expires_at != *expires_at || event.created_at != *issued_at
            })
    {
        return Err(refused(
            "signature_invalid",
            "management candidate window differs from authority",
        ));
    }
    let row = ApprovalCut {
        candidate,
        revisions,
        requirements,
        issued_at: *issued_at,
        expires_at: *expires_at,
    };
    let qualified = qualify(conn, &row, &methods, at, current).await?;
    if !threshold_met(&row, &qualified)? {
        return Err(refused(
            "approval_required",
            "current administrators do not meet every Policy threshold",
        ));
    }
    Ok(qualified)
}
pub(crate) async fn consume_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    qualified: &[crate::approval_admission::QualifiedApproval],
) -> PersistenceResult<()> {
    if qualified.is_empty() {
        return Ok(());
    }

    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        qualified,
        &json!({"kind":"management","event_id":event.event_id}),
    )
    .await?;
    Ok(())
}
/// Process-only authority obtained under the current governance transaction.
/// It cannot be constructed from a request, deserialized or reused for another Event.
pub(crate) struct ReviewAdmission {
    target_digest: String,
    qualified: Vec<crate::approval_admission::QualifiedApproval>,
}
impl ReviewAdmission {
    pub(crate) fn applies_to(&self, event: &Event) -> bool {
        !self.qualified.is_empty()
            && arkret_canonical::canonical_sha256(event).ok().as_ref() == Some(&self.target_digest)
    }
    pub(crate) fn methods(&self) -> &[crate::approval_admission::QualifiedApproval] {
        &self.qualified
    }
}
/// Called before the UOW takes its first business Realm cut. No remote I/O
/// occurs here; exact accepted replay is still tested before current AA gates.
pub(crate) async fn lock_candidate_current_realms_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    producer: Option<&coland_storage::SelfProducerCommitGuard>,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let mut extra_realms = welcomes
        .iter()
        .filter_map(|welcome| {
            welcome
                .applet_device_scope_guard
                .as_ref()
                .map(|guard| guard.authority.realm_id.clone())
        })
        .collect::<Vec<_>>();
    extra_realms.extend(match producer {
        Some(coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard)) => {
            vec![guard.authority.realm_id.clone()]
        }
        _ => Vec::new(),
    });
    extra_realms.extend(
        crate::realm_authorization_cut::call_delegated_account_candidate_realms(conn, event)
            .await?,
    );
    extra_realms.extend(
        crate::producer_signer_keys::human_author_candidate_realms_in_connection(conn, event)
            .await?,
    );
    extra_realms.extend(
        crate::capability_grant_current_states::owner_transfer_candidate_realms(conn, event)
            .await?,
    );
    let configuration_account = crate::applet_configuration::candidate_account(conn, event).await?;
    let Some(prepared) = prepared else {
        if configuration_account.is_some() {
            return Err(refused(
                "revision_unavailable",
                "configuration administrator current is unavailable",
            ));
        }
        if !extra_realms.is_empty() {
            lock_current_account_realms(conn, &event_realm_id, &[], None, &extra_realms).await?;
        }
        return Ok(());
    };

    let current = prepared.management_current.as_ref();
    let mut accounts = configuration_account
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(current) = current {
        accounts.extend(
            current
                .observations
                .iter()
                .map(|o| o.record().account_id.clone()),
        );
    }
    if !accounts.is_empty() || !extra_realms.is_empty() {
        lock_current_account_realms(
            conn,
            &event_realm_id,
            &accounts.into_iter().collect::<Vec<_>>(),
            current,
            &extra_realms,
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn prepare_admission_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    at: Timestamp,
    producer: Option<&coland_storage::SelfProducerCommitGuard>,
) -> PersistenceResult<Option<ReviewAdmission>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.applet_id.is_some()
        || matches!(
            event.kind,
            EventKind::AgentInteractionSet
                | EventKind::RealmActorCreate
                | EventKind::RealmGhostCreate
        )
        || (event.kind == EventKind::MemberState
            && event.payload.contains_key("agent_controller_binding"))
        || prepared.is_some_and(|p| {
            p.methods.iter().any(|m| {
                matches!(
                    m.signature.input.approval_context,
                    arkret_wire::ApprovalContext::Management { .. }
                )
            })
        })
    {
        Box::pin(
            crate::policy_current_states::require_management_governance_cut(conn, &event_realm_id),
        )
        .await?;
    }
    if let Some(candidate) = crate::realm_actor_control::creation(event)? {
        applet::require_creation_original(conn, event, &candidate).await?;
    }
    if !prepared.is_some_and(|p| {
        p.methods.iter().any(|m| {
            matches!(
                m.signature.input.approval_context,
                arkret_wire::ApprovalContext::Management { .. }
            )
        })
    }) {
        if matches!(
            event.kind,
            EventKind::RealmActorCreate | EventKind::RealmGhostCreate
        ) {
            let (_, decision, _) = applet::select_current_creation(conn, event, at).await?;
            if !decision.review_requirements.is_empty() {
                return Err(refused(
                    "approval_required",
                    "creation requires its current management signatures",
                ));
            }
        }
        if let Some(coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard)) = producer
        {
            let (registration, _) =
                crate::applet_device_admission::installation(conn, event, guard, at).await?;
            if event.actor_id.as_realm_actor_id().is_some()
                && matches!(
                    event.kind,
                    arkret_wire::EventKind::ActorProfileCreate
                        | arkret_wire::EventKind::ActorProfileUpdate
                )
            {
                return Ok(None);
            }
            let (_, decision, _) =
                crate::applet_device_admission::select_management(conn, event, &registration, at)
                    .await?;
            if !decision.review_requirements.is_empty() {
                return Err(refused(
                    "approval_required",
                    "native action requires its current management signatures",
                ));
            }
        }
        return Ok(None);
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let qualified = require_approved_in_connection(conn, event, prepared, at).await?;
    Ok(Some(ReviewAdmission {
        target_digest: arkret_canonical::canonical_sha256(event).map_err(invalid)?,
        qualified,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(name: &str) -> AccountId {
        AccountId::new(
            format!("ak:did_core:web:{name}.example").parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        )
    }
    fn candidate() -> Event {
        let realm: arkret_wire::RealmId = "ak:realm:AT47eNekH0_aKZyIMsXq_s1FAWdYXC71_CUxQ5O478t-"
            .parse()
            .unwrap();
        arkret_wire::test_support::raw_event_at(
            EventKind::MemberState.as_str(),
            ScopeRef::Realm { realm_id: realm },
            account("controller").principal_id,
            account("controller").station_id,
            json!({"member_actor_id":ActorId::account(account("agent")),"membership":"join"}),
            "2026-10-12T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap()
    }
    fn policy(event: &Event, rules: Value) -> Policy {
        serde_json::from_value(json!({
            "schema":"ak.schema.policy.v1","id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
            "realm_id":event.require_realm_id().unwrap(),"policy_kind":"agent","rules":rules,"default_effect":"allow",
            "created_by":ActorId::account(account("controller")),"created_at":arkret_canonical::format_timestamp_canonical(event.created_at)
        }))
        .unwrap()
    }
    fn rule(id: &str, priority: i64, admin: &str, min_approver_count: u64) -> Value {
        json!({"rule_key":id,"priority":priority,"kind":"agent","agent_target":{"kind":"all"},
            "agent_operations":["join","publish"],"effect":"require_review",
            "review_requirement":{"approver_actor_ids":[ActorId::account(account(admin)),ActorId::account(account("second-admin"))],"min_approver_count":min_approver_count,"max_age_ms":3600000}})
    }
    #[tokio::test]
    async fn management_review_lost_administrator_is_capability_denied() {
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = database.pool().get().await.unwrap();
        let event = candidate();
        let document = policy(&event, json!([rule("join", 0, "admin", 1)]));
        document.validate().unwrap();
        let selected = requirements(
            std::slice::from_ref(&document),
            &event,
            &account("controller"),
            &account("agent"),
            ManagementOperation::Join,
            event.created_at,
        )
        .unwrap();
        let actor = selected_approver(
            &selected,
            document.id.as_str(),
            &account("admin").principal_id,
        )
        .unwrap();
        // The account remains on the published roster after leaving the Realm.
        assert!(
            matches!(require_administrator_basis(&mut conn, &event.scope_ref, &actor, event.created_at).await,
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("capability_denied:"))
        );
        document.validate().unwrap();
    }

    #[test]
    fn management_review_binds_each_policy_to_one_exact_covering_commit() {
        let first = arkret_wire::StreamCommitId::from_digest([1; 32]);
        let second = arkret_wire::StreamCommitId::from_digest([2; 32]);
        let stale = arkret_wire::StreamCommitId::from_digest([3; 32]);
        let mut pins = json!({"policy_revisions":[
            {"policy_id":"join","current_commit_id":first},
            {"policy_id":"publish","current_commit_id":second},
        ]});
        assert_eq!(pinned_policy(&pins, &first).unwrap(), "join");
        assert_eq!(pinned_policy(&pins, &second).unwrap(), "publish");
        assert!(pinned_policy(&pins, &stale).is_err());
        pins["policy_revisions"][1]["current_commit_id"] = json!(first);
        assert!(pinned_policy(&pins, &first).is_err());
    }

    #[test]
    fn observation_and_qualification_only_use_the_selected_management_group() {
        let event = candidate();
        let admin = account("admin");
        let at_station = |station: &str| {
            ActorId::account(AccountId::new(
                admin.principal_id.clone(),
                format!("ak:did_core:web:{station}.example")
                    .parse()
                    .unwrap(),
            ))
        };
        let rule_for = |id: &str, op: &str, priority, station: &str| {
            let mut value = rule(id, priority, "admin", 1);
            value["agent_operations"] = json!([op]);
            value["review_requirement"]["approver_actor_ids"] = json!([at_station(station)]);
            value
        };
        let mut document = policy(
            &event,
            json!([
                rule_for("low", "join", 0, "lower"),
                rule_for("high", "join", 1, "selected"),
                rule_for("same", "join", 1, "selected"),
                rule_for("publish", "publish", 1, "publisher")
            ]),
        );
        document.default_effect = PolicyEffect::RequireReview;
        document.default_operations = Some(vec![
            ManagementOperation::Join,
            ManagementOperation::Publish,
        ]);
        document.default_review_requirement = Some(ManagementReviewRequirement {
            approver_actor_ids: vec![at_station("fallback")],
            min_approver_count: 1,
            max_age_ms: 1000,
        });
        let selected = |document: &Policy, operation| -> PersistenceResult<ActorId> {
            let active = requirements(
                std::slice::from_ref(document),
                &event,
                &account("controller"),
                &account("agent"),
                operation,
                event.created_at,
            )?;
            selected_approver(&active, document.id.as_str(), &admin.principal_id)
        };
        assert_eq!(
            selected(&document, ManagementOperation::Join).unwrap(),
            at_station("selected")
        );
        assert_eq!(
            selected(&document, ManagementOperation::Publish).unwrap(),
            at_station("publisher")
        );
        document.rules.pop();
        assert_eq!(
            selected(&document, ManagementOperation::Publish).unwrap(),
            at_station("fallback")
        );
        document.rules[0].priority = Some(1);
        assert!(selected(&document, ManagementOperation::Join).is_err());
    }

    #[test]
    fn management_review_preserves_all_highest_priority_thresholds() {
        let event = candidate();
        let document = policy(
            &event,
            json!([
                rule("lower", 1, "lower-admin", 1),
                rule("one", 5, "one-admin", 1),
                rule("two", 5, "two-admin", 2)
            ]),
        );
        let required = requirements(
            &[document],
            &event,
            &account("controller"),
            &account("agent"),
            ManagementOperation::Join,
            event.created_at,
        )
        .unwrap();
        assert_eq!(required.len(), 2);
        assert!(required.iter().all(|(_, r)| {
            !r.approver_actor_ids
                .contains(&ActorId::account(account("lower-admin")))
        }));
        assert!(required.iter().any(|(_, r)| r.min_approver_count == 2));
    }
    #[test]
    fn management_review_stricter_matching_deny_cannot_be_approved() {
        let event = candidate();
        let mut deny = rule("deny", 5, "admin", 1);
        deny["effect"] = json!("deny");
        deny.as_object_mut().unwrap().remove("review_requirement");
        let document = policy(&event, json!([rule("review", 5, "admin", 1), deny]));
        assert!(
            matches!(requirements(&[document],&event,&account("controller"),&account("agent"),ManagementOperation::Publish,event.created_at),Err(PersistenceError::Conflict(detail)) if detail.starts_with("capability_denied:"))
        );
    }
    #[test]
    fn management_review_nonmatching_owner_is_not_a_review_request() {
        let event = candidate();
        let mut restricted = rule("other", 0, "admin", 1);
        restricted["agent_target"] =
            json!({"kind":"controller","controller_account_id":account("other")});
        let document = policy(&event, json!([restricted]));
        assert!(
            requirements(
                &[document],
                &event,
                &account("controller"),
                &account("agent"),
                ManagementOperation::Join,
                event.created_at
            )
            .unwrap()
            .is_empty()
        );
    }
    #[test]
    fn management_review_default_selected_operation_retains_requirement() {
        let event = candidate();
        let mut nonmatching = rule("other", 0, "admin", 1);
        nonmatching["agent_target"] =
            json!({"kind":"controller","controller_account_id":account("other")});
        let mut document = policy(&event, json!([nonmatching]));
        document.default_effect = PolicyEffect::RequireReview;
        document.default_operations = Some(vec![ManagementOperation::Join]);
        document.default_review_requirement = Some(
            serde_json::from_value(rule("unused", 0, "admin", 1)["review_requirement"].clone())
                .unwrap(),
        );
        assert_eq!(
            requirements(
                &[document.clone()],
                &event,
                &account("controller"),
                &account("agent"),
                ManagementOperation::Join,
                event.created_at
            )
            .unwrap()
            .len(),
            1
        );
        assert!(
            requirements(
                &[document],
                &event,
                &account("controller"),
                &account("agent"),
                ManagementOperation::Publish,
                event.created_at
            )
            .is_err()
        );
    }
}

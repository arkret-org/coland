//! Station-private management review. Approved is intent, never acceptance.
use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::operation_wire::{
    AgentPolicyOperation, AgentPolicyTarget, ManagementReviewRequirement, Policy,
};
use arkret_wire::{
    AccountId, ActorId, Event, EventKind, ManagementOperation, PolicyEffect, ScopeRef,
};
use coland_storage::management_review::*;
use coland_storage::{ApprovalHistoricalMethod, PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

pub(crate) mod applet;
type PolicyRequirement = (arkret_wire::PolicyId, ManagementReviewRequirement);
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
#[derive(QueryableByName)]
struct ReviewRowData {
    #[diesel(sql_type=Jsonb)]
    request_body: Value,
    #[diesel(sql_type=Jsonb)]
    immutable_pins: Value,
    #[diesel(sql_type=Jsonb)]
    requirements: Value,
    #[diesel(sql_type=Text)]
    request_digest: String,
    #[diesel(sql_type=Text)]
    target_digest: String,
    #[diesel(sql_type=Text)]
    status: String,
    #[diesel(sql_type=Jsonb)]
    approval_signatures: Value,
    #[diesel(sql_type=Jsonb)]
    approval_basis: Value,
    #[diesel(sql_type=Timestamptz)]
    created_at: Timestamp,
    #[diesel(sql_type=Timestamptz)]
    expires_at: Timestamp,
}
/// One decode of immutable private intent per SQL read. Current qualification
/// remains independently rechecked; this typed material is never an allow cache.
struct ReviewRow {
    data: ReviewRowData,
    request: std::sync::Arc<ManagementReviewRequestBody>,
}
impl std::ops::Deref for ReviewRow {
    type Target = ReviewRowData;
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}
impl std::ops::DerefMut for ReviewRow {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl ReviewRow {
    fn request(&self) -> std::sync::Arc<ManagementReviewRequestBody> {
        self.request.clone()
    }
    fn outcome(&self) -> PersistenceResult<ManagementReviewResponseBody> {
        Ok(ManagementReviewResponseBody {
            request_id: self.request.request_id.clone(),
            target_digest: self.target_digest.parse().map_err(invalid)?,
            status: serde_json::from_value(json!(self.status)).map_err(invalid)?,
            expires_at: self.expires_at,
            approval_signatures: serde_json::from_value(self.approval_signatures.clone())
                .map_err(invalid)?,
        })
    }
}

async fn read(
    conn: &mut AsyncPgConnection,
    id: &str,
    lock: bool,
) -> PersistenceResult<Option<ReviewRow>> {
    let data=sql_query(format!("SELECT request_body,immutable_pins,requirements,request_digest,target_digest,status,approval_signatures,approval_basis,created_at,expires_at FROM management_review_requests WHERE request_id=$1{}", if lock { " FOR UPDATE" } else { "" }))
        .bind::<Text,_>(id).get_result::<ReviewRowData>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(data) = data else {
        return Ok(None);
    };
    let original = data.request_body.clone();
    let request = tokio::task::spawn_blocking(move || {
        serde_json::from_value::<Box<ManagementReviewRequestBody>>(original).map_err(invalid)
    })
    .await
    .map_err(|error| {
        PersistenceError::Internal(format!("management intent decode task failed: {error}"))
    })??;
    Ok(Some(ReviewRow {
        data,
        request: request.into(),
    }))
}

/// The Agent Event branch retains its original controller and ownership rules.
/// Applet creation uses its actual operation candidate in the sibling module.
fn target(
    request: &ManagementReviewRequestBody,
) -> PersistenceResult<(&Event, AccountId, AccountId)> {
    request.validate().map_err(invalid)?;
    let ManagementReviewTarget::Event { event } = &request.target;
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

fn realm(request: &ManagementReviewRequestBody) -> PersistenceResult<&arkret_wire::RealmId> {
    request.validate().map_err(invalid)?;
    Ok(request
        .effective_scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?)
}
fn beneficiary(request: &ManagementReviewRequestBody) -> PersistenceResult<ActorId> {
    if applet::creation(request) {
        applet::beneficiary(request)
    } else if applet::native_event(request) {
        Ok(applet::event_target(request)?.actor_id.clone())
    } else {
        Ok(ActorId::account(target(request)?.2))
    }
}
fn candidate_event(request: &ManagementReviewRequestBody) -> PersistenceResult<&Event> {
    if applet::native_event(request) {
        applet::event_target(request)
    } else {
        Ok(target(request)?.0)
    }
}

fn operation_name(operation: ManagementOperation) -> &'static str {
    match operation {
        ManagementOperation::Join => "join",
        ManagementOperation::Publish => "publish",
        ManagementOperation::CreateBot => "create_bot",
        ManagementOperation::MapGhost => "map_ghost",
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
    request: &ManagementReviewRequestBody,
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
                "failed_precondition",
                "public interaction CAS changed",
            ));
        }
    }
    Ok((
        json!({"producer":producer,"controller":controller,"agent":agent,"controller_join":joined.value,"ownership":ownership,"policies":policies,"policy_revisions":policy_pins,"candidate_membership":membership,"interaction":mode}),
        required,
    ))
}

fn management_resource(scope: &ScopeRef) -> PersistenceResult<arkret_wire::WireResourceSelector> {
    match scope {
        ScopeRef::Realm { realm_id } => {
            Ok(arkret_wire::WireResourceSelector::realm(realm_id.clone()))
        }
        _ => Err(hidden()),
    }
}

async fn visible(
    conn: &mut AsyncPgConnection,
    row: &ReviewRow,
    caller: &ActorId,
    at: Timestamp,
) -> PersistenceResult<bool> {
    let request = row.request();
    if request.requester_actor_id == *caller {
        return Ok(true);
    }
    let beneficiary = beneficiary(&request)?;
    if caller.require_signing_principal_id()? == beneficiary.require_signing_principal_id()? {
        return Ok(false);
    }
    let requirements: Vec<PolicyRequirement> =
        serde_json::from_value(row.requirements.clone()).map_err(invalid)?;
    if !requirements
        .iter()
        .any(|(_, r)| r.approver_actor_ids.contains(caller))
    {
        return Ok(false);
    }
    if request.management_operation == ManagementOperation::MapGhost {
        return Ok(crate::approval_admission::qualify_management_administrator(
            conn,
            &request.effective_scope,
            caller,
            at,
            false,
        )
        .await?
        .is_some());
    }
    let realm = realm(&request)?;
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, realm, caller).await?;
    Ok(cut.actor_is_joined()
        && (cut.actor_is_root_controller()
            || cut.permits_unreserved_current_actions(
                &[arkret_wire::CapabilityActionId::REALM_ADMIN],
                &management_resource(&request.effective_scope)?,
                at,
            )))
}

fn stable_qualification(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("evaluated_at");
        if let Some(root) = object
            .get_mut("realm_authority_root")
            .and_then(Value::as_object_mut)
        {
            root.remove("updated_at");
        }
    }
    value
}

/// Plan all participating PCRs before taking any Realm cut. Remote resolves
/// have already completed; hold the original AA writer locks through mutation.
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

fn selected_approval_actor(
    row: &ReviewRow,
    policy: &str,
    principal: &arkret_wire::DidCoreId,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<ActorId> {
    let requirements: Vec<PolicyRequirement> =
        serde_json::from_value(row.requirements.clone()).map_err(invalid)?;
    let actors = requirements
        .iter()
        .filter(|(id, _)| id.as_str() == policy)
        .flat_map(|(_, requirement)| requirement.approver_actor_ids.iter())
        .filter(|actor| actor.signing_principal_id() == Some(principal))
        .filter(|actor| {
            actor.as_account_id().is_some_and(|account| {
                current
                    .observations
                    .iter()
                    .any(|observation| &observation.record().account_id == account)
            })
        })
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if actors.len() != 1 {
        return Err(refused(
            "capability_denied",
            "approval needs one designated observed complete Account",
        ));
    }
    actors.into_iter().next().ok_or_else(hidden)
}

/// A historical approved_at root does not become invalid when its DID rotates.
/// Recheck the independent current administrator/Account lifecycle at this cut;
/// retain the verified historical key and signature without reinterpreting it.
async fn current_administrator(
    conn: &mut AsyncPgConnection,
    request: &ManagementReviewRequestBody,
    actor: &ActorId,
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<Option<Value>> {
    let account = actor.as_account_id().ok_or_else(hidden)?;
    if !current_account_is_active(account, current)? {
        return Ok(None);
    }
    let scope = &request.effective_scope;
    let Some(basis) = crate::approval_admission::qualify_management_administrator(
        conn,
        scope,
        actor,
        at,
        request.management_operation != ManagementOperation::MapGhost,
    )
    .await?
    else {
        return Ok(None);
    };
    require_current_accounts(
        conn,
        scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        std::slice::from_ref(account),
        current,
    )
    .await?;
    Ok(Some(basis))
}

async fn approvals_still_qualified(
    conn: &mut AsyncPgConnection,
    row: &ReviewRow,
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<bool> {
    let request = row.request();
    let signatures: Vec<arkret_wire::ApprovalSignature> =
        serde_json::from_value(row.approval_signatures.clone()).map_err(invalid)?;
    let bases = row
        .approval_basis
        .as_array()
        .ok_or_else(|| invalid("invalid retained approval basis"))?;
    if bases.len() != signatures.len() {
        return Err(invalid("retained votes and bases differ"));
    }
    for (signature, basis) in signatures.iter().zip(bases) {
        if basis["signature"] != json!(signature) {
            return Err(invalid("retained approval signature differs"));
        }
        let principal =
            arkret_wire::project_did_to_core_id(&signature.input.approver_did).map_err(invalid)?;
        let actor: ActorId =
            serde_json::from_value(basis["administrator_current"]["actor_id"].clone())
                .map_err(invalid)?;
        if actor.require_signing_principal_id()? != &principal {
            return Err(invalid("retained approval Account differs from its signer"));
        }
        let qualified = current_administrator(conn, &request, &actor, at, current).await?;
        if qualified.map(stable_qualification)
            != Some(stable_qualification(basis["administrator_current"].clone()))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn refresh(
    conn: &mut AsyncPgConnection,
    row: &mut ReviewRow,
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<()> {
    if !matches!(row.status.as_str(), "pending" | "approved") {
        return Ok(());
    }
    let request = row.request();
    let controller = request.requester_actor_id.as_account_id();
    let next = if at >= row.expires_at {
        Some("expired")
    } else if controller.is_some() && !current_account_is_active(controller.unwrap(), current)? {
        Some("superseded")
    } else {
        match Box::pin(pins(conn, &request, at, current)).await {
            Ok((current_pins, required))
                if evidence::matches_saved(&current_pins, &row.immutable_pins)
                    && json!(required) == row.requirements =>
            {
                if approvals_still_qualified(conn, row, at, current).await? {
                    None
                } else {
                    Some("superseded")
                }
            }
            Ok(_) => Some("superseded"),
            // Incomplete/corrupt evidence is unavailable, never a proved
            // binding change or authoritative absence.
            Err(
                error @ (PersistenceError::Database(_)
                | PersistenceError::Internal(_)
                | PersistenceError::SchemaViolation(_)),
            ) => return Err(error),
            Err(PersistenceError::Conflict(detail))
                if detail.starts_with("revision_unavailable:")
                    || detail.starts_with("temporarily_unavailable:") =>
            {
                return Err(PersistenceError::Conflict(detail));
            }
            Err(_) => Some("superseded"),
        }
    };
    if let Some(next) = next {
        sql_query("UPDATE management_review_requests SET status=$2 WHERE request_id=$1 AND status IN ('pending','approved')").bind::<Text,_>(&request.request_id).bind::<Text,_>(next).execute(conn).await.map_err(PersistenceError::database)?;
        row.status = next.into();
    }
    Ok(())
}

pub(crate) async fn request_in_connection(
    conn: &mut AsyncPgConnection,
    caller: &ActorId,
    request: &ManagementReviewRequestBody,
    producer: Option<&coland_storage::SelfProducerCommitGuard>,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<ManagementReviewResponseBody> {
    let realm = realm(request)?;
    if caller != &request.requester_actor_id {
        return Err(hidden());
    }
    let initial = read(conn, &request.request_id, false).await?;
    let mut accounts = match initial.as_ref() {
        Some(row) => material_accounts(row, caller, &[])?,
        None => caller.as_account_id().cloned().into_iter().collect(),
    };
    if let Some(account) = crate::applet_configuration::review_account(conn, request).await?
        && !accounts.contains(&account)
    {
        accounts.push(account);
    }
    require_current_accounts(conn, realm, &accounts, current).await?;
    // Consumed exact receipts have no new qualification participants.
    // Fresh requests and unconsumed work still require an active caller.
    if caller.as_account_id().is_some() && !accounts.is_empty() {
        require_active_caller(caller, current)?;
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    applet::lock(conn, request, &current.station_id).await?;
    crate::applet_configuration::bind_review(conn, request, current).await?;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let digest = request
        .canonical_intent_digest()
        .map_err(invalid)?
        .to_string();
    if let Some(mut row) = read(conn, &request.request_id, true).await? {
        if row.request_digest != digest {
            return Err(refused(
                "duplicate_conflict",
                "review id is bound to different immutable intent",
            ));
        }
        refresh(conn, &mut row, at, current).await?;
        return row.outcome();
    }
    let ManagementReviewTarget::Event { event } = &request.target;
    if applet::creation(request) || crate::applet_scope_profiles::is_profile(event) {
        if producer.is_some() {
            return Err(hidden());
        }
    } else {
        crate::authority_commit::check_self_producer_guard_in_connection(
            conn,
            event,
            producer.ok_or_else(hidden)?,
            at,
        )
        .await?;
    }
    let (pins, requirements) = Box::pin(pins(conn, request, at, current)).await?;
    if requirements.is_empty() {
        return Err(refused(
            "failed_precondition",
            "candidate does not require management review",
        ));
    }
    let lifetime = requirements
        .iter()
        .map(|(_, r)| r.max_age_ms)
        .min()
        .ok_or_else(hidden)?
        .min(86_400_000);
    if request.management_operation == ManagementOperation::CreateBot {
        applet::require_fresh_creation_preview(conn, request, at).await?;
    }
    let expires_at =
        at + jiff::SignedDuration::from_millis(i64::try_from(lifetime).map_err(invalid)?);
    let target_digest = request
        .target
        .canonical_target_digest()
        .map_err(invalid)?
        .to_string();
    let inserted = sql_query("INSERT INTO management_review_requests(request_id,realm_id,requester_actor_key,effective_scope,management_operation,request_digest,target_digest,request_body,immutable_pins,requirements,created_at,expires_at,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending') ON CONFLICT DO NOTHING")
        .bind::<Text,_>(&request.request_id).bind::<Text,_>(realm.as_str()).bind::<Text,_>(caller.to_string()).bind::<Jsonb,_>(json!(request.effective_scope)).bind::<Text,_>(operation_name(request.management_operation)).bind::<Text,_>(&digest).bind::<Text,_>(&target_digest).bind::<Jsonb,_>(json!(request)).bind::<Jsonb,_>(pins).bind::<Jsonb,_>(json!(requirements)).bind::<Timestamptz,_>(at).bind::<Timestamptz,_>(expires_at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(refused(
            "duplicate_conflict",
            "one nonterminal review already binds this candidate",
        ));
    }
    read(conn, &request.request_id, true)
        .await?
        .ok_or_else(hidden)?
        .outcome()
}

pub(crate) async fn status_in_connection(
    conn: &mut AsyncPgConnection,
    caller: &ActorId,
    id: &str,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<ManagementReviewResponseBody> {
    let row = read(conn, id, false).await?.ok_or_else(hidden)?;
    let request = row.request();
    let realm = realm(&request)?;
    applet::lock(conn, &request, &current.station_id).await?;
    let accounts = material_accounts(&row, caller, &[])?;
    require_current_accounts(conn, realm, &accounts, current).await?;
    if !accounts.is_empty() {
        require_active_caller(caller, current)?;
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let mut row = read(conn, id, true).await?.ok_or_else(hidden)?;
    let at = arkret_canonical::Timestamp::now();
    if !visible(conn, &row, caller, at).await? {
        return Err(hidden());
    }
    refresh(conn, &mut row, at, current).await?;
    row.outcome()
}

// A signature authorizes a single Policy revision. The immutable snapshot
// is checked again by refresh before a decision or first business Commit.
fn vote_policy<'a>(
    row: &'a ReviewRow,
    vote: &arkret_wire::ApprovalSignature,
) -> PersistenceResult<&'a str> {
    let arkret_wire::ApprovalContext::Management {
        expected_commit_id, ..
    } = &vote.input.approval_context
    else {
        return Err(refused("signature_invalid", "missing management context"));
    };
    pinned_policy(&row.immutable_pins, expected_commit_id)
}

fn pinned_policy<'a>(
    pins: &'a Value,
    expected_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<&'a str> {
    let mut matches = pins["policy_revisions"]
        .as_array()
        .ok_or_else(hidden)?
        .iter()
        .filter(|pin| pin["current_commit_id"].as_str() == Some(expected_commit_id.as_str()));
    let pin = matches
        .next()
        .ok_or_else(|| refused("signature_invalid", "management Policy revision differs"))?;
    if matches.next().is_some() {
        return Err(refused(
            "signature_invalid",
            "ambiguous management Policy revision",
        ));
    }
    pin["policy_id"].as_str().ok_or_else(hidden)
}

async fn qualify(
    conn: &mut AsyncPgConnection,
    row: &ReviewRow,
    methods: &[ApprovalHistoricalMethod],
    at: Timestamp,
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let request = row.request();
    let beneficiary = beneficiary(&request)?;
    let mut result = Vec::new();
    let mut principals = std::collections::BTreeSet::new();
    for method in methods {
        let vote = &method.signature;
        let policy = vote_policy(row, vote)?;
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
            issued_at: row.created_at,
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
        let ManagementReviewTarget::Event { event } = &request.target;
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
        let initiating_actor = event.actual_signer();
        let principal = control.principal();
        if principal == request.requester_actor_id.require_signing_principal_id()?
            || principal == initiating_actor.require_signing_principal_id()?
            || principal == beneficiary.require_signing_principal_id()?
        {
            return Err(refused(
                "capability_denied",
                "requester, producer and beneficiary cannot approve",
            ));
        }
        if !principals.insert((policy, principal.clone())) {
            return Err(refused(
                "duplicate_conflict",
                "one principal cannot supply multiple votes for one Policy",
            ));
        }
        let selected_actor = selected_approval_actor(row, policy, principal, current)?;
        let basis = current_administrator(conn, &request, &selected_actor, at, current)
            .await?
            .ok_or_else(|| {
                refused(
                    "capability_denied",
                    "approver has no current scope administrator authority",
                )
            })?;
        let actor: ActorId = serde_json::from_value(basis["actor_id"].clone()).map_err(invalid)?;
        let requirements: Vec<PolicyRequirement> =
            serde_json::from_value(row.requirements.clone()).map_err(invalid)?;
        if !requirements
            .iter()
            .any(|(id, r)| id.as_str() == policy && r.approver_actor_ids.contains(&actor))
        {
            return Err(refused(
                "capability_denied",
                "approver is not designated by a matching Policy",
            ));
        }
        result.push(crate::approval_admission::QualifiedApproval {method:method.clone(),qualification_basis:json!({"management_request_id":request.request_id,"approver_actor_id":actor,"administrator_current":basis,"immutable_pins":row.immutable_pins})});
    }
    Ok(result)
}

fn threshold_met(
    row: &ReviewRow,
    qualified: &[crate::approval_admission::QualifiedApproval],
) -> PersistenceResult<bool> {
    let requirements: Vec<PolicyRequirement> =
        serde_json::from_value(row.requirements.clone()).map_err(invalid)?;
    for (policy, requirement) in requirements {
        let mut distinct = std::collections::BTreeSet::new();
        for vote in qualified {
            if vote_policy(row, &vote.method.signature)? != policy.as_str() {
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

pub(crate) async fn decide_in_connection(
    conn: &mut AsyncPgConnection,
    caller: &ActorId,
    decision: &ManagementReviewDecisionRequestBody,
    methods: &[ApprovalHistoricalMethod],
    current: &coland_storage::ManagementReviewCurrent,
) -> PersistenceResult<ManagementReviewResponseBody> {
    decision.validate().map_err(invalid)?;
    let initial = read(conn, &decision.request_id, false)
        .await?
        .ok_or_else(hidden)?;
    let request = initial.request();
    let realm = realm(&request)?;
    applet::lock(conn, &request, &current.station_id).await?;
    let accounts = material_accounts(&initial, caller, &decision.approval_signatures)?;
    require_current_accounts(conn, realm, &accounts, current).await?;
    if !accounts.is_empty() {
        require_active_caller(caller, current)?;
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let mut row = read(conn, &decision.request_id, true)
        .await?
        .ok_or_else(hidden)?;
    let at = arkret_canonical::Timestamp::now();
    if !visible(conn, &row, caller, at).await? {
        return Err(hidden());
    }
    refresh(conn, &mut row, at, current).await?;
    if row.status != "pending" {
        return Err(refused(
            "failed_precondition",
            "management review is no longer pending",
        ));
    }
    let next = match decision.decision {
        ManagementReviewDecision::Cancel if caller == &request.requester_actor_id => "cancelled",
        ManagementReviewDecision::Cancel => return Err(hidden()),
        ManagementReviewDecision::Reject if caller != &request.requester_actor_id => "rejected",
        ManagementReviewDecision::Reject => {
            return Err(refused(
                "capability_denied",
                "only a designated current administrator may reject",
            ));
        }
        ManagementReviewDecision::Approve => {
            if caller == &request.requester_actor_id {
                return Err(refused(
                    "capability_denied",
                    "requester cannot approve its own intent",
                ));
            }
            let mut combined: Vec<arkret_wire::ApprovalSignature> =
                serde_json::from_value(row.approval_signatures.clone()).map_err(invalid)?;
            for signature in &decision.approval_signatures {
                if !combined.contains(signature) {
                    combined.push(signature.clone());
                }
            }
            if methods.len() != combined.len()
                || methods
                    .iter()
                    .zip(&combined)
                    .any(|(m, s)| &m.signature != s)
            {
                return Err(refused(
                    "failed_precondition",
                    "decision history changed; resolve the exact current votes again",
                ));
            }
            // The HTTP adapter resolves *all* retained and newly supplied votes
            // at their original approved_at before entering this transaction.
            let qualified = qualify(conn, &row, methods, at, current).await?;
            row.approval_signatures = json!(combined);
            row.approval_basis = json!(qualified.iter().map(|vote| json!({
                "signature":vote.method.signature,
                "public_key":arkret_canonical::base64url_encode(vote.method.public_key),
                "control_history":vote.method.control_history,
                "administrator_current":stable_qualification(vote.qualification_basis["administrator_current"].clone())
            })).collect::<Vec<_>>());
            if threshold_met(&row, &qualified)? {
                "approved"
            } else {
                "pending"
            }
        }
    };
    sql_query("UPDATE management_review_requests SET status=$2,approval_signatures=$3,approval_basis=$4 WHERE request_id=$1 AND status='pending'")
        .bind::<Text,_>(&decision.request_id).bind::<Text,_>(next).bind::<Jsonb,_>(&row.approval_signatures).bind::<Jsonb,_>(&row.approval_basis).execute(conn).await.map_err(PersistenceError::database)?;
    row.status = next.into();
    row.outcome()
}

/// Select only participants actually used by this request. The private ledger
/// fixes retained votes to their complete Actor; an unrelated administrator
/// named by the Policy must not make a local threshold depend on its AA.
fn material_accounts(
    row: &ReviewRow,
    caller: &ActorId,
    new_signatures: &[arkret_wire::ApprovalSignature],
) -> PersistenceResult<Vec<AccountId>> {
    if row.status == "consumed" {
        return Ok(Vec::new());
    }
    let mut accounts = caller
        .as_account_id()
        .cloned()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    if !matches!(row.status.as_str(), "pending" | "approved")
        || arkret_canonical::Timestamp::now() >= row.expires_at
    {
        return Ok(accounts.into_iter().collect());
    }
    let request = row.request();
    if !applet::creation(&request) && !applet::native_event(&request) {
        accounts.insert(target(&request)?.1);
    }
    let retained: Vec<arkret_wire::ApprovalSignature> =
        serde_json::from_value(row.approval_signatures.clone()).map_err(invalid)?;
    let bases = row.approval_basis.as_array().ok_or_else(hidden)?;
    if retained.len() != bases.len() {
        return Err(invalid("retained votes and bases differ"));
    }
    let mut retained_actors = std::collections::BTreeMap::new();
    for (signature, basis) in retained.iter().zip(bases) {
        if basis["signature"] != json!(signature) {
            return Err(invalid("retained approval signature differs"));
        }
        let actor: ActorId =
            serde_json::from_value(basis["administrator_current"]["actor_id"].clone())
                .map_err(invalid)?;
        let principal =
            arkret_wire::project_did_to_core_id(&signature.input.approver_did).map_err(invalid)?;
        if actor.require_signing_principal_id()? != &principal {
            return Err(invalid("retained approval Account differs from its signer"));
        }
        let account = actor.as_account_id().ok_or_else(hidden)?.clone();
        if retained_actors
            .insert(principal, actor.clone())
            .is_some_and(|prior| prior != actor)
        {
            return Err(invalid("retained approval principal is not unique"));
        }
        accounts.insert(account);
    }
    let requirements: Vec<PolicyRequirement> =
        serde_json::from_value(row.requirements.clone()).map_err(invalid)?;
    for signature in new_signatures {
        let principal =
            arkret_wire::project_did_to_core_id(&signature.input.approver_did).map_err(invalid)?;
        let policy = vote_policy(row, signature)?;
        let designated = requirements
            .iter()
            .filter(|(id, _)| id.as_str() == policy)
            .flat_map(|(_, requirement)| requirement.approver_actor_ids.iter())
            .filter(|actor| actor.signing_principal_id() == Some(&principal))
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let actor = if let Some(retained) = retained_actors.get(&principal) {
            retained.clone()
        } else if designated.contains(caller)
            && caller.require_signing_principal_id()? == &principal
        {
            caller.clone()
        } else if designated.len() == 1 {
            designated.into_iter().next().ok_or_else(hidden)?
        } else {
            return Err(refused(
                "capability_denied",
                "approval has no unambiguous designated complete Account",
            ));
        };
        // This selects an identity to observe. It does not qualify its current
        // administrator authority or trust a self-reported signing key.
        accounts.insert(actor.as_account_id().ok_or_else(hidden)?.clone());
    }
    Ok(accounts.into_iter().collect())
}

/// Authenticated Station-private preparation only. No refresh, terminal
/// transition or current qualification occurs before remote AA observations.
pub(crate) async fn material_in_connection(
    conn: &mut AsyncPgConnection,
    caller: &ActorId,
    id: &str,
    new_signatures: &[arkret_wire::ApprovalSignature],
) -> PersistenceResult<coland_storage::ManagementReviewMaterial> {
    let row = read(conn, id, false).await?.ok_or_else(hidden)?;
    let request = row.request();
    let realm = realm(&request)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let row = read(conn, id, true).await?.ok_or_else(hidden)?;
    if !visible(conn, &row, caller, arkret_canonical::Timestamp::now()).await? {
        return Err(hidden());
    }
    Ok(coland_storage::ManagementReviewMaterial {
        request: row.request.as_ref().clone(),
        outcome: row.outcome()?,
        accounts: material_accounts(&row, caller, new_signatures)?,
    })
}

fn reviewed_producer_fact(
    producer: &Value,
    created_at: Timestamp,
) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact> {
    let mut fact = producer.clone();
    fact.as_object_mut().ok_or_else(hidden)?.insert(
        "accepted_at".into(),
        json!(arkret_canonical::format_timestamp_canonical(created_at)),
    );
    serde_json::from_value(fact).map_err(invalid)
}

// The private request identifier is never a wire vote coordinate. Recover
// exactly one durable decision from the signed candidate and the complete
// ordered management vote set. A candidate digest alone reveals no review.
async fn voted_request_id(
    conn: &mut AsyncPgConnection,
    event: &Event,
    votes: &[&arkret_wire::ApprovalSignature],
) -> PersistenceResult<String> {
    if votes.is_empty() {
        return Err(refused(
            "approval_required",
            "management evidence is missing",
        ));
    }
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type=Text)]
        request_id: String,
    }
    let mut rows=sql_query("SELECT request_id FROM management_review_requests
        WHERE target_digest=$1 AND approval_signatures=$2 AND status IN ('approved','consumed') LIMIT 2")
        .bind::<Text,_>(arkret_canonical::canonical_sha256(event).map_err(invalid)?)
        .bind::<Jsonb,_>(json!(votes))
        .load::<Id>(conn).await.map_err(PersistenceError::database)?;
    if rows.len() != 1 {
        return Err(hidden());
    }
    Ok(rows.remove(0).request_id)
}

pub(crate) async fn event_material_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    caller: Option<&ActorId>,
    signatures: &[arkret_wire::ApprovalSignature],
) -> PersistenceResult<coland_storage::ManagementReviewMaterial> {
    let votes = signatures
        .iter()
        .filter(|vote| {
            matches!(
                &vote.input.approval_context,
                arkret_wire::ApprovalContext::Management { .. }
            )
        })
        .collect::<Vec<_>>();
    let id = voted_request_id(conn, event, &votes).await?;
    let row = read(conn, &id, false).await?.ok_or_else(hidden)?;
    let request = row.request();
    if candidate_event(&request)? != event {
        return Err(hidden());
    }
    if let Some(caller) = caller {
        return material_in_connection(conn, caller, &id, &[]).await;
    }
    if row.status != "approved"
        || !applet::native_event(&request)
        || json!(votes) != row.approval_signatures
    {
        return Err(hidden());
    }
    if applet::creation(&request) || crate::applet_scope_profiles::is_profile(event) {
        let fact = reviewed_producer_fact(&row.immutable_pins["producer"], row.created_at)?;
        arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
            event, &fact, event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.digest_suite_code().digest_suite(),
        ).map_err(invalid)?;
    } else {
        let authority = crate::realm_actor_device_authority::for_event_in_connection(
            conn,
            event,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(hidden)?;
        if request.requester_actor_id != ActorId::service(authority.source_service_id) {
            return Err(hidden());
        }
    }
    Ok(coland_storage::ManagementReviewMaterial {
        request: request.as_ref().clone(),
        outcome: row.outcome()?,
        accounts: material_accounts(&row, &request.requester_actor_id, &[])?,
    })
}

/// Final business admission uses this independently locked ledger, not the
/// earlier approve response. Nonce consumption happens only with the Commit.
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
    let votes = methods.iter().map(|m| &m.signature).collect::<Vec<_>>();
    let id = voted_request_id(conn, event, &votes).await?;
    let mut row = read(conn, &id, true).await?.ok_or_else(hidden)?;
    let request = row.request();
    let candidate = candidate_event(&request)?;
    if json!(candidate) != json!(event) {
        return Err(refused(
            "duplicate_conflict",
            "approved candidate bytes changed",
        ));
    }
    let current = prepared.management_current.as_ref().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "management current AA observations are unavailable",
        )
    })?;
    let accounts = material_accounts(&row, &request.requester_actor_id, &[])?;
    require_current_accounts(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &accounts,
        current,
    )
    .await?;
    require_active_caller(&request.requester_actor_id, current)?;
    refresh(conn, &mut row, at, current).await?;
    if row.status != "approved" {
        return Err(refused(
            "approval_required",
            "management request has no current unconsumed approval",
        ));
    }
    if json!(methods.iter().map(|m| &m.signature).collect::<Vec<_>>()) != row.approval_signatures {
        return Err(refused(
            "signature_invalid",
            "business approval signatures differ from durable decision",
        ));
    }
    for (method, basis) in methods
        .iter()
        .zip(row.approval_basis.as_array().ok_or_else(hidden)?)
    {
        if basis["public_key"] != json!(arkret_canonical::base64url_encode(method.public_key))
            || basis["control_history"] != json!(method.control_history)
        {
            return Err(refused(
                "signature_invalid",
                "accepted decision method history changed",
            ));
        }
    }
    let qualified = qualify(conn, &row, &methods, at, current).await?;
    if !threshold_met(&row, &qualified)? {
        return Err(refused(
            "approval_required",
            "current administrators do not meet every threshold",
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
    let id = qualified[0].qualification_basis["management_request_id"]
        .as_str()
        .ok_or_else(hidden)?;
    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        qualified,
        &json!({"management_request_id":id}),
    )
    .await?;
    let updated=sql_query("UPDATE management_review_requests SET status='consumed',accepted_commit_id=$2 WHERE request_id=$1 AND status='approved'")
        .bind::<Text,_>(id).bind::<Text,_>(commit.commit_id.as_str()).execute(conn).await.map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(refused(
            "approval_required",
            "management review consumption lost its exact pending cut",
        ));
    }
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
    let votes = prepared
        .methods
        .iter()
        .map(|m| &m.signature)
        .filter(|vote| {
            matches!(
                &vote.input.approval_context,
                arkret_wire::ApprovalContext::Management { .. }
            )
        })
        .collect::<Vec<_>>();
    if votes.is_empty() {
        let accounts = configuration_account.into_iter().collect::<Vec<_>>();
        if !accounts.is_empty() || !extra_realms.is_empty() {
            lock_current_account_realms(
                conn,
                &event_realm_id,
                &accounts,
                prepared.management_current.as_ref(),
                &extra_realms,
            )
            .await?;
        }
        return Ok(());
    }
    let id = voted_request_id(conn, event, &votes).await?;
    let row = read(conn, &id, false).await?.ok_or_else(hidden)?;
    let request = row.request();
    let candidate = candidate_event(&request)?;
    if json!(candidate) != json!(event) {
        return Err(refused(
            "duplicate_conflict",
            "approved candidate bytes changed",
        ));
    }
    let mut required = material_accounts(&row, &request.requester_actor_id, &[])?;
    required.extend(configuration_account.clone());
    let current = prepared.management_current.as_ref();
    if required.iter().any(|account| {
        !current.is_some_and(|current| {
            current
                .observations
                .iter()
                .any(|observation| &observation.record().account_id == account)
        })
    }) {
        return Err(refused(
            "revision_unavailable",
            "management participants changed after current preparation",
        ));
    }
    let accounts = if row.status == "consumed" && configuration_account.is_none() {
        Vec::new()
    } else {
        current
            .ok_or_else(|| {
                refused(
                    "revision_unavailable",
                    "management AA observations are unavailable",
                )
            })?
            .observations
            .iter()
            .map(|observation| observation.record().account_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    lock_current_account_realms(conn, &event_realm_id, &accounts, current, &extra_realms).await?;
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
            let (_, decision) = applet::select_current_creation(conn, event, at).await?;
            if !decision.review_requirements.is_empty() {
                if let Some(candidate) = crate::realm_actor_control::creation(event)?
                    && at >= candidate.expires_at
                {
                    let pending = sql_query(
                        "SELECT to_jsonb(EXISTS(SELECT 1 FROM management_review_requests
                         WHERE realm_id=$1 AND target_digest=$2 AND created_at<$3
                           AND status IN ('pending','approved') AND expires_at>$4)) AS value",
                    )
                    .bind::<Text, _>(event_realm_id.as_str())
                    .bind::<Text, _>(arkret_canonical::canonical_sha256(event).map_err(invalid)?)
                    .bind::<Timestamptz, _>(candidate.expires_at)
                    .bind::<Timestamptz, _>(at)
                    .get_result::<JsonRow>(&mut *conn)
                    .await
                    .map_err(PersistenceError::database)?;
                    if pending.value != true {
                        return Err(refused(
                            "failed_precondition",
                            "creation candidate expired before acceptance or review registration",
                        ));
                    }
                }
                return Err(refused(
                    "approval_required",
                    "creation requires its current private management decision",
                ));
            }
        }
        if let Some(coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard)) = producer
        {
            let (registration, _) =
                crate::applet_device_admission::installation(conn, event, guard, at).await?;
            if crate::applet_scope_profiles::is_profile(event)
                && !crate::boxed_future(|| {
                    crate::applet_scope_profiles::prepare(conn, event, guard, at)
                })
                .await?
                .is_public()
            {
                return Ok(None);
            }
            let (_, decision) =
                crate::applet_device_admission::select_management(conn, event, &registration, at)
                    .await?;
            if !decision.review_requirements.is_empty() {
                return Err(refused(
                    "approval_required",
                    "native action requires its current private management decision",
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

    #[test]
    fn map_ghost_review_retains_service_original_and_realm_installation() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/lightweight-ghost-admission-audit-fixture.json",
        )
        .unwrap();
        let request: ManagementReviewRequestBody =
            serde_json::from_value(fixture["management_review"].clone()).unwrap();
        assert!(applet::creation(&request));
        let event = candidate_event(&request).unwrap();
        let ghost = crate::realm_ghost::creation(event).unwrap().unwrap();
        assert_eq!(event.actor_id, request.requester_actor_id);
        assert_eq!(event.applet_id.as_ref(), Some(&ghost.applet_id));
        assert_eq!(
            crate::realm_actor_control::effective_scope(event).unwrap(),
            request.effective_scope
        );
        assert_eq!(
            json!(event),
            fixture["management_review"]["target"]["event"]
        );
    }

    fn realm_control_producer()
    -> arkret_models_kernel::authority_commit::RealmControlHistoricalSignerFact {
        use arkret_models_kernel::authority_commit::{
            RealmControlHistoricalSignerFact, RealmControlHistoricalSignerFactKind,
        };
        let event = candidate();
        let principal = "ak:did_core:webvh:z6mkfixture".parse().unwrap();
        RealmControlHistoricalSignerFact {
            kind: RealmControlHistoricalSignerFactKind::RealmControl,
            event_id: event.event_id.clone(),
            actor_id: ActorId::realm(
                arkret_wire::RealmActorId::new(
                    event.require_realm_id().expect("Realm fixture"),
                    principal,
                )
                .unwrap(),
            ),
            verification_method: arkret_wire::DidUrl::new(
                "did:webvh:z6mkfixture:review.example#control",
            )
            .unwrap(),
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode([7; 32]),
            )
            .unwrap(),
            accepted_at: event.created_at,
            control_event_ref: arkret_wire::CommittedEventRef {
                event_id: event.event_id.clone(),
                commit_id: arkret_wire::StreamCommitId::from_digest([8; 32]),
                stream_ref: arkret_wire::StreamRef::RealmControl {
                    realm_id: event.require_realm_id().expect("Realm fixture"),
                },
                stream_position: 1,
            },
        }
    }

    #[test]
    fn management_review_producer_fact_uses_canonical_private_time() {
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
        let original = realm_control_producer();
        original
            .actor_id
            .as_realm_actor_id()
            .unwrap()
            .validate()
            .unwrap();
        assert_eq!(
            serde_json::from_value::<
                arkret_models_kernel::authority_commit::RealmControlHistoricalSignerFact,
            >(json!(original))
            .unwrap(),
            original,
        );
        assert_eq!(
            serde_json::from_value::<HistoricalProducerSignerFact>(json!(original)).unwrap(),
            HistoricalProducerSignerFact::RealmControl(original.clone()),
            "the original typed producer is valid before inserting private database time",
        );
        let mut pins = json!(original);
        pins.as_object_mut().unwrap().remove("accepted_at");
        let frozen = pins.clone();
        for timestamp in [
            "2026-10-29T20:00:00.123456Z",
            "2026-10-29T20:00:00.000Z",
            "1969-12-31T23:59:59.999500Z",
        ] {
            let at: Timestamp = timestamp.parse().unwrap();
            let mut expected = original.clone();
            expected.accepted_at = arkret_canonical::normalize_timestamp_canonical(at);
            assert_eq!(
                reviewed_producer_fact(&pins, at).unwrap(),
                HistoricalProducerSignerFact::RealmControl(expected),
                "private database precision must not corrupt the frozen producer: {timestamp}",
            );
            assert_eq!(pins, frozen, "immutable review pins must not be rewritten");
        }
    }

    #[test]
    fn management_review_producer_fact_retains_closed_schema() {
        let original = realm_control_producer();
        let mut pins = json!(original);
        pins.as_object_mut().unwrap().remove("accepted_at");
        assert!(reviewed_producer_fact(&pins, original.accepted_at).is_ok());
        let mut unknown = pins.clone();
        unknown["unregistered_member"] = json!(true);
        assert!(reviewed_producer_fact(&unknown, original.accepted_at).is_err());
        pins.as_object_mut().unwrap().remove("actor_id");
        assert!(reviewed_producer_fact(&pins, original.accepted_at).is_err());
    }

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
        json!({"rule_id":id,"priority":priority,"kind":"agent","agent_target":{"kind":"all"},
            "agent_operations":["join","publish"],"effect":"require_review",
            "review_requirement":{"approver_actor_ids":[ActorId::account(account(admin)),ActorId::account(account("second-admin"))],"min_approver_count":min_approver_count,"max_age_ms":3600000}})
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
    #[test]
    fn management_review_local_observation_is_not_authority_revision() {
        let original = json!({"evaluated_at":"2026-10-12T00:00:00.000Z","membership_revision":{"commit_id":"original"},"effective_grants":[{"current_revision":"original"}]});
        let mut later = original.clone();
        later["evaluated_at"] = json!("2026-10-12T00:01:00.000Z");
        assert_eq!(
            stable_qualification(original.clone()),
            stable_qualification(later.clone())
        );
        later["effective_grants"][0]["current_revision"] = json!("changed");
        assert_ne!(stable_qualification(original), stable_qualification(later));
    }
}

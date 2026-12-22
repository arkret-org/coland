use arkret_models_collaboration::agent_operations::AgentLifecycleState;

use super::*;

/// Action that authorizes a Realm join / membership review decision.
///
/// Kept in one place so the member-state review branches and the join
/// application surfaces cannot drift into different action sets.
pub(crate) const REALM_MEMBERSHIP_ADMIN_ACTIONS: &[&str] =
    &[arkret_wire::CapabilityActionId::REALM_ADMIN];

pub(super) async fn validate_member_state_policy(
    state: &AppState,
    operation: &Operation,
    agent_membership_cascade: bool,
) -> Result<(), &'static str> {
    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    if kinds::canonical_kind_for_operation(operation) != Some(arkret_wire::EventKind::MemberState) {
        return Ok(());
    }
    let carries_cascade_cause = operation.payload.get("membership_cause").is_some()
        || operation
            .payload
            .pointer("/agent_controller_binding/controller_terminal_event_id")
            .is_some();
    if carries_cascade_cause
        && (!agent_membership_cascade
            || operation.payload.get("membership").and_then(Value::as_str) != Some("leave")
            || operation
                .payload
                .get("membership_cause")
                .and_then(Value::as_str)
                != Some("controller_membership_ended")
            || operation
                .payload
                .pointer("/agent_controller_binding/controller_terminal_event_id")
                .and_then(Value::as_str)
                .is_none())
    {
        return Err("agent_membership_cascade_required");
    }
    if !agent_membership_cascade
        && matches!(
            operation.payload.get("membership").and_then(Value::as_str),
            Some("leave" | "ban")
        )
        && controller_has_bound_agent_memberships(state, operation)
    {
        return Err("agent_membership_cascade_required");
    }
    if operation.payload.get("membership").and_then(Value::as_str) == Some("join") {
        let target = membership_target(operation);
        let actor = &operation.context.sender;
        let Some(target) = target else {
            return Err("invalid_membership_target");
        };
        if actor == &target {
            return Ok(());
        }
        if let Some(agent) = agent_controlled_by_record(state, &target, actor).await {
            match agent.state {
                AgentLifecycleState::Active => {}
                AgentLifecycleState::Paused => return Err("agent_paused"),
                AgentLifecycleState::Deactivated => return Err("agent_deactivated"),
            }
            if !realm_member_is_joined(state, operation_realm_id.as_str(), actor).await {
                return Err("not_member");
            }
            let binding = operation
                .payload
                .get("agent_controller_binding")
                .cloned()
                .and_then(|value| {
                    serde_json::from_value::<
                        arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding,
                    >(value)
                    .ok()
                })
                .ok_or("agent_controller_binding_missing")?;
            let projection = state.projections().snapshot();
            let actor_key = actor.to_string();
            let current_controller = projection
                .member(operation_realm_id.as_str(), &actor_key)
                .ok_or("not_member")?;
            let current_authority = actor
                .as_account_id()
                .ok_or("agent_controller_binding_invalid")?
                .clone();
            if binding.controller_account_id != current_authority
                || Some(&binding.controller_account_id.principal_id) != actor.signing_principal_id()
                || current_controller.membership_event_ref.as_deref()
                    != Some(binding.controller_membership_generation_ref.as_str())
                || binding.controller_terminal_event_ref.is_some()
                || operation.payload.get("membership_cause").is_some()
            {
                return Err("agent_controller_binding_invalid");
            }
            drop(projection);
            if !has_active_accountability_grant(state, &target, actor).await {
                return Err(arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING);
            }
            let realm_scope = arkret_wire::ScopeRef::Realm {
                realm_id: operation_realm_id.clone(),
            };
            if scope_has_accepted_mls_genesis(state, &realm_scope).await?
                && !crate::routing::mls::has_claimable_realm_membership_keypackage(
                    state,
                    target
                        .signing_principal_id()
                        .ok_or("capability_denied")?
                        .as_str(),
                    operation_realm_id.as_str(),
                )
                .await
            {
                return Err(coland_services::operation_semantics::REASON_KEYPACKAGE_NOT_FOUND);
            }
            return Ok(());
        }
        let realm_id = operation_realm_id.as_str();
        if actor_governs_realm(
            state,
            realm_id,
            actor,
            REALM_MEMBERSHIP_ADMIN_ACTIONS,
            operation.created_at,
        )
        .await?
        {
            return Ok(());
        }
        return Err("missing_capability");
    }
    if operation.payload.get("membership").and_then(Value::as_str) == Some("leave") {
        let actor = &operation.context.sender;
        let Some(target) = membership_target(operation) else {
            return Err("invalid_membership_target");
        };
        if actor == &target || agent_controlled_by(state, &target, actor, false).await {
            return Ok(());
        }
        let realm_id = operation_realm_id.as_str();
        if actor_governs_realm(
            state,
            realm_id,
            actor,
            REALM_MEMBERSHIP_ADMIN_ACTIONS,
            operation.created_at,
        )
        .await?
        {
            return Ok(());
        }
        return Err("missing_capability");
    }
    if operation.payload.get("membership").and_then(Value::as_str) != Some("ban") {
        return Ok(());
    }
    let actor = &operation.context.sender;
    // capabilities.md section 16 - `ak.realm.admin` governs `ak.member.state`
    // writes, and section 3.2 lets the Realm owner aggregate stand in for it.
    // Both legs are resolved by the shared governance predicate; the
    // discardable `realm_states[..].owner` mirror is never an allow.
    let realm_id = operation_realm_id.as_str();
    if actor_governs_realm(
        state,
        realm_id,
        actor,
        &[arkret_wire::CapabilityActionId::REALM_ADMIN],
        operation.created_at,
    )
    .await?
    {
        return Ok(());
    }
    Err("missing_capability")
}

fn controller_has_bound_agent_memberships(state: &AppState, operation: &Operation) -> bool {
    let Ok(operation_realm_id) = operation.require_realm_id() else {
        return false;
    };
    let Some(controller_actor_id) = membership_target(operation) else {
        return false;
    };
    let projection = state.projections().snapshot();
    let controller_key = controller_actor_id.to_string();
    let Some(controller) = projection.member(operation_realm_id.as_str(), &controller_key) else {
        return false;
    };
    let Some(generation) = controller.membership_event_ref.as_deref() else {
        return false;
    };
    let Some(authority) = controller_actor_id.as_account_id() else {
        return false;
    };
    projection
        .agent_membership_bindings
        .iter()
        .any(|((realm_id, agent_id), binding)| {
            realm_id == operation_realm_id.as_str()
                && &binding.controller_account_id == authority
                && binding.controller_membership_generation_ref.as_str() == generation
                && projection.effective_agent_membership_base(realm_id, agent_id)
        })
}

async fn agent_controlled_by_record(
    state: &AppState,
    agent_id: &arkret_wire::ActorId,
    controller_actor_id: &arkret_wire::ActorId,
) -> Option<coland_services::identity::AgentPrincipalRecord> {
    state
        .agent_principals()
        .agent(agent_id.signing_principal_id()?.as_str())
        .await
        .ok()
        .flatten()
        .filter(|record| {
            Some(record.controller_principal_id.as_str())
                == controller_actor_id
                    .signing_principal_id()
                    .map(|id| id.as_str())
        })
}

async fn realm_member_is_joined(
    state: &AppState,
    realm_id: &str,
    actor_id: &arkret_wire::ActorId,
) -> bool {
    let actor_key = actor_id.to_string();
    if state
        .projections()
        .snapshot()
        .member(realm_id, &actor_key)
        .is_some_and(|member| member.state == "join")
    {
        return true;
    }
    crate::routing::spaces::space::realm_has_member_by_id(state, realm_id, &actor_key).await
}

/// The controller's accountability for the Agent, read from the committed
/// `identity_accountability` typed current (`zh/models/actor.md` section
/// 3.3.1): either the provision projection or an independent grant.
async fn has_active_accountability_grant(
    state: &AppState,
    agent_id: &arkret_wire::ActorId,
    controller_actor_id: &arkret_wire::ActorId,
) -> bool {
    let (Some(controller), Some(agent)) = (
        controller_actor_id.signing_principal_id(),
        agent_id.signing_principal_id(),
    ) else {
        return false;
    };
    state
        .actor_control()
        .accountability_verified_at(controller, agent, arkret_canonical::Timestamp::now())
        .await
        .unwrap_or(false)
}

async fn agent_controlled_by(
    state: &AppState,
    agent_id: &arkret_wire::ActorId,
    controller_actor_id: &arkret_wire::ActorId,
    require_active: bool,
) -> bool {
    let Some(agent) = agent_id.signing_principal_id() else {
        return false;
    };
    let Ok(Some(record)) = state.agent_principals().agent(agent.as_str()).await else {
        return false;
    };
    Some(record.controller_principal_id.as_str())
        == controller_actor_id
            .signing_principal_id()
            .map(|id| id.as_str())
        && (!require_active || record.state == AgentLifecycleState::Active)
}

/// COT-06-004 — capability gate for `ak.realm.default_strand.set`. Mirrors the
/// ban / moderation gates: the actor MUST hold `ak.realm.default_strand.set`
/// (or the broader `ak.realm.admin`) on it.
/// fail-closed `missing_capability` otherwise.
pub(super) async fn validate_set_default_strand_policy(
    state: &AppState,
    operation: &Operation,
) -> Result<(), &'static str> {
    if kinds::canonical_kind_for_operation(operation)
        != Some(arkret_wire::EventKind::RealmDefaultStrandSet)
    {
        return Ok(());
    }
    let actor = &operation.context.sender;
    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    let realm_id = operation_realm_id.as_str();
    // A grant of either the precise action or the broad realm-admin action
    // authorizes the write. `ak.realm.admin` aggregates Realm governance, so
    // an admin holder need not also hold the narrow set_default_strand action.
    if crate::authz::actor_may(
        state,
        realm_id,
        actor,
        &[
            arkret_wire::CapabilityActionId::REALM_DEFAULT_STRAND_SET,
            arkret_wire::CapabilityActionId::REALM_ADMIN,
        ],
        realm_id,
        operation.created_at,
    )
    .await?
    {
        return Ok(());
    }
    Err("missing_capability")
}

/// SOL-ORG-07 (model C) — verify the organization-side proof signature against
/// the organization's OWN DID document.
///
/// The signing key MUST be a verification method controlled by `organization_id`
/// (`authorization.verification_method`); coland resolves that document from its
/// own DID store and verifies the detached Ed25519 signature over the
/// SDK-canonical statement transcript
/// ([`arkret_models_kernel::events_payloads::realm_organization_statement_signing_bytes`]). This is
/// the cryptographic anchor that makes "organization consent" unforgeable: only
/// a holder of the organization's own DID key can produce an accepted statement,
/// and no external party (not even a Realm admin) can forge it.
pub(super) async fn verify_realm_organization_proof_signature(
    state: &AppState,
    realm_id: &arkret_wire::RealmId,
    payload: &arkret_models_kernel::events_payloads::RealmOrganizationPayload,
) -> Result<(), &'static str> {
    use base64::Engine as _;

    let proof_b64 = match &payload.authorization.proof {
        arkret_models_kernel::events_payloads::SignatureMaterial::NonEmptyString(value) => {
            value.as_str()
        }
        arkret_models_kernel::events_payloads::SignatureMaterial::Variant1(_) => {
            return Err("organization_statement_unverified");
        }
    };
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(proof_b64.trim())
        .map_err(|_| "organization_statement_unverified")?;
    let signature = ed25519_dalek::Signature::from_slice(&sig_bytes)
        .map_err(|_| "organization_statement_unverified")?;

    // Resolves the key from the organization's own DID document AND enforces
    // verification-method controller == organization_id (the security anchor).
    let signer_did = arkret_identity::verification_method_did(
        payload.authorization.verification_method.as_str(),
    )
    .map_err(|_| "organization_statement_unverified")?;
    let signer_core_id = arkret_wire::project_did_to_core_id(&signer_did)
        .map_err(|_| "organization_statement_unverified")?;
    if signer_core_id != payload.organization_id {
        return Err("organization_statement_unverified");
    }
    let public_key = crate::jws_verify::resolve_ed25519_pubkey_at(
        state,
        payload.authorization.verification_method.as_str(),
        payload.authorization.signed_at,
    )
    .await
    .map_err(|_| "organization_statement_unverified")?;

    let signing_bytes =
        arkret_models_kernel::events_payloads::realm_organization_statement_signing_bytes(
            realm_id, payload,
        )
        .map_err(|_| "organization_statement_unverified")?;
    public_key
        .verify_strict(&signing_bytes, &signature)
        .map_err(|_| "organization_statement_unverified")
}

/// SOL-ORG-03 — two-sided authorization gate for `ak.realm.organization`.
///
///   - **Realm side**: the actor admitting the statement into Realm history MUST hold
///     `ak.realm.admin` on it. A plain OIDC human session only proves the executor's identity; it
///     does not by itself create organization principal control, so the executor still needs the
///     Realm-admin capability. fail-closed `missing_capability` otherwise.
///   - **Organization side**: the statement MUST pass the SDK fail-closed verifier. Delegated
///     issuer roles (`governance_service` / `account_authority`) require a `delegation_ref`;
///     without a runtime delegation resolver wired at this layer they are rejected here
///     (`NoDelegationResolver`), so a Realm admin alone cannot forge organization consent.
pub(super) async fn validate_realm_organization_policy(
    state: &AppState,
    operation: &Operation,
) -> Result<(), &'static str> {
    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    if kinds::canonical_kind_for_operation(operation)
        != Some(arkret_wire::EventKind::RealmOrganization)
    {
        return Ok(());
    }
    // Organization side — strong-typed parse + SDK verifier (fail-closed).
    let payload = operation
        .typed_payload::<arkret_wire::event_spec::RealmOrganization>()
        .map_err(|_| arkret_wire::ErrorCode::SCHEMA_VIOLATION)?;
    arkret_policy::verify_realm_organization_statement(
        &payload,
        &operation_realm_id,
        arkret_canonical::Timestamp::now(),
        &arkret_policy::NoDelegationResolver,
    )
    .map_err(|_| "organization_statement_unverified")?;

    // Cryptographic organization-side proof verification (model C): the proof
    // MUST be a real detached signature at the organization's historical
    // signed_at state, including in development deployments.
    verify_realm_organization_proof_signature(
        state,
        &operation.require_realm_id().map_err(|_| "realm_required")?,
        &payload,
    )
    .await?;

    // Realm side — explicit `ak.realm.admin`. The executor identity comes from
    // the envelope sender / authorization.executed_by; a bare OIDC session is
    // not sufficient on its own.
    let actor = &operation.context.sender;
    let realm_id = operation_realm_id.as_str();
    if crate::authz::actor_may(
        state,
        realm_id,
        actor,
        &[arkret_wire::CapabilityActionId::REALM_ADMIN],
        realm_id,
        operation.created_at,
    )
    .await?
    {
        return Ok(());
    }
    Err("missing_capability")
}

/// P2 — capability gate for the moderation control-plane events ingested at
/// `/_arkret/self/events` (content-moderation.md §2.6; capability-
/// action-registry.json). Mirrors [`validate_member_state_policy`]'s ban
/// gate: the actor MUST hold the matching moderation capability action on the
/// Realm. Realm ownership alone is not a capability; fail closed with
/// `missing_capability` otherwise.
///
/// Action mapping (capability-action-registry.json):
/// - `ak.moderation.decision`            → governance policy action or narrow decision action
/// - `ak.moderation.decision.lift`       → governance policy action or narrow lift action
pub(super) async fn validate_moderation_event_policy(
    state: &AppState,
    operation: &Operation,
) -> Result<(), &'static str> {
    let Some(kind) = kinds::canonical_kind_for_operation(operation) else {
        return Ok(());
    };
    let actions = match &kind {
        arkret_wire::EventKind::ModerationDecision => &[
            arkret_wire::CapabilityActionId::POLICY_MANAGE,
            arkret_wire::CapabilityActionId::MODERATION_DECISION,
        ][..],
        arkret_wire::EventKind::ModerationReviewResolve => &[
            arkret_wire::CapabilityActionId::POLICY_MANAGE,
            arkret_wire::CapabilityActionId::MODERATION_REVIEW_RESOLVE,
        ][..],
        arkret_wire::EventKind::ModerationDecisionLift => &[
            arkret_wire::CapabilityActionId::POLICY_MANAGE,
            arkret_wire::CapabilityActionId::MODERATION_DECISION_LIFT,
        ][..],
        _ => return Ok(()),
    };

    // Peer/service-originated federation operations predate a typed actor
    // envelope; they stay accepted so convergence/backfill keep working
    // (mirrors the ban gate). Direct client submits always carry an actor.
    let Some(actor) = moderation_actor(operation, &kind)? else {
        return Ok(());
    };

    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    let realm_id = operation_realm_id.as_str();
    if crate::authz::actor_may(
        state,
        realm_id,
        actor,
        actions,
        realm_id,
        operation.created_at,
    )
    .await?
    {
        return Ok(());
    }
    Err("missing_capability")
}

pub(super) async fn validate_call_recording_start_policy(
    state: &AppState,
    operation: &Operation,
) -> Result<(), &'static str> {
    if kinds::canonical_kind(operation) != arkret_wire::EventKind::CallRecordingStart {
        return Ok(());
    }
    let payload = call_recording_start_payload(operation)?;
    let action = call_recording_start_required_action(&payload);
    let actor = &operation.context.sender;
    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    let realm_id = operation_realm_id.as_str();
    if crate::authz::actor_may(
        state,
        realm_id,
        actor,
        &[action],
        realm_id,
        operation.created_at,
    )
    .await?
    {
        return Ok(());
    }
    if action == arkret_wire::CapabilityActionId::CALL_TRANSCRIBE {
        Err(arkret_wire::ReasonCode::TRANSCRIPTION_DENIED)
    } else {
        Err("missing_capability")
    }
}

fn call_recording_start_payload(
    operation: &Operation,
) -> Result<
    arkret_models_collaboration::events_payloads::call::CallRecordingStartPayload,
    &'static str,
> {
    operation
        .typed_payload::<arkret_wire::event_spec::CallRecordingStart>()
        .map_err(|_| arkret_wire::ErrorCode::SCHEMA_VIOLATION)
}

pub(super) fn call_recording_start_required_action(
    payload: &arkret_models_collaboration::events_payloads::call::CallRecordingStartPayload,
) -> &'static str {
    match payload.capture_kind {
        arkret_models_collaboration::events_payloads::call::RecordingCaptureKind::Transcript => {
            arkret_wire::CapabilityActionId::CALL_TRANSCRIBE
        }
        arkret_models_collaboration::events_payloads::call::RecordingCaptureKind::Recording => {
            arkret_wire::CapabilityActionId::CALL_RECORD
        }
    }
}

/// Extract the authoring actor for a moderation event from the spec field for
/// that kind. The projection adapter injects envelope.actor_id into
/// payload.sender; when both sender and the kind-specific actor are present
/// they must match so a privileged sender cannot spoof the decision issuer.
pub(super) fn moderation_actor<'a>(
    operation: &'a Operation,
    kind: &arkret_wire::EventKind,
) -> Result<Option<&'a arkret_wire::ActorId>, &'static str> {
    let actor_principal = match kind {
        arkret_wire::EventKind::ModerationDecision
        | arkret_wire::EventKind::ModerationReviewResolve => operation
            .payload
            .get("issuer_id")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or("moderation_decision_issuer_missing")?,
        arkret_wire::EventKind::ModerationDecisionLift => {
            return Ok(Some(&operation.context.sender));
        }
        _ => return Ok(None),
    };
    if operation
        .context
        .sender
        .signing_principal_id()
        .map(|id| id.as_str())
        != Some(actor_principal)
    {
        return Err("moderation_actor_mismatch");
    }
    Ok(Some(&operation.context.sender))
}

#[cfg(test)]
pub(super) async fn active_direct_conversation_binding_for_realm(
    state: &AppState,
    realm_id: &str,
) -> Result<Option<coland_services::identity::DirectConversationBindingRecord>, &'static str> {
    let Some(facts) = state
        .event_queries()
        .direct_conversation_durable_state_for_realm(realm_id)
        .await
        .map_err(|_| "agent_context_authorization_ref_lookup")?
    else {
        return Ok(None);
    };
    let Some(current) = facts.binding.as_ref() else {
        return Ok(None);
    };
    let binding = crate::routing::identity::account::durable_binding_record(state, current)
        .await
        .map_err(|_| "agent_context_authorization_ref_binding")?;
    Ok(
        crate::routing::identity::account::direct_binding_matches_projection(state, &binding)
            .then_some(binding),
    )
}

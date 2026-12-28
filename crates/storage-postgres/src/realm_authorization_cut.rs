//! Same-cut authorization of capability-gated Realm Events.
//!
//! The governing Station decides whether an Event's actor may author its kind
//! from four Realm-stream typed current results read inside the accepting
//! transaction: `realm_authority_root`, every `capability_grant` of the Realm,
//! `realm_policy_bundle` and the actor's own `member_state`
//! (`authz/event-auth-state-resolution.md` §1, `authz/capabilities.md` §18).
//!
//! [`authorize_capability_gated_event_with_approvals`] first takes the Realm
//! authority row lock. Every writer of those four families commits on the Realm
//! stream through the same row, so the verdict and the Commit it gates are one
//! cut: a grant revoked before this transaction took the lock is observed here,
//! and one revoked after it cannot commit until this transaction has ended.
//! The in-process reducer projection is never an input.
//!
//! The authorizing actions of a kind are exactly the capability actions whose
//! registered `target_event_kinds` list it; there is no second per-kind list.
//! The current root controller holds the effective `ak.realm.owner` aggregate
//! (`authz/capabilities.md` §3.2) and therefore every kind that aggregate
//! lists; any other actor needs an active Capability Grant naming one of the
//! authorizing actions on a selector covering the Realm, with an intact issuer
//! chain. Membership is a required input, never an authorization source.
//!
//! Every grant is judged by [`coland_storage::evaluate_grants`], the single
//! constraint evaluator (`authz/constraint-schema.md` §15.4); a hard quota a
//! satisfied grant owes is reserved on the quota authority inside the same
//! transaction ([`crate::capability_quota`]), so the reservation commits or
//! rolls back with the Event it admits.
//!
//! An action whose registry row lists `required_evaluator_checks` is never
//! sufficient on its own: only a kind-specific caller that discharges those
//! checks may count it. The one such check decided here is
//! `actor_eq_target_author` of the `.own` Message actions
//! ([`RealmAuthorizationCut::require_authored_target_in_connection`]).
//!
//! The Realm authority row lock taken first is the one dependency lock of the
//! cut. Every writer of the root, grant, policy bundle and member rows, and of
//! the Realm's terminal lifecycle, commits on the Realm stream through that
//! row (`authz/capabilities.md` §3.2), so a concurrent change of any of them
//! either committed before the lock was granted and is read here, or waits
//! for this transaction and is decided against its result.

use std::collections::BTreeMap;

use arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, CapabilitySubject, GrantConstraintEffect, GrantConstraintKind,
    IssuerAuthorityRef,
};
use arkret_wire::{
    ActorId, CapabilityActionId, CurrentRevision, EventKind, GrantId, RealmId, StrandId,
    WireResourceSelector,
};
use coland_storage::{
    ActorRealmAuthorization, AuthorizationOperation, GrantAuthorityCut, GrantEvaluation,
    OperationFacts,
};

use super::{
    AsyncPgConnection, Jsonb, OptionalExtension, PersistenceError, PersistenceResult,
    QueryableByName, RunQueryDsl, Text, sql_query,
};
use crate::capability_grant_current_states::{
    CapabilityGrantCurrentStateReadRow, RealmAuthorityRootCurrent, RealmAuthorityRootReadRow,
    decode_authority_root, decode_row, grant_is_active_at,
};
use crate::direct_conversation_admission::ProfileAuthority;

mod call_delegated_account;

/// Locate the narrow delegated Call PCR for the shared, globally sorted lock plan.
/// Current lifecycle refusal is deferred until after immutable replay lookup.
pub(crate) async fn call_delegated_account_candidate_realms(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<Vec<RealmId>> {
    call_delegated_account::candidate_realms(conn, event).await
}

/// The value members of the closed `realm-profile.schema.json` object, the
/// `schema` discriminator excepted (`models/realm-and-space.md` section 2.3.A:
/// `title`, `summary` and `avatar_blob_ref` are carried only by
/// `ak.realm.profile`).
const REALM_PROFILE_VALUE_FIELDS: [&str; 3] = ["title", "summary", "avatar_blob_ref"];

#[derive(QueryableByName)]
struct PolicyBundleRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(QueryableByName)]
struct MembershipRow {
    #[diesel(sql_type = Text)]
    membership: String,
}

#[derive(QueryableByName)]
struct LifecycleRow {
    #[diesel(sql_type = Jsonb)]
    payload: serde_json::Value,
    #[diesel(sql_type = Text)]
    kind: String,
}

#[derive(QueryableByName)]
struct LockedAuthorityRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
}

fn capability_denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}

fn current_authority_error(
    error: arkret_policy::grant_authority::AuthorityError,
) -> PersistenceError {
    if matches!(
        error,
        arkret_policy::grant_authority::AuthorityError::Unproved
            | arkret_policy::grant_authority::AuthorityError::UnprovedPath
    ) {
        PersistenceError::Conflict(format!(
            "revision_unavailable: current grant source is unproved: {error}"
        ))
    } else {
        capability_denied(format!("current grant source is invalid: {error}"))
    }
}

/// Classification survives missing lifecycle/current projections and binds the
/// complete AccountId. It grants no membership or current controller authority.
pub(crate) async fn is_owned_agent_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct Present {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        present: bool,
    }
    let actor = ActorId::account(account.clone());
    Ok(sql_query(
        "SELECT EXISTS(SELECT 1 FROM agent_provisioning_current_states p \
         JOIN pcr_genesis_units g ON g.realm_id=p.realm_id \
         WHERE p.agent_id=$1 AND g.station_id=$2) \
         OR EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.state='committed' AND e.kind='ak.agent.provision' \
           AND e.envelope->'payload'->>'agent_id'=$1 \
           AND e.envelope->'actor_id'->'account_id'->>'station_id'=$2 \
           AND c.realm_id=e.realm_id \
           AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',e.realm_id)) \
         OR EXISTS(SELECT 1 FROM member_state_current_states m \
         JOIN stream_commits c ON c.commit_id=m.current_commit_id \
           AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position \
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
         WHERE m.realm_id=$3 AND m.member_id=$4 \
           AND e.envelope->'payload' ? 'agent_controller_binding') AS present",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(actor.to_string())
    .get_result::<Present>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present)
}

/// Verified current ownership shared by action and member-read admission.
/// The caller holds the Realm lock or one repeatable-read visibility cut.
pub(crate) async fn owned_controller_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<ActorId>> {
    Box::pin(read_owned_controller_in_connection(
        conn, realm_id, actor, at, true,
    ))
    .await
}

/// G can prove the two currently accepted project joins. H authenticates the
/// foreign endpoint before requesting disclosure and again at byte handoff.
pub(crate) async fn foreign_project_read_pair(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<crate::agent_interaction_current_states::GovernedJoinPair>> {
    let Some(account) = actor.as_account_id() else {
        return Ok(None);
    };
    let role = sql_query("SELECT EXISTS(SELECT 1 FROM realm_authorities a
        JOIN realm_bootstrap_current_states g ON g.realm_id=a.realm_id AND g.state_family='realm_genesis'
        WHERE a.realm_id=$1 AND g.value->>'purpose'='collaboration' AND a.service_id=current_device_inventory_station()
        AND a.service_id<>$2 AND NOT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.realm_id=a.realm_id AND c.governance_generation=a.generation AND e.kind='ak.realm.governance_station.change')) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !role.present || !is_owned_agent_in_connection(conn, realm, account).await? {
        return Ok(None);
    }
    let pair = crate::agent_interaction_current_states::governed_join_pair(
        conn, realm, account, at, false, None,
    )
    .await?
    .ok_or_else(|| capability_denied("foreign Agent or controller is no longer joined"))?;
    if pair.controller.station_id != account.station_id
        || is_owned_agent_in_connection(conn, realm, &pair.controller).await?
    {
        return Err(capability_denied(
            "foreign Agent has no eligible controller",
        ));
    }
    Ok(Some(pair))
}

/// Read ownership without admission locks from one repeatable-read snapshot.
pub(crate) async fn owned_controller_snapshot_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<ActorId>> {
    if let Some(pair) = foreign_project_read_pair(conn, realm_id, actor, at).await? {
        return Ok(Some(ActorId::account(pair.controller)));
    }
    read_owned_controller_in_connection(conn, realm_id, actor, at, false).await
}

async fn read_owned_controller_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
    lock: bool,
) -> PersistenceResult<Option<ActorId>> {
    let Some(agent) = actor.as_account_id() else {
        return Ok(None);
    };
    // Classification is accepted ownership material, never a profile label.
    // A broken/removed binding must not turn a known Agent into a human.
    let known = is_owned_agent_in_connection(conn, realm_id, agent).await?;
    if !known {
        return Ok(None);
    }
    let controller = if lock {
        crate::agent_interaction_current_states::controller_in_connection(conn, realm_id, agent, at)
            .await?
    } else {
        crate::agent_interaction_current_states::controller_snapshot_in_connection(
            conn, realm_id, agent, at,
        )
        .await?
    }
    .ok_or_else(|| capability_denied("owned Agent current controller binding is unavailable"))?;
    let nested = is_owned_agent_in_connection(conn, realm_id, &controller).await?;
    if nested {
        return Err(capability_denied(
            "an Agent cannot supply another Agent's controller authority",
        ));
    }
    let account = sql_query(format!(
        "SELECT 'active' AS membership FROM accounts WHERE principal_id=$1 AND station_id=$2{}",
        if lock { " FOR SHARE" } else { "" }
    ))
    .bind::<Text, _>(controller.principal_id.as_str())
    .bind::<Text, _>(controller.station_id.as_str())
    .get_result::<MembershipRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    // Native Account identity is established by accepted PCR genesis, not by
    // the optional product account projection. Lock an existing projection so
    // its lifecycle writer remains serialized with this operation.
    if account.is_none() {
        #[derive(QueryableByName)]
        struct IdentityRow {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            present: bool,
        }
        let accepted = sql_query("SELECT EXISTS(SELECT 1 FROM principal_resolutions r JOIN pcr_genesis_units g ON g.realm_id=r.pcr_realm_id AND g.principal_id=r.principal_id AND g.station_id=r.station_id WHERE r.principal_id=$1 AND r.station_id=$2) AS present")
            .bind::<Text, _>(controller.principal_id.as_str())
            .bind::<Text, _>(controller.station_id.as_str())
            .get_result::<IdentityRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        if !accepted {
            return Err(capability_denied(
                "owned Agent controller identity is unavailable",
            ));
        }
    }
    let lifecycle = sql_query("SELECT l.state AS membership FROM account_lifecycle l JOIN accounts a ON a.pk=l.account_pk WHERE a.principal_id=$1 AND a.station_id=$2")
        .bind::<Text,_>(controller.principal_id.as_str())
        .bind::<Text,_>(controller.station_id.as_str())
        .get_result::<MembershipRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if lifecycle.is_some_and(|row| row.membership != "active") {
        return Err(capability_denied(
            "owned Agent controller account is not active",
        ));
    }
    Ok(Some(ActorId::account(controller)))
}

/// Resolve the immutable owned source from the two accepted current joins.
/// The caller fixes the transaction cut; no cached reference establishes liveness.
pub(crate) async fn owned_source_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    agent: &ActorId,
    at: arkret_canonical::Timestamp,
    lock: bool,
) -> PersistenceResult<Option<IssuerAuthorityRef>> {
    let Some(controller) =
        read_owned_controller_in_connection(conn, realm, agent, at, lock).await?
    else {
        return Ok(None);
    };
    #[derive(QueryableByName)]
    struct JoinRow {
        #[diesel(sql_type = Text)]
        member_id: String,
        #[diesel(sql_type = Jsonb)]
        envelope: serde_json::Value,
    }
    let members = vec![controller.to_string(), agent.to_string()];
    let rows = sql_query(format!(
        "SELECT m.member_id,e.envelope FROM member_state_current_states m \
         JOIN stream_commits c ON c.commit_id=m.current_commit_id \
           AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position \
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
         WHERE m.realm_id=$1 AND m.member_id=ANY($2) AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id) \
           AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$1) \
           AND e.realm_id=$1 AND e.scope_ref=c.stream_ref \
           AND c.commit_json->>'event_id'=e.envelope->>'event_id' \
         ORDER BY m.member_id{}",
        if lock { " FOR SHARE OF m" } else { "" }
    ))
    .bind::<Text, _>(realm.as_str())
    .bind::<super::Array<Text>, _>(&members)
    .load::<JoinRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut joins = BTreeMap::new();
    for row in rows {
        let event: arkret_wire::Event =
            serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
        let joined_member = match event.kind {
            EventKind::MemberState => {
                let member: arkret_models_kernel::governance::membership_invite::MembershipPayload =
                    serde_json::from_value(
                        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                    )
                    .map_err(PersistenceError::database)?;
                member
                    .to_value()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                (member.membership
                    == arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join)
                    .then_some(member.member_id)
            }
            EventKind::InviteAccept if row.member_id == controller.to_string() => {
                let accept: arkret_models_kernel::governance::membership_invite::InviteAcceptPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)
                        .map_err(PersistenceError::database)?)
                        .map_err(PersistenceError::database)?;
                accept
                    .validate_actor(&event.actor_id)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                event
                    .actor_id
                    .as_account_id()
                    .map(|_| event.actor_id.clone())
            }
            EventKind::RealmInviteLinkAccept if row.member_id == controller.to_string() => {
                let _accept: arkret_models_kernel::governance::realm_invite_link::RealmInviteLinkAcceptPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)
                        .map_err(PersistenceError::database)?)
                        .map_err(PersistenceError::database)?;
                event
                    .actor_id
                    .as_account_id()
                    .map(|_| event.actor_id.clone())
            }
            _ => None,
        };
        if event.realm_id().as_ref() != Some(realm)
            || joined_member.as_ref().map(ToString::to_string).as_deref()
                != Some(row.member_id.as_str())
            || joins.insert(row.member_id, event).is_some()
        {
            return Err(capability_denied(
                "owned source current join is inconsistent",
            ));
        }
    }
    let controller_join = joins
        .get(&controller.to_string())
        .ok_or_else(|| capability_denied("owned source controller join is unavailable"))?;
    let agent_join = joins
        .get(&agent.to_string())
        .ok_or_else(|| capability_denied("owned source Agent join is unavailable"))?;
    let binding: arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding =
        serde_json::from_value(agent_join.payload.get("agent_controller_binding")
            .cloned().ok_or_else(|| capability_denied("owned source binding is unavailable"))?)
            .map_err(PersistenceError::database)?;
    let controller_account_id = controller
        .as_account_id()
        .ok_or_else(|| capability_denied("owned source controller is not an account"))?;
    if binding.controller_account_id != *controller_account_id
        || binding.controller_membership_generation_ref != controller_join.event_id
        || binding.controller_terminal_event_ref.is_some()
    {
        return Err(capability_denied("owned source join generation differs"));
    }
    Ok(Some(IssuerAuthorityRef::OwnedAgent {
        realm_id: realm.clone(),
        controller_account_id: controller_account_id.clone(),
        controller_join_event_id: controller_join.event_id.clone(),
        agent_join_event_id: agent_join.event_id.clone(),
    }))
}

/// Resolve the actual native scope of a confirmed selector. Navigation ancestry
/// and caller-supplied context are never authority or personal Sidecar evidence.
async fn confirmed_resource_scope(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    target: &WireResourceSelector,
) -> PersistenceResult<Option<arkret_wire::ScopeRef>> {
    use arkret_wire::{ResourceSelectorKind as Kind, ScopeRef};
    target
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if target.realm_id.as_ref() != Some(realm) || target.validate().is_err() {
        return Ok(None);
    }
    match target.kind {
        Kind::Realm => Ok(Some(ScopeRef::Realm {
            realm_id: realm.clone(),
        })),
        Kind::Space => {
            let Some(id) = target
                .space_id
                .as_ref()
                .and_then(arkret_wire::SpaceSelectorId::exact)
            else {
                return Ok(None);
            };
            let row = sql_query("SELECT s.value FROM space_current_states s JOIN stream_commits c ON c.realm_id=s.realm_id AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE c.stream_ref=jsonb_build_object('kind','realm','realm_id',s.realm_id) AND s.realm_id=$1 AND s.space_id=$2")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(id.as_str()).get_result::<PolicyBundleRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let Some(row) = row else { return Ok(None) };
            let space: arkret_models_collaboration::objects::space::Space =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            if space.id.as_ref() != Some(id) || space.realm_id != *realm {
                return Ok(None);
            }
            Ok(Some(ScopeRef::Realm {
                realm_id: realm.clone(),
            }))
        }
        Kind::Strand => {
            let Some(id) = target.strand_id.as_ref() else {
                return Ok(None);
            };
            let row = sql_query("SELECT s.value FROM strand_current_states s JOIN stream_commits c ON c.realm_id=s.realm_id AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE c.stream_ref=jsonb_build_object('kind','realm','realm_id',s.realm_id) AND s.realm_id=$1 AND s.strand_id=$2")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(id.as_str()).get_result::<PolicyBundleRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let Some(row) = row else { return Ok(None) };
            let strand: arkret_models_collaboration::objects::strand::Strand =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            if strand.id.as_ref() != Some(id) || strand.realm_id != *realm {
                return Ok(None);
            }
            Ok(Some(ScopeRef::Realm {
                realm_id: realm.clone(),
            }))
        }
        Kind::Message | Kind::Event => {
            let event_id = target
                .event_id
                .clone()
                .or_else(|| target.message_id.as_ref().map(|id| id.event_id()));
            let Some(event_id) = event_id else {
                return Ok(None);
            };
            Ok(
                crate::committed_disclosure::accepted_full_event_in_connection(conn, &event_id)
                    .await?
                    .filter(|row| row.event.realm_id().as_ref() == Some(realm))
                    .map(|row| row.event.scope_ref),
            )
        }
        _ => Ok(None),
    }
}

async fn scope_member_readable(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    scope: &arkret_wire::ScopeRef,
    actor: &ActorId,
) -> PersistenceResult<bool> {
    Ok(match scope {
        arkret_wire::ScopeRef::Realm { realm_id } if realm_id == realm => {
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm, actor)
                .await?
                .is_some()
        }
        _ => false,
    })
}

/// Decide the registered content query at one governing snapshot. Source
/// authentication is done by the peer handler. No local Agent PCR is needed.
pub(crate) async fn governed_content_intent(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinBootstrapRequestBody,
    governor: &arkret_wire::DidCoreId,
) -> PersistenceResult<
    arkret_models_kernel::governance::realm_join_intake::OwnedAgentContentResponseBody,
> {
    use arkret_models_identity::{
        SessionGrantScope, SessionGrantScopeConstraints, SessionGrantScopeResources,
    };
    use arkret_models_kernel::governance::operation_wire::AgentPolicyOperation;
    use arkret_models_kernel::governance::realm_join_intake::OwnedAgentContentResponseBody;
    let denied = || capability_denied("owned Agent content intent is not currently permitted");
    request.validate_selectors().map_err(|_| denied())?;
    let intent = request.content_intent.as_ref().ok_or_else(denied)?;
    let realm = &request.realm_id;
    let at = arkret_canonical::Timestamp::now();
    let governed = sql_query("SELECT EXISTS(SELECT 1 FROM realm_authorities WHERE realm_id=$1 AND service_id=$2) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(governor.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !governed.present
        || crate::sidecar_authority_cut::private_id(conn, &intent.effective_scope)
            .await?
            .is_some()
        || crate::account_stream_scan::realm_purpose(conn, realm).await?
            != Some(arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration)
    {
        return Err(denied());
    }
    let pair = crate::agent_interaction_current_states::governed_join_pair(
        conn,
        realm,
        &request.member_account_id,
        at,
        false,
        None,
    )
    .await?
    .ok_or_else(denied)?;
    if pair.controller != intent.controller_account_id
        || pair.agent_commit.commit_id != request.membership_commit_id
        || pair.controller_commit.commit_id != intent.controller_membership_commit_id
    {
        return Err(denied());
    }
    let resource = match (&intent.effective_scope, &intent.strand_id) {
        (_, Some(strand)) => WireResourceSelector::strand(realm.clone(), strand.clone()),
        (arkret_wire::ScopeRef::Realm { .. }, None) => WireResourceSelector::realm(realm.clone()),
        _ => return Err(denied()),
    };
    let agent = ActorId::account(request.member_account_id.clone());
    let controller = ActorId::account(pair.controller.clone());
    if confirmed_resource_scope(conn, realm, &resource)
        .await?
        .as_ref()
        != Some(&intent.effective_scope)
    {
        return Err(denied());
    }
    // The signed source binds the controller to this Agent. Read both
    // members' governing floors directly without requiring a private PCR here.
    for actor in [&agent, &controller] {
        let floor = match &intent.effective_scope {
            arkret_wire::ScopeRef::Realm { .. } => {
                crate::account_stream_scan::member_realm_floor_in_connection(conn, realm, actor)
                    .await?
            }
            _ => return Err(denied()),
        };
        if floor.is_none() {
            return Err(denied());
        }
    }
    let cut = RealmAuthorizationCut::read(conn, realm, &agent).await?;
    let controller_cut = RealmAuthorizationCut::read(conn, realm, &controller).await?;
    let source = IssuerAuthorityRef::OwnedAgent {
        realm_id: realm.clone(),
        controller_account_id: pair.controller.clone(),
        controller_join_event_id: pair.controller_commit.event_ref,
        agent_join_event_id: pair.agent_commit.event_ref,
    };
    let mut auth = cut.controller_source_authorization(&controller_cut, at, Some(source))?;
    let policies =
        crate::policy_current_states::read_scoped_agent_management_policy_snapshot_in_connection(
            conn, realm,
        )
        .await?;
    auth.agent_ceiling
        .as_mut()
        .ok_or_else(denied)?
        .management_policies = policies.clone();
    let action: CapabilityActionId = serde_json::from_value(
        serde_json::to_value(intent.action).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let read = crate::agent_session_authority::membership_read(action.as_str());
    if !read {
        cut.require_open_business_mutation()?;
    }
    let resources =
        crate::agent_management_admission::selector_content_resources(realm, &resource)?;
    let effect = arkret_policy::agent_management::evaluate_agent_management(
        Some(&policies),
        &arkret_policy::agent_management::AgentManagementContext {
            realm_id: realm,
            ownership: Some((&pair.controller, &request.member_account_id)),
            operation: if read {
                AgentPolicyOperation::Read
            } else {
                AgentPolicyOperation::Execute
            },
            content_action: Some(action),
            resources: Some(&resources),
            at,
        },
    )
    .map_err(PersistenceError::database)?;
    if effect != arkret_wire::PolicyEffect::Allow {
        return Err(denied());
    }
    let facts = OperationFacts {
        strand_id: intent.strand_id.as_ref().map(ToString::to_string),

        object_kind: (action == CapabilityActionId::MessageCreate).then(|| "message".to_owned()),
        ..Default::default()
    };
    let actions = [action.as_str()];
    let verdict = auth.evaluate_with_approvals_checked(&actions, &resource, &facts, &[])?;
    if verdict.is_refusal() || (!read && verdict.unreserved().is_empty()) {
        return Err(denied());
    }
    let mut scopes = vec![format!("realm:{realm}")];
    if let Some(strand) = &intent.strand_id {
        scopes.push(format!("strand:{realm}:{strand}"));
    }
    for scope in scopes {
        if let Some(bits) = crate::agent_participation_admission::governance_component_snapshot(
            conn,
            realm.as_str(),
            &scope,
        )
        .await?
            && ((action == CapabilityActionId::MessageCreate && !bits.message_creation_allowed)
                || (action == CapabilityActionId::ReactionAdd && !bits.reaction_addition_allowed)
                || (action == CapabilityActionId::ReactionRemove && !bits.reaction_removal_allowed))
        {
            return Err(denied());
        }
    }
    let strand_ids: Vec<_> = intent.strand_id.clone().into_iter().collect();
    let realm_ids: Vec<_> = if strand_ids.is_empty() {
        vec![realm.clone()]
    } else {
        vec![]
    };
    let details = SessionGrantScope {
        controller_principal_id: pair.controller.principal_id,
        agent_key_authorization_ref: intent.agent_key_authorization_ref.clone(),
        realm_ids: realm_ids.clone(),
        strand_ids: strand_ids.clone(),
        resources: SessionGrantScopeResources {
            realm_ids,
            strand_ids: strand_ids.clone(),
        },
        constraints: SessionGrantScopeConstraints {
            allowed_tracks: vec![],
            allowed_data_labels: vec![],
            allowed_endpoints: vec![],
            allowed_strand_ids: (!strand_ids.is_empty()).then_some(strand_ids),
        },
        capability_grant_refs: verdict
            .unreserved()
            .into_iter()
            .take(1)
            .map(|grant| grant.id.to_string())
            .collect(),
        policy_refs: policies.iter().map(|p| p.id.to_string()).collect(),
        participations: None,
    };
    Ok(OwnedAgentContentResponseBody {
        request_id: request.request_id.clone(),
        content_intent: intent.clone(),
        membership_commit_id: request.membership_commit_id.clone(),
        scope_details: details,
    })
}

/// Verify the current owned Agent capability and management ceiling before
/// exposing a typed result from the governing Station.
pub(crate) async fn owned_agent_current_read_allowed(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    action: CapabilityActionId,
    target: &WireResourceSelector,
) -> PersistenceResult<bool> {
    use arkret_models_kernel::governance::operation_wire::AgentPolicyOperation;
    use arkret_wire::PolicyEffect;

    let Some(realm) = target.realm_id.as_ref() else {
        return Ok(false);
    };
    let at = arkret_canonical::Timestamp::now();
    let source = owned_source_in_connection(conn, realm, actor, at, true)
        .await?
        .ok_or_else(|| capability_denied("current owned Agent source is unavailable"))?;
    let IssuerAuthorityRef::OwnedAgent {
        controller_account_id,
        ..
    } = &source
    else {
        return Err(capability_denied("owned source is unavailable"));
    };
    let controller = ActorId::account(controller_account_id.clone());
    let Some(agent) = actor.as_account_id() else {
        return Err(capability_denied("Agent account is unavailable"));
    };
    let agent_cut = RealmAuthorizationCut::read(conn, realm, actor).await?;
    let owner_cut = RealmAuthorizationCut::read(conn, realm, &controller).await?;
    let Some(scope) = confirmed_resource_scope(conn, realm, target).await? else {
        return Ok(false);
    };
    let Some(descriptor) = arkret_schema::capability_action(action.as_str()) else {
        return Ok(false);
    };
    if !agent_cut.actor_is_joined()
        || !owner_cut.actor_is_joined()
        || !scope_member_readable(conn, realm, &scope, actor).await?
        || !scope_member_readable(conn, realm, &scope, &controller).await?
    {
        return Ok(false);
    }
    let facts = OperationFacts {
        strand_id: target.strand_id.as_ref().map(ToString::to_string),

        track: (action == CapabilityActionId::MessageCreate).then(|| DISCUSSION_TRACK.to_owned()),
        ..OperationFacts::default()
    };
    let actions = [action.as_str()];
    let operation = AuthorizationOperation {
        actor,
        actions: &actions,
        target,
        at,
        facts: &facts,
    };

    let resources = crate::agent_management_admission::selector_content_resources(realm, target)?;
    let policies =
        crate::policy_current_states::read_scoped_agent_management_policies_in_connection(
            conn, realm,
        )
        .await?;
    let effect = arkret_policy::agent_management::evaluate_agent_management(
        Some(&policies),
        &arkret_policy::agent_management::AgentManagementContext {
            realm_id: realm,
            ownership: Some((controller_account_id, agent)),
            operation: if descriptor.event_mapping_kind == "non_event_surface" {
                AgentPolicyOperation::Read
            } else {
                AgentPolicyOperation::Execute
            },
            content_action: Some(action),
            resources: Some(&resources),
            at,
        },
    )
    .map_err(capability_denied)?;
    let evaluation = agent_cut.evaluate_current_controller_sources(
        &owner_cut,
        &operation,
        &[],
        Some(source.clone()),
    )?;
    let membership_read = descriptor.event_mapping_kind == "non_event_surface"
        && matches!(
            action,
            CapabilityActionId::EventRead
                | CapabilityActionId::StrandRead
                | CapabilityActionId::ObjectRead
                | CapabilityActionId::ObjectReadContent
                | CapabilityActionId::ObjectReadHistory
                | CapabilityActionId::ObjectReadMetadata
        )
        && !evaluation.is_refusal();
    Ok(effect == PolicyEffect::Allow
        && !evaluation.is_refusal()
        && descriptor.required_evaluator_checks.is_empty()
        && (membership_read || !evaluation.unreserved().is_empty()))
}

/// The four authorization inputs of one actor in one Realm, read at one cut.
pub(crate) struct RealmAuthorizationCut {
    realm_id: RealmId,
    actor: ActorId,
    root: Option<RealmAuthorityRootCurrent>,
    grants: BTreeMap<GrantId, CapabilityGrant>,
    revisions: BTreeMap<GrantId, CurrentRevision>,
    grant_accepted_at: std::sync::Arc<BTreeMap<GrantId, arkret_canonical::Timestamp>>,
    policy_bundle: Option<RealmPolicyBundlePayload>,
    actor_membership: Option<String>,
    lifecycle: RealmLifecycleGates,
    /// The Direct Conversation profile's verdict for the Event this cut was
    /// read for (`contact-and-direct-conversation.md` §8.3/§8.4). `Profile`
    /// means the profile's evaluator or phase mask authorized the Event; no
    /// grant or owner aggregation may substitute it, and none is counted.
    direct_conversation: Option<ProfileAuthority>,
    /// Narrow delegated Service admission to the signed authorization_ref.
    selected_grant: Option<GrantId>,
    forwarded_message_source: Option<IssuerAuthorityRef>,
    native_operation: Option<(CapabilityActionId, WireResourceSelector)>,
    ghost_channel: Option<arkret_models_kernel::governance::grant_constraint::GhostChannelBinding>,
}

mod ghost_replica;

impl RealmAuthorizationCut {
    /// Read-only consumers may use a complete verified member-Station cut.
    /// Event admission continues to use the local authority's native rows.
    pub(crate) async fn read_accepted(
        conn: &mut AsyncPgConnection,
        realm_id: &RealmId,
        actor: &ActorId,
    ) -> PersistenceResult<Self> {
        let cut = Self::read(conn, realm_id, actor).await?;
        if cut.root.is_some() {
            return Ok(cut);
        }
        cut.with_replica_evidence(conn).await
    }

    async fn with_replica_evidence(self, conn: &mut AsyncPgConnection) -> PersistenceResult<Self> {
        let mut cut = self;
        let realm_id = &cut.realm_id;
        cut.root = None;
        cut.policy_bundle = None;
        let rows = crate::replica_authorization::authorization_evidence(conn, realm_id)
            .await?
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "temporarily_unavailable: complete accepted authorization cut unavailable"
                        .into(),
                )
            })?;
        cut.grants.clear();
        cut.revisions.clear();
        for row in rows {
            let arkret_wire::CurrentState::Value {
                selector,
                revision,
                value,
                ..
            } = row;
            match selector {
                arkret_wire::CurrentSelector::RealmAuthorityRoot => {
                    let root: arkret_wire::RealmAuthorityRootValue =
                        serde_json::from_value(value).map_err(PersistenceError::database)?;
                    cut.root = Some(RealmAuthorityRootCurrent {
                        realm_id: realm_id.clone(),
                        controller_actor_id: root.controller_actor_id,
                        controller_epoch: root.controller_epoch,
                        authority_generation: root.authority_generation,
                        authority_event_ref: root.authority_event_ref,
                    });
                }
                arkret_wire::CurrentSelector::RealmSettings => {
                    cut.policy_bundle = Some(
                        serde_json::from_value(value["policy_components"].clone())
                            .map_err(PersistenceError::database)?,
                    );
                }
                arkret_wire::CurrentSelector::CapabilityGrant { grant_id } => {
                    if arkret_models_kernel::governance::grant_constraint::has_retired_session_constraint(
                        &value,
                    ) {
                        cut.grants.remove(&grant_id);
                        cut.revisions.remove(&grant_id);
                        continue;
                    }
                    let grant: CapabilityGrant =
                        serde_json::from_value(value).map_err(PersistenceError::database)?;
                    if grant.id != grant_id || grant.realm_id.as_ref() != Some(realm_id) {
                        return Err(PersistenceError::SchemaViolation(
                            "accepted grant identity mismatch".into(),
                        ));
                    }
                    cut.revisions.insert(grant_id.clone(), revision);
                    cut.grants.insert(grant_id, grant);
                }
                _ => unreachable!("authorization evidence is selector-restricted"),
            }
        }
        Ok(cut)
    }

    pub(crate) fn time_sources_unchanged(
        &self,
        checked_at: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> bool {
        now >= checked_at
            && self.grants.values().all(|grant| {
                grant_is_active_at(grant, checked_at) == grant_is_active_at(grant, now)
            })
    }

    pub(crate) fn permits_unreserved_current_actions(
        &self,
        actions: &[&str],
        target: &WireResourceSelector,
        at: arkret_canonical::Timestamp,
    ) -> bool {
        let facts = OperationFacts::default();
        let evaluation = self.evaluate(actions, target, &facts, at);
        !evaluation.is_refusal()
            && (self.actor_is_root_controller() || !evaluation.unreserved().is_empty())
    }

    /// Read the cut on `conn`. The caller fixes the cut: either it holds the
    /// Realm authority row lock inside the accepting transaction, or it reads
    /// inside one REPEATABLE READ snapshot.
    pub(crate) async fn read(
        conn: &mut AsyncPgConnection,
        realm_id: &RealmId,
        actor: &ActorId,
    ) -> PersistenceResult<Self> {
        let root = sql_query(
            "SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,\
             authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<RealmAuthorityRootReadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(decode_authority_root)
        .transpose()?;
        let stored = sql_query(
            "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,\
             current_stream_position,value FROM capability_grant_current_states \
             WHERE realm_id=$1 ORDER BY grant_id ASC",
        )
        .bind::<Text, _>(realm_id.as_str())
        .load::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        let mut grants = BTreeMap::new();
        let mut revisions = BTreeMap::new();
        for row in stored {
            if row.retired() {
                continue;
            }
            let record = decode_row(row)?;
            revisions.insert(record.grant_id.clone(), record.revision);
            grants.insert(record.grant_id, record.value);
        }
        // Only a current active creation can provide the original budget anchor.
        // Resolve all budgeted grants in one query at this cut. A missing original
        // leaves this grant's predicate unknown without closing independent grants.
        let budget_ids = grants
            .values()
            .filter(|grant| {
                grant
                    .constraints
                    .iter()
                    .any(|c| c.max_duration_ms.is_some())
            })
            .map(|grant| grant.id.to_string())
            .collect::<Vec<_>>();
        let mut grant_accepted_at = BTreeMap::new();
        if !budget_ids.is_empty() {
            #[derive(QueryableByName)]
            struct Accepted {
                #[diesel(sql_type = Text)]
                grant_id: String,
                #[diesel(sql_type = Text)]
                event_id: String,
                #[diesel(sql_type = diesel::sql_types::Timestamptz)]
                committed_at: arkret_canonical::Timestamp,
            }
            let originals = sql_query("SELECT g.grant_id, g.current_event_id AS event_id, c.committed_at
                FROM capability_grant_current_states g JOIN stream_commits c ON c.commit_id=g.current_commit_id
                AND c.realm_id=g.realm_id AND c.stream_position=g.current_stream_position AND c.stream_ref=g.current_stream_ref
                JOIN canonical_events e ON e.pk=c.event_pk AND e.realm_id=g.realm_id
                AND e.envelope->>'event_id'=g.current_event_id AND c.commit_json->>'event_id'=g.current_event_id
                WHERE g.realm_id=$1 AND g.grant_id=ANY($2) AND g.status='active' AND c.stream_ref->>'kind'='realm'
                AND e.kind='ak.capability.grant' AND e.state='committed'")
                .bind::<Text, _>(realm_id.as_str()).bind::<diesel::sql_types::Array<Text>, _>(budget_ids)
                .load::<Accepted>(&mut *conn).await.map_err(PersistenceError::database)?;
            for row in originals {
                let event_id = row.event_id.parse().map_err(PersistenceError::database)?;
                let id = GrantId::from_event_id(&event_id);
                if id.as_str() == row.grant_id {
                    grant_accepted_at.insert(id, row.committed_at);
                }
            }
        }
        let policy_bundle =
            sql_query("SELECT value->'policy_components' AS value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
                .bind::<Text, _>(realm_id.as_str())
                .get_result::<PolicyBundleRow>(&mut *conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?
                .map(|row| {
                    serde_json::from_value::<RealmPolicyBundlePayload>(row.value).map_err(|error| {
                        PersistenceError::Database(format!(
                            "stored realm_policy_bundle current value is invalid: {error}"
                        ))
                    })
                })
                .transpose()?;
        let member_id = actor.to_string();
        let actor_membership = sql_query(
            "SELECT membership FROM member_state_current_states \
             WHERE realm_id=$1 AND member_id=$2 AND member_join_eligible(realm_id,member_id,current_commit_id)",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(&member_id)
        .get_result::<MembershipRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| row.membership);
        let lifecycle = RealmLifecycleGates::read(conn, realm_id).await?;
        Ok(Self {
            realm_id: realm_id.clone(),
            actor: actor.clone(),
            root,
            grants,
            revisions,
            grant_accepted_at: grant_accepted_at.into(),
            policy_bundle,
            actor_membership,
            lifecycle,
            direct_conversation: None,
            selected_grant: None,
            ghost_channel: None,
            native_operation: None,
            forwarded_message_source: None,
        })
    }

    /// Read the cut for `event`'s actor together with the Direct
    /// Conversation profile's verdict for `event` at the same cut. A profile
    /// refusal is returned as its registered conflict.
    pub(crate) async fn read_for_event(
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<Self> {
        let mut cut = Self::read(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            event.ghost_gateway().unwrap_or(&event.actor_id),
        )
        .await?;
        if event.ghost_gateway().is_some() {
            cut.ghost_channel = Some(crate::realm_ghost::channel(conn, event).await?);
        }
        if event.kind == EventKind::CallRecordingStart {
            let payload: arkret_models_collaboration::events_payloads::call::CallRecordingStartPayload = serde_json::from_value(serde_json::json!(event.payload)).map_err(PersistenceError::database)?;
            let action = match payload.capture_kind {
                arkret_models_collaboration::events_payloads::call::RecordingCaptureKind::Recording => CapabilityActionId::CallRecord,
                arkret_models_collaboration::events_payloads::call::RecordingCaptureKind::Transcript => CapabilityActionId::CallTranscribe,
            };
            cut.selected_grant = Some(
                event
                    .authorization_ref
                    .as_ref()
                    .ok_or_else(|| capability_denied("capture start has no signed selected grant"))?
                    .as_str()
                    .parse()
                    .map_err(PersistenceError::database)?,
            );
            // Reuse the native positive-path selection while retaining every
            // current grant's global deny/quarantine/review contribution.
            cut.native_operation = Some((action, cut.event_operation(event).0));
        }
        cut.direct_conversation =
            crate::direct_conversation_admission::profile_authority_in_connection(conn, event)
                .await?;
        if matches!(
            event.kind,
            EventKind::MessageCreate | EventKind::MlsGenesis | EventKind::MlsCommit
        ) && event.applet_id.is_some()
            && event.actor_id.as_realm_actor_id().is_some()
            && event.executed_by.is_none()
            || cut.ghost_channel.is_some()
        {
            cut.native_operation = Some((
                crate::applet_device_admission::business_action(event)?,
                cut.event_operation(event).0,
            ));
            cut.selected_grant = Some(
                event
                    .authorization_ref
                    .as_ref()
                    .ok_or_else(|| {
                        capability_denied("native Applet business has no selected terminal grant")
                    })?
                    .as_str()
                    .parse()
                    .map_err(PersistenceError::database)?,
            );
        }
        Ok(cut)
    }

    /// Whether the cut's Realm is a Direct Conversation, whose Events name
    /// their profile authority source instead of a Realm root or grant.
    pub(crate) fn has_sensitive_read_rules(&self) -> bool {
        self.grants.values().any(|grant| {
            grant
                .constraints
                .iter()
                .any(|rule| !rule.sensitive_fields.is_empty())
        })
    }

    pub(crate) fn is_direct_conversation(&self) -> bool {
        self.direct_conversation.is_some()
    }

    fn profile_authorized(&self) -> bool {
        self.direct_conversation == Some(ProfileAuthority::Profile)
    }

    /// Whether the actor is the current controller of the Realm authority root.
    pub(crate) fn actor_is_root_controller(&self) -> bool {
        self.root
            .as_ref()
            .is_some_and(|root| root.controller_actor_id == self.actor)
    }

    /// A current but unresolved management path prevents fallback.
    pub(crate) fn excludes_member_management(&self, at: arkret_canonical::Timestamp) -> bool {
        if self.root.is_none()
            || self.actor_is_root_controller()
            || self.permits_unreserved_current_actions(
                &[CapabilityActionId::REALM_ADMIN],
                &WireResourceSelector::realm(self.realm_id.clone()),
                at,
            )
        {
            return false;
        }
        !self.grants.values().any(|grant|{
            grant_is_active_at(grant,at)
                && matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == &self.actor)
                && grant.actions.iter().any(|action|action == CapabilityActionId::REALM_ADMIN)
        })
    }

    /// Whether the actor's current `member_state` is `join`.
    pub(crate) fn actor_is_joined(&self) -> bool {
        self.actor_membership.as_deref() == Some("join")
    }

    /// `constraint-schema.md` §15.4 over the actor's effective grants at `at`.
    pub(crate) fn evaluate<'a>(
        &'a self,
        actions: &'a [&'a str],
        target: &'a WireResourceSelector,
        facts: &'a OperationFacts,
        at: arkret_canonical::Timestamp,
    ) -> GrantEvaluation<'a> {
        self.evaluate_current_sources(
            &AuthorizationOperation {
                actor: &self.actor,
                actions,
                target,
                at,
                facts,
            },
            &[],
            None,
        )
        .unwrap_or(GrantEvaluation::Denied)
    }

    fn rebind_evaluation<'a>(
        &'a self,
        evaluation: GrantEvaluation<'_>,
    ) -> PersistenceResult<GrantEvaluation<'a>> {
        Ok(match evaluation {
            GrantEvaluation::Allowed(paths) => {
                let paths = paths.into_iter()
                .filter(|path| self.selected_grant.as_ref().is_none_or(|selected| selected == &path.grant.id))
                .map(|path| Ok(coland_storage::SatisfiedGrant {
                    grant: self.grants.get(&path.grant.id).ok_or_else(|| PersistenceError::Conflict(
                        "revision_unavailable: evaluated path is absent from its original source cut".into(),
                    ))?,
                    reservations: path.reservations,
                    session_recompute_at: path.session_recompute_at,
                })).collect::<PersistenceResult<Vec<_>>>()?;
                if paths.is_empty() {
                    GrantEvaluation::Unsatisfied
                } else {
                    GrantEvaluation::Allowed(paths)
                }
            }
            GrantEvaluation::Denied => GrantEvaluation::Denied,
            GrantEvaluation::Quarantined => GrantEvaluation::Quarantined,
            GrantEvaluation::RequiresReview => GrantEvaluation::RequiresReview,
            GrantEvaluation::Unsatisfied => GrantEvaluation::Unsatisfied,
            GrantEvaluation::Unnamed => GrantEvaluation::Unnamed,
        })
    }

    fn evaluate_current_sources<'a>(
        &'a self,
        operation: &AuthorizationOperation<'_>,
        approvals: &[coland_storage::VerifiedGrantApproval],
        owned_source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<GrantEvaluation<'a>> {
        if operation.actor != &self.actor {
            return Err(capability_denied(
                "source operation actor differs from its cut",
            ));
        }
        // Evaluation derives its terminals from the complete typed cut per
        // action and target. Building a display list here would first require
        // proving unrelated sources and could mask an independent permission.
        let authorization = ActorRealmAuthorization::from_source_cut(
            self.actor.clone(),
            operation.at,
            self.grant_source_cut()?,
            Vec::new(),
            owned_source,
        )?;
        self.rebind_evaluation(authorization.evaluate_with_approvals_checked(
            operation.actions,
            operation.target,
            operation.facts,
            approvals,
        )?)
    }

    fn require_same_grant_cut(&self, other: &Self) -> PersistenceResult<()> {
        if self.realm_id != other.realm_id
            || self.root != other.root
            || self.revisions != other.revisions
            || self.grant_accepted_at != other.grant_accepted_at
            || arkret_canonical::canonical_json_bytes(&self.grants)
                .map_err(PersistenceError::database)?
                != arkret_canonical::canonical_json_bytes(&other.grants)
                    .map_err(PersistenceError::database)?
        {
            return Err(PersistenceError::Conflict(
                "revision_unavailable: actor and controller source snapshots differ".into(),
            ));
        }
        Ok(())
    }

    /// Only the grant/controller layer. The caller retains the native
    /// asynchronous management policy/review gate and its exact action set.
    fn evaluate_current_controller_sources<'a>(
        &'a self,
        controller: &Self,
        operation: &AuthorizationOperation<'_>,
        approvals: &[coland_storage::VerifiedGrantApproval],
        owned_source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<GrantEvaluation<'a>> {
        if operation.actor != &self.actor {
            return Err(capability_denied(
                "bounded source actor differs from its cut",
            ));
        }
        let authorization =
            self.controller_source_authorization(controller, operation.at, owned_source)?;
        self.rebind_evaluation(authorization.evaluate_grant_sources_with_approvals_checked(
            operation.actions,
            operation.target,
            operation.facts,
            approvals,
        )?)
    }

    fn controller_source_authorization(
        &self,
        controller: &Self,
        at: arkret_canonical::Timestamp,
        owned_source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        self.require_same_grant_cut(controller)?;
        let source_cut = self.grant_source_cut()?;
        let mut authorization = self.actor_authorization_on_source_cut(
            at,
            owned_source,
            std::sync::Arc::clone(&source_cut),
        )?;
        authorization.agent_ceiling = Some(coland_storage::AgentControllerCeiling {
            controller: Box::new(
                controller.actor_authorization_on_source_cut(at, None, source_cut)?,
            ),
            management_policies: Vec::new(),
        });
        Ok(authorization)
    }

    /// Pure native MLS qualification preserves the Account's complete global
    /// refusal set while selecting only its signed terminal positive path.
    pub(crate) fn native_mls_reservations(
        &self,
        event: &arkret_wire::Event,
        action: CapabilityActionId,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<coland_storage::QuotaReservation>> {
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        if self.native_operation.is_none() || self.is_direct_conversation() {
            return Err(capability_denied(
                "native MLS has no ordinary current authority path",
            ));
        }
        let actions = Self::unconditional_actions(&event.kind);
        if !actions.contains(&action.as_str()) {
            return Err(capability_denied(
                "native MLS action has no registered Event mapping",
            ));
        }
        match self.evaluate_current_sources(
            &AuthorizationOperation {
                actor: &self.actor,
                actions: &actions,
                target,
                at,
                facts,
            },
            &[],
            None,
        )? {
            GrantEvaluation::Allowed(paths) => paths
                .into_iter()
                .find(|path| self.selected_grant.as_ref() == Some(&path.grant.id))
                .map(|path| path.reservations)
                .ok_or_else(|| capability_denied("native MLS terminal path is not satisfied")),
            _ => Err(capability_denied(
                "native MLS current grant constraints refuse the operation",
            )),
        }
    }

    /// Whether an effective grant allows one of `actions` over the whole
    /// Realm without owing a quota reservation. A caller that cannot reserve
    /// on the quota authority never counts a quota-bound grant.
    pub(crate) fn grants_cover_any(
        &self,
        actions: &[&str],
        at: arkret_canonical::Timestamp,
    ) -> bool {
        let realm = WireResourceSelector::realm(self.realm_id.clone());
        !self
            .evaluate(actions, &realm, &OperationFacts::default(), at)
            .unreserved()
            .is_empty()
    }

    pub(crate) fn audit_material_expiry(
        &self,
        target: &WireResourceSelector,
        at: arkret_canonical::Timestamp,
    ) -> arkret_canonical::Timestamp {
        // Include future temporal refusals as well as today's positive paths.
        // Permanently revoked grants cannot acquire a future effect.
        self.audit_grant_dependencies(target)
            .iter()
            .filter_map(|id| self.grants.get(id))
            .filter(|grant| grant.status == arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active)
            .fold(at + jiff::SignedDuration::from_secs(60), |horizon, grant| {
                arkret_policy::grant_evaluation::capability_grant_temporal_horizon(
                    grant, at, horizon,
                )
            })
    }

    /// A remote receipt cannot overrule a later observed withdrawal in the
    /// exact auditor's grant graph. Missing replica grants are not denials.
    /// This is only an additive veto after the caller independently verifies
    /// the remote issuer, original signature, exact scope and response expiry.
    /// Partial observations never mint a local root/source cut or permission;
    /// absence means no additional observation, not a new current allow.
    pub(crate) async fn require_no_observed_audit_revocation(
        &mut self,
        conn: &mut AsyncPgConnection,
        target: &WireResourceSelector,
        signed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        if self.lifecycle.terminal {
            return Err(PersistenceError::NotFound(
                "material Realm termination observed".into(),
            ));
        }
        #[derive(QueryableByName)]
        struct ReplicaGrant {
            #[diesel(sql_type = Jsonb)]
            selector: serde_json::Value,
            #[diesel(sql_type = Jsonb)]
            value: serde_json::Value,
            #[diesel(sql_type = diesel::sql_types::Timestamptz)]
            updated_at: arkret_canonical::Timestamp,
        }
        // Member Stations keep signed authorization rows, not the governor's
        // private admission tables. These observations may refuse a receipt;
        // they never manufacture positive remote authorization.
        let observed = sql_query("SELECT selector,value,updated_at FROM (SELECT jsonb_build_object('kind','capability_grant','grant_id',grant_id) AS selector,value,updated_at FROM capability_grant_current_states WHERE realm_id=$1 UNION ALL SELECT selector,value,updated_at FROM replica_authorization_rows WHERE realm_id=$1 AND selector->>'kind'='capability_grant') observations ORDER BY updated_at")
            .bind::<Text,_>(self.realm_id.as_str()).load::<ReplicaGrant>(&mut *conn).await.map_err(PersistenceError::database)?;
        let mut recent = std::collections::BTreeSet::new();
        for row in observed {
            let selector: arkret_wire::CurrentSelector =
                serde_json::from_value(row.selector).map_err(PersistenceError::database)?;
            if arkret_models_kernel::governance::grant_constraint::has_retired_session_constraint(
                &row.value,
            ) {
                if let arkret_wire::CurrentSelector::CapabilityGrant { grant_id } = selector {
                    self.grants.remove(&grant_id);
                }
                continue;
            }
            let grant: CapabilityGrant =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            if selector
                != (arkret_wire::CurrentSelector::CapabilityGrant {
                    grant_id: grant.id.clone(),
                })
                || grant.realm_id.as_ref() != Some(&self.realm_id)
            {
                return Err(PersistenceError::Conflict(
                    "invalid observed audit grant identity".into(),
                ));
            }
            if row.updated_at >= signed_at {
                recent.insert(grant.id.clone());
            }
            self.grants.insert(grant.id.clone(), grant);
        }
        let now = arkret_canonical::Timestamp::now();
        if coland_storage::evaluate_grants(&AuthorizationOperation {
            actor: &self.actor, actions: &[material_audit_action(target)],
            target, at: now, facts: &OperationFacts::default(),
        }, self.grants.iter().filter(|(id, grant)| recent.contains(*id)
            && matches!(&grant.subject, CapabilitySubject::Actor(actor) if actor == &self.actor)
            && grant_is_active_at(grant, now)).map(|(_,grant)| grant)).is_refusal() {
            return Err(PersistenceError::NotFound("material audit refusal observed".into()));
        }
        let relevant = self.audit_grant_dependencies(target);
        let ids: Vec<_> = relevant.iter().map(|id| id.as_str()).collect();
        let known: Vec<_> = self.grants.keys().map(|id| id.as_str()).collect();
        let authority_changes = vec![
            EventKind::RealmOwnerTransfer.as_str(),
            EventKind::RealmAuthorityReset.as_str(),
            EventKind::RealmSettingsUpdate.as_str(),
            EventKind::PolicySet.as_str(),
        ];
        let revoked = sql_query("SELECT (EXISTS(SELECT 1 FROM capability_grant_current_states WHERE realm_id=$1 AND grant_id=ANY($2) AND status<>'active' AND updated_at >= $3) OR EXISTS(SELECT 1 FROM realm_authority_root_current_states WHERE realm_id=$1 AND updated_at >= $3) OR EXISTS(SELECT 1 FROM replica_authorization_rows WHERE realm_id=$1 AND updated_at >= $3 AND ((selector->>'kind'='capability_grant' AND selector->>'grant_id'=ANY($2) AND value->>'status'<>'active') OR selector->>'kind' IN ('realm_authority_root','realm_settings','policy') OR (selector->>'kind'='policy_action' AND value->>'action'=$6))) OR EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=$1 AND e.state='committed' AND GREATEST(e.received_at,c.committed_at) >= $3 AND (e.kind=ANY($4) OR (e.kind='ak.policy.action' AND e.envelope#>>'{payload,action}'=$6) OR (e.kind IN ('ak.capability.revoke','ak.capability.relinquish') AND (e.envelope#>>'{payload,grant_id}'=ANY($2) OR NOT(e.envelope#>>'{payload,grant_id}'=ANY($5))))))) AS present")
            .bind::<Text,_>(self.realm_id.as_str())
            .bind::<diesel::sql_types::Array<Text>,_>(&ids)
            .bind::<diesel::sql_types::Timestamptz,_>(signed_at)
            .bind::<diesel::sql_types::Array<Text>,_>(&authority_changes)
            .bind::<diesel::sql_types::Array<Text>,_>(&known)
            .bind::<Text,_>(material_audit_action(target))
            .get_result::<crate::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
        if revoked {
            return Err(PersistenceError::NotFound(
                "material audit withdrawal observed".into(),
            ));
        }
        Ok(())
    }

    fn audit_grant_dependencies(
        &self,
        target: &WireResourceSelector,
    ) -> std::collections::BTreeSet<GrantId> {
        let pending: Vec<_> = self.grants.iter().filter(|(_, grant)| {
            matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == &self.actor)
                && grant.actions.iter().any(|action| action == material_audit_action(target))
                && grant.resources.iter().any(|resource| coland_storage::resource_selector_covers(resource, target))
        }).map(|(id,_)| id.clone()).collect();
        self.audit_grant_ancestors(pending)
    }

    fn audit_grant_ancestors(
        &self,
        mut pending: Vec<GrantId>,
    ) -> std::collections::BTreeSet<GrantId> {
        let mut relevant = std::collections::BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !relevant.insert(id.clone()) {
                continue;
            }
            if let Some(grant) = self.grants.get(&id) {
                pending.extend(grant.issuer_authority_refs.iter().filter_map(|source| {
                    if let IssuerAuthorityRef::Grant { grant_id } = source {
                        Some(grant_id.clone())
                    } else {
                        None
                    }
                }));
            }
        }
        relevant
    }

    /// Decide inside the accepting transaction whether the actor may exercise
    /// one of `actions` on `target` for the Event `identity`. A refusal
    /// constraint of any named grant refuses; otherwise a satisfied grant owing
    /// no quota, then the owner aggregate when `owner_covers`, then the first
    /// satisfied grant whose quota reservations succeed admits the Event.
    #[expect(
        clippy::too_many_arguments,
        reason = "Atomic action admission retains authenticated actor, policy facts and authority cut inputs."
    )]
    async fn admit_actions_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        actions: &[&str],
        target: &WireResourceSelector,
        facts: &OperationFacts,
        owner_covers: bool,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<ActionAdmission> {
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions,
            target,
            at,
            facts,
        };
        let evaluation = self.evaluate_current_sources(&operation, &[], None)?;
        Box::pin(crate::boxed_future(|| {
            self.admit_evaluation_in_connection(
                conn,
                evaluation,
                owner_covers,
                event,
                &operation,
                &[],
                false,
            )
        }))
        .await
    }

    async fn actor_owned_source(
        &self,
        conn: &mut AsyncPgConnection,
        at: arkret_canonical::Timestamp,
        lock: bool,
    ) -> PersistenceResult<Option<IssuerAuthorityRef>> {
        if let Some(source) = &self.forwarded_message_source {
            return Ok(Some(source.clone()));
        }
        owned_source_in_connection(conn, &self.realm_id, &self.actor, at, lock).await
    }

    pub(crate) async fn owned_controller_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<ActorId>> {
        if let Some(IssuerAuthorityRef::OwnedAgent {
            controller_account_id,
            ..
        }) = &self.forwarded_message_source
        {
            return Ok(Some(ActorId::account(controller_account_id.clone())));
        }
        Box::pin(owned_controller_in_connection(
            conn,
            &self.realm_id,
            &self.actor,
            at,
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the original Event, operation and qualified approval cut."
    )]
    async fn admit_evaluation_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        evaluation: GrantEvaluation<'_>,
        owner_covers: bool,
        event: &arkret_wire::Event,
        operation: &AuthorizationOperation<'_>,
        approvals: &[coland_storage::VerifiedGrantApproval],
        missing_grant_approvals: bool,
    ) -> PersistenceResult<ActionAdmission> {
        let controller = if self.is_direct_conversation() {
            None
        } else {
            Box::pin(self.owned_controller_in_connection(conn, operation.at)).await?
        };
        let controller_cut = match &controller {
            Some(controller) => Some(Box::pin(Self::read(conn, &self.realm_id, controller)).await?),
            None => None,
        };
        let bounded = controller_cut.is_some();
        let mut managed_actions = match &controller {
            Some(controller) => Some(
                Box::pin(
                    crate::agent_management_admission::executable_actions_in_connection(
                        conn,
                        &self.realm_id,
                        controller.as_account_id().ok_or_else(|| {
                            capability_denied("Agent controller is not an account")
                        })?,
                        self.actor
                            .as_account_id()
                            .ok_or_else(|| capability_denied("Agent is not an account"))?,
                        operation,
                        event,
                    ),
                )
                .await?,
            ),
            None => None,
        };
        // An attributed controller write can still have an Agent producer.
        // Its signed identity must retain management and global refusal gates
        // on the same concrete paths; controller attribution is not a bypass.
        let mut attributed_agent = false;
        let producer = event.actual_signer();
        if !self.is_direct_conversation()
            && producer != &self.actor
            && let Some(producer_controller) = Box::pin(owned_controller_in_connection(
                conn,
                &self.realm_id,
                producer,
                operation.at,
            ))
            .await?
        {
            if producer_controller != self.actor {
                return Err(capability_denied(
                    "Agent producer is not attributed to its current controller",
                ));
            }
            let producer_cut = Box::pin(Self::read(conn, &self.realm_id, producer)).await?;
            producer_cut.require_governed_member(&event.kind)?;
            let producer_operation = AuthorizationOperation {
                actor: producer,
                ..*operation
            };
            let source = Box::pin(owned_source_in_connection(
                conn,
                &self.realm_id,
                producer,
                operation.at,
                true,
            ))
            .await?;
            let mut producer_evaluation =
                producer_cut.evaluate_current_sources(&producer_operation, approvals, source)?;
            if matches!(producer_evaluation, GrantEvaluation::RequiresReview)
                && missing_grant_approvals
            {
                return Err(PersistenceError::Conflict(
                    "approval_required: Agent producer approval is not satisfied".into(),
                ));
            }
            if producer_evaluation.is_refusal() {
                return Err(capability_denied(
                    "current Agent producer sources refuse attributed execution",
                ));
            }
            let selected: GrantId = event
                .authorization_ref
                .as_ref()
                .ok_or_else(|| {
                    capability_denied("attributed Agent execution lacks authorization_ref")
                })?
                .as_str()
                .parse()
                .map_err(|_| {
                    capability_denied("attributed Agent execution must select a capability grant")
                })?;
            if let GrantEvaluation::Allowed(grants) = &mut producer_evaluation {
                grants.retain(|row| {
                    row.grant.id == selected && row.grant.owned_agent_issuer().is_none()
                });
                if grants.is_empty() {
                    return Err(capability_denied(
                        "selected grant does not authorize attributed Agent execution",
                    ));
                }
            } else {
                return Err(capability_denied(
                    "Agent producer holds no complete attributed execution path",
                ));
            }
            if let GrantEvaluation::Allowed(ref producer_grants) = producer_evaluation
                && !producer_grants
                    .iter()
                    .any(|grant| grant.reservations.is_empty())
            {
                let mut reserved = false;
                for grant in producer_grants {
                    if crate::capability_quota::try_reserve_in_connection(
                        conn,
                        &grant.reservations,
                        event.event_id.as_str(),
                    )
                    .await?
                    {
                        reserved = true;
                        break;
                    }
                }
                if !reserved {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: Agent producer quota is exhausted",
                        coland_storage::ConflictCode::RateLimited,
                    )));
                }
            }
            let permitted = Box::pin(
                crate::agent_management_admission::executable_actions_in_connection(
                    conn,
                    &self.realm_id,
                    producer_controller.as_account_id().ok_or_else(|| {
                        capability_denied("Agent producer controller is not an account")
                    })?,
                    producer
                        .as_account_id()
                        .ok_or_else(|| capability_denied("Agent producer is not an account"))?,
                    &producer_operation,
                    event,
                ),
            )
            .await?;
            managed_actions = Some(
                managed_actions
                    .as_deref()
                    .unwrap_or(operation.actions)
                    .iter()
                    .copied()
                    .filter(|action| permitted.contains(action))
                    .collect(),
            );
            attributed_agent = true;
        }
        let managed_operation = AuthorizationOperation {
            actions: managed_actions.as_deref().unwrap_or(operation.actions),
            ..*operation
        };
        let evaluation = if let Some(controller_cut) = &controller_cut {
            controller_cut.require_governed_member(&EventKind::CapabilityGrant)?;
            let owned_source = Box::pin(self.actor_owned_source(conn, operation.at, true)).await?;
            let authorization =
                self.controller_source_authorization(controller_cut, operation.at, owned_source)?;
            // Filtering a forbidden allow path must not discard an existing
            // global grant deny/quarantine/review on the original operation.
            let original = authorization.evaluate_grant_sources_with_approvals_checked(
                operation.actions,
                operation.target,
                operation.facts,
                approvals,
            )?;
            let evaluated = match original {
                GrantEvaluation::Denied
                | GrantEvaluation::Quarantined
                | GrantEvaluation::RequiresReview => original,
                _ => authorization.evaluate_grant_sources_with_approvals_checked(
                    managed_operation.actions,
                    managed_operation.target,
                    managed_operation.facts,
                    approvals,
                )?,
            };
            self.rebind_evaluation(evaluated)?
        } else if attributed_agent {
            match evaluation {
                GrantEvaluation::Denied
                | GrantEvaluation::Quarantined
                | GrantEvaluation::RequiresReview => evaluation,
                _ => self.evaluate_current_sources(&managed_operation, approvals, None)?,
            }
        } else {
            evaluation
        };
        let owner_covers = owner_covers
            && !bounded
            && (!attributed_agent
                || managed_operation
                    .actions
                    .iter()
                    .any(|action| arkret_policy::owner_may_author_action(action).unwrap_or(false)));
        match evaluation {
            GrantEvaluation::Denied => Err(capability_denied(
                "a deny constraint of an effective grant matches the operation",
            )),
            GrantEvaluation::RequiresReview if missing_grant_approvals => {
                Err(PersistenceError::Conflict(
                    "approval_required: grant approval is not satisfied at this cut".into(),
                ))
            }
            GrantEvaluation::Quarantined | GrantEvaluation::RequiresReview => {
                Err(PersistenceError::Conflict(
                    "failed_precondition: an effective grant requires quarantine or review \
                     evidence this Station does not accept"
                        .to_owned(),
                ))
            }
            GrantEvaluation::Allowed(satisfied) => {
                if (!bounded && satisfied.iter().any(|grant| grant.reservations.is_empty()))
                    || owner_covers
                {
                    return Ok(ActionAdmission::Admitted);
                }
                for grant in &satisfied {
                    if crate::capability_quota::try_reserve_in_connection(
                        conn,
                        &grant.reservations,
                        event.event_id.as_str(),
                    )
                    .await?
                    {
                        return Ok(ActionAdmission::Admitted);
                    }
                }
                Err(PersistenceError::Conflict(format!(
                    "{}: every grant allowing the operation has exhausted its quota",
                    coland_storage::ConflictCode::RateLimited
                )))
            }
            GrantEvaluation::Unsatisfied if !owner_covers => {
                Ok(ActionAdmission::NotHeld { named: true })
            }
            GrantEvaluation::Unnamed if !owner_covers => {
                Ok(ActionAdmission::NotHeld { named: false })
            }
            GrantEvaluation::Unsatisfied | GrantEvaluation::Unnamed => {
                Ok(ActionAdmission::Admitted)
            }
        }
    }

    /// Current subject candidates and their complete accepted authority graph.
    /// Native operations retain the terminal global window, require every
    /// contributing ancestor's actual-action window, then merge all refusals
    /// before a terminal positive path can be selected.
    #[cfg(test)]
    fn effective_grants(
        &self,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<impl Iterator<Item = (&GrantId, &CapabilityGrant)> + '_> {
        self.effective_grants_with_owned_source(at, None)
    }

    fn effective_grants_with_owned_source(
        &self,
        at: arkret_canonical::Timestamp,
        owned_source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<impl Iterator<Item = (&GrantId, &CapabilityGrant)> + '_> {
        let mut effective = Vec::new();
        let mut missing = false;
        let Some(root) = self.root.as_ref() else {
            return Ok(effective.into_iter());
        };
        for (grant_id, grant) in &self.grants {
            if !(self.native_operation.is_some()
                || self
                    .selected_grant
                    .as_ref()
                    .is_none_or(|selected| selected == grant_id))
                || !matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == &self.actor)
                || grant.realm_id.as_ref() != Some(&self.realm_id)
            {
                continue;
            }
            if self
                .native_operation
                .as_ref()
                .is_some_and(|(action, target)| {
                    !arkret_policy::grant_authority::contributes(grant, action.as_str(), target)
                })
            {
                continue;
            }
            grant.validate_authority_shape().map_err(|error| {
                PersistenceError::Conflict(format!(
                    "revision_unavailable: current grant authority is unproved: {error}"
                ))
            })?;
            if let [
                reference @ IssuerAuthorityRef::OwnedAgent {
                    controller_account_id,
                    ..
                },
            ] = grant.issuer_authority_refs.as_slice()
            {
                if grant_is_active_at(grant, at)
                    && owned_source.as_ref() == Some(reference)
                    && grant.issuer_id.as_account_id() == Some(controller_account_id)
                    && serde_json::to_value(&grant.authority_root_ref)
                        .map_err(PersistenceError::database)?
                        == serde_json::to_value(reference).map_err(PersistenceError::database)?
                {
                    effective.push((grant_id, grant));
                }
                continue;
            }
            if let Some((action, target)) = &self.native_operation {
                match arkret_policy::grant_authority::current_candidate_sources(
                    grant,
                    action.as_str(),
                    target,
                    &self.grants,
                    at,
                    |source| {
                        matches!(source, IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
                        if realm_id==&self.realm_id && authority_event_ref==&root.authority_event_ref
                            && authority_generation==&root.authority_generation)
                    },
                ) {
                    Ok(_) => effective.push((grant_id, grant)),
                    Err(arkret_policy::grant_authority::AuthorityError::Closed) => {}
                    Err(arkret_policy::grant_authority::AuthorityError::UnprovedPath)
                        if arkret_policy::grant_authority::known_sources_are_positive_only(
                            grant,
                            action.as_str(),
                            target,
                            &self.grants,
                        ) =>
                    {
                        missing = true
                    }
                    Err(error) => return Err(current_authority_error(error)),
                }
            } else if crate::capability_grant_current_states::accepted_grant_is_current(
                grant_id,
                &self.grants,
                root,
                &self.realm_id,
                at,
            )? {
                effective.push((grant_id, grant));
            }
        }
        if missing && effective.is_empty() {
            return Err(current_authority_error(
                arkret_policy::grant_authority::AuthorityError::UnprovedPath,
            ));
        }
        Ok(effective.into_iter())
    }

    /// Issuing an owned source expresses current execution/read authority,
    /// not delegation authority. Quota is reserved only by actual operations.
    pub(crate) async fn require_owned_grant_coverage_in_connection(
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        body.validate_owned_agent_shape()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let [
            reference @ IssuerAuthorityRef::OwnedAgent {
                controller_account_id,
                ..
            },
        ] = body.issuer_authority_refs.as_slice()
        else {
            return Err(capability_denied(
                "owned grant requires its exclusive source",
            ));
        };
        let CapabilitySubject::Actor(subject) = &body.subject else {
            return Err(capability_denied("owned grant requires an Agent Account"));
        };
        let current_source = if let Some(home) =
            crate::capability_grant_current_states::home_verified_grant_controller(
                conn, event, body,
            )
            .await?
        {
            let agent = subject
                .as_account_id()
                .ok_or_else(|| capability_denied("owned grant requires an Agent Account"))?;
            crate::agent_interaction_current_states::governed_join_pair(
                conn,
                &event_realm_id,
                agent,
                at,
                true,
                None,
            )
            .await?
            .filter(|pair| &pair.controller == home)
            .map(|pair| IssuerAuthorityRef::OwnedAgent {
                realm_id: event_realm_id.clone(),
                controller_account_id: pair.controller,
                controller_join_event_id: pair.controller_commit.event_ref,
                agent_join_event_id: pair.agent_commit.event_ref,
            })
        } else {
            owned_source_in_connection(conn, &event_realm_id, subject, at, true).await?
        };
        if event.executed_by.is_some()
            || event.actor_id != body.issuer_id
            || event.actor_id.as_account_id() != Some(controller_account_id)
            || current_source.as_ref() != Some(reference)
        {
            return Err(capability_denied(
                "owned grant exact current source differs",
            ));
        }
        let cut = Self::read(conn, &event_realm_id, &event.actor_id).await?;
        cut.require_governed_member(&EventKind::CapabilityGrant)?;
        let authorization = cut.actor_authorization(at)?;
        let child_expiry = body
            .constraints
            .iter()
            .filter_map(|constraint| constraint.expires_at)
            .min();
        for action in &body.actions {
            for resource in &body.resources {
                let facts = OperationFacts::default();
                let operation = AuthorizationOperation {
                    actor: &event.actor_id,
                    actions: &[action.as_str()],
                    target: resource,
                    at,
                    facts: &facts,
                };
                if authorization
                    .evaluate_with_approvals_checked(operation.actions, resource, &facts, &[])?
                    .is_refusal()
                {
                    return Err(capability_denied(
                        "current controller sources refuse owned confirmation",
                    ));
                }
                let descriptor = arkret_schema::capability_action(action)
                    .ok_or_else(|| capability_denied("owned action is unavailable"))?;
                let member_read = if descriptor.event_mapping_kind == "non_event_surface"
                    && matches!(
                        CapabilityActionId::from_wire(action),
                        Some(
                            CapabilityActionId::EventRead
                                | CapabilityActionId::StrandRead
                                | CapabilityActionId::ObjectRead
                                | CapabilityActionId::ObjectReadContent
                                | CapabilityActionId::ObjectReadHistory
                                | CapabilityActionId::ObjectReadMetadata
                        )
                    ) {
                    match confirmed_resource_scope(conn, &event_realm_id, resource).await? {
                        Some(scope) => {
                            scope_member_readable(conn, &event_realm_id, &scope, &event.actor_id)
                                .await?
                        }
                        None => false,
                    }
                } else {
                    false
                };
                let owner = cut.actor_is_root_controller()
                    && arkret_policy::owner_may_author_action(action).unwrap_or(false);
                let parents = authorization.current_positive_grant_records(action, resource)?;
                let parent = parents.iter().any(|grant| {
                    grant.actions.iter().any(|held| {
                        arkret_policy::action_covers_event_kinds(held, action).unwrap_or(false)
                    }) && grant
                        .resources
                        .iter()
                        .any(|held| coland_storage::resource_selector_covers(held, resource))
                        && coland_storage::capability_grant_expires_at(grant)
                            .is_none_or(|expiry| child_expiry.is_some_and(|child| child <= expiry))
                        && grant
                            .constraints
                            .iter()
                            .filter(|constraint| {
                                constraint.effect == GrantConstraintEffect::Allow
                                    && !matches!(
                                        constraint.constraint_kind,
                                        GrantConstraintKind::AuthorityControl
                                            | GrantConstraintKind::Quota
                                    )
                            })
                            .all(|constraint| {
                                if body.constraints.contains(constraint) {
                                    return true;
                                }
                                if constraint.constraint_kind != GrantConstraintKind::Temporal {
                                    return false;
                                }
                                let mut parent = constraint.clone();
                                parent.expires_at = None;
                                body.constraints.iter().any(|child| {
                                    let mut child = child.clone();
                                    child.expires_at = None;
                                    child == parent
                                })
                            })
                });
                if !(member_read || owner || parent) {
                    return Err(capability_denied(
                        "owned confirmation exceeds current controller coverage",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Membership is an independent read source. Matching global grant
    /// refusals still apply to the same canonical bytes and actual recipient.
    pub(crate) async fn require_membership_read_constraints_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let source = self.actor_owned_source(conn, at, false).await?;
        self.require_membership_read_constraints(event, at, source)
    }

    pub(crate) fn require_membership_read_constraints(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
        source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<()> {
        self.require_content_read_constraints(event, at, source, CapabilityActionId::EventRead)
    }

    pub(crate) fn require_content_read_constraints(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
        source: Option<IssuerAuthorityRef>,
        action: CapabilityActionId,
    ) -> PersistenceResult<()> {
        self.require_content_read_constraints_with_approvals(event, at, source, action, &[])
    }

    pub(crate) fn require_content_read_constraints_with_approvals(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
        source: Option<IssuerAuthorityRef>,
        action: CapabilityActionId,
        approvals: &[coland_storage::VerifiedGrantApproval],
    ) -> PersistenceResult<()> {
        if self.grants.is_empty() {
            return Ok(());
        }
        let (content_target, mut facts) = self.event_operation(event);
        facts.session_anchor_at =
            coland_storage::session_budget::ReadBudget::for_actor(&self.actor);
        facts.issuer_time =
            coland_storage::session_budget::ReadBudget::issuer_time(&self.actor, at);
        facts.write_fields = None;
        // A patch Event's author/time is not the target object's creator/time.
        // Until that accepted target is resolved, preserve unknown facts.
        facts.target_owner = None;
        facts.target_created_at = None;
        // A full envelope exposes every payload field; unknown narrower facts
        // retain the evaluator's fail-closed deny/quarantine/review semantics.
        facts.read_fields = Some(arkret_policy::grant_evaluation::ReadFieldSet::Unknown);
        facts.message_encrypted = Self::original_message_encryption(event);
        facts.applet_id = None;
        facts.executed_by = None;
        facts.registration_epoch = None;
        let mut event_target = WireResourceSelector::realm(self.realm_id.clone());
        event_target.kind = arkret_wire::ResourceSelectorKind::Event;
        event_target.event_id = Some(event.event_id.clone());
        let authorization = self.actor_authorization_with_owned_source(at, source)?;
        let resources = crate::agent_management_admission::event_content_resources(event)?;
        let mut targets = crate::agent_management_admission::content_capability_targets(
            &self.realm_id,
            &resources,
        );
        for target in [event_target, content_target] {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        for target in &targets {
            let operation = AuthorizationOperation {
                actor: &self.actor,
                actions: &[action.as_str()],
                target,
                at,
                facts: &facts,
            };
            if authorization
                .evaluate_with_approvals_checked(operation.actions, target, &facts, approvals)?
                .is_refusal()
                || !authorization
                    .sensitive_read_fields(operation.actions, target, &facts)?
                    .is_empty()
            {
                return Err(capability_denied(
                    "a current grant refuses canonical Event disclosure",
                ));
            }
        }
        Ok(())
    }

    /// Only the exact original Message is proved here. A mixed object, blob
    /// reference, later revision or resource alias has no object-wide verdict.
    fn original_message_encryption(
        event: &arkret_wire::Event,
    ) -> Option<(RealmId, arkret_wire::MessageId, bool)> {
        use arkret_models_collaboration::events_payloads::message::{
            ContentBlockKind, MessageCreatePayload,
        };
        if event.kind != EventKind::MessageCreate {
            return None;
        }
        let message: MessageCreatePayload =
            serde_json::from_value(serde_json::to_value(&event.payload).ok()?).ok()?;
        if !message.blob_refs.is_empty() || message.metadata.is_some() {
            return None;
        }
        let encrypted = match (&message.content, &message.encrypted_content) {
            (None, Some(_)) => true,
            (Some(text), None)
                if message.encrypted_metadata.is_none()
                    && text.kind == ContentBlockKind::Text
                    && text.parts.is_empty()
                    && text.extra.keys().all(|field| field == "format") =>
            {
                false
            }
            _ => return None,
        };
        Some((
            event.require_realm_id().ok()?,
            arkret_wire::MessageId::from_event_id(&event.event_id),
            encrypted,
        ))
    }

    pub(crate) fn content_scope_facts(
        &self,
        event: &arkret_wire::Event,
        action: CapabilityActionId,
    ) -> PersistenceResult<(WireResourceSelector, OperationFacts)> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let (mut target, mut facts) = self.event_operation(event);
        facts.write_fields = None;
        facts.target_owner = None;
        facts.target_created_at = None;
        facts.read_fields = Some(arkret_policy::grant_evaluation::ReadFieldSet::Unknown);
        facts.message_encrypted = Self::original_message_encryption(event);
        facts.applet_id = None;
        facts.executed_by = None;
        facts.registration_epoch = None;
        if action == CapabilityActionId::EventRead {
            target = WireResourceSelector::realm(event_realm_id.clone());
            target.kind = arkret_wire::ResourceSelectorKind::Event;
            target.event_id = Some(event.event_id.clone());
        } else if event.kind == EventKind::StrandCreate {
            let id = StrandId::from_event_id(&event.event_id);
            facts.strand_id = Some(id.to_string());
            target = WireResourceSelector::strand(event_realm_id.clone(), id);
        } else if event.kind == EventKind::SpaceCreate {
            let id = arkret_wire::SpaceId::from_event_id(&event.event_id);
            facts.space_id = Some(id.to_string());
            target = WireResourceSelector::space(event_realm_id.clone(), id);
        } else if event.kind == EventKind::MessageCreate {
            target = WireResourceSelector::realm(event_realm_id.clone());
            target.kind = arkret_wire::ResourceSelectorKind::Message;
            target.message_id = Some(arkret_wire::MessageId::from_event_id(&event.event_id));
        }
        target.validate().map_err(PersistenceError::database)?;
        Ok((target, facts))
    }

    /// Provider input reads Message content in addition to its Event envelope.
    /// Resolve positive authority only on the actual Message, while preserving
    /// the original global refusals on every known signed resource alias.
    pub(crate) fn require_unreserved_native_message_body(
        &self,
        controller: &Self,
        event: &arkret_wire::Event,
        source: &IssuerAuthorityRef,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        if event.kind != EventKind::MessageCreate
            || event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != self.realm_id
            || controller.realm_id != self.realm_id
            || !self.actor_is_joined()
            || !controller.actor_is_joined()
            || self.lifecycle.terminal
            || self.lifecycle.archived
            || self.lifecycle.frozen
            || controller.lifecycle.terminal
            || controller.lifecycle.archived
            || controller.lifecycle.frozen
        {
            return Err(capability_denied(
                "native reply body current subject is unavailable",
            ));
        }
        let IssuerAuthorityRef::OwnedAgent {
            realm_id,
            controller_account_id,
            ..
        } = source
        else {
            return Err(capability_denied("native reply body has no owned source"));
        };
        if realm_id != &self.realm_id
            || controller.actor.as_account_id() != Some(controller_account_id)
        {
            return Err(capability_denied("native reply body controller differs"));
        }
        let action = CapabilityActionId::ObjectReadContent;
        self.require_content_read_constraints(event, at, Some(source.clone()), action)?;
        controller.require_content_read_constraints(event, at, None, action)?;
        let (target, facts) = self.content_scope_facts(event, action)?;
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions: &[action.as_str()],
            target: &target,
            facts: &facts,
            at,
        };
        let evaluation = self.evaluate_current_controller_sources(
            controller,
            &operation,
            &[],
            Some(source.clone()),
        )?;
        if evaluation.is_refusal() || evaluation.unreserved().is_empty() {
            return Err(capability_denied(
                "native reply body lacks independent unreserved read_content",
            ));
        }
        Ok(())
    }

    /// Fixed native reply authorization uses real MessageCreate facts without
    /// constructing a future Event or treating its incoming Event as quota identity.
    pub(crate) fn require_unreserved_native_message_reply(
        &self,
        controller: &Self,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        source: &IssuerAuthorityRef,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        target.validate().map_err(PersistenceError::database)?;
        let IssuerAuthorityRef::OwnedAgent {
            realm_id,
            controller_account_id,
            ..
        } = source
        else {
            return Err(capability_denied(
                "native reply requires current owned authority",
            ));
        };
        if realm_id != &self.realm_id
            || controller.realm_id != self.realm_id
            || controller.actor.as_account_id() != Some(controller_account_id)
            || target.realm_id.as_ref() != Some(&self.realm_id)
            || target.kind != arkret_wire::ResourceSelectorKind::Strand
            || target.strand_id.as_ref().map(ToString::to_string).as_ref()
                != facts.strand_id.as_ref()
            || facts.track.as_deref() != Some(DISCUSSION_TRACK)
            || facts.object_kind.as_deref() != Some("message")
            || !self.actor_is_joined()
            || !controller.actor_is_joined()
            || self.lifecycle.terminal
            || self.lifecycle.archived
            || self.lifecycle.frozen
            || controller.lifecycle.terminal
            || controller.lifecycle.archived
            || controller.lifecycle.frozen
        {
            return Err(capability_denied(
                "native reply current subject or target is unavailable",
            ));
        }
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions: &[CapabilityActionId::MessageCreate.as_str()],
            target,
            facts,
            at,
        };
        // Refusals on every known actual alias remain additive. Only the
        // canonical Strand target can supply a positive MessageCreate path.
        let resources =
            crate::agent_management_admission::selector_content_resources(&self.realm_id, target)?;
        for alias in crate::agent_management_admission::content_capability_targets(
            &self.realm_id,
            &resources,
        ) {
            let alias_operation = AuthorizationOperation {
                target: &alias,
                ..operation
            };
            if self
                .evaluate_current_sources(&alias_operation, &[], Some(source.clone()))?
                .is_refusal()
                || controller
                    .evaluate_current_sources(
                        &AuthorizationOperation {
                            actor: &controller.actor,
                            ..alias_operation
                        },
                        &[],
                        None,
                    )?
                    .is_refusal()
            {
                return Err(capability_denied(
                    "native reply is refused on an actual resource alias",
                ));
            }
        }
        let evaluation = self.evaluate_current_controller_sources(
            controller,
            &operation,
            &[],
            Some(source.clone()),
        )?;
        if evaluation.is_refusal() || evaluation.unreserved().is_empty() {
            return Err(capability_denied(
                "native reply lacks a complete unreserved controller-bounded path",
            ));
        }
        Ok(())
    }

    /// Resolve current Strand scope under the same held Realm authority row.
    pub(crate) async fn native_message_reply_target_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        scope: &arkret_wire::ScopeRef,
        strand: &StrandId,
        controller: &Self,
        caller: &ActorId,
    ) -> PersistenceResult<(WireResourceSelector, OperationFacts)> {
        let target = WireResourceSelector::strand(self.realm_id.clone(), strand.clone());
        let actual_scope = confirmed_resource_scope(conn, &self.realm_id, &target)
            .await?
            .ok_or_else(|| capability_denied("native reply Strand source is unavailable"))?;
        if actual_scope != *scope || !matches!(scope, arkret_wire::ScopeRef::Realm { .. }) {
            return Err(capability_denied(
                "native reply source differs from its current Strand scope",
            ));
        }

        for actor in [&self.actor, &controller.actor, caller] {
            if !scope_member_readable(conn, &self.realm_id, scope, actor).await? {
                return Err(capability_denied(
                    "native reply current scope membership is unavailable",
                ));
            }
        }
        crate::message_revision_current_states::require_active_discussion_strand(
            conn,
            &self.realm_id,
            strand,
            scope,
        )
        .await?;
        // Future Message fields, blob refs, owner and creation time are not
        // observable yet. Preserve unknown facts rather than using the input's.
        let facts = OperationFacts {
            strand_id: Some(strand.to_string()),

            track: Some(DISCUSSION_TRACK.into()),
            object_kind: Some("message".into()),
            ..OperationFacts::default()
        };
        Ok((target, facts))
    }

    /// The actor's authorization at `at` as a backend-neutral value: whether
    /// it is the root controller, and every effective grant with the exact
    /// revision of its current result.
    pub(crate) fn actor_authorization(
        &self,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        self.actor_authorization_with_owned_source(at, None)
    }

    fn actor_authorization_with_owned_source(
        &self,
        at: arkret_canonical::Timestamp,
        owned_source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        self.actor_authorization_on_source_cut(at, owned_source, self.grant_source_cut()?)
    }

    fn grant_source_cut(&self) -> PersistenceResult<std::sync::Arc<GrantAuthorityCut>> {
        let root = self.root.as_ref().ok_or_else(|| {
            PersistenceError::Conflict(
                "revision_unavailable: ordinary authorization has no current Realm root".into(),
            )
        })?;
        if root.realm_id != self.realm_id {
            return Err(PersistenceError::Conflict(
                "revision_unavailable: current root belongs to another Realm".into(),
            ));
        }
        Ok(std::sync::Arc::new(
            GrantAuthorityCut::new(
                self.realm_id.clone(),
                arkret_wire::RealmAuthorityRootValue {
                    controller_actor_id: root.controller_actor_id.clone(),
                    controller_epoch: root.controller_epoch,
                    authority_generation: root.authority_generation,
                    authority_event_ref: root.authority_event_ref.clone(),
                },
                self.grants.clone(),
                self.revisions.clone(),
            )?
            .with_grant_acceptance_times(self.grant_accepted_at.clone()),
        ))
    }

    fn actor_authorization_on_source_cut(
        &self,
        at: arkret_canonical::Timestamp,
        owned_source: Option<IssuerAuthorityRef>,
        source_cut: std::sync::Arc<GrantAuthorityCut>,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        let ids = self
            .effective_grants_with_owned_source(at, owned_source.clone())?
            .map(|(id, _)| id.clone())
            .collect();
        ActorRealmAuthorization::from_source_cut(
            self.actor.clone(),
            at,
            source_cut,
            ids,
            owned_source,
        )
    }

    /// Read-only consumers need the same dynamic ceiling as Event admission.
    /// The enclosing snapshot fixes ownership, both members, grants and Policy.
    pub(crate) async fn bounded_actor_authorization_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        self.bounded_actor_authorization_at_cut(conn, at, false)
            .await
    }

    pub(crate) async fn enforcing_actor_authorization_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        self.bounded_actor_authorization_at_cut(conn, at, true)
            .await
    }

    async fn bounded_actor_authorization_at_cut(
        &self,
        conn: &mut AsyncPgConnection,
        at: arkret_canonical::Timestamp,
        lock: bool,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        let mut authorization = self.actor_authorization(at)?;
        if !crate::committed_disclosure::ordinary_agent_read_ceiling(
            crate::account_stream_scan::realm_purpose(conn, &self.realm_id).await?,
        ) {
            return Ok(authorization);
        }
        let Some(controller) =
            read_owned_controller_in_connection(conn, &self.realm_id, &self.actor, at, lock)
                .await?
        else {
            return Ok(authorization);
        };
        self.require_governed_member(&EventKind::CapabilityGrant)?;
        let controller_cut = if lock {
            Self::read(conn, &self.realm_id, &controller).await?
        } else {
            Self::read_accepted(conn, &self.realm_id, &controller).await?
        };
        controller_cut.require_governed_member(&EventKind::CapabilityGrant)?;
        self.require_same_grant_cut(&controller_cut)?;
        let owned_source = self.actor_owned_source(conn, at, lock).await?;
        let source_cut = std::sync::Arc::clone(authorization.source_cut());
        authorization = self.actor_authorization_on_source_cut(
            at,
            owned_source,
            std::sync::Arc::clone(&source_cut),
        )?;
        let policies = if lock {
            crate::policy_current_states::read_scoped_agent_management_policies_in_connection(
                conn,
                &self.realm_id,
            )
            .await?
        } else {
            crate::policy_current_states::read_scoped_agent_management_policy_snapshot_in_connection(conn, &self.realm_id).await?
        };
        authorization.agent_ceiling = Some(coland_storage::AgentControllerCeiling {
            controller: Box::new(
                controller_cut.actor_authorization_on_source_cut(at, None, source_cut)?,
            ),
            management_policies: policies,
        });
        Ok(authorization)
    }

    /// The actions that authorize `kind` on their own: those without
    /// registered evaluator checks.
    fn unconditional_actions(kind: &EventKind) -> Vec<&'static str> {
        arkret_schema::capability_actions_for_event_kind(kind.as_str())
            .filter(|descriptor| descriptor.required_evaluator_checks.is_empty())
            .map(|descriptor| descriptor.action.as_str())
            .collect()
    }

    /// A current Realm projection uses membership as its independent read source.
    /// Global grant refusals apply even though no historical Event is exposed.
    pub(crate) fn require_realm_projection_read(
        &self,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        self.require_projection_read_for_source(at, None)
    }

    pub(crate) fn require_projection_read_for_source(
        &self,
        at: arkret_canonical::Timestamp,
        source: Option<IssuerAuthorityRef>,
    ) -> PersistenceResult<()> {
        // The caller proves accepted_realm_reader on the same held cut.
        let target = WireResourceSelector::realm(self.realm_id.clone());
        let facts = OperationFacts {
            session_anchor_at: coland_storage::session_budget::ReadBudget::for_actor(&self.actor),
            issuer_time: coland_storage::session_budget::ReadBudget::issuer_time(&self.actor, at),
            realm_controller: self
                .root
                .as_ref()
                .map(|root| (root.realm_id.clone(), root.controller_actor_id.clone())),
            read_fields: Some(arkret_policy::grant_evaluation::ReadFieldSet::Unknown),
            ..Default::default()
        };
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions: &[CapabilityActionId::EventRead.as_str()],
            target: &target,
            facts: &facts,
            at,
        };
        if self
            .evaluate_current_sources(&operation, &[], source)?
            .is_refusal()
        {
            return Err(capability_denied(
                "a current grant refuses Realm projection disclosure",
            ));
        }
        Ok(())
    }

    /// Current content reads retain their own membership and disclosure gates.
    pub(crate) fn ghost_lookup_open(&self) -> bool {
        !self.lifecycle.terminal && self.root.is_some() && self.policy_bundle.is_some()
    }

    pub(crate) fn require_open_content_read(&self) -> PersistenceResult<()> {
        self.require_membership_basis("current content read")?;
        if self.lifecycle.terminal {
            return Err(capability_denied(
                "terminal Realm refuses current content reads",
            ));
        }
        Ok(())
    }

    /// Operation-native creations have no fabricated Event for lifecycle checks.
    pub(crate) fn require_open_business_mutation(&self) -> PersistenceResult<()> {
        if self.lifecycle.terminal || self.lifecycle.archived || self.lifecycle.frozen {
            return Err(PersistenceError::Conflict(
                "failed_precondition: Realm lifecycle refuses new business mutations".into(),
            ));
        }
        Ok(())
    }

    /// `realm-and-space.md` §2.6.0/§2.6.1: after a terminal Event only audit
    /// Events are admitted, and an archived or frozen Realm admits only the
    /// closed exemption set. The terminal refusal code is reserved, so it is
    /// a bare `failed_precondition`.
    pub(crate) fn require_open_lifecycle(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<()> {
        if self.lifecycle.terminal
            && !matches!(
                event.kind.as_str(),
                arkret_wire::event_kind_str::AUDIT_ERASURE_RECEIPT
                    | arkret_wire::event_kind_str::AUDIT_ACCESSED
            )
        {
            return Err(PersistenceError::Conflict(format!(
                "failed_precondition: the Realm is terminal and refuses {}",
                event.kind.as_str()
            )));
        }
        if self.lifecycle.archived || self.lifecycle.frozen {
            let payload = serde_json::Value::Object(event.payload.clone().into_iter().collect());
            if !arkret_wire::events::kinds::realm_write_gate_exempt(&event.kind, &payload) {
                return Err(PersistenceError::Conflict(format!(
                    "{}: the Realm is archived or frozen and refuses {}",
                    coland_storage::ConflictCode::RealmFrozen,
                    event.kind.as_str()
                )));
            }
        }
        Ok(())
    }

    /// The Realm has an authority root and a policy bundle at this cut and the
    /// actor is a joined member of it.
    pub(crate) fn require_governed_member(&self, kind: &EventKind) -> PersistenceResult<()> {
        self.require_membership_basis(kind.as_str())
    }

    fn require_membership_basis(&self, operation: &str) -> PersistenceResult<()> {
        if self.profile_authorized() {
            return if self.actor_is_joined() {
                Ok(())
            } else {
                Err(capability_denied(format!(
                    "{} is not a joined member of the Realm",
                    operation
                )))
            };
        }
        if self.root.is_none() {
            return Err(PersistenceError::Conflict(
                "failed_precondition: the Realm has no authority root at this cut".to_owned(),
            ));
        }
        if self.policy_bundle.is_none() {
            return Err(PersistenceError::Conflict(
                "dependency_missing: the Realm has no policy bundle at this cut".to_owned(),
            ));
        }
        if !self.actor_is_joined() {
            return Err(capability_denied(format!(
                "{} is not a joined member of the Realm",
                operation
            )));
        }
        Ok(())
    }

    /// The complete capability-gated verdict for `event`: the Realm has an
    /// authority root and a policy bundle, the actor is a joined member, and
    /// the actor holds an authorizing action whose constraints admit the
    /// Event, reserving any quota it owes.
    pub(crate) async fn require_event_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let kind = &event.kind;
        self.require_open_lifecycle(event)?;
        if *kind == EventKind::CapabilityRevoke && event.executed_by.is_none() {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityRevokePayload =
                serde_json::from_value(
                    serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                )
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if self.grants.get(&payload.grant_id).is_some_and(|grant| {
                grant
                    .owned_agent_issuer()
                    .is_some_and(|controller| event.actor_id.as_account_id() == Some(controller))
            }) {
                return Ok(());
            }
        }
        if *kind == EventKind::CapabilityGrant {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(
                    serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                )
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if payload
                .grant
                .issuer_authority_refs
                .iter()
                .any(|source| matches!(source, IssuerAuthorityRef::OwnedAgent { .. }))
            {
                Box::pin(Self::require_owned_grant_coverage_in_connection(
                    conn,
                    event,
                    &payload.grant,
                    at,
                ))
                .await?;
                return Ok(());
            }
        }
        self.require_governed_member(kind)?;
        let root_only = arkret_schema::capability_actions_for_event_kind(kind.as_str())
            .any(|descriptor| descriptor.root_control_only);
        if root_only {
            if !self.is_direct_conversation()
                && self
                    .owned_controller_in_connection(conn, at)
                    .await?
                    .is_some()
            {
                return Err(capability_denied(
                    "owned Agent execution cannot substitute the exact Realm root controller",
                ));
            }
            return if self.actor_is_root_controller() {
                Ok(())
            } else {
                Err(capability_denied(
                    "this Event requires the exact current authority-root controller",
                ))
            };
        }
        if event.kind == EventKind::RelationReplace {
            let (_, mut facts) = self.event_operation(event);
            self.complete_event_facts_in_connection(conn, event, &mut facts, at)
                .await?;
            for (action, target) in self.replacement_targets(event)? {
                let actions = [action.as_str(), CapabilityActionId::REALM_OWNER];
                if self
                    .admit_actions_in_connection(
                        conn,
                        &actions,
                        &target,
                        &facts,
                        self.actor_is_root_controller(),
                        event,
                        at,
                    )
                    .await?
                    != ActionAdmission::Admitted
                {
                    return Err(capability_denied(
                        "Relation replacement requires both edge actions",
                    ));
                }
            }
            return Ok(());
        }
        if self.profile_authorized() {
            return Ok(());
        }
        let actions = Self::unconditional_actions(kind);
        let owner =
            self.actor_is_root_controller() && actions.contains(&CapabilityActionId::REALM_OWNER);
        let (target, mut facts) = self.event_operation(event);
        Box::pin(self.complete_event_facts_in_connection(conn, event, &mut facts, at)).await?;
        let target = self.current_event_target(event, target, &facts)?;
        match self
            .admit_actions_in_connection(conn, &actions, &target, &facts, owner, event, at)
            .await?
        {
            ActionAdmission::Admitted => Ok(()),
            ActionAdmission::NotHeld { .. } => Err(capability_denied(format!(
                "the actor holds no action authorizing {}",
                kind.as_str()
            ))),
        }
    }

    pub(crate) fn invitation_horizon(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> arkret_canonical::Timestamp {
        let (target, _) = self.event_operation(event);
        self.audit_material_expiry(&target, at)
    }

    /// Revalidate a shared invitation creator at the accepting cut.
    /// The existing creation is not another quota-consuming creation.
    pub(crate) fn require_live_invitation_creator(
        &self,
        create: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        self.require_open_lifecycle(create)?;
        self.require_governed_member(&create.kind)?;
        let actions = Self::unconditional_actions(&create.kind);
        let owner =
            self.actor_is_root_controller() && actions.contains(&CapabilityActionId::REALM_OWNER);
        let (target, facts) = self.event_operation(create);
        match self.evaluate_current_sources(
            &AuthorizationOperation {
                actor: &self.actor,
                actions: &actions,
                target: &target,
                at,
                facts: &facts,
            },
            &[],
            None,
        )? {
            GrantEvaluation::Allowed(satisfied) if !satisfied.is_empty() => Ok(()),
            GrantEvaluation::Allowed(_)
            | GrantEvaluation::Unsatisfied
            | GrantEvaluation::Unnamed
                if owner =>
            {
                Ok(())
            }
            _ => Err(capability_denied(
                "the Invite creator no longer holds its creating authority",
            )),
        }
    }

    /// Evaluate the placement grant against the actual source List resolved
    /// from durable position current, rather than an optional payload hint.
    async fn require_position_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        source: Option<&arkret_wire::SpaceId>,
        destination: Option<&arkret_wire::SpaceId>,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> PersistenceResult<(bool, Vec<crate::approval_admission::QualifiedApproval>)> {
        let at = commit.committed_at;
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        if self.profile_authorized() {
            return Ok((false, Vec::new()));
        }
        let actions = Self::unconditional_actions(if event.kind == EventKind::StrandCreate {
            &EventKind::StrandMove
        } else {
            &event.kind
        });
        let owner =
            self.actor_is_root_controller() && actions.contains(&CapabilityActionId::REALM_OWNER);
        let (mut target, mut facts) = self.event_operation(event);
        if event.kind == EventKind::StrandCreate {
            let strand = arkret_wire::StrandId::from_event_id(&event.event_id);
            facts.strand_id = Some(strand.to_string());
            target = WireResourceSelector::strand(self.realm_id.clone(), strand);
        }
        facts.from_container_id = source.map(ToString::to_string);
        facts.to_container_id = destination.map(ToString::to_string);
        facts.space_id = destination.or(source).map(ToString::to_string);
        if matches!(
            self.evaluate_current_sources(
                &AuthorizationOperation {
                    actor: &self.actor,
                    actions: &actions,
                    target: &target,
                    at,
                    facts: &facts,
                },
                &[],
                None
            )?,
            GrantEvaluation::Denied | GrantEvaluation::Quarantined
        ) {
            self.admit_actions_in_connection(conn, &actions, &target, &facts, owner, event, at)
                .await?;
        }
        let action = if event.kind == EventKind::StrandReorder {
            CapabilityActionId::StrandReorder
        } else {
            CapabilityActionId::StrandMove
        };
        let (discharges, mut approved, missing_approvals, mut other_dependencies) =
            if self.needs_grant_approval_preparation(&actions, &target, prepared) {
                crate::boxed_future(|| {
                    self.prepare_operation_grant_approvals(
                        conn, event, commit, prepared, &target, &facts, &actions,
                    )
                })
                .await?
            } else {
                (Vec::new(), Vec::new(), false, Vec::new())
            };
        let owned_source = if self.has_owned_actor_grants() {
            crate::boxed_future(|| self.actor_owned_source(conn, at, true)).await?
        } else {
            None
        };
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions: &actions,
            target: &target,
            at,
            facts: &facts,
        };
        let evaluation = self.evaluate_current_sources(&operation, &discharges, owned_source)?;
        let mut dependencies = match &evaluation {
            GrantEvaluation::Allowed(grants) => grants
                .iter()
                .map(|row| row.grant.id.clone())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        dependencies.append(&mut other_dependencies);
        approved.retain(|approval| {
            matches!(&approval.method.signature.input.approval_context,
            arkret_wire::ApprovalContext::Grant { grant_id } if dependencies.contains(grant_id))
        });
        match crate::boxed_future(|| {
            self.admit_evaluation_in_connection(
                conn,
                evaluation.clone(),
                owner,
                event,
                &operation,
                &discharges,
                missing_approvals,
            )
        })
        .await?
        {
            ActionAdmission::Admitted => {}
            ActionAdmission::NotHeld { .. } => {
                return Err(capability_denied(format!(
                    "the actor holds no placement action authorizing {}",
                    event.kind.as_str()
                )));
            }
        };
        approved.extend(
            crate::approval_admission::require_governance(
                conn,
                event,
                commit,
                prepared,
                action,
                &target,
                &facts,
                &dependencies,
            )
            .await?,
        );
        // Only a grant that names this action and exact Strand, admits the
        // durable source/target List facts, and owes no quota reservation may
        // override the List policy. Root ownership alone does not imply it.
        let override_allowed=evaluation
            .unreserved()
            .iter()
            .any(|grant| {
                let wip_allow = |constraint: &&arkret_models_kernel::governance::grant_constraint::GrantConstraint| {
                    constraint.constraint_kind == GrantConstraintKind::ScopeLimitation
                        && constraint.effect == GrantConstraintEffect::Allow
                };
                grant
                    .constraints
                    .iter()
                    .filter(wip_allow)
                    .any(|constraint| constraint.active_strand_count_override_allowed == Some(true))
                    && !grant
                        .constraints
                        .iter()
                        .filter(wip_allow)
                        .any(|constraint| constraint.active_strand_count_override_allowed == Some(false))
            });
        Ok((override_allowed, approved))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Atomic approval preparation retains Event, actor and grant facts on the same connection."
    )]
    async fn prepare_grant_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        action: CapabilityActionId,
        target: &WireResourceSelector,
        facts: &OperationFacts,
    ) -> PersistenceResult<(
        Vec<coland_storage::VerifiedGrantApproval>,
        Vec<crate::approval_admission::QualifiedApproval>,
        bool,
    )> {
        let mut markers = Vec::new();
        let mut accepted = Vec::new();
        let mut missing = false;
        let owned_source = if self.has_owned_actor_grants() {
            crate::boxed_future(|| self.actor_owned_source(conn, commit.committed_at, true)).await?
        } else {
            None
        };
        let authorization =
            self.actor_authorization_with_owned_source(commit.committed_at, owned_source)?;
        for grant in authorization
            .current_candidate_grant_records(action.as_str(), target)?
            .into_iter()
            .filter(|grant| coland_storage::grant_names_target(grant, &[action.as_str()], target))
        {
            let requirements = match crate::grant_approval_admission::require_grant_approvals(
                conn, event, commit, prepared, grant, action, target, facts,
            )
            .await
            {
                Ok(requirements) => requirements,
                Err(PersistenceError::Conflict(detail))
                    if detail.starts_with("approval_required:") =>
                {
                    missing |= grant.constraints.iter().any(|constraint| {
                        crate::grant_approval_admission::is_approval_constraint(constraint)
                            && constraint.effect == GrantConstraintEffect::RequireReview
                    });
                    continue;
                }
                Err(error) => return Err(error),
            };
            for requirement in requirements {
                markers.push(coland_storage::VerifiedGrantApproval {
                    grant_id: requirement.grant_id,
                    constraint_digest: requirement.constraint_digest,
                    action,
                });
                accepted.extend(requirement.accepted);
            }
        }
        Ok((markers, accepted, missing))
    }

    pub(crate) async fn require_policy_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        target: &WireResourceSelector,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        if self.profile_authorized() {
            return Err(capability_denied(
                "Policy is not a Direct Conversation profile operation",
            ));
        }
        let action = if event.kind == EventKind::PolicySet {
            CapabilityActionId::PolicySet
        } else {
            CapabilityActionId::PolicyAction
        };
        Box::pin(self.require_action_with_approvals(
            conn,
            event,
            commit,
            prepared,
            action,
            target,
            &OperationFacts::default(),
        ))
        .await
    }

    pub(crate) async fn require_message_create_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        if self.profile_authorized() {
            self.require_event_in_connection(conn, event, commit.committed_at)
                .await?;
            return Ok(Vec::new());
        }
        let (target, mut facts) = self.event_operation(event);
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        Box::pin(self.require_action_with_approvals(
            conn,
            event,
            commit,
            prepared,
            CapabilityActionId::MessageCreate,
            &target,
            &facts,
        ))
        .await
    }

    /// Carry detached evidence through the ordinary writer's accepting cut.
    /// Special root and owned-Agent operations retain their exact authority
    /// rules; ordinary actions reuse the grant and governance admission.
    pub(crate) async fn require_private_management(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        target: WireResourceSelector,
    ) -> PersistenceResult<()> {
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        let action = match event.kind {
            EventKind::RealmGhostStatusSet => CapabilityActionId::RealmGhostStatusSet,
            EventKind::RealmGhostProfileUpdate => CapabilityActionId::RealmGhostProfileUpdate,
            EventKind::RealmActorStatusSet => CapabilityActionId::RealmActorManage,
            _ => return Err(capability_denied("unknown private governance action")),
        };
        let (_, mut facts) = self.event_operation(event);
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        let approved = self
            .require_selected_action_with_approvals(
                conn,
                event,
                commit,
                prepared,
                action,
                &target,
                &facts,
                &[action.as_str()],
            )
            .await?;
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &approved,
            &serde_json::json!({"realm_actor_management":true,"target":target}),
        )
        .await?;
        Ok(())
    }

    /// The receiving Service holds the exact governance grant; the original
    /// Event remains signed by the subject's newly accepted control method.
    pub(crate) async fn require_realm_actor_transfer(
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        applet: &arkret_wire::AppletId,
        payload: &arkret_models_applet::RealmActorUpdatePayload,
    ) -> PersistenceResult<()> {
        let arkret_models_applet::RealmActorUpdatePayload::Transfer {
            bot_id,
            new_service_id,
            management_authorization_grant_id,
            ..
        } = payload
        else {
            return Err(capability_denied("missing transfer"));
        };
        let realm = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let actor = ActorId::realm(
            arkret_wire::RealmActorId::new(realm.clone(), bot_id.clone())
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        );
        let service = ActorId::service(new_service_id.clone());
        let mut cut = Self::read(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &service,
        )
        .await?;
        cut.require_open_lifecycle(event)?;
        cut.selected_grant = Some(management_authorization_grant_id.clone());
        let target = WireResourceSelector::realm_actor(actor)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let (_, mut facts) = cut.event_operation(event);
        let registration = crate::managed_message_actor::registration_for_scope(
            conn,
            &realm,
            applet,
            new_service_id,
        )
        .await?;
        facts.applet_id = Some(registration.applet_id.to_string());
        facts.executed_by = Some(service);
        facts.registration_epoch = Some(registration.registration_epoch.to_string());
        let approved = cut
            .require_selected_action_with_approvals(
                conn,
                event,
                commit,
                prepared,
                CapabilityActionId::RealmActorUpdate,
                &target,
                &facts,
                &[CapabilityActionId::REALM_ACTOR_UPDATE],
            )
            .await?;
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &approved,
            &serde_json::json!({"realm_actor_transfer":true,"target":target}),
        )
        .await?;
        Ok(())
    }

    /// Both grants are evaluated against the same signed replacement and cut.
    /// Never synthesize independent tombstone/create Events for authorization.
    fn replacement_targets(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<[(CapabilityActionId, WireResourceSelector); 2]> {
        let payload: arkret_models_collaboration::events_payloads::RelationReplacePayload =
            serde_json::from_value(serde_json::json!(event.payload))
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        payload
            .validate()
            .map_err(PersistenceError::wire_validation)?;
        let mut target = WireResourceSelector::realm(self.realm_id.clone());
        target.kind = arkret_wire::ResourceSelectorKind::Relation;
        target.relation_kind = Some(payload.relation.relation_kind.as_str().to_owned());
        let mut old = target.clone();
        old.relation_id = Some(payload.old_relation_id);
        target.relation_id = Some(arkret_wire::RelationId::from_event_id(&event.event_id));
        Ok([
            (CapabilityActionId::RelationTombstone, old),
            (CapabilityActionId::RelationCreate, target),
        ])
    }

    pub(crate) async fn require_event_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        self.require_open_lifecycle(event)?;
        if matches!(
            event.kind,
            EventKind::RealmSettingsUpdate | EventKind::RealmLifecycleSet
        ) {
            self.require_governed_member(&event.kind)?;
            let (target, mut facts) = self.event_operation(event);
            self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
                .await?;
            let (family, next) = if event.kind == EventKind::RealmSettingsUpdate {
                (
                    "realm_settings",
                    event.payload.get("settings").cloned().ok_or_else(|| {
                        PersistenceError::SchemaViolation("missing settings".into())
                    })?,
                )
            } else {
                (
                    "realm_lifecycle",
                    serde_json::json!({"archived":event.payload.get("archived"),"frozen":event.payload.get("frozen")}),
                )
            };
            let prior =
                crate::realm_bootstrap_current_states::locked_configuration(conn, event, family)
                    .await?;
            let mut actions = Vec::new();
            for (name, value) in next.as_object().ok_or_else(|| {
                PersistenceError::SchemaViolation("configuration object required".into())
            })? {
                if prior.as_ref().and_then(|row| row.value.get(name)) == Some(value) {
                    continue;
                }
                let action = match name.as_str() {
                    "default_strand_id" => CapabilityActionId::RealmDefaultStrandSet,
                    "preview_policy" => CapabilityActionId::RealmPreviewPolicy,
                    "search_policy" => CapabilityActionId::RealmSearchPolicy,
                    "media_service" => CapabilityActionId::RealmMediaService,
                    "plaintext_visible_services" => {
                        CapabilityActionId::RealmPlaintextVisibleServices
                    }
                    "archived" => CapabilityActionId::RealmArchive,
                    "frozen" => CapabilityActionId::RealmFreeze,
                    _ => CapabilityActionId::RealmAdmin,
                };
                if !actions.contains(&action) {
                    actions.push(action);
                }
            }
            if actions.is_empty() {
                actions.push(CapabilityActionId::RealmAdmin);
            }
            let mut accepted = Vec::new();
            for action in actions {
                accepted.extend(
                    Box::pin(self.require_selected_action_with_approvals(
                        conn,
                        event,
                        commit,
                        prepared,
                        action,
                        &target,
                        &facts,
                        &[action.as_str(), CapabilityActionId::REALM_OWNER],
                    ))
                    .await?,
                );
            }
            return Ok(accepted);
        }
        if event.kind == EventKind::RelationReplace {
            self.require_governed_member(&event.kind)?;
            let (_, mut facts) = self.event_operation(event);
            self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
                .await?;
            let mut accepted = Vec::new();
            for (action, target) in self.replacement_targets(event)? {
                accepted.extend(
                    Box::pin(self.require_selected_action_with_approvals(
                        conn,
                        event,
                        commit,
                        prepared,
                        action,
                        &target,
                        &facts,
                        &[action.as_str(), CapabilityActionId::REALM_OWNER],
                    ))
                    .await?,
                );
            }
            return Ok(accepted);
        }
        if event.kind == EventKind::ReactionRemove {
            let payload: arkret_models_collaboration::events_payloads::reaction::ReactionRemovePayload =
                serde_json::from_value(serde_json::to_value(&event.payload).map_err(PersistenceError::database)?)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if payload.reaction_actor_id.is_some() {
                self.require_governed_member(&event.kind)?;
                let (target, mut facts) = self.event_operation(event);
                self.complete_event_facts_in_connection(
                    conn,
                    event,
                    &mut facts,
                    commit.committed_at,
                )
                .await?;
                let target = self.current_event_target(event, target, &facts)?;
                return self
                    .require_selected_action_with_approvals(
                        conn,
                        event,
                        commit,
                        prepared,
                        CapabilityActionId::ReactionRemoveOthers,
                        &target,
                        &facts,
                        &[
                            CapabilityActionId::REACTION_REMOVE_OTHERS,
                            CapabilityActionId::REALM_OWNER,
                        ],
                    )
                    .await;
            }
        }
        let root_only = arkret_schema::capability_actions_for_event_kind(event.kind.as_str())
            .any(|descriptor| descriptor.root_control_only);
        let owned_grant = if event.kind == EventKind::CapabilityGrant {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(
                    serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                )
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            payload
                .grant
                .issuer_authority_refs
                .iter()
                .any(|source| matches!(source, IssuerAuthorityRef::OwnedAgent { .. }))
        } else {
            false
        };
        let owned_revoke = if event.kind == EventKind::CapabilityRevoke
            && event.executed_by.is_none()
        {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityRevokePayload =
                    serde_json::from_value(
                        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                    )
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            self.grants.get(&payload.grant_id).is_some_and(|grant| {
                grant
                    .owned_agent_issuer()
                    .is_some_and(|controller| event.actor_id.as_account_id() == Some(controller))
            })
        } else {
            false
        };
        if root_only || owned_grant || owned_revoke || self.profile_authorized() {
            crate::boxed_future(|| {
                self.require_event_in_connection(conn, event, commit.committed_at)
            })
            .await?;
            if self.profile_authorized() {
                return Ok(Vec::new());
            }
            let action = CapabilityActionId::from_wire(event.kind.as_str())
                .ok_or_else(|| capability_denied("Exact authority action is unregistered"))?;
            let (target, mut facts) = self.event_operation(event);
            crate::boxed_future(|| {
                self.complete_event_facts_in_connection(
                    conn,
                    event,
                    &mut facts,
                    commit.committed_at,
                )
            })
            .await?;
            return crate::boxed_future(|| {
                crate::approval_admission::require_governance(
                    conn,
                    event,
                    commit,
                    prepared,
                    action,
                    &target,
                    &facts,
                    &[],
                )
            })
            .await;
        }
        self.require_governed_member(&event.kind)?;
        let actions = Self::unconditional_actions(&event.kind);
        let action = CapabilityActionId::from_wire(event.kind.as_str())
            .filter(|action| actions.contains(&action.as_str()))
            .or_else(|| {
                actions
                    .iter()
                    .filter(|action| **action != CapabilityActionId::REALM_OWNER)
                    .find_map(|action| CapabilityActionId::from_wire(action))
            })
            .ok_or_else(|| capability_denied("Event has no unconditional registered action"))?;
        let (target, mut facts) = self.event_operation(event);
        crate::boxed_future(|| {
            self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
        })
        .await?;
        let target = self.current_event_target(event, target, &facts)?;
        if !self.needs_grant_approval_preparation(&actions, &target, prepared) {
            crate::boxed_future(|| {
                self.require_event_in_connection(conn, event, commit.committed_at)
            })
            .await?;
            return crate::boxed_future(|| {
                crate::approval_admission::require_governance(
                    conn,
                    event,
                    commit,
                    prepared,
                    action,
                    &target,
                    &facts,
                    &[],
                )
            })
            .await;
        }
        crate::boxed_future(|| {
            self.require_selected_action_with_approvals(
                conn, event, commit, prepared, action, &target, &facts, &actions,
            )
        })
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Approval admission binds the exact Event and current resource facts on one connection."
    )]
    async fn require_action_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        action: CapabilityActionId,
        target: &WireResourceSelector,
        facts: &OperationFacts,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        let actions = Self::unconditional_actions(&event.kind);
        self.require_selected_action_with_approvals(
            conn, event, commit, prepared, action, target, facts, &actions,
        )
        .await
    }

    pub(crate) async fn require_moderation_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        action: CapabilityActionId,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        self.require_open_lifecycle(event)?;
        let mut actions = vec![CapabilityActionId::POLICY_MANAGE, action.as_str()];
        if matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. }) {
            actions.push(CapabilityActionId::REALM_OWNER);
        }
        let (target, mut facts) = self.event_operation(event);
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        self.require_selected_action_with_approvals(
            conn, event, commit, prepared, action, &target, &facts, &actions,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "All contributing actors use the same accepting Event and resource cut."
    )]
    async fn prepare_operation_grant_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        actions: &[&str],
    ) -> PersistenceResult<(
        Vec<coland_storage::VerifiedGrantApproval>,
        Vec<crate::approval_admission::QualifiedApproval>,
        bool,
        Vec<GrantId>,
    )> {
        let mut markers = Vec::new();
        let mut accepted = Vec::new();
        let mut missing_approvals = false;
        for candidate in actions
            .iter()
            .filter_map(|action| CapabilityActionId::from_wire(action))
        {
            let (proved, votes, missing) = crate::boxed_future(|| {
                self.prepare_grant_approvals(
                    conn, event, commit, prepared, candidate, target, facts,
                )
            })
            .await?;
            markers.extend(proved);
            accepted.extend(votes);
            missing_approvals |= missing;
        }
        let mut contributors = Vec::new();
        if let Some(controller) =
            crate::boxed_future(|| self.owned_controller_in_connection(conn, commit.committed_at))
                .await?
        {
            contributors
                .push(crate::boxed_future(|| Self::read(conn, &self.realm_id, &controller)).await?);
        }
        if event.actual_signer() != &self.actor
            && crate::boxed_future(|| {
                owned_controller_in_connection(
                    conn,
                    &self.realm_id,
                    event.actual_signer(),
                    commit.committed_at,
                )
            })
            .await?
            .as_ref()
                == Some(&self.actor)
        {
            contributors.push(
                crate::boxed_future(|| Self::read(conn, &self.realm_id, event.actual_signer()))
                    .await?,
            );
        }
        let mut dependencies = Vec::new();
        for contributor in contributors {
            for candidate in actions
                .iter()
                .filter_map(|action| CapabilityActionId::from_wire(action))
            {
                let (proved, votes, missing) = crate::boxed_future(|| {
                    contributor.prepare_grant_approvals(
                        conn, event, commit, prepared, candidate, target, facts,
                    )
                })
                .await?;
                markers.extend(proved);
                accepted.extend(votes);
                missing_approvals |= missing;
            }
            let source = crate::boxed_future(|| {
                owned_source_in_connection(
                    conn,
                    &self.realm_id,
                    &contributor.actor,
                    commit.committed_at,
                    true,
                )
            })
            .await?;
            let operation = AuthorizationOperation {
                actor: &contributor.actor,
                actions,
                target,
                at: commit.committed_at,
                facts,
            };
            if let GrantEvaluation::Allowed(grants) =
                contributor.evaluate_current_sources(&operation, &markers, source)?
            {
                dependencies.extend(grants.iter().map(|row| row.grant.id.clone()));
            }
        }
        Ok((markers, accepted, missing_approvals, dependencies))
    }

    /// A Service creating a Bot or Ghost spends the selected grant and its
    /// complete contributing authority path on the same cut as governance.
    pub(crate) async fn require_applet_actor_creation(
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        grant_id: &GrantId,
        target: &WireResourceSelector,
        facts: &OperationFacts,
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        let action = match event.kind {
            EventKind::RealmActorUpdate | EventKind::RealmActorStatusSet => {
                CapabilityActionId::RealmActorUpdate
            }
            EventKind::RealmActorCreate => CapabilityActionId::AppletBotProvision,
            EventKind::RealmGhostCreate => CapabilityActionId::RealmGhostCreate,
            _ => return Err(capability_denied("expected an Applet actor creation")),
        };
        let mut cut = Self::read_for_event(conn, event).await?;
        cut.require_open_lifecycle(event)?;
        cut.native_operation = Some((action, target.clone()));
        cut.selected_grant = Some(grant_id.clone());
        cut.require_selected_action_with_approvals(
            conn,
            event,
            commit,
            prepared,
            action,
            target,
            facts,
            &[action.as_str()],
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "One accepting cut binds action, resource, approvals and evaluator checks."
    )]
    async fn require_selected_action_with_approvals(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        action: CapabilityActionId,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        actions: &[&str],
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        let (admission, mut accepted, dependencies) = crate::boxed_future(|| {
            self.admit_approved_actions_in_connection(
                conn, event, commit, prepared, target, facts, actions,
            )
        })
        .await?;
        if admission != ActionAdmission::Admitted {
            return Err(capability_denied(
                "the actor holds no action for this scope",
            ));
        }
        accepted.extend(
            crate::approval_admission::require_governance(
                conn,
                event,
                commit,
                prepared,
                action,
                target,
                facts,
                &dependencies,
            )
            .await?,
        );
        Ok(accepted)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "An accepting action set binds evidence and resource facts on one connection."
    )]
    async fn admit_approved_actions_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        actions: &[&str],
    ) -> PersistenceResult<(
        ActionAdmission,
        Vec<crate::approval_admission::QualifiedApproval>,
        Vec<GrantId>,
    )> {
        let owner =
            self.actor_is_root_controller() && actions.contains(&CapabilityActionId::REALM_OWNER);
        let initial = self.evaluate_current_sources(
            &AuthorizationOperation {
                actor: &self.actor,
                actions,
                target,
                at: commit.committed_at,
                facts,
            },
            &[],
            None,
        )?;
        if !self.needs_grant_approval_preparation(actions, target, prepared) {
            let dependencies = match initial {
                GrantEvaluation::Allowed(grants) => {
                    grants.iter().map(|row| row.grant.id.clone()).collect()
                }
                _ => Vec::new(),
            };
            let admission = crate::boxed_future(|| {
                self.admit_actions_in_connection(
                    conn,
                    actions,
                    target,
                    facts,
                    owner,
                    event,
                    commit.committed_at,
                )
            })
            .await?;
            return Ok((admission, Vec::new(), dependencies));
        }
        if matches!(
            initial,
            GrantEvaluation::Denied | GrantEvaluation::Quarantined
        ) {
            self.admit_actions_in_connection(
                conn,
                actions,
                target,
                facts,
                owner,
                event,
                commit.committed_at,
            )
            .await?;
        }
        let (markers, mut accepted, missing_approvals, mut other_dependencies) =
            crate::boxed_future(|| {
                self.prepare_operation_grant_approvals(
                    conn, event, commit, prepared, target, facts, actions,
                )
            })
            .await?;
        let owned_source = if self.has_owned_actor_grants() {
            crate::boxed_future(|| self.actor_owned_source(conn, commit.committed_at, true)).await?
        } else {
            None
        };
        let operation = AuthorizationOperation {
            actor: &self.actor,
            actions,
            target,
            at: commit.committed_at,
            facts,
        };
        let evaluation = self.evaluate_current_sources(&operation, &markers, owned_source)?;
        let mut dependencies = match &evaluation {
            GrantEvaluation::Allowed(grants) => grants
                .iter()
                .map(|row| row.grant.id.clone())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        dependencies.append(&mut other_dependencies);
        accepted.retain(|approval| {
            matches!(&approval.method.signature.input.approval_context,
            arkret_wire::ApprovalContext::Grant { grant_id } if dependencies.contains(grant_id))
        });
        let admission = crate::boxed_future(|| {
            self.admit_evaluation_in_connection(
                conn,
                evaluation,
                owner,
                event,
                &operation,
                &markers,
                missing_approvals,
            )
        })
        .await?;
        Ok((admission, accepted, dependencies))
    }

    fn has_owned_actor_grants(&self) -> bool {
        self.grants.values().any(|grant| {
            matches!(&grant.subject, CapabilitySubject::Actor(actor) if actor==&self.actor)
                && grant.owned_agent_issuer().is_some()
        })
    }

    /// A read-only decision on the complete grant cut. With no applicable
    /// approval constraint or grant-context evidence, the ordinary evaluator
    /// already enforces every controller, refusal and quota obligation.
    fn needs_grant_approval_preparation(
        &self,
        actions: &[&str],
        target: &WireResourceSelector,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> bool {
        prepared.is_some_and(|proof| {
            proof.methods.iter().any(|method| {
                matches!(
                    method.signature.input.approval_context,
                    arkret_wire::ApprovalContext::Grant { .. }
                )
            })
        }) || self.grants.values().any(|grant| {
            coland_storage::grant_names_target(grant, actions, target)
                && grant
                    .constraints
                    .iter()
                    .any(crate::grant_approval_admission::is_approval_constraint)
        })
    }

    /// The capability-gated verdict for an `event` that acts on one authored
    /// object: an unconditional action as in
    /// [`Self::require_event_in_connection`], or, when the actor authored
    /// `target`, an action whose only evaluator check is
    /// `actor_eq_target_author` on a grant whose constraints, including the
    /// self-service windows of `authz/constraint-schema.md` §14.2, admit the
    /// Event. A grant that names the action but no longer admits it is
    /// `failed_precondition`, never a capability grant.
    pub(crate) async fn require_authored_target_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        target: &AuthoredTarget<'_>,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> PersistenceResult<()> {
        let kind = &event.kind;
        self.require_open_lifecycle(event)?;
        self.require_governed_member(kind)?;
        // The profile's participant allowlist carries only the `.own`
        // variants, so its authority reaches only the actor's own object.
        if self.profile_authorized() {
            return if target.author == &self.actor {
                Ok(())
            } else {
                Err(capability_denied(format!(
                    "{} reaches only the actor's own object in a Direct Conversation",
                    kind.as_str()
                )))
            };
        }
        let resource = self.timeline_target(target.strand_id.clone());
        let mut facts = OperationFacts {
            strand_id: Some(target.strand_id.to_string()),

            object_kind: Some("message".to_owned()),
            track: Some(DISCUSSION_TRACK.to_owned()),
            target_created_at: Some(target.created_at),
            target_owner: Some(target.author.clone()),
            ..OperationFacts::default()
        };
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        let actions = Self::unconditional_actions(kind);
        let (admission, accepted, dependencies) = crate::boxed_future(|| {
            self.admit_approved_actions_in_connection(
                conn, event, commit, prepared, &resource, &facts, &actions,
            )
        })
        .await?;
        if admission == ActionAdmission::Admitted {
            let action = CapabilityActionId::from_wire(kind.as_str())
                .ok_or_else(|| capability_denied("Message action is unregistered"))?;
            let mut accepted = accepted;
            accepted.extend(
                crate::approval_admission::require_governance(
                    conn,
                    event,
                    commit,
                    prepared,
                    action,
                    &resource,
                    &facts,
                    &dependencies,
                )
                .await?,
            );
            return crate::approval_admission::consume_and_audit(
                conn,
                event,
                commit,
                &accepted,
                &serde_json::json!({"authored_target_admission":true,"strand_id":target.strand_id}),
            )
            .await;
        }
        if target.author != &self.actor {
            return Err(capability_denied(format!(
                "the actor holds no action authorizing {} on another author's object",
                kind.as_str()
            )));
        }
        let own_actions = arkret_schema::capability_actions_for_event_kind(kind.as_str())
            .filter(|descriptor| {
                descriptor.required_evaluator_checks == [ACTOR_EQ_TARGET_AUTHOR].as_slice()
            })
            .map(|descriptor| descriptor.action.as_str())
            .collect::<Vec<_>>();
        let (admission, mut accepted, dependencies) = crate::boxed_future(|| {
            self.admit_approved_actions_in_connection(
                conn,
                event,
                commit,
                prepared,
                &resource,
                &facts,
                &own_actions,
            )
        })
        .await?;
        match admission {
            ActionAdmission::Admitted => {
                let action = own_actions
                    .iter()
                    .find_map(|action| CapabilityActionId::from_wire(action))
                    .ok_or_else(|| capability_denied("Own Message action is unregistered"))?;
                accepted.extend(
                    crate::approval_admission::require_governance(
                        conn,
                        event,
                        commit,
                        prepared,
                        action,
                        &resource,
                        &facts,
                        &dependencies,
                    )
                    .await?,
                );
                crate::approval_admission::consume_and_audit(conn, event, commit, &accepted,
                    &serde_json::json!({"authored_target_admission":true,"strand_id":target.strand_id})).await
            }
            ActionAdmission::NotHeld { named: true } => Err(PersistenceError::Conflict(format!(
                "failed_precondition: the self-service window of {} has elapsed",
                kind.as_str()
            ))),
            ActionAdmission::NotHeld { named: false } => Err(capability_denied(format!(
                "the actor holds no action authorizing {} on this target",
                kind.as_str()
            ))),
        }
    }

    /// The target and operation facts an Event names in its own payload.
    pub(crate) async fn complete_event_facts_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        facts: &mut OperationFacts,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if let Some(action) =
            crate::managed_forward_admission::VerifiedSessionlessBusiness::action(event)
        {
            let (target, _) = self.event_operation(event);
            facts.sessionless_operation = Some((self.actor.clone(), action, target));
        }
        facts.session_anchor_at =
            coland_storage::session_budget::SessionBudgetAdmission::for_event(event);
        facts.issuer_time =
            coland_storage::session_budget::SessionBudgetAdmission::issuer_time(event, at);
        if event.kind == EventKind::StrandUpdate
            && self.grants.values().any(|grant| grant.constraints.iter().any(|rule|
                rule.condition.as_ref().is_some_and(|condition| condition.kind
                    == arkret_models_kernel::governance::grant_constraint::GrantConstraintConditionKind::ActorIsAssignee)))
            && let Some(strand) = facts.strand_id.as_deref().and_then(|id| StrandId::new(id.to_owned()).ok())
        {
            let assignees = crate::notifications::active_strand_assignees(conn, &event_realm_id, &strand).await?;
            facts.strand_assignees = Some((event_realm_id.clone(), strand, std::sync::Arc::new(assignees)));
        }
        if matches!(
            event.kind,
            EventKind::ReactionAdd | EventKind::ReactionRemove
        ) {
            let target_ref = if event.kind == EventKind::ReactionRemove {
                serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::reaction::ReactionRemovePayload,
                >(serde_json::json!(&event.payload))
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                .target_ref
            } else {
                serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::reaction::ReactionPayload,
                >(serde_json::json!(&event.payload))
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                .target_ref
            };
            let message = arkret_wire::MessageId::new(target_ref.as_str())
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let target = crate::boxed_future(|| {
                crate::message_revision_current_states::locked_message_target(
                    conn,
                    &event_realm_id,
                    &message,
                )
            })
            .await
            .map_err(|error| match error {
                PersistenceError::NotFound(_) => PersistenceError::Conflict(
                    "dependency_missing: reaction target is not materialized at this cut".into(),
                ),
                error => error,
            })?;
            if target.scope_ref != event.scope_ref {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: reaction target differs from its signed scope".into(),
                ));
            }
            facts.object_kind = Some("message".into());
            facts.strand_id = Some(target.strand_id.to_string());
            facts.target_owner = Some(target.author);
            facts.target_created_at = Some(target.created_at);
            facts.track = Some(DISCUSSION_TRACK.into());
        }
        if event.kind == EventKind::SpaceUpdate {
            let payload: arkret_models_collaboration::events_payloads::space::SpacePatchPayload =
                serde_json::from_value(
                    serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                )
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let row = diesel::sql_query("SELECT value FROM space_current_states WHERE realm_id=$1 AND space_id=$2 FOR SHARE")
                .bind::<Text, _>(event_realm_id.as_str())
                .bind::<Text, _>(payload.space_id.as_str())
                .get_result::<PolicyBundleRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(|| PersistenceError::Conflict("failed_precondition: Space update target is absent".to_owned()))?;
            let post = payload
                .patch
                .apply_for_typed_target(&row.value, payload.space_id.as_str())
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            facts.space_kind = post
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
        }
        if let Some(channel) = &self.ghost_channel {
            facts.ghost_channel = Some(channel.clone());
        }
        // Account governance identifies the target Applet. Its operator is
        // checked against the explicit RealmActorManage grant at this cut.
        if event.applet_id.is_some() && !crate::realm_actor_governance::targets_applet(event) {
            let registration = crate::managed_message_actor::registration(conn, event).await?;
            facts.applet_id = Some(registration.applet_id.to_string());
            facts.executed_by = Some(
                if (event.executed_by.is_none() && event.actor_id.as_realm_actor_id().is_some())
                    || self.ghost_channel.is_some()
                {
                    let authority = crate::realm_actor_device_authority::for_event_in_connection(
                        conn,
                        event,
                        arkret_canonical::Timestamp::now(),
                    )
                    .await
                    .map_err(crate::PgTransactionError::into_persistence)?
                    .ok_or_else(|| {
                        capability_denied("native Applet executor has no accepted Device producer")
                    })?;
                    if authority.source_service_id != registration.service_id
                        || authority.applet_id != registration.applet_id
                    {
                        return Err(capability_denied(
                            "native Applet executor provenance differs",
                        ));
                    }

                    authority.actor_id
                } else {
                    crate::managed_message_actor::registered_executor(event, &registration)?
                },
            );
            facts.registration_epoch = Some(registration.registration_epoch.to_string());
        }
        Ok(())
    }

    pub(crate) async fn require_call_actions(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        actions: &[&str],
    ) -> PersistenceResult<()> {
        self.require_open_lifecycle(event)?;
        self.require_governed_member(&event.kind)?;
        if self.profile_authorized() {
            // The current Direct profile already verified its accepted
            // binding, exact pair producer and the typed axis. Reuse that
            // named authority, never the aggregate Realm-owner fallback.
            return if !actions.is_empty()
                && actions.iter().all(|action| {
                    matches!(
                        *action,
                        CapabilityActionId::CALL_JOIN
                            | CapabilityActionId::CALL_SCREEN_SHARE
                            | CapabilityActionId::CALL_RECORD
                            | CapabilityActionId::CALL_TRANSCRIBE
                    )
                }) {
                Ok(())
            } else {
                Err(capability_denied(
                    "Direct participant does not have this Call axis",
                ))
            };
        }
        let (target, mut facts) = self.event_operation(event);
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        let target = self.current_event_target(event, target, &facts)?;
        let mut approved = Vec::new();
        for action in actions {
            let registered = CapabilityActionId::from_wire(action)
                .ok_or_else(|| capability_denied("Call axis action is unregistered"))?;
            let mut alternatives = vec![*action];
            if event.kind != EventKind::CallRecordingStart
                && matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
            {
                alternatives.push(CapabilityActionId::REALM_OWNER);
            }
            approved.extend(
                crate::boxed_future(|| {
                    self.require_selected_action_with_approvals(
                        conn,
                        event,
                        commit,
                        prepared,
                        registered,
                        &target,
                        &facts,
                        &alternatives,
                    )
                })
                .await?,
            );
        }
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &approved,
            &serde_json::json!({"call_axes":actions,"scope_ref":event.scope_ref}),
        )
        .await
    }

    /// An installed Service's explicit delegated Call result retains the
    /// complete Service refusal set and actually exercises its selected grant.
    #[expect(
        clippy::too_many_arguments,
        reason = "The original Service producer, selected grant and every Call axis share one accepting transaction."
    )]
    pub(crate) async fn require_call_service_producer(
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        grant: &CapabilityGrant,
        target: &WireResourceSelector,
        facts: &OperationFacts,
        actions: &[&str],
    ) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
        call_delegated_account::require_active(conn, event).await?;
        let service = Self::read(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            event.actual_signer(),
        )
        .await?;
        let mut accepted = Vec::new();
        for action in actions {
            let action = CapabilityActionId::from_wire(action)
                .ok_or_else(|| capability_denied("Call producer action is unregistered"))?;
            let (markers, approvals, missing) = service
                .prepare_grant_approvals(conn, event, commit, prepared, action, target, facts)
                .await?;
            let current = service
                .bounded_actor_authorization_in_connection(conn, commit.committed_at)
                .await?;
            let requested = [action.as_str()];
            let global = current.evaluate_with_approvals(&requested, target, facts, &markers);
            if matches!(global, GrantEvaluation::RequiresReview) && missing {
                return Err(PersistenceError::Conflict(
                    "approval_required: Call Service has an unresolved current grant review".into(),
                ));
            }
            if matches!(
                global,
                GrantEvaluation::Denied
                    | GrantEvaluation::Quarantined
                    | GrantEvaluation::RequiresReview
            ) {
                return Err(capability_denied(
                    "Call Service has a current global refusal",
                ));
            }
            accepted.extend(approvals);
            accepted.extend(
                crate::managed_message_actor::require_producer_grant(
                    conn,
                    event,
                    commit,
                    prepared,
                    grant,
                    event.actual_signer(),
                    &requested,
                    target,
                    facts,
                )
                .await?,
            );
        }
        Ok(accepted)
    }

    /// Native join and public Profile intent retain their original subject.
    /// The Applet action selects governance approval, never transferable authority.
    pub(crate) async fn require_managed_self_action_in_connection(
        &self,
        conn: &mut AsyncPgConnection,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        prepared: Option<&coland_storage::EventApprovalCommit>,
    ) -> PersistenceResult<()> {
        self.require_open_lifecycle(event)?;
        let (target, mut facts) = self.event_operation(event);
        self.complete_event_facts_in_connection(conn, event, &mut facts, commit.committed_at)
            .await?;
        let accepted = if event.executed_by.is_none() {
            let action = crate::applet_device_admission::action(event)?;
            crate::approval_admission::require_governance(
                conn,
                event,
                commit,
                prepared,
                action,
                &target,
                &facts,
                &[],
            )
            .await?
        } else {
            let actions = Self::unconditional_actions(&event.kind);
            let action = if event
                .payload
                .get("membership")
                .and_then(serde_json::Value::as_str)
                == Some("join")
            {
                CapabilityActionId::AppletJoin
            } else {
                CapabilityActionId::RealmAdmin
            };
            self.require_selected_action_with_approvals(
                conn, event, commit, prepared, action, &target, &facts, &actions,
            )
            .await?
        };
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &accepted,
            &serde_json::json!({"managed_self_action_admission":true,"scope_ref":event.scope_ref}),
        )
        .await
    }

    fn timeline_target(&self, strand: StrandId) -> WireResourceSelector {
        WireResourceSelector::strand(self.realm_id.clone(), strand)
    }

    fn current_event_target(
        &self,
        event: &arkret_wire::Event,
        target: WireResourceSelector,
        facts: &OperationFacts,
    ) -> PersistenceResult<WireResourceSelector> {
        if matches!(
            event.kind,
            EventKind::ReactionAdd | EventKind::ReactionRemove
        ) {
            let strand = facts
                .strand_id
                .as_deref()
                .and_then(|id| id.parse::<StrandId>().ok())
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "failed_precondition: reaction target Strand is unavailable".into(),
                    )
                })?;
            return Ok(self.timeline_target(strand));
        }
        Ok(target)
    }

    pub(crate) fn event_operation(
        &self,
        event: &arkret_wire::Event,
    ) -> (WireResourceSelector, OperationFacts) {
        let realm = WireResourceSelector::realm(self.realm_id.clone());
        let kind = event.kind.as_str();
        let family = kind
            .strip_prefix("ak.")
            .and_then(|rest| rest.split('.').next())
            .filter(|family| matches!(*family, "strand" | "message" | "space" | "relation"))
            .map(str::to_owned);
        let payload_id = |field: &str| {
            event
                .payload
                .get(field)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let mut facts = OperationFacts {
            object_kind: family,
            strand_id: payload_id("strand_id"),
            space_id: payload_id("space_id"),

            ..OperationFacts::default()
        };
        if matches!(
            event.kind,
            EventKind::PinAdd | EventKind::PinRemove | EventKind::PinReorder
        ) && let Ok(payload) =
            arkret_models_collaboration::objects::productivity::PinOperation::from_event(event)
        {
            let target = match payload.pin_scope() {
                arkret_wire::PinScope::Strand { id } => {
                    facts.strand_id = Some(id.to_string());
                    WireResourceSelector::strand(self.realm_id.clone(), id.clone())
                }
                arkret_wire::PinScope::Space { id } => {
                    facts.space_id = Some(id.to_string());
                    WireResourceSelector::space(self.realm_id.clone(), id.clone())
                }
                arkret_wire::PinScope::Realm { .. } => realm,
            };
            return (target, facts);
        }
        if matches!(
            event.kind,
            EventKind::StrandArchive | EventKind::StrandRestore | EventKind::StrandStageSet
        ) && let Some(strand) = payload_id("strand_id").and_then(|id| StrandId::new(id).ok())
        {
            facts.strand_id = Some(strand.to_string());
            return (
                WireResourceSelector::strand(self.realm_id.clone(), strand),
                facts,
            );
        }
        if event.kind == EventKind::StrandUpdate {
            // The patch target and touched fields are producer-bound payload
            // facts. Missing or malformed facts fail closed for constrained
            // grants; the current writer additionally validates the payload.
            if let Ok(payload) = serde_json::from_value::<
                arkret_models_collaboration::events_payloads::strand::StrandPatchPayload,
            >(
                serde_json::to_value(&event.payload).unwrap_or(serde_json::Value::Null),
            ) {
                facts.strand_id = Some(payload.strand_id.as_str().to_owned());
                facts.write_fields = Some(
                    payload
                        .patch
                        .iter()
                        .map(|(path, _)| path.to_owned())
                        .collect(),
                );
                return (
                    WireResourceSelector::strand(self.realm_id.clone(), payload.strand_id),
                    facts,
                );
            }
        }
        if matches!(
            event.kind,
            EventKind::SpaceUpdate
                | EventKind::SpaceParent
                | EventKind::SpaceArchive
                | EventKind::SpaceRestore
                | EventKind::SpaceTombstone
        ) && let Some(space) =
            payload_id("space_id").and_then(|id| arkret_wire::SpaceId::new(id).ok())
        {
            return (
                WireResourceSelector::space(self.realm_id.clone(), space),
                facts,
            );
        }
        if event.kind == EventKind::StrandTracksUpdate {
            // event-kind-registry.json: the tracks writer selects its Strand
            // by `payload.strand_id`; the action carries no field constraint.
            if let Some(strand) = payload_id("strand_id").and_then(|id| StrandId::new(id).ok()) {
                facts.strand_id = Some(strand.to_string());
                return (
                    WireResourceSelector::strand(self.realm_id.clone(), strand),
                    facts,
                );
            }
        }
        if matches!(event.kind, EventKind::StrandMove | EventKind::StrandReorder) {
            let payload = serde_json::to_value(&event.payload).unwrap_or(serde_json::Value::Null);
            let target = if event.kind == EventKind::StrandMove {
                serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::strand::StrandMovePayload,
                >(payload)
                .map(|body| (body.strand_id, body.target_space_id))
            } else {
                serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::strand::StrandReorderPayload,
                >(payload)
                .map(|body| (body.strand_id, Some(body.space_id)))
            };
            if let Ok((strand, list)) = target {
                facts.strand_id = Some(strand.as_str().to_owned());
                facts.space_id = list.map(|id| id.to_string());
                return (
                    WireResourceSelector::strand(self.realm_id.clone(), strand),
                    facts,
                );
            }
        }
        if event.kind == EventKind::RealmProfile {
            // `ak.realm.profile` is a complete replacement of the closed
            // `realm-profile.schema.json` value: a member the payload omits is
            // cleared. Every value member is therefore touched, so the
            // registry-required `allowed_write_fields` of `ak.realm.profile`
            // admits the write only when it covers all of them.
            facts.write_fields = Some(
                REALM_PROFILE_VALUE_FIELDS
                    .iter()
                    .map(|field| (*field).to_owned())
                    .collect(),
            );
        }
        if event.kind == EventKind::SpaceCreate {
            facts.space_kind = event
                .payload
                .get("object")
                .and_then(|object| object.get("kind"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
        }
        if event.kind == EventKind::RsvpSet {
            facts.object_kind = Some("strand".to_owned());
            facts.strand_id = payload_id("event_strand_id");
            if let Some(strand_id) = facts
                .strand_id
                .as_deref()
                .and_then(|value| value.parse::<StrandId>().ok())
            {
                return (
                    WireResourceSelector::strand(self.realm_id.clone(), strand_id),
                    facts,
                );
            }
        }
        if event.kind == EventKind::StrandWatchSet
            && let Some(strand_id) = facts
                .strand_id
                .as_deref()
                .and_then(|value| value.parse::<StrandId>().ok())
        {
            return (
                WireResourceSelector::strand(self.realm_id.clone(), strand_id),
                facts,
            );
        }
        if let Some(channel) = &self.ghost_channel {
            facts.strand_id = Some(channel.strand_id.to_string());
            facts.track = Some(DISCUSSION_TRACK.to_owned());
            return (self.timeline_target(channel.strand_id.clone()), facts);
        }
        if event.kind == EventKind::MessageCreate {
            facts.track = Some(DISCUSSION_TRACK.to_owned());
            if let Some(strand_id) = facts
                .strand_id
                .as_deref()
                .and_then(|value| value.parse::<StrandId>().ok())
            {
                return (self.timeline_target(strand_id), facts);
            }
        }
        (realm, facts)
    }
}

/// The lifecycle gates of `realm-and-space.md` §2.6.0/§2.6.1, folded from the
/// Realm's committed lifecycle Events in stream order. Every one of them
/// commits on the Realm stream under the authority row lock, so the fold read
/// after that lock is the cut's own.
#[derive(Clone, Copy, Debug, Default)]
struct RealmLifecycleGates {
    archived: bool,
    frozen: bool,
    terminal: bool,
}

pub(crate) async fn project_collaboration_open(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<bool> {
    let state = RealmLifecycleGates::read(conn, realm).await?;
    Ok(!state.archived && !state.frozen && !state.terminal)
}

impl RealmLifecycleGates {
    async fn read(conn: &mut AsyncPgConnection, realm_id: &RealmId) -> PersistenceResult<Self> {
        let events = sql_query(
            "SELECT e.kind,e.envelope->'payload' AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
             WHERE e.realm_id=$1 AND c.realm_id=e.realm_id AND e.state='committed'
               AND e.kind IN ('ak.realm.lifecycle.set','ak.realm.tombstone')
             ORDER BY c.stream_position ASC",
        )
        .bind::<Text, _>(realm_id.as_str())
        .load::<LifecycleRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        let mut gates = Self::default();
        for event in events {
            match event.kind.as_str() {
                arkret_wire::event_kind_str::REALM_LIFECYCLE_SET => {
                    let state: arkret_models_kernel::governance::realm_lifecycle::RealmLifecycleSetPayload =
                        serde_json::from_value(event.payload).map_err(PersistenceError::database)?;
                    gates.archived = state.archived;
                    gates.frozen = state.frozen;
                }
                _ => gates.terminal = true,
            }
        }
        Ok(gates)
    }
}

/// Enforce lifecycle fences under the already locked governance authority.
/// This runs before every fresh Commit, including non-HTTP writers.
pub(crate) async fn prepare_commit_lifecycle_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let gates = RealmLifecycleGates::read(conn, &event_realm_id).await?;
    if gates.terminal
        && !matches!(
            event.kind.as_str(),
            arkret_wire::event_kind_str::AUDIT_ERASURE_RECEIPT
                | arkret_wire::event_kind_str::AUDIT_ACCESSED
        )
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: the Realm is terminal".to_owned(),
        ));
    }
    let payload = serde_json::Value::Object(event.payload.clone().into_iter().collect());
    // A candidate repair is proved by the locked MLS writer in this very
    // transaction. Every other Commit must still pass require_open_lifecycle.
    let repair_candidate = crate::realm_lifecycle_current_states::repair_candidate(event)?;
    if (gates.archived || gates.frozen)
        && !repair_candidate
        && !arkret_wire::events::kinds::realm_write_gate_exempt(&event.kind, &payload)
    {
        return Err(PersistenceError::Conflict(
            "realm_frozen: the Realm is archived or frozen".to_owned(),
        ));
    }
    if !matches!(
        event.kind,
        EventKind::RealmTombstone | EventKind::RealmLifecycleSet
    ) {
        return Ok(Vec::new());
    }
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
    let approved =
        crate::boxed_future(|| cut.require_event_with_approvals(conn, event, commit, prepared))
            .await?;
    if event.kind == EventKind::RealmTombstone {
        let typed: arkret_models_kernel::governance::realm_lifecycle::RealmTombstonePayload =
            serde_json::from_value(payload)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if typed.successor_realm_id == event_realm_id {
            return Err(PersistenceError::Conflict(
                "failed_precondition: successor must differ from the terminating Realm".to_owned(),
            ));
        }
    }
    Ok(approved)
}

/// The track every Message belongs to (`authz/constraint-schema.md` §6.1).
const DISCUSSION_TRACK: &str = "discussion";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionAdmission {
    Admitted,
    /// No grant admits the operation; `named` when some grant names it.
    NotHeld {
        named: bool,
    },
}

const ACTOR_EQ_TARGET_AUTHOR: &str = "actor_eq_target_author";

/// The author and creation time of the object a `.own` action targets.
pub(crate) struct AuthoredTarget<'a> {
    pub(crate) author: &'a ActorId,
    pub(crate) created_at: arkret_canonical::Timestamp,
    pub(crate) strand_id: &'a StrandId,
}

/// Take the Realm authority row lock for the accepting transaction. The lock
/// is re-entrant inside one transaction, so a caller that already installed
/// the Commit holds it already and this only proves it.
pub(crate) async fn lock_realm_authorization_cut(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
) -> PersistenceResult<()> {
    sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<LockedAuthorityRow>(&mut *conn)
        .await
        .optional()
        .map_err(|error| {
            tracing::warn!(%realm_id, %error, "current Realm authorization cut lock unavailable");
            PersistenceError::Conflict(
                "temporarily_unavailable: current Realm authorization cut could not be acquired"
                    .to_owned(),
            )
        })?
        .filter(|row| row.realm_id == realm_id.as_str())
        .map(|_| ())
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "stale_authority: the Realm has no current governance authority".to_owned(),
            )
        })
}

/// First admission consumes evidence inside the same transaction as the
/// business current and outbox. Replica reducers never call this entry point.
pub(crate) fn authorize_capability_gated_event_with_approvals<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = PersistenceResult<RealmAuthorizationCut>> + Send + 'a>,
> {
    authorize_capability_gated_event_with_source(conn, event, commit, prepared)
}

pub(crate) fn authorize_capability_gated_event_with_source<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = PersistenceResult<RealmAuthorizationCut>> + Send + 'a>,
> {
    crate::boxed_future(|| async move {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        lock_realm_authorization_cut(conn, &event_realm_id).await?;
        let cut =
            crate::boxed_future(|| RealmAuthorizationCut::read_for_event(conn, event)).await?;
        let approved =
            crate::boxed_future(|| cut.require_event_with_approvals(conn, event, commit, prepared))
                .await?;
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &approved,
            &serde_json::json!({"event_admission":true,"scope_ref":event.scope_ref}),
        )
        .await?;
        Ok(cut)
    })
}

type MessageCreateAuthorizationFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = PersistenceResult<(
                    RealmAuthorizationCut,
                    Vec<crate::approval_admission::QualifiedApproval>,
                )>,
            > + Send
            + 'a,
    >,
>;

pub(crate) fn authorize_message_create_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
    forwarded: Option<&'a arkret_identity::agent_authority_evidence::VerifiedAgentProducer>,
) -> MessageCreateAuthorizationFuture<'a> {
    Box::pin(async move {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        lock_realm_authorization_cut(conn, &event_realm_id).await?;
        let mut cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
        if let Some(home) =
            forwarded.filter(|_| event.executed_by.is_none() && !cut.is_direct_conversation())
        {
            if event.actor_id.as_account_id() != Some(home.account()) || event.actor_id != cut.actor
            {
                return Err(capability_denied(
                    "forwarded Agent differs from the message author",
                ));
            }
            let pair = crate::agent_interaction_current_states::governed_join_pair(
                conn,
                &event_realm_id,
                home.account(),
                commit.committed_at,
                true,
                None,
            )
            .await?
            .filter(|pair| {
                pair.controller.principal_id
                    == home
                        .evidence()
                        .controller_account_gate_attestation
                        .principal_id
            })
            .ok_or_else(|| {
                capability_denied("forwarded Agent has no current controller binding")
            })?;
            cut.forwarded_message_source = Some(IssuerAuthorityRef::OwnedAgent {
                realm_id: event_realm_id.clone(),
                controller_account_id: pair.controller,
                controller_join_event_id: pair.controller_commit.event_ref,
                agent_join_event_id: pair.agent_commit.event_ref,
            });
        }
        let approved =
            Box::pin(cut.require_message_create_with_approvals(conn, event, commit, prepared))
                .await?;
        Ok((cut, approved))
    })
}

pub(crate) async fn authorize_strand_position_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    source: Option<&arkret_wire::SpaceId>,
    destination: Option<&arkret_wire::SpaceId>,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<(bool, Vec<crate::approval_admission::QualifiedApproval>)> {
    lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_position_in_connection(conn, event, source, destination, commit, prepared)
        .await
}

#[cfg(test)]
mod operation_fact_tests {
    use serde_json::json;

    use super::*;

    fn complete_current_revisions(cut: &mut RealmAuthorizationCut) {
        for (index, id) in cut.grants.keys().enumerate() {
            cut.revisions
                .entry(id.clone())
                .or_insert_with(|| CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([index as u8 + 1; 32]),
                    stream_position: index as u64 + 1,
                });
        }
    }

    #[test]
    fn native_message_cut_uses_action_windows_and_keeps_global_refusals() {
        let realm: RealmId = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            .parse()
            .unwrap();
        let account = |did: &str| {
            ActorId::account(arkret_wire::AccountId::new(
                did.parse().unwrap(),
                "ak:did_core:web:station.example".parse().unwrap(),
            ))
        };
        let actor = account("ak:did_core:web:bot.example");
        let owner = account("ak:did_core:web:owner.example");
        let service = ActorId::service("ak:did_core:web:applet.example".parse().unwrap());
        let event = |seed| {
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32])
        };
        let root_event = event(0x70);
        let parent_id = GrantId::from_event_id(&event(0x71));
        let child_id = GrantId::from_event_id(&event(0x72));
        let root_ref = json!({"kind":"realm_root","realm_id":realm,"authority_event_id":root_event,"authority_generation":"0"});
        let parent:CapabilityGrant=serde_json::from_value(json!({"id":parent_id,"schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":owner,"subject":service,"actions":["ak.message.create","ak.event.read"],"resources":[{"kind":"realm","realm_id":realm}],"constraints":[{"constraint_kind":"authority_control","effect":"allow","authority_regrant_allowed":true,"max_authority_depth":1}],"issuer_authority_refs":[root_ref],"authority_depth":1,"authority_root_ref":root_ref,"issued_at":"2026-09-21T00:00:00.000Z","status":"active"})).unwrap();
        let mut child:CapabilityGrant=serde_json::from_value(json!({"id":child_id,"schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":service,"subject":actor,"actions":["ak.message.create","ak.event.read"],"resources":[{"kind":"realm","realm_id":realm}],"constraints":[{"constraint_kind":"authority_control","effect":"allow","authority_regrant_allowed":false,"max_authority_depth":0},{"constraint_kind":"temporal","effect":"allow","applies_to_actions":["ak.event.read"],"expires_at":"2026-09-22T00:00:00.000Z"}],"issuer_authority_refs":[{"kind":"grant","grant_id":parent_id}],"authority_depth":2,"authority_root_ref":root_ref,"issued_at":"2026-09-21T00:00:00.000Z","status":"active"})).unwrap();
        let target = WireResourceSelector::realm(realm.clone());
        let at = "2026-09-23T00:00:00Z".parse().unwrap();
        assert!(
            grant_is_active_at(&child, at),
            "an expired action-specific window does not expire the whole grant"
        );
        let mut cut = RealmAuthorizationCut {
            realm_id: realm.clone(),
            actor,
            root: Some(RealmAuthorityRootCurrent {
                realm_id: realm,
                controller_actor_id: owner,
                controller_epoch: 0,
                authority_generation: 0,
                authority_event_ref: root_event,
            }),
            grants: BTreeMap::from([
                (parent_id.clone(), parent),
                (child_id.clone(), child.clone()),
            ]),
            revisions: BTreeMap::new(),
            grant_accepted_at: Default::default(),
            policy_bundle: None,
            actor_membership: Some("join".into()),
            lifecycle: RealmLifecycleGates::default(),
            direct_conversation: None,
            selected_grant: Some(child_id.clone()),
            ghost_channel: None,
            native_operation: Some((CapabilityActionId::MessageCreate, target.clone())),
            forwarded_message_source: None,
        };
        complete_current_revisions(&mut cut);
        assert_eq!(cut.effective_grants(at).unwrap().count(), 1);
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::MESSAGE_CREATE],
                &target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Allowed(_)
        ));
        cut.native_operation = Some((CapabilityActionId::EventRead, target.clone()));
        assert_eq!(
            cut.effective_grants(at).unwrap().count(),
            1,
            "a local allow expiry preserves the current refusal candidate"
        );
        let facts = OperationFacts::default();
        let evaluation = cut.evaluate(&[CapabilityActionId::EVENT_READ], &target, &facts, at);
        let checked_evaluation = cut.evaluate_current_sources(
            &AuthorizationOperation {
                actor: &cut.actor,
                actions: &[CapabilityActionId::EVENT_READ],
                target: &target,
                at,
                facts: &facts,
            },
            &[],
            None,
        );
        // The candidate remains available for global refusal matching, but
        // its closed positive window contributes no named authorization path.
        assert!(
            matches!(checked_evaluation, Ok(GrantEvaluation::Unnamed)),
            "the source cut must close the expired read path without an error: {checked_evaluation:?}"
        );
        assert!(
            matches!(evaluation, GrantEvaluation::Unnamed),
            "an expired read window must not authorize the operation: {evaluation:?}"
        );
        cut.native_operation = Some((CapabilityActionId::MessageCreate, target.clone()));
        let reaction_target = target.clone();
        cut.native_operation = Some((CapabilityActionId::ReactionAdd, reaction_target.clone()));
        assert_eq!(
            cut.effective_grants(at).unwrap().count(),
            0,
            "message-only sources cannot authorize reactions"
        );
        for grant in cut.grants.values_mut() {
            grant
                .actions
                .push(CapabilityActionId::ReactionAdd.as_str().into());
        }
        assert_eq!(cut.effective_grants(at).unwrap().count(), 1);
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::ReactionAdd.as_str()],
                &reaction_target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Allowed(_)
        ));
        cut.native_operation = Some((CapabilityActionId::MessageCreate, target.clone()));
        child.id = GrantId::from_event_id(&event(0x73));
        child.constraints=vec![
            serde_json::from_value(json!({"constraint_kind":"authority_control","effect":"allow","authority_regrant_allowed":false,"max_authority_depth":0})).unwrap(),
            serde_json::from_value(json!({"constraint_kind":"scope_limitation","effect":"deny","denied_strand_ids":["ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv"]})).unwrap(),
            serde_json::from_value(json!({"constraint_kind":"temporal","effect":"allow","applies_to_actions":["ak.message.create"],"expires_at":"2026-09-22T00:00:00.000Z"})).unwrap(),
        ].into();
        let refusal_id = child.id.clone();
        cut.grants.insert(child.id.clone(), child);
        complete_current_revisions(&mut cut);
        assert_eq!(cut.effective_grants(at).unwrap().count(), 2);
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::MESSAGE_CREATE],
                &target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Denied
        ));
        cut.native_operation = None;
        cut.selected_grant = None;
        assert!(
            matches!(
                cut.evaluate(
                    &[CapabilityActionId::MESSAGE_CREATE],
                    &target,
                    &OperationFacts::default(),
                    at
                ),
                GrantEvaluation::Denied
            ),
            "ordinary cuts also retain a terminal refusal after its local allow expired"
        );
        let expired_parent: arkret_models_kernel::governance::grant_constraint::GrantConstraint = serde_json::from_value(json!({"constraint_kind":"temporal","effect":"allow","applies_to_actions":["ak.message.create"],"expires_at":"2026-09-22T00:00:00.000Z"})).unwrap();
        cut.grants
            .get_mut(&parent_id)
            .unwrap()
            .constraints
            .make_present()
            .push(expired_parent);
        assert!(
            matches!(
                cut.evaluate(
                    &[CapabilityActionId::MESSAGE_CREATE],
                    &target,
                    &OperationFacts::default(),
                    at
                ),
                GrantEvaluation::Unnamed
            ),
            "an expired actual parent source closes its children in ordinary cuts"
        );
        cut.grants
            .get_mut(&parent_id)
            .unwrap()
            .constraints
            .as_option_mut()
            .unwrap()
            .last_mut()
            .unwrap()
            .applies_to_actions = vec![CapabilityActionId::EventRead.as_str().to_owned()];
        // Per-action gates belong to temporal constraints; a scope-list
        // refusal cannot become EventRead-only by adding that unrelated field.
        let refusal = cut
            .grants
            .get_mut(&refusal_id)
            .unwrap()
            .constraints
            .as_option_mut()
            .unwrap()
            .iter_mut()
            .find(|constraint| constraint.constraint_kind == GrantConstraintKind::ScopeLimitation)
            .expect("the global scope refusal");
        *refusal = serde_json::from_value(json!({
            "constraint_kind":"temporal",
            "effect":"deny",
            "applies_to_actions":["ak.event.read"],
            "not_before":"2026-09-21T00:00:00.000Z"
        }))
        .unwrap();
        assert!(
            matches!(
                cut.evaluate(
                    &[
                        CapabilityActionId::MESSAGE_CREATE,
                        CapabilityActionId::EVENT_READ
                    ],
                    &target,
                    &OperationFacts::default(),
                    at
                ),
                GrantEvaluation::Allowed(_)
            ),
            "a current Message source must not revive a closed EventRead refusal through an action union"
        );
        let missing = GrantId::from_event_id(&event(0x75));
        cut.grants
            .get_mut(&refusal_id)
            .unwrap()
            .issuer_authority_refs = vec![IssuerAuthorityRef::Grant { grant_id: missing }];
        assert!(
            cut.effective_grants(at).is_err(),
            "the complete grant inventory must surface the missing source"
        );
        // Only EventRead is potentially refused by this unproved branch.
        // It may neither grant MessageCreate nor suppress the independent path.
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::MESSAGE_CREATE],
                &target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Allowed(paths) if paths.len() == 1 && paths[0].grant.id == child_id
        ));
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::EVENT_READ],
                &target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Denied
        ));
        // A possible refusal for the requested action must still fail closed
        // even with a second, fully proved positive path.
        cut.grants
            .get_mut(&refusal_id)
            .unwrap()
            .constraints
            .as_option_mut()
            .unwrap()
            .iter_mut()
            .find(|rule| rule.effect == GrantConstraintEffect::Deny)
            .unwrap()
            .applies_to_actions = vec![CapabilityActionId::MESSAGE_CREATE.to_owned()];
        assert!(matches!(
            cut.evaluate(
                &[CapabilityActionId::MESSAGE_CREATE],
                &target,
                &OperationFacts::default(),
                at
            ),
            GrantEvaluation::Denied
        ));
        cut.native_operation = None;
        cut.selected_grant = None;
        assert!(
            cut.effective_grants(at).is_err(),
            "ordinary current-source errors also propagate"
        );
    }

    #[test]
    fn readonly_positive_coverage_rechecks_recurrence_at_handoff() {
        use arkret_models_kernel::governance::grant_constraint::{
            GrantConstraint, GrantConstraintEffect, GrantConstraintKind, GrantConstraintRecurrence,
            GrantConstraintRecurrenceDay, GrantConstraintRecurrenceFrequency,
            GrantConstraintSubkind,
        };
        let realm: RealmId = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            .parse()
            .unwrap();
        let account = |principal: &str| {
            ActorId::account(arkret_wire::AccountId::new(
                principal.parse().unwrap(),
                "ak:did_core:web:station.example".parse().unwrap(),
            ))
        };
        let actor = account("ak:did_core:web:reader.example");
        let controller = account("ak:did_core:web:controller.example");
        let root_event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x51; 32]);
        let root_ref = json!({"kind":"realm_root","realm_id":realm,"authority_event_id":root_event,"authority_generation":"0"});
        let grant_id = GrantId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x52; 32],
        ));
        let mut grant: CapabilityGrant = serde_json::from_value(json!({
            "id":grant_id,"schema":"ak.schema.capability.v1","realm_id":realm,
            "issuer_actor_id":controller,"subject":actor,"actions":[CapabilityActionId::POLICY_SET],
            "resources":[{"kind":"realm","realm_id":realm}],
            "issuer_authority_refs":[root_ref],"authority_depth":1,"authority_root_ref":root_ref,
            "issued_at":"2026-09-21T00:00:00.000Z","status":"active"
        }))
        .unwrap();
        let mut temporal =
            GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
        temporal.constraint_subkind = Some(GrantConstraintSubkind::Window);
        temporal.recurrence = Some(GrantConstraintRecurrence {
            frequency: Some(GrantConstraintRecurrenceFrequency::Weekly),
            days: vec![GrantConstraintRecurrenceDay::Mon].into(),
            window_start: Some("09:00".to_owned()),
            window_end: Some("17:00".to_owned()),
            timezone: Some("Asia/Shanghai".to_owned()),
            ..Default::default()
        });
        grant.constraints.make_present().push(temporal);
        let mut cut = RealmAuthorizationCut {
            realm_id: realm.clone(),
            actor,
            root: Some(RealmAuthorityRootCurrent {
                realm_id: realm.clone(),
                controller_actor_id: controller,
                controller_epoch: 0,
                authority_generation: 0,
                authority_event_ref: root_event,
            }),
            grants: BTreeMap::from([(grant_id, grant)]),
            revisions: BTreeMap::new(),
            grant_accepted_at: Default::default(),
            policy_bundle: None,
            actor_membership: Some("join".to_owned()),
            lifecycle: RealmLifecycleGates::default(),
            direct_conversation: None,
            selected_grant: None,
            ghost_channel: None,
            native_operation: None,
            forwarded_message_source: None,
        };
        let before = "2026-09-21T01:00:00Z".parse().unwrap();
        complete_current_revisions(&mut cut);
        let after = "2026-09-21T09:30:00Z".parse().unwrap();
        let target = WireResourceSelector::realm(realm);
        assert!(cut.time_sources_unchanged(before, after));
        assert!(cut.permits_unreserved_current_actions(
            &[CapabilityActionId::POLICY_SET],
            &target,
            before
        ));
        assert!(!cut.permits_unreserved_current_actions(
            &[CapabilityActionId::POLICY_SET],
            &target,
            after
        ));
    }

    #[test]
    fn audit_revocation_dependencies_keep_exact_account_target_and_ancestors() {
        let realm: RealmId = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            .parse()
            .unwrap();
        let actor = ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:reader.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ));
        let target_actor = ActorId::realm(arkret_wire::RealmActorId::from_creation(
            realm.clone(),
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [20; 32]),
        ));
        let target = WireResourceSelector::realm_actor(target_actor).unwrap();
        let id = |seed| {
            GrantId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [seed; 32],
            ))
        };
        let parent = id(21);
        let child = id(22);
        let root = json!({"kind":"realm_root","realm_id":realm,
            "authority_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[23;32]),"authority_generation":"0"});
        let grant: CapabilityGrant = serde_json::from_value(json!({
            "id":child,"schema":"ak.schema.capability.v1","realm_id":realm,
            "issuer_actor_id":actor,"subject":actor,"actions":["ak.realm.actor.audit"],"resources":[target],
            "constraints":[],"issuer_authority_refs":[{"kind":"grant","grant_id":parent}],
            "authority_depth":2,"authority_root_ref":root,"issued_at":"2026-09-21T00:00:00.000Z","status":"revoked"
        })).unwrap();
        let mut cut = RealmAuthorizationCut {
            realm_id: realm,
            actor: actor.clone(),
            root: None,
            grants: BTreeMap::from([(child.clone(), grant)]),
            revisions: BTreeMap::new(),
            grant_accepted_at: Default::default(),
            policy_bundle: None,
            actor_membership: None,
            lifecycle: RealmLifecycleGates::default(),
            direct_conversation: None,
            selected_grant: None,
            ghost_channel: None,
            native_operation: None,
            forwarded_message_source: None,
        };
        assert_eq!(
            cut.audit_grant_dependencies(&target),
            [child.clone(), parent].into_iter().collect()
        );
        assert!(
            cut.audit_grant_dependencies(&WireResourceSelector::realm(cut.realm_id.clone()))
                .is_empty()
        );
        let mut other = actor.as_account_id().unwrap().clone();
        other.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
        cut.actor = ActorId::account(other);
        assert!(cut.audit_grant_dependencies(&target).is_empty());
        cut.actor = actor;
        cut.grants.get_mut(&child).unwrap().actions =
            vec![CapabilityActionId::REALM_ACTOR_MANAGE.into()];
        assert!(cut.audit_grant_dependencies(&target).is_empty());
        let at = "2026-10-20T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let mut fresh = cut.grants[&child].clone();
        fresh.id = id(24);
        fresh.actions = vec![CapabilityActionId::REALM_ACTOR_AUDIT.into()];
        fresh.status =
            arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active;
        fresh.issuer_authority_refs = vec![serde_json::from_value(root.clone()).unwrap()];
        fresh.authority_depth = 1;
        let mut old = fresh.clone();
        old.id = child.clone();
        old.status =
            arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Revoked;
        old.constraints = serde_json::from_value(json!([{"constraint_kind":"temporal","effect":"allow","expires_at":"2026-10-20T00:00:01.000Z"}])).unwrap();
        cut.grants = BTreeMap::from([(old.id.clone(), old), (fresh.id.clone(), fresh)]);
        cut.root = Some(RealmAuthorityRootCurrent {
            realm_id: cut.realm_id.clone(),
            controller_actor_id: cut.actor.clone(),
            controller_epoch: 0,
            authority_generation: 0,
            authority_event_ref: serde_json::from_value(root["authority_event_id"].clone())
                .unwrap(),
        });
        assert_eq!(
            cut.audit_material_expiry(&target, at),
            at + jiff::SignedDuration::from_secs(60),
            "a revoked grant cannot shorten a fresh authorized audit path"
        );
        let mut future = cut.grants[&id(24)].clone();
        future.id = id(25);
        future.constraints = serde_json::from_value(json!([
            {"constraint_kind":"temporal","effect":"allow","not_before":"2026-10-20T00:00:30.000Z"},
            {"constraint_kind":"temporal","effect":"deny","not_before":"2026-10-20T00:00:20.000Z"}
        ]))
        .unwrap();
        cut.grants.insert(future.id.clone(), future);
        assert!(
            cut.audit_material_expiry(&target, at) <= at + jiff::SignedDuration::from_secs(20),
            "a future refusal bounds a receipt even if another grant allows it today"
        );
    }

    #[test]
    fn strand_patch_authorization_names_exact_target_and_touched_fields() {
        let realm_id =
            RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let strand_id =
            StrandId::new("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let actor = ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:patch-author.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:patch-station.example").unwrap(),
        ));
        let event = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::StrandUpdate.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            actor.clone(),
            json!({"strand_id":strand_id,"expected_commit_id":arkret_wire::StreamCommitId::from_digest([1;32]),"patch":{"metadata.title":{"$op":"set","value":"Title"}}}),
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        )
        .unwrap();
        let cut = RealmAuthorizationCut {
            realm_id: realm_id.clone(),
            actor,
            root: None,
            grants: BTreeMap::new(),
            revisions: BTreeMap::new(),
            grant_accepted_at: Default::default(),
            policy_bundle: None,
            actor_membership: None,
            lifecycle: RealmLifecycleGates::default(),
            direct_conversation: None,
            selected_grant: None,
            ghost_channel: None,
            native_operation: None,
            forwarded_message_source: None,
        };
        let (target, facts) = cut.event_operation(&event);
        assert_eq!(
            target,
            WireResourceSelector::strand(realm_id, strand_id.clone())
        );
        assert_eq!(facts.strand_id.as_deref(), Some(strand_id.as_str()));
        assert_eq!(facts.write_fields, Some(vec!["metadata.title".to_owned()]));
        let list = arkret_wire::SpaceId::from_event_id(&event.event_id);
        let board = arkret_wire::SpaceId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x77; 32],
        ));
        for kind in [EventKind::StrandMove, EventKind::StrandReorder] {
            let mut payload = json!({"board_space_id":board,"strand_id":strand_id,"rank":"a0"});
            payload[if kind == EventKind::StrandMove {
                "target_space_id"
            } else {
                "space_id"
            }] = json!(list);
            let event = arkret_wire::test_support::raw_event_for_actor_at(
                kind.as_str(),
                arkret_wire::ScopeRef::Realm {
                    realm_id: cut.realm_id.clone(),
                },
                cut.actor.clone(),
                payload,
                event.created_at,
            )
            .unwrap();
            let (target, facts) = cut.event_operation(&event);
            assert_eq!(
                target,
                WireResourceSelector::strand(cut.realm_id.clone(), strand_id.clone())
            );
            assert_eq!(facts.strand_id.as_deref(), Some(strand_id.as_str()));
            assert_eq!(facts.space_id.as_deref(), Some(list.as_str()));
        }
    }

    #[test]
    fn realm_profile_replacement_touches_every_profile_value_field() {
        let realm_id =
            RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let actor = ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:profile-author.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:profile-station.example").unwrap(),
        ));
        let event = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::RealmProfile.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            actor.clone(),
            json!({"expected_commit_id":null,"profile":{"schema":"ak.schema.realm_profile.v1","title":"Only a title"}}),
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        )
        .unwrap();
        let cut = RealmAuthorizationCut {
            realm_id: realm_id.clone(),
            actor,
            root: None,
            grants: BTreeMap::new(),
            revisions: BTreeMap::new(),
            grant_accepted_at: Default::default(),
            policy_bundle: None,
            actor_membership: None,
            lifecycle: RealmLifecycleGates::default(),
            direct_conversation: None,
            selected_grant: None,
            ghost_channel: None,
            native_operation: None,
            forwarded_message_source: None,
        };
        let (target, facts) = cut.event_operation(&event);
        assert_eq!(target, WireResourceSelector::realm(realm_id));
        assert_eq!(
            facts.write_fields,
            Some(vec![
                "title".to_owned(),
                "summary".to_owned(),
                "avatar_blob_ref".to_owned(),
            ])
        );
    }
}

fn material_audit_action(target: &WireResourceSelector) -> &'static str {
    if target.kind == arkret_wire::ResourceSelectorKind::RealmGhost {
        CapabilityActionId::REALM_GHOST_AUDIT
    } else {
        CapabilityActionId::REALM_ACTOR_AUDIT
    }
}

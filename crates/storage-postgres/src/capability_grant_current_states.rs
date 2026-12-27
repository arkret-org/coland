use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::governance::grant_constraint::{
    AuthorityRootRef, CapabilityGrant, CapabilityGrantStatus, CapabilitySubject,
    GrantConstraintEffect, GrantConstraintKind, IssuerAuthorityRef,
};
use arkret_wire::{
    ActorId, CommittedEventRef, CurrentRevision, EventId, GrantId, RealmId, StreamCommitId,
    StreamRef,
};
use coland_storage::ActorRealmAuthorization;

mod owner_transfer;
pub(crate) use owner_transfer::{
    candidate_realms as owner_transfer_candidate_realms,
    require_author_current as require_owner_transfer_author_current,
    require_creator as require_native_root_creator,
    require_deadline as require_owner_transfer_deadline,
    require_source as require_owner_transfer_source, retain_source as retain_owner_transfer_source,
};

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, CapabilityGrantCurrentStateRecord,
    CapabilityGrantCurrentStateStore, CapabilityGrantCurrentStatus, Jsonb, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, async_trait, pg_conn, sql_query,
};

pub struct PgCapabilityGrantCurrentStateStore {
    pub pool: PgPool,
}

#[derive(QueryableByName, serde::Serialize)]
pub(crate) struct CapabilityGrantCurrentStateReadRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    grant_id: String,
    #[diesel(sql_type = Text)]
    status: String,
    #[diesel(sql_type = Text)]
    current_event_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    current_stream_ref: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    pub(crate) value: serde_json::Value,
}

impl CapabilityGrantCurrentStateReadRow {
    pub(crate) fn retired(&self) -> bool {
        arkret_models_kernel::governance::grant_constraint::has_retired_session_constraint(
            &self.value,
        )
    }
}

#[derive(QueryableByName)]
pub(crate) struct RealmAuthorityRootReadRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    controller_actor_id: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    controller_epoch: i64,
    #[diesel(sql_type = BigInt)]
    authority_generation: i64,
    #[diesel(sql_type = Text)]
    authority_event_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RealmAuthorityRootCurrent {
    pub(crate) realm_id: RealmId,
    pub(crate) controller_actor_id: ActorId,
    pub(crate) controller_epoch: u64,
    pub(crate) authority_generation: u64,
    pub(crate) authority_event_ref: EventId,
}

impl RealmAuthorityRootCurrent {
    fn value(&self) -> arkret_wire::RealmAuthorityRootValue {
        arkret_wire::RealmAuthorityRootValue {
            controller_actor_id: self.controller_actor_id.clone(),
            controller_epoch: self.controller_epoch,
            authority_generation: self.authority_generation,
            authority_event_ref: self.authority_event_ref.clone(),
        }
    }
}

fn corrupt(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::Database(detail.into())
}

fn schema_violation(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.into())
}

/// A refusal whose detail is a registered conflict code keeps it; any other
/// reason (reserved or unregistered in the error-code registry) is a bare
/// `failed_precondition` carrying that reason only as diagnostic text.
fn conflict(detail: impl Into<String>) -> PersistenceError {
    let detail = detail.into();
    if coland_storage::ConflictCode::from_detail(&detail).is_some() {
        PersistenceError::Conflict(detail)
    } else {
        PersistenceError::Conflict(format!(
            "{}: {detail}",
            coland_storage::ConflictCode::FailedPrecondition
        ))
    }
}

fn authority_error(error: arkret_policy::grant_authority::AuthorityError) -> PersistenceError {
    use arkret_policy::grant_authority::AuthorityError;
    if matches!(error, AuthorityError::Closed) {
        return conflict("grant_exceeds_issuer_authority");
    }
    if matches!(
        error,
        AuthorityError::ScopeMismatch | AuthorityError::UnsupportedScope
    ) {
        return conflict(error.to_string());
    }
    if matches!(
        error,
        AuthorityError::Unproved | AuthorityError::UnprovedPath
    ) {
        conflict("temporarily_unavailable: grant authority facts are unavailable")
    } else {
        conflict(error.to_string())
    }
}

fn u64_from_i64(value: i64, what: &str) -> PersistenceResult<u64> {
    u64::try_from(value).map_err(|_| corrupt(format!("stored {what} is negative")))
}

pub(crate) fn decode_authority_root(
    row: RealmAuthorityRootReadRow,
) -> PersistenceResult<RealmAuthorityRootCurrent> {
    Ok(RealmAuthorityRootCurrent {
        realm_id: RealmId::from_str(&row.realm_id).map_err(|error| {
            corrupt(format!(
                "stored authority-root Realm id is invalid: {error}"
            ))
        })?,
        controller_actor_id: serde_json::from_value(row.controller_actor_id).map_err(|error| {
            corrupt(format!(
                "stored authority-root controller is invalid: {error}"
            ))
        })?,
        controller_epoch: u64_from_i64(row.controller_epoch, "authority-root controller epoch")?,
        authority_generation: u64_from_i64(row.authority_generation, "authority-root generation")?,
        authority_event_ref: EventId::from_str(&row.authority_event_ref).map_err(|error| {
            corrupt(format!(
                "stored authority-root Event ref is invalid: {error}"
            ))
        })?,
    })
}

async fn locked_authority_root(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
) -> PersistenceResult<Option<RealmAuthorityRootCurrent>> {
    sql_query(
        "SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref \
         FROM realm_authority_root_current_states WHERE realm_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<RealmAuthorityRootReadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(decode_authority_root)
    .transpose()
}

fn safe_i64(value: u64, what: &str) -> PersistenceResult<i64> {
    i64::try_from(value)
        .map_err(|_| schema_violation(format!("{what} exceeds the JSON safe-integer range")))
}

/// Keep the Realm delegation root as a durable current state. This is
/// deliberately separate from `realm_authorities`, whose generation belongs
/// to governance-Station tenure and must never invalidate capability grants.
pub(crate) async fn commit_realm_authority_root_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let revision = if matches!(
        event.kind,
        arkret_wire::EventKind::RealmOwnerTransfer | arkret_wire::EventKind::RealmAuthorityReset
    ) {
        #[derive(diesel::QueryableByName)]
        struct RootRevision {
            #[diesel(sql_type = Text)]
            current_commit_id: String,
        }
        Some(sql_query("SELECT current_commit_id FROM realm_authority_root_current_states WHERE realm_id=$1 FOR UPDATE")
            .bind::<Text,_>(event_realm_id.as_str())
            .get_result::<RootRevision>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| conflict("realm_authority_root_missing"))?.current_commit_id)
    } else {
        None
    };
    let current = match event.kind {
        arkret_wire::EventKind::RealmCreate => {
            if event
                .payload
                .get("object")
                .and_then(|value| value.get("purpose"))
                .and_then(serde_json::Value::as_str)
                == Some("collaboration")
            {
                owner_transfer::require_creator(conn, event, commit).await?;
            }
            if locked_authority_root(conn, &event_realm_id)
                .await?
                .is_some()
            {
                return Err(conflict("realm_authority_root_conflict"));
            }
            RealmAuthorityRootCurrent {
                realm_id: event_realm_id.clone(),
                controller_actor_id: event.actor_id.clone(),
                controller_epoch: 0,
                authority_generation: 0,
                authority_event_ref: event.event_id.clone(),
            }
        }
        arkret_wire::EventKind::RealmOwnerTransfer => {
            let payload = serde_json::from_value::<
                arkret_models_kernel::events_payloads::realm::RealmOwnerTransferPayload,
            >(serde_json::Value::Object(
                event.payload.clone().into_iter().collect(),
            ))
            .map_err(|error| {
                schema_violation(format!("Realm owner transfer payload is invalid: {error}"))
            })?;
            let mut current = locked_authority_root(conn, &event_realm_id)
                .await?
                .ok_or_else(|| conflict("realm_authority_root_missing"))?;
            if revision.as_deref() != payload.expected_commit_id.as_ref().map(|id| id.as_str()) {
                return Err(conflict(
                    "commit_revision_mismatch: authority root revision changed",
                ));
            }
            current.controller_actor_id = payload.patch.controller_actor_id;
            current.controller_epoch = arkret_models_kernel::events_payloads::realm::RealmOwnerTransferPayload::successor_controller_epoch(current.controller_epoch)
                .map_err(|_| conflict("realm_authority_root_conflict"))?;
            current
        }
        arkret_wire::EventKind::RealmAuthorityReset => {
            let payload = serde_json::from_value::<
                arkret_models_kernel::events_payloads::realm::RealmAuthorityResetPayload,
            >(serde_json::Value::Object(
                event.payload.clone().into_iter().collect(),
            ))
            .map_err(|error| {
                schema_violation(format!("Realm authority reset payload is invalid: {error}"))
            })?;
            let mut current = locked_authority_root(conn, &event_realm_id)
                .await?
                .ok_or_else(|| conflict("realm_authority_root_missing"))?;
            if revision.as_deref() != payload.expected_commit_id.as_ref().map(|id| id.as_str()) {
                return Err(conflict(
                    "commit_revision_mismatch: authority root revision changed",
                ));
            }
            current.authority_generation = arkret_models_kernel::events_payloads::realm::RealmAuthorityResetPayload::successor_authority_generation(current.authority_generation)
                .map_err(|_| conflict("realm_authority_root_conflict"))?;
            current.authority_event_ref = event.event_id.clone();
            current
        }
        _ => return Ok(()),
    };

    sql_query(
        "INSERT INTO realm_authority_root_current_states \
         (realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref,current_commit_id,current_stream_position,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8) \
         ON CONFLICT(realm_id) DO UPDATE SET controller_actor_id=EXCLUDED.controller_actor_id, \
         controller_epoch=EXCLUDED.controller_epoch,authority_generation=EXCLUDED.authority_generation, \
         authority_event_ref=EXCLUDED.authority_event_ref,current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(current.realm_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(&current.controller_actor_id).map_err(PersistenceError::database)?)
    .bind::<BigInt, _>(safe_i64(current.controller_epoch, "controller_epoch")?)
    .bind::<BigInt, _>(safe_i64(current.authority_generation, "authority_generation")?)
    .bind::<Text, _>(current.authority_event_ref.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(safe_i64(commit.stream_position, "stream_position")?)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) fn decode_row(
    row: CapabilityGrantCurrentStateReadRow,
) -> PersistenceResult<CapabilityGrantCurrentStateRecord> {
    let realm_id = RealmId::from_str(&row.realm_id).map_err(|error| {
        corrupt(format!(
            "stored Capability Grant Realm id is invalid: {error}"
        ))
    })?;
    let grant_id = GrantId::from_str(&row.grant_id)
        .map_err(|error| corrupt(format!("stored Capability Grant id is invalid: {error}")))?;
    let status = CapabilityGrantCurrentStatus::from_str(&row.status)?;
    let stream_position = u64::try_from(row.current_stream_position)
        .map_err(|_| corrupt("stored Capability Grant stream position is negative"))?;
    let commit_id = StreamCommitId::from_str(&row.current_commit_id).map_err(|error| {
        corrupt(format!(
            "stored Capability Grant Commit id is invalid: {error}"
        ))
    })?;
    let event_id = EventId::from_str(&row.current_event_id).map_err(|error| {
        corrupt(format!(
            "stored Capability Grant source Event id is invalid: {error}"
        ))
    })?;
    let stream_ref =
        serde_json::from_value::<StreamRef>(row.current_stream_ref).map_err(|error| {
            corrupt(format!(
                "stored Capability Grant stream ref is invalid: {error}"
            ))
        })?;
    let value = serde_json::from_value::<CapabilityGrant>(row.value).map_err(|error| {
        corrupt(format!(
            "stored Capability Grant current value is invalid: {error}"
        ))
    })?;
    CapabilityGrantCurrentStateRecord::try_new(
        realm_id,
        grant_id,
        status,
        value,
        CurrentRevision {
            commit_id: commit_id.clone(),
            stream_position,
        },
        CommittedEventRef {
            event_id,
            commit_id,
            stream_ref,
            stream_position,
        },
    )
}

fn global_not_before(grant: &CapabilityGrant) -> Option<arkret_canonical::Timestamp> {
    grant
        .constraints
        .iter()
        .filter(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::Temporal
                && constraint.effect == GrantConstraintEffect::Allow
                && constraint.applies_to_actions.is_empty()
                && constraint.recurrence.is_none()
        })
        .filter_map(|constraint| constraint.not_before)
        .max()
}

/// Discover current candidates using only their independent global lifetime.
/// Local allow windows decide positive paths in the action evaluator; they
/// cannot erase another action's current deny/quarantine/review contribution.
/// Use the same global-window predicate as the SDK's canonical expiry helper.
pub(crate) fn grant_is_active_at(
    grant: &CapabilityGrant,
    accepted_at: arkret_canonical::Timestamp,
) -> bool {
    grant.status == CapabilityGrantStatus::Active
        && global_not_before(grant).is_none_or(|value| value <= accepted_at)
        && coland_storage::capability_grant_expires_at(grant)
            .is_none_or(|value| value > accepted_at)
}

/// Check accepted current lineage using its strictly decreasing derived depth.
/// Creation Commit ordering is checked only by admission; daily reads never
/// re-run the original approval or fetch an original below a caller's floor.
pub(crate) fn accepted_grant_is_current(
    grant_id: &GrantId,
    rows: &BTreeMap<GrantId, CapabilityGrant>,
    root: &RealmAuthorityRootCurrent,
    realm_id: &RealmId,
    accepted_at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    let expected_root = AuthorityRootRef::RealmRoot {
        realm_id: root.realm_id.clone(),
        authority_event_ref: root.authority_event_ref.clone(),
        authority_generation: root.authority_generation,
    };
    accepted_grant_root_is_current(grant_id, rows, &expected_root, realm_id, accepted_at)
}

/// Authenticated current replicas already retain the exact scalar root; they
/// do not synthesize controller or epoch facts that this check never needs.
pub(crate) fn accepted_grant_root_is_current(
    grant_id: &GrantId,
    rows: &BTreeMap<GrantId, CapabilityGrant>,
    expected_root: &AuthorityRootRef,
    realm_id: &RealmId,
    accepted_at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    let AuthorityRootRef::RealmRoot {
        realm_id: root_realm,
        authority_event_ref: root_event,
        authority_generation: root_generation,
    } = expected_root
    else {
        return Err(conflict("authority_regrant_denied"));
    };
    let mut pending = vec![grant_id];
    let mut checked = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if checked.contains(id) {
            continue;
        }
        let grant = rows.get(id).ok_or_else(|| {
            conflict("temporarily_unavailable: accepted grant ancestor current is unavailable")
        })?;
        grant.validate_authority_shape().map_err(|error| {
            conflict(format!(
                "revision_unavailable: invalid accepted grant shape: {error}"
            ))
        })?;
        if grant.realm_id.as_ref() != Some(realm_id)
            || root_realm != realm_id
            || &grant.authority_root_ref != expected_root
            || !grant_is_active_at(grant, accepted_at)
        {
            return Ok(false);
        }
        require_delegable_parent(grant)?;
        let mut deepest = 0;
        for source in &grant.issuer_authority_refs {
            match source {
                IssuerAuthorityRef::RealmRoot {
                    realm_id: source_realm,
                    authority_event_ref,
                    authority_generation,
                } if source_realm == realm_id
                    && authority_event_ref == root_event
                    && authority_generation == root_generation => {}
                IssuerAuthorityRef::Grant {
                    grant_id: parent_id,
                } => {
                    let parent = rows.get(parent_id).ok_or_else(|| {
                        conflict("temporarily_unavailable: accepted grant ancestor current is unavailable")
                    })?;
                    if parent.authority_depth >= grant.authority_depth {
                        return Err(conflict("authority_depth_exceeded"));
                    }
                    if !matches!(&parent.subject, CapabilitySubject::Actor(actor) if actor == &grant.issuer_id)
                        || parent.realm_id != grant.realm_id
                        || parent.authority_root_ref != grant.authority_root_ref
                    {
                        return Err(conflict("grant_exceeds_issuer_authority"));
                    }
                    deepest = deepest.max(parent.authority_depth);
                    pending.push(parent_id);
                }
                _ => return Ok(false),
            }
        }
        if deepest.checked_add(1) != Some(grant.authority_depth) {
            return Err(conflict("authority_depth_exceeded"));
        }
        checked.insert(id);
    }
    Ok(true)
}

pub(crate) fn require_current_grant_lineage(
    grant_id: &GrantId,
    rows: &BTreeMap<GrantId, CapabilityGrant>,
    root: &RealmAuthorityRootCurrent,
    realm_id: &RealmId,
    accepted_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if accepted_grant_is_current(grant_id, rows, root, realm_id, accepted_at)? {
        Ok(())
    } else {
        Err(PersistenceError::Conflict(
            "capability_denied: ancestor or installation Capability Grant is closed".to_owned(),
        ))
    }
}

enum CapabilityGrantCurrentMutation {
    Create {
        grant_id: GrantId,
        body: Box<arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody>,
    },
    Close {
        grant_id: GrantId,
        expected_commit_id: StreamCommitId,
        status: CapabilityGrantCurrentStatus,
    },
}

fn mutation_for_event(
    event: &arkret_wire::Event,
) -> PersistenceResult<Option<CapabilityGrantCurrentMutation>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let invalid = |what: &str, error: serde_json::Error| {
        schema_violation(format!(
            "{what} payload violates its typed SDK contract: {error}"
        ))
    };
    let payload_value = || serde_json::Value::Object(event.payload.clone().into_iter().collect());
    match event.kind {
        arkret_wire::EventKind::CapabilityGrant => {
            let payload = serde_json::from_value::<
                arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload,
            >(payload_value())
            .map_err(|error| invalid("Capability Grant", error))?;
            if payload.grant.schema != arkret_wire::SchemaId::CAPABILITY_V1
                || payload.grant.issuer_id != event.actor_id
                || payload
                    .grant
                    .realm_id
                    .as_ref()
                    .is_some_and(|realm_id| realm_id != &event_realm_id)
            {
                return Err(schema_violation(
                    "Capability Grant authoring body does not match its Event envelope",
                ));
            }
            let grant_id = GrantId::from_event_id(&event.event_id);
            Ok(Some(CapabilityGrantCurrentMutation::Create {
                grant_id,
                body: Box::new(payload.grant),
            }))
        }
        arkret_wire::EventKind::CapabilityRevoke => {
            let payload = serde_json::from_value::<
                arkret_models_kernel::events_payloads::capability::CapabilityRevokePayload,
            >(payload_value())
            .map_err(|error| invalid("Capability Revoke", error))?;
            Ok(Some(CapabilityGrantCurrentMutation::Close {
                grant_id: payload.grant_id,
                expected_commit_id: payload.expected_commit_id,
                status: CapabilityGrantCurrentStatus::Revoked,
            }))
        }
        arkret_wire::EventKind::CapabilityRelinquish => {
            let payload = serde_json::from_value::<
                arkret_models_kernel::events_payloads::capability::CapabilityRelinquishPayload,
            >(payload_value())
            .map_err(|error| invalid("Capability Relinquish", error))?;
            Ok(Some(CapabilityGrantCurrentMutation::Close {
                grant_id: payload.grant_id,
                expected_commit_id: payload.expected_commit_id,
                status: CapabilityGrantCurrentStatus::Relinquished,
            }))
        }
        _ => Ok(None),
    }
}

fn finite_global_expiry(
    constraints: &[arkret_models_kernel::governance::grant_constraint::GrantConstraint],
) -> Option<arkret_canonical::Timestamp> {
    arkret_policy::grant_evaluation::capability_constraints_expires_at(constraints)
}

/// Resolve an action’s exact installation issuance rule across compiled profiles.
fn profile_grant_authority_rule(
    action: &str,
) -> PersistenceResult<Option<&'static arkret_wire::NonEventGrantAuthorityRule>> {
    let mut rules = arkret_wire::PROFILE_REQUIREMENTS
        .values()
        .flat_map(|profile| {
            profile
                .non_event_grant_authority_rules
                .iter()
                .chain(profile.event_grant_authority_rules)
        })
        .filter(|rule| rule.grantable_action == action);
    let rule = rules.next();
    if rules.next().is_some() {
        return Err(corrupt(format!(
            "profile grant authority for {action} is registered more than once"
        )));
    }
    Ok(rule)
}

#[derive(QueryableByName)]
struct RegistrationCurrentRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

/// Enforce the registration-side bindings of a profile grant authority rule
/// against the accepted Applet registration current result of this Realm.
async fn require_profile_registration_binding(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    rule: &arkret_wire::NonEventGrantAuthorityRule,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let exceeds = || conflict("grant_exceeds_issuer_authority");
    if rule.required_registration_event_kind != arkret_wire::event_kind_str::APPLET_REGISTRATION
        || rule.subject_binding != "registration.service_id"
        || rule.scope_binding != "grant.resource_exact_installation_effective_scope"
        || rule.epoch_binding != "constraint.registration_epoch_exact_registration"
        || rule.requested_action_binding != "grant.action_in_registration.requested_scopes"
    {
        return Err(corrupt(format!(
            "profile grant authority rule for {} has an unimplemented binding",
            rule.grantable_action
        )));
    }
    let wire_name = |value: serde_json::Result<serde_json::Value>| {
        value
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
    };
    let bindings = body
        .constraints
        .iter()
        .filter(|constraint| {
            wire_name(serde_json::to_value(constraint.constraint_kind)).as_deref()
                == Some(rule.required_constraint_kind)
                && constraint
                    .constraint_subkind
                    .as_ref()
                    .is_some_and(|subkind| {
                        wire_name(serde_json::to_value(subkind)).as_deref()
                            == Some(rule.required_constraint_subkind)
                    })
        })
        .collect::<Vec<_>>();
    let [binding] = bindings.as_slice() else {
        return Err(exceeds());
    };
    if rule.grantable_action == arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE {
        body.validate_action_constraints()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if body.resources.as_slice()
            != [arkret_wire::WireResourceSelector::realm(
                event_realm_id.clone(),
            )]
        {
            return Err(exceeds());
        }
    }
    if rule.grantable_action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE
        && (binding.ghost_external_namespace.is_none()
            || body.resources.as_slice()
                != [arkret_wire::WireResourceSelector::realm(
                    event_realm_id.clone(),
                )])
    {
        return Err(exceeds());
    }
    let Some(applet_id) = binding.applet_id.as_ref() else {
        return Err(exceeds());
    };
    let registration = sql_query(
        "SELECT value FROM applet_registration_current_states          WHERE realm_id=$1 AND applet_id=$2 AND service_id=$3 FOR SHARE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(applet_id.as_str())
    .bind::<Text, _>(match binding.executed_by.as_ref() { Some(ActorId::Service { service_id }) => service_id.as_str(), _ => return Err(exceeds()) })
    .get_result::<RegistrationCurrentRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(exceeds)?;
    let registration: arkret_models_applet::AppletRegistrationPayload =
        serde_json::from_value(registration.value).map_err(PersistenceError::database)?;
    let service = ActorId::service(registration.service_id.clone());
    let subject_bound = matches!(
        &body.subject,
        CapabilitySubject::Actor(actor) if actor == &service
    );
    if !subject_bound
        || !registration
            .claimed_profiles
            .iter()
            .any(|profile| profile == rule.required_claimed_profile)
        || !registration
            .requested_scopes
            .iter()
            .any(|scope| scope == rule.grantable_action)
        || binding.registration_epoch.as_ref() != Some(&registration.registration_epoch)
        || binding.executed_by.as_ref() != Some(&service)
        || body.resources.is_empty()
        || body.resources.iter().any(|resource| {
            resource.kind == arkret_wire::ResourceSelectorKind::All
                || resource.realm_id.as_ref() != Some(&event_realm_id)
        })
    {
        return Err(exceeds());
    }
    Ok(())
}

pub(crate) async fn managed_subject_role(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    subject: &CapabilitySubject,
    issuer: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<arkret_models_kernel::governance::grant_constraint::ManagedActorRole>>
{
    let CapabilitySubject::Actor(subject) = subject else {
        return Ok(None);
    };
    if subject.as_realm_actor_id().is_none() {
        return Ok(None);
    }
    let provision = crate::realm_actor_control::creation_source(conn, subject).await?;
    let (manager, _) = crate::realm_actor_control::current_source(
        conn,
        subject,
        serde_json::json!({"kind":"realm_actor_state","actor_id":subject}),
    )
    .await?;
    let manager: arkret_models_applet::RealmActorStateValue =
        serde_json::from_value(manager).map_err(PersistenceError::database)?;
    if issuer != &ActorId::service(manager.service_id)
        || event.applet_id.as_ref() != Some(&provision.applet_id)
    {
        return Err(conflict(
            "Realm managed subject requires its current Service issuer",
        ));
    }
    // Identity qualification reopens the Realm creation, manager and status gates.
    let mut qualification = event.clone();
    qualification.actor_id = subject.clone();
    qualification.executed_by = Some(issuer.clone());
    crate::boxed_future(|| {
        crate::managed_message_actor::require_managed_actor_in_connection(conn, &qualification, at)
    })
    .await?;
    Ok(Some(match provision.actor_role {
        arkret_models_applet::RealmActorCreatePayloadActorRole::Bot => {
            arkret_models_kernel::governance::grant_constraint::ManagedActorRole::Bot
        }
    }))
}

pub(crate) fn validate_managed_sources(
    parents: &[&CapabilityGrant],
    child: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    role: arkret_models_kernel::governance::grant_constraint::ManagedActorRole,
) -> PersistenceResult<()> {
    arkret_policy::grant_authority::validate_managed_service_sources(child, parents, role)
        .map_err(|error| conflict(error.to_string()))
}

fn materialize_capability_grant<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    grant_id: GrantId,
    body: arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = PersistenceResult<CapabilityGrant>> + Send + 'a>,
> {
    crate::boxed_future(|| materialize_capability_grant_inner(conn, event, commit, grant_id, body))
}

/// The registry's owned source is an exclusive terminal execution/read root.
/// Derivation never proves its liveness; the caller must validate accepted
/// ownership and both exact current join Events at its held admission cut.
fn owned_authority_root(
    body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
) -> PersistenceResult<Option<AuthorityRootRef>> {
    use arkret_wire::CapabilityActionId as Action;
    body.validate_owned_agent_shape()
        .map_err(|error| schema_violation(error.to_string()))?;
    let [
        IssuerAuthorityRef::OwnedAgent {
            realm_id,
            controller_account_id,
            controller_join_event_id,
            agent_join_event_id,
        },
    ] = body.issuer_authority_refs.as_slice()
    else {
        return Ok(None);
    };
    if body.actions.is_empty()
        || body.resources.is_empty()
        || body.actions.iter().any(|action| {
            !matches!(
                Action::from_wire(action),
                Some(
                    Action::EventRead
                        | Action::MessageCreate
                        | Action::MessageRedactOwn
                        | Action::MessageReviseOwn
                        | Action::ObjectRead
                        | Action::ObjectReadContent
                        | Action::ObjectReadHistory
                        | Action::ObjectReadMetadata
                        | Action::ReactionAdd
                        | Action::ReactionRemove
                        | Action::StrandRead
                )
            )
        })
    {
        return Err(schema_violation(
            "owned Agent action is outside its registered terminal surface",
        ));
    }
    Ok(Some(AuthorityRootRef::OwnedAgent {
        realm_id: realm_id.clone(),
        controller_account_id: controller_account_id.clone(),
        controller_join_event_id: controller_join_event_id.clone(),
        agent_join_event_id: agent_join_event_id.clone(),
    }))
}

fn require_delegable_parent(parent: &CapabilityGrant) -> PersistenceResult<()> {
    if parent
        .issuer_authority_refs
        .iter()
        .any(|source| matches!(source, IssuerAuthorityRef::OwnedAgent { .. }))
        || matches!(
            &parent.authority_root_ref,
            AuthorityRootRef::OwnedAgent { .. }
        )
    {
        return Err(conflict("authority_regrant_denied"));
    }
    Ok(())
}

fn materialized_grant(
    realm_id: &RealmId,
    grant_id: GrantId,
    body: arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    authority_depth: u64,
    authority_root_ref: AuthorityRootRef,
) -> CapabilityGrant {
    CapabilityGrant {
        extensions: Default::default(),
        id: grant_id,
        schema: body.schema,
        realm_id: Some(realm_id.clone()),
        issuer_id: body.issuer_id,
        subject: body.subject,
        actions: body.actions,
        resources: body.resources,
        constraints: body.constraints.into(),
        issuer_authority_refs: body.issuer_authority_refs,
        authority_depth,
        authority_root_ref,
        issued_at: body.issued_at,
        status: CapabilityGrantStatus::Active,
        updated_by: None,
        updated_at: None,
        revoked_by: None,
        revoked_at: None,
    }
}

/// Only evidence retained by governing first admission for this exact signed
/// grant can establish that its home verified the current accepted authorizing key ceiling.
pub(crate) async fn home_verified_grant_controller<'a>(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    body: &'a arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
) -> PersistenceResult<Option<&'a arkret_wire::AccountId>> {
    let [
        IssuerAuthorityRef::OwnedAgent {
            controller_account_id,
            realm_id,
            ..
        },
    ] = body.issuer_authority_refs.as_slice()
    else {
        return Ok(None);
    };
    let CapabilitySubject::Actor(subject) = &body.subject else {
        return Ok(None);
    };
    let Some(agent) = subject.as_account_id() else {
        return Ok(None);
    };
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.kind != arkret_wire::EventKind::CapabilityGrant
        || event.actor_id != body.issuer_id
        || event.actor_id.as_account_id() != Some(controller_account_id)
        || realm_id
            != &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || controller_account_id == agent
        || controller_account_id.station_id != agent.station_id
    {
        return Ok(None);
    }
    let verified = sql_query(
        "SELECT EXISTS(SELECT 1 FROM forwarded_producer_device_evidence d
        JOIN stream_commits c ON c.commit_id=d.commit_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        JOIN realm_authorities g ON g.realm_id=c.realm_id
        WHERE c.realm_id=$1 AND e.id=$2 AND d.principal_id=$3 AND d.station_id=$4
        AND g.service_id<>d.station_id) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<diesel::sql_types::Binary, _>(event.event_id.token_bytes().to_vec())
    .bind::<Text, _>(controller_account_id.principal_id.as_str())
    .bind::<Text, _>(controller_account_id.station_id.as_str())
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if verified.present
        && crate::account_stream_scan::realm_purpose(conn, realm_id).await?
            == Some(arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration)
    {
        Ok(Some(controller_account_id))
    } else {
        Ok(None)
    }
}

/// Enforce the subject's immutable ceiling under the actual grant transaction.
/// Qualified encrypted custody supplies the controller disclosure. Its exact
/// accepted provision, genesis, authorization and active receipt are rechecked
/// under the same connection before evaluating any grant resource or action.
async fn require_agent_current_key_ceiling_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    evidence: Option<&coland_storage::VerifiedAgentScopeEvidence>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let CapabilitySubject::Actor(subject) = &body.subject else {
        return Ok(());
    };
    let Some(account) = subject.as_account_id() else {
        return Ok(());
    };
    if !crate::realm_authorization_cut::is_owned_agent_in_connection(conn, &event_realm_id, account)
        .await?
    {
        return Ok(());
    }
    if home_verified_grant_controller(conn, event, body)
        .await?
        .is_some()
    {
        // Current joins and controller coverage are required by the owned
        // grant materializer before this transaction can commit.
        return Ok(());
    }
    let Some(evidence) = evidence else {
        let current = crate::realm_authorization_cut::owned_source_in_connection(
            conn,
            &event_realm_id,
            subject,
            commit.committed_at,
            true,
        )
        .await
        .map_err(|_| conflict("agent_requested_scope_commitment_invalid"))?;
        let Some(IssuerAuthorityRef::OwnedAgent {
            controller_account_id,
            ..
        }) = current
        else {
            return Err(conflict("agent_requested_scope_commitment_invalid"));
        };
        if controller_account_id.station_id != account.station_id {
            return Err(conflict("agent_requested_scope_commitment_invalid"));
        }
        return require_direct_agent_grant_scope(
            conn,
            account,
            Some(&controller_account_id),
            body,
            commit.committed_at,
        )
        .await;
    };
    let binding = evidence.accepted_binding();
    if binding.controller_account.station_id != account.station_id
        || evidence.agent_id() != &account.principal_id
        || binding.verified_at > commit.committed_at
    {
        return Err(conflict("agent_requested_scope_commitment_invalid"));
    }
    let current = crate::realm_authorization_cut::owned_source_in_connection(
        conn,
        &event_realm_id,
        subject,
        commit.committed_at,
        true,
    )
    .await
    .map_err(|_| conflict("agent_requested_scope_commitment_invalid"))?;
    if !matches!(current, Some(IssuerAuthorityRef::OwnedAgent { controller_account_id, .. })
        if controller_account_id == binding.controller_account)
    {
        return Err(conflict("agent_requested_scope_commitment_invalid"));
    }
    require_disclosed_grant_scope(conn, account, body, evidence).await
}

async fn require_direct_agent_grant_scope(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    controller_hint: Option<&arkret_wire::AccountId>,
    body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct DirectAgentPrincipalRow {
        #[diesel(sql_type = Text)]
        controller_principal_id: String,
        #[diesel(sql_type = Text)]
        principal_control_realm_id: String,
        #[diesel(sql_type = Text)]
        state: String,
        #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
        authorized_event_ref: Option<String>,
        #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
        authorized_verification_method: Option<String>,
    }

    let invalid = || conflict("agent_requested_scope_commitment_invalid");
    let row = sql_query(
        "SELECT controller_principal_id, principal_control_realm_id, state, \
                authorized_event_ref, authorized_verification_method \
         FROM agent_principals WHERE id=$1",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .get_result::<DirectAgentPrincipalRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(invalid)?;
    if row.state != "active" {
        return Err(invalid());
    }
    if let Some(controller) = controller_hint
        && (row.controller_principal_id != controller.principal_id.as_str()
            || controller.station_id != account.station_id)
    {
        return Err(invalid());
    }
    let auth_event_ref = row.authorized_event_ref.as_deref().ok_or_else(invalid)?;
    let auth_method = row
        .authorized_verification_method
        .as_deref()
        .ok_or_else(invalid)?;
    let pcr_realm_id = RealmId::new(row.principal_control_realm_id).map_err(|_| invalid())?;
    let auth_event_id = EventId::new(auth_event_ref).map_err(|_| invalid())?;
    let (_owner_pcr, provision, _) =
        crate::agent_provisioning::declared_agent_provision_in_connection(conn, &pcr_realm_id)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
            .ok_or_else(invalid)?;
    if provision.principal_control_realm_id != pcr_realm_id
        || provision.agent_id != account.principal_id
        || provision.controller_principal_id.as_str() != row.controller_principal_id
    {
        return Err(invalid());
    }
    let accepted_auth =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &auth_event_id)
            .await?
            .ok_or_else(invalid)?;
    if accepted_auth.event.kind != arkret_wire::EventKind::AgentKeyAuthorize
        || accepted_auth
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != pcr_realm_id
        || accepted_auth.event.actor_id.as_account_id() != Some(account)
        || accepted_auth
            .event
            .executed_by
            .as_ref()
            .and_then(ActorId::as_account_id)
            .is_none_or(|executor| {
                executor.principal_id.as_str() != row.controller_principal_id
                    || executor.station_id != account.station_id
            })
    {
        return Err(invalid());
    }
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &accepted_auth.event,
        )
        .map_err(|_| invalid())?;
    if key.agent_id != account.principal_id
        || key.public_key.verification_method.as_str() != auth_method
        || key.expires_at.is_some_and(|expiry| expiry <= at)
    {
        return Err(invalid());
    }
    if !arkret_models_collaboration::agent_scope::agent_grant_scope_within_key(
        &key.agent_key_scope,
        &body.actions,
        &body.resources,
        &body.constraints,
    )
    .map_err(|error| schema_violation(error.to_string()))?
    {
        return Err(conflict("agent_grant_exceeds_key_scope"));
    }
    Ok(())
}

async fn require_disclosed_grant_scope(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    body: &arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
    evidence: &coland_storage::VerifiedAgentScopeEvidence,
) -> PersistenceResult<()> {
    let binding = evidence.accepted_binding();
    let authorization =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            evidence.authorization_event(),
        )
        .map_err(|error| schema_violation(error.to_string()))?;
    let endpoint = coland_storage::AgentEndpointGuard {
        pcr_realm_id: binding
            .pcr_genesis_ref
            .stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .clone(),
        agent_id: account.principal_id.clone(),
        authorization_ref: evidence.accepted_authorization_ref().clone(),
        verification_method: authorization.public_key.verification_method,
    };
    let scope = crate::account_content_delivery::authorizing_key_scope_in_connection(
        conn,
        &endpoint,
        evidence,
        &account.station_id,
    )
    .await
    .map_err(|_| conflict("agent_requested_scope_commitment_invalid"))?;
    if !arkret_models_collaboration::agent_scope::agent_grant_scope_within_key(
        &scope,
        &body.actions,
        &body.resources,
        &body.constraints,
    )
    .map_err(|error| schema_violation(error.to_string()))?
    {
        return Err(conflict("agent_grant_exceeds_key_scope"));
    }
    Ok(())
}

/// Only the original controller can use the home verifier for this grant.
pub(crate) async fn require_home_owned_grant(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    evidence: Option<&coland_storage::VerifiedAgentScopeEvidence>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let Some(CapabilityGrantCurrentMutation::Create { body, .. }) = mutation_for_event(event)?
    else {
        return Ok(());
    };
    let [
        IssuerAuthorityRef::OwnedAgent {
            controller_account_id,
            realm_id,
            ..
        },
    ] = body.issuer_authority_refs.as_slice()
    else {
        return Ok(());
    };
    body.validate_owned_agent_shape()
        .map_err(|e| schema_violation(e.to_string()))?;
    let invalid = || conflict("agent_requested_scope_commitment_invalid");
    let CapabilitySubject::Actor(subject) = &body.subject else {
        return Err(invalid());
    };
    let agent = subject.as_account_id().ok_or_else(invalid)?;
    let producer = event
        .account_device_producer()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    if &producer.account_id != controller_account_id
        || event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.actor_id != body.issuer_id
        || realm_id
            != &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || agent == controller_account_id
        || agent.station_id != controller_account_id.station_id
    {
        return Err(invalid());
    }
    let Some(evidence) = evidence else {
        crate::member_state_admission::native_join_authority(
            conn,
            agent,
            controller_account_id,
            at,
        )
        .await?;
        return require_direct_agent_grant_scope(
            conn,
            agent,
            Some(controller_account_id),
            &body,
            at,
        )
        .await;
    };
    if evidence.accepted_binding().controller_account != *controller_account_id
        || evidence.agent_id() != &agent.principal_id
        || evidence.accepted_binding().verified_at > at
    {
        return Err(invalid());
    }
    crate::member_state_admission::native_join_authority(conn, agent, controller_account_id, at)
        .await?;
    require_disclosed_grant_scope(conn, agent, &body, evidence).await
}

/// The accepted original stays private to native admission. A later close
/// replaces current metadata but must never replace the creation coordinate.
async fn load_grant_creation_commits(
    conn: &mut AsyncPgConnection,
    rows: &BTreeMap<GrantId, CapabilityGrant>,
    references: &[IssuerAuthorityRef],
) -> PersistenceResult<BTreeMap<GrantId, arkret_wire::StreamCommit>> {
    let mut pending = references
        .iter()
        .filter_map(|source| match source {
            IssuerAuthorityRef::Grant { grant_id } => Some(grant_id.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut originals = BTreeMap::new();
    while let Some(id) = pending.pop() {
        if originals.contains_key(&id) {
            continue;
        }
        let current = rows.get(&id).ok_or_else(|| {
            conflict("revision_unavailable: original grant current is unavailable")
        })?;
        current
            .validate_authority_shape()
            .map_err(|error| corrupt(error.to_string()))?;
        let event_id =
            EventId::from_token_bytes(id.token_bytes()).map_err(PersistenceError::database)?;
        let original =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, &event_id)
                .await?
                .ok_or_else(|| {
                    conflict("revision_unavailable: grant creation source is unavailable")
                })?;
        let body = original
            .event
            .as_capability_grant()
            .map_err(|error| corrupt(format!("grant creation payload is invalid: {error}")))?
            .grant;
        let stream = StreamRef::Realm {
            realm_id: original
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        };
        let suite = original
            .event
            .event_id
            .event_digest()
            .digest_suite()
            .map_err(PersistenceError::database)?;
        original
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(PersistenceError::database)?;
        original
            .commit
            .validate_content_address()
            .map_err(PersistenceError::database)?;
        if original.event.kind != arkret_wire::EventKind::CapabilityGrant
            || original.event.actor_id != body.issuer_id
            || original.commit.stream_ref != stream
            || original
                .event
                .stream_ref()
                .map_err(PersistenceError::database)?
                != stream
            || GrantId::from_event_id(&original.event.event_id) != id
            || current.realm_id.as_ref()
                != Some(
                    &original
                        .event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                )
            || body.schema != current.schema
            || body
                .realm_id
                .as_ref()
                .is_some_and(|realm| Some(realm) != current.realm_id.as_ref())
            || body.issuer_id != current.issuer_id
            || arkret_canonical::canonical_json_bytes(&body.subject)
                .map_err(PersistenceError::database)?
                != arkret_canonical::canonical_json_bytes(&current.subject)
                    .map_err(PersistenceError::database)?
            || body.actions != current.actions
            || body.resources != current.resources
            || body.constraints != current.constraints
            || body.issuer_authority_refs != current.issuer_authority_refs
            || body.issued_at != current.issued_at
        {
            return Err(corrupt(
                "accepted grant creation source disagrees with current immutable body",
            ));
        }
        for source in &current.issuer_authority_refs {
            if let IssuerAuthorityRef::Grant { grant_id } = source {
                let parent = rows.get(grant_id).ok_or_else(|| {
                    conflict("revision_unavailable: accepted grant ancestor current is unavailable")
                })?;
                if parent.authority_depth >= current.authority_depth {
                    return Err(conflict("authority_depth_exceeded"));
                }
                pending.push(grant_id.clone());
            }
        }
        originals.insert(id, original.commit);
    }
    Ok(originals)
}

async fn max_authority_lifetime_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
) -> PersistenceResult<u64> {
    #[derive(QueryableByName)]
    struct Policy {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let policy =
        sql_query("SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result::<Policy>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(|row| {
                serde_json::from_value::<
                    arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload,
                >(row.value)
                .map_err(PersistenceError::database)
            })
            .transpose()?;
    Ok(policy
        .and_then(|policy| policy.max_authority_lifetime_ms)
        .unwrap_or(86_400_000))
}

async fn materialize_capability_grant_inner(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    grant_id: GrantId,
    body: arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody,
) -> PersistenceResult<CapabilityGrant> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let mut body = body;
    // The optional authoring scope is inherited from the verified envelope;
    // this changes no signed source bytes and creates no inferred deadline.
    body.realm_id.get_or_insert_with(|| event_realm_id.clone());
    if body.issuer_authority_refs.is_empty() {
        return Err(schema_violation(
            "Capability Grant authority refs are empty",
        ));
    }
    body.validate_owned_agent_shape()
        .map_err(|error| schema_violation(error.to_string()))?;
    let managed_role = crate::boxed_future(|| {
        managed_subject_role(
            conn,
            event,
            &body.subject,
            &body.issuer_id,
            commit.committed_at,
        )
    })
    .await?;
    if managed_role.is_some()
        && (!matches!(body.issuer_id, ActorId::Service { .. })
            || body.issuer_authority_refs.is_empty()
            || body
                .issuer_authority_refs
                .iter()
                .any(|source| !matches!(source, IssuerAuthorityRef::Grant { .. })))
    {
        return Err(conflict(
            "managed Account authority must come from its Applet Service parent",
        ));
    }
    let child_expiry = finite_global_expiry(&body.constraints);
    if child_expiry.is_some_and(|expires_at| expires_at <= commit.committed_at) {
        return Err(conflict("grant_exceeds_issuer_authority"));
    }
    // Registry requirements apply to every subject at this locked authority
    // cut, using the same SDK declarations as later grant exercise.
    for action in &body.actions {
        if arkret_schema::capability_action(action).is_none() {
            return Err(schema_violation(format!(
                "unregistered grant action {action}"
            )));
        }
        if !arkret_policy::grant_evaluation::capability_grant_action_requirements_declared(
            action,
            &body.resources,
            &body.constraints,
        ) {
            return Err(conflict(format!(
                "grant is missing required constraints for {action}"
            )));
        }
    }

    if let CapabilitySubject::Actor(subject) = &body.subject {
        let subject_cut = crate::boxed_future(|| {
            crate::realm_authorization_cut::RealmAuthorizationCut::read(
                conn,
                &event_realm_id,
                subject,
            )
        })
        .await?;
        let controller = match home_verified_grant_controller(conn, event, &body).await? {
            Some(home) => Some(ActorId::account(home.clone())),
            None => {
                crate::boxed_future(|| {
                    subject_cut.owned_controller_in_connection(conn, commit.committed_at)
                })
                .await?
            }
        };
        if let Some(controller) = controller {
            let controller = controller
                .as_account_id()
                .ok_or_else(|| conflict("Agent authorization controller is not an account"))?;
            let subject = subject
                .as_account_id()
                .ok_or_else(|| conflict("Agent authorization subject is not an account"))?;
            crate::boxed_future(|| {
                crate::agent_management_admission::require_authorization_in_connection(
                    conn,
                    &event_realm_id,
                    controller,
                    subject,
                    &body.actions,
                    &body.resources,
                    commit.committed_at,
                )
            })
            .await?;
        }
    }

    if let Some(owned_root) = owned_authority_root(&body)? {
        // This is the original signed Event, not a reference synthesized from
        // a principal row. Recheck the complete accepted source and current
        // controller coverage under the same transaction as the current write.
        crate::boxed_future(|| crate::realm_authorization_cut::RealmAuthorizationCut::require_owned_grant_coverage_in_connection(
            conn, event, &body, commit.committed_at,
        )).await?;
        let context = arkret_policy::grant_authority::GrantAdmissionContext {
            session_anchor_at: None,
            issuer_time: None,
            accepting_commit: commit,
            current_root: &owned_root,
            max_lifetime_ms: max_authority_lifetime_in_connection(conn, &event_realm_id).await?,
            shorter_lifetime: None,
            managed_role: None,
        };
        let derived = arkret_policy::grant_authority::validate_grant_admission(
            &body,
            &context,
            &BTreeMap::new(),
            |_| true,
        )
        .map_err(authority_error)?;
        return Ok(materialized_grant(
            &event_realm_id,
            grant_id,
            body,
            derived.authority_depth,
            derived.authority_root_ref,
        ));
    }

    // The Realm authority row already serializes commits, while this ordered
    // lock snapshot gives every grant dependency one deterministic database
    // basis. No process-local projection participates in admission.
    let locked_rows = sql_query(
        "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,\
         current_stream_position,value FROM capability_grant_current_states \
         WHERE realm_id=$1 ORDER BY grant_id ASC FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .load::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut rows = BTreeMap::new();
    for row in locked_rows {
        if row.retired() {
            continue;
        }
        let record = decode_row(row)?;
        if rows.insert(record.grant_id, record.value).is_some() {
            return Err(corrupt("duplicate Capability Grant current row"));
        }
    }

    let root = locked_authority_root(conn, &event_realm_id)
        .await?
        .ok_or_else(|| conflict("realm_authority_root_missing"))?;

    let current_root = AuthorityRootRef::RealmRoot {
        realm_id: root.realm_id.clone(),
        authority_event_ref: root.authority_event_ref.clone(),
        authority_generation: root.authority_generation,
    };
    if body
        .issuer_authority_refs
        .iter()
        .any(|source| matches!(source, IssuerAuthorityRef::RealmRoot { .. }))
        && root.controller_actor_id != body.issuer_id
    {
        return Err(conflict("realm_authority_controller_mismatch"));
    }
    let originals = load_grant_creation_commits(conn, &rows, &body.issuer_authority_refs).await?;
    let sources = originals
        .iter()
        .map(|(id, creation_commit)| {
            (
                id.clone(),
                arkret_policy::grant_authority::GrantAdmissionSource {
                    current: &rows[id],
                    creation_commit,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let max_lifetime_ms = max_authority_lifetime_in_connection(conn, &event_realm_id).await?;
    // No narrower pair policy is registered by this implementation. Native
    // temporal parent bounds remain exact per action/resource in the SDK;
    // unsupported critical temporal semantics are refused, never ignored.
    let session = coland_storage::session_budget::SessionBudgetAdmission::for_event(event);
    let context = arkret_policy::grant_authority::GrantAdmissionContext {
        session_anchor_at: session,
        issuer_time: coland_storage::session_budget::SessionBudgetAdmission::issuer_time(
            event,
            commit.committed_at,
        ),
        accepting_commit: commit,
        current_root: &current_root,
        max_lifetime_ms,
        shorter_lifetime: None,
        managed_role,
    };
    let derived = arkret_policy::grant_authority::validate_grant_admission(
        &body, &context, &sources,
        |source| matches!(source, IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
            if realm_id == &root.realm_id && authority_event_ref == &root.authority_event_ref
                && *authority_generation == root.authority_generation),
    ).map_err(authority_error)?;

    // Profile-specific grants bind the issuer authority and accepted registration.
    for action in &body.actions {
        if let Some(rule) = profile_grant_authority_rule(action)? {
            require_profile_registration_binding(conn, event, &body, rule).await?;
        }
    }

    Ok(materialized_grant(
        &event_realm_id,
        grant_id,
        body,
        derived.authority_depth,
        derived.authority_root_ref,
    ))
}

/// Materialize one of the four registered `capability_grant` writers inside
/// the same PostgreSQL transaction as its Event and StreamCommit.
pub(crate) fn commit_capability_grant_current_state_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    Box::pin(commit_capability_grant_current_state_inner(
        conn,
        event,
        commit,
        None,
        prepared,
        AppletGrantInstallation::Current,
    ))
}

pub(crate) fn commit_qualified_capability_grant_current_state_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    evidence: Option<&'a coland_storage::VerifiedAgentScopeEvidence>,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    Box::pin(commit_capability_grant_current_state_inner(
        conn,
        event,
        commit,
        evidence,
        prepared,
        AppletGrantInstallation::Current,
    ))
}

enum AppletGrantInstallation<'a> {
    Current,
    Installing(&'a str),
}

pub(crate) fn commit_installation_grant_current_state_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    installation_id: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    Box::pin(commit_capability_grant_current_state_inner(
        conn,
        event,
        commit,
        None,
        None,
        AppletGrantInstallation::Installing(installation_id),
    ))
}

async fn commit_capability_grant_current_state_inner(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    evidence: Option<&coland_storage::VerifiedAgentScopeEvidence>,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    installation: AppletGrantInstallation<'_>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(mutation) = mutation_for_event(event)? else {
        return Ok(());
    };
    if commit.event_ref != event.event_id
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
        || commit.stream_ref
            != (StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || event.stream_ref().map_err(PersistenceError::database)? != commit.stream_ref
    {
        return Err(schema_violation(
            "Capability Grant input differs from its accepting Realm Commit",
        ));
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let grant_id = match &mutation {
        CapabilityGrantCurrentMutation::Create { grant_id, .. }
        | CapabilityGrantCurrentMutation::Close { grant_id, .. } => grant_id.clone(),
    };
    let lock_key = format!(
        "capability-grant:{}:{}",
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        grant_id
    );
    // `pg_advisory_xact_lock` waits until it holds the lock (or the statement
    // fails), and returns `void`, so there is no "not acquired" result to test.
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(&lock_key)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;

    let current = sql_query(
        "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,\
         current_stream_position,value FROM capability_grant_current_states \
         WHERE realm_id=$1 AND grant_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(grant_id.as_str())
    .get_result::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(decode_row)
    .transpose()?;

    // Applet management is sourced by the accepted Service parent and the
    // terminal-child contract, independently of conversation membership.
    // Ordinary grant/revoke writers retain their joined-member action gate.
    let native_service = event.applet_id.is_some()
        && matches!(event.actor_id, ActorId::Service { .. })
        && event.executed_by.is_none();
    let managed_management = if native_service {
        match (&mutation, current.as_ref()) {
            (CapabilityGrantCurrentMutation::Create { body, .. }, _) => crate::boxed_future(|| {
                managed_subject_role(
                    conn,
                    event,
                    &body.subject,
                    &body.issuer_id,
                    commit.committed_at,
                )
            })
            .await?
            .is_some(),
            (
                CapabilityGrantCurrentMutation::Close {
                    status: CapabilityGrantCurrentStatus::Revoked,
                    ..
                },
                Some(target),
            ) if target.value.issuer_id == event.actor_id => {
                let grants =
                    crate::managed_message_actor::load_current_grants(conn, &event_realm_id, false)
                        .await?;
                crate::applet_current_states::finite_source_for_event(conn, event, &grants)
                    .await?
                    .is_some()
            }
            _ => false,
        }
    } else {
        false
    };
    let cut = if event.kind == arkret_wire::EventKind::CapabilityRelinquish || managed_management {
        crate::realm_authorization_cut::RealmAuthorizationCut::read(
            conn,
            &event_realm_id,
            &event.actor_id,
        )
        .await?
        .require_open_lifecycle(event)?;
        None
    } else {
        Some(
            crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
                conn, event, commit, prepared,
            )
            .await?,
        )
    };

    if let CapabilityGrantCurrentMutation::Create { body, .. } = &mutation {
        crate::boxed_future(|| {
            require_agent_current_key_ceiling_in_connection(conn, event, commit, body, evidence)
        })
        .await?;
    }
    let (status, value) = match (mutation, current.as_ref()) {
        (CapabilityGrantCurrentMutation::Create { grant_id, body }, None) => (
            CapabilityGrantCurrentStatus::Active,
            materialize_capability_grant(conn, event, commit, grant_id, *body).await?,
        ),
        (CapabilityGrantCurrentMutation::Create { .. }, Some(_)) => {
            return Err(conflict(
                "failed_precondition: Capability Grant current result already exists",
            ));
        }
        (
            CapabilityGrantCurrentMutation::Close {
                grant_id,
                expected_commit_id,
                status,
            },
            Some(current),
        ) => {
            // capabilities.md §10.4 target guards: revoke by the target's
            // issuer or the current root controller of its own Realm;
            // relinquish by its subject only.
            match status {
                CapabilityGrantCurrentStatus::Revoked => {
                    let root_controller = cut
                        .as_ref()
                        .is_some_and(crate::realm_authorization_cut::RealmAuthorizationCut::actor_is_root_controller);
                    if current.value.issuer_id != event.actor_id && !root_controller {
                        return Err(conflict(
                            "capability_denied: the actor is neither the grant issuer nor the Realm root controller",
                        ));
                    }
                }
                CapabilityGrantCurrentStatus::Relinquished => {
                    if !matches!(&current.value.subject, CapabilitySubject::Actor(subject) if subject == &event.actor_id)
                    {
                        return Err(conflict("grant_relinquish_not_subject"));
                    }
                }
                CapabilityGrantCurrentStatus::Active => {}
            }
            if current.revision.commit_id != expected_commit_id {
                return Err(conflict(
                    "commit_revision_mismatch: Capability Grant current revision does not match",
                ));
            }
            if current.status != CapabilityGrantCurrentStatus::Active {
                return Err(conflict(
                    "failed_precondition: Capability Grant is no longer active",
                ));
            }
            let mut value = current.value.clone();
            if value.id != grant_id
                || value.realm_id.as_ref() != Some(&event_realm_id)
                || value.status != CapabilityGrantStatus::Active
            {
                return Err(corrupt(
                    "stored Capability Grant current value disagrees with its authoritative row",
                ));
            }
            value.status = status.grant_status();
            match status {
                CapabilityGrantCurrentStatus::Revoked => {
                    value.revoked_by = Some(event.actor_id.clone());
                    value.revoked_at = Some(event.created_at);
                }
                CapabilityGrantCurrentStatus::Relinquished => {
                    value.updated_by = Some(event.actor_id.clone());
                    value.updated_at = Some(event.created_at);
                }
                CapabilityGrantCurrentStatus::Active => unreachable!("close cannot remain active"),
            }
            (status, value)
        }
        (CapabilityGrantCurrentMutation::Close { .. }, None) => {
            return Err(conflict(
                "failed_precondition: Capability Grant current result does not exist",
            ));
        }
    };

    let stream_position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::Internal(
            "Capability Grant stream position exceeds PostgreSQL BIGINT".to_owned(),
        )
    })?;
    let stream_ref =
        serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?;
    if current.is_none() {
        match installation {
            AppletGrantInstallation::Current => {
                let source = crate::applet_current_states::retain_service_grant_source(
                    conn,
                    &event_realm_id,
                    &value,
                )
                .await?;
                for action in &value.actions {
                    if profile_grant_authority_rule(action)?.is_some_and(|rule| {
                        rule.scope_binding == "grant.resource_exact_installation_effective_scope"
                    }) && source.is_none()
                    {
                        return Err(conflict("grant_exceeds_issuer_authority"));
                    }
                }
            }
            AppletGrantInstallation::Installing(id) => {
                crate::applet_current_states::retain_installation_grant_source(
                    conn,
                    &event_realm_id,
                    &value,
                    id,
                )
                .await?
            }
        }
    }
    let value = serde_json::to_value(&value).map_err(PersistenceError::database)?;
    sql_query(
        "INSERT INTO capability_grant_current_states \
         (realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,\
          current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
         ON CONFLICT(realm_id,grant_id) DO UPDATE SET \
           status=EXCLUDED.status,current_event_id=EXCLUDED.current_event_id, \
           current_commit_id=EXCLUDED.current_commit_id, \
           current_stream_ref=EXCLUDED.current_stream_ref, \
           current_stream_position=EXCLUDED.current_stream_position, \
           value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(grant_id.as_str())
    .bind::<Text, _>(status.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Jsonb, _>(&stream_ref)
    .bind::<BigInt, _>(stream_position)
    .bind::<Jsonb, _>(&value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

#[async_trait]
impl CapabilityGrantCurrentStateStore for PgCapabilityGrantCurrentStateStore {
    async fn get(
        &self,
        realm_id: &RealmId,
        grant_id: &GrantId,
    ) -> PersistenceResult<Option<CapabilityGrantCurrentStateRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value \
             FROM capability_grant_current_states WHERE realm_id=$1 AND grant_id=$2",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(grant_id.as_str())
        .get_result::<CapabilityGrantCurrentStateReadRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(decode_row)
        .transpose()
    }

    async fn snapshot_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> PersistenceResult<Vec<CapabilityGrantCurrentStateRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value \
             FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id ASC",
        )
        .bind::<Text, _>(realm_id.as_str())
        .load::<CapabilityGrantCurrentStateReadRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .filter(|row| !row.retired())
        .map(decode_row)
        .collect()
    }

    async fn snapshot_all(&self) -> PersistenceResult<Vec<CapabilityGrantCurrentStateRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value \
             FROM capability_grant_current_states ORDER BY realm_id ASC,grant_id ASC",
        )
        .load::<CapabilityGrantCurrentStateReadRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .filter(|row| !row.retired())
        .map(decode_row)
        .collect()
    }

    async fn active_for_subject(
        &self,
        subject: &ActorId,
    ) -> PersistenceResult<Vec<CapabilityGrantCurrentStateRecord>> {
        let subject = serde_json::to_value(subject).map_err(PersistenceError::database)?;
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value \
             FROM capability_grant_current_states WHERE status='active' AND value->'subject'=$1 \
             ORDER BY realm_id ASC,grant_id ASC",
        )
        .bind::<Jsonb, _>(&subject)
        .load::<CapabilityGrantCurrentStateReadRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .filter(|row| !row.retired())
        .map(decode_row)
        .collect()
    }

    async fn actor_authorization(
        &self,
        realm_id: &RealmId,
        actor: &ActorId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<ActorRealmAuthorization> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<ActorRealmAuthorization, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
                conn, realm_id, actor,
            )
            .await?;
            let mut authorization = cut
                .bounded_actor_authorization_in_connection(conn, at)
                .await?;
            authorization.message_create_gate_open = cut.require_open_business_mutation().is_ok()
                && cut
                    .require_governed_member(&arkret_wire::EventKind::MessageCreate)
                    .is_ok();
            Ok(authorization)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn home_content_queries(
        &self,
        request: &coland_storage::AgentSessionAuthorityRequest,
    ) -> PersistenceResult<Option<coland_storage::HomeContentQueries>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(crate::agent_session_authority::home_content_queries(
                conn,
                request,
                arkret_canonical::Timestamp::now(),
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn governed_agent_content_intent(
        &self,
        request: &arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinBootstrapRequestBody,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        arkret_models_kernel::governance::realm_join_intake::OwnedAgentContentResponseBody,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(
                crate::realm_authorization_cut::governed_content_intent(conn, request, governor)
                    .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn agent_session_authority(
        &self,
        request: &coland_storage::AgentSessionAuthorityRequest,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AgentSessionAuthorityView> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(crate::agent_session_authority::read(conn, request, at).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn seed_test_realm_root(
        &self,
        realm_id: &RealmId,
        controller: &ActorId,
    ) -> PersistenceResult<()> {
        let authority_event_ref = EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(format!("fixture-root:{realm_id}").as_bytes()),
        );
        let commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("fixture-root-commit:{realm_id}").as_bytes(),
        ));
        let controller = serde_json::to_value(controller).map_err(PersistenceError::database)?;
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "INSERT INTO realm_authority_root_current_states \
             (realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref,\
              current_commit_id,current_stream_position,updated_at) \
             VALUES($1,$2,0,0,$3,$4,0,now()) \
             ON CONFLICT(realm_id) DO UPDATE SET controller_actor_id=EXCLUDED.controller_actor_id",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Jsonb, _>(&controller)
        .bind::<Text, _>(authority_event_ref.as_str())
        .bind::<Text, _>(commit_id.as_str())
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn seed_test_grant(
        &self,
        grant: &coland_storage::TestCapabilityGrant,
    ) -> PersistenceResult<GrantId> {
        let mut conn = crate::pg_db(&self.pool);
        let root = sql_query(
            "SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,\
             authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1",
        )
        .bind::<Text, _>(grant.realm_id.as_str())
        .get_result::<RealmAuthorityRootReadRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)
        .and_then(decode_authority_root)?;
        let event_id = EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(uuid::Uuid::new_v4().as_bytes()),
        );
        let grant_id = GrantId::from_event_id(&event_id);
        let commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            event_id.as_str().as_bytes(),
        ));
        let root_ref = IssuerAuthorityRef::RealmRoot {
            realm_id: grant.realm_id.clone(),
            authority_event_ref: root.authority_event_ref.clone(),
            authority_generation: root.authority_generation,
        };
        let value = CapabilityGrant {
            extensions: Default::default(),
            id: grant_id.clone(),
            schema: arkret_wire::SchemaId::CAPABILITY_V1.to_owned(),
            realm_id: Some(grant.realm_id.clone()),
            issuer_id: root.controller_actor_id.clone(),
            subject: CapabilitySubject::Actor(grant.subject.clone()),
            actions: grant.actions.clone(),
            resources: grant.resources.clone(),
            constraints: grant.constraints.clone().into(),
            issuer_authority_refs: vec![root_ref],
            authority_depth: 1,
            authority_root_ref: AuthorityRootRef::RealmRoot {
                realm_id: grant.realm_id.clone(),
                authority_event_ref: root.authority_event_ref,
                authority_generation: root.authority_generation,
            },
            issued_at: arkret_canonical::Timestamp::now(),
            status: CapabilityGrantStatus::Active,
            updated_by: None,
            updated_at: None,
            revoked_by: None,
            revoked_at: None,
        };
        let value = serde_json::to_value(&value).map_err(PersistenceError::database)?;
        let stream_ref = serde_json::to_value(StreamRef::Realm {
            realm_id: grant.realm_id.clone(),
        })
        .map_err(PersistenceError::database)?;
        sql_query(
            "INSERT INTO capability_grant_current_states \
             (realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,\
              current_stream_position,value,updated_at) \
             VALUES($1,$2,'active',$3,$4,$5,0,$6,now())",
        )
        .bind::<Text, _>(grant.realm_id.as_str())
        .bind::<Text, _>(grant_id.as_str())
        .bind::<Text, _>(event_id.as_str())
        .bind::<Text, _>(commit_id.as_str())
        .bind::<Jsonb, _>(&stream_ref)
        .bind::<Jsonb, _>(&value)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(grant_id)
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn seed_test_grant_status(
        &self,
        realm_id: &RealmId,
        grant_id: &GrantId,
        status: CapabilityGrantCurrentStatus,
    ) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "UPDATE capability_grant_current_states \
             SET status=$3,value=jsonb_set(value,'{status}',to_jsonb($3::text)) \
             WHERE realm_id=$1 AND grant_id=$2",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(grant_id.as_str())
        .bind::<Text, _>(status.as_str())
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::WireResourceSelector;
    use coland_storage::resource_selector_covers;

    use super::*;

    const REALM_ID: &str = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru";
    const GRANT_ID: &str = "ak:grant:AcFfzgdHkT6eFkto1gjLaKniVuMXx9sD0GKQwk8BXykz";
    const COMMIT_ID: &str = "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4";

    fn selector(value: serde_json::Value) -> WireResourceSelector {
        serde_json::from_value(value).expect("valid selector")
    }

    fn owned_body() -> arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody
    {
        let controller = arkret_wire::AccountId::new(
            "ak:did_core:web:controller.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        );
        let agent = arkret_wire::AccountId::new(
            "ak:did_core:web:agent.example".parse().unwrap(),
            controller.station_id.clone(),
        );
        serde_json::from_value(serde_json::json!({
            "schema":"ak.schema.capability.v1", "realm_id":REALM_ID,
            "issuer_actor_id":ActorId::account(controller.clone()), "subject":ActorId::account(agent),
            "actions":["ak.message.create"], "resources":[{"kind":"realm","realm_id":REALM_ID}],
            "constraints":[{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0,"authority_regrant_allowed":false}],
            "issuer_authority_refs":[{"kind":"owned_agent","realm_id":REALM_ID,
                "controller_account_id":controller,
                "controller_join_event_id":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[61;32]),
                "agent_join_event_id":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[62;32])}],
            "issued_at":"2026-10-12T00:00:00.000Z"
        })).unwrap()
    }

    #[test]
    fn owned_materializer_derives_exact_terminal_root_and_preserves_constraints() {
        let body = owned_body();
        let root = owned_authority_root(&body).unwrap().unwrap();
        let IssuerAuthorityRef::OwnedAgent {
            realm_id,
            controller_account_id,
            controller_join_event_id,
            agent_join_event_id,
        } = &body.issuer_authority_refs[0]
        else {
            unreachable!()
        };
        assert_eq!(
            root,
            AuthorityRootRef::OwnedAgent {
                realm_id: realm_id.clone(),
                controller_account_id: controller_account_id.clone(),
                controller_join_event_id: controller_join_event_id.clone(),
                agent_join_event_id: agent_join_event_id.clone(),
            }
        );
        let grant = materialized_grant(realm_id, GRANT_ID.parse().unwrap(), body.clone(), 1, root);
        assert_eq!(grant.authority_depth, 1);
        assert_eq!(grant.issuer_authority_refs, body.issuer_authority_refs);
        assert_eq!(grant.constraints, body.constraints);
        assert_eq!(
            serde_json::to_value(&grant.subject).unwrap(),
            serde_json::to_value(&body.subject).unwrap()
        );
        assert_eq!(grant.status, CapabilityGrantStatus::Active);
    }

    #[test]
    fn owned_materializer_rejects_admin_service_unknown_and_mixed_sources() {
        let mut body = owned_body();
        for action in [
            "ak.event.read",
            "ak.message.create",
            "ak.message.redact.own",
            "ak.message.revise.own",
            "ak.object.read",
            "ak.object.read_content",
            "ak.object.read_history",
            "ak.object.read_metadata",
            "ak.reaction.add",
            "ak.reaction.remove",
            "ak.strand.read",
        ] {
            body.actions = vec![action.to_owned()];
            assert!(owned_authority_root(&body).unwrap().is_some(), "{action}");
        }
        for action in [
            "ak.capability.grant",
            "ak.agent.key.authorize",
            "ak.message.redact.any",
            "ak.admin",
            "ak.self.events.command.submit.v1",
            "ak.unknown",
        ] {
            body.actions = vec![action.to_owned()];
            assert!(owned_authority_root(&body).is_err(), "{action}");
        }
        body = owned_body();
        body.issuer_authority_refs.push(IssuerAuthorityRef::Grant {
            grant_id: GRANT_ID.parse().unwrap(),
        });
        assert!(owned_authority_root(&body).is_err());
        body = owned_body();
        body.constraints.make_present().clear();
        assert!(owned_authority_root(&body).is_err());
        body = owned_body();
        body.issuer_id = ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:controller.example".parse().unwrap(),
            "ak:did_core:web:other-station.example".parse().unwrap(),
        ));
        assert!(owned_authority_root(&body).is_err());
    }

    #[test]
    fn owned_parent_cannot_regrant_even_with_forged_control_or_only_owned_root() {
        let body = owned_body();
        let root = owned_authority_root(&body).unwrap().unwrap();
        let realm = body.realm_id.as_ref().unwrap();
        let mut parent =
            materialized_grant(realm, GRANT_ID.parse().unwrap(), body.clone(), 1, root);
        parent.constraints.make_present()[0].max_authority_depth = Some(4);
        parent.constraints.make_present()[0].authority_regrant_allowed = Some(true);
        let refusal = require_delegable_parent(&parent).unwrap_err();
        assert_eq!(
            refusal.conflict_code(),
            Some(coland_storage::ConflictCode::AuthorityRegrantDenied)
        );
        assert!(refusal.to_string().contains("authority_regrant_denied"));
        parent.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
            grant_id: GrantId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [63; 32],
            )),
        }];
        let refusal = require_delegable_parent(&parent).unwrap_err();
        assert_eq!(
            refusal.conflict_code(),
            Some(coland_storage::ConflictCode::AuthorityRegrantDenied)
        );
        assert!(refusal.to_string().contains("authority_regrant_denied"));
    }

    #[test]
    fn durable_ceiling_selector_match_is_narrowing_only() {
        let realm = selector(serde_json::json!({"kind":"realm","realm_id":REALM_ID}));
        let exact_realm = selector(serde_json::json!({"kind":"realm","realm_id":REALM_ID}));
        let other_realm = selector(serde_json::json!({
            "kind":"realm",
            "realm_id":"ak:realm:ASm71QhtF54BxHBvRFcIhmLfPFYTrXhTcLnVAEMmqZ5t"
        }));
        assert!(resource_selector_covers(&realm, &exact_realm));
        assert!(!resource_selector_covers(&realm, &other_realm));

        let any_strand = selector(serde_json::json!({"kind":"strand","realm_id":REALM_ID}));
        let exact_strand = selector(serde_json::json!({
            "kind":"strand",
            "realm_id":REALM_ID,
            // A Strand id retypes its creating Event's id.
            "strand_id":arkret_wire::StrandId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x51; 32],
            )),
        }));
        assert!(resource_selector_covers(&any_strand, &exact_strand));
        assert!(!resource_selector_covers(&exact_strand, &any_strand));
    }

    fn row(status: &str) -> CapabilityGrantCurrentStateReadRow {
        CapabilityGrantCurrentStateReadRow {
            realm_id: REALM_ID.to_owned(),
            grant_id: GRANT_ID.to_owned(),
            status: status.to_owned(),
            current_event_id: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x44; 32],
            )
            .to_string(),
            current_commit_id: COMMIT_ID.to_owned(),
            current_stream_ref: serde_json::json!({"kind":"realm","realm_id":REALM_ID}),
            current_stream_position: 7,
            value: grant_value(status),
        }
    }

    fn grant_value(status: &str) -> serde_json::Value {
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:reader.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        serde_json::json!({
            "id": GRANT_ID,
            "schema": "ak.schema.capability.v1",
            "realm_id": REALM_ID,
            "issuer_actor_id": actor,
            "subject": actor,
            "actions": ["ak.message.create"],
            "resources": [{"kind":"realm", "realm_id":REALM_ID}],
            "issuer_authority_refs": [{
                "kind":"grant",
                "grant_id":"ak:grant:AU1_A5a8MMz_OdxEleQlWPFn-ljdJteaJv3ZZ9APkcrZ"
            }],
            "authority_depth": 2,
            "authority_root_ref": {
                "kind":"realm_root",
                "realm_id":REALM_ID,
                "authority_event_id":EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x55; 32],
                ),
                "authority_generation":"0"
            },
            "issued_at": "2026-09-21T00:00:00.000Z",
            "status": status
        })
    }

    fn rooted_candidate() -> (CapabilityGrant, RealmAuthorityRootCurrent) {
        let mut grant: CapabilityGrant = serde_json::from_value(grant_value("active")).unwrap();
        grant.issuer_id = ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:owner.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ));
        grant.actions = vec![
            arkret_wire::CapabilityActionId::CALL_RECORD.into(),
            arkret_wire::CapabilityActionId::CALL_JOIN.into(),
        ];
        grant.authority_depth = 1;
        let root = RealmAuthorityRootCurrent {
            realm_id: REALM_ID.parse().unwrap(),
            controller_actor_id: grant.issuer_id.clone(),
            controller_epoch: 0,
            authority_generation: 0,
            authority_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x55; 32],
            ),
        };
        grant.issuer_authority_refs = vec![IssuerAuthorityRef::RealmRoot {
            realm_id: root.realm_id.clone(),
            authority_event_ref: root.authority_event_ref.clone(),
            authority_generation: root.authority_generation,
        }];
        (grant, root)
    }

    fn temporal_constraint(
        effect: GrantConstraintEffect,
        action: Option<&str>,
        from: Option<&str>,
        until: Option<&str>,
    ) -> arkret_models_kernel::governance::grant_constraint::GrantConstraint {
        let mut constraint =
            arkret_models_kernel::governance::grant_constraint::GrantConstraint::new(
                GrantConstraintKind::Temporal,
                effect,
            );
        constraint.applies_to_actions = action.into_iter().map(str::to_owned).collect();
        constraint.not_before = from.map(|value| value.parse().unwrap());
        constraint.expires_at = until.map(|value| value.parse().unwrap());
        constraint
    }

    #[test]
    fn candidate_lifetime_only_uses_independent_global_allow_windows() {
        let (mut grant, _) = rooted_candidate();
        let at = "2026-10-17T00:00:00.000Z".parse().unwrap();
        let future = "2026-10-17T00:10:00.000Z";
        let past = "2026-10-16T23:50:00.000Z";
        for effect in [
            GrantConstraintEffect::Allow,
            GrantConstraintEffect::Deny,
            GrantConstraintEffect::Quarantine,
            GrantConstraintEffect::RequireReview,
        ] {
            grant.constraints = vec![temporal_constraint(
                effect,
                Some(arkret_wire::CapabilityActionId::CALL_JOIN),
                Some(future),
                None,
            )]
            .into();
            assert!(grant_is_active_at(&grant, at));
            grant.constraints.make_present()[0].not_before = None;
            grant.constraints.make_present()[0].expires_at = Some(past.parse().unwrap());
            assert!(grant_is_active_at(&grant, at));
        }
        for effect in [
            GrantConstraintEffect::Deny,
            GrantConstraintEffect::Quarantine,
            GrantConstraintEffect::RequireReview,
        ] {
            grant.constraints = vec![temporal_constraint(effect, None, Some(future), None)].into();
            assert!(grant_is_active_at(&grant, at));
        }
        let mut recurring =
            temporal_constraint(GrantConstraintEffect::Allow, None, Some(future), None);
        recurring.recurrence = Some(
            arkret_models_kernel::governance::grant_constraint::GrantConstraintRecurrence {
                frequency: Some(arkret_models_kernel::governance::grant_constraint::GrantConstraintRecurrenceFrequency::Daily),
                timezone: Some("UTC".into()),
                ..Default::default()
            },
        );
        grant.constraints = vec![recurring].into();
        assert!(grant_is_active_at(&grant, at));

        grant.constraints = vec![temporal_constraint(
            GrantConstraintEffect::Allow,
            None,
            Some(future),
            None,
        )]
        .into();
        assert!(!grant_is_active_at(&grant, at));
        grant.constraints.make_present()[0].not_before = Some(at);
        grant.constraints.make_present()[0].expires_at = Some(future.parse().unwrap());
        assert!(grant_is_active_at(&grant, at));
        assert!(!grant_is_active_at(&grant, future.parse().unwrap()));
        grant.status = CapabilityGrantStatus::Revoked;
        assert!(!grant_is_active_at(&grant, at));
    }

    #[test]
    fn unrelated_future_allow_cannot_mask_current_refusals() {
        use coland_storage::{
            AuthorizationOperation, GrantEvaluation, OperationFacts, evaluate_grants,
        };

        let at = "2026-10-17T00:00:00.000Z".parse().unwrap();
        for (effect, expected) in [
            (GrantConstraintEffect::Deny, 0),
            (GrantConstraintEffect::Quarantine, 1),
            (GrantConstraintEffect::RequireReview, 2),
        ] {
            for (actual_action, masked_action) in [
                (
                    arkret_wire::CapabilityActionId::CALL_RECORD,
                    arkret_wire::CapabilityActionId::CALL_JOIN,
                ),
                (
                    arkret_wire::CapabilityActionId::POLICY_SET,
                    arkret_wire::CapabilityActionId::EVENT_READ,
                ),
            ] {
                let (mut refusal, root) = rooted_candidate();
                refusal.actions = vec![actual_action.into(), masked_action.into()];
                refusal.constraints = vec![
                    temporal_constraint(
                        GrantConstraintEffect::Allow,
                        None,
                        None,
                        Some("2026-10-17T00:30:00.000Z"),
                    ),
                    temporal_constraint(
                        effect,
                        Some(actual_action),
                        Some("2026-10-16T23:50:00.000Z"),
                        None,
                    ),
                    temporal_constraint(
                        GrantConstraintEffect::Allow,
                        Some(masked_action),
                        Some("2026-10-17T00:10:00.000Z"),
                        None,
                    ),
                ]
                .into();
                let mut positive = refusal.clone();
                positive.id = GrantId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x57; 32],
                ));
                positive.actions = vec![actual_action.into()];
                positive.constraints.make_present().truncate(1);
                let rows = BTreeMap::from([
                    (positive.id.clone(), positive.clone()),
                    (refusal.id.clone(), refusal.clone()),
                ]);
                let CapabilitySubject::Actor(actor) = &positive.subject else {
                    unreachable!()
                };
                let target = WireResourceSelector::realm(root.realm_id.clone());
                let facts = OperationFacts::default();
                let operation = AuthorizationOperation {
                    actor,
                    actions: &[actual_action],
                    target: &target,
                    at,
                    facts: &facts,
                };
                assert!(matches!(
                    evaluate_grants(&operation, [&positive]),
                    GrantEvaluation::Allowed(_)
                ));
                let candidates = rows
                    .iter()
                    .filter_map(|(id, grant)| {
                        accepted_grant_is_current(id, &rows, &root, &root.realm_id, at)
                            .unwrap()
                            .then_some(grant)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(candidates.len(), 2);
                match (expected, evaluate_grants(&operation, candidates)) {
                    (0, GrantEvaluation::Denied)
                    | (1, GrantEvaluation::Quarantined)
                    | (2, GrantEvaluation::RequiresReview) => {}
                    (_, other) => panic!(
                        "local {masked_action} allow must not hide {actual_action} refusal: {other:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn candidate_discovery_keeps_parent_global_expiry_and_revocation_fences() {
        let (mut child, root) = rooted_candidate();
        let mut parent = child.clone();
        parent.id = GrantId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x58; 32],
        ));
        parent.subject = CapabilitySubject::Actor(child.issuer_id.clone());
        parent.constraints = vec![temporal_constraint(
            GrantConstraintEffect::Allow,
            None,
            Some("2026-10-16T23:00:00.000Z"),
            Some("2026-10-17T00:10:00.000Z"),
        )]
        .into();
        parent.constraints.make_present().push(
            serde_json::from_value(serde_json::json!({
                "constraint_kind":"authority_control", "effect":"allow",
                "authority_regrant_allowed":true, "max_authority_depth":1
            }))
            .unwrap(),
        );
        child.constraints = vec![
            serde_json::from_value(serde_json::json!({
                "constraint_kind":"authority_control", "effect":"allow",
                "authority_regrant_allowed":false, "max_authority_depth":0
            }))
            .unwrap(),
        ]
        .into();
        child.authority_depth = 2;
        child.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
            grant_id: parent.id.clone(),
        }];
        let mut rows = BTreeMap::from([
            (child.id.clone(), child.clone()),
            (parent.id.clone(), parent.clone()),
        ]);
        let at = "2026-10-17T00:00:00.000Z".parse().unwrap();
        assert!(accepted_grant_is_current(&child.id, &rows, &root, &root.realm_id, at).unwrap());
        assert!(
            !accepted_grant_is_current(
                &child.id,
                &rows,
                &root,
                &root.realm_id,
                "2026-10-17T00:10:00.000Z".parse().unwrap()
            )
            .unwrap()
        );
        rows.get_mut(&parent.id).unwrap().status = CapabilityGrantStatus::Revoked;
        assert!(!accepted_grant_is_current(&child.id, &rows, &root, &root.realm_id, at).unwrap());
        rows.remove(&parent.id);
        assert!(accepted_grant_is_current(&child.id, &rows, &root, &root.realm_id, at).is_err());
    }

    #[test]
    fn accepted_continuity_distinguishes_closed_initial_authority_from_unknown_current() {
        let realm: RealmId = REALM_ID.parse().unwrap();
        let id: GrantId = GRANT_ID.parse().unwrap();
        let at = "2026-10-17T00:00:00.000Z".parse().unwrap();
        let mut grant: CapabilityGrant = serde_json::from_value(grant_value("active")).unwrap();
        let root = RealmAuthorityRootCurrent {
            realm_id: realm.clone(),
            controller_actor_id: grant.issuer_id.clone(),
            controller_epoch: 0,
            authority_generation: 0,
            authority_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x55; 32],
            ),
        };
        grant.actions = vec!["ak.applet.bot.provision".into()];
        grant.subject = CapabilitySubject::Actor(ActorId::service(
            "ak:did_core:web:applet.example".parse().unwrap(),
        ));
        grant.authority_depth = 1;
        assert!(!arkret_policy::owner_may_grant("ak.applet.bot.provision").unwrap());
        grant.issuer_authority_refs = vec![IssuerAuthorityRef::RealmRoot {
            realm_id: realm.clone(),
            authority_event_ref: root.authority_event_ref.clone(),
            authority_generation: 0,
        }];
        let mut grants = BTreeMap::from([(id.clone(), grant.clone())]);
        // Initial issuer qualification is already accepted. Current continuity
        // must neither re-issue nor erase that profile-specific source.
        assert!(accepted_grant_is_current(&id, &grants, &root, &realm, at).unwrap());
        grants.get_mut(&id).unwrap().status = CapabilityGrantStatus::Revoked;
        assert!(!accepted_grant_is_current(&id, &grants, &root, &realm, at).unwrap());
        grants.insert(id.clone(), grant.clone());
        let mut changed_root = root.clone();
        changed_root.authority_generation = 1;
        assert!(!accepted_grant_is_current(&id, &grants, &changed_root, &realm, at).unwrap());
        assert_eq!(
            accepted_grant_is_current(&id, &BTreeMap::new(), &root, &realm, at)
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::TemporarilyUnavailable)
        );
        let missing = GrantId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x56; 32],
        ));
        grants.get_mut(&id).unwrap().issuer_authority_refs =
            vec![IssuerAuthorityRef::Grant { grant_id: missing }];
        assert_eq!(
            accepted_grant_is_current(&id, &grants, &root, &realm, at)
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::TemporarilyUnavailable)
        );
        grants.get_mut(&id).unwrap().issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
            grant_id: id.clone(),
        }];
        assert!(accepted_grant_is_current(&id, &grants, &root, &realm, at).is_err());
    }

    #[test]
    fn reader_returns_value_and_exact_commit_revision_from_one_row() {
        let record = decode_row(row("active")).unwrap();
        assert_eq!(record.status, CapabilityGrantCurrentStatus::Active);
        assert_eq!(record.value.id.as_str(), GRANT_ID);
        assert_eq!(record.revision.commit_id.as_str(), COMMIT_ID);
        assert_eq!(record.revision.stream_position, 7);
    }

    #[test]
    fn reader_rejects_lifecycle_or_identity_drift() {
        let mut lifecycle = row("active");
        lifecycle.value["status"] = serde_json::json!("revoked");
        assert!(matches!(
            decode_row(lifecycle),
            Err(PersistenceError::Database(_))
        ));

        let mut identity = row("active");
        identity.value["realm_id"] =
            serde_json::json!("ak:realm:ASm71QhtF54BxHBvRFcIhmLfPFYTrXhTcLnVAEMmqZ5t");
        assert!(matches!(
            decode_row(identity),
            Err(PersistenceError::Database(_))
        ));
    }

    #[test]
    fn reader_rejects_non_commit_revision_material() {
        let mut invalid_commit = row("active");
        invalid_commit.current_commit_id =
            "ak:event:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4".to_owned();
        assert!(matches!(
            decode_row(invalid_commit),
            Err(PersistenceError::Database(_))
        ));

        let mut negative_position = row("active");
        negative_position.current_stream_position = -1;
        assert!(matches!(
            decode_row(negative_position),
            Err(PersistenceError::Database(_))
        ));
    }
}

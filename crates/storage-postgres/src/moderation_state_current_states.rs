//! The `moderation_state` typed current writer at the accepting StreamCommit cut.
//!
//! `governance/content-moderation.md` §2.6 makes every committed moderation
//! decision, resolution and lift an assertion in the per-target `moderation_state` set:
//! each element is tagged by the accepting Event's `<event_id>:0` dot and
//! carries the complete payload, and neither writer removes an element. The
//! active-decision fold and the queue item status are read-side derivations.
//!
//! A decision uses the signed Realm source stream. Its issuer holds
//! the exact scope's moderation action at the accepting cut.

use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName)]
struct StateRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
}

fn conflict(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::Conflict(detail.into())
}

fn target_not_found() -> PersistenceError {
    PersistenceError::NotFound("moderation target not found".to_owned())
}

fn corrupt(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Internal(format!("stored moderation_state is invalid: {detail}"))
}

/// The canonical `<event_id>:<write_index>` dot of the single registered
/// `moderation_state` write of `event`.
pub(crate) fn assertion_tag(event_id: &arkret_wire::EventId) -> String {
    format!("{event_id}:0")
}

/// The stored assertions of `target_ref`, locked for this transaction.
async fn locked_state(
    conn: &mut AsyncPgConnection,
    realm_id: &str,
    target_ref: &str,
) -> PersistenceResult<Option<StateRow>> {
    diesel::sql_query(
        "SELECT s.value, s.current_commit_id, c.stream_ref \
         FROM moderation_state_current_states s JOIN stream_commits c ON c.commit_id=s.current_commit_id \
         WHERE s.realm_id=$1 AND s.target_ref=$2 FOR UPDATE OF s",
    )
    .bind::<Text, _>(realm_id)
    .bind::<Text, _>(target_ref)
    .get_result::<StateRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)
}

fn assertions(value: &Value) -> PersistenceResult<Vec<Value>> {
    value
        .get("assertions")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| corrupt("value has no assertions"))
}

pub(crate) async fn commit_moderation_state_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::moderation::ModerationReviewResolution;
    use arkret_models_collaboration::exact_current_state::{
        ModerationAssertionValue as Assertion, ModerationStateValue,
    };
    use arkret_wire::{CapabilityActionId as Action, EventKind};
    if !matches!(
        event.kind,
        EventKind::ModerationDecision
            | EventKind::ModerationDecisionLift
            | EventKind::ModerationReviewResolve
    ) {
        return Ok(());
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    arkret_schema::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let stream = crate::scope_access::scoped_event_stream(event)?;
    if commit.stream_ref != stream || commit.event_ref != event.event_id {
        return Err(conflict(
            "moderation_state source stream differs from signed scope",
        ));
    }
    if event.executed_by.is_some() || event.applet_id.is_some() {
        return Err(conflict(
            "moderation decision must be directly authored by its issuer",
        ));
    }
    let before = i64::try_from(commit.stream_position)
        .map_err(|_| conflict("invalid moderation decision stream position"))?;
    let payload = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let assertion: Assertion = serde_json::from_value(payload.clone())
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut required = Vec::new();
    let (issuer, revision) = match (&event.kind, &assertion) {
        (EventKind::ModerationDecision, Assertion::Decision(d)) => {
            required.push(Action::ModerationDecision);
            (Some(&d.issuer_id), None)
        }
        (EventKind::ModerationDecisionLift, Assertion::Lift(l)) => {
            required.push(Action::ModerationDecisionLift);
            (None, Some(&l.expected_commit_id))
        }
        (EventKind::ModerationReviewResolve, Assertion::Resolve(r)) => {
            r.validate().map_err(PersistenceError::wire_validation)?;
            if r.expires_at
                .is_some_and(|expiry| expiry <= commit.committed_at)
            {
                return Err(conflict("moderation replacement expires before acceptance"));
            }
            required.extend([
                Action::ModerationReviewResolve,
                Action::ModerationDecisionLift,
            ]);
            if r.resolution != ModerationReviewResolution::Allow {
                required.push(Action::ModerationDecision);
            }
            (Some(&r.issuer_id), Some(&r.expected_commit_id))
        }
        _ => {
            return Err(conflict(
                "moderation assertion differs from the signed kind",
            ));
        }
    };
    if issuer.is_some_and(|id| id != event.actor_id.signing_principal_id()) {
        return Err(conflict(
            "moderation_actor_mismatch: issuer_id is not the signing issuer",
        ));
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    let realm_id = event_realm_id.as_str();
    let target_ref = assertion.target_ref();
    if !matches!(assertion, Assertion::Lift(_)) {
        crate::scope_access::ensure_scope_target(
            conn,
            &event_realm_id,
            &event.scope_ref,
            target_ref,
            before,
        )
        .await?;
    }
    let current = locked_state(conn, realm_id, target_ref).await?;
    if current
        .as_ref()
        .is_some_and(|row| row.stream_ref != json!(stream))
    {
        return Err(target_not_found());
    }
    let mut entries = match &current {
        Some(row) => assertions(&row.value)?,
        None => Vec::new(),
    };
    if let Some(revision) = revision {
        let row = current.as_ref().ok_or_else(target_not_found)?;
        if revision.as_str() != row.current_commit_id {
            return Err(conflict(
                "cas_conflict: moderation_state moved past the expected revision",
            ));
        }
        let state: ModerationStateValue =
            serde_json::from_value(row.value.clone()).map_err(corrupt)?;
        match &assertion {
            Assertion::Lift(l) => {
                if !matches!(
                    state.active_decision_at(&l.decision_ref, commit.committed_at),
                    Some("hard_deny" | "quarantine")
                ) {
                    return Err(conflict(
                        "failed_precondition: decision_ref names no liftable decision",
                    ));
                }
            }
            Assertion::Resolve(r) => {
                let mut pending = state
                    .assertions
                    .iter()
                    .filter_map(|entry| {
                        let Assertion::Decision(d) = &entry.value else {
                            return None;
                        };
                        let id = entry.tag_id.event_id();
                        (d.target_ref == r.target_ref
                            && d.request_canonical_digest == r.request_canonical_digest
                            && state.active_decision_at(id, commit.committed_at)
                                == Some("require_review"))
                        .then_some(id.as_str())
                    })
                    .collect::<Vec<_>>();
                pending.sort_unstable();
                if !pending
                    .into_iter()
                    .eq(r.decision_refs.iter().map(|id| id.as_str()))
                {
                    return Err(conflict(
                        "failed_precondition: decision_refs differ from the active review set",
                    ));
                }
            }
            Assertion::Decision(_) => unreachable!(),
        }
    }
    // Every referenced review is for this one exact scope, target and
    // candidate. Each required action uses the same locked authority cut.
    let mut approved = Vec::new();
    for action in required {
        approved.extend(
            crate::boxed_future(|| {
                cut.require_moderation_with_approvals(conn, event, commit, prepared, action)
            })
            .await?,
        );
    }
    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        &approved,
        &json!({"moderation_admission":true,"scope_ref":event.scope_ref}),
    )
    .await?;
    let tag = assertion_tag(&event.event_id);
    if entries
        .iter()
        .any(|entry| entry.get("tag_id").and_then(Value::as_str) == Some(tag.as_str()))
    {
        return Err(conflict(
            "duplicate_conflict: moderation assertion already exists",
        ));
    }
    entries.push(json!({"tag_id": tag, "value": payload}));
    entries.sort_by(|left, right| {
        left.get("tag_id")
            .and_then(Value::as_str)
            .cmp(&right.get("tag_id").and_then(Value::as_str))
    });
    let value = json!({"assertions": entries});
    diesel::sql_query(
        "INSERT INTO moderation_state_current_states \
         (realm_id,target_ref,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) \
         ON CONFLICT (realm_id,target_ref) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value, updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(realm_id)
    .bind::<Text, _>(target_ref)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(before)
    .bind::<Jsonb, _>(&value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

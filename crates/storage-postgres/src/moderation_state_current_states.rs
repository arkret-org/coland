//! The `moderation_state` typed current writer at the accepting StreamCommit cut.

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

pub(crate) async fn commit_moderation_state_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    use arkret_models_applet::exact_current_state::{
        ModerationAssertionValue as Assertion, ModerationStateValue,
    };
    use arkret_models_kernel::events_payloads::moderation::ModerationReviewResolution;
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
    arkret_event_draft::validate_event_for_submit(event)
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
    if issuer.is_some_and(|id| Some(id) != event.actor_id.signing_principal_id()) {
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
    if let Some(revision) = revision {
        let row = current.as_ref().ok_or_else(target_not_found)?;
        if revision.as_str() != row.current_commit_id {
            return Err(conflict(
                "cas_conflict: moderation_state moved past the expected revision",
            ));
        }
    }
    let state: ModerationStateValue = current
        .map(|r| serde_json::from_value(r.value))
        .transpose()
        .map_err(corrupt)?
        .unwrap_or_default();
    let next = state
        .apply(&event.event_id, &assertion, commit.committed_at)
        .map_err(|e| conflict(e.to_string()))?;
    let value = serde_json::to_value(next).map_err(corrupt)?;
    let row = json!({"selector":{"kind":"moderation_state","target_ref":target_ref},"revision":{"stream_position":commit.stream_position,"commit_id":commit.commit_id},"value":value});
    if serde_json::to_vec(&row).map_err(corrupt)?.len() > 1_048_576 {
        return Err(conflict("state_entry_limit_exceeded"));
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

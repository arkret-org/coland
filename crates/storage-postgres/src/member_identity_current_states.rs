//! Append-only MemberIdentity assertions at the accepting StreamCommit cut.
//! Inner display proofs and replacement edges are verified by consumers.

use arkret_models_identity::MemberIdentityUpdatePayload;
use arkret_wire::{Event, EventKind, ScopeRef, StreamCommit, StreamRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName)]
struct CurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn invalid(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.into())
}

pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let resolved_event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != EventKind::MemberIdentityUpdate {
        return Ok(());
    }
    let raw = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let payload: MemberIdentityUpdatePayload = serde_json::from_value(raw.clone())
        .map_err(|e| invalid(format!("invalid member identity payload: {e}")))?;
    if payload.member_id != event.actor_id
        || event.executed_by.is_some()
        || !matches!(&event.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &resolved_event_realm_id)
        || !matches!(&commit.stream_ref, StreamRef::Realm { realm_id } if realm_id == &resolved_event_realm_id)
    {
        return Err(invalid(
            "member identity requires its self-authored exact Realm tuple",
        ));
    }
    let member = arkret_canonical::canonical_json_string(&payload.member_id)
        .map_err(PersistenceError::database)?;
    let previous = sql_query("SELECT value,current_commit_id FROM member_identity_updates_current_states WHERE realm_id=$1 AND member_id=$2 AND segment='member_identity' FOR UPDATE")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&member)
        .get_result::<CurrentRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if previous.as_ref().map(|r| r.current_commit_id.as_str())
        != payload.expected_commit_id.as_ref().map(|id| id.as_str())
    {
        return Err(PersistenceError::Conflict(
            "cas_conflict: member identity revision changed".into(),
        ));
    }
    let mut value = previous.map_or_else(|| json!({"assertions": []}), |row| row.value);
    let assertions = value
        .get_mut("assertions")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| invalid("invalid member identity assertion set"))?;
    assertions.push(json!({"tag_id": format!("{}:0", event.event_id), "value": raw}));
    let mut sorted = assertions
        .iter()
        .map(|entry| {
            let dot = serde_json::from_value::<
                arkret_models_kernel::exact_current_state::CanonicalEventDot,
            >(entry["tag_id"].clone())
            .map_err(|_| invalid("member identity current contains an invalid Event dot"))?;
            Ok((dot, entry.clone()))
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    if sorted.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid(
            "member identity current contains duplicate Event dots",
        ));
    }
    *assertions = sorted.into_iter().map(|(_, value)| value).collect();
    sql_query("INSERT INTO member_identity_updates_current_states (realm_id,member_id,segment,current_commit_id,current_stream_position,value,updated_at) VALUES ($1,$2,'member_identity',$3,$4,$5,$6) ON CONFLICT (realm_id,member_id,segment) DO UPDATE SET current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&member)
        .bind::<Text,_>(commit.commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(|_| invalid("invalid stream position"))?)
        .bind::<Jsonb,_>(&value).bind::<Timestamptz,_>(commit.committed_at)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

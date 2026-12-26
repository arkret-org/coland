//! Current complete member identity segment at the accepting StreamCommit.

use arkret_models_identity::MemberIdentityUpdatePayload;
use arkret_wire::{Event, EventKind, ScopeRef, StreamCommit, StreamRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;
fn invalid(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.into())
}

pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != EventKind::MemberIdentityUpdate {
        return Ok(());
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let raw = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let payload: MemberIdentityUpdatePayload = serde_json::from_value(raw.clone())
        .map_err(|e| invalid(format!("invalid member identity payload: {e}")))?;
    if payload.member_id != event.actor_id
        || event.executed_by.is_some()
        || !matches!(&event.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &event_realm_id)
        || !matches!(&commit.stream_ref, StreamRef::Realm { realm_id } if realm_id == &event_realm_id)
    {
        return Err(invalid(
            "member identity requires its self-authored exact Realm tuple",
        ));
    }
    let member = arkret_canonical::canonical_json_string(&payload.member_id)
        .map_err(PersistenceError::database)?;
    payload
        .validate_for_tuple(&event_realm_id, &event.actor_id, payload.segment)
        .map_err(PersistenceError::wire_validation)?;
    let position =
        i64::try_from(commit.stream_position).map_err(|_| invalid("invalid stream position"))?;
    let written=if let Some(expected)=payload.expected_commit_id {
        sql_query("UPDATE member_identity_updates_current_states SET current_commit_id=$3,current_stream_position=$4,value=$5,updated_at=$6 WHERE realm_id=$1 AND member_id=$2 AND segment='member_identity' AND current_commit_id=$7")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&member)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position)
        .bind::<Jsonb,_>(&raw).bind::<Timestamptz,_>(commit.committed_at)
        .bind::<Text,_>(expected.as_str()).execute(conn).await
    }else{
        sql_query("INSERT INTO member_identity_updates_current_states (realm_id,member_id,segment,current_commit_id,current_stream_position,value,updated_at) VALUES ($1,$2,'member_identity',$3,$4,$5,$6) ON CONFLICT (realm_id,member_id,segment) DO NOTHING")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&member)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position)
        .bind::<Jsonb,_>(&raw).bind::<Timestamptz,_>(commit.committed_at)
        .execute(conn).await
    }.map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict(
            "member_identity_state_mismatch: member identity revision changed".into(),
        ));
    }
    Ok(())
}

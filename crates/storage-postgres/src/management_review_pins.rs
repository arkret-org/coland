//! Station-private authorization evidence. SQL maintenance timestamps do not identify a revision.
use arkret_models_collaboration::governance::operation_wire::Policy;
use arkret_wire::{ActorId, RealmId};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Array, BigInt, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde::Serialize;
use serde_json::Value;

use crate::policy_current_states::ManagementPolicyRow;

/// Older private snapshots also stored the SQL write time on these specific
/// current rows. Keep every other key, including timestamps inside signed
/// documents. Leave the original vote/audit material in storage intact.
pub(crate) fn matches_saved(current: &Value, saved: &Value) -> bool {
    if current == saved {
        return true;
    }
    fn strip_write_time(row: &mut Value) {
        if let Some(object) = row.as_object_mut() {
            object.remove("updated_at");
        }
    }
    let mut saved = saved.clone();
    for key in [
        "candidate_membership",
        "interaction",
        "membership",
        "authority_root",
        "policy_bundle",
    ] {
        if let Some(row) = saved.get_mut(key) {
            strip_write_time(row);
        }
    }
    if let Some(rows) = saved
        .get_mut("policy_revisions")
        .and_then(Value::as_array_mut)
    {
        rows.iter_mut().for_each(strip_write_time);
    }
    if let Some(rows) = saved
        .get_mut("grant_revisions")
        .and_then(Value::as_object_mut)
    {
        rows.values_mut().for_each(strip_write_time);
    }
    current == &saved
}

#[derive(QueryableByName, Serialize)]
pub(crate) struct MembershipPin {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    member_id: String,
    #[diesel(sql_type = Text)]
    membership: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName, Serialize)]
pub(crate) struct InteractionPin {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    current_key: String,
    #[diesel(sql_type = Jsonb)]
    agent_account_id: Value,
    #[diesel(sql_type = Text)]
    pub(crate) current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName, Serialize)]
pub(crate) struct AuthorityRootPin {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    controller_actor_id: Value,
    #[diesel(sql_type = BigInt)]
    controller_epoch: i64,
    #[diesel(sql_type = BigInt)]
    authority_generation: i64,
    #[diesel(sql_type = Text)]
    authority_event_ref: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

#[derive(QueryableByName, Serialize)]
pub(crate) struct ActorCurrentPin {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    actor_id: Value,
    #[diesel(sql_type = Jsonb)]
    selector: Value,
    #[diesel(sql_type = Jsonb)]
    source_stream_ref: Value,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName, Serialize)]
pub(crate) struct PolicyBundlePin {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

pub(crate) async fn policy_revisions(
    conn: &mut AsyncPgConnection,
    policies: &[Policy],
) -> PersistenceResult<Vec<ManagementPolicyRow>> {
    let ids = policies
        .iter()
        .map(|policy| policy.id.to_string())
        .collect::<Vec<_>>();
    let revisions: Vec<ManagementPolicyRow> = sql_query("SELECT realm_id, policy_id, current_commit_id, current_stream_position, current_event_id, value FROM policy_current_states WHERE policy_id=ANY($1) ORDER BY policy_id FOR SHARE")
        .bind::<Array<Text>, _>(ids)
        .load(conn)
        .await
        .map_err(PersistenceError::database)?;
    if revisions.len() != policies.len() {
        return Err(PersistenceError::Database(
            "management policy revision is unavailable".into(),
        ));
    }
    Ok(revisions)
}

pub(crate) async fn membership(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    member: &ActorId,
) -> PersistenceResult<Option<MembershipPin>> {
    sql_query("SELECT realm_id, member_id, membership, current_commit_id, current_stream_position, value FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 FOR SHARE")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(member.to_string()).get_result(conn).await.optional().map_err(PersistenceError::database)
}

pub(crate) async fn authority_root(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    lock: bool,
) -> PersistenceResult<AuthorityRootPin> {
    let clause = if lock { " FOR SHARE" } else { "" };
    sql_query(format!("SELECT realm_id, controller_actor_id, controller_epoch, authority_generation, authority_event_ref, current_commit_id, current_stream_position FROM realm_authority_root_current_states WHERE realm_id=$1{clause}"))
        .bind::<Text,_>(realm.as_str()).get_result(conn).await.map_err(PersistenceError::database)
}

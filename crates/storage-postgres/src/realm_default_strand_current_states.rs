//! Default discussion targets in the full Realm settings revision.

use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::Value;

#[derive(diesel::QueryableByName)]
struct TargetRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

#[derive(diesel::QueryableByName)]
struct PresentRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    present: bool,
}

fn conflict(detail: &'static str) -> PersistenceError {
    PersistenceError::Conflict(detail.to_owned())
}

#[derive(diesel::QueryableByName)]
struct ProvedCurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    proved: bool,
}

pub(crate) async fn read_current(
    pool: &crate::PgPool,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
    let mut conn = crate::pg_db(pool);
    let source = crate::object_projection_reads::current_source_sql(
        "r",
        "jsonb_build_object('kind','realm_settings')",
    );
    let row = diesel::sql_query(format!(
        "SELECT r.current_commit_id,r.current_stream_position,r.value, \
         COALESCE({source}=jsonb_build_object('kind','realm','realm_id',r.realm_id),false) AS proved \
         FROM realm_bootstrap_current_states r WHERE r.realm_id=$1 AND r.state_family='realm_settings'"
    ))
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<ProvedCurrentRow>(&mut conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|row| {
        if !row.proved {
            return Err(PersistenceError::Internal(
                "default Strand current has no accepted source cut".to_owned(),
            ));
        }
        Ok(arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmSettings,
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::new(row.current_commit_id)
                    .map_err(PersistenceError::database)?,
                stream_position: u64::try_from(row.current_stream_position)
                    .map_err(PersistenceError::database)?,
            },
            value: row.value,
        })
    })
    .transpose()
}
pub(crate) async fn validate_target(
    conn: &mut AsyncPgConnection,
    event_realm_id: &arkret_wire::RealmId,
    target: Option<&arkret_wire::StrandId>,
) -> PersistenceResult<()> {
    if let Some(target_strand_id) = target {
        let target = diesel::sql_query(
            "SELECT s.value,s.current_stream_position FROM strand_current_states s \
             JOIN stream_commits c ON c.commit_id=s.current_commit_id \
             WHERE s.realm_id=$1 AND s.strand_id=$2 AND NOT EXISTS (SELECT 1 FROM object_redaction_current_states r WHERE r.realm_id=$1 AND r.target_ref=$2) \
               AND c.realm_id=s.realm_id AND c.stream_position=s.current_stream_position \
               AND c.stream_ref->>'kind'='realm' AND c.stream_ref->>'realm_id'=s.realm_id \
             FOR SHARE OF s",
        )
        .bind::<Text, _>(event_realm_id.as_str())
        .bind::<Text, _>(target_strand_id.as_str())
        .get_result::<TargetRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| conflict("default Strand target has no confirmed current result"))?;
        if target.value.get("state") != Some(&Value::String("active".to_owned())) {
            return Err(conflict("default Strand target is not active"));
        }
        // Unsupported structural or terminal writes cannot be inferred from
        // this current row. Materialized lifecycle and progress writes can.
        let changed = diesel::sql_query(
            "SELECT EXISTS ( \
               SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
               WHERE e.realm_id=$1 AND e.state='committed' \
                 AND c.stream_position>$2 \
                 AND (e.kind LIKE 'ak.strand.%' OR (e.kind='ak.redaction' AND e.envelope->'payload'->>'target_ref'=$3)) \
                 AND e.kind NOT IN ('ak.strand.create','ak.strand.update','ak.strand.archive','ak.strand.restore','ak.strand.stage.set','ak.strand.watch.set','ak.strand.move','ak.strand.reorder') \
             ) AS present",
        )
        .bind::<Text, _>(event_realm_id.as_str())
        .bind::<BigInt, _>(target.current_stream_position)
        .bind::<Text, _>(target_strand_id.as_str())
        .get_result::<PresentRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if changed.present {
            return Err(conflict(
                "revision_unavailable: default Strand target has an unprojected successor",
            ));
        }
    }
    Ok(())
}

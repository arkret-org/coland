use arkret_models_collaboration::session_grants::SessionBudgetOperation;
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::{PgPool, pg_conn};

pub(crate) async fn enqueue(
    conn: &mut AsyncPgConnection,
    operation: &SessionBudgetOperation,
) -> PersistenceResult<()> {
    sql_query("INSERT INTO session_budget_outbox(event_id,operation) VALUES ($1,$2)")
        .bind::<Text, _>(operation.event_id.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(operation).map_err(PersistenceError::database)?)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

/// Lease one item without holding a database transaction during network I/O.
pub async fn claim(pool: &PgPool) -> PersistenceResult<Option<SessionBudgetOperation>> {
    #[derive(QueryableByName)]
    struct Pending {
        #[diesel(sql_type=Jsonb)]
        operation: serde_json::Value,
    }
    let mut conn = pg_conn(pool).await?;
    let row = sql_query(
        "UPDATE session_budget_outbox SET next_attempt_at=now()+interval '15 seconds'
        WHERE event_id=(SELECT event_id FROM session_budget_outbox WHERE next_attempt_at<=now()
        ORDER BY next_attempt_at,event_id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING operation",
    )
    .load::<Pending>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .pop();
    row.map(|p| serde_json::from_value(p.operation).map_err(PersistenceError::database))
        .transpose()
}

pub async fn finish(pool: &PgPool, operation: &SessionBudgetOperation) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    sql_query("DELETE FROM session_budget_outbox WHERE event_id=$1 AND operation=$2")
        .bind::<Text, _>(operation.event_id.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(operation).map_err(PersistenceError::database)?)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

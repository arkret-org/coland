use arkret_identity::service_identity::StoredDidCoreIdentity;
use diesel_async::AsyncConnection;

use super::{
    Jsonb, OptionalExtension, PersistenceError, PersistenceResult, PgPool, QueryableByName,
    RunQueryDsl, SINGLETON_ID, ServiceIdentityStore, Text, Value, async_trait, sql_query,
};
pub struct PgServiceIdentityStore {
    pub pool: PgPool,
}
#[derive(QueryableByName)]
struct ServiceIdentityRow {
    #[diesel(sql_type = Jsonb)]
    identity: Value,
}

impl TryFrom<ServiceIdentityRow> for StoredDidCoreIdentity {
    type Error = PersistenceError;

    fn try_from(row: ServiceIdentityRow) -> Result<Self, Self::Error> {
        let identity: StoredDidCoreIdentity = serde_json::from_value(row.identity)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?;
        identity
            .validate()
            .map_err(|error| PersistenceError::Internal(error.to_string()))?;
        Ok(identity)
    }
}
#[async_trait]
impl ServiceIdentityStore for PgServiceIdentityStore {
    async fn get(&self) -> PersistenceResult<Option<StoredDidCoreIdentity>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("SELECT identity FROM service_identity WHERE id = $1")
            .bind::<Text, _>(SINGLETON_ID)
            .get_result::<ServiceIdentityRow>(&mut conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(StoredDidCoreIdentity::try_from)
            .transpose()
    }

    async fn put(&self, identity: StoredDidCoreIdentity) -> PersistenceResult<()> {
        identity
            .validate()
            .map_err(|error| PersistenceError::Internal(error.to_string()))?;
        let value = serde_json::to_value(&identity)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?;
        // Bundle restore may race first provisioning. Never replace another
        // service or roll the accepted head back. The only non-idempotent
        // update here recovers a single already-committed native successor.
        // The BEFORE trigger also writes the inventory Station. Roll it
        // back on a rejected upsert, even when the query affects no row.
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<(), crate::PgTransactionError, _>(async move |conn| {
            let changed = sql_query(
                "INSERT INTO service_identity AS retained (id,identity) VALUES($1,$2)
                 ON CONFLICT(id) DO UPDATE SET identity=EXCLUDED.identity
                 WHERE retained.identity = EXCLUDED.identity
                    OR (retained.identity #>> '{identity,service_id}' = EXCLUDED.identity #>> '{identity,service_id}'
                        AND EXISTS (
                            SELECT 1 FROM webvh_log_events prev
                            JOIN webvh_log_events successor ON successor.sequence = prev.sequence + 1
                            WHERE prev.id = retained.identity #>> '{identity,log_head_digest}'
                              AND successor.id = EXCLUDED.identity #>> '{identity,log_head_digest}'
                              AND successor.did = EXCLUDED.identity #>> '{identity,did}'
                              AND successor.operation->'state' = EXCLUDED.identity->'did_document'
                        ))",
            )
            .bind::<Text, _>(SINGLETON_ID)
            .bind::<Jsonb, _>(&value)
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
            if changed == 0 {
                return Err(PersistenceError::Conflict("conflicting Station identity or stale WebVH head".into()).into());
            }
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }
}

use arkret_models_crypto::SecurityTransaction;
use arkret_wire::{DidCoreId, TransactionId};

use super::{
    AsyncConnection, AsyncPgConnection, Binary, DeviceRevokeWrite, Jsonb, Nullable,
    OptionalExtension, PersistenceError, PersistenceResult, PgPool, PgTransactionError,
    QueryableByName, RecoveryUnitCommitWrite, RunQueryDsl, SecurityTransactionRecord,
    SecurityTransactionStore, Text, Timestamptz, Uuid, Value, async_trait, ids, pg_conn, sql_query,
    sql_types,
};

mod agent_recovery_episode;
mod content_recovery_preparation;
pub(crate) use agent_recovery_episode::retain_replacement;
mod content_recovery_source;
pub(crate) mod federated_rekey;
pub(crate) mod local_rekey;
pub(crate) mod personal_rekey;
mod recovery_census_cut;
pub(crate) mod recovery_checkpoint;
mod recovery_cleanup;
mod recovery_inventory;
mod recovery_predecessor;
mod recovery_scope_cleanup;
pub(crate) use recovery_scope_cleanup::verify_original_retirement;
mod recovery_unit;
pub(crate) mod rekey_exclusions;
mod replacement_freshness;
mod revoke_unit;

pub struct PgSecurityTransactionStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct SecurityTransactionRow {
    #[diesel(sql_type = sql_types::Uuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    principal_id: DidCoreId,
    #[diesel(sql_type = Text)]
    station_id: DidCoreId,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Nullable<Jsonb>)]
    recovery_completion: Option<Value>,
    #[diesel(sql_type = Binary)]
    canonical_request: Vec<u8>,
}

impl TryFrom<SecurityTransactionRow> for SecurityTransactionRecord {
    type Error = PersistenceError;
    fn try_from(row: SecurityTransactionRow) -> Result<Self, Self::Error> {
        let missing =
            |name: &str| PersistenceError::Internal(format!("stored Recovery missing {name}"));
        let transaction_id = TransactionId::new(ids::format_typed_uuid("transaction", &row.id))
            .map_err(|e| PersistenceError::Internal(e.to_string()))?;
        let account_id = arkret_wire::AccountId::new(row.principal_id, row.station_id);
        let resource = match row.kind.as_str() {
            "recovery" => {
                let completed: arkret_models_crypto::RecoveryTransactionCompletion = parse_stored(
                    "recovery_completion",
                    row.recovery_completion
                        .ok_or_else(|| missing("recovery_completion"))?,
                )?;
                if completed.transaction_id != transaction_id
                    || completed.account_id != account_id
                    || completed.created_at != row.created_at
                {
                    return Err(PersistenceError::Internal(
                        "stored Recovery identity differs from its immutable closure".into(),
                    ));
                }
                SecurityTransaction::Recovery(completed)
            }
            _ => {
                return Err(PersistenceError::Internal(
                    "stored security transaction has unknown branch".into(),
                ));
            }
        };
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::Internal(error.to_string()))?;
        Ok(Self {
            canonical_request: row.canonical_request,
            resource,
        })
    }
}

fn parse_stored<T: serde::de::DeserializeOwned>(name: &str, value: Value) -> PersistenceResult<T> {
    serde_json::from_value(value).map_err(|error| {
        PersistenceError::Internal(format!(
            "stored security transaction {name} is invalid: {error}"
        ))
    })
}

const COLUMNS: &str =
    "id, kind, principal_id, station_id, created_at, recovery_completion, canonical_request";

async fn lock_transaction_identity(
    conn: &mut AsyncPgConnection,
    transaction_id: &str,
) -> Result<(), PgTransactionError> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!("security-transaction:{transaction_id}"))
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

async fn require_transaction_owner(
    conn: &mut AsyncPgConnection,
    transaction_id: &str,
    expected: &arkret_wire::AccountId,
) -> PersistenceResult<()> {
    let transaction_uuid = ids::parse_typed_uuid(transaction_id, "transaction")
        .ok_or_else(|| PersistenceError::SchemaViolation("malformed transaction_id".into()))?;
    let row = sql_query("SELECT jsonb_build_object('principal_id',principal_id,'station_id',station_id) AS payload FROM security_transactions WHERE id=$1")
        .bind::<sql_types::Uuid,_>(transaction_uuid)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()
        .map_err(PersistenceError::database)?;
    if let Some(row) = row {
        let actual: arkret_wire::AccountId =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        if &actual != expected {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: security transaction identity belongs to another Account"
                    .into(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn load_one(
    conn: &mut AsyncPgConnection,
    transaction_id: &str,
    for_update: bool,
) -> PersistenceResult<Option<SecurityTransactionRecord>> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let transaction_uuid =
        ids::parse_typed_uuid(transaction_id, "transaction").ok_or_else(|| {
            PersistenceError::SchemaViolation(format!(
                "malformed transaction_id `{transaction_id}`"
            ))
        })?;
    let owner = if for_update {
        let owner = sql_query("SELECT jsonb_build_object('principal_id',principal_id,'station_id',station_id) AS payload FROM security_transactions WHERE id=$1")
            .bind::<sql_types::Uuid,_>(transaction_uuid).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let account: arkret_wire::AccountId =
            serde_json::from_value(owner.payload).map_err(PersistenceError::database)?;
        crate::pcr_private_authority::require_active_account_owner(conn, &account).await?;
        Some(account)
    } else {
        None
    };
    let record = sql_query(format!(
        "SELECT {COLUMNS} FROM security_transactions WHERE id = $1 AND canonical_request IS NOT NULL{lock}"
    ))
    .bind::<sql_types::Uuid, _>(transaction_uuid)
    .get_result::<SecurityTransactionRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(SecurityTransactionRecord::try_from)
    .transpose()?;
    if let (Some(owner), Some(record)) = (&owner, &record)
        && record.resource.account_id() != owner
    {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: security transaction changed its immutable Account owner".into(),
        ));
    }
    Ok(record)
}

async fn insert_one(
    conn: &mut AsyncPgConnection,
    record: &SecurityTransactionRecord,
) -> PersistenceResult<()> {
    crate::pcr_private_authority::require_active_account_owner(conn, record.resource.account_id())
        .await?;
    let resource = &record.resource;

    let SecurityTransaction::Recovery(completion) = resource;
    sql_query("INSERT INTO security_transactions (id,kind,principal_id,station_id,created_at,recovery_completion,canonical_request) VALUES ($1,'recovery',$2,$3,$4,$5,$6)")
        .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(resource.transaction_id().as_str()))
        .bind::<Text,_>(resource.account_id().principal_id.as_str())
        .bind::<Text,_>(resource.account_id().station_id.as_str())
        .bind::<Timestamptz,_>(completion.created_at)
        .bind::<Jsonb,_>(serde_json::to_value(completion).map_err(PersistenceError::database)?)
        .bind::<Binary,_>(&record.canonical_request).execute(conn).await.map(|_|()).map_err(PersistenceError::database)
}

#[async_trait]
impl SecurityTransactionStore for PgSecurityTransactionStore {
    async fn reconcile_peer_recovery_scope(
        &self,
        source: &arkret_models_kernel::content_history::ContentRecoveryScopeCleanupSource,
        caller: &arkret_wire::DidCoreId,
        governor: &coland_storage::RecoveryScopeCleanupGovernor<'_>,
    ) -> PersistenceResult<arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody> {
        recovery_scope_cleanup::governor::reconcile(&self.pool, source, caller, governor).await
    }

    async fn accept_recovery_scope_cleanup(
        &self,
        reader: coland_storage::RecoveryScopeCleanupReader<'_>,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
        delivery: &coland_storage::RecoveryScopeCleanupDelivery<'_>,
    ) -> PersistenceResult<coland_storage::RecoveryScopeCleanupAdmission> {
        recovery_scope_cleanup::reserve(&self.pool, reader, request, None, Some(delivery)).await
    }

    async fn reserve_recovery_scope_cleanup(
        &self,
        reader: coland_storage::RecoveryScopeCleanupReader<'_>,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
        issuer: Option<&coland_storage::RecoveryScopeCleanupIssuer<'_>>,
    ) -> PersistenceResult<coland_storage::RecoveryScopeCleanupAdmission> {
        recovery_scope_cleanup::reserve(&self.pool, reader, request, issuer, None).await
    }

    async fn prepare_content_recoveries(
        &self,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<usize> {
        recovery_inventory::sweep(&self.pool, service).await
    }

    async fn read_content_inventory(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        authorization: &arkret_wire::EventId,
        reference: &arkret_wire::BlobRef,
    ) -> PersistenceResult<coland_storage::HumanPcrHistoryRead<Vec<u8>>> {
        recovery_inventory::read(&self.pool, reader, authorization, reference).await
    }

    async fn agent_cleanup_handoff(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        coland_storage::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    > {
        agent_recovery_episode::preparation_for_operation(
            &self.pool,
            input,
            authorization,
            arkret_wire::ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
        )
        .await
    }

    async fn agent_content_recovery_preparation(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        coland_storage::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    > {
        agent_recovery_episode::preparation(&self.pool, input, authorization).await
    }

    async fn agent_content_recovery_inventory(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        authorization: &arkret_wire::EventId,
        reference: &arkret_wire::BlobRef,
        head: bool,
    ) -> PersistenceResult<coland_storage::HumanPcrHistoryRead<Vec<u8>>> {
        agent_recovery_episode::inventory(&self.pool, input, authorization, reference, head).await
    }

    async fn human_content_recovery_preparation(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        coland_storage::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    > {
        content_recovery_preparation::read(&self.pool, reader, authorization).await
    }
    async fn human_content_recovery_source(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
    ) -> PersistenceResult<arkret_wire::RecoveryCompletionAttestation> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            content_recovery_source::qualify_in_connection(conn, reader)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn erase_superseded_series(
        &self,
        write: coland_storage::SeriesEraseWrite,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            revoke_unit::erase_superseded_series(conn, write).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn commit_device_revoke(
        &self,
        write: DeviceRevokeWrite,
    ) -> PersistenceResult<arkret_wire::StreamCommit> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            revoke_unit::commit_device_revoke_in_connection(conn, write).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn commit_recovery_unit(
        &self,
        write: RecoveryUnitCommitWrite,
    ) -> PersistenceResult<SecurityTransactionRecord> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            recovery_unit::commit_recovery_unit_in_connection(conn, write).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn get(
        &self,
        transaction_id: &str,
    ) -> PersistenceResult<Option<SecurityTransactionRecord>> {
        let mut conn = pg_conn(&self.pool).await?;
        let id = transaction_id.to_owned();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let Some(record) = load_one(conn, &id, true).await? else {
                return Ok(None);
            };
            Ok(Some(record))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

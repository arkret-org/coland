//! Exact signed Realm snapshots issued to one authenticated Account.
//!
//! Issuance is separate from handoff snapshots: a handoff's private full
//! manifest must never become readable merely because its ID is known.
//! The caller must prove same-cut account disclosure before calling `issue`.

pub(crate) mod owner;

use super::{
    AsyncConnection, AsyncPgConnection, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, Timestamptz,
    Value, pg_conn, sql_query,
};

/// SQLSTATE 40001 aborts the whole snapshot-cut transaction. It can arise
/// from a governing-row change or concurrent refresh of an unchanged issued
/// object, so it does not establish that a handoff occurred.
pub(crate) fn snapshot_cut_error(error: impl Into<horme::Error>) -> PersistenceError {
    crate::persistence_query_error(error)
}

fn snapshot_write_error(stage: &'static str, error: horme::Error) -> PersistenceError {
    if matches!(
        &error,
        horme::Error::Query(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::SerializationFailure,
            _,
        ))
    ) {
        tracing::warn!(
            operation_stage = stage,
            database_error_kind = "serialization_failure",
            "snapshot issuance write lost a concurrent transaction race",
        );
    }
    snapshot_cut_error(error)
}

/// [`snapshot_cut_error`] for a whole snapshot-cut transaction.
pub(crate) fn snapshot_transaction_error(error: PgTransactionError) -> PersistenceError {
    match error {
        PgTransactionError::Diesel(error) => snapshot_cut_error(error),
        PgTransactionError::MlsApprovalShortfall(error) | PgTransactionError::Storage(error) => {
            error
        }
    }
}

/// Session locks precede BEGIN so a waiting issuer establishes a fresh MVCC
/// cut. Cancellation must discard the connection, never pool a locked session.
pub(crate) struct SnapshotIssuanceConnection {
    connection: Option<diesel_async::pooled_connection::deadpool::Object<AsyncPgConnection>>,
    realm_lock: String,
    endpoint_locks: SnapshotEndpointLocks,
    runtime: tokio::runtime::Handle,
    tls: crate::pg_tls::PgMakeTlsConnect,
}

#[derive(QueryableByName)]
struct EndpointLockRow {
    #[diesel(sql_type = super::Bool)]
    acquired: bool,
    #[diesel(sql_type = diesel::sql_types::Integer)]
    backend: i32,
}

#[derive(QueryableByName)]
struct SessionUnlockRow {
    #[diesel(sql_type = super::Bool)]
    released: bool,
}

/// Borrowed only alongside the issuing connection. A late transaction
/// lock cannot refresh the snapshot of a REPEATABLE READ transaction.
pub(crate) struct SnapshotEndpointLocks(Vec<(arkret_wire::AccountId, i32)>);

impl SnapshotEndpointLocks {
    pub(crate) fn backend_for(&self, account: &arkret_wire::AccountId) -> Option<i32> {
        self.0
            .iter()
            .find_map(|(held, backend)| (held == account).then_some(*backend))
    }
}

impl SnapshotIssuanceConnection {
    pub(crate) async fn acquire(
        pool: &PgPool,
        realm: &arkret_wire::RealmId,
    ) -> PersistenceResult<Self> {
        let tls = crate::db::pool_runtime_state(pool).tls.clone();
        let mut guard = Self {
            connection: Some(pg_conn(pool).await?),
            realm_lock: format!("coland-snapshot-issuance:{}", realm.as_str()),
            endpoint_locks: SnapshotEndpointLocks(Vec::new()),
            runtime: tokio::runtime::Handle::current(),
            tls,
        };
        sql_query("SELECT pg_advisory_lock_shared($1)")
            .bind::<super::BigInt, _>(crate::sync_cursor::retention::LOCK_KEY)
            .execute(&mut *guard)
            .await
            .map_err(PersistenceError::database)?;
        let key = guard.realm_lock.clone();
        sql_query("SELECT pg_advisory_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(key)
            .execute(&mut *guard)
            .await
            .map_err(PersistenceError::database)?;
        Ok(guard)
    }

    /// Take the full controller and runtime tuple locks before BEGIN. Never
    /// wait in the reverse order of the eraser. On partial acquisition or
    /// cancellation Drop detaches the entire session from the pool.
    pub(crate) async fn lock_endpoint_before_snapshot(
        &mut self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
    ) -> PersistenceResult<()> {
        let account = &entry.bundle.account_id;
        let mut accounts = vec![account.clone()];
        if let arkret_wire::EndpointSubject::OwnedAgentRuntime { agent_id, .. } =
            crate::endpoint_authority::remote_subject(entry)?
        {
            accounts.push(arkret_wire::AccountId::new(
                agent_id,
                account.station_id.clone(),
            ));
        }
        for account in accounts {
            if self.endpoint_locks.backend_for(&account).is_some() {
                continue;
            }
            let acquired = sql_query(
                "SELECT pg_try_advisory_lock_shared(account_private_tuple_key($1,$2)) AS acquired,
                        pg_backend_pid() AS backend",
            )
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .get_result::<EndpointLockRow>(&mut **self)
            .await
            .map_err(PersistenceError::database)?;
            if !acquired.acquired {
                return Err(PersistenceError::Conflict(format!(
                    "{}: endpoint erasure cut is not available",
                    coland_storage::ConflictCode::RevisionUnavailable.as_str()
                )));
            }
            self.endpoint_locks.0.push((account, acquired.backend));
        }
        Ok(())
    }

    pub(crate) fn endpoint_cut(&mut self) -> (&mut AsyncPgConnection, &SnapshotEndpointLocks) {
        (
            self.connection
                .as_mut()
                .expect("issuance connection is held"),
            &self.endpoint_locks,
        )
    }

    pub(crate) async fn finish<T>(mut self, result: PersistenceResult<T>) -> PersistenceResult<T> {
        while let Some((account, _)) = self.endpoint_locks.0.pop() {
            let row = sql_query(
                "SELECT pg_advisory_unlock_shared(account_private_tuple_key($1,$2)) AS released",
            )
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .get_result::<SessionUnlockRow>(&mut *self)
            .await
            .map_err(PersistenceError::database)?;
            if !row.released {
                return Err(PersistenceError::Internal(
                    "snapshot endpoint lock was lost".into(),
                ));
            }
        }
        let key = self.realm_lock.clone();
        let realm = sql_query("SELECT pg_advisory_unlock(hashtextextended($1, 0)) AS released")
            .bind::<Text, _>(key)
            .get_result::<SessionUnlockRow>(&mut *self)
            .await
            .map_err(PersistenceError::database)?;
        let retention = sql_query("SELECT pg_advisory_unlock_shared($1) AS released")
            .bind::<super::BigInt, _>(crate::sync_cursor::retention::LOCK_KEY)
            .get_result::<SessionUnlockRow>(&mut *self)
            .await
            .map_err(PersistenceError::database)?;
        if !realm.released || !retention.released {
            return Err(PersistenceError::Internal(
                "snapshot issuance session lock was lost".into(),
            ));
        }
        // Only a fully unlocked session may return to the pool.
        drop(self.connection.take());
        result
    }
}

impl std::ops::Deref for SnapshotIssuanceConnection {
    type Target = AsyncPgConnection;
    fn deref(&self) -> &Self::Target {
        self.connection
            .as_ref()
            .expect("issuance connection is held")
    }
}

impl std::ops::DerefMut for SnapshotIssuanceConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection
            .as_mut()
            .expect("issuance connection is held")
    }
}

impl Drop for SnapshotIssuanceConnection {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            let connection = diesel_async::pooled_connection::deadpool::Object::take(connection);
            let cancel = connection.cancel_token();
            let tls = self.tls.clone();
            // A backend waiting on a lock need not observe TCP EOF yet. Send
            // PostgreSQL's cancellation request using the pool's TLS config as
            // well as closing the detached session.
            drop(connection);
            self.runtime.spawn(async move {
                let _ = cancel.cancel_query(tls).await;
            });
        }
    }
}

#[derive(Clone)]
pub struct PgIssuedRealmSnapshotArchive {
    pool: PgPool,
}

#[derive(QueryableByName)]
struct SnapshotJsonRow {
    #[diesel(sql_type = Jsonb)]
    snapshot_json: Value,
}

impl PgIssuedRealmSnapshotArchive {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Preserve one previously signed object and its exact Account grant in
    /// one transaction. A repeated issue is idempotent only for the same body.
    /// Production issuance goes through the same-cut `/head` unit instead.
    pub async fn issue(
        &self,
        account: &arkret_wire::AccountId,
        snapshot: &arkret_wire::RealmStateSnapshot,
    ) -> PersistenceResult<()> {
        let mut conn = SnapshotIssuanceConnection::acquire(&self.pool, &snapshot.realm_id).await?;
        let result = conn
            .transaction::<_, PgTransactionError, _>(async move |conn| {
                issue_in_connection(conn, account, snapshot)
                    .await
                    .map_err(Into::into)
            })
            .await
            .map_err(PgTransactionError::into_persistence);
        conn.finish(result).await
    }

    /// Read only the object previously issued to this exact Account, then
    /// re-prove at the same read cut that it is still disclosable to it.
    pub async fn by_actor_ref(
        &self,
        actor: &arkret_wire::ActorId,
        realm_id: &arkret_wire::RealmId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        let account_key = actor_key(actor)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            let Some(row) = sql_query(
                "SELECT snapshot.snapshot_json FROM realm_state_snapshots snapshot \
                 JOIN realm_state_snapshot_issuances issued \
                   ON issued.snapshot_id = snapshot.snapshot_id \
                 WHERE snapshot.snapshot_id = $1 AND snapshot.realm_id = $2 \
                   AND issued.account_id = $3 \
                   AND snapshot.snapshot_json->>'realm_id'=snapshot.realm_id",
            )
            .bind::<Text, _>(snapshot_id.as_str())
            .bind::<Text, _>(realm_id.as_str())
            .bind::<Text, _>(&account_key)
            .get_result::<SnapshotJsonRow>(&mut *conn)
            .await
            .optional()?
            else {
                return Ok(None);
            };
            let snapshot: arkret_wire::RealmStateSnapshot =
                crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
                    .await
                    .map_err(PersistenceError::database)?;
            if snapshot.snapshot_id != *snapshot_id
                || &snapshot.realm_id != realm_id
                || derived_snapshot_id(&snapshot)? != *snapshot_id
            {
                return Err(PersistenceError::Internal(
                    "issued snapshot identity differs from stored index".to_owned(),
                )
                .into());
            }
            recheck_actor_disclosure_in_connection(conn, actor, issuer, &snapshot).await?;
            Ok(Some(snapshot))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    pub async fn by_ref(
        &self,
        account: &arkret_wire::AccountId,
        realm_id: &arkret_wire::RealmId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        let account_key = account_key(account)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            let Some(row) = sql_query(
                "SELECT snapshot.snapshot_json FROM realm_state_snapshots snapshot \
                 JOIN realm_state_snapshot_issuances issued \
                   ON issued.snapshot_id = snapshot.snapshot_id \
                 WHERE snapshot.snapshot_id = $1 AND snapshot.realm_id = $2 \
                   AND issued.account_id = $3 \
                   AND snapshot.snapshot_json->>'realm_id'=snapshot.realm_id",
            )
            .bind::<Text, _>(snapshot_id.as_str())
            .bind::<Text, _>(realm_id.as_str())
            .bind::<Text, _>(&account_key)
            .get_result::<SnapshotJsonRow>(&mut *conn)
            .await
            .optional()?
            else {
                return Ok(None);
            };
            let snapshot: arkret_wire::RealmStateSnapshot =
                crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
                    .await
                    .map_err(PersistenceError::database)?;
            if snapshot.snapshot_id != *snapshot_id
                || &snapshot.realm_id != realm_id
                || derived_snapshot_id(&snapshot)? != *snapshot_id
            {
                return Err(PersistenceError::Internal(
                    "issued snapshot identity differs from stored index".to_owned(),
                )
                .into());
            }
            recheck_disclosure_in_connection(conn, account, issuer, &snapshot).await?;
            Ok(Some(snapshot))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

/// Persist the exact signed object and the Account issuance on the caller's
/// transaction, so issuance commits or rolls back with its proving cut.
pub(crate) async fn retained_project_history_candidate(
    pool: &PgPool,
    realm: &arkret_wire::RealmId,
    account: &arkret_wire::AccountId,
    id: &arkret_wire::RealmSnapshotId,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    let mut conn = pg_conn(pool).await?;
    let row = sql_query(
        "SELECT s.snapshot_json FROM realm_state_snapshots s
        JOIN realm_state_snapshot_issuances i USING(snapshot_id)
        JOIN realm_authorities a ON a.realm_id=s.realm_id
        WHERE s.realm_id=$1 AND i.account_id=$2 AND s.snapshot_id=$3
        AND current_device_inventory_station()=$4 AND a.service_id<>$4",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(account_key(account)?)
    .bind::<Text, _>(id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<SnapshotJsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let snapshot: arkret_wire::RealmStateSnapshot =
        crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
            .await
            .map_err(PersistenceError::database)?;
    snapshot
        .validate_coverage()
        .map_err(PersistenceError::database)?;
    if &snapshot.realm_id != realm
        || snapshot.snapshot_id != *id
        || derived_snapshot_id(&snapshot)? != *id
    {
        return Err(undisclosable(
            "retained project history reference differs from its original",
        ));
    }
    Ok(Some(snapshot))
}

pub(crate) async fn issue_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    issue_actor_in_connection(
        conn,
        &arkret_wire::ActorId::account(account.clone()),
        snapshot,
    )
    .await
}

pub(crate) async fn issue_actor_in_connection(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    let realm = &snapshot.realm_id;
    store_actor_issuance(conn, actor, realm, snapshot).await
}

// The archive is indexed by the signed Realm, including personal Sidecar Realms.
async fn store_actor_issuance(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    host: &arkret_wire::RealmId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    snapshot
        .validate_coverage()
        .map_err(PersistenceError::database)?;
    let account_key = actor_key(actor)?;
    let body = serde_json::to_value(snapshot).map_err(PersistenceError::database)?;
    let generation = i64::try_from(snapshot.governance_generation).map_err(|_| {
        PersistenceError::SchemaViolation("snapshot generation exceeds storage range".to_owned())
    })?;
    sql_query(
        "INSERT INTO realm_state_snapshots \
         (snapshot_id, realm_id, governance_generation, snapshot_json, created_at) \
         VALUES ($1,$2,$3,$4,$5) ON CONFLICT (snapshot_id) DO NOTHING",
    )
    .bind::<Text, _>(snapshot.snapshot_id.as_str())
    .bind::<Text, _>(host.as_str())
    .bind::<super::BigInt, _>(generation)
    .bind::<Jsonb, _>(&body)
    .bind::<Timestamptz, _>(snapshot.created_at)
    .execute(&mut *conn)
    .await
    .map_err(snapshot_cut_error)?;
    let existing = sql_query(
        "SELECT snapshot_json FROM realm_state_snapshots \
         WHERE snapshot_id = $1 AND realm_id = $2 FOR SHARE",
    )
    .bind::<Text, _>(snapshot.snapshot_id.as_str())
    .bind::<Text, _>(host.as_str())
    .get_result::<SnapshotJsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(snapshot_cut_error)?;
    if existing.is_none_or(|row| row.snapshot_json != body) {
        return Err(PersistenceError::Conflict(
            "snapshot_ref_conflicts_with_issued_object".to_owned(),
        ));
    }
    store_pages(conn, snapshot).await?;
    sql_query(
        "INSERT INTO realm_state_snapshot_issuances (snapshot_id, account_id) \
         VALUES ($1,$2) ON CONFLICT (snapshot_id, account_id) DO NOTHING",
    )
    .bind::<Text, _>(snapshot.snapshot_id.as_str())
    .bind::<Text, _>(&account_key)
    .execute(&mut *conn)
    .await
    .map_err(snapshot_cut_error)?;
    Ok(())
}

#[derive(QueryableByName)]
struct IssuedCandidateRow {
    #[diesel(sql_type = Jsonb)]
    snapshot_json: Value,
}

/// Issue the signed object of one proved cut to `account`, bounded (0441).
///
/// An object already issued to the Account for exactly this cut (same
/// generation, heads, rows and floors, signed with the same verification
/// method) is reissued instead of archiving `signed`: retries and repeated
/// freezes at one head add no object. The Account's cached issuances in
/// this Realm are then trimmed to
/// [`coland_storage::MAX_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE`],
/// preserving independently stored handoff objects. The
/// caller holds the shared retention lock, so GC cannot interleave.
pub(crate) async fn issue_head_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    material: &coland_storage::RealmStateSnapshotMaterial,
    signed: arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
    issue_actor_head_in_connection(
        conn,
        &arkret_wire::ActorId::account(account.clone()),
        material,
        signed,
    )
    .await
}

pub(crate) async fn matching_actor_head(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    material: &coland_storage::RealmStateSnapshotMaterial,
    method: Option<&str>,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    let account_key = actor_key(actor)?;
    let generation = i64::try_from(material.governance_generation).map_err(|_| {
        PersistenceError::SchemaViolation("snapshot generation exceeds storage range".to_owned())
    })?;
    let heads =
        serde_json::to_value(&material.visible_stream_heads).map_err(PersistenceError::database)?;
    let candidates = sql_query(
        "SELECT snapshot.snapshot_json FROM realm_state_snapshots snapshot \
         JOIN realm_state_snapshot_issuances issued ON issued.snapshot_id = snapshot.snapshot_id \
         WHERE issued.account_id=$1 AND snapshot.realm_id=$2 \
           AND snapshot.governance_generation=$3 \
           AND snapshot.snapshot_json->'visible_stream_heads' = $4 \
         ORDER BY issued.issued_at DESC, snapshot.snapshot_id \
         LIMIT $5",
    )
    .bind::<Text, _>(&account_key)
    .bind::<Text, _>(material.realm_id.as_str())
    .bind::<super::BigInt, _>(generation)
    .bind::<Jsonb, _>(&heads)
    .bind::<super::BigInt, _>(coland_storage::MAX_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE)
    .load::<IssuedCandidateRow>(&mut *conn)
    .await
    .map_err(snapshot_cut_error)?;
    for candidate in candidates {
        let existing: arkret_wire::RealmStateSnapshot =
            crate::issued_realm_snapshots::load_pages(&mut *conn, candidate.snapshot_json)
                .await
                .map_err(PersistenceError::database)?;
        if !coland_storage::signed_snapshot_matches_material(&existing, material)
            || method.is_some_and(|key| key != existing.signature.verification_method.as_str())
            || derived_snapshot_id(&existing)? != existing.snapshot_id
        {
            continue;
        }
        return Ok(Some(existing));
    }
    Ok(None)
}

pub(crate) async fn issue_actor_head_in_connection(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    material: &coland_storage::RealmStateSnapshotMaterial,
    signed: arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
    let account_key = actor_key(actor)?;
    if let Some(existing) = matching_actor_head(
        conn,
        actor,
        material,
        Some(signed.signature.verification_method.as_str()),
    )
    .await?
    {
        return Ok(existing);
    }
    store_actor_issuance(conn, actor, &material.realm_id, &signed).await?;
    let issued = signed;
    sql_query(
        "WITH doomed AS ( \
           SELECT issued.snapshot_id, issued.account_id \
           FROM realm_state_snapshot_issuances issued \
           JOIN realm_state_snapshots snapshot ON snapshot.snapshot_id = issued.snapshot_id \
           WHERE issued.account_id=$1 AND snapshot.realm_id=$2 AND issued.snapshot_id <> $3 \
           ORDER BY issued.issued_at DESC, issued.snapshot_id DESC \
           OFFSET $4 \
         ), removed AS ( \
           DELETE FROM realm_state_snapshot_issuances issued USING doomed \
           WHERE issued.snapshot_id = doomed.snapshot_id \
             AND issued.account_id = doomed.account_id \
           RETURNING issued.snapshot_id, issued.account_id \
         ) \
         DELETE FROM realm_state_snapshots snapshot \
         WHERE snapshot.snapshot_id IN (SELECT snapshot_id FROM removed) \
           AND NOT EXISTS ( \
             SELECT 1 FROM realm_state_snapshot_issuances remaining \
             WHERE remaining.snapshot_id = snapshot.snapshot_id \
               AND NOT EXISTS (SELECT 1 FROM removed \
                               WHERE removed.snapshot_id = remaining.snapshot_id \
                                 AND removed.account_id = remaining.account_id))",
    )
    .bind::<Text, _>(&account_key)
    .bind::<Text, _>(material.realm_id.as_str())
    .bind::<Text, _>(issued.snapshot_id.as_str())
    .bind::<super::BigInt, _>(coland_storage::MAX_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE - 1)
    .execute(&mut *conn)
    .await
    .map_err(|error| snapshot_write_error("issuance_prune", error))?;
    Ok(issued)
}

pub(crate) fn derived_snapshot_id(
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<arkret_wire::RealmSnapshotId> {
    let mut identity = serde_json::to_value(snapshot).map_err(PersistenceError::database)?;
    let object = identity
        .as_object_mut()
        .ok_or_else(|| PersistenceError::Internal("snapshot is not an object".to_owned()))?;
    object.remove("signature");
    object.remove("snapshot_id");
    let bytes =
        arkret_canonical::canonical_json_bytes(&identity).map_err(PersistenceError::database)?;
    Ok(arkret_wire::RealmSnapshotId::from_digest(
        arkret_canonical::sha256_bytes(&bytes),
    ))
}

#[derive(QueryableByName)]
struct ReadTenureRow {
    #[diesel(sql_type = Text)]
    service_id: String,
    #[diesel(sql_type = super::BigInt)]
    generation: i64,
}

#[derive(QueryableByName)]
struct CountRow {
    #[diesel(sql_type = super::BigInt)]
    present: i64,
}

fn undisclosable(reason: &str) -> PersistenceError {
    PersistenceError::SchemaViolation(format!(
        "issued snapshot is no longer provably disclosable: {reason}"
    ))
}

/// Compare rows by their complete typed subject within their source stream.
fn indexed_cut_rows(
    entries: &[arkret_wire::CurrentState],
) -> PersistenceResult<std::collections::BTreeMap<String, &arkret_wire::CurrentState>> {
    entries
        .iter()
        .map(|row| {
            let arkret_wire::CurrentState::Value { selector, .. } = row;
            arkret_canonical::canonical_json_string(selector)
                .map(|key| (key, row))
                .map_err(PersistenceError::database)
        })
        .collect()
}

fn is_pin_row(row: &arkret_wire::CurrentState) -> bool {
    matches!(
        row,
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Pin { .. },
            ..
        }
    )
}

fn same_pin_on_new_cut(
    realm_id: &arkret_wire::RealmId,
    signed: &arkret_wire::CurrentState,
    previous: &arkret_wire::CurrentState,
    signed_cut: &crate::replica_current::pin_disclosure::DisclosureCut,
    prior_cut: &crate::replica_current::pin_disclosure::DisclosureCut,
) -> PersistenceResult<bool> {
    use arkret_models_collaboration::objects::productivity::PinCurrentValue;
    use arkret_wire::CurrentState::Value;
    let Value {
        selector,
        revision,
        value,
    } = signed;
    let Value {
        selector: old_selector,
        revision: old_revision,
        value: old_value,
    } = previous;
    let realm_stream = arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    if !matches!(selector, arkret_wire::CurrentSelector::Pin { .. })
        || selector != old_selector
        || revision != old_revision
        || !signed_cut.advances_for(prior_cut, &realm_stream)
    {
        return Ok(false);
    }
    let incoming: PinCurrentValue =
        serde_json::from_value(value.clone()).map_err(|e| undisclosable(&e.to_string()))?;
    let retained: PinCurrentValue =
        serde_json::from_value(old_value.clone()).map_err(|e| undisclosable(&e.to_string()))?;
    incoming
        .validate_at(&realm_stream, revision)
        .map_err(|e| undisclosable(&e.to_string()))?;
    retained
        .validate_at(&realm_stream, old_revision)
        .map_err(|e| undisclosable(&e.to_string()))?;
    incoming
        .validate_disclosure_change(&retained)
        .map_err(|e| undisclosable(&e.to_string()))?;
    Ok(true)
}

/// A shared replica cut may belong to another hosted reader. An Account's
/// own verified originals remain its evidence of the previously disclosed Pin
/// values. Read only their Pin rows and cut coordinates, never their history.
async fn guard_account_pin_originals(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    use arkret_wire::CurrentState;

    use crate::replica_current::pin_disclosure::DisclosureCut;
    if !snapshot.current_state_entries.iter().any(is_pin_row) {
        return Ok(());
    }
    #[derive(QueryableByName)]
    struct PriorPins {
        #[diesel(sql_type=Jsonb)]
        heads: Value,
        #[diesel(sql_type=Jsonb)]
        floors: Value,
        #[diesel(sql_type=Jsonb)]
        pins: Value,
    }
    let observations = sql_query(
        "SELECT s.snapshot_json->'visible_stream_heads' AS heads, s.snapshot_json->'retention_and_history_floor' AS floors, \
         jsonb_path_query_array(pg.entries, '$[*] ? (@.selector.kind == \"pin\")') AS pins \
         FROM realm_state_snapshot_issuances i JOIN realm_state_snapshots s ON s.snapshot_id=i.snapshot_id \
         JOIN realm_state_snapshot_pages pg ON pg.snapshot_id=s.snapshot_id \
         WHERE i.account_id=$1 AND s.realm_id=$2 AND s.governance_generation=$3 \
          AND pg.entries @> '[{\"selector\":{\"kind\":\"pin\"}}]'::jsonb"
    ).bind::<Text,_>(account_key(account)?).bind::<Text,_>(snapshot.realm_id.as_str())
     .bind::<super::BigInt,_>(i64::try_from(snapshot.governance_generation).map_err(PersistenceError::database)?)
     .load::<PriorPins>(conn).await.map_err(PersistenceError::database)?;
    let incoming = indexed_cut_rows(&snapshot.current_state_entries)?;
    let cut = DisclosureCut::from_snapshot(account, snapshot)?;
    for observed in observations {
        let material = coland_storage::RealmStateSnapshotMaterial {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            visible_stream_heads: serde_json::from_value(observed.heads)
                .map_err(PersistenceError::database)?,
            current_state_entries: serde_json::from_value(observed.pins)
                .map_err(PersistenceError::database)?,
            retention_and_history_floor: serde_json::from_value(observed.floors)
                .map_err(PersistenceError::database)?,
        };
        let previous_cut = DisclosureCut::from_material(account, &material);
        for (key, row) in indexed_cut_rows(&material.current_state_entries)? {
            let Some(
                candidate @ CurrentState::Value {
                    revision, value, ..
                },
            ) = incoming.get(&key).copied()
            else {
                continue;
            };
            let CurrentState::Value {
                revision: old,
                value: previous,
                ..
            } = row;
            if revision.stream_position < old.stream_position
                || (revision.stream_position == old.stream_position
                    && revision.commit_id != old.commit_id)
            {
                return Err(undisclosable(
                    "the Account's verified Pin revision regressed or changed Commit",
                ));
            }
            if revision != old || value == previous {
                continue;
            }
            if !same_pin_on_new_cut(&snapshot.realm_id, candidate, row, &cut, &previous_cut)? {
                return Err(undisclosable(
                    "two Pin disclosures for this Account disagree at the same or an older cut",
                ));
            }
        }
    }
    Ok(())
}

/// A network read may overlap local replica advancement. All rows already
/// covered by the signed heads must match, and every still-visible subject
/// known before the request must remain present without revision regression.
pub(crate) fn require_observed_cut(
    account: &arkret_wire::AccountId,
    snapshot: &arkret_wire::RealmStateSnapshot,
    minimum: &coland_storage::RealmStateSnapshotMaterial,
    current: &coland_storage::RealmStateSnapshotMaterial,
    shared_pin_observed_by_reader: bool,
) -> PersistenceResult<()> {
    use arkret_wire::CurrentState::Value;
    let project = |material: &coland_storage::RealmStateSnapshotMaterial| {
        let mut selected = material.clone();
        if !shared_pin_observed_by_reader {
            selected
                .current_state_entries
                .retain(|row| !is_pin_row(row));
        }
        selected
    };
    let projected_minimum = project(minimum);
    let projected_current = project(current);
    let (minimum, current) = (&projected_minimum, &projected_current);

    if &minimum.realm_id != &snapshot.realm_id
        || minimum.governance_generation != snapshot.governance_generation
    {
        return Err(undisclosable("the request's known Realm or tenure changed"));
    }
    if snapshot.retention_and_history_floor != current.retention_and_history_floor {
        return Err(undisclosable(
            "the signed floors differ from the current disclosure",
        ));
    }
    if snapshot.visible_stream_heads.len() != current.visible_stream_heads.len() {
        return Err(undisclosable(
            "the signed stream inventory differs from the current disclosure",
        ));
    }
    for minimum in &minimum.visible_stream_heads {
        if !snapshot.visible_stream_heads.iter().any(|head| {
            head.stream_ref == minimum.stream_ref
                && (head.stream_position > minimum.stream_position
                    || (head.stream_position == minimum.stream_position
                        && head.commit_id == minimum.commit_id))
        }) {
            return Err(undisclosable(&format!(
                "the signed cut does not cover the known head {minimum:?}"
            )));
        }
    }
    use crate::replica_current::pin_disclosure::DisclosureCut;
    snapshot
        .validate_coverage()
        .map_err(PersistenceError::database)?;
    let signed_cut = DisclosureCut::from_snapshot(account, snapshot)?;
    let minimum_cut = DisclosureCut::from_material(account, minimum);
    let current_cut = DisclosureCut::from_material(account, current);
    let signed_rows = indexed_cut_rows(&snapshot.current_state_entries)?;
    let current_rows = indexed_cut_rows(&current.current_state_entries)?;
    let known_rows = indexed_cut_rows(&minimum.current_state_entries)?;
    let realm_stream = arkret_wire::StreamRef::Realm {
        realm_id: minimum.realm_id.clone(),
    };
    for (key, row) in &current_rows {
        let Value {
            selector, revision, ..
        } = *row;
        let row_stream = match selector {
            arkret_wire::CurrentSelector::Sidecar { realm_id }
            | arkret_wire::CurrentSelector::SidecarContext { realm_id, .. }
            | arkret_wire::CurrentSelector::SidecarExchangeControls { realm_id, .. } => {
                arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                }
            }
            arkret_wire::CurrentSelector::MlsGroup { scope_ref } => {
                arkret_wire::StreamRef::from_scope(scope_ref, None)
                    .unwrap_or_else(|_| realm_stream.clone())
            }
            _ => realm_stream.clone(),
        };
        let Some(head) = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == row_stream)
        else {
            return Err(undisclosable("a current row has no signed stream head"));
        };
        if revision.stream_position <= head.stream_position {
            if let Some(signed) = signed_rows.get(key).copied()
                && (signed == *row
                    || (same_pin_on_new_cut(
                        &minimum.realm_id,
                        signed,
                        row,
                        &signed_cut,
                        &current_cut,
                    )?))
            {
                continue;
            }
            return Err(undisclosable(&format!(
                "a covered current row differs: subject={key}, revision={revision:?}, signed_head={head:?}"
            )));
        }
    }
    for (key, row) in &signed_rows {
        let Value { selector, .. } = *row;
        // A SinceJoin reader can first see a target after a post-join edit.
        // Its replica lacks the earlier active set. Only accept a baseline
        // below this reader's floor for the exact locally visible target.
        // The disclosure gate then checks the source stream, head, closed
        // metadata and current visibility before archiving the signed cut.
        let missing_reactions = || -> PersistenceResult<bool> {
            let arkret_wire::CurrentSelector::MessageReactions { target_ref } = selector else {
                return Ok(false);
            };
            let Value { revision, .. } = *row;
            let Some(floor) = snapshot
                .retention_and_history_floor
                .stream_floors
                .iter()
                .find(|floor| floor.stream_ref == realm_stream)
            else {
                return Ok(false);
            };
            if known_rows.contains_key(key) || revision.stream_position >= floor.oldest_position {
                return Ok(false);
            }
            let target = arkret_wire::CurrentSelector::MessageRevision {
                message_id: arkret_wire::MessageId::new(target_ref.as_str())
                    .map_err(|_| undisclosable("invalid reaction target"))?,
            };
            let target_key = arkret_canonical::canonical_json_string(&target)
                .map_err(PersistenceError::database)?;
            Ok(
                matches!(current_rows.get(&target_key), Some(Value { revision, .. })
                if revision.stream_position >= floor.oldest_position
                    && signed_rows.get(&target_key) == current_rows.get(&target_key)),
            )
        };
        if !current_rows.contains_key(key)
            && !(matches!(selector, arkret_wire::CurrentSelector::Pin { .. })
                || missing_reactions()?)
        {
            return Err(undisclosable(&format!(
                "a signed subject is not currently disclosed: {key}"
            )));
        }
        let Value {
            revision, value, ..
        } = *row;
        if let Some(
            previous @ Value {
                revision: known,
                value: known_value,
                ..
            },
        ) = known_rows.get(key).copied()
            && (revision.stream_position < known.stream_position
                || (revision.stream_position == known.stream_position
                    && (revision.commit_id != known.commit_id
                        || (value != known_value
                            && !(same_pin_on_new_cut(
                                &minimum.realm_id,
                                row,
                                previous,
                                &signed_cut,
                                &minimum_cut,
                            )?)))))
        {
            return Err(undisclosable(&format!(
                "a signed row regresses the known revision: {key}"
            )));
        }
    }
    if known_rows
        .keys()
        .any(|key| current_rows.contains_key(key) && !signed_rows.contains_key(key))
    {
        return Err(undisclosable(
            "a known current subject is missing from the signed cut",
        ));
    }
    Ok(())
}

/// A fresh bootstrap reply cannot cross an independently observed rejoin.
/// Historical by-ref objects retain their separate disclosure contract.
fn require_fresh_sidecar_join(
    snapshot: &arkret_wire::RealmStateSnapshot,
    current: &coland_storage::RealmStateSnapshotMaterial,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<()> {
    if !snapshot.visible_stream_heads.iter().any(|h| {
        matches!(&h.stream_ref,
        arkret_wire::StreamRef::Realm {realm_id} if realm_id != &snapshot.realm_id)
    }) {
        return Ok(());
    }
    let actor = arkret_wire::ActorId::account(account.clone());
    let join = current
        .current_state_entries
        .iter()
        .find_map(|row| row.active_realm_member_revision(Some(&snapshot.realm_id)?, &actor));
    if join.is_none() || snapshot.active_realm_member_revision(&actor) != join {
        return Err(undisclosable(
            "fresh Sidecar bootstrap parent join changed during request",
        ));
    }
    Ok(())
}

/// Preserve a verified original from this read's governing cut. The local
/// replica can advance during the network round trip; that does not rewrite
/// the signed object or regress any installed current state.
pub(crate) async fn install_verified_account_snapshot(
    pool: &PgPool,
    account: &arkret_wire::AccountId,
    issuer: &arkret_wire::DidCoreId,
    snapshot: &arkret_wire::RealmStateSnapshot,
    minimum: &coland_storage::RealmStateSnapshotMaterial,
    genesis_original: Option<&coland_storage::BootstrapGenesisOriginal>,
) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
    let mut conn = SnapshotIssuanceConnection::acquire(pool, &snapshot.realm_id).await?;
    if let Some((_, _, Some(entry))) = genesis_original {
        conn.lock_endpoint_before_snapshot(entry).await?;
    }
    let (session, endpoint_locks) = conn.endpoint_cut();
    let result = session
        .transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            crate::sync_cursor::retention::lock(conn, false).await?;
            let tenure = sql_query(
                "SELECT service_id, generation FROM realm_authorities WHERE realm_id=$1 FOR SHARE",
            )
            .bind::<Text, _>(&snapshot.realm_id.as_str())
            .get_result::<ReadTenureRow>(&mut *conn)
            .await
            .optional()?
            .ok_or_else(|| undisclosable("the Realm has no governing authority"))?;
            let material =
                crate::snapshot_disclosure_gate::account_snapshot_material_in_connection(
                    conn,
                    &snapshot.realm_id,
                    account,
                )
                .await?
                .ok_or_else(|| undisclosable("the Account has no disclosed current cut"))?;
            require_snapshot_serving_cut(conn, account, issuer, &tenure.service_id, &material)
                .await?;
            if i64::try_from(snapshot.governance_generation).ok() != Some(tenure.generation)
                || derived_snapshot_id(snapshot)? != snapshot.snapshot_id
            {
                return Err(undisclosable(
                    "the governing Snapshot does not cover this read's complete known cut",
                )
                .into());
            }
            if genesis_original.is_some() {
                require_fresh_sidecar_join(snapshot, &material, account)?;
            }
            let local_pin_reader =
                crate::replica_current::pin_disclosure::previous_cut(conn, &snapshot.realm_id)
                    .await?;
            let shared_pin_observed_by_reader = local_pin_reader
                .as_ref()
                .is_none_or(|cut| cut.belongs_to(account));
            require_observed_cut(
                account,
                snapshot,
                minimum,
                &material,
                shared_pin_observed_by_reader,
            )?;
            let signer = arkret_identity::verification_method_did(
                snapshot.signature.verification_method.as_str(),
            )
            .map_err(PersistenceError::database)?;
            if arkret_wire::project_did_to_core_id(&signer)
                .map_err(PersistenceError::database)?
                .as_str()
                != tenure.service_id
            {
                return Err(
                    undisclosable("the Snapshot signer is not the governing Station").into(),
                );
            }
            coland_storage::enforce_inline_realm_state_snapshot_capacity(snapshot)?;
            {
                use crate::replica_current::pin_disclosure::{DisclosureCut, guard_observed_rows};
                let cut = DisclosureCut::from_snapshot(account, snapshot)?;
                if shared_pin_observed_by_reader {
                    guard_observed_rows(
                        conn,
                        &snapshot.realm_id,
                        &snapshot.current_state_entries,
                        &cut,
                    )
                    .await?;
                } else {
                    let shared: Vec<_> = snapshot
                        .current_state_entries
                        .iter()
                        .filter(|row| !is_pin_row(row))
                        .cloned()
                        .collect();
                    crate::replica_authorization::guard_current_rows(
                        conn,
                        &snapshot.realm_id,
                        &shared,
                    )
                    .await?;
                }
                guard_account_pin_originals(conn, account, snapshot).await?;
            }
            recheck_disclosure_in_connection(conn, account, issuer, snapshot).await?;
            if let Some((genesis, fact, endpoint)) = genesis_original {
                crate::authority_commit::replica::retain_bootstrap_genesis_in_connection(
                    conn,
                    &snapshot.realm_id,
                    genesis,
                    fact.as_ref(),
                    endpoint.as_ref(),
                    Some(endpoint_locks),
                )
                .await?;
            }
            let original = coland_storage::RealmStateSnapshotMaterial {
                realm_id: snapshot.realm_id.clone(),
                governance_generation: snapshot.governance_generation,
                visible_stream_heads: snapshot.visible_stream_heads.clone(),
                current_state_entries: snapshot.current_state_entries.clone(),
                retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
            };
            Ok(issue_head_in_connection(conn, account, &original, snapshot.clone()).await?)
        })
        .await
        .map_err(snapshot_transaction_error);
    conn.finish(result).await
}

/// A member Station serves only its hosted Account and an exact verified
/// replica cut. It never gains the governing Station's signing authority.
pub(crate) async fn require_snapshot_serving_cut(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    issuer: &arkret_wire::DidCoreId,
    governance: &str,
    material: &coland_storage::RealmStateSnapshotMaterial,
) -> PersistenceResult<()> {
    require_actor_snapshot_serving_cut(
        conn,
        &arkret_wire::ActorId::account(account.clone()),
        issuer,
        governance,
        material,
    )
    .await
}

pub(crate) async fn require_actor_snapshot_serving_cut(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    issuer: &arkret_wire::DidCoreId,
    governance: &str,
    material: &coland_storage::RealmStateSnapshotMaterial,
) -> PersistenceResult<()> {
    if governance == issuer.as_str() {
        return Ok(());
    }
    if actor.fixed_route_service_id() != Some(issuer) {
        return Err(undisclosable(
            "the Account is not hosted by this member Station",
        ));
    }
    for head in &material.visible_stream_heads {
        if crate::replica_authorization::verified_head(conn, &head.stream_ref)
            .await?
            .as_ref()
            != Some(head)
        {
            return Err(undisclosable(
                "the member Station has no exact verified current cut",
            ));
        }
    }
    Ok(())
}

/// Return the original governance-signed object already verified and archived
/// for this Account, only when it describes the complete current disclosure.
pub(crate) async fn served_current_snapshot(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    issuer: &arkret_wire::DidCoreId,
    material: &coland_storage::RealmStateSnapshotMaterial,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    let rows = sql_query(
        "SELECT snapshot.snapshot_json FROM realm_state_snapshots snapshot \
         JOIN realm_state_snapshot_issuances issued ON issued.snapshot_id=snapshot.snapshot_id \
         WHERE snapshot.realm_id=$1 AND snapshot.governance_generation=$2 AND issued.account_id=$3 \
         ORDER BY issued.issued_at DESC, snapshot.snapshot_id",
    )
    .bind::<Text, _>(material.realm_id.as_str())
    .bind::<super::BigInt, _>(
        i64::try_from(material.governance_generation).map_err(PersistenceError::database)?,
    )
    .bind::<Text, _>(account_key(account)?)
    .load::<SnapshotJsonRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let shared_pin_incomplete =
        crate::replica_current::pin_disclosure::window_basis(conn, &material.realm_id, account)
            .await?
            .is_some_and(|basis| basis.other_reader || basis.pending);
    for row in rows {
        let snapshot: arkret_wire::RealmStateSnapshot =
            crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
                .await
                .map_err(PersistenceError::database)?;
        // The archived original belongs to this Account. Another hosted
        // reader's Pin rows cannot replace it, even at an identical cut.
        let same_account_cut = shared_pin_incomplete
            && snapshot.realm_id == material.realm_id
            && snapshot.governance_generation == material.governance_generation
            && snapshot.visible_stream_heads == material.visible_stream_heads
            && snapshot.retention_and_history_floor == material.retention_and_history_floor
            && snapshot
                .current_state_entries
                .iter()
                .filter(|row| !is_pin_row(row))
                .eq(material
                    .current_state_entries
                    .iter()
                    .filter(|row| !is_pin_row(row)));
        if coland_storage::signed_snapshot_matches_material(&snapshot, material) || same_account_cut
        {
            if derived_snapshot_id(&snapshot)? != snapshot.snapshot_id {
                return Err(undisclosable("the stored snapshot identity changed"));
            }
            recheck_disclosure_in_connection(conn, account, issuer, &snapshot).await?;
            return Ok(Some(snapshot));
        }
    }
    Ok(None)
}

/// Re-prove each original row under current membership, scope, content floors,
/// retention, and redaction. Ordinary state changes do not replace or invalidate
/// an otherwise disclosable signed object; its original heads and tenure stay
/// bound by its signature and accepted Commit coordinates.
pub(crate) async fn recheck_disclosure_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    issuer: &arkret_wire::DidCoreId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    recheck_actor_disclosure_in_connection(
        conn,
        &arkret_wire::ActorId::account(account.clone()),
        issuer,
        snapshot,
    )
    .await
}

pub(crate) async fn recheck_actor_disclosure_in_connection(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    issuer: &arkret_wire::DidCoreId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    snapshot
        .validate_coverage()
        .map_err(PersistenceError::database)?;
    if derived_snapshot_id(snapshot)? != snapshot.snapshot_id {
        return Err(undisclosable(
            "the Snapshot body differs from its content id",
        ));
    }
    let tenure =
        sql_query("SELECT service_id, generation FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(&snapshot.realm_id.as_str())
            .get_result::<ReadTenureRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| undisclosable("the Realm has no governing authority"))?;
    let governance =
        crate::pcr_private_authority::validate_installed_governance(conn, &snapshot.realm_id)
            .await?;
    let snapshot_generation =
        i64::try_from(snapshot.governance_generation).map_err(PersistenceError::database)?;
    if snapshot_generation > tenure.generation {
        return Err(undisclosable(
            "a future governing term cannot re-prove this object",
        ));
    }
    let snapshot_service = if snapshot_generation == tenure.generation {
        tenure.service_id.clone()
    } else {
        sql_query("SELECT from_service_id AS service_id,from_generation AS generation FROM realm_authority_handoffs WHERE realm_id=$1 AND from_generation=$2")
            .bind::<Text,_>(snapshot.realm_id.as_str())
            .bind::<super::BigInt,_>(snapshot_generation)
            .get_result::<ReadTenureRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| undisclosable("the historical Snapshot tenure is not in the installed handoff chain"))?
            .service_id
    };
    governance
        .validate_current(
            &arkret_wire::DidCoreId::new(snapshot_service.clone())
                .map_err(crate::pcr_private_authority::refused)?,
            snapshot.governance_generation,
        )
        .map_err(crate::pcr_private_authority::refused)?;
    // Recompute the Account's complete disclosure at this read cut. A signed
    // historical object is still readable only while every one of its streams
    // and rows remains disclosed to this Account. New visible streams may have
    // appeared since issuance; they do not invalidate the older exact slice.
    let original = coland_storage::RealmStateSnapshotMaterial {
        realm_id: snapshot.realm_id.clone(),
        governance_generation: snapshot.governance_generation,
        visible_stream_heads: snapshot.visible_stream_heads.clone(),
        current_state_entries: snapshot.current_state_entries.clone(),
        retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
    };
    // Full disclosure validation needs its current Realm context. Overlay the
    // exact historical rows internally, then compare only the signed coverage;
    // context rows are never included in the returned historical original.
    let candidate = original;
    let materials = crate::boxed_future(|| async {
        crate::snapshot_disclosure_gate::actor_snapshot_candidates_in_connection(
            conn,
            &snapshot.realm_id,
            actor,
            vec![None, Some(candidate)],
        )
        .await
    })
    .await?
    .ok_or_else(|| undisclosable("the Account has no current disclosed cut"))?;
    let [current_material, disclosed]: [coland_storage::RealmStateSnapshotMaterial; 2] = materials
        .try_into()
        .map_err(|_| undisclosable("the disclosure cut returned an unexpected candidate count"))?;
    require_actor_snapshot_serving_cut(conn, actor, issuer, &tenure.service_id, &current_material)
        .await?;
    let signer =
        arkret_identity::verification_method_did(snapshot.signature.verification_method.as_str())
            .map_err(PersistenceError::database)?;
    if arkret_wire::project_did_to_core_id(&signer)
        .map_err(PersistenceError::database)?
        .as_str()
        != snapshot_service
    {
        return Err(undisclosable(
            "the archived snapshot signer is not the governing Station",
        ));
    }
    for head in &snapshot.visible_stream_heads {
        if !current_material.visible_stream_heads.iter().any(|current| {
            current.stream_ref == head.stream_ref
                && (current.stream_position > head.stream_position
                    || (current.stream_position == head.stream_position
                        && current.commit_id == head.commit_id))
        }) {
            return Err(undisclosable("a signed stream is no longer disclosed"));
        }
    }
    for floor in &snapshot.retention_and_history_floor.stream_floors {
        if !current_material
            .retention_and_history_floor
            .stream_floors
            .iter()
            .any(|current| {
                current.stream_ref == floor.stream_ref
                    && current.oldest_position <= floor.oldest_position
            })
        {
            return Err(undisclosable("a signed floor is no longer disclosed"));
        }
    }
    if disclosed.current_state_entries != snapshot.current_state_entries {
        return Err(undisclosable("a signed row is no longer disclosed"));
    }
    for row in &snapshot.current_state_entries {
        // An old publication flag cannot outlive the watcher's current opt-in.
        // The watcher still reads its own historical state after changing it.
        if let arkret_wire::CurrentState::Value {
            selector:
                selector @ arkret_wire::CurrentSelector::StrandWatch {
                    watcher_actor_id, ..
                },
            ..
        } = row
            && watcher_actor_id != &actor.clone()
            && !current_material
                .current_state_entries
                .iter()
                .any(|current| {
                    matches!(
                        current,
                        arkret_wire::CurrentState::Value { selector: actual, .. }
                            if actual == selector
                    )
                })
        {
            return Err(undisclosable("a signed row is no longer disclosed"));
        }
    }
    for head in &snapshot.visible_stream_heads {
        let present = sql_query(
            "SELECT count(*) AS present FROM stream_commits \
             WHERE realm_id=$1 AND commit_id=$2 AND stream_position=$3 AND stream_ref=$4",
        )
        .bind::<Text, _>(&snapshot.realm_id.as_str())
        .bind::<Text, _>(head.commit_id.as_str())
        .bind::<super::BigInt, _>(i64::try_from(head.stream_position).map_err(|_| {
            PersistenceError::SchemaViolation("snapshot head position exceeds storage".to_owned())
        })?)
        .bind::<Jsonb, _>(
            serde_json::to_value(&head.stream_ref).map_err(PersistenceError::database)?,
        )
        .get_result::<CountRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if present.present != 1 {
            return Err(undisclosable(
                "a signed head is no longer an accepted Commit",
            ));
        }
    }
    Ok(())
}

fn account_key(account: &arkret_wire::AccountId) -> PersistenceResult<String> {
    String::from_utf8(
        arkret_canonical::canonical_json_bytes(account).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)
}

#[derive(QueryableByName)]
struct WindowCommitRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    envelope: Option<Value>,
}

#[derive(QueryableByName)]
struct CommitIdRow {
    #[diesel(sql_type = Text)]
    present: String,
}

fn window_rejected(reason: &str) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("Account window cannot be frozen: {reason}"))
}

fn select_window_heads(
    realm_id: &arkret_wire::RealmId,
    visible_heads: &[arkret_wire::CommitStreamHead],
    selected_refs: Option<&[arkret_wire::StreamRef]>,
) -> PersistenceResult<(Vec<arkret_wire::CommitStreamHead>, bool)> {
    let realm_stream = arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let mut selected = match selected_refs {
        Some(refs) => {
            if refs.len() > 64 {
                return Err(window_rejected(
                    "explicit stream selection exceeds 64 entries",
                ));
            }
            let mut heads = Vec::with_capacity(refs.len());
            for stream in refs {
                if heads
                    .iter()
                    .any(|head: &arkret_wire::CommitStreamHead| &head.stream_ref == stream)
                {
                    return Err(window_rejected(
                        "explicit stream selection repeats a stream",
                    ));
                }
                let head = visible_heads
                    .iter()
                    .find(|head| &head.stream_ref == stream)
                    .ok_or_else(|| window_rejected("selected stream is not disclosed"))?;
                heads.push(head.clone());
            }
            heads
        }
        None => visible_heads.to_vec(),
    };
    if selected.is_empty() {
        return Err(window_rejected(
            "the selected cut has no established stream",
        ));
    }
    selected.sort_by_key(|head| {
        arkret_canonical::canonical_json_bytes(&head.stream_ref).unwrap_or_default()
    });
    let streams_limited = selected.len() > 64;
    if streams_limited {
        let realm_head = selected
            .iter()
            .find(|head| head.stream_ref == realm_stream)
            .cloned()
            .ok_or_else(|| window_rejected("default cut has no Realm stream"))?;
        selected.retain(|head| head.stream_ref != realm_stream);
        selected.truncate(63);
        selected.push(realm_head);
        selected.sort_by_key(|head| {
            arkret_canonical::canonical_json_bytes(&head.stream_ref).unwrap_or_default()
        });
    }
    Ok((selected, streams_limited))
}

/// Freeze authorized rows at a current head, independently of history retention.
pub(crate) async fn freeze_account_realm_window(
    pool: &PgPool,
    request: &coland_storage::AccountRealmWindowRequest,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<Option<coland_storage::AccountRealmWindow>> {
    freeze_window(pool, request, sign, None).await
}

pub(crate) async fn freeze_window(
    pool: &PgPool,
    request: &coland_storage::AccountRealmWindowRequest,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
    owner: Option<&coland_storage::OwnerSidecarHistoryReader>,
) -> PersistenceResult<Option<coland_storage::AccountRealmWindow>> {
    use arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow;

    if !(1..=100).contains(&request.max_window_event_count) {
        return Err(window_rejected("max_window_event_count must be in 1..=100"));
    }
    if request.expires_at_ms <= request.now_ms
        || request.expires_at_ms - request.now_ms > coland_storage::MAX_ACCOUNT_WINDOW_TTL_MS
    {
        return Err(window_rejected(
            "the consumable deadline is outside the cursor lifetime",
        ));
    }
    arkret_wire::Cursor::new(request.window_cursor.clone())
        .map_err(|_| window_rejected("the window identity is not a cursor value"))?;
    let mut conn = SnapshotIssuanceConnection::acquire(pool, &request.realm_id).await?;
    let result = conn
        .transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query(owner::preparation_isolation(owner)).execute(&mut *conn).await?;
            // Agent qualification takes the owner and exclusive Realm cut before
            // reading tenure. Concurrent freezes must never upgrade shared tenure locks.
            if let Some(reader) = owner.filter(|r| r.agent_credentials().is_some()) {
                crate::boxed_future(|| owner::qualify(conn, reader, &request.realm_id, &request.issuer)).await?;
            }
            // Serialize current snapshot caching against retention GC.
            crate::sync_cursor::retention::lock(conn, false).await?;
            let Some(tenure) = sql_query(
                "SELECT service_id, generation FROM realm_authorities \
             WHERE realm_id=$1 FOR SHARE",
            )
            .bind::<Text, _>(request.realm_id.as_str())
            .get_result::<ReadTenureRow>(&mut *conn)
            .await
            .optional()?
            else {
                return Ok(None);
            };
            let (mut material, owner_cuts) = if let Some(reader) = owner {
                crate::boxed_future(|| owner::window_material(conn, reader, request)).await?
            } else {
                let Some(material) = crate::boxed_future(|| {
                    crate::snapshot_disclosure_gate::account_snapshot_material_in_connection(conn, &request.realm_id, &request.account)
                }).await? else { return Ok(None); };
                (material,Vec::new())
            };
            let generation = material.governance_generation;
            if i64::try_from(generation).ok() != Some(tenure.generation) {
                return Err(
                    window_rejected("material generation differs from the locked tenure").into(),
                );
            }
            if owner.is_none() {
            require_snapshot_serving_cut(
                conn,
                &request.account,
                &request.issuer,
                &tenure.service_id,
                &material,
            )
            .await?;
            } else if tenure.service_id != request.issuer.as_str() {
                return Err(undisclosable("private history requires the home governor").into());
            }
            if tenure.service_id != request.issuer.as_str()
                && let Some(pin) = crate::replica_current::pin_disclosure::window_basis(conn, &request.realm_id, &request.account).await?
                && (pin.pending || pin.other_reader)
            {
                if request.delivered_heads.is_empty() {
                    // This window promises complete current coverage. The caller
                    // obtains this reader's signed baseline before retrying.
                    let Some(original) = crate::boxed_future(|| served_current_snapshot(conn, &request.account, &request.issuer, &material)).await? else {
                        return Err(PersistenceError::Conflict("dependency_missing: Pin window requires its reader's complete signed snapshot".into()).into());
                    };
                    material.current_state_entries = original.current_state_entries;
                } else if pin.other_reader {
                    material.current_state_entries.retain(|row| !is_pin_row(row));
                }
            }
            let (selected_heads, streams_limited) = select_window_heads(
                &request.realm_id,
                &material.visible_stream_heads,
                request.selected_stream_refs.as_deref(),
            )?;
            let minimum_heads = request
                .delivered_heads
                .iter()
                .filter(|required| {
                    selected_heads
                        .iter()
                        .any(|head| head.stream_ref == required.stream_ref)
                })
                .cloned()
                .collect::<Vec<_>>();
            // A private window is authorized through the controller's PCR,
            // but each delivered position belongs to its own accepted Realm.
            for required in &minimum_heads {
                let source = if owner.is_some() {
                    required.stream_ref.require_realm_id().map_err(PersistenceError::database)?
                } else {
                    &request.realm_id
                };
                if crate::snapshot_disclosure_gate::continuation_heads_covered_in_material(
                    conn, source, &material, std::slice::from_ref(required),
                ).await? {
                    continue;
                }
                return Err(PersistenceError::Internal(
                    "Account continuation minimum head is not covered at the frozen cut".into(),
                )
                .into());
            }
            let per_stream_limit = request
                .max_window_event_count
                .min((100 / selected_heads.len()) as u32)
                .max(1);
            let mut owner_publication = owner.map(|_| coland_storage::OwnerSidecarWindowPublication {
                account:request.account.clone(), realm:request.realm_id.clone(), cursor:request.window_cursor.clone(),
                expires_at_ms:request.expires_at_ms, streams:Vec::with_capacity(selected_heads.len()),
            });
            let mut windows = Vec::with_capacity(selected_heads.len());
            let mut committed_events = Vec::new();
            for head in &selected_heads {
                let stream_ref = head.stream_ref.clone();
                stream_ref.require_realm_id().map_err(PersistenceError::database)?;
                let stream_key = crate::authority_commit::stream_key(&stream_ref)?;
                let floor = material
                    .retention_and_history_floor
                    .stream_floors
                    .iter()
                    .find(|floor| floor.stream_ref == stream_ref)
                    .ok_or_else(|| window_rejected("the proved cut has no Realm stream floor"))?;
                let floor = floor.oldest_position;
                let delivered_head = request
                    .delivered_heads
                    .iter()
                    .find(|delivered| delivered.stream_ref == stream_ref);
                let tail_start = (head.stream_position + 1)
                    .saturating_sub(u64::from(per_stream_limit))
                    .max(floor);
                let position = |value: u64| {
                    i64::try_from(value)
                        .map_err(|_| window_rejected("stream position exceeds storage"))
                };
                let delivered_is_ancestor = match delivered_head {
                    Some(delivered)
                        if delivered.stream_ref == stream_ref
                            && delivered.stream_position < head.stream_position
                            && delivered.stream_position + 1 >= tail_start =>
                    {
                        sql_query(
                            "SELECT commit_id AS present FROM stream_commits \
                     WHERE realm_id IS NOT DISTINCT FROM $1 AND stream_key=$2 AND stream_position=$3",
                        )
                        .bind::<diesel::sql_types::Nullable<Text>,_>(stream_ref.realm_id().map(|id|id.as_str()))
                        .bind::<Text, _>(&stream_key)
                        .bind::<super::BigInt, _>(position(delivered.stream_position)?)
                        .get_result::<CommitIdRow>(&mut *conn)
                        .await
                        .optional()?
                        .is_some_and(|row| row.present == delivered.commit_id.as_str())
                    }
                    _ => false,
                };
                // A reconnect must not replay an already delivered tail.
                let start = if delivered_head == Some(head) {
                    head.stream_position + 1
                } else {
                    match delivered_head {
                        Some(delivered) if delivered_is_ancestor => delivered.stream_position + 1,
                        _ => tail_start,
                    }
                };
                // Load only the delivered rows and, for a start above genesis, the
                // anchor Commit just below them: never the whole stream history.
                let lowest = start.saturating_sub(1).max(floor);
                let rows = sql_query(
                    "SELECT commit_row.commit_json, event_row.envelope \
             FROM stream_commits commit_row \
             LEFT JOIN canonical_events event_row ON event_row.pk=commit_row.event_pk \
             WHERE commit_row.realm_id IS NOT DISTINCT FROM $1 AND commit_row.stream_key=$2 \
               AND commit_row.stream_position >= $3 \
             ORDER BY commit_row.stream_position",
                )
                .bind::<diesel::sql_types::Nullable<Text>,_>(stream_ref.realm_id().map(|id|id.as_str()))
                .bind::<Text, _>(&stream_key)
                .bind::<super::BigInt, _>(position(lowest)?)
                .load::<WindowCommitRow>(&mut *conn)
                .await?;
                let mut chain = Vec::with_capacity(rows.len());
                for row in rows {
                    let commit: arkret_wire::StreamCommit = serde_json::from_value(row.commit_json)
                        .map_err(PersistenceError::database)?;
                    chain.push(match row.envelope {
                        Some(envelope) => arkret_wire::CommittedEventView::Full(
                            arkret_wire::CommittedEventFullView {
                                commit,
                                event: serde_json::from_value(envelope)
                                    .map_err(PersistenceError::database)?,
                            },
                        ),
                        None => arkret_wire::CommittedEventView::Withheld(
                            arkret_wire::CommittedEventWithheldView {
                                commit,
                                event_disclosure: arkret_wire::EventDisclosure {
                                    status: arkret_wire::EventDisclosureStatus::Withheld,
                                },
                            },
                        ),
                    });
                }
                let contiguous = chain.iter().enumerate().all(|(offset, view)| {
                    view.commit().stream_position == lowest + offset as u64
                        && (offset == 0
                            || view.commit().previous_commit_ref.as_ref()
                                == Some(&chain[offset - 1].commit().commit_id))
                });
                let tip = chain
                    .last()
                    .ok_or_else(|| window_rejected("the proved stream has no Commit"))?;
                if !contiguous
                    || tip.commit().stream_position != head.stream_position
                    || tip.commit().commit_id != head.commit_id
                {
                    return Err(window_rejected(
                        "the delivered chain differs from the proved head",
                    )
                    .into());
                }
                let start_index =
                    usize::try_from(start - lowest).map_err(|_| window_rejected("window start"))?;
                let full_rows = chain[start_index..]
                    .iter()
                    .filter_map(|view| match view {
                        arkret_wire::CommittedEventView::Full(row) => Some(row.clone()),
                        arkret_wire::CommittedEventView::Withheld(_) => None,
                    })
                    .collect();
                let disclosed = crate::committed_disclosure::disclose_to_member_in_connection(
                    conn,
                    full_rows,
                    &arkret_wire::ActorId::account(request.account.clone()),
                )
                .await?;
                let mut disclosed = disclosed.into_iter();
                let delivered: Vec<_> = chain[start_index..]
                    .iter()
                    .map(|view| match view {
                        arkret_wire::CommittedEventView::Full(_) => {
                            disclosed.next().ok_or_else(|| {
                                window_rejected("the disclosure result omitted a Commit")
                            })
                        }
                        arkret_wire::CommittedEventView::Withheld(_) => Ok(view.clone()),
                    })
                    .collect::<PersistenceResult<_>>()?;
                let encoded = arkret_canonical::canonical_json_bytes(&delivered)
                    .map_err(PersistenceError::database)?;
                let used_bytes = arkret_canonical::canonical_json_bytes(&committed_events)
                    .map_err(PersistenceError::database)?
                    .len();
                if used_bytes + encoded.len() > request.byte_budget {
                    return Err(window_rejected("the atomic window exceeds its byte budget").into());
                }
                committed_events.extend(delivered);
                // Readable history lies below the window only above the proved floor.
                let limited = start > floor;
                let window = RealmStreamWindow {
                    stream_ref: stream_ref.clone(),
                    head_commit_ref: head.commit_id.clone(),
                    next_position: head.stream_position + 1,
                    limited,
                    max_window_event_count: per_stream_limit,
                    complete: true,
                    e2ee_epoch: None,
                };
                window.validate().map_err(PersistenceError::database)?;
                if let Some(publication)=&mut owner_publication {
                    publication.streams.push((window.clone(),start));
                }
                windows.push(window);
            }
            // Budget the entire atomic detail payload before publishing any
            // issuance. Coverage repeats the current heads in an initial
            // baseline; reserve them even on subsequent detail turns.
            let current =
                arkret_models_collaboration::sync_frames::current_states::AccountStateView {
                    realm_id: request.realm_id.clone(),
                    governance_generation: generation,
                    stream_heads: material.visible_stream_heads.clone(),
                    entries: material.current_state_entries.clone(),
                };
            let payload_bytes = arkret_canonical::canonical_json_bytes(&(
                &windows,
                &committed_events,
                &current,
                &material.visible_stream_heads,
            ))
            .map_err(PersistenceError::database)?;
            if payload_bytes.len() > request.byte_budget {
                return Err(
                    window_rejected("the atomic detail payload exceeds its byte budget").into(),
                );
            }
            // Issue only the complete current cut.
            if let Some(reader) = owner {
                for cut in owner_cuts {
                    match crate::boxed_future(|| owner::issue_head(conn, reader, &cut, sign)).await {
                        Ok(_) => {}
                        Err(PersistenceError::SchemaViolation(reason)) => {
                            tracing::warn!(%reason, "private history original could not be issued");
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            } else if tenure.service_id == request.issuer.as_str() {
                let head_snapshot = sign(&material)?;
                if !coland_storage::signed_snapshot_matches_material(&head_snapshot, &material) {
                    return Err(PersistenceError::Internal(
                        "snapshot signer changed the proved disclosure material".to_owned(),
                    )
                    .into());
                }
                if coland_storage::enforce_inline_realm_state_snapshot_capacity(&head_snapshot)
                    .is_ok()
                {
                    issue_head_in_connection(conn, &request.account, &material, head_snapshot).await?;
                }
            }
            let mut windows = windows.into_iter();
            let window = windows
                .next()
                .ok_or_else(|| window_rejected("no selected window"))?;
            Ok(Some(coland_storage::AccountRealmWindow {
                owner_publication,
                governance_generation: generation,
                window,
                additional_windows: windows.collect(),
                streams_limited,
                committed_events,
                current_stream_heads: material.visible_stream_heads.clone(),
                current_state_entries: material.current_state_entries.clone(),
            }))
        })
        .await
        .map_err(snapshot_transaction_error);
    conn.finish(result).await
}

/// Reclaim issued snapshots on the retention sweep's exclusive lock (0441).
///
/// Reclaim expired issuances in bounded batches, preserving shared snapshots.
pub(crate) async fn prune_in_connection(
    conn: &mut AsyncPgConnection,
    now_ms: i64,
    batch: i64,
) -> Result<bool, PgTransactionError> {
    let issuances = sql_query(
        "WITH doomed AS ( \
           SELECT issued.snapshot_id, issued.account_id \
           FROM realm_state_snapshot_issuances issued \
           WHERE issued.issued_at <= to_timestamp(($1 - $2)::double precision / 1000) \
           ORDER BY issued.issued_at LIMIT $3 \
         ), removed AS ( \
           DELETE FROM realm_state_snapshot_issuances issued USING doomed \
           WHERE issued.snapshot_id = doomed.snapshot_id \
             AND issued.account_id = doomed.account_id \
           RETURNING issued.snapshot_id, issued.account_id \
         ), orphaned AS ( \
           DELETE FROM realm_state_snapshots snapshot \
           WHERE snapshot.snapshot_id IN (SELECT snapshot_id FROM removed) \
             AND NOT EXISTS ( \
               SELECT 1 FROM realm_state_snapshot_issuances remaining \
               WHERE remaining.snapshot_id = snapshot.snapshot_id \
                 AND NOT EXISTS (SELECT 1 FROM removed \
                                 WHERE removed.snapshot_id = remaining.snapshot_id \
                                   AND removed.account_id = remaining.account_id)) \
           RETURNING 1 \
         ) \
         SELECT count(*) AS present FROM removed",
    )
    .bind::<super::BigInt, _>(now_ms)
    .bind::<super::BigInt, _>(coland_storage::ISSUED_SNAPSHOT_RETENTION_MS)
    .bind::<super::BigInt, _>(batch)
    .get_result::<CountRow>(&mut *conn)
    .await?
    .present;
    Ok(issuances >= batch)
}

/// Locate only a snapshot previously issued to the caller. The subsequent
/// exact read still rechecks live disclosure at its own transaction cut.
pub(crate) async fn issued_snapshot_stream(
    pool: &PgPool,
    actor: &arkret_wire::ActorId,
    snapshot_id: &arkret_wire::RealmSnapshotId,
) -> PersistenceResult<Option<arkret_wire::StreamRef>> {
    let mut conn = pg_conn(pool).await?;
    let Some(row) = sql_query(
        "SELECT s.snapshot_json FROM realm_state_snapshots s
 JOIN realm_state_snapshot_issuances i USING(snapshot_id)
 WHERE s.snapshot_id=$1 AND i.account_id=$2 AND s.snapshot_json->>'realm_id'=s.realm_id",
    )
    .bind::<Text, _>(snapshot_id.as_str())
    .bind::<Text, _>(actor_key(actor)?)
    .get_result::<SnapshotJsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(None);
    };
    let snapshot: arkret_wire::RealmStateSnapshot =
        crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
            .await
            .map_err(PersistenceError::database)?;
    if snapshot.snapshot_id != *snapshot_id || derived_snapshot_id(&snapshot)? != *snapshot_id {
        return Err(PersistenceError::Internal("snapshot index mismatch".into()));
    }
    Ok(Some(arkret_wire::StreamRef::Realm {
        realm_id: snapshot.realm_id,
    }))
}

fn actor_key(actor: &arkret_wire::ActorId) -> PersistenceResult<String> {
    match actor {
        arkret_wire::ActorId::Account { account_id } => account_key(account_id),
        arkret_wire::ActorId::Realm { .. } => {
            arkret_canonical::canonical_json_string(actor).map_err(PersistenceError::database)
        }
        _ => Err(undisclosable(
            "Service actors do not receive member snapshots",
        )),
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{
        AccountId, CommitStreamHead, DidCoreId, DidUrl, EventId, HistoryAccess, RealmId,
        RealmSnapshotId, RetentionAndHistoryFloor, StreamCommitId, StreamHistoryFloor, StreamRef,
    };

    use super::*;

    fn account(principal: &str) -> AccountId {
        AccountId::new(
            DidCoreId::new(principal).unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }

    fn signed_snapshot() -> arkret_wire::RealmStateSnapshot {
        let realm_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x51; 32],
        ));
        let stream_ref = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let material = coland_storage::RealmStateSnapshotMaterial {
            realm_id,
            governance_generation: 0,
            visible_stream_heads: vec![CommitStreamHead {
                stream_ref: stream_ref.clone(),
                stream_position: 0,
                commit_id: StreamCommitId::from_digest([0x52; 32]),
            }],
            current_state_entries: Vec::new(),
            retention_and_history_floor: RetentionAndHistoryFloor {
                history_access: HistoryAccess::SinceJoin,
                stream_floors: vec![StreamHistoryFloor {
                    stream_ref,
                    oldest_position: 0,
                }],
            },
        };
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            &material,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]),
            arkret_canonical::Timestamp::now(),
        )
        .unwrap()
    }

    #[test]
    fn observed_pin_disclosure_changes_only_on_a_newer_account_cut() {
        use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, MessageId, PinScope};
        let alice = account("ak:did_core:web:alice.example");
        let mut snapshot = signed_snapshot();
        let source = &snapshot.visible_stream_heads[0];
        let target = MessageId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x35; 32],
        ));
        let prior_row = CurrentState::Value {
            selector: CurrentSelector::Pin {
                pin_scope: PinScope::Realm {
                    id: snapshot.realm_id.clone(),
                },
            },
            revision: CurrentRevision {
                commit_id: source.commit_id.clone(),
                stream_position: source.stream_position,
            },
            value: serde_json::json!({"entries": [{"target_ref":target, "rank":"a0"}]}),
        };
        let minimum = coland_storage::RealmStateSnapshotMaterial {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            visible_stream_heads: snapshot.visible_stream_heads.clone(),
            current_state_entries: vec![prior_row.clone()],
            retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
        };
        let mut filtered = prior_row;
        let CurrentState::Value { value, .. } = &mut filtered;
        *value = serde_json::json!({"entries":[]});
        snapshot.current_state_entries = vec![filtered.clone()];
        assert!(require_observed_cut(&alice, &snapshot, &minimum, &minimum, true).is_err());

        snapshot.visible_stream_heads[0].stream_position += 1;
        snapshot.visible_stream_heads[0].commit_id = StreamCommitId::from_digest([0x57; 32]);
        let mut current = minimum.clone();
        current.visible_stream_heads = snapshot.visible_stream_heads.clone();
        current.current_state_entries = vec![filtered];
        require_observed_cut(&alice, &snapshot, &minimum, &current, true).unwrap();
        let CurrentState::Value { value, .. } = &mut snapshot.current_state_entries[0];
        *value = serde_json::json!({"entries":[{"target_ref":target,"rank":"b0"}]});
        current.current_state_entries = snapshot.current_state_entries.clone();
        assert!(require_observed_cut(&alice, &snapshot, &minimum, &current, true).is_err());
    }

    #[tokio::test]
    async fn observed_pin_originals_are_isolated_by_account() {
        use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, MessageId, PinScope};
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = database.pool().get().await.unwrap();
        let alice = account("ak:did_core:web:alice.example");
        let bob = account("ak:did_core:web:bob.example");
        let base = signed_snapshot();
        let head = &base.visible_stream_heads[0];
        let target = MessageId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x64; 32],
        ));
        let sign = |value| {
            let material = coland_storage::RealmStateSnapshotMaterial {
                realm_id: base.realm_id.clone(),
                governance_generation: base.governance_generation,
                visible_stream_heads: base.visible_stream_heads.clone(),
                retention_and_history_floor: base.retention_and_history_floor.clone(),
                current_state_entries: vec![CurrentState::Value {
                    selector: CurrentSelector::Pin {
                        pin_scope: PinScope::Realm {
                            id: base.realm_id.clone(),
                        },
                    },
                    revision: CurrentRevision {
                        commit_id: head.commit_id.clone(),
                        stream_position: head.stream_position,
                    },
                    value,
                }],
            };
            coland_services::authority_commit::build_signed_realm_state_snapshot(
                &material,
                DidUrl::new("did:web:station.example#station-signing").unwrap(),
                &ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]),
                base.created_at,
            )
            .unwrap()
        };
        let visible = sign(serde_json::json!({"entries":[{"target_ref":target,"rank":"a0"}]}));
        let hidden = sign(serde_json::json!({"entries":[]}));
        issue_actor_in_connection(
            &mut conn,
            &arkret_wire::ActorId::account(alice.clone()),
            &visible,
        )
        .await
        .unwrap();
        guard_account_pin_originals(&mut conn, &bob, &hidden)
            .await
            .unwrap();
        issue_actor_in_connection(
            &mut conn,
            &arkret_wire::ActorId::account(bob.clone()),
            &hidden,
        )
        .await
        .unwrap();
        assert!(
            guard_account_pin_originals(&mut conn, &bob, &visible)
                .await
                .is_err()
        );
        assert!(
            guard_account_pin_originals(&mut conn, &alice, &hidden)
                .await
                .is_err()
        );
        guard_account_pin_originals(&mut conn, &alice, &visible)
            .await
            .unwrap();
        guard_account_pin_originals(&mut conn, &bob, &hidden)
            .await
            .unwrap();
    }

    #[test]
    fn account_window_stream_cap_keeps_realm_and_explicit_batches_are_exact() {
        let realm_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x51; 32],
        ));
        let realm_ref = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let mut heads = vec![CommitStreamHead {
            stream_ref: realm_ref.clone(),
            stream_position: 0,
            commit_id: StreamCommitId::from_digest([0x52; 32]),
        }];
        for i in 0..65u8 {
            heads.push(CommitStreamHead {
                stream_ref: StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [i; 32],
                    )),
                },
                stream_position: 0,
                commit_id: StreamCommitId::from_digest([i; 32]),
            });
        }
        let (at_limit, limited) = select_window_heads(&realm_id, &heads[..64], None).unwrap();
        assert_eq!(at_limit.len(), 64);
        assert!(!limited);
        let (default, limited) = select_window_heads(&realm_id, &heads, None).unwrap();
        assert_eq!(default.len(), 64);
        assert!(limited);
        assert!(default.iter().any(|head| head.stream_ref == realm_ref));
        let mut expected_sidecars = heads[1..].to_vec();
        expected_sidecars
            .sort_by_key(|head| arkret_canonical::canonical_json_bytes(&head.stream_ref).unwrap());
        assert_eq!(
            default
                .iter()
                .filter(|head| head.stream_ref != realm_ref)
                .cloned()
                .collect::<Vec<_>>(),
            expected_sidecars[..63],
        );
        let omitted = expected_sidecars[63].stream_ref.clone();
        let (explicit, limited) =
            select_window_heads(&realm_id, &heads, Some(std::slice::from_ref(&omitted))).unwrap();
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].stream_ref, omitted);
        assert!(!limited);
        assert!(select_window_heads(&realm_id, &heads, Some(&[omitted.clone(), omitted])).is_err());
        let too_many = heads[1..66]
            .iter()
            .map(|head| head.stream_ref.clone())
            .collect::<Vec<_>>();
        assert!(select_window_heads(&realm_id, &heads, Some(&too_many)).is_err());
    }

    #[test]
    fn oversized_row_cannot_be_signed_even_if_manifest_is_small() {
        let base = signed_snapshot();
        let sized = |payload: usize| {
            let material = coland_storage::RealmStateSnapshotMaterial {
                realm_id: base.realm_id.clone(),
                governance_generation: 0,
                visible_stream_heads: base.visible_stream_heads.clone(),
                current_state_entries: vec![arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmProfile,
                    revision: arkret_wire::CurrentRevision {
                        commit_id: base.visible_stream_heads[0].commit_id.clone(),
                        stream_position: 0,
                    },
                    value: serde_json::json!({"schema":"ak.schema.realm_profile.v1","title":"capacity","summary": "x".repeat(payload)}),
                }],
                retention_and_history_floor: base.retention_and_history_floor.clone(),
            };
            coland_services::authority_commit::build_signed_realm_state_snapshot(
                &material,
                DidUrl::new("did:web:station.example#station-signing").unwrap(),
                &ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]),
                base.created_at,
            )
        };
        let small = sized(0).unwrap();
        coland_storage::enforce_inline_realm_state_snapshot_capacity(&small).unwrap();
        assert!(sized(1_048_576).is_err());
    }

    async fn wait_for_session_lock(
        conn: &mut AsyncPgConnection,
        key: &str,
        waiting: bool,
        expected: i64,
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let row = sql_query(
                    "SELECT COUNT(*) AS present FROM pg_locks \
                     WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) \
                       AND classid=((hashtextextended($1,0)>>32)&4294967295)::oid \
                       AND objid=(hashtextextended($1,0)&4294967295)::oid AND objsubid=1 \
                       AND granted=$2",
                ).bind::<Text, _>(key).bind::<super::super::Bool, _>(!waiting)
                    .get_result::<CountRow>(&mut *conn).await.unwrap();
                if row.present == expected { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("the database must expose the expected session-lock state");
    }

    #[tokio::test]
    async fn coordinated_reissue_waits_before_establishing_its_repeatable_read_cut() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let alice = account("ak:did_core:web:alice.example");
        let snapshot = signed_snapshot();
        let material = coland_storage::RealmStateSnapshotMaterial {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            visible_stream_heads: snapshot.visible_stream_heads.clone(),
            current_state_entries: snapshot.current_state_entries.clone(),
            retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
        };
        PgIssuedRealmSnapshotArchive::new(pool.clone())
            .issue(&alice, &snapshot)
            .await
            .unwrap();
        let mut first = SnapshotIssuanceConnection::acquire(&pool, &snapshot.realm_id)
            .await
            .unwrap();
        let key = first.realm_lock.clone();
        let second = tokio::spawn({
            let (pool, alice, snapshot, material) = (
                pool.clone(),
                alice.clone(),
                snapshot.clone(),
                material.clone(),
            );
            async move {
                let mut conn = SnapshotIssuanceConnection::acquire(&pool, &snapshot.realm_id)
                    .await
                    .unwrap();
                let result = conn
                    .transaction::<_, PgTransactionError, _>(async |conn| {
                        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                            .execute(&mut *conn)
                            .await?;
                        crate::sync_cursor::retention::lock(conn, false).await?;
                        issue_head_in_connection(conn, &alice, &material, snapshot.clone())
                            .await
                            .map_err(Into::into)
                    })
                    .await
                    .map_err(snapshot_transaction_error);
                conn.finish(result).await
            }
        });
        let mut observer = pg_conn(&pool).await.unwrap();
        wait_for_session_lock(&mut observer, &key, true, 1).await;
        let result = first
            .transaction::<_, PgTransactionError, _>(async |conn| {
                sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .execute(&mut *conn)
                    .await?;
                crate::sync_cursor::retention::lock(conn, false).await?;
                issue_head_in_connection(conn, &alice, &material, snapshot.clone())
                    .await
                    .map_err(Into::into)
            })
            .await
            .map_err(snapshot_transaction_error);
        assert_eq!(first.finish(result).await.unwrap(), snapshot);
        assert_eq!(second.await.unwrap().unwrap(), snapshot);
        wait_for_session_lock(&mut observer, &key, false, 0).await;
        let count = sql_query(
            "SELECT COUNT(*) AS present FROM realm_state_snapshot_issuances WHERE snapshot_id=$1",
        )
        .bind::<Text, _>(snapshot.snapshot_id.as_str())
        .get_result::<CountRow>(&mut *observer)
        .await
        .unwrap();
        assert_eq!(count.present, 1);
    }

    #[tokio::test]
    async fn cancelled_issuance_lock_wait_discards_the_pooled_session() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let realm = signed_snapshot().realm_id;
        let held = SnapshotIssuanceConnection::acquire(&pool, &realm)
            .await
            .unwrap();
        let key = held.realm_lock.clone();
        let waiting = tokio::spawn({
            let (pool, realm) = (pool.clone(), realm.clone());
            async move { SnapshotIssuanceConnection::acquire(&pool, &realm).await }
        });
        let mut observer = pg_conn(&pool).await.unwrap();
        wait_for_session_lock(&mut observer, &key, true, 1).await;
        waiting.abort();
        assert!(
            waiting
                .await
                .err()
                .expect("waiting task was cancelled")
                .is_cancelled()
        );
        wait_for_session_lock(&mut observer, &key, true, 0).await;
        held.finish(Ok(())).await.unwrap();
        wait_for_session_lock(&mut observer, &key, false, 0).await;
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            SnapshotIssuanceConnection::acquire(&pool, &realm),
        )
        .await
        .unwrap()
        .unwrap();
        next.finish(Ok(())).await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_issuance_transaction_rolls_back_and_releases_session_locks() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let realm = signed_snapshot().realm_id;
        let (started, ready) = tokio::sync::oneshot::channel();
        let pending = tokio::spawn({
            let (pool, realm) = (pool.clone(), realm.clone());
            async move {
                let mut conn = SnapshotIssuanceConnection::acquire(&pool, &realm)
                    .await
                    .unwrap();
                let result = conn
                    .transaction::<_, PgTransactionError, _>(async |conn| {
                        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                            .execute(&mut *conn)
                            .await?;
                        crate::sync_cursor::retention::lock(conn, false).await?;
                        started.send(()).unwrap();
                        std::future::pending::<()>().await;
                        Ok(())
                    })
                    .await
                    .map_err(snapshot_transaction_error);
                conn.finish(result).await
            }
        });
        ready.await.unwrap();
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            SnapshotIssuanceConnection::acquire(&pool, &realm),
        )
        .await
        .unwrap()
        .unwrap();
        next.finish(Ok(())).await.unwrap();
        let mut observer = pg_conn(&pool).await.unwrap();
        // The exclusive GC lock also proves cancellation left no shared
        // retention lock behind on an idle pooled session.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sql_query("SELECT pg_advisory_xact_lock($1)")
                .bind::<super::super::BigInt, _>(crate::sync_cursor::retention::LOCK_KEY)
                .execute(&mut *observer),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn unchanged_cut_reuses_one_original_across_read_only_transactions() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let alice = account("ak:did_core:web:alice.example");
        let snapshot = signed_snapshot();
        let material = coland_storage::RealmStateSnapshotMaterial {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            visible_stream_heads: snapshot.visible_stream_heads.clone(),
            current_state_entries: snapshot.current_state_entries.clone(),
            retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
        };
        PgIssuedRealmSnapshotArchive::new(pool.clone())
            .issue(&alice, &snapshot)
            .await
            .unwrap();
        let mut stale = pg_conn(&pool).await.unwrap();
        let mut current = pg_conn(&pool).await.unwrap();
        let result = stale
            .transaction::<_, PgTransactionError, _>(async |conn| {
                sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .execute(&mut *conn)
                    .await?;
                // This SELECT establishes the old MVCC cut, just as the
                // production shared retention lock does before issuance.
                crate::sync_cursor::retention::lock(conn, false).await?;
                let reissued = current
                    .transaction::<_, PgTransactionError, _>(async |conn| {
                        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                            .execute(&mut *conn)
                            .await?;
                        crate::sync_cursor::retention::lock(conn, false).await?;
                        issue_head_in_connection(conn, &alice, &material, snapshot.clone())
                            .await
                            .map_err(Into::into)
                    })
                    .await?;
                assert_eq!(reissued, snapshot);
                issue_head_in_connection(conn, &alice, &material, snapshot.clone())
                    .await
                    .map_err(Into::into)
            })
            .await;
        assert_eq!(
            result.map_err(snapshot_transaction_error).unwrap(),
            snapshot
        );
        let retained =
            sql_query("SELECT snapshot_json FROM realm_state_snapshots WHERE snapshot_id=$1")
                .bind::<Text, _>(snapshot.snapshot_id.as_str())
                .get_result::<SnapshotJsonRow>(&mut *stale)
                .await
                .unwrap();
        assert_eq!(
            retained.snapshot_json,
            serde_json::to_value(&snapshot).unwrap()
        );
        let count = sql_query(
            "SELECT COUNT(*) AS present FROM realm_state_snapshot_issuances WHERE snapshot_id=$1",
        )
        .bind::<Text, _>(snapshot.snapshot_id.as_str())
        .get_result::<CountRow>(&mut *stale)
        .await
        .unwrap();
        assert_eq!(count.present, 1, "both readers share a single issuance");
        // A new transaction sees the unchanged object and safely reissues it.
        let reissued = stale
            .transaction::<_, PgTransactionError, _>(async |conn| {
                sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .execute(&mut *conn)
                    .await?;
                crate::sync_cursor::retention::lock(conn, false).await?;
                issue_head_in_connection(conn, &alice, &material, snapshot.clone())
                    .await
                    .map_err(Into::into)
            })
            .await
            .map_err(snapshot_transaction_error)
            .unwrap();
        assert_eq!(reissued, snapshot);
    }

    #[tokio::test]
    async fn issued_snapshot_is_exact_immutable_account_scoped_and_rechecked() {
        let database = crate::test_database::TestDatabase::lease().await;
        let archive = PgIssuedRealmSnapshotArchive::new(database.pool());
        let alice = account("ak:did_core:web:alice.example");
        let bob = account("ak:did_core:web:bob.example");
        let issuer = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let snapshot = signed_snapshot();
        let wrong_realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x54; 32],
        ));
        let wrong_ref = RealmSnapshotId::from_digest([0x55; 32]);
        let read = |account: &AccountId, realm: &RealmId, id: &RealmSnapshotId| {
            let (archive, account, realm, id, issuer) = (
                archive.clone(),
                account.clone(),
                realm.clone(),
                id.clone(),
                issuer.clone(),
            );
            async move { archive.by_ref(&account, &realm, &id, &issuer).await }
        };

        assert!(
            read(&alice, &snapshot.realm_id, &snapshot.snapshot_id)
                .await
                .unwrap()
                .is_none()
        );
        archive.issue(&alice, &snapshot).await.unwrap();
        archive.issue(&alice, &snapshot).await.unwrap();
        // Issuance alone is not disclosure: this Realm has no governing
        // authority or Account join row at the read cut, so the exact
        // issued object is withheld rather than returned.
        assert!(matches!(
            read(&alice, &snapshot.realm_id, &snapshot.snapshot_id).await,
            Err(PersistenceError::SchemaViolation(_)),
        ));
        for (account, realm, id) in [
            (&bob, &snapshot.realm_id, &snapshot.snapshot_id),
            (&alice, &wrong_realm, &snapshot.snapshot_id),
            (&alice, &snapshot.realm_id, &wrong_ref),
        ] {
            assert!(read(account, realm, id).await.unwrap().is_none());
        }

        let mut forged_same_ref = snapshot.clone();
        forged_same_ref.signature.signature = arkret_wire::Base64UrlString::new("AA").unwrap();
        assert!(matches!(
            archive.issue(&alice, &forged_same_ref).await,
            Err(PersistenceError::Conflict(_)),
        ));
        // A private handoff-style row with no issuance is never exposed.
        let handoff = {
            let mut other = snapshot.clone();
            other.created_at -= jiff::SignedDuration::from_secs(1);
            let material = coland_storage::RealmStateSnapshotMaterial {
                realm_id: other.realm_id.clone(),
                governance_generation: other.governance_generation,
                visible_stream_heads: other.visible_stream_heads.clone(),
                current_state_entries: other.current_state_entries.clone(),
                retention_and_history_floor: other.retention_and_history_floor.clone(),
            };
            coland_services::authority_commit::build_signed_realm_state_snapshot(
                &material,
                DidUrl::new("did:web:station.example#station-signing").unwrap(),
                &ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]),
                other.created_at,
            )
            .unwrap()
        };
        let mut conn = pg_conn(&database.pool()).await.unwrap();
        sql_query(
            "INSERT INTO realm_state_snapshots \
             (snapshot_id, realm_id, governance_generation, snapshot_json, created_at) \
             VALUES ($1,$2,0,$3,$4)",
        )
        .bind::<Text, _>(handoff.snapshot_id.as_str())
        .bind::<Text, _>(handoff.realm_id.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(&handoff).unwrap())
        .bind::<Timestamptz, _>(handoff.created_at)
        .execute(&mut conn)
        .await
        .unwrap();
        store_pages(&mut conn, &handoff).await.unwrap();
        assert!(
            read(&alice, &handoff.realm_id, &handoff.snapshot_id)
                .await
                .unwrap()
                .is_none()
        );
        // The newer Account-issued object never becomes the Realm-wide anchor.
        let store = crate::PgAuthorityCommitStore {
            pool: database.pool(),
        };
        assert_eq!(
            coland_storage::SnapshotPort::latest_snapshot(&store, &snapshot.realm_id)
                .await
                .unwrap(),
            Some(handoff),
        );
    }
}

pub(crate) async fn store_pages(
    conn: &mut AsyncPgConnection,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    for (index, entries) in snapshot
        .compact_pages()
        .map_err(PersistenceError::database)?
        .into_iter()
        .enumerate()
    {
        let changed=sql_query("INSERT INTO realm_state_snapshot_pages(snapshot_id,page_index,entries)
            VALUES ($1,$2,$3) ON CONFLICT (snapshot_id,page_index) DO UPDATE SET entries=EXCLUDED.entries
            WHERE realm_state_snapshot_pages.entries=EXCLUDED.entries")
            .bind::<Text,_>(snapshot.snapshot_id.as_str())
            .bind::<diesel::sql_types::Integer,_>(index as i32)
            .bind::<Jsonb,_>(serde_json::to_value(entries).map_err(PersistenceError::database)?)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if changed != 1 {
            return Err(PersistenceError::Conflict(
                "conflicting snapshot page".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn load_pages(
    conn: &mut AsyncPgConnection,
    body: Value,
) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
    let manifest: arkret_wire::SnapshotManifest =
        serde_json::from_value(body).map_err(PersistenceError::database)?;
    let id = manifest.snapshot_id.clone();
    let count = manifest.page_digests.len();
    // This is a local assembly. The marker never leaves storage.
    let mut assembly = arkret_wire::SnapshotFirst {
        manifest,
        page: None,
        next_cursor: Some("ak:cursor:AA".into()),
    }
    .start()
    .map_err(PersistenceError::database)?;
    for index in 0..count {
        let row=sql_query("SELECT entries AS payload FROM realm_state_snapshot_pages WHERE snapshot_id=$1 AND page_index=$2")
            .bind::<Text,_>(id.as_str()).bind::<diesel::sql_types::Integer,_>(index as i32)
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        assembly
            .push(arkret_wire::SnapshotPage {
                snapshot_id: id.clone(),
                page_index: index as u16,
                entries: serde_json::from_value(row.payload).map_err(PersistenceError::database)?,
                next_cursor: (index + 1 < count).then(|| "ak:cursor:AA".into()),
            })
            .map_err(PersistenceError::database)?;
    }
    assembly.finish().map_err(PersistenceError::database)
}

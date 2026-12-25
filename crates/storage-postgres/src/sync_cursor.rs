use super::{
    BigInt, CursorRevocation, Jsonb, Nullable, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, QueryableByName, RunQueryDsl, SyncCursorRecord, SyncCursorStore,
    Text, Timestamptz, Value, async_trait, pg_conn, sql_query, sql_types,
};
pub(crate) mod retention;
use diesel_async::AsyncConnection;
pub struct PgSyncCursorStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct AccountWatermarksRow {
    #[diesel(sql_type = BigInt)]
    summary_revision: i64,
    #[diesel(sql_type = BigInt)]
    global_revision: i64,
}
#[derive(QueryableByName)]
struct GlobalReadRow {
    #[diesel(sql_type = Text)]
    item_key: String,
    #[diesel(sql_type = BigInt)]
    channel_position: i64,
    #[diesel(sql_type = BigInt)]
    revision: i64,
    #[diesel(sql_type = sql_types::Bool)]
    deleted: bool,
    #[diesel(sql_type = Jsonb)]
    payload: Value,
}
#[derive(QueryableByName)]
struct SummaryWatermarkRow {
    #[diesel(sql_type = BigInt)]
    revision: i64,
}
#[derive(QueryableByName)]
struct SummaryReadRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = BigInt)]
    revision: i64,
    #[diesel(sql_type = BigInt)]
    activity_position: i64,
    #[diesel(sql_type = Nullable<BigInt>)]
    valid_until: Option<i64>,
    #[diesel(sql_type = Nullable<Text>)]
    membership: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    title: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    default_strand_id: Option<String>,
    #[diesel(sql_type = sql_types::Bool)]
    invalidated: bool,
    #[diesel(sql_type = Nullable<Text>)]
    current_membership: Option<String>,
    #[diesel(sql_type = sql_types::Bool)]
    current_available: bool,
}
impl From<SummaryReadRow> for coland_storage::AccountSummaryVersion {
    fn from(row: SummaryReadRow) -> Self {
        Self {
            key: coland_storage::AccountSummaryKey {
                realm_id: row.realm_id,
                revision: row.revision,
                activity_position: row.activity_position,
            },
            valid_until: row.valid_until,
            membership: row.membership,
            title: row.title,
            default_strand_id: row.default_strand_id,
            invalidated: row.invalidated,
            current_membership: row.current_membership,
            current_available: row.current_available,
        }
    }
}

#[derive(QueryableByName)]
struct SyncCursorRow {
    #[diesel(sql_type = Text)]
    handle: String,
    #[diesel(sql_type = Nullable<Text>)]
    binding_subject: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    device_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    session_chain_handle: Option<String>,
    #[diesel(sql_type = Text)]
    service_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Nullable<Text>)]
    filter_digest: Option<String>,
    #[diesel(sql_type = Text)]
    purpose: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    positions: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    target: Option<Value>,
    #[diesel(sql_type = BigInt)]
    issued_at_ms: i64,
    #[diesel(sql_type = BigInt)]
    expires_at_ms: i64,
}
impl From<SyncCursorRow> for SyncCursorRecord {
    fn from(row: SyncCursorRow) -> Self {
        SyncCursorRecord {
            handle: row.handle,
            binding_subject: row.binding_subject,
            device_id: row.device_id,
            session_chain_handle: row.session_chain_handle,
            service_id: row.service_id,
            filter_digest: row.filter_digest,
            purpose: row.purpose,
            positions: row.positions,
            target: row.target,
            issued_at_ms: row.issued_at_ms,
            expires_at_ms: row.expires_at_ms,
        }
    }
}
#[async_trait]
impl SyncCursorStore for PgSyncCursorStore {
    async fn account_sync_watermarks(&self) -> PersistenceResult<(i64, i64)> {
        retention::freeze(&self.pool).await
    }
    async fn account_global_watermark(&self) -> PersistenceResult<i64> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("SELECT revision FROM account_global_clock WHERE singleton")
            .get_result::<SummaryWatermarkRow>(&mut conn)
            .await
            .map(|row| row.revision)
            .map_err(PersistenceError::database)
    }
    async fn account_global_channel_position(
        &self,
        actor_key: &str,
        channel: &str,
        watermark: i64,
    ) -> PersistenceResult<i64> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT COALESCE(MAX(channel_position), 0)::bigint AS revision \
             FROM account_global_versions \
             WHERE actor_key = $1 AND channel = $2 AND revision <= $3",
        )
        .bind::<Text, _>(actor_key)
        .bind::<Text, _>(channel)
        .bind::<BigInt, _>(watermark)
        .get_result::<SummaryWatermarkRow>(&mut conn)
        .await
        .map(|row| row.revision)
        .map_err(PersistenceError::database)
    }
    async fn account_global_page(
        &self,
        actor_key: &str,
        channel: &str,
        watermark: i64,
        after_key: &str,
        after_revision: Option<i64>,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::AccountGlobalVersion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            retention::check(conn, None, Some(after_revision.unwrap_or(watermark))).await?;
            let result: PersistenceResult<_> = async {
        let rows = sql_query("WITH candidates AS MATERIALIZED (SELECT item_key,channel_position,revision,(deleted OR (channel='account_data_events' AND NOT EXISTS (SELECT 1 FROM actor_private_events e WHERE e.kind='ak.account_data.set' AND e.event_id=v.payload->'value'->>'event_id')) OR (channel='device_lists' AND NOT COALESCE(account_device_interest_visible(v.actor_key,v.item_key),FALSE))) AS deleted,CASE WHEN channel='account_data_events' AND NOT EXISTS (SELECT 1 FROM actor_private_events e WHERE e.kind='ak.account_data.set' AND e.event_id=v.payload->'value'->>'event_id') THEN jsonb_build_object('source','invalidated') ELSE payload END AS payload,CASE WHEN channel='notifications' THEN 1 ELSE octet_length(payload::text)+256 END AS byte_count FROM account_global_versions v WHERE actor_key=$1 AND channel=$2 AND revision<=$3 AND (($5::bigint IS NULL AND item_key>$4 AND (valid_until IS NULL OR valid_until>$3)) OR ($5::bigint IS NOT NULL AND revision>$5)) ORDER BY CASE WHEN $5::bigint IS NULL THEN item_key ELSE '' END, revision LIMIT $6), bounded AS (SELECT *,sum(byte_count) OVER (ORDER BY CASE WHEN $5::bigint IS NULL THEN item_key ELSE '' END, revision) AS total FROM candidates) SELECT item_key,channel_position,revision,deleted,CASE WHEN total>6291456 THEN jsonb_build_object('_budget_boundary',true,'_oversized',byte_count>6291456) ELSE payload END AS payload FROM bounded WHERE total-byte_count<=6291456 ORDER BY CASE WHEN $5::bigint IS NULL THEN item_key ELSE '' END,revision")
            .bind::<Text,_>(actor_key).bind::<Text,_>(channel).bind::<BigInt,_>(watermark).bind::<Text,_>(after_key).bind::<Nullable<BigInt>,_>(after_revision).bind::<BigInt,_>(limit.min(101) as i64)
            .load::<GlobalReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| {
                let mut payload = row.payload;
                if payload.get("_budget_boundary").is_some() {
                    return Ok(coland_storage::AccountGlobalVersion {
                        item_key: row.item_key,
                        channel_position: row.channel_position,
                        revision: row.revision,
                        deleted: row.deleted,
                        payload,
                    });
                }
                if matches!(channel, "notifications" | "station_cas") {
                    normalize_projection_times(&mut payload)?;
                }
                if channel == "notifications" {
                    payload = crate::notifications::global_notification_payload(payload)?;
                }
                Ok(coland_storage::AccountGlobalVersion {
                    item_key: row.item_key,
                    channel_position: row.channel_position,
                    revision: row.revision,
                    deleted: row.deleted,
                    payload,
                })
            })
            .collect()
            }.await;
            Ok(result?)
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn account_summary_watermark(&self) -> PersistenceResult<i64> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("SELECT revision FROM account_summary_clock WHERE singleton")
            .get_result::<SummaryWatermarkRow>(&mut conn)
            .await
            .map(|row| row.revision)
            .map_err(PersistenceError::database)
    }

    async fn account_summary_page(
        &self,
        actor_key: &str,
        watermark: i64,
        after: Option<&coland_storage::AccountSummaryKey>,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::AccountSummaryVersion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            retention::check(conn, Some(watermark), None).await?;
            let result: PersistenceResult<_> = async {
                // Limit the index scan itself before applying snapshot validity. Old
                // versions consume the scan budget and still advance the private key.
                sql_query(
                    "WITH candidates AS MATERIALIZED (
            SELECT * FROM account_summary_versions v WHERE actor_key = $1
              AND ($3::bigint IS NULL OR activity_position < $3
                OR (activity_position = $3 AND realm_id COLLATE \"C\" > $4 COLLATE \"C\")
                OR (activity_position = $3 AND realm_id = $4 AND revision < $5))
            ORDER BY activity_position DESC, realm_id COLLATE \"C\", revision DESC LIMIT $6
        ) SELECT v.realm_id, v.revision, v.activity_position, v.valid_until,
            v.membership, v.title, v.default_strand_id, v.invalidated,
            c.membership AS current_membership, COALESCE(c.available, FALSE) AS current_available
          FROM candidates v LEFT JOIN account_summary_current c
            ON c.actor_key = v.actor_key AND c.realm_id = v.realm_id
          WHERE $2 >= 0
          ORDER BY v.activity_position DESC, v.realm_id COLLATE \"C\", v.revision DESC",
                )
                .bind::<Text, _>(actor_key)
                .bind::<BigInt, _>(watermark)
                .bind::<Nullable<BigInt>, _>(after.map(|key| key.activity_position))
                .bind::<Nullable<Text>, _>(after.map(|key| key.realm_id.as_str()))
                .bind::<Nullable<BigInt>, _>(after.map(|key| key.revision))
                .bind::<BigInt, _>(limit.clamp(1, 200) as i64)
                .load::<SummaryReadRow>(&mut *conn)
                .await
                .map(|rows| rows.into_iter().map(Into::into).collect())
                .map_err(PersistenceError::database)
            }
            .await;
            Ok(result?)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn account_summary_changes(
        &self,
        actor_key: &str,
        after: i64,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::AccountSummaryVersion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            retention::check(conn, Some(after), None).await?;
            let result: PersistenceResult<_> = async {
                sql_query(
                    "WITH candidates AS MATERIALIZED (
            SELECT * FROM account_summary_versions WHERE actor_key = $1 AND revision > $2
            ORDER BY revision, realm_id COLLATE \"C\" LIMIT $3
        ) SELECT v.realm_id, v.revision, v.activity_position, v.valid_until,
            v.membership, v.title, v.default_strand_id, v.invalidated,
            c.membership AS current_membership, COALESCE(c.available, FALSE) AS current_available
          FROM candidates v LEFT JOIN account_summary_current c
            ON c.actor_key = v.actor_key AND c.realm_id = v.realm_id
          ORDER BY v.revision, v.realm_id COLLATE \"C\"",
                )
                .bind::<Text, _>(actor_key)
                .bind::<BigInt, _>(after)
                .bind::<BigInt, _>(limit.clamp(1, 100) as i64)
                .load::<SummaryReadRow>(&mut *conn)
                .await
                .map(|rows| rows.into_iter().map(Into::into).collect())
                .map_err(PersistenceError::database)
            }
            .await;
            Ok(result?)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn get(&self, handle: &str) -> PersistenceResult<Option<SyncCursorRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        get_in_connection(&mut conn, handle).await
    }

    async fn save_frozen_list(
        &self,
        record: &SyncCursorRecord,
        snapshot: &str,
        rows: &serde_json::Value,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            upsert_in_connection(conn, record, &[]).await?;
            sql_query("INSERT INTO sync_frozen_list_rows(snapshot_id,ordinal,payload,expires_at_ms)
                       SELECT $1,n-1,entry,$3 FROM jsonb_array_elements($2) WITH ORDINALITY AS items(entry,n)")
                .bind::<Text,_>(snapshot).bind::<Jsonb,_>(rows).bind::<BigInt,_>(record.expires_at_ms)
                .execute(&mut *conn).await?;
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn frozen_rows(
        &self,
        snapshot: &str,
        expiry: i64,
        range: std::ops::Range<i64>,
    ) -> PersistenceResult<Vec<serde_json::Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT payload FROM sync_frozen_list_rows
                   WHERE snapshot_id=$1 AND expires_at_ms=$2 AND expires_at_ms>$5
                     AND ordinal >= $3 AND ordinal < $4 ORDER BY ordinal",
        )
        .bind::<Text, _>(snapshot)
        .bind::<BigInt, _>(expiry)
        .bind::<BigInt, _>(range.start)
        .bind::<BigInt, _>(range.end)
        .bind::<BigInt, _>(arkret_canonical::Timestamp::now().as_millisecond())
        .load::<crate::JsonPayloadRow>(&mut conn)
        .await
        .map(|rows| rows.into_iter().map(|row| row.payload).collect())
        .map_err(PersistenceError::database)
    }

    async fn upsert(&self, record: &SyncCursorRecord) -> PersistenceResult<()> {
        self.upsert_with_inputs(record, &[]).await
    }

    async fn upsert_with_inputs(
        &self,
        record: &SyncCursorRecord,
        inputs: &[SyncCursorRecord],
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *conn)
                .await?;
            upsert_in_connection(conn, record, inputs).await
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn delete(&self, handle: &str) -> PersistenceResult<bool> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("DELETE FROM sync_cursor_handles WHERE id = $1")
            .bind::<Text, _>(handle)
            .execute(&mut conn)
            .await
            .map(|rows| rows > 0)
            .map_err(PersistenceError::database)
    }

    async fn prune_expired(&self, now_ms: i64) -> PersistenceResult<usize> {
        retention::prune(&self.pool, now_ms).await
    }

    async fn record_revocation(&self, record: &CursorRevocation) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,crate::PgTransactionError,_>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED").execute(&mut *conn).await?;
            let subject=String::from_utf8(arkret_canonical::canonical_json_bytes(&record.account_id).map_err(PersistenceError::database)?).map_err(PersistenceError::database)?;
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))").bind::<Text,_>(format!("cursor-authority:{subject}")).execute(&mut *conn).await?;
        // Opportunistic TTL sweep on every write keeps the ledger bounded by
        // the stream TTL cap, independently of consumer-side reads.
        sql_query("DELETE FROM sync_cursor_revocations WHERE expires_at <= $1")
            .bind::<Timestamptz, _>(record.revoked_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        sql_query(
            "INSERT INTO sync_cursor_revocations \
             (id, cursor_digest, account_id, device_id, session_chain_handle, scope, reason_code, revoked_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (cursor_digest, account_id, scope) DO NOTHING",
        )
        .bind::<sql_types::Uuid, _>(uuid::Uuid::now_v7())
        .bind::<Text, _>(&record.cursor_digest)
        .bind::<Jsonb, _>(serde_json::to_value(&record.account_id).map_err(PersistenceError::database)?)
        .bind::<Nullable<Text>, _>(&record.device_id)
        .bind::<Nullable<Text>, _>(&record.session_chain_handle)
        .bind::<Text, _>(&record.scope)
        .bind::<Text, _>(&record.reason_code)
        .bind::<Timestamptz, _>(record.revoked_at)
        .bind::<Timestamptz, _>(record.expires_at)
        .execute(&mut *conn)
        .await?;
        Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn active_revocations(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<CursorRevocation>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "SELECT cursor_digest, account_id, device_id, session_chain_handle, scope, reason_code, revoked_at, expires_at \
             FROM sync_cursor_revocations WHERE expires_at > $1 \
             ORDER BY revoked_at ASC",
        )
        .bind::<Timestamptz, _>(now)
        .load::<CursorRevocationRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(rows.into_iter().map(CursorRevocation::from).collect())
    }
}
pub(crate) async fn validate_issuance_inputs(
    conn: &mut super::AsyncPgConnection,
    inputs: &[SyncCursorRecord],
) -> Result<(), crate::PgTransactionError> {
    let subjects = inputs
        .iter()
        .filter_map(|input| input.binding_subject.as_deref())
        .collect::<std::collections::BTreeSet<_>>();
    for subject in subjects {
        sql_query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))")
            .bind::<Text, _>(format!("cursor-authority:{subject}"))
            .execute(&mut *conn)
            .await?;
    }
    let now = arkret_canonical::Timestamp::now();
    for input in inputs {
        if now.as_millisecond() >= input.expires_at_ms {
            return Err(PersistenceError::Conflict(
                "cursor_expired: input authority expired during issuance".to_owned(),
            )
            .into());
        }
        let current: SyncCursorRecord=sql_query("SELECT id AS handle,binding_subject,device_id,session_chain_handle,service_id,filter_digest,purpose,positions,target,issued_at_ms,expires_at_ms FROM sync_cursor_handles WHERE id=$1")
            .bind::<Text,_>(&input.handle).get_result::<SyncCursorRow>(&mut *conn).await.optional()?.map(SyncCursorRecord::from)
            .ok_or_else(||PersistenceError::Conflict("cursor_integrity_invalid: input issuance is absent".to_owned()))?;
        if input != &current {
            return Err(PersistenceError::Conflict(
                "cursor_integrity_invalid: input issuance changed".to_owned(),
            )
            .into());
        }
        let Some(subject) = input.binding_subject.as_deref() else {
            continue;
        };
        let Ok(account) = serde_json::from_str::<arkret_wire::AccountId>(subject) else {
            continue;
        };
        let entries=sql_query("SELECT cursor_digest,account_id,device_id,session_chain_handle,scope,reason_code,revoked_at,expires_at FROM sync_cursor_revocations WHERE account_id=$1 AND expires_at>$2")
            .bind::<Jsonb,_>(serde_json::to_value(&account).map_err(PersistenceError::database)?).bind::<Timestamptz,_>(now).load::<CursorRevocationRow>(&mut *conn).await?;
        let digest = arkret_canonical::sha256_hex(input.handle.as_bytes());
        let revoked = entries.iter().any(|entry| match entry.scope.as_str() {
            "this_cursor" => entry.cursor_digest == digest,
            "same_device" => entry.device_id == input.device_id,
            "same_session" => {
                entry.device_id == input.device_id
                    && input.session_chain_handle.is_some()
                    && entry.session_chain_handle == input.session_chain_handle
            }
            _ => false,
        });
        if revoked {
            return Err(PersistenceError::Conflict(
                "cursor_revoked: input authority revoked during issuance".to_owned(),
            )
            .into());
        }
    }
    Ok(())
}

#[derive(QueryableByName)]
struct CursorRevocationRow {
    #[diesel(sql_type = Text)]
    cursor_digest: String,
    #[diesel(sql_type = Jsonb)]
    account_id: Value,
    #[diesel(sql_type = Nullable<Text>)]
    device_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    session_chain_handle: Option<String>,
    #[diesel(sql_type = Text)]
    scope: String,
    #[diesel(sql_type = Text)]
    reason_code: String,
    #[diesel(sql_type = Timestamptz)]
    revoked_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}
impl From<CursorRevocationRow> for CursorRevocation {
    fn from(row: CursorRevocationRow) -> Self {
        Self {
            cursor_digest: row.cursor_digest,
            account_id: serde_json::from_value(row.account_id)
                .expect("stored cursor revocation account_id passed the database constraint"),
            device_id: row.device_id,
            session_chain_handle: row.session_chain_handle,
            scope: row.scope,
            reason_code: row.reason_code,
            revoked_at: row.revoked_at,
            expires_at: row.expires_at,
        }
    }
}

async fn lock_cursor_owner(
    conn: &mut super::AsyncPgConnection,
    record: &SyncCursorRecord,
    account: &arkret_wire::AccountId,
) -> Result<(), crate::PgTransactionError> {
    use arkret_models_identity::session_credential::SessionGrantHolderBinding;
    let Some(binding) = record
        .target
        .as_ref()
        .and_then(|target| target.get("agent_holder"))
    else {
        return Ok(
            crate::pcr_private_authority::require_active_account_owner(conn, account).await?,
        );
    };
    let denied =
        || PersistenceError::Conflict("Agent membership cursor authority unavailable".into());
    let Some(holder) = binding.get("holder") else {
        return Err(denied().into());
    };
    let SessionGrantHolderBinding::AgentRuntime {
        agent_id,
        agent_key_authorization_ref,
        verification_method,
    } = serde_json::from_value(holder.clone()).map_err(|_| denied())?
    else {
        return Err(denied().into());
    };
    if account.principal_id != agent_id
        || account.station_id != record.service_id
        || record.device_id.is_some()
        || !matches!(
            record.purpose.as_str(),
            "realm_list" | arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1
        )
    {
        return Err(denied().into());
    }
    let accepted = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &agent_key_authorization_ref,
    )
    .await?
    .ok_or_else(denied)?;
    let realm = &accepted
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if !matches!(crate::pcr_private_authority::accepted_governance(conn, realm).await?,
        arkret_wire::GenesisGovernance::Agent(owner) if &owner == account)
    {
        return Err(denied().into());
    }
    let authorization = arkret_wire::CommittedEventRef {
        event_id: agent_key_authorization_ref,
        commit_id: accepted.commit.commit_id,
        stream_ref: accepted.commit.stream_ref,
        stream_position: accepted.commit.stream_position,
    };
    Box::pin(
        crate::authority_commit::check_agent_endpoint_current_in_connection(
            conn,
            realm,
            &agent_id,
            &authorization,
            &verification_method,
            arkret_canonical::Timestamp::now(),
        ),
    )
    .await?;
    Ok(())
}

pub(crate) async fn upsert_in_connection(
    conn: &mut super::AsyncPgConnection,
    record: &SyncCursorRecord,
    inputs: &[SyncCursorRecord],
) -> Result<(), crate::PgTransactionError> {
    // A stored cursor is a private page snapshot. A predecessor or session
    // cache cannot authorize a new snapshot after the Account barrier.
    if let Some(subject) = record.binding_subject.as_deref()
        && let Ok(account) = serde_json::from_str::<arkret_wire::AccountId>(subject)
    {
        Box::pin(lock_cursor_owner(conn, record, &account)).await?;
    }
    let floors = retention::cursor_floors(record)?;
    if let Some((summary, global)) = floors {
        retention::check(conn, Some(summary), Some(global)).await?;
    }
    // The entire issuance instance is immutable, including its expiry.
    let written = sql_query(
            "INSERT INTO sync_cursor_handles \
             (id, binding_subject, device_id, session_chain_handle, service_id, filter_digest, purpose, positions, target, issued_at_ms, expires_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id \
             WHERE sync_cursor_handles.binding_subject IS NOT DISTINCT FROM EXCLUDED.binding_subject \
               AND sync_cursor_handles.device_id IS NOT DISTINCT FROM EXCLUDED.device_id \
               AND sync_cursor_handles.session_chain_handle IS NOT DISTINCT FROM EXCLUDED.session_chain_handle \
               AND sync_cursor_handles.service_id = EXCLUDED.service_id \
               AND sync_cursor_handles.filter_digest IS NOT DISTINCT FROM EXCLUDED.filter_digest \
               AND sync_cursor_handles.purpose = EXCLUDED.purpose \
               AND sync_cursor_handles.positions IS NOT DISTINCT FROM EXCLUDED.positions \
               AND sync_cursor_handles.target IS NOT DISTINCT FROM EXCLUDED.target \
               AND sync_cursor_handles.issued_at_ms = EXCLUDED.issued_at_ms \
               AND sync_cursor_handles.expires_at_ms = EXCLUDED.expires_at_ms",
        )
        .bind::<Text, _>(&record.handle)
        .bind::<Nullable<Text>, _>(&record.binding_subject)
        .bind::<Nullable<Text>, _>(&record.device_id)
        .bind::<Nullable<Text>, _>(&record.session_chain_handle)
        .bind::<Text, _>(&record.service_id)
        .bind::<Nullable<Text>, _>(&record.filter_digest)
        .bind::<Text, _>(&record.purpose)
        .bind::<Nullable<Jsonb>, _>(&record.positions)
        .bind::<Nullable<Jsonb>, _>(&record.target)
        .bind::<BigInt, _>(record.issued_at_ms)
        .bind::<BigInt, _>(record.expires_at_ms)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict("cursor issuance is immutable".into()).into());
    }
    validate_issuance_inputs(conn, inputs).await?;
    retention::save_cursor(conn, record, floors).await?;
    Ok(())
}

pub(crate) async fn get_in_connection(
    conn: &mut super::AsyncPgConnection,
    handle: &str,
) -> PersistenceResult<Option<SyncCursorRecord>> {
    sql_query(
            "SELECT id AS handle, binding_subject, device_id, session_chain_handle, service_id, filter_digest, purpose, \
             positions, target, issued_at_ms, expires_at_ms \
             FROM sync_cursor_handles WHERE id = $1",
        )
        .bind::<Text, _>(handle)
        .get_result::<SyncCursorRow>(&mut *conn)
        .await
        .optional()
        .map(|row| row.map(SyncCursorRecord::from))
        .map_err(PersistenceError::database)
}

#[cfg(test)]
mod account_summary_query_tests {
    use diesel_async::SimpleAsyncConnection;

    use super::*;

    #[tokio::test]
    async fn frozen_self_list_stores_one_cut_across_pages_and_prunes_it() {
        let database = crate::test_database::TestDatabase::lease().await;
        let store = PgSyncCursorStore {
            pool: database.pool(),
        };
        let station_id = "ak:did_core:web:origin.example".parse().unwrap();
        let observed_at = arkret_canonical::Timestamp::now();
        let restarted = PgSyncCursorStore {
            pool: database.pool(),
        };
        let mut cursor = SyncCursorRecord {
            handle: "immutable-cursor-test".into(),
            binding_subject: None,
            device_id: None,
            session_chain_handle: None,
            service_id: station_id,
            filter_digest: None,
            purpose: "stream".into(),
            positions: Some(serde_json::json!({"page": 0})),
            target: None,
            issued_at_ms: observed_at.as_millisecond(),
            expires_at_ms: (observed_at + jiff::SignedDuration::from_secs(300)).as_millisecond(),
        };
        let snapshot = "12345678-1234-1234-1234-123456789012";
        let expiry = cursor.expires_at_ms;
        let mut source: Vec<_> = (0..10000)
            .map(|id| serde_json::json!({"id":id,"value":format!("row-{id}")}))
            .collect();
        let rows = serde_json::json!(source);
        let mut compact = serde_json::to_vec(&rows).unwrap().len();
        let mut legacy = 0;
        let mut seen = source[..100].to_vec();
        for offset in (100..10000).step_by(100) {
            cursor.handle = format!("frozen-{offset}");
            cursor.positions =
                Some(serde_json::json!({"snapshot_id":snapshot,"offset":offset,"total":10000}));
            compact += serde_json::to_vec(&cursor.positions).unwrap().len();
            legacy += serde_json::to_vec(&serde_json::json!({"rows":rows,"offset":offset}))
                .unwrap()
                .len();
            if offset == 100 {
                store
                    .save_frozen_list(&cursor, snapshot, &rows)
                    .await
                    .unwrap();
                source.remove(103);
                source.insert(100, serde_json::json!({"id":-1}));
                let mut duplicate = cursor.clone();
                duplicate.handle = "rolled-back".into();
                assert!(
                    store
                        .save_frozen_list(&duplicate, snapshot, &rows)
                        .await
                        .is_err()
                );
                assert!(restarted.get(&duplicate.handle).await.unwrap().is_none());
            } else {
                restarted.upsert(&cursor).await.unwrap();
            }
            assert_eq!(
                restarted
                    .get(&cursor.handle)
                    .await
                    .unwrap()
                    .unwrap()
                    .positions,
                cursor.positions
            );
            seen.extend(
                restarted
                    .frozen_rows(snapshot, expiry, offset..offset + 100)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(rows, Value::Array(seen));
        eprintln!("frozen_self_list JSON bytes: full={legacy} shared={compact}");
        assert!(compact * 90 < legacy);
        assert!(
            store
                .frozen_rows(snapshot, expiry + 1, 0..1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.prune_expired(expiry).await.unwrap(), 99);
        assert!(
            restarted
                .frozen_rows(snapshot, expiry, 0..10000)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// An immutable cursor cannot be rewritten through another store instance.
    #[tokio::test]
    async fn cursor_issuance_remains_immutable_across_store_restart() {
        let database = crate::test_database::TestDatabase::lease().await;
        let store = PgSyncCursorStore {
            pool: database.pool(),
        };
        let station_id = "ak:did_core:web:origin.example".parse().unwrap();
        let observed_at = arkret_canonical::Timestamp::now();
        let restarted = PgSyncCursorStore {
            pool: database.pool(),
        };
        let mut cursor = SyncCursorRecord {
            handle: "immutable-cursor-test".into(),
            binding_subject: None,
            device_id: None,
            session_chain_handle: None,
            service_id: station_id,
            filter_digest: None,
            purpose: "stream".into(),
            positions: Some(serde_json::json!({"page": 0})),
            target: None,
            issued_at_ms: observed_at.as_millisecond(),
            expires_at_ms: (observed_at + jiff::SignedDuration::from_secs(300)).as_millisecond(),
        };
        store.upsert(&cursor).await.unwrap();
        cursor.positions = Some(serde_json::json!({"page": 1}));
        assert!(restarted.upsert(&cursor).await.is_err());
        assert_eq!(
            restarted
                .get(&cursor.handle)
                .await
                .unwrap()
                .unwrap()
                .positions,
            Some(serde_json::json!({"page": 0}))
        );
    }

    #[tokio::test]
    async fn frozen_pages_keep_scan_keys_and_recheck_current_permission() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let mut conn = pg_conn(&pool).await.unwrap();
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:exact.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ))
        .canonical_key()
        .unwrap();
        let other = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:other.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ))
        .canonical_key()
        .unwrap();
        let fixture = "INSERT INTO account_summary_current
            (actor_key, realm_id, revision, membership, title, available) VALUES
            ('exact-account', 'a', 4, 'knock', NULL, TRUE),
            ('exact-account', 'b', 5, NULL, NULL, TRUE),
            ('other-account', 'secret', 6, 'join', 'secret', TRUE);
            INSERT INTO account_summary_versions
            (actor_key, realm_id, revision, activity_position, valid_until, membership, title, invalidated) VALUES
            ('exact-account', 'a', 1, 1, 4, 'join', 'old private title', FALSE),
            ('exact-account', 'b', 2, 2, 5, 'join', 'revoked title', FALSE),
            ('exact-account', 'a', 4, 4, NULL, 'knock', NULL, TRUE),
            ('exact-account', 'b', 5, 5, NULL, NULL, NULL, TRUE),
            ('other-account', 'secret', 6, 6, NULL, 'join', 'secret', FALSE);"
            .replace("exact-account", &actor).replace("other-account", &other);
        conn.batch_execute(&fixture).await.unwrap();
        drop(conn);
        let store = PgSyncCursorStore { pool };
        let first = store
            .account_summary_page(&actor, 2, None, 2)
            .await
            .unwrap();
        assert_eq!(
            first.iter().map(|row| row.key.revision).collect::<Vec<_>>(),
            vec![5, 4]
        );
        let second = store
            .account_summary_page(&actor, 2, Some(&first[1].key), 2)
            .await
            .unwrap();
        assert_eq!(
            second
                .iter()
                .map(|row| row.key.revision)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );
        assert!(second[0].current_membership.is_none());
        assert_eq!(second[1].current_membership.as_deref(), Some("knock"));
        assert_eq!(second[1].membership.as_deref(), Some("join"));
        let tail = store
            .account_summary_page(&actor, 2, Some(&second[1].key), 2)
            .await
            .unwrap();
        assert!(tail.is_empty());
        let changes = store.account_summary_changes(&actor, 2, 1).await.unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].key.revision, 4);
        assert_eq!(
            store.account_summary_changes(&actor, 4, 1).await.unwrap()[0]
                .key
                .revision,
            5
        );
    }
}

// These two projections use PostgreSQL to_jsonb(row), which encodes
// timestamptz in the database session's offset with up to six decimals.
// Normalize only storage columns. Signed nested values must stay untouched.
fn normalize_projection_times(payload: &mut Value) -> PersistenceResult<()> {
    for key in ["created_at", "updated_at"] {
        let Some(value) = payload.get_mut(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let instant = value
            .as_str()
            .ok_or_else(|| PersistenceError::Internal(format!("invalid projection {key}")))?
            .parse::<jiff::Timestamp>()
            .map_err(PersistenceError::database)?;
        let timestamp = arkret_canonical::Timestamp::from_millisecond(instant.as_millisecond())
            .map_err(PersistenceError::database)?;
        *value = serde_json::to_value(timestamp).map_err(PersistenceError::database)?;
    }
    Ok(())
}

#[test]
fn postgres_projection_times_are_utc_milliseconds() {
    let mut row = serde_json::json!({
        "created_at":"2026-12-21T05:26:16.752+00:00",
        "updated_at":"2026-12-21T13:26:17.123456+08:00",
        "value":{"updated_at":"unchanged"}
    });
    normalize_projection_times(&mut row).unwrap();
    assert_eq!(row["created_at"], "2026-12-21T05:26:16.752Z");
    assert_eq!(row["updated_at"], "2026-12-21T05:26:17.123Z");
    assert_eq!(row["value"]["updated_at"], "unchanged");
    row["updated_at"] = Value::Null;
    normalize_projection_times(&mut row).unwrap();
    assert!(row["updated_at"].is_null());
    row["created_at"] = serde_json::json!("not a timestamp");
    assert!(normalize_projection_times(&mut row).is_err());
}

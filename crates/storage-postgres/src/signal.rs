use diesel_async::AsyncConnection;

use super::{
    BigInt, Jsonb, OptionalExtension, PersistenceError, PersistenceResult, PgPool, QueryableByName,
    RunQueryDsl, SIGNAL_RELAY_MAX_PER_REALM, SignalRelayRecord, SignalRelayStore, Text,
    Timestamptz, Uuid, Value, async_trait, pg_conn, sql_query, sql_types,
};
use crate::PgTransactionError;

/// PostgreSQL-backed live Signal relay (`sync/signal.md` §4).
///
/// Nothing here is durable protocol state: rows are retained only until
/// `expires_at`, and every stored column outside `envelope` is a copy of the
/// envelope's own AAD-bound header.
pub struct PgSignalRelayStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct SignalRelayPositionRow {
    #[diesel(sql_type = BigInt)]
    next_position: i64,
}

#[derive(QueryableByName)]
struct SignalRelayRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = BigInt)]
    position: i64,
    #[diesel(sql_type = Jsonb)]
    scope_ref: Value,
    #[diesel(sql_type = Text)]
    sender_actor_id: String,
    #[diesel(sql_type = sql_types::Nullable<Text>)]
    sender_device_id: Option<String>,
    #[diesel(sql_type = Text)]
    signal_class: String,
    #[diesel(sql_type = Text)]
    envelope_digest: String,
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Timestamptz)]
    sent_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}

impl TryFrom<SignalRelayRow> for SignalRelayRecord {
    type Error = PersistenceError;

    fn try_from(row: SignalRelayRow) -> PersistenceResult<Self> {
        Ok(Self {
            realm_id: row.realm_id,
            scope_ref: serde_json::from_value(row.scope_ref).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "stored signal scope_ref is invalid: {error}"
                ))
            })?,
            sender_actor_id: row.sender_actor_id.to_string(),
            sender_device_id: row.sender_device_id,
            signal_class: serde_json::from_value(Value::String(row.signal_class)).map_err(
                |error| {
                    PersistenceError::SchemaViolation(format!(
                        "stored signal_class is invalid: {error}"
                    ))
                },
            )?,
            envelope_digest: row.envelope_digest,
            sent_at: row.sent_at,
            expires_at: row.expires_at,
            envelope: serde_json::from_value(row.envelope).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "stored signal envelope is invalid: {error}"
                ))
            })?,
            position: row.position.max(0) as u64,
        })
    }
}

#[derive(QueryableByName)]
struct SignalRelayWatermarkRow {
    #[diesel(sql_type = BigInt)]
    delivered_through: i64,
}

/// Row shape for existence-only probes. The probe selects a constant rather
/// than projecting a payload column it would immediately discard, and the
/// marker is read back so no field goes unused.
#[derive(QueryableByName)]
struct SignalRelayExistsRow {
    #[diesel(sql_type = BigInt)]
    present: i64,
}

const SIGNAL_RELAY_COLUMNS: &str = "realm_id, position, scope_ref, sender_actor_id, \
     sender_device_id, signal_class, envelope_digest, envelope, sent_at, expires_at";

use arkret_models_collaboration::call_invitation::{
    CallInvitationSendRequestBody, canonical_request_digest,
};
use coland_storage::InvitationLookup;

#[derive(QueryableByName)]
struct LiveInvitation {
    #[diesel(sql_type = Jsonb)]
    request: Value,
}

/// Relay and invitation copies can precede a local Account, even for
/// authorized foreign senders. Lock the exact tuples before testing absence
/// and pin any existing lifecycle until commit. A Realm actor has no Account.
/// This gate neither grants admission nor requires local Human PCR material.
async fn lock_signal_accounts(
    conn: &mut diesel_async::AsyncPgConnection,
    sender: &arkret_wire::ActorId,
    holder: Option<&arkret_wire::AccountId>,
) -> PersistenceResult<bool> {
    let owners = [sender.as_account_id(), holder]
        .into_iter()
        .flatten()
        .collect::<std::collections::BTreeSet<_>>();
    for account in owners {
        crate::pcr_private_authority::lock_optional_account_private_tuple(conn, account).await?;
        // The lifecycle gate also rejects a fixed snapshot. Its predicate
        // is on the full Account row and does not require a Human profile.
        if crate::pcr_private_authority::is_active_human_account(conn, account).await? {
            continue;
        }
        let projected = sql_query(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE principal_id=$1 AND station_id=$2) AS present",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if projected.present {
            return Ok(false);
        }
    }
    Ok(true)
}

#[async_trait]
impl SignalRelayStore for PgSignalRelayStore {
    async fn retain_invitation(
        &self,
        request: &CallInvitationSendRequestBody,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let holder = request.invitation.holder_account_id.to_string();
        let digest = canonical_request_digest(&request.invitation)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let payload = serde_json::to_value(request)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let signal = request.invitation.envelope_digest.clone();
        let expires = request
            .invitation
            .expires_at
            .min(request.envelope.expires_at);
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            if request.invitation.inviter_actor_id != request.envelope.sender_actor_id {
                return Err(PersistenceError::SchemaViolation("Signal inviter and sender differ".into()).into());
            }
            if !lock_signal_accounts(
                conn,
                &request.envelope.sender_actor_id,
                Some(&request.invitation.holder_account_id),
            ).await? {
                return Ok(false);
            }
            // Serialize the bounded insertion only. Normal delivery reads do not take this lock.
            sql_query("LOCK TABLE signal_invitation IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *conn).await?;
            let now = arkret_canonical::Timestamp::now();
            if !request.envelope.is_fresh_at(now) {return Ok(false);}
            sql_query("DELETE FROM signal_invitation WHERE expires_at <= $1").bind::<Timestamptz,_>(now)
                .execute(&mut *conn).await?;
            sql_query("INSERT INTO signal_invitation (holder,envelope_digest,invitation_digest,expires_at,request)
                       SELECT $1,$2,$3,$4,$5 WHERE $4 > $6
                       AND (SELECT count(*) FROM signal_invitation) < 4096
                       ON CONFLICT DO NOTHING")
                .bind::<Text,_>(&holder).bind::<Text,_>(&signal).bind::<Text,_>(digest)
                .bind::<Timestamptz,_>(expires).bind::<Jsonb,_>(&payload).bind::<Timestamptz,_>(now)
                .execute(&mut *conn).await?;
            let row = sql_query("SELECT request FROM signal_invitation
                WHERE holder=$1 AND envelope_digest=$2 AND expires_at > $3")
                .bind::<Text,_>(holder).bind::<Text,_>(signal).bind::<Timestamptz,_>(now)
                .get_result::<LiveInvitation>(&mut *conn).await.optional()?;
            Ok(row.is_some_and(|row| row.request == payload))
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn invitation(
        &self,
        holder: &arkret_wire::AccountId,
        key: InvitationLookup<'_>,
    ) -> PersistenceResult<Option<CallInvitationSendRequestBody>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let (column, digest) = match key {
            InvitationLookup::Signal(id) => ("envelope_digest", id),
            InvitationLookup::Answer(id) => ("invitation_digest", id),
        };
        sql_query(format!("SELECT request FROM signal_invitation WHERE holder=$1 AND {column}=$2 AND expires_at > $3"))
            .bind::<Text,_>(holder.to_string()).bind::<Text,_>(digest).bind::<Timestamptz,_>(arkret_canonical::Timestamp::now())
            .get_result::<LiveInvitation>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .map(|row| serde_json::from_value(row.request).map_err(|e| PersistenceError::SchemaViolation(e.to_string()))).transpose()
    }

    async fn append_with_progress(
        &self,
        record: SignalRelayRecord,
        cursor: Option<&coland_storage::AppletReplayCursor>,
    ) -> PersistenceResult<bool> {
        let envelope = serde_json::to_value(&record.envelope).map_err(|error| {
            PersistenceError::Internal(format!("failed to encode signal envelope: {error}"))
        })?;
        let scope_ref = serde_json::to_value(&record.scope_ref).map_err(|error| {
            PersistenceError::Internal(format!("failed to encode signal scope_ref: {error}"))
        })?;
        let signal_class = serde_json::to_value(record.signal_class)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .ok_or_else(|| {
                PersistenceError::Internal("failed to encode signal_class".to_owned())
            })?;
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        if !lock_signal_accounts(conn, &record.envelope.sender_actor_id, None).await? {
            return Ok(false);
        }
        if let Some(cursor) = cursor {
            crate::applets::checkpoint(conn, cursor, &coland_storage::AppletReplayDecision::Accepted, false).await?;
        }
        if record.sender_actor_id != record.envelope.sender_actor_id.to_string() {
            return Err(PersistenceError::SchemaViolation("Signal sender differs from its envelope".into()).into());
        }
        // The existing per-Realm allocator serializes duplicate checks and
        // insertion across Station processes. Allocation and retention share
        // the same transaction, so a failed append cannot burn progress.
        sql_query("INSERT INTO signal_relay_position (realm_id,next_position,updated_at) VALUES ($1,0,NOW()) ON CONFLICT DO NOTHING")
            .bind::<Text,_>(&record.realm_id).execute(&mut *conn).await?;
        sql_query("SELECT next_position FROM signal_relay_position WHERE realm_id=$1 FOR UPDATE")
            .bind::<Text,_>(&record.realm_id).get_result::<SignalRelayPositionRow>(&mut *conn).await?;
        if !record.envelope.is_fresh_at(arkret_canonical::Timestamp::now()) {return Ok(false);}
        let seen=sql_query("SELECT 1::bigint AS present FROM signal_relay WHERE realm_id=$1 AND envelope_digest=$2 LIMIT 1")
            .bind::<Text,_>(&record.realm_id).bind::<Text,_>(&record.envelope_digest)
            .get_result::<SignalRelayExistsRow>(&mut *conn).await.optional()?;
        if seen.is_some_and(|row|row.present==1) {return Ok(false);}
        let position_row = sql_query(
            "UPDATE signal_relay_position SET next_position=next_position+1,updated_at=NOW() WHERE realm_id=$1 \
             RETURNING next_position",
        )
        .bind::<Text, _>(&record.realm_id)
        .get_result::<SignalRelayPositionRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        let position = position_row.next_position;

        sql_query(
            "INSERT INTO signal_relay \
             (id, realm_id, position, scope_ref, sender_actor_id, sender_device_id, \
              signal_class, envelope_digest, envelope, sent_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind::<sql_types::Uuid, _>(Uuid::now_v7())
        .bind::<Text, _>(&record.realm_id)
        .bind::<BigInt, _>(position)
        .bind::<Jsonb, _>(&scope_ref)
        .bind::<Text, _>(&record.sender_actor_id)
        .bind::<sql_types::Nullable<Text>, _>(record.sender_device_id.as_deref())
        .bind::<Text, _>(&signal_class)
        .bind::<Text, _>(&record.envelope_digest)
        .bind::<Jsonb, _>(&envelope)
        .bind::<Timestamptz, _>(record.sent_at)
        .bind::<Timestamptz, _>(record.expires_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;

        sql_query("DELETE FROM signal_relay WHERE realm_id = $1 AND position <= $2 - $3")
            .bind::<Text, _>(&record.realm_id)
            .bind::<BigInt, _>(position)
            .bind::<BigInt, _>(SIGNAL_RELAY_MAX_PER_REALM as i64)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        Ok(true)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn list_for_realm(&self, realm_id: &str) -> PersistenceResult<Vec<SignalRelayRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(format!(
            "SELECT {SIGNAL_RELAY_COLUMNS} FROM signal_relay \
             WHERE realm_id = $1 AND expires_at > $2 \
             ORDER BY position ASC"
        ))
        .bind::<Text, _>(realm_id)
        .bind::<Timestamptz, _>(arkret_canonical::Timestamp::now())
        .load::<SignalRelayRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter().map(SignalRelayRecord::try_from).collect()
    }

    async fn prune_expired(&self) -> PersistenceResult<usize> {
        let mut conn = crate::pg_db(&self.pool);
        let now = arkret_canonical::Timestamp::now();
        sql_query("DELETE FROM signal_invitation WHERE expires_at <= $1")
            .bind::<Timestamptz, _>(now)
            .execute(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        sql_query("DELETE FROM signal_relay WHERE expires_at <= $1")
            .bind::<Timestamptz, _>(now)
            .execute(&mut conn)
            .await
            .map_err(PersistenceError::database)
    }

    async fn delivered_through(
        &self,
        actor: &str,
        device: &str,
        realm_id: &str,
    ) -> PersistenceResult<u64> {
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT delivered_through FROM signal_relay_watermark \
             WHERE actor_id = $1 AND device_id = $2 AND realm_id = $3",
        )
        .bind::<Text, _>(actor)
        .bind::<Text, _>(device)
        .bind::<Text, _>(realm_id)
        .get_result::<SignalRelayWatermarkRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        Ok(row.map(|r| r.delivered_through.max(0) as u64).unwrap_or(0))
    }

    async fn advance(
        &self,
        account: &arkret_wire::AccountId,
        device: &str,
        realm_id: &str,
        position: u64,
    ) -> PersistenceResult<()> {
        #[derive(QueryableByName)]
        struct Allowed {
            #[diesel(sql_type=sql_types::Bool)]
            allowed: bool,
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            let allowed=sql_query("SELECT lock_account_private_projection($1,$2) AS allowed")
                .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
                .get_result::<Allowed>(&mut *conn).await.map_err(crate::persistence_query_error)?;
            if !allowed.allowed { return Ok(()); }
            let actor=arkret_wire::ActorId::account(account.clone()).to_string();
            sql_query("INSERT INTO signal_relay_watermark(actor_id,device_id,realm_id,delivered_through,updated_at) VALUES($1,$2,$3,$4,NOW()) ON CONFLICT(actor_id,device_id,realm_id) DO UPDATE SET delivered_through=GREATEST(signal_relay_watermark.delivered_through,EXCLUDED.delivered_through),updated_at=NOW()")
                .bind::<Text,_>(&actor).bind::<Text,_>(device).bind::<Text,_>(realm_id)
                .bind::<BigInt,_>(i64::try_from(position).map_err(PersistenceError::database)?)
                .execute(&mut *conn).await.map_err(crate::persistence_query_error)?;
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence)
    }
}

#[cfg(test)]
#[path = "signal/watermark_tests.rs"]
mod watermark_tests;

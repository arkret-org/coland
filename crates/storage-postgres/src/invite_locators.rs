use super::{
    AsyncConnection, BigInt, Bool, InviteLocatorInsertOutcome, InviteLocatorRecord,
    InviteLocatorRotateMutation, InviteLocatorStore, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, Value, async_trait, pg_conn, sql_query,
};

pub struct PgInviteLocatorStore {
    pub pool: PgPool,
}

fn locator_account(subject: &str, station: &str) -> PersistenceResult<arkret_wire::AccountId> {
    Ok(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(subject.to_owned()).map_err(PersistenceError::database)?,
        arkret_wire::DidCoreId::new(station.to_owned()).map_err(PersistenceError::database)?,
    ))
}

#[derive(QueryableByName)]
struct CountResult {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(QueryableByName)]
struct LocatorRow {
    #[diesel(sql_type = Text)]
    subject_id: String,
    #[diesel(sql_type = Text)]
    recipient_id: String,
    #[diesel(sql_type = Jsonb)]
    record_payload: Value,
    #[diesel(sql_type = Bool)]
    one_time_use: bool,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    revoked_at: Option<arkret_canonical::Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    consumed_at: Option<arkret_canonical::Timestamp>,
}

fn decode(mut row: LocatorRow) -> PersistenceResult<InviteLocatorRecord> {
    let mut record: InviteLocatorRecord = serde_json::from_value(row.record_payload.take())
        .map_err(|error| PersistenceError::Internal(format!("invite locator decode: {error}")))?;
    if record.subject_id != row.subject_id || record.recipient_id != row.recipient_id {
        return Err(PersistenceError::SchemaViolation(
            "invite locator payload differs from its full Account columns".into(),
        ));
    }
    record.one_time_use = row.one_time_use;
    record.revoked_at = row.revoked_at;
    record.consumed_at = row.consumed_at;
    Ok(record)
}

fn payload(record: &InviteLocatorRecord) -> PersistenceResult<Value> {
    serde_json::to_value(record)
        .map_err(|error| PersistenceError::Internal(format!("invite locator encode: {error}")))
}

#[derive(QueryableByName)]
struct PriorIssue {
    #[diesel(sql_type=Text)]
    request_hash: String,
    #[diesel(sql_type=Text)]
    locator_id: String,
}

#[async_trait]
impl InviteLocatorStore for PgInviteLocatorStore {
    async fn manageable_page(
        &self,
        owner: &arkret_wire::AccountId,
        after: Option<(arkret_canonical::Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<
        Vec<arkret_models_kernel::governance::invite_addressing::InviteLocatorListEntry>,
    > {
        use arkret_models_kernel::governance::invite_addressing::{
            InviteLocatorListEntry, InviteLocatorListState,
        };
        #[derive(QueryableByName)]
        struct Metadata {
            #[diesel(sql_type = Text)]
            locator_id: String,
            #[diesel(sql_type = Timestamptz)]
            issued_at: arkret_canonical::Timestamp,
            #[diesel(sql_type = Timestamptz)]
            expires_at: arkret_canonical::Timestamp,
            #[diesel(sql_type = Bool)]
            one_time_use: bool,
            #[diesel(sql_type = Bool)]
            consumed: bool,
            #[diesel(sql_type = Nullable<Jsonb>)]
            display_hint: Option<Value>,
        }
        let mut conn = pg_conn(&self.pool).await?;
        let rows = conn
            .transaction::<_, PgTransactionError, _>(async |conn| {
                crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
                // One statement snapshot for revocation, first binding and expiry.
                // Older rows may carry sub-millisecond precision. Compare the
                // canonical timestamp that the caller sees, even for those rows.
                let rows = sql_query(
                    r#"SELECT locator_id, date_trunc('milliseconds', issued_at) AS issued_at,
                       date_trunc('milliseconds', expires_at) AS expires_at, one_time_use,
                       consumed_at IS NOT NULL AS consumed,
                       NULLIF(record_payload->'display_hint','null'::jsonb) AS display_hint
                   FROM invite_locators l
                   WHERE subject_id=$1 AND recipient_id=$2 AND revoked_at IS NULL
                     AND date_trunc('milliseconds', expires_at)>$6
                     AND (consumed_at IS NULL OR one_time_use)
                     AND NOT EXISTS (SELECT 1 FROM invite_locator_bindings b
                                     WHERE b.one_time_locator=l.locator_id)
                     AND ($3::timestamptz IS NULL OR
                         (date_trunc('milliseconds', expires_at), locator_id COLLATE "C") > ($3,$4))
                   ORDER BY date_trunc('milliseconds', l.expires_at), locator_id COLLATE "C"
                   LIMIT $5"#,
                )
                .bind::<Text, _>(owner.principal_id.as_str())
                .bind::<Text, _>(owner.station_id.as_str())
                .bind::<Nullable<Timestamptz>, _>(after.map(|(t, _)| t))
                .bind::<Nullable<Text>, _>(after.map(|(_, id)| id))
                .bind::<BigInt, _>(i64::from(limit.min(64)) + 1)
                .bind::<Timestamptz, _>(arkret_canonical::Timestamp::now())
                .load::<Metadata>(conn)
                .await?;
                Ok(rows)
            })
            .await
            .map_err(PgTransactionError::into_persistence)?;
        rows.into_iter()
            .map(|row| {
                Ok(InviteLocatorListEntry {
                    locator_id: arkret_identifiers::InviteLocatorId::new(row.locator_id)
                        .map_err(PersistenceError::database)?,
                    issued_at: row.issued_at,
                    expires_at: row.expires_at,
                    single_use: row.one_time_use,
                    state: if row.consumed {
                        InviteLocatorListState::ConsumedRevocable
                    } else {
                        InviteLocatorListState::Active
                    },
                    display_hint: row
                        .display_hint
                        .map(serde_json::from_value)
                        .transpose()
                        .map_err(PersistenceError::database)?,
                })
            })
            .collect()
    }

    async fn issue_or_replay(
        &self,
        issue: coland_storage::InviteLocatorIssue<'_>,
    ) -> PersistenceResult<coland_storage::IssuedLocator> {
        use coland_storage::IssuedLocator;
        let mut conn = pg_conn(&self.pool).await?;
        let record = issue.proposed;
        let owner = locator_account(&record.subject_id, &record.recipient_id)?;
        conn.transaction::<_,PgTransactionError,_>(async move |conn|{
            crate::pcr_private_authority::require_active_account_owner(conn,&owner).await?;
            sql_query("SELECT pg_advisory_xact_lock(hashtext($1))").bind::<Text,_>(&record.subject_id).execute(&mut *conn).await?;
            let now = arkret_canonical::Timestamp::now().max(record.issued_at);
            let held=sql_query("SELECT request_hash,locator_id FROM invite_locator_issues WHERE key_digest=$1")
                .bind::<Text,_>(issue.key_digest).get_result::<PriorIssue>(&mut *conn).await.optional()?;
            if let Some(prior)=held{
                if prior.request_hash!=issue.request_hash{return Ok(IssuedLocator::Conflict)}
                let row=sql_query("SELECT subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at
                    FROM invite_locators WHERE locator_id=$1 AND subject_id=$2 AND recipient_id=$3
                    AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>$4 FOR UPDATE")
                    .bind::<Text,_>(&prior.locator_id).bind::<Text,_>(&record.subject_id).bind::<Text,_>(&record.recipient_id).bind::<diesel::sql_types::Timestamptz,_>(now)
                    .get_result::<LocatorRow>(&mut *conn).await.optional()?;
                let Some(held)=row.map(decode).transpose()? else{return Ok(IssuedLocator::Unavailable)};
                #[derive(QueryableByName)]
                struct Ciphertext{#[diesel(sql_type=Text)] token_ciphertext:String}
                let cipher=sql_query("SELECT token_ciphertext FROM invite_locator_issues WHERE key_digest=$1 AND token_ciphertext IS NOT NULL")
                    .bind::<Text,_>(issue.key_digest).get_result::<Ciphertext>(&mut *conn).await.optional()?;
                return Ok(match cipher {Some(replay)=>IssuedLocator::Available(Box::new(held),replay.token_ciphertext),None=>IssuedLocator::Unavailable})
            }
            let mut issued=record.clone();
            if let Some((previous,rotate))=issue.replacement {
                let original=sql_query("SELECT subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at FROM invite_locators WHERE locator_id=$1 AND subject_id=$2 AND recipient_id=$3 AND expires_at>$4 AND revoked_at IS NULL AND consumed_at IS NULL FOR UPDATE")
                    .bind::<Text,_>(previous).bind::<Text,_>(&record.subject_id).bind::<Text,_>(&record.recipient_id).bind::<diesel::sql_types::Timestamptz,_>(now)
                    .get_result::<LocatorRow>(&mut *conn).await.optional()?;
                let Some(original)=original.map(decode).transpose()? else{return Ok(IssuedLocator::Unavailable)};
                issued=rotate.apply_to(&original);
                issued.service_resolution=record.service_resolution.clone();
                sql_query("UPDATE invite_locators SET revoked_at=$2 WHERE locator_id=$1")
                    .bind::<Text,_>(previous).bind::<Timestamptz,_>(now).execute(&mut *conn).await?;
            }else{
                let count=sql_query("SELECT count(*) AS count FROM invite_locators WHERE subject_id=$1 AND recipient_id=$2 AND expires_at>$3 AND revoked_at IS NULL AND consumed_at IS NULL")
                    .bind::<Text,_>(&record.subject_id).bind::<Text,_>(&record.recipient_id).bind::<diesel::sql_types::Timestamptz,_>(now).get_result::<CountResult>(&mut *conn).await?;
                if count.count>=issue.active_limit as i64{return Ok(IssuedLocator::ActiveLimitReached)}
            }
            sql_query("INSERT INTO invite_locators(locator_id,token_digest,subject_id,recipient_id,issued_at,expires_at,one_time_use,record_payload) VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind::<Text,_>(&issued.locator_id).bind::<Text,_>(&issued.token_digest)
                .bind::<Text,_>(&issued.subject_id).bind::<Text,_>(&issued.recipient_id)
                .bind::<Timestamptz,_>(issued.issued_at).bind::<Timestamptz,_>(issued.expires_at)
                .bind::<Bool,_>(issued.one_time_use).bind::<Jsonb,_>(payload(&issued)?).execute(&mut *conn).await?;
            sql_query("INSERT INTO invite_locator_issues(key_digest,request_hash,locator_id,token_ciphertext,forget_after) VALUES($1,$2,$3,$4,$5)")
                .bind::<Text,_>(issue.key_digest).bind::<Text,_>(issue.request_hash).bind::<Text,_>(&issued.locator_id)
                .bind::<Text,_>(issue.token_ciphertext).bind::<Timestamptz,_>(now+jiff::SignedDuration::from_hours(24)).execute(&mut *conn).await?;
            Ok(IssuedLocator::Available(Box::new(issued),issue.token_ciphertext.to_owned()))
        }).await.map_err(PgTransactionError::into_persistence)
    }
    async fn insert(
        &self,
        record: &InviteLocatorRecord,
        active_limit: usize,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<InviteLocatorInsertOutcome> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let record = record.clone();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let owner=locator_account(&record.subject_id,&record.recipient_id)?;
            crate::pcr_private_authority::require_active_account_owner(conn,&owner).await?;
            sql_query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind::<Text, _>(&record.subject_id)
                .execute(conn)
                .await?;
            let count = sql_query(
                "SELECT COUNT(*)::bigint AS count FROM invite_locators WHERE subject_id=$1 AND recipient_id=$2 AND expires_at>$3 AND revoked_at IS NULL AND consumed_at IS NULL",
            )
            .bind::<Text, _>(&record.subject_id)
            .bind::<Text, _>(&record.recipient_id)
            .bind::<Timestamptz, _>(now)
            .get_result::<CountResult>(conn)
            .await?;
            if count.count >= active_limit as i64 {
                return Ok(InviteLocatorInsertOutcome::ActiveLimitReached);
            }
            let payload = payload(&record)?;
            sql_query("INSERT INTO invite_locators (locator_id, token_digest, subject_id, recipient_id, issued_at, expires_at, one_time_use, record_payload) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind::<Text, _>(&record.locator_id)
                .bind::<Text, _>(&record.token_digest)
                .bind::<Text, _>(&record.subject_id)
                .bind::<Text, _>(&record.recipient_id)
                .bind::<Timestamptz, _>(record.issued_at)
                .bind::<Timestamptz, _>(record.expires_at)
                .bind::<Bool, _>(record.one_time_use)
                .bind::<Jsonb, _>(&payload)
                .execute(conn).await?;
            Ok(InviteLocatorInsertOutcome::Inserted)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn pending_resolution(
        &self,
        token_digest: &str,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let row=sql_query("SELECT subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at FROM invite_locators WHERE token_digest=$1 AND issued_at<=$2 AND expires_at>$2 AND revoked_at IS NULL AND consumed_at IS NULL")
            .bind::<Text,_>(token_digest).bind::<Timestamptz,_>(now)
            .get_result::<LocatorRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let Some(record) = row.map(decode).transpose()? else {
            return Ok(None);
        };
        let owner = locator_account(&record.subject_id, &record.recipient_id)?;
        if !crate::pcr_private_authority::is_active_human_account(&mut conn, &owner).await? {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn register_resolution(
        &self,
        original: &InviteLocatorRecord,
        reference: &arkret_wire::Hash,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        let owner = locator_account(&original.subject_id, &original.recipient_id)?;
        let index = arkret_canonical::sha256_digest(reference.as_str());
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            if !crate::pcr_private_authority::is_active_human_account(conn,&owner).await? {return Ok(false)}
            let held=sql_query("SELECT subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at FROM invite_locators WHERE token_digest=$1 AND locator_id=$2 AND issued_at<=$3 AND expires_at>$3 AND revoked_at IS NULL AND consumed_at IS NULL FOR UPDATE")
                .bind::<Text,_>(&original.token_digest).bind::<Text,_>(&original.locator_id)
                .bind::<Timestamptz,_>(now)
                .get_result::<LocatorRow>(&mut *conn).await.optional()?;
            if held.map(decode).transpose()?.as_ref()!=Some(original){return Ok(false)}
            // Deployment budget per live code. Count distinct signed originals
            // under the locator lock, so concurrent resolves cannot overspend.
            const MAX_ISSUANCES_PER_LOCATOR: i64 = 1024;
            let used=sql_query("SELECT count(*) AS count FROM invite_locator_issuances WHERE locator_id=$1 AND reference_hash<>$2")
                .bind::<Text,_>(&original.locator_id).bind::<Text,_>(&index)
                .get_result::<CountResult>(&mut *conn).await?;
            if used.count>=MAX_ISSUANCES_PER_LOCATOR{return Ok(false)}
            let changed=sql_query("INSERT INTO invite_locator_issuances(reference_hash,locator_id,principal_id,station_id,expires_at)
              SELECT $1,locator_id,subject_id,recipient_id,expires_at FROM invite_locators
              WHERE locator_id=$2 AND expires_at>$3
              ON CONFLICT(reference_hash) DO UPDATE SET reference_hash=EXCLUDED.reference_hash
              WHERE invite_locator_issuances.locator_id=EXCLUDED.locator_id")
                .bind::<Text,_>(&index).bind::<Text,_>(&original.locator_id).bind::<Timestamptz,_>(now)
                .execute(&mut *conn).await?;
            if changed !=1 {return Ok(false)}
            if original.one_time_use {
                sql_query("UPDATE invite_locators SET consumed_at=$2 WHERE locator_id=$1")
                    .bind::<Text,_>(&original.locator_id).bind::<Timestamptz,_>(now)
                    .execute(&mut *conn).await?;
            }
            Ok(true)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn bind_delivery(
        &self,
        holder: &arkret_wire::AccountId,
        reference: &arkret_wire::Hash,
        intent: &arkret_wire::Hash,
        attempt: coland_storage::InviteTransportAttempt<'_>,
        invite_expires: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_canonical::Timestamp>> {
        let mut conn = pg_conn(&self.pool).await?;
        let index = arkret_canonical::sha256_digest(reference.as_str());
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            if !crate::pcr_private_authority::is_active_human_account(conn,holder).await? {return Ok(None)}
            let row=sql_query("SELECT l.subject_id,l.recipient_id,l.record_payload,l.one_time_use,l.revoked_at,l.consumed_at
              FROM invite_locator_issuances i JOIN invite_locators l USING(locator_id)
              WHERE i.reference_hash=$1 AND l.subject_id=$2 AND l.recipient_id=$3
                AND i.principal_id=l.subject_id AND i.station_id=l.recipient_id
                AND i.expires_at=l.expires_at AND l.revoked_at IS NULL
                AND (NOT l.one_time_use OR l.consumed_at IS NOT NULL)
                AND l.issued_at<=$4 AND LEAST(i.expires_at,$5)>$4
              FOR UPDATE OF l")
                .bind::<Text,_>(&index).bind::<Text,_>(holder.principal_id.as_str()).bind::<Text,_>(holder.station_id.as_str())
                .bind::<Timestamptz,_>(now).bind::<Timestamptz,_>(invite_expires)
                .get_result::<LocatorRow>(&mut *conn).await.optional()?;
            let Some(record)=row.map(decode).transpose()? else{return Ok(None)};
            let deadline=record.expires_at.min(invite_expires);
            // The first SELECT may have waited on a competing revocation or
            // binding. Re-evaluate time and key ownership on a fresh snapshot.
            if deadline <= arkret_canonical::Timestamp::now().max(now) {return Ok(None)}
            let prior=sql_query("SELECT count(*) AS count FROM invite_locator_attempts WHERE key_digest=$1 AND (intent_digest<>$2 OR request_digest<>$3)")
                .bind::<Text,_>(attempt.key_digest.as_str()).bind::<Text,_>(intent.as_str()).bind::<Text,_>(attempt.request_digest.as_str())
                .get_result::<CountResult>(&mut *conn).await?;
            if prior.count!=0 {return Err(PersistenceError::Conflict("duplicate_conflict: invite transport key collision".into()).into())}
            let registered=sql_query("INSERT INTO invite_locator_bindings(intent_digest,reference_hash,one_time_locator,valid_until)
                VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
                .bind::<Text,_>(intent.as_str()).bind::<Text,_>(&index)
                .bind::<Nullable<Text>,_>(record.one_time_use.then_some(&record.locator_id))
                .bind::<Timestamptz,_>(deadline).execute(&mut *conn).await?;
            if registered==0 {
                let same=sql_query("SELECT count(*) AS count FROM invite_locator_bindings WHERE intent_digest=$1 AND reference_hash=$2 AND valid_until=$3")
                    .bind::<Text,_>(intent.as_str()).bind::<Text,_>(&index).bind::<Timestamptz,_>(deadline)
                    .get_result::<CountResult>(&mut *conn).await?;
                if same.count!=1{return Ok(None)}
            }
            let bound=sql_query("INSERT INTO invite_locator_attempts(key_digest,intent_digest,request_digest) VALUES($1,$2,$3)
                ON CONFLICT(key_digest) DO UPDATE SET key_digest=EXCLUDED.key_digest
                WHERE invite_locator_attempts.intent_digest=EXCLUDED.intent_digest AND invite_locator_attempts.request_digest=EXCLUDED.request_digest")
                .bind::<Text,_>(attempt.key_digest.as_str()).bind::<Text,_>(intent.as_str()).bind::<Text,_>(attempt.request_digest.as_str())
                .execute(&mut *conn).await?;
            if bound!=1 {return Err(PersistenceError::Conflict("duplicate_conflict: invite transport key collision".into()).into())}
            Ok(Some(deadline))
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn rotate(
        &self,
        account_id: &arkret_wire::AccountId,
        old_locator_id: &str,
        mutation: &InviteLocatorRotateMutation,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let account_id = account_id.clone();
        let old_locator_id = old_locator_id.to_owned();
        let mutation = mutation.clone();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::pcr_private_authority::require_active_account_owner(conn,&account_id).await?;
            let old = sql_query("SELECT subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at FROM invite_locators WHERE locator_id=$1 AND subject_id=$2 AND recipient_id=$4 AND expires_at>$3 AND revoked_at IS NULL AND consumed_at IS NULL FOR UPDATE")
                .bind::<Text, _>(&old_locator_id).bind::<Text, _>(account_id.principal_id.as_str()).bind::<Timestamptz, _>(now).bind::<Text,_>(account_id.station_id.as_str())
                .get_result::<LocatorRow>(conn).await.optional()?;
            let Some(old) = old.map(decode).transpose()? else { return Ok(None); };
            let replacement = mutation.apply_to(&old);
            sql_query("UPDATE invite_locators SET revoked_at = $2 WHERE locator_id = $1")
                .bind::<Text, _>(&old_locator_id).bind::<Timestamptz, _>(now).execute(conn).await?;
            let replacement_payload = payload(&replacement)?;
            sql_query("INSERT INTO invite_locators (locator_id, token_digest, subject_id, recipient_id, issued_at, expires_at, one_time_use, record_payload) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind::<Text, _>(&replacement.locator_id).bind::<Text, _>(&replacement.token_digest)
                .bind::<Text, _>(&replacement.subject_id).bind::<Text, _>(&replacement.recipient_id)
                .bind::<Timestamptz, _>(replacement.issued_at).bind::<Timestamptz, _>(replacement.expires_at)
                .bind::<Bool, _>(replacement.one_time_use).bind::<Jsonb, _>(&replacement_payload)
                .execute(conn).await?;
            Ok(Some(replacement))
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn revoke(
        &self,
        account_id: &arkret_wire::AccountId,
        locator_id: &str,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            crate::pcr_private_authority::require_active_account_owner(conn,account_id).await?;
            // Use a new READ COMMITTED snapshot after waiting for any first delivery.
            sql_query("SELECT locator_id FROM invite_locators WHERE locator_id=$1 AND subject_id=$2 AND recipient_id=$3 FOR UPDATE")
                .bind::<Text,_>(locator_id).bind::<Text,_>(account_id.principal_id.as_str())
                .bind::<Text,_>(account_id.station_id.as_str()).execute(&mut *conn).await?;
            let row=sql_query("UPDATE invite_locators SET revoked_at=COALESCE(revoked_at,$3) WHERE locator_id=$1 AND subject_id=$2 AND recipient_id=$4 AND NOT EXISTS(SELECT 1 FROM invite_locator_bindings WHERE one_time_locator=$1) RETURNING subject_id,recipient_id,record_payload,one_time_use,revoked_at,consumed_at")
                .bind::<Text,_>(locator_id).bind::<Text,_>(account_id.principal_id.as_str())
                .bind::<Timestamptz,_>(now).bind::<Text,_>(account_id.station_id.as_str())
                .get_result::<LocatorRow>(&mut *conn).await.optional()?;
            row.map(decode).transpose().map_err(Into::into)
        }).await.map_err(PgTransactionError::into_persistence)
    }
}

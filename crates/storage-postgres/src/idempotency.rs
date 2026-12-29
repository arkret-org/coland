use super::{
    IdempotencyRecord, IdempotencyStore, Integer, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, QueryableByName, RunQueryDsl, Text, Timestamptz, Value, async_trait,
    pg_conn, sql_query,
};
pub struct PgIdempotencyStore {
    pub pool: PgPool,
}

/// The inventory belongs to an issuer and a trigger/subject pair. For each
/// boundary the only two-record history is a hold and its explicit resolution.
/// The hold may arrive second, so check links in both directions.
fn compatible_receipts(
    a: &arkret_models_kernel::governance::erasure::ErasureReceipt,
    b: &arkret_models_kernel::governance::erasure::ErasureReceipt,
) -> bool {
    use arkret_models_kernel::governance::erasure::ErasureAttemptOutcome::BlockedByLegalHold;
    let a_follows = a.supersedes_receipt_id.as_deref() == Some(b.receipt_id.as_str());
    let b_follows = b.supersedes_receipt_id.as_deref() == Some(a.receipt_id.as_str());
    if a.trigger != b.trigger || a.subject != b.subject {
        return !a_follows && !b_follows;
    }
    if a.applicable_storage_boundaries != b.applicable_storage_boundaries {
        return false;
    }
    let (Some(left), Some(right)) = (&a.scope, &b.scope) else {
        return false;
    };
    if left.storage_boundary != right.storage_boundary {
        return !a_follows && !b_follows;
    }
    (a_follows && b.outcome == BlockedByLegalHold && a.completed_at >= b.completed_at)
        || (b_follows && a.outcome == BlockedByLegalHold && b.completed_at >= a.completed_at)
}

pub(crate) async fn compatible_erasure_history(
    conn: &mut diesel_async::AsyncPgConnection,
    lookup: &IdempotencyRecord,
    locally_issued: bool,
) -> PersistenceResult<bool> {
    use arkret_models_kernel::governance::erasure::ErasureReceipt;
    #[derive(QueryableByName)]
    struct Original {
        #[diesel(sql_type = Jsonb)]
        package: Value,
    }
    let receipt: ErasureReceipt = serde_json::from_value(lookup.response_body["package"].clone())
        .map_err(PersistenceError::database)?;
    receipt
        .validate_minimal()
        .map_err(PersistenceError::database)?;
    // Different receipt IDs otherwise race past the individual resource locks.
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,1))")
        .bind::<Text, _>(receipt.issuer_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let prior = sql_query(
        "SELECT response_body->'package' AS package FROM idempotency_keys
         WHERE authenticated_actor=$1 AND operation='coland://internal/idempotency'
         AND idempotency_key LIKE 'erasure-receipt:lookup:%'
         AND response_body#>>'{package,issuer_id}'=$2
         AND ((response_body#>'{package,trigger}'=$3 AND response_body#>'{package,subject}'=$4)
              OR response_body#>>'{package,supersedes_receipt_id}'=$5
              OR response_body#>>'{package,receipt_id}'=$6
              OR response_body#>>'{package,supersedes_receipt_id}'=$6)",
    )
    .bind::<Jsonb, _>(actor_value(&lookup.authenticated_actor)?)
    .bind::<Text, _>(receipt.issuer_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(&receipt.trigger).map_err(PersistenceError::database)?)
    .bind::<Jsonb, _>(serde_json::to_value(&receipt.subject).map_err(PersistenceError::database)?)
    .bind::<Text, _>(&receipt.receipt_id)
    .bind::<Text, _>(receipt.supersedes_receipt_id.as_deref().unwrap_or(""))
    .load::<Original>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    // A receiver may learn H2 before H1. The issuing Station itself must
    // already hold the named original and may not mint a replacement for it.
    let mut predecessor_present = receipt.supersedes_receipt_id.is_none();
    for row in prior {
        let existing: ErasureReceipt =
            serde_json::from_value(row.package).map_err(PersistenceError::database)?;
        if locally_issued && existing == receipt {
            continue;
        }
        predecessor_present |= receipt.supersedes_receipt_id.as_ref() == Some(&existing.receipt_id);
        if (receipt.supersedes_receipt_id.is_some()
            && receipt.supersedes_receipt_id == existing.supersedes_receipt_id)
            || !compatible_receipts(&receipt, &existing)
        {
            return Ok(false);
        }
    }
    Ok(!locally_issued || predecessor_present)
}

/// Write one idempotency reservation on a caller-owned connection.
///
/// The Event commit unit of work calls this inside its single transaction so a
/// rolled-back commit never leaves a reservation that would replay a response
/// for an Event that was never committed.
pub(crate) async fn record_idempotency_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
) -> PersistenceResult<()> {
    record_idempotency_with_source_in_connection(conn, record, None).await
}

async fn record_idempotency_with_source_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
    source_event_pk: Option<i64>,
) -> PersistenceResult<()> {
    let actor_key = actor_key(&record.authenticated_actor)?;
    let actor_value = actor_value(&record.authenticated_actor)?;
    // First-writer-wins under a concurrent race: the earliest row stays,
    // and a racer's later read returns it as a Replay.
    sql_query(
        "INSERT INTO idempotency_keys \
         (actor_key, authenticated_actor, operation, idempotency_key, request_hash, response_status, \
          response_body, created_at, expires_at, source_event_pk) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (actor_key, operation, idempotency_key) DO NOTHING",
    )
    .bind::<Text, _>(&actor_key)
    .bind::<Jsonb, _>(&actor_value)
    .bind::<Text, _>(&record.operation)
    .bind::<Text, _>(&record.idempotency_key)
    .bind::<Text, _>(&record.request_hash)
    .bind::<Integer, _>(record.response_status)
    .bind::<Jsonb, _>(&record.response_body)
    .bind::<Timestamptz, _>(record.created_at)
    .bind::<Timestamptz, _>(record.expires_at)
    .bind::<diesel::sql_types::Nullable<diesel::sql_types::BigInt>, _>(source_event_pk)
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(crate::persistence_query_error)
}
/// Compare under the unique row lock, in the accepting transaction. A
/// conflicting retry identity must roll back the Event and every MLS effect.
pub(crate) async fn record_native_mls_idempotency_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    require_mls_source_identity(record, event)?;
    #[derive(diesel::QueryableByName)]
    struct Source {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        pk: i64,
    }
    let token = crate::ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("invalid MLS source Event ID".into()))?;
    let source = sql_query("SELECT pk FROM canonical_events WHERE id=$1 AND envelope=$2 AND kind='ak.mls.commit' AND state IN ('committed','rejected')")
        .bind::<diesel::sql_types::Binary,_>(token.to_vec())
        .bind::<Jsonb,_>(serde_json::to_value(event).map_err(PersistenceError::database)?)
        .get_result::<Source>(conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("failed_precondition: MLS result has no exact terminal source Event".into()))?;
    record_idempotency_with_source_in_connection(conn, record, Some(source.pk)).await?;
    require_mls_idempotency_in_connection(conn, record, event)
        .await
        .map(|_| ())
}

fn require_mls_source_identity(
    record: &IdempotencyRecord,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::MlsCommit
        || &record.authenticated_actor != event.actual_signer()
        || !matches!(
            record.operation.as_str(),
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
                | arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1
        )
    {
        return Err(PersistenceError::SchemaViolation(
            "MLS result namespace differs from its exact source Event".into(),
        ));
    }
    Ok(())
}

/// Read the winning complete unit without creating a new identity for an
/// Event already accepted under a different retry key.
pub(crate) async fn require_mls_idempotency_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
    event: &arkret_wire::Event,
) -> PersistenceResult<IdempotencyRecord> {
    require_mls_source_identity(record, event)?;
    let token = crate::ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("invalid MLS source Event ID".into()))?;
    let stored = sql_query(
        "SELECT k.authenticated_actor,k.operation,k.idempotency_key,k.request_hash,k.response_status,k.response_body,k.created_at,k.expires_at \
         FROM idempotency_keys k JOIN canonical_events e ON e.pk=k.source_event_pk WHERE k.actor_key=$1 AND k.operation=$2 AND k.idempotency_key=$3 AND e.id=$4 AND e.envelope=$5 AND e.kind='ak.mls.commit' FOR UPDATE OF k",
    ).bind::<Text,_>(actor_key(&record.authenticated_actor)?)
        .bind::<Text,_>(&record.operation).bind::<Text,_>(&record.idempotency_key)
        .bind::<diesel::sql_types::Binary,_>(token.to_vec())
        .bind::<Jsonb,_>(serde_json::to_value(event).map_err(PersistenceError::database)?)
        .get_result::<IdempotencyRow>(conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("duplicate_conflict: MLS Event has another complete retry unit".into()))?;
    if stored.request_hash != record.request_hash {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: native MLS retry key binds a different complete unit".into(),
        ));
    }
    stored.try_into()
}

/// A completed command cannot be replaced by a later worker's response.
pub(crate) async fn record_exact_idempotency_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
) -> PersistenceResult<()> {
    // Accepted Contact and backup units retain their real source/outcome
    // separately. A terminal owner suppresses only this optional private copy.
    // Reuse the derived NOWAIT gate before any idempotency row lock; a true
    // result holds Account SHARE through this transaction and the exact read.
    if let Some(owner) = record.authenticated_actor.as_account_id() {
        #[derive(QueryableByName)]
        struct Allowed {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            allowed: bool,
        }
        let row = sql_query("SELECT lock_account_private_projection($1,$2) AS allowed")
            .bind::<Text, _>(owner.principal_id.as_str())
            .bind::<Text, _>(owner.station_id.as_str())
            .get_result::<Allowed>(&mut *conn)
            .await
            .map_err(crate::persistence_query_error)?;
        if !row.allowed {
            return Ok(());
        }
    }
    record_idempotency_in_connection(conn, record).await?;
    let stored = sql_query("SELECT authenticated_actor,operation,idempotency_key,request_hash,response_status,response_body,created_at,expires_at FROM idempotency_keys WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 FOR UPDATE")
        .bind::<Text,_>(actor_key(&record.authenticated_actor)?)
        .bind::<Text,_>(&record.operation).bind::<Text,_>(&record.idempotency_key)
        .get_result::<IdempotencyRow>(conn).await.map_err(PersistenceError::database)?;
    if stored.request_hash != record.request_hash
        || stored.response_status != record.response_status
        || stored.response_body != record.response_body
    {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: accepted command response changed".into(),
        ));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct IdempotencyRow {
    #[diesel(sql_type = Jsonb)]
    authenticated_actor: Value,
    #[diesel(sql_type = Text)]
    operation: String,
    #[diesel(sql_type = Text)]
    idempotency_key: String,
    #[diesel(sql_type = Text)]
    request_hash: String,
    #[diesel(sql_type = Integer)]
    response_status: i32,
    #[diesel(sql_type = Jsonb)]
    response_body: Value,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}

impl TryFrom<IdempotencyRow> for IdempotencyRecord {
    type Error = PersistenceError;

    fn try_from(row: IdempotencyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            authenticated_actor: serde_json::from_value(row.authenticated_actor).map_err(
                |error| {
                    PersistenceError::SchemaViolation(format!(
                        "stored authenticated ActorId is invalid: {error}"
                    ))
                },
            )?,
            operation: row.operation,
            idempotency_key: row.idempotency_key,
            request_hash: row.request_hash,
            response_status: row.response_status,
            response_body: row.response_body,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

pub(crate) fn actor_key(actor: &arkret_wire::ActorId) -> PersistenceResult<String> {
    actor.canonical_key().map_err(|error| {
        PersistenceError::SchemaViolation(format!("authenticated ActorId is invalid: {error}"))
    })
}

fn actor_value(actor: &arkret_wire::ActorId) -> PersistenceResult<Value> {
    serde_json::to_value(actor).map_err(|error| {
        PersistenceError::SchemaViolation(format!("authenticated ActorId encode failed: {error}"))
    })
}
pub(crate) async fn preparation_record(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &IdempotencyRecord,
) -> PersistenceResult<Option<IdempotencyRecord>> {
    sql_query("SELECT authenticated_actor,operation,idempotency_key,request_hash,response_status,response_body,created_at,expires_at FROM idempotency_keys WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 FOR UPDATE")
        .bind::<Text,_>(actor_key(&record.authenticated_actor)?)
        .bind::<Text,_>(&record.operation).bind::<Text,_>(&record.idempotency_key)
        .get_result::<IdempotencyRow>(&mut *conn).await.optional()
        .map_err(crate::persistence_query_error)?
        .map(IdempotencyRecord::try_from).transpose()
}

/// Check the handoff fence under the writer lock, before installing a slot.
/// A retired receiver may replay an already accepted exact original, but it
/// cannot freeze even a rejection for fresh feedback to its former tenure.
async fn guard_erasure_tenure(
    conn: &mut diesel_async::AsyncPgConnection,
    cut: &coland_storage::ErasureReceiptTenure,
    response: &IdempotencyRecord,
) -> Result<Option<IdempotencyRecord>, super::PgTransactionError> {
    use arkret_models_kernel::governance::erasure::{
        ErasureReceiptAcceptance, ErasureReceiptAcceptanceStatus,
    };
    let unavailable = || {
        PersistenceError::Conflict(
            "revision_unavailable: erasure feedback requires active authority".into(),
        )
    };
    let current = crate::authority_commit::locked_authority(conn, &cut.current.realm_id)
        .await?
        .ok_or_else(unavailable)?;
    if current != cut.current {
        return Err(unavailable().into());
    }
    if current.service_id == cut.issuer {
        return Ok(None);
    }
    let frozen = crate::federation::erasure_feedback::is_frozen(conn, &current).await?;
    if !frozen && current.service_id == cut.local {
        return Ok(None);
    }
    if let Some(candidate) = &cut.replay
        && response.authenticated_actor == arkret_wire::ActorId::service(cut.issuer.clone())
        && let Some(original) = preparation_record(conn, candidate).await?
        && original.request_hash == candidate.request_hash
        && original.response_body["package"] == candidate.response_body["package"]
    {
        if let Some(saved) = preparation_record(conn, response).await? {
            if saved.request_hash == response.request_hash
                && serde_json::from_value::<ErasureReceiptAcceptance>(saved.response_body.clone())
                    .is_ok()
            {
                return Ok(Some(saved));
            }
        } else {
            let mut ack: ErasureReceiptAcceptance =
                serde_json::from_value(original.response_body["acceptance"].clone())
                    .map_err(PersistenceError::database)?;
            ack.status = ErasureReceiptAcceptanceStatus::Duplicate;
            let mut duplicate = response.clone();
            duplicate.response_body =
                serde_json::to_value(ack).map_err(PersistenceError::database)?;
            return Ok(Some(duplicate));
        }
    }
    if frozen {
        return Err(unavailable().into());
    }
    Err(PersistenceError::Conflict(
        "failed_precondition: erasure_feedback_origin_superseded".into(),
    )
    .into())
}

#[async_trait]
impl IdempotencyStore for PgIdempotencyStore {
    async fn prune_replay_ledgers(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize> {
        let mut conn = crate::pg_db(&self.pool);
        let mut removed = 0;
        for query in [
            "DELETE FROM federation_signature_nonces WHERE ctid IN (SELECT ctid FROM federation_signature_nonces WHERE expires_at <= $1 ORDER BY expires_at LIMIT 2048 FOR UPDATE SKIP LOCKED)",
            "DELETE FROM applet_transactions WHERE ctid IN
              (SELECT ctid FROM applet_transactions WHERE completed_at IS NOT NULL AND outcome IS NOT NULL
               AND received_at <= $1::timestamptz - interval '24 hours'
               AND completed_at <= $1::timestamptz - interval '24 hours'
               ORDER BY received_at LIMIT 2048 FOR UPDATE SKIP LOCKED)",
            "DELETE FROM call_voluntary_join_nonces WHERE ctid IN (SELECT ctid FROM call_voluntary_join_nonces WHERE expires_at <= $1 ORDER BY expires_at LIMIT 2048 FOR UPDATE SKIP LOCKED)",
            "DELETE FROM key_backup_unlock_attempt_windows WHERE ctid IN
              (SELECT ctid FROM key_backup_unlock_attempt_windows
               WHERE window_start < date_trunc('minute',$1::timestamptz) - interval '1 day'
               ORDER BY window_start LIMIT 2048 FOR UPDATE SKIP LOCKED)",
        ] {
            removed += sql_query(query)
                .bind::<Timestamptz, _>(now)
                .execute(&mut conn)
                .await
                .map_err(PersistenceError::database)?;
        }
        Ok(removed)
    }

    async fn record_preparation(
        &self,
        primary: &IdempotencyRecord,
        context: Option<&IdempotencyRecord>,
    ) -> PersistenceResult<IdempotencyRecord> {
        use diesel_async::AsyncConnection as _;
        let owner = primary.authenticated_actor.as_account_id().ok_or_else(|| {
            PersistenceError::SchemaViolation(
                "private preparation requires an Account owner".into(),
            )
        })?;
        if context.is_some_and(|context| {
            context.authenticated_actor != primary.authenticated_actor
                || context.operation != primary.operation
                || context.request_hash != primary.request_hash
                || context.idempotency_key == primary.idempotency_key
        }) {
            return Err(PersistenceError::SchemaViolation(
                "private preparation context differs from its primary scope".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, super::PgTransactionError, _>(async |conn| {
            crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
            // At most the actual primary and one context identity. Sort their
            // advisory locks before the first row, including absence, so two
            // preparations cannot take each other's alias in reverse order.
            let mut identities = std::collections::BTreeSet::new();
            for record in std::iter::once(primary).chain(context) {
                identities.insert(
                    arkret_canonical::canonical_json_string(&(
                        &record.authenticated_actor,
                        &record.operation,
                        &record.idempotency_key,
                    ))
                    .map_err(PersistenceError::database)?,
                );
            }
            for identity in identities {
                sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                    .bind::<Text, _>(identity)
                    .execute(&mut *conn)
                    .await?;
            }
            if let Some(original) = preparation_record(conn, primary).await? {
                if original.request_hash != primary.request_hash {
                    return Err(PersistenceError::Conflict(
                        "duplicate_conflict: private preparation request changed".into(),
                    )
                    .into());
                }
                return Ok(original);
            }
            record_idempotency_in_connection(conn, primary).await?;
            let original = preparation_record(conn, primary).await?.ok_or_else(|| {
                PersistenceError::Internal("private preparation primary was not stored".into())
            })?;
            // Other generic writers still obey the table's first-writer rule.
            // A winner with different generated bytes owns its own context.
            if original.request_hash != primary.request_hash {
                return Err(PersistenceError::Conflict(
                    "duplicate_conflict: private preparation request changed".into(),
                )
                .into());
            }
            if original.response_status != primary.response_status
                || original.response_body != primary.response_body
            {
                return Ok(original);
            }
            if let Some(context) = context {
                record_idempotency_in_connection(conn, context).await?;
                let stored = preparation_record(conn, context).await?.ok_or_else(|| {
                    PersistenceError::Internal("private preparation context was not stored".into())
                })?;
                if stored.request_hash != context.request_hash
                    || stored.response_status != context.response_status
                    || stored.response_body != context.response_body
                {
                    return Err(PersistenceError::Conflict(
                        "duplicate_conflict: private preparation context is occupied".into(),
                    )
                    .into());
                }
            }
            Ok(original)
        })
        .await
        .map_err(super::PgTransactionError::into_persistence)
    }

    async fn record_erasure_submission_at_cut(
        &self,
        response: &IdempotencyRecord,
        lookup: Option<&IdempotencyRecord>,
        tenure: Option<&coland_storage::ErasureReceiptTenure>,
    ) -> PersistenceResult<IdempotencyRecord> {
        use arkret_models_kernel::governance::erasure::{
            ErasureReceiptAcceptance, ErasureReceiptAcceptanceStatus,
            ErasureReceiptSubmitResponseBody,
        };
        use diesel_async::AsyncConnection as _;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, super::PgTransactionError, _>(async |conn| {
            if let Some(cut) = tenure
                && let Some(replay) = guard_erasure_tenure(conn, cut, response).await?
            {
                return Ok(replay);
            }
            let mut landed = response.clone();
            // Always serialize the request first. Two different retry keys can
            // still race for the same issuer-scoped immutable receipt.
            for candidate in std::iter::once(response).chain(lookup) {
                let identity = arkret_canonical::canonical_json_string(&(
                    &candidate.authenticated_actor,
                    &candidate.operation,
                    &candidate.idempotency_key,
                ))
                .map_err(PersistenceError::database)?;
                sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                    .bind::<Text, _>(identity)
                    .execute(&mut *conn)
                    .await?;
                if let Some(stored) = preparation_record(conn, candidate).await? {
                    if stored.request_hash != candidate.request_hash {
                        return Err(PersistenceError::Conflict(
                            "duplicate_conflict: receipt request or resource binds different bytes"
                                .into(),
                        )
                        .into());
                    }
                    if candidate.operation == response.operation {
                        return Ok(stored);
                    }
                    let accepted: ErasureReceiptAcceptance =
                        serde_json::from_value(stored.response_body["acceptance"].clone())
                            .map_err(PersistenceError::database)?;
                    landed.response_body = serde_json::to_value(ErasureReceiptAcceptance {
                        status: ErasureReceiptAcceptanceStatus::Duplicate,
                        receipt_id: accepted.receipt_id,
                    })
                    .map_err(PersistenceError::database)?;
                }
            }
            let outcome: ErasureReceiptSubmitResponseBody =
                serde_json::from_value(landed.response_body.clone())
                    .map_err(PersistenceError::database)?;
            if let ErasureReceiptSubmitResponseBody::Accepted(ErasureReceiptAcceptance {
                status: ErasureReceiptAcceptanceStatus::Accepted,
                ..
            }) = outcome
            {
                let lookup = lookup.ok_or_else(|| {
                    PersistenceError::Internal("accepted erasure receipt lacks a lookup".into())
                })?;
                if compatible_erasure_history(conn, lookup, false).await? {
                    record_exact_idempotency_in_connection(conn, lookup).await?;
                } else {
                    landed.response_body = serde_json::json!({
                        "status":"rejected",
                        "receipt_id":lookup.response_body["package"]["receipt_id"],
                        "reason_code":"erasure_receipt_proof_invalid",
                    });
                }
            }
            record_exact_idempotency_in_connection(conn, &landed).await?;
            Ok(landed)
        })
        .await
        .map_err(super::PgTransactionError::into_persistence)
    }

    async fn get(
        &self,
        authenticated_actor: &arkret_wire::ActorId,
        operation: &str,
        idempotency_key: &str,
    ) -> PersistenceResult<Option<IdempotencyRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let actor_key = actor_key(authenticated_actor)?;
        Ok(sql_query(
            "SELECT authenticated_actor, operation, idempotency_key, request_hash, response_status, \
             response_body, created_at, expires_at \
             FROM idempotency_keys WHERE actor_key = $1 AND operation = $2 AND idempotency_key = $3",
        )
        .bind::<Text, _>(&actor_key)
        .bind::<Text, _>(operation)
        .bind::<Text, _>(idempotency_key)
        .get_result::<IdempotencyRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(IdempotencyRecord::try_from)
        .transpose()?)
    }

    async fn record(&self, record: &IdempotencyRecord) -> PersistenceResult<()> {
        use diesel_async::AsyncConnection as _;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, super::PgTransactionError, _>(async |conn| {
            // A standalone new private reservation must not report success
            // when the owner has already closed. No private row precedes this
            // typed gate. Accepted UOW mirrors use the separate derived path.
            if let Some(owner) = record.authenticated_actor.as_account_id() {
                crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
            }
            record_idempotency_in_connection(conn, record)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(super::PgTransactionError::into_persistence)
    }

    async fn complete_reservation(
        &self,
        expected: &IdempotencyRecord,
        completed: &IdempotencyRecord,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        complete_reservation_in_connection(&mut conn, expected, completed).await
    }

    async fn complete_invite_dispatch(
        &self,
        expected: &IdempotencyRecord,
        completed: &IdempotencyRecord,
        delivery: &coland_storage::FederationOutboxRecord,
    ) -> PersistenceResult<bool> {
        use diesel_async::AsyncConnection as _;

        use crate::PgTransactionError;
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let (expected, completed, delivery) =
            (expected.clone(), completed.clone(), delivery.clone());
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            if !complete_reservation_in_connection(conn, &expected, &completed).await? {
                return Ok(false);
            }
            if !crate::federation::enqueue_federation_outbox_in_connection(conn, &delivery).await? {
                return Err(PersistenceError::Conflict(
                    "Invite dispatch has a conflicting outbox delivery".into(),
                )
                .into());
            }
            Ok(true)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn prune_expired(&self, now: arkret_canonical::Timestamp) -> PersistenceResult<usize> {
        let mut conn = crate::pg_db(&self.pool);
        // Strip expired replay bytes even when no second request arrives.
        for statement in [
            "UPDATE invite_locator_issues i SET token_ciphertext=NULL FROM invite_locators l WHERE l.locator_id=i.locator_id AND l.expires_at<=$1 AND i.token_ciphertext IS NOT NULL",
            "DELETE FROM invite_locator_issues WHERE forget_after<=$1",
            "DELETE FROM invite_locator_issuances WHERE ctid IN (SELECT ctid FROM invite_locator_issuances WHERE expires_at <= $1 ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED)",
            "DELETE FROM invite_delivery_decisions WHERE expires_at<=$1",
            "UPDATE federation_outbox SET payload_json='{}' WHERE endpoint='/_arkret/peer/invites' AND (payload_json::jsonb->>'invite_retry_until_ms')::bigint<=EXTRACT(EPOCH FROM $1::timestamptz)*1000",
        ] {
            sql_query(statement)
                .bind::<Timestamptz, _>(now)
                .execute(&mut conn)
                .await
                .map_err(PersistenceError::database)?;
        }
        sql_query("DELETE FROM idempotency_keys WHERE expires_at <= $1 AND source_event_pk IS NULL")
            .bind::<Timestamptz, _>(now)
            .execute(&mut conn)
            .await
            .map_err(PersistenceError::database)
    }
}

pub(crate) async fn complete_reservation_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    expected: &IdempotencyRecord,
    completed: &IdempotencyRecord,
) -> PersistenceResult<bool> {
    if expected.authenticated_actor != completed.authenticated_actor
        || expected.operation != completed.operation
        || expected.idempotency_key != completed.idempotency_key
    {
        return Ok(false);
    }
    let actor_key = actor_key(&expected.authenticated_actor)?;
    sql_query(
        "UPDATE idempotency_keys SET request_hash = $9, response_status = $10, \
         response_body = $11, created_at = $12, expires_at = $13 \
         WHERE actor_key = $1 AND operation = $2 AND idempotency_key = $3 \
         AND request_hash = $4 AND response_status = $5 AND response_body = $6 \
         AND created_at = $7 AND expires_at = $8",
    )
    .bind::<Text, _>(&actor_key)
    .bind::<Text, _>(&expected.operation)
    .bind::<Text, _>(&expected.idempotency_key)
    .bind::<Text, _>(&expected.request_hash)
    .bind::<Integer, _>(expected.response_status)
    .bind::<Jsonb, _>(&expected.response_body)
    .bind::<Timestamptz, _>(expected.created_at)
    .bind::<Timestamptz, _>(expected.expires_at)
    .bind::<Text, _>(&completed.request_hash)
    .bind::<Integer, _>(completed.response_status)
    .bind::<Jsonb, _>(&completed.response_body)
    .bind::<Timestamptz, _>(completed.created_at)
    .bind::<Timestamptz, _>(completed.expires_at)
    .execute(conn)
    .await
    .map(|affected| affected == 1)
    .map_err(crate::persistence_query_error)
}

#[cfg(test)]
#[path = "idempotency/preparation_tests.rs"]
mod preparation_tests;

#[cfg(test)]
mod erasure_tests {
    use arkret_wire::{ActorId, DidCoreId};
    use serde_json::json;

    use super::*;

    fn record(issuer: &str, key: &str, id: &str) -> IdempotencyRecord {
        let now =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        IdempotencyRecord {
            authenticated_actor: ActorId::service(DidCoreId::new(issuer).unwrap()),
            operation: arkret_wire::ServiceOperationId::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1
                .to_owned(),
            idempotency_key: key.into(),
            request_hash: arkret_canonical::canonical_sha256(&(issuer, id)).unwrap(),
            response_status: 200,
            response_body: json!({"status":"accepted","receipt_id":id}),
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_hours(24),
        }
    }

    fn resource(request: &IdempotencyRecord, issuer: &str, id: &str) -> IdempotencyRecord {
        IdempotencyRecord {
            authenticated_actor: ActorId::service(
                DidCoreId::new("ak:did_core:web:receiver.example").unwrap(),
            ),
            operation: coland_storage::INTERNAL_IDEMPOTENCY_OPERATION.into(),
            idempotency_key: format!("erasure-receipt:lookup:{issuer}:{id}"),
            response_body: json!({"acceptance":request.response_body,"package":{
                "schema":"ak.schema.erasure_receipt.v1","issuer_id":issuer,"receipt_id":id,
                "trigger":{"kind":"event","event_id":"ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V"},
                "subject":{"kind":"event","subject_ref":"ak:event:AagGd6PB1SqZp__DzubMh3BTpUU-oWosY3NoR_k38pxq"},
                "applicable_storage_boundaries":["projection_store"],
                "scope":{"storage_boundary":"projection_store"},
                "outcome":"completed","erased_classes":["projection_rows"],
                "completed_at":"2026-04-29T00:00:00.000Z",
                "proofs":[{"verification_method":format!("did:web:{}#receipt",issuer.strip_prefix("ak:did_core:web:").unwrap()),"signature":"A".repeat(86)}]
            }}),
            ..request.clone()
        }
    }

    #[tokio::test]
    async fn pending_origin_feedback_recovers_once_or_settles_on_verified_local_activation() {
        use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;
        use coland_storage::{FederationOutboxState, FederationOutboxStore};
        let db = crate::TestDatabase::lease().await;
        let outbox = crate::federation::PgFederationOutboxStore { pool: db.pool() };
        let local: DidCoreId = "ak:did_core:web:receiver.example".parse().unwrap();
        let origin: DidCoreId = "ak:did_core:web:current.example".parse().unwrap();
        let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x73; 32],
        ));
        let current = coland_storage::CurrentRealmAuthority {
            realm_id: realm.clone(),
            generation: 0,
            service_id: origin.clone(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                realm.event_id(),
            ),
            last_handoff_ref: None,
        };
        let make = |id: &str| {
            let mut lookup = resource(&record(local.as_str(), "local", id), local.as_str(), id);
            lookup.response_body["package"]["scope"]["realm_id"] = json!(realm);
            let package: ErasureReceiptPackage =
                serde_json::from_value(lookup.response_body["package"].clone()).unwrap();
            lookup.request_hash = package.computed_receipt_digest().unwrap().to_string();
            lookup
        };
        let id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        let sealed = make(&id);
        let mut wrong = sealed.clone();
        wrong.request_hash.clear();
        assert!(outbox.seal_event_erasure(&realm, &wrong).await.is_err());
        assert!(
            outbox
                .due_origin_feedback(&local, 4)
                .await
                .unwrap()
                .is_empty()
        );
        for _ in 0..2 {
            outbox.seal_event_erasure(&realm, &sealed).await.unwrap();
        }
        let expected = vec![(realm.clone(), id.clone())];
        assert_eq!(
            outbox.due_origin_feedback(&local, 4).await.unwrap(),
            expected
        );
        assert!(
            outbox
                .due_origin_feedback(&local, 4)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            outbox
                .erasure_receipt_deliveries(&local, &id)
                .await
                .unwrap()
                .is_empty()
        );
        // Simulate a crash after claiming an intent but before resolving its origin.
        let mut conn = pg_conn(&outbox.pool).await.unwrap();
        sql_query("UPDATE pending_origin_feedback SET next_attempt_at=clock_timestamp() WHERE issuer_id=$1")
            .bind::<Text,_>(local.as_str()).execute(&mut conn).await.unwrap();
        drop(conn);
        let restarted = crate::federation::PgFederationOutboxStore { pool: db.pool() };
        assert_eq!(
            restarted.due_origin_feedback(&local, 4).await.unwrap(),
            expected
        );
        for _ in 0..2 {
            restarted
                .settle_origin_feedback(&local, &id, &current)
                .await
                .unwrap();
            restarted.seal_event_erasure(&realm, &sealed).await.unwrap();
        }
        let rows = restarted
            .erasure_receipt_deliveries(&local, &id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].peer_id, origin);
        assert_eq!(rows[0].state, FederationOutboxState::Pending);
        assert_eq!(
            rows[0].payload_json,
            arkret_canonical::canonical_json_string(&sealed.response_body["package"]).unwrap()
        );
        assert_eq!(
            rows[0].idempotency_key,
            coland_storage::event_erasure_feedback_key(&id, &origin).unwrap()
        );

        let second = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        let mut receipt = make(&second);
        // A new receipt id is not permission to reopen a completed boundary.
        assert!(
            restarted
                .seal_event_erasure(&realm, &receipt)
                .await
                .is_err()
        );
        let independent =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x96; 32]);
        receipt.response_body["package"]["trigger"]["event_id"] = json!(independent);
        let refresh = |lookup: &mut IdempotencyRecord| {
            let package: ErasureReceiptPackage =
                serde_json::from_value(lookup.response_body["package"].clone()).unwrap();
            lookup.request_hash = package.computed_receipt_digest().unwrap().to_string();
        };
        let mut orphan = receipt.clone();
        orphan.response_body["package"]["supersedes_receipt_id"] =
            json!(format!("ak:receipt:{}", uuid::Uuid::now_v7()));
        refresh(&mut orphan);
        assert!(restarted.seal_event_erasure(&realm, &orphan).await.is_err());
        refresh(&mut receipt);
        restarted
            .seal_event_erasure(&realm, &receipt)
            .await
            .unwrap();
        let takeover = coland_storage::CurrentRealmAuthority {
            service_id: local.clone(),
            ..current
        };
        // The public bundle alone is insufficient proof of local activation.
        assert!(
            restarted
                .settle_origin_feedback(&local, &second, &takeover)
                .await
                .is_err()
        );
        let mut conn = pg_conn(&outbox.pool).await.unwrap();
        sql_query("INSERT INTO realm_authorities(realm_id,generation,service_id,authority_ref) VALUES($1,0,$2,$3)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(local.as_str())
            .bind::<Jsonb,_>(json!(takeover.authority_ref)).execute(&mut conn).await.unwrap();
        drop(conn);
        restarted
            .settle_origin_feedback(&local, &second, &takeover)
            .await
            .unwrap();
        restarted
            .seal_event_erasure(&realm, &receipt)
            .await
            .unwrap();
        assert!(
            restarted
                .due_origin_feedback(&local, 4)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            restarted
                .erasure_receipt_deliveries(&local, &second)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn former_governor_replays_only_sealed_receipts_and_moves_one_feedback_intent() {
        use coland_storage::{
            ErasureReceiptTenure, FederationOutboxRecord, FederationOutboxState,
            FederationOutboxStore,
        };
        let db = crate::TestDatabase::lease().await;
        let store = PgIdempotencyStore { pool: db.pool() };
        let local: DidCoreId = "ak:did_core:web:receiver.example".parse().unwrap();
        let previous: DidCoreId = "ak:did_core:web:previous.example".parse().unwrap();
        let origin: DidCoreId = "ak:did_core:web:current.example".parse().unwrap();
        let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x74; 32],
        ));
        let current = coland_storage::CurrentRealmAuthority {
            realm_id: realm.clone(),
            generation: 0,
            service_id: origin.clone(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                realm.event_id(),
            ),
            last_handoff_ref: None,
        };
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("INSERT INTO realm_authorities(realm_id,generation,service_id,authority_ref) VALUES($1,0,$2,$3)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(origin.as_str())
            .bind::<Jsonb,_>(json!(current.authority_ref)).execute(&mut conn).await.unwrap();
        drop(conn);
        let id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        let req = record(previous.as_str(), "pre-handoff", &id);
        let lookup = resource(&req, previous.as_str(), &id);
        let cut = ErasureReceiptTenure {
            local: local.clone(),
            current: current.clone(),
            issuer: previous.clone(),
            replay: Some(lookup.clone()),
        };
        let refusal = store
            .record_erasure_submission_at_cut(&req, None, Some(&cut))
            .await
            .unwrap_err();
        assert_eq!(
            refusal.conflict_code(),
            Some(coland_storage::ConflictCode::FailedPrecondition)
        );
        assert!(
            store
                .get(
                    &req.authenticated_actor,
                    &req.operation,
                    &req.idempotency_key
                )
                .await
                .unwrap()
                .is_none()
        );
        // Install the pre-existing acceptance as fixture history, without granting
        // the retired station any new capability to persist a response.
        store.record(&lookup).await.unwrap();
        let duplicate = store
            .record_erasure_submission_at_cut(&req, None, Some(&cut))
            .await
            .unwrap();
        assert_eq!(duplicate.response_body["status"], "duplicate");
        assert!(
            store
                .get(
                    &req.authenticated_actor,
                    &req.operation,
                    &req.idempotency_key
                )
                .await
                .unwrap()
                .is_none()
        );

        let outbox = crate::federation::PgFederationOutboxStore { pool: db.pool() };
        let local_copy = resource(
            &record(local.as_str(), "feedback", &id),
            local.as_str(),
            &id,
        );
        store.record(&local_copy).await.unwrap();
        let bytes =
            arkret_canonical::canonical_json_string(&local_copy.response_body["package"]).unwrap();
        let old = FederationOutboxRecord::pending_without_locator(
            uuid::Uuid::new_v4().to_string(),
            previous.clone(),
            "/_arkret/peer/erasure-receipts".into(),
            coland_storage::event_erasure_feedback_key(&id, &previous).unwrap(),
            bytes.clone(),
            1,
        );
        assert!(outbox.enqueue(&old).await.unwrap());
        let claim = coland_storage::FederationOutboxClaim {
            now_unix_secs: arkret_canonical::Timestamp::now().as_second(),
            limit: 1,
            lease_owner: "test".into(),
            lease_token: "test-lease".into(),
            lease_duration_secs: 120,
        };
        let leased = outbox.claim_due(&claim).await.unwrap();
        assert_eq!(leased[0].id, old.id);
        for _ in 0..2 {
            outbox
                .rebase_erasure_feedback(&old.id, &claim.lease_token, &local, &current)
                .await
                .unwrap();
        }
        let rows = outbox
            .erasure_receipt_deliveries(&local, &id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        let moved = rows.iter().find(|row| row.peer_id == origin).unwrap();
        assert_eq!(moved.payload_json, bytes);
        assert_eq!(moved.state, FederationOutboxState::Pending);
        assert_eq!(
            moved.idempotency_key,
            coland_storage::event_erasure_feedback_key(&id, &origin).unwrap()
        );
        assert_ne!(moved.idempotency_key, old.idempotency_key);
        assert_eq!(
            outbox.get(&old.id).await.unwrap().unwrap().state,
            FederationOutboxState::CancelledAuthorityLost
        );
    }

    #[tokio::test]
    async fn hold_can_arrive_after_resolution_but_conflicting_histories_never_land() {
        let database = crate::TestDatabase::lease().await;
        let store = PgIdempotencyStore {
            pool: database.pool(),
        };
        let issuer = "ak:did_core:web:history.example";
        let make = |key: &str| {
            let id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
            let request = record(issuer, key, &id);
            let lookup = resource(&request, issuer, &id);
            (request, lookup)
        };
        let (hold, mut h1) = make("hold");
        h1.response_body["package"]["outcome"] = json!("blocked_by_legal_hold");
        h1.response_body["package"]["legal_hold_ref"] = json!(format!("sha256:{}", "a".repeat(64)));
        h1.response_body["package"]["erased_classes"] = json!([]);
        let (resolved, mut h2) = make("resolution");
        h2.response_body["package"]["supersedes_receipt_id"] =
            hold.response_body["receipt_id"].clone();
        for (request, lookup) in [(&resolved, &h2), (&hold, &h1)] {
            let landed = store
                .record_erasure_submission(request, Some(lookup))
                .await
                .unwrap();
            assert_eq!(landed.response_body["status"], "accepted");
        }
        let (third, mut fork) = make("fork");
        fork.response_body["package"]["supersedes_receipt_id"] =
            hold.response_body["receipt_id"].clone();
        let (conflict, mut changed) = make("changed");
        changed.response_body["package"]["applicable_storage_boundaries"] =
            json!(["blob_store", "projection_store"]);
        changed.response_body["package"]["scope"]["storage_boundary"] = json!("blob_store");
        for (request, lookup) in [(&third, &fork), (&conflict, &changed)] {
            let landed = store
                .record_erasure_submission(request, Some(lookup))
                .await
                .unwrap();
            assert_eq!(
                landed.response_body["reason_code"],
                "erasure_receipt_proof_invalid"
            );
            assert!(
                store
                    .get(
                        &lookup.authenticated_actor,
                        &lookup.operation,
                        &lookup.idempotency_key
                    )
                    .await
                    .unwrap()
                    .is_none()
            );
            let replay = store
                .record_erasure_submission(request, Some(lookup))
                .await
                .unwrap();
            assert_eq!(landed.response_body, replay.response_body);
        }
    }

    #[tokio::test]
    async fn independent_issuers_and_concurrent_retry_keys_preserve_the_first_receipt() {
        let database = crate::TestDatabase::lease().await;
        let store = PgIdempotencyStore {
            pool: database.pool(),
        };
        let id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        let issuer = "ak:did_core:web:first.example";
        let other = "ak:did_core:web:second.example";
        let a = record(issuer, "key-a", &id);
        let b = record(issuer, "key-b", &id);
        let lookup = resource(&a, issuer, &id);
        let (first, second) = tokio::join!(
            store.record_erasure_submission(&a, Some(&lookup)),
            store.record_erasure_submission(&b, Some(&lookup)),
        );
        let mut outcomes = vec![];
        for (request, landed) in [(&a, first.unwrap()), (&b, second.unwrap())] {
            let replay = store
                .record_erasure_submission(request, Some(&lookup))
                .await
                .unwrap();
            assert_eq!(landed.response_body, replay.response_body);
            outcomes.push(landed.response_body["status"].as_str().unwrap().to_owned());
        }
        outcomes.sort();
        assert_eq!(outcomes, ["accepted", "duplicate"]);
        let mut different = record(issuer, "key-conflict", &id);
        different.request_hash = "changed".into();
        let altered = resource(&different, issuer, &id);
        let conflict = store
            .record_erasure_submission(&different, Some(&altered))
            .await
            .unwrap_err();
        assert_eq!(
            conflict.conflict_code(),
            Some(coland_storage::ConflictCode::DuplicateConflict)
        );
        assert!(
            store
                .get(
                    &different.authenticated_actor,
                    &different.operation,
                    &different.idempotency_key
                )
                .await
                .unwrap()
                .is_none()
        );

        let mut unauthorized = record(other, "key-forbidden", &id);
        unauthorized.response_body = json!({"status":"rejected","receipt_id":id,"reason_code":"erasure_receipt_authority_invalid"});
        let rejected = store
            .record_erasure_submission(&unauthorized, None)
            .await
            .unwrap();
        assert_eq!(rejected.response_body, unauthorized.response_body);
        let peer = record(other, "key-a", &id);
        let peer_lookup = resource(&peer, other, &id);
        assert!(
            store
                .get(
                    &peer_lookup.authenticated_actor,
                    &peer_lookup.operation,
                    &peer_lookup.idempotency_key
                )
                .await
                .unwrap()
                .is_none()
        );
        let accepted = store
            .record_erasure_submission(&peer, Some(&peer_lookup))
            .await
            .unwrap();
        assert_eq!(accepted.response_body["status"], "accepted");
        for original in [lookup, peer_lookup] {
            let stored = store
                .get(
                    &original.authenticated_actor,
                    &original.operation,
                    &original.idempotency_key,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.response_body, original.response_body);
        }
    }
}

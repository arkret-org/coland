mod erasure;
pub(crate) mod home_seal;
mod peer_status;

use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use coland_storage::{
    AccountStatusAffectedServiceObservation, AccountStatusPropagationProjection,
    AccountStatusPropagationProjectionState, AccountStatusPropagationProjectionTransition,
    classify_account_status_replica_append,
};

use super::{
    AccountStatusReplicaAppend, AccountStatusReplicaStore, AsyncConnection, BigInt, Jsonb,
    OptionalExtension, PersistenceError, PersistenceResult, PgPool, PgTransactionError,
    QueryableByName, RunQueryDsl, Text, Timestamptz, async_trait, pg_conn, sql_query,
};

/// The durable replica head for one `(account_authority_id, account_id)` pair:
/// the accepted record and the receipt that acknowledged it.
type ReplicaHead = (AccountStatusRecord, AccountStatusReceipt);

pub struct PgAccountStatusReplicaStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct RecordRow {
    #[diesel(sql_type = Jsonb)]
    record: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    receipt: serde_json::Value,
}

#[derive(QueryableByName)]
struct ReceiptMatch {
    #[diesel(sql_type = BigInt)]
    matching: i64,
}

#[derive(QueryableByName)]
struct AffectedServiceRow {
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(QueryableByName)]
struct AffectedSourceRow {
    #[diesel(sql_type = Text)]
    source: String,
}

#[derive(QueryableByName)]
struct AffectedCandidateRow {
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = Text)]
    candidate: String,
}

#[derive(QueryableByName)]
struct PropagationProjectionRow {
    #[diesel(sql_type = Text)]
    account_authority_id: String,
    #[diesel(sql_type = Jsonb)]
    account_id: serde_json::Value,
    #[diesel(sql_type = Text)]
    account_status_record_id: String,
    #[diesel(sql_type = BigInt)]
    status_sequence: i64,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = BigInt)]
    pending_destination_count: i64,
    #[diesel(sql_type = Timestamptz)]
    deadline_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    updated_at: arkret_canonical::Timestamp,
}

#[derive(QueryableByName)]
struct PendingPropagationCountRow {
    #[diesel(sql_type = BigInt)]
    pending_destination_count: i64,
}

fn decode_propagation_projection(
    row: PropagationProjectionRow,
) -> PersistenceResult<AccountStatusPropagationProjection> {
    let state = match row.state.as_str() {
        "scheduled" => AccountStatusPropagationProjectionState::Scheduled,
        "complete" => AccountStatusPropagationProjectionState::Complete,
        "incomplete" => AccountStatusPropagationProjectionState::Incomplete,
        other => {
            return Err(PersistenceError::Internal(format!(
                "stored account-status propagation state is invalid: {other}"
            )));
        }
    };
    Ok(AccountStatusPropagationProjection {
        account_authority_id: arkret_wire::DidCoreId::new(row.account_authority_id)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?,
        account_id: serde_json::from_value(row.account_id).map_err(|error| {
            PersistenceError::Internal(format!(
                "stored account-status propagation account id is invalid: {error}"
            ))
        })?,
        account_status_record_id: arkret_wire::AccountStatusRecordId::new(
            row.account_status_record_id,
        )
        .map_err(|error| PersistenceError::Internal(error.to_string()))?,
        status_sequence: u64::try_from(row.status_sequence).map_err(|_| {
            PersistenceError::Internal(
                "stored account-status propagation sequence is negative".to_owned(),
            )
        })?,
        state,
        pending_destination_count: u64::try_from(row.pending_destination_count).map_err(|_| {
            PersistenceError::Internal(
                "stored account-status propagation pending count is negative".to_owned(),
            )
        })?,
        deadline_at: row.deadline_at,
        updated_at: row.updated_at,
    })
}

fn affected_source(
    value: &str,
) -> PersistenceResult<coland_storage::AccountStatusAffectedServiceSource> {
    use coland_storage::AccountStatusAffectedServiceSource as Source;
    match value {
        "session" => Ok(Source::Session),
        "device" => Ok(Source::Device),
        "key_package" => Ok(Source::KeyPackage),
        "to_device" => Ok(Source::ToDevice),
        "push_route" => Ok(Source::PushRoute),
        "principal_locator" => Ok(Source::PrincipalLocator),
        "realm_membership" => Ok(Source::RealmMembership),
        other => Err(PersistenceError::Internal(format!(
            "stored affected-service source is invalid: {other}"
        ))),
    }
}

fn push_unique_observation(
    observations: &mut Vec<AccountStatusAffectedServiceObservation>,
    service_id: arkret_wire::DidCoreId,
    source: coland_storage::AccountStatusAffectedServiceSource,
    observed_at: arkret_canonical::Timestamp,
) {
    if observations
        .iter()
        .any(|observation| observation.service_id == service_id && observation.source == source)
    {
        return;
    }
    observations.push(AccountStatusAffectedServiceObservation {
        service_id,
        source,
        observed_at,
    });
}

fn decode_record(row: &RecordRow) -> PersistenceResult<AccountStatusRecord> {
    serde_json::from_value(row.record.clone()).map_err(|error| {
        PersistenceError::Internal(format!("stored account-status record is invalid: {error}"))
    })
}

fn decode_receipt(row: &RecordRow) -> PersistenceResult<AccountStatusReceipt> {
    serde_json::from_value(row.receipt.clone()).map_err(|error| {
        PersistenceError::Internal(format!("stored account-status receipt is invalid: {error}"))
    })
}

fn encode_account_id(account: &arkret_wire::AccountId) -> PersistenceResult<serde_json::Value> {
    serde_json::to_value(account).map_err(|error| {
        PersistenceError::Internal(format!("account identity cannot be encoded: {error}"))
    })
}

/// Reuse the same projection for ordinary status fanout and the atomic home cut.
async fn begin_propagation_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    record: AccountStatusRecord,
    destinations: &[arkret_wire::DidCoreId],
    deadline_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> Result<AccountStatusPropagationProjection, PgTransactionError> {
    let account = encode_account_id(&record.account_id)?;
    let destinations = destinations
        .iter()
        .map(ToString::to_string)
        .collect::<std::collections::BTreeSet<_>>();
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(format!(
            "account-status-propagation:{}",
            record.account_status_record_id
        ))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let existing = sql_query(
                "SELECT p.account_authority_id, p.account_id, p.account_status_record_id, p.status_sequence, \
                 p.state, (SELECT COUNT(*) FROM account_status_propagation_targets t WHERE \
                 t.account_status_record_id = p.account_status_record_id AND t.acknowledged_at IS NULL) \
                 AS pending_destination_count, p.deadline_at, p.updated_at \
                 FROM account_status_propagations p WHERE p.account_status_record_id = $1",
            )
            .bind::<Text, _>(record.account_status_record_id.as_str())
            .get_result::<PropagationProjectionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    if let Some(existing) = existing {
        let existing_destinations = sql_query(
            "SELECT destination_id AS service_id FROM account_status_propagation_targets \
                     WHERE account_status_record_id = $1 ORDER BY destination_id",
        )
        .bind::<Text, _>(record.account_status_record_id.as_str())
        .load::<AffectedServiceRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(|row| row.service_id)
        .collect::<std::collections::BTreeSet<_>>();
        if existing_destinations != destinations {
            return Err(PersistenceError::Conflict(
                "account-status propagation replay target set mismatch".to_owned(),
            )
            .into());
        }
        return Ok(decode_propagation_projection(existing)?);
    }
    let state = if destinations.is_empty() {
        AccountStatusPropagationProjectionState::Complete
    } else {
        AccountStatusPropagationProjectionState::Scheduled
    };
    sql_query(
                "INSERT INTO account_status_propagations \
                 (account_authority_id, account_id, account_status_record_id, status_sequence, state, \
                  deadline_at, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)",
            )
            .bind::<Text, _>(record.account_authority_id.as_str())
            .bind::<Jsonb, _>(&account)
            .bind::<Text, _>(record.account_status_record_id.as_str())
            .bind::<BigInt, _>(i64::try_from(record.status_sequence).map_err(|_| {
                PersistenceError::SchemaViolation(
                    "account-status propagation sequence exceeds PostgreSQL bigint".to_owned(),
                )
            })?)
            .bind::<Text, _>(state.as_str())
            .bind::<Timestamptz, _>(deadline_at)
            .bind::<Timestamptz, _>(now)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    for destination in &destinations {
        sql_query(
            "INSERT INTO account_status_propagation_targets \
                     (account_status_record_id, destination_id) VALUES ($1, $2)",
        )
        .bind::<Text, _>(record.account_status_record_id.as_str())
        .bind::<Text, _>(destination)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    Ok(AccountStatusPropagationProjection {
        account_authority_id: record.account_authority_id,
        account_id: record.account_id,
        account_status_record_id: record.account_status_record_id,
        status_sequence: record.status_sequence,
        state,
        pending_destination_count: destinations.len() as u64,
        deadline_at,
        updated_at: now,
    })
}

#[async_trait]
impl AccountStatusReplicaStore for PgAccountStatusReplicaStore {
    async fn complete_erasure(
        &self,
        pending: &coland_storage::AccountErasureExecution,
        sign: coland_storage::AccountErasureCompletionSigner<'_>,
    ) -> PersistenceResult<coland_storage::AccountErasureExecution> {
        erasure::complete(&self.pool, pending, sign).await
    }

    async fn append_with_clearance(
        &self,
        record: &AccountStatusRecord,
        receipt: &AccountStatusReceipt,
        sign_admission: Option<coland_storage::AdmissionErasureSigner<'_>>,
    ) -> PersistenceResult<AccountStatusReplicaAppend> {
        receipt.validate_for_record(record).map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "account-status record/receipt pair is invalid: {error}"
            ))
        })?;
        let mut conn = pg_conn(&self.pool).await?;
        let record = record.clone();
        let receipt = receipt.clone();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let authority = record.account_authority_id.to_string();
            let account = encode_account_id(&record.account_id)?;
            let lock_key = format!("account-status:{authority}:{}", record.account_id);
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&lock_key)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;

            let head = sql_query(
                "SELECT record, receipt FROM account_status_replica_records \
                 WHERE account_authority_id = $1 AND account_id = $2 \
                 ORDER BY status_sequence DESC LIMIT 1",
            )
            .bind::<Text, _>(&authority)
            .bind::<Jsonb, _>(&account)
            .get_result::<RecordRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(|row| -> PersistenceResult<ReplicaHead> {
                Ok((decode_record(&row)?, decode_receipt(&row)?))
            })
            .transpose()?;

            if let Some(outcome) = classify_account_status_replica_append(&record, head.as_ref()) {
                if let AccountStatusReplicaAppend::Duplicate(original) = &outcome
                    && record.status == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
                {
                    erasure::verify_retained(conn, &record, original).await?;
                }
                return Ok(outcome);
            }

            if record.status
                == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
                && receipt.receiver_id == record.account_id.station_id
            {
                // From this lock until commit, registration cannot cross the
                // terminal barrier. Missing histories still receive the
                // reject-only projection but cannot produce a signed seal.
                let _ = home_seal::lock_origin(conn, &record.account_id).await?;
            }
            sql_query(
                "INSERT INTO account_status_replica_records \
                 (account_authority_id, account_id, status_sequence, record_id, record, receipt) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind::<Text, _>(&authority)
            .bind::<Jsonb, _>(&account)
            .bind::<BigInt, _>(i64::try_from(record.status_sequence).map_err(|_| {
                PersistenceError::SchemaViolation(
                    "account-status sequence exceeds PostgreSQL bigint".to_owned(),
                )
            })?)
            .bind::<Text, _>(record.account_status_record_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(&record).map_err(|error| {
                PersistenceError::Internal(format!(
                    "account-status record cannot be encoded: {error}"
                ))
            })?)
            .bind::<Jsonb, _>(serde_json::to_value(&receipt).map_err(|error| {
                PersistenceError::Internal(format!(
                    "account-status receipt cannot be encoded: {error}"
                ))
            })?)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Box::pin(crate::member_disposition::apply_account_status(
                conn, &record,
            ))
            .await?;
            if record.status
                == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
            {
                erasure::retain_reject_only_account_projection(conn, &record, &receipt, sign_admission).await?;
            }
            Ok(AccountStatusReplicaAppend::Accepted(receipt))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn current(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<AccountStatusRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT record, receipt FROM account_status_replica_records \
             WHERE account_authority_id = $1 AND account_id = $2 \
             ORDER BY status_sequence DESC LIMIT 1",
        )
        .bind::<Text, _>(account_authority_id)
        .bind::<Jsonb, _>(encode_account_id(account_id)?)
        .get_result::<RecordRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| decode_record(&row))
        .transpose()
    }

    async fn resolve(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        from_status_sequence: u64,
        limit: u16,
    ) -> PersistenceResult<Vec<AccountStatusRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "SELECT record, receipt FROM account_status_replica_records \
             WHERE account_authority_id = $1 AND account_id = $2 AND status_sequence >= $3 \
             ORDER BY status_sequence ASC LIMIT $4",
        )
        .bind::<Text, _>(account_authority_id)
        .bind::<Jsonb, _>(encode_account_id(account_id)?)
        .bind::<BigInt, _>(i64::try_from(from_status_sequence).map_err(|_| {
            PersistenceError::SchemaViolation(
                "account-status sequence exceeds PostgreSQL bigint".to_owned(),
            )
        })?)
        .bind::<BigInt, _>(i64::from(limit))
        .load::<RecordRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter().map(|row| decode_record(&row)).collect()
    }

    async fn peer_status_page(
        &self,
        request: &arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody,
        caller: &str,
        authority_refreshed: bool,
    ) -> PersistenceResult<coland_storage::PeerAccountStatusPage> {
        peer_status::read(&self.pool, request, caller, authority_refreshed).await
    }

    async fn register_erasure_peer(
        &self,
        accounts: &[arkret_wire::AccountId],
        peer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()> {
        if accounts.is_empty() {
            return Ok(());
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            home_seal::register(conn, accounts, peer).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn erasure_evidence(
        &self,
        record: &AccountStatusRecord,
    ) -> PersistenceResult<Vec<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>>
    {
        home_seal::evidence(&self.pool, record).await
    }

    async fn erasure_home_seal(
        &self,
        record: &AccountStatusRecord,
    ) -> PersistenceResult<Option<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal>>
    {
        home_seal::load(&self.pool, record).await
    }

    async fn seal_erasure_history(
        &self,
        record: &AccountStatusRecord,
        receipt: &AccountStatusReceipt,
        retention: Option<arkret_canonical::Timestamp>,
        propagation_deadline: arkret_canonical::Timestamp,
        sign: coland_storage::ErasureSealSigner<'_>,
    ) -> PersistenceResult<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal> {
        home_seal::freeze(
            &self.pool,
            record,
            receipt,
            retention,
            propagation_deadline,
            sign,
        )
        .await
    }

    async fn erasure_account_record(
        &self,
        id: &arkret_wire::AccountStatusRecordId,
    ) -> PersistenceResult<Option<AccountStatusRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT record, receipt FROM account_status_replica_records
            WHERE record_id=$1 AND record->>'status'='erasure_pending'
            AND record->>'account_status_record_id'=$1 AND record->'account_id'=account_id
            AND record->>'account_authority_id'=account_authority_id",
        )
        .bind::<Text, _>(id.as_str())
        .get_result::<RecordRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| decode_record(&row))
        .transpose()
    }

    async fn erasure_pending(&self, limit: u16) -> PersistenceResult<Vec<AccountStatusRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        // Apply the dispatch window to runnable intents, never to the
        // immutable ledger. A completed purge awaiting fanout must still run.
        let rows = sql_query(
            r#"SELECT r.record, r.receipt FROM account_status_replica_records r
               WHERE r.record->>'status' = 'erasure_pending'
                 AND NOT EXISTS (
                     SELECT 1 FROM idempotency_keys h
                     WHERE h.authenticated_actor=jsonb_build_object('kind','service','service_id',r.receipt->'receiver_id')
                       AND h.operation=$2 AND h.idempotency_key=r.record_id || ':legal_holds'
                       AND h.response_status=200 AND h.response_body->'account_id'=r.account_id
                       AND h.response_body->'receiver_id'=r.receipt->'receiver_id'
                       AND h.response_body->>'record_id'=r.record_id
                 )
                 AND (r.receipt->>'receiver_id' <> r.account_id->>'station_id'
                      OR EXISTS (SELECT 1 FROM erasure_home_seals s
                                 WHERE s.account_status_record_id=r.record_id))
                 AND NOT EXISTS (
                     SELECT 1 FROM idempotency_keys i
                     WHERE i.authenticated_actor = jsonb_build_object('kind','service','service_id',r.receipt->'receiver_id')
                       AND i.operation = $2
                       AND i.response_body#>>'{package,subject,kind}'='principal'
                       AND i.response_body#>'{package,trigger}'=jsonb_build_object('kind','account_status_record','account_status_record_id',r.record_id)
                       AND i.response_body#>>'{package,subject,subject_ref}'=r.account_id->>'principal_id'
                       AND i.response_body#>'{package,issuer_id}'=r.receipt->'receiver_id'
                       AND i.response_body#>>'{package,outcome}'='no_applicable_boundaries'
                       AND i.response_body->>'authorized_requester_id'=r.account_authority_id
                       AND i.idempotency_key='erasure-receipt:lookup:' || (r.receipt->>'receiver_id') || ':' || (i.response_body#>>'{package,receipt_id}')
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM idempotency_keys i
                     WHERE i.actor_key = '{"kind":"service","service_id":' || (r.receipt->'receiver_id')::text || '}'
                       AND i.operation = $2
                       AND i.idempotency_key = r.record_id || ':account_private_store:fanout_enqueued'
                       AND i.authenticated_actor = jsonb_build_object('kind','service','service_id',r.receipt->'receiver_id')
                       AND i.response_status=200
                       AND i.response_body->>'state'='fanout_enqueued'
                       AND i.response_body->>'storage_boundary'='account_private_store'
                       AND i.response_body->'receiver_id'=r.receipt->'receiver_id'
                       AND i.response_body->>'account_authority_id'=r.account_authority_id
                       AND i.response_body->'account_id'=r.account_id
                       AND i.response_body->>'triggering_status_record_id'=r.record_id
                 )
               ORDER BY r.accepted_at, r.account_authority_id, r.account_id, r.status_sequence LIMIT $1"#,
        )
        .bind::<BigInt, _>(i64::from(limit))
        .bind::<Text, _>(coland_storage::INTERNAL_IDEMPOTENCY_OPERATION)
        .load::<RecordRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter().map(|row| decode_record(&row)).collect()
    }

    async fn receipt(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        status_sequence: u64,
    ) -> PersistenceResult<Option<AccountStatusReceipt>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT record, receipt FROM account_status_replica_records \
             WHERE account_authority_id = $1 AND account_id = $2 AND status_sequence = $3",
        )
        .bind::<Text, _>(account_authority_id)
        .bind::<Jsonb, _>(encode_account_id(account_id)?)
        .bind::<BigInt, _>(i64::try_from(status_sequence).map_err(|_| {
            PersistenceError::SchemaViolation(
                "account-status sequence exceeds PostgreSQL bigint".to_owned(),
            )
        })?)
        .get_result::<RecordRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| decode_receipt(&row))
        .transpose()
    }

    async fn merge_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        observations: &[AccountStatusAffectedServiceObservation],
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>> {
        let mut conn = pg_conn(&self.pool).await?;
        let account = encode_account_id(account_id)?;
        let observations = observations.to_vec();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let lock_key = format!("account-status-affected:{account_id}");
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&lock_key)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;

            let mut services = sql_query(
                "SELECT DISTINCT service_id FROM account_status_affected_services \
                 WHERE account_id = $1 ORDER BY service_id",
            )
            .bind::<Jsonb, _>(&account)
            .load::<AffectedServiceRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?
            .into_iter()
            .map(|row| row.service_id)
            .collect::<std::collections::BTreeSet<_>>();
            services.extend(
                observations
                    .iter()
                    .map(|observation| observation.service_id.as_str().to_owned()),
            );
            for observation in &observations {
                sql_query(
                    "INSERT INTO account_status_affected_services \
                     (account_id, service_id, source, first_observed_at, last_observed_at) \
                     VALUES ($1, $2, $3, $4, $4) \
                     ON CONFLICT (account_id, service_id, source) DO UPDATE SET \
                     last_observed_at = GREATEST(account_status_affected_services.last_observed_at, EXCLUDED.last_observed_at)",
                )
                .bind::<Jsonb, _>(&account)
                .bind::<Text, _>(observation.service_id.as_str())
                .bind::<Text, _>(observation.source.as_str())
                .bind::<Timestamptz, _>(observation.observed_at)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            }
            Ok(services
                .into_iter()
                .map(|service_id| {
                    arkret_wire::DidCoreId::new(service_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored affected service id is invalid: {error}"
                        ))
                    })
                })
                .collect::<PersistenceResult<Vec<_>>>()?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn discover_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        holder_service_id: &arkret_wire::DidCoreId,
        observed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<AccountStatusAffectedServiceObservation>> {
        let mut conn = pg_conn(&self.pool).await?;
        let account_actor = arkret_wire::ActorId::account(account_id.clone()).to_string();
        let account = encode_account_id(account_id)?;
        let local_sources = sql_query(
            "SELECT 'session'::text AS source WHERE EXISTS (SELECT 1 FROM sessions s JOIN accounts a ON a.pk=s.account_pk WHERE a.principal_id=$3 AND a.station_id=$4 AND s.actor_id=a.principal_id) \
             UNION ALL SELECT 'device'::text WHERE EXISTS (SELECT 1 FROM devices WHERE actor_id=$3 AND station_id=$4) \
             UNION ALL SELECT 'key_package'::text WHERE EXISTS (SELECT 1 FROM mls_key_packages WHERE owner_actor_id=$1::jsonb) \
             UNION ALL SELECT 'to_device'::text WHERE EXISTS (SELECT 1 FROM device_messages WHERE content->'sender_account_id'=$2 OR content->'recipient_account_id'=$2) \
             UNION ALL SELECT 'push_route'::text WHERE EXISTS (SELECT 1 FROM push_devices WHERE payload->'account_id'=$2) \
             UNION ALL SELECT 'principal_locator'::text WHERE EXISTS (SELECT 1 FROM invite_locators WHERE subject_id=$3 AND recipient_id=$4)",
        )
        .bind::<Text,_>(&account_actor).bind::<Jsonb,_>(&account)
        .bind::<Text,_>(account_id.principal_id.as_str()).bind::<Text,_>(account_id.station_id.as_str())
        .load::<AffectedSourceRow>(&mut conn).await.map_err(PersistenceError::database)?;

        let mut observations = Vec::new();
        for row in local_sources {
            push_unique_observation(
                &mut observations,
                holder_service_id.clone(),
                affected_source(&row.source)?,
                observed_at,
            );
        }

        // A consumer's durable, authenticated membership snapshot establishes
        // the actual governing Station even before legacy in-memory views are
        // rebuilt. A bare locator or unproven product row is not a relationship.
        let governance = sql_query(
            "SELECT DISTINCT 'realm_membership'::text AS source, a.service_id AS candidate \
             FROM account_status_joined_members m JOIN realm_authorities a ON a.realm_id=m.realm_id WHERE m.member_id=$1",
        ).bind::<Text,_>(&account_actor)
            .load::<AffectedCandidateRow>(&mut conn).await.map_err(PersistenceError::database)?;
        for row in governance {
            push_unique_observation(
                &mut observations,
                arkret_wire::DidCoreId::new(row.candidate)
                    .map_err(|error| PersistenceError::Internal(error.to_string()))?,
                affected_source(&row.source)?,
                observed_at,
            );
        }

        // Session audiences are explicit service identities. They are not
        // inferred from a URL or deployment config.
        let session_candidates = sql_query(
            "SELECT DISTINCT 'session'::text AS source,s.audience AS candidate FROM sessions s JOIN accounts a ON a.pk=s.account_pk WHERE a.principal_id=$1 AND a.station_id=$2 AND s.actor_id=a.principal_id",
        ).bind::<Text,_>(account_id.principal_id.as_str()).bind::<Text,_>(account_id.station_id.as_str())
            .load::<AffectedCandidateRow>(&mut conn).await.map_err(PersistenceError::database)?;
        for row in session_candidates {
            if let Ok(service_id) = arkret_wire::DidCoreId::new(row.candidate) {
                push_unique_observation(
                    &mut observations,
                    service_id,
                    affected_source(&row.source)?,
                    observed_at,
                );
            }
        }

        // A locator's recipient column is its owning Account Station, not
        // another peer. Only the stored closed message envelope can name a
        // counterpart Account here. Native Agent routes are never guessed
        // from their principal or verification-method string; authenticated
        // affected-service observations retain those distinct relationships.
        let actor_candidates=sql_query(
            "SELECT DISTINCT 'to_device'::text AS source,jsonb_build_object('kind','account','account_id',CASE WHEN content->'sender_account_id'=$1 THEN content->'recipient_account_id' ELSE content->'sender_account_id' END)::text AS candidate FROM device_messages WHERE content->'sender_account_id'=$1 OR content->'recipient_account_id'=$1",
        ).bind::<Jsonb,_>(&account).load::<AffectedCandidateRow>(&mut conn).await.map_err(PersistenceError::database)?;
        for row in actor_candidates {
            let Ok(actor) = serde_json::from_str::<arkret_wire::ActorId>(&row.candidate) else {
                continue;
            };
            let Some(station) = actor.fixed_route_service_id() else {
                continue;
            };
            push_unique_observation(
                &mut observations,
                station.clone(),
                affected_source(&row.source)?,
                observed_at,
            );
        }
        Ok(observations)
    }

    async fn affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        limit: usize,
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "SELECT DISTINCT service_id FROM account_status_affected_services \
             WHERE account_id = $1 ORDER BY service_id LIMIT $2",
        )
        .bind::<Jsonb, _>(encode_account_id(account_id)?)
        .bind::<BigInt, _>(i64::try_from(limit).map_err(|_| {
            PersistenceError::SchemaViolation(
                "account-status affected-service read limit exceeds PostgreSQL bigint".to_owned(),
            )
        })?)
        .load::<AffectedServiceRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| {
                arkret_wire::DidCoreId::new(row.service_id).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored affected service id is invalid: {error}"
                    ))
                })
            })
            .collect()
    }

    async fn begin_propagation(
        &self,
        record: &AccountStatusRecord,
        destinations: &[arkret_wire::DidCoreId],
        deadline_at: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<AccountStatusPropagationProjection> {
        let mut conn = pg_conn(&self.pool).await?;
        let record = record.clone();
        let destinations = destinations.to_vec();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            begin_propagation_in_connection(conn, record, &destinations, deadline_at, now).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn acknowledge_propagation_destination(
        &self,
        receipt: &AccountStatusReceipt,
        acknowledged_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<AccountStatusPropagationProjectionTransition>> {
        let mut conn = pg_conn(&self.pool).await?;
        let record_id = receipt.account_status_record_id.to_string();
        let destination_id = &receipt.receiver_id;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let local = sql_query(
                "SELECT record, receipt FROM account_status_replica_records WHERE record_id = $1",
            )
            .bind::<Text, _>(&record_id)
            .get_result::<RecordRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            receipt.validate_for_record(&decode_record(&local)?)
                .map_err(PersistenceError::wire_validation)?;
            let value = serde_json::to_value(receipt).map_err(PersistenceError::database)?;
            let inserted = sql_query(
                "INSERT INTO account_status_delivery_receipts (record_id, destination_id, receipt) \
                 VALUES ($1, $2, $3) ON CONFLICT (record_id, destination_id) DO NOTHING",
            )
            .bind::<Text, _>(&record_id)
            .bind::<Text, _>(destination_id.as_str())
            .bind::<Jsonb, _>(&value)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            if inserted == 0 {
                let same = sql_query(
                    "SELECT COUNT(*) AS matching FROM account_status_delivery_receipts \
                     WHERE record_id = $1 AND destination_id = $2 AND receipt = $3",
                )
                .bind::<Text, _>(&record_id)
                .bind::<Text, _>(destination_id.as_str())
                .bind::<Jsonb, _>(&value)
                .get_result::<ReceiptMatch>(&mut *conn).await.map_err(PersistenceError::database)?;
                if same.matching != 1 {
                    return Err(PersistenceError::Conflict("account-status receiver receipt changed".into()).into());
                }
            }
            // Gap repairs can acknowledge an older record without a target row.
            // Keep their evidence even when there is no projection to advance.
            let previous = sql_query(
                "SELECT p.account_authority_id, p.account_id, p.account_status_record_id, p.status_sequence, \
                 p.state, (SELECT COUNT(*) FROM account_status_propagation_targets t WHERE \
                 t.account_status_record_id = p.account_status_record_id AND t.acknowledged_at IS NULL) \
                 AS pending_destination_count, p.deadline_at, p.updated_at \
                 FROM account_status_propagations p WHERE p.account_status_record_id = $1 FOR UPDATE",
            )
            .bind::<Text, _>(&record_id)
            .get_result::<PropagationProjectionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let Some(previous) = previous else {
                return Ok(None);
            };
            let previous = decode_propagation_projection(previous)?;
            let updated = sql_query(
                "UPDATE account_status_propagation_targets SET acknowledged_at = COALESCE(acknowledged_at, $3) \
                 WHERE account_status_record_id = $1 AND destination_id = $2",
            )
            .bind::<Text, _>(&record_id)
            .bind::<Text, _>(destination_id.as_str())
            .bind::<Timestamptz, _>(acknowledged_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            if updated == 0 {
                return Ok(None);
            }
            let pending = sql_query(
                "SELECT COUNT(*) AS pending_destination_count FROM account_status_propagation_targets \
                 WHERE account_status_record_id = $1 AND acknowledged_at IS NULL",
            )
            .bind::<Text, _>(&record_id)
            .get_result::<PendingPropagationCountRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?
            .pending_destination_count;
            let state = if pending == 0 {
                AccountStatusPropagationProjectionState::Complete
            } else if acknowledged_at >= previous.deadline_at {
                AccountStatusPropagationProjectionState::Incomplete
            } else {
                AccountStatusPropagationProjectionState::Scheduled
            };
            sql_query(
                "UPDATE account_status_propagations SET state = $2, updated_at = $3 \
                 WHERE account_status_record_id = $1",
            )
            .bind::<Text, _>(&record_id)
            .bind::<Text, _>(state.as_str())
            .bind::<Timestamptz, _>(acknowledged_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            let projection = AccountStatusPropagationProjection {
                state,
                pending_destination_count: u64::try_from(pending).map_err(|_| {
                    PersistenceError::Internal("negative propagation pending count".to_owned())
                })?,
                updated_at: acknowledged_at,
                ..previous.clone()
            };
            // If the final ack is the first observer after the deadline, the
            // durable state can settle directly on `complete`, but the timeout
            // boundary still occurred and must remain auditable. Report both
            // transitions so callers append incomplete then clear evidence.
            let crossed_deadline = previous.pending_destination_count > 0
                && previous.state == AccountStatusPropagationProjectionState::Scheduled
                && acknowledged_at >= previous.deadline_at;
            Ok(Some(AccountStatusPropagationProjectionTransition {
                became_incomplete: previous.state
                    != AccountStatusPropagationProjectionState::Incomplete
                    && (state == AccountStatusPropagationProjectionState::Incomplete
                        || crossed_deadline),
                became_complete: previous.state
                    != AccountStatusPropagationProjectionState::Complete
                    && state == AccountStatusPropagationProjectionState::Complete,
                projection,
            }))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn current_propagation_projection(
        &self,
        account_id: &arkret_wire::AccountId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<AccountStatusPropagationProjectionTransition>> {
        let mut conn = pg_conn(&self.pool).await?;
        let account = encode_account_id(account_id)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let current = sql_query(
                "SELECT p.account_authority_id, p.account_id, p.account_status_record_id, p.status_sequence, \
                 p.state, (SELECT COUNT(*) FROM account_status_propagation_targets t WHERE \
                 t.account_status_record_id = p.account_status_record_id AND t.acknowledged_at IS NULL) \
                 AS pending_destination_count, p.deadline_at, p.updated_at \
                 FROM account_status_propagations p WHERE p.account_id = $1 \
                 ORDER BY p.status_sequence DESC LIMIT 1 FOR UPDATE",
            )
            .bind::<Jsonb, _>(&account)
            .get_result::<PropagationProjectionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let Some(current) = current else {
                return Ok(None);
            };
            let mut projection = decode_propagation_projection(current)?;
            let previous_state = projection.state;
            if projection.pending_destination_count == 0 {
                projection.state = AccountStatusPropagationProjectionState::Complete;
            } else if projection.state == AccountStatusPropagationProjectionState::Scheduled
                && now >= projection.deadline_at
            {
                projection.state = AccountStatusPropagationProjectionState::Incomplete;
            }
            if projection.state != previous_state {
                projection.updated_at = now;
                sql_query(
                    "UPDATE account_status_propagations SET state = $2, updated_at = $3 \
                     WHERE account_status_record_id = $1",
                )
                .bind::<Text, _>(projection.account_status_record_id.as_str())
                .bind::<Text, _>(projection.state.as_str())
                .bind::<Timestamptz, _>(now)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            }
            Ok(Some(AccountStatusPropagationProjectionTransition {
                became_incomplete: previous_state
                    != AccountStatusPropagationProjectionState::Incomplete
                    && projection.state == AccountStatusPropagationProjectionState::Incomplete,
                became_complete: previous_state
                    != AccountStatusPropagationProjectionState::Complete
                    && projection.state == AccountStatusPropagationProjectionState::Complete,
                projection,
            }))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::account_status::UnsignedAccountStatusRecord;
    use arkret_models_kernel::objects::account_status::AccountStatus;
    use arkret_wire::{DidUrl, PayloadProof, RealmId, SchemaId};
    use coland_storage::AccountStatusAffectedServiceSource;
    use coland_storage::contract_tests::assert_account_status_replica_decision_table_contract;

    use super::*;

    #[derive(QueryableByName)]
    struct TestAccountPk {
        #[diesel(sql_type = BigInt)]
        pk: i64,
    }

    /// The shared contract pool. `COLAND_TEST_DATABASE_URL` or `DATABASE_URL`
    /// must name a reachable database; these contracts fail rather than skip.
    async fn test_pool() -> PgPool {
        crate::test_database::contract_pool().await
    }

    /// Each run claims a fresh account so the shared database cannot leak a
    /// durable head between runs.
    fn unique_namespace() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after the unix epoch")
            .as_nanos();
        format!("postgres-account-status-{nanos}")
    }

    fn signed_receipt(
        record: &AccountStatusRecord,
        destination: &arkret_wire::DidCoreId,
    ) -> AccountStatusReceipt {
        let receiver_did = destination.as_str().replace("ak:did_core:", "did:");
        arkret_signatures::account_status::sign_account_status_receipt(
            arkret_models_kernel::account_status::UnsignedAccountStatusReceipt {
                receipt_id: format!("ak:receipt:{}", uuid::Uuid::now_v7())
                    .parse()
                    .unwrap(),
                account_status_record_id: record.account_status_record_id.clone(),
                record_digest: record.signed_record_digest().unwrap(),
                account_authority_id: record.account_authority_id.clone(),
                account_id: record.account_id.clone(),
                status_sequence: record.status_sequence,
                receiver_id: destination.clone(),
                accepted_at: record.issued_at,
                verification_method: DidUrl::new(format!("{receiver_did}#station-signing"))
                    .unwrap(),
            },
            &ed25519_dalek::SigningKey::from_bytes(&[17; 32]),
        )
        .unwrap()
    }

    async fn propagation_record(
        store: &PgAccountStatusReplicaStore,
        namespace: &str,
    ) -> AccountStatusRecord {
        let base = "2026-09-20T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let verification_method = DidUrl::new("did:web:authority.example#account-status-key")
            .expect("fixture verification method");
        let attach = |unsigned: UnsignedAccountStatusRecord| {
            let proof = PayloadProof {
                verification_method: verification_method.clone(),
                payload_digest: Some(unsigned.payload_digest().expect("fixture payload digest")),
                created_at: unsigned.issued_at,
                domain: None,
                audience: None,
                proof_purpose: None,
                signature: Some(arkret_canonical::base64url_encode([0x42; 64])),
            };
            unsigned.attach_proof(proof).expect("valid fixture record")
        };
        let account_id = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:{namespace}.example")).unwrap(),
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:origin-{namespace}.example"))
                .unwrap(),
        );
        let authority = arkret_wire::DidCoreId::new("ak:did_core:web:authority.example").unwrap();
        let genesis = attach(UnsignedAccountStatusRecord {
            schema: SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
            account_authority_id: authority.clone(),
            account_id: account_id.clone(),
            principal_control_realm_id: RealmId::new(
                "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir",
            )
            .unwrap(),
            binding_revision: 1,
            status_sequence: 1,
            previous_account_status_record_id: None,
            status: AccountStatus::Active,
            reason_code: None,
            reason: None,
            issued_at: base,
            expires_at: None,
        });
        let local = arkret_wire::DidCoreId::new("ak:did_core:web:local.example").unwrap();
        store
            .append(&genesis, &signed_receipt(&genesis, &local))
            .await
            .unwrap();
        let record = attach(UnsignedAccountStatusRecord {
            schema: SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
            account_authority_id: authority,
            account_id,
            principal_control_realm_id: genesis.principal_control_realm_id.clone(),
            binding_revision: 1,
            status_sequence: 2,
            previous_account_status_record_id: Some(genesis.account_status_record_id),
            status: AccountStatus::Deactivated,
            reason_code: None,
            reason: None,
            issued_at: base + jiff::SignedDuration::from_secs(1),
            expires_at: None,
        });
        store
            .append(&record, &signed_receipt(&record, &local))
            .await
            .unwrap();
        record
    }

    #[tokio::test]
    async fn current_status_needs_a_bound_membership_before_and_after_refresh() {
        use arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody;
        use coland_storage::PeerAccountStatusPage as Page;
        let store = PgAccountStatusReplicaStore {
            pool: test_pool().await,
        };
        let prior = propagation_record(&store, &unique_namespace()).await;
        let request = AccountStatusResolveRequestBody {
            account_authority_id: prior.account_authority_id.clone(),
            account_id: prior.account_id.clone(),
            from_status_sequence: 1,
            limit: 128,
        };
        let page = async |source: &str, refreshed: bool| {
            store
                .peer_status_page(&request, source, refreshed)
                .await
                .unwrap()
        };
        let governor = "ak:did_core:web:governor.example";
        let peer = "ak:did_core:web:other.example";
        let realm = unique_namespace();
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("INSERT INTO realm_authorities(realm_id,generation,service_id,authority_ref) VALUES($1,0,$2,'{}')")
            .bind::<Text,_>(&realm).bind::<Text,_>(governor)
            .execute(&mut conn).await.unwrap();
        let actor = arkret_wire::ActorId::account(prior.account_id.clone());
        let other = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            prior.account_id.principal_id.clone(),
            peer.parse().unwrap(),
        ));
        for member in [&actor, &other] {
            sql_query("INSERT INTO member_state_current_states(realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at)
                VALUES($1,$2,'join',$3,1,'{\"membership\":\"join\"}',now())")
                .bind::<Text,_>(&realm).bind::<Text,_>(member.to_string())
                .bind::<Text,_>(unique_namespace()).execute(&mut conn).await.unwrap();
        }
        drop(conn);
        assert!(matches!(page(governor, false).await, Page::Hidden));
        assert!(matches!(page(peer, true).await, Page::Hidden));
        for member in [&other, &actor] {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            sql_query("INSERT INTO replica_authorization_rows
                SELECT realm_id,jsonb_build_object('kind','member_state','actor_id',member_id::jsonb),
                   jsonb_build_object('kind','realm','realm_id',realm_id),current_commit_id,current_stream_position,value,now()
                FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2")
                .bind::<Text,_>(&realm).bind::<Text,_>(member.to_string())
                .execute(&mut conn).await.unwrap();
            drop(conn);
            if member == &other {
                assert!(matches!(page(governor, true).await, Page::Hidden));
            }
        }
        for caller in [
            governor,
            peer,
            prior.account_authority_id.as_str(),
            prior.account_id.station_id.as_str(),
        ] {
            assert!(matches!(page(caller, false).await, Page::RequiresRefresh));
            assert!(matches!(page(caller,true).await, Page::Records(rows) if rows.len()==2));
        }
        assert!(matches!(
            page("ak:did_core:web:stranger.example", true).await,
            Page::Hidden
        ));
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query(
            "DELETE FROM replica_authorization_rows WHERE realm_id=$1 AND selector->'actor_id'=$2",
        )
        .bind::<Text, _>(&realm)
        .bind::<Jsonb, _>(serde_json::json!(actor))
        .execute(&mut conn)
        .await
        .unwrap();
        drop(conn);
        assert!(matches!(page(governor, true).await, Page::Hidden));
        assert!(matches!(page(peer, true).await, Page::Hidden));
    }

    #[tokio::test]
    async fn sealed_status_gap_is_account_bound_capped_and_expires_without_relation_fallback() {
        use arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody;
        use coland_storage::PeerAccountStatusPage;
        let store = PgAccountStatusReplicaStore {
            pool: test_pool().await,
        };
        let prior = propagation_record(&store, &unique_namespace()).await;
        let account = &prior.account_id;
        let authority = &prior.account_authority_id;
        let key = ed25519_dalek::SigningKey::from_bytes(&[18; 32]);
        let terminal = arkret_signatures::account_status::sign_account_status_record(
            UnsignedAccountStatusRecord {
                schema: SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
                account_authority_id: authority.clone(),
                account_id: account.clone(),
                principal_control_realm_id: prior.principal_control_realm_id.clone(),
                binding_revision: prior.binding_revision,
                status_sequence: 3,
                previous_account_status_record_id: Some(prior.account_status_record_id.clone()),
                status: AccountStatus::ErasurePending,
                reason_code: None,
                reason: None,
                issued_at: prior.issued_at + jiff::SignedDuration::from_secs(1),
                expires_at: None,
            },
            DidUrl::new("did:web:authority.example#account-status-key").unwrap(),
            &key,
        )
        .unwrap();
        let caller = "ak:did_core:web:in-flight.example";
        let receiver: arkret_wire::DidCoreId = caller.parse().unwrap();
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("INSERT INTO erasure_history_origins(principal_id,station_id,pcr_realm_id) VALUES($1,$2,$3)")
            .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
            .bind::<Text,_>(terminal.principal_control_realm_id.as_str()).execute(&mut conn).await.unwrap();
        drop(conn);
        use arkret_models_collaboration::contact_operations::ContactPeer;
        use coland_storage::{ContactPeerObservation, ContactStore};
        let contacts = crate::contacts::PgContactStore {
            pool: store.pool.clone(),
        };
        let local = ContactPeer::Human {
            account_id: account.clone(),
        };
        let remote = ContactPeer::Human {
            account_id: arkret_wire::AccountId::new(account.principal_id.clone(), receiver.clone()),
        };
        let mut contact = crate::ContactRecord {
            requester_id: remote.contact_actor_id(),
            target_id: local.contact_actor_id(),
            contact_round_digest: None,
            granted_to_target_scopes: vec![],
            granted_to_requester_scopes: vec![],
            status: "pending".into(),
            pending_incoming_admitted: false,
            request_event_ref: None,
            request_slot_states: vec![],
            request_receipts: vec![],
            request_mirror_receipts: vec![],
            contact_round_evidence: None,
            current_state: Default::default(),
            response_event_ref: None,
            tombstone_event_ref: None,
            message: None,
            peer_host_id: Some(receiver.clone()),
            peer_service_resolution: None,
            created_at: prior.issued_at,
            updated_at: prior.issued_at,
        };
        let first = ContactPeerObservation {
            local: &local,
            remote: &remote,
            record: &contact,
            expected: None,
            result: None,
        };
        assert!(contacts.put_peer_observation(first).await.unwrap());
        let mut conn = pg_conn(&store.pool).await.unwrap();
        let source = sql_query(
            "SELECT service_id FROM erasure_peer_history WHERE principal_id=$1 AND station_id=$2",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .get_result::<AffectedServiceRow>(&mut conn)
        .await
        .unwrap();
        assert_eq!(source.service_id, caller);
        drop(conn);
        for _ in 0..2 {
            store
                .register_erasure_peer(std::slice::from_ref(account), &receiver)
                .await
                .unwrap();
        }
        let receipt = signed_receipt(&terminal, &account.station_id);
        store.append(&terminal, &receipt).await.unwrap();
        // A late authenticated observation must roll back its projection too.
        contact.updated_at = terminal.issued_at;
        let late = ContactPeerObservation {
            local: &local,
            remote: &remote,
            record: &contact,
            expected: Some(prior.issued_at),
            result: None,
        };
        assert!(matches!(
            contacts.put_peer_observation(late).await,
            Err(PersistenceError::Conflict(reason)) if reason.contains("account_erased")
        ));
        assert_eq!(
            contacts
                .get(&contact.requester_id, &contact.target_id)
                .await
                .unwrap()
                .unwrap()
                .updated_at,
            prior.issued_at
        );
        assert!(
            !store
                .erasure_pending(u16::MAX)
                .await
                .unwrap()
                .contains(&terminal)
        );
        // Simulate interruption between terminal acceptance and sealing.
        for destination in [&receiver, &"ak:did_core:web:late.example".parse().unwrap()] {
            assert!(matches!(
                store.register_erasure_peer(std::slice::from_ref(account), destination).await,
                Err(PersistenceError::Conflict(reason)) if reason.contains("account_erased")
            ));
        }
        let request = AccountStatusResolveRequestBody {
            account_authority_id: authority.clone(),
            account_id: account.clone(),
            from_status_sequence: 1,
            limit: 128,
        };
        assert!(matches!(
            store
                .peer_status_page(&request, caller, true)
                .await
                .unwrap(),
            PeerAccountStatusPage::Hidden
        ));
        let horizon = Some(
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
                + jiff::SignedDuration::from_secs(3600),
        );
        let signer = |peers| {
            arkret_signatures::account_status::sign_erasure_home_seal(
                &terminal,
                &receipt,
                peers,
                &ed25519_dalek::SigningKey::from_bytes(&[17; 32]),
            )
            .map_err(|e| PersistenceError::Internal(e.to_string()))
        };
        let deadline = receipt.accepted_at + jiff::SignedDuration::from_secs(180);
        // A conflicting delivery must roll back the entire cut, including
        // the new projection. The admission barrier itself must survive.
        let collision = coland_storage::FederationOutboxRecord::pending_without_locator(
            uuid::Uuid::new_v4().to_string(),
            receiver.clone(),
            "/_arkret/peer/account-status".to_owned(),
            format!(
                "account-status:{authority}:{account}:{receiver}:{}",
                terminal.account_status_record_id
            ),
            "{}".to_owned(),
            receipt.accepted_at.as_second(),
        );
        let mut conn = pg_conn(&store.pool).await.unwrap();
        assert!(
            crate::federation::enqueue_federation_outbox_in_connection(&mut conn, &collision)
                .await
                .unwrap()
        );
        drop(conn);
        assert!(
            store
                .seal_erasure_history(&terminal, &receipt, horizon, deadline, &signer)
                .await
                .is_err()
        );
        assert!(store.erasure_home_seal(&terminal).await.unwrap().is_none());
        let mut conn = pg_conn(&store.pool).await.unwrap();
        assert!(sql_query("SELECT account_authority_id AS service_id FROM account_status_propagations WHERE account_status_record_id=$1")
            .bind::<Text,_>(terminal.account_status_record_id.as_str())
            .get_result::<AffectedServiceRow>(&mut conn).await.optional().unwrap().is_none());
        assert_eq!(
            sql_query("DELETE FROM federation_outbox WHERE id=$1")
                .bind::<Text, _>(&collision.id)
                .execute(&mut conn)
                .await
                .unwrap(),
            1
        );
        drop(conn);
        let seal = store
            .seal_erasure_history(&terminal, &receipt, horizon, deadline, &signer)
            .await
            .unwrap();
        assert!(
            store
                .erasure_pending(u16::MAX)
                .await
                .unwrap()
                .contains(&terminal)
        );
        assert_eq!(seal.peers.len(), 1);
        assert_eq!(seal.peers[0].service_id, receiver);
        assert!(matches!(
            store.register_erasure_peer(std::slice::from_ref(account), &receiver).await,
            Err(PersistenceError::Conflict(reason)) if reason.contains("account_erased")
        ));
        assert!(seal.peers[0].mandatory_storage_boundaries.is_empty());
        let reopened = PgAccountStatusReplicaStore {
            pool: store.pool.clone(),
        };
        assert_eq!(
            reopened
                .seal_erasure_history(&terminal, &receipt, horizon, deadline, &|_| panic!(
                    "signed twice"
                ))
                .await
                .unwrap(),
            seal
        );
        // No HTTP enqueue or worker has run. The original cut and its replay
        // must still leave precisely one ready delivery with the signed body.
        let mut conn = pg_conn(&store.pool).await.unwrap();
        #[derive(QueryableByName)]
        struct QueuedPublication {
            #[diesel(sql_type=Text)]
            payload_json: String,
        }
        let rows = sql_query(
            "SELECT o.payload_json FROM account_status_propagation_targets t
             JOIN federation_outbox o ON o.peer_id=t.destination_id
             WHERE t.account_status_record_id=$1 AND t.acknowledged_at IS NULL
             AND o.endpoint='/_arkret/peer/account-status' AND o.coalescing_position=$2
             AND o.payload_json::jsonb->'record'->>'account_status_record_id'=$1",
        )
        .bind::<Text, _>(terminal.account_status_record_id.as_str())
        .bind::<BigInt, _>(terminal.status_sequence as i64)
        .load::<QueuedPublication>(&mut conn)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rows[0].payload_json).unwrap(),
            serde_json::json!({"record":terminal})
        );
        drop(conn);
        assert!(
            reopened
                .seal_erasure_history(&terminal, &receipt, None, deadline, &signer)
                .await
                .is_err()
        );
        assert!(
            reopened
                .register_erasure_peer(
                    std::slice::from_ref(account),
                    &"ak:did_core:web:late.example".parse().unwrap()
                )
                .await
                .is_err()
        );
        let PeerAccountStatusPage::Records(records) = store
            .peer_status_page(&request, caller, false)
            .await
            .unwrap()
        else {
            panic!("sealed in-flight peer was denied");
        };
        assert_eq!(records.len(), 3);
        assert_eq!(records[2], terminal);
        assert!(matches!(
            store
                .peer_status_page(&request, "ak:did_core:web:other.example", true)
                .await
                .unwrap(),
            PeerAccountStatusPage::Hidden
        ));
        // A valid receipt from another receiver cannot authenticate the home cut.
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("UPDATE account_status_replica_records SET receipt=$2 WHERE record_id=$1")
            .bind::<Text, _>(terminal.account_status_record_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(signed_receipt(&terminal, &receiver)).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
        assert!(matches!(
            store
                .peer_status_page(&request, caller, true)
                .await
                .unwrap(),
            PeerAccountStatusPage::Hidden
        ));
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("UPDATE account_status_replica_records SET receipt=$2 WHERE record_id=$1")
            .bind::<Text, _>(terminal.account_status_record_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(&receipt).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
        let mut foreign = request.clone();
        foreign.account_id.station_id = "ak:did_core:web:other.example".parse().unwrap();
        assert!(matches!(
            store
                .peer_status_page(&foreign, caller, false)
                .await
                .unwrap(),
            PeerAccountStatusPage::Hidden
        ));
        let mut conn = pg_conn(&store.pool).await.unwrap();
        sql_query("UPDATE erasure_home_seals SET retention_expires_at=clock_timestamp() WHERE account_status_record_id=$1")
            .bind::<Text,_>(terminal.account_status_record_id.as_str()).execute(&mut conn).await.unwrap();
        drop(conn);
        assert!(matches!(
            store
                .peer_status_page(&request, caller, true)
                .await
                .unwrap(),
            PeerAccountStatusPage::Hidden
        ));
    }

    #[tokio::test]
    async fn postgres_adapter_satisfies_account_status_decision_table() {
        let pool = test_pool().await;
        let store = PgAccountStatusReplicaStore { pool };
        assert_account_status_replica_decision_table_contract(&store, &unique_namespace()).await;
    }

    #[tokio::test]
    async fn postgres_affected_service_index_is_durable_across_dispatch_windows_and_source_deduplicated()
     {
        let pool = test_pool().await;
        let namespace = unique_namespace();
        let account_id = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:{namespace}.example")).unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:origin.example").unwrap(),
        );
        let service_a = arkret_wire::DidCoreId::new("ak:did_core:web:target-a.example").unwrap();
        let service_b = arkret_wire::DidCoreId::new("ak:did_core:web:target-b.example").unwrap();
        let service_c = arkret_wire::DidCoreId::new("ak:did_core:web:target-c.example").unwrap();
        let observed_at = arkret_canonical::Timestamp::now();
        let store = PgAccountStatusReplicaStore { pool: pool.clone() };

        let services = store
            .merge_affected_services(
                &account_id,
                &[
                    AccountStatusAffectedServiceObservation {
                        service_id: service_a.clone(),
                        source: AccountStatusAffectedServiceSource::RealmMembership,
                        observed_at,
                    },
                    AccountStatusAffectedServiceObservation {
                        service_id: service_a.clone(),
                        source: AccountStatusAffectedServiceSource::Session,
                        observed_at,
                    },
                    AccountStatusAffectedServiceObservation {
                        service_id: service_b.clone(),
                        source: AccountStatusAffectedServiceSource::Device,
                        observed_at,
                    },
                ],
            )
            .await
            .expect("merge distinct observed services");
        assert_eq!(services, vec![service_a.clone(), service_b.clone()]);
        let mut observations = vec![AccountStatusAffectedServiceObservation {
            service_id: service_c.clone(),
            source: AccountStatusAffectedServiceSource::PushRoute,
            observed_at,
        }];
        for i in 0..254 {
            observations.push(AccountStatusAffectedServiceObservation {
                service_id: arkret_wire::DidCoreId::new(format!(
                    "ak:did_core:web:remote-{i}.example"
                ))
                .unwrap(),
                source: AccountStatusAffectedServiceSource::Session,
                observed_at,
            });
        }
        let targets = store
            .merge_affected_services(&account_id, &observations)
            .await
            .unwrap();
        assert_eq!(targets.len(), 257);
        let restarted = PgAccountStatusReplicaStore { pool };
        let persisted = restarted.affected_services(&account_id, 257).await.unwrap();
        assert_eq!(persisted, targets);
        assert!(persisted.contains(&service_c));
    }

    #[tokio::test]
    async fn postgres_discovers_the_closed_local_state_source_families_for_exact_account() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let namespace = unique_namespace();
        let account_id = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:{namespace}.example")).unwrap(),
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:origin-{namespace}.example"))
                .unwrap(),
        );
        let account_actor = arkret_wire::ActorId::account(account_id.clone()).to_string();
        let holder =
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:holder-{namespace}.example"))
                .unwrap();
        let peer = arkret_wire::DidCoreId::new(format!("ak:did_core:web:peer-{namespace}.example"))
            .unwrap();
        let peer_account_id = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(format!(
                "ak:did_core:web:peer-principal-{namespace}.example"
            ))
            .unwrap(),
            peer.clone(),
        );
        let peer_actor = arkret_wire::ActorId::account(peer_account_id.clone()).to_string();
        let now = arkret_canonical::Timestamp::now();
        let mut conn = pg_conn(&pool).await.expect("isolated database connection");
        let account_pk = sql_query(
            "INSERT INTO accounts (principal_id, station_id, payload) VALUES ($1, $2, '{}'::jsonb) RETURNING pk",
        )
        .bind::<Text, _>(account_id.principal_id.as_str())
        .bind::<Text, _>(account_id.station_id.as_str())
        .get_result::<TestAccountPk>(&mut conn)
        .await
        .expect("insert exact account")
        .pk;
        sql_query(
            "INSERT INTO sessions (id, account_pk, actor_id, device_id, audience, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind::<Text, _>(format!("session-{namespace}"))
        .bind::<BigInt, _>(account_pk)
        .bind::<Text, _>(account_id.principal_id.as_str())
        .bind::<Text, _>(format!("device-{namespace}"))
        .bind::<Text, _>(peer.as_str())
        .bind::<Timestamptz, _>(now + jiff::SignedDuration::from_hours(1))
        .execute(&mut conn)
        .await
        .expect("insert session source");
        sql_query(
            "INSERT INTO device_inventory_station (singleton, station_id) VALUES (TRUE, $1) \
             ON CONFLICT (singleton) DO UPDATE SET station_id = EXCLUDED.station_id",
        )
        .bind::<Text, _>(account_id.station_id.as_str())
        .execute(&mut conn)
        .await
        .expect("ensure device inventory owner");
        sql_query(
            "INSERT INTO devices (id, actor_id, device_id, payload) VALUES ($1, $2, $3, '{}'::jsonb)",
        )
        .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::new_v4())
        .bind::<Text, _>(account_id.principal_id.as_str())
        .bind::<Text, _>(format!("inventory-device-{namespace}"))
        .execute(&mut conn)
        .await
        .expect("insert device source");
        sql_query(
            "INSERT INTO mls_key_packages \
             (id, keypackage_ref, keypackage_digest, owner_actor_id, actor_id, device_id, \
              key_package_bytes, capabilities, capabilities_digest, last_resort, \
              lifetime_not_before, lifetime_not_after, device_authorize_event_id, created_at) \
             VALUES ($1, $2, $3, (SELECT jsonb_build_object('kind','account','account_id',jsonb_build_object('principal_id',principal_id,'station_id',station_id)) FROM accounts WHERE pk=$4), $5, $6, $7, '[]'::jsonb, $8, FALSE, 1, 2, $9, 1)",
        )
        .bind::<Text, _>(format!("key-package-{namespace}"))
        .bind::<Text, _>(format!("key-package-ref-{namespace}"))
        .bind::<Text, _>(format!("sha256:{:0<64}", namespace))
        .bind::<BigInt, _>(account_pk)
        .bind::<Text, _>(&account_actor)
        .bind::<Text, _>(format!("inventory-device-{namespace}"))
        .bind::<diesel::sql_types::Binary, _>(vec![1_u8])
        .bind::<Text, _>(format!("sha256:{:1<64}", namespace))
        .bind::<diesel::sql_types::Binary, _>(vec![0_u8; 33])
        .execute(&mut conn)
        .await
        .expect("insert KeyPackage source");
        sql_query(
            "INSERT INTO device_messages \
             (id, idempotency_key, sender, recipient, device_id, recipient_device_authorization, position, content) \
             VALUES ($1, $2, $3, $4, $5, '{}'::jsonb, 1, $6)",
        )
        .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::new_v4())
        .bind::<Text, _>(format!("message-{namespace}"))
        .bind::<Text, _>(&account_actor)
        .bind::<Text, _>(&peer_actor)
        .bind::<Text, _>(format!("peer-device-{namespace}"))
        .bind::<Jsonb, _>(serde_json::json!({
            "sender_account_id": account_id,
            "recipient_account_id": peer_account_id,
        }))
        .execute(&mut conn)
        .await
        .expect("insert to-device source");
        sql_query(
            "INSERT INTO push_devices \
             (id, actor_id, device_id, device_authorization, push_gateway, push_key, payload) \
             VALUES ($1, $2, $3, '{}'::jsonb, $4, $5, $6)",
        )
        .bind::<Text, _>(format!("push-{namespace}"))
        .bind::<Text, _>(&account_actor)
        .bind::<Text, _>(format!("inventory-device-{namespace}"))
        .bind::<Text, _>("https://push.invalid/")
        .bind::<Text, _>(format!("push-key-{namespace}"))
        .bind::<Jsonb, _>(serde_json::json!({
            "account_id": account_id,
            "push_route": format!("route-{namespace}"),
            "push_target_id": format!("target-{namespace}")
        }))
        .execute(&mut conn)
        .await
        .expect("insert push-route source");
        sql_query(
            "INSERT INTO invite_locators \
             (locator_id, token_digest, subject_id, recipient_id, issued_at, expires_at, record_payload) \
             VALUES ($1, $2, $3, $4, $5, $6, '{}'::jsonb)",
        )
        .bind::<Text, _>(format!("locator-{namespace}"))
        .bind::<Text, _>(format!("token-{namespace}"))
        .bind::<Text, _>(account_id.principal_id.as_str())
        .bind::<Text, _>(account_id.station_id.as_str())
        .bind::<Timestamptz, _>(now)
        .bind::<Timestamptz, _>(now + jiff::SignedDuration::from_hours(1))
        .execute(&mut conn)
        .await
        .expect("insert principal-locator source");

        let store = PgAccountStatusReplicaStore { pool };
        let observations = store
            .discover_affected_services(&account_id, &holder, now)
            .await
            .expect("discover closed source families");
        for source in [
            AccountStatusAffectedServiceSource::Session,
            AccountStatusAffectedServiceSource::Device,
            AccountStatusAffectedServiceSource::KeyPackage,
            AccountStatusAffectedServiceSource::ToDevice,
            AccountStatusAffectedServiceSource::PushRoute,
            AccountStatusAffectedServiceSource::PrincipalLocator,
        ] {
            assert!(
                observations.iter().any(|observation| {
                    observation.source == source && observation.service_id == holder
                }),
                "missing holder observation for {source:?}: {observations:?}"
            );
        }
        for source in [
            AccountStatusAffectedServiceSource::Session,
            AccountStatusAffectedServiceSource::ToDevice,
        ] {
            assert!(
                observations.iter().any(|observation| {
                    observation.source == source && observation.service_id == peer
                }),
                "missing peer observation for {source:?}: {observations:?}"
            );
        }
        assert!(!observations.iter().any(|observation| {
            observation.source == AccountStatusAffectedServiceSource::PrincipalLocator
                && observation.service_id == peer
        }));
    }

    #[tokio::test]
    async fn postgres_propagation_window_marks_incomplete_then_clears_after_late_acks() {
        let pool = test_pool().await;
        let store = PgAccountStatusReplicaStore { pool: pool.clone() };
        let record = propagation_record(&store, &unique_namespace()).await;
        let destination_a =
            arkret_wire::DidCoreId::new("ak:did_core:web:propagation-a.example").unwrap();
        let destination_b =
            arkret_wire::DidCoreId::new("ak:did_core:web:propagation-b.example").unwrap();
        let now =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let deadline = now + jiff::SignedDuration::from_mins(10);

        let scheduled = store
            .begin_propagation(
                &record,
                &[destination_a.clone(), destination_b.clone()],
                deadline,
                now,
            )
            .await
            .expect("freeze propagation targets");
        assert_eq!(
            scheduled.state,
            AccountStatusPropagationProjectionState::Scheduled
        );
        assert_eq!(scheduled.pending_destination_count, 2);

        let replay = store
            .begin_propagation(
                &record,
                &[destination_b.clone(), destination_a.clone()],
                deadline + jiff::SignedDuration::from_hours(1),
                now + jiff::SignedDuration::from_secs(1),
            )
            .await
            .expect("exact record replay returns frozen window");
        assert_eq!(replay.deadline_at, deadline);

        let timed_out = store
            .current_propagation_projection(
                &record.account_id,
                deadline + jiff::SignedDuration::from_millis(1),
            )
            .await
            .expect("promote overdue projection")
            .expect("projection exists");
        assert!(timed_out.became_incomplete);
        assert_eq!(
            timed_out.projection.state,
            AccountStatusPropagationProjectionState::Incomplete
        );

        let receipt_a = signed_receipt(&record, &destination_a);
        let first_ack = store
            .acknowledge_propagation_destination(
                &receipt_a,
                deadline + jiff::SignedDuration::from_secs(1),
            )
            .await
            .expect("persist first late ack")
            .expect("target exists");
        assert_eq!(first_ack.projection.pending_destination_count, 1);
        assert!(!first_ack.became_complete);
        let replay = store
            .acknowledge_propagation_destination(
                &receipt_a,
                deadline + jiff::SignedDuration::from_secs(2),
            )
            .await
            .expect("replay retained receipt")
            .expect("target exists");
        assert_eq!(replay.projection.pending_destination_count, 1);
        assert!(!replay.became_complete);

        let final_ack = store
            .acknowledge_propagation_destination(
                &signed_receipt(&record, &destination_b),
                deadline + jiff::SignedDuration::from_secs(2),
            )
            .await
            .expect("persist final late ack")
            .expect("target exists");
        assert!(final_ack.became_complete);
        assert_eq!(
            final_ack.projection.state,
            AccountStatusPropagationProjectionState::Complete
        );
        assert_eq!(final_ack.projection.pending_destination_count, 0);

        let restarted = PgAccountStatusReplicaStore { pool };
        let durable = restarted
            .current_propagation_projection(
                &record.account_id,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .await
            .expect("read projection after restart")
            .expect("projection exists");
        assert_eq!(
            durable.projection.state,
            AccountStatusPropagationProjectionState::Complete
        );
        assert!(!durable.became_complete);

        let direct_record = propagation_record(&store, &unique_namespace()).await;
        let direct_deadline = now + jiff::SignedDuration::from_mins(10);
        store
            .begin_propagation(
                &direct_record,
                std::slice::from_ref(&destination_a),
                direct_deadline,
                now,
            )
            .await
            .expect("freeze direct-late-ack target");
        let direct_late_ack = store
            .acknowledge_propagation_destination(
                &signed_receipt(&direct_record, &destination_a),
                direct_deadline + jiff::SignedDuration::from_secs(1),
            )
            .await
            .expect("persist direct late ack")
            .expect("direct target exists");
        assert!(direct_late_ack.became_incomplete);
        assert!(direct_late_ack.became_complete);
        assert_eq!(
            direct_late_ack.projection.state,
            AccountStatusPropagationProjectionState::Complete
        );
    }
}

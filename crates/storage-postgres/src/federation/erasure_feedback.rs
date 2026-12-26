//! Recoverable, local-only Event receipt intent. No inbound receipt invokes this path.
use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;
use coland_storage::{CurrentRealmAuthority, IdempotencyRecord};

use super::*;

fn unavailable() -> PersistenceError {
    PersistenceError::Conflict("revision_unavailable: unresolved event feedback origin".into())
}

pub(super) async fn seal(
    pool: &PgPool,
    realm: &arkret_wire::RealmId,
    lookup: &IdempotencyRecord,
) -> PersistenceResult<()> {
    let package: ErasureReceiptPackage =
        serde_json::from_value(lookup.response_body["package"].clone())
            .map_err(PersistenceError::database)?;
    let receipt = &package.receipt;
    let local = &receipt.issuer_id;
    if !matches!(&receipt.trigger, ErasureTrigger::Event { .. })
        || lookup.authenticated_actor != arkret_wire::ActorId::service(local.clone())
        || lookup.operation != coland_storage::INTERNAL_IDEMPOTENCY_OPERATION
        || lookup.idempotency_key
            != format!("erasure-receipt:lookup:{local}:{}", receipt.receipt_id)
        || lookup.response_body["acceptance"]["status"] != "accepted"
        || lookup.response_body["acceptance"]["receipt_id"] != receipt.receipt_id
        || package
            .computed_receipt_digest()
            .map_err(PersistenceError::wire_validation)?
            .to_string()
            != lookup.request_hash
        || receipt
            .scope
            .as_ref()
            .is_some_and(|scope| scope.realm_id.as_ref() != Some(realm))
    {
        return Err(unavailable());
    }
    package
        .validate_bindings()
        .map_err(PersistenceError::wire_validation)?;
    let payload =
        arkret_canonical::canonical_json_string(&package).map_err(PersistenceError::database)?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let current = crate::authority_commit::locked_authority(conn, realm).await?;
        let active_local = if let Some(current) = current.filter(|c| c.service_id == *local) {
            !is_frozen(conn,&current).await?
        } else { false };
        if !crate::idempotency::compatible_erasure_history(conn, lookup, true).await? {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: local event receipt contradicts its sealed history".into(),
            ).into());
        }
        crate::idempotency::record_exact_idempotency_in_connection(conn, lookup).await?;
        // A later replay must not convert an old controller's primary into
        // feedback, reopen a settled row or replace its destination.
        let inserted = sql_query("INSERT INTO pending_origin_feedback(issuer_id,local_receipt_id,realm_id,trigger_ref,subject,payload_json,state,destination_id)
                   VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(issuer_id,local_receipt_id) DO NOTHING")
            .bind::<Text,_>(local.as_str()).bind::<Text,_>(&receipt.receipt_id)
            .bind::<Text,_>(realm.as_str())
            .bind::<Jsonb,_>(serde_json::to_value(&receipt.trigger).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(serde_json::to_value(&receipt.subject).map_err(PersistenceError::database)?)
            .bind::<Text,_>(&payload)
            .bind::<Text,_>(if active_local {"settled_local"} else {"awaiting_origin_verification"})
            .bind::<Nullable<Text>,_>(active_local.then_some(local.as_str()))
            .execute(&mut *conn).await?;
        if inserted > 0 && active_local && receipt.scope.is_none() {
            return Err(unavailable().into());
        }
        let retained = sql_query("SELECT true AS present FROM pending_origin_feedback WHERE issuer_id=$1 AND local_receipt_id=$2 AND realm_id=$3 AND payload_json=$4 FOR SHARE")
            .bind::<Text,_>(local.as_str()).bind::<Text,_>(&receipt.receipt_id)
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(&payload)
            .get_result::<ExistsRow>(&mut *conn).await.optional()?;
        if retained.is_none() {return Err(unavailable().into());}
        Ok(())
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn is_frozen(
    conn: &mut AsyncPgConnection,
    current: &CurrentRealmAuthority,
) -> PersistenceResult<bool> {
    Ok(sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.realm_id=$1 AND c.governance_generation=$2 AND e.kind='ak.realm.governance_station.change') AS present")
        .bind::<Text,_>(current.realm_id.as_str())
        .bind::<BigInt,_>(i64::try_from(current.generation).map_err(PersistenceError::database)?)
        .get_result::<ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present)
}

pub(super) async fn due(
    pool: &PgPool,
    local: &DidCoreId,
    limit: u16,
) -> PersistenceResult<Vec<(arkret_wire::RealmId, String)>> {
    #[derive(QueryableByName)]
    struct Pending {
        #[diesel(sql_type=Text)]
        realm_id: String,
        #[diesel(sql_type=Text)]
        local_receipt_id: String,
    }
    let mut conn = pg_conn(pool).await?;
    let rows = sql_query("WITH due AS (
            SELECT local_receipt_id FROM pending_origin_feedback
            WHERE issuer_id=$1 AND state='awaiting_origin_verification' AND next_attempt_at <= clock_timestamp()
            ORDER BY next_attempt_at,local_receipt_id LIMIT $2 FOR UPDATE SKIP LOCKED)
        UPDATE pending_origin_feedback p SET next_attempt_at=clock_timestamp()+interval '30 seconds'
        FROM due WHERE p.issuer_id=$1 AND p.local_receipt_id=due.local_receipt_id
        RETURNING p.realm_id,p.local_receipt_id")
        .bind::<Text,_>(local.as_str()).bind::<BigInt,_>(i64::from(limit))
        .load::<Pending>(&mut conn).await.map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| {
            Ok((
                arkret_wire::RealmId::new(row.realm_id).map_err(PersistenceError::database)?,
                row.local_receipt_id,
            ))
        })
        .collect()
}

pub(super) async fn lock_current(
    conn: &mut AsyncPgConnection,
    local: &DidCoreId,
    current: &CurrentRealmAuthority,
) -> Result<(), PgTransactionError> {
    let observed = crate::authority_commit::locked_authority(conn, &current.realm_id).await?;
    if observed.as_ref().is_some_and(|old| {
        old.generation > current.generation
            || (old.generation == current.generation && old != current)
    }) || (current.service_id == *local && observed.as_ref() != Some(current))
    {
        return Err(unavailable().into());
    }
    Ok(())
}

pub(super) async fn settle(
    pool: &PgPool,
    local: &DidCoreId,
    receipt_id: &str,
    current: &CurrentRealmAuthority,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Original {
        #[diesel(sql_type=Text)]
        payload_json: String,
    }
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        lock_current(conn,local,current).await?;
        let Some(row) = sql_query("SELECT p.payload_json FROM pending_origin_feedback p
            JOIN idempotency_keys i ON i.operation='coland://internal/idempotency'
             AND i.idempotency_key=$4 AND i.authenticated_actor=$5 AND i.response_body->'package'=p.payload_json::jsonb
            WHERE p.issuer_id=$1 AND p.local_receipt_id=$2 AND p.realm_id=$3 AND p.state='awaiting_origin_verification' FOR UPDATE OF p")
            .bind::<Text,_>(local.as_str()).bind::<Text,_>(receipt_id).bind::<Text,_>(current.realm_id.as_str())
            .bind::<Text,_>(format!("erasure-receipt:lookup:{local}:{receipt_id}"))
            .bind::<Jsonb,_>(serde_json::json!(arkret_wire::ActorId::service(local.clone())))
            .get_result::<Original>(&mut *conn).await.optional()? else {
                return Ok(());
            };
        land(conn,local,receipt_id,&row.payload_json,current,None).await?;
        Ok(())
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(super) async fn land(
    conn: &mut AsyncPgConnection,
    local: &DidCoreId,
    receipt_id: &str,
    payload: &str,
    current: &CurrentRealmAuthority,
    prior: Option<&str>,
) -> Result<(), PgTransactionError> {
    let settled = current.service_id == *local;
    if is_frozen(conn, current).await? {
        return Err(unavailable().into());
    }
    if !settled {
        let mut pending = FederationOutboxRecord::pending_without_locator(
            uuid::Uuid::new_v4().to_string(),
            current.service_id.clone(),
            "/_arkret/peer/erasure-receipts".into(),
            coland_storage::event_erasure_feedback_key(receipt_id, &current.service_id)?,
            payload.to_owned(),
            arkret_canonical::Timestamp::now().as_second(),
        );
        pending.supersedes_outbox_id = prior.map(str::to_owned);
        if insert_federation_outbox_row(conn, &pending).await? == 0 {
            let same = sql_query("SELECT true AS present FROM federation_outbox WHERE peer_id=$1 AND idempotency_key=$2 AND endpoint=$3 AND payload_json=$4 AND state <> 'cancelled_authority_lost' FOR SHARE")
                .bind::<Text,_>(pending.peer_id.as_str()).bind::<Text,_>(&pending.idempotency_key)
                .bind::<Text,_>(&pending.endpoint).bind::<Text,_>(&pending.payload_json)
                .get_result::<ExistsRow>(&mut *conn).await.optional()?;
            if same.is_none() {
                return Err(unavailable().into());
            }
        }
    }
    sql_query(
        "UPDATE pending_origin_feedback SET destination_id=$3,state=$4
        WHERE issuer_id=$1 AND local_receipt_id=$2 AND realm_id=$5 AND payload_json=$6",
    )
    .bind::<Text, _>(local.as_str())
    .bind::<Text, _>(receipt_id)
    .bind::<Text, _>(current.service_id.as_str())
    .bind::<Text, _>(if settled {
        "settled_local"
    } else {
        "pending_delivery"
    })
    .bind::<Text, _>(current.realm_id.as_str())
    .bind::<Text, _>(payload)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

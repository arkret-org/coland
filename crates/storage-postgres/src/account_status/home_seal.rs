//! Immutable home evidence. The terminal replica installs the barrier and
//! execution intent first. A retry can finish a cut but cannot change it.
use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::erasure::{
    AccountErasureAffectedPeerEntry, AccountErasureHomeSeal,
};
use diesel::sql_types::Nullable;
use diesel_async::AsyncPgConnection;

use super::*;

#[derive(QueryableByName)]
struct Frozen {
    #[diesel(sql_type=Jsonb)]
    home_seal: serde_json::Value,
    #[diesel(sql_type=Nullable<Timestamptz>)]
    retention_expires_at: Option<Timestamp>,
    #[diesel(sql_type=Jsonb)]
    receipt: serde_json::Value,
}

#[derive(QueryableByName)]
struct HistoryEntry {
    #[diesel(sql_type=Text)]
    service_id: String,
    #[diesel(sql_type=Jsonb)]
    mandatory_storage_boundaries: serde_json::Value,
}

/// Admission, registration and freezing share the PCR origin lock. The next
/// statement after acquiring it must read the barrier under READ COMMITTED.
pub(crate) async fn lock_origin(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
) -> Result<Option<String>, PgTransactionError> {
    Ok(sql_query(
        "SELECT pcr_realm_id AS service_id FROM erasure_history_origins
         WHERE principal_id=$1 AND station_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<AffectedServiceRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| row.service_id))
}

/// Registrations survive unknown network outcomes. Always lock accounts in
/// the same order for a batch. Absence of a local PCR never establishes an
/// empty history and can never pass the sealing check.
pub(crate) async fn register(
    conn: &mut AsyncPgConnection,
    accounts: &[arkret_wire::AccountId],
    peer: &arkret_wire::DidCoreId,
) -> Result<(), PgTransactionError> {
    for account in accounts.iter().collect::<std::collections::BTreeSet<_>>() {
        if &account.station_id == peer {
            continue;
        }
        if lock_origin(conn, account).await?.is_none() {
            // Non-hosted identities have no local PCR. Never reconstruct the
            // history for an accepted PCR from only the current request.
            if sql_query(
                "SELECT realm_id AS service_id FROM pcr_genesis_units
                          WHERE principal_id=$1 AND station_id=$2",
            )
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .get_result::<AffectedServiceRow>(&mut *conn)
            .await
            .optional()?
            .is_some()
            {
                return Err(inconsistent().into());
            }
            continue;
        }
        // A terminal admission is already absorbing even if signing the
        // manifest was interrupted. A known peer cannot bypass that barrier.
        let blocked = sql_query(
            "SELECT station_id AS service_id FROM erasure_home_seals
             WHERE principal_id=$1 AND station_id=$2
             UNION ALL
             SELECT a.station_id AS service_id FROM accounts a
             JOIN account_lifecycle l ON l.account_pk=a.pk
             WHERE a.principal_id=$1 AND a.station_id=$2 AND l.state='erasure_pending'
             LIMIT 1",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .get_result::<AffectedServiceRow>(&mut *conn)
        .await
        .optional()?;
        if blocked.is_some() {
            return Err(
                PersistenceError::Conflict("account_erased: sealed peer history".into()).into(),
            );
        }
        sql_query(
            "INSERT INTO erasure_peer_history(principal_id,station_id,service_id)
             VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .bind::<Text, _>(peer.as_str())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

fn inconsistent() -> PersistenceError {
    PersistenceError::Internal("account erasure history is incomplete or inconsistent".into())
}

async fn existing(
    conn: &mut AsyncPgConnection,
    record: &AccountStatusRecord,
) -> PersistenceResult<Option<(AccountErasureHomeSeal, Option<Timestamp>)>> {
    let row = sql_query(
        "SELECT s.home_seal,s.retention_expires_at,r.receipt FROM erasure_home_seals s
        JOIN account_status_replica_records r ON r.record_id=s.account_status_record_id
        WHERE s.account_status_record_id=$1",
    )
    .bind::<Text, _>(record.account_status_record_id.as_str())
    .get_result::<Frozen>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let seal: AccountErasureHomeSeal =
        serde_json::from_value(row.home_seal).map_err(|_| inconsistent())?;
    let receipt: AccountStatusReceipt =
        serde_json::from_value(row.receipt).map_err(|_| inconsistent())?;
    receipt
        .validate_for_record(record)
        .map_err(|_| inconsistent())?;
    if receipt.receiver_id != record.account_id.station_id {
        return Err(inconsistent());
    }
    seal.validate().map_err(|_| inconsistent())?;
    seal.manifest
        .validate_for_record(record, receipt.accepted_at)
        .map_err(|_| inconsistent())?;
    Ok(Some((seal, row.retention_expires_at)))
}

pub(super) async fn load(
    pool: &PgPool,
    record: &AccountStatusRecord,
) -> PersistenceResult<Option<AccountErasureHomeSeal>> {
    let mut conn = pg_conn(pool).await?;
    Ok(existing(&mut conn, record).await?.map(|(seal, _)| seal))
}

pub(super) async fn freeze(
    pool: &PgPool,
    record: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    retention: Option<Timestamp>,
    propagation_deadline: Timestamp,
    sign: coland_storage::ErasureSealSigner<'_>,
) -> PersistenceResult<AccountErasureHomeSeal> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_,PgTransactionError,_>(async |conn| {
        let account=&record.account_id;
        let authority=record.account_authority_id.as_str();
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind::<Text,_>(format!("account-status:{authority}:{account}")).execute(&mut *conn).await?;
        if let Some((seal,expires))=existing(conn,record).await? {
            if expires!=retention {return Err(inconsistent().into());}
            return Ok(seal);
        }
        let row=sql_query("SELECT record,receipt FROM account_status_replica_records
            WHERE record_id=$1 AND account_authority_id=$2 AND account_id=$3 FOR SHARE")
            .bind::<Text,_>(record.account_status_record_id.as_str()).bind::<Text,_>(authority)
            .bind::<Jsonb,_>(encode_account_id(account)?)
            .get_result::<RecordRow>(&mut *conn).await?;
        if &decode_record(&row)?!=record || &decode_receipt(&row)?!=receipt || receipt.receiver_id!=account.station_id {
            return Err(inconsistent().into());
        }
        // Registration also locks this exact genesis row. No current-state
        // projection can demonstrate coverage since PCR creation.
        let origin = lock_origin(conn, account).await?;
        if origin.as_deref()!=Some(record.principal_control_realm_id.as_str()) {
            return Err(inconsistent().into());
        }
        let entries=sql_query(r#"SELECT service_id, mandatory_storage_boundaries FROM erasure_peer_history
            WHERE principal_id=$1 AND station_id=$2 AND service_id<>$3 ORDER BY service_id COLLATE "C""#)
            .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
            .bind::<Text,_>(authority).load::<HistoryEntry>(&mut *conn).await?;
        let peers=entries.into_iter().map(|entry|Ok(AccountErasureAffectedPeerEntry{
            service_id:arkret_wire::DidCoreId::new(entry.service_id).map_err(|_|inconsistent())?,
            mandatory_storage_boundaries:serde_json::from_value(entry.mandatory_storage_boundaries).map_err(|_|inconsistent())?,
        })).collect::<PersistenceResult<Vec<_>>>()?;
        let seal=sign(peers.clone())?;
        if seal.peers!=peers {return Err(inconsistent().into());}
        seal.validate().map_err(|_|inconsistent())?;
        seal.manifest.validate_for_record(record,receipt.accepted_at).map_err(|_|inconsistent())?;
        sql_query("INSERT INTO erasure_home_seals(account_authority_id,principal_id,station_id,
            account_status_record_id,home_seal,retention_expires_at) VALUES($1,$2,$3,$4,$5,$6)")
            .bind::<Text,_>(authority).bind::<Text,_>(account.principal_id.as_str())
            .bind::<Text,_>(account.station_id.as_str()).bind::<Text,_>(record.account_status_record_id.as_str())
            .bind::<Jsonb,_>(serde_json::to_value(&seal).map_err(|_|inconsistent())?)
            .bind::<Nullable<Timestamptz>,_>(retention).execute(&mut *conn).await?;
        enqueue_terminal(conn,record,&seal,propagation_deadline).await?;
        let targets=seal.peers.iter().map(|p|p.service_id.clone()).collect::<Vec<_>>();
        super::erasure::holds::verify(conn,record,receipt,&targets).await?;
        Ok(seal)
    }).await.map_err(PgTransactionError::into_persistence)
}

/// Publish the terminal state only when every frozen destination has an
/// outbox row. The local execution intent, keyed by this same record, uses
/// these immutable peers for primary receipt fanout once a receipt exists.
async fn enqueue_terminal(
    conn: &mut AsyncPgConnection,
    record: &AccountStatusRecord,
    seal: &AccountErasureHomeSeal,
    deadline: Timestamp,
) -> Result<(), PgTransactionError> {
    use arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody;
    let now = Timestamp::now();
    let destinations = seal
        .peers
        .iter()
        .map(|peer| peer.service_id.clone())
        .collect::<Vec<_>>();
    begin_propagation_in_connection(conn, record.clone(), &destinations, deadline, now).await?;
    let payload = arkret_canonical::canonical_json_string(&AccountStatusPublicationRequestBody {
        record: record.clone(),
    })
    .map_err(|_| inconsistent())?;
    let lane = format!(
        "account-status:{}:{}",
        record.account_authority_id, record.account_id
    );
    let position = i64::try_from(record.status_sequence).map_err(|_| inconsistent())?;
    for peer in destinations {
        let key = format!("{lane}:{peer}:{}", record.account_status_record_id);
        let mut delivery = coland_storage::FederationOutboxRecord::pending_without_locator(
            uuid::Uuid::new_v4().to_string(),
            peer,
            "/_arkret/peer/account-status".to_owned(),
            key,
            payload.clone(),
            now.as_second(),
        );
        delivery.coalescing_key = Some(lane.clone());
        delivery.coalescing_position = Some(position);
        if !crate::federation::enqueue_federation_outbox_in_connection(conn, &delivery).await? {
            // A replay returns the stored seal above. An existing equal or
            // newer row before the first cut is inconsistent, never success.
            return Err(inconsistent().into());
        }
    }
    Ok(())
}

/// Take all issuer and boundary originals at one MVCC statement snapshot.
/// Re-check the exact internal key and digest before releasing any package.
pub(super) async fn evidence(
    pool: &PgPool,
    record: &AccountStatusRecord,
) -> PersistenceResult<Vec<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>> {
    use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;
    #[derive(QueryableByName)]
    struct Evidence {
        #[diesel(sql_type=Jsonb)]
        package: serde_json::Value,
        #[diesel(sql_type=Text)]
        request_hash: String,
    }
    let mut conn = pg_conn(pool).await?;
    let owner = arkret_wire::ActorId::service(record.account_id.station_id.clone());
    let trigger =
        arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord {
            account_status_record_id: record.account_status_record_id.clone(),
        };
    sql_query("SELECT response_body->'package' AS package,request_hash FROM idempotency_keys
        WHERE authenticated_actor=$1 AND operation=$2
        AND response_body#>'{package,trigger}'=$3
        AND response_body#>>'{package,subject,kind}'='principal'
        AND response_body#>>'{package,subject,subject_ref}'=$4
        AND response_body#>>'{acceptance,status}'='accepted'
        AND response_body#>>'{acceptance,receipt_id}'=response_body#>>'{package,receipt_id}'
        AND idempotency_key='erasure-receipt:lookup:' || (response_body#>>'{package,issuer_id}') || ':' || (response_body#>>'{package,receipt_id}')")
        .bind::<Jsonb,_>(serde_json::to_value(owner).map_err(PersistenceError::database)?)
        .bind::<Text,_>(coland_storage::INTERNAL_IDEMPOTENCY_OPERATION)
        .bind::<Jsonb,_>(serde_json::to_value(trigger).map_err(PersistenceError::database)?)
        .bind::<Text,_>(record.account_id.principal_id.as_str())
        .load::<Evidence>(&mut *conn).await.map_err(PersistenceError::database)?
        .into_iter().map(|row|{
            let package:ErasureReceiptPackage=serde_json::from_value(row.package).map_err(PersistenceError::database)?;
            package.validate_bindings().map_err(|_|inconsistent())?;
            if package.computed_receipt_digest().map_err(|_|inconsistent())?.as_str()!=row.request_hash{return Err(inconsistent());}
            Ok(package)
        }).collect()
}

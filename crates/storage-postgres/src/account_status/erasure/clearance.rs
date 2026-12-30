//! A remote account-status clearance is an issuer lookup, never a deletion
//! job. Publish the exact original to the verified origin in the same commit.

use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;
use coland_storage::{
    AdmissionErasureSigner, FederationOutboxRecord, INTERNAL_IDEMPOTENCY_OPERATION,
};

use super::*;

#[derive(QueryableByName)]
struct Cut {
    #[diesel(sql_type = Timestamptz)]
    at: arkret_canonical::Timestamp,
}

fn validate_original(
    terminal: &AccountStatusRecord,
    receiver: &arkret_wire::DidCoreId,
    key: &str,
    digest: &str,
    body: &serde_json::Value,
) -> PersistenceResult<ErasureReceiptPackage> {
    let package: ErasureReceiptPackage =
        serde_json::from_value(body["package"].clone()).map_err(PersistenceError::database)?;
    package
        .validate_bindings()
        .map_err(PersistenceError::database)?;
    let r = &package.receipt;
    let trigger = ErasureTrigger::AccountStatusRecord {
        account_status_record_id: terminal.account_status_record_id.clone(),
    };
    if receiver == &terminal.account_id.station_id
        || terminal.account_authority_id != terminal.account_id.station_id
        || &r.issuer_id != receiver
        || r.trigger != trigger
        || r.subject.kind != ErasureSubjectKind::Principal
        || r.subject.subject_ref != terminal.account_id.principal_id.as_str()
        || r.outcome != ErasureAttemptOutcome::NoApplicableBoundaries
        || r.issued_at != Some(r.completed_at)
        || r.proofs.len() != 1
        || body["authorized_requester_id"] != terminal.account_authority_id.as_str()
        || body["acceptance"]["status"] != "accepted"
        || body["acceptance"]["receipt_id"] != r.receipt_id
        || key != format!("erasure-receipt:lookup:{receiver}:{}", r.receipt_id)
        || package
            .computed_receipt_digest()
            .map_err(PersistenceError::database)?
            .as_str()
            != digest
    {
        return Err(refused("foreign clearance differs from accepted trigger"));
    }
    Ok(package)
}

pub(super) async fn seal(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    sign: AdmissionErasureSigner<'_>,
) -> Result<(), PgTransactionError> {
    let cut = sql_query("SELECT transaction_timestamp() AS at")
        .get_result::<Cut>(&mut *conn)
        .await?;
    let at = arkret_canonical::normalize_timestamp_canonical(cut.at);
    let original = sign(at, None)?;
    let package = validate_original(
        terminal,
        &receipt.receiver_id,
        &original.idempotency_key,
        &original.request_hash,
        &original.response_body,
    )?;
    if original.authenticated_actor != arkret_wire::ActorId::service(receipt.receiver_id.clone())
        || original.operation != INTERNAL_IDEMPOTENCY_OPERATION
        || original.response_status != 200
        || package.receipt.completed_at != at
        || !crate::idempotency::compatible_erasure_history(conn, &original, true).await?
    {
        return Err(refused("invalid empty erasure seal").into());
    }
    crate::idempotency::record_exact_idempotency_in_connection(conn, &original).await?;
    let delivery = FederationOutboxRecord::pending_without_locator(
        uuid::Uuid::new_v4().to_string(),
        terminal.account_authority_id.clone(),
        "/_arkret/peer/erasure-receipts".to_owned(),
        format!("ak:outbox:erasure-receipt:{}", package.receipt.receipt_id),
        arkret_canonical::canonical_json_string(&package).map_err(PersistenceError::database)?,
        at.as_second(),
    );
    if !crate::federation::enqueue_federation_outbox_in_connection(conn, &delivery).await? {
        return Err(refused("unexpected delivery before first clearance").into());
    }
    Ok(())
}

pub(super) async fn verify(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
) -> Result<(), PgTransactionError> {
    #[derive(QueryableByName)]
    struct Stored {
        #[diesel(sql_type = Text)]
        idempotency_key: String,
        #[diesel(sql_type = Text)]
        request_hash: String,
        #[diesel(sql_type = Jsonb)]
        response_body: serde_json::Value,
    }
    let actor = arkret_wire::ActorId::service(receipt.receiver_id.clone());
    let trigger = ErasureTrigger::AccountStatusRecord {
        account_status_record_id: terminal.account_status_record_id.clone(),
    };
    let rows = sql_query(
        "SELECT idempotency_key, request_hash, response_body FROM idempotency_keys
         WHERE authenticated_actor=$1 AND operation=$2 AND response_status=200
           AND response_body#>'{package,trigger}'=$3
           AND response_body#>>'{package,subject,kind}'='principal'
           AND response_body#>>'{package,issuer_id}'=$4
           AND idempotency_key LIKE 'erasure-receipt:lookup:%'
         LIMIT 2 FOR SHARE",
    )
    .bind::<Jsonb, _>(serde_json::to_value(actor).map_err(PersistenceError::database)?)
    .bind::<Text, _>(INTERNAL_IDEMPOTENCY_OPERATION)
    .bind::<Jsonb, _>(serde_json::to_value(trigger).map_err(PersistenceError::database)?)
    .bind::<Text, _>(receipt.receiver_id.as_str())
    .load::<Stored>(&mut *conn)
    .await?;
    let [stored] = rows.as_slice() else {
        return Err(
            refused("accepted terminal record has no unique clearance or execution").into(),
        );
    };
    validate_original(
        terminal,
        &receipt.receiver_id,
        &stored.idempotency_key,
        &stored.request_hash,
        &stored.response_body,
    )?;
    Ok(())
}

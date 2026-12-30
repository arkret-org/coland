//! A legal hold is a terminal result for the protected boundary. Freeze the
//! exact inventory and local observations under the account fence. No bytes
//! are deleted here and neither a replay nor a missing row lifts the hold.
use arkret_models_kernel::governance::erasure::{
    ErasureReceiptPackage, account_erasure_receipt_id,
};
use arkret_wire::{AccountId, AccountStatusRecordId, ActorId, DidCoreId};
use coland_storage::{
    AccountErasureBlock, AdmissionErasureSigner, FederationOutboxRecord,
    INTERNAL_IDEMPOTENCY_OPERATION,
};
use serde::{Deserialize, Serialize};

use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::account_status) struct Snapshot {
    receiver_id: DidCoreId,
    account_id: AccountId,
    record_id: AccountStatusRecordId,
    boundaries: Vec<ErasureStorageBoundary>,
    holds: Vec<Observation>,
}

/// The nonce and the local commitment remain private. The protocol receipt
/// carries only the digest of the frozen issuer observation, never Blob ids,
/// backup envelope hashes, policy internals or plaintext hashes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    boundary: ErasureStorageBoundary,
    nonce: String,
    commitment: String,
}

impl Snapshot {
    pub(super) fn permits(&self, boundary: ErasureStorageBoundary) -> bool {
        self.boundaries.contains(&boundary)
            && !self.holds.iter().any(|obs| obs.boundary == boundary)
    }
    pub(super) fn boundaries(&self) -> &[ErasureStorageBoundary] {
        &self.boundaries
    }

    fn block(&self, obs: &Observation) -> PersistenceResult<AccountErasureBlock> {
        let legal_hold_ref = arkret_canonical::canonical_sha256(&(
            &self.receiver_id,
            &self.account_id,
            &self.record_id,
            &self.boundaries,
            obs,
        ))
        .map_err(PersistenceError::database)?;
        Ok(AccountErasureBlock {
            boundaries: self.boundaries.clone(),
            boundary: obs.boundary,
            legal_hold_ref,
        })
    }
}

fn snapshot_key(terminal: &AccountStatusRecord) -> String {
    format!("{}:legal_holds", terminal.account_status_record_id)
}

async fn read(
    conn: &mut AsyncPgConnection,
    receiver: &DidCoreId,
    key: &str,
) -> Result<Option<ExecutionRow>, PgTransactionError> {
    Ok(sql_query("SELECT response_body,request_hash,created_at FROM idempotency_keys
        WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 AND response_status=200 FOR SHARE")
        .bind::<Text,_>(ActorId::service(receiver.clone()).canonical_key().map_err(PersistenceError::database)?)
        .bind::<Text,_>(INTERNAL_IDEMPOTENCY_OPERATION)
        .bind::<Text,_>(key)
        .get_result::<ExecutionRow>(&mut *conn).await.optional()?)
}

pub(super) async fn snapshot(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
    receiver: &DidCoreId,
) -> Result<Option<Snapshot>, PgTransactionError> {
    let Some(row) = read(conn, receiver, &snapshot_key(terminal)).await? else {
        return Ok(None);
    };
    let snap: Snapshot =
        serde_json::from_value(row.response_body).map_err(PersistenceError::database)?;
    if &snap.receiver_id != receiver
        || snap.account_id != terminal.account_id
        || snap.record_id != terminal.account_status_record_id
        || snap.holds.is_empty()
        || snap
            .holds
            .iter()
            .any(|h| !snap.boundaries.contains(&h.boundary))
        || row.request_hash
            != arkret_canonical::canonical_sha256(&snap).map_err(PersistenceError::database)?
    {
        return Err(refused("invalid frozen legal hold inventory").into());
    }
    Ok(Some(snap))
}

fn validate(
    snap: &Snapshot,
    block: &AccountErasureBlock,
    terminal: &AccountStatusRecord,
    digest: &str,
    body: &serde_json::Value,
) -> PersistenceResult<ErasureReceiptPackage> {
    let package: ErasureReceiptPackage =
        serde_json::from_value(body["package"].clone()).map_err(PersistenceError::database)?;
    package
        .validate_bindings()
        .map_err(PersistenceError::database)?;
    let r = &package.receipt;
    if r.receipt_id
        != account_erasure_receipt_id(&snap.receiver_id, &snap.record_id, block.boundary)
        || r.issuer_id != snap.receiver_id
        || r.trigger
            != (ErasureTrigger::AccountStatusRecord {
                account_status_record_id: snap.record_id.clone(),
            })
        || r.subject.kind != ErasureSubjectKind::Principal
        || r.subject.subject_ref != snap.account_id.principal_id.as_str()
        || r.applicable_storage_boundaries != snap.boundaries
        || r.scope.as_ref().is_none_or(|scope| {
            scope.storage_boundary != block.boundary
                || scope.service_scope.as_deref() != Some("account_status.erasure_execution")
                || scope.realm_id.is_some()
                || scope.target_refs.is_some()
                || scope.retention_policy_id.is_some()
        })
        || r.outcome != ErasureAttemptOutcome::BlockedByLegalHold
        || r.legal_hold_ref.as_ref() != Some(&block.legal_hold_ref)
        || r.erased_classes
            .as_ref()
            .is_none_or(|classes| !classes.is_empty())
        || r.supersedes_receipt_id.is_some()
        || r.verification_linkage.is_some()
        || r.issued_at != Some(r.completed_at)
        || r.proofs.len() != 1
        || body["authorized_requester_id"] != terminal.account_authority_id.as_str()
        || body["acceptance"]["status"] != "accepted"
        || body["acceptance"]["receipt_id"] != r.receipt_id
        || package
            .computed_receipt_digest()
            .map_err(PersistenceError::database)?
            .as_str()
            != digest
    {
        return Err(refused("signed hold differs from frozen Account inventory"));
    }
    Ok(package)
}

async fn deliver(
    conn: &mut AsyncPgConnection,
    package: &ErasureReceiptPackage,
    targets: &[DidCoreId],
) -> Result<(), PgTransactionError> {
    for target in targets {
        let delivery = FederationOutboxRecord::pending_without_locator(
            uuid::Uuid::new_v4().to_string(),
            target.clone(),
            "/_arkret/peer/erasure-receipts".to_owned(),
            format!("ak:outbox:erasure-receipt:{}", package.receipt.receipt_id),
            arkret_canonical::canonical_json_string(package).map_err(PersistenceError::database)?,
            package.receipt.completed_at.as_second(),
        );
        if !crate::federation::enqueue_federation_outbox_in_connection(conn, &delivery).await? {
            return Err(refused("unexpected prior legal hold delivery").into());
        }
    }
    Ok(())
}

pub(super) async fn freeze(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    inventory: inventory::Inventory,
    sign: AdmissionErasureSigner<'_>,
) -> Result<(), PgTransactionError> {
    let mut snap = Snapshot {
        receiver_id: receipt.receiver_id.clone(),
        account_id: terminal.account_id.clone(),
        record_id: terminal.account_status_record_id.clone(),
        boundaries: inventory.boundaries().collect(),
        holds: vec![],
    };
    for (boundary, items) in inventory.holds() {
        let nonce = uuid::Uuid::new_v4().to_string();
        let commitment = arkret_canonical::canonical_sha256(&(&nonce, items))
            .map_err(PersistenceError::database)?;
        snap.holds.push(Observation {
            boundary,
            nonce,
            commitment,
        });
    }
    let mut pending = private_intent(terminal, receipt);
    for boundary in &snap.boundaries {
        pending.storage_boundary = *boundary;
        retain_intent(conn, &pending, receipt).await?;
    }
    let actor = ActorId::service(receipt.receiver_id.clone());
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let frozen = IdempotencyRecord {
        authenticated_actor: actor.clone(),
        operation: INTERNAL_IDEMPOTENCY_OPERATION.into(),
        idempotency_key: snapshot_key(terminal),
        request_hash: arkret_canonical::canonical_sha256(&snap)
            .map_err(PersistenceError::database)?,
        response_status: 200,
        response_body: serde_json::to_value(&snap).map_err(PersistenceError::database)?,
        created_at: at,
        expires_at: at + jiff::SignedDuration::from_hours(36_500 * 24),
    };
    crate::idempotency::record_exact_idempotency_in_connection(conn, &frozen).await?;
    for obs in &snap.holds {
        let block = snap.block(obs)?;
        let lookup = sign(at, Some(block.clone()))?;
        let package = validate(
            &snap,
            &block,
            terminal,
            &lookup.request_hash,
            &lookup.response_body,
        )?;
        if lookup.authenticated_actor != actor
            || lookup.operation != INTERNAL_IDEMPOTENCY_OPERATION
            || lookup.idempotency_key
                != format!(
                    "erasure-receipt:lookup:{}:{}",
                    snap.receiver_id, package.receipt.receipt_id
                )
            || lookup.response_status != 200
            || package.receipt.completed_at != at
            || !crate::idempotency::compatible_erasure_history(conn, &lookup, true).await?
        {
            return Err(refused("inconsistent legal hold issuer lookup").into());
        }
        crate::idempotency::record_exact_idempotency_in_connection(conn, &lookup).await?;
        // Home deliveries require the signed roster and are committed by
        // its first seal, under the same account status advisory lock.
        if receipt.receiver_id != terminal.account_id.station_id {
            deliver(
                conn,
                &package,
                std::slice::from_ref(&terminal.account_authority_id),
            )
            .await?;
        }
    }
    Ok(())
}

pub(in crate::account_status) async fn verify(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    targets: &[DidCoreId],
) -> Result<Option<Snapshot>, PgTransactionError> {
    let Some(snap) = snapshot(conn, terminal, &receipt.receiver_id).await? else {
        return Ok(None);
    };
    let mut pending = private_intent(terminal, receipt);
    for boundary in &snap.boundaries {
        pending.storage_boundary = *boundary;
        let intent = execution_row(conn, &pending, AccountErasureExecutionState::Pending)
            .await?
            .ok_or_else(|| refused("missing frozen boundary intent"))?;
        if intent.request_hash != pending.request_hash()?
            || intent.response_body
                != serde_json::to_value(&pending).map_err(PersistenceError::database)?
        {
            return Err(refused("changed frozen boundary intent").into());
        }
    }
    for obs in &snap.holds {
        let id = account_erasure_receipt_id(&snap.receiver_id, &snap.record_id, obs.boundary);
        let key = format!("erasure-receipt:lookup:{}:{id}", snap.receiver_id);
        let row = read(conn, &snap.receiver_id, &key)
            .await?
            .ok_or_else(|| refused("missing original legal hold receipt"))?;
        let package = validate(
            &snap,
            &snap.block(obs)?,
            terminal,
            &row.request_hash,
            &row.response_body,
        )?;
        deliver(conn, &package, targets).await?;
    }
    Ok(Some(snap))
}

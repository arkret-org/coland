//! The SecurityRotation steps after `revoke` that carry a durable effect
//! (security-transactions.md §3): the coordinator-owned
//! `upload_new_material` and `switch_authoritative_pointer`, and the
//! client-attested terminal `local_commit`. Each is one PostgreSQL
//! transaction that rechecks its durable dependencies at the locked PCR cut
//! and appends its accepted step together with the effect, so a refusal
//! leaves no backup, Event, Commit, pointer or step behind and a replay reads
//! the first result.

use arkret_models_crypto::{BackupKind, KeyBackup, SecurityTransactionStep};
use arkret_models_kernel::events_payloads::key_backup::KeyBackupActiveSeries;
use arkret_wire::{AccountId, ActorId, DeviceId, RealmId};
use coland_storage::{
    ConflictCode, KeyBackupActiveSeriesCommitOutcome, KeyBackupActiveSeriesCommitWrite,
    PersistenceError, RotationContinuationWrite, RotationPointerSwitchWrite,
    RotationUploadCommitWrite, SecurityTransactionRecord,
};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use super::{
    AsyncPgConnection, PgTransactionError, StepAttemptSource, accept_step_in_transaction, load_one,
    load_step_outcome,
};
use crate::key_backup_current_states::commit_key_backup_pointer_unit_in_connection;
use crate::pcr_device_status_fold::PcrDeviceLifecycle;
use crate::pcr_device_status_reader::{
    ConfirmedPcrDeviceStatusCut, confirmed_pcr_device_status_cut_in_connection,
};

/// Every refusal carries a registered [`ConflictCode`] or wire reason prefix
/// so the worker decides between retry and abort without reading prose.
fn rejected(code: impl std::fmt::Display, reason: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("{code}: {reason}")).into()
}

#[derive(QueryableByName)]
struct PcrRealmRow {
    #[diesel(sql_type = Text)]
    pcr_realm_id: String,
}

#[derive(QueryableByName)]
struct HeadRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
}

#[derive(QueryableByName)]
struct StoredBackupRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Jsonb)]
    payload: Value,
}

#[derive(QueryableByName)]
struct PointerValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

/// Lock the transaction row and decide replay versus first write. `Ok(Some)`
/// is the stored result of an exact replay; `Ok(None)` means `step` is the
/// next step and `write` appends exactly it to the durable resource.
async fn begin_worker_step(
    conn: &mut AsyncPgConnection,
    transaction: &SecurityTransactionRecord,
    canonical_request: &[u8],
    step: SecurityTransactionStep,
) -> Result<Option<SecurityTransactionRecord>, PgTransactionError> {
    let transaction_id = transaction.resource.transaction_id().as_str();
    let existing = load_one(conn, transaction_id, true)
        .await?
        .ok_or_else(|| rejected(ConflictCode::FailedPrecondition, "rotation is absent"))?;
    if existing.canonical_request != transaction.canonical_request {
        return Err(rejected(
            ConflictCode::DuplicateConflict,
            "rotation step changed its original canonical request",
        ));
    }
    if let Some(stored) = load_step_outcome(conn, transaction_id, step).await? {
        if stored.canonical_request != canonical_request {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "rotation step was accepted for different canonical bytes",
            ));
        }
        return Ok(Some(existing));
    }
    let next = existing
        .rotation()?
        .next_required_step()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if next != Some(step) {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "rotation is not at this coordinator-owned step",
        ));
    }
    require_window(conn, &existing).await?;
    let mut prior = transaction.rotation()?.clone();
    prior.accepted_steps.pop();
    if *existing.rotation()? != prior {
        return Err(rejected(
            ConflictCode::DuplicateConflict,
            "rotation step does not extend the durable resource by exactly one step",
        ));
    }
    Ok(None)
}

async fn pcr_realm(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> Result<RealmId, PgTransactionError> {
    let row = sql_query(
        "SELECT pcr_realm_id FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<PcrRealmRow>(&mut *conn)
    .await
    .optional()?
    .ok_or_else(|| {
        rejected(
            ConflictCode::TemporarilyUnavailable,
            "rotation Account has no PCR",
        )
    })?;
    RealmId::new(row.pcr_realm_id)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()).into())
}

/// Serialize with every PCR head writer (they take this row `FOR UPDATE`).
async fn lock_pcr(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    exclusive: bool,
) -> Result<(), PgTransactionError> {
    let mode = if exclusive { "UPDATE" } else { "SHARE" };
    sql_query(format!(
        "SELECT realm_id AS pcr_realm_id FROM realm_authorities WHERE realm_id=$1 FOR {mode}"
    ))
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<PcrRealmRow>(&mut *conn)
    .await
    .optional()?
    .ok_or_else(|| {
        rejected(
            ConflictCode::TemporarilyUnavailable,
            "rotation PCR authority is absent",
        )
    })?;
    Ok(())
}

/// The rotation's signing device (the authorizing device for the worker
/// steps, the attesting device for `local_commit`) must still be `active` at
/// the locked cut.
async fn active_authorizer_cut(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    device_id: &DeviceId,
    realm_id: &RealmId,
    at: arkret_canonical::Timestamp,
) -> Result<ConfirmedPcrDeviceStatusCut, PgTransactionError> {
    let cut = confirmed_pcr_device_status_cut_in_connection(conn, account, device_id, at)
        .await?
        .ok_or_else(|| {
            rejected(
                ConflictCode::TemporarilyUnavailable,
                "rotation signing device has no confirmed PCR cut",
            )
        })?;
    if &cut.authority.realm_id != realm_id {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "rotation signing device belongs to another PCR",
        ));
    }
    if cut.lifecycle != PcrDeviceLifecycle::Active {
        let code = match cut.lifecycle {
            PcrDeviceLifecycle::Revoked => ConflictCode::DeviceRevoked,
            PcrDeviceLifecycle::RevocationPending => ConflictCode::DeviceRevocationPending,
            _ => ConflictCode::FailedPrecondition,
        };
        return Err(rejected(
            code,
            "rotation signing device is not active at the PCR cut",
        ));
    }
    Ok(cut)
}

/// The planned envelopes, typed, bound to their reserved refs and ordered as
/// one complete fresh series chain.
fn planned_replacement_chain(
    transaction: &SecurityTransactionRecord,
) -> Result<Vec<(KeyBackup, Value)>, PgTransactionError> {
    let resource = transaction.rotation()?;
    let plan = &resource.prepared_plan;
    let [rotation] = plan.backup_rotations.as_slice() else {
        return Err(rejected(
            ConflictCode::SchemaViolation,
            "rotation plan must carry exactly one secret_storage rotation",
        ));
    };
    let binding = &rotation.binding;
    let envelopes = &rotation.new_backup_envelopes;
    if envelopes.len() != binding.new_backups.len() {
        return Err(rejected(
            ConflictCode::SchemaViolation,
            "prepared backup envelopes differ from the reserved replacement set",
        ));
    }
    let actor = ActorId::account(resource.account_id.clone());
    let mut chain = Vec::with_capacity(envelopes.len());
    let mut previous_id: Option<&str> = None;
    for (backup, reserved) in envelopes.iter().zip(&binding.new_backups) {
        backup.validate().map_err(|error| {
            rejected(
                ConflictCode::SchemaViolation,
                &format!("prepared replacement backup is invalid: {error}"),
            )
        })?;
        let value = serde_json::to_value(backup).map_err(PersistenceError::database)?;
        if previous_id.is_some_and(|previous| previous >= backup.backup_id.as_str()) {
            return Err(rejected(
                ConflictCode::SchemaViolation,
                "prepared replacement backups are not in distinct canonical backup_id order",
            ));
        }
        previous_id = Some(backup.backup_id.as_str());
        if reserved.backup_id != backup.backup_id
            || reserved.ciphertext_digest != backup.ciphertext_digest
            || backup.actor_id != actor
            || backup.backup_kind != BackupKind::SecretStorage
            || backup.series_id != binding.new_series_id
        {
            return Err(rejected(
                ConflictCode::SchemaViolation,
                "prepared replacement backup differs from its reserved identity, series, class or digest",
            ));
        }
        chain.push((backup.clone(), value));
    }
    chain.sort_by_key(|(backup, _)| backup.series_sequence);
    let mut predecessor: Option<&KeyBackup> = None;
    for (index, (backup, _)) in chain.iter().enumerate() {
        let linked = match predecessor {
            None => {
                backup.series_sequence == 0
                    && backup.supersedes_id.is_none()
                    && backup.supersedes_digest.is_none()
            }
            Some(previous) => {
                let digest = arkret_canonical::sha256_digest(
                    previous
                        .signing_payload_bytes()
                        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?,
                );
                u64::try_from(index).ok() == Some(backup.series_sequence)
                    && backup.supersedes_id.as_ref() == Some(&previous.backup_id)
                    && backup
                        .supersedes_digest
                        .as_ref()
                        .is_some_and(|value| value.as_str() == digest)
            }
        };
        if !linked {
            return Err(rejected(
                "series_chain_broken",
                "prepared replacement backups are not one fresh series chain",
            ));
        }
        predecessor = Some(backup);
    }
    Ok(chain)
}

pub(super) async fn commit_rotation_upload_in_connection(
    conn: &mut AsyncPgConnection,
    write: RotationUploadCommitWrite,
) -> Result<SecurityTransactionRecord, PgTransactionError> {
    write.validate()?;
    if let Some(stored) = begin_worker_step(
        conn,
        &write.transaction,
        &write.step_outcome.canonical_request,
        SecurityTransactionStep::UploadNewMaterial,
    )
    .await?
    {
        return Ok(stored);
    }
    let resource = write.transaction.rotation()?;
    let account = &resource.account_id;
    let authorizer = resource.authorizing_device_id.clone();
    let accepted_at = resource
        .accepted_steps
        .last()
        .expect("validated worker step")
        .accepted_at;
    let chain = planned_replacement_chain(&write.transaction)?;
    let realm_id = pcr_realm(conn, account).await?;
    lock_pcr(conn, &realm_id, false).await?;
    let cut = active_authorizer_cut(conn, account, &authorizer, &realm_id, accepted_at).await?;
    for (backup, _) in &chain {
        crate::key_backup_authority::verify_current_backup_recipient(conn, backup, accepted_at)
            .await?;
    }

    crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    let actor = ActorId::account(account.clone());
    crate::key_backup::lock_backup_series_in_connection(conn, &actor).await?;
    let series_id = chain[0].0.series_id.clone();
    let existing =
        sql_query("SELECT id::text AS id, payload FROM key_backups WHERE series_id=$1 AND actor_id=$2 FOR UPDATE")
            .bind::<Text, _>(series_id.as_str())
            .bind::<Text, _>(actor.to_string())
            .load::<StoredBackupRow>(&mut *conn)
            .await?;
    for row in &existing {
        let planned = chain.iter().find(|(backup, _)| {
            crate::ids::typed_uuid_part_expect_internal(backup.backup_id.as_str()).to_string()
                == row.id
        });
        if planned.is_none_or(|(_, value)| *value != row.payload) {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "the reserved replacement series already holds other bytes",
            ));
        }
    }
    for (backup, value) in &chain {
        let admission = crate::key_backup_authority::verify_human_backup_signature(
            conn,
            backup,
            &cut,
            account,
            &authorizer,
        )
        .await?;
        let uuid = crate::ids::typed_uuid_part_expect_internal(backup.backup_id.as_str());
        let stored =
            sql_query("SELECT id::text AS id, payload FROM key_backups WHERE id=$1 FOR UPDATE")
                .bind::<diesel::sql_types::Uuid, _>(uuid)
                .get_result::<StoredBackupRow>(&mut *conn)
                .await
                .optional()?;
        match stored {
            Some(row) if row.payload == *value => {}
            Some(_) => {
                return Err(rejected(
                    ConflictCode::DuplicateConflict,
                    "a reserved replacement backup id already stores different bytes",
                ));
            }
            None => {
                crate::key_backup::put_key_backup_in_connection(
                    conn,
                    backup.backup_id.as_str(),
                    value,
                    &admission,
                )
                .await?;
            }
        }
    }
    accept_step_in_transaction(
        conn,
        write.transaction.clone(),
        write.step_outcome,
        StepAttemptSource::CoCommittedWithOutcome,
    )
    .await?;
    load_one(conn, resource.transaction_id.as_str(), false)
        .await?
        .ok_or_else(|| {
            rejected(
                ConflictCode::FailedPrecondition,
                "rotation vanished after upload",
            )
        })
}

pub(super) async fn commit_rotation_pointer_switch_in_connection(
    conn: &mut AsyncPgConnection,
    write: RotationPointerSwitchWrite,
) -> Result<SecurityTransactionRecord, PgTransactionError> {
    write.validate()?;
    if let Some(stored) = begin_worker_step(
        conn,
        &write.transaction,
        &write.step_outcome.canonical_request,
        SecurityTransactionStep::SwitchAuthoritativePointer,
    )
    .await?
    {
        return Ok(stored);
    }
    let resource = write.transaction.rotation()?;
    let plan = &resource.prepared_plan;
    let binding = &plan.backup_rotations[0].binding;
    let event = &write.commit.event;
    let record: KeyBackupActiveSeries = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(|error| {
        rejected(
            ConflictCode::SchemaViolation,
            &format!("prepared active-series payload is invalid: {error}"),
        )
    })?;
    if record.active_series_id != binding.new_series_id
        || !record
            .previous_series_ids
            .contains(&binding.previous_series_id)
        || record.backup_kind != BackupKind::SecretStorage
    {
        return Err(rejected(
            ConflictCode::SchemaViolation,
            "prepared active-series record does not switch the planned series",
        ));
    }
    let realm_id = pcr_realm(conn, &resource.account_id).await?;
    if event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm_id
    {
        return Err(rejected(
            ConflictCode::SchemaViolation,
            "prepared active-series Event targets another Realm than the Account PCR",
        ));
    }
    lock_pcr(conn, &realm_id, true).await?;
    let head = sql_query(
        "SELECT commit_id FROM stream_commits WHERE realm_id=$1 \
         AND stream_ref=jsonb_build_object('kind','realm','realm_id',$1::text) \
         ORDER BY stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<HeadRow>(&mut *conn)
    .await
    .optional()?;
    if head.as_ref().map(|head| head.commit_id.as_str())
        != write
            .commit
            .commit
            .previous_commit_ref
            .as_ref()
            .map(|id| id.as_str())
    {
        // The Station signs the covering Commit before this transaction; a
        // head that moved meanwhile is re-signed on the next worker pass.
        return Err(rejected(
            ConflictCode::TemporarilyUnavailable,
            "PCR head moved before the rotation pointer switch",
        ));
    }
    // The planned previous series must still be the authoritative pointer:
    // this is the switch's own CAS, stricter than the version CAS below.
    let current_key = arkret_models_crypto::derive_key_backup_active_series_current_key(
        &ActorId::account(resource.account_id.clone()),
        BackupKind::SecretStorage,
    )
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let current = sql_query(
        "SELECT value FROM key_backup_active_series_current_states \
         WHERE realm_id=$1 AND current_key=$2",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(&current_key)
    .get_result::<PointerValueRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| serde_json::from_value::<KeyBackupActiveSeries>(row.value))
    .transpose()
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if current.is_none_or(|current| current.active_series_id != binding.previous_series_id) {
        return Err(rejected(
            "key_backup_active_series_pointer_version_fork",
            "the rotation's previous series is no longer the authoritative pointer",
        ));
    }
    match commit_key_backup_pointer_unit_in_connection(
        conn,
        &KeyBackupActiveSeriesCommitWrite {
            commit: write.commit.clone(),
            queued_at: write.queued_at,
        },
    )
    .await
    {
        Ok(KeyBackupActiveSeriesCommitOutcome::Committed(_)) => {}
        Ok(KeyBackupActiveSeriesCommitOutcome::Duplicate(_)) => {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "the reserved active-series Event was accepted outside its rotation",
            ));
        }
        Err(error) => return Err(pointer_refusal(error)),
    }
    accept_step_in_transaction(
        conn,
        write.transaction.clone(),
        write.step_outcome,
        StepAttemptSource::CoCommittedWithOutcome,
    )
    .await?;
    load_one(conn, resource.transaction_id.as_str(), false)
        .await?
        .ok_or_else(|| {
            rejected(
                ConflictCode::FailedPrecondition,
                "rotation vanished after pointer switch",
            )
        })
}

use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    SecurityRotationAaApproval, SecurityRotationContinuationBasis,
    SecurityTransactionCreateRequestBody,
};

fn create_approval(
    record: &SecurityTransactionRecord,
) -> Result<SecurityRotationAaApproval, PgTransactionError> {
    let SecurityTransactionCreateRequestBody::SecurityRotation(request) =
        serde_json::from_slice(&record.canonical_request).map_err(PersistenceError::database)?
    else {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "missing Rotation request",
        ));
    };
    request.aa_rotation_approval.ok_or_else(|| {
        rejected(
            ConflictCode::FailedPrecondition,
            "missing Rotation approval",
        )
    })
}
async fn require_device_generation(
    conn: &mut AsyncPgConnection,
    approval: &SecurityRotationAaApproval,
) -> Result<(), PgTransactionError> {
    let realm = pcr_realm(conn, &approval.account_id).await?;
    lock_pcr(conn, &realm, false).await?;
    let cut = active_authorizer_cut(
        conn,
        &approval.account_id,
        &approval.authorizing_device_id,
        &realm,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    if cut.authority.current_generation != Some(approval.device_generation) {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "rotation device generation changed",
        ));
    }
    Ok(())
}
pub(super) async fn require_first_approval(
    conn: &mut AsyncPgConnection,
    record: &SecurityTransactionRecord,
) -> Result<(), PgTransactionError> {
    let approval = create_approval(record)?;
    let rotation = record.rotation()?;
    let now = arkret_canonical::Timestamp::now();
    if !arkret_wire::ProtocolTimeToleranceScenario::SecurityRotation
        .accepts_at(approval.issued_at, now)
        || approval.expires_at <= now
        || rotation.expires_at <= now
        || approval.transaction_id != rotation.transaction_id
        || approval.account_id != rotation.account_id
        || approval.authorizing_device_id != rotation.authorizing_device_id
        || approval.prepared_plan_digest != rotation.prepared_plan_digest
    {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "creation approval expired or changed",
        ));
    }
    require_device_generation(conn, &approval).await?;
    super::revoke_unit::require_current_pair(conn, record).await
}

#[derive(QueryableByName)]
struct WindowRow {
    #[diesel(sql_type=diesel::sql_types::Timestamptz)]
    deadline: Timestamp,
}
async fn window(
    conn: &mut AsyncPgConnection,
    record: &SecurityTransactionRecord,
) -> Result<Timestamp, PgTransactionError> {
    let r = record.rotation()?;
    Ok(sql_query("SELECT deadline FROM security_rotation_continuations WHERE transaction_id=$1 ORDER BY deadline DESC LIMIT 1").bind::<Text,_>(r.transaction_id.as_str()).get_result::<WindowRow>(conn).await.optional()?.map_or(r.expires_at,|row|row.deadline))
}
pub(super) async fn require_window(
    conn: &mut AsyncPgConnection,
    record: &SecurityTransactionRecord,
) -> Result<(), PgTransactionError> {
    let approval = create_approval(record)?;
    require_device_generation(conn, &approval).await?;
    if window(conn, record).await? <= arkret_canonical::Timestamp::now() {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "execution window expired",
        ));
    }
    Ok(())
}
pub(super) async fn attach_basis(
    conn: &mut AsyncPgConnection,
    record: &mut SecurityTransactionRecord,
) -> Result<(), PgTransactionError> {
    let Ok(r) = record.rotation() else {
        return Ok(());
    };
    if !(1..=3).contains(&r.accepted_steps.len()) || r.terminal_outcome.is_some() {
        return Ok(());
    }
    let previous_window_expires_at = window(conn, record).await?;
    if previous_window_expires_at > arkret_canonical::Timestamp::now() {
        return Ok(());
    }
    let progress =
        super::load_backup_erase_progress(conn, r.transaction_id.as_str(), false).await?;
    let fingerprint = (
        &r.prepared_plan_digest,
        r.accepted_steps.len(),
        progress.as_ref().map(|v| &v.outcome),
    );
    let hash = |input: Result<String, _>| {
        arkret_wire::Hash::new(input.map_err(PersistenceError::database)?)
            .map_err(PersistenceError::database)
    };
    let basis = SecurityRotationContinuationBasis {
        transaction_request_digest: r.request_digest.clone(),
        prepared_plan_digest: r.prepared_plan_digest.clone(),
        accepted_step_count: r.accepted_steps.len() as u8,
        previous_window_expires_at,
        accepted_steps_digest: hash(arkret_canonical::canonical_sha256(&r.accepted_steps))?,
        remaining_work_commitment: hash(arkret_canonical::canonical_sha256(&fingerprint))?,
    };
    record.rotation_mut()?.continuation_basis = Some(basis);
    Ok(())
}
pub(super) async fn commit_rotation_continuation_in_connection(
    conn: &mut AsyncPgConnection,
    write: RotationContinuationWrite,
) -> Result<SecurityTransactionRecord, PgTransactionError> {
    let id = write.transaction.resource.transaction_id().to_string();
    let mut existing = load_one(conn, &id, true)
        .await?
        .ok_or_else(|| rejected(ConflictCode::FailedPrecondition, "missing transaction"))?;
    if existing.canonical_request != write.transaction.canonical_request {
        return Err(rejected(
            ConflictCode::DuplicateConflict,
            "rotation request changed",
        ));
    }
    let request = arkret_canonical::canonical_json_bytes(&write.request)
        .map_err(PersistenceError::database)?;
    if let Some(row)=sql_query("SELECT response AS payload FROM security_rotation_continuations WHERE transaction_id=$1 AND canonical_request=$2")
 .bind::<Text,_>(&id).bind::<diesel::sql_types::Binary,_>(&request).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?{
 existing.resource=serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
 return Ok(existing)
 }
    attach_basis(conn, &mut existing).await?;
    write
        .request
        .validate_for_transaction(&existing.resource)
        .map_err(|e| rejected(ConflictCode::FailedPrecondition, &e.to_string()))?;
    let approval = &write.request.aa_rotation_approval;
    let original = create_approval(&existing)?;
    require_device_generation(conn, approval).await?;
    let now = arkret_canonical::Timestamp::now();
    let deadline = approval.execution_window_expires_at.ok_or_else(|| {
        rejected(
            ConflictCode::FailedPrecondition,
            "missing execution deadline",
        )
    })?;
    if deadline <= now
        || approval.expires_at <= now
        || !arkret_wire::ProtocolTimeToleranceScenario::SecurityRotation
            .accepts_at(approval.issued_at, now)
        || approval.issuer_id != original.issuer_id
        || approval.device_generation != original.device_generation
    {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "stale rotation continuation",
        ));
    }
    let basis = existing
        .rotation_mut()?
        .continuation_basis
        .take()
        .ok_or_else(|| rejected(ConflictCode::FailedPrecondition, "rotation is not paused"))?;
    sql_query("INSERT INTO security_rotation_continuations(transaction_id,previous_deadline,deadline,canonical_request,response) VALUES($1,$2,$3,$4,$5)")
 .bind::<Text,_>(&id).bind::<diesel::sql_types::Timestamptz,_>(basis.previous_window_expires_at).bind::<diesel::sql_types::Timestamptz,_>(deadline)
 .bind::<diesel::sql_types::Binary,_>(request).bind::<Jsonb,_>(serde_json::to_value(&existing.resource).map_err(PersistenceError::database)?).execute(conn).await?;
    Ok(existing)
}

/// The pointer unit speaks in reason codes (`backup_revision_stale`, the
/// pointer transition codes) or prose. Keep a bare reason code as the prefix;
/// give prose a registered precondition prefix so it can never route as a
/// retryable condition.
fn pointer_refusal(error: PgTransactionError) -> PgTransactionError {
    match error.into_persistence() {
        PersistenceError::Conflict(detail) => {
            let token = detail
                .split_once(": ")
                .map_or(detail.as_str(), |(head, _)| head);
            let is_code = !token.is_empty()
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
            if is_code {
                PersistenceError::Conflict(detail).into()
            } else {
                rejected(ConflictCode::FailedPrecondition, &detail)
            }
        }
        other => other.into(),
    }
}

/// Refuse a self-authored active-series Event that any SecurityRotation plan
/// reserved: it may move the pointer only through that rotation's switch.
pub(crate) async fn refuse_rotation_reserved_pointer_in_connection(
    conn: &mut AsyncPgConnection,
    event_id: &arkret_wire::EventId,
) -> Result<(), PgTransactionError> {
    #[derive(QueryableByName)]
    struct ReservedRow {
        #[diesel(sql_type = BigInt)]
        count: i64,
    }
    let reserved = sql_query(
        "SELECT count(*) AS count FROM security_transactions WHERE kind='security_rotation' \
         AND prepared_plan->'backup_rotations'->0->'binding'->>'active_series_event_id'=$1",
    )
    .bind::<Text, _>(event_id.as_str())
    .get_result::<ReservedRow>(&mut *conn)
    .await?;
    if reserved.count > 0 {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "the active-series Event is reserved by a SecurityRotation and switches only through it",
        ));
    }
    Ok(())
}

pub(super) enum ErasePhase {
    Freeze,
    Resume,
}

/// Lock the transaction before its PCR and the planned backup objects. A
/// worker crash cannot expose an erased object with a stale remaining set.
pub(super) async fn apply_erase_progress(
    phase: ErasePhase,
    conn: &mut AsyncPgConnection,
    old: &coland_storage::BackupSeriesEraseProgressRecord,
    new: &coland_storage::BackupSeriesEraseProgressRecord,
) -> Result<(), PgTransactionError> {
    let fail = || {
        rejected(
            ConflictCode::FailedPrecondition,
            "rotation erasure no longer matches the locked plan",
        )
    };
    let record = load_one(conn, &new.transaction_id, true)
        .await?
        .ok_or_else(fail)?;
    require_window(conn, &record).await?;
    let r = record.rotation()?;
    if r.terminal_outcome.is_some() || r.accepted_steps.len() != 3 {
        return Err(fail());
    }
    let confirmed=crate::key_backup_current_states::confirmed_key_backup_pointer_for_active_device_in_connection(conn,&r.account_id,&r.authorizing_device_id,arkret_canonical::Timestamp::now()).await?.ok_or_else(fail)?;
    let request: coland_storage::BackupSeriesEraseWorkerRequest =
        serde_json::from_slice(&new.canonical_request).map_err(PersistenceError::database)?;
    if request.transaction_id != r.transaction_id
        || request.transaction_request_digest != r.request_digest
        || request.prepared_plan_digest != r.prepared_plan_digest
        // The PCR head is provenance for the initial cut. On resume the saved
        // bytes are immutable. The locked generation, active authorizer and
        // exact series pointer still have to match on every deletion.
        || (matches!(phase, ErasePhase::Freeze)
            && request.authority_commit_id != confirmed.authority_commit_id)
        || request.series.len() != 1
        || request.erase_confirmation_digest != r.prepared_plan.erase_confirmation_digest
    {
        return Err(fail());
    }
    crate::key_backup::core_keys::lock_account(conn, &r.account_id).await?;
    for plan in &r.prepared_plan.backup_rotations {
        let binding = &plan.binding;
        if &request.series[0] != binding {
            return Err(fail());
        }
        let pointer: KeyBackupActiveSeries = serde_json::from_value(
            serde_json::to_value(&plan.active_series_unit.request.event.payload)
                .map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
        if !matches!(&confirmed.secret_storage,arkret_models_crypto::BackupActiveSeriesPointer::Active{active_series_id,series_pointer_revision,..} if active_series_id==&binding.new_series_id&&*series_pointer_revision==pointer.series_pointer_revision)
        {
            return Err(fail());
        }
        let before = old
            .outcome
            .series_records
            .iter()
            .find(|row| row.previous_series_id == binding.previous_series_id)
            .ok_or_else(fail)?;
        let after = new
            .outcome
            .series_records
            .iter()
            .find(|row| row.previous_series_id == binding.previous_series_id)
            .ok_or_else(fail)?;
        for reference in binding.new_backups.iter().chain(
            before
                .remaining_backups
                .iter()
                .filter(|b| after.erased_backups.contains(b)),
        ) {
            let replacement = binding.new_backups.contains(reference);
            if !replacement && !binding.old_backups.contains(reference) {
                return Err(fail());
            }
            let series = if replacement {
                &binding.new_series_id
            } else {
                &binding.previous_series_id
            };
            let uuid = crate::ids::typed_uuid_part_expect_internal(reference.backup_id.as_str());
            let packet = sql_query("SELECT payload FROM key_backups WHERE id=$1 FOR UPDATE")
                .bind::<diesel::sql_types::Uuid, _>(uuid)
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .optional()?;
            let Some(row) = packet else {
                if replacement {
                    return Err(fail());
                } else {
                    continue;
                }
            };
            let value = &row.payload;
            let backup: KeyBackup =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            if backup.actor_id != ActorId::account(r.account_id.clone())
                || &backup.series_id != series
                || backup.backup_kind != BackupKind::SecretStorage
                || backup.backup_id != reference.backup_id
                || backup.ciphertext_digest != reference.ciphertext_digest
            {
                return Err(fail());
            }
            if !replacement {
                crate::key_backup::core_keys::guard_delete(conn, &backup).await?;
                crate::content_dependencies::guard_delete_in_connection(conn, &backup).await?;
                if window(conn, &record).await? <= arkret_canonical::Timestamp::now() {
                    return Err(fail());
                }
                if sql_query("DELETE FROM key_backups WHERE id=$1 AND payload=$2")
                    .bind::<diesel::sql_types::Uuid, _>(uuid)
                    .bind::<Jsonb, _>(value)
                    .execute(&mut *conn)
                    .await?
                    != 1
                {
                    return Err(fail());
                }
            }
        }
    }
    Ok(())
}

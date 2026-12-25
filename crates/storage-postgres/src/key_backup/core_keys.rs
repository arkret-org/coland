//! Account-scoped recovery coverage checks for core secret key generations.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_crypto::{
    BackupRecoveryRecipient, KeyBackup, KeyBackupRecipientMethod, RecoveryMethod, RecoveryPolicy,
    RecoveryPolicyRef, SecretStorageContentIndex, SecretStorageItemKind,
};
use arkret_wire::{AccountId, ActorId, Sha256Digest};
use horme::RunQueryDsl;

use crate::{
    AsyncPgConnection, JsonPayloadRow, Jsonb, PersistenceError, PersistenceResult, QueryableByName,
    Text, Value, sql_query,
};

fn conflict(reason: &str) -> PersistenceError {
    PersistenceError::Conflict(reason.to_owned())
}

fn core_backup(backup: &KeyBackup) -> bool {
    backup.encryption.recipient_method != KeyBackupRecipientMethod::SecretStorageKey
        && backup.contents.iter().any(|entry| {
            !matches!(
                entry.item_kind,
                SecretStorageItemKind::ContentEpochRoot
                    | SecretStorageItemKind::CallCaptureSegmentKey
            )
        })
}

fn core_refs(contents: &[SecretStorageContentIndex]) -> BTreeSet<Sha256Digest> {
    contents
        .iter()
        .filter_map(|entry| entry.key_ref.clone())
        .collect()
}

/// Take the established policy lock first, then the one shared by the three
/// coverage mutations. Policy publication already uses the former lock.
pub(crate) async fn lock_account(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> PersistenceResult<Option<RecoveryPolicy>> {
    let policy = crate::pcr_recovery_policy_unit::current_policy(conn, account)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    lock_core(conn, account).await?;
    policy
        .map(|p| serde_json::from_value(p.raw_payload).map_err(PersistenceError::database))
        .transpose()
}

pub(crate) async fn lock_core(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> PersistenceResult<()> {
    let canonical =
        arkret_canonical::canonical_json_string(account).map_err(PersistenceError::database)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!("account_core_keys:{canonical}"))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

#[derive(QueryableByName)]
struct AccountDataValue {
    #[diesel(sql_type = Text)]
    account_data_key: String,
    #[diesel(sql_type = Jsonb)]
    payload: Value,
}

async fn live_refs(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> PersistenceResult<BTreeSet<Sha256Digest>> {
    let rows = sql_query(
        "SELECT account_data_key,COALESCE(payload->'key_ref','null'::jsonb) AS payload FROM account_datas WHERE actor_id=$1 AND NOT tombstone",
    )
    .bind::<Text, _>(ActorId::account(account.clone()).to_string())
    .load::<AccountDataValue>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    rows.into_iter()
        .filter(|row| {
            arkret_schema::account_data_pattern(&row.account_data_key)
                .is_some_and(|descriptor| descriptor.storage == "encrypted_account_data")
        })
        .map(|row| {
            serde_json::from_value(row.payload).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "live encrypted account data has invalid core key_ref: {error}"
                ))
            })
        })
        .collect()
}

async fn active_series(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> PersistenceResult<Option<arkret_wire::BackupSeriesId>> {
    Ok(
        crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(conn, account)
            .await?
            .and_then(|pointer| pointer.secret_storage.series_id().cloned()),
    )
}

/// Only public index metadata is needed for coverage. The two latest packets
/// per recipient/policy/suite suffice to evaluate both the head and predecessor.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CorePacket {
    backup_id: arkret_wire::BackupId,
    contents: Vec<SecretStorageContentIndex>,
    recipient_kind: KeyBackupRecipientMethod,
    recipient_key_ref: Option<String>,
    recovery_policy_ref: Option<RecoveryPolicyRef>,
    hpke_suite: Option<String>,
}

async fn series_core_packets(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    series: &arkret_wire::BackupSeriesId,
) -> PersistenceResult<Vec<CorePacket>> {
    let rows = sql_query("WITH packets AS (SELECT metadata, payload->'recovery_policy_ref' AS policy_ref, payload#>>'{encryption,hpke_suite}' AS suite, series_sequence,
        row_number() OVER (PARTITION BY metadata#>>'{encryption,recipient_kind}',metadata#>>'{encryption,recipient_key_ref}',payload#>>'{recovery_policy_ref,policy_id}',payload#>>'{recovery_policy_ref,policy_revision}',payload#>>'{encryption,hpke_suite}' ORDER BY series_sequence DESC) AS rank
        FROM key_backups WHERE actor_id=$1 AND series_id=$2 AND metadata#>>'{encryption,recipient_kind}' <> 'secret_storage_key'
        AND EXISTS (SELECT 1 FROM jsonb_array_elements(metadata->'contents') AS item WHERE item->>'item_kind' NOT IN ('content_epoch_root','call_capture_segment_key')))
        SELECT jsonb_build_object('backup_id',metadata->'backup_id','contents',metadata->'contents','recipient_kind',metadata#>>'{encryption,recipient_kind}','recipient_key_ref',metadata#>>'{encryption,recipient_key_ref}','recovery_policy_ref',policy_ref,'hpke_suite',suite) AS payload FROM packets WHERE rank<=2 ORDER BY series_sequence DESC")
        .bind::<Text,_>(ActorId::account(account.clone()).to_string())
        .bind::<Text,_>(series.as_str()).load::<JsonPayloadRow>(&mut *conn)
        .await.map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| serde_json::from_value(row.payload).map_err(PersistenceError::database))
        .collect()
}

/// The latest live core snapshots in a selected series, grouped by currently
/// valid recovery-public-key slot. Optional passphrase packets never participate.
async fn mandatory_slots_in_series(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    policy: Option<&RecoveryPolicy>,
    series: Option<&arkret_wire::BackupSeriesId>,
) -> PersistenceResult<Option<BTreeMap<String, Vec<CorePacket>>>> {
    let Some(keys) = policy.and_then(|p| {
        p.methods.iter().find_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
    }) else {
        return Ok(None);
    };
    let now = arkret_canonical::Timestamp::now();
    let valid: BTreeSet<_> = keys
        .iter()
        .map(|key| &key.backup_hpke)
        .filter(|key| key.revoked_at.is_none() && key.not_before <= now && key.expires_at > now)
        .map(|key| key.key_agreement_ref.as_str())
        .collect();
    let Some(series) = series else {
        return Ok(Some(BTreeMap::new()));
    };
    let mut slots: BTreeMap<String, Vec<CorePacket>> = BTreeMap::new();
    let subject = ActorId::account(account.clone());
    for backup in series_core_packets(conn, account, series).await? {
        if backup.recipient_kind != KeyBackupRecipientMethod::RecoveryPublicKey {
            continue;
        }
        let (Some(slot), Some(reference), Some(policy)) = (
            backup.recipient_key_ref.as_deref(),
            backup.recovery_policy_ref.as_ref(),
            policy,
        ) else {
            continue;
        };
        if valid.contains(slot)
            && (BackupRecoveryRecipient {
                subject: &subject,
                policy_ref: reference,
                key_agreement_ref: slot,
                hpke_suite: backup.hpke_suite.as_deref(),
            })
            .validate(policy, now)
            .is_ok()
        {
            slots.entry(slot.to_owned()).or_default().push(backup);
        }
    }
    Ok(Some(slots))
}

async fn mandatory_slots(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    policy: Option<&RecoveryPolicy>,
) -> PersistenceResult<Option<BTreeMap<String, Vec<CorePacket>>>> {
    if !policy.is_some_and(|current| {
        current
            .methods
            .iter()
            .any(|method| matches!(method, RecoveryMethod::RecoveryUnlock { .. }))
    }) {
        return Ok(None);
    }
    let series = active_series(conn, account).await?;
    mandatory_slots_in_series(conn, account, policy, series.as_ref()).await
}

/// Activation makes a prepared series subject to the same coverage cut as a
/// direct write. A new pointer cannot make a previously initialized mandatory
/// recovery slot disappear while data remains live.
pub(crate) async fn guard_pointer_activation(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    prior: Option<&arkret_wire::BackupSeriesId>,
    next: &arkret_wire::BackupSeriesId,
    policy: Option<&RecoveryPolicy>,
) -> PersistenceResult<()> {
    if prior == Some(next) {
        return Ok(());
    }
    let live = live_refs(conn, account).await?;
    if live.is_empty() {
        return Ok(());
    }
    let previous = mandatory_slots_in_series(conn, account, policy, prior).await?;
    let replacement = mandatory_slots_in_series(conn, account, policy, Some(next)).await?;
    if let (Some(old), Some(new)) = (previous, replacement) {
        if old.keys().any(|slot| !new.contains_key(slot))
            || new.values().any(|packets| {
                !packets
                    .first()
                    .is_some_and(|packet| live.is_subset(&core_refs(&packet.contents)))
            })
        {
            return Err(conflict(
                arkret_wire::ReasonCode::BACKUP_OMITS_IN_USE_SECRET,
            ));
        }
    }
    let packets = series_core_packets(conn, account, next).await?;
    if packets.is_empty() {
        return Err(conflict(
            arkret_wire::ReasonCode::BACKUP_OMITS_IN_USE_SECRET,
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for packet in packets {
        let recipient = (
            std::mem::discriminant(&packet.recipient_kind),
            packet.recipient_key_ref.clone(),
        );
        if seen.insert(recipient) && !live.is_subset(&core_refs(&packet.contents)) {
            return Err(conflict(
                arkret_wire::ReasonCode::BACKUP_OMITS_IN_USE_SECRET,
            ));
        }
    }
    Ok(())
}

fn check_write_coverage(
    slots: Option<&BTreeMap<String, Vec<CorePacket>>>,
    reference: &Sha256Digest,
) -> PersistenceResult<()> {
    if slots.is_some_and(|slots| {
        slots.is_empty()
            || slots.values().any(|packets| {
                !packets
                    .first()
                    .is_some_and(|packet| core_refs(&packet.contents).contains(reference))
            })
    }) {
        return Err(conflict(
            arkret_wire::ReasonCode::ACCOUNT_DATA_KEY_NOT_BACKED_UP,
        ));
    }
    Ok(())
}

fn check_delete_coverage(
    slots: Option<&BTreeMap<String, Vec<CorePacket>>>,
    target: &arkret_wire::BackupId,
    live: &BTreeSet<Sha256Digest>,
) -> PersistenceResult<()> {
    if live.is_empty() {
        return Ok(());
    }
    if let Some(slots) = slots {
        for packets in slots.values() {
            if packets
                .first()
                .is_some_and(|head| &head.backup_id == target)
                && !packets
                    .get(1)
                    .is_some_and(|predecessor| live.is_subset(&core_refs(&predecessor.contents)))
            {
                return Err(conflict(
                    arkret_wire::ReasonCode::BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE,
                ));
            }
        }
    }
    Ok(())
}

/// Gate A, called after exact replay and account/producer admission, before the CAS.
pub(crate) async fn guard_account_data_write(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    key: &str,
    value: &Value,
    tombstone: bool,
) -> PersistenceResult<()> {
    if !arkret_schema::account_data_pattern(key)
        .is_some_and(|row| row.storage == "encrypted_account_data")
    {
        return Ok(());
    }
    if tombstone {
        lock_core(conn, account).await?;
        return Ok(());
    }
    let reference: Sha256Digest =
        serde_json::from_value(value["key_ref"].clone()).map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "invalid encrypted account data key_ref: {error}"
            ))
        })?;
    let policy = lock_account(conn, account).await?;
    let slots = mandatory_slots(conn, account, policy.as_ref()).await?;
    check_write_coverage(slots.as_ref(), &reference)
}

/// Gate B also keeps the immutable secret-id binding even if the original
/// envelope body is later removed.
pub(crate) async fn guard_put(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> PersistenceResult<()> {
    let Some(account) = backup
        .actor_id
        .as_account_id()
        .filter(|_| core_backup(backup))
    else {
        return Ok(());
    };
    lock_account(conn, account).await?;
    let active = active_series(conn, account).await?;
    if active
        .as_ref()
        .is_none_or(|series| series == &backup.series_id)
        && !live_refs(conn, account)
            .await?
            .is_subset(&core_refs(&backup.contents))
    {
        return Err(conflict(
            arkret_wire::ReasonCode::BACKUP_OMITS_IN_USE_SECRET,
        ));
    }
    let current_index =
        serde_json::to_value(&backup.contents).map_err(PersistenceError::database)?;
    let reused = sql_query("SELECT EXISTS(SELECT 1 FROM key_backup_identities i CROSS JOIN LATERAL jsonb_array_elements(i.core_secret_index) AS prior_item CROSS JOIN LATERAL jsonb_array_elements($2::jsonb) AS incoming WHERE i.actor_id=$1 AND prior_item->>'secret_key'=incoming->>'secret_key' AND incoming ? 'key_ref' AND prior_item ? 'key_ref' AND prior_item->>'key_ref'<>incoming->>'key_ref') AS present")
        .bind::<Text,_>(backup.actor_id.to_string()).bind::<Jsonb,_>(current_index)
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if reused {
        return Err(conflict(
            arkret_wire::ReasonCode::SECRET_ID_REUSED_FOR_DIFFERENT_KEY,
        ));
    }
    Ok(())
}

/// Gate C, evaluated before ordinary or challenge-authorized removal.
pub(crate) async fn guard_delete(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> PersistenceResult<()> {
    let Some(account) = backup
        .actor_id
        .as_account_id()
        .filter(|_| core_backup(backup))
    else {
        return Ok(());
    };
    let policy = lock_account(conn, account).await?;
    let live = live_refs(conn, account).await?;
    if live.is_empty() {
        return Ok(());
    }
    let slots = mandatory_slots(conn, account, policy.as_ref()).await?;
    check_delete_coverage(slots.as_ref(), &backup.backup_id, &live)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::sql_types;

    #[test]
    fn mandatory_slot_coverage_checks_each_latest_head_and_predecessor() {
        let older = arkret_models_crypto::core_item_key_ref_mls_account_secret(&[1; 32]);
        let newer = arkret_models_crypto::core_item_key_ref_mls_account_secret(&[2; 32]);
        let packet = |refs: &[&Sha256Digest]| {
            CorePacket {
            backup_id: arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7())).unwrap(),
            contents: refs.iter().enumerate().map(|(index, reference)| serde_json::from_value(json!({"item_kind":"mls_account_secret","secret_key":format!("core.{index}"),"key_ref":reference})).unwrap()).collect(),
            recipient_kind: KeyBackupRecipientMethod::RecoveryPublicKey,
            recipient_key_ref: None,
            recovery_policy_ref: None,
            hpke_suite: None,
        }
        };
        check_write_coverage(None, &older).unwrap();
        let mut slots = BTreeMap::new();
        assert!(check_write_coverage(Some(&slots), &older).is_err());
        let first = packet(&[&older, &newer]);
        let first_id = first.backup_id.clone();
        slots.insert("slot-a".to_owned(), vec![first, packet(&[&older])]);
        slots.insert("slot-b".to_owned(), vec![packet(&[&older])]);
        check_write_coverage(Some(&slots), &older).unwrap();
        assert_eq!(
            check_write_coverage(Some(&slots), &newer)
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::AccountDataKeyNotBackedUp)
        );
        slots
            .get_mut("slot-b")
            .unwrap()
            .insert(0, packet(&[&older, &newer]));
        check_write_coverage(Some(&slots), &newer).unwrap();
        assert_eq!(
            check_delete_coverage(
                Some(&slots),
                &first_id,
                &BTreeSet::from([older.clone(), newer.clone()])
            )
            .unwrap_err()
            .conflict_code(),
            Some(coland_storage::ConflictCode::BackupDeleteBreaksLiveKeyCoverage)
        );
        check_delete_coverage(Some(&slots), &first_id, &BTreeSet::from([older])).unwrap();
        check_delete_coverage(Some(&slots), &first_id, &BTreeSet::new()).unwrap();
    }

    #[tokio::test]
    async fn core_coverage_preserves_live_refs_and_immutable_secret_id() {
        let db = crate::test_database::TestDatabase::lease().await;
        let pool = db.pool();
        let mut conn = crate::pg_conn(&pool).await.unwrap();
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/key-backup-hardening-fixture.json",
        )
        .unwrap();
        let mut backup: KeyBackup =
            serde_json::from_value(fixture["cases"][1]["envelope"].clone()).unwrap();
        backup.encryption.recipient_method = KeyBackupRecipientMethod::PassphraseKdf;
        let account = backup.actor_id.as_account_id().unwrap().clone();
        let reference = arkret_models_crypto::core_item_key_ref_mls_account_secret(&[1; 32]);
        let second = arkret_models_crypto::core_item_key_ref_mls_account_secret(&[2; 32]);
        let index = |id: &str, key_ref: &Sha256Digest| {
            serde_json::from_value(
                json!({"item_kind":"mls_account_secret","secret_key":id,"key_ref":key_ref}),
            )
            .unwrap()
        };
        backup.contents = vec![index("core.1", &reference)];
        let key = arkret_wire::AccountDataKey::ACCOUNT_BLOCKLIST;
        let value = json!({"key_ref": reference});
        sql_query(
            "INSERT INTO account_datas(id,actor_id,account_data_key,payload) VALUES($1,$2,$3,$4)",
        )
        .bind::<sql_types::Uuid, _>(uuid::Uuid::now_v7())
        .bind::<Text, _>(backup.actor_id.to_string())
        .bind::<Text, _>(key)
        .bind::<Jsonb, _>(&value)
        .execute(&mut conn)
        .await
        .unwrap();
        guard_account_data_write(&mut conn, &account, key, &value, false)
            .await
            .unwrap();
        guard_put(&mut conn, &backup).await.unwrap();
        let mut changed = backup.clone();
        changed.contents = vec![index("core.2", &second)];
        assert_eq!(
            guard_put(&mut conn, &changed)
                .await
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::BackupOmitsInUseSecret)
        );
        let digest = format!("sha256:{}", "a".repeat(64));
        sql_query("INSERT INTO key_backup_identities(id,actor_id,series_id,series_sequence,envelope_digest,signing_payload_digest,content_index,core_secret_index,writer_admission,deleted_at) VALUES($1,$2,$3,0,$4,$4,'[]'::jsonb,$5,'{}'::jsonb,now())")
            .bind::<sql_types::Uuid,_>(uuid::Uuid::now_v7()).bind::<Text,_>(backup.actor_id.to_string()).bind::<Text,_>(backup.series_id.as_str()).bind::<Text,_>(&digest).bind::<Jsonb,_>(json!(backup.contents)).execute(&mut conn).await.unwrap();
        changed.contents = vec![index("core.1", &second), index("core.2", &reference)];
        assert_eq!(
            guard_put(&mut conn, &changed)
                .await
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::SecretIdReusedForDifferentKey)
        );
        // A physical deletion never needs recovery coverage; it also removes
        // the old commitment from subsequent backup admission.
        guard_account_data_write(&mut conn, &account, key, &Value::Null, true)
            .await
            .unwrap();
        sql_query(
            "UPDATE account_datas SET tombstone=true WHERE actor_id=$1 AND account_data_key=$2",
        )
        .bind::<Text, _>(backup.actor_id.to_string())
        .bind::<Text, _>(key)
        .execute(&mut conn)
        .await
        .unwrap();
        changed.contents = vec![index("core.2", &second)];
        guard_put(&mut conn, &changed).await.unwrap();
    }
}

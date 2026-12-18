//! Only a verified owner device can discover a private deposit and follow it
//! into its active series. Keep the cursor order of the bounded inventory page.
use arkret_models_crypto::{BackupActiveSeriesState, KeyBackupSummary, SecretStorageContentIndex};
use arkret_wire::{AccountId, ActorId, BackupId, DeviceId};
use coland_storage::KeyBackupListPage;

use super::*;

pub(super) async fn project(
    conn: &mut crate::AsyncPgConnection,
    account: &AccountId,
    device: &DeviceId,
    active: &BackupActiveSeriesState,
    page: &mut KeyBackupListPage,
) -> PersistenceResult<()> {
    let owner = ActorId::account(account.clone());
    let mut size = 0;
    for (position, value) in page.payloads.iter_mut().enumerate() {
        if value["backup_kind"] == "secret_storage" && value.get("device_id").is_none() {
            let mut summary: KeyBackupSummary =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            if summary.actor_id != owner {
                return Err(PersistenceError::SchemaViolation(
                    "backup list owner differs".into(),
                ));
            }
            let source=sql_query("SELECT content_index AS payload FROM key_backup_identities
                WHERE id=$1 AND actor_id=$2 AND deleted_at IS NULL AND writer_admission ? 'agent_method' AND writer_admission ? 'subject' FOR SHARE")
                .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(summary.backup_id.as_str()))
                .bind::<Text,_>(owner.to_string())
                .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if let Some(row) = source {
                let [item]: [SecretStorageContentIndex; 1] =
                    serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
                match Box::pin(crate::key_backup_history::require_private_item_access(
                    conn, account, device, &item,
                ))
                .await
                {
                    Ok(()) => {
                        if let Some(series) = active.secret_storage.series_id() {
                            summary.replaced_by_backup_id =
                                replacement(conn, &owner, series.as_str(), &item).await?;
                        }
                        summary.contents = vec![item];
                        *value =
                            serde_json::to_value(summary).map_err(PersistenceError::database)?;
                    }
                    Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        size += serde_json::to_vec(value)
            .map_err(PersistenceError::database)?
            .len()
            + 1;
        if size > 900_000 {
            page.payloads.truncate(position);
            page.byte_limited = true;
            break;
        }
    }
    Ok(())
}

async fn replacement(
    conn: &mut crate::AsyncPgConnection,
    owner: &ActorId,
    series: &str,
    item: &SecretStorageContentIndex,
) -> PersistenceResult<Option<BackupId>> {
    let row=sql_query("SELECT b.payload->'backup_id' AS payload FROM key_backup_identities i JOIN key_backups b USING(id)
        WHERE i.actor_id=$1 AND b.actor_id=i.actor_id AND i.series_id=$2 AND i.content_index=$3
          AND i.deleted_at IS NULL AND i.writer_admission ? 'signer_device'
        ORDER BY i.series_sequence DESC LIMIT 1 FOR SHARE OF b,i")
        .bind::<Text,_>(owner.to_string()).bind::<Text,_>(series).bind::<Jsonb,_>(serde_json::json!([item]))
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: BackupId = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    let backup = crate::content_root_packages::read_retained_envelope(conn, &id).await?;
    if &backup.actor_id != owner
        || backup.signature_proof.device_id.is_none()
        || backup.series_id.as_str() != series
        || backup.contents.as_slice() != std::slice::from_ref(item)
        || backup
            .expires_at
            .flatten()
            .is_some_and(|t| t <= arkret_canonical::Timestamp::now())
    {
        return Ok(None);
    }
    match crate::key_backup_history::recipient(conn, &backup).await {
        Ok(t) if t > arkret_canonical::Timestamp::now() => Ok(Some(id)),
        Ok(_) | Err(PersistenceError::Conflict(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

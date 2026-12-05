//! Freeze the private cleanup preimage from native results in inventory order.
use std::collections::{BTreeMap, BTreeSet};

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentCleanupInventory, ContentCoveragePage, ContentRecoveryInventory, ContentScopeCleanup,
};
use arkret_wire::{ActorId, BackupId, BlobRef, EventId, Hash, ScopeRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Binary, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(reason: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: recovery cleanup {reason}"))
}

async fn results(
    conn: &mut AsyncPgConnection,
    inv: &ContentRecoveryInventory,
) -> PersistenceResult<Option<ContentCleanupInventory>> {
    let rows = sql_query("SELECT jsonb_build_array(scope_key,scope_cleanup) AS payload FROM content_recovery_scope_results WHERE authorization_event_ref=$1 FOR SHARE")
        .bind::<Text,_>(inv.authorization_event_ref.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut scope_results = BTreeMap::<String, ContentScopeCleanup>::new();
    for row in rows {
        let (key, result) = serde_json::from_value(row.payload).map_err(invalid)?;
        scope_results.insert(key, result);
    }
    let mut ordered = Vec::new();
    for entry in &inv.entries {
        let key = crate::mls_group_current_states::scope_key(&entry.effective_scope)?;
        let Some(result) = scope_results.remove(&key) else {
            return Ok(None);
        };
        super::recovery_scope_cleanup::verify_retained(conn, inv, &result).await?;
        ordered.push(result);
    }
    if !scope_results.is_empty() {
        return Err(invalid("extra result outside the inventory"));
    }
    let cleanup = ContentCleanupInventory {
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inv)
            .map_err(invalid)?,
        scope_cleanups: ordered,
    };
    cleanup
        .validate_for_inventory(inv, &cleanup.inventory_digest)
        .map_err(invalid)?;
    Ok(Some(cleanup))
}

#[derive(diesel::QueryableByName)]
struct Document {
    #[diesel(sql_type=Binary)]
    canonical_bytes: Vec<u8>,
    #[diesel(sql_type=Text)]
    cleanup_digest: String,
}

pub(super) async fn read(
    conn: &mut AsyncPgConnection,
    inv: &ContentRecoveryInventory,
    reference: &BlobRef,
) -> PersistenceResult<Option<Vec<u8>>> {
    let doc = sql_query("SELECT d.canonical_bytes,d.cleanup_digest FROM content_recovery_cleanup_blobs d JOIN blobs b ON b.id=d.blob_ref WHERE d.authorization_event_ref=$1 AND d.blob_ref=$2 AND b.storage_backend='recovery_inventory' AND b.storage_key=$1 AND b.visibility='device_bound' AND NOT b.redacted AND NOT b.legal_hold FOR SHARE OF d,b")
        .bind::<Text,_>(inv.authorization_event_ref.as_str()).bind::<Text,_>(reference.as_str())
        .get_result::<Document>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(doc) = doc else {
        return Ok(None);
    };
    let cleanup: ContentCleanupInventory =
        serde_json::from_slice(&doc.canonical_bytes).map_err(invalid)?;
    if arkret_crypto::content_history::recovery_cleanup_digest(inv, &cleanup)
        .map_err(invalid)?
        .as_str()
        != doc.cleanup_digest
        || arkret_canonical::canonical_json_bytes(&cleanup).map_err(invalid)? != doc.canonical_bytes
        || reference.as_str()
            != format!(
                "ak:blob:sha256:{}",
                arkret_canonical::sha256_hex(&doc.canonical_bytes)
            )
    {
        return Err(invalid("stored cleanup digest or canonical bytes differ"));
    }
    Ok(Some(doc.canonical_bytes))
}

/// The caller holds the episode lock. Every result belongs to this exact
/// authorization and was committed by its own winning native transaction.
pub(super) async fn publish(
    conn: &mut AsyncPgConnection,
    inv: &ContentRecoveryInventory,
) -> PersistenceResult<Option<(ContentCleanupInventory, BlobRef, Hash)>> {
    let Some(cleanup) = results(conn, inv).await? else {
        return Ok(None);
    };
    let digest =
        arkret_crypto::content_history::recovery_cleanup_digest(inv, &cleanup).map_err(invalid)?;
    let bytes = arkret_canonical::canonical_json_bytes(&cleanup).map_err(invalid)?;
    let sha = arkret_canonical::sha256_hex(&bytes);
    let reference = BlobRef::new(format!("ak:blob:sha256:{sha}")).map_err(invalid)?;
    if let Some(existing) = read(conn, inv, &reference).await? {
        if existing != bytes {
            return Err(invalid("different retained cleanup"));
        }
    } else {
        let inserted=sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,visibility) VALUES($1,$2,'application/json',$3,$4,'recovery_inventory',$5,'device_bound') ON CONFLICT DO NOTHING")
            .bind::<Text,_>(reference.as_str()).bind::<Text,_>(&sha).bind::<Text,_>(inv.actor_id.to_string()).bind::<BigInt,_>(i64::try_from(bytes.len()).map_err(invalid)?)
            .bind::<Text,_>(inv.authorization_event_ref.as_str()).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if inserted != 1 {
            return Err(invalid("address already reserved outside this episode"));
        }
        sql_query("INSERT INTO content_recovery_cleanup_blobs(blob_ref,authorization_event_ref,cleanup_digest,canonical_bytes) VALUES($1,$2,$3,$4)")
            .bind::<Text,_>(reference.as_str()).bind::<Text,_>(inv.authorization_event_ref.as_str()).bind::<Text,_>(digest.as_str()).bind::<Binary,_>(&bytes)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    Ok(Some((cleanup, reference, digest)))
}

async fn roots(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    scope: &ScopeRef,
    wanted: BTreeSet<&Hash>,
    ids: &[BackupId],
    winner: Option<&EventId>,
) -> PersistenceResult<()> {
    let mut found = BTreeSet::new();
    for id in ids {
        let index = crate::content_root_packages::original_index_in_connection(conn, id).await?;
        if !index.covers_personal_scope(actor, scope) {
            return Err(invalid("backup belongs to another subject"));
        }
        for (root, context) in &index.roots {
            if !wanted.contains(root)
                || &context.effective_scope != scope
                || winner.is_some_and(|id| id != &context.group_state_ref)
            {
                continue;
            }
            let (_, until) = crate::content_root_packages::current_root_in_connection(
                conn,
                &index.actor,
                root,
                context,
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
            if until <= chrono::Utc::now() {
                return Err(invalid("last sufficient root expired"));
            }
            found.insert(root.clone());
        }
    }
    if found.iter().collect::<BTreeSet<_>>() != wanted {
        return Err(invalid("missing sufficient root package"));
    }
    Ok(())
}

pub(super) async fn confirm(
    conn: &mut AsyncPgConnection,
    inv: &ContentRecoveryInventory,
    cleanup_reference: Option<&BlobRef>,
    cleanup_digest: Option<&Hash>,
    pages: &[ContentCoveragePage],
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    let Some((cleanup, reference, digest)) = publish(conn, inv).await? else {
        return Err(invalid("unsettled inventory"));
    };
    if cleanup_reference != Some(&reference) || cleanup_digest != Some(&digest) {
        return Err(invalid("signed checkpoint identifies a different cleanup"));
    }
    for page in pages {
        let wanted = page.entries.iter().flat_map(|e| &e.root_refs).collect();
        roots(
            conn,
            &inv.actor_id,
            &page.effective_scope,
            wanted,
            &page.backup_refs,
            None,
        )
        .await?;
        let blobs: BTreeSet<_> = page
            .entries
            .iter()
            .flat_map(|e| e.blob_refs.iter().map(ToString::to_string))
            .collect();
        if !blobs.is_empty() {
            let expected = blobs.len();
            let ids = blobs.into_iter().collect::<Vec<_>>();
            let rows = sql_query("SELECT to_jsonb(id) AS payload FROM blobs WHERE id=ANY($1) AND NOT redacted AND NOT legal_hold FOR SHARE")
                .bind::<diesel::sql_types::Array<Text>,_>(&ids).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            if rows.len() != expected {
                return Err(invalid("missing protected Blob"));
            }
        }
    }
    for item in &cleanup.scope_cleanups {
        match item {
            // publish() already replays the original qualified retirement receipt.
            ContentScopeCleanup::Removed { .. } | ContentScopeCleanup::Terminated { .. } => {}
            ContentScopeCleanup::Rekeyed {
                effective_scope,
                winning_commit,
                root_refs,
                backup_refs,
                ..
            } => {
                let (event, commit) = super::content_recovery_source::original_in_scope(
                    conn,
                    &winning_commit.event_id,
                    effective_scope,
                )
                .await?;
                let payload = event.as_mls_commit().map_err(invalid)?;
                if commit.commit_id != winning_commit.commit_id
                    || commit.stream_ref != winning_commit.stream_ref
                    || commit.stream_position != winning_commit.stream_position
                    || payload.recovery_binding().is_none_or(|b| {
                        b.authorization_event_ref != inv.authorization_event_ref
                            || b.replacement != inv.replacement
                    })
                {
                    return Err(invalid(
                        "personal result differs from original winning Commit",
                    ));
                }
                roots(
                    conn,
                    &inv.actor_id,
                    effective_scope,
                    root_refs.iter().collect(),
                    backup_refs,
                    Some(&event.event_id),
                )
                .await?;
            }
        }
    }
    let updated=sql_query("UPDATE content_recovery_episodes SET security_completed_at=$2 WHERE authorization_event_ref=$1 AND state='prepared' AND security_completed_at IS NULL")
        .bind::<Text,_>(inv.authorization_event_ref.as_str()).bind::<diesel::sql_types::Timestamptz,_>(at)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(invalid("episode changed during confirmation"));
    }
    Ok(())
}

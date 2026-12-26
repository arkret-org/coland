//! Episode deletion cascades to the inventory bytes. Lock both kinds of Blob
//! before allowing any cascade, in the same transaction as the signed result.
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Array, Bool, Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use horme::RunQueryDsl as _;

use super::{AsyncPgConnection, unproved};

#[derive(QueryableByName)]
struct Episode {
    #[diesel(sql_type = Text)]
    authorization_event_ref: String,
    #[diesel(sql_type = Nullable<Text>)]
    inventory_blob_ref: Option<String>,
    #[diesel(sql_type = Bool)]
    bound: bool,
}

#[derive(QueryableByName)]
struct RecoveryBlob {
    #[diesel(sql_type = Text)]
    blob_ref: String,
    #[diesel(sql_type = Bool)]
    bound: bool,
    #[diesel(sql_type = Bool)]
    legal_hold: bool,
}

pub(super) async fn purge(
    conn: &mut AsyncPgConnection,
    actor_json: &serde_json::Value,
    actor: &str,
) -> PersistenceResult<()> {
    // The Account is already locked. Each parent UPDATE lock also fences new
    // child FK references before the next statement acquires its snapshot.
    let episodes = sql_query(
        "SELECT e.authorization_event_ref,e.inventory_blob_ref,
            (e.replacement->'actor_id'=e.actor_id
             AND e.replacement->>'authorization_event_id'=e.authorization_event_ref
             AND e.pcr_cut->>'event_id'=e.authorization_event_ref
             AND (e.transaction_id IS NULL OR
                 (t.principal_id=e.actor_id#>>'{account_id,principal_id}'
                  AND t.station_id=e.actor_id#>>'{account_id,station_id}'))) IS TRUE AS bound
         FROM content_recovery_episodes e
         LEFT JOIN security_transactions t ON t.id=e.transaction_id
         WHERE e.actor_id=$1 ORDER BY e.authorization_event_ref FOR UPDATE OF e",
    )
    .bind::<Jsonb, _>(actor_json)
    .load::<Episode>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if episodes.iter().any(|episode| !episode.bound) {
        return Err(unproved("recovery episode owner or authorization differs"));
    }
    let refs: Vec<_> = episodes
        .iter()
        .map(|e| &e.authorization_event_ref)
        .collect();
    let mut addresses = Vec::new();
    for table in [
        "content_recovery_inventory_blobs",
        "content_recovery_cleanup_blobs",
    ] {
        let blobs = sql_query(format!(
            "SELECT d.blob_ref,b.legal_hold,
                (b.storage_backend='recovery_inventory' AND b.storage_key=d.authorization_event_ref
                 AND b.visibility='device_bound' AND b.uploaded_by=$2) AS bound
             FROM {table} d JOIN blobs b ON b.id=d.blob_ref
             WHERE d.authorization_event_ref=ANY($1)
             ORDER BY d.authorization_event_ref FOR UPDATE OF d,b"
        ))
        .bind::<Array<Text>, _>(&refs)
        .bind::<Text, _>(actor)
        .load::<RecoveryBlob>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if blobs.iter().any(|blob| !blob.bound) {
            return Err(unproved("recovery Blob ownership is unproved"));
        }
        if blobs.iter().any(|blob| blob.legal_hold) {
            // The local veto supplies neither a signed hold nor a release.
            // Leave the durable intent pending without invoking the signer.
            return Err(unproved("recovery Blob is protected by legal hold"));
        }
        if table == "content_recovery_inventory_blobs"
            && blobs.iter().map(|b| &b.blob_ref).ne(episodes
                .iter()
                .filter_map(|e| e.inventory_blob_ref.as_ref()))
        {
            return Err(unproved(
                "recovery inventory differs from its prepared episode",
            ));
        }
        addresses.extend(blobs.into_iter().map(|blob| blob.blob_ref));
    }
    // A reserved address without its native bytes cannot prove ownership
    // through the episode. Do not guess which private data it represents.
    let orphan = sql_query(
        "SELECT EXISTS(SELECT 1 FROM blobs WHERE storage_backend='recovery_inventory'
         AND uploaded_by=$1 AND NOT (id=ANY($2))) AS present",
    )
    .bind::<Text, _>(actor)
    .bind::<Array<Text>, _>(&addresses)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if orphan.present {
        return Err(unproved("recovery Blob lacks its native episode"));
    }
    if refs.is_empty() {
        return Ok(());
    }

    // Only private adjuncts are removed. Signed Recovery R/C and accepted PCR
    // originals stay intact. Scope results and inventory cascade via episode.
    for statement in [
        "DELETE FROM content_recovery_census_sources WHERE authorization_event_ref=ANY($1)",
        "DELETE FROM content_recovery_endpoint_sets WHERE authorization_event_ref=ANY($1)",
        "DELETE FROM content_recovery_cleanup_blobs WHERE authorization_event_ref=ANY($1)",
    ] {
        sql_query(statement)
            .bind::<Array<Text>, _>(&refs)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    let removed = sql_query("DELETE FROM content_recovery_episodes WHERE authorization_event_ref=ANY($1) AND actor_id=$2")
        .bind::<Array<Text>, _>(&refs)
        .bind::<Jsonb, _>(actor_json)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if removed != refs.len() {
        return Err(unproved("recovery episode set changed"));
    }
    let removed = sql_query("DELETE FROM blobs WHERE id=ANY($1) AND storage_backend='recovery_inventory' AND uploaded_by=$2 AND NOT legal_hold")
        .bind::<Array<Text>, _>(&addresses)
        .bind::<Text, _>(actor)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if removed != addresses.len() {
        return Err(unproved("recovery Blob set changed"));
    }
    Ok(())
}

//! Check the signed inventory against the independently accepted RFC tree at its basis.
use arkret_models_crypto::ContentRecoveryScopeCleanupAuthorization;
use coland_storage::{
    MlsGroupCurrentRecord, PersistenceError, PersistenceResult, RecoveryInventoryPublicMaterial,
};
use diesel::sql_query;
use diesel::sql_types::{Binary, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use super::super::super::content_recovery_source::original_in_scope;
use super::super::super::recovery_inventory::{public_material, publication_refs, verified_leaves};
use super::unavailable;
use crate::AsyncPgConnection;

#[derive(diesel::QueryableByName)]
struct Retained {
    #[diesel(sql_type=Binary)]
    basis_public_state: Vec<u8>,
}

pub(super) async fn verify(
    conn: &mut AsyncPgConnection,
    auth: &ContentRecoveryScopeCleanupAuthorization,
    group: &MlsGroupCurrentRecord,
    material: Option<&dyn RecoveryInventoryPublicMaterial>,
) -> PersistenceResult<Vec<u8>> {
    let entry = &auth.inventory_entry;
    let scope = &entry.effective_scope;
    let actor = &auth.replacement.actor_id;
    let group_id = scope.canonical_mls_group_id().map_err(unavailable)?;
    let (basis, _) = original_in_scope(conn, &entry.base_group_state_ref, scope).await?;
    let (info, tree) = publication_refs(&basis)?;
    let stored=sql_query("SELECT basis_public_state FROM content_recovery_cleanup_intents
        WHERE custodian='governor' AND effective_scope=$1 AND genesis_event_ref=$2
          AND inventory_entry->>'base_group_state_ref'=$3 AND basis_public_state IS NOT NULL LIMIT 1")
        .bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(entry.genesis_event_ref.as_str())
        .bind::<Text,_>(entry.base_group_state_ref.as_str()).get_result::<Retained>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?;
    let state = if let Some(held) = stored {
        held.basis_public_state
    } else if group.value.current_mls_commit_event_ref == entry.base_group_state_ref {
        group.public_state.clone()
    } else {
        let store = material.ok_or_else(|| unavailable("missing historical publication reader"))?;
        let limit=arkret_models_collaboration::mls_group_state_material::MLS_GROUP_STATE_MATERIAL_MAX_RESPONSE_BYTES as usize;
        let info = public_material(conn, store, scope.realm_id(), &info, limit)
            .await?
            .ok_or_else(|| unavailable("missing historical GroupInfo"))?;
        let tree = public_material(
            conn,
            store,
            scope.realm_id(),
            &tree,
            limit.saturating_sub(info.len()),
        )
        .await?
        .ok_or_else(|| unavailable("missing historical RatchetTree"))?;
        arkret_mls::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            group_id.as_str(),
            entry.epoch,
        )
        .and_then(|tracker| tracker.export_state())
        .map_err(unavailable)?
    };
    let tracker =
        arkret_mls::MlsPublicGroupTracker::restore(&state, group_id.as_str(), entry.epoch)
            .map_err(unavailable)?;
    let leaves = verified_leaves(&tracker, &tree)?;
    let occupied: Vec<_> = leaves
        .iter()
        .filter(|leaf| &leaf.actor_id == actor)
        .collect();
    if occupied.len() != entry.old_leaves.len()
        || !entry.old_leaves.iter().all(|old| {
            old.endpoint.actor_id == *actor
                && occupied.iter().any(|leaf| {
                    leaf.leaf_index == old.leaf_index
                        && leaf.signature_key.as_str() == old.endpoint.signature_key_base64url
                })
        })
    {
        return Err(unavailable(
            "inventory leaves differ from the accepted RFC tree at the original basis",
        ));
    }
    Ok(state)
}

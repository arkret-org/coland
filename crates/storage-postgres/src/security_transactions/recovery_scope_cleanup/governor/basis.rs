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
    let (basis, _) =
        original_in_scope(conn, &group.value.current_mls_commit_event_ref, scope).await?;
    let (_info, tree) = publication_refs(&basis)?;
    let state = group.public_state.clone();
    let tracker =
        arkret_mls::MlsPublicGroupTracker::restore(&state, group_id.as_str(), group.value.epoch)
            .map_err(unavailable)?;
    let leaves = verified_leaves(&tracker, &tree)?;
    let occupied: Vec<_> = leaves
        .iter()
        .filter(|leaf| &leaf.actor_id == actor)
        .collect();
    if occupied.is_empty() {
        return Err(unavailable(
            "inventory leaves differ from the accepted RFC tree at the original basis",
        ));
    }
    Ok(state)
}

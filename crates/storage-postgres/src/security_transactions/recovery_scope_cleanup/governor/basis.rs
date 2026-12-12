//! Verify the accepted public basis even if the recovering actor has no current leaf.
use arkret_models_crypto::ContentRecoveryScopeCleanupAuthorization;
use coland_storage::{MlsGroupCurrentRecord, PersistenceResult};

use super::super::super::content_recovery_source::original_in_scope;
use super::super::super::recovery_inventory::{publication_refs, verified_leaves};
use super::unavailable;
use crate::AsyncPgConnection;

pub(super) async fn verify(
    conn: &mut AsyncPgConnection,
    auth: &ContentRecoveryScopeCleanupAuthorization,
    group: &MlsGroupCurrentRecord,
) -> PersistenceResult<Vec<u8>> {
    let entry = &auth.inventory_entry;
    let scope = &entry.effective_scope;
    if group.value.effective_scope != *scope
        || group.value.genesis_event_ref != entry.genesis_event_ref
    {
        return Err(unavailable("cleanup does not name the governed chat group"));
    }
    let group_id = scope.canonical_mls_group_id().map_err(unavailable)?;
    let (basis, _) =
        original_in_scope(conn, &group.value.current_mls_commit_event_ref, scope).await?;
    let (_, tree) = publication_refs(&basis)?;
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        group_id.as_str(),
        group.value.epoch,
    )
    .map_err(unavailable)?;
    verified_leaves(&tracker, &tree)?;
    Ok(group.public_state.clone())
}

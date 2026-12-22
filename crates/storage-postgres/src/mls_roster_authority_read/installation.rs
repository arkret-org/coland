//! Resolve occupied leaves from the exact accepted public tree.
use super::*;

#[derive(QueryableByName)]
struct Material {
    #[diesel(sql_type=Binary)]
    info: Vec<u8>,
    #[diesel(sql_type=Binary)]
    tree: Vec<u8>,
}
pub(crate) async fn accepted_public_leaves(
    conn: &mut AsyncPgConnection,
    target: &arkret_wire::Event,
    epoch: u64,
) -> PersistenceResult<Option<(arkret_wire::BlobRef, Vec<arkret_mls::MlsPublicEndpointLeaf>)>> {
    use arkret_event_draft::EventPayloadExt as _;
    let (info_ref, tree_ref) = match target.kind {
        EventKind::MlsGenesis if epoch == 0 => {
            let Ok(genesis) = target.as_mls_genesis() else {
                return Ok(None);
            };
            (genesis.group_info_ref, genesis.ratchet_tree_ref)
        }
        EventKind::MlsCommit => {
            let Ok(payload) = target.as_mls_commit() else {
                return Ok(None);
            };
            if payload.next_epoch() != epoch {
                return Ok(None);
            }
            (
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Ok(None),
    };
    let Some(bytes)=sql_query("SELECT a.mls_public_bytes AS info,b.mls_public_bytes AS tree FROM blobs a,blobs b WHERE a.id=$1 AND b.id=$2 AND NOT a.redacted AND NOT b.redacted AND a.mls_public_bytes IS NOT NULL AND b.mls_public_bytes IS NOT NULL")
            .bind::<Text,_>(info_ref.as_str()).bind::<Text,_>(tree_ref.as_str())
            .get_result::<Material>(&mut *conn).await.optional().map_err(PersistenceError::database)? else{return Ok(None)};
    if !info_ref.matches_bytes(&bytes.info) || !tree_ref.matches_bytes(&bytes.tree) {
        return Ok(None);
    }
    let Ok(tracker) = arkret_mls::MlsPublicGroupTracker::from_accepted_external(
        &bytes.info,
        &bytes.tree,
        target
            .scope_ref
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
        epoch,
    ) else {
        return Ok(None);
    };
    let Ok(leaves) = tracker.leaves() else {
        return Ok(None);
    };
    Ok(Some((tree_ref, leaves)))
}

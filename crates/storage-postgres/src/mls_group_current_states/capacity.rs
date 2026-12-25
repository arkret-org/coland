//! Reserve a one-step removal against the exact locked previous group.
//! All route limits apply independently. Ingress checks the complete JCS
//! request (including the forwarding dictionary) and HTTP content.
use arkret_mls::{
    MlsCleanupCut, MlsPublicGroupTracker, MlsRemovalSkeleton, MlsRouteBound, MlsSubmissionBytes,
};
use coland_storage::MlsStateInstallation;

use super::*;

fn cut(group: &MlsPublicGroupTracker) -> PersistenceResult<MlsCleanupCut> {
    let context = group
        .group_context_bytes()
        .map_err(failed_precondition)?
        .len() as u64;
    let largest_leaf = group
        .largest_occupied_leaf_bytes()
        .map_err(failed_precondition)?;
    let mut largest = 0;
    for leaf in group.leaves().map_err(failed_precondition)? {
        largest = largest.max(
            arkret_canonical::canonical_json_bytes(&leaf.actor_id)
                .map_err(failed_precondition)?
                .len() as u64,
        );
    }
    // The verified leaf includes its credential, capabilities and extensions.
    // Reserve the maximum parent hash and long vector prefixes on refresh.
    let replacement_leaf = largest_leaf.saturating_add(128);
    // Context retains its extensions. Allow long epoch, counter and base
    // encodings, full hashes and signatures, and a fresh external public key.
    let refreshed = context.saturating_add(1024);
    let handshake = refreshed.saturating_add(replacement_leaf);
    let event = largest
        .saturating_mul(6)
        .saturating_add(context)
        .saturating_add(8192);
    let mib = MlsSubmissionBytes::LIMITS.event;
    let skeleton = MlsRemovalSkeleton {
        handshake,
        replacement_leaf,
        group_info: refreshed,
        embeds_tree: true,
        event,
        self_outer: MlsRouteBound::Bytes(mib),
        peer_outer: MlsRouteBound::Bytes(
            arkret_models_kernel::authority_commit::MLS_CLEANUP_OUTER_MAX_BYTES as u64,
        ),
    };
    group.cleanup_cut(skeleton).map_err(failed_precondition)
}

pub(crate) fn reserve(
    event: &arkret_wire::Event,
    installation: &MlsStateInstallation,
    current: Option<&MlsGroupCurrentRecord>,
    successor: u64,
) -> PersistenceResult<()> {
    let [info, tree] = installation.public_blobs.as_slice() else {
        return Err(failed_precondition("missing MLS publication"));
    };
    let actual = MlsSubmissionBytes {
        event: arkret_canonical::canonical_json_bytes(event)
            .map_err(failed_precondition)?
            .len() as u64,
        group_info: info.bytes.len() as u64,
        tree: tree.bytes.len() as u64,
        self_json: 0,
        peer_json: 0,
        self_content: 0,
        peer_content: 0,
    };
    actual
        .check_actual()
        .map_err(|e| PersistenceError::Conflict(format!("{e}: MLS public material")))?;
    let group_id = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(failed_precondition)?;
    let installed = MlsPublicGroupTracker::restore(
        &installation.public_state,
        group_id.as_str(),
        installation.epoch,
    )
    .map_err(failed_precondition)?;
    let after = cut(&installed)?;
    let before = if let Some(old) = current {
        let tracker =
            MlsPublicGroupTracker::restore(&old.public_state, group_id.as_str(), old.value.epoch)
                .map_err(failed_precondition)?;
        let before = cut(&tracker)?;
        let proposals = &installation.consumed_proposals;
        if successor == 0
            && after.occupied < before.occupied
            && proposals.iter().any(|p| p.proposal_type == 3)
            && proposals.iter().all(|p| matches!(p.proposal_type, 3 | 7))
            && proposals.iter().filter(|p| p.proposal_type == 7).count() == 1
        {
            return Ok(());
        }
        Some(before)
    } else {
        None
    };
    after
        .admit(
            before,
            actual,
            (successor > 0).then_some((successor, after.all_submitters)),
        )
        .map_err(failed_precondition)
}

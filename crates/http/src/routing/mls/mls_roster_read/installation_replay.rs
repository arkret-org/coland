//! Reconstruct an independently held public RFC history at the Account Station.
use std::collections::BTreeMap;

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody;
use arkret_models_kernel::mls_roster_authority::{
    MlsRosterRecord, MlsSelfRosterAuthorityReadResponseBody,
};
use coland_storage::MlsRosterProjection;

use super::{AppError, AppState, MlsRosterAuthorityReadRequestBody, unavailable};

/// H obtains the held original commits and any available private allocation
/// preimages through native storage. The SDK independently replays the RFC
/// transitions and computes the exact source positions from these originals.
pub(super) async fn replay_history(
    state: &AppState,
    request: &MlsRosterAuthorityReadRequestBody,
    full: &[MlsSelfRosterAuthorityReadResponseBody],
) -> Result<Option<MlsRosterProjection>, AppError> {
    let manifest = &full.first().ok_or_else(unavailable)?.roster.manifest;
    let records: Vec<_> = full.iter().flat_map(|page| &page.roster.records).collect();
    let mut allocations = BTreeMap::new();
    for record in &records {
        let MlsRosterRecord::Add {
            claim_attestation, ..
        } = record
        else {
            continue;
        };
        if claim_attestation.leaf_allocation_digest.is_some()
            && claim_attestation.issuer_station_id == state.service_core_id()
        {
            if let Some(allocation) = state
                .authority_commits()
                .mls_roster_retained_allocation(claim_attestation)
                .await
                .map_err(|error| {
                    #[cfg(feature = "conformance-harness")]
                    tracing::warn!(stage = "retained_allocation", %error, "MLS replay source unavailable");
                    unavailable()
                })?
            {
                allocations.insert(
                    claim_attestation.claim_id.as_str().to_owned(),
                    allocation.predecessor,
                );
            }
        }
    }
    let mut commits = Vec::new();
    let mut previous = request.target_commit_event_ref.clone();
    for epoch in (1..=request.target_epoch).rev() {
        let Some(accepted) = state
            .authority_commits()
            .committed_event(&previous)
            .await
            .map_err(|_| unavailable())?
        else {
            return Ok(None);
        };
        if accepted.event.event_id != previous || accepted.commit.event_ref != previous {
            return Err(unavailable());
        }
        let payload = accepted.event.as_mls_commit().map_err(|_| unavailable())?;
        if payload.next_epoch() != epoch {
            return Err(unavailable());
        }
        previous = payload
            .governance_binding()
            .base_group_state_ref()
            .ok_or_else(unavailable)?
            .clone();
        commits.push(arkret_wire::CommittedEventFullView {
            event: accepted.event,
            commit: accepted.commit,
        });
    }
    if previous != request.genesis_event_ref {
        return Err(unavailable());
    }
    commits.reverse();
    let genesis_request =
        arkret_mls::roster_authority::mls_roster_genesis_material_request(request, manifest);
    let genesis = super::super::read_member_group_state_material(state, &genesis_request)
        .await
        .inspect_err(|error| {
            #[cfg(feature = "conformance-harness")]
            tracing::warn!(
                stage = "genesis_material",
                code = error.wire_code(),
                "MLS replay source unavailable"
            );
        })?;
    let target = if let Some(last) = commits.last() {
        let payload = last.event.as_mls_commit().map_err(|_| unavailable())?;
        let target_request = MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch: request.target_epoch,
            group_state_event_id: last.event.event_id.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: payload.group_info_ref().clone(),
            ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
            max_response_bytes: None,
        };
        super::super::read_member_group_state_material(state, &target_request)
            .await
            .inspect_err(|error| {
                #[cfg(feature = "conformance-harness")]
                tracing::warn!(
                    stage = "target_material",
                    code = error.wire_code(),
                    "MLS replay source unavailable"
                );
            })?
    } else {
        genesis.clone()
    };
    arkret_mls::roster_authority::replay_mls_roster_installation(
        request,
        manifest,
        &records,
        &commits,
        &genesis,
        &target,
        &allocations,
    )
    .map(|projection| {
        projection.map(|projection| MlsRosterProjection {
            governance_generation: projection.governance_generation,
            target_ratchet_tree_ref: projection.target_ratchet_tree_ref,
            sources: projection.sources,
        })
    })
    .map_err(|error| {
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(stage = "rfc_transition_replay", %error, "MLS replay source unavailable");
        unavailable()
    })
}

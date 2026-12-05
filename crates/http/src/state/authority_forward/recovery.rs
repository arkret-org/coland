//! Reproduce the recovery transition on the origin's accepted base before attesting.
use arkret_event_draft::EventPayloadExt as _;
use arkret_mls::{
    MlsGovernanceBindingPublicState, MlsPublicGroupTracker, MlsPublicHandshakeTransition,
};
use arkret_models_collaboration::authority_commit::MlsGroupStateMaterial;
use arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialRequestBody;
use arkret_wire::{DidCoreId, Event, EventKind, MlsCommitSubmission};
use coland_services::{ServiceError, ServiceResult};

use super::{AppState, temporarily_unavailable, wire_refusal};

fn schema(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::SchemaViolation(error.to_string())
}

pub(super) async fn verify_inline_transition(
    state: &AppState,
    governor: &DidCoreId,
    base: &Event,
    submission: &MlsCommitSubmission,
    public: &MlsGroupStateMaterial,
) -> ServiceResult<()> {
    let event = &submission.commit_event;
    let (info, tree) = public.decode_for_event(event).map_err(wire_refusal)?;
    let payload = event.as_mls_commit().map_err(wire_refusal)?;
    let recovery = payload
        .recovery_binding()
        .ok_or_else(|| schema("missing recovery binding"))?;
    let (group_info_ref, ratchet_tree_ref) = match base.kind {
        EventKind::MlsGenesis => {
            let original = base.as_mls_genesis().map_err(wire_refusal)?;
            (original.group_info_ref, original.ratchet_tree_ref)
        }
        EventKind::MlsCommit => {
            let original = base.as_mls_commit().map_err(wire_refusal)?;
            (
                original.group_info_ref().clone(),
                original.ratchet_tree_ref().clone(),
            )
        }
        _ => return Err(schema("recovery base is not an MLS group publication")),
    };
    let request = MlsGroupStateMaterialRequestBody {
        realm_id: base.realm_id.clone(),
        effective_scope: base.scope_ref.clone(),
        mls_group_id: base
            .scope_ref
            .canonical_mls_group_id()
            .map_err(wire_refusal)?,
        epoch: recovery.expected_epoch,
        group_state_event_id: base.event_id.clone(),
        caller_actor_id: None,
        target_commit_event_ref: None,
        target_epoch: None,
        group_info_ref,
        ratchet_tree_ref,
        max_response_bytes: None,
    };
    let response = crate::routing::mls::read_peer_group_state_material(state, governor, &request)
        .await
        .map_err(temporarily_unavailable)?;
    let old = response
        .validate_for_request(&request)
        .map_err(wire_refusal)?;
    let mut tracker = MlsPublicGroupTracker::from_accepted_external(
        &old.group_info_bytes,
        &old.ratchet_tree_bytes,
        request.mls_group_id.as_str(),
        request.epoch,
    )
    .map_err(schema)?;
    let wire = arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(schema)?;
    let binding = payload.governance_binding();
    if let Some(replacement_leaf) =
        tracker.leaves().map_err(schema)?.into_iter().find(|leaf| {
            leaf.signature_key.as_str() == recovery.replacement.signature_key_base64url
        })
    {
        let transition = tracker.process_public_handshake(&wire).map_err(schema)?;
        if !matches!(transition, MlsPublicHandshakeTransition::Commit { sender_leaf: Some(sender), .. }
            if sender == replacement_leaf && sender.actor_id == event.actor_id)
        {
            return Err(schema(
                "Member cleanup must be signed by the replacement leaf",
            ));
        }
        if &tracker.governance_binding().map_err(schema)? != binding {
            return Err(schema(
                "Member cleanup extension differs from signed recovery Commit",
            ));
        }
    } else {
        let cut = MlsGovernanceBindingPublicState::new(
            base.scope_ref.clone(),
            Some(base.event_id.clone()),
            request.epoch,
            binding.key_access_revision(),
        );
        tracker
            .process_recovery_external_commit(&wire, recovery, &cut, binding)
            .map_err(schema)?;
    }
    tracker.verify_publication(&info, &tree).map_err(schema)
}

//! Exact own submission results do not install a stream checkpoint.
use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_collaboration::governance::membership_invite::{
    MembershipPayload, MembershipPayloadState,
};
use arkret_wire::{Event, EventKind, GenesisGovernance, ScopeRef, StreamCommit};
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::{AppState, validate_recovery_caller, wire_refusal};
use crate::routing::realm_join::LocatedRealmAuthority;

pub(super) fn action(
    event: &Event,
    session: &SessionIdentityState,
) -> Option<MembershipPayloadState> {
    let producer = event.account_device_producer().ok()??;
    if session.human_device_id()? != producer.device_id.as_str()
        || session.session_grant.as_ref()?.account_id != producer.account_id
    {
        return None;
    }
    ordinary_action(event)
}

pub(in crate::state) fn ordinary_action(event: &Event) -> Option<MembershipPayloadState> {
    let event_realm_id = event.require_realm_id().ok()?;
    if event.kind != EventKind::MemberState
        || !matches!(&event.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &event.require_realm_id().ok()?)
        || event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || event.applet_id.is_some()
    {
        return None;
    }
    let payload: MembershipPayload =
        serde_json::from_value(serde_json::to_value(&event.payload).ok()?).ok()?;
    if payload.member_id != event.actor_id
        || payload
            .realm_id
            .as_ref()
            .is_some_and(|id| id != &event_realm_id)
        || payload.strand_id.is_some()
        || !payload.gate_proofs.is_empty()
        || payload.membership_cause.is_some()
        || payload.agent_controller_binding.is_some()
        || payload.invite_ref.is_some()
    {
        return None;
    }
    match payload.membership {
        MembershipPayloadState::Knock if payload.reason.is_none() => Some(payload.membership),
        MembershipPayloadState::Leave => Some(payload.membership),
        _ => None,
    }
}

pub(super) async fn confirm(
    state: &AppState,
    session: &SessionIdentityState,
    request: &PeerAuthoritySubmitRequestBody,
    commit: &StreamCommit,
    located: &LocatedRealmAuthority,
) -> ServiceResult<bool> {
    let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(forward) = request else {
        return Ok(false);
    };
    let sub = &forward.event_submission;
    let event = &sub.event;
    let Some(action) = action(event, session) else {
        return Ok(false);
    };
    if sub.approval_signatures.is_some()
        || sub.mls_join_admission_receipt.is_some()
        || sub.membership_compensation_delegation.is_some()
        || !matches!(
            GenesisGovernance::from_genesis(&located.bundle.genesis_event).map_err(wire_refusal)?,
            GenesisGovernance::Collaboration
        )
    {
        return Ok(false);
    }
    validate_recovery_caller(state, session, event).await?;
    if !original_signer_bound(state, located, event, commit).await? {
        return Err(ServiceError::Conflict(
            "temporarily_unavailable: original accepted signer fact unavailable".into(),
        ));
    }
    state
        .authority_commits()
        .can_confirm_own_membership_submission(
            commit,
            &event.actor_id,
            action == MembershipPayloadState::Leave,
        )
        .await
}

pub(in crate::state) async fn original_signer_bound(
    state: &AppState,
    located: &LocatedRealmAuthority,
    event: &Event,
    commit: &StreamCommit,
) -> ServiceResult<bool> {
    let head = &located.bundle.current_assertion.realm_stream_head;
    if head.stream_ref == commit.stream_ref
        && ((head.stream_position == commit.stream_position && head.commit_id != commit.commit_id)
            || (head.stream_position.checked_add(1) == Some(commit.stream_position)
                && commit.previous_commit_ref.as_ref() != Some(&head.commit_id)))
    {
        return Err(ServiceError::Conflict(
            "fork_quarantine: signed head conflicts with membership receipt".into(),
        ));
    }
    let source = located
        .authority
        .authority_service_at(commit.governance_generation)
        .ok_or_else(|| {
            ServiceError::Conflict(
                "temporarily_unavailable: missing original governing tenure".into(),
            )
        })?;
    // A later forwarding attempt may have used a different evidence instance.
    // Resolve the fact pinned by this Commit from the original device archive.
    Ok(state
        .persistence()
        .forwarded_bound_account_device_signer_fact(event, commit, source)
        .await?
        .is_some())
}

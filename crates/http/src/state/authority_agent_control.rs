//! Controller-signed writes to the Agent PCR, including its lifecycle transitions.
//!
//! The authenticated controller acts under the accepted native delegation.
//! The Agent control unit freezes the Agent PCR, controller device and
//! accountability cut, then commits the Event and its registered current
//! result together. Other delegated self Event kinds keep their own gates.

use arkret_wire::{AuthorityCommitStatus, AuthoritySubmitResponseBody, EventAdmissionSubmission};
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{AgentControlAdmissionOutcome, AgentControlAdmissionWrite};

use super::AppState;

pub(super) async fn submit_self_agent_controller_event(
    state: &AppState,
    session: &SessionIdentityState,
    request: &EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.event;
    if !matches!(
        event.kind,
        arkret_wire::EventKind::AgentKeyAuthorize
            | arkret_wire::EventKind::AgentKeyRevoke
            | arkret_wire::EventKind::AgentPause
            | arkret_wire::EventKind::AgentResume
            | arkret_wire::EventKind::AgentDeactivate
            | arkret_wire::EventKind::ActorProfileCreate
            | arkret_wire::EventKind::ActorProfileUpdate
            | arkret_wire::EventKind::KeyBackupActiveSeries
            | arkret_wire::EventKind::MlsHistoryRecovery
    ) {
        return Err(ServiceError::Internal(
            "Agent controller admission received another Event kind".to_owned(),
        ));
    }
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if request.approval_signatures.is_some()
        || request.request_attestation.is_some()
        || request.mls_join_admission_receipt.is_some()
        || request.mls_join_timeout_compensation.is_some()
        || request.mls_group_state_material.is_some()
        || (event.kind != arkret_wire::EventKind::AgentKeyAuthorize
            && request.agent_runtime_key_claim.is_some())
    {
        return Err(ServiceError::SchemaViolation(
            "an Agent controller Event requires a single signed Event without additional evidence"
                .to_owned(),
        ));
    }
    let controller =
        crate::routing::identity::session_actor::validated_session_actor(state, session)
            .await
            .map_err(|error| {
                ServiceError::Conflict(format!("authenticated Account unavailable: {error}"))
            })?;
    if matches!(
        event.kind,
        arkret_wire::EventKind::KeyBackupActiveSeries | arkret_wire::EventKind::MlsHistoryRecovery
    ) && session.human_device_id().is_none_or(|device| {
        event
            .producer_proof
            .as_ref()
            .and_then(|proof| proof.verification_method.as_str().rsplit_once('#'))
            .is_none_or(|(_, fragment)| fragment != device)
    }) {
        return Err(ServiceError::Conflict(
            "Agent series selection requires the signing controller Device".into(),
        ));
    }
    if event.executed_by.as_ref() != Some(&controller) {
        return Err(ServiceError::Conflict(
            "an Agent controller Event is executed by the authenticated controller".to_owned(),
        ));
    }
    if let Some(original) = super::authority_self_event_unit::exact_replay(state, event).await? {
        return Ok(original);
    }
    let origin_source = super::authority_forward::prepare_control_source(state, event).await?;
    let committed_at = arkret_canonical::Timestamp::now();
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let transaction = state
        .authority_commits()
        .prepare_self_event_transaction(
            event,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            committed_at,
        )
        .await?;
    let write = AgentControlAdmissionWrite {
        commit: transaction,
        queued_at: committed_at,
        agent_runtime_key_claim: request.agent_runtime_key_claim.as_deref().cloned(),
    };
    let outcome = state
        .actor_control()
        .admit_agent_control_event_with_origin(write, origin_source)
        .await?;
    Ok(match outcome {
        AgentControlAdmissionOutcome::Committed(commit) => AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        },
        AgentControlAdmissionOutcome::Duplicate(commit) => AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Duplicate,
            commit,
        },
    })
}

#[cfg(test)]
mod exact_replay_tests;

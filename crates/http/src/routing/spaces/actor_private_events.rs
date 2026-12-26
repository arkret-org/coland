//! `ak.self.actor_private_events.command.submit.v1`
//! (`POST /_arkret/self/actor-private-events`, actor-private-effects.md §2.1).
//!
//! This operation accepts all caller-signed actor-private Event kinds.
//! The authenticated caller is the Event's signing actor, and the kind's
//! `storage_owner.account_id_source` selects an AccountId of this Station,
//! and the registered private effect is written with the exact-retry ledger
//! in one private transaction. No StreamCommit is produced or returned.

use arkret_models_collaboration::events_payloads::agent::{
    AgentActionRejectPayload, AgentActionRequestPayload, AgentParticipationSetPayload,
};
use arkret_models_identity::device_push_route::DevicePushRoutePayload;
use arkret_wire::{
    AccountId, ActorPrivateEventSubmitRequestBody, ActorPrivateEventSubmitResponseBody, DidCoreId,
    Event, EventKind,
};
use coland_http::error::AppError;
use coland_storage::{
    ActorPrivateEventEffect, ActorPrivateEventRefusal, ActorPrivateEventSubmission,
    ActorPrivateEventSubmitResult,
};
use salvo::prelude::*;

use super::AuthArgs;
use crate::state::AppState;
use crate::{JsonResult, json_ok};

#[handler]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.actor_private_events.command.submit.v1")
)]
pub(super) async fn submit_actor_private_event(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ActorPrivateEventSubmitResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = AuthArgs.authenticated_session(state, req).await?;
    crate::routing::events::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1,
    )?;
    let body = req.payload().await.map_err(|error| {
        crate::app_error!(InvalidRequest, "unable to read request body: {error}")
    })?;
    let request: ActorPrivateEventSubmitRequestBody =
        serde_json::from_slice(body).map_err(|error| {
            if error.is_data() {
                AppError::schema_violation(format!("invalid request body: {error}"))
            } else {
                crate::app_error!(InvalidRequest, "invalid request body: {error}")
            }
        })?;
    request
        .validate()
        .map_err(|error| AppError::schema_violation(format!("invalid event: {error}")))?;
    let event = request.event;
    match event.kind {
        EventKind::AccountDataSet => {
            return json_ok(
                crate::routing::identity::account_data::submit_account_data(
                    state, &session, &event,
                )
                .await?,
            );
        }
        EventKind::ReadCursorAdvance => {
            return json_ok(super::read_cursor::submit_read_cursor(state, &session, event).await?);
        }
        _ => {}
    }
    let decoded = decode_effect(&event)?;
    let owner = decoded.owner(&event)?;
    // actor-private-effects.md §2.1: the selected owner's Station stores the
    // effect; any other owner is `param_invalid` before any other admission.
    if owner.station_id != state.service_core_id() {
        return Err(AppError::param_invalid(
            "the actor-private owner AccountId belongs to another Station",
        ));
    }
    // The caller must be the exact signing actor; a delegated or foreign
    // producer is a binding refusal.
    let producer_guard = crate::state::verify_self_event_producer(state, &session, &event)
        .await
        .map_err(crate::state::actor_private_refusal)?;
    let accepted_at = arkret_canonical::Timestamp::now();
    let canonical_event_digest = crate::state::canonical_event_digest(&event)
        .map_err(crate::state::actor_private_refusal)?;
    let effect = admit_effect(state, &event, &owner, decoded, accepted_at).await?;
    let submission = ActorPrivateEventSubmission {
        event,
        canonical_event_digest,
        owner,
        effect,
        producer_guard: Some(producer_guard),
        accepted_at,
    };
    let result = state
        .actor_control()
        .submit_actor_private_event(&submission)
        .await
        .map_err(|error| crate::state::actor_private_refusal(error.into()))?;
    match result {
        ActorPrivateEventSubmitResult::Accepted(outcome)
        | ActorPrivateEventSubmitResult::Replayed(outcome) => json_ok(outcome),
        ActorPrivateEventSubmitResult::Refused(refusal) => {
            Err(submit_refusal(refusal, &submission.effect))
        }
    }
}

/// Payloads for the push-route and Agent private transaction.
enum DecodedEffect {
    PushRoute(DevicePushRoutePayload),
    ActionRequest(AgentActionRequestPayload),
    ActionReject(AgentActionRejectPayload),
    ParticipationSet(AgentParticipationSetPayload),
}

impl DecodedEffect {
    /// The AccountId named by the kind's `storage_owner.account_id_source`.
    fn owner(&self, event: &Event) -> Result<AccountId, AppError> {
        match self {
            Self::PushRoute(payload) => Ok(payload.scope().account_id),
            Self::ActionRequest(payload) => Ok(payload.controller_account_id.clone()),

            Self::ActionReject(_) => event.actor_id.as_account_id().cloned().ok_or_else(|| {
                AppError::capability_denied(
                    "an Agent rejection is signed by its controller Account",
                )
            }),
            Self::ParticipationSet(_) => event.actor_id.as_account_id().cloned().ok_or_else(|| {
                AppError::capability_denied(
                    "an Agent participation update is signed by its controller Account",
                )
            }),
        }
    }
}

fn decode_payload<T: serde::de::DeserializeOwned>(event: &Event) -> Result<T, AppError> {
    serde_json::to_value(&event.payload)
        .and_then(serde_json::from_value)
        .map_err(|error| {
            AppError::schema_violation(format!(
                "{} payload violates its closed schema: {error}",
                event.kind.as_str()
            ))
        })
}

fn decode_effect(event: &Event) -> Result<DecodedEffect, AppError> {
    Ok(match event.kind {
        EventKind::DevicePushRoute => DecodedEffect::PushRoute(decode_payload(event)?),
        EventKind::AgentActionRequest => DecodedEffect::ActionRequest(decode_payload(event)?),
        EventKind::AgentActionReject => DecodedEffect::ActionReject(decode_payload(event)?),
        EventKind::AgentParticipationSet => DecodedEffect::ParticipationSet(decode_payload(event)?),

        _ => {
            return Err(AppError::schema_violation(
                "event.kind is not submitted through the actor-private Event operation",
            ));
        }
    })
}

/// Branch admission before the private transaction: owner binding, Agent
/// controller binding. Expiry, CAS and create-once
/// keys are decided inside the transaction, after exact retry.
async fn admit_effect(
    state: &AppState,
    event: &Event,
    owner: &AccountId,
    decoded: DecodedEffect,
    accepted_at: arkret_canonical::Timestamp,
) -> Result<ActorPrivateEventEffect, AppError> {
    match decoded {
        DecodedEffect::PushRoute(payload) => {
            if event.actor_id.as_account_id() != Some(owner) {
                return Err(AppError::capability_denied(
                    "the push route account differs from the verified Event account",
                ));
            }
            Ok(ActorPrivateEventEffect::DevicePushRoute(payload))
        }
        DecodedEffect::ActionRequest(payload) => {
            require_agent_signer(event, &payload.agent_id)?;
            require_agent_controller(state, &payload.agent_id, owner, accepted_at).await?;
            if payload.expires_at <= event.created_at {
                return Err(AppError::param_invalid(
                    "the action request expires_at must follow created_at",
                ));
            }
            let attestation =
                crate::routing::identity::agents::action_requests::attest_home_request(
                    state,
                    owner,
                    &event.event_id,
                    &payload,
                )?;
            Ok(ActorPrivateEventEffect::AgentActionRequest(
                payload,
                Box::new(attestation),
            ))
        }
        DecodedEffect::ActionReject(payload) => {
            let request_id = payload.request_id.as_str().to_owned();
            require_agent_controller(state, &payload.agent_id, owner, accepted_at).await?;
            Ok(ActorPrivateEventEffect::AgentActionReject {
                payload,
                request_id,
            })
        }
        DecodedEffect::ParticipationSet(payload) => {
            require_agent_controller(state, &payload.agent_id, owner, accepted_at).await?;
            payload
                .validate()
                .map_err(|error| AppError::schema_violation(error.to_string()))?;
            Ok(ActorPrivateEventEffect::AgentParticipationSet(payload))
        }
    }
}

/// An Agent request is signed by the Agent's own AccountId.
fn require_agent_signer(event: &Event, agent_id: &DidCoreId) -> Result<(), AppError> {
    if event
        .actor_id
        .as_account_id()
        .is_none_or(|account| &account.principal_id != agent_id)
    {
        return Err(AppError::capability_denied(
            "the Agent Event signer is not payload.agent_id",
        ));
    }
    Ok(())
}

/// The Agent is active and its current accepted controller is exactly
/// `controller`.
async fn require_agent_controller(
    state: &AppState,
    agent_id: &DidCoreId,
    controller: &AccountId,
    accepted_at: arkret_canonical::Timestamp,
) -> Result<(), AppError> {
    let record = state
        .agent_principals()
        .agent(agent_id.as_str())
        .await
        .map_err(|error| AppError::internal(format!("Agent lookup failed: {error}")))?
        .ok_or_else(|| AppError::capability_denied("the Agent has no controller binding"))?;
    if record.state != arkret_models_collaboration::agent_operations::AgentLifecycleState::Active {
        return Err(AppError::capability_denied(
            "the Agent lifecycle is not active",
        ));
    }
    let bound = crate::routing::identity::agent_pcr::agent_controller_account(state, &record)
        .await
        .map_err(|_| AppError::capability_denied("the Agent controller binding is unavailable"))?;
    if &bound != controller {
        return Err(AppError::capability_denied(
            "the Agent controller binding differs from the named controller",
        ));
    }
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &record,
        accepted_at,
    )
    .await
    .map_err(|error| AppError::capability_denied(error.message))
}

fn submit_refusal(refusal: ActorPrivateEventRefusal, effect: &ActorPrivateEventEffect) -> AppError {
    match refusal {
        ActorPrivateEventRefusal::PushRouteLimitExceeded => crate::app_error!(
            FailedPrecondition,
            "device already has sixteen active push routes"
        )
        .with_reason_code(arkret_wire::ReasonCode::PUSH_ROUTE_LIMIT_EXCEEDED),
        ActorPrivateEventRefusal::PushRouteRegistrationRateLimited => {
            crate::app_error!(RateLimited, "device push route registration rate exceeded")
        }
        ActorPrivateEventRefusal::DuplicateConflict(detail) => {
            crate::app_error!(DuplicateConflict, "{detail}")
        }
        ActorPrivateEventRefusal::PushRevisionConflict(revision) => {
            let ActorPrivateEventEffect::DevicePushRoute(payload) = effect else {
                return AppError::internal("unexpected push conflict");
            };
            let scope = payload.scope();
            crate::app_error!(CasConflict, "push route revision changed")
                .with_wire_detail("current_revision", revision.to_string())
                .with_wire_detail("device_id", scope.device_id)
                .with_wire_detail("push_route", scope.push_route)
        }
        ActorPrivateEventRefusal::ParticipationConflict {
            revision,
            selection,
        } => {
            let mut error = crate::app_error!(CasConflict, "Agent participation revision changed")
                .with_wire_detail("current_revision", revision.to_string());
            if let Some(selection) = selection {
                error = error.with_wire_detail("current_selection", selection);
            }
            error
        }
        ActorPrivateEventRefusal::WorkflowConflict { revision, state } => {
            let ActorPrivateEventEffect::AgentActionReject { request_id, .. } = effect else {
                return AppError::internal("unexpected workflow conflict");
            };
            crate::app_error!(
                FailedPrecondition,
                "the rejection target is already terminal"
            )
            .with_wire_detail("request_id", request_id)
            .with_wire_detail("workflow_revision", revision.to_string())
            .with_wire_detail("current_workflow_state", state)
        }
        ActorPrivateEventRefusal::FailedPrecondition(detail) => {
            crate::app_error!(FailedPrecondition, "{detail}")
        }
    }
}

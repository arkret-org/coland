//! Agent provisioning + lifecycle surface.
//!
//! Provisioning accepts the signed controller declaration and Agent PCR
//! genesis in a single command. The two streams, the private projection
//! and the idempotency outcome become visible in the same transaction.
//!
//! Surfaces:
//! - `POST   /_arkret/self/agents`                             —
//!   `ak.self.agent.command.provision.v1`
//! - `GET    /_arkret/self/agents`                             — `ak.self.agent.read.list.v1`
//! - `GET    /_arkret/self/agents/{id}`                        — `ak.self.agent.resource.get.v1`
//! - `POST   /_arkret/self/sidecars/ensure`              — `ak.self.sidecar.command.ensure.v1`
//! - `GET    /_arkret/self/sidecars[/{sidecar_id}]`      — dedicated reads
//!
//! Controller operations enforce the persisted `agent_principals.controller_principal_id`
//! binding before they mutate state or emit fan-out. Each handler appends an
//! audit-log row matching the canonical event-kind name so the existing admin /
//! federation projections stay in sync ahead of the reducer rewrite.

use std::collections::BTreeSet;

use arkret_identifiers::{BlobRef, DidCoreId, EventId, RealmId};
use arkret_models_collaboration::agent_operations::{
    AgentControllerProjectionKind, AgentControllerView, AgentGetResponseBody, AgentLifecycleState,
    AgentPage, AgentPresence, AgentPresenceState, AgentProjection, AgentProvisionRequestBody,
    AgentProvisionResponseBody, AgentReadiness, AgentReadinessBlocker, AgentReadinessState,
    AgentRuntimeSelfProjectionKind, AgentRuntimeSelfView, AgentRuntimeState, KeyState,
};
use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;
use arkret_models_identity::validate_agent_slug;
use arkret_models_kernel::governance::agent_artifacts::AgentGrantView;
use arkret_models_kernel::governance::agent_participation::{
    AgentParticipationResponseBody, AgentParticipationView, ParticipationBits,
    ParticipationNextReplaceInput, ParticipationScope,
};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::identity::{AgentPrincipalRecord, SessionIdentityState as SessionRecord};
use salvo::extract::{JsonBody, PathParam};
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::{Value, json};

#[cfg(test)]
use super::now;
use super::{AuthArgs, append_audit_log};
use crate::state::AppState;

mod dev_fanout;
use dev_fanout::{
    agent_provision_admission_error, prepare_provision_event,
    require_controller_principal_control_realm,
};

mod common;
pub(crate) use common::agent_grant_within_key_scope;
pub(crate) mod action_requests;
mod authorization;
pub(crate) mod evidence;
mod runtime_key;
pub(in crate::routing) use runtime_key::{evaluate_authorization, read_runtime_key};
mod lifecycle;
pub(crate) use authorization::{
    ActiveAgentKey, accepted_active_agent_key_authorizations, accepted_agent_keys,
};
mod participation;
pub(crate) mod sidecar;

use authorization::*;
use common::*;
use lifecycle::*;
pub(crate) use participation::load_agent_participation_outcome;
use participation::*;
use sidecar::*;

/// Mounted under `/_arkret/self`.
pub(super) fn protocol_router() -> Router {
    Router::new()
        .push(
            Router::with_path("agents")
                .post(provision_agent)
                .get(list_agents)
                .push(Router::with_path("{agent_id}").get(get_agent))
                .push(Router::with_path("{agent_id}/participation").get(get_agent_participation)),
        )
        .push(
            Router::with_path("agent-action-requests")
                .get(action_requests::list_self_agent_action_requests)
                .push(
                    Router::with_path("settle")
                        .post(action_requests::settle_self_agent_action_request),
                ),
        )
        .push(
            Router::with_path("sidecars")
                .get(list_sidecars)
                .push(Router::with_path("ensure").post(ensure_sidecar))
                .push(Router::with_path("{sidecar_id}").get(get_sidecar)),
        )
}

#[cfg(test)]
mod tests;

pub(crate) use authorization::qualified_agent_scope_evidence;

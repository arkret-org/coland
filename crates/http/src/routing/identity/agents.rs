//! AKP-0008 / AKP-0009 — Agent provisioning + lifecycle surface.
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

#[cfg(test)]
use arkret_identifiers::Did;
use arkret_identifiers::{BlobRef, DidCoreId, EventId, Hash, RealmId};
use arkret_models_collaboration::agent_operations::{
    AgentControllerProjectionKind, AgentControllerView, AgentGetResponseBody,
    AgentIssuerProjectionKind, AgentIssuerView, AgentLifecycleState, AgentPage, AgentPresence,
    AgentPresenceState, AgentProjection, AgentProvisionCompleteStatus, AgentProvisionRequestBody,
    AgentProvisionResponseBody, AgentReadiness, AgentReadinessBlocker, AgentReadinessState,
    AgentRuntimeSelfProjectionKind, AgentRuntimeSelfView, AgentRuntimeState, AgentVerifiedBirth,
    KeyState,
};
use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;
use arkret_models_identity::{AgentRuntimePublicKey as PublicKey, validate_agent_slug};
use arkret_models_kernel::governance::agent_artifacts::AgentGrantView;
use arkret_models_kernel::governance::agent_participation::{
    AgentParticipationResponseBody, AgentParticipationView, ParticipationBits,
    ParticipationNextReplaceInput, ParticipationScope,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::identity::{
    AgentPairingState as AgentPrincipalRecord, SessionIdentityState as SessionRecord,
};
use salvo::extract::{JsonBody, PathParam};
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::{Value, json};

use super::{AuthArgs, append_audit_log, now};
use crate::state::AppState;

mod dev_fanout;
use dev_fanout::{
    agent_provision_admission_error, prepare_provision_event,
    require_controller_principal_control_realm,
};

mod common;
pub(crate) use common::agent_grant_within_key_scope;
pub(crate) mod action_requests;
pub(crate) mod evidence;
mod lifecycle;
mod pairing;
pub(crate) use pairing::accepted_active_agent_key_authorizations;
mod participation;
pub(crate) mod sidecar;

use common::*;
use lifecycle::*;
use pairing::*;
pub(crate) use participation::load_agent_participation_outcome;
use participation::*;
use sidecar::*;

const GET_AGENT_SERVICE_OPERATION: &str =
    arkret_wire::ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1;

fn agent_service_signature_present(req: &Request) -> bool {
    [
        "source-service-id",
        "destination-service-id",
        "source-trust-domain",
        "destination-trust-domain",
    ]
    .into_iter()
    .any(|header| req.headers().contains_key(header))
        || (!req.headers().contains_key("authorization")
            && (req.headers().contains_key("signature-input")
                || req.headers().contains_key("signature")))
}

#[derive(Clone, Copy)]
struct VerifiedAgentServiceOperation(&'static str);

fn required_agent_service_header<'a>(req: &'a Request, name: &str) -> Result<&'a str, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::unauthenticated("Agent service authentication failed"))
}

fn validate_agent_service_claims(
    local_service_id: &str,
    local_service_did: &str,
    account_authority_trust_domain: &str,
    local_trust_domain: &str,
    expected_operation: &str,
    source_service_id: &str,
    destination_service_id: &str,
    source_trust_domain: &str,
    destination_trust_domain: &str,
    operation: &str,
    key_id: &str,
) -> Result<(), AppError> {
    let expected_key_id = format!("{local_service_did}#account-authority");
    if source_service_id != local_service_id
        || destination_service_id != local_service_id
        || source_trust_domain != account_authority_trust_domain
        || destination_trust_domain != local_trust_domain
        || operation != expected_operation
        || key_id != expected_key_id
    {
        return Err(AppError::unauthenticated(
            "Agent service authentication failed",
        ));
    }
    Ok(())
}

pub(super) async fn agent_projection_service_authorized(
    state: &AppState,
    req: &mut Request,
    expected_operation: &'static str,
    has_body: bool,
) -> Result<bool, AppError> {
    // The self-surface hoop verifies Service requests before session PoP.
    // Only a successful full verification can install this request-local mark.
    if let Some(verified) = req.extensions().get::<VerifiedAgentServiceOperation>() {
        return if verified.0 == expected_operation {
            Ok(true)
        } else {
            Err(AppError::unauthenticated(
                "Agent service authentication failed",
            ))
        };
    }
    // Session PoP also uses Signature headers. Service trust headers select
    // the Service branch; partial attempts never fall back to a user session.
    if !agent_service_signature_present(req) {
        return Ok(false);
    }
    if ["authorization", "dpop", "arkret-managed-device"]
        .into_iter()
        .any(|header| req.headers().contains_key(header))
    {
        return Err(AppError::unauthenticated(
            "Agent service authentication failed",
        ));
    }
    let channel = state
        .config()
        .internal_authority_channel
        .as_ref()
        .ok_or_else(|| AppError::unauthenticated("Agent service authentication failed"))?;
    let signature_input = coland_http::http_signature::parse_signature_input_header(req)
        .map_err(|_| AppError::unauthenticated("Agent service authentication failed"))?;
    let local = state.config().trust_domain.as_str();
    let domains = crate::routing::federation::FederationTrustHeaders::from_salvo_request(req)
        .map_err(|_| AppError::unauthenticated("Agent service authentication failed"))?;
    validate_agent_service_claims(
        state.service_id(),
        state.service_did().as_str(),
        channel.account_authority_trust_domain().as_str(),
        state.config().trust_domain.as_str(),
        expected_operation,
        required_agent_service_header(req, "source-service-id")?,
        required_agent_service_header(req, "destination-service-id")?,
        domains
            .as_ref()
            .map_or(local, |headers| headers.source_trust_domain.as_str()),
        domains
            .as_ref()
            .map_or(local, |headers| headers.destination_trust_domain.as_str()),
        arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
            .ok_or_else(|| AppError::unauthenticated("Agent service authentication failed"))?
            .as_str(),
        &signature_input.key_id,
    )?;
    crate::routing::federation::verify_inbound_peer_http_signature(state, req, has_body).await?;
    req.extensions_mut()
        .insert(VerifiedAgentServiceOperation(expected_operation));
    Ok(true)
}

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

#[cfg(any(test, feature = "test-support"))]
pub(crate) use pairing::prepare_agent_scope_custody;
pub(crate) use pairing::qualified_agent_scope_evidence;
#[cfg(feature = "test-support")]
pub(crate) use pairing::reconcile_accepted_agent_authorization;

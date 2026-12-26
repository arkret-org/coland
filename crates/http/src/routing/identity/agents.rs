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
    AgentControllerProjectionKind, AgentControllerView, AgentGetResponseBody,
    AgentIssuerProjectionKind, AgentIssuerView, AgentLifecycleState, AgentPage, AgentPresence,
    AgentPresenceState, AgentProjection, AgentProvisionRequestBody, AgentProvisionResponseBody,
    AgentReadiness, AgentReadinessBlocker, AgentReadinessState, AgentRuntimeSelfProjectionKind,
    AgentRuntimeSelfView, AgentRuntimeState, AgentVerifiedBirth, KeyState,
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
mod issuer;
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

#[derive(Clone)]
struct VerifiedAgentServiceOperation(&'static str, DidCoreId);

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
    account_authority_trust_domain: &str,
    local_trust_domain: &str,
    expected_operation: &str,
    source_service_id: &str,
    destination_service_id: &str,
    source_trust_domain: &str,
    destination_trust_domain: &str,
    operation: &str,
    key_id: &str,
    registered_key: &[u8; 32],
    signing_key: &[u8; 32],
) -> Result<(), AppError> {
    if destination_service_id != local_service_id
        || operation != expected_operation
        || crate::jws_verify::validate_verification_method_controller(source_service_id, key_id)
            .is_err()
    {
        return Err(AppError::unauthenticated(
            "Agent service authentication failed",
        ));
    }
    if signing_key != registered_key {
        return Err(AppError::not_found("agent not found"));
    }
    if source_trust_domain != account_authority_trust_domain
        || destination_trust_domain != local_trust_domain
    {
        return Err(AppError::capability_denied(
            "Agent issuer trust domain denied",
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
    // Authenticate the complete request before looking up issuer privileges.
    // The dedicated key is registered at bootstrap. Its DID or fragment alone
    // confers no access, even on a deployment sharing the Station DID.
    crate::routing::federation::verify_inbound_peer_http_signature(state, req, has_body)
        .await
        .map_err(|error| {
            if error.http_status() == StatusCode::SERVICE_UNAVAILABLE {
                issuer::unavailable()
            } else {
                error
            }
        })?;
    let hidden = || AppError::not_found("agent not found");
    let source = DidCoreId::new(required_agent_service_header(req, "source-service-id")?)
        .map_err(|_| hidden())?;
    let channel = state
        .config()
        .internal_authority_channel
        .as_ref()
        .ok_or_else(hidden)?;
    let registered = arkret_canonical::decode_ed25519_multibase(
        state
            .config()
            .account_authority_public_key_multibase
            .as_deref()
            .ok_or_else(hidden)?,
    )
    .map_err(|_| issuer::unavailable())?;
    let signature_input = coland_http::http_signature::parse_signature_input_header(req)
        .map_err(|_| AppError::unauthenticated("Agent service authentication failed"))?;

    let local = state.config().trust_domain.as_str();
    let domains = crate::routing::federation::FederationTrustHeaders::from_salvo_request(req)
        .map_err(|_| AppError::unauthenticated("Agent service authentication failed"))?;
    let at = arkret_canonical::Timestamp::from_second(signature_input.created)
        .map_err(|_| AppError::unauthenticated("invalid Agent service signature time"))?;
    let history = evidence::fetch_service_resolution(state, &source, None)
        .await
        .map_err(|_| issuer::unavailable())?;
    let document = arkret_identity::authenticated_service_document_at(&history, &source, at)
        .map_err(|_| issuer::unavailable())?;
    let method = arkret_wire::DidUrl::new(signature_input.key_id.clone()).map_err(|_| hidden())?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|_| hidden())?;
    let historical = arkret_identity::jws::resolve_ed25519_pubkey_from_document(
        &document,
        &signature_input.key_id,
    )
    .map_err(|_| hidden())?;
    validate_agent_service_claims(
        state.service_id(),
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
        &registered,
        historical.as_bytes(),
    )?;
    req.extensions_mut()
        .insert(VerifiedAgentServiceOperation(expected_operation, source));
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

pub(crate) use authorization::qualified_agent_scope_evidence;

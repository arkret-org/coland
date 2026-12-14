//! Restricted MLS removal-target query endpoints (0332).

use arkret_models_collaboration::mls_roster_authority::{
    MlsRemovalTargetsReadRequestBody, MlsRemovalTargetsReadResponseBody,
};
use arkret_wire::EndpointId;
use chrono::{Duration, Utc};
use coland_storage::{MlsRemovalTargetsProjection, MlsRemovalTargetsRead};

use super::*;

const MAX_PEER_RESPONSE_BYTES: usize = 256 * 1024;
const PATH_PEER_MLS_REMOVAL_TARGETS: &str = "/_arkret/peer/mls/removal-targets";

fn not_found() -> AppError {
    AppError::not_found("MLS removal targets not found")
}

fn unavailable() -> AppError {
    crate::app_error!(
        RevisionUnavailable,
        "authorized MLS removal targets are unavailable",
    )
}

fn sign_projection(
    state: &AppState,
    request: &MlsRemovalTargetsReadRequestBody,
    projection: MlsRemovalTargetsProjection,
) -> Result<MlsRemovalTargetsReadResponseBody, AppError> {
    let now = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let expires_at = arkret_canonical::normalize_timestamp_canonical(now + Duration::seconds(60));
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(|_| unavailable())?;
    let mut response = MlsRemovalTargetsReadResponseBody {
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: request.genesis_event_ref.clone(),
        current_mls_commit_event_ref: request.current_mls_commit_event_ref.clone(),
        caller_actor_id: request.caller_actor_id.clone(),
        endpoint: request.endpoint.clone(),
        authorization_event_ref: request.authorization_event_ref.clone(),
        recovery_authorization_event_ref: request.recovery_authorization_event_ref.clone(),
        public_tree_ref: projection.public_tree_ref,
        epoch: projection.epoch,
        current_key_access_revision: projection.current_key_access_revision,
        covered_key_access_revision: projection.covered_key_access_revision,
        removal_leaf_indices: projection.removal_leaf_indices,
        governance_station_id: projection.governance_station_id,
        governance_generation: projection.governance_generation,
        issued_at: now,
        expires_at,
        signature: arkret_signatures::keypackages::keypackage_signature_from_bytes(
            verification_method.as_str(),
            &[0u8; 64],
        )
        .map_err(|_| unavailable())?,
    };
    let signing_bytes = response.signing_bytes().map_err(|_| unavailable())?;
    let sig = state.station_signing_key().sign(&signing_bytes).to_bytes();
    response.signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
        verification_method.as_str(),
        &sig,
    )
    .map_err(|_| unavailable())?;
    Ok(response)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.mls.read.removal_targets",
        request_body = serde_json::Value,
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.mls.read.removal_targets.v1"))]
pub(super) async fn resolve_self_mls_removal_targets(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = req
        .parse_json::<MlsRemovalTargetsReadRequestBody>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS removal targets request"))?;
    request
        .validate()
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS removal targets selector"))?;

    let session = aa.authenticated_session(state, req).await?;
    let caller =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    if request.caller_actor_id != caller
        || caller.as_account_id().map(|account| &account.station_id)
            != Some(&state.service_core_id())
    {
        return Err(not_found());
    }
    let grant = session.session_grant.as_ref().ok_or_else(not_found)?;
    let authorized = match &request.endpoint {
        EndpointId::Device { device_id } => {
            session.human_device_id().map(String::as_str) == Some(device_id.as_str())
                && grant.device_binding.as_ref().is_some_and(|binding| {
                    binding.device_id == *device_id
                        && binding.authorization_event_id == request.authorization_event_ref
                })
        }
        EndpointId::AgentRuntime {
            verification_method,
        } => matches!(
            &grant.holder_binding,
            arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
                verification_method: method, agent_key_authorization_ref, ..
            } if method == verification_method && agent_key_authorization_ref == &request.authorization_event_ref
        ),
    };
    if !authorized {
        return Err(not_found());
    }

    let issuer = state.service_core_id();
    let outcome = state
        .authority_commits()
        .read_mls_removal_targets(&request, &issuer, None)
        .await
        .map_err(|_| AppError::internal("MLS removal targets read unavailable"))?;
    let response = match outcome {
        MlsRemovalTargetsRead::NotFound => return Err(not_found()),
        MlsRemovalTargetsRead::RevisionUnavailable => return Err(unavailable()),
        MlsRemovalTargetsRead::Authorized(projection) => {
            sign_projection(state, &request, *projection)?
        }
        MlsRemovalTargetsRead::ForwardRequired {
            governance_station_id,
        } => {
            let body =
                arkret_canonical::canonical_json_bytes(&request).map_err(|_| unavailable())?;
            let peer_resp = crate::routing::federation::outbox::signed_peer_request(
                state,
                governance_station_id.as_str(),
                PATH_PEER_MLS_REMOVAL_TARGETS,
                &body,
                MAX_PEER_RESPONSE_BYTES,
            )
            .await
            .map_err(|reason| {
                tracing::warn!(%reason, "MLS removal targets peer transport failed");
                unavailable()
            })?;
            match peer_resp.status {
                404 => return Err(not_found()),
                200 => {}
                _ => return Err(unavailable()),
            }
            let forwarded: MlsRemovalTargetsReadResponseBody =
                serde_json::from_slice(&peer_resp.body).map_err(|_| unavailable())?;
            forwarded
                .validate_for_request(&request, Utc::now())
                .map_err(|_| unavailable())?;
            if forwarded.governance_station_id != governance_station_id {
                return Err(unavailable());
            }
            forwarded
        }
    };
    crate::routing::identity::auth::revalidate_current_read_session(
        state,
        &session,
        crate::util::dpop_token(req),
    )
    .await
    .map_err(|_| not_found())?;
    let value = serde_json::to_value(response)
        .map_err(|_| AppError::internal("MLS removal targets serialization unavailable"))?;
    guarded_json_ok(value, None)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.mls.read.removal_targets",
        request_body = serde_json::Value,
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.mls.read.removal_targets.v1"))]
pub(super) async fn resolve_peer_mls_removal_targets(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let request = req
        .parse_json::<MlsRemovalTargetsReadRequestBody>()
        .await
        .map_err(|_| {
            crate::app_error!(SchemaViolation, "invalid peer MLS removal targets request")
        })?;
    request.validate().map_err(|_| {
        crate::app_error!(SchemaViolation, "invalid peer MLS removal targets selector")
    })?;

    let issuer = state.service_core_id();
    let outcome = state
        .authority_commits()
        .read_mls_removal_targets(&request, &issuer, Some(&peer.source_service_id))
        .await
        .map_err(|_| AppError::internal("MLS removal targets read unavailable"))?;
    let response = match outcome {
        MlsRemovalTargetsRead::NotFound => return Err(not_found()),
        MlsRemovalTargetsRead::RevisionUnavailable
        | MlsRemovalTargetsRead::ForwardRequired { .. } => return Err(unavailable()),
        MlsRemovalTargetsRead::Authorized(projection) => {
            sign_projection(state, &request, *projection)?
        }
    };
    let value = serde_json::to_value(response)
        .map_err(|_| AppError::internal("MLS removal targets serialization unavailable"))?;
    json_ok(value)
}

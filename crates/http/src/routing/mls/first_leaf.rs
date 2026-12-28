//! Authenticated first-leaf publication and restricted lookup at the current governor.
use arkret_wire::{EndpointId, MlsFirstLeafRequestBody, MlsLeafAllocation};

use super::*;

// Both transports return the same registered error and complete target-sensitive
// failures on a fixed response clock, including locally rejected callers.
async fn private_result<T>(
    started: tokio::time::Instant,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    if result
        .as_ref()
        .is_err_and(|e| e.reason_code.as_deref() == Some("claim_failed"))
    {
        let bucket = (started.elapsed().as_millis() / 100 + 1) as u64;
        tokio::time::sleep_until(started + std::time::Duration::from_millis(bucket * 100)).await;
    }
    result
}

fn unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "current first-leaf evidence unavailable"
    )
}
fn duplicate() -> AppError {
    AppError::conflict("first leaf consent already registered").with_wire_code("duplicate_conflict")
}

async fn read_request(req: &mut Request) -> Result<MlsFirstLeafRequestBody, AppError> {
    let request = req
        .parse_json::<MlsFirstLeafRequestBody>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid first-leaf request"))?;
    request
        .validate()
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid first-leaf selector"))?;
    Ok(request)
}

async fn reconcile(
    state: &AppState,
    request: &MlsFirstLeafRequestBody,
    source: &arkret_wire::DidCoreId,
) -> Result<serde_json::Value, AppError> {
    if request
        .caller
        .actor_id
        .as_account_id()
        .map(|a| &a.station_id)
        != Some(source)
    {
        return Err(peer_claim_failed());
    }
    let issuer = state.service_core_id();
    if state
        .authority_commits()
        .sidecar_private_realm_id(&arkret_wire::ScopeRef::Realm {
            realm_id: request.realm_id.clone(),
        })
        .await
        .map_err(|_| unavailable())?
        .is_some()
    {
        return Err(peer_claim_failed());
    }
    let governor = state
        .authority_commits()
        .current_authority(&request.realm_id)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(peer_claim_failed)?
        .service_id;
    let response: MlsLeafAllocation = if governor == issuer {
        state
            .authority_commits()
            .reconcile_first_leaf(request, &issuer)
            .await
            .map_err(|err| {
                if err.to_string().contains("duplicate_conflict") {
                    duplicate()
                } else {
                    unavailable()
                }
            })?
            .ok_or_else(peer_claim_failed)?
    } else {
        if source != &issuer {
            return Err(peer_claim_failed());
        }
        let body = arkret_canonical::canonical_json_bytes(request).map_err(|_| unavailable())?;
        let peer = crate::routing::federation::outbox::signed_peer_request(
            state,
            governor.as_str(),
            "/_arkret/peer/mls/first-leaves/reconcile",
            &body,
            256 * 1024,
        )
        .await
        .map_err(|_| unavailable())?;
        match peer.status {
            400 => return Err(peer_claim_failed()),
            409 if request.leaf_allocation.is_some() => return Err(duplicate()),
            200 => serde_json::from_slice(&peer.body).map_err(|_| unavailable())?,
            _ => return Err(unavailable()),
        }
    };
    request
        .validate_response(&response)
        .map_err(|_| unavailable())?;
    if !response.is_live_at(now()) {
        return Err(peer_claim_failed());
    }
    serde_json::to_value(response).map_err(|_| unavailable())
}

#[cfg_attr(feature="openapi",salvo::oapi::endpoint(operation_id="ak.self.mls.first_leaf.command.reconcile",request_body=serde_json::Value,tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.mls.first_leaf.command.reconcile.v1"))]
pub(super) async fn reconcile_self(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = read_request(req).await?;
    let session = aa.authenticated_session(state, req).await?;
    let started = tokio::time::Instant::now();
    private_result(started, async {
    let caller =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    if request.caller.actor_id != caller
        || caller.as_account_id().map(|account| &account.station_id)
            != Some(&state.service_core_id())
    {
        return Err(peer_claim_failed());
    }
    let grant = session.session_grant.as_ref().ok_or_else(peer_claim_failed)?;
    let authorized = match &request.caller.endpoint {
        EndpointId::Device { device_id } => {
            session.human_device_id().map(String::as_str) == Some(device_id.as_str())
                && grant.device_binding.as_ref().is_some_and(|binding| {
                    binding.device_id == *device_id
                        && binding.authorization_event_id == request.caller.authorization_event_ref
                })
        }
        EndpointId::AgentRuntime {
            verification_method,
        } => matches!(
            &grant.holder_binding,
            arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
                verification_method: method, agent_key_authorization_ref, ..
            } if method == verification_method && agent_key_authorization_ref == &request.caller.authorization_event_ref
        ),
    };
    if !authorized {
        return Err(peer_claim_failed());
    }

    if let Some(leaf) = request.leaf_allocation.as_deref() {
        if !leaf.is_live_at(now()) {
            return Err(peer_claim_failed());
        }
        post_join::authorize_allocation(
            state,
            &leaf.target,
            leaf.issued_at,
            leaf.expires_at,
            &leaf.signing_bytes().map_err(|_| peer_claim_failed())?,
            leaf.signature.as_ref().ok_or_else(peer_claim_failed)?,
        )
        .await
        .map_err(|_| peer_claim_failed())?;
    }
    let value = reconcile(state, &request, &state.service_core_id()).await?;
    crate::routing::identity::auth::revalidate_current_read_session(
        state,
        &session,
        crate::util::dpop_token(req),
    )
    .await
    .map_err(|_| peer_claim_failed())?;
    guarded_json_ok(value, None)
    }.await).await
}

#[cfg_attr(feature="openapi",salvo::oapi::endpoint(operation_id="ak.peer.mls.first_leaf.command.reconcile",request_body=serde_json::Value,tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.mls.first_leaf.command.reconcile.v1"))]
pub(super) async fn reconcile_peer(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let request = read_request(req).await?;
    let started = tokio::time::Instant::now();
    json_ok(
        private_result(
            started,
            reconcile(state, &request, &peer.source_service_id).await,
        )
        .await?,
    )
}

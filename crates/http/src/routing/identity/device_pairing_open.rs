//! Server-mediated device-pairing short-link surface (mirrors the agent-pairing
//! `open` template). Mounted under `/_arkret/open`:
//!
//! - `POST /_arkret/open/device-pairings/resolve`          —
//!   `ak.open.device_pairing.read.resolve.v1`
//! - `POST /_arkret/open/device-pairings/status`  — `ak.open.device_pairing.read.status.v1`
//!
//! Security: anonymous callers on `resolve` receive only the non-secret
//! `DevicePairingBootstrap`, whereas an authenticated active human device
//! session receives the full `Preview` (`bootstrap`, `target_proof`, and
//! `candidate_pop`) when its `AccountId` matches the staged pairing record in
//! the Account Authority. Handlers retain the public rate bucket and body-shape
//! checks, then forward the DTO through the typed Account Authority port. They
//! never save, read, cache, or derive pairing business state locally. The
//! resolve token is accepted only in the JSON body, never the URL.

use arkret_models_kernel::device_pairing::{
    DevicePairingResolveRequestBody, DevicePairingResolveResponseBody,
    DevicePairingStatusRequestBody, DevicePairingStatusResponseBody,
};
use arkret_wire::{AccountId, DidCoreId};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::prelude::*;

use crate::state::AppState;

/// Mounted under `/_arkret/open`.
pub(crate) fn open_router() -> Router {
    Router::with_path("device-pairings")
        .push(Router::with_path("resolve").post(resolve_device_pairing))
        .push(Router::with_path("status").post(device_pairing_status))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.open.device_pairing.read.resolve",
        summary = "Resolve a device pairing bootstrap",
        tags("device_pairing")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.open.device_pairing.read.resolve.v1"))]
pub(super) async fn resolve_device_pairing(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<DevicePairingResolveResponseBody> {
    reject_device_pairing_query(req)?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let authenticated_account_id = resolve_authenticated_pairing_account(state, req).await?;
    let body = req
        .parse_json::<DevicePairingResolveRequestBody>()
        .await
        .map_err(|_| AppError::json_invalid("invalid device pairing resolve request body"))?;
    let pairing_token = body.pairing_token.trim();
    if !is_device_pairing_token_shape(pairing_token) {
        return Err(device_pairing_not_found());
    }
    let outcome = state
        .account_authority_device_pairing()
        .resolve(state, &body, authenticated_account_id)
        .await?;
    json_ok(outcome)
}

async fn resolve_authenticated_pairing_account(
    state: &AppState,
    req: &Request,
) -> Result<Option<AccountId>, AppError> {
    if !req.headers().contains_key("authorization") && !req.headers().contains_key("dpop") {
        return Ok(None);
    }
    let session = super::AuthArgs.authenticated_session(state, req).await?;
    if session.agent_session().is_some() {
        return Err(AppError::capability_denied(
            "Agent sessions cannot preview human device pairings",
        ));
    }
    let human_device_id = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("human device session is required to preview a device pairing")
    })?;
    let device_gate = super::device_generation::active_device_revocation_gate_selector(
        state,
        &session.actor,
        human_device_id,
    )
    .await
    .map_err(|error| {
        match error
            .conflict_code()
            .and_then(|code| arkret_wire::ErrorCode::from_wire(code.as_str()))
        {
            Some(code) => AppError::from_rejection(code, error.to_string()),
            None => AppError::capability_denied(error.to_string()),
        }
    })?;
    state
        .device_credentials()
        .device_revocation_gate_status(&device_gate)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ensure_allowed()
        .map_err(|error| {
            match error
                .conflict_code()
                .and_then(|code| arkret_wire::ErrorCode::from_wire(code.as_str()))
            {
                Some(code) => AppError::from_rejection(code, error.to_string()),
                None => AppError::capability_denied(error.to_string()),
            }
        })?;
    let principal_id = DidCoreId::new(session.actor).map_err(|error| {
        AppError::capability_denied(format!("invalid authenticated principal: {error}"))
    })?;
    Ok(Some(AccountId::new(principal_id, state.service_core_id())))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.open.device_pairing.read.status",
        summary = "Poll a device pairing request status",
        tags("device_pairing")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.open.device_pairing.read.status.v1"))]
pub(super) async fn device_pairing_status(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<DevicePairingStatusResponseBody> {
    reject_device_pairing_query(req)?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = req
        .parse_json::<DevicePairingStatusRequestBody>()
        .await
        .map_err(|_| AppError::json_invalid("invalid device pairing status request body"))?;
    let outcome = state
        .account_authority_device_pairing()
        .status(state, &body)
        .await?;
    outcome.validate().map_err(|error| {
        crate::app_error!(
            TemporarilyUnavailable,
            "invalid device pairing status from Account Authority: {error}"
        )
    })?;
    json_ok(outcome)
}

fn reject_device_pairing_query(req: &Request) -> Result<(), AppError> {
    if req.uri().query().is_none() {
        return Ok(());
    }
    Err(AppError::schema_violation(
        "device pairing inputs must be sent in the JSON body, never in URL path or query",
    ))
}

fn is_device_pairing_token_shape(value: &str) -> bool {
    (22..=512).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn device_pairing_not_found() -> AppError {
    AppError::not_found("device pairing token not found")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_handoff_handlers_have_no_local_pairing_store_access() {
        let source = include_str!("device_pairing_open.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production source precedes tests");
        assert!(!production.contains(".stage("));
        assert!(production.contains(".resolve(state, &body, authenticated_account_id)"));
        assert!(production.contains(".status(state, &body)"));
        assert!(!production.contains(".device_pairings()"));
        assert!(!production.contains("DevicePairingState"));
        assert!(!production.contains("DevicePairingRecord"));
    }

    #[test]
    fn device_pairing_token_shape_enforces_bounds_and_base64url_alphabet() {
        assert!(is_device_pairing_token_shape(&"A".repeat(22)));
        assert!(is_device_pairing_token_shape(&"z-_9".repeat(128)));
        assert!(!is_device_pairing_token_shape(&"A".repeat(21)));
        assert!(!is_device_pairing_token_shape(&"A".repeat(513)));
        assert!(!is_device_pairing_token_shape("not+base64url/token===="));
    }
}

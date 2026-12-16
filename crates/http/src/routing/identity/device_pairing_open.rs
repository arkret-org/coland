//! Server-mediated device-pairing short-link surface (mirrors the agent-pairing
//! `open` template). Mounted UNAUTHENTICATED under `/_arkret/open`:
//!
//! - `POST /_arkret/open/device-pairings/resolve`          —
//!   `ak.open.device_pairing.read.resolve.v1`
//! - `POST /_arkret/open/device-pairings/status`  — `ak.open.device_pairing.read.status.v1`
//!
//! Security: these handlers take NO `AuthArgs` and never call
//! `authenticated_session`. They retain the public rate bucket and body-shape
//! checks, then forward the exact public DTO through the typed Account
//! Authority port. They never save, read, cache, or derive pairing business
//! state locally. Until an RFC 9421 service-to-service transport is installed,
//! that port fails closed as `temporarily_unavailable`; the older deployment
//! bearer is not a fallback. The resolve token is accepted only in the JSON
//! body, never the URL.

use arkret_models_collaboration::device_pairing::{
    DevicePairingBootstrap, DevicePairingResolveRequestBody, DevicePairingStatusRequestBody,
    DevicePairingStatusResponseBody,
};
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
) -> JsonResult<DevicePairingBootstrap> {
    reject_device_pairing_query(req)?;
    let state = depot.get_typed::<AppState>().expect("state injected");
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
        .resolve(state, &body)
        .await?;
    json_ok(outcome)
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
    #[test]
    fn public_handoff_handlers_have_no_local_pairing_store_access() {
        let source = include_str!("device_pairing_open.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production source precedes tests");
        assert!(!production.contains(".stage("));
        assert!(production.contains(".resolve(state, &body)"));
        assert!(production.contains(".status(state, &body)"));
        assert!(!production.contains(".device_pairings()"));
        assert!(!production.contains("DevicePairingState"));
        assert!(!production.contains("DevicePairingRecord"));
    }
}

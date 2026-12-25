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

    #[tokio::test]
    async fn open_pairing_reads_forward_only_the_valid_body_and_do_not_cache_authority_state() {
        use salvo::test::{ResponseExt as _, TestClient};
        use serde_json::json;
        use tokio::io::AsyncWriteExt as _;

        use crate::routing::identity::auth_grant_dpop::tests::read_mock_http_request;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = crate::config::AppConfig::test_default();
        config.development_mode = true;
        config.seed_demo_data = false;
        config.account_authority_url = Some(format!("http://{}", listener.local_addr().unwrap()));
        config.register_test_internal_authority_channel("pairing-test");
        let service = salvo::Service::new(
            open_router().hoop(salvo::affix_state::inject(AppState::new(config, None))),
        );
        let resolve = json!({"pairing_token": "A".repeat(32)});
        let status = json!({
            "device_pairing_request_id": "ak:device_pairing_request:01999999-0000-7000-8000-00000000feed",
            "pairing_code": "ABCD2345",
        });
        // The same status key must call the authority on every read, even after a
        // success. A backend failure must not replay a cached success.
        let expected = [
            ("resolutions", resolve.clone(), "404 Not Found", "{}"),
            (
                "status-queries",
                status.clone(),
                "200 OK",
                r#"{"state":"expired"}"#,
            ),
            (
                "status-queries",
                status.clone(),
                "503 Service Unavailable",
                "{}",
            ),
        ];
        let authority = tokio::spawn(async move {
            for (operation, body, code, answer) in expected {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (headers, request) = read_mock_http_request(&mut stream).await;
                let headers = String::from_utf8(headers).unwrap();
                assert!(headers.starts_with(&format!(
                    "POST /_coauth/internal/device-pairing/{operation} HTTP/"
                )));
                assert!(
                    headers
                        .lines()
                        .any(|h| h.eq_ignore_ascii_case("authorization: Bearer pairing-test"))
                );
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&request).unwrap(),
                    body
                );
                let response = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let response = TestClient::post("http://server/device-pairings/resolve")
            .json(&json!({"pairing_token":"short"}))
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        let response = TestClient::post("http://server/device-pairings/resolve")
            .json(&resolve)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        let mut response = TestClient::post("http://server/device-pairings/status")
            .json(&status)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(
            response.take_json::<serde_json::Value>().await.unwrap(),
            json!({"state":"expired"})
        );
        let response = TestClient::post("http://server/device-pairings/status")
            .json(&status)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
        tokio::time::timeout(std::time::Duration::from_secs(5), authority)
            .await
            .unwrap()
            .unwrap();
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

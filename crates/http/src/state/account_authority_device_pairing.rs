use std::time::Duration;

use arkret_models_kernel::device_pairing::{
    DevicePairingResolveRequestBody, DevicePairingResolveResponseBody,
    DevicePairingStatusRequestBody, DevicePairingStatusResponseBody,
};
use arkret_wire::AccountId;
use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};

use super::AppState;
use crate::error::AppError;

const RESOLVE_PATH: &str = "/_coauth/internal/device-pairing/resolutions";
const STATUS_PATH: &str = "/_coauth/internal/device-pairing/status-queries";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// One initial send plus one retry when no HTTP response was received.
const TRANSPORT_ATTEMPTS: usize = 2;

/// Public pairing resolution and status are read-only Account Authority operations.
#[async_trait]
pub trait AccountAuthorityDevicePairingPort: Send + Sync {
    async fn resolve(
        &self,
        state: &AppState,
        request: &DevicePairingResolveRequestBody,
        authenticated_account_id: Option<AccountId>,
    ) -> Result<DevicePairingResolveResponseBody, AppError>;

    async fn status(
        &self,
        state: &AppState,
        request: &DevicePairingStatusRequestBody,
    ) -> Result<DevicePairingStatusResponseBody, AppError>;
}

#[derive(serde::Serialize)]
struct PrivateDevicePairingResolveRequest<'a> {
    pairing_token: &'a arkret_wire::NonEmptyString,
    #[serde(skip_serializing_if = "Option::is_none")]
    authenticated_account_id: Option<&'a AccountId>,
}

/// Production Station -> Account Authority private TCB transport.
///
/// This client authenticates only with the deployment's registered shared
/// secret. It emits no Arkret operation selector, Content-Digest, RFC 9421
/// signature, or source/destination identity headers.
#[derive(Debug, Default)]
pub(crate) struct PrivateAccountAuthorityDevicePairing;

#[async_trait]
impl AccountAuthorityDevicePairingPort for PrivateAccountAuthorityDevicePairing {
    async fn resolve(
        &self,
        state: &AppState,
        request: &DevicePairingResolveRequestBody,
        authenticated_account_id: Option<AccountId>,
    ) -> Result<DevicePairingResolveResponseBody, AppError> {
        let payload = PrivateDevicePairingResolveRequest {
            pairing_token: &request.pairing_token,
            authenticated_account_id: authenticated_account_id.as_ref(),
        };
        post_json(state, RESOLVE_PATH, "device pairing resolve", &payload).await
    }

    async fn status(
        &self,
        state: &AppState,
        request: &DevicePairingStatusRequestBody,
    ) -> Result<DevicePairingStatusResponseBody, AppError> {
        post_json(state, STATUS_PATH, "device pairing status", request).await
    }
}

async fn post_json<Request, Response>(
    state: &AppState,
    path: &'static str,
    operation: &str,
    request: &Request,
) -> Result<Response, AppError>
where
    Request: serde::Serialize + ?Sized,
    Response: serde::de::DeserializeOwned,
{
    let channel = state
        .config()
        .internal_authority_channel
        .as_ref()
        .ok_or_else(|| unavailable(operation, "private authority channel is not configured"))?;
    let target = channel
        .operation_url(path)
        .map_err(|error| unavailable(operation, error.to_string()))?;
    let headers = private_headers_with_credential(channel.credential())?;
    let (target_url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        &target,
        operation,
        state.config().development_mode,
        REQUEST_TIMEOUT,
    )
    .map_err(|error| unavailable(operation, error))?;
    let body = arkret_canonical::canonical_json_bytes(request)
        .map_err(|error| unavailable(operation, format!("canonical request failed: {error}")))?;

    for attempt in 0..TRANSPORT_ATTEMPTS {
        match client
            .post(target_url.clone())
            .headers(headers.clone())
            .body(body.clone())
            .send()
            .await
        {
            Ok(response) => return decode_response(response, operation).await,
            Err(error) if attempt + 1 < TRANSPORT_ATTEMPTS => {
                tracing::warn!(%error, %operation, "retrying Account Authority request after transport failure");
            }
            Err(error) => return Err(unavailable(operation, error.to_string())),
        }
    }
    unreachable!("the bounded transport loop returns on its final attempt")
}

fn private_headers_with_credential(credential: &str) -> Result<HeaderMap, AppError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    insert_header(
        &mut headers,
        AUTHORIZATION.as_str(),
        &format!("Bearer {credential}"),
    )?;

    Ok(headers)
}

fn insert_header(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<(), AppError> {
    let value = HeaderValue::from_str(value)
        .map_err(|error| unavailable("device pairing", format!("invalid {name}: {error}")))?;
    headers.insert(name, value);
    Ok(())
}

async fn decode_response<Response>(
    response: reqwest::Response,
    operation: &str,
) -> Result<Response, AppError>
where
    Response: serde::de::DeserializeOwned,
{
    let status = response.status();
    let body = response
        .bytes()
        .await
        .map_err(|error| unavailable(operation, format!("response read failed: {error}")))?;
    if status.is_success() {
        return serde_json::from_slice(&body)
            .map_err(|error| unavailable(operation, format!("invalid response: {error}")));
    }

    // Only protocol failures that belong to the public pairing contract cross
    // the process boundary. Signature/configuration/topology failures collapse
    // to temporarily_unavailable rather than exposing the internal split.
    let remote_code = serde_json::from_slice::<arkret_wire::problem_details::Problem>(&body)
        .ok()
        .and_then(|problem| problem.error_code());
    if status == StatusCode::NOT_FOUND
        && remote_code.is_none_or(|code| code == arkret_wire::ErrorCode::NotFound)
    {
        return Err(AppError::not_found("device pairing request not found"));
    }
    if status == StatusCode::CONFLICT
        && remote_code == Some(arkret_wire::ErrorCode::DuplicateConflict)
    {
        return Err(crate::app_error!(
            DuplicateConflict,
            "device pairing stage idempotency conflict",
        ));
    }
    Err(unavailable(
        operation,
        format!("Account Authority returned HTTP {status}"),
    ))
}

fn unavailable(operation: &str, detail: impl std::fmt::Display) -> AppError {
    tracing::warn!(%operation, %detail, "Account Authority device-pairing transport unavailable");
    crate::app_error!(
        TemporarilyUnavailable,
        format!("{operation} is temporarily unavailable"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_headers_are_bearer_only_on_reads() {
        let headers = private_headers_with_credential("shared-secret").unwrap();
        assert_eq!(headers[AUTHORIZATION], "Bearer shared-secret");
        assert_eq!(headers.len(), 2);
    }

    #[test]
    fn private_resolve_request_serializes_anonymous_and_authenticated_shapes() {
        let token = arkret_wire::NonEmptyString::new("A".repeat(32)).unwrap();
        let anon = PrivateDevicePairingResolveRequest {
            pairing_token: &token,
            authenticated_account_id: None,
        };
        let anon_json = serde_json::to_value(&anon).unwrap();
        assert_eq!(
            anon_json,
            serde_json::json!({ "pairing_token": token.as_str() })
        );

        let account_id = AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:coland.example").unwrap(),
        );
        let authed = PrivateDevicePairingResolveRequest {
            pairing_token: &token,
            authenticated_account_id: Some(&account_id),
        };
        let authed_json = serde_json::to_value(&authed).unwrap();
        assert_eq!(
            authed_json,
            serde_json::json!({
                "pairing_token": token.as_str(),
                "authenticated_account_id": account_id,
            })
        );
    }
}

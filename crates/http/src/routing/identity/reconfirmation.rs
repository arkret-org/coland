//! Limited generation rollover exchange. Neither endpoint issues a business grant.
use arkret_signatures::reconfirmation::{verify_exchange, verify_response_binding};
use arkret_wire::{
    EndpointReconfirmationExchangeRequestBody as Exchange,
    EndpointReconfirmationRegisterRequestBody as Register,
    EndpointReconfirmationResponseBody as Record,
};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_storage::{EndpointReconfirmation, PersistenceError};
use salvo::extract::JsonBody;
use salvo::prelude::*;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;

pub(crate) fn self_router() -> Router {
    Router::with_path("endpoint-reconfirmations").push(Router::with_path("register").post(register))
}
pub(crate) fn gate_router() -> Router {
    Router::with_path("gate/station/endpoint-reconfirmations/exchange").post(exchange)
}
fn unknown() -> AppError {
    AppError::not_found("no matching survivor record")
}
fn check_key(req: &Request, body: &impl serde::Serialize) -> Result<(), AppError> {
    let key = arkret_canonical::canonical_sha256(body)
        .map_err(|_| AppError::json_invalid("invalid reconfirmation body"))?;
    let mut headers = req.headers().get_all("idempotency-key").iter();
    if req.uri().query().is_some()
        || headers.next().and_then(|v| v.to_str().ok()) != Some(key.as_str())
        || headers.next().is_some()
    {
        return Err(AppError::param_invalid(
            "expected a body-bound Idempotency-Key and no query",
        ));
    }
    Ok(())
}
fn reply(result: coland_storage::PersistenceResult<EndpointReconfirmation>) -> JsonResult<Record> {
    let record = result.map_err(|e| match e {
        PersistenceError::Database(_) | PersistenceError::Internal(_) => {
            AppError::internal("reconfirmation storage unavailable")
        }
        _ => unknown(),
    })?;
    let response = Record {
        candidate: record.candidate,
        candidate_digest: record.candidate_digest,
        current_endpoint_auth_bundle: record.current_endpoint_auth_bundle,
        candidate_pop_signature: record.candidate_pop_signature,
    };
    verify_response_binding(&response, arkret_canonical::Timestamp::now())
        .map_err(|_| unknown())?;
    json_ok(response)
}
#[handler]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.endpoint_reconfirmation.command.register.v1")
)]
async fn register(
    aa: AuthArgs,
    body: JsonBody<Register>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<Record> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let candidate = body.into_inner().candidate;
    check_key(req, &candidate)?;
    let account = super::auth_grant_dpop::authenticated_session_account_id(state, &session).await?;
    let Some(issuer_device_id) = session
        .human_device_id()
        .and_then(|raw| arkret_wire::DeviceId::new(raw.to_owned()).ok())
    else {
        return Err(unknown());
    };
    if account.station_id.as_str() != state.service_id() || candidate.account_id != account {
        return Err(unknown());
    }
    reply(
        state
            .endpoint_authority()
            .register_endpoint_reconfirmation(
                &issuer_device_id,
                &candidate,
                arkret_canonical::Timestamp::now(),
            )
            .await,
    )
}
#[handler]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.gate.station.endpoint_reconfirmation.command.exchange.v1")
)]
async fn exchange(
    body: JsonBody<Exchange>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<Record> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    if [
        "authorization",
        "dpop",
        "signature",
        "signature-input",
        "source-service-id",
        "arkret-managed-device",
        "arkret-realm-actor-control",
    ]
    .iter()
    .any(|name| req.headers().contains_key(*name))
    {
        return Err(AppError::unauthenticated(
            "reconfirmation accepts only original-key holder proof",
        ));
    }
    let body = body.into_inner();
    let mut keys = req.headers().get_all("idempotency-key").iter();
    let key = keys
        .next()
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::param_invalid("missing Idempotency-Key"))?;
    if keys.next().is_some() || req.uri().query().is_some() {
        return Err(AppError::param_invalid("ambiguous exchange request"));
    }
    let now = arkret_canonical::Timestamp::now();
    if body.account_id.station_id.as_str() != state.service_id() {
        return Err(unknown());
    }
    verify_exchange(&body, now).map_err(|_| unknown())?;
    reply(
        state
            .endpoint_authority()
            .endpoint_reconfirmation(&body, key)
            .await,
    )
}

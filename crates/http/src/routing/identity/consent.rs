//! Holder-private Consent routes.
//!
//! Caller-signed Events are admitted by the PCR current unit. Holder reads
//! and introduction evidence use that same durable current, without caches.

use arkret_models_collaboration::consent_operations::{
    ConsentPage, ConsentRequestRequestBody, ConsentRequestResponseBody,
};
use salvo::extract::JsonBody;
use salvo::prelude::*;

use super::AuthArgs;
use crate::error::AppError;
use crate::state::AppState;
use crate::{JsonResult, json_ok};

pub(super) fn router() -> Router {
    Router::with_path("consents")
        .get(list_consents)
        .push(Router::with_path("request").post(request_consent))
}

#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.self.consent.read.list.v1"))]
async fn list_consents(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ConsentPage> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    super::auth_grant_dpop::authenticated_session_account_id(state, &session).await?;
    let query = crate::routing::frozen_self_list::query(req, 200, &[])?;
    json_ok(crate::routing::consent_private::list(state, &session, &query).await?)
}

#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.self.consent.command.request.v1"))]
async fn request_consent(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    body: JsonBody<ConsentRequestRequestBody>,
) -> JsonResult<ConsentRequestResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let body = body.into_inner();
    body.validate()
        .map_err(|error| AppError::param_invalid(format!("consent request: {error}")))?;
    let requester =
        super::auth_grant_dpop::authenticated_session_account_id(state, &session).await?;
    let actor = super::session_actor::validated_session_actor(state, &session).await?;
    if actor.as_account_id() != Some(&requester) {
        return Err(AppError::unauthenticated(
            "Consent requester differs from its authenticated Account",
        ));
    }
    if requester.station_id != state.service_core_id() {
        return Err(AppError::unauthenticated(
            "Consent requester is not hosted here",
        ));
    }
    let idempotency_key = crate::routing::consent_private::request_key(req)?;
    crate::routing::consent_private::request(
        state,
        arkret_wire::ServiceOperationId::SelfConsentCommandRequestV1,
        arkret_models_collaboration::consent_operations::PeerConsentRequestBody {
            requester_actor_id: actor,
            holder_account_id: body.holder_account_id,
            consent_scope: body.consent_scope,
        },
        idempotency_key,
    )
    .await
}

pub(crate) fn consent_error(error: coland_services::ServiceError) -> AppError {
    use arkret_wire::ErrorCode;
    use coland_services::ServiceError;
    let code = match &error {
        ServiceError::NotFound(_) => ErrorCode::NotFound,
        ServiceError::SchemaViolation(_) => ErrorCode::SchemaViolation,
        ServiceError::MlsApprovalShortfall(problem) => {
            return AppError::from_frozen_problem((**problem).clone());
        }
        ServiceError::UnsupportedEventKind(_) => ErrorCode::Unsupported,
        ServiceError::Conflict(detail) => detail
            .split_once(':')
            .and_then(|(code, _)| ErrorCode::from_wire(code.trim()))
            .or_else(|| {
                error
                    .conflict_code()
                    .and_then(|code| ErrorCode::from_wire(code.as_str()))
            })
            .unwrap_or(ErrorCode::CapabilityDenied),
        ServiceError::Database(_) | ServiceError::Internal(_) => ErrorCode::InternalError,
    };
    AppError::from_rejection(code, error.to_string())
}

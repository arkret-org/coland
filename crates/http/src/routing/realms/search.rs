//! Authorized plaintext-scope Realm search endpoint
//! (`POST /_arkret/self/realms/{realm_id}/search`,
//! `ak.self.realm.content.read.search.v1`).

use arkret_identifiers::RealmId;
use arkret_models_collaboration::objects::queries::{SearchRequestBody, SearchResponseBody};
use arkret_wire::ReasonCode;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::PathParam;
use salvo::prelude::*;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.realm.content.read.search",
        summary = "Search authorized plaintext Realm content",
        tags("realm_search")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.realm.content.read.search.v1"))]
pub(crate) async fn search_realm_content(
    aa: AuthArgs,
    realm_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SearchResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let subject =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    let realm = RealmId::new(realm_id.into_inner())
        .map_err(|error| AppError::param_invalid(format!("realm_id: {error}")))?;

    let body: SearchRequestBody = req
        .parse_json()
        .await
        .map_err(|error| AppError::schema_violation(format!("invalid search request: {error}")))?;
    body.validate()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;

    let response = state
        .content_authority()
        .authorized_plaintext_search(
            &realm,
            &subject,
            &state.service_core_id(),
            &body,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(|error| match error {
            coland_storage::PersistenceError::Conflict(ref message)
                if message.starts_with(ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN) =>
            {
                AppError::capability_denied(
                    "server-side plaintext search is forbidden for this encrypted or unauthorized scope",
                )
                .with_reason_code(ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN)
            }
            coland_storage::PersistenceError::Conflict(ref message)
                if message.starts_with(ReasonCode::CURSOR_INVALID) =>
            {
                AppError::param_invalid("invalid search continuation cursor")
                    .with_reason_code(ReasonCode::CURSOR_INVALID)
            }
            coland_storage::PersistenceError::Conflict(ref message)
                if message.starts_with(ReasonCode::CURSOR_INTEGRITY_INVALID) =>
            {
                crate::app_error!(StreamResyncRequired, "search cursor does not bind this query")
                    .with_reason_code(ReasonCode::CURSOR_INTEGRITY_INVALID)
            }
            coland_storage::PersistenceError::Conflict(ref message)
                if message.starts_with(ReasonCode::CURSOR_EXPIRED) =>
            {
                crate::app_error!(StreamResyncRequired, "search cursor has expired")
                    .with_reason_code(ReasonCode::CURSOR_EXPIRED)
            }
            coland_storage::PersistenceError::SchemaViolation(message) => {
                AppError::schema_violation(message)
            }
            other => AppError::internal(other.to_string()),
        })?
        .ok_or_else(|| AppError::not_found("not found"))?;

    json_ok(response)
}

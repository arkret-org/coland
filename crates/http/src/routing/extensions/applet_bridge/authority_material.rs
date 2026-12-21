//! Service-owned dependency material; this read grants no business authority.
use arkret_models_applet::applet_installation_authority::{
    AppletAuthorityMaterialRequestBody, AppletAuthorityMaterialResponseBody,
};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::JsonBody;
use salvo::prelude::*;

use crate::state::AppState;

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.edge.applet.authority_material.read.resolve",
        tags("extensions")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn read(
    body: JsonBody<AppletAuthorityMaterialRequestBody>,
    depot: &mut Depot,
) -> JsonResult<AppletAuthorityMaterialResponseBody> {
    let verified = depot
        .remove_typed::<super::signature::VerifiedAppletAuthorityService>()
        .map_err(|_| AppError::unauthenticated("Applet Service signature missing"))?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = body.into_inner();
    request
        .validate()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    if request.effective_scope != verified.effective_scope {
        return Err(AppError::capability_denied(
            "authenticated Applet scope differs",
        ));
    }
    let outcome = state
        .content_authority()
        .applet_authority_material(
            &verified.applet_id,
            &verified.service_id,
            &verified.authenticated_document,
            &state.service_core_id(),
            &request,
        )
        .await
        .map_err(|error| match error {
            coland_storage::PersistenceError::Conflict(_) => {
                AppError::not_found("requested authority material unavailable")
            }
            _ => {
                tracing::error!(%error,"Applet authority material read failed");
                AppError::internal("unable to read Applet authority material")
            }
        })?;
    json_ok(outcome)
}

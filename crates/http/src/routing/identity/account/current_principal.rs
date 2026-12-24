use arkret_models_identity::CurrentPrincipalResponseBody;
use arkret_wire::ErrorCode;
use coland_storage::CurrentPrincipalRead;

use super::*;

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.account.current_principal.resource.get",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn resolve(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<CurrentPrincipalResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    if req.uri().query().is_some()
        || !req
            .payload()
            .await
            .map_err(|_| AppError::param_invalid("invalid principal request"))?
            .is_empty()
    {
        return Err(AppError::param_invalid(
            "current principal accepts no selectors",
        ));
    }
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    let account_id = actor
        .as_account_id()
        .ok_or_else(|| AppError::not_found("current principal not found"))?;
    let read = state
        .principal_directory()
        .current_principal(account_id)
        .await
        .map_err(|_| crate::app_error!(TemporarilyUnavailable, "current principal unavailable",))?;
    let CurrentPrincipalRead::Ready {
        pcr_realm_id,
        projection,
        ..
    } = read
    else {
        // Authentication establishes that this own account exists; no creation
        // anchor/current cell yet is unavailable, not an absent profile.
        return Err(crate::app_error!(
            TemporarilyUnavailable,
            "current principal unavailable",
        ));
    };
    let result = CurrentPrincipalResponseBody {
        principal_control_realm_id: pcr_realm_id,
        resolution_projection: projection,
    };
    result.validate_for_request(account_id).map_err(|error| {
        let code = if error.error_code() == Some(ErrorCode::PayloadTooLarge) {
            ErrorCode::PayloadTooLarge
        } else {
            ErrorCode::TemporarilyUnavailable
        };
        AppError::from_rejection(code, "current principal result unavailable")
    })?;
    json_ok(result)
}

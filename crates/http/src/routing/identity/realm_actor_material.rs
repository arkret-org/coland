//! Exact private Realm actor material; callers cannot select another identity.
use arkret_models_applet::RealmActorMaterialRequestBody;
use coland_http::error::AppError;
use salvo::prelude::*;

use crate::state::AppState;

pub(crate) fn router() -> Router {
    Router::with_path("realm-actors/material/resolve").post(read)
}

#[handler]
async fn read(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    match (
        req.headers().contains_key("source-service-id"),
        req.headers().contains_key("authorization"),
    ) {
        (false, true) => {
            return Box::pin(super::realm_actor_account_material::read_account(
                req, depot, res,
            ))
            .await;
        }
        (true, false) => {}
        _ => {
            return AppError::unauthenticated("expected Service signature or Account session")
                .write(req, depot, res)
                .await;
        }
    }
    let state = depot.get_typed::<AppState>().expect("state injected");
    let result = read_service_material(state, req).await;
    match result {
        Ok(outcome) => {
            res.headers_mut().insert(
                salvo::http::header::CACHE_CONTROL,
                salvo::http::HeaderValue::from_static("no-store"),
            );
            res.render(Json(outcome));
        }
        Err(error) => error.write(req, depot, res).await,
    }
}

async fn read_service_material(
    state: &AppState,
    req: &mut Request,
) -> Result<arkret_models_applet::RealmActorMaterialResponseBody, AppError> {
    let operation = arkret_wire::ServiceOperationId::SelfRealmActorMaterialReadResolveV1;
    if arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
        != Some(operation)
    {
        return Err(AppError::not_found("Realm actor material not found"));
    }
    let service = req
        .extensions_mut()
        .remove::<crate::routing::extensions::applet_bridge::VerifiedAppletService>()
        .ok_or_else(|| AppError::unauthenticated("verified Service required"))?;
    let caller = coland_storage::RealmActorMaterialCaller::Service {
        service_id: service.service_id,
        verification_method: service.verification_method,
        public_key: service.public_key,
        authenticated_document: service.authenticated_document,
        expires_at: service.expires_at,
    };
    let bytes = req
        .payload()
        .await
        .map_err(|_| AppError::json_invalid("invalid Realm material body"))?;
    if bytes.len() > 4_194_304 {
        return Err(AppError::schema_violation(
            "Realm material body exceeds 4 MiB",
        ));
    }
    arkret_canonical::canonical::validate_canonical_bytes(bytes)
        .map_err(|_| AppError::json_invalid("Realm material body is not canonical"))?;
    let request: RealmActorMaterialRequestBody = serde_json::from_slice(bytes)
        .map_err(|_| AppError::schema_violation("invalid Realm material selector"))?;
    request
        .validate()
        .map_err(|_| AppError::schema_violation("invalid Realm material selector"))?;
    supply(state, &request, &caller).await
}

pub(super) async fn supply(
    state: &AppState,
    request: &RealmActorMaterialRequestBody,
    caller: &coland_storage::RealmActorMaterialCaller,
) -> Result<arkret_models_applet::RealmActorMaterialResponseBody, AppError> {
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|_| AppError::internal("invalid material signing method"))?;
    state
        .authority_commits()
        .read_realm_actor_material(
            request,
            caller,
            &state.service_core_id(),
            &method,
            state.station_signing_key().as_ref(),
        )
        .await
        .map_err(|error| match error {
            coland_services::ServiceError::NotFound(_) => {
                AppError::not_found("Realm actor material not found")
            }
            _ => {
                tracing::warn!(error = ?error, "private Realm material supply failed");
                crate::app_error!(
                    TemporarilyUnavailable,
                    "Realm actor material is unavailable"
                )
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn private_material_does_not_dispatch_device_or_missing_credentials_to_accounts() {
        assert!(
            arkret_wire::applet_managed_device_scope_rule(
                arkret_wire::ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
            )
            .is_none()
        );
        let service = salvo::Service::new(router());
        for header in [
            None,
            Some("arkret-managed-device"),
            Some("arkret-realm-actor-control"),
        ] {
            let mut request =
                salvo::test::TestClient::post("http://server/realm-actors/material/resolve");
            if let Some(name) = header {
                request = request.add_header(name, "unsupported", true);
            }
            let response = request.send(&service).await;
            assert_eq!(
                response.status_code,
                Some(StatusCode::UNAUTHORIZED),
                "{header:?}"
            );
        }
    }
}

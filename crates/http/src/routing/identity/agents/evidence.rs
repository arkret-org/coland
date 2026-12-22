//! Resolve authenticated Station histories for producer verification.

use arkret_models_identity::AuthenticatedServiceResolution;

use crate::state::AppState;

/// Fetch the method-native service history used by a historical service
/// signature. The compact signer-key evidence does not carry this history.
pub(crate) async fn fetch_service_resolution(
    state: &AppState,
    service_id: &arkret_wire::DidCoreId,
    base_url: Option<&str>,
) -> Result<AuthenticatedServiceResolution, ServiceResolutionUnavailable> {
    if service_id == &state.service_core_id() {
        return crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await
            .map_err(|_| ServiceResolutionUnavailable);
    }
    let resolved_base;
    let base_url = match base_url.filter(|value| !value.trim().is_empty()) {
        Some(value) => value,
        None => {
            resolved_base = crate::routing::federation::resolved_peer_base_url(
                state,
                service_id.as_str(),
                arkret_wire::ServiceKind::Station.as_str(),
                false,
            )
            .await
            .map_err(|_| ServiceResolutionUnavailable)?;
            &resolved_base
        }
    };
    let path = arkret_models_identity::canonical_service_resolution_path(service_id);
    let target = format!("{}{}", base_url.trim_end_matches('/'), path);
    let (url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        &target,
        "historical service resolution",
        state.config().development_mode,
        std::time::Duration::from_secs(10),
    )
    .map_err(|_| ServiceResolutionUnavailable)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| ServiceResolutionUnavailable)?;
    if !response.status().is_success() {
        return Err(ServiceResolutionUnavailable);
    }
    let body = response
        .bytes()
        .await
        .map_err(|_| ServiceResolutionUnavailable)?;
    if body.len() > 1024 * 1024 {
        return Err(ServiceResolutionUnavailable);
    }
    serde_json::from_slice(&body).map_err(|_| ServiceResolutionUnavailable)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ServiceResolutionUnavailable;

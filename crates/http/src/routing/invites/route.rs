//! Resolve only the Station selected by the signed invitee account.
use arkret_models_identity::ServiceResolutionCarrier;
use arkret_models_kernel::governance::invite_addressing::PrincipalLocator;
use arkret_wire::DidCoreId;
use coland_http::error::AppError;

use crate::state::AppState;

pub(super) fn no_route() -> AppError {
    // A URL, locator or verifier diagnostic may contain private route material.
    crate::app_error!(
        FailedPrecondition,
        "no authenticated invite recipient route"
    )
}

pub(super) async fn verified_invite_route(
    state: &AppState,
    target: &DidCoreId,
    hint: Option<&ServiceResolutionCarrier>,
    locator: Option<&PrincipalLocator>,
) -> Result<(), AppError> {
    if let Some(original) = locator {
        if hint.is_some() || original.account_id.station_id != *target {
            return Err(AppError::param_invalid(
                "conflicting invite locator or recipient",
            ));
        }
        original
            .validate_minimal()
            .map_err(|_| AppError::param_invalid("invalid invite locator"))?;
    }
    let local = target.as_str() == state.service_id();
    let resolution = if local {
        // Never dereference a caller's local hint. Local routing is already
        // fixed by authentication, but local locators still require a signature.
        if locator.is_none() {
            return Ok(());
        }
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?
    } else {
        if let Some(carrier) = locator.map(|v| &v.service_resolution).or(hint) {
            // Reuse the shared egress, native DID, rollback and Describe checks.
            // Only the verified projection is retained by the resolver.
            state
                .service_route_resolver()
                .map_err(|_| no_route())?
                .resolve_carrier(
                    carrier,
                    target,
                    "station",
                    arkret_canonical::Timestamp::now(),
                )
                .await
                .map_err(|_| no_route())?;
        }
        let route = crate::routing::federation::resolved_peer_route(
            state,
            target.as_str(),
            "station",
            false,
        )
        .await
        .map_err(|_| no_route())?;
        if route.service_id() != target || !route.is_routable_at(arkret_canonical::Timestamp::now())
        {
            return Err(no_route());
        }
        route.authenticated_resolution.ok_or_else(no_route)?
    };
    if let Some(original) = locator {
        arkret_identity::verify_principal_locator(
            original,
            &original.account_id,
            &resolution,
            None,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(|_| crate::app_error!(SignatureInvalid, "invalid invite locator acceptance"))?;
    }
    Ok(())
}

//! Verified current governor lookup shared by native forwarding flows.
use coland_services::{ServiceError, ServiceResult};

use super::AppState;
pub(crate) async fn verified_governor(
    state: &AppState,
    realm: &arkret_wire::RealmId,
    hints: Option<&[arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidate]>,
) -> ServiceResult<coland_storage::CurrentRealmAuthority> {
    let current = state.authority_commits().current_authority(realm).await?;
    if hints.is_none()
        && let Some(authority) = &current
        && authority.service_id == state.service_core_id()
    {
        return Ok(authority.clone());
    }
    Ok(verify_locator(state, realm, hints, current.as_ref())
        .await?
        .current_authority())
}

/// Keep the verified chain and historical keys for replay. A retired
/// governor may relay the new authority's nonce-bound bundle.
pub(crate) async fn scan_authority(
    state: &AppState,
    realm: &arkret_wire::RealmId,
) -> ServiceResult<crate::routing::realm_join::LocatedRealmAuthority> {
    let current = state.authority_commits().current_authority(realm).await?;
    verify_locator(state, realm, None, current.as_ref()).await
}

/// The trigger signer or a prior destination is a locator only. Even when
/// there is no cached cut the complete nonce-bound authority chain is required.
pub(crate) async fn feedback_authority(
    state: &AppState,
    realm: &arkret_wire::RealmId,
    hint: &arkret_wire::DidCoreId,
) -> ServiceResult<crate::routing::realm_join::LocatedRealmAuthority> {
    use arkret_models_kernel::governance::realm_join_intake::{
        AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
    };
    let current = state.authority_commits().current_authority(realm).await?;
    if let Some(cached) = current.as_ref() {
        let verified = verify_locator(state, realm, None, Some(cached)).await;
        if verified.is_ok() || cached.service_id == *hint {
            return verified;
        }
    }
    let candidates = [RealmJoinCandidate {
        service_kind: RealmJoinCandidateServiceKind::Station,
        service_id: hint.clone(),
        endpoint_url: None,
        source: AuthorityLocatorSource::Cache,
    }];
    verify_locator(state, realm, Some(&candidates), current.as_ref()).await
}

async fn verify_locator(
    state: &AppState,
    realm: &arkret_wire::RealmId,
    hints: Option<&[arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidate]>,
    current: Option<&coland_storage::CurrentRealmAuthority>,
) -> ServiceResult<crate::routing::realm_join::LocatedRealmAuthority> {
    use arkret_models_kernel::governance::realm_join_intake::{
        AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
    };
    let cache;
    let candidates = if let Some(hints) = hints {
        hints
    } else {
        let authority = current.ok_or_else(|| {
            ServiceError::Conflict("revision_unavailable: Realm authority unavailable".to_owned())
        })?;
        cache = [RealmJoinCandidate {
            service_kind: RealmJoinCandidateServiceKind::Station,
            service_id: authority.service_id.clone(),
            endpoint_url: None,
            source: AuthorityLocatorSource::Cache,
        }];
        &cache
    };
    let nonce =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(rand::random::<
            [u8; 32],
        >()))
        .map_err(ServiceError::internal)?;
    let located =
        crate::routing::realm_join::resolve_verified_authority(state, realm, candidates, &nonce)
            .await
            .map_err(|error| {
                ServiceError::Conflict(format!(
                    "revision_unavailable: fresh governor unavailable: {error}"
                ))
            })?;
    let verified = located.current_authority();
    if let Some(current) = current
        && (verified.generation < current.generation
            || (verified.generation == current.generation && &verified != current))
    {
        return Err(ServiceError::Conflict(
            "revision_unavailable: governing cut conflicts with observed authority".to_owned(),
        ));
    }
    Ok(located)
}

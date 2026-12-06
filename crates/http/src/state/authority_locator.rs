//! Verified current governor lookup shared by native forwarding flows.
use coland_services::{ServiceError, ServiceResult};

use super::AppState;
pub(crate) async fn verified_governor(
    state: &AppState,
    realm: &arkret_wire::RealmId,
) -> ServiceResult<coland_storage::CurrentRealmAuthority> {
    let current = state
        .authority_commits()
        .current_authority(realm)
        .await?
        .ok_or_else(|| {
            ServiceError::Conflict("revision_unavailable: Realm authority unavailable".to_owned())
        })?;
    if current.service_id == state.service_core_id() {
        return Ok(current);
    }
    use arkret_models_collaboration::governance::realm_join_intake::{
        AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
    };
    let hint = RealmJoinCandidate {
        service_kind: RealmJoinCandidateServiceKind::Station,
        service_id: current.service_id.clone(),
        endpoint_url: None,
        source: AuthorityLocatorSource::Cache,
    };
    let nonce =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(rand::random::<
            [u8; 32],
        >()))
        .map_err(ServiceError::internal)?;
    let located =
        crate::routing::realm_join::resolve_verified_authority(state, realm, &[hint], &nonce)
            .await
            .map_err(|error| {
                ServiceError::Conflict(format!(
                    "revision_unavailable: fresh governor unavailable: {error}"
                ))
            })?;
    let verified = located.current_authority();
    if verified.generation < current.generation
        || (verified.generation == current.generation && verified != current)
    {
        return Err(ServiceError::Conflict(
            "revision_unavailable: governing cut conflicts with observed authority".to_owned(),
        ));
    }
    Ok(verified)
}

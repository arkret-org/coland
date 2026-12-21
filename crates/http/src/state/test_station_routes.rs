//! Supply the same authenticated native service histories to the production
//! route resolver and to peer signature verification in gateway tests.
use std::sync::Arc;

use arkret_models_identity::{AuthenticatedServiceResolution, ResolutionCommitment};
use arkret_wire::{DidCoreId, TrustDomainId};
use coland_services::service_route::{
    ServiceRouteFetcher, VerifiedRouteCandidate, VerifiedServiceDescribeMetadata,
};

use super::AppState;

struct Stations(Vec<VerifiedRouteCandidate>);

#[async_trait::async_trait]
impl ServiceRouteFetcher for Stations {
    async fn fetch_current(
        &self,
        id: &DidCoreId,
        kind: &str,
    ) -> coland_services::ServiceResult<Option<VerifiedRouteCandidate>> {
        Ok(self
            .0
            .iter()
            .find(|candidate| &candidate.evidence.service_id == id && kind == "station")
            .cloned())
    }
}

pub(super) async fn install_peers(receiver: &AppState, peers: &[&AppState]) {
    let mut descriptions = Vec::new();
    for peer in peers {
        let evidence =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                peer,
            )
            .await
            .unwrap();
        descriptions.push((evidence, peer.config().trust_domain.clone()));
    }
    install(receiver, descriptions);
}

pub(super) fn install(
    receiver: &AppState,
    sources: Vec<(AuthenticatedServiceResolution, TrustDomainId)>,
) {
    let candidates = sources
        .into_iter()
        .map(|(evidence, trust_domain)| {
            let route = evidence.projection().unwrap();
            assert_eq!(route.service_kind, "station");
            let description = VerifiedServiceDescribeMetadata {
                supported_profiles: Vec::new(),
                service_id: route.service_id,
                service_kind: route.service_kind,
                service_resolution: ResolutionCommitment {
                    did: route.did,
                    method_history_head: route.method_history_head,
                    version_id: route.version_id,
                },
                http_json_base_url: route.base_url,
                trust_domain,
                protocol_version: arkret_wire::PROTOCOL_VERSION.into(),
                supported_operation_bundles: Vec::new(),
            };
            VerifiedRouteCandidate {
                evidence,
                description,
            }
        })
        .collect();
    receiver.test_install_service_route_fetcher(Arc::new(Stations(candidates)));
}

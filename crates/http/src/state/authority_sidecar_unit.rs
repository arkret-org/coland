//! Home-station admission of the two producer-signed private Events.

use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureJournalEntry, SidecarEnsureResponseBody,
};
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::AppState;

pub(crate) async fn commit_sidecar_ensure_unit(
    state: &AppState,
    session: &SessionIdentityState,
    request: &SidecarEnsureJournalEntry,
) -> ServiceResult<Option<SidecarEnsureResponseBody>> {
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let create = super::verify_self_event_producer(state, session, &request.create_event).await?;
    let attach =
        super::verify_self_event_producer(state, session, &request.main_strand_event).await?;
    state
        .authority_commits()
        .commit_sidecar_ensure(
            request,
            [create, attach],
            method,
            state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
}

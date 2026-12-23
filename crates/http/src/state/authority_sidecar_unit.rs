//! Home-station admission of the ordered private Sidecar unit.

use arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::AppState;

pub(crate) async fn commit_sidecar_ensure_unit(
    state: &AppState,
    session: &SessionIdentityState,
    request: &SidecarEnsureJournalEntry,
) -> ServiceResult<Option<coland_storage::SidecarEnsureReceipt>> {
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let mut guards = Vec::new();
    for event in request.events() {
        guards.push(super::verify_self_event_producer(state, session, event).await?);
    }
    let genesis = if let Some(submission) = &request.body.mls_genesis_submission {
        Some(
            Box::pin(super::authority_mls_unit::verify_genesis(
                state,
                &submission.event,
                Some(&submission.mls_group_state_material),
            ))
            .await?,
        )
    } else {
        None
    };
    state
        .authority_commits()
        .commit_sidecar_ensure(
            request,
            guards,
            genesis,
            method,
            state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
}

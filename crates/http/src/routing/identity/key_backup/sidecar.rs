//! Bind the private root operation to the actual issuer-qualified Agent endpoint.
use arkret_wire::ServiceOperationId;

use super::*;

pub(super) async fn writer(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
) -> Result<coland_storage::AccountContentDeliveryInput, AppError> {
    crate::routing::events::own_agent_operation(
        state,
        session,
        ServiceOperationId::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1,
    )
    .await
}

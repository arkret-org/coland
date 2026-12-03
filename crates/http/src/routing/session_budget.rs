use std::sync::Arc;

use arkret_models_collaboration::session_grants::{SessionBudgetCheck, SessionBudgetOperation};
use coland_services::ServiceError;
use coland_services::identity::SessionIdentityState;
use coland_storage::session_budget::SessionBudgetAdmission;

use crate::state::AppState;

async fn call(
    state: &AppState,
    operation: &SessionBudgetOperation,
    path: &str,
) -> Result<SessionBudgetCheck, ()> {
    let Some(channel) = state.config().internal_authority_channel.as_ref() else {
        return Err(());
    };
    if state.service_id() != operation.audience_id.as_str()
        || super::events::peer::trusted_account_authority_id(state)
            .await
            .map_err(|_| ())?
            != operation.grant.issuer_id
    {
        return Err(());
    }
    // Derive only a fixed product path from this registered authority origin.
    let url = reqwest::Url::parse(channel.controller_gate_url())
        .map_err(|_| ())?
        .join(path)
        .map_err(|_| ())?;
    let (url, client) = super::identity::auth_grant_dpop::introspection_http_client(
        url.as_str(),
        state.config().development_mode,
    )
    .map_err(|_| ())?;
    let response = client
        .post(url)
        .bearer_auth(channel.credential())
        .json(operation)
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?
        .json::<SessionBudgetCheck>()
        .await
        .map_err(|_| ())?;
    if let SessionBudgetCheck::Current {
        operation: returned,
        started_at,
        activity_at,
        checked_at,
        expires_at,
    } = &response
        && (returned.as_ref() != operation
            || started_at > activity_at
            || activity_at > checked_at
            || checked_at >= expires_at)
    {
        return Err(());
    }
    Ok(response)
}

pub(crate) async fn prepare(
    state: &AppState,
    session: &SessionIdentityState,
    event: &arkret_wire::Event,
) -> Result<Option<SessionBudgetAdmission>, ServiceError> {
    let Some(grant) = session.session_grant.as_ref() else {
        return Ok(None);
    };
    if state.config().internal_authority_channel.is_none()
        || event.executed_by.is_some()
        || event.actor_id.as_account_id() != Some(&grant.account_id)
    {
        return Ok(None);
    }
    let operation = SessionBudgetOperation {
        grant: grant.grant_ref(),
        account_id: grant.account_id.clone(),
        audience_id: grant.audience_id.clone(),
        event_id: event.event_id.clone(),
        event_kind: event.kind.clone(),
    };
    let observation = match call(state, &operation, SessionBudgetOperation::CHECK_PATH).await {
        Ok(SessionBudgetCheck::Inactive) => {
            return Err(ServiceError::Conflict(
                "capability_denied: presenting issuer session is inactive".into(),
            ));
        }
        Ok(current @ SessionBudgetCheck::Current { .. }) => Some(Arc::new(current)),
        Ok(SessionBudgetCheck::Unknown) | Err(()) => None,
    };
    Ok(Some(SessionBudgetAdmission {
        operation,
        observation,
    }))
}

/// A terminal issuer decision disposes of the pending notification without advancing activity.
pub async fn confirm_budget_operation(
    state: &AppState,
    operation: &SessionBudgetOperation,
) -> bool {
    matches!(
        call(state, operation, SessionBudgetOperation::CONFIRM_PATH).await,
        Ok(SessionBudgetCheck::Current { .. } | SessionBudgetCheck::Inactive)
    )
}

use std::sync::Arc;

use coland_services::ServiceError;
use coland_services::identity::SessionIdentityState;
use coland_storage::session_budget::{
    SessionBudgetAdmission, SessionBudgetCheck, SessionBudgetOperation,
};

use crate::state::AppState;

pub(crate) async fn prepare(
    _state: &AppState,
    session: &SessionIdentityState,
    event: &arkret_wire::Event,
) -> Result<Option<SessionBudgetAdmission>, ServiceError> {
    let Some(grant) = session.session_grant.as_ref() else {
        return Ok(None);
    };
    if event.actor_id.as_account_id() != Some(&grant.account_id) {
        return Ok(None);
    }
    let operation = SessionBudgetOperation {
        grant: grant.grant_ref(),
        account_id: grant.account_id.clone(),
        audience_id: grant.audience_id.clone(),
        event_id: event.event_id.clone(),
        event_kind: event.kind.clone(),
    };
    let checked_at = arkret_canonical::Timestamp::now();
    if grant.revoked_at.is_some() || checked_at < grant.not_before || checked_at >= grant.expires_at
    {
        return Err(ServiceError::Conflict(
            "capability_denied: presenting issuer session is inactive".into(),
        ));
    }
    let observation = Some(Arc::new(SessionBudgetCheck::Current {
        operation: Box::new(operation.clone()),
        started_at: grant.session_anchor_at,
        checked_at,
        expires_at: grant.expires_at,
    }));
    Ok(Some(SessionBudgetAdmission {
        operation,
        observation,
    }))
}

//! Request-scoped issuer evidence for a local, authenticated Event submission.
use std::sync::Arc;

use arkret_models_collaboration::session_grants::{SessionBudgetCheck, SessionBudgetOperation};

#[derive(Clone)]
pub struct SessionBudgetAdmission {
    pub operation: SessionBudgetOperation,
    pub observation: Option<Arc<SessionBudgetCheck>>,
}

tokio::task_local! {
    static ACTIVE: SessionBudgetAdmission;
}

impl SessionBudgetAdmission {
    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        ACTIVE.scope(self, future).await
    }

    /// Nested admissions, attribution changes and independently spawned workers
    /// cannot inherit a decision for a different Event or presenting account.
    pub fn for_event(event: &arkret_wire::Event) -> Option<Self> {
        ACTIVE
            .try_with(|value| {
                let op = &value.operation;
                (op.event_id == event.event_id
                    && op.event_kind == event.kind
                    && event.actor_id.as_account_id() == Some(&op.account_id)
                    && event.executed_by.is_none())
                .then(|| value.clone())
            })
            .ok()
            .flatten()
    }
}

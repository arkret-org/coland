//! Request-scoped issuer evidence for a local, authenticated Event submission.
use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_wire::{AccountId, DidCoreId, EventId, SessionGrantRef};
/// Deployment-private operation binding. It contains no bearer credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBudgetOperation {
    pub grant: SessionGrantRef,
    pub audience_id: DidCoreId,
    pub account_id: AccountId,
    pub event_id: EventId,
    pub event_kind: arkret_wire::EventKind,
}

/// Original start of the authenticated session lineage, bound to one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionBudgetCheck {
    Current {
        operation: Box<SessionBudgetOperation>,
        started_at: Timestamp,
        checked_at: Timestamp,
        expires_at: Timestamp,
    },
    /// Authenticated by the forwarding Station's signature on this request only.
    Forwarded {
        actor: arkret_wire::ActorId,
        event_id: EventId,
        event_kind: arkret_wire::EventKind,
        started_at: Timestamp,
    },
}

#[derive(Clone)]
pub struct SessionBudgetAdmission {
    pub operation: SessionBudgetOperation,
    pub observation: Option<Arc<SessionBudgetCheck>>,
}

tokio::task_local! {
    static ACTIVE: Option<Arc<SessionBudgetCheck>>;
}

impl SessionBudgetAdmission {
    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        let fact=self.observation.filter(|fact| matches!(fact.as_ref(), SessionBudgetCheck::Current{operation,..} if **operation == self.operation));
        ACTIVE.scope(fact, future).await
    }

    pub async fn forwarded<F: Future>(
        event: &arkret_wire::Event,
        anchor: Option<arkret_canonical::Timestamp>,
        future: F,
    ) -> F::Output {
        let fact = anchor.map(|started_at| {
            Arc::new(SessionBudgetCheck::Forwarded {
                actor: event.actor_id.clone(),
                event_id: event.event_id.clone(),
                event_kind: event.kind.clone(),
                started_at,
            })
        });
        ACTIVE.scope(fact, future).await
    }

    pub fn anchor_for(event: &arkret_wire::Event) -> Option<Timestamp> {
        match Self::for_event(event)?.as_ref() {
            SessionBudgetCheck::Current {
                started_at,
                checked_at,
                expires_at,
                ..
            } if started_at <= checked_at && checked_at < expires_at => Some(*started_at),
            SessionBudgetCheck::Forwarded { started_at, .. } => Some(*started_at),
            _ => None,
        }
    }

    fn for_event(event: &arkret_wire::Event) -> Option<Arc<SessionBudgetCheck>> {
        ACTIVE
            .try_with(|fact| {
                fact.as_ref()
                    .filter(|value| match value.as_ref() {
                        SessionBudgetCheck::Current { operation: op, .. } => {
                            op.event_id == event.event_id
                                && op.event_kind == event.kind
                                && event.actor_id.as_account_id() == Some(&op.account_id)
                        }
                        SessionBudgetCheck::Forwarded {
                            actor,
                            event_id,
                            event_kind,
                            ..
                        } => {
                            actor == &event.actor_id
                                && event_id == &event.event_id
                                && event_kind == &event.kind
                        }
                    })
                    .cloned()
            })
            .ok()
            .flatten()
    }
}

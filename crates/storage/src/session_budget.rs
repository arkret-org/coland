//! Issuer evidence scoped to the authenticated submission. Never persist a decision.
use arkret_canonical::Timestamp;
use arkret_wire::{ActorId, Event, EventId, EventKind};

#[derive(Clone)]
pub struct SessionBudgetAdmission {
    event_id: EventId,
    kind: EventKind,
    actor: ActorId,
    executor: Option<ActorId>,
    anchor: Option<Timestamp>,
}

tokio::task_local! {
    static ACTIVE: SessionBudgetAdmission;
}

impl SessionBudgetAdmission {
    pub fn bound(event: &Event, anchor: Option<Timestamp>) -> Self {
        Self {
            event_id: event.event_id.clone(),
            kind: event.kind.clone(),
            actor: event.actor_id.clone(),
            executor: event.executed_by.clone(),
            anchor,
        }
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        ACTIVE.scope(self, future).await
    }

    pub fn for_event(event: &Event) -> Option<Timestamp> {
        ACTIVE
            .try_with(|value| {
                (value.event_id == event.event_id
                    && value.kind == event.kind
                    && value.actor == event.actor_id
                    && value.executor == event.executed_by)
                    .then_some(value.anchor)
                    .flatten()
            })
            .ok()
            .flatten()
    }
}

/// HTTP authentication populates an empty request scope only after all holder
/// gates pass. A stream must explicitly restore its own verified reader on poll.
#[derive(Clone, Default)]
pub struct ReadBudget(Option<(arkret_wire::AccountId, Timestamp)>);

tokio::task_local! {
    static READER: std::cell::RefCell<ReadBudget>;
}

impl ReadBudget {
    pub fn verified(account: arkret_wire::AccountId, anchor: Timestamp) -> Self {
        Self(Some((account, anchor)))
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        READER.scope(self.into(), future).await
    }

    pub fn poll<T>(&self, f: impl FnOnce() -> T) -> T {
        READER.sync_scope(self.clone().into(), f)
    }

    pub fn bind(self) {
        let _ = READER.try_with(|reader| reader.replace(self));
    }

    pub fn for_actor(actor: &ActorId) -> Option<Timestamp> {
        READER
            .try_with(|reader| {
                let value = reader.borrow();
                let (account, anchor) = value.0.as_ref()?;
                (actor.as_account_id() == Some(account)).then_some(*anchor)
            })
            .ok()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_anchor_is_bound_to_the_account_and_the_current_poll() {
        let account = arkret_wire::AccountId {
            principal_id: "ak:did_core:web:reader.example".parse().unwrap(),
            station_id: "ak:did_core:web:station.example".parse().unwrap(),
        };
        let mut other = account.clone();
        other.station_id = "ak:did_core:web:other.example".parse().unwrap();
        let actor = ActorId::account(account.clone());
        let start = Timestamp::now();
        let reader = ReadBudget::verified(account, start);
        ReadBudget::default()
            .scope(async {
                assert_eq!(ReadBudget::for_actor(&actor), None);
                reader.clone().bind();
                assert_eq!(ReadBudget::for_actor(&actor), Some(start));
                assert_eq!(ReadBudget::for_actor(&ActorId::account(other)), None);
                let child = actor.clone();
                assert_eq!(
                    tokio::spawn(async move { ReadBudget::for_actor(&child) })
                        .await
                        .unwrap(),
                    None
                );
                ReadBudget::default().poll(|| assert_eq!(ReadBudget::for_actor(&actor), None));
                assert_eq!(ReadBudget::for_actor(&actor), Some(start));
            })
            .await;
        assert_eq!(ReadBudget::for_actor(&actor), None);
        reader.poll(|| assert_eq!(ReadBudget::for_actor(&actor), Some(start)));
        assert_eq!(ReadBudget::for_actor(&actor), None);
    }
}

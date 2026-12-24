//! Issuer evidence scoped to the authenticated submission. Never persist a decision.
use std::time::{Duration, Instant};

use arkret_canonical::Timestamp;
use arkret_models_kernel::session_grants::{IssuerTimeInterval, IssuerTimeSample};
use arkret_wire::{ActorId, Event, EventId, EventKind};

/// Only configured, independently guaranteed error bounds are admissible.
/// A missing bound disables that source. Never persist a monotonic epoch.
#[derive(Clone, Copy, Debug, Default)]
pub struct IssuerClockBounds {
    pub sample: Option<(u32, u32)>,
    pub sync_error_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct Observation {
    sample: Option<IssuerTimeSample>,
    sync_error_ms: Option<u64>,
    received: Instant,
    wall: Timestamp,
    valid_until: Instant,
    expires_at: Timestamp,
}

#[derive(Clone, Debug, Default)]
pub struct IssuerClock(std::sync::Arc<std::sync::Mutex<Option<Observation>>>);

impl IssuerClock {
    pub fn observe(
        bounds: IssuerClockBounds,
        evaluated_at: Timestamp,
        started: Instant,
        ttl: Duration,
        expires_at: Timestamp,
    ) -> Option<Self> {
        let received = Instant::now();
        let wall = Timestamp::now();
        let round_trip = received.checked_duration_since(started)?;
        let sample = bounds
            .sample
            .map(|(rate_error_ppm, sample_error_ms)| IssuerTimeSample {
                evaluated_at,
                round_trip,
                rate_error_ppm,
                sample_error_ms,
            });
        let observation = Observation {
            sample,
            sync_error_ms: bounds.sync_error_ms,
            received,
            wall,
            valid_until: started.checked_add(ttl)?,
            expires_at,
        };
        let clock = Self(std::sync::Arc::new(std::sync::Mutex::new(Some(
            observation,
        ))));
        clock.resolve(wall)?;
        Some(clock)
    }

    pub fn detached(&self) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(
            self.0.lock().ok().and_then(|v| *v),
        )))
    }

    pub fn refresh(&self, current: &Self) {
        let newer = current.0.lock().ok().and_then(|guard| *guard);
        if let Ok(mut clock) = self.0.lock() {
            if newer
                .zip(*clock)
                .is_none_or(|(n, c)| n.received >= c.received)
            {
                *clock = newer;
            }
        }
    }

    /// None is indeterminate. A discontinuity or source conflict permanently
    /// retires the sample for all clones, including the cached lease.
    pub fn resolve(&self, cut: Timestamp) -> Option<(Timestamp, IssuerTimeInterval)> {
        let mut guard = self.0.lock().ok()?;
        let observation = (*guard)?;
        let interval = observation.interval_at(cut);
        if interval.is_none() {
            *guard = None;
            tracing::warn!("retired conflicting or stale issuer clock evidence");
        }
        interval.map(|v| (cut, v))
    }

    pub fn valid(&self) -> bool {
        self.resolve(Timestamp::now()).is_some()
    }
}

impl Observation {
    fn interval_at(self, cut: Timestamp) -> Option<IssuerTimeInterval> {
        let instant = Instant::now();
        let elapsed = instant.checked_duration_since(self.received)?;
        let wall = Timestamp::now();
        if instant >= self.valid_until
            || cut >= self.expires_at
            || wall >= self.expires_at
            || wall < self.wall
        {
            return None;
        }
        // Bound wall jumps and suspend gaps separately from the issuer skew.
        let drift = (wall - self.wall)
            .as_nanos()
            .abs_diff(i128::try_from(elapsed.as_nanos()).ok()?);
        let margin = self.sample.map_or(0, |s| {
            elapsed.as_nanos() * u128::from(s.rate_error_ppm) / 1_000_000
        });
        if drift > margin + 2_000_000 {
            return None;
        }
        let sample = match self.sample {
            Some(s) => Some(s.interval(elapsed)?),
            None => None,
        };
        let sync = match self.sync_error_ms {
            Some(error) => Some(IssuerTimeInterval::synchronized(cut, error)?),
            None => None,
        };
        IssuerTimeInterval::resolve(sample, sync)
    }
}

#[derive(Clone, Debug)]
pub struct SessionBudgetAdmission {
    event_id: EventId,
    kind: EventKind,
    actor: ActorId,
    executor: Option<ActorId>,
    anchor: Option<Timestamp>,
    clock: Option<IssuerClock>,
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
            clock: None,
        }
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        ACTIVE.scope(self, future).await
    }

    pub fn with_clock(mut self, clock: Option<IssuerClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn issuer_time(event: &Event, at: Timestamp) -> Option<(Timestamp, IssuerTimeInterval)> {
        Self::for_event(event)?;
        ACTIVE
            .try_with(|value| value.clock.as_ref()?.resolve(at))
            .ok()
            .flatten()
    }

    pub fn in_event_scope() -> bool {
        ACTIVE.try_with(|_| ()).is_ok()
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
pub struct ReadBudget(
    Option<(arkret_wire::AccountId, Timestamp)>,
    Option<IssuerClock>,
);

tokio::task_local! {
    static READER: std::cell::RefCell<ReadBudget>;
}

impl ReadBudget {
    pub fn verified(account: arkret_wire::AccountId, anchor: Timestamp) -> Self {
        Self(Some((account, anchor)), None)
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

    pub fn with_clock(mut self, clock: Option<IssuerClock>) -> Self {
        self.1 = clock;
        self
    }

    pub fn issuer_time(actor: &ActorId, at: Timestamp) -> Option<(Timestamp, IssuerTimeInterval)> {
        Self::for_actor(actor)?;
        READER
            .try_with(|reader| reader.borrow().1.as_ref()?.resolve(at))
            .ok()
            .flatten()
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

    #[test]
    fn issuer_evidence_is_local_and_conflict_or_retirement_cannot_be_reused() {
        let now = Timestamp::now();
        let ttl = Duration::from_secs(120);
        let bounds = IssuerClockBounds {
            sample: Some((100, 2)),
            sync_error_ms: Some(500),
        };
        assert!(
            IssuerClock::observe(
                bounds,
                now + jiff::SignedDuration::from_secs(5),
                Instant::now(),
                ttl,
                Timestamp::MAX
            )
            .is_none()
        );
        assert!(
            IssuerClock::observe(bounds, now, Instant::now(), Duration::ZERO, Timestamp::MAX)
                .is_none()
        );
        assert!(IssuerClock::observe(bounds, now, Instant::now(), ttl, now).is_none());
        assert!(IssuerClock::default().resolve(now).is_none());
        let single = IssuerClockBounds {
            sample: Some((100, 1)),
            sync_error_ms: None,
        };
        let clock = IssuerClock::observe(single, now, Instant::now(), ttl, Timestamp::MAX).unwrap();
        assert!(clock.resolve(now).is_some());
        let reader = clock.detached();
        reader.refresh(&IssuerClock::default());
        assert!(reader.resolve(now).is_none());
        assert!(clock.resolve(now).is_some());
    }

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

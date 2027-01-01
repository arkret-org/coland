use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use arkret_wire::ActorId;
use async_trait::async_trait;
pub use coland_storage::INTERNAL_IDEMPOTENCY_OPERATION;

use crate::ServiceResult;

#[async_trait]
pub trait MaintenancePort: Send + Sync {
    async fn prune_expired_idempotency(&self, now: Timestamp) -> ServiceResult<usize>;
    async fn idempotency_record(
        &self,
        principal_id: &DidCoreId,
        key: &str,
    ) -> ServiceResult<Option<IdempotencyState>>;
    async fn idempotency_record_scoped(
        &self,
        authenticated_actor: &ActorId,
        operation: &str,
        key: &str,
    ) -> ServiceResult<Option<IdempotencyState>>;
    async fn store_idempotency_record(&self, record: IdempotencyState) -> ServiceResult<()>;
}

#[async_trait]
pub trait RuntimeHealthPort: Send + Sync {
    async fn database_ready(&self) -> bool;
    fn storage_mode(&self) -> &'static str;
    fn migrations_applied(&self) -> bool;
    fn database_configured(&self) -> bool;
    fn database_pool_in_use(&self) -> u32;
}

pub use coland_storage::IdempotencyRecord as IdempotencyState;

#[derive(Clone)]
pub struct JobsService {
    maintenance: Arc<dyn MaintenancePort>,
    runtime_health: Arc<dyn RuntimeHealthPort>,
}

impl JobsService {
    pub fn new(
        maintenance: Arc<dyn MaintenancePort>,
        runtime_health: Arc<dyn RuntimeHealthPort>,
    ) -> Self {
        Self {
            maintenance,
            runtime_health,
        }
    }

    pub async fn database_ready(&self) -> bool {
        self.runtime_health.database_ready().await
    }

    pub fn storage_mode(&self) -> &'static str {
        self.runtime_health.storage_mode()
    }

    pub fn migrations_applied(&self) -> bool {
        self.runtime_health.migrations_applied()
    }

    pub fn database_configured(&self) -> bool {
        self.runtime_health.database_configured()
    }

    pub fn database_pool_in_use(&self) -> u32 {
        self.runtime_health.database_pool_in_use()
    }

    pub async fn prune_expired_idempotency(&self, now: Timestamp) -> ServiceResult<usize> {
        self.maintenance.prune_expired_idempotency(now).await
    }

    pub async fn idempotency_record(
        &self,
        principal_id: &DidCoreId,
        key: &str,
    ) -> ServiceResult<Option<IdempotencyState>> {
        self.maintenance.idempotency_record(principal_id, key).await
    }
    pub async fn scoped_idempotency_record(
        &self,
        authenticated_actor: &ActorId,
        operation: &str,
        key: &str,
    ) -> ServiceResult<Option<IdempotencyState>> {
        self.maintenance
            .idempotency_record_scoped(authenticated_actor, operation, key)
            .await
    }
    pub async fn store_idempotency_record(&self, record: IdempotencyState) -> ServiceResult<()> {
        self.maintenance.store_idempotency_record(record).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StaticMaintenance;

    struct StaticRuntimeHealth;

    #[async_trait]
    impl RuntimeHealthPort for StaticRuntimeHealth {
        async fn database_ready(&self) -> bool {
            true
        }

        fn storage_mode(&self) -> &'static str {
            "memory"
        }

        fn migrations_applied(&self) -> bool {
            true
        }

        fn database_configured(&self) -> bool {
            false
        }

        fn database_pool_in_use(&self) -> u32 {
            0
        }
    }

    #[async_trait]
    impl MaintenancePort for StaticMaintenance {
        async fn prune_expired_idempotency(&self, _now: Timestamp) -> ServiceResult<usize> {
            Ok(3)
        }
        async fn idempotency_record(
            &self,
            _principal_id: &DidCoreId,
            _key: &str,
        ) -> ServiceResult<Option<IdempotencyState>> {
            Ok(None)
        }
        async fn idempotency_record_scoped(
            &self,
            _authenticated_actor: &ActorId,
            _operation_id: &str,
            _key: &str,
        ) -> ServiceResult<Option<IdempotencyState>> {
            Ok(None)
        }
        async fn store_idempotency_record(&self, _record: IdempotencyState) -> ServiceResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn maintenance_step_is_independent_from_the_scheduler() {
        let service = JobsService::new(Arc::new(StaticMaintenance), Arc::new(StaticRuntimeHealth));
        assert_eq!(
            service
                .prune_expired_idempotency(arkret_canonical::Timestamp::now())
                .await
                .expect("prune idempotency"),
            3
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClaimBatch<E> {
    pub claimed: usize,
    pub stop: ClaimStop<E>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SlotResult {
    Advanced,
    Empty,
    Unsettled,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClaimStop<E> {
    BudgetExhausted,
    Empty,
    Unsettled,
    Failed(E),
}

/// One lease per available slot. On a claim error, drain in-flight deliveries
/// before returning the error so their completion tokens are not stranded.
pub async fn run_claim_slots<F, Fut, E>(
    slots: std::num::NonZeroUsize,
    budget: usize,
    mut run: F,
) -> ClaimBatch<E>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<SlotResult, E>>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let mut remaining = budget;
    let mut active = FuturesUnordered::new();
    let mut batch = ClaimBatch {
        claimed: 0,
        stop: ClaimStop::BudgetExhausted,
    };
    loop {
        while active.len() < slots.get() && remaining != 0 {
            active.push(run());
            remaining -= 1;
        }
        match active.next().await {
            Some(Ok(SlotResult::Advanced)) => batch.claimed += 1,
            Some(Ok(SlotResult::Unsettled)) => {
                batch.claimed += 1;
                remaining = 0;
                if !matches!(batch.stop, ClaimStop::Failed(_)) {
                    batch.stop = ClaimStop::Unsettled;
                }
            }
            Some(Ok(SlotResult::Empty)) => {
                remaining = 0;
                if matches!(batch.stop, ClaimStop::BudgetExhausted) {
                    batch.stop = ClaimStop::Empty;
                }
            }
            Some(Err(error)) => {
                remaining = 0;
                if !matches!(batch.stop, ClaimStop::Failed(_)) {
                    batch.stop = ClaimStop::Failed(error);
                }
            }
            None => return batch,
        }
    }
}

#[cfg(test)]
mod claim_tests {
    use std::num::NonZeroUsize;

    use super::{ClaimBatch, ClaimStop, SlotResult, run_claim_slots};

    #[tokio::test]
    async fn only_a_full_successful_batch_is_exhausted() {
        let slots = NonZeroUsize::new(4).unwrap();
        let full = run_claim_slots(slots, 32, || async { Ok::<_, ()>(SlotResult::Advanced) }).await;
        assert_eq!(
            full,
            ClaimBatch {
                claimed: 32,
                stop: ClaimStop::BudgetExhausted
            }
        );
        let empty = run_claim_slots(slots, 32, || async { Ok::<_, ()>(SlotResult::Empty) }).await;
        assert_eq!(
            empty,
            ClaimBatch {
                claimed: 0,
                stop: ClaimStop::Empty
            }
        );

        let stalled =
            run_claim_slots(slots, 32, || async { Ok::<_, ()>(SlotResult::Unsettled) }).await;
        assert_eq!(
            stalled,
            ClaimBatch {
                claimed: slots.get(),
                stop: ClaimStop::Unsettled
            }
        );

        let mut started = 0;
        let failed = run_claim_slots(slots, 32, || {
            started += 1;
            let slot = started;
            async move {
                match slot {
                    1 => Ok(SlotResult::Empty),
                    2 => Err("storage unavailable"),
                    _ => {
                        tokio::task::yield_now().await;
                        Ok(SlotResult::Advanced)
                    }
                }
            }
        })
        .await;
        assert_eq!(started, slots.get());
        assert_eq!(
            failed,
            ClaimBatch {
                claimed: 2,
                stop: ClaimStop::Failed("storage unavailable")
            }
        );
    }
}

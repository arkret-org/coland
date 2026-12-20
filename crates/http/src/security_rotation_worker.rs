//! Durable SecurityRotation coordinator worker.
//!
//! `revoke`, `upload_new_material`, `switch_authoritative_pointer` and
//! `erase_old_material` are coordinator-owned steps (security-transactions.md
//! §1.1, §3): the Station advances them, never a client request. Every transition is a
//! registered storage unit, so a sweep that finds a transaction mid-way only
//! resumes it; the process holds no rotation state of its own.

use crate::state::AppState;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn execute_erase_for_test(
    state: &AppState,
    transaction: coland_storage::SecurityTransactionRecord,
    request: &coland_storage::BackupSeriesEraseWorkerRequest,
) -> Result<(), crate::error::AppError> {
    crate::routing::identity::recovery::execute_rotation_erase_for_test(state, transaction, request)
        .await
}

pub fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    let interval =
        std::time::Duration::from_secs(state.config().security_rotation_worker_interval_seconds);
    tokio::spawn(async move {
        tokio::join!(
            run_sweep(&state, interval, Sweep::Rotation),
            run_sweep(&state, interval, Sweep::Recovery),
            run_sweep(&state, interval, Sweep::Revocations)
        );
    })
}

enum Sweep {
    Rotation,
    Recovery,
    Revocations,
}

async fn run_sweep(state: &AppState, interval: std::time::Duration, sweep: Sweep) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut drain = state.subscribe_connection_drain();
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            changed = drain.changed() => {
                if changed.is_err() || drain.borrow().is_some() {
                    break;
                }
                continue;
            }
        }
        if state.is_draining() {
            break;
        }
        match sweep {
            Sweep::Rotation => {
                crate::routing::identity::recovery::sweep_rotation_worker(state).await;
            }
            Sweep::Recovery => {
                if let Err(error) = state
                    .security_transactions()
                    .prepare_content_recoveries(&state.service_core_id())
                    .await
                {
                    tracing::warn!(%error, "content recovery inventory worker deferred");
                }
            }
            Sweep::Revocations => {
                if let Err(error) = sweep_realm_device_revocations(state).await {
                    tracing::warn!(%error, "Realm Device revoke worker deferred");
                }
            }
        }
    }
}

pub async fn sweep_realm_device_revocations(
    state: &AppState,
) -> coland_services::ServiceResult<usize> {
    state
        .authority_commits()
        .sweep_realm_actor_device_revocations(&state.service_core_id())
        .await
}

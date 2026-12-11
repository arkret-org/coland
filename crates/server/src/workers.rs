use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::task::{AbortHandle, JoinError, JoinHandle};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkerShutdownSummary {
    pub graceful: usize,
    pub aborted: usize,
    pub panicked: usize,
}

/// Owns every background worker `JoinHandle` spawned by the server so
/// shutdown awaits them against a single global deadline and aborts stragglers.
pub(crate) struct WorkerRegistry {
    tasks: Vec<(&'static str, JoinHandle<()>)>,
}

impl WorkerRegistry {
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }

    pub fn register(&mut self, name: &'static str, handle: JoinHandle<()>) {
        self.tasks.push((name, handle));
    }

    pub fn register_opt(&mut self, name: &'static str, handle: Option<JoinHandle<()>>) {
        if let Some(handle) = handle {
            self.register(name, handle);
        }
    }

    pub fn register_all(&mut self, tasks: Vec<(&'static str, JoinHandle<()>)>) {
        for (name, handle) in tasks {
            self.register(name, handle);
        }
    }

    pub async fn shutdown(self, deadline: Duration) -> WorkerShutdownSummary {
        let mut summary = WorkerShutdownSummary::default();
        if self.tasks.is_empty() {
            return summary;
        }

        let deadline_at = tokio::time::Instant::now() + deadline;
        let mut active: BTreeMap<usize, (&'static str, AbortHandle)> = BTreeMap::new();
        let mut pending = FuturesUnordered::new();

        for (index, (name, handle)) in self.tasks.into_iter().enumerate() {
            active.insert(index, (name, handle.abort_handle()));
            pending.push(async move {
                let result = handle.await;
                (index, name, result)
            });
        }

        let mut timed_out = false;
        while !pending.is_empty() {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline_at), if !timed_out => {
                    timed_out = true;
                    for (name, abort_handle) in active.values() {
                        tracing::warn!(
                            event = "worker_drain_timeout",
                            worker = *name,
                            deadline_ms = deadline.as_millis() as u64,
                            "background worker exceeded drain deadline; aborting"
                        );
                        abort_handle.abort();
                    }
                }
                maybe_finished = pending.next() => {
                    let Some((index, name, result)) = maybe_finished else {
                        break;
                    };
                    active.remove(&index);
                    record_worker_stopped(name, result, &mut summary);
                }
            }
        }

        summary
    }
}

fn record_worker_stopped(
    name: &'static str,
    result: Result<(), JoinError>,
    summary: &mut WorkerShutdownSummary,
) {
    match result {
        Ok(()) => {
            summary.graceful += 1;
            tracing::info!(
                event = "worker_stopped",
                worker = name,
                outcome = "graceful",
                "background worker stopped"
            );
        }
        Err(error) if error.is_cancelled() => {
            summary.aborted += 1;
            tracing::warn!(
                event = "worker_stopped",
                worker = name,
                outcome = "aborted",
                "background worker stopped after abort"
            );
        }
        Err(error) => {
            summary.panicked += 1;
            tracing::error!(
                event = "worker_stopped",
                worker = name,
                outcome = "panicked",
                %error,
                "background worker panicked during shutdown"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::watch;

    use super::*;

    #[tokio::test]
    async fn shutdown_completes_gracefully_before_deadline() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut registry = WorkerRegistry::new();
        for name in ["alpha", "beta"] {
            let mut rx = stop_rx.clone();
            registry.register(
                name,
                tokio::spawn(async move {
                    let _ = rx.wait_for(|flag| *flag).await;
                }),
            );
        }
        let _ = stop_tx.send(true);
        let summary = registry.shutdown(Duration::from_secs(2)).await;
        assert_eq!(
            summary,
            WorkerShutdownSummary {
                graceful: 2,
                aborted: 0,
                panicked: 0,
            }
        );
    }

    #[tokio::test]
    async fn shutdown_aborts_and_awaits_straggler_past_deadline() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(dropped.clone());
        let mut registry = WorkerRegistry::new();
        registry.register("quick", tokio::spawn(async {}));
        registry.register(
            "stuck",
            tokio::spawn(async move {
                let _guard = flag;
                std::future::pending::<()>().await;
            }),
        );

        let summary = registry.shutdown(Duration::from_millis(50)).await;
        assert_eq!(summary.graceful, 1);
        assert_eq!(summary.aborted, 1);
        assert_eq!(summary.panicked, 0);
        assert!(
            dropped.load(Ordering::SeqCst),
            "aborted worker must be awaited until its future drops"
        );
    }
}

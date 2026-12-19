use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
use deadpool::Runtime;
use deadpool::managed::WeakPool;
use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
use diesel_async::pooled_connection::deadpool::{Object, Pool};
use diesel_async::pooled_connection::{AsyncDieselConnectionManager, ManagerConfig};
use diesel_async::{AsyncPgConnection, SimpleAsyncConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::pg_tls::{PgMakeTlsConnect, PgTarget};

pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");
const SCHEMA_CONTRACT_VERSION: &str = "authority-commit-v1";
const DEFAULT_DELIVERY_WAIT_TIMEOUT_MS: u64 = 1_500;
const DEFAULT_DELIVERY_CANCEL_TIMEOUT_SECS: u64 = 2;

pub type PgPool = Pool<AsyncPgConnection>;

#[derive(Clone)]
pub struct Db {
    pub pool: Option<PgPool>,
}

/// Connection-pool and delivery-concurrency tuning, supplied by the caller.
///
/// Operators match these to their Postgres `max_connections` and to how long a
/// request may block before failing. `None` keeps the default pool size and
/// applies a five-second checkout budget.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PoolTuning {
    pub max_size: Option<usize>,
    pub acquire_timeout_seconds: Option<u64>,
    pub delivery_max_concurrent: Option<usize>,
    pub delivery_acquire_timeout_ms: Option<u64>,
}

pub(crate) struct PoolRuntimeState {
    pub(crate) tls: PgMakeTlsConnect,
    pub(crate) delivery_semaphore: Arc<Semaphore>,
    pub(crate) delivery_max_concurrent: usize,
    pub(crate) delivery_wait_timeout: Duration,
    pub(crate) cancel_timeout: Duration,
    pub(crate) delivery_inflight: Arc<AtomicUsize>,
}

impl PoolRuntimeState {
    fn new(tls: PgMakeTlsConnect, pool_max_size: usize, tuning: PoolTuning) -> Arc<Self> {
        let delivery_max_concurrent =
            resolve_delivery_max_concurrent(pool_max_size, tuning.delivery_max_concurrent);
        let delivery_wait_timeout = Duration::from_millis(
            tuning
                .delivery_acquire_timeout_ms
                .filter(|ms| *ms > 0)
                .unwrap_or(DEFAULT_DELIVERY_WAIT_TIMEOUT_MS),
        );
        metrics::gauge!("coland_delivery_budget_capacity").set(delivery_max_concurrent as f64);
        Arc::new(Self {
            tls,
            delivery_semaphore: Arc::new(Semaphore::new(delivery_max_concurrent)),
            delivery_max_concurrent,
            delivery_wait_timeout,
            cancel_timeout: Duration::from_secs(DEFAULT_DELIVERY_CANCEL_TIMEOUT_SECS),
            delivery_inflight: Arc::new(AtomicUsize::new(0)),
        })
    }
}

fn resolve_delivery_max_concurrent(pool_max_size: usize, requested: Option<usize>) -> usize {
    let pool_max = pool_max_size.max(1);
    match requested.filter(|n| *n > 0) {
        Some(n) if pool_max == 1 => 1.min(n),
        Some(n) if n >= pool_max => {
            let capped = pool_max - 1;
            tracing::warn!(
                requested = n,
                capped,
                pool_max,
                "clamping delivery concurrency below pool max_size so foreground requests retain capacity"
            );
            capped
        }
        Some(n) => n,
        None if pool_max <= 1 => 1,
        None => (pool_max / 2).max(1).min(pool_max - 1),
    }
}

type PoolRegistryEntry = (
    WeakPool<AsyncDieselConnectionManager<AsyncPgConnection>>,
    Arc<PoolRuntimeState>,
);

fn pool_registry() -> &'static parking_lot::Mutex<Vec<PoolRegistryEntry>> {
    static REGISTRY: OnceLock<parking_lot::Mutex<Vec<PoolRegistryEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| parking_lot::Mutex::new(Vec::new()))
}

pub(crate) fn register_pool_runtime_state(pool: &PgPool, state: Arc<PoolRuntimeState>) {
    let mut guard = pool_registry().lock();
    guard.retain(|(weak, _)| weak.upgrade().is_some());
    guard.push((pool.weak(), state));
}

pub(crate) fn pool_runtime_state(pool: &PgPool) -> Arc<PoolRuntimeState> {
    {
        let mut guard = pool_registry().lock();
        guard.retain(|(weak, _)| weak.upgrade().is_some());
        if let Some((_, state)) = guard.iter().find(|(weak, _)| {
            weak.upgrade()
                .is_some_and(|upgraded| std::ptr::eq(upgraded.manager(), pool.manager()))
        }) {
            return Arc::clone(state);
        }
    }
    let state = PoolRuntimeState::new(
        PgMakeTlsConnect::Disabled,
        pool.status().max_size,
        PoolTuning::default(),
    );
    register_pool_runtime_state(pool, Arc::clone(&state));
    state
}

pub(crate) fn pool_in_use_count(pool: &PgPool) -> u32 {
    let status = pool.status();
    let in_use = status.size.saturating_sub(status.available);
    u32::try_from(in_use).unwrap_or(u32::MAX)
}

/// Snapshot of delivery concurrency and connection-pool occupancy for tests and
/// operational diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryPoolSnapshot {
    pub pool_max_size: usize,
    pub pool_size: usize,
    pub pool_available: usize,
    pub pool_in_use: usize,
    pub delivery_max_concurrent: usize,
    pub delivery_available_permits: usize,
    pub delivery_inflight: usize,
}

pub fn delivery_pool_snapshot(pool: &PgPool) -> DeliveryPoolSnapshot {
    let status = pool.status();
    let state = pool_runtime_state(pool);
    DeliveryPoolSnapshot {
        pool_max_size: status.max_size,
        pool_size: status.size,
        pool_available: status.available,
        pool_in_use: status.size.saturating_sub(status.available),
        delivery_max_concurrent: state.delivery_max_concurrent,
        delivery_available_permits: state.delivery_semaphore.available_permits(),
        delivery_inflight: state.delivery_inflight.load(Ordering::Relaxed),
    }
}

/// Bounded concurrency + pool lease held by a guarded delivery transaction.
pub(crate) struct DeliveryLease {
    connection: Option<Object<AsyncPgConnection>>,
    runtime: tokio::runtime::Handle,
    state: Arc<PoolRuntimeState>,
    permit: Option<OwnedSemaphorePermit>,
    guard_kind: &'static str,
}

impl DeliveryLease {
    pub(crate) async fn acquire(
        pool: &PgPool,
        guard_kind: &'static str,
    ) -> PersistenceResult<Self> {
        let state = pool_runtime_state(pool);
        metrics::gauge!("coland_delivery_budget_capacity")
            .set(state.delivery_max_concurrent as f64);
        let permit = tokio::time::timeout(
            state.delivery_wait_timeout,
            Arc::clone(&state.delivery_semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| {
            metrics::counter!(
                "coland_delivery_budget_rejected_total",
                "reason" => "wait_timeout"
            )
            .increment(1);
            tracing::warn!(
                event = "delivery_budget_exhausted",
                guard = guard_kind,
                wait_ms = state.delivery_wait_timeout.as_millis() as u64,
                max_concurrent = state.delivery_max_concurrent,
                pool_in_use = pool_in_use_count(pool),
                "content delivery concurrency budget exhausted"
            );
            PersistenceError::Conflict(format!(
                "{}: content delivery concurrency budget exhausted",
                ConflictCode::TemporarilyUnavailable.as_str()
            ))
        })?
        .map_err(|_| {
            metrics::counter!(
                "coland_delivery_budget_rejected_total",
                "reason" => "closed"
            )
            .increment(1);
            PersistenceError::Internal("delivery concurrency semaphore closed".into())
        })?;
        let connection = crate::pg_conn(pool).await?;
        let inflight = state.delivery_inflight.fetch_add(1, Ordering::Relaxed) + 1;
        metrics::gauge!("coland_delivery_inflight").set(inflight as f64);
        Ok(Self {
            connection: Some(connection),
            runtime: tokio::runtime::Handle::current(),
            state,
            permit: Some(permit),
            guard_kind,
        })
    }

    pub(crate) fn connection_mut(&mut self) -> &mut AsyncPgConnection {
        self.connection.as_mut().expect("content cut is held")
    }

    pub(crate) fn release_transaction(mut self, outcome: &'static str) {
        let release_started = Instant::now();
        drop(self.connection.take());
        let inflight = self
            .state
            .delivery_inflight
            .fetch_sub(1, Ordering::Relaxed)
            .saturating_sub(1);
        metrics::gauge!("coland_delivery_inflight").set(inflight as f64);
        drop(self.permit.take());
        let elapsed = release_started.elapsed();
        metrics::counter!("coland_delivery_release_total", "outcome" => outcome).increment(1);
        metrics::histogram!("coland_delivery_reclaim_duration_seconds", "outcome" => outcome)
            .record(elapsed.as_secs_f64());
        tracing::debug!(
            event = "delivery_transaction_released",
            guard = self.guard_kind,
            outcome,
            reclaim_ms = elapsed.as_millis() as u64,
            inflight,
            "delivery transaction released and connection returned to pool"
        );
    }
}

impl Drop for DeliveryLease {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            let disconnected_at = Instant::now();
            let connection = Object::take(connection);
            let cancel = connection.cancel_token();
            drop(connection);
            let state = Arc::clone(&self.state);
            let permit = self.permit.take();
            let guard_kind = self.guard_kind;
            let inflight_now = state.delivery_inflight.load(Ordering::Relaxed);
            metrics::counter!(
                "coland_delivery_cancel_total",
                "stage" => "client_disconnected"
            )
            .increment(1);
            tracing::info!(
                event = "delivery_client_disconnected",
                guard = guard_kind,
                inflight = inflight_now,
                "delivery client disconnected before transaction release"
            );
            self.runtime.spawn(async move {
                let _permit = permit;
                let tls = state.tls.clone();
                metrics::counter!(
                    "coland_delivery_cancel_total",
                    "stage" => "cancel_issued"
                )
                .increment(1);
                tracing::debug!(
                    event = "delivery_cancel_issued",
                    guard = guard_kind,
                    "issuing PostgreSQL query cancellation for interrupted delivery"
                );
                let cancel_started = Instant::now();
                let cancel_outcome = match tokio::time::timeout(
                    state.cancel_timeout,
                    cancel.cancel_query(tls),
                )
                .await
                {
                    Ok(Ok(())) => {
                        metrics::counter!(
                            "coland_delivery_cancel_total",
                            "stage" => "db_cancel_ok"
                        )
                        .increment(1);
                        "ok"
                    }
                    Ok(Err(error)) => {
                        metrics::counter!(
                            "coland_delivery_cancel_total",
                            "stage" => "db_cancel_error"
                        )
                        .increment(1);
                        tracing::debug!(
                            event = "delivery_db_cancel_error",
                            guard = guard_kind,
                            %error,
                            "PostgreSQL cancel_query returned after connection close"
                        );
                        "error"
                    }
                    Err(_) => {
                        metrics::counter!(
                            "coland_delivery_cancel_total",
                            "stage" => "db_cancel_timeout"
                        )
                        .increment(1);
                        tracing::warn!(
                            event = "delivery_db_cancel_timeout",
                            guard = guard_kind,
                            timeout_ms = state.cancel_timeout.as_millis() as u64,
                            "PostgreSQL cancel_query timed out"
                        );
                        "timeout"
                    }
                };
                let cancel_elapsed = cancel_started.elapsed();
                metrics::histogram!("coland_delivery_db_cancel_duration_seconds")
                    .record(cancel_elapsed.as_secs_f64());
                let inflight = state
                    .delivery_inflight
                    .fetch_sub(1, Ordering::Relaxed)
                    .saturating_sub(1);
                metrics::gauge!("coland_delivery_inflight").set(inflight as f64);
                drop(_permit);
                let reclaim_elapsed = disconnected_at.elapsed();
                metrics::counter!(
                    "coland_delivery_release_total",
                    "outcome" => "cancelled"
                )
                .increment(1);
                metrics::histogram!(
                    "coland_delivery_reclaim_duration_seconds",
                    "outcome" => "cancelled"
                )
                .record(reclaim_elapsed.as_secs_f64());
                tracing::info!(
                    event = "delivery_database_ended",
                    guard = guard_kind,
                    cancel_outcome,
                    cancel_ms = cancel_elapsed.as_millis() as u64,
                    reclaim_ms = reclaim_elapsed.as_millis() as u64,
                    inflight,
                    "interrupted delivery database cleanup completed and delivery capacity reclaimed"
                );
            });
        } else if let Some(permit) = self.permit.take() {
            let inflight = self
                .state
                .delivery_inflight
                .fetch_sub(1, Ordering::Relaxed)
                .saturating_sub(1);
            metrics::gauge!("coland_delivery_inflight").set(inflight as f64);
            drop(permit);
        }
    }
}

static MIGRATIONS_APPLIED: OnceLock<AtomicBool> = OnceLock::new();

fn migrations_applied_flag() -> &'static AtomicBool {
    MIGRATIONS_APPLIED.get_or_init(|| AtomicBool::new(true))
}

impl Db {
    /// Connect using an already-resolved URL. `None`, or a blank string, leaves
    /// the pool absent for test-only composition; the Coland executable rejects
    /// that shape before building runtime persistence.
    ///
    /// This is the only constructor. The `from_env` variant it replaced read
    /// `DATABASE_URL` itself, which put an environment read inside a storage
    /// library and gave the URL a second parser; the caller resolves it.
    pub async fn connect(database_url: Option<&str>, tuning: PoolTuning) -> anyhow::Result<Self> {
        let pool = match database_url {
            Some(url) if !url.trim().is_empty() => {
                migrations_applied_flag().store(false, Ordering::Release);
                let pool = build_pool(url, tuning)?;
                run_migrations(url).await?;
                migrations_applied_flag().store(true, Ordering::Release);
                Some(pool)
            }
            _ => None,
        };
        Ok(Self { pool })
    }

    /// Open the configured pool without applying startup migrations.
    pub fn for_existing_database(url: &str, tuning: PoolTuning) -> anyhow::Result<Self> {
        Ok(Self {
            pool: Some(build_pool(url, tuning)?),
        })
    }

    pub fn mode(&self) -> &'static str {
        if self.pool.is_some() {
            "postgres"
        } else {
            "memory"
        }
    }

    pub fn migrations_applied(&self) -> bool {
        if self.pool.is_none() {
            return true;
        }
        migrations_applied_flag().load(Ordering::Acquire)
    }

    pub fn pool_in_use(&self) -> u32 {
        self.pool
            .as_ref()
            .map(|pool| {
                let status = pool.status();
                let in_use = status.size.saturating_sub(status.available);
                u32::try_from(in_use).unwrap_or(u32::MAX)
            })
            .unwrap_or(0)
    }
}

async fn run_migrations(database_url: &str) -> anyhow::Result<()> {
    let target = PgTarget::parse(database_url)?;
    let conn = target
        .establish_diesel()
        .await
        .map_err(|error| anyhow::anyhow!("failed to establish migration connection: {error}"))?;
    tokio::task::spawn_blocking(move || {
        use diesel::RunQueryDsl;
        let mut wrapper = AsyncConnectionWrapper::<AsyncPgConnection>::from(conn);
        diesel::sql_query(
            "SELECT pg_advisory_lock(hashtextextended('coland-schema-migrations', 0))",
        )
        .execute(&mut wrapper)
        .map_err(|error| anyhow::anyhow!("failed to lock database migrations: {error}"))?;
        wrapper
            .run_pending_migrations(MIGRATIONS)
            .map_err(|error| anyhow::anyhow!("failed to run database migrations: {error}"))?;
        verify_schema_contract(&mut wrapper)?;
        Ok(())
    })
    .await
    .map_err(|error| anyhow::anyhow!("migration task panicked: {error}"))?
}

#[derive(diesel::QueryableByName)]
struct SchemaContractRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    contract_version: String,
}

fn verify_schema_contract(
    connection: &mut AsyncConnectionWrapper<AsyncPgConnection>,
) -> anyhow::Result<()> {
    use diesel::RunQueryDsl;

    let row = diesel::sql_query(
        "SELECT contract_version FROM public.coland_schema_contract WHERE singleton = TRUE",
    )
    .get_result::<SchemaContractRow>(connection)
    .map_err(|error| {
        anyhow::anyhow!(
            "database schema contract fence failed; initialize a clean database for {SCHEMA_CONTRACT_VERSION}: {error}"
        )
    })?;
    anyhow::ensure!(
        row.contract_version == SCHEMA_CONTRACT_VERSION,
        "database schema contract {:?} is incompatible; expected {SCHEMA_CONTRACT_VERSION}; initialize a clean database",
        row.contract_version
    );
    Ok(())
}

pub(crate) fn build_pool(url: &str, tuning: PoolTuning) -> anyhow::Result<PgPool> {
    let target = PgTarget::parse(url)?;
    let tls = target.tls_connector();
    let mut manager_config = ManagerConfig::<AsyncPgConnection>::default();
    let setup_target = target.clone();
    manager_config.custom_setup = Box::new(move |_| {
        let target = setup_target.clone();
        Box::pin(async move { target.establish_diesel().await })
    });
    let manager =
        AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(url, manager_config);
    let budget = Duration::from_secs(
        tuning
            .acquire_timeout_seconds
            .filter(|n| *n > 0)
            .unwrap_or(5),
    );
    let mut builder = Pool::builder(manager)
                    .wait_timeout(Some(budget))
                    .create_timeout(Some(budget))
                    .recycle_timeout(Some(budget))
                    .runtime(Runtime::Tokio1)
                    .post_create(diesel_async::pooled_connection::deadpool::Hook::async_fn(|conn: &mut AsyncPgConnection, _| Box::pin(async move {
                        tokio::time::timeout(Duration::from_secs(5), conn.batch_execute("SET statement_timeout = '30s'; SET lock_timeout = '5s'; SET idle_in_transaction_session_timeout = '60s';"))
                            .await.map_err(|_| diesel_async::pooled_connection::deadpool::HookError::Message("database session setup timed out".into()))?
                            .map_err(|error| diesel_async::pooled_connection::deadpool::HookError::Backend(diesel_async::pooled_connection::PoolError::QueryError(error)))?;
                        Ok(())
                    })));
    if let Some(max) = tuning.max_size.filter(|n| *n > 0) {
        builder = builder.max_size(max);
    }
    let pool = builder.build()?;
    let runtime_state = PoolRuntimeState::new(tls, pool.status().max_size, tuning);
    register_pool_runtime_state(&pool, runtime_state);
    Ok(pool)
}

#[cfg(test)]
mod wait_bound_tests {
    use horme::RunQueryDsl;

    use super::*;

    #[tokio::test]
    async fn ordinary_handles_return_single_pool_lease() {
        let url =
            std::env::var("COLAND_TEST_DATABASE_URL").expect("isolated test database required");
        let pool = build_pool(
            &url,
            PoolTuning {
                max_size: Some(1),
                acquire_timeout_seconds: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        let mut first = crate::pg_db(&pool);
        let mut second = crate::pg_db(&pool);
        assert_eq!(pool.status().size, 0);
        diesel::sql_query("SELECT 1")
            .execute(&mut first)
            .await
            .unwrap();
        assert_eq!(pool.status().available, 1);
        diesel::sql_query("SELECT 1")
            .execute(&mut second)
            .await
            .unwrap();
        assert_eq!(pool.status().available, 1);
    }

    #[tokio::test]
    async fn checkout_deadline_covers_exhaustion_and_handshake() {
        let url =
            std::env::var("COLAND_TEST_DATABASE_URL").expect("isolated test database required");
        let tuning = PoolTuning {
            max_size: Some(1),
            acquire_timeout_seconds: Some(1),
            ..Default::default()
        };
        let pool = build_pool(&url, tuning).unwrap();
        let mut conn = crate::pg_conn(&pool).await.unwrap();
        #[derive(diesel::QueryableByName)]
        struct Settings {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            bounded: bool,
        }
        let settings: Settings = diesel::sql_query("SELECT current_setting('statement_timeout')::interval = interval '30 seconds' AND current_setting('lock_timeout')::interval = interval '5 seconds' AS bounded").get_result(&mut *conn).await.unwrap();
        assert!(settings.bounded);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), crate::pg_conn(&pool))
                .await
                .unwrap()
                .is_err()
        );
        assert!(!crate::database_ready(Some(&pool)).await);
        drop(conn);
        assert!(crate::database_ready(Some(&pool)).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let blackhole = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let pool = build_pool(
            &format!("postgres://postgres@{address}/test?sslmode=disable"),
            tuning,
        )
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), crate::pg_conn(&pool))
                .await
                .unwrap()
                .is_err()
        );
        blackhole.abort();
    }
}

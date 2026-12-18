use std::sync::Arc;
use std::time::Duration;

use coland_http::config::{AppConfig, KeyStoreConfig};
use coland_http::state::{
    AppState, AppStateRuntime, ConnectionDrain, EventBroadcast, EventNotification,
    EventNotificationRelay,
};
use coland_services::governance::RuntimeSettingsPort;
use coland_services::jobs::RuntimeHealthPort;
use coland_services::persistence::PersistenceHandle;
use coland_storage_postgres::{Db, PgPool};
use futures_util::future::poll_fn;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_postgres::AsyncMessage;

use crate::object_storage::build_object_storage;

fn load_hlc_material(
    config: &KeyStoreConfig,
) -> anyhow::Result<(
    Box<dyn arkret_keystore::KeyStore>,
    arkret_keystore::KeyBytes,
)> {
    // This backend must belong to the individual Coland instance; do not share
    // custody between producers that happen to present the same service DID.
    const HLC_KEY: &str = "local-node-secret-v1";
    let store = config
        .open("coland-hlc")?
        .ok_or_else(|| anyhow::anyhow!("Coland HLC requires a durable local KeyStore"))?;
    let secret = match store.load(HLC_KEY) {
        Ok(secret) => secret,
        Err(error) if error.is_not_found() => match store.load("local-node-floor-v1") {
            Ok(_) => store.load(HLC_KEY).map_err(|error| {
                anyhow::anyhow!("durable HLC floor has lost its instance secret: {error}")
            })?,
            Err(error) if error.is_not_found() => {
                let mut secret = zeroize::Zeroizing::new([0u8; 32]);
                getrandom::fill(secret.as_mut())
                    .map_err(|error| anyhow::anyhow!("generating HLC secret failed: {error}"))?;
                anyhow::ensure!(
                    secret.iter().any(|byte| *byte != 0),
                    "generated HLC secret is all zero"
                );
                store.create_if_absent(HLC_KEY, secret.as_ref())?
            }
            Err(error) => return Err(error.into()),
        },
        Err(error) => return Err(error.into()),
    };
    Ok((store, secret))
}

const EVENT_NOTIFICATION_CHANNEL: &str = "coland_event_notifications";

pub type WorkerTask = (&'static str, tokio::task::JoinHandle<()>);

#[allow(dead_code)]
pub fn build_app_state(
    config: AppConfig,
    db: Db,
    persistence: PersistenceHandle,
    service_identity: arkret_identity::service_identity::DidCoreIdentityState,
    service_resolution_commitment: arkret_models_identity::ResolutionCommitment,
    resolved_signing_seed: [u8; 32],
) -> anyhow::Result<AppState> {
    build_app_state_with_workers(
        config,
        db,
        persistence,
        service_identity,
        service_resolution_commitment,
        resolved_signing_seed,
    )
    .map(|(state, _)| state)
}

pub fn build_app_state_with_workers(
    config: AppConfig,
    db: Db,
    persistence: PersistenceHandle,
    service_identity: arkret_identity::service_identity::DidCoreIdentityState,
    service_resolution_commitment: arkret_models_identity::ResolutionCommitment,
    resolved_signing_seed: [u8; 32],
) -> anyhow::Result<(AppState, Vec<WorkerTask>)> {
    build_app_state_with_notifications(
        config,
        db,
        persistence,
        service_identity,
        service_resolution_commitment,
        resolved_signing_seed,
        event_broadcast,
    )
}

pub(crate) fn build_operator_app_state(
    config: AppConfig,
    db: Db,
    persistence: PersistenceHandle,
    service_identity: arkret_identity::service_identity::DidCoreIdentityState,
    service_resolution_commitment: arkret_models_identity::ResolutionCommitment,
    resolved_signing_seed: [u8; 32],
) -> anyhow::Result<AppState> {
    build_app_state_with_notifications(
        config,
        db,
        persistence,
        service_identity,
        service_resolution_commitment,
        resolved_signing_seed,
        |_, _, capacity, _| (EventBroadcast::new(capacity), Vec::new()),
    )
    .map(|(state, _)| state)
}

fn build_app_state_with_notifications(
    config: AppConfig,
    db: Db,
    persistence: PersistenceHandle,
    service_identity: arkret_identity::service_identity::DidCoreIdentityState,
    service_resolution_commitment: arkret_models_identity::ResolutionCommitment,
    resolved_signing_seed: [u8; 32],
    notifications: fn(
        Option<PgPool>,
        Option<String>,
        usize,
        tokio::sync::watch::Receiver<Option<ConnectionDrain>>,
    ) -> (EventBroadcast, Vec<WorkerTask>),
) -> anyhow::Result<(AppState, Vec<WorkerTask>)> {
    let serving_identity = service_identity
        .identity()
        .ok_or_else(|| anyhow::anyhow!("runtime requires a serving service identity"))?;
    let service_id = serving_identity.service_id.to_string();
    let (clock_store, node_secret) = load_hlc_material(&config.key_store)?;
    let projections = coland_services::projection::ProjectionService::new_durable(
        &service_id,
        node_secret.as_slice(),
        clock_store,
    )?;
    let realm_directory = coland_http::state::build_realm_directory(
        &config,
        &serving_identity.did,
        &serving_identity.service_id,
        resolved_signing_seed,
    );
    let object_storage = build_object_storage(&config.object_storage)?;
    let (connection_drain, _) = tokio::sync::watch::channel(None);
    let connection_drain = Arc::new(connection_drain);
    // `AppConfig::from_env_and_args` already resolved `DATABASE_URL`, and it
    // dropped a blank value to `None`. Re-reading the environment here only
    // reintroduced the blank case as `Some("")`.
    let (event_broadcast, worker_tasks) = notifications(
        db.pool.clone(),
        config.database_url.clone(),
        1024,
        connection_drain.subscribe(),
    );
    let storage_mode = db.mode();
    let pool = db.pool.clone();

    Ok((
        AppState::from_runtime_with_drain(
            config,
            AppStateRuntime {
                persistence,
                projections,
                realm_directory,
                object_storage,
                settings_persistence: Arc::new(RuntimeSettingsPersistence { pool: pool.clone() }),
                runtime_health: Arc::new(RuntimeDatabaseHealth(db)),
                event_broadcast,
                storage_mode,
            },
            service_identity,
            service_resolution_commitment,
            resolved_signing_seed,
            connection_drain,
        ),
        worker_tasks,
    ))
}

struct RuntimeSettingsPersistence {
    pool: Option<PgPool>,
}

struct RuntimeDatabaseHealth(Db);
#[async_trait::async_trait]
impl RuntimeSettingsPort for RuntimeSettingsPersistence {
    async fn load_overrides(&self) -> coland_services::ServiceResult<Vec<(String, Value)>> {
        let Some(pool) = self.pool.as_ref() else {
            return Ok(Vec::new());
        };
        coland_storage_postgres::load_settings_overrides(pool)
            .await
            .map_err(Into::into)
    }

    async fn store_override(
        &self,
        key: &str,
        value: &Value,
        updated_by: &str,
    ) -> coland_services::ServiceResult<()> {
        let Some(pool) = self.pool.as_ref() else {
            return Ok(());
        };
        coland_storage_postgres::store_settings_override(pool, key, value, updated_by)
            .await
            .map_err(Into::into)
    }
}

#[async_trait::async_trait]
impl RuntimeHealthPort for RuntimeDatabaseHealth {
    async fn database_ready(&self) -> bool {
        coland_storage_postgres::database_ready(self.0.pool.as_ref()).await
    }

    fn storage_mode(&self) -> &'static str {
        self.0.mode()
    }

    fn migrations_applied(&self) -> bool {
        self.0.migrations_applied()
    }

    fn database_configured(&self) -> bool {
        self.0.pool.is_some()
    }

    fn database_pool_in_use(&self) -> u32 {
        self.0.pool_in_use()
    }
}

fn event_broadcast(
    pool: Option<PgPool>,
    database_url: Option<String>,
    capacity: usize,
    drain: tokio::sync::watch::Receiver<Option<ConnectionDrain>>,
) -> (EventBroadcast, Vec<WorkerTask>) {
    let Some((pool, database_url)) =
        pool.zip(database_url.filter(|value| !value.trim().is_empty()))
    else {
        return (EventBroadcast::new(capacity), Vec::new());
    };
    let mut tasks = Vec::new();
    let broadcast = EventBroadcast::new_with_relay(capacity, |local| {
        let (relay, spawned) =
            PgEventNotificationRelay::start(pool, database_url, local, capacity, drain);
        tasks = spawned;
        relay
    });
    (broadcast, tasks)
}

struct PgEventNotificationRelay {
    relay_tx: mpsc::Sender<EventNotification>,
}

#[derive(Clone)]
struct PgEventNotificationWorker {
    pool: PgPool,
    database_url: String,
    origin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PgEventNotificationEnvelope {
    origin: String,
    notification: EventNotification,
}

impl PgEventNotificationRelay {
    fn start(
        pool: PgPool,
        database_url: String,
        local: EventBroadcast,
        capacity: usize,
        drain: tokio::sync::watch::Receiver<Option<ConnectionDrain>>,
    ) -> (Arc<dyn EventNotificationRelay>, Vec<WorkerTask>) {
        let worker = Arc::new(PgEventNotificationWorker {
            pool,
            database_url,
            origin: uuid::Uuid::now_v7().to_string(),
        });
        let (relay_tx, mut relay_rx) = mpsc::channel(capacity.max(1));
        let mut tasks = Vec::new();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let listener = worker.clone();
            tasks.push((
                "pg_event_notification_listener",
                handle.spawn(async move {
                    listener.listen_forever(local, drain).await;
                }),
            ));
            tasks.push((
                "pg_event_notification_publisher",
                handle.spawn(async move {
                    // Active requests and workers may publish during drain.
                    // The last relay owner closes the queue after they finish.
                    while let Some(notification) = relay_rx.recv().await {
                        if let Err(error) = worker.publish(notification).await {
                            tracing::warn!(%error, "failed to publish event notification over PostgreSQL");
                        }
                    }
                }),
            ));
        }
        (Arc::new(Self { relay_tx }), tasks)
    }
}

impl EventNotificationRelay for PgEventNotificationRelay {
    fn publish(&self, notification: EventNotification) -> bool {
        match self.relay_tx.try_send(notification) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!("PostgreSQL event notification queue is full");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!("PostgreSQL event notification publisher stopped");
                false
            }
        }
    }
}

impl PgEventNotificationWorker {
    async fn publish(&self, mut notification: EventNotification) -> anyhow::Result<()> {
        // Subscribers re-read authorized durable state; the relay stores only wakeups.
        use coland_http::state::EventNotificationKind;
        if matches!(
            notification.kind,
            EventNotificationKind::Event { .. } | EventNotificationKind::EpochRotation { .. }
        ) {
            notification.kind = EventNotificationKind::RealmRefreshHint;
        }
        let payload = serde_json::to_string(&PgEventNotificationEnvelope {
            origin: self.origin.clone(),
            notification,
        })?;
        coland_storage_postgres::publish_event_notification(&self.pool, &payload).await?;
        Ok(())
    }

    async fn listen_forever(
        self: Arc<Self>,
        local: EventBroadcast,
        mut drain: tokio::sync::watch::Receiver<Option<ConnectionDrain>>,
    ) {
        let mut reconnect_attempt: u64 = 0;
        loop {
            if drain.borrow().is_some() {
                break;
            }
            tokio::select! {
                result = self.listen_once(&local, reconnect_attempt > 0) => {
                    reconnect_attempt = reconnect_attempt.saturating_add(1);
                    match result {
                        Ok(()) => {
                            metrics::counter!("coland_pg_notification_reconnect_total", "outcome" => "eof").increment(1);
                            tracing::info!(
                                event = "pg_notification_listener_eof",
                                attempt = reconnect_attempt,
                                "PostgreSQL event notification listener closed; scheduling reconnect"
                            );
                        }
                        Err(error) => {
                            metrics::counter!("coland_pg_notification_reconnect_total", "outcome" => "error").increment(1);
                            tracing::warn!(
                                event = "pg_notification_listener_disconnected",
                                attempt = reconnect_attempt,
                                %error,
                                "PostgreSQL event notification listener stopped; scheduling reconnect"
                            );
                        }
                    }
                }
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        break;
                    }
                }
            }
            if drain.borrow().is_some() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        break;
                    }
                }
            }
        }
    }

    async fn listen_once(&self, local: &EventBroadcast, is_reconnect: bool) -> anyhow::Result<()> {
        let target = coland_storage_postgres::pg_tls::PgTarget::parse(&self.database_url)?;
        let (client, mut connection) = target.connect_raw().await?;
        let (sender, mut receiver) = mpsc::channel::<String>(128);
        // Drive the connection while issuing LISTEN. Awaiting the command before
        // polling Connection deadlocks its own request/response transport.
        let drive = async {
            loop {
                match poll_fn(|cx| connection.poll_message(cx)).await {
                    Some(Ok(AsyncMessage::Notification(notification))) => {
                        if notification.channel() == EVENT_NOTIFICATION_CHANNEL {
                            sender.send(notification.payload().to_owned()).await?;
                        }
                    }
                    Some(Ok(AsyncMessage::Notice(notice))) => {
                        tracing::debug!(message = %notice.message(), "PostgreSQL listener notice");
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err::<(), _>(anyhow::Error::from(error)),
                    None => return Err(anyhow::anyhow!("PostgreSQL listener connection closed")),
                }
            }
        };
        let consume = async {
            client
                .batch_execute(&format!("LISTEN {EVENT_NOTIFICATION_CHANNEL}"))
                .await?;
            if is_reconnect {
                metrics::counter!(
                    "coland_pg_notification_reconnect_total",
                    "outcome" => "connected"
                )
                .increment(1);
                tracing::info!(
                    event = "pg_notification_listener_reconnected",
                    "PostgreSQL event notification listener reconnected"
                );
            }
            while let Some(reference) = receiver.recv().await {
                let Ok(id) = uuid::Uuid::parse_str(&reference) else {
                    tracing::warn!("ignored malformed PostgreSQL event notification reference");
                    continue;
                };
                let Some(payload) =
                    coland_storage_postgres::load_event_notification(&self.pool, id).await?
                else {
                    tracing::warn!(%id, "PostgreSQL event notification reference expired");
                    continue;
                };
                let Ok(envelope) = serde_json::from_str::<PgEventNotificationEnvelope>(&payload)
                else {
                    tracing::warn!("ignored malformed PostgreSQL event notification payload");
                    continue;
                };
                if envelope.origin != self.origin {
                    let _ = local.send_local(envelope.notification);
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(drive, consume)?;
        Ok(())
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;

    #[test]
    fn hlc_cold_reopen_keeps_private_secret_and_floor_during_clock_rollback() {
        use arkret_identifiers::Hlc;
        use arkret_identifiers::hlc::parse_hlc;
        use coland_services::projection::ProjectionService;

        let dir = tempfile::tempdir().unwrap();
        let config = KeyStoreConfig::EncryptedFile {
            path: dir.path().join("keystore-v1"),
            master_key: Arc::new(zeroize::Zeroizing::new([0x37; 32])),
        };
        let deployment = "ak:did_core:web:coland.example";
        let (first_store, first_secret) = load_hlc_material(&config).unwrap();
        let first =
            ProjectionService::new_durable(deployment, first_secret.as_slice(), first_store)
                .unwrap();
        let issued = first.clock().now().unwrap();
        let node = parse_hlc(&issued).unwrap().node_id;
        // Set a valid committed floor one minute ahead so every read after this
        // deliberate test-only rollback must advance the logical component.
        let future_ms =
            u64::try_from(arkret_canonical::Timestamp::now().as_millisecond()).unwrap() + 60_000;
        let floor = Hlc::from_components(future_ms, 41, &node).unwrap();
        let backend = config.open("coland-hlc").unwrap().unwrap();
        assert!(
            backend
                .compare_exchange(
                    "local-node-floor-v1",
                    Some(issued.as_bytes()),
                    floor.as_str().as_bytes(),
                )
                .unwrap()
        );
        drop(first);

        let (reopened_store, restored_secret) = load_hlc_material(&config).unwrap();
        assert_eq!(first_secret.as_slice(), restored_secret.as_slice());
        let reopened =
            ProjectionService::new_durable(deployment, restored_secret.as_slice(), reopened_store)
                .unwrap();
        assert_eq!(reopened.clock().current().unwrap(), floor.as_str());
        let next = parse_hlc(&reopened.clock().now().unwrap()).unwrap();
        assert_eq!(
            (next.physical_ms, next.logical, next.node_id),
            (future_ms, 42, node)
        );
        assert_eq!(
            backend.load("local-node-floor-v1").unwrap().as_slice(),
            reopened.clock().current().unwrap().as_bytes()
        );
        backend.store("local-node-floor-v1", b"corrupt").unwrap();
        assert!(reopened.clock().now().is_err());
    }

    #[tokio::test]
    async fn refresh_relay_acknowledges_only_real_queue_capacity() {
        let (relay_tx, mut relay_rx) = mpsc::channel(1);
        let relay = PgEventNotificationRelay { relay_tx };
        let hint = EventNotification {
            realm_id: "component-room".into(),
            kind: coland_http::state::EventNotificationKind::RealmRefreshHint,
        };
        assert!(relay.publish(hint.clone()));
        assert!(!relay.publish(hint.clone()));
        let received = relay_rx.recv().await.unwrap();
        assert_eq!(received.realm_id, hint.realm_id);
        assert!(matches!(
            received.kind,
            coland_http::state::EventNotificationKind::RealmRefreshHint
        ));
        drop(relay_rx);
        assert!(!relay.publish(hint));
    }

    #[tokio::test]
    async fn publisher_flushes_wakeups_before_and_during_drain() {
        let database = coland_storage_postgres::TestDatabase::lease().await;
        let (drain, receiver) = tokio::sync::watch::channel(None);
        let (relay, tasks) = PgEventNotificationRelay::start(
            database.pool(),
            database.url().to_owned(),
            EventBroadcast::new(2),
            2,
            receiver,
        );
        let hint = |realm_id: &str| EventNotification {
            realm_id: realm_id.into(),
            kind: coland_http::state::EventNotificationKind::RealmRefreshHint,
        };
        assert!(relay.publish(hint("before-drain")));
        drain.send_replace(Some(ConnectionDrain {
            reconnect_after_ms: 0,
            deadline: arkret_canonical::Timestamp::now(),
        }));
        assert!(relay.publish(hint("during-drain")));
        drop(relay);
        tokio::time::timeout(Duration::from_secs(5), async {
            for (_, task) in tasks {
                task.await.unwrap();
            }
        })
        .await
        .expect("the relay listener must stop and the publisher must flush");

        let target = coland_storage_postgres::pg_tls::PgTarget::parse(database.url()).unwrap();
        let (client, connection) = target.connect_raw().await.unwrap();
        let connection = tokio::spawn(connection);
        let rows = client
            .query(
                "SELECT payload::jsonb #>> '{notification,realm_id}' AS realm_id \
                 FROM event_notification_relay ORDER BY realm_id",
                &[],
            )
            .await
            .unwrap();
        let realms: Vec<&str> = rows.iter().map(|row| row.get("realm_id")).collect();
        assert_eq!(realms, ["before-drain", "during-drain"]);
        drop(client);
        connection.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn independent_listeners_forward_only_wakeups_without_origin_echo() {
        let database = coland_storage_postgres::TestDatabase::lease().await;
        let make_worker = |origin: &str| {
            Arc::new(PgEventNotificationWorker {
                pool: database.pool(),
                database_url: database.url().to_owned(),
                origin: origin.to_owned(),
            })
        };
        let first = make_worker("first");
        let second = make_worker("second");
        let first_local = EventBroadcast::new(32);
        let second_local = EventBroadcast::new(32);
        let mut first_rx = first_local.subscribe();
        let mut second_rx = second_local.subscribe();
        let first_listener = first.clone();
        let second_listener = second.clone();
        let first_task =
            tokio::spawn(async move { first_listener.listen_once(&first_local, false).await });
        let second_task =
            tokio::spawn(async move { second_listener.listen_once(&second_local, false).await });
        let large_body = serde_json::json!({"ciphertext": "x".repeat(32_768)});
        let exchange = async {
            let mut received_first = false;
            let mut received_second = false;
            while !received_first || !received_second {
                first
                    .publish(EventNotification::event(
                        "from-first".into(),
                        "cursor".into(),
                        large_body.clone(),
                    ))
                    .await
                    .unwrap();
                second
                    .publish(EventNotification::event(
                        "from-second".into(),
                        "cursor".into(),
                        large_body.clone(),
                    ))
                    .await
                    .unwrap();
                if !received_first
                    && let Ok(Ok(notification)) =
                        tokio::time::timeout(Duration::from_millis(100), first_rx.recv()).await
                {
                    assert_eq!(notification.realm_id, "from-second");
                    assert!(matches!(
                        notification.kind,
                        coland_http::state::EventNotificationKind::RealmRefreshHint
                    ));
                    received_first = true;
                }
                if !received_second
                    && let Ok(Ok(notification)) =
                        tokio::time::timeout(Duration::from_millis(100), second_rx.recv()).await
                {
                    assert_eq!(notification.realm_id, "from-first");
                    assert!(matches!(
                        notification.kind,
                        coland_http::state::EventNotificationKind::RealmRefreshHint
                    ));
                    received_second = true;
                }
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(5), exchange).await;
        first_task.abort();
        second_task.abort();
        result.expect("both independent LISTEN connections must become ready and deliver");
    }
}

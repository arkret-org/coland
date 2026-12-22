use anyhow::Context;
use coland::process_config::arg_value;
use coland_http::config::{AppConfig, StartupOverrides};
use coland_http::service;
use coland_http::state::AppState;
use coland_storage_postgres::Db;
use salvo::conn::rustls::{Keycert, RustlsConfig};
use salvo::conn::tcp::{TcpAcceptor, TcpCoupler};
use salvo::conn::{Accepted, Acceptor, ConnCtrl, Holding, Listener, StraightStream};
use salvo::fuse::{ArcFusePolicy, FuseAction, FuseInfo, TransProto};
use salvo::prelude::*;
use tokio::signal;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

pub(crate) mod bootstrap;
pub(crate) mod object_storage;
pub(crate) mod otel;
pub(crate) mod runtime;
mod workers;

fn federation_service_document(
    evidence: &arkret_models_identity::AuthenticatedServiceResolution,
    service_id: &arkret_wire::DidCoreId,
    at: arkret_canonical::Timestamp,
) -> anyhow::Result<arkret_models_identity::service_identity::ServiceDidDocument> {
    let document = arkret_identity::authenticated_service_document_at(evidence, service_id, at)?;
    Ok(serde_json::from_value(serde_json::to_value(document)?)?)
}

/// Apply the native TCP latency policy before Salvo wraps the socket or starts TLS.
/// All normal and identity-bootstrap listeners use this same typed factory.
fn low_latency_tcp_listener(bind: String) -> NoDelayTcpListener {
    NoDelayTcpListener(TcpListener::new(bind))
}

struct NoDelayTcpListener(TcpListener<String>);

impl NoDelayTcpListener {
    fn rustls(
        self,
        config: RustlsConfig,
    ) -> salvo::conn::rustls::RustlsListener<RustlsConfig, RustlsConfig, Self, std::io::Error> {
        salvo::conn::rustls::RustlsListener::new(config, self)
    }
}

impl Listener for NoDelayTcpListener {
    type Acceptor = NoDelayTcpAcceptor;

    async fn try_bind(self) -> salvo::Result<Self::Acceptor> {
        Ok(NoDelayTcpAcceptor {
            inner: self.0.try_bind().await?,
            pending: None,
        })
    }
}

struct NoDelayTcpAcceptor {
    inner: TcpAcceptor,
    pending: Option<(tokio::net::TcpStream, std::net::SocketAddr)>,
}

impl NoDelayTcpAcceptor {
    async fn accept_pending_tcp(&mut self) -> std::io::Result<()> {
        if self.pending.is_none() {
            let (stream, remote_addr) = self.inner.inner().accept().await?;
            // Failure rejects this connection; never serve an unconfigured fallback.
            stream.set_nodelay(true)?;
            self.pending = Some((stream, remote_addr));
        }
        Ok(())
    }
}

impl Acceptor for NoDelayTcpAcceptor {
    type Coupler = TcpCoupler<Self::Stream>;
    type Stream = StraightStream<tokio::net::TcpStream>;

    fn holdings(&self) -> &[Holding] {
        self.inner.holdings()
    }

    async fn accept(
        &mut self,
        fuse_policy: Option<ArcFusePolicy>,
    ) -> std::io::Result<Accepted<Self::Coupler, Self::Stream>> {
        loop {
            self.accept_pending_tcp().await?;
            // As in Salvo's native acceptor, keep the socket across cancellation
            // while async admission runs, and preserve the original fuse observer.
            let remote_addr = self.pending.as_ref().expect("accepted TCP socket").1;
            let local_addr = self.holdings()[0].local_addr.clone();
            let conn_ctrl = ConnCtrl::new();
            let (fuse_config, observer) = match &fuse_policy {
                Some(policy) => {
                    let info = FuseInfo {
                        trans_proto: TransProto::Tcp,
                        remote_addr: remote_addr.into(),
                        local_addr: local_addr.clone(),
                    };
                    match policy.decide(&info).await {
                        FuseAction::Accept(config) => {
                            (Some(config), policy.observe(&info, &conn_ctrl))
                        }
                        FuseAction::Reject => {
                            self.pending = None;
                            continue;
                        }
                    }
                }
                None => (None, None),
            };
            let (stream, remote_addr) = self.pending.take().expect("accepted TCP socket");
            return Ok(Accepted {
                coupler: TcpCoupler::new(),
                stream: StraightStream::new(stream, fuse_config, conn_ctrl.clone(), observer),
                fuse_config,
                conn_ctrl,
                remote_addr: remote_addr.into(),
                local_addr,
                http_scheme: salvo::http::uri::Scheme::HTTP,
            });
        }
    }
}

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 && matches!(raw_args[1].as_str(), "--version" | "-V") {
        println!("coland {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // The dependency graph includes rustls consumers that enable different
    // provider features. Select the PQ-capable provider before any
    // listener or outbound client can ask rustls for a process default.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a different rustls CryptoProvider was already installed"))?;

    // Server bootstrap and administrative commands both load the accepted
    // identity and its proof graph. Run the runtime driver on a bounded stack
    // independent of the platform's main-thread reservation.
    std::thread::Builder::new()
        .name("coland-runtime".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || run_with_runtime(raw_args))?
        .join()
        .map_err(|_| anyhow::anyhow!("Coland runtime panicked"))?
}

fn run_with_runtime(raw_args: Vec<String>) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(raw_args))
}

async fn run(raw_args: Vec<String>) -> anyhow::Result<()> {
    // P5 (5.5) — `coland healthcheck` subcommand. Distroless / minimal
    // runtime images cannot rely on an external `curl` binary for the
    // Docker HEALTHCHECK. Detect the subcommand BEFORE we initialize
    // tracing so the healthcheck process stays quiet (no startup chatter,
    // no opening of COLAND_LOG_FILE), exits with status 0 on probe
    // success and 1 on failure, and never starts the Salvo listener.
    if raw_args.get(1).map(String::as_str) == Some("healthcheck") {
        return run_healthcheck(&raw_args).await;
    }

    if raw_args.get(1).map(String::as_str) == Some("mls-join")
        && matches!(
            raw_args.get(2).map(String::as_str),
            Some("certify-terminal" | "settle-terminal")
        )
    {
        let input = raw_args.get(3).context(
            "usage: coland mls-join <certify-terminal|settle-terminal> <private-input.json>",
        )?;
        let config = coland::process_config::station(&raw_args, StartupOverrides::default())?;
        let db = Db::connect(
            config
                .database_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required"))?,
            Default::default(),
        )
        .await?;
        let result = if raw_args[2] == "certify-terminal" {
            crate::bootstrap::join_delegation::certify(&config, db, input).await?
        } else {
            crate::bootstrap::join_delegation::settle(&config, db, input).await?
        };
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }

    if raw_args.get(1).map(String::as_str) == Some("organization-pcr")
        && matches!(
            raw_args.get(2).map(String::as_str),
            Some("accept-hosting" | "inspect-consent")
        )
    {
        anyhow::ensure!(
            raw_args.len() >= 4,
            "usage: coland organization-pcr <accept-hosting|inspect-consent> <request.json> [deployment configuration options]"
        );
        let config = coland::process_config::station(&raw_args, StartupOverrides::default())?;
        let db = Db::connect(
            config
                .database_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required"))?,
            Default::default(),
        )
        .await?;
        let report = if raw_args[2] == "inspect-consent" {
            serde_json::to_value(
                crate::bootstrap::organization_hosting::inspect_consent(&config, db, &raw_args[3])
                    .await?,
            )?
        } else {
            crate::bootstrap::organization_hosting::accept(&config, db, &raw_args[3]).await?
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if raw_args.get(1).map(String::as_str) == Some("service-identity")
        && raw_args.get(2).map(String::as_str) == Some("migrate-base")
    {
        let config = coland::process_config::station(&raw_args, StartupOverrides::default())?;
        let from = arg_value(&raw_args, "--from").context("migrate-base requires --from URL")?;
        let to = arg_value(&raw_args, "--to").context("migrate-base requires --to URL")?;
        let db = Db::connect(
            config
                .database_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required"))?,
            Default::default(),
        )
        .await?;
        let report = crate::bootstrap::public_base::migrate(
            &config,
            &db,
            &from,
            &to,
            crate::bootstrap::public_base::MigrationOptions {
                preflight: raw_args.iter().any(|arg| arg == "--preflight"),
                preserve_did_host: raw_args.iter().any(|arg| arg == "--preserve-did-host"),
            },
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    // Initialization has a large poll frame even when its future is boxed.
    // Complete that frame before entering synchronous router / OpenAPI schema
    // construction on the same default-size main-thread stack.
    let serve = prepare_server_on_heap(raw_args).await?;
    serve.await
}

type ServingFuture = std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>>>>;

// Construct the startup future outside the small driver's poll frame. Boxing
// only `run` at Runtime::block_on does not remove its active poll stack frame.
#[inline(never)]
fn prepare_server_on_heap(
    raw_args: Vec<String>,
) -> std::pin::Pin<Box<impl std::future::Future<Output = anyhow::Result<ServingFuture>>>> {
    Box::pin(prepare_server(raw_args))
}

// Serialize initialization on the shared filesystem before any replica
// proposes its volume to PostgreSQL. Never replace an existing identifier.
fn tus_volume_id(root: &std::path::Path) -> anyhow::Result<uuid::Uuid> {
    use std::io::{Read, Write};

    std::fs::create_dir_all(root)?;
    let path = root.join(coland_http::config::TUS_VOLUME_MARKER);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => anyhow::ensure!(meta.is_file(), "Tus volume marker must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    file.lock()?;
    let len = file.metadata()?.len();
    if len == 0 {
        let id = uuid::Uuid::new_v4();
        file.write_all(id.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        std::fs::File::open(root)?.sync_all()?;
        return Ok(id);
    }
    anyhow::ensure!(len == 16, "invalid Tus staging volume marker length");
    let mut bytes = [0; 16];
    file.read_exact(&mut bytes)?;
    let id = uuid::Uuid::from_bytes(bytes);
    anyhow::ensure!(
        id.get_version_num() == 4,
        "invalid Tus staging volume marker"
    );
    Ok(id)
}

async fn prepare_server(raw_args: Vec<String>) -> anyhow::Result<ServingFuture> {
    // Configuration comes first: the subscriber, the exporter and everything
    // after all read `AppConfig`, so there is one parse of every value.
    // Logging deliberately does not precede this. A configuration failure
    // means the process does not start, and that error returns from `main` for
    // the runtime to print.
    let mut config = coland::process_config::station(
        &raw_args,
        StartupOverrides {
            bind: arg_value(&raw_args, "--bind"),
            first_provisioning: raw_args.iter().any(|arg| arg == "--first-provisioning"),
        },
    )?;

    // Keep this guard alive for the process lifetime so the non-blocking
    // file appender drains its channel on shutdown. Dropping the guard
    // flushes pending writes; storing it in `_file_guard` defers that drop
    // until `main` returns.
    let _tracing_guards = init_tracing(&config)?;

    coland::tls_probe::verify_deployment(&mut config).await;

    // Connect the database and resolve this deployment's own service identity
    // before anything derived from it is constructed. The DID remains runtime
    // state; only the derived trust-domain value is copied into operational
    // config for existing policy consumers.
    let db = Db::connect(
        config
            .database_url
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required"))?,
        coland_storage_postgres::PoolTuning {
            max_size: config.db_pool_max_size,
            acquire_timeout_seconds: config.db_pool_acquire_timeout_seconds,
            delivery_max_concurrent: config.db_delivery_max_concurrent,
            delivery_acquire_timeout_ms: config.db_delivery_acquire_timeout_ms,
        },
    )
    .await?;
    let staging = config.resumable_upload_dir.clone();
    let volume_id = tokio::task::spawn_blocking(move || tus_volume_id(&staging))
        .await?
        .context("cannot initialize COLAND_RESUMABLE_UPLOAD_DIR shared volume marker")?;
    db.bind_tus_staging_volume(volume_id).await?;
    let bootstrap = crate::bootstrap::resolve_and_build_persistence(&config, &db).await?;
    let bootstrap = if matches!(
        bootstrap.state,
        arkret_identity::service_identity::DidCoreIdentityState::WaitingProvider { .. }
    ) {
        tracing::warn!(
            retry_seconds = 5,
            "service identity Provider is unavailable; serving fail-closed health endpoints while retrying"
        );
        if config.tls_enabled() {
            let keycert = Keycert::new()
                .cert_from_path(
                    config
                        .tls_cert_path
                        .as_ref()
                        .expect("tls_enabled guarantees cert path"),
                )
                .context("failed to read COLAND_TLS_CERT_PATH")?
                .key_from_path(
                    config
                        .tls_key_path
                        .as_ref()
                        .expect("tls_enabled guarantees key path"),
                )
                .context("failed to read COLAND_TLS_KEY_PATH")?;
            let acceptor = low_latency_tcp_listener(config.bind.to_string())
                .rustls(RustlsConfig::new(keycert))
                .bind()
                .await;
            wait_for_service_identity(acceptor, config.clone(), bootstrap).await?
        } else {
            let acceptor = low_latency_tcp_listener(config.bind.to_string())
                .bind()
                .await;
            wait_for_service_identity(acceptor, config.clone(), bootstrap).await?
        }
    } else {
        bootstrap
    };
    crate::bootstrap::bind_introspection_key(&mut config, &bootstrap).await?;
    let _service_id = bootstrap
        .state
        .identity()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "service identity bootstrap did not produce a serving identity: {:?}",
                bootstrap.state
            )
        })?
        .service_id
        .to_string();
    // Probe the optional external webvh provider before advertising it as
    // active. The configured URL remains visible in `/identity/describe` even
    // when the probe fails so coauth can show the operator's intended setup.
    if let Some(url) = config.external_webvh_provider_url.clone() {
        let expected_trust_domain = config
            .external_webvh_provider_trust_domain
            .clone()
            .unwrap_or_else(|| config.trust_domain.to_string());
        match coland_http::state::did_resolver_chain::probe_webvh_provider_describe(
            &url,
            std::time::Duration::from_secs(3),
            None,
            Some(expected_trust_domain.as_str()),
            config.development_mode,
        )
        .await
        {
            Ok(()) => {
                tracing::info!(
                    webvh_provider_url = %url,
                    "external webvh provider /describe probe succeeded"
                );
                config.external_webvh_provider_active = true;
            }
            Err(error) => {
                tracing::warn!(
                    webvh_provider_url = %url,
                    %error,
                    "external webvh provider /describe probe failed"
                );
            }
        }
    }
    let supervisor_persistence = bootstrap.persistence.clone();
    let supervisor_key_store = bootstrap.key_store.clone();
    if let Some(store) = supervisor_key_store.as_ref() {
        let mut candidate = [0_u8; 32];
        getrandom::fill(&mut candidate)?;
        let key = store.create_if_absent("coland.push.storage.v1", &candidate)?;
        coland_storage_postgres::install_push_storage_key(key.as_slice())?;
    }
    let resolution_commitment = bootstrap
        .resolution_commitment
        .clone()
        .ok_or_else(|| anyhow::anyhow!("serving service identity has no resolution commitment"))?;
    let (mut state, pg_relay_tasks) = crate::runtime::build_app_state_with_workers(
        config.clone(),
        db,
        bootstrap.persistence,
        bootstrap.state,
        resolution_commitment,
        bootstrap.signing_seed,
    )?;
    let mut workers = crate::workers::WorkerRegistry::new();
    workers.register_all(pg_relay_tasks);
    if let Some(store) = supervisor_key_store.clone() {
        state = state.with_verifier_private_keystore(store);
    }
    workers.register_opt(
        "service_identity_supervisor",
        spawn_service_identity_supervisor(
            state.clone(),
            supervisor_persistence,
            supervisor_key_store,
        ),
    );
    // Finish boot: seed demo data + hydrate the Realm directory and
    // projections from the (now async) persistence store.
    state.hydrate().await?;
    workers.register(
        "federation_peer_discovery",
        spawn_federation_peer_discovery(state.clone()),
    );

    // Sovereign enclave security invariants. When
    // `COLAND_SOVEREIGN_ENCLAVE=true` the configured posture MUST satisfy:
    //   * federation_outbound_enabled = false
    //   * did_resolver_allow_methods non-empty
    // Fail fast at startup if either invariant is violated.
    let enclave_assertion = coland_http::security::assert_enclave_invariants(state.config());
    if !enclave_assertion.is_compliant() {
        anyhow::bail!(
            "COLAND_SOVEREIGN_ENCLAVE=true but enclave invariants are not satisfied: {}",
            enclave_assertion.violations.join("; ")
        );
    }
    if enclave_assertion.enabled {
        tracing::info!(
            target: "sovereign_boundary_audit",
            allowed_outbound_hosts = ?state.config().sovereign_enclave_allowed_outbound_hosts,
            "sovereign enclave security posture enabled; outbound federation is disabled \
             and outbound HTTP must be on the allow-list",
        );
    }

    workers.register(
        "consent_effect_publication",
        coland_http::routing::spawn_effect_publication_worker(state.clone()),
    );
    workers.register(
        "livekit_media_control",
        coland_http::routing::spawn_livekit_control_worker(state.clone()),
    );
    workers.register(
        "reserved_join_timeout",
        coland_http::state::spawn_join_timeout_worker(state.clone()),
    );
    workers.register(
        "call_lifecycle_deadline",
        coland_http::state::spawn_call_deadline_worker(state.clone()),
    );
    workers.register(
        "account_erasure",
        coland_http::account_erasure_worker::spawn(state.clone()),
    );
    // security-transactions.md §3 — the Station, not a client, advances the
    // coordinator-owned SecurityRotation `revoke` step and resumes it after a
    // restart from the durable proposal/terminal units.
    workers.register(
        "security_rotation",
        coland_http::security_rotation_worker::spawn(state.clone()),
    );
    tracing::info!(
        worker = "account_erasure",
        enabled = true,
        service_id = %state.service_id(),
        "background worker configured"
    );

    // account-lifecycle.md §7.1 — retries the push-gateway deactivation
    // fanout until the gateway acks, keeping `deactivation_partial` honest.
    // `None` when no gateway is configured (single-box posture: the local
    // push-route purge completes the Push-route fanout row).
    let deactivation_push_fanout_worker =
        coland_http::deactivation_push_fanout::spawn(state.clone());
    tracing::info!(
        worker = "deactivation_push_fanout",
        enabled = deactivation_push_fanout_worker.is_some(),
        "background worker configured"
    );
    workers.register_opt("deactivation_push_fanout", deactivation_push_fanout_worker);

    // Public Gateway uninstall tombstones are durable before any network
    // request. Reconcile them after restart or an interrupted synchronous
    // unregister without sharing the federation outbox protocol.
    let public_push_revoke_retry_worker =
        coland_http::routing::spawn_public_push_revoke_retry_worker(state.clone());
    tracing::info!(
        worker = "public_push_revoke_retry",
        enabled = public_push_revoke_retry_worker.is_some(),
        "background worker configured"
    );
    workers.register_opt("public_push_revoke_retry", public_push_revoke_retry_worker);

    // TTL backstop for the durable sync-cursor handle table (forward-progress
    // pruning on cursor presentation handles the steady state; this clears
    // rows whose client never returned).
    workers.register(
        "sync_cursor_ttl_sweep",
        coland_http::routing::spawn_sync_cursor_ttl_sweeper(state.clone()),
    );
    workers.register(
        "account_data_change_retention_sweep",
        coland_http::routing::spawn_account_data_change_retention_sweeper(state.clone()),
    );
    tracing::info!(
        worker = "sync_cursor_ttl_sweep",
        "background worker configured"
    );

    // GC for expired incomplete resumable (tus) blob upload parts — spec
    // media-and-blob.md §2.1: incomplete parts have a bounded lifetime and
    // never produce a referencable blob_ref.
    workers.register(
        "resumable_upload_ttl_sweep",
        coland_http::routing::spawn_resumable_upload_ttl_sweeper(state.clone()),
    );
    tracing::info!(
        worker = "resumable_upload_ttl_sweep",
        "background worker configured"
    );

    // G3.S0 — durable outbound federation HTTP delivery worker. No-op
    // when `COLAND_FEDERATION_OUTBOUND=false` (used by integration tests
    // that don't want background HTTP traffic). The dispatcher drains
    // the `federation_outbox` table populated by
    // `routing::federation::broadcast_*_to_peers`.
    workers.register_opt(
        "federation_outbox",
        coland_http::routing::federation::outbox::spawn(state.clone()),
    );
    // Member Station replica anchors a restart or an unreachable governing
    // Station left pending (`federation.md` section 4.1.1).
    workers.register(
        "mls_claim_maintenance",
        coland_http::state::spawn_mls_claim_maintenance(state.clone()),
    );
    workers.register_opt(
        "replica_anchor_sweep",
        coland_http::state::spawn_pending_anchor_sweeper(state.clone()),
    );
    workers.register(
        "applet_completion_sweep",
        coland_http::state::spawn_pending_applet_completion_sweeper(state.clone()),
    );
    tracing::info!(
        worker = "federation_outbox",
        enabled = state.config().federation_outbound_enabled,
        "background worker configured"
    );
    workers.register(
        "metrics_server",
        coland_http::metrics::spawn_metrics_server(state.clone(), config.metrics_bind).await?,
    );
    tracing::info!(
        worker = "metrics_server",
        bind = %config.metrics_bind,
        "background worker configured"
    );

    Ok(Box::pin(async move {
        // Keep tracing/OTel guards alive until worker shutdown and final
        // `shutdown_complete` logging finish flushing.
        let _tracing_guards = _tracing_guards;
        let worker_drain_deadline =
            std::time::Duration::from_secs(state.config().worker_drain_seconds);
        tracing::info!(
            bind = %config.bind,
            metrics_bind = %config.metrics_bind,
            public_base_url = %config.public_base_url,
            service_id = %state.service_id(),
            tls_enabled = config.tls_enabled(),
            tls_cert_path = ?config.tls_cert_path,
            tls_key_path = ?config.tls_key_path,
            embedded_webvh_provider_enabled = config.embedded_webvh_provider_enabled,
            external_webvh_provider_url = ?config.external_webvh_provider_url,
            object_storage_backend = %config.object_storage.backend_name(),
            object_storage_target = %config.object_storage.log_target(),
            development_mode = config.development_mode,
            storage = state.storage_mode(),
            "starting coland"
        );
        if config.tls_enabled() {
            let keycert = Keycert::new()
                .cert_from_path(
                    config
                        .tls_cert_path
                        .as_ref()
                        .expect("tls_enabled guarantees cert path"),
                )
                .context("failed to read COLAND_TLS_CERT_PATH")?
                .key_from_path(
                    config
                        .tls_key_path
                        .as_ref()
                        .expect("tls_enabled guarantees key path"),
                )
                .context("failed to read COLAND_TLS_KEY_PATH")?;
            let acceptor = low_latency_tcp_listener(config.bind.to_string())
                .rustls(RustlsConfig::new(keycert))
                .bind()
                .await;
            tracing::info!(
                event = "tls_listener_enabled",
                tls_provider = "rustls",
                bind = %config.bind,
                "TLS listener enabled"
            );
            run_server(acceptor, state).await;
        } else {
            let acceptor = low_latency_tcp_listener(config.bind.to_string())
                .bind()
                .await;
            run_server(acceptor, state).await;
        }
        workers.shutdown(worker_drain_deadline).await;
        tracing::info!(event = "shutdown_complete", "coland stopped");
        Ok(())
    }))
}

/// Build the tracing subscriber.
///
/// Always writes to stdout (the default, interactive-friendly destination —
/// `cargo run` users see logs as usual). When `COLAND_LOG_FILE` is set we
/// additionally tee output to that path through a non-blocking appender so
/// runner harnesses (cotest's `run-joint-e2e.ps1`) get a durable trace they
/// can `tail -f` even when Windows fully buffers stdout under
/// `Start-Process -RedirectStandardOutput`.
///
/// Returns the appender's worker guard. The caller MUST hold it for the
/// process lifetime; dropping it earlier flushes and closes the channel
/// (typical pattern: bind to `_guard` in `main`).
struct TracingGuards {
    _file_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
    _otel_guard: crate::otel::OtelGuard,
}

fn init_tracing(config: &AppConfig) -> anyhow::Result<TracingGuards> {
    let log_format = config.log_format;
    let development_mode = config.development_mode;
    use coland_http::config::LogFormat;
    use tracing_subscriber::{Layer, Registry, fmt};

    let filter = match config.log_filter.as_deref() {
        Some(directive) => tracing_subscriber::EnvFilter::new(directive),
        None if development_mode => tracing_subscriber::EnvFilter::new("debug"),
        None => tracing_subscriber::EnvFilter::new(""),
    };
    // Stdout writer: structured JSON in production, ANSI-decorated text in
    // development. JSON is required by the runbook log-search recipes; the
    // operator can force either side via `COLAND_LOG_FORMAT=json|plain`.
    let stdout_layer: Box<dyn Layer<Registry> + Send + Sync> = match log_format {
        LogFormat::Json => Box::new(
            fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .with_writer(std::io::stdout),
        ),
        LogFormat::Plain => Box::new(fmt::layer().with_writer(std::io::stdout)),
    };
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = vec![stdout_layer];

    let log_file = config.log_file.clone();

    let file_guard = if let Some(path) = log_file {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory for COLAND_LOG_FILE: {}",
                    parent.display()
                )
            })?;
        }
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("COLAND_LOG_FILE must include a file name"))?
            .to_owned();
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        // `rolling::never` is misnamed: it produces a non-rotating appender
        // that just opens (or creates) the file and appends each event.
        let appender = match dir {
            Some(dir) => tracing_appender::rolling::never(dir, &file_name),
            None => tracing_appender::rolling::never(".", &file_name),
        };
        let (writer, guard) = tracing_appender::non_blocking(appender);
        let file_layer: Box<dyn Layer<Registry> + Send + Sync> = match log_format {
            LogFormat::Json => Box::new(
                fmt::layer()
                    .json()
                    .with_current_span(true)
                    .with_span_list(false)
                    .with_writer(writer),
            ),
            LogFormat::Plain => Box::new(fmt::layer().with_ansi(false).with_writer(writer)),
        };
        layers.push(file_layer);
        Some(guard)
    } else {
        None
    };

    let (otel_guard, otel_layer) = crate::otel::init_layer(&config.otel, "coland")?;
    if let Some(layer) = otel_layer {
        layers.push(layer);
    }

    tracing_subscriber::registry()
        .with(layers)
        .with(filter)
        .try_init()
        .map_err(|error| anyhow::anyhow!("tracing init failed: {error}"))?;

    Ok(TracingGuards {
        _file_guard: file_guard,
        _otel_guard: otel_guard,
    })
}

/// Drain window used when `COLAND_SHUTDOWN_GRACE_SECS` is unset. The request
/// grace stays "wait indefinitely" in that case, but a drained peer still needs
/// a deadline it can plan its checkpoint against.
const DEFAULT_CONNECTION_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

async fn run_server<A>(acceptor: A, state: AppState)
where
    A: Acceptor + Send + 'static,
{
    let server = Server::new(acceptor);
    let handle = server.handle();
    // Bounded drain: after a shutdown signal, stop accepting and wait up to
    // `COLAND_SHUTDOWN_GRACE_SECS` for in-flight requests to finish before
    // forcibly closing the listener. Unset (or 0) preserves the previous
    // "wait indefinitely" behavior. A finite bound matters under an
    // orchestrator (Kubernetes / systemd) that will SIGKILL after its own
    // grace period — a long-lived `events.subscribe` stream would otherwise
    // block a clean shutdown until the hard kill.
    let shutdown_grace = state
        .config()
        .shutdown_grace_seconds
        .map(std::time::Duration::from_secs);
    let readiness_drain_delay =
        std::time::Duration::from_secs(state.config().readiness_drain_delay_seconds);
    // Long-lived transports get an explicit drain notice before the listener
    // stops, so peers checkpoint and reconnect instead of discovering the
    // shutdown as a dropped socket. The notice needs a finite deadline even
    // when the request grace is "wait indefinitely".
    let drain_grace = shutdown_grace.unwrap_or(DEFAULT_CONNECTION_DRAIN_GRACE);
    let drain_state = state.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!(
            event = "drain_started",
            readiness_drain_delay_seconds = drain_state.config().readiness_drain_delay_seconds,
            shutdown_grace_seconds = ?drain_state.config().shutdown_grace_seconds,
            worker_drain_seconds = drain_state.config().worker_drain_seconds,
            "service drain started"
        );
        drain_state.begin_connection_drain(drain_grace);
        if !readiness_drain_delay.is_zero() {
            tokio::time::sleep(readiness_drain_delay).await;
        }
        handle.stop_graceful(shutdown_grace);
    });
    server.serve(service(state)).await;
}

async fn wait_for_service_identity<A>(
    acceptor: A,
    config: AppConfig,
    bootstrap: crate::bootstrap::ServiceIdentityBootstrap,
) -> anyhow::Result<crate::bootstrap::ServiceIdentityBootstrap>
where
    A: Acceptor + Send + 'static,
{
    let persistence = bootstrap.persistence;
    let key_store = bootstrap.key_store;
    let server = Server::new(acceptor);
    let handle = server.handle();
    let server_task = tokio::spawn(async move {
        server.serve(waiting_service()).await;
    });
    let resolve = async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            match crate::bootstrap::retry_service_identity(
                &config,
                persistence.clone(),
                key_store.clone(),
            )
            .await
            {
                Ok(bootstrap) if bootstrap.state.identity().is_some() => break Ok(bootstrap),
                Ok(bootstrap)
                    if matches!(
                        bootstrap.state,
                        arkret_identity::service_identity::DidCoreIdentityState::WaitingProvider { .. }
                    ) =>
                {
                    tracing::warn!("service identity Provider remains unavailable; retrying");
                }
                Ok(bootstrap) => {
                    break Err(anyhow::anyhow!(
                        "service identity cannot become ready: {:?}",
                        bootstrap.state
                    ));
                }
                Err(error) => {
                    tracing::error!(%error, "service identity retry failed; retaining waiting state");
                }
            }
        }
    };
    let result = tokio::select! {
        result = resolve => result,
        _ = shutdown_signal() => Err(anyhow::anyhow!("shutdown requested while waiting for service identity Provider")),
    };
    handle.stop_graceful(Some(std::time::Duration::from_secs(2)));
    let _ = server_task.await;
    result
}

fn waiting_service() -> Service {
    Service::new(
        Router::new()
            .push(Router::with_path("health").get(service_identity_waiting))
            .push(Router::with_path("readyz").get(service_identity_waiting))
            .push(Router::with_path("_arkret/describe").get(service_identity_waiting)),
    )
}

#[handler]
async fn service_identity_waiting(res: &mut Response) {
    res.status_code(StatusCode::SERVICE_UNAVAILABLE);
    res.headers_mut().insert(
        salvo::http::header::RETRY_AFTER,
        salvo::http::HeaderValue::from_static("5"),
    );
    res.render(Json(serde_json::json!({
        "ok": false,
        "errcode": "service_identity_unavailable",
        "error": "service identity Provider is temporarily unavailable",
        "service_identity": {
            "state": "waiting_provider",
            "service_id": null,
            "retry_after_seconds": 5
        }
    })));
}

fn spawn_service_identity_supervisor(
    state: AppState,
    persistence: coland_services::persistence::PersistenceHandle,
    key_store: Option<std::sync::Arc<dyn arkret_keystore::KeyStore>>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !matches!(
        state.service_identity_state().as_ref(),
        arkret_identity::service_identity::DidCoreIdentityState::DegradedStored { .. }
    ) {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut drain = state.subscribe_connection_drain();
        loop {
            tokio::select! {
                _ = interval.tick() => {}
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
            match crate::bootstrap::retry_service_identity(
                state.config(),
                persistence.clone(),
                key_store.clone(),
            )
            .await
            {
                Ok(bootstrap) => {
                    let keep_retrying = matches!(
                        bootstrap.state,
                        arkret_identity::service_identity::DidCoreIdentityState::DegradedStored { .. }
                            | arkret_identity::service_identity::DidCoreIdentityState::WaitingProvider { .. }
                    );
                    if let Some(identity) = bootstrap.state.identity()
                        && identity.service_id.as_str() != state.service_id()
                    {
                        tracing::error!(
                            runtime_service_id = %state.service_id(),
                            provider_id = %identity.service_id,
                            "service identity supervisor rejected a runtime identity switch"
                        );
                        break;
                    }
                    if let Some(commitment) = bootstrap.resolution_commitment {
                        state.replace_service_resolution_commitment(commitment);
                    }
                    state.replace_service_identity_state(bootstrap.state);
                    if !keep_retrying {
                        break;
                    }
                }
                Err(error) => {
                    tracing::error!(%error, "service identity supervisor retry failed");
                }
            }
        }
    }))
}

/// Resolve federation peers through the standard service describe and DID
/// document operations. Runtime settings retain the discovered DID and the
/// in-memory verifier retains its endpoint-bound assertion key; boot
/// configuration remains free of copied identities and public-key pins.
fn spawn_federation_peer_discovery(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let initial_retry = std::time::Duration::from_millis(250);
        let max_retry = std::time::Duration::from_secs(5);
        let mut retry_delay = initial_retry;
        let mut drain = state.subscribe_connection_drain();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(retry_delay) => {}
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
            let peers = state
                .settings()
                .federation_peers
                .iter()
                .filter_map(|entry| {
                    federation_peer_endpoint(entry).map(|endpoint| (entry.clone(), endpoint))
                })
                .collect::<Vec<_>>();
            if peers.is_empty() {
                retry_delay = max_retry;
                continue;
            }

            let mut resolved = std::collections::HashMap::new();
            for (configured, endpoint) in peers {
                if state.is_draining() {
                    break;
                }
                let builder = match coland_http::security::pinned_sdk_builder(
                    endpoint.as_str(),
                    "federation peer discovery",
                    state.config().development_mode,
                    std::time::Duration::from_secs(10),
                )
                .await
                {
                    Ok(validated) => validated,
                    Err(error) => {
                        tracing::warn!(%endpoint, %error, "invalid federation peer endpoint");
                        continue;
                    }
                };
                // Only configured peers on this development listener can use the
                // SDK's loopback namespace. The host policy and pinned answers
                // above, TLS validation and the SDK address guard still apply.
                let scope = peer_discovery_scope(
                    state.config().development_mode,
                    &state.config().public_base_url,
                    &endpoint,
                );
                let scoped = match scope {
                    Some((namespace, port)) => builder.loopback_service_discovery(namespace, port),
                    None => Ok(builder),
                };
                let client = match scoped.and_then(|builder| builder.build()) {
                    Ok(client) => client,
                    Err(error) => {
                        tracing::warn!(%endpoint, %error, "invalid federation peer endpoint");
                        continue;
                    }
                };
                match client
                    .describe_for_role(arkret_wire::ServiceKind::Station)
                    .await
                {
                    Ok(description)
                        if description.service_kind == arkret_wire::ServiceKind::Station
                            && description.service_id.as_str() != state.service_id() =>
                    {
                        let resolver = match state.service_route_resolver() {
                            Ok(resolver) => resolver,
                            Err(error) => {
                                tracing::warn!(%endpoint, %error, "federation peer route verifier is unavailable");
                                continue;
                            }
                        };
                        let carrier =
                            arkret_models_identity::ServiceResolutionCarrier::ResolutionUrl {
                                resolution_url: format!(
                                    "{}{}",
                                    endpoint.trim_end_matches('/'),
                                    arkret_models_identity::canonical_service_resolution_path(
                                        &description.service_id
                                    )
                                ),
                            };
                        let now = arkret_canonical::Timestamp::now();
                        let route = match resolver
                            .resolve_carrier(&carrier, &description.service_id, "station", now)
                            .await
                        {
                            Ok(route) => route,
                            Err(error) => {
                                tracing::debug!(
                                    %endpoint,
                                    peer_id = %description.service_id,
                                    %error,
                                    "federation peer method evidence is not ready; retrying"
                                );
                                continue;
                            }
                        };
                        if let Err(error) = description.validate_route_projection(&route.projection)
                        {
                            tracing::warn!(%endpoint, %error, "peer describe differs from the verified service route");
                            continue;
                        }
                        let resolved_route = match resolver
                            .resolve_route(&description.service_id, "station", now, false)
                            .await
                        {
                            Ok(route) => route,
                            Err(error) => {
                                tracing::warn!(%endpoint, %error, "verified peer service material is unavailable");
                                continue;
                            }
                        };
                        if description
                            .validate_route_projection(&resolved_route.route.projection)
                            .is_err()
                            || description.trust_domain != resolved_route.trust_domain
                        {
                            tracing::warn!(%endpoint, "peer describe differs from the retained verified route");
                            continue;
                        }
                        let Some(evidence) = resolved_route.authenticated_resolution else {
                            tracing::warn!(%endpoint, "verified peer route omits its retained method evidence");
                            continue;
                        };
                        // The normalized projection is not a W3C DID document.
                        // Recover the actual method-native document from its
                        // verified history before applying the Service profile.
                        let document = match federation_service_document(
                            &evidence,
                            &description.service_id,
                            now,
                        ) {
                            Ok(document) => document,
                            Err(error) => {
                                tracing::warn!(
                                    %endpoint,
                                    peer_id = %description.service_id,
                                    %error,
                                    "federation peer returned an invalid service DID document"
                                );
                                continue;
                            }
                        };
                        let public_base_url = match arkret_models_identity::service_identity::CanonicalServiceUrl::canonicalize(
                            endpoint.as_str(),
                        ) {
                            Ok(public_base_url) => public_base_url,
                            Err(error) => {
                                tracing::warn!(%endpoint, %error, "invalid federation peer endpoint");
                                continue;
                            }
                        };
                        let registration_key = match arkret_models_identity::service_identity::ServiceRegistrationKey::new(
                            arkret_wire::ServiceKind::Station,
                            public_base_url,
                        ) {
                            Ok(key) => key,
                            Err(error) => {
                                tracing::warn!(%endpoint, %error, "invalid federation peer registration key");
                                continue;
                            }
                        };
                        let expected_verification_method =
                            coland_http::routing::federation::federation_service_signature_key_id(
                                description.service_resolution.did.as_str(),
                            );
                        let receipt_verification_method =
                            format!("{}#station-signing", description.service_resolution.did);
                        if document.id != description.service_resolution.did
                            || document.validate_for(&registration_key).is_err()
                            || !document
                                .assertion_method
                                .iter()
                                .any(|method| method == &expected_verification_method)
                            || !document
                                .assertion_method
                                .iter()
                                .any(|method| method == &receipt_verification_method)
                        {
                            tracing::warn!(
                                %endpoint,
                                peer_id = %description.service_id,
                                "federation peer DID document does not bind the described Station identity"
                            );
                            continue;
                        }
                        let Some(public_key_multibase) = document
                            .verification_method
                            .iter()
                            .find(|method| method.id == expected_verification_method)
                            .map(|method| method.public_key_multibase.as_str())
                        else {
                            tracing::warn!(
                                %endpoint,
                                peer_id = %description.service_id,
                                "federation peer DID document has no active assertion key"
                            );
                            continue;
                        };
                        let Some(receipt_public_key_multibase) = document
                            .verification_method
                            .iter()
                            .find(|method| method.id == receipt_verification_method)
                            .map(|method| method.public_key_multibase.as_str())
                        else {
                            tracing::warn!(
                                %endpoint,
                                peer_id = %description.service_id,
                                "federation peer DID document has no active receipt assertion key"
                            );
                            continue;
                        };
                        let verifying_key =
                            match arkret_canonical::decode_ed25519_multibase(public_key_multibase)
                                .map_err(|error| error.to_string())
                                .and_then(|raw| {
                                    arkret_signatures::native_ed25519_key(&raw)
                                        .map_err(|error| error.to_string())
                                }) {
                                Ok(key) => key,
                                Err(error) => {
                                    tracing::warn!(
                                        %endpoint,
                                        peer_id = %description.service_id,
                                        %error,
                                        "federation peer assertion key is invalid"
                                    );
                                    continue;
                                }
                            };
                        let receipt_verifying_key =
                            match arkret_canonical::decode_ed25519_multibase(
                                receipt_public_key_multibase,
                            )
                            .map_err(|error| error.to_string())
                            .and_then(|raw| {
                                arkret_signatures::native_ed25519_key(&raw)
                                    .map_err(|error| error.to_string())
                            }) {
                                Ok(key) => key,
                                Err(error) => {
                                    tracing::warn!(
                                        %endpoint,
                                        peer_id = %description.service_id,
                                        %error,
                                        "federation peer receipt assertion key is invalid"
                                    );
                                    continue;
                                }
                            };
                        let discovered = format!(
                            "{}|{}|{}",
                            endpoint.trim_end_matches('/'),
                            description.service_id,
                            description.trust_domain,
                        );
                        let previous_service_id = federation_peer_id(&configured);
                        let key_changed = state
                            .federation_peer_verifying_key(description.service_id.as_str())
                            .as_ref()
                            != Some(&verifying_key);
                        state.install_discovered_federation_peer_keys(
                            previous_service_id.as_deref(),
                            description.service_id.as_str(),
                            &expected_verification_method,
                            verifying_key,
                            &receipt_verification_method,
                            receipt_verifying_key,
                        );
                        if configured != discovered || key_changed {
                            tracing::info!(
                                peer_endpoint = %endpoint,
                                peer_id = %description.service_id,
                                peer_verification_method = %expected_verification_method,
                                "resolved federation peer service identity and assertion key"
                            );
                        }
                        resolved.insert(configured, discovered);
                    }
                    Ok(description) => {
                        tracing::warn!(
                            peer_endpoint = %endpoint,
                            peer_service_kind = %description.service_kind.as_str(),
                            peer_id = %description.service_id,
                            "federation peer describe returned an ineligible service"
                        );
                    }
                    Err(error) => {
                        tracing::debug!(%endpoint, %error, "federation peer identity is not ready; retrying");
                    }
                }
            }
            if state.is_draining() {
                break;
            }
            if resolved.is_empty() {
                retry_delay = retry_delay.saturating_mul(2).min(max_retry);
                continue;
            }
            state.apply_resolved_federation_peers(&resolved);
            retry_delay = max_retry;
        }
    })
}

fn peer_discovery_scope(development: bool, local: &str, peer: &str) -> Option<(&'static str, u16)> {
    if !development {
        return None;
    }
    let local = url::Url::parse(local).ok()?;
    let peer = url::Url::parse(peer).ok()?;
    let port = local.port_or_known_default()?;
    if local.scheme() != "https"
        || peer.scheme() != "https"
        || peer.port_or_known_default()? != port
    {
        return None;
    }
    let local = local.host_str()?;
    let peer = peer.host_str()?;
    ["localhost", "local.host"]
        .into_iter()
        .find_map(|namespace| {
            let suffix = format!(".{namespace}");
            (local.ends_with(&suffix) && peer.ends_with(&suffix)).then_some((namespace, port))
        })
}

fn federation_peer_endpoint(entry: &str) -> Option<String> {
    Some(
        coland_http::config::federation_peer_parts(entry)?
            .0
            .to_owned(),
    )
}

fn federation_peer_id(entry: &str) -> Option<String> {
    Some(
        coland_http::config::federation_peer_parts(entry)?
            .1?
            .to_string(),
    )
}

#[cfg(test)]
fn unresolved_federation_peer_endpoint(entry: &str) -> Option<String> {
    if federation_peer_id(entry).is_some() {
        return None;
    }
    federation_peer_endpoint(entry)
}

#[cfg(test)]
mod federation_peer_discovery_tests {
    use super::{federation_peer_endpoint, unresolved_federation_peer_endpoint};

    #[test]
    fn discovery_scope_is_limited_to_the_configured_development_listener() {
        let local = "https://station1.localhost:8080";
        let peer = "https://station2.localhost:8080";
        assert_eq!(
            super::peer_discovery_scope(true, local, peer),
            Some(("localhost", 8080))
        );
        assert_eq!(super::peer_discovery_scope(false, local, peer), None);
        for other in [
            "http://station2.localhost:8080",
            "https://station2.localhost:8081",
            "https://station2.local.host:8080",
            "https://unrelatedlocalhost:8080",
            "https://station2.localhost.example:8080",
        ] {
            assert_eq!(super::peer_discovery_scope(true, local, other), None);
        }
    }

    #[test]
    fn endpoint_only_peer_requires_runtime_discovery() {
        assert_eq!(
            unresolved_federation_peer_endpoint("https://peer.example/"),
            Some("https://peer.example".to_owned())
        );
        assert_eq!(
            unresolved_federation_peer_endpoint("https://peer.example|ak:did_core:webvh:zPeer"),
            None
        );
        assert_eq!(
            federation_peer_endpoint("https://peer.example|ak:did_core:webvh:zPeer"),
            Some("https://peer.example".to_owned())
        );
    }
}

/// Resolves once an OS shutdown signal arrives. On Unix this is `SIGINT`
/// (Ctrl-C) or `SIGTERM` (`docker stop`, Kubernetes pod termination, systemd
/// `stop`); on Windows it is `Ctrl-C` or `Ctrl-Break` (for process-group
/// signalling).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl-C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(windows)]
    let terminate = async {
        match signal::windows::ctrl_break() {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install Ctrl-Break handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(any(unix, windows)))]
    let terminate = std::future::pending::<()>();

    #[cfg(unix)]
    let terminate_name = "SIGTERM";
    #[cfg(windows)]
    let terminate_name = "CTRL_BREAK";
    #[cfg(not(any(unix, windows)))]
    let terminate_name = "TERMINATE";

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!(event = "shutdown_signal", signal = "SIGINT", "shutting down");
        }
        _ = terminate => {
            tracing::info!(event = "shutdown_signal", signal = terminate_name, "shutting down");
        }
    }
}

/// P5 (5.5) — container HEALTHCHECK subcommand. Hits the running
/// coland's `/health` endpoint over loopback and exits 0 on success,
/// 1 on any failure. The bind URL is derived from `COLAND_BIND` (defaults
/// `127.0.0.1:8698`); operators can override per-invocation with
/// `COLAND_HEALTHCHECK_URL` or by passing `--url <url>` after the
/// subcommand. This eliminates the runtime `curl` dependency the
/// previous Dockerfile relied on (incompatible with distroless bases).
async fn run_healthcheck(args: &[String]) -> anyhow::Result<()> {
    // Allow `coland healthcheck --url https://...` to override the
    // default. The CLI is intentionally trivial — there is no clap
    // dependency on the binary's hot path.
    let url_override = args
        .windows(2)
        .find(|pair| pair[0] == "--url")
        .map(|pair| pair[1].clone());
    let config = coland::process_config::load(args)?;
    let url = url_override
        .or_else(|| config.get("COLAND_HEALTHCHECK_URL").cloned())
        .unwrap_or_else(|| {
            let bind = config
                .get("COLAND_BIND")
                .map_or("127.0.0.1:8698", String::as_str);
            let bind = match bind.parse::<std::net::SocketAddr>() {
                Ok(addr) if addr.ip().is_unspecified() && addr.is_ipv4() => {
                    format!("127.0.0.1:{}", addr.port())
                }
                Ok(addr) if addr.ip().is_unspecified() => format!("[::1]:{}", addr.port()),
                _ => bind.to_owned(),
            };
            format!("http://{bind}/health")
        });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            eprintln!("coland healthcheck OK: {url} → {}", resp.status());
            Ok(())
        }
        Ok(resp) => {
            eprintln!(
                "coland healthcheck FAIL: {url} → {} (non-success)",
                resp.status()
            );
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("coland healthcheck FAIL: {url} → {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod federation_discovery_tests {
    use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
    use arkret_signatures::webvh::{
        ServiceRegistrationInceptionInput, prepare_service_registration_inception,
    };
    use rand::SeedableRng as _;

    use super::*;

    #[test]
    fn federation_discovery_recovers_native_document_from_verified_normalized_carrier() {
        // Component evidence only: the native HTTP contracts separately prove
        // real service registration, admitted identities and peer delivery.
        let at = "2026-10-26T00:00:00.000Z".parse().unwrap();
        let registration = ServiceRegistrationKey::new(
            arkret_wire::ServiceKind::Station,
            CanonicalServiceUrl::new("https://station.example/").unwrap(),
        )
        .unwrap();
        let endpoint = "https://identity.example/".parse().unwrap();
        let prepared = prepare_service_registration_inception(
            &mut rand::rngs::StdRng::from_seed([91; 32]),
            &ServiceRegistrationInceptionInput {
                provider_endpoint: &endpoint,
                registration_key: &registration,
                also_known_as: &[],
                version_created_at: at,
                did_key_fragment: None,
            },
        )
        .unwrap();
        let did = arkret_wire::Did::new(prepared.did.clone()).unwrap();
        let service_id = arkret_wire::project_did_to_core_id(&did).unwrap();
        let evidence = arkret_identity::build_authenticated_webvh_service_resolution(
            service_id.clone(),
            "station".into(),
            serde_json::from_value(prepared.log_entry["state"].clone()).unwrap(),
            vec![prepared.log_entry.clone()],
            vec![],
            at,
        )
        .unwrap();
        let wire = serde_json::to_value(&evidence).unwrap();
        assert!(
            wire["normalized_did_document"]
                .get("also_known_as")
                .is_some()
        );
        let transported = serde_json::from_value(wire).unwrap();
        let document = federation_service_document(&transported, &service_id, at).unwrap();
        document.validate_for(&registration).unwrap();
        assert_eq!(document.id, did);
        assert_eq!(
            document.assertion_method,
            evidence
                .normalized_did_document
                .to_w3c()
                .unwrap()
                .raw_properties["assertionMethod"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        );
        let mut changed = transported.clone();
        let mut document = changed.normalized_did_document.to_w3c().unwrap();
        document
            .also_known_as
            .push("https://unverified.example/".into());
        document.raw_properties.insert(
            "alsoKnownAs".into(),
            serde_json::json!(document.also_known_as),
        );
        changed.normalized_did_document = document.try_into().unwrap();
        assert!(federation_service_document(&changed, &service_id, at).is_err());
        let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(federation_service_document(&transported, &other, at).is_err());
    }
}

#[cfg(test)]
mod tcp_latency_policy_tests {
    use std::sync::Arc;

    use salvo::fuse::{FuseConfig, FusePolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn shared_listener_factory_sets_nodelay_on_real_accepted_socket() {
        let mut acceptor = low_latency_tcp_listener("127.0.0.1:0".to_owned())
            .try_bind()
            .await
            .unwrap();
        let address = acceptor.inner.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        acceptor.accept_pending_tcp().await.unwrap();
        let (stream, remote) = acceptor.pending.as_ref().unwrap();
        assert!(stream.nodelay().unwrap());
        assert_eq!(*remote, client.local_addr().unwrap());
        client.write_all(b"native tcp").await.unwrap();
        let mut accepted = acceptor.accept(None).await.unwrap();
        let mut bytes = [0; 10];
        accepted.stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"native tcp");
    }

    #[tokio::test]
    async fn configured_socket_survives_cancelled_fuse_admission() {
        struct PendingAdmission(Arc<Notify>);
        #[async_trait::async_trait]
        impl FusePolicy for PendingAdmission {
            async fn decide(&self, _info: &FuseInfo) -> FuseAction {
                self.0.notify_one();
                std::future::pending::<()>().await;
                FuseAction::Accept(FuseConfig::disabled())
            }
        }
        let mut acceptor = low_latency_tcp_listener("127.0.0.1:0".to_owned())
            .try_bind()
            .await
            .unwrap();
        let mut client = tokio::net::TcpStream::connect(acceptor.inner.local_addr().unwrap())
            .await
            .unwrap();
        let entered = Arc::new(Notify::new());
        let policy: ArcFusePolicy = Arc::new(PendingAdmission(entered.clone()));
        tokio::select! {
            result = acceptor.accept(Some(policy)) => panic!("admission unexpectedly completed: {}", result.is_ok()),
            () = entered.notified() => {}
        }
        let (stream, remote) = acceptor.pending.as_ref().unwrap();
        assert!(stream.nodelay().unwrap());
        assert_eq!(*remote, client.local_addr().unwrap());
        client.write_all(b"resumed").await.unwrap();
        let mut accepted = acceptor.accept(None).await.unwrap();
        assert_eq!(
            accepted.remote_addr.into_std().unwrap(),
            client.local_addr().unwrap()
        );
        let mut bytes = [0; 7];
        accepted.stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"resumed");
    }

    #[test]
    fn tls_listener_uses_the_same_native_nodelay_acceptor_before_handshake() {
        fn require_common_acceptor<L>(_: L)
        where
            L: Listener<Acceptor = salvo::conn::rustls::RustlsAcceptor<NoDelayTcpAcceptor>>,
        {
        }
        require_common_acceptor(
            low_latency_tcp_listener("127.0.0.1:0".to_owned())
                .rustls(RustlsConfig::new(Keycert::new())),
        );
    }
}

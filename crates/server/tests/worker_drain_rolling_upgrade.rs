use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeFrame, AccountSubscribeFrameKind,
};
use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
    CommittedEventSubscribeFrame, CommittedEventSubscribeFrameKind,
};
use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketDrainMarker, WebSocketServerFrame,
};
use arkret_models_kernel::authority_commit::{
    CommittedEventReplicationOutcome, CommittedEventSubmission, CommittedReplicationBranch,
    PeerCommittedReplicationRequestBody, PeerCommittedReplicationResponseBody,
};
use arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL;
use arkret_wire::{DidCoreId, EventId, RealmId, ScopeRef, StreamCommitId};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use coland_http::config::{AppConfig, KeyStoreConfig, ObjectStorageConfig};
use coland_http::routing::federation::outbox::enqueue_outbound;
use coland_http::state::{AppState, AppStateRuntime, EventBroadcast};
use coland_services::persistence::PersistenceHandle;
use coland_storage::{
    FederationGovernanceStoreRegistry as _, FederationOutboxState, PersistenceStore,
};
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgPersistenceStore, TestDatabase};
use coland_test_support::AppStateTestExt as _;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use salvo::Listener;
use salvo::conn::Acceptor;
use serde_json::Value;
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const EXPECTED_CORE_WORKERS: &[&str] = &[
    "pg_event_notification_listener",
    "pg_event_notification_publisher",
    "federation_peer_discovery",
    "consent_effect_publication",
    "account_erasure",
    "security_rotation",
    "deactivation_push_fanout",
    "public_push_revoke_retry",
    "sync_cursor_ttl_sweep",
    "account_data_change_retention_sweep",
    "resumable_upload_ttl_sweep",
    "federation_outbox",
    "mls_claim_maintenance",
    "replica_anchor_sweep",
    "applet_completion_sweep",
    "metrics_server",
];

fn reserve_loopback_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local addr")
}

fn clean_coland_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_coland"));
    let inherited_keys: Vec<_> = std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let key = key.to_string_lossy();
            key.starts_with("COLAND_") || matches!(key.as_ref(), "DATABASE_URL" | "RUST_LOG")
        })
        .collect();
    for key in inherited_keys {
        command.env_remove(key);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP isolates CTRL_BREAK_EVENT to the child process.
        command.creation_flags(0x0000_0200);
    }
    command
}

#[cfg(unix)]
fn send_graceful_shutdown_signal(child: &Child) {
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("invoke kill -TERM");
    assert!(status.success(), "kill -TERM failed: {status}");
}

#[cfg(windows)]
fn send_graceful_shutdown_signal(child: &Child) {
    let status = Command::new("python")
        .args([
            "-c",
            &format!(
                "import os, signal; os.kill({}, signal.CTRL_BREAK_EVENT)",
                child.id()
            ),
        ])
        .status()
        .expect("invoke python CTRL_BREAK_EVENT");
    assert!(
        status.success(),
        "python os.kill(CTRL_BREAK_EVENT) failed: {status}"
    );
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn signal_shutdown(&self) {
        send_graceful_shutdown_signal(self.child.as_ref().expect("child present"));
    }

    fn take_stderr_lossy(&mut self) -> String {
        use std::io::Read;
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let Some(mut stderr) = child.stderr.take() else {
            return String::new();
        };
        let mut buf = String::new();
        let _ = stderr.read_to_string(&mut buf);
        buf
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + timeout;
        let child = self.child.as_mut().expect("child present");
        loop {
            if let Some(status) = child.try_wait().expect("poll child status") {
                self.child = None;
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let status = child.wait().expect("wait killed child");
                self.child = None;
                panic!("coland binary did not exit within {timeout:?}; killed ({status})");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct BinaryConfig<'a> {
    database_url: &'a str,
    bind: SocketAddr,
    metrics_bind: SocketAddr,
    public_base_url: &'a str,
    trust_domain: &'a str,
    work_dir: &'a Path,
    keystore_path: &'a Path,
    log_file: &'a Path,
    readiness_drain_delay_secs: u64,
    shutdown_grace_secs: u64,
    worker_drain_secs: u64,
    federation_peers: Option<&'a str>,
    ssl_cert_file: Option<&'a Path>,
}

fn spawn_coland_binary(cfg: &BinaryConfig<'_>) -> ChildGuard {
    let mut cmd = clean_coland_command();
    let object_root = cfg.work_dir.join("objects");
    let upload_dir = cfg.work_dir.join("uploads");
    let bundle_dir = cfg.work_dir.join("identity-bundle");
    std::fs::create_dir_all(&object_root).expect("create object root");
    std::fs::create_dir_all(&upload_dir).expect("create upload dir");
    std::fs::create_dir_all(&bundle_dir).expect("create bundle dir");
    let master_key = STANDARD.encode([0x42_u8; 32]);

    cmd.current_dir(cfg.work_dir)
        .env("DATABASE_URL", cfg.database_url)
        .env("COLAND_BIND", cfg.bind.to_string())
        .env("COLAND_METRICS_BIND", cfg.metrics_bind.to_string())
        .env("COLAND_PUBLIC_BASE_URL", cfg.public_base_url)
        .env("COLAND_TRUST_DOMAIN", cfg.trust_domain)
        .env("COLAND_DEVELOPMENT_MODE", "true")
        .env("COLAND_FIRST_PROVISIONING", "true")
        .env("COLAND_EGRESS_ALLOW_PRIVATE_NETWORKS", "true")
        .env("COLAND_FEDERATION_OUTBOUND", "true")
        .env("COLAND_EMBEDDED_WEBVH_PROVIDER_ENABLED", "true")
        .env("COLAND_KEYSTORE_BACKEND", "encrypted_file")
        .env("COLAND_KEYSTORE_PATH", cfg.keystore_path)
        .env("COLAND_KEYSTORE_MASTER_KEY", master_key)
        .env("COLAND_SERVICE_IDENTITY_BUNDLE_DIR", &bundle_dir)
        .env("COLAND_OBJECT_STORAGE_BACKEND", "filesystem")
        .env("COLAND_OBJECT_STORAGE_LOCAL_ROOT", &object_root)
        .env("COLAND_RESUMABLE_UPLOAD_DIR", &upload_dir)
        .env(
            "COLAND_READINESS_DRAIN_DELAY_SECS",
            cfg.readiness_drain_delay_secs.to_string(),
        )
        .env(
            "COLAND_SHUTDOWN_GRACE_SECS",
            cfg.shutdown_grace_secs.to_string(),
        )
        .env(
            "COLAND_WORKER_DRAIN_SECS",
            cfg.worker_drain_secs.to_string(),
        )
        .env("COLAND_LOG_FORMAT", "json")
        .env("COLAND_LOG_FILE", cfg.log_file)
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    if let Some(peers) = cfg.federation_peers {
        cmd.env("COLAND_FEDERATION_PEERS", peers);
    }
    if let Some(cert_file) = cfg.ssl_cert_file {
        cmd.env("SSL_CERT_FILE", cert_file);
    }

    ChildGuard::new(cmd.spawn().expect("spawn real coland binary"))
}

async fn wait_for_readyz_ok(
    child: &mut ChildGuard,
    client: &reqwest::Client,
    base_url: &str,
    log_file: &Path,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_probe;
    loop {
        if let Some(status) = child
            .child
            .as_mut()
            .expect("child present")
            .try_wait()
            .expect("poll child")
        {
            let stderr = child.take_stderr_lossy();
            let log_content = std::fs::read_to_string(log_file).unwrap_or_default();
            panic!(
                "coland at {base_url} exited prematurely ({status}); stderr={stderr}; log={log_content}"
            );
        }
        match client.get(format!("{base_url}/readyz")).send().await {
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                last_probe = format!("status={status} body={text}");
                if status == reqwest::StatusCode::OK
                    && serde_json::from_str::<Value>(&text)
                        .ok()
                        .is_some_and(|body| body["ok"] == true)
                {
                    return;
                }
            }
            Err(error) => {
                last_probe = format!("connect_err={error}");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let log_content = std::fs::read_to_string(log_file).unwrap_or_default();
            panic!(
                "coland at {base_url} did not become ready within {timeout:?}; last_probe={last_probe}; log={log_content}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn read_json_log_lines(path: &Path) -> Vec<Value> {
    let content = std::fs::read_to_string(path).expect("read COLAND_LOG_FILE");
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid json log line"))
        .collect()
}

fn log_event_name(entry: &Value) -> Option<&str> {
    entry
        .get("fields")
        .and_then(|fields| fields.get("event"))
        .and_then(Value::as_str)
        .or_else(|| entry.get("event").and_then(Value::as_str))
}

fn log_field_str<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
    entry
        .get("fields")
        .and_then(|fields| fields.get(key))
        .and_then(Value::as_str)
        .or_else(|| entry.get(key).and_then(Value::as_str))
}

#[tokio::test]
async fn real_binary_drain_flips_readyz_keeps_health_and_stops_all_workers() {
    let database = TestDatabase::lease().await;
    let temp = tempfile::tempdir().expect("tempdir");
    let work_dir = temp.path().join("p1");
    let keystore_path = temp.path().join("keystore.v1");
    let log_file = temp.path().join("coland-p1.log");
    let bind = reserve_loopback_addr();
    let metrics_bind = reserve_loopback_addr();
    let base_url = format!("http://{bind}");

    let mut child = spawn_coland_binary(&BinaryConfig {
        database_url: database.url(),
        bind,
        metrics_bind,
        public_base_url: "https://station.drain.test",
        trust_domain: "ak:trust_domain:coland.drain.test",
        work_dir: &work_dir,
        keystore_path: &keystore_path,
        log_file: &log_file,
        readiness_drain_delay_secs: 2,
        shutdown_grace_secs: 5,
        worker_drain_secs: 5,
        federation_peers: None,
        ssl_cert_file: None,
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .expect("http client");
    wait_for_readyz_ok(
        &mut child,
        &client,
        &base_url,
        &log_file,
        Duration::from_secs(30),
    )
    .await;

    let metrics_resp = client
        .get(format!("http://{metrics_bind}/metrics"))
        .send()
        .await
        .expect("scrape metrics");
    assert_eq!(metrics_resp.status(), reqwest::StatusCode::OK);

    // Trigger real OS shutdown signal.
    child.signal_shutdown();

    // During COLAND_READINESS_DRAIN_DELAY_SECS=2, /readyz must flip to 503 while
    // /health remains 200 OK.
    let probe_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut saw_503_readyz = false;
    while tokio::time::Instant::now() < probe_deadline {
        if let Ok(resp) = client.get(format!("{base_url}/readyz")).send().await
            && resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
        {
            let readyz_body: Value = resp.json().await.expect("503 readyz json");
            assert_eq!(readyz_body["ok"], false);
            assert_eq!(readyz_body["reason"], "shutting_down");
            assert_eq!(readyz_body["checks"]["draining"]["ok"], false);
            assert_eq!(readyz_body["checks"]["draining"]["draining"], true);

            let health_resp = client
                .get(format!("{base_url}/health"))
                .send()
                .await
                .expect("health during drain");
            assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
            let health_body: Value = health_resp.json().await.expect("health json");
            assert_eq!(health_body["ok"], true);
            saw_503_readyz = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_503_readyz,
        "external probe must observe /readyz 503 shutting_down before listener stops"
    );

    let mut child = child;
    let status =
        tokio::task::spawn_blocking(move || child.wait_with_timeout(Duration::from_secs(15)))
            .await
            .expect("join wait");
    assert!(status.success(), "coland exited non-zero: {status}");

    let logs = read_json_log_lines(&log_file);
    assert!(
        logs.iter()
            .any(|entry| log_event_name(entry) == Some("shutdown_signal")),
        "missing shutdown_signal event in logs"
    );
    assert!(
        logs.iter()
            .any(|entry| log_event_name(entry) == Some("drain_started")),
        "missing drain_started event in logs"
    );
    assert!(
        logs.iter()
            .any(|entry| log_event_name(entry) == Some("shutdown_complete")),
        "missing shutdown_complete event in logs"
    );

    let stopped_workers: BTreeMap<String, String> = logs
        .iter()
        .filter(|entry| log_event_name(entry) == Some("worker_stopped"))
        .filter_map(|entry| {
            let worker = log_field_str(entry, "worker")?.to_owned();
            let outcome = log_field_str(entry, "outcome")?.to_owned();
            Some((worker, outcome))
        })
        .collect();

    for expected in EXPECTED_CORE_WORKERS {
        assert_eq!(
            stopped_workers.get(*expected).map(String::as_str),
            Some("graceful"),
            "worker {expected} did not record graceful stop: {stopped_workers:?}"
        );
    }
}

struct ProxyState {
    peer_addr: SocketAddr,
    seen_idempotency_keys: Mutex<Vec<String>>,
    first_post_seen: Notify,
    release_first_post: (Mutex<bool>, Condvar),
}

impl ProxyState {
    fn release_first(&self) {
        let (lock, cv) = &self.release_first_post;
        let mut released = lock.lock().unwrap();
        *released = true;
        cv.notify_all();
    }
}

fn proxy_tls_server_config() -> Arc<rustls::ServerConfig> {
    let cert = CertificateDer::from(include_bytes!("fixtures/outbox-test-cert.der").as_slice());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/outbox-test-key.der").as_slice(),
    ));
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("supported TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("valid outbox-test TLS cert and key"),
    )
}

fn read_http_request_sync<R: Read>(
    stream: &mut R,
) -> Option<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 16384];
    let mut header_end = None;
    let mut content_length = 0usize;
    loop {
        if let Some(end) = header_end
            && received.len() >= end + 4 + content_length
        {
            break;
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                received.extend_from_slice(&buffer[..n]);
                if header_end.is_none()
                    && let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head_lower = String::from_utf8_lossy(&received[..end]).to_ascii_lowercase();
                    content_length = head_lower
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    header_end = Some(end);
                    if received.len() >= end + 4 + content_length {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let end = header_end?;
    let head_str = String::from_utf8_lossy(&received[..end]);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), val.trim().to_owned()));
        }
    }
    let body_start = end + 4;
    let body_end = (body_start + content_length).min(received.len());
    Some((
        method,
        path,
        headers,
        received[body_start..body_end].to_vec(),
    ))
}

fn spawn_peer_intercept_proxy(peer_addr: SocketAddr) -> (SocketAddr, Arc<ProxyState>) {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind TLS proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let tls = proxy_tls_server_config();
    let state = Arc::new(ProxyState {
        peer_addr,
        seen_idempotency_keys: Mutex::new(Vec::new()),
        first_post_seen: Notify::new(),
        release_first_post: (Mutex::new(false), Condvar::new()),
    });
    let loop_state = state.clone();
    std::thread::spawn(move || {
        for accepted in listener.incoming() {
            let Ok(tcp) = accepted else {
                break;
            };
            let tls = tls.clone();
            let state = loop_state.clone();
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
                let Ok(conn) = rustls::ServerConnection::new(tls) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let Some((method, path, headers, body)) = read_http_request_sync(&mut stream)
                else {
                    return;
                };
                if method == "POST" && path == "/_arkret/peer/events" {
                    let idem_key = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("idempotency-key"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    let (is_first, is_duplicate) = {
                        let mut seen = state.seen_idempotency_keys.lock().unwrap();
                        let is_dup = seen.contains(&idem_key);
                        seen.push(idem_key);
                        (seen.len() == 1, is_dup)
                    };
                    if is_first {
                        state.first_post_seen.notify_waiters();
                        let (lock, cv) = &state.release_first_post;
                        let mut released = lock.lock().unwrap();
                        while !*released {
                            released = cv.wait(released).unwrap();
                        }
                    }
                    let outcome = if is_duplicate {
                        CommittedEventReplicationOutcome::Duplicate {}
                    } else {
                        CommittedEventReplicationOutcome::Stored {}
                    };
                    let resp_body = serde_json::to_string(
                        &PeerAuthoritySubmitResponseBody::CommittedReplication(
                            PeerCommittedReplicationResponseBody {
                                branch: CommittedReplicationBranch::CommittedReplication,
                                replication_outcomes: vec![outcome],
                            },
                        ),
                    )
                    .expect("serialize replication outcome");
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(raw.as_bytes());
                    let _ = stream.flush();
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                    return;
                }

                // Forward discovery/describe/resolution requests verbatim to the real peer binary.
                let Ok(mut upstream) = StdTcpStream::connect(state.peer_addr) else {
                    return;
                };
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut raw_req = format!("{method} {path} HTTP/1.1\r\n");
                for (name, val) in &headers {
                    if name.eq_ignore_ascii_case("connection") {
                        continue;
                    }
                    raw_req.push_str(&format!("{name}: {val}\r\n"));
                }
                raw_req.push_str("Connection: close\r\n\r\n");
                if upstream.write_all(raw_req.as_bytes()).is_err() {
                    return;
                }
                if !body.is_empty() && upstream.write_all(&body).is_err() {
                    return;
                }
                let _ = upstream.flush();
                let mut resp_bytes = Vec::new();
                if upstream.read_to_end(&mut resp_bytes).is_ok() {
                    let _ = stream.write_all(&resp_bytes);
                    let _ = stream.flush();
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            });
        }
    });
    (addr, state)
}

fn committed_replication_payload(suffix: &str) -> String {
    let created_at = "2026-09-03T00:00:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let genesis = EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(format!("drain-upgrade-genesis-{suffix}").as_bytes()),
    );
    let realm_id = RealmId::from_event_id(&genesis);
    let author = DidCoreId::new("ak:did_core:web:author.drain.internal").unwrap();
    let station = DidCoreId::new("ak:did_core:web:sender.drain.internal").unwrap();
    let mut event = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::MessageCreate.as_str(),
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        author,
        station,
        serde_json::json!({
            "strand_id": arkret_wire::StrandId::from_event_id(&genesis),
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": format!("msg-{suffix}"), "format": "plain"}
        }),
        created_at,
    )
    .unwrap();
    let event_digest = arkret_wire::Hash::new(
        event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    event.producer_proof = Some(arkret_wire::ProducerEventProof {
        verification_method: arkret_wire::DidUrl::new("did:web:author.drain.internal#device")
            .unwrap(),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        jws: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &event_digest,
        )),
    });
    let source_commit = arkret_wire::StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("drain-commit-{suffix}").as_bytes(),
        )),

        stream_ref: arkret_wire::StreamRef::Realm { realm_id },
        stream_position: 1,
        previous_commit_ref: Some(StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("drain-commit-prev-{suffix}").as_bytes(),
        ))),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis),
        committed_at: created_at,
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new(
                "did:web:sender.drain.internal#authority",
            )
            .unwrap(),
            created_at,
            signature: arkret_wire::Base64UrlString::new("c2lnbmF0dXJl".to_owned()).unwrap(),
        },
    };
    let request =
        PeerAuthoritySubmitRequestBody::CommittedReplication(PeerCommittedReplicationRequestBody {
            endpoint_auth_bundles: Vec::new(),
            branch: CommittedReplicationBranch::CommittedReplication,
            replications: vec![CommittedEventSubmission {
                join_admission_receipt_digest: None,
                producer_signer_fact: None,
                event_submission: arkret_wire::EventAdmissionSubmission::new(event),
                source_commit,
                genesis_event_ref: None,
                welcomes: None,
            }],
        });
    request.validate().expect("valid committed replication");
    String::from_utf8(arkret_canonical::canonical_json_bytes(&request).unwrap()).unwrap()
}

fn test_state_over_db(database: &TestDatabase, config: AppConfig) -> AppState {
    let db = database.db();
    let pool = db.pool.clone();
    let store: Arc<dyn PersistenceStore> = Arc::new(PgPersistenceStore::new(pool.clone()));
    let persistence = PersistenceHandle::from_shared(store);
    let identity = coland_test_support::fixture_service_identity(&config);
    let seed = coland_test_support::fixture_signing_seed(&config, &identity);
    let did = identity.identity().expect("identity").did.clone();
    let commitment = arkret_models_identity::ResolutionCommitment {
        did,
        method_history_head: format!("sha256:{}", "0".repeat(64)),
        version_id: "fixture-v1".to_owned(),
    };
    AppState::from_runtime(
        config,
        AppStateRuntime {
            persistence,
            projections: coland_services::projection::ProjectionService::new(
                &"ak:did_core:web:fixture.example".parse().unwrap(),
                &[1; 32],
            )
            .unwrap(),
            realm_directory: coland_http::state::build_realm_directory(
                &AppConfig::test_default(),
                &commitment.did,
                &arkret_wire::project_did_to_core_id(&commitment.did).unwrap(),
                seed,
            ),
            object_storage: Arc::new(NoopObjectStorage),
            settings_persistence: Arc::new(NoopRuntimeSettings),
            runtime_health: Arc::new(StaticHealth(db)),
            event_broadcast: EventBroadcast::new(64),
            storage_mode: "postgres",
        },
        identity,
        commitment,
        seed,
    )
}

struct NoopObjectStorage;
#[async_trait::async_trait]
impl coland_services::delivery::ObjectStoragePort for NoopObjectStorage {
    fn backend_name(&self) -> String {
        "noop".to_owned()
    }
    fn object_key_for_sha256(&self, sha256: &str) -> String {
        format!("sha256/{sha256}")
    }
    async fn put(
        &self,
        _key: &str,
        _bytes: bytes::Bytes,
    ) -> Result<(), coland_services::delivery::ObjectAccessError> {
        Ok(())
    }
    async fn put_file(
        &self,
        _key: &str,
        _file_path: &Path,
    ) -> Result<(), coland_services::delivery::ObjectAccessError> {
        Ok(())
    }
    async fn read_bounded(
        &self,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, coland_services::delivery::ObjectAccessError> {
        let _ = (key, max_bytes);
        Err(coland_services::delivery::ObjectAccessError::Unavailable)
    }

    async fn get_range_stream(
        &self,
        _key: &str,
        _range: std::ops::Range<u64>,
    ) -> Result<
        futures_util::stream::BoxStream<
            'static,
            Result<bytes::Bytes, coland_services::delivery::ObjectAccessError>,
        >,
        coland_services::delivery::ObjectAccessError,
    > {
        Err(coland_services::delivery::ObjectAccessError::Unavailable)
    }
    async fn delete(&self, _key: &str) -> Result<(), coland_services::delivery::ObjectAccessError> {
        Ok(())
    }
}

struct NoopRuntimeSettings;
#[async_trait::async_trait]
impl coland_services::governance::RuntimeSettingsPort for NoopRuntimeSettings {
    async fn load_overrides(&self) -> coland_services::ServiceResult<Vec<(String, Value)>> {
        Ok(Vec::new())
    }
    async fn store_override(
        &self,
        _key: &str,
        _value: &Value,
        _updated_by: &str,
    ) -> coland_services::ServiceResult<()> {
        Ok(())
    }
}

struct StaticHealth(coland_storage_postgres::Db);
#[async_trait::async_trait]
impl coland_services::jobs::RuntimeHealthPort for StaticHealth {
    async fn database_ready(&self) -> bool {
        true
    }
    fn storage_mode(&self) -> &'static str {
        "postgres"
    }
    fn migrations_applied(&self) -> bool {
        true
    }
    fn database_configured(&self) -> bool {
        true
    }
    fn database_pool_in_use(&self) -> u32 {
        0
    }
}

#[tokio::test]
async fn real_binary_rolling_upgrade_preserves_inflight_federation_outbox_without_duplication() {
    let sender_db = TestDatabase::lease().await;
    let peer_db = TestDatabase::lease().await;
    let temp = tempfile::tempdir().expect("tempdir");

    let peer_bind = reserve_loopback_addr();
    let peer_metrics_bind = reserve_loopback_addr();
    let (proxy_addr, proxy_state) = spawn_peer_intercept_proxy(peer_bind);
    let proxy_url = format!("https://{proxy_addr}");
    let ca_cert_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/outbox-test-ca.pem");

    let peer_log = temp.path().join("peer.log");
    let mut peer = spawn_coland_binary(&BinaryConfig {
        database_url: peer_db.url(),
        bind: peer_bind,
        metrics_bind: peer_metrics_bind,
        public_base_url: &proxy_url,
        trust_domain: "ak:trust_domain:peer.drain.local",
        work_dir: &temp.path().join("peer"),
        keystore_path: &temp.path().join("peer-keystore.v1"),
        log_file: &peer_log,
        readiness_drain_delay_secs: 0,
        shutdown_grace_secs: 5,
        worker_drain_secs: 5,
        federation_peers: None,
        ssl_cert_file: Some(&ca_cert_path),
    });

    let ca_cert = reqwest::Certificate::from_pem(include_bytes!("fixtures/outbox-test-ca.pem"))
        .expect("parse outbox test CA");
    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .timeout(Duration::from_secs(3))
        .build()
        .expect("http client");
    wait_for_readyz_ok(
        &mut peer,
        &client,
        &proxy_url,
        &peer_log,
        Duration::from_secs(30),
    )
    .await;
    let peer_describe: Value = client
        .get(format!("{proxy_url}/_arkret/describe?service_kind=station"))
        .send()
        .await
        .expect("peer describe")
        .json()
        .await
        .expect("peer describe json");
    let peer_service_id = peer_describe["service_id"]
        .as_str()
        .expect("peer service_id")
        .to_owned();

    // Boot P1 sharing sender_db and shared_keystore.
    let shared_keystore = temp.path().join("sender-keystore.v1");
    let p1_bind = reserve_loopback_addr();
    let p1_metrics = reserve_loopback_addr();
    let p1_url = format!("http://{p1_bind}");
    let shared_public_url = "https://sender.drain.local";
    let p1_log = temp.path().join("p1.log");

    let mut p1 = spawn_coland_binary(&BinaryConfig {
        database_url: sender_db.url(),
        bind: p1_bind,
        metrics_bind: p1_metrics,
        public_base_url: shared_public_url,
        trust_domain: "ak:trust_domain:sender.drain.local",
        work_dir: &temp.path().join("p1"),
        keystore_path: &shared_keystore,
        log_file: &p1_log,
        readiness_drain_delay_secs: 0,
        shutdown_grace_secs: 5,
        worker_drain_secs: 10,
        federation_peers: Some(&proxy_url),
        ssl_cert_file: Some(&ca_cert_path),
    });
    wait_for_readyz_ok(&mut p1, &client, &p1_url, &p1_log, Duration::from_secs(30)).await;

    // Wait until P1's federation_peer_discovery resolves the peer DID & route.
    let discovery_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(content) = std::fs::read_to_string(&p1_log)
            && content.contains("resolved federation peer service identity and assertion key")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < discovery_deadline,
            "P1 did not resolve peer within 15s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Enqueue 3 durable federation_outbox rows directly into sender_db.
    let helper_state = test_state_over_db(
        &sender_db,
        AppConfig {
            public_base_url: shared_public_url.to_owned(),
            development_mode: true,
            object_storage: ObjectStorageConfig::local(temp.path().join("helper-obj")),
            ..AppConfig::test_default()
        },
    );
    let mut row_ids = Vec::new();
    let mut expected_keys = BTreeSet::new();
    for idx in 1..=3 {
        let key = format!("ak:outbox:rolling-upgrade:{idx}:{}", uuid::Uuid::now_v7());
        let payload = committed_replication_payload(&format!("{idx}"));
        let row = enqueue_outbound(
            &helper_state,
            &proxy_url,
            &peer_service_id,
            "/_arkret/peer/events",
            &key,
            &payload,
        )
        .await
        .expect("enqueue outbox row");
        row_ids.push(row.id);
        expected_keys.insert(key);
    }

    // Wait until P1 claims the batch and starts delivering row 1 to the proxy.
    tokio::time::timeout(
        Duration::from_secs(15),
        proxy_state.first_post_seen.notified(),
    )
    .await
    .expect("P1 must start delivering row 1");

    // Signal P1 to shut down while row 1 is in-flight and rows 2..3 are claimed!
    p1.signal_shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    proxy_state.release_first();

    let mut p1 = p1;
    let status = tokio::task::spawn_blocking(move || p1.wait_with_timeout(Duration::from_secs(15)))
        .await
        .expect("wait P1");
    assert!(status.success(), "P1 exited non-zero: {status}");

    // Immediately start P2 on the SAME database and keystore. P2 must pick up
    // the remaining rows immediately (<15s, well under the 120s lease TTL).
    let p2_bind = reserve_loopback_addr();
    let p2_metrics = reserve_loopback_addr();
    let p2_url = format!("http://{p2_bind}");
    let p2_log = temp.path().join("p2.log");
    let mut p2 = spawn_coland_binary(&BinaryConfig {
        database_url: sender_db.url(),
        bind: p2_bind,
        metrics_bind: p2_metrics,
        public_base_url: shared_public_url,
        trust_domain: "ak:trust_domain:sender.drain.local",
        work_dir: &temp.path().join("p2"),
        keystore_path: &shared_keystore,
        log_file: &p2_log,
        readiness_drain_delay_secs: 0,
        shutdown_grace_secs: 5,
        worker_drain_secs: 5,
        federation_peers: Some(&proxy_url),
        ssl_cert_file: Some(&ca_cert_path),
    });
    wait_for_readyz_ok(&mut p2, &client, &p2_url, &p2_log, Duration::from_secs(30)).await;

    let sender_store = PgPersistenceStore::new(sender_db.db().pool.clone());
    let delivery_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let mut all_delivered = true;
        for id in &row_ids {
            let row = sender_store
                .federation_outbox()
                .get(id)
                .await
                .expect("query outbox")
                .expect("row exists");
            if row.state != FederationOutboxState::Delivered {
                all_delivered = false;
                break;
            }
        }
        if all_delivered {
            break;
        }
        assert!(
            tokio::time::Instant::now() < delivery_deadline,
            "P2 did not finish delivering released outbox rows within 15s (lease handoff stalled?)"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let seen_keys = proxy_state.seen_idempotency_keys.lock().unwrap().clone();
    assert_eq!(
        seen_keys.len(),
        3,
        "expected exactly 3 outbound deliveries across P1+P2 without duplicates: {seen_keys:?}"
    );
    let seen_set: BTreeSet<String> = seen_keys.into_iter().collect();
    assert_eq!(seen_set, expected_keys);

    let p1_logs = read_json_log_lines(&p1_log);
    assert!(
        p1_logs.iter().any(|entry| {
            entry
                .to_string()
                .contains("released unattempted federation outbox lease on drain")
        }),
        "P1 must log releasing claimed-but-unattempted outbox rows on drain"
    );
    assert!(
        p1_logs
            .iter()
            .any(|entry| log_event_name(entry) == Some("shutdown_complete"))
    );

    p2.signal_shutdown();
    let mut p2 = p2;
    let p2_status =
        tokio::task::spawn_blocking(move || p2.wait_with_timeout(Duration::from_secs(15)))
            .await
            .expect("wait P2");
    assert!(p2_status.success(), "P2 exited non-zero: {p2_status}");

    peer.signal_shutdown();
    let mut peer = peer;
    let peer_status =
        tokio::task::spawn_blocking(move || peer.wait_with_timeout(Duration::from_secs(15)))
            .await
            .expect("wait Peer");
    assert!(peer_status.success(), "Peer exited non-zero: {peer_status}");
}

#[tokio::test]
async fn long_lived_streams_emit_canonical_drain_frames_on_connection_drain() {
    let temp = tempfile::tempdir().expect("tempdir");
    let listener = salvo::conn::TcpListener::new("127.0.0.1:0");
    let acceptor = listener.bind().await;
    let addr = SocketAddr::V4(
        *acceptor.holdings()[0]
            .local_addr
            .as_ipv4()
            .expect("ipv4 addr"),
    );
    let mut config = AppConfig {
        bind: addr,
        public_base_url: "https://station.drain.test".to_owned(),
        development_mode: true,
        seed_demo_data: true,
        tls_termination_proxy_ips: vec!["127.0.0.1".parse().unwrap()],
        key_store: KeyStoreConfig::Disabled,
        object_storage: ObjectStorageConfig::local(temp.path().join("objects")),
        resumable_upload_dir: temp.path().join("uploads"),
        ..coland_test_support::app_config()
    };
    config.external_webvh_provider_active = false;
    let (state, pool) = coland_test_support::app_state_with_pool(config);

    // Prepare an authenticated human account, PCR device, committed Realm, and bearer session.
    let store = state.test_persistence();
    let account = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did().clone(),
        "drain-tester",
    )
    .await;
    let device_id =
        ordinary_realm::human_profile::fixture_for_did(state.service_did().clone(), "drain-tester")
            .history
            .founding_device_id;
    let now = arkret_canonical::Timestamp::now();
    let account_pk = store
        .accounts()
        .get(&account)
        .await
        .expect("query admitted account")
        .expect("admitted account record")
        .pk;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        &uuid::Uuid::now_v7().to_string(),
        &account,
        &state.service_did(),
    );
    let discussion = ordinary_realm::open_discussion_unit(&pool, unit).await;
    let realm_id = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");

    let token = "drain-test-bearer-token-001";
    let token_hash = format!(
        "sha256:{}",
        arkret_wire::base64url::base64url_encode(arkret_canonical::sha256_bytes(
            format!("{}:{token}", state.service_id()).as_bytes()
        ))
    );
    store
        .sessions()
        .put(&coland_storage::SessionRecord {
            token_hash,
            account_pk,
            actor: account.principal_id.to_string(),
            device_id: device_id.to_string(),
            audience: state.service_id().to_owned(),
            session_public_key: None,
            agent_session: None,
            expires_at: now + jiff::SignedDuration::from_mins(10),
            created_at: now,
            revoked_at: None,
        })
        .await
        .expect("create session");

    let server = salvo::Server::new(acceptor);
    let handle = server.handle();
    let service = coland_http::service(state.clone());
    let server_task = tokio::spawn(async move {
        server.serve(service).await;
    });

    let base = format!("http://{addr}");
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    // 1. Obtain an account-subscribe cursor first so the follow-up request enters long-poll.
    let initial_account_resp = http
        .post(format!("{base}/_arkret/self/account/subscribe"))
        .json(&serde_json::json!({}))
        .bearer_auth(token)
        .send()
        .await
        .expect("initial account subscribe");
    assert_eq!(initial_account_resp.status(), reqwest::StatusCode::OK);
    let initial_account_text = initial_account_resp.text().await.expect("initial text");
    let first_line = initial_account_text
        .lines()
        .next()
        .expect("initial frame line");
    let initial_frame: AccountSubscribeFrame =
        serde_json::from_str(first_line).expect("parse initial account frame");
    let cursor = initial_frame.cursor.expect("initial cursor");

    // 2. Open all three NDJSON long-lived subscribe streams.
    let account_stream_resp = http
        .post(format!("{base}/_arkret/self/account/subscribe"))
        .json(&serde_json::json!({"after":cursor}))
        .bearer_auth(token)
        .send()
        .await
        .expect("long-poll account subscribe");
    assert_eq!(account_stream_resp.status(), reqwest::StatusCode::OK);

    let committed_stream_resp = http
        .post(format!("{base}/_arkret/self/committed-events/subscribe"))
        .json(&serde_json::json!({"stream_refs":[{"kind":"realm","realm_id":realm_id}]}))
        .bearer_auth(token)
        .send()
        .await
        .expect("long-poll committed subscribe");
    assert_eq!(committed_stream_resp.status(), reqwest::StatusCode::OK);

    let signal_stream_resp = http
        .get(format!("{base}/_arkret/self/signals/subscribe"))
        .bearer_auth(token)
        .send()
        .await
        .expect("long-poll signal subscribe");
    assert_eq!(signal_stream_resp.status(), reqwest::StatusCode::OK);

    // 3. Open a real WebSocket connection via trusted proxy headers.
    let mut ws_req = format!("ws://{addr}/_arkret/ws")
        .into_client_request()
        .expect("ws request");
    ws_req
        .headers_mut()
        .insert("Host", "station.drain.test".parse().unwrap());
    ws_req
        .headers_mut()
        .insert("Origin", "https://station.drain.test".parse().unwrap());
    ws_req
        .headers_mut()
        .insert("X-Forwarded-Proto", "https".parse().unwrap());
    ws_req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        WEBSOCKET_SUBPROTOCOL.parse().unwrap(),
    );
    let (mut ws, ws_resp) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("connect websocket");
    assert_eq!(ws_resp.status(), reqwest::StatusCode::SWITCHING_PROTOCOLS);
    let challenge_msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws challenge timeout")
        .expect("ws open")
        .expect("ws message");
    let WsMessage::Text(challenge_text) = challenge_msg else {
        panic!("expected challenge text frame");
    };
    let challenge_frame: WebSocketServerFrame =
        serde_json::from_str(&challenge_text).expect("parse challenge");
    assert!(matches!(
        challenge_frame,
        WebSocketServerFrame::Challenge { .. }
    ));

    // Give streams a moment to settle into their wait loops, then trigger drain.
    tokio::time::sleep(Duration::from_millis(150)).await;
    state.begin_connection_drain(Duration::from_millis(600));

    // Verify account subscribe receives Dropped with reconnect_after_ms.
    let account_text = tokio::time::timeout(Duration::from_secs(3), account_stream_resp.text())
        .await
        .expect("account stream must terminate on drain")
        .expect("account text");
    let account_frames: Vec<AccountSubscribeFrame> = account_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("account frame"))
        .collect();
    let last_account = account_frames.last().expect("account drain frame");
    last_account.validate().expect("valid account drain frame");
    assert_eq!(last_account.kind, AccountSubscribeFrameKind::Dropped);
    assert_eq!(last_account.reconnect_after_ms, Some(5_000));

    // Verify committed-events subscribe receives Dropped with reconnect_after_ms.
    let committed_text = tokio::time::timeout(Duration::from_secs(3), committed_stream_resp.text())
        .await
        .expect("committed stream must terminate on drain")
        .expect("committed text");
    let committed_frames: Vec<CommittedEventSubscribeFrame> = committed_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("committed frame"))
        .collect();
    let last_committed = committed_frames.last().expect("committed drain frame");
    last_committed
        .validate()
        .expect("valid committed drain frame");
    assert_eq!(
        last_committed.kind,
        CommittedEventSubscribeFrameKind::Dropped
    );
    assert_eq!(last_committed.reconnect_after_ms, Some(5_000));

    // Verify signal subscribe receives SignalStreamFrame::Drain.
    let signal_text = tokio::time::timeout(Duration::from_secs(3), signal_stream_resp.text())
        .await
        .expect("signal stream must terminate on drain")
        .expect("signal text");
    let signal_frames: Vec<SignalStreamFrame> = signal_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("signal frame"))
        .collect();
    let last_signal = signal_frames.last().expect("signal drain frame");
    last_signal.validate().expect("valid signal drain frame");
    assert!(matches!(
        last_signal,
        SignalStreamFrame::Drain {
            reconnect_after_ms: Some(5_000),
            reason: Some(reason),
        } if reason == "shutting_down"
    ));

    // Verify WebSocket receives ConnectionControl drain and closes with 1001 GoingAway.
    let mut saw_ws_drain = false;
    let mut saw_ws_close_1001 = false;
    let ws_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < ws_deadline {
        let next = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("ws drain frame wait");
        match next {
            Some(Ok(WsMessage::Text(text))) => {
                let frame: WebSocketServerFrame =
                    serde_json::from_str(&text).expect("parse ws frame");
                if let WebSocketServerFrame::ConnectionControl { payload, .. } = frame {
                    assert_eq!(payload.kind, WebSocketDrainMarker::Drain);
                    assert_eq!(payload.reconnect_after_ms, 5_000);
                    assert_eq!(payload.reason.as_deref(), Some("shutting_down"));
                    saw_ws_drain = true;
                }
            }
            Some(Ok(WsMessage::Close(Some(close)))) => {
                assert_eq!(u16::from(close.code), 1001);
                saw_ws_close_1001 = true;
                let _ = ws.send(WsMessage::Close(None)).await;
                break;
            }
            Some(Ok(WsMessage::Close(None))) | None => break,
            Some(Ok(_)) => {}
            Some(Err(_)) => break,
        }
    }
    assert!(saw_ws_drain, "WebSocket must emit ConnectionControl drain");
    assert!(
        saw_ws_close_1001,
        "WebSocket must close with 1001 GoingAway at drain deadline"
    );

    handle.stop_graceful(Some(Duration::from_secs(2)));
    let _ = server_task.await;
}

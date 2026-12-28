//! Manual two-process transport check, using the native runner's scoped TLS
//! trust and a leased PostgreSQL database. No governance history is seeded.
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;

use coland_storage_postgres::PgPersistenceStore;
use coland_test_support::AppStateTestExt as _;
use salvo::conn::{Acceptor as _, Listener as _};

use crate::state::AppState;

struct Tls(rustls::ServerConfig);
impl salvo::conn::IntoConfigStream<rustls::ServerConfig> for Tls {
    type Stream = futures_util::stream::Once<std::future::Ready<rustls::ServerConfig>>;
    fn into_stream(self) -> Self::Stream {
        futures_util::stream::once(std::future::ready(self.0))
    }
}

struct Document(serde_json::Value);
#[async_trait::async_trait]
impl salvo::Handler for Document {
    async fn handle(
        &self,
        _: &mut salvo::Request,
        _: &mut salvo::Depot,
        res: &mut salvo::Response,
        _: &mut salvo::FlowCtrl,
    ) {
        res.render(salvo::prelude::Json(self.0.clone()));
    }
}

#[tokio::test]
#[ignore = "requires a separately built Cadra test executable and native TLS runner"]
async fn capture_upload_cadra_native_peer() {
    use diesel::sql_query;
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Counts {
        #[diesel(sql_type = BigInt)]
        nonces: i64,
        #[diesel(sql_type = BigInt)]
        attempts: i64,
        #[diesel(sql_type = BigInt)]
        commits: i64,
    }
    let listener = || {
        salvo::conn::TcpListener::new("127.0.0.1:0")
            .rustls(Tls(coland_test_support::native_tls::server_config()))
    };
    let station = listener().bind().await;
    let origin = listener().bind().await;
    let base = format!(
        "https://{}/",
        station.holdings()[0].local_addr.as_ipv4().unwrap()
    );
    let did = format!(
        "did:web:127.0.0.1%3A{}",
        origin.holdings()[0].local_addr.as_ipv4().unwrap().port()
    );
    let mut external = coland_test_support::app_config();
    external.station_signing_key_seed = Some([83; 32]);
    external.seed_demo_data = false;
    external.development_mode = true;
    external.public_base_url = base.clone();
    let (leased, pool) = coland_test_support::app_state_with_pool(external.clone());
    let _lease = leased.test_persistence();
    let state = AppState::new_with_service_identity(
        crate::config::AppConfig {
            public_base_url: base.clone(),
            station_signing_key_seed: Some([83; 32]),
            seed_demo_data: false,
            development_mode: true,
            did_resolver_allow_methods: vec!["web".into(), "webvh".into()],
            capture_blob_upload: true,
            ..crate::config::AppConfig::test_default()
        },
        coland_storage_postgres::Db { pool: pool.clone() },
        Arc::new(PgPersistenceStore::new(pool.clone())),
        coland_test_support::fixture_service_identity(&external),
        leased.service_resolution_commitment().as_ref().clone(),
        [83; 32],
    );
    let mut child = Command::new(std::env::var_os("CADRA_TEST_BINARY").expect("Cadra test binary"))
        .env_clear()
        // Preserve only the caller's temporary directory settings for
        // Cadra's private ciphertext spool. Windows otherwise falls back
        // to the system directory, which the test user cannot write to.
        .envs(
            ["TMP", "TEMP", "TMPDIR"]
                .into_iter()
                .filter_map(|key| std::env::var_os(key).map(|value| (key, value))),
        )
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_default(),
        )
        .env(
            "SSL_CERT_FILE",
            std::env::var_os("COTEST_RUN_SCOPED_CA_PEM").unwrap(),
        )
        .env("CADRA_TEST_STATION", &base)
        .env("CADRA_TEST_DESTINATION", state.service_id())
        .env("CADRA_TEST_DOMAIN", state.config().trust_domain.as_str())
        .env("CADRA_TEST_DID", &did)
        .args([
            "--ignored",
            "--exact",
            "delivery::interop_peer::independent_coland_peer",
            "--nocapture",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let public = loop {
        let mut line = String::new();
        assert_ne!(
            output.read_line(&mut line).unwrap(),
            0,
            "missing Cadra public key"
        );
        if let Some((_, value)) = line.split_once("CADRA_PUBLIC=") {
            break value.trim().to_owned();
        }
    };
    let method = format!("{did}#capture");
    let doc = Document(serde_json::json!({
        "id":did, "verificationMethod":[{"id":method,"type":"Multikey","controller":did,"publicKeyMultibase":public}],
        "assertionMethod":[method]
    }));
    let origin_task = tokio::spawn(async move {
        salvo::Server::new(origin)
            .serve(salvo::Router::with_path(".well-known/did.json").get(doc))
            .await;
    });
    let station_task = tokio::spawn(async move {
        salvo::Server::new(station)
            .serve(crate::service(state))
            .await;
    });
    writeln!(child.stdin.take().unwrap(), "go").unwrap();
    let (status, log) = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut log = String::new();
        output.read_to_string(&mut log).unwrap();
        (child.wait().unwrap(), log)
    })
    .await
    .unwrap();
    station_task.abort();
    origin_task.abort();
    println!("{log}");
    assert!(status.success());
    let mut conn = pool.get().await.unwrap();
    let counts=sql_query("SELECT (SELECT count(*) FROM federation_signature_nonces) AS nonces,
        (SELECT count(*) FROM capture_blob_attempts) AS attempts,(SELECT count(*) FROM capture_blob_commits) AS commits")
        .get_result::<Counts>(&mut *conn).await.unwrap();
    assert_eq!((counts.nonces, counts.attempts, counts.commits), (2, 0, 0));
}

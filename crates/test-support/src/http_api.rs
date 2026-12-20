//! Shared HTTP API fixtures for server integration tests.

pub use std::sync::LazyLock;
pub use std::sync::atomic::{AtomicU64, Ordering};
pub use std::time::Duration;

pub use arkret_identifiers::{Did, DidCoreId, RealmId, new_prefixed_uuid7};
pub use base64::Engine;
pub use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
pub use coland_domain::artifacts;
pub use coland_http::config::{AppConfig, IceServersConfig};
pub use coland_http::ratelimit::RateLimiterConfig;
pub use coland_http::state::{AppState, RealmDirectoryEntry};
pub use coland_http::{service, service_with_rate_limiter_config, service_with_request_size_limit};
pub use coland_storage::{RealmMetaRecord, WebvhDocumentRecord};
pub use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
pub use futures_util::StreamExt;
pub use salvo::http::StatusCode;
pub use salvo::test::{ResponseExt, TestClient};
pub use serde_json::Value;
pub use sha2::{Digest, Sha256};

pub use crate::AppStateTestExt;

/// Derived, never copied: the demo Realm id is `retype(genesis.event_id)` and
/// moves with any `arkret` change that touches the genesis payload.
pub fn demo_realm_id() -> &'static str {
    static ID: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        crate::app_state(test_config())
            .development_demo_realm_id()
            .to_string()
    });
    &ID
}
/// Fixed REST-style TURN shared secret installed by `test_config()` so the
/// derived TURN credential is deterministic in assertions. Mirrors
/// `COLAND_TURN_SHARED_SECRET`.
pub const COLAND_TEST_TURN_SHARED_SECRET: &str = "coland-test-turn-shared-secret-0123456789";
pub const ACCOUNT_REGISTER_BEARER: &str = "coland-test-account-register-bearer";

/// Project a fixture's DID onto its signing principal. Account-scoped payloads
/// and projection keys use the complete Account/Actor helpers below.
pub fn fixture_actor_core_id(actor: &str) -> DidCoreId {
    arkret_wire::project_did_to_core_id(&Did::new(actor.to_owned()).expect("fixture actor DID"))
        .expect("fixture actor DID projects to a core id")
}

/// Exact local Account used by a fixture whose Station is the supplied app.
pub fn fixture_account_id(state: &AppState, principal_did: &str) -> arkret_wire::AccountId {
    arkret_wire::AccountId::new(
        fixture_actor_core_id(principal_did),
        state.service_core_id(),
    )
}

pub fn fixture_account_actor(state: &AppState, principal_did: &str) -> arkret_wire::ActorId {
    arkret_wire::ActorId::account(fixture_account_id(state, principal_did))
}
/// Render a timestamp exactly as the SDK's canonical wire serializer does
/// (fixed milliseconds, `Z` suffix). The canonical deserializer rejects every
/// other RFC 3339 spelling, so hand-built fixture JSON must use this.
pub fn canonical_timestamp(at: arkret_canonical::Timestamp) -> String {
    at.utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

pub fn test_config() -> AppConfig {
    AppConfig {
        ice: IceServersConfig {
            // `webrtc-signaling.md` §4.1 — fix the REST-style TURN shared secret
            // so the derived credential is deterministic for assertions.
            turn_shared_secret: Some(COLAND_TEST_TURN_SHARED_SECRET.to_owned()),
            ..IceServersConfig::default()
        },
        development_mode: true,
        // Tests use fixed-time HLC fixtures; window=0 disables replay-window
        // enforcement so they keep passing.
        resumable_upload_dir: std::env::temp_dir().join("coland-test-resumable-uploads"),
        seed_demo_data: true,
        ..crate::app_config()
    }
}

pub fn app() -> salvo::Service {
    service(crate::app_state(test_config()))
}

pub fn app_from_state(state: AppState) -> salvo::Service {
    service(state)
}

pub fn advertises_operation(describe: &Value, operation_id: &str) -> bool {
    describe["supported_operation_bundles"]
        .as_array()
        .is_some_and(|bundles| {
            bundles
                .iter()
                .filter_map(Value::as_str)
                .filter_map(arkret_wire::operation_bundle_descriptor)
                .flat_map(|bundle| bundle.members)
                .any(|binding| binding.operation_id.as_str() == operation_id)
        })
}

/// Return the canonical RFC 9457 Arkret problem code encoded by the problem
/// type URI. Error responses are closed problem-detail objects.
pub fn problem_code(body: &Value) -> &str {
    body["type"]
        .as_str()
        .and_then(|problem_type| problem_type.rsplit('/').next())
        .filter(|code| !code.is_empty())
        .expect("response must contain a canonical Arkret problem type URI")
}
pub async fn dev_token(state: AppState) -> String {
    dev_token_for_device(
        state,
        "did:web:alice.example",
        "ak:device:01904100-0000-7000-8000-a11ce0000001",
        "Alice Desktop",
    )
    .await
}
pub async fn dev_token_for_device(
    state: AppState,
    actor: &str,
    device_id: &str,
    display_name: &str,
) -> String {
    let actor_core = arkret_wire::project_did_to_core_id(
        &Did::new(actor.to_owned()).expect("fixture actor DID"),
    )
    .expect("fixture actor core id");
    let login: Value = TestClient::post("http://server/_coland/gate/auth/dev-login")
        .json(&serde_json::json!({
            "actor": actor_core,
            "device_id": device_id,
            "display_name": display_name
        }))
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    login["session_credential"].as_str().unwrap().to_owned()
}
pub fn multipart_blob_upload_body(
    content: impl AsRef<[u8]>,
    media_type: &str,
) -> (String, Vec<u8>) {
    let content = content.as_ref();
    let boundary = format!(
        "arkret-test-{}",
        hex::encode(Sha256::digest(content))
            .chars()
            .take(16)
            .collect::<String>()
    );
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"size_bytes\"\r\n\r\n");
    body.extend_from_slice(content.len().to_string().as_bytes());
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"encryption\"\r\nContent-Type: application/json\r\n\r\nnull");
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"content\"; filename=\"blob\"\r\n",
    );
    body.extend_from_slice(format!("Content-Type: {media_type}\r\n\r\n").as_bytes());
    body.extend_from_slice(content);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}
pub async fn register_account(state: AppState, did: &str, handle: &str, device_id: &str) -> String {
    let did = Did::new(did.to_owned()).expect("fixture account DID");
    let principal_id = fixture_actor_core_id(did.as_str());
    let registered: Value = TestClient::post("http://server/_coland/gate/account/project")
        .json(&serde_json::json!({
            "principal_id": principal_id,
            "did": did,
            "primary_localpart": &arkret_canonical::canonical::sha256_hex(did.as_str())[..20],
            "display_name": handle.trim_start_matches('@'),
            "device_id": device_id
        }))
        .add_header(
            "authorization",
            format!("Bearer {ACCOUNT_REGISTER_BEARER}"),
            true,
        )
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(
        registered["principal_id"],
        principal_id.as_str(),
        "register response: {registered}"
    );

    let login: Value = TestClient::post("http://server/_coland/gate/auth/dev-login")
        .json(&serde_json::json!({
            "actor": principal_id,
            "device_id": device_id,
            "display_name": handle.trim_start_matches('@')
        }))
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    login["session_credential"].as_str().unwrap().to_owned()
}
/// Run one async test body with the standard thread stack and a
/// current-thread Tokio runtime.
pub fn run_on_test_runtime<F>(name: &'static str, body: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = ()>,
{
    let joined = std::thread::Builder::new()
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|error| panic!("build the {name} test runtime: {error}"))
                .block_on(body());
        })
        .unwrap_or_else(|error| panic!("spawn the {name} test thread: {error}"))
        .join();
    // Re-raise the original payload so the assertion message libtest reports is
    // the one the test body produced, not a generic "thread panicked".
    if let Err(payload) = joined {
        std::panic::resume_unwind(payload);
    }
}

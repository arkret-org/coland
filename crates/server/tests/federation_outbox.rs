//! G3.S0 integration test — covers the `routing::federation::outbox`
//! enqueue → background-dispatch → success-recording loop.
//!
//! The test spins up a tiny TCP mock peer so we don't add a new dev dependency,
//! enqueues an outbox row directly, runs one dispatcher pass, then
//! asserts:
//!
//!   1. The mock peer received the unchanged item with a signed `Content-Digest`. Committed
//!      replication keeps its delivery key local.
//!   2. The outbox row was marked `delivered_at IS NOT NULL` and `last_status` records the mock's
//!      2xx response.
//!
//! Timer regressions drive the real dispatcher. Individual delivery and
//! recovery cases use `FederationDispatcher::run_one_pass`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::{Arc, LazyLock, mpsc};
use std::time::Duration;

use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_identity::ResolutionCommitment;
use arkret_models_kernel::authority_commit::{
    CommittedEventReplicationOutcome, CommittedEventSubmission, CommittedReplicationBranch,
    PeerCommittedReplicationRequestBody, PeerCommittedReplicationResponseBody,
};
use arkret_wire::{Did, DidCoreId, ServiceKind, TrustDomainId};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use coland_http::config::{AppConfig, ObjectStorageConfig};
use coland_http::routing::federation::outbox::{FederationDispatcher, enqueue_outbound};
use coland_http::routing::federation::outbox_operator;
use coland_http::state::AppState;
use coland_services::ServiceResult;
use coland_services::service_route::{
    ServiceRouteFetcher, VerifiedRouteCandidate, VerifiedServiceDescribeMetadata,
};
use coland_storage::FederationOutboxState;
use coland_test_support::AppStateTestExt as _;
use ed25519_dalek::{Signature, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};

const PEER_SERVICE_DID: &str = "did:web:peer.example";
const PEER_SERVICE_ID: &str = "ak:did_core:web:peer.example";
const DENIED_PEER_SERVICE_DID: &str = "did:web:denied-peer.example";
const DENIED_PEER_SERVICE_ID: &str = "ak:did_core:web:denied-peer.example";
const FEDERATION_ENDPOINT: &str = "/_arkret/peer/events";
const IDEMPOTENCY_KEY: &str = "ak:outbox:test-idem-key-0001";
/// The current `/_arkret/peer/events` carrier the Realm fanout planner
/// queues: one committed Realm Event with its source StreamCommit, encoded as
/// canonical JSON (`PeerAuthoritySubmitRequestBody::CommittedReplication`).
static PAYLOAD_JSON: LazyLock<String> = LazyLock::new(committed_replication_payload);
/// The peer's typed receive outcome for [`PAYLOAD_JSON`].
static STORED_OUTCOME: LazyLock<String> =
    LazyLock::new(|| replication_outcome(CommittedEventReplicationOutcome::Stored {}));
static DUPLICATE_OUTCOME: LazyLock<String> =
    LazyLock::new(|| replication_outcome(CommittedEventReplicationOutcome::Duplicate {}));

static RATE_LIMITED_PROBLEM: LazyLock<String> = LazyLock::new(|| {
    serde_json::to_string(&arkret_wire::problem_details::Problem::new(
        "rate_limited",
        429,
        "retry later",
    ))
    .unwrap()
});

fn committed_replication_payload() -> String {
    replication_for_realm("federation-outbox")
}

fn replication_for_realm(label: &str) -> String {
    let created_at = "2026-09-03T00:00:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let genesis = arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(format!("{label}-realm-genesis").as_bytes()),
    );
    let realm_id = arkret_wire::RealmId::from_event_id(&genesis);
    let author = DidCoreId::new("ak:did_core:web:author.outbox.internal").unwrap();
    let station = DidCoreId::new("ak:did_core:web:sender.outbox.internal").unwrap();
    let mut event = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::MessageCreate.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        author,
        station,
        serde_json::json!({
            "strand_id": arkret_wire::StrandId::from_event_id(&genesis),
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "outbox", "format": "plain"}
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
    // Delivery is the unit under test, not producer verification, so the
    // Event carries the structural-only detached JWS bound to its bytes.
    event.producer_proof = Some(arkret_wire::ProducerEventProof {
        verification_method: arkret_wire::DidUrl::new("did:web:author.outbox.internal#device")
            .unwrap(),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &event_digest,
        )),
    });
    let source_commit = arkret_wire::StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("{label}-commit-1").as_bytes(),
        )),

        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        stream_position: 1,
        previous_commit_ref: Some(arkret_wire::StreamCommitId::from_digest(
            arkret_canonical::sha256_bytes(format!("{label}-commit-0").as_bytes()),
        )),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis),
        committed_at: created_at,
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new(
                "did:web:sender.outbox.internal#authority",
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
                join_grant: None,
                producer_signer_fact: None,
                event_submission: arkret_wire::EventAdmissionSubmission::new(event),
                source_commit,
                genesis_event_ref: None,
                welcomes: None,
            }],
        });
    request
        .validate()
        .expect("fixture is a current committed replication carrier");
    String::from_utf8(arkret_canonical::canonical_json_bytes(&request).unwrap()).unwrap()
}

fn replication_outcome(record: CommittedEventReplicationOutcome) -> String {
    serde_json::to_string(&PeerAuthoritySubmitResponseBody::CommittedReplication(
        PeerCommittedReplicationResponseBody {
            replication_outcomes: vec![record],
        },
    ))
    .unwrap()
}

#[derive(Clone)]
struct VerifiedPeerRoute {
    service_id: DidCoreId,
    candidate: VerifiedRouteCandidate,
}

struct FixtureVerifiedRouteFetcher {
    routes: BTreeMap<(String, String), VerifiedRouteCandidate>,
}

impl FixtureVerifiedRouteFetcher {
    /// Model the output of independent current DID-method and Describe
    /// verification without turning the delivery peer into a second mock
    /// discovery server. The production resolver still validates every stable
    /// binding and accepted native method state before exposing the route to the dispatcher.
    fn new(routes: &[VerifiedPeerRoute]) -> Self {
        Self {
            routes: routes
                .iter()
                .map(|route| {
                    (
                        (
                            route.service_id.to_string(),
                            ServiceKind::Station.as_str().to_owned(),
                        ),
                        route.candidate.clone(),
                    )
                })
                .collect(),
        }
    }

    fn route(&self, service_id: &DidCoreId, service_kind: &str) -> Option<VerifiedRouteCandidate> {
        self.routes
            .get(&(service_id.to_string(), service_kind.to_owned()))
            .cloned()
    }
}

#[async_trait]
impl ServiceRouteFetcher for FixtureVerifiedRouteFetcher {
    async fn fetch_current(
        &self,
        service_id: &DidCoreId,
        service_kind: &str,
    ) -> ServiceResult<Option<VerifiedRouteCandidate>> {
        Ok(self.route(service_id, service_kind))
    }
}

fn verified_peer_route(
    did: &str,
    expected_core_id: &str,
    base_url: &str,
    trust_domain: &str,
) -> VerifiedPeerRoute {
    let did = Did::new(did.to_owned()).expect("fixture peer DID");
    let service_id =
        arkret_wire::project_did_to_core_id(&did).expect("fixture peer core projection");
    assert_eq!(service_id.as_str(), expected_core_id);
    let base_url = format!("{}/", base_url.trim_end_matches('/'));
    let evidence = fixture_route_evidence(&did, &service_id, &base_url);
    let boundary = evidence.method_history_evidence.boundary();
    let commitment = ResolutionCommitment {
        did: did.clone(),
        method_history_head: boundary.to_method_history_head.clone(),
        version_id: boundary.to_version_id.clone(),
    };
    VerifiedPeerRoute {
        service_id: service_id.clone(),
        candidate: VerifiedRouteCandidate {
            evidence,
            description: VerifiedServiceDescribeMetadata {
                supported_profiles: Vec::new(),
                service_id,
                service_kind: ServiceKind::Station.as_str().to_owned(),
                service_resolution: commitment,
                http_json_base_url: base_url,
                trust_domain: TrustDomainId::new(trust_domain).expect("fixture peer trust domain"),
                protocol_version: arkret_wire::PROTOCOL_VERSION.to_owned(),
                supported_operation_bundles: Vec::new(),
            },
        },
    }
}

/// Peer trust domains stay outside the reserved test-material registry
/// (`example`, `invalid`, `localhost`, `test` top labels): a formal route
/// resolution refuses those with `test_signing_material_denied` before any
/// delivery is attempted.
fn standard_peer_route(base_url: &str) -> VerifiedPeerRoute {
    verified_peer_route(
        PEER_SERVICE_DID,
        PEER_SERVICE_ID,
        base_url,
        "ak:trust_domain:peer.outbox.internal",
    )
}

fn denied_peer_route() -> VerifiedPeerRoute {
    verified_peer_route(
        DENIED_PEER_SERVICE_DID,
        DENIED_PEER_SERVICE_ID,
        "https://169.254.169.254",
        "ak:trust_domain:denied-peer.outbox.internal",
    )
}

fn unique_peer_route(prefix: &str, base_url: &str) -> VerifiedPeerRoute {
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let did = format!("did:web:{prefix}-{suffix}.example");
    let core_id = format!("ak:did_core:web:{prefix}-{suffix}.example");
    verified_peer_route(
        &did,
        &core_id,
        base_url,
        "ak:trust_domain:peer.outbox.internal",
    )
}

fn install_verified_routes(state: &AppState, routes: &[VerifiedPeerRoute]) {
    state.test_install_service_route_fetcher(Arc::new(FixtureVerifiedRouteFetcher::new(routes)));
}

struct CapturedSignedRequestBody {
    captured: String,
    target_uri: String,
    state: AppState,
    row_id: String,
}

/// Spin up a single-shot HTTP/1.1 mock peer on a random local port.
/// Returns the base URL the dispatcher posts to + a channel receiver
/// that the test reads the captured raw request from after the worker
/// finishes its delivery pass.
/// One canned reply from the mock peer.
#[derive(Clone, Copy)]
struct MockResponse {
    status: &'static str,
    /// Extra header lines, each already `\r\n`-terminated.
    extra_headers: &'static str,
    body: &'static [u8],
    content_type: &'static str,
}

impl MockResponse {
    const fn new(status: &'static str, body: &'static [u8]) -> Self {
        Self {
            status,
            extra_headers: "",
            body,
            content_type: "application/json",
        }
    }

    const fn with_headers(
        status: &'static str,
        extra_headers: &'static str,
        body: &'static [u8],
    ) -> Self {
        Self {
            status,
            extra_headers,
            body,
            content_type: "application/json",
        }
    }

    const fn with_content_type(mut self, content_type: &'static str) -> Self {
        self.content_type = content_type;
        self
    }
}

fn spawn_mock_peer() -> (String, mpsc::Receiver<String>) {
    spawn_mock_peer_with_status("200 OK", STORED_OUTCOME.as_bytes())
}

fn spawn_mock_peer_with_status(
    status: &'static str,
    body: &'static [u8],
) -> (String, mpsc::Receiver<String>) {
    spawn_mock_peer_responses(vec![MockResponse::new(status, body)])
}

/// Serve one canned reply per entry, in order, then stop. Multi-response tests
/// (retry, resubmission) need more than the single-shot peer.
fn spawn_mock_peer_responses(responses: Vec<MockResponse>) -> (String, mpsc::Receiver<String>) {
    coland_test_support::native_tls::require_trust_store();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let tls = Arc::new(coland_test_support::native_tls::server_config());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for response in responses {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut stream = rustls::StreamOwned::new(
                rustls::ServerConnection::new(tls.clone()).unwrap(),
                stream,
            );
            let mut received = Vec::new();
            let mut buffer = [0u8; 16384];
            loop {
                let n = stream.read(&mut buffer).unwrap_or(0);
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..n]);
                if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&received[..end]).to_ascii_lowercase();
                    let length = headers
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if received.len() >= end + 4 + length {
                        break;
                    }
                }
                assert!(received.len() < 1024 * 1024, "mock request exceeds 1 MiB");
            }
            let request = String::from_utf8_lossy(&received).to_string();
            let head = format!(
                "HTTP/1.1 {}\r\ncontent-type: {}\r\n{}content-length: {}\r\nconnection: close\r\n\r\n",
                response.status,
                response.content_type,
                response.extra_headers,
                response.body.len(),
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(response.body);
            let _ = tx.send(request);
        }
    });
    (url, rx)
}

fn outbox_test_config() -> AppConfig {
    AppConfig {
        object_storage: ObjectStorageConfig::local(std::env::temp_dir().join("coland-outbox-test")),
        development_mode: true,
        did_resolver_allow_methods: vec!["web".to_owned(), "key".to_owned()],
        trust_domain: arkret_identifiers::TrustDomainId::new("ak:trust_domain:coland-outbox.local")
            .unwrap(),
        ..coland_test_support::app_config()
    }
}

#[tokio::test]
async fn enqueue_then_dispatch_delivers_payload_with_spec_headers() {
    let captured = capture_signed_request().await;

    // api-conventions §6 forbids a wire Idempotency-Key for committed replication.
    let lower = captured.captured.to_ascii_lowercase();
    assert!(!parse_headers(&captured.captured).contains_key("idempotency-key"));
    assert!(
        lower.contains("content-digest: sha-256=:"),
        "captured request missing Content-Digest (RFC 9530) header; got: {}",
        captured.captured
    );
    assert!(
        lower.contains(&format!(
            "source-service-id: {}",
            captured.state.service_id().to_ascii_lowercase()
        )),
        "captured request missing Source-Service-ID binding; got: {}",
        captured.captured
    );
    assert!(
        lower.contains("destination-service-id: ak:did_core:web:peer.example"),
        "captured request missing Destination-Service-ID binding; got: {}",
        captured.captured
    );
    assert!(
        lower.contains("source-trust-domain: ak:trust_domain:coland-outbox.local"),
        "captured request missing Source-Trust-Domain binding; got: {}",
        captured.captured
    );
    assert!(
        lower.contains("destination-trust-domain: ak:trust_domain:peer.outbox.internal"),
        "captured request missing Destination-Trust-Domain binding; got: {}",
        captured.captured
    );
    assert!(
        !lower.contains("request-canonical-digest:"),
        "captured request must not carry retired Request-Canonical-Digest; got: {}",
        captured.captured
    );
    assert!(
        lower.contains("signature-input: sig1=")
            && lower.contains("\"@authority\"")
            && lower.contains(&format!(
                "keyid=\"{}#federation-fanout-key\"",
                captured
                    .state
                    .service_did()
                    .to_string()
                    .to_ascii_lowercase()
            )),
        "captured request missing RFC 9421 Signature-Input; got: {}",
        captured.captured
    );
    assert!(
        lower.contains("signature: sig1=:"),
        "captured request missing RFC 9421 Signature; got: {}",
        captured.captured
    );
    assert!(
        captured.captured.starts_with("POST /_arkret/peer/events"),
        "request line should target the configured endpoint; got: {}",
        captured.captured
    );
    assert!(
        captured.captured.contains(PAYLOAD_JSON.as_str()),
        "captured request body should match enqueued payload; got: {}",
        captured.captured
    );
    assert_http_signature_verifies(&captured.captured, &captured.target_uri, &captured.state);

    // Outbox row must be marked delivered with the mock's 2xx status.
    let updated = captured
        .state
        .test_persistence()
        .federation_outbox()
        .get(&captured.row_id)
        .await
        .expect("outbox lookup")
        .expect("row still present");
    assert_eq!(
        updated.state,
        FederationOutboxState::Delivered,
        "row should reach the delivered terminal state after a 2xx, got: {updated:?}"
    );
    assert!(updated.completed_at.is_some());
    assert_eq!(updated.idempotency_key, IDEMPOTENCY_KEY);
    assert_eq!(
        updated.last_http_status,
        Some(200),
        "last_http_status should record the 2xx the mock peer returned"
    );
    assert!(
        updated.lease_token.is_none(),
        "a completed row releases its lease"
    );
    assert_eq!(
        updated.attempts, 1,
        "exactly one delivery attempt should be recorded for a first-pass 2xx",
    );
}

#[tokio::test]
async fn outbound_signature_rejects_body_digest_tamper() {
    let captured = capture_signed_request().await;
    let mut headers = parse_headers(&captured.captured);
    let original_digest = headers
        .get("content-digest")
        .expect("content-digest header")
        .to_owned();
    let tampered_digest = test_content_digest_header_value(br#"{"resource":"sha256:tampered"}"#);
    assert_ne!(
        original_digest, tampered_digest,
        "body tamper must produce a distinct Content-Digest binding"
    );
    headers.insert("content-digest".to_owned(), tampered_digest);

    let verifying_key = captured.state.station_signing_key().verifying_key();
    assert!(
        !http_signature_verifies_with_headers(&headers, &captured.target_uri, &verifying_key),
        "changing the body digest after signing must invalidate the RFC 9421 transcript"
    );
}

#[tokio::test]
async fn permanent_4xx_routes_to_dead_letter() {
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("404 Not Found", br#"{"error":"unknown_peer"}"#);
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue must succeed");

    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass must succeed");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock peer should have received request");

    let updated = state
        .test_persistence()
        .federation_outbox()
        .get(&row.id)
        .await
        .expect("outbox lookup")
        .expect("row still present");
    assert_eq!(updated.state, FederationOutboxState::DeadLettered);
    assert_eq!(updated.last_http_status, Some(404));
    assert_eq!(updated.attempts, 1);
    assert!(updated.completed_at.is_some());

    let dead_letters = state
        .test_persistence()
        .federation_outbox()
        .dead_letters_snapshot()
        .await
        .expect("dead-letter snapshot");
    assert_eq!(
        dead_letters.len(),
        1,
        "the terminal transition and its failure ledger commit together"
    );
    let dead = &dead_letters[0];
    assert_eq!(dead.outbox_id, row.id);
    assert_eq!(dead.peer_id.as_str(), PEER_SERVICE_ID);
    assert_eq!(dead.last_http_status, Some(404));
    assert_eq!(dead.reason, "terminal_http_status");
    assert!(
        dead.response_excerpt
            .as_deref()
            .is_some_and(|body| body.contains("unknown_peer"))
    );

    // A dead letter is not redelivered by another pass, and a restart cannot
    // resurrect it either — only an explicit operator requeue can.
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("second dispatch pass");
    let unchanged = state
        .test_persistence()
        .federation_outbox()
        .get(&row.id)
        .await
        .expect("outbox lookup")
        .expect("row still present");
    assert_eq!(unchanged.attempts, 1);
    assert_eq!(unchanged.state, FederationOutboxState::DeadLettered);
}

#[tokio::test]
async fn retryable_5xx_keeps_the_same_transport_identity_and_backs_off() {
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("503 Service Unavailable", br#"{"error":"unavailable"}"#);
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    let before = arkret_canonical::Timestamp::now().as_second();
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock peer received the request");

    let updated = outbox_row(&state, &row.id).await;
    // No response body was accepted, so this is a *transport* retry: same
    // canonical body, same key, only the schedule moves.
    assert_eq!(updated.state, FederationOutboxState::Pending);
    assert_eq!(updated.attempts, 1);
    assert_eq!(updated.semantic_attempts, 0);
    assert_eq!(updated.idempotency_key, IDEMPOTENCY_KEY);
    assert_eq!(updated.payload_json, *PAYLOAD_JSON);
    assert_eq!(updated.last_http_status, Some(503));
    assert_eq!(
        updated.last_error_code.as_deref(),
        Some("retryable_http_status")
    );
    assert!(
        updated.next_attempt_at > before,
        "a retryable failure must be scheduled into the future, got {}",
        updated.next_attempt_at
    );
    assert!(updated.completed_at.is_none());
    assert!(updated.lease_token.is_none());
}

#[tokio::test]
async fn peer_retry_after_is_a_floor_the_dispatcher_never_undercuts() {
    // A 429 with `Retry-After: 900` must push the next attempt at least that
    // far out, well past the ~5s first-attempt exponential backoff.
    let (peer_url, request_rx) = spawn_mock_peer_responses(vec![
        MockResponse::with_headers(
            "429 Too Many Requests",
            "retry-after: 900\r\n",
            RATE_LIMITED_PROBLEM.as_bytes(),
        )
        .with_content_type("application/problem+json"),
    ]);
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    let before = arkret_canonical::Timestamp::now().as_second();
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock peer received the request");

    let updated = outbox_row(&state, &row.id).await;
    assert_eq!(updated.state, FederationOutboxState::Pending);
    assert!(
        updated.next_attempt_at >= before + 900,
        "Retry-After must not be undercut; scheduled {} vs floor {}",
        updated.next_attempt_at,
        before + 900
    );
}

#[tokio::test]
async fn dependency_missing_supersedes_the_attempt_with_a_fresh_key() {
    static PROBLEM: LazyLock<Vec<u8>> = LazyLock::new(|| {
        serde_json::to_vec(&arkret_wire::problem_details::Problem::new(
            "dependency_missing",
            409,
            "The prior committed dependency is unavailable.",
        ))
        .unwrap()
    });
    let (peer_url, request_rx) = spawn_mock_peer_with_status("409 Conflict", &PROBLEM);
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock peer received the request");

    // `federation.md` §8.5: a response was received, so the old transport
    // identity is finished. The old row MUST NOT be rescheduled under its key.
    let original = outbox_row(&state, &row.id).await;
    assert_eq!(original.state, FederationOutboxState::Superseded);
    assert_eq!(original.idempotency_key, IDEMPOTENCY_KEY);
    assert_eq!(
        original.last_error_code.as_deref(),
        Some("dependency_missing")
    );
    assert!(original.completed_at.is_some());

    let rows = state
        .test_persistence()
        .federation_outbox()
        .snapshot_all()
        .await
        .expect("outbox snapshot");
    let successor = rows
        .iter()
        .find(|candidate| candidate.id != row.id)
        .expect("a replacement intent was created");
    assert_eq!(successor.state, FederationOutboxState::Pending);
    assert_eq!(
        successor.supersedes_outbox_id.as_deref(),
        Some(row.id.as_str()),
        "the replacement keeps a diagnostic link to the attempt it replaced"
    );
    assert_ne!(
        successor.idempotency_key, IDEMPOTENCY_KEY,
        "re-evaluation after a response MUST use a new Idempotency-Key"
    );
    assert!(successor.idempotency_key.starts_with("ak:outbox:resubmit:"));
    assert_eq!(
        successor.payload_json, *PAYLOAD_JSON,
        "a whole-batch rejection resubmits the same events, only under a new key"
    );
    assert_eq!(successor.semantic_attempts, 1);
}

#[tokio::test]
async fn egress_policy_denial_is_policy_suppressed_rather_than_delivered() {
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[denied_peer_route()]);
    // The cloud metadata endpoint is hard-blocked regardless of posture, so
    // this exercises a denial without depending on env-var configuration.
    let row = enqueue_outbound(
        &state,
        "https://169.254.169.254",
        DENIED_PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");

    let updated = outbox_row(&state, &row.id).await;
    assert_eq!(
        updated.state,
        FederationOutboxState::PolicySuppressed,
        "a local policy denial is neither a delivery nor a network failure"
    );
    assert_eq!(
        updated.attempts, 0,
        "no socket was opened, so the transport retry budget is untouched"
    );
    assert!(
        updated.policy_version.is_some(),
        "the suppressing policy version is recorded so revalidation is possible"
    );
    assert_eq!(
        updated.last_error_code.as_deref(),
        Some("egress_policy_denied")
    );
    assert!(
        state
            .test_persistence()
            .federation_outbox()
            .dead_letters_snapshot()
            .await
            .expect("dead-letter snapshot")
            .is_empty(),
        "policy suppression is recoverable and is not a dead letter"
    );

    // Restarting the dispatcher must not bypass a policy that still denies.
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("second dispatch pass");
    assert_eq!(
        outbox_row(&state, &row.id).await.state,
        FederationOutboxState::PolicySuppressed
    );
}

#[tokio::test]
async fn persisted_peer_url_is_not_service_resolution_evidence() {
    let state = coland_test_support::app_state(outbox_test_config());
    let row = enqueue_outbound(
        &state,
        "https://127.0.0.1:9",
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");

    let updated = outbox_row(&state, &row.id).await;
    assert_eq!(updated.state, FederationOutboxState::Pending);
    assert_eq!(updated.attempts, 1);
    assert!(
        updated
            .last_response_excerpt
            .as_deref()
            .is_some_and(|excerpt| excerpt.contains("service_route_unavailable")),
        "the diagnostic peer_url must not become a raw delivery fallback: {updated:?}"
    );
}

#[tokio::test]
async fn a_stale_lease_holder_cannot_overwrite_the_new_holders_state() {
    use coland_storage::{
        FederationOutboxClaim, FederationOutboxOutcome, FederationOutboxTransition,
    };

    let state = coland_test_support::app_state(outbox_test_config());
    let outbox = state.test_persistence();
    let outbox = outbox.federation_outbox();
    let row = enqueue_outbound(
        &state,
        "https://127.0.0.1:9",
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");
    let now = row.created_at;

    let claim = |token: &str, owner: &str, at: i64, lease: i64| FederationOutboxClaim {
        now_unix_secs: at,
        limit: 8,
        lease_owner: owner.to_owned(),
        lease_token: token.to_owned(),
        lease_duration_secs: lease,
    };
    let transition = |token: &str, at: i64| FederationOutboxTransition {
        id: row.id.clone(),
        lease_token: token.to_owned(),
        attempts: 1,
        semantic_attempts: 0,
        last_http_status: Some(200),
        last_error_code: None,
        last_response_excerpt: None,
        observed_at: at,
        outcome: FederationOutboxOutcome::Delivered,
    };

    // Worker A claims with a short lease and then stalls.
    let claimed = outbox
        .claim_due(&claim("token-a", "worker-a", now, 10))
        .await
        .expect("worker A claim");
    assert_eq!(claimed.len(), 1);

    // Worker B takes over once the lease expires.
    let taken_over = outbox
        .claim_due(&claim("token-b", "worker-b", now + 60, 120))
        .await
        .expect("worker B claim");
    assert_eq!(taken_over.len(), 1, "an expired lease is reclaimable");

    // Worker A's late response must be discarded, not written.
    assert!(
        !outbox
            .complete(&transition("token-a", now + 61))
            .await
            .expect("stale write"),
        "a stale holder's result MUST be dropped"
    );
    assert_eq!(
        outbox_row(&state, &row.id).await.state,
        FederationOutboxState::Leased,
        "the row stays owned by the current holder"
    );

    // The current holder's write lands.
    assert!(
        outbox
            .complete(&transition("token-b", now + 62))
            .await
            .expect("current holder write")
    );
    assert_eq!(
        outbox_row(&state, &row.id).await.state,
        FederationOutboxState::Delivered
    );
}

#[tokio::test]
async fn operator_requeue_mints_a_new_intent_and_records_the_audit() {
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("404 Not Found", br#"{"error":"unknown_peer"}"#);
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[standard_peer_route(&peer_url)]).await;
    // Requeue revalidates the stored committed replication against the peer Event contract.
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass");
    let _ = request_rx.recv_timeout(Duration::from_secs(5));

    let dead_letters = state
        .test_persistence()
        .federation_outbox()
        .dead_letters_snapshot()
        .await
        .expect("dead-letter snapshot");
    let dead_letter_id = dead_letters[0].id.clone();
    let listed = outbox_operator::list_dead_letters(&state, 10)
        .await
        .expect("operator list");
    assert!(listed.iter().any(|entry| entry.id == dead_letter_id));
    let inspected = outbox_operator::inspect(&state, &dead_letter_id)
        .await
        .expect("operator inspect");
    assert_eq!(inspected.summary.id, row.id);

    let outcome = outbox_operator::requeue_dead_letter(
        &state,
        &dead_letter_id,
        "did:web:operator.example",
        "peer endpoint restored",
    )
    .await
    .expect("requeue");
    assert_eq!(outcome.original_outbox_id, row.id);
    assert_ne!(outcome.requeued_outbox_id, row.id);
    assert_ne!(
        outcome.idempotency_key, IDEMPOTENCY_KEY,
        "a replay is a new request and MUST carry a new key"
    );

    // The terminal row is untouched — a requeue never resurrects it.
    let original = outbox_row(&state, &row.id).await;
    assert_eq!(original.state, FederationOutboxState::DeadLettered);
    assert!(original.completed_at.is_some());

    let replay = outbox_row(&state, &outcome.requeued_outbox_id).await;
    assert_eq!(replay.state, FederationOutboxState::Pending);
    assert_eq!(replay.attempts, 0);
    assert_eq!(replay.endpoint, FEDERATION_ENDPOINT);
    assert_eq!(replay.payload_json, *PAYLOAD_JSON);
    assert_eq!(
        replay.supersedes_outbox_id.as_deref(),
        Some(row.id.as_str())
    );

    let stamped = state
        .test_persistence()
        .federation_outbox()
        .dead_letter(&dead_letter_id)
        .await
        .expect("dead-letter lookup")
        .expect("dead letter present");
    assert_eq!(
        stamped.requeued_outbox_id.as_deref(),
        Some(outcome.requeued_outbox_id.as_str())
    );
    assert_eq!(
        stamped.requeued_by.as_deref(),
        Some("did:web:operator.example")
    );
    assert_eq!(
        stamped.requeue_reason.as_deref(),
        Some("peer endpoint restored")
    );
    assert!(stamped.requeue_request_digest.is_some());
    assert!(stamped.requeued_at.is_some());

    // Replay is single-shot: a second operator click is refused.
    assert!(
        outbox_operator::requeue_dead_letter(
            &state,
            &dead_letter_id,
            "did:web:operator.example",
            "double click",
        )
        .await
        .is_err()
    );
}

async fn outbox_row(state: &AppState, id: &str) -> coland_storage::FederationOutboxRecord {
    state
        .test_persistence()
        .federation_outbox()
        .get(id)
        .await
        .expect("outbox lookup")
        .expect("row still present")
}

// ── PostgreSQL restart behaviour ────────────────────────────────────────────
//
// These are the tests that actually prove durability, so they must not reuse
// the previous process's in-memory objects: each "restart" builds a brand-new
// `AppState` and dispatcher over the same pool, exactly as a real restart does.
// Each case leases its own database, so they no longer contend for one
// `federation_outbox` table and no longer skip when no database is configured:
// the lease fails instead.

/// A fresh `AppState` over the same PostgreSQL pool — the test's "restart".
async fn pg_restart(
    database: &coland_storage_postgres::TestDatabase,
    routes: &[VerifiedPeerRoute],
) -> AppState {
    let db = database.db();
    let pool = db.pool.clone();
    let mut config = outbox_test_config();
    let database_tag =
        arkret_canonical::canonical::sha256_bytes_from_slices(&[database.url().as_bytes()]);
    let database_tag: String = database_tag
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    config.key_store = coland_http::config::KeyStoreConfig::EncryptedFile {
        path: std::env::temp_dir().join(format!("coland-outbox-hlc-{database_tag}.json")),
        master_key: std::sync::Arc::new(zeroize::Zeroizing::new([19; 32])),
    };
    let persistence_store: std::sync::Arc<dyn coland_storage::PersistenceStore> =
        std::sync::Arc::new(coland_storage_postgres::PgPersistenceStore::new(pool));
    let persistence =
        coland_services::persistence::PersistenceHandle::from_shared(persistence_store.clone());
    let identity = coland_test_support::fixture_service_identity(&config);
    let signing_seed = coland_test_support::fixture_signing_seed(&config, &identity);
    let fixture_identity = identity.identity().expect("fixture serving identity");
    let resolution_commitment = arkret_models_identity::ResolutionCommitment {
        did: fixture_identity.did.clone(),
        method_history_head: format!("sha256:{}", "0".repeat(64)),
        version_id: "fixture-v1".to_owned(),
    };
    let state = coland::runtime::build_operator_app_state(
        config,
        db,
        persistence,
        identity,
        resolution_commitment,
        signing_seed,
    )
    .expect("postgres AppState");
    coland_test_support::register_persistence(&state, &persistence_store);
    if !routes.is_empty() {
        install_verified_routes(&state, routes);
    }
    state
}

#[tokio::test]
async fn operator_bootstrap_requires_existing_local_service_identity() {
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let mut config = outbox_test_config();
    // Even when the Station is configured for first provisioning, the one-shot
    // operator path must not create a service identity or start the server.
    config.first_provisioning = true;
    for _ in 0..2 {
        let db =
            coland_storage_postgres::Db::for_existing_database(database.url(), Default::default())
                .expect("open the existing test database without migrating it");
        let Err(error) = coland::bootstrap::load_operator_state(&config, db).await else {
            panic!("operator state must reject an unprovisioned database");
        };
        assert!(
            error
                .to_string()
                .contains("operator command requires an existing accepted local Service identity"),
            "{error:#}",
        );
    }
}

/// A `(peer, idempotency_key)` pair unique to one test run, so concurrent runs
/// against a shared database never collide on the unique index.
fn unique_key(prefix: &str) -> String {
    format!("ak:outbox:{prefix}:{}", uuid::Uuid::now_v7())
}

#[tokio::test]
async fn postgres_claim_skips_locked_accounts_and_never_exceeds_lane_capacity() {
    use coland_storage::FederationOutboxClaim;
    use diesel_async::SimpleAsyncConnection;

    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let pool = database.pool();
    let mut blocker = pool.get().await.unwrap();
    blocker
        .batch_execute(
            "INSERT INTO federation_outbox (id, peer_id, endpoint, idempotency_key, payload_json,
            coalescing_key, coalescing_position, next_attempt_at, created_at)
         SELECT lane, 'ak:did_core:web:station.example', '/_arkret/peer/account-status',
             lane, '{}', lane, 1, 1, 1 FROM unnest(ARRAY['a','b','c','d']) lane;
         INSERT INTO federation_outbox (id, peer_id, endpoint, idempotency_key, payload_json,
            coalescing_key, coalescing_position, next_attempt_at, created_at, state,
            leased_from_state, lease_owner, lease_token, lease_expires_at)
         SELECT 'extra-'||i,'ak:did_core:web:peer-'||i||'.example', '/_arkret/peer/account-status',
            'extra-'||i, '{}', 'c', 1, 1, 1, 'leased', 'pending', 'peer', 'lease', 200
         FROM generate_series(1,255) i;",
        )
        .await
        .unwrap();
    // Commit fixtures before taking transaction locks on this connection.
    let hold_first_accounts = "BEGIN;
         SELECT pg_advisory_xact_lock(hashtextextended('a',0));
         SELECT pg_advisory_xact_lock(hashtextextended('b',0));";
    blocker.batch_execute(hold_first_accounts).await.unwrap();
    let persistence = state.test_persistence();
    let outbox = persistence.federation_outbox();
    let claim = FederationOutboxClaim {
        now_unix_secs: 2,
        limit: 1,
        lease_owner: "probe".into(),
        lease_token: "first".into(),
        lease_duration_secs: 100,
    };
    let first = outbox.claim_due(&claim).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id, "c");
    blocker.batch_execute("ROLLBACK").await.unwrap();
    // More full accounts than the bounded advisory-lock probe window must
    // not hide the free account. The prefix has one waiting row per account.
    blocker
        .batch_execute(
            "INSERT INTO federation_outbox (id, peer_id, endpoint, idempotency_key, payload_json,
              coalescing_key, coalescing_position, next_attempt_at, created_at)
         VALUES ('waiting', 'ak:did_core:web:waiting.example', '/_arkret/peer/account-status',
              'waiting', '{}', 'c', 1, 0, 0);
         INSERT INTO federation_outbox (id, peer_id, endpoint, idempotency_key, payload_json,
              coalescing_key, coalescing_position, next_attempt_at, created_at, state,
              leased_from_state, lease_owner, lease_token, lease_expires_at)
         SELECT 'full-'||lane||'-'||i, 'ak:did_core:web:full-'||i||'.example',
              '/_arkret/peer/account-status', 'full-'||lane||'-'||i, '{}', 'full-'||lane,
              1, 0, 0, CASE WHEN i=0 THEN 'pending' ELSE 'leased' END,
              CASE WHEN i>0 THEN 'pending' END, CASE WHEN i>0 THEN 'owner' END,
              CASE WHEN i>0 THEN 'token' END, CASE WHEN i>0 THEN 200 END
         FROM generate_series(1,34) lane CROSS JOIN generate_series(0,256) i;",
        )
        .await
        .unwrap();
    // The first advisory lock is now free, but its only row is unavailable.
    blocker
        .batch_execute(
            "BEGIN;
         SELECT id FROM federation_outbox WHERE id='a' FOR UPDATE;
         SELECT pg_advisory_xact_lock(hashtextextended('b',0));",
        )
        .await
        .unwrap();
    let second = outbox
        .claim_due(&FederationOutboxClaim {
            lease_token: "second".into(),
            ..claim
        })
        .await
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].id, "d");
    blocker.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
async fn empty_and_failing_dispatchers_back_off_between_claim_batches() {
    use diesel::{QueryableByName, sql_query};
    use diesel_async::{RunQueryDsl, SimpleAsyncConnection};

    #[derive(QueryableByName)]
    struct Attempts {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        attempts: i64,
    }

    for mode in ["empty", "fail"] {
        let database = coland_storage_postgres::TestDatabase::lease().await;
        let state = pg_restart(&database, &[]).await;
        let mut conn = database.pool().get().await.unwrap();
        // Per-statement triggers fire for an empty UPDATE too. A sequence
        // keeps the count even when the claim transaction is rolled back.
        conn.batch_execute(&format!(
            "CREATE SEQUENCE claim_count;
             CREATE FUNCTION count_claim() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               PERFORM nextval('claim_count');
               IF TG_ARGV[0]='fail' THEN RAISE EXCEPTION 'claim unavailable'; END IF;
               RETURN NULL;
             END $$;
             CREATE TRIGGER count_claim BEFORE UPDATE OF lease_owner ON federation_outbox
                FOR EACH STATEMENT EXECUTE FUNCTION count_claim('{mode}');"
        ))
        .await
        .unwrap();
        let dispatcher = FederationDispatcher::new(state.clone()).spawn();
        tokio::time::sleep(Duration::from_secs(1)).await;
        state.begin_connection_drain(Duration::from_secs(1));
        tokio::time::timeout(Duration::from_secs(3), dispatcher)
            .await
            .unwrap()
            .unwrap();
        let count = sql_query(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END AS attempts FROM claim_count",
        )
        .get_result::<Attempts>(&mut conn)
        .await
        .unwrap();
        conn.batch_execute(
            "DROP TRIGGER count_claim ON federation_outbox;
             DROP FUNCTION count_claim();
             DROP SEQUENCE claim_count;",
        )
        .await
        .unwrap();
        assert_eq!(
            count.attempts, 4,
            "{mode} must only poll the initial four slots"
        );
    }
}

#[tokio::test]
async fn drain_during_claim_releases_the_unattempted_lease() {
    use diesel::{QueryableByName, sql_query};
    use diesel_async::{RunQueryDsl, SimpleAsyncConnection};

    #[derive(QueryableByName)]
    struct Barrier {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        is_called: bool,
    }

    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let pending = enqueue_outbound(
        &state,
        "https://peer.example",
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .unwrap();
    let mut blocker = database.pool().get().await.unwrap();
    blocker
        .batch_execute(
            "CREATE SEQUENCE claim_started;
         CREATE FUNCTION hold_claim() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           PERFORM nextval('claim_started');
           PERFORM pg_advisory_xact_lock(hashtextextended('hold_claim_for_drain',0));
           RETURN NEW;
         END $$;
         CREATE TRIGGER hold_claim BEFORE UPDATE OF lease_owner ON federation_outbox
            FOR EACH ROW WHEN (NEW.state='leased') EXECUTE FUNCTION hold_claim();",
        )
        .await
        .unwrap();
    blocker
        .batch_execute(
            "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('hold_claim_for_drain',0));",
        )
        .await
        .unwrap();
    let dispatcher = FederationDispatcher::new(state.clone()).spawn();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sql_query("SELECT is_called FROM claim_started")
            .get_result::<Barrier>(&mut blocker)
            .await
            .unwrap()
            .is_called
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    state.begin_connection_drain(Duration::from_secs(1));
    blocker.batch_execute("ROLLBACK").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), dispatcher)
        .await
        .unwrap()
        .unwrap();
    blocker
        .batch_execute(
            "DROP TRIGGER hold_claim ON federation_outbox;
         DROP FUNCTION hold_claim();
         DROP SEQUENCE claim_started;",
        )
        .await
        .unwrap();
    let row = outbox_row(&state, &pending.id).await;
    assert_eq!(row.state, FederationOutboxState::Pending);
    assert_eq!(row.attempts, 0);
    assert!(row.lease_token.is_none());
    assert!(row.lease_expires_at.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_rechecks_do_not_occupy_delivery_slots() {
    use diesel_async::SimpleAsyncConnection;
    use tokio::sync::{Notify, Semaphore};

    struct SlowChecks {
        routes: FixtureVerifiedRouteFetcher,
        blocked: Notify,
        release: Semaphore,
    }

    #[async_trait]
    impl ServiceRouteFetcher for SlowChecks {
        async fn fetch_current(
            &self,
            service_id: &DidCoreId,
            service_kind: &str,
        ) -> ServiceResult<Option<VerifiedRouteCandidate>> {
            if service_id.as_str() == DENIED_PEER_SERVICE_ID {
                self.blocked.notify_one();
                self.release.acquire().await.unwrap().forget();
            }
            Ok(self.routes.route(service_id, service_kind))
        }
    }

    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let (peer_url, requests) = spawn_mock_peer();
    let checks = Arc::new(SlowChecks {
        routes: FixtureVerifiedRouteFetcher::new(&[standard_peer_route(&peer_url)]),
        blocked: Notify::new(),
        release: Semaphore::new(0),
    });
    state.test_install_service_route_fetcher(checks.clone());
    let mut conn = database.pool().get().await.unwrap();
    conn.batch_execute(
        "INSERT INTO federation_outbox (id, peer_id, endpoint, idempotency_key, payload_json,
             state, policy_version, next_attempt_at, created_at)
         SELECT 'suppressed-'||i, 'ak:did_core:web:denied-peer.example', '/_arkret/peer/events',
             'suppressed-'||i, '{}', 'policy_suppressed', 'stale', 1, 1
         FROM generate_series(1,32) i;",
    )
    .await
    .unwrap();
    drop(conn);
    let healthy = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .unwrap();
    let dispatcher = FederationDispatcher::new(state.clone()).spawn();
    tokio::time::timeout(Duration::from_secs(5), async {
        checks.blocked.notified().await;
        while outbox_row(&state, &healthy.id).await.state != FederationOutboxState::Delivered {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("healthy work should finish before the blocked rechecks");
    state.begin_connection_drain(Duration::from_secs(1));
    checks.release.add_permits(32);
    tokio::time::timeout(Duration::from_secs(3), dispatcher)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(requests.try_iter().count(), 1);
    assert_eq!(
        outbox_row(&state, "suppressed-1").await.state,
        FederationOutboxState::PolicySuppressed
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spawned_dispatcher_drains_ten_batches_without_idle_ticks_and_stops_on_drain() {
    const ROWS: usize = 320;
    let (peer_url, requests) =
        spawn_mock_peer_responses(vec![
            MockResponse::new("200 OK", STORED_OUTCOME.as_bytes());
            ROWS
        ]);
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);
    let mut ids = Vec::new();
    let mut expected = std::collections::BTreeSet::new();
    for index in 0..ROWS {
        let payload = replication_for_realm(&format!("drain-{index}"));
        let row = enqueue_outbound(
            &state,
            &peer_url,
            PEER_SERVICE_ID,
            FEDERATION_ENDPOINT,
            &unique_key("drain"),
            &payload,
        )
        .await
        .unwrap();
        assert!(expected.insert(payload));
        ids.push(row.id);
    }
    // Install the recorder before the first delivery. Run this test alone
    // to obtain a histogram containing only the 320 deliveries below.
    let _ = coland_http::metrics::render_metrics(&state).await;
    let started = std::time::Instant::now();
    let dispatcher = FederationDispatcher::new(state.clone()).spawn();
    // Ten idle-paced batches require at least 45s even with a fast peer.
    tokio::time::timeout(Duration::from_secs(30), async {
        for id in ids {
            loop {
                let row = outbox_row(&state, &id).await;
                if row.state == FederationOutboxState::Delivered {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    })
    .await
    .expect("fast backlog should not wait for idle ticks");
    eprintln!(
        "delivered {ROWS} independent intents in {:?}",
        started.elapsed()
    );
    state.begin_connection_drain(Duration::from_secs(1));
    tokio::time::timeout(Duration::from_secs(3), dispatcher)
        .await
        .unwrap()
        .unwrap();
    for request in requests.try_iter() {
        assert!(!parse_headers(&request).contains_key("idempotency-key"));
        let (_, payload) = request.split_once("\r\n\r\n").unwrap();
        assert!(expected.remove(payload), "unexpected or repeated item");
    }
    assert!(expected.is_empty(), "missing deliveries");
    for sample in coland_http::metrics::render_metrics(&state).await.lines() {
        if sample.starts_with("coland_federation_delivery_stage_seconds_bucket") {
            eprintln!("{sample}");
        }
    }
}

#[tokio::test]
async fn postgres_pending_row_is_delivered_by_a_restarted_dispatcher() {
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let (peer_url, request_rx) = spawn_mock_peer();
    let route = unique_peer_route("restart-pending", &peer_url);
    let key = unique_key("restart-pending");
    let row = enqueue_outbound(
        &state,
        &peer_url,
        route.service_id.as_str(),
        FEDERATION_ENDPOINT,
        &key,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");
    // Drop every in-process object and rebuild from the database alone.
    drop(state);

    let restarted = pg_restart(&database, std::slice::from_ref(&route)).await;
    FederationDispatcher::new(restarted.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass after restart");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the restarted dispatcher delivers the pending row");
    let delivered = outbox_row(&restarted, &row.id).await;
    assert_eq!(delivered.state, FederationOutboxState::Delivered);
}

#[tokio::test]
async fn postgres_future_next_attempt_is_not_sent_early_after_restart() {
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("503 Service Unavailable", br#"{"error":"unavailable"}"#);
    let route = unique_peer_route("restart-backoff", &peer_url);
    install_verified_routes(&state, std::slice::from_ref(&route));
    let key = unique_key("restart-backoff");
    let row = enqueue_outbound(
        &state,
        &peer_url,
        route.service_id.as_str(),
        FEDERATION_ENDPOINT,
        &key,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("first dispatch pass");
    let _ = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first attempt reaches the peer");
    let scheduled = outbox_row(&state, &row.id).await;
    assert_eq!(scheduled.state, FederationOutboxState::Pending);
    assert_eq!(scheduled.attempts, 1);
    drop(state);

    // The mock peer has no second response queued: if the restarted dispatcher
    // sent early, the delivery would fail and `attempts` would advance.
    let restarted = pg_restart(&database, std::slice::from_ref(&route)).await;
    FederationDispatcher::new(restarted.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass after restart");
    let after = outbox_row(&restarted, &row.id).await;
    assert_eq!(
        after.attempts, 1,
        "a restart must not pull a scheduled retry forward"
    );
    assert_eq!(after.next_attempt_at, scheduled.next_attempt_at);
    assert_eq!(after.state, FederationOutboxState::Pending);
}

#[tokio::test]
async fn postgres_crash_before_recording_resends_the_same_transport_identity() {
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    // Model a peer that accepted the abandoned first transport: the restarted
    // sender receives the original terminal outcome for the unchanged item.
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("200 OK", DUPLICATE_OUTCOME.as_bytes());
    let route = unique_peer_route("restart-inflight", &peer_url);
    let key = unique_key("restart-inflight");
    let row = enqueue_outbound(
        &state,
        &peer_url,
        route.service_id.as_str(),
        FEDERATION_ENDPOINT,
        &key,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue");

    // Simulate "sent, peer accepted, we never wrote the result": claim the row
    // under a lease and then abandon it without completing.
    let claimed = state
        .test_persistence()
        .federation_outbox()
        .claim_due(&coland_storage::FederationOutboxClaim {
            now_unix_secs: arkret_canonical::Timestamp::now().as_second(),
            limit: 8,
            lease_owner: "crashed-worker".to_owned(),
            lease_token: "crashed-token".to_owned(),
            lease_duration_secs: -1,
        })
        .await
        .expect("claim");
    assert!(claimed.iter().any(|claimed| claimed.id == row.id));
    drop(state);

    let restarted = pg_restart(&database, std::slice::from_ref(&route)).await;
    FederationDispatcher::new(restarted.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass after restart");
    let resent = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the restarted dispatcher re-sends the abandoned row");
    assert!(!parse_headers(&resent).contains_key("idempotency-key"));
    assert_eq!(
        resent.split_once("\r\n\r\n").unwrap().1,
        PAYLOAD_JSON.as_str()
    );
    let delivered = outbox_row(&restarted, &row.id).await;
    assert_eq!(delivered.idempotency_key, key);
    assert_eq!(delivered.state, FederationOutboxState::Delivered);
}

#[tokio::test]
async fn postgres_terminal_rows_are_not_resent_after_restart() {
    let database = coland_storage_postgres::TestDatabase::lease().await;
    let state = pg_restart(&database, &[]).await;
    let (peer_url, request_rx) =
        spawn_mock_peer_with_status("404 Not Found", br#"{"error":"unknown_peer"}"#);
    let peer_route = unique_peer_route("restart-dead", &peer_url);
    let denied_route = unique_peer_route("restart-denied", "https://169.254.169.254");
    install_verified_routes(&state, &[peer_route.clone(), denied_route.clone()]);
    let dead_key = unique_key("restart-dead");
    let dead = enqueue_outbound(
        &state,
        &peer_url,
        peer_route.service_id.as_str(),
        FEDERATION_ENDPOINT,
        &dead_key,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue dead-letter candidate");
    // A policy-suppressed row alongside it: neither may move on restart.
    let suppressed_key = unique_key("restart-suppressed");
    let suppressed = enqueue_outbound(
        &state,
        "https://169.254.169.254",
        denied_route.service_id.as_str(),
        FEDERATION_ENDPOINT,
        &suppressed_key,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue policy-suppression candidate");
    FederationDispatcher::new(state.clone())
        .run_one_pass()
        .await
        .expect("first dispatch pass");
    let _ = request_rx.recv_timeout(Duration::from_secs(5));
    assert_eq!(
        outbox_row(&state, &dead.id).await.state,
        FederationOutboxState::DeadLettered
    );
    assert_eq!(
        outbox_row(&state, &suppressed.id).await.state,
        FederationOutboxState::PolicySuppressed
    );
    drop(state);

    let restarted = pg_restart(&database, &[peer_route, denied_route]).await;
    FederationDispatcher::new(restarted.clone())
        .run_one_pass()
        .await
        .expect("dispatch pass after restart");
    let dead_after = outbox_row(&restarted, &dead.id).await;
    assert_eq!(dead_after.state, FederationOutboxState::DeadLettered);
    assert_eq!(
        dead_after.attempts, 1,
        "a restart is not a replay: only an operator requeue re-sends a dead letter"
    );
    let suppressed_after = outbox_row(&restarted, &suppressed.id).await;
    assert_eq!(
        suppressed_after.state,
        FederationOutboxState::PolicySuppressed,
        "a restart must not bypass a policy that still denies the target"
    );
    assert_eq!(suppressed_after.attempts, 0);
}

#[tokio::test]
async fn outbound_signature_rejects_missing_trust_domain_component() {
    let captured = capture_signed_request().await;
    let mut headers = parse_headers(&captured.captured);
    headers.remove("destination-trust-domain");

    let verifying_key = captured.state.station_signing_key().verifying_key();
    assert!(
        !http_signature_verifies_with_headers(&headers, &captured.target_uri, &verifying_key),
        "missing destination trust-domain must fail verification"
    );
}

#[tokio::test]
async fn outbound_signature_rejects_trust_domain_mismatch() {
    let captured = capture_signed_request().await;
    let mut headers = parse_headers(&captured.captured);
    headers.insert(
        "destination-trust-domain".to_owned(),
        "ak:trust_domain:evil.example".to_owned(),
    );

    let verifying_key = captured.state.station_signing_key().verifying_key();
    assert!(
        !http_signature_verifies_with_headers(&headers, &captured.target_uri, &verifying_key),
        "trust-domain mismatch must fail verification"
    );
}

#[tokio::test]
async fn outbound_enqueue_is_idempotent_for_same_peer_and_key() {
    let state = coland_test_support::app_state(outbox_test_config());

    let first = enqueue_outbound(
        &state,
        "https://127.0.0.1:9",
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("first enqueue");
    let second = enqueue_outbound(
        &state,
        "https://127.0.0.1:9",
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("second enqueue with same peer/key");

    assert_eq!(
        first.id, second.id,
        "same peer + idempotency key must return the original outbox row"
    );
    let snapshot = state
        .test_persistence()
        .federation_outbox()
        .snapshot_all()
        .await
        .expect("outbox snapshot");
    assert_eq!(
        snapshot.len(),
        1,
        "idempotent replay must not create a duplicate outbox row"
    );
}

#[tokio::test]
async fn outbound_signature_fails_after_service_key_rotation() {
    let captured = capture_signed_request().await;
    let headers = parse_headers(&captured.captured);
    let original_key = captured.state.station_signing_key().verifying_key();
    assert!(
        http_signature_verifies_with_headers(&headers, &captured.target_uri, &original_key),
        "sanity: original service key should verify the signed request"
    );

    let rotated_key = SigningKey::from_bytes(&[7_u8; 32]).verifying_key();
    assert!(
        !http_signature_verifies_with_headers(&headers, &captured.target_uri, &rotated_key),
        "service-key rotation/revoke must invalidate replay of the old signed request"
    );
}

async fn capture_signed_request() -> CapturedSignedRequestBody {
    let (peer_url, request_rx) = spawn_mock_peer();
    let state = coland_test_support::app_state(outbox_test_config());
    install_verified_routes(&state, &[standard_peer_route(&peer_url)]);

    // Enqueue one outbound row through the standard peer-event delivery path.
    // funnels through after computing the deterministic idempotency
    // key.
    let row = enqueue_outbound(
        &state,
        &peer_url,
        PEER_SERVICE_ID,
        FEDERATION_ENDPOINT,
        IDEMPOTENCY_KEY,
        &PAYLOAD_JSON,
    )
    .await
    .expect("enqueue must succeed");
    let persistence = state.test_persistence();
    let pending = persistence
        .federation_outbox()
        .get(&row.id)
        .await
        .expect("outbox query")
        .expect("freshly enqueued row remains pending");
    assert_eq!(pending.state, FederationOutboxState::Pending);

    // Drive one dispatch pass synchronously.
    let dispatcher = FederationDispatcher::new(state.clone());
    dispatcher
        .run_one_pass()
        .await
        .expect("dispatch pass must succeed");

    // Wait briefly for the mock peer thread to publish the captured
    // request; the dispatcher's send-and-read-response is already
    // complete by this point so this is just the thread-handoff wait.
    let captured = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock peer should have received exactly one request");

    CapturedSignedRequestBody {
        captured,
        target_uri: format!("{peer_url}{FEDERATION_ENDPOINT}"),
        state,
        row_id: row.id,
    }
}

fn assert_http_signature_verifies(captured: &str, target_uri: &str, state: &AppState) {
    let headers = parse_headers(captured);
    let verifying_key = state.station_signing_key().verifying_key();
    assert!(
        http_signature_verifies_with_headers(&headers, target_uri, &verifying_key),
        "RFC 9421 signature should verify against service key"
    );
}

fn http_signature_verifies_with_headers(
    headers: &BTreeMap<String, String>,
    target_uri: &str,
    verifying_key: &VerifyingKey,
) -> bool {
    let signature_input = headers
        .get("signature-input")
        .and_then(|value| value.strip_prefix("sig1="));
    let Some(signature_params) = signature_input else {
        return false;
    };
    let signature_b64 = headers
        .get("signature")
        .and_then(|value| value.strip_prefix("sig1=:"))
        .and_then(|value| value.strip_suffix(':'));
    let Some(signature_b64) = signature_b64 else {
        return false;
    };
    let Ok(signature_bytes) = STANDARD.decode(signature_b64) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };

    let (
        Some(content_digest),
        Some(source_id),
        Some(destination_id),
        Some(source_trust_domain),
        Some(destination_trust_domain),
    ) = (
        headers.get("content-digest"),
        headers.get("source-service-id"),
        headers.get("destination-service-id"),
        headers.get("source-trust-domain"),
        headers.get("destination-trust-domain"),
    )
    else {
        return false;
    };
    let authority = authority_from_target_uri(target_uri);

    let mut signature_base = format!(
        "\"@method\": POST\n\
         \"@target-uri\": {target_uri}\n\
         \"@authority\": {authority}\n\
         \"content-digest\": {content_digest}\n\
         \"source-service-id\": {source_id}\n\
         \"destination-service-id\": {destination_id}\n\
         \"source-trust-domain\": {source_trust_domain}\n\
         \"destination-trust-domain\": {destination_trust_domain}",
    );
    if let Some(idempotency_key) = headers.get("idempotency-key") {
        signature_base.push_str(&format!("\n\"idempotency-key\": {idempotency_key}"));
    }
    signature_base.push_str(&format!("\n\"@signature-params\": {signature_params}"));

    verifying_key
        .verify(signature_base.as_bytes(), &signature)
        .is_ok()
}

fn authority_from_target_uri(target_uri: &str) -> String {
    let Ok(url) = reqwest::Url::parse(target_uri) else {
        return String::new();
    };
    let Some(host) = url.host_str() else {
        return String::new();
    };
    url.port()
        .map(|port| format!("{host}:{port}"))
        .unwrap_or_else(|| host.to_owned())
}

fn test_content_digest_header_value(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("sha-256=:{}:", STANDARD.encode(digest))
}

fn parse_headers(captured: &str) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for line in captured.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    headers
}

fn fixture_route_evidence(
    did: &arkret_wire::Did,
    service_id: &DidCoreId,
    base_url: &str,
) -> arkret_models_identity::AuthenticatedServiceResolution {
    use arkret_models_identity::*;
    let document:W3cDidDocument=serde_json::from_value(serde_json::json!({"id":did,"service":[{"id":format!("{did}#station"),"type":"ArkretService","service_kind":"station","serviceEndpoint":base_url}]})).unwrap();
    let digest = arkret_identity::document_canonical_digest(&document).unwrap();
    let head = digest.to_string();
    let version = format!(
        "synthetic-jcs-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    AuthenticatedServiceResolution {
        service_id: service_id.clone(),
        service_kind: "station".into(),
        normalized_did_document: document.try_into().unwrap(),
        method_history_evidence: ResolutionMethodHistoryEvidence::DidWebDocument {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                to_method_history_head: head,
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "web".into(),
                document_digest: digest,
                method_proofs: vec![],
            },
        },
    }
}

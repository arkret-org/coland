//! Exercise service-http-binding §8 at the live router boundary. These tests
//! do not call the authentication handlers directly.
use arkret_wire::{BindingKind, ServiceOperationId as Op};
use coland_storage_postgres::PgPool;
use diesel::sql_types::Jsonb;
use salvo::test::{ResponseExt as _, TestClient};
use serde_json::Value;

use super::*;

/// Compare complete visible rows, including row versions, without printing
/// credential contents on failure. Single-statement reads use one PG cut.
async fn footprint(pool: &PgPool) -> (i64, Value) {
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Snapshot {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        nonces: i64,
        #[diesel(sql_type = Jsonb)]
        rows: Value,
    }
    let domains = [
        "dpop_jti_replays",
        "idempotency_keys",
        "canonical_events",
        "stream_commits",
        "realm_actor_operation_outcomes",
        "realm_actor_creations",
        "realm_actor_current_states",
        "realm_actor_private_signer_facts",
        "applet_authoring_units",
        "applet_authoring_completions",
        "applet_registration_current_states",
        "applet_installations",
        "applet_transactions",
        "device_message_idempotency",
    ];
    let rows = domains.iter().map(|table| format!(
        "(SELECT jsonb_agg(jsonb_build_array(t.xmin::text,to_jsonb(t)) ORDER BY t.ctid) FROM {table} t)"
    )).collect::<Vec<_>>().join(",");
    let snapshot = diesel::sql_query(format!(
        "SELECT (SELECT count(*) FROM federation_signature_nonces) AS nonces, jsonb_build_array({rows}) AS rows"
    )).get_result::<Snapshot>(&mut *pool.get().await.unwrap()).await.unwrap();
    (snapshot.nonces, snapshot.rows)
}

const SESSION: &str = "authorization";
const SERVICE: &str = "source-service-id";
const MANAGED: &str = "arkret-managed-device";
const RETIRED: &str = "arkret-realm-actor-control";
const SIG: &str = "signature";
const INPUT: &str = "signature-input";

#[derive(Clone, Copy, Debug)]
enum Rejection {
    Bare,
    MissingSignature,
    PresignConflict,
}

async fn reject(
    service: &salvo::Service,
    method: &str,
    path: &str,
    headers: &[&'static str],
    rejection: Rejection,
) {
    let url = format!("https://server.test{path}");
    let mut request = match method {
        "GET" => TestClient::get(&url),
        "HEAD" => TestClient::head(&url),
        "POST" => TestClient::post(&url)
            .add_header("content-type", "application/json", true)
            .body("{"),
        "PUT" => TestClient::put(&url),
        "PATCH" => TestClient::patch(&url),
        "DELETE" => TestClient::delete(&url),
        _ => panic!("missing HTTP method in selector matrix: {method}"),
    };
    for &header in headers {
        request = request.add_header(header, "unusable", true);
    }
    let mut res = request.send(service).await;
    let (status, code, reason) = match rejection {
        Rejection::Bare => (StatusCode::UNAUTHORIZED, "unauthenticated", None),
        Rejection::MissingSignature => (
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            Some("http_signature_required"),
        ),
        Rejection::PresignConflict => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("param_invalid"),
        ),
    };
    let case = format!("{method} {path} {headers:?} {rejection:?}");
    assert_eq!(res.status_code, Some(status), "{case}");
    if method == "HEAD" {
        // HEAD carries only the status and metadata, never a Problem body.
        return;
    }
    let problem: arkret_wire::Problem = res.take_json().await.expect("registered HTTP Problem");
    problem.validate().unwrap_or_else(|e| panic!("{case}: {e}"));
    assert_eq!(problem.code(), code, "{case}");
    assert_eq!(
        problem.extensions.get("reason_code"),
        reason.map(Value::from).as_ref(),
        "{case}"
    );
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            problem.recovery_class,
            arkret_wire::RecoveryClass::ReauthenticateOrRecover,
            "{case}"
        );
    }
}

async fn check_route(
    service: &salvo::Service,
    operation: Op,
    method: &str,
    path: &str,
    high_security: bool,
) {
    use Rejection::*;
    // Every registered family must reject retired/unknown groups, any pair
    // of distinct selectors, and proof carriers without a selector.
    for headers in [
        &[RETIRED, SERVICE, SIG, INPUT][..],
        &["x-arkret-unknown", SESSION],
        &[RETIRED],
        &[SESSION, SERVICE],
        &["dpop", MANAGED],
        &[SERVICE, MANAGED],
        &[SESSION, SERVICE, MANAGED, SIG, INPUT],
        &[SIG],
        &[INPUT],
        &[SIG, INPUT],
    ] {
        reject(service, method, path, headers, Bare).await;
    }

    // The SDK owns the generated alternatives. Probe eligibility with a
    // complete header set; derive missing-half expectations independently.
    let mut eligible_count = 0;
    let mut signed_subject = false;
    for selector in [SERVICE, MANAGED, SESSION] {
        let eligible = arkret_server::http_selector::check(
            operation,
            [selector, SIG, INPUT],
            false,
            high_security,
        )
        .is_ok();
        if selector == MANAGED {
            assert_eq!(
                eligible,
                arkret_wire::applet_managed_device_scope_rule(operation).is_some(),
                "{operation}"
            );
        }
        if !eligible {
            reject(service, method, path, &[selector, SIG, INPUT], Bare).await;
            continue;
        }
        eligible_count += 1;
        signed_subject |= selector != SESSION;
        if selector != SESSION
            || (high_security
                && operation.as_str().starts_with(
                    arkret_wire::runtime_contracts::HIGH_SECURITY_SESSION_OPERATION_PREFIX,
                ))
        {
            for headers in [&[selector][..], &[selector, SIG], &[selector, INPUT]] {
                reject(service, method, path, headers, MissingSignature).await;
            }
            if selector == SESSION {
                reject(service, method, path, &[SESSION, "dpop", SIG, INPUT], Bare).await;
            }
        }
    }
    // An unselected, protected operation asks for a signature only if
    // every possible caller belongs to a single, signed Service/Device branch.
    // A destination names the recipient and cannot select a caller.
    if arkret_server::http_selector::check(
        operation,
        std::iter::empty::<&str>(),
        false,
        high_security,
    )
    .is_err()
    {
        let expected = if eligible_count == 1 && signed_subject {
            MissingSignature
        } else {
            Bare
        };
        for headers in [&[][..], &["destination-service-id"]] {
            reject(service, method, path, headers, expected).await;
        }
    }
    let presign = format!("{path}?presign=unusable");
    let blob = matches!(
        operation,
        Op::SelfBlobResourceGetV1 | Op::SelfBlobResourceHeadV1
    );
    reject(
        service,
        method,
        &presign,
        &[SESSION],
        if blob { PresignConflict } else { Bare },
    )
    .await;
    if blob {
        for selector in [MANAGED, SERVICE] {
            reject(service, method, &presign, &[selector], Bare).await;
        }
    }
}

#[tokio::test]
async fn every_mounted_http_binding_rejects_ineligible_selectors_without_writes() {
    use coland_storage_postgres::Db;
    use coland_storage_postgres::test_database::TestDatabase;
    let routes =
        collect_registered_routes(&mount_application_routes(Router::new(), false, true)).unwrap();
    for high_security in [false, true] {
        let lease = TestDatabase::lease().await;
        let pool = lease.pool();
        let mut config = crate::config::AppConfig::test_default();
        config.public_base_url = "https://server.test".to_owned();
        config.seed_demo_data = false;
        config.capture_blob_upload = true;
        config.sovereign_enclave_enabled = high_security;
        config.account_authority_url = Some("https://auth.example/".to_owned());
        let state = AppState::new(config, Db { pool: pool.clone() });
        lease.bind_device_inventory_station(state.service_id());
        let service = crate::service_with_rate_limiter_config(
            state.clone(),
            RateLimiterConfig {
                max_request_count: 20_000,
                auth_max_requests: 20_000,
                api_max_requests: 20_000,
                probe_max_requests: 20_000,
                ..Default::default()
            },
        );
        let before = footprint(&pool).await;
        let mut tested = std::collections::BTreeSet::new();
        let mut tus = std::collections::BTreeSet::new();
        for (template, methods) in &routes {
            // Upgrade is a WebSocket handshake; its channel authentication
            // has no HTTP operation selector. No conformance hooks are mounted.
            if !template.starts_with("/_arkret/") || template == "/_arkret/ws" {
                continue;
            }
            let path = template
                .split('/')
                .map(|part| {
                    if part.starts_with('{') && part.ends_with('}') {
                        "probe"
                    } else {
                        part
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            for name in methods {
                let method = name.to_ascii_uppercase();
                let (op, binding) = if is_tus_operation_path(&method, &path) {
                    tus.insert(method.clone());
                    (Op::SelfBlobCommandUploadV1, BindingKind::Tus)
                } else {
                    let op = Op::from_http_request(&method, &path).unwrap_or_else(|| {
                        panic!("unbound registered HTTP route {method} {template}")
                    });
                    tested.insert(op.as_str());
                    (op, BindingKind::HttpJson)
                };
                assert!(
                    locally_advertises(&state, op, binding),
                    "{method} {template}"
                );
                Box::pin(check_route(&service, op, &method, &path, high_security)).await;
                assert!(
                    before == footprint(&pool).await,
                    "refusal persisted state at {method} {template}"
                );
            }
        }
        assert_eq!(
            tus,
            ["POST", "HEAD", "PATCH", "DELETE"]
                .into_iter()
                .map(String::from)
                .collect::<std::collections::BTreeSet<_>>()
        );
        for op in [
            Op::EdgeCaptureBlobCommandUploadV1,
            Op::SelfRealmActorMaterialReadResolveV1,
            Op::ServerReadDescribeV1,
        ] {
            assert!(tested.contains(op.as_str()), "{op}");
        }
        eprintln!(
            "Coland HTTP selector coverage: {} operations + {} TUS methods, high_security={high_security}",
            tested.len(),
            tus.len()
        );
    }
}

/// A valid transport signature selects its actual Service, not the managing
/// service of an arbitrary Realm actor. The very same signed request must
/// survive selector rejection and consume its nonce only after verification.
#[tokio::test]
async fn private_material_selector_rejection_preserves_the_nonce_and_inner_gate() {
    use arkret_signatures::http_signature::{
        HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
    };
    let (state, pool) = crate::routing::webvh_test_station_with_pool();
    let discussion = Box::pin(
        coland_storage_postgres::test_fixtures::ordinary_realm::open_discussion_for_station(
            &pool,
            "material-selector",
            &state.service_core_id(),
            &state.service_did(),
        ),
    )
    .await;
    let realm = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .unwrap();
    let creation =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x38; 32]);
    let actor_id =
        arkret_wire::ActorId::realm(arkret_wire::RealmActorId::from_creation(realm, &creation));
    let request = arkret_models_applet::RealmActorMaterialRequestBody::Current {
        selector: arkret_wire::CurrentSelector::RealmActorState {
            actor_id: actor_id.clone(),
        },
        request_nonce: arkret_canonical::base64url_encode([0x14; 32]),
        actor_id,
    };
    request.validate().unwrap();
    let body = arkret_canonical::canonical_json_bytes(&request).unwrap();
    let path = Op::SelfRealmActorMaterialReadResolveV1
        .descriptor()
        .http_path;
    let target = format!(
        "{}{path}",
        state.config().public_base_url.trim_end_matches('/')
    );
    let uri: salvo::http::uri::Uri = target.parse().unwrap();
    let digest = crate::http_signature::rfc9530_content_digest(&body);
    let source = state.service_id().as_str();
    let parts = SignedRequestParts {
        method: "POST".into(),
        target_uri: target.clone(),
        path: path.into(),
        authority: uri.authority().unwrap().as_str().to_owned(),
        body_digest: Some(digest.clone()),
        headers: [
            ("source-service-id", source),
            ("destination-service-id", source),
            ("content-type", "application/json"),
            ("content-digest", digest.as_str()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    };
    let signed = sign_http_message_for_scenario(
        &parts,
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest"],
        "sig1",
        state
            .service_verification_method("station-signing")
            .unwrap()
            .as_str(),
        arkret_canonical::Timestamp::now().as_second(),
        state.station_signing_key().as_ref(),
    )
    .unwrap();
    let message = |missing: Option<&str>| {
        let mut builder = TestClient::post(&target).body(body.clone());
        for (name, value) in &parts.headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap();
            builder = builder.add_header(name, value.as_str(), true);
        }
        for (name, value) in [
            (SIG, &signed.signature_header),
            (INPUT, &signed.signature_input_header),
        ] {
            if missing != Some(name) {
                builder = builder.add_header(name, value.as_str(), true);
            }
        }
        builder
    };
    let service = crate::service(state);
    let (nonces, before) = footprint(&pool).await;
    for extra in [RETIRED, "x-arkret-unknown", SESSION, MANAGED] {
        let mut response = message(None)
            .add_header(extra, "retired", true)
            .send(&service)
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "{extra}"
        );
        let problem: arkret_wire::Problem = response.take_json().await.unwrap();
        problem.validate().unwrap();
        assert_eq!(problem.code(), "unauthenticated");
        assert!(!problem.extensions.contains_key("reason_code"));
    }
    for omitted in [SIG, INPUT] {
        let mut response = message(Some(omitted)).send(&service).await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "{omitted}"
        );
        let problem: arkret_wire::Problem = response.take_json().await.unwrap();
        problem.validate().unwrap();
        assert_eq!(problem.code(), "unauthenticated");
        assert_eq!(problem.diagnostic_code(), "http_signature_required");
    }
    // The group and both signature fields are present. A mismatched
    // content digest must fail verification before the nonce is claimed.
    let mut wrong = message(None)
        .add_header(
            "content-digest",
            crate::http_signature::rfc9530_content_digest(b"{}"),
            true,
        )
        .send(&service)
        .await;
    assert_eq!(wrong.status_code, Some(StatusCode::UNAUTHORIZED));
    let problem: arkret_wire::Problem = wrong.take_json().await.unwrap();
    problem.validate().unwrap();
    assert_eq!(problem.code(), "signature_invalid");
    assert_eq!(problem.diagnostic_code(), "http_signature_invalid");
    let (unchanged, rows) = footprint(&pool).await;
    assert_eq!(unchanged, nonces);
    assert!(rows == before);
    // The Realm exists but has no matching actor or current manager. The
    // transport nonce now exists; no private material or authoring effect does.
    let response = message(None).send(&service).await;
    assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
    let (claimed, rows) = footprint(&pool).await;
    assert_eq!(claimed, nonces + 1);
    assert!(rows == before);
    let mut replay = message(None).send(&service).await;
    assert_eq!(replay.status_code, Some(StatusCode::UNAUTHORIZED));
    let problem: arkret_wire::Problem = replay.take_json().await.unwrap();
    problem.validate().unwrap();
    assert_eq!(problem.diagnostic_code(), "http_signature_invalid");
    let (replayed, rows) = footprint(&pool).await;
    assert_eq!(replayed, claimed);
    assert!(rows == before);
}

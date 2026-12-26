//! Exercise discovery through the production router with a prefixed authority.
use coland_test_support::AppStateTestExt as _;
use salvo::test::{ResponseExt, TestClient};

#[test]
fn describe_keeps_authority_paths_and_advertises_a_valid_origin() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut config = coland_test_support::app_config();
                    config.account_authority_url = Some("https://station.example/auth/".to_owned());
                    let app = coland_http::service(coland_test_support::app_state(config));
                    let mut response =
                        TestClient::get("http://server/_arkret/describe?service_kind=station")
                            .send(&app)
                            .await;
                    assert_eq!(response.status_code, Some(salvo::http::StatusCode::OK));
                    let description: serde_json::Value = response.take_json().await.unwrap();
                    let auth = &description["authentication_metadata"];
                    assert_eq!(
                        auth["account_authority"]["origin"],
                        "https://station.example"
                    );
                    assert_eq!(
                        auth["account_authority"]["gate_account_base_url"],
                        "https://station.example/auth/_arkret/gate/account"
                    );
                    assert_eq!(
                        auth["methods"][0]["issuer_uri"],
                        "https://station.example/auth/"
                    );
                    for prefix in ["self", "gate/account"] {
                        let url = format!(
                            "http://server/_arkret/{prefix}/endpoint-reconfirmations/exchange"
                        );
                        let response = TestClient::post(url)
                            .json(&serde_json::json!({}))
                            .send(&app)
                            .await;
                        assert_eq!(
                            response.status_code,
                            Some(salvo::http::StatusCode::NOT_FOUND)
                        );
                    }
                    let invalid = TestClient::post(
                        "http://server/_arkret/gate/station/endpoint-reconfirmations/exchange",
                    )
                    .json(&serde_json::json!({}))
                    .send(&app)
                    .await;
                    assert!(matches!(
                        invalid.status_code,
                        Some(
                            salvo::http::StatusCode::BAD_REQUEST
                                | salvo::http::StatusCode::UNPROCESSABLE_ENTITY
                        )
                    ));
                });
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn prefixed_authority_genesis_admits_its_origin_and_rejects_substituted_origins() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut config = coland_test_support::app_config();
                    config.account_authority_url = Some("https://principal.example/auth/".to_owned());
                    config.trust_domain = arkret_wire::TrustDomainId::new("ak:trust_domain:example.net").unwrap();
                    config.register_test_internal_authority_channel("prefix-test-credential");
                    let state = coland_test_support::app_state(config.clone());
                    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
                    let fixture = coland_test_support::pcr_genesis::PcrGenesisFixture::new_with(
                        state.service_did(),
                        coland_test_support::device_authorization_history::DeviceHistoryFixtureOptions {
                            local_id: format!("prefix-{}", uuid::Uuid::now_v7().simple()),
                            created_at: now,
                            founding_not_before: now,
                            ..Default::default()
                        },
                    );
                    let persistence = state.test_persistence();
                    let request = &fixture.unit.submission;
                    let app = coland_http::service(state.clone());
                    let endpoint = "http://server/_coland/account-authority/principal-genesis/admit";

                    // Keep the proof and founding policy internally consistent when
                    // exercising the deployment's independent trust-domain check.
                    config.trust_domain = arkret_wire::TrustDomainId::new("ak:trust_domain:other.example").unwrap();
                    let other_domain = coland_http::service(
                        coland_test_support::app_state_with_persistence(config, persistence.clone()).await,
                    );
                    for origin in [Some("http://principal.example"), Some("https://other.example"), Some("https://principal.example:8443"), None] {
                        let mut substituted = request.clone();
                        let target = if let Some(origin) = origin {
                            substituted.identity_creation_control_proof.as_mut().unwrap().origin = arkret_wire::WebOrigin::new(origin).unwrap();
                            &app
                        } else {
                            &other_domain
                        };
                        let body = arkret_canonical::canonical_json_bytes(&substituted).unwrap();
                        let mut response = TestClient::post(endpoint)
                            .add_header("Authorization", "Bearer prefix-test-credential", true)
                            .add_header("Idempotency-Key", request.idempotency_key.as_str(), true)
                            .add_header("Content-Type", "application/json", true)
                            .body(body.clone())
                            .send(target)
                            .await;
                        let status = response.status_code;
                        let problem = response.take_string().await.unwrap();
                        assert_eq!(status, Some(salvo::http::StatusCode::CONFLICT), "{problem}");
                        assert!(problem.contains("cross_domain_replay_rejected"), "{problem}");
                        assert!(persistence.authority_commits().pcr_genesis_replay(&substituted, &body).await.unwrap().is_none());
                    }

                    for field in ["account_subject", "identity_creation_lease_handle", "lease_fence", "initial_session", "audience_id", "trust_domain", "branch"] {
                        let mut altered = serde_json::to_value(request).unwrap();
                        match field {
                            "account_subject" => altered[field] = serde_json::json!(request.control_key_digest),
                            "identity_creation_lease_handle" => altered[field] = serde_json::json!("wrong-lease"),
                            "lease_fence" => altered[field] = serde_json::json!(2),
                            "initial_session" => altered[field]["audience_id"] = serde_json::json!("ak:did_core:web:other.example"),
                            "audience_id" => altered["identity_creation_control_proof"][field] = serde_json::json!("ak:did_core:web:other.example"),
                            "trust_domain" => altered["identity_creation_control_proof"][field] = serde_json::json!("ak:trust_domain:other.example"),
                            _ => altered["registration_did_evidence"]["validated_at"] = serde_json::json!(now),
                        }
                        let mut response = TestClient::post(endpoint)
                            .add_header("Authorization", "Bearer prefix-test-credential", true)
                            .add_header("Idempotency-Key", request.idempotency_key.as_str(), true)
                            .add_header("Content-Type", "application/json", true)
                            .body(arkret_canonical::canonical_json_bytes(&altered).unwrap())
                            .send(&app)
                            .await;
                        let status = response.status_code;
                        let problem = response.take_string().await.unwrap();
                        assert_eq!(status, Some(salvo::http::StatusCode::UNPROCESSABLE_ENTITY), "{field}: {problem}");
                        assert!(problem.contains("schema_violation"), "{field}: {problem}");
                    }

                    let operation = serde_json::to_value(&fixture.history.inception.operation).unwrap();
                    persistence.webvh().append_log_event(coland_storage::WebvhLogRecord {
                        event_digest: arkret_canonical::canonical_sha256(&operation).unwrap(),
                        did: fixture.history.did.to_string(),
                        sequence: fixture.history.inception.sequence.unwrap_or(1),
                        operation,
                        created_at: fixture.history.events[0].created_at,
                    }).await.unwrap();
                    let mut response = TestClient::post(endpoint)
                        .add_header("Authorization", "Bearer prefix-test-credential", true)
                        .add_header("Idempotency-Key", request.idempotency_key.as_str(), true)
                        .add_header("Content-Type", "application/json", true)
                        .body(arkret_canonical::canonical_json_bytes(request).unwrap())
                        .send(&app)
                        .await;
                    let status = response.status_code;
                    let body = response.take_string().await.unwrap();
                    assert_eq!(status, Some(salvo::http::StatusCode::OK), "{body}");
                    let outcome: arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody = serde_json::from_str(&body).unwrap();
                    outcome.validate_against(request).unwrap();

                    for (key, change_bytes, expected) in [
                        (request.idempotency_key.as_str(), false, None),
                        (request.idempotency_key.as_str(), true, Some("duplicate_conflict")),
                        ("wrong-key", false, Some("cross_domain_replay_rejected")),
                    ] {
                        let mut retry = request.clone();
                        if change_bytes {
                            // Change a valid frozen fact. Trailing whitespace would be
                            // rejected by canonical JSON decoding before replay lookup.
                            let evidence = &request.registration_did_evidence;
                            retry.registration_did_evidence = evidence.draft()
                                .accept(evidence.accepted_at().unwrap() + jiff::SignedDuration::from_secs(1))
                                .unwrap();
                        }
                        let bytes = arkret_canonical::canonical_json_bytes(&retry).unwrap();
                        let mut response = TestClient::post(endpoint)
                            .add_header("Authorization", "Bearer prefix-test-credential", true)
                            .add_header("Idempotency-Key", key, true)
                            .add_header("Content-Type", "application/json", true)
                            .body(bytes)
                            .send(&app)
                            .await;
                        let status = response.status_code;
                        let result = response.take_string().await.unwrap();
                        if let Some(code) = expected {
                            assert_eq!(status, Some(salvo::http::StatusCode::CONFLICT), "{result}");
                            assert!(result.contains(code), "{result}");
                        } else {
                            assert_eq!(status, Some(salvo::http::StatusCode::OK), "{result}");
                            assert_eq!(serde_json::from_str::<serde_json::Value>(&result).unwrap(), serde_json::to_value(&outcome).unwrap());
                        }
                    }
                });
        })
        .unwrap()
        .join()
        .unwrap();
}

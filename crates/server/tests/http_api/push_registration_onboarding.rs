//! Integration tests — Station push registration against a Gateway URL the
//! deployment has not onboarded (`push-notifications.md` §3.1–§3.3).
//!
//! A bare `push_gateway_url` never establishes trust: the Station fails closed
//! with the operation's registered `push_gateway_unreachable`, installs no
//! route or handoff intent, and unregistration of the same device stays the
//! idempotent 204.

use arkret_canonical::canonical_json_bytes;
use arkret_push::models_push::{PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
use arkret_wire::ServiceOperationId;
use coland_storage::PushRegistrationHandoffRouteLocator;
use coland_test_support::pcr_genesis::PcrGenesisFixture;

#[path = "../support/holder_grant.rs"]
mod holder_grant;

use super::common::*;

#[test]
fn register_with_not_onboarded_gateway_fails_closed_without_writes() {
    run_on_test_runtime(
        "register_with_not_onboarded_gateway_fails_closed_without_writes",
        register_with_not_onboarded_gateway_fails_closed_without_writes_body,
    );
}

async fn register_with_not_onboarded_gateway_fails_closed_without_writes_body() {
    let mut config = test_config();
    let service_did = coland_test_support::fixture_service_identity(&config)
        .identity()
        .unwrap()
        .did
        .clone();
    let fixture = PcrGenesisFixture::new(service_did);
    let device_id = fixture.history.founding_device_id.clone();
    let (token, holder_key) = holder_grant::configure_grant(
        &mut config,
        &fixture,
        &[
            ServiceOperationId::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1,
            ServiceOperationId::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_UNREGISTER_V1,
        ],
        format!("org.arkret.coauth.browser_session:{}", uuid::Uuid::now_v7()),
    )
    .await;
    let public_base_url = config.public_base_url.clone();
    let state = coland_test_support::app_state(config);
    holder_grant::admit_local_holder(&state, &fixture).await;
    let service = app_from_state(state.clone());
    let signed_post = |action: &str, body: Vec<u8>| {
        let path = format!("/_arkret/edge/push/device-registrations/{action}");
        let htu = format!("{}{path}", public_base_url.trim_end_matches('/'));
        let proof = build_dpop_proof(
            &DpopProofRequest::new("POST", htu).access_token(token.clone()),
            &holder_key,
        )
        .unwrap();
        TestClient::post(format!("http://server{path}"))
            .add_header("authorization", format!("DPoP {token}"), true)
            .add_header("dpop", proof.header_value, true)
            .add_header("content-type", "application/json", true)
            .body(body)
    };

    let intent: PushRegisterDeviceIntent = serde_json::from_value(serde_json::json!({
        "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
        "push_gateway_url": "https://push.example",
        "push_key": "opaque-provider-token",
        "platform": "desktop",
        "app_id": "inkson"
    }))
    .unwrap();
    let gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push.example").unwrap();
    let route = intent.push_route(&gateway).unwrap();
    let event = fixture.history.event(
        arkret_wire::EventKind::DevicePushRoute,
        serde_json::json!({
            "account_id": fixture.history.account,
            "device_id": device_id,
            "expected_server_revision": "0",
            "push_gateway_id": gateway,
            "push_route": route,
            "registration_intent_digest": intent.registration_intent_digest().unwrap(),
            "encryption_key": arkret_canonical::base64url_encode([7_u8; 32]),
            "capabilities": ["blind_wakeup"]
        }),
    );
    let request = intent.with_event(event);
    assert_eq!(request.expected_response_revision().unwrap(), 1);
    for (field, value) in [
        ("device_id", device_id.as_str()),
        ("display_name", "legacy name"),
    ] {
        let mut legacy = serde_json::to_value(&request).unwrap();
        legacy[field] = serde_json::json!(value);
        let mut response = signed_post("register", canonical_json_bytes(&legacy).unwrap())
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
        let body: Value = response.take_json().await.expect("problem JSON");
        assert_eq!(problem_code(&body), "schema_violation");
        assert!(!body.to_string().contains("opaque-provider-token"));
    }
    for attempt in ["first", "retry"] {
        let mut response = signed_post("register", canonical_json_bytes(&request).unwrap())
            .send(&service)
            .await;
        let status = response.status_code;
        let body: Value = response.take_json().await.expect("problem JSON");
        assert_eq!(
            status,
            Some(StatusCode::SERVICE_UNAVAILABLE),
            "{attempt} registration: {body}"
        );
        let problem: arkret_wire::Problem = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(problem.status, StatusCode::SERVICE_UNAVAILABLE.as_u16());
        assert_eq!(
            problem.error_code(),
            Some(arkret_wire::ErrorCode::TemporarilyUnavailable)
        );
        assert_eq!(
            problem.diagnostic_code(),
            arkret_wire::ReasonCode::PUSH_GATEWAY_UNREACHABLE
        );
        assert_eq!(body["recovery_class"], "retry_exact_backoff");
        assert!(
            !body.to_string().contains("opaque-provider-token"),
            "a refused registration must not echo the provider route: {body}"
        );
    }

    assert!(
        state
            .test_persistence()
            .push_devices()
            .snapshot_all()
            .await
            .unwrap()
            .is_empty(),
        "a non-onboarded Gateway must not install a local route"
    );

    let locator = PushRegistrationHandoffRouteLocator {
        account_id: fixture.history.account.clone(),
        device_id: device_id.clone(),
        push_route: route.clone(),
        destination_gateway_id: gateway,
    };
    assert!(
        state
            .test_persistence()
            .push_registration_handoffs()
            .lookup_local_route_intent(&state.service_core_id(), &locator)
            .await
            .unwrap()
            .is_none(),
        "a refused route must not leave a handoff intent"
    );

    let intent: PushUnregisterDeviceIntent = serde_json::from_value(serde_json::json!({
        "push_registration_handle":"registration-never-installed"
    }))
    .unwrap();
    let event = fixture.history.event(
        arkret_wire::EventKind::DevicePushRoute,
        serde_json::json!({
            "account_id":fixture.history.account,"device_id":device_id,"expected_server_revision":"0",
            "push_route":route,"revoked":true,
            "registration_intent_digest":intent.registration_intent_digest().unwrap()
        }),
    );
    let request = intent.with_event(event);
    request.validate().unwrap();
    for attempt in ["first", "repeated"] {
        let unregistered = signed_post("unregister", canonical_json_bytes(&request).unwrap())
            .send(&service)
            .await;
        assert_eq!(
            unregistered.status_code,
            Some(StatusCode::NO_CONTENT),
            "{attempt} unregistration of a never-installed route is idempotent"
        );
    }
}

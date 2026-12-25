//! Integration tests — Station push registration against a Gateway URL the
//! deployment has not onboarded (`push-notifications.md` §3.1–§3.3).
//!
//! A bare `push_gateway_url` never establishes trust: the Station fails closed
//! with the operation's registered `push_gateway_unreachable`, installs no
//! route or handoff intent, and unregistration of the same device stays the
//! idempotent 204.

use coland_test_support::pcr_genesis::PcrGenesisFixture;

use super::common::*;

#[test]
fn register_with_not_onboarded_gateway_fails_closed_without_writes() {
    run_on_test_runtime(
        "register_with_not_onboarded_gateway_fails_closed_without_writes",
        register_with_not_onboarded_gateway_fails_closed_without_writes_body,
    );
}

async fn register_with_not_onboarded_gateway_fails_closed_without_writes_body() {
    let state = coland_test_support::app_state(test_config());
    let fixture = PcrGenesisFixture::new(state.service_did());
    fixture
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(&state).as_ref())
        .await
        .expect("accepted PCR genesis");
    let device_id = fixture.history.founding_device_id.clone();
    let token = dev_token_for_device(
        state.clone(),
        fixture.history.did.as_str(),
        device_id.as_str(),
        "PCR device",
    )
    .await;
    let service = app_from_state(state.clone());

    use arkret_push::models_push::{PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
    let intent:PushRegisterDeviceIntent=serde_json::from_value(serde_json::json!({
        "request_id":"ak:request:01964137-0000-7000-8000-000000000001",
        "push_gateway_url":"https://push.example","push_key":"opaque-provider-token","platform":"desktop","app_id":"inkson"
    })).unwrap();
    let gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push.example").unwrap();
    let route = intent.push_route(&gateway).unwrap();
    let event=fixture.history.event(arkret_wire::EventKind::DevicePushRoute,serde_json::json!({
        "account_id":fixture.history.account,"device_id":device_id,"expected_server_revision":"0",
        "push_gateway_id":gateway,"push_route":route,
        "registration_intent_digest":intent.registration_intent_digest().unwrap(),
        "encryption_key":arkret_canonical::base64url_encode([7_u8;32]),"capabilities":["blind_wakeup"]
    }));
    let request = intent.with_event(event);
    assert_eq!(request.expected_response_revision().unwrap(), 1);
    for (field, value) in [
        ("device_id", device_id.as_str()),
        ("display_name", "legacy name"),
    ] {
        let mut legacy = serde_json::to_value(&request).unwrap();
        legacy[field] = serde_json::json!(value);
        let mut response =
            TestClient::post("http://server/_arkret/edge/push/device-registrations/register")
                .add_header("authorization", format!("Bearer {token}"), true)
                .json(&legacy)
                .send(&service)
                .await;
        assert_eq!(response.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
        let body: Value = response.take_json().await.expect("problem JSON");
        assert_eq!(problem_code(&body), "schema_violation");
        assert!(!body.to_string().contains("opaque-provider-token"));
    }
    for attempt in ["first", "retry"] {
        let mut response =
            TestClient::post("http://server/_arkret/edge/push/device-registrations/register")
                .add_header("authorization", format!("Bearer {token}"), true)
                .json(&request)
                .send(&service)
                .await;
        let status = response.status_code;
        let body: Value = response.take_json().await.expect("problem JSON");
        assert_eq!(
            status,
            Some(StatusCode::SERVICE_UNAVAILABLE),
            "{attempt} registration: {body}"
        );
        assert_eq!(problem_code(&body), "push_gateway_unreachable", "{body}");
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
        let unregistered =
            TestClient::post("http://server/_arkret/edge/push/device-registrations/unregister")
                .add_header("authorization", format!("Bearer {token}"), true)
                .json(&request)
                .send(&service)
                .await;
        assert_eq!(
            unregistered.status_code,
            Some(StatusCode::NO_CONTENT),
            "{attempt} unregistration of a never-installed route is idempotent"
        );
    }
}

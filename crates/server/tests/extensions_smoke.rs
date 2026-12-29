//! Extension protocol describe and signature-order smoke tests.

use coland_http::config::AppConfig;
use coland_http::service;
use salvo::http::StatusCode;
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};

fn test_config() -> AppConfig {
    AppConfig {
        development_mode: true,
        seed_demo_data: true,
        ..coland_test_support::app_config()
    }
}

#[tokio::test]
async fn applet_protocol_describe_smoke() {
    let state = coland_test_support::app_state(test_config());
    let destination = state.service_id().clone();
    let app = service(state);

    let ping_url = "http://server/_arkret/edge/applets/ping";
    let unsigned = TestClient::get(ping_url).send(&app).await;
    assert_eq!(unsigned.status_code, Some(StatusCode::UNAUTHORIZED));
    let forged = TestClient::get(ping_url)
        .add_header("source-service-id", "ak:did_core:web:fake.example", true)
        .add_header("destination-service-id", destination, true)
        .add_header("signature", "sig1=:AAAA:", true)
        .add_header("signature-input", "sig1=()", true)
        .send(&app)
        .await;
    assert_eq!(forged.status_code, Some(StatusCode::UNAUTHORIZED));

    let describe: arkret_models_discovery::ServiceDescribe =
        TestClient::get("http://server/_arkret/edge/applets/describe")
            .send(&app)
            .await
            .take_json()
            .await
            .unwrap();
    describe
        .validate()
        .expect("Applet describe must be the canonical ServiceDescribe");
    assert_eq!(
        describe.protocol_version.as_str(),
        arkret_wire::PROTOCOL_VERSION
    );
    for operation_id in [
        arkret_wire::ServiceOperationId::EDGE_APPLET_READ_PING_V1,
        arkret_wire::ServiceOperationId::EDGE_APPLET_READ_DESCRIBE_V1,
        arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
        arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_INSTALL_V1,
    ] {
        assert!(
            describe.supports_operation(
                arkret_wire::ServiceOperationId::from_wire(operation_id)
                    .expect("fixture operation must be registered")
            ),
            "Applet describe must advertise {operation_id}"
        );
    }
}

#[tokio::test]
async fn applet_transaction_requires_signature_before_typed_body_validation() {
    let state = coland_test_support::app_state(test_config());
    let app = service(state);
    let mut response = TestClient::post("http://server/_arkret/edge/applets/transactions")
        .add_header("Authorization", "Bearer bearer-only", true)
        .add_header("Idempotency-Key", "missing-signature-order", true)
        .json(&json!({
            "source_id": "not-a-did",
            "events": "not-an-array"
        }))
        .send(&app)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::UNAUTHORIZED);
    let error: Value = response.take_json().await.unwrap();
    assert_eq!(
        error["type"],
        json!("https://arkret.org/problems/unauthenticated")
    );
}

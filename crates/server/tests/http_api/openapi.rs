use serde_json::json;

use super::common::*;

/// The served OpenAPI document is generated from the live salvo router via
/// salvo-oapi (`OpenApi::merge_router`), not from any embedded/static
/// artifact. Typed JSON routes are annotated `#[endpoint]`; the remaining
/// transport-specialized handlers are intentionally outside the ordinary
/// generated operation surface.
#[test]
fn served_openapi_is_generated_from_the_router() {
    run_on_test_runtime(
        "served_openapi_is_generated_from_the_router",
        served_openapi_is_generated_from_the_router_body,
    );
}

async fn served_openapi_is_generated_from_the_router_body() {
    let spec: Value = TestClient::get("http://server/.well-known/arkret/openapi.json")
        .send(&app())
        .await
        .take_json()
        .await
        .unwrap();

    assert_eq!(spec["openapi"], "3.2.0");
    assert_eq!(spec["info"]["title"], "Arkret Service API");
    assert_eq!(
        spec["x-arkret-artifacts"]["openapi_source"],
        "salvo-oapi::OpenApi::merge_router"
    );
    assert_eq!(
        spec["x-arkret-artifacts"]["registered_route_source"],
        "salvo::routing::FilterInfo"
    );
    assert!(
        spec["paths"].is_object(),
        "generated document must expose a paths object"
    );
    assert_required_migrated_operations(&spec);
    assert_event_read_query_bindings(&spec);
    assert_exact_operations_have_no_selector_header(&spec);
    assert_operation_ids_are_unique(&spec);
    assert_component_refs_resolve(&spec, &spec);
    assert_session_grant_security(&spec);
    assert_blob_download_contract(&spec);
    assert_eq!(
        spec["paths"]["/_arkret/self/invites/dispatch"]["post"]["x-arkret-idempotency-carrier"],
        json!({"kind": "body", "json_pointer": "/idempotency_key"})
    );
}

fn assert_blob_download_contract(root: &Value) {
    let blob_path = &root["paths"]["/_arkret/self/blob/get"];
    let get = blob_path["get"]["responses"].as_object().unwrap();
    assert!(get["200"]["content"]["application/octet-stream"].is_object());
    assert!(get["206"]["content"]["application/octet-stream"].is_object());
    assert_eq!(get["206"]["headers"]["Content-Range"]["required"], true);
    assert!(get["404"]["content"]["application/problem+json"].is_object());
    let head = blob_path["head"]["responses"].as_object().unwrap();
    for responses in [get, head] {
        assert!(responses.keys().all(|status| !status.starts_with('3')));
        assert!(
            responses
                .values()
                .all(|response| response["headers"].get("Location").is_none())
        );
    }
    assert!(
        head.values()
            .all(|response| response.get("content").is_none())
    );
    assert_eq!(
        head["200"]["headers"]["Content-Disposition"]["required"],
        true
    );
    assert!(head["404"].get("headers").is_none());
    assert!(head["429"]["headers"].get("Retry-After").is_some());
}

fn assert_session_grant_security(root: &Value) {
    assert_eq!(
        root["components"]["securitySchemes"]["SessionGrantAuth"],
        json!({ "type": "http", "scheme": "DPoP" })
    );
    assert_eq!(
        root["components"]["securitySchemes"]["DpopProof"],
        json!({ "type": "apiKey", "in": "header", "name": "DPoP" })
    );
    assert!(
        root["components"]["securitySchemes"]
            .get("bearer_session")
            .is_none()
    );
    let mut session_operation_count = 0;
    for path in root["paths"].as_object().expect("paths").values() {
        for operation in path.as_object().expect("path item").values() {
            for requirement in operation["security"].as_array().into_iter().flatten() {
                if requirement.get("SessionGrantAuth").is_some() {
                    assert_eq!(requirement["DpopProof"], json!([]));
                    session_operation_count += 1;
                }
                assert!(requirement.get("bearer_session").is_none());
            }
        }
    }
    assert!(session_operation_count > 0);
}

fn assert_exact_operations_have_no_selector_header(root: &Value) {
    let operation = &root["paths"]["/_arkret/describe"]["get"];
    assert_eq!(operation["operationId"], "ak.server.read.describe.v1");
    assert!(
        operation["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|parameter| parameter["name"] != "Arkret-Operation")
    );
}

#[test]
fn served_openapi_yaml_renders() {
    run_on_test_runtime(
        "served_openapi_yaml_renders",
        served_openapi_yaml_renders_body,
    );
}

async fn served_openapi_yaml_renders_body() {
    let response = TestClient::get("http://server/.well-known/arkret/openapi.yaml")
        .send(&app())
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let content_type = response
        .headers()
        .get(salvo::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("application/yaml"),
        "unexpected content type: {content_type}"
    );
}

fn assert_component_refs_resolve(root: &Value, value: &Value) {
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str)
                && let Some(pointer) = reference.strip_prefix('#')
                && pointer.starts_with("/components/")
            {
                assert!(
                    root.pointer(pointer).is_some(),
                    "unresolved OpenAPI component reference: {reference}"
                );
            }
            for child in object.values() {
                assert_component_refs_resolve(root, child);
            }
        }
        Value::Array(array) => {
            for child in array {
                assert_component_refs_resolve(root, child);
            }
        }
        _ => {}
    }
}

fn assert_required_migrated_operations(root: &Value) {
    let operation_ids = operation_ids(root);
    for expected in [
        "org.arkret.coland.system.health",
        "ak.server.read.describe.v1",
        "ak.self.realm_state_snapshot.read.manifest_head.v1",
        "ak.self.blob.command.presign.v1",
        "org.arkret.coland.interop.mimi.protocol_directory",
        "org.arkret.coland.well_known.arkret",
    ] {
        assert!(
            operation_ids.contains(&expected),
            "migrated operation is absent from generated OpenAPI: {expected}"
        );
    }
}

fn assert_event_read_query_bindings(root: &Value) {
    {
        let (path, operation_id) = (
            "/_arkret/peer/mls/group-state-material",
            "ak.peer.mls.read.group_state_material.v1",
        );
        let operation = &root["paths"][path]["post"];
        assert_eq!(operation["operationId"], operation_id);
        assert!(
            operation["requestBody"]["content"]["application/json"].is_object(),
            "peer MLS POST binding {operation_id} must expose JSON content"
        );
    }
}

fn assert_operation_ids_are_unique(root: &Value) {
    let mut seen = std::collections::BTreeSet::new();
    for operation_id in operation_ids(root) {
        assert!(
            seen.insert(operation_id),
            "duplicate generated OpenAPI operationId: {operation_id}"
        );
    }
}

fn operation_ids(root: &Value) -> Vec<&str> {
    const METHODS: &[&str] = &[
        "get", "head", "post", "put", "patch", "delete", "options", "query", "trace",
    ];
    root["paths"]
        .as_object()
        .into_iter()
        .flat_map(|paths| paths.values())
        .filter_map(Value::as_object)
        .flat_map(|path_item| {
            path_item
                .iter()
                .filter(|(method, _)| METHODS.contains(&method.as_str()))
                .filter_map(|(_, operation)| operation["operationId"].as_str())
        })
        .collect()
}

/// A path that exists only in the canonical spec artifact (never registered as
/// a live route) must be treated as unknown by the 404/405 disambiguator,
/// which is now driven by the router walk rather than the OpenAPI document.
#[test]
fn artifact_only_path_is_not_treated_as_a_registered_route() {
    run_on_test_runtime(
        "artifact_only_path_is_not_treated_as_a_registered_route",
        artifact_only_path_is_not_treated_as_a_registered_route_body,
    );
}

async fn artifact_only_path_is_not_treated_as_a_registered_route_body() {
    let response: Value = TestClient::post("http://server/_arkret/gate/account/session-grants")
        .send(&app())
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(response["status"], 404);
    assert_eq!(
        response["type"],
        "https://arkret.org/problems/unrecognized_endpoint"
    );
}

/// Framework-level 404 and 405 responses carry the Arkret problem envelope.
#[test]
fn framework_errors_use_problem_details() {
    run_on_test_runtime(
        "framework_errors_use_problem_details",
        framework_errors_use_problem_details_body,
    );
}

async fn framework_errors_use_problem_details_body() {
    let not_found: Value = TestClient::get("http://server/_arkret/self/missing")
        .send(&app())
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(problem_code(&not_found), "unrecognized_endpoint");

    let method_not_allowed: Value = TestClient::post("http://server/_arkret/describe")
        .send(&app())
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(problem_code(&method_not_allowed), "method_not_allowed");
}

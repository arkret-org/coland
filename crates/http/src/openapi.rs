use std::sync::Arc;

use salvo::oapi::{Components, OpenApi, OpenApiVersion, ToSchema};
use salvo::prelude::*;
use serde_json::{Value, json};

use crate::route_dispatch::RegisteredRoutes;
#[cfg(test)]
use crate::route_dispatch::collect_registered_routes;

#[derive(Clone)]
pub(crate) struct ArkretOpenApiDoc(pub Arc<Value>);

/// Build the optional documentation from the exact application router. Route
/// authorization and error dispatch have already been initialized separately.
pub(crate) fn arkret_openapi_doc(
    router: &Router,
    registered_routes: &RegisteredRoutes,
    artifact_registry_summary: Value,
) -> Value {
    let generated = OpenApi::new("Arkret Service API", env!("CARGO_PKG_VERSION"))
        .openapi_version(OpenApiVersion::Version3_2)
        .merge_router(router);
    let mut doc = serde_json::to_value(&generated)
        .unwrap_or_else(|error| panic!("failed to serialize generated OpenAPI: {error:#}"));
    let root = doc
        .as_object_mut()
        .expect("generated OpenAPI root must be an object");
    // Coland-specific extension metadata carried over from the previous
    // artifact-first document. Operation aliases map spec stream/command kinds
    // onto their canonical operationIds for clients that resolve by alias.
    root.insert(
        "x-operation-aliases".to_owned(),
        json!({
            "events.submit": arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            "events.read": arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            "events.subscribe": arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            "account.subscribe": arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
        }),
    );
    root.insert(
        "x-arkret-artifacts".to_owned(),
        json!({
            "registries": artifact_registry_summary,
            "openapi_source": "salvo-oapi::OpenApi::merge_router",
            "registered_route_source": "salvo::routing::FilterInfo",
            // View facets are declared by individual spec event kinds and bound
            // through cell-family registry mappings.
            "authz_constraint_kinds": ["allowed_object_facets"],
        }),
    );
    install_blob_download_bindings(&mut doc, registered_routes);
    install_canonical_operation_contracts(&mut doc);
    crate::routing::system::extract::install_session_grant_security_scheme(&mut doc);
    doc
}

const OPENAPI_METHODS: &[&str] = &[
    "get", "head", "post", "put", "patch", "delete", "options", "trace",
];

fn install_blob_download_bindings(doc: &mut Value, routes: &RegisteredRoutes) {
    let path = arkret_wire::ServiceOperationId::SelfBlobResourceGetV1
        .descriptor()
        .http_path;
    let Some(methods) = routes.get(path) else {
        return;
    };
    let schemes = &mut doc["components"]["securitySchemes"];
    schemes["PresignParam"] = json!({"type": "apiKey", "in": "query", "name": "presign"});
    schemes["HttpMessageSignature"] =
        json!({"type": "apiKey", "in": "header", "name": "Signature"});
    schemes["ManagedDeviceMetadata"] =
        json!({"type": "apiKey", "in": "header", "name": "Arkret-Managed-Device"});
    schemes["DestinationServiceId"] =
        json!({"type": "apiKey", "in": "header", "name": "Destination-Service-ID"});
    for operation in [
        arkret_wire::ServiceOperationId::SelfBlobResourceGetV1,
        arkret_wire::ServiceOperationId::SelfBlobResourceHeadV1,
    ] {
        let method = operation.descriptor().http_method.to_ascii_lowercase();
        if !methods.contains(&method) {
            continue;
        }
        let mut binding = json!({
            "operationId": operation.as_str(),
            "security": [
                {"SessionGrantAuth": [], "DpopProof": []},
                {"PresignParam": []},
                {"HttpMessageSignature": [], "ManagedDeviceMetadata": [], "DestinationServiceId": []}
            ],
            "parameters": [
                {"name": "blob_ref", "in": "query", "required": true, "schema": {"type": "string"}},
                {"name": "purpose", "in": "query", "schema": {"type": "string"}},
                {"name": "presign", "in": "query", "schema": {"type": "string"}},
                {"name": "X-Arkret-Wait-For", "in": "header", "schema": {"type": "string"}}
            ],
            "responses": {"200": {"description": "Visible Blob representation"}}
        });
        if method == "get" {
            binding["parameters"].as_array_mut().unwrap().push(json!({
                "name": "Range", "in": "header", "schema": {"type": "string"}
            }));
            let body = json!({"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}});
            binding["responses"]["200"]["content"] = body.clone();
            binding["responses"]["206"] = json!({
                "description": "Requested range of the visible Blob",
                "headers": {"Content-Range": {"required": true, "schema": {"type": "string"}}},
                "content": body,
            });
        }
        doc["paths"][path][method] = binding;
    }
}

fn install_canonical_operation_contracts(doc: &mut Value) {
    let problem_schema = arkret_wire::Problem::to_schema(&mut Components::new());
    doc["components"]["schemas"]["ArkretProblem"] =
        serde_json::to_value(problem_schema).expect("SDK Problem schema is serializable");
    let paths = doc["paths"]
        .as_object_mut()
        .expect("generated OpenAPI paths must be an object");
    for (path, path_item) in paths {
        let Some(path_item) = path_item.as_object_mut() else {
            continue;
        };
        for method in OPENAPI_METHODS {
            let Some(operation) = path_item.get_mut(*method).and_then(Value::as_object_mut) else {
                continue;
            };
            let Some(operation_id) = arkret_wire::ServiceOperationId::from_http_request(
                &method.to_ascii_uppercase(),
                path,
            )
            .filter(|operation_id| operation_id.descriptor().http_path == path.as_str()) else {
                continue;
            };
            operation.insert("operationId".into(), json!(operation_id.as_str()));
            install_http_response_contract(operation, operation_id, *method == "head");
        }
    }
}

fn install_http_response_contract(
    operation: &mut serde_json::Map<String, Value>,
    candidate: arkret_wire::ServiceOperationId,
    head: bool,
) {
    use arkret_wire::IdempotencyCarrier;
    if let Some(carrier) = candidate.idempotency_carrier() {
        let value = match carrier {
            IdempotencyCarrier::Header(header_name) => {
                json!({"kind": "header", "header_name": header_name})
            }
            IdempotencyCarrier::Body(json_pointer) => {
                json!({"kind": "body", "json_pointer": json_pointer})
            }
        };
        operation.insert("x-arkret-idempotency-carrier".to_owned(), value);
    }
    let responses = operation.entry("responses").or_insert_with(|| json!({}));
    let responses = responses
        .as_object_mut()
        .expect("OpenAPI responses must be an object");
    for descriptor in candidate.http_responses() {
        let status = descriptor.status;
        let response = responses.entry(status.to_string()).or_insert_with(|| {
            let description = salvo::http::StatusCode::from_u16(status)
                .expect("SDK HTTP response status is valid")
                .canonical_reason()
                .unwrap_or("Registered response");
            json!({"description": description})
        });
        if response.get("$ref").is_some() {
            continue;
        }
        if descriptor.problem_body {
            let content = response
                .as_object_mut()
                .unwrap()
                .entry("content")
                .or_insert_with(|| json!({}));
            let content = content
                .as_object_mut()
                .expect("OpenAPI response content must be an object");
            let json = content.remove("application/json");
            content
                .entry("application/problem+json")
                .or_insert_with(|| {
                    json.unwrap_or_else(
                        || json!({"schema": {"$ref": "#/components/schemas/ArkretProblem"}}),
                    )
                });
        }
        if head {
            response.as_object_mut().unwrap().remove("content");
        }
        if !descriptor.headers.is_empty() {
            let headers = response
                .as_object_mut()
                .unwrap()
                .entry("headers")
                .or_insert_with(|| json!({}));
            let headers = headers
                .as_object_mut()
                .expect("OpenAPI response headers must be an object");
            for &name in descriptor.headers {
                headers.entry(name).or_insert_with(|| {
                    let schema = if name.eq_ignore_ascii_case("Content-Length") {
                        json!({"type": "integer", "minimum": 0})
                    } else {
                        json!({"type": "string"})
                    };
                    json!({"required": descriptor.required_headers.contains(&name), "schema": schema})
                });
            }
        }
    }
}

/// Generate an OpenAPI document from the state-independent portion of the
/// production Salvo router. This is intentionally not cached: the served
/// document has its own cache, while inventory tests should inspect a fresh
/// router tree and detect route declaration drift.
#[cfg(test)]
pub(crate) fn product_openapi_surface_doc() -> Value {
    let router = crate::routing::application_surface_router(true);
    let registered_routes = collect_registered_routes(&router).expect("valid product routing tree");
    arkret_openapi_doc(&router, &registered_routes, Value::Null)
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.openapi.json"))]
pub async fn arkret_openapi_json(depot: &mut Depot, res: &mut Response) {
    let doc = depot
        .get_typed::<ArkretOpenApiDoc>()
        .expect("openapi doc injected");
    let spec = serde_json::to_vec_pretty(doc.0.as_ref()).unwrap_or_else(|error| {
        tracing::error!(%error, "failed to render openapi json");
        b"{}\n".to_vec()
    });
    write_openapi_body(res, "application/json; charset=utf-8", spec);
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.openapi.yaml"))]
pub async fn arkret_openapi_yaml(depot: &mut Depot, res: &mut Response) {
    let doc = depot
        .get_typed::<ArkretOpenApiDoc>()
        .expect("openapi doc injected");
    let spec = serde_saphyr::to_string(doc.0.as_ref()).unwrap_or_else(|error| {
        tracing::error!(%error, "failed to render openapi yaml");
        "{}\n".to_owned()
    });
    write_openapi_body(res, "application/yaml; charset=utf-8", spec.into_bytes());
}

fn write_openapi_body(res: &mut Response, content_type: &'static str, body: Vec<u8>) {
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        content_type.parse().expect("valid OpenAPI content type"),
    );
    res.headers_mut().insert(
        salvo::http::header::CONTENT_LENGTH,
        body.len()
            .to_string()
            .parse()
            .expect("valid OpenAPI content length"),
    );
    res.write_body(body).ok();
}

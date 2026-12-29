use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

const INVENTORY: &str = include_str!("../../../noncanonical-route-inventory.jsonl");

#[derive(Debug, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
enum InventoryRecord {
    Metadata {
        schema: String,
        source: String,
        current_private_path_count: usize,
    },
    Route {
        methods: BTreeSet<String>,
        path: String,
        classification: String,
        side_effect: String,
        auth_boundary: String,
        caller_refs: Vec<String>,
        canonical_operation: Option<String>,
        owner: String,
    },
}

#[test]
fn inventory_tracks_every_noncanonical_product_route_once() {
    let actual = coland_http::route_dispatch::product_registered_routes()
        .expect("production route tree must be inspectable")
        .into_iter()
        .filter(|(path, _)| path.starts_with("/_coland/"))
        .map(|(path, methods)| {
            (
                path,
                methods
                    .into_iter()
                    .map(|method| method.to_ascii_uppercase())
                    .collect::<BTreeSet<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let records = INVENTORY
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<InventoryRecord>(line).expect("inventory line is JSON"))
        .collect::<Vec<_>>();

    let metadata = records
        .iter()
        .find_map(|record| match record {
            InventoryRecord::Metadata {
                schema,
                source,
                current_private_path_count,
            } => Some((schema.clone(), source.clone(), *current_private_path_count)),
            InventoryRecord::Route { .. } => None,
        })
        .expect("inventory metadata is required");
    assert_eq!(metadata.0, "coland.noncanonical_route_inventory.v1");
    assert_eq!(metadata.1, "coland-http live Salvo router/OpenAPI");
    let mut inventoried = BTreeMap::new();
    let mut development_only = BTreeSet::new();
    for record in records {
        let InventoryRecord::Route {
            methods,
            path,
            classification,
            side_effect,
            auth_boundary,
            caller_refs,
            canonical_operation,
            owner,
        } = record
        else {
            continue;
        };
        assert!(
            matches!(
                classification.as_str(),
                "product_surface" | "operator_extraction" | "development_only"
            ),
            "{path} has an invalid classification"
        );
        assert!(!side_effect.trim().is_empty(), "{path} lacks side_effect");
        assert!(!methods.is_empty(), "{path} lacks HTTP methods");
        assert!(
            !auth_boundary.trim().is_empty(),
            "{path} lacks auth_boundary"
        );
        assert!(!owner.trim().is_empty(), "{path} lacks owner");
        assert!(
            !caller_refs.is_empty()
                && caller_refs
                    .iter()
                    .all(|reference| !reference.trim().is_empty()),
            "{path} lacks a caller reference"
        );
        if let Some(operation) = canonical_operation {
            assert!(
                !operation.trim().is_empty(),
                "{path} has an empty operation"
            );
        }
        if classification == "development_only" {
            development_only.insert(path.clone());
        }
        assert!(
            inventoried.insert(path.clone(), methods).is_none(),
            "{path} is classified more than once"
        );
    }

    assert_eq!(metadata.2, inventoried.len());
    // The integration test links the HTTP library without cfg(test).
    if !cfg!(feature = "conformance-harness") {
        inventoried.retain(|path, _| !development_only.contains(path));
    }
    assert_eq!(
        actual, inventoried,
        "the committed inventory must exactly match every current /_coland route and method"
    );
}

#[tokio::test]
async fn inventory_session_pop_routes_reject_anonymous_and_forged_requests() {
    use salvo::http::StatusCode;
    use salvo::prelude::Service;
    use salvo::test::TestClient;

    let mut config = coland_test_support::app_config();
    config.sovereign_enclave_enabled = true;
    let service = Service::new(coland_http::router(coland_test_support::app_state(config)));
    let mut checked = 0;
    for line in INVENTORY.lines().filter(|line| !line.trim().is_empty()) {
        let InventoryRecord::Route {
            methods,
            path,
            auth_boundary,
            ..
        } = serde_json::from_str(line).unwrap()
        else {
            continue;
        };
        if auth_boundary != "session_pop" {
            continue;
        }
        let url = format!("http://server{}", path.replace("{policy_id}", "probe"));
        assert!(!url.contains('{'), "missing path fixture for {path}");
        for method in methods {
            for forged in [false, true] {
                let mut request = match method.as_str() {
                    "GET" => TestClient::get(&url),
                    "POST" => TestClient::post(&url),
                    "DELETE" => TestClient::delete(&url),
                    _ => panic!("missing method fixture for {method} {path}"),
                };
                if forged {
                    request = request.add_header("signature", "sig1=:AAAA:", true);
                }
                let response = request.send(&service).await;
                assert_eq!(
                    response.status_code,
                    Some(StatusCode::UNAUTHORIZED),
                    "{method} {path}, forged={forged}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

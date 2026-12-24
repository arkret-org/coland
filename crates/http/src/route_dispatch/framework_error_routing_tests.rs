use super::*;

#[handler]
async fn wait_carrier_goal(res: &mut Response) {
    res.status_code(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn wait_carriers_are_closed_and_duplicates_are_rejected() {
    use salvo::test::{ResponseExt, TestClient};
    let router = || {
        Router::with_path("{**rest}")
            .hoop(wait_for_sync_token)
            .goal(wait_carrier_goal)
    };
    let response = TestClient::post("http://localhost/_arkret/self/account/subscribe")
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
        .send(router())
        .await;
    assert_eq!(response.status_code, Some(StatusCode::NO_CONTENT));
    for url in [
        "http://localhost/path?wait_for=ak%3Acursor%3AMDE",
        "http://localhost/path?consistency.wait_for=ak%3Acursor%3AMDE",
    ] {
        assert_eq!(
            TestClient::get(url).send(router()).await.status_code,
            Some(StatusCode::BAD_REQUEST)
        );
    }
    let duplicate = TestClient::post("http://localhost/_arkret/self/account/subscribe")
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", false)
        .send(router())
        .await;
    assert_eq!(duplicate.status_code, Some(StatusCode::BAD_REQUEST));
    let unregistered = TestClient::post("http://localhost/_arkret/self/events")
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
        .send(router())
        .await;
    assert_eq!(unregistered.status_code, Some(StatusCode::BAD_REQUEST));
    for builder in [
        TestClient::get("http://localhost/_arkret/self/blobs/{blob_ref}"),
        TestClient::head("http://localhost/_arkret/self/blobs/{blob_ref}"),
    ] {
        let response = builder
            .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
            .send(router())
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NO_CONTENT));
    }
    // A caller cannot grant a different binding HTTP wait support merely by
    // declaring a registered Account operation on its request.
    for path in ["/_arkret/ws", "/_coland/self/relations", "/unregistered"] {
        let response = TestClient::get(format!("http://localhost{path}"))
            .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
            .send(router())
            .await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
    }
    let wrong_method = TestClient::get("http://localhost/_arkret/self/account/subscribe")
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE", true)
        .send(router())
        .await;
    assert_eq!(wrong_method.status_code, Some(StatusCode::BAD_REQUEST));
    let mut malformed = TestClient::post("http://localhost/_arkret/self/account/subscribe")
        .add_header("X-Arkret-Wait-For", "ak:cursor:MDE,ak:cursor:MDI", true)
        .send(router())
        .await;
    assert_eq!(malformed.status_code, Some(StatusCode::BAD_REQUEST));
    let problem: arkret_wire::problem_details::Problem = malformed.take_json().await.unwrap();
    assert_eq!(
        problem.error_code(),
        Some(arkret_wire::ErrorCode::InvalidRequest)
    );
}

#[test]
fn pattern_matches_concrete_path() {
    assert!(pattern_matches_path(
        "/_arkret/self/events",
        "/_arkret/self/events"
    ));
    assert!(!pattern_matches_path(
        "/_arkret/self/events",
        "/_arkret/self/other"
    ));
}

#[test]
fn pattern_matches_param_segment() {
    assert!(pattern_matches_path(
        "/_coland/self/spaces/{space_id}",
        "/_coland/self/spaces/ak:space:01"
    ));
    // Different segment count → no match.
    assert!(!pattern_matches_path(
        "/_coland/self/spaces/{space_id}",
        "/_coland/self/spaces/ak:space:01/policy"
    ));
    // Param must be non-empty.
    assert!(!pattern_matches_path(
        "/_coland/self/spaces/{space_id}",
        "/_coland/self/spaces/"
    ));
}

#[test]
fn pattern_matches_multi_param_segments() {
    assert!(pattern_matches_path(
        "/_arkret/self/events/{event_id}/refs/{ref_id}",
        "/_arkret/self/events/ak:event:01/refs/ak:event:02"
    ));
}

#[test]
fn pattern_rejects_segment_mismatch() {
    assert!(!pattern_matches_path("/_arkret/self/events", "/_arkret"));
    assert!(!pattern_matches_path("/_arkret", "/_arkret/self/events"));
}

#[test]
fn known_routes_map_resolves_known_path() {
    let routes = KnownRoutes::from_registered(&RegisteredRoutes::from([
        (
            "/_arkret/self/events".to_owned(),
            BTreeSet::from(["get".to_owned(), "post".to_owned()]),
        ),
        (
            "/_coland/self/spaces/{space_id}".to_owned(),
            BTreeSet::from(["get".to_owned()]),
        ),
    ]));

    // Known path → returns the canonical method set (in
    // `METHOD_HEADER_ORDER`) so the `Allow` header is stable.
    let methods = routes
        .allow_methods_for_path("/_arkret/self/events")
        .expect("/_arkret/self/events is registered with at least one method");
    assert_eq!(methods, vec![Method::GET, Method::POST]);

    let methods = routes
        .allow_methods_for_path("/_coland/self/spaces/ak:space:abc")
        .expect("/_coland/self/spaces/{id} resolves with a concrete id");
    assert_eq!(methods, vec![Method::GET]);

    // Unknown path → `None`, which is the cue for `api_not_found`
    // to emit `unrecognized_endpoint` instead of `method_not_allowed`.
    assert!(
        routes
            .allow_methods_for_path("/_arkret/self/does-not-exist")
            .is_none()
    );
    assert!(
        routes
            .allow_methods_for_path("/_coland/peer/does-not-exist")
            .is_none()
    );
}

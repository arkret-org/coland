use super::*;

pub(super) async fn owned_consumer_blob_two_chunk_expiry_scenario() {
    let fixture = boxed_owned_consumer_fixture(1).await;
    let agent = &fixture.agents[0];
    let storage = std::sync::Arc::new(OwnedConsumerTwoChunkStorage::new());
    let http = Box::pin(owned_consumer_http_for_endpoint_with_storage(
        ConsumerEndpointFixture {
            pool: &fixture.pool,
            station: &fixture.station,
            controller: &fixture.controller.history.account,
            realm: &fixture
                .head
                .event
                .require_realm_id()
                .expect("Realm fixture"),
            agent: &agent.account,
            endpoint: &agent.endpoint,
            vault: &agent._vault,
        },
        Some(storage.clone()),
        jiff::SignedDuration::from_secs(10),
        None,
    ))
    .await;
    let original = b"first physical chunk/second physical chunk";
    let (reference, source) = Box::pin(owned_consumer_blob_source(&fixture, &http, original)).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "realm_id",
            source
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .as_str(),
        )
        .append_pair("purpose", "message_attachment")
        .finish();
    let path = format!("/_arkret/self/blobs/{}?{query}", reference.as_str());
    let before = owned_consumer_footprint(
        &fixture.pool,
        &source.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let mut response = Box::pin(owned_consumer_http_blob_request(&http, &path, false, None)).await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "blob_two_chunk_before_expiry",
    )
    .await;
    assert!(arkret_canonical::Timestamp::now() < http.grant_expires_at);
    let mut body = response.take_body();
    let first = owned_consumer_poll_body_frame(&mut body)
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(first.as_ref() == &original[..original.len() / 2]);
    assert_eq!(
        storage
            .second_read
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    // Use the actual finite issuer deadline, not a replacement clock or TTL.
    let remaining = http.grant_expires_at - arkret_canonical::Timestamp::now();
    if remaining > jiff::SignedDuration::ZERO {
        tokio::time::sleep(
            std::time::Duration::try_from(remaining).unwrap() + std::time::Duration::from_millis(2),
        )
        .await;
    }
    assert!(arkret_canonical::Timestamp::now() >= http.grant_expires_at);
    storage.release_second.add_permits(1);
    // The original Blob production guard must observe expiry after the backend
    // delivers its next chunk and before emitting any of those physical bytes.
    assert!(
        owned_consumer_poll_body_frame(&mut body)
            .await
            .is_some_and(|frame| frame.is_err())
    );
    assert_eq!(
        storage
            .second_read
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(owned_consumer_poll_body_frame(&mut body).await.is_none());
    drop(body);
    assert!(
        before
            == owned_consumer_footprint(
                &fixture.pool,
                &source.event.require_realm_id().expect("Realm fixture")
            )
            .await
    );
    let mut expired = Box::pin(owned_consumer_http_blob_request(&http, &path, false, None)).await;
    assert_eq!(
        expired.status_code,
        Some(salvo::http::StatusCode::UNAUTHORIZED)
    );
    let problem = owned_consumer_take_response_json::<arkret_wire::Problem>(&mut expired)
        .await
        .unwrap();
    // api-conventions §3.2/§3.3 requires unauthenticated for this original
    // self-path expired grant presentation; no second body chunk is disclosed.
    assert_eq!(
        problem.error_code(),
        Some(arkret_wire::error_codes::ErrorCode::Unauthenticated)
    );
    assert!(
        before
            == owned_consumer_footprint(
                &fixture.pool,
                &source.event.require_realm_id().expect("Realm fixture")
            )
            .await
    );
    // A real subsequent governing write completes after the errored body has
    // released its held delivery cut. It uses the original accepted source/UOW.
    let leave = Box::pin(ordinary_realm::source_request(&fixture.pool,
        ordinary_realm::next_request_for_actor(&source, EventKind::MemberState,
            arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
            serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),"membership":"leave"}),
            source.commit.committed_at + jiff::SignedDuration::from_millis(1)))).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        fixture_commit_step(&fixture.pool, leave),
    )
    .await
    .expect("expired physical body releases original governing cut")
    .unwrap();
}

// This uses the original exact-token issuer HTTP transport, DPoP and the
// full standard resource router. It proves an authority failure is distinct
// from an invalid/expired holder, without copying authority into the fixture.
pub(super) async fn owned_consumer_blob_issuer_unavailable_scenario() {
    let fixture = boxed_owned_consumer_fixture(1).await;
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    let original = b"accepted attachment withheld on unavailable authority";
    let (reference, source) = Box::pin(owned_consumer_blob_source(&fixture, &http, original)).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "realm_id",
            source
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .as_str(),
        )
        .append_pair("purpose", "message_attachment")
        .finish();
    let path = format!("/_arkret/self/blobs/{}?{query}", reference.as_str());
    let mut baseline = Box::pin(owned_consumer_http_blob_request(&http, &path, false, None)).await;
    owned_consumer_assert_http_status(
        &mut baseline,
        salvo::http::StatusCode::OK,
        "blob_authority_available",
    )
    .await;
    assert!(
        owned_consumer_take_response_bytes(&mut baseline)
            .await
            .unwrap()
            .as_ref()
            == original
    );
    let before = owned_consumer_footprint(
        &fixture.pool,
        &source.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    // Blob GET permits a fresh cached introspection result. Use a separate
    // genuinely issued fixture credential that has never been introspected,
    // with the same accepted Actor/key/scope and original serving Station.
    // Do not mutate or bypass the production cache/freshness contract.
    let unavailable = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    assert!(unavailable.token != http.token);
    assert!(unavailable.delivery_session_scope == http.delivery_session_scope);
    assert!(unavailable.base_url == http.base_url);
    unavailable
        .issuer_status
        .store(503, std::sync::atomic::Ordering::SeqCst);
    for head in [false] {
        let mut response = Box::pin(owned_consumer_http_blob_request(
            &unavailable,
            &path,
            head,
            None,
        ))
        .await;
        assert_eq!(
            response.status_code,
            Some(salvo::http::StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            response
                .headers()
                .get(salvo::http::header::RETRY_AFTER)
                .unwrap(),
            "1"
        );
        if !head {
            let body = owned_consumer_take_response_bytes(&mut response)
                .await
                .unwrap();
            assert!(!body.windows(original.len()).any(|bytes| bytes == original));
            let problem: arkret_wire::Problem = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                problem.error_code(),
                Some(arkret_wire::error_codes::ErrorCode::TemporarilyUnavailable)
            );
            assert!(!problem.extensions.contains_key("event"));
            assert!(!problem.extensions.contains_key("commit"));
            assert!(!problem.extensions.contains_key("cursor"));
        } else {
            assert!(
                owned_consumer_take_response_bytes(&mut response)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            before
                == owned_consumer_footprint(
                    &fixture.pool,
                    &source.event.require_realm_id().expect("Realm fixture")
                )
                .await
        );
    }
}

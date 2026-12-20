use super::*;

pub(super) async fn owned_consumer_subscription_scenario(policy_deny: bool) {
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
        CommittedEventSubscribeFrame as Frame, CommittedEventSubscribeFrameKind as Kind,
    };
    let fixture = boxed_owned_consumer_fixture(1).await;
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    let subscribe = || {
        let service = http.service.clone();
        let token = http.token.clone();
        let key = http.key.clone();
        let base_url = http.base_url.clone();
        let body = serde_json::json!({"stream_refs":[{"kind":"realm","realm_id":realm}]});
        fixture_step(fixture_future(|| async move {
            let path = "/_arkret/self/committed-events/subscribe";
            let dpop = arkret_signatures::dpop::build_dpop_proof(
                &arkret_signatures::dpop::DpopProofRequest::new(
                    "POST",
                    format!("{base_url}{path}"),
                )
                .access_token(token.clone()),
                &key,
            )
            .unwrap();
            salvo::test::TestClient::post(format!("http://server{path}"))
                .json(&body)
                .add_header("Authorization", format!("DPoP {token}"), true)
                .add_header("DPoP", dpop.header_value, true)
                .send(service.as_ref())
                .await
        }))
    };
    owned_consumer_phase("ndjson_baseline_request");
    let mut baseline = Box::pin(subscribe()).await;
    assert_eq!(baseline.status_code, Some(salvo::http::StatusCode::OK));
    let mut body = baseline.take_body();
    owned_consumer_phase("ndjson_baseline_checkpoint");
    let checkpoint: Frame =
        serde_json::from_slice(&owned_consumer_next_body_frame(&mut body).await.unwrap()).unwrap();
    checkpoint.validate().unwrap();
    assert_eq!(checkpoint.kind, Kind::Checkpoint);
    assert!(checkpoint.cursor.is_some());
    let allow = Box::pin(owned_consumer_policy_event(
        &fixture,
        &fixture.head,
        "allow",
        None,
    ))
    .await;
    fixture_commit_step(&fixture.pool, allow.clone())
        .await
        .unwrap();
    owned_consumer_phase("ndjson_accepted_event");
    let delivered: Frame =
        serde_json::from_slice(&owned_consumer_next_body_frame(&mut body).await.unwrap()).unwrap();
    delivered.validate().unwrap();
    assert_eq!(delivered.kind, Kind::CommittedEvent);
    let arkret_wire::CommittedEventView::Full(full) = delivered.committed_event().unwrap() else {
        panic!("allowed source must be physically complete");
    };
    assert!(full.event == allow.authority_commit.event);
    assert!(full.commit == allow.authority_commit.commit);
    assert!(delivered.cursor.is_none());
    let advanced: Frame =
        serde_json::from_slice(&owned_consumer_next_body_frame(&mut body).await.unwrap()).unwrap();
    advanced.validate().unwrap();
    assert_eq!(advanced.kind, Kind::Checkpoint);
    assert_ne!(advanced.cursor, checkpoint.cursor);
    assert!(owned_consumer_next_body_frame(&mut body).await.is_none());

    // A second ordinary subscription starts from the actual accepted current
    // head. It must stop before yielding the later current-change Event.
    owned_consumer_phase("ndjson_current_request");
    let mut active = Box::pin(subscribe()).await;
    assert_eq!(active.status_code, Some(salvo::http::StatusCode::OK));
    let mut body = active.take_body();
    let checkpoint: Frame =
        serde_json::from_slice(&owned_consumer_next_body_frame(&mut body).await.unwrap()).unwrap();
    assert_eq!(checkpoint.kind, Kind::Checkpoint);
    let changed = if policy_deny {
        Box::pin(owned_consumer_policy_event(
            &fixture,
            &allow.authority_commit,
            "deny",
            Some(&allow.authority_commit),
        ))
        .await
    } else {
        Box::pin(ordinary_realm::source_request(&fixture.pool,
            ordinary_realm::next_request_for_actor(&allow.authority_commit, EventKind::MemberState,
                arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
                serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
                    "membership":"leave"}),
                allow.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1)))).await
    };
    fixture_commit_step(&fixture.pool, changed).await.unwrap();
    let before = owned_consumer_footprint(&fixture.pool, realm).await;
    owned_consumer_phase("ndjson_current_refusal");
    let terminal: Frame =
        serde_json::from_slice(&owned_consumer_next_body_frame(&mut body).await.unwrap()).unwrap();
    terminal.validate().unwrap();
    assert!(
        matches!(terminal.kind, Kind::Unauthorized | Kind::ResyncRequired),
        "only original payload-free closed terminal control is permitted"
    );
    assert!(terminal.payload.is_none() && terminal.cursor.is_none());
    assert!(owned_consumer_next_body_frame(&mut body).await.is_none());
    assert!(before == owned_consumer_footprint(&fixture.pool, realm).await);
}

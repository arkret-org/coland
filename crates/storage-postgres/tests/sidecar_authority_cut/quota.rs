use super::*;

pub(super) async fn owned_consumer_quota_scenario() {
    use arkret_wire::{ActorId, ScopeRef};
    let fixture = boxed_owned_consumer_fixture(2).await;
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let controller = ActorId::account(fixture.controller.history.account.clone());
    let at = fixture.head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let strand = Box::pin(ordinary_realm::source_request(
        &fixture.pool,
        ordinary_realm::next_request_for_actor(
            &fixture.head,
            EventKind::StrandCreate,
            ActorId::account(fixture.founder.clone()),
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
                "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Owned shared quota"},"state":"active",
                "created_by":ActorId::account(fixture.founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(at)}}),
            at,
        ),
    ))
    .await;
    fixture_commit_step(&fixture.pool, strand.clone())
        .await
        .unwrap();
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let default = Box::pin(ordinary_realm::source_request(
        &fixture.pool,
        ordinary_realm::next_request_for_actor(
            &strand.authority_commit,
            EventKind::RealmSettingsUpdate,
            ActorId::account(fixture.founder.clone()),
            coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(
                &fixture.pool,
                &strand.authority_commit,
                "default_strand_id",
                serde_json::json!(strand_id),
            )
            .await,
            at + jiff::SignedDuration::from_millis(1),
        ),
    ))
    .await;
    fixture_commit_step(&fixture.pool, default.clone())
        .await
        .unwrap();
    let quota = Box::pin(owned_consumer_root_grant(&fixture, &default.authority_commit,
        &controller, &["ak.message.create"], serde_json::json!([{"kind":"realm","realm_id":realm}]),
        Some(serde_json::json!([{"constraint_kind":"quota","constraint_subkind":"rate","effect":"allow",
            "max_operation_count":1,"period_ms":86400000,"constraint_scope":"per_actor"}])))).await;
    fixture_commit_step(&fixture.pool, quota.clone())
        .await
        .unwrap();
    let parent_grant_id =
        arkret_wire::GrantId::from_event_id(&quota.authority_commit.event.event_id);
    let mut head = quota.authority_commit.clone();
    for agent in &fixture.agents {
        let evidence =
            owned_consumer_grant_scope_step(agent._vault.state.clone(), agent.endpoint.clone())
                .await;
        let issued = head
            .commit
            .committed_at
            .max(evidence.accepted_binding().verified_at)
            + jiff::SignedDuration::from_millis(1);
        let source =
            arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::OwnedAgent {
                realm_id: realm.clone(),
                controller_account_id: fixture.controller.history.account.clone(),
                controller_join_event_id: fixture.controller_join.event.event_id.clone(),
                agent_join_event_id: agent.join.event.event_id.clone(),
            };
        let grant = ordinary_realm::next_request_for_actor(
            &head,
            EventKind::CapabilityGrant,
            controller.clone(),
            serde_json::json!({"grant":{"schema":"ak.schema.capability.v1",
                "realm_id":realm,"issuer_actor_id":controller,"subject":ActorId::account(agent.account.clone()),
                "actions":["ak.message.create"],"resources":[{"kind":"realm","realm_id":realm}],
                "constraints":[{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0,"authority_regrant_allowed":false}],
                "issuer_authority_refs":[source],"issued_at":arkret_canonical::format_timestamp_canonical(issued)}}),
            issued,
        );
        let mut grant = Box::pin(ordinary_realm::source_request(&fixture.pool, grant)).await;
        grant.agent_grant_scope_evidence = Some(evidence);
        fixture_commit_step(&fixture.pool, grant.clone())
            .await
            .unwrap();
        head = grant.authority_commit;
    }
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let candidates = [
        owned_consumer_signed_request(
            &head,
            &fixture.agents[0],
            EventKind::MessageCreate,
            scope.clone(),
            ordinary_realm::message_payload(&strand_id, "first real Agent"),
            head.commit.committed_at + jiff::SignedDuration::from_millis(1),
        ),
        owned_consumer_signed_request(
            &head,
            &fixture.agents[1],
            EventKind::MessageCreate,
            scope,
            ordinary_realm::message_payload(&strand_id, "second real Agent"),
            head.commit.committed_at + jiff::SignedDuration::from_millis(2),
        ),
    ];
    assert_ne!(
        candidates[0].authority_commit.event.event_id,
        candidates[1].authority_commit.event.event_id
    );
    let (first, second) = tokio::join!(
        fixture_commit_step(&fixture.pool, candidates[0].clone()),
        fixture_commit_step(&fixture.pool, candidates[1].clone())
    );
    let (winner, loser, error) = match (first, second) {
        (Ok(_), Err(error)) => (0, 1, error),
        (Err(error), Ok(_)) => (1, 0, error),
        _ => panic!("exactly one Agent Event must reserve the last controller unit"),
    };
    assert!(
        matches!(
            error.conflict_code(),
            Some(
                coland_storage::ConflictCode::RateLimited
                    | coland_storage::ConflictCode::TemporarilyUnavailable
            )
        ),
        "first loser must be the registered quota or concurrent-head refusal"
    );
    let winner_request = &candidates[winner];
    let loser_request = &candidates[loser];
    let before = owned_consumer_footprint(&fixture.pool, realm).await;
    let duplicate = fixture_commit_step(&fixture.pool, winner_request.clone())
        .await
        .unwrap();
    assert!(!duplicate.event_inserted);
    assert!(
        before == owned_consumer_footprint(&fixture.pool, realm).await,
        "exact accepted signed Event replay must not consume quota again"
    );
    // Keep the original loser signature/Event exactly; only the Station's
    // proposed Commit cursor advances to the newly accepted stream head.
    let mut retry = ordinary_realm::request_for_event(
        &winner_request.authority_commit,
        loser_request.authority_commit.event.clone(),
        winner_request.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    retry.self_producer_guard = loser_request.self_producer_guard.clone();
    retry.realm_fanout_source = loser_request.realm_fanout_source.clone();
    assert!(retry.authority_commit.event == loser_request.authority_commit.event);
    ordinary_realm::seal_final_commit(&mut retry.authority_commit.commit);
    owned_consumer_refused_without_effects(
        &fixture,
        retry,
        coland_storage::ConflictCode::RateLimited,
    )
    .await;
    use diesel::sql_types::{BigInt, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Counter {
        #[diesel(sql_type = BigInt)]
        consumed: i64,
        #[diesel(sql_type = Text)]
        counter_key: String,
    }
    let mut conn = fixture.pool.get().await.unwrap();
    let rows = diesel::sql_query("SELECT consumed,counter_key FROM capability_quota_counters WHERE grant_id=$1 ORDER BY counter_key")
        .bind::<Text,_>(parent_grant_id.as_str()).load::<Counter>(&mut *conn).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].consumed, 1);
    let original_key: Vec<String> = serde_json::from_str(&rows[0].counter_key).unwrap();
    assert!(
        original_key == ["per_actor".to_owned(), controller.to_string()],
        "reservation keeps the exact original parent controller counter key"
    );
    for agent in &fixture.agents {
        assert!(!original_key.contains(&ActorId::account(agent.account.clone()).to_string()));
    }
}

use super::*;

pub(super) async fn case_owned_agent_join_requires_complete_binding_after_active_genesis() {
    Box::pin(owned_agent_incomplete_binding_scenario()).await;
}

async fn owned_agent_incomplete_binding_scenario() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let station = historical_control_source::HistoricalControlStation::new(
        "review-bootstrap-station",
        [83; 32],
    );
    let principal = accepted_controller(&pool, station.did.clone()).await;
    let controller = &principal.history.account;
    let realm = ordinary_realm::bootstrap_unit_with_history_for_account(
        "review-bootstrap-open",
        "public",
        "since_join",
        controller,
        &station.did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let (agent, genesis, _) = provision_owned_agent(&pool, &principal).await;
    // Use the actual owner's joined-generation source rather than the head.
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Joined {
        #[diesel(sql_type=Jsonb)]
        event: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let joined=diesel::sql_query("SELECT e.envelope AS event FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join'")
        .bind::<Text,_>(parent.event.require_realm_id().expect("Realm fixture").as_str()).bind::<Text,_>(arkret_wire::ActorId::account(controller.clone()).to_string()).get_result::<Joined>(&mut *conn).await.unwrap();
    drop(conn);
    let candidate = ordinary_realm::next_request_for_actor(
        parent,
        EventKind::MemberState,
        arkret_wire::ActorId::account(controller.clone()),
        serde_json::json!({
            "realm_id":parent.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
            "agent_controller_binding":{"controller_account_id":controller,"controller_membership_generation_event_id":joined.event["event_id"]}
        }),
        genesis.commit.committed_at.max(parent.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let candidate = ordinary_realm::source_request(&pool, candidate).await;
    let before = agent_mode_footprint(
        &pool,
        &parent.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    // A valid did:key assertion is insufficient without the accepted
    // controller witness. Hold back that exact original in this leased DB,
    // then restore it byte-for-byte and retry the unchanged candidate.
    use diesel_async::SimpleAsyncConnection as _;
    let mut withheld = pool.get().await.unwrap();
    withheld
        .batch_execute(
            "CREATE TEMP TABLE withheld_birth AS SELECT * FROM producer_signer_keys WITH NO DATA",
        )
        .await
        .unwrap();
    let taken=diesel::sql_query("WITH witness AS (DELETE FROM producer_signer_keys WHERE commit_id=$1 AND self_admission_kind='agent_pcr_genesis' RETURNING *) INSERT INTO withheld_birth SELECT * FROM witness")
        .bind::<Text,_>(genesis.commit.commit_id.as_str()).execute(&mut *withheld).await.unwrap();
    assert_eq!(taken, 1);
    let error = uow.commit_event(candidate.clone()).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("owned current native acceptance witness is unavailable"),
        "{error}"
    );
    assert!(
        agent_mode_footprint(
            &pool,
            &parent.event.require_realm_id().expect("Realm fixture")
        )
        .await
            == before
    );
    withheld.batch_execute("INSERT INTO producer_signer_keys SELECT * FROM withheld_birth;DROP TABLE withheld_birth;").await.unwrap();
    drop(withheld);
    uow.commit_event(candidate.clone()).await.unwrap();
    assert!(
        store
            .committed_event(&candidate.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_some()
    );
}

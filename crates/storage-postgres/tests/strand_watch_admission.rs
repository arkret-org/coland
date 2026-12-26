//! Whole-value self watch CAS, durable read and rollback through the production UOW.
use coland_storage::authority_ports::*;
use coland_storage::{
    EventCommitRequest, EventCommitUnitOfWork, SelfExactCurrentRead, WatchCellKey, WatchCellRead,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use diesel::sql_types::{Jsonb, Text};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName)]
struct Footprint {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}
async fn footprint(pool: &PgPool) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('events',(SELECT count(*) FROM canonical_events),'commits',(SELECT count(*) FROM stream_commits),'watches',(SELECT count(*) FROM strand_watch_current_states),'outbox',(SELECT count(*) FROM federation_outbox)) AS value")
        .get_result::<Footprint>(&mut *conn).await.unwrap().value
}

#[tokio::test]
async fn a_valid_owner_cannot_write_another_full_actors_watch_preferences() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "watch-self-only",
    ))
    .await;
    let other = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:other-watch-subject.example").unwrap(),
        ordinary_realm::station(),
    ));
    let request = ordinary_realm::next_request_for_actor(
        &discussion.head.authority_commit,
        arkret_wire::EventKind::StrandWatchSet,
        discussion.head.authority_commit.event.actor_id.clone(),
        json!({"strand_id":discussion.strand_id,"watcher_actor_id":other,"level":"all","expected_commit_id":null}),
        discussion.committed_at() + jiff::SignedDuration::from_secs(1),
    );
    let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
    let before = footprint(&pool).await;
    let error = PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(request)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        coland_storage::PersistenceError::SchemaViolation(_)
    ));
    assert_eq!(footprint(&pool).await, before);
}
async fn write(
    pool: &PgPool,
    discussion: &ordinary_realm::Discussion,
    previous: &coland_storage::AuthorityCommitTransaction,
    level: Value,
    public: Option<bool>,
    expected: Option<arkret_wire::StreamCommitId>,
    offset: i64,
) -> EventCommitRequest {
    let mut payload = json!({"strand_id":discussion.strand_id,"level":level});
    if let Some(public) = public {
        payload["level_public"] = json!(public);
    }
    payload["expected_commit_id"] = json!(expected);
    let request = ordinary_realm::next_request(
        previous,
        arkret_wire::EventKind::StrandWatchSet,
        discussion
            .head
            .authority_commit
            .event
            .actor_id
            .signing_principal_id()
            .unwrap(),
        payload,
        discussion.committed_at() + jiff::SignedDuration::from_secs(offset),
    );
    Box::pin(ordinary_realm::source_request(pool, request)).await
}
fn read_request(discussion: &ordinary_realm::Discussion) -> WatchCellKey {
    WatchCellKey {
        realm_id: discussion.realm_id(),
        strand_id: discussion.strand_id.clone(),
        watcher_actor_id: discussion.head.authority_commit.event.actor_id.clone(),
    }
}
async fn read(
    pool: &PgPool,
    discussion: &ordinary_realm::Discussion,
) -> SelfExactCurrentRead<WatchCellRead> {
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let account = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .as_account_id()
        .unwrap();
    store
        .strand_watch_current_for_account(
            &read_request(discussion),
            account,
            &ordinary_realm::station(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn complete_watch_reads_with_ten_thousand_accepted_history_events_meet_latency_budget() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "watch-complete-history").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let mut head = discussion.head.authority_commit.clone();
    let creator = head.event.actor_id.clone();
    let at = head.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let empty = ordinary_realm::next_request(
        &head,
        arkret_wire::EventKind::StrandCreate,
        creator.signing_principal_id().unwrap(),
        json!({"object":{
            "schema":"ak.schema.strand.v1", "realm_id":discussion.realm_id(),
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Never watched"}, "state":"active", "created_by":creator,
            "created_at":arkret_canonical::format_timestamp_canonical(at)}}),
        at,
    );
    let empty = Box::pin(ordinary_realm::source_request(&pool, empty)).await;
    uow.commit_event(empty.clone()).await.unwrap();
    let empty_id = arkret_wire::StrandId::from_event_id(&empty.authority_commit.event.event_id);
    head = empty.authority_commit;
    let watch = write(&pool, &discussion, &head, json!("all"), None, None, 2).await;
    uow.commit_event(watch.clone()).await.unwrap();
    head = watch.authority_commit.clone();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let account = creator.as_account_id().unwrap();
    let requests = [
        read_request(&discussion),
        WatchCellKey {
            strand_id: empty_id,
            ..read_request(&discussion)
        },
    ];
    for ordinal in 1..=10_000 {
        let request = discussion.message_after(
            &head,
            &format!("accepted-history-{ordinal}"),
            discussion.committed_at() + jiff::SignedDuration::from_secs(ordinal + 2),
        );
        let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
        uow.commit_event(request.clone()).await.unwrap();
        head = request.authority_commit;
        if ![100, 1000, 10_000].contains(&ordinal) {
            continue;
        }
        for (index, request) in requests.iter().enumerate() {
            let mut samples = Vec::new();
            for _ in 0..12 {
                let started = std::time::Instant::now();
                let outcome = store
                    .strand_watch_current_for_account(request, account, &ordinary_realm::station())
                    .await
                    .unwrap();
                samples.push(started.elapsed());
                assert!(match (index, outcome) {
                    (
                        0,
                        SelfExactCurrentRead::Answer(WatchCellRead::Current {
                            current_state: result,
                            ..
                        }),
                    ) => result.revision.commit_id == watch.authority_commit.commit.commit_id,
                    (1, SelfExactCurrentRead::Answer(WatchCellRead::NeverWritten { .. })) => true,
                    _ => false,
                });
            }
            samples.sort();
            let maximum = samples.last().unwrap();
            println!(
                "[complete-watch-budget] accepted_history={ordinal} selector={index} samples=12 max_ms={:.3} budget_ms=250",
                maximum.as_secs_f64() * 1000.0
            );
            assert!(
                *maximum < std::time::Duration::from_millis(250),
                "complete namespace and authorization read exceeded the 250ms engineering budget"
            );
        }
    }
}

#[tokio::test]
async fn realm_watch_current_remains_provable_after_private_sidecar_history() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "watch-with-sidecar").await;
    let previous = &discussion.head.authority_commit;
    let controller = previous.event.actor_id.as_account_id().unwrap();
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool, previous, controller,
    ))
    .await;
    Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &discussion.strand_id,
    ))
    .await;
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Answer(WatchCellRead::NeverWritten { .. })
    ));
    let watch = ordinary_realm::next_request(
        previous,
        arkret_wire::EventKind::StrandWatchSet,
        previous.event.actor_id.signing_principal_id().unwrap(),
        json!({"strand_id":discussion.strand_id,"level":"all","expected_commit_id":null}),
        discussion.committed_at() + jiff::SignedDuration::from_secs(30),
    );
    let watch = Box::pin(ordinary_realm::source_request(&pool, watch)).await;
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(watch)
        .await
        .unwrap();
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Answer(WatchCellRead::Current { .. })
    ));
}

#[tokio::test]
async fn current_read_distinguishes_never_written_cleared_and_complete_cas() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_discussion(&pool, "watch-cas").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Answer(WatchCellRead::NeverWritten { .. })
    ));
    let first = write(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        json!("all"),
        Some(true),
        None,
        30,
    )
    .await;
    uow.commit_event(first.clone()).await.unwrap();
    let baseline = footprint(&pool).await;
    uow.commit_event(first.clone()).await.unwrap();
    assert_eq!(
        footprint(&pool).await,
        baseline,
        "exact retry does not write a second preference"
    );
    for expected in [
        None,
        Some(discussion.head.authority_commit.commit.commit_id.clone()),
        Some(arkret_wire::StreamCommitId::from_digest([43; 32])),
    ] {
        let refused = write(
            &pool,
            &discussion,
            &first.authority_commit,
            json!("muted"),
            None,
            expected,
            31,
        )
        .await;
        let error = uow.commit_event(refused).await.unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(coland_storage::ConflictCode::CommitRevisionMismatch)
        );
        assert_eq!(footprint(&pool).await, baseline);
    }
    let clear = write(
        &pool,
        &discussion,
        &first.authority_commit,
        Value::Null,
        None,
        Some(first.authority_commit.commit.commit_id.clone()),
        32,
    )
    .await;
    uow.commit_event(clear.clone()).await.unwrap();
    let SelfExactCurrentRead::Answer(WatchCellRead::Current {
        current_state: result,
        ..
    }) = read(&pool, &discussion).await
    else {
        panic!("clear must retain a current revision")
    };
    assert_eq!(serde_json::to_value(result.value).unwrap(), Value::Null);
    assert_eq!(
        result.revision.commit_id,
        clear.authority_commit.commit.commit_id
    );
    let baseline = footprint(&pool).await;
    assert!(
        uow.commit_event(
            write(
                &pool,
                &discussion,
                &clear.authority_commit,
                json!("all"),
                None,
                None,
                33
            )
            .await
        )
        .await
        .is_err()
    );
    assert_eq!(footprint(&pool).await, baseline);
    let restore = write(
        &pool,
        &discussion,
        &clear.authority_commit,
        json!("participating"),
        None,
        Some(clear.authority_commit.commit.commit_id.clone()),
        34,
    )
    .await;
    uow.commit_event(restore.clone()).await.unwrap();
    let SelfExactCurrentRead::Answer(WatchCellRead::Current {
        current_state: result,
        ..
    }) = read(&pool, &discussion).await
    else {
        panic!("a fresh storage adapter must reopen the durable row")
    };
    assert_eq!(
        serde_json::to_value(result.value).unwrap(),
        json!({"level":"participating"})
    );
    assert_eq!(
        result.revision.commit_id,
        restore.authority_commit.commit.commit_id
    );
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM strand_watch_current_states WHERE realm_id=$1")
        .bind::<Text, _>(discussion.realm_id().as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(
        matches!(
            read(&pool, &discussion).await,
            SelfExactCurrentRead::Unresolved(_)
        ),
        "lost materialization cannot become never_written"
    );
    let baseline = footprint(&pool).await;
    let result = uow
        .commit_event(
            write(
                &pool,
                &discussion,
                &restore.authority_commit,
                json!("all"),
                None,
                None,
                35,
            )
            .await,
        )
        .await
        .unwrap_err();
    assert!(result.to_string().contains("revision_unavailable"));
    assert_eq!(
        footprint(&pool).await,
        baseline,
        "a producer cannot bypass lost current by claiming the row was never written"
    );
}

#[tokio::test]
async fn unproved_tenure_import_cannot_treat_missing_watch_as_never_written() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_discussion(&pool, "watch-import").await;
    let mut previous = discussion.head.authority_commit.clone();
    // This fault fixture represents an incomplete imported tenure. It is not
    // evidence of a formally accepted handoff: only the accepting storage cut
    // is advanced, while no watch current or never-written import proof exists.
    let handoff_id = arkret_wire::RealmAuthorityHandoffId::from_digest([0x67; 32]);
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE realm_authorities SET generation=1,last_handoff_ref=$2 WHERE realm_id=$1",
    )
    .bind::<Text, _>(discussion.realm_id().as_str())
    .bind::<Text, _>(handoff_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    previous.expected_authority.generation = 1;
    previous.expected_authority.last_handoff_ref = Some(handoff_id);
    let request = write(&pool, &discussion, &previous, json!("all"), None, None, 30).await;
    assert_eq!(request.authority_commit.commit.governance_generation, 1);
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Unresolved(_)
    ));
    let baseline = footprint(&pool).await;
    let error = PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(request)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("watch never-written state has no confirmed tenure import")
    );
    assert_eq!(footprint(&pool).await, baseline);
}

#[tokio::test]
async fn watch_projection_fault_rolls_back_event_commit_and_outbox() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_discussion(&pool, "watch-fault").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let baseline = footprint(&pool).await;
    let mut conn = pool.get().await.unwrap();
    conn.batch_execute("CREATE FUNCTION watch_projection_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'watch projection fault'; END $$; CREATE TRIGGER watch_projection_fault BEFORE INSERT ON strand_watch_current_states FOR EACH ROW EXECUTE FUNCTION watch_projection_fault();").await.unwrap();
    drop(conn);
    let request = write(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        json!("all"),
        None,
        None,
        30,
    )
    .await;
    let result = uow.commit_event(request.clone()).await;
    let mut conn = pool.get().await.unwrap();
    conn.batch_execute("DROP TRIGGER watch_projection_fault ON strand_watch_current_states; DROP FUNCTION watch_projection_fault();").await.unwrap();
    drop(conn);
    assert!(result.is_err());
    assert_eq!(footprint(&pool).await, baseline);
    uow.commit_event(request).await.unwrap();
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Answer(WatchCellRead::Current { .. })
    ));
}

#[tokio::test]
async fn uncovered_watch_source_blocks_only_the_exact_watcher_actor() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(ordinary_realm::open_human_discussion(&pool, "watch-source")).await;
    let author = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:imported-watch-writer.example").unwrap(),
        ordinary_realm::station(),
    ));
    for (watcher, own) in [
        (author, false),
        (
            discussion.head.authority_commit.event.actor_id.clone(),
            true,
        ),
    ] {
        let event = ordinary_realm::event_for_actor(
            arkret_wire::EventKind::StrandWatchSet,
            arkret_wire::ScopeRef::Realm {
                realm_id: discussion.realm_id(),
            },
            watcher,
            json!({"strand_id":discussion.strand_id,"level":"all","expected_commit_id":null}),
            discussion.committed_at() + jiff::SignedDuration::from_secs(30),
        );
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        store
            .queue_event(&event, discussion.committed_at())
            .await
            .unwrap();
        // Fault injection models imported history without a covering Commit or
        // current. It never claims an accepted .others production positive.
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
        "UPDATE canonical_events SET state='committed',committed_at=now() WHERE envelope->>'event_id'=$1",
    )
    .bind::<Text, _>(event.event_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
        drop(conn);
        let outcome = read(&pool, &discussion).await;
        if own {
            assert!(matches!(outcome, SelfExactCurrentRead::Unresolved(_)));
        } else {
            assert!(matches!(
                outcome,
                SelfExactCurrentRead::Answer(WatchCellRead::NeverWritten { .. })
            ));
        }
    }
}

#[tokio::test]
async fn remote_watch_delivery_uses_the_verified_peer_cut_without_local_reducer_material() {
    use coland_storage::AccountContentDeliveryInput;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let _local_identity = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "watch-delivery-station",
    ))
    .await;
    let local = ordinary_realm::station();
    let fixture = ordinary_realm::human_profile::fixture(&local, "watch-delivery");
    let device = Box::pin(fixture.admit_founding_device(
        &coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
    ))
    .await
    .unwrap();
    let account = fixture.history.account.clone();
    let foreign = arkret_wire::DidCoreId::new("ak:did_core:web:watch-governor.example").unwrap();
    let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [53; 32],
    ));
    let strand = arkret_wire::StrandId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [54; 32],
    ));
    let request = WatchCellKey {
        realm_id: realm.clone(),
        strand_id: strand.clone(),
        watcher_actor_id: arkret_wire::ActorId::account(account.clone()),
    };
    // This contract test injects an already authenticated read witness at the
    // production storage port; it does not claim real S2S authentication.
    let outcome = WatchCellRead::NeverWritten {
        realm_id: realm.clone(), governance_generation: 4,
        stream_head: arkret_wire::CommitStreamHead {
            stream_ref: arkret_wire::StreamRef::Realm { realm_id: realm.clone() },
            commit_id: arkret_wire::StreamCommitId::from_digest([55;32]), stream_position: 17,
        },
        selector: arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentSelector {
            kind: arkret_models_collaboration::strand_watch_operations::StrandWatchSelectorKind::StrandWatch,
            strand_id: strand, watcher_actor_id: request.watcher_actor_id.clone(),
        },
    };
    let authority = coland_storage::CurrentRealmAuthority {
        realm_id: realm.clone(),
        generation: 4,
        service_id: foreign,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::Handoff(
            arkret_wire::RealmAuthorityHandoffId::from_digest([56; 32]),
        ),
        last_handoff_ref: Some(arkret_wire::RealmAuthorityHandoffId::from_digest([56; 32])),
    };
    let expires_at = arkret_canonical::Timestamp::from_millisecond(
        (arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(1)).as_millisecond(),
    )
    .ok()
    .unwrap();
    #[derive(diesel::QueryableByName)]
    struct LocalAccount {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        pk: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let account_pk = diesel::sql_query(
        "INSERT INTO accounts (principal_id,station_id) VALUES ($1,$2) RETURNING pk",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(local.as_str())
    .get_result::<LocalAccount>(&mut *conn)
    .await
    .unwrap()
    .pk;
    diesel::sql_query("INSERT INTO sessions (id,account_pk,actor_id,device_id,audience,expires_at) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind::<Text, _>("watch-live-session")
        .bind::<diesel::sql_types::BigInt, _>(account_pk)
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(&device.device_id)
        .bind::<Text, _>(local.as_str())
        .bind::<diesel::sql_types::Timestamptz, _>(expires_at)
        .execute(&mut *conn).await.unwrap();
    // A stale cache without any accepted provenance cannot override the
    // authenticated governor's current active namespace. This is not a replica.
    diesel::sql_query("INSERT INTO strand_current_states(realm_id,strand_id,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,9,$4,now())")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(request.strand_id.as_str())
        .bind::<Text,_>(arkret_wire::StreamCommitId::from_digest([70;32]).as_str())
        .bind::<Jsonb,_>(json!({"id":request.strand_id,"realm_id":realm,"state":"archived"}))
        .execute(&mut *conn).await.unwrap();
    drop(conn);
    let input = AccountContentDeliveryInput {
        remote_watch_read: Some((request, outcome, authority)),
        watch_delivery_device: Some(device.clone()),
        watch_local_session: Some((
            "watch-live-session".to_owned(),
            coland_storage::AccountPk(account_pk),
        )),
        credential_expires_at: Some(expires_at),
        ..Default::default()
    };
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let baseline = footprint(&pool).await;
    let guard = store
        .acquire_committed_content_delivery(&account, &local, &input)
        .await
        .unwrap()
        .expect("remote Watch keeps its local final guard");
    assert!(guard.permits_handoff());
    guard.finish().await.unwrap();
    assert_eq!(footprint(&pool).await, baseline);
    for branch in [
        "expired",
        "device_replaced",
        "other_account",
        "unverified_generation",
        "withdrawn_local_session",
    ] {
        let mut rejected = input.clone();
        match branch {
            "expired" => {
                rejected.credential_expires_at =
                    Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1))
            }
            "device_replaced" => {
                rejected
                    .watch_delivery_device
                    .as_mut()
                    .unwrap()
                    .authorization_ref
                    .commit_id = arkret_wire::StreamCommitId::from_digest([57; 32])
            }
            "other_account" => {
                rejected
                    .remote_watch_read
                    .as_mut()
                    .unwrap()
                    .0
                    .watcher_actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                    account.principal_id.clone(),
                    arkret_wire::DidCoreId::new("ak:did_core:web:other-account-station.example")
                        .unwrap(),
                ))
            }
            "unverified_generation" => {
                rejected.remote_watch_read.as_mut().unwrap().2.generation += 1
            }
            "withdrawn_local_session" => {
                rejected.watch_local_session = Some((
                    "withdrawn-watch-session".to_owned(),
                    coland_storage::AccountPk(1),
                ));
            }
            _ => unreachable!(),
        }
        assert!(
            store
                .acquire_committed_content_delivery(&account, &local, &rejected)
                .await
                .is_err(),
            "{branch}"
        );
        assert_eq!(footprint(&pool).await, baseline, "{branch} is read-only");
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE sessions SET revoked_at=now() WHERE id=$1")
        .bind::<Text, _>("watch-live-session")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(matches!(
        store
            .acquire_committed_content_delivery(&account, &local, &input)
            .await,
        Err(coland_storage::PersistenceError::NotFound(_))
    ));
    assert_eq!(footprint(&pool).await, baseline);
}

#[tokio::test]
async fn a_missing_original_in_the_effective_namespace_never_proves_never_written() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "watch-incomplete-chain",
    ))
    .await;
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE stream_commits SET event_pk=NULL WHERE realm_id=$1 AND stream_position=0",
    )
    .bind::<Text, _>(discussion.realm_id().as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert!(matches!(
        read(&pool, &discussion).await,
        SelfExactCurrentRead::Unresolved(_)
    ));
}

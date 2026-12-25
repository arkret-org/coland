//! Planned handoff freezing, complete import and historical Snapshot reads on PG.
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFactEntry;
use arkret_wire::{ActorId, DetachedSignatureContext, EventKind, StreamCommitAuthorityRef};
use coland_storage::authority_ports::*;
use coland_storage::{EventCommitUnitOfWork, SelfProducerCommitGuard};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::{device_authorization_history, historical_human};
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use historical_human::{HumanFixture, ordinary_realm};

async fn request(
    fixture: &HumanFixture,
    pool: &PgPool,
    previous: &coland_storage::AuthorityCommitTransaction,
    kind: EventKind,
    payload: serde_json::Value,
) -> coland_storage::EventCommitRequest {
    let at = previous.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let raw = ordinary_realm::next_request_for_actor(
        previous,
        kind,
        ActorId::account(fixture.pcr.history.account.clone()),
        payload,
        at,
    );
    let event = device_authorization_history::sign_event(
        raw.authority_commit.event,
        fixture.pcr.history.device_verification_method.clone(),
        fixture.pcr.history.founding_device_signing_seed,
    );
    let mut request = ordinary_realm::request_for_event(previous, event, at);
    request.realm_fanout_source = Some(arkret_wire::EventAdmissionSubmission::new(
        request.authority_commit.event.clone(),
    ));
    request.self_producer_guard = Some(SelfProducerCommitGuard::HumanDevice(fixture.guard.clone()));
    ordinary_realm::source_request(pool, request).await
}

async fn inventory(
    store: &PgAuthorityCommitStore,
    realm: &arkret_wire::RealmId,
) -> Vec<HistoricalProducerSignerFactEntry> {
    let mut entries = Vec::new();
    for full in store.handoff_originals(realm).await.unwrap() {
        if full.commit.producer_signer_fact_digest.is_some() {
            entries.push(HistoricalProducerSignerFactEntry {
                target: arkret_wire::CommittedEventRef {
                    event_id: full.event.event_id.clone(),
                    commit_id: full.commit.commit_id.clone(),
                    stream_ref: full.commit.stream_ref.clone(),
                    stream_position: full.commit.stream_position,
                },
                producer_signer_fact: store
                    .producer_signer_fact(&full.event, &full.commit)
                    .await
                    .unwrap()
                    .unwrap(),
            });
        }
    }
    entries.sort_by_key(|entry| {
        (
            arkret_canonical::canonical_json_bytes(&entry.target.stream_ref).unwrap(),
            entry.target.stream_position,
            entry.target.event_id.to_string(),
            entry.target.commit_id.to_string(),
        )
    });
    entries
}

#[tokio::test]
async fn every_stream_checks_genesis_successors_and_cross_stream_predecessors() {
    // This is the PG append boundary, after the caller's domain admission.
    // It does not assert Sidecar membership or plaintext eligibility.
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = Box::pin(HumanFixture::new(
        &pool,
        "did:web:stream-chain.example".parse().unwrap(),
    ))
    .await;
    Box::pin(fixture.admit(&pool)).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let realm_tail = fixture.unit.transactions.last().unwrap().clone();
    let pcr_tail = fixture.pcr.unit.transactions.last().unwrap().clone();
    let sidecar = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [62; 32],
    ));
    let pcr_foreign = pcr_tail.commit.commit_id.clone();
    let cases = [
        (
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_tail.event.require_realm_id().expect("Realm fixture"),
            },
            realm_tail.clone(),
            true,
        ),
        (
            arkret_wire::ScopeRef::Realm { realm_id: sidecar },
            realm_tail.clone(),
            false,
        ),
        (
            arkret_wire::ScopeRef::Realm {
                realm_id: pcr_tail.event.require_realm_id().expect("Realm fixture"),
            },
            pcr_tail,
            true,
        ),
    ];
    for (scope, mut previous, held) in cases {
        let foreign = if previous.event.require_realm_id().expect("Realm fixture")
            == realm_tail.event.require_realm_id().expect("Realm fixture")
        {
            pcr_foreign.clone()
        } else {
            realm_tail.commit.commit_id.clone()
        };
        let stream = arkret_wire::StreamRef::from_scope(&scope, None).unwrap();
        for offset in 0..2 {
            let at = previous.commit.committed_at + jiff::SignedDuration::from_secs(1);
            let raw = ordinary_realm::event_for_actor(
                EventKind::MessageCreate,
                scope.clone(),
                ActorId::account(fixture.pcr.history.account.clone()),
                serde_json::json!({
                    "strand_id":arkret_wire::StrandId::from_event_id(&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[63;32])),
                    "track_name":"discussion","content":{"kind":"ak.content.text","body":"append boundary","format":"plain"}
                }),
                at,
            );
            let event = device_authorization_history::sign_event(
                raw,
                fixture.pcr.history.device_verification_method.clone(),
                fixture.pcr.history.founding_device_signing_seed,
            );
            let mut request = historical_human::request_for_event(&fixture, &previous, event, at);
            request.authority_commit.commit.stream_ref = stream.clone();
            if !held && offset == 0 {
                request.authority_commit.commit.stream_position = 0;
                request.authority_commit.commit.previous_commit_ref = None;
            }
            historical_human::seal_commit(
                &mut request.authority_commit.commit,
                &fixture.pcr.history.station_did,
            );
            store
                .queue_event(&request.authority_commit.event, at)
                .await
                .unwrap();
            let before = store.held_stream_head_commit(&stream).await.unwrap();
            for negative in 0..3 {
                let mut bad = request.authority_commit.clone();
                match negative {
                    0 => bad.commit.stream_position += 2,
                    1 => {
                        if bad.commit.stream_position > 0 {
                            bad.commit.stream_position -= 1;
                        } else {
                            bad.commit.stream_position = 1;
                        }
                    }
                    _ => bad.commit.previous_commit_ref = Some(foreign.clone()),
                }
                bad.commit.commit_id =
                    arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                        arkret_canonical::canonical_json_bytes(
                            &arkret_canonical::unsigned_value(
                                &bad.commit,
                                &["commit_id", "signature"],
                            )
                            .unwrap(),
                        )
                        .unwrap(),
                    ));
                bad.commit.signature = arkret_signatures::detached_object::sign_detached_object(
                    &arkret_canonical::unsigned_value(&bad.commit, &["signature"]).unwrap(),
                    DetachedSignatureContext::StreamCommit,
                    bad.commit.signature.verification_method.clone(),
                    bad.commit.committed_at,
                    &ed25519_dalek::SigningKey::from_bytes(
                        &historical_human::station_authority_seed(),
                    ),
                )
                .unwrap();
                assert!(
                    store.commit_transaction(&bad).await.is_err(),
                    "{stream:?} negative {negative}"
                );
                assert_eq!(
                    store.held_stream_head_commit(&stream).await.unwrap(),
                    before
                );
            }
            assert_eq!(
                store
                    .commit_transaction(&request.authority_commit)
                    .await
                    .unwrap(),
                coland_storage::AuthorityCommitWriteOutcome::Committed
            );
            assert_eq!(
                store
                    .commit_transaction(&request.authority_commit)
                    .await
                    .unwrap(),
                coland_storage::AuthorityCommitWriteOutcome::Duplicate
            );
            previous = request.authority_commit;
        }
    }
}

#[test]
fn handoff_freezes_writes_preserves_current_and_reads_old_snapshots() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "coland_http::state::authority_call_deadline=debug",
        ))
        .with_test_writer()
        .try_init();
    std::thread::spawn(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(Box::pin(call_current_handoff_scenario()));
    })
    .join()
    .unwrap();
}

#[test]
fn call_empty_deadline_requires_a_committed_explicit_last_leave() {
    std::thread::spawn(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(Box::pin(call_empty_deadline_scenario()));
    })
    .join()
    .unwrap();
}

async fn call_empty_deadline_scenario() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture_pool = pool.clone();
    let fixture = tokio::spawn(async move {
        std::sync::Arc::new(
            Box::pin(HumanFixture::new(
                &fixture_pool,
                "did:web:call-empty-current.example".parse().unwrap(),
            ))
            .await,
        )
    })
    .await
    .unwrap();
    let admitted_pool = pool.clone();
    let admitted_fixture = fixture.clone();
    tokio::spawn(async move {
        Box::pin(admitted_fixture.admit(&admitted_pool)).await;
    })
    .await
    .unwrap();

    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let account = &fixture.pcr.history.account;
    let actor = ActorId::account(account.clone());
    let device = &fixture.pcr.history.founding_device_id;
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: device.clone(),
    };
    let created = Box::pin(isolated_request(
        &fixture,
        &pool,
        fixture.unit.transactions.last().unwrap(),
        EventKind::CallCreate,
        serde_json::json!({"initial_state":"connecting"}),
    ))
    .await;
    Box::pin(isolated_commit(&pool, created.clone()))
        .await
        .unwrap();
    let call = arkret_wire::CallId::from_event_id(&created.authority_commit.event.event_id);
    let joined = Box::pin(isolated_request(
        &fixture,
        &pool,
        &created.authority_commit,
        EventKind::CallState,
        serde_json::json!({
            "call_id":call,
            "roster_delta":{"operation":"join","participant":{"actor_id":actor,"endpoint":endpoint}},
            "state_transition":{"from":"connecting","to":"active"}
        }),
    ))
    .await;
    Box::pin(isolated_commit(&pool, joined.clone()))
        .await
        .unwrap();
    let now = joined.authority_commit.commit.committed_at;
    let later = now + jiff::SignedDuration::from_mins(10);
    let issuer = &account.station_id;
    // Silence leaves the roster intact. A confirmed deactivation selects exactly
    // the original leg and roster revision. A recovered account invalidates it.
    {
        use diesel::sql_types::Text;
        use diesel_async::RunQueryDsl as _;
        assert!(
            store
                .due_call_departures(issuer, later)
                .await
                .unwrap()
                .is_empty()
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("INSERT INTO accounts(principal_id,station_id,disabled_at)
            VALUES($1,$2,now()) ON CONFLICT(station_id,principal_id) DO UPDATE SET disabled_at=now()")
            .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(issuer.as_str())
            .execute(&mut conn).await.unwrap();
        drop(conn);
        let departures = store.due_call_departures(issuer, later).await.unwrap();
        assert_eq!(departures.len(), 1);
        let departure = &departures[0];
        assert_eq!(departure.actor, actor);
        assert_eq!(departure.endpoint, endpoint);
        assert_eq!(
            departure.basis.source_commit,
            joined.authority_commit.commit.commit_id
        );
        assert_eq!(
            departure.basis.roster_commit.as_ref(),
            Some(&joined.authority_commit.commit.commit_id)
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "UPDATE accounts SET disabled_at=NULL WHERE principal_id=$1 AND station_id=$2",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(issuer.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
        drop(conn);
        assert!(
            store
                .due_call_departures(issuer, later)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        store
            .due_call_deadlines(issuer, later)
            .await
            .unwrap()
            .iter()
            .all(|due| due.call_id != call)
    );

    let stale = Box::pin(isolated_request(
        &fixture,
        &pool,
        &joined.authority_commit,
        EventKind::CallState,
        serde_json::json!({"call_id":call,"roster_delta":{"operation":"leave","actor_id":actor,
            "endpoint":endpoint,"expected_commit_id":created.authority_commit.commit.commit_id}}),
    ))
    .await;
    let error = Box::pin(isolated_commit(&pool, stale)).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::FailedPrecondition),
    );
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(detail)
            if detail == "failed_precondition: roster revision changed"),
        "expected the roster CAS rejection, got {error:?}",
    );
    assert!(
        store
            .due_call_deadlines(issuer, later)
            .await
            .unwrap()
            .iter()
            .all(|due| due.call_id != call)
    );

    let left = Box::pin(isolated_request(
        &fixture,
        &pool,
        &joined.authority_commit,
        EventKind::CallState,
        serde_json::json!({"call_id":call,"roster_delta":{"operation":"leave","actor_id":actor,
            "endpoint":endpoint,"expected_commit_id":joined.authority_commit.commit.commit_id}}),
    ))
    .await;
    Box::pin(isolated_commit(&pool, left.clone()))
        .await
        .unwrap();
    let expected = left.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(120);
    let early = expected - jiff::SignedDuration::from_millis(1);
    assert!(
        store
            .due_call_deadlines(issuer, early)
            .await
            .unwrap()
            .iter()
            .all(|due| due.call_id != call)
    );
    let due = store
        .due_call_deadlines(issuer, expected)
        .await
        .unwrap()
        .into_iter()
        .find(|due| due.call_id == call)
        .unwrap();
    assert_eq!(due.source_commit, joined.authority_commit.commit.commit_id);
    assert_eq!(
        due.roster_commit,
        Some(left.authority_commit.commit.commit_id)
    );
    assert_eq!(due.expires_at, expected);
}

#[test]
fn three_call_only_deadlines_write_terminal_originals() {
    std::thread::spawn(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(Box::pin(call_deadline_terminals_scenario()));
    })
    .join()
    .unwrap();
}

async fn call_deadline_terminals_scenario() {
    use arkret_canonical::Timestamp;
    use arkret_models_collaboration::events_payloads::call::CallLifecycleState as State;
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
    use arkret_wire::{CallId, Did, StreamCommitId};
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl;
    use jiff::SignedDuration;
    use serde_json::json;

    #[derive(diesel::QueryableByName)]
    struct TerminalCommit {
        #[diesel(sql_type = Text)]
        current_commit_id: String,
    }

    struct Expected {
        call_id: CallId,
        from: State,
        to: State,
        source_commit: StreamCommitId,
        roster_commit: Option<StreamCommitId>,
        expires_at: Timestamp,
        failure_reason: Option<&'static str>,
    }

    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let station: Did = "did:web:call-terminal-deadlines.example".parse().unwrap();
    // Sign and admit the ordinary Realm and its Calls at genuine historical cuts.
    // No SQL timestamp edits, global clock changes or test-only production guard.
    let past = arkret_canonical::Timestamp::now() - SignedDuration::from_mins(5);
    let fixture_pool = pool.clone();
    let fixture_station = station.clone();
    let fixture = tokio::spawn(async move {
        std::sync::Arc::new(
            Box::pin(HumanFixture::new_at(&fixture_pool, fixture_station, past)).await,
        )
    })
    .await
    .unwrap();
    let admission = fixture.clone();
    let admission_pool = pool.clone();
    tokio::spawn(async move { Box::pin(admission.admit(&admission_pool)).await })
        .await
        .unwrap();

    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let account = &fixture.pcr.history.account;
    let station_id = &account.station_id;
    let mut head = fixture.unit.transactions.last().unwrap().clone();
    let realm = head.event.require_realm_id().expect("Realm fixture");
    let mut expected = Vec::new();
    for (initial_state, from, to, timeout, failure_reason) in [
        ("ringing", State::Ringing, State::Missed, 60, None),
        (
            "connecting",
            State::Connecting,
            State::Failed,
            120,
            Some("media_negotiation_timeout"),
        ),
    ] {
        head = append_deadline_fixture_event(
            &fixture,
            &pool,
            &head,
            EventKind::CallCreate,
            json!({"initial_state":initial_state}),
        )
        .await;
        expected.push(Expected {
            call_id: CallId::from_event_id(&head.event.event_id),
            from,
            to,
            source_commit: head.commit.commit_id.clone(),
            roster_commit: None,
            expires_at: head.commit.committed_at + SignedDuration::from_secs(timeout),
            failure_reason,
        });
    }
    head = append_deadline_fixture_event(
        &fixture,
        &pool,
        &head,
        EventKind::CallCreate,
        json!({"initial_state":"connecting"}),
    )
    .await;
    let active_id = CallId::from_event_id(&head.event.event_id);
    let actor = ActorId::account(account.clone());
    let device = &fixture.pcr.history.founding_device_id;
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: device.clone(),
    };
    let activated = append_deadline_fixture_event(
        &fixture,
        &pool,
        &head,
        EventKind::CallState,
        json!({
            "call_id":active_id,
            "state_transition":{"from":"connecting","to":"active"},
            "roster_delta":{"operation":"join","participant":{"actor_id":actor,"endpoint":endpoint}}
        }),
    )
    .await;
    let left = append_deadline_fixture_event(
        &fixture,
        &pool,
        &activated,
        EventKind::CallState,
        json!({
            "call_id":active_id,
            "roster_delta":{"operation":"leave","actor_id":actor,"endpoint":endpoint,
                "expected_commit_id":activated.commit.commit_id}
        }),
    )
    .await;
    expected.push(Expected {
        call_id: active_id,
        from: State::Active,
        to: State::Ended,
        source_commit: activated.commit.commit_id,
        roster_commit: Some(left.commit.commit_id),
        expires_at: left.commit.committed_at + SignedDuration::from_secs(120),
        failure_reason: None,
    });

    for want in &expected {
        let early = want.expires_at - SignedDuration::from_millis(1);
        assert!(
            store
                .due_call_deadlines(station_id, early)
                .await
                .unwrap()
                .iter()
                .all(|entry| entry.call_id != want.call_id)
        );
        let due = store
            .due_call_deadlines(station_id, want.expires_at)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.call_id == want.call_id)
            .expect("origin Call commit and exact deadline agree");
        assert_eq!(due.from, want.from);
        assert_eq!(due.source_commit, want.source_commit);
        assert_eq!(due.roster_commit, want.roster_commit);
        assert_eq!(due.expires_at, want.expires_at);
        assert_eq!(due.generation, 0);
    }

    let station_seed = historical_human::station_authority_seed();
    let mut config = coland_test_support::app_config();
    config.station_signing_key_seed = Some(station_seed);
    let mut identity = coland_test_support::fixture_service_identity(&config);
    let arkret_identity::service_identity::DidCoreIdentityState::Ready { identity: ready } =
        &mut identity
    else {
        panic!("deadline fixture Station has no identity")
    };
    ready.did = station;
    ready.service_id = station_id.clone();
    let state = coland_test_support::app_state_with_identity(
        config,
        std::sync::Arc::new(coland_storage_postgres::PgPersistenceStore::new(
            pool.clone(),
        )),
        identity,
        station_seed,
    );
    let worker = coland_http::state::spawn_call_deadline_worker(state);
    let terminals = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let mut terminal_count = 0;
            for want in &expected {
                let current = store
                    .call_current_cut(&realm, &want.call_id, &actor)
                    .await
                    .unwrap()
                    .unwrap();
                if current.lifecycle == want.to {
                    terminal_count += 1;
                }
            }
            if terminal_count == expected.len() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    worker.abort();
    terminals.expect("production Station must write each terminal Call state");
    let accepted = store.handoff_originals(&realm).await.unwrap();
    for want in &expected {
        // The cut's stream head advances for all three Calls. Read the exact
        // lifecycle revision of this Call, not the stream-wide head.
        let terminal = {
            let mut conn = pool.get().await.unwrap();
            diesel::sql_query(
                "SELECT current_commit_id FROM call_state_current_states WHERE realm_id=$1 AND call_id=$2",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(want.call_id.as_str())
            .get_result::<TerminalCommit>(&mut *conn)
            .await
            .unwrap()
        };
        let full = accepted
            .iter()
            .find(|full| full.commit.commit_id.as_str() == terminal.current_commit_id)
            .expect("the exact terminal revision carries its accepted original");
        let event = &full.event;
        let commit = &full.commit;
        assert_eq!(event.kind, EventKind::CallState);
        assert_eq!(
            event.actor_id,
            ActorId::Service {
                service_id: station_id.clone()
            }
        );
        assert_eq!(event.payload["call_id"], json!(want.call_id));
        let transition = &event.payload["state_transition"];
        assert_eq!(transition["from"], json!(want.from));
        assert_eq!(transition["to"], json!(want.to));
        assert_eq!(
            transition.get("failure_reason_code"),
            want.failure_reason.map(|value| json!(value)).as_ref()
        );
        let signed_basis = &transition["timeout_basis"];
        assert_eq!(
            signed_basis["expected_commit_id"],
            json!(want.source_commit)
        );
        assert_eq!(
            signed_basis.get("expected_roster_commit_id"),
            want.roster_commit
                .as_ref()
                .map(|value| json!(value))
                .as_ref()
        );
        assert_eq!(signed_basis["governance_generation"], "0");
        assert!(event.created_at >= want.expires_at);
        assert_eq!(commit.governance_generation, 0);
        assert_eq!(commit.stream_ref, left.commit.stream_ref);
        let fact = store
            .producer_signer_fact(event, commit)
            .await
            .unwrap()
            .expect("accepted terminal must retain the original Station signer fact");
        assert_eq!(
            commit.producer_signer_fact_digest,
            Some(fact.digest().unwrap())
        );
        let HistoricalProducerSignerFact::CallService(fact) = fact else {
            panic!("deadline cannot be attributed to another producer class")
        };
        assert_eq!(fact.actor, event.actor_id);
        assert_eq!(
            fact.verification_method,
            event.producer_proof.as_ref().unwrap().verification_method
        );
        assert_eq!(fact.accepted_at, commit.committed_at);
        assert_eq!(fact.key.governance_generation, commit.governance_generation);
        assert!(fact.key.media_assignment_ref.is_none());
    }
    assert!(
        store
            .due_call_deadlines(station_id, arkret_canonical::Timestamp::now())
            .await
            .unwrap()
            .is_empty()
    );
}

async fn append_deadline_fixture_event(
    fixture: &std::sync::Arc<HumanFixture>,
    pool: &PgPool,
    head: &coland_storage::AuthorityCommitTransaction,
    kind: EventKind,
    payload: serde_json::Value,
) -> coland_storage::AuthorityCommitTransaction {
    let request = Box::pin(isolated_request(fixture, pool, head, kind, payload)).await;
    let accepted = request.authority_commit.clone();
    Box::pin(isolated_commit(pool, request)).await.unwrap();
    accepted
}
async fn call_current_handoff_scenario() {
    eprintln!("[2133-handoff] starting complete PG fixture");
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture_pool = pool.clone();
    let fixture = tokio::spawn(async move {
        std::sync::Arc::new(
            Box::pin(HumanFixture::new(
                &fixture_pool,
                "did:web:handoff-old.example".parse().unwrap(),
            ))
            .await,
        )
    })
    .await
    .unwrap();
    let admitted_fixture = fixture.clone();
    let admitted_pool = pool.clone();
    tokio::spawn(async move {
        Box::pin(admitted_fixture.admit(&admitted_pool)).await;
    })
    .await
    .unwrap();
    eprintln!("[2133-handoff] accepted founder fixture");
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let mut watch_tail = fixture.unit.transactions.last().unwrap().clone();
    let realm = watch_tail.event.require_realm_id().expect("Realm fixture");
    let watcher = ActorId::account(fixture.pcr.history.account.clone());
    let mut strands = Vec::new();
    for label in ["Written Watch", "Never Written Watch"] {
        let created_at = watch_tail.commit.committed_at + jiff::SignedDuration::from_secs(1);
        eprintln!("[call-current-handoff] preparing Strand {label}");
        let create = Box::pin(isolated_request(
            &fixture,
            &pool,
            &watch_tail,
            EventKind::StrandCreate,
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
                "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":label},"state":"active","created_by":watcher,
                "created_at":arkret_canonical::format_timestamp_canonical(created_at)}}),
        ))
        .await;
        eprintln!("[call-current-handoff] admitting Strand {label}");
        Box::pin(isolated_commit(&pool, create.clone()))
            .await
            .unwrap();
        strands.push(arkret_wire::StrandId::from_event_id(
            &create.authority_commit.event.event_id,
        ));
        watch_tail = create.authority_commit;
    }
    let set = Box::pin(isolated_request(
        &fixture,
        &pool,
        &watch_tail,
        EventKind::StrandWatchSet,
        serde_json::json!({"strand_id":strands[0],"level":"all","level_public":true,"expected_commit_id":null}),
    ))
    .await;
    Box::pin(isolated_commit(&pool, set.clone())).await.unwrap();
    let clear = Box::pin(isolated_request(&fixture, &pool, &set.authority_commit, EventKind::StrandWatchSet,
        serde_json::json!({"strand_id":strands[0],"level":null,"expected_commit_id":set.authority_commit.commit.commit_id}))).await;
    Box::pin(isolated_commit(&pool, clear.clone()))
        .await
        .unwrap();
    watch_tail = clear.authority_commit.clone();
    let call = Box::pin(isolated_request(
        &fixture,
        &pool,
        &watch_tail,
        EventKind::CallCreate,
        serde_json::json!({"initial_state":"connecting"}),
    ))
    .await;
    Box::pin(isolated_commit(&pool, call.clone()))
        .await
        .unwrap();
    let call_id = arkret_wire::CallId::from_event_id(&call.authority_commit.event.event_id);
    let device = &fixture.pcr.history.founding_device_id;
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: device.clone(),
    };
    let media_key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
    let multikey =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(media_key.verifying_key().as_bytes());
    let issuer_did: arkret_wire::Did = format!("did:key:{multikey}").parse().unwrap();
    let issuer = arkret_wire::project_did_to_core_id(&issuer_did).unwrap();
    let issuer_kid = arkret_wire::DidUrl::new(format!("{issuer_did}#{multikey}")).unwrap();
    let service = Box::pin(isolated_request(
        &fixture,
        &pool,
        &call.authority_commit,
        EventKind::RealmSettingsUpdate,
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&call.authority_commit,"media_service",serde_json::json!({"service_id":issuer,"foci":[{            "focus_handle":"handoff-media","focus_kind":"livekit",            "token_endpoint":"https://media.example/token","connect_url":"wss://media.example"        }]})).await,
    ))
    .await;
    Box::pin(isolated_commit(&pool, service.clone()))
        .await
        .unwrap();
    let participant = format!("ak:rtc_participant:{}", uuid::Uuid::now_v7());
    let expires_at =
        service.authority_commit.commit.committed_at + jiff::SignedDuration::from_mins(10);
    let fields = arkret_signatures::media::ParticipantBindingContext {
        actor_id: &watcher,
        call_id: &call_id,
        endpoint: &endpoint,
        expires_at,
        focus_handle: "handoff-media",
        participant_id: &participant,
        scope_ref: &arkret_wire::ScopeRef::realm((&realm).clone()),
        issuer_kid: issuer_kid.as_str(),
        media: arkret_models_collaboration::call_invitation::CallInvitationMedia {
            audio: true,
            video: false,
            screen: false,
        },
    };
    use ed25519_dalek::Signer as _;
    let signature = arkret_canonical::base64url_encode(
        media_key
            .sign(&arkret_signatures::media::participant_binding_signing_input(&fields).unwrap())
            .to_bytes(),
    );
    let signed_media = fields.media;
    use arkret_models_collaboration::events_payloads::call::{
        CallParticipant, CallParticipantMedia, CallRosterDelta, ParticipantBinding,
    };
    let roster_delta = CallRosterDelta::Join {
        participant: CallParticipant {
            answer_invitation: None,
            actor_id: watcher.clone(),
            endpoint: endpoint.clone(),
            joined_at: None,
            foci_preferred: None,
            participant_id: Some(participant),
            participant_binding: Some(ParticipantBinding {
                expires_at,
                issuer_kid,
                signature,
            }),
            media: Some(CallParticipantMedia {
                audio: Some(signed_media.audio),
                video: Some(signed_media.video),
                screen: Some(signed_media.screen),
            }),
            focus_handle: Some("handoff-media".into()),
        },
    };
    let mut joined = Box::pin(isolated_request(
        &fixture,
        &pool,
        &service.authority_commit,
        EventKind::CallState,
        serde_json::json!({
            "call_id": call_id,
            "focus": {"call_topology_kind": "sfu", "session_focus": "handoff-media"},
            "roster_delta": roster_delta,
        }),
    ))
    .await;
    joined.verified_media_participant = arkret_signatures::media::VerifiedCallParticipant::verify(
        &joined.authority_commit.event,
        &issuer,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: media_key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    Box::pin(isolated_commit(&pool, joined.clone()))
        .await
        .unwrap();
    let kick_at = joined.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let kicked = Box::pin(isolated_request(&fixture, &pool, &joined.authority_commit, EventKind::CallState,
        serde_json::json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":watcher,"endpoint":endpoint,"action":"kick",
            "removed_by":watcher.signing_principal_id().unwrap(),"removed_at":arkret_canonical::format_timestamp_canonical(kick_at)
        }}}))).await;
    Box::pin(isolated_commit(&pool, kicked.clone()))
        .await
        .unwrap();
    let ringing = Box::pin(isolated_request(
        &fixture,
        &pool,
        &kicked.authority_commit,
        EventKind::CallCreate,
        serde_json::json!({"initial_state":"ringing"}),
    ))
    .await;
    Box::pin(isolated_commit(&pool, ringing.clone()))
        .await
        .unwrap();
    let ringing_id = arkret_wire::CallId::from_event_id(&ringing.authority_commit.event.event_id);
    let original_deadline =
        ringing.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(60);
    let original = store
        .due_call_deadlines(&fixture.pcr.history.account.station_id, original_deadline)
        .await
        .unwrap()
        .into_iter()
        .find(|due| due.call_id == ringing_id)
        .unwrap();
    assert_eq!(
        original.source_commit,
        ringing.authority_commit.commit.commit_id
    );
    assert_eq!(original.expires_at, original_deadline);
    watch_tail = ringing.authority_commit.clone();
    let tail = &watch_tail;
    let account = fixture.pcr.history.account.clone();
    let next: arkret_wire::DidCoreId = "ak:did_core:web:handoff-new.example".parse().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    let successor_key = ed25519_dalek::SigningKey::from_bytes(&[84; 32]);
    let at = arkret_canonical::Timestamp::now();
    let sign_old = |material: &coland_storage::RealmStateSnapshotMaterial| {
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            material,
            arkret_wire::DidUrl::new("did:web:handoff-old.example#authority").unwrap(),
            &key,
            at,
        )
        .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
    };
    let old_snapshot = store
        .issue_realm_state_snapshot_for_account(&realm, &account, &account.station_id, &sign_old)
        .await
        .unwrap()
        .unwrap();
    eprintln!("[2133-handoff] issued original Snapshot");
    for payload in [
        serde_json::json!({"expected_governance_generation":"1","expected_realm_stream_commit_id":tail.commit.commit_id,"new_governance_station_id":next}),
        serde_json::json!({"expected_governance_generation":"0","expected_realm_stream_commit_id":arkret_wire::StreamCommitId::from_digest([7;32]),"new_governance_station_id":next}),
        serde_json::json!({"expected_governance_generation":"0","expected_realm_stream_commit_id":tail.commit.commit_id,"new_governance_station_id":account.station_id}),
    ] {
        let bad = Box::pin(isolated_request(
            &fixture,
            &pool,
            tail,
            EventKind::RealmGovernanceStationChange,
            payload,
        ))
        .await;
        assert!(Box::pin(isolated_commit(&pool, bad)).await.is_err());
        assert_eq!(
            store.current_authority(&realm).await.unwrap(),
            Some(tail.expected_authority.clone())
        );
    }
    let change = Box::pin(isolated_request(&fixture,&pool,tail,EventKind::RealmGovernanceStationChange,
        serde_json::json!({"expected_governance_generation":"0","expected_realm_stream_commit_id":tail.commit.commit_id,"new_governance_station_id":next}))).await;
    Box::pin(isolated_commit(&pool, change.clone()))
        .await
        .unwrap();
    assert!(
        store
            .due_call_deadlines(&account.station_id, original_deadline)
            .await
            .unwrap()
            .iter()
            .all(|candidate| candidate.call_id != ringing_id)
    );
    let later = Box::pin(isolated_request(
        &fixture,
        &pool,
        &change.authority_commit,
        EventKind::RealmProfile,
        serde_json::json!({
            "expected_commit_id": fixture.unit.transactions[1].commit.commit_id,
            "profile": {"schema":"ak.schema.realm_profile.v1","title":"Must not commit"}
        }),
    ))
    .await;
    assert!(
        Box::pin(isolated_commit(&pool, later.clone()))
            .await
            .is_err()
    );
    let material = store
        .realm_state_snapshot_material(&realm)
        .await
        .unwrap()
        .unwrap();
    let snapshot = sign_old(&material).unwrap();
    let facts = inventory(&store, &realm).await;
    let heads = material.visible_stream_heads.clone();
    let (management, private_bytes) = store.export_management_private_state(&realm).await.unwrap();
    store
        .import_management_private_state(&management, &private_bytes)
        .await
        .unwrap();
    let mut handoff = arkret_wire::RealmAuthorityHandoff {
        private_state_digest: management.digest().unwrap().to_string(),
        mls_admission_floor_at: None,
        handoff_id: arkret_wire::RealmAuthorityHandoffId::from_digest([41; 32]),
        realm_id: realm.clone(),
        from_generation: 0,
        to_generation: 1,
        from_service_id: account.station_id.clone(),
        to_service_id: next.clone(),
        change_event_ref: change.authority_commit.event.event_id.clone(),
        change_commit_id: change.authority_commit.commit.commit_id.clone(),
        final_stream_heads_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&heads).unwrap(),
        )
        .unwrap(),
        snapshot_ref: snapshot.snapshot_id.clone(),
        old_authority_signature: ordinary_realm::signature(&account.station_id, at),
        new_authority_acceptance_signature: ordinary_realm::signature(&next, at),
    };
    let seal_handoff = |original: &mut arkret_wire::RealmAuthorityHandoff| {
        let core = arkret_canonical::unsigned_value(
            &*original,
            &[
                "handoff_id",
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        original.handoff_id = arkret_wire::RealmAuthorityHandoffId::from_digest(
            arkret_canonical::sha256_bytes(&arkret_canonical::canonical_json_bytes(&core).unwrap()),
        );
        let unsigned = arkret_canonical::unsigned_value(
            &*original,
            &[
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        original.old_authority_signature =
            arkret_signatures::detached_object::sign_detached_object(
                &unsigned,
                DetachedSignatureContext::RealmAuthorityHandoffOld,
                arkret_wire::DidUrl::new("did:web:handoff-old.example#authority").unwrap(),
                at,
                &key,
            )
            .unwrap();
        original.new_authority_acceptance_signature =
            arkret_signatures::detached_object::sign_detached_object(
                &unsigned,
                DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
                arkret_wire::DidUrl::new("did:web:handoff-new.example#authority").unwrap(),
                at,
                &successor_key,
            )
            .unwrap();
    };
    seal_handoff(&mut handoff);
    let mut missing = handoff.clone();
    missing.private_state_digest = format!("sha256:{}", "0".repeat(64));
    seal_handoff(&mut missing);
    assert!(
        store
            .install_handoff_with_private_state(
                &missing,
                &heads,
                &snapshot.manifest().unwrap(),
                &management
            )
            .await
            .is_err()
    );
    let mut partial = material.clone();
    partial.current_state_entries.pop();
    let partial_snapshot = sign_old(&partial).unwrap();
    let mut partial_handoff = handoff.clone();
    partial_handoff.snapshot_ref = partial_snapshot.snapshot_id.clone();
    seal_handoff(&mut partial_handoff);
    assert!(
        store
            .install_handoff_with_private_state(
                &partial_handoff,
                &heads,
                &partial_snapshot.manifest().unwrap(),
                &management
            )
            .await
            .is_err()
    );
    assert_eq!(
        store.current_authority(&realm).await.unwrap(),
        Some(tail.expected_authority.clone())
    );
    store
        .install_handoff_with_private_state(
            &handoff,
            &heads,
            &snapshot.manifest().unwrap(),
            &management,
        )
        .await
        .unwrap();
    eprintln!("[2133-handoff] activated complete handoff");
    store
        .install_handoff_with_private_state(
            &handoff,
            &heads,
            &snapshot.manifest().unwrap(),
            &management,
        )
        .await
        .unwrap();
    eprintln!("[2133-handoff] replayed complete handoff");
    assert!(Box::pin(isolated_commit(&pool, later)).await.is_err());
    eprintln!("[2133-handoff] refused old authority write");
    let installed = store.current_authority(&realm).await.unwrap().unwrap();
    assert_eq!(installed.generation, 1);
    assert_eq!(installed.service_id, next);
    let before_deadline = original_deadline - jiff::SignedDuration::from_millis(1);
    for (service, at) in [
        (&account.station_id, original_deadline),
        (&next, before_deadline),
    ] {
        assert!(
            store
                .due_call_deadlines(service, at)
                .await
                .unwrap()
                .iter()
                .all(|candidate| candidate.call_id != ringing_id)
        );
    }
    let resumed = store
        .due_call_deadlines(&next, original_deadline)
        .await
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.call_id == ringing_id)
        .unwrap();
    assert_eq!(
        resumed,
        coland_storage::CallDeadline {
            roster_commit: None,
            generation: 1,
            ..original
        }
    );
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 500,
    };
    let coland_storage::AccountStreamScan::Page(old_station_page) = store
        .scan_stream_for_account(&scan, &account, &account.station_id)
        .await
        .unwrap()
    else {
        panic!("the outgoing governor must retain its hosted Account's proved history");
    };
    old_station_page.validate_for_request(&scan).unwrap();
    eprintln!("[2133-handoff] outgoing self scan retained");
    assert_eq!(
        old_station_page.committed_events.last().unwrap().commit(),
        &change.authority_commit.commit
    );

    for (index, strand) in strands.iter().enumerate() {
        let query = coland_storage::WatchCellKey {
            realm_id: realm.clone(),
            strand_id: strand.clone(),
            watcher_actor_id: watcher.clone(),
        };
        match store
            .strand_watch_current_for_account(&query, &account, &next)
            .await
            .unwrap()
        {
            coland_storage::SelfExactCurrentRead::Answer(
                coland_storage::WatchCellRead::Current {
                    governance_generation,
                    current_state: result,
                    ..
                },
            ) if index == 0 => {
                assert_eq!(governance_generation, 1);
                assert_eq!(
                    result.revision.commit_id,
                    clear.authority_commit.commit.commit_id
                );
                assert_eq!(
                    serde_json::to_value(result.value).unwrap(),
                    serde_json::Value::Null
                );
            }
            coland_storage::SelfExactCurrentRead::Answer(
                coland_storage::WatchCellRead::NeverWritten {
                    governance_generation,
                    ..
                },
            ) if index == 1 => assert_eq!(governance_generation, 1),
            other => panic!("complete nonzero tenure must retain Watch presence: {other:?}"),
        }
    }
    let sign_new = |material: &coland_storage::RealmStateSnapshotMaterial| {
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            material,
            arkret_wire::DidUrl::new("did:web:handoff-new.example#authority").unwrap(),
            &successor_key,
            at,
        )
        .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
    };
    let new_snapshot = store
        .issue_realm_state_snapshot_for_account(&realm, &account, &next, &sign_new)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new_snapshot.governance_generation, 1);
    let roster = new_snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CallRoster { call_id: actual },
                value,
                ..
            } if actual == &call_id => Some(value),
            _ => None,
        })
        .unwrap();
    assert_eq!(roster["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        roster["last_source"]["source_commit"],
        serde_json::json!(joined.authority_commit.commit)
    );
    assert_eq!(
        roster["last_source"]["source_commit"]["governance_generation"],
        "0"
    );
    eprintln!("[2133-handoff] issued successor Snapshot");
    let minimum = store
        .realm_state_snapshot_material_for_account(&realm, &account)
        .await
        .unwrap()
        .unwrap();
    store
        .install_verified_account_snapshot(&account, &account.station_id, &new_snapshot, &minimum)
        .await
        .unwrap();
    eprintln!("[2133-handoff] retained verified successor Snapshot");
    assert_eq!(
        store
            .issue_realm_state_snapshot_for_account(
                &realm,
                &account,
                &account.station_id,
                &|_| panic!("verified current snapshot must retain its governance signature")
            )
            .await
            .unwrap(),
        Some(new_snapshot.clone())
    );
    eprintln!("[2133-handoff] outgoing exact successor Snapshot retained");

    assert_eq!(
        new_snapshot.current_state_entries,
        old_snapshot.current_state_entries
    );
    assert_ne!(new_snapshot.snapshot_id, old_snapshot.snapshot_id);
    let mut replay = handoff.clone();
    replay.new_authority_acceptance_signature.signature =
        arkret_wire::Base64UrlString::new("YmFk").unwrap();
    assert!(
        store
            .install_handoff_with_private_state(
                &replay,
                &heads,
                &snapshot.manifest().unwrap(),
                &management
            )
            .await
            .is_err()
    );
    eprintln!("[2133-handoff] refused changed handoff replay");
    // A new tenure extends the imported predecessor; it never restarts position.
    let mut next_tail = change.authority_commit.clone();
    next_tail.expected_authority = installed;
    let mut fresh = Box::pin(isolated_request(
        &fixture,
        &pool,
        &next_tail,
        EventKind::CallState,
        serde_json::json!({"call_id":call_id,"roster_delta":{"operation":"leave","actor_id":watcher,
            "endpoint":endpoint,"expected_commit_id":joined.authority_commit.commit.commit_id}}),
    ))
    .await;
    fresh.authority_commit.commit.governance_generation = 1;
    fresh.authority_commit.commit.authority_ref =
        StreamCommitAuthorityRef::Handoff(handoff.handoff_id.clone());
    historical_human::seal_commit(
        &mut fresh.authority_commit.commit,
        &"did:web:handoff-new.example".parse().unwrap(),
    );
    let fresh_commit = &mut fresh.authority_commit.commit;
    fresh_commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(fresh_commit, &["signature"]).unwrap(),
        DetachedSignatureContext::StreamCommit,
        arkret_wire::DidUrl::new("did:web:handoff-new.example#authority").unwrap(),
        fresh_commit.committed_at,
        &successor_key,
    )
    .unwrap();
    // The successor accepts an independent HTTP command. Keep this real
    // admission on its own default-runtime task, with cancellation tied to
    // the fixture, rather than nesting its poll stack in the whole lifecycle.
    let mut admissions = tokio::task::JoinSet::new();
    let successor_pool = pool.clone();
    let successor_request = fresh.clone();
    admissions.spawn(async move {
        PgEventCommitUnitOfWork::new(successor_pool)
            .commit_event(*successor_request)
            .await
            .unwrap();
    });
    admissions.join_next().await.unwrap().unwrap();
    let after = store
        .realm_state_snapshot_material_for_account(&realm, &account)
        .await
        .unwrap()
        .unwrap();
    let roster = after
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CallRoster { call_id: actual },
                value,
                ..
            } if actual == &call_id => Some(value),
            _ => None,
        })
        .unwrap();
    assert_eq!(roster["entries"], serde_json::json!([]));
    assert_eq!(
        roster["last_source"]["source_commit"],
        serde_json::json!(fresh.authority_commit.commit)
    );
    let moderation = after
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CallModeration { call_id: actual },
                value,
                ..
            } if actual == &call_id => Some(value),
            _ => None,
        })
        .unwrap();
    assert_eq!(moderation["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        moderation["last_source"]["source_commit"],
        serde_json::json!(kicked.authority_commit.commit)
    );
    eprintln!(
        "[call-current-handoff] original_generation_zero_sources=2 successor_empty_roster_last_source=1 retained_kick=1"
    );
    eprintln!("[2133-handoff] successor extended original chain");
    assert_eq!(
        fresh.authority_commit.commit.previous_commit_ref,
        Some(change.authority_commit.commit.commit_id)
    );
    store
        .install_handoff_with_private_state(
            &handoff,
            &heads,
            &snapshot.manifest().unwrap(),
            &management,
        )
        .await
        .unwrap();
    let application = coland_services::authority_commit::AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::new(std::sync::Arc::new(
            coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
        )),
        1024,
    );
    let frozen = application.handoff_originals(&realm, 0).await.unwrap();
    assert!(
        frozen
            .iter()
            .all(|full| full.commit.governance_generation == 0)
    );
    assert!(
        !frozen
            .iter()
            .any(|full| full.event.event_id == fresh.authority_commit.event.event_id)
    );
    assert_eq!(
        frozen
            .iter()
            .filter(|full| full.commit.producer_signer_fact_digest.is_some())
            .count(),
        facts.len()
    );
    let method = arkret_wire::DidUrl::new("did:web:handoff-new.example#authority").unwrap();
    let expiry = |at| {
        let request = ordinary_realm::next_request_for_actor(
            &fresh.authority_commit,
            EventKind::CallState,
            ActorId::Service {
                service_id: next.clone(),
            },
            serde_json::json!({"call_id": ringing_id,
            "state_transition": {"from":"ringing", "to":"missed",
                "timeout_basis": {
                    "expected_commit_id":resumed.source_commit,
                    "governance_generation":resumed.generation.to_string()
                }
            }}),
            at,
        );
        device_authorization_history::sign_event(
            request.authority_commit.event,
            method.clone(),
            [84; 32],
        )
    };
    let prepare_timeout = |event: arkret_wire::Event| {
        let mut request = ordinary_realm::request_for_event(
            &fresh.authority_commit,
            event.clone(),
            event.created_at,
        );
        request.self_producer_guard = Some(SelfProducerCommitGuard::CallDeadline(Box::new(
            coland_storage::CallDeadlineProducer {
                basis: resumed.clone(),
                issuer_id: next.clone(),
                method: method.clone(),
                public_key: successor_key.verifying_key().to_bytes(),
            },
        )));
        request.realm_fanout_source = Some(arkret_wire::EventAdmissionSubmission::new(event));
        request
    };
    let mut premature = prepare_timeout(expiry(before_deadline));
    use arkret_models_kernel::authority_commit::{
        CallServiceHistoricalSignerFact, CallServiceHistoricalSignerFactKind,
        HistoricalProducerSignerFact,
    };
    let signer_fact = HistoricalProducerSignerFact::CallService(CallServiceHistoricalSignerFact {
        kind: CallServiceHistoricalSignerFactKind::CallService,
        event_id: premature.authority_commit.event.event_id.clone(),
        actor: premature.authority_commit.event.actual_signer().clone(),
        verification_method: method.clone(),
        key: arkret_models_identity::CallServiceHistoricalSigningKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(successor_key.verifying_key().to_bytes()),
            )
            .unwrap(),
            governance_generation: resumed.generation,
            media_assignment_ref: None,
        },
        accepted_at: before_deadline,
    });
    premature.authority_commit = application
        .prepare_self_event_transaction_with_signer_fact(
            &premature.authority_commit.event,
            &next,
            method.clone(),
            &successor_key,
            before_deadline,
            Some(&signer_fact),
        )
        .await
        .unwrap();
    assert!(
        Box::pin(isolated_commit(&pool, Box::new(premature)))
            .await
            .is_err()
    );
    let mut config = coland_test_support::app_config();
    config.station_signing_key_seed = Some([84; 32]);
    let mut successor_identity = coland_test_support::fixture_service_identity(&config);
    let arkret_identity::service_identity::DidCoreIdentityState::Ready { identity } =
        &mut successor_identity
    else {
        panic!("successor Station fixture has no identity");
    };
    identity.did = "did:web:handoff-new.example".parse().unwrap();
    identity.service_id = next.clone();
    let successor_state = coland_test_support::app_state_with_identity(
        config,
        std::sync::Arc::new(coland_storage_postgres::PgPersistenceStore::new(
            pool.clone(),
        )),
        successor_identity,
        [84; 32],
    );
    let worker = coland_http::state::spawn_call_deadline_worker(successor_state);
    let remaining =
        std::time::Duration::try_from(original_deadline - arkret_canonical::Timestamp::now())
            .unwrap_or_default();
    let observed = tokio::time::timeout(remaining + std::time::Duration::from_secs(10), async {
        loop {
            let current = store
                .call_current_cut(&realm, &ringing_id, &watcher)
                .await
                .unwrap()
                .unwrap();
            if current.lifecycle
                == arkret_models_collaboration::events_payloads::call::CallLifecycleState::Missed
            {
                return current.head.commit_id;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    worker.abort();
    let commit_id = observed.expect("successor deadline worker did not submit");
    let accepted = store
        .handoff_originals(&realm)
        .await
        .unwrap()
        .into_iter()
        .find(|full| full.commit.commit_id == commit_id)
        .unwrap();
    assert_eq!(
        accepted.event.actor_id,
        ActorId::Service {
            service_id: next.clone()
        }
    );
    assert_eq!(accepted.event.kind, EventKind::CallState);
    assert!(accepted.event.created_at >= original_deadline);
    assert_eq!(
        accepted.event.payload["state_transition"]["timeout_basis"]["expected_commit_id"],
        resumed.source_commit.as_str()
    );
    assert!(accepted.commit.producer_signer_fact_digest.is_some());
    assert_eq!(accepted.commit.governance_generation, 1);
    assert_eq!(
        accepted.commit.previous_commit_ref,
        Some(fresh.authority_commit.commit.commit_id)
    );
    eprintln!(
        "[call-deadline-handoff] successor accepted its signed missed event at the original deadline"
    );
}

/// Keep producer-material preparation off the retained lifecycle poll frame.
async fn isolated_request(
    fixture: &std::sync::Arc<HumanFixture>,
    pool: &PgPool,
    previous: &coland_storage::AuthorityCommitTransaction,
    kind: EventKind,
    payload: serde_json::Value,
) -> Box<coland_storage::EventCommitRequest> {
    let fixture = fixture.clone();
    let pool = pool.clone();
    let previous = Box::new(previous.clone());
    tokio::spawn(async move {
        Box::new(Box::pin(request(&fixture, &pool, &previous, kind, payload)).await)
    })
    .await
    .unwrap()
}

/// Poll each real admission on a fresh default-stack worker, so the retained
/// lifecycle fixture never shares its poll frame with the accepting unit.
async fn isolated_commit(
    pool: &PgPool,
    request: Box<coland_storage::EventCommitRequest>,
) -> coland_storage::PersistenceResult<()> {
    let pool = pool.clone();
    let mut admissions = tokio::task::JoinSet::new();
    admissions.spawn(async move {
        PgEventCommitUnitOfWork::new(pool)
            .commit_event(*request)
            .await
            .map(|_| ())
    });
    admissions.join_next().await.unwrap().unwrap()
}

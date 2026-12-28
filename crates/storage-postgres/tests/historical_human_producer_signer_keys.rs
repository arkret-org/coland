use coland_storage_postgres::test_fixtures::historical_human;
mod clock_support;
#[path = "support/hydration.rs"]
mod hydration;

use arkret_models_identity::{HistoricalSignerKeyQuerySender, SignerKeyQuerySelector};
use arkret_wire::{CommittedEventRef, Did};
use coland_storage::authority_ports::*;
use coland_storage::{
    AuthorityCommitWriteOutcome, DeviceRevocationStore, EventCommitUnitOfWork,
    SelfProducerCommitGuard,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::{
    PgAuthorityCommitStore, PgDeviceRevocationStore, PgEventCommitUnitOfWork,
};
use diesel::sql_types::BigInt;
use diesel_async::RunQueryDsl;

#[derive(diesel::QueryableByName, Debug, PartialEq)]
struct Footprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    keys: i64,
    #[diesel(sql_type = BigInt)]
    full_source_facts: i64,
    #[diesel(sql_type = BigInt)]
    federation_outbox: i64,
    #[diesel(sql_type = BigInt)]
    event_outbox: i64,
}
async fn footprint(pool: &coland_storage_postgres::PgPool) -> Footprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT (SELECT count(*) FROM canonical_events) AS events,(SELECT count(*) FROM stream_commits) AS commits,(SELECT count(*) FROM producer_signer_keys) AS keys,(SELECT count(*) FROM producer_signer_keys WHERE producer_source_fact IS NOT NULL) AS full_source_facts,(SELECT count(*) FROM federation_outbox) AS federation_outbox,(SELECT count(*) FROM event_federation_outbox) AS event_outbox")
        .get_result(&mut *conn).await.unwrap()
}

#[tokio::test]
async fn historical_human_true_signature_atomic_bootstrap_and_exact_coordinate() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-history.example").unwrap(),
    )
    .await;
    fixture.admit(&pool).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    // Every atomic bootstrap producer was frozen, including its RealmCreate.
    for transaction in &fixture.unit.transactions {
        let original = store
            .account_device_signer_fact(&transaction.event, &transaction.commit)
            .await
            .unwrap();
        assert_eq!(
            original.clone().map(Into::into),
            transaction.producer_signer_fact,
            "cold original-source getter retains every complete immutable field"
        );
        let full = arkret_wire::CommittedEventFullView {
            event: transaction.event.clone(),
            commit: transaction.commit.clone(),
        };
        original
            .as_ref()
            .unwrap()
            .validate_commit_binding(&full, arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(
            &full.event,
            original.as_ref().unwrap(),
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        let result = store
            .historical_producer_signer_key(
                &transaction.event.require_realm_id().expect("Realm fixture"),
                &fixture.selector(transaction),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.key().unwrap().authorization_ref,
            fixture.guard.authorization_ref
        );
        assert_eq!(
            result.accepted_at(),
            Some(fixture.pcr.unit.transactions[1].commit.committed_at)
        );
        assert_eq!(
            result.key().unwrap().revision_anchor.commit_id,
            fixture.pcr.unit.transactions[2].commit.commit_id
        );
        assert_ne!(
            result
                .key()
                .unwrap()
                .authorization_ref
                .stream_ref
                .require_realm_id()
                .unwrap(),
            &transaction.event.require_realm_id().expect("Realm fixture")
        );
    }
    let ordinary_target = fixture.unit.transactions.last().unwrap();
    assert!(
        store
            .historical_self_pcr_producer_signer_key(
                &ordinary_target
                    .event
                    .require_realm_id()
                    .expect("Realm fixture"),
                &fixture.selector(ordinary_target),
                &fixture.pcr.history.account
            )
            .await
            .unwrap()
            .is_none(),
        "ordinary facts cannot enter the PCR exception or bypass their reader floor"
    );
    for registration in &fixture.pcr.unit.transactions[..2] {
        assert!(
            store
                .historical_self_pcr_producer_signer_key(
                    &registration
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                    &fixture.selector(registration),
                    &fixture.pcr.history.account
                )
                .await
                .unwrap()
                .is_none(),
            "early registration must not synthesize missing original authorization history"
        );
    }
    let head = fixture.unit.transactions.last().unwrap();
    let bad = fixture.next(head, [0x7f; 32]);
    let before = footprint(&pool).await;
    let error = PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(bad)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Account Device historical producer signature differs"),
        "wrong Ed key must reach the genuine proof gate: {error}"
    );
    assert_eq!(
        footprint(&pool).await,
        before,
        "bad proof rolls back Event, Commit and frozen key"
    );
    let valid = fixture.next(head, fixture.pcr.history.founding_device_signing_seed);
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(valid.clone())
        .await
        .unwrap();
    let selector = fixture.selector(&valid.authority_commit);
    let frozen = store
        .historical_producer_signer_key(
            &head.event.require_realm_id().expect("Realm fixture"),
            &selector,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .admit_self_event_transaction(
                &valid.authority_commit,
                &SelfProducerCommitGuard::HumanDevice(fixture.guard.clone()),
                valid.authority_commit.commit.committed_at
            )
            .await
            .unwrap(),
        AuthorityCommitWriteOutcome::Duplicate
    );
    let mut wrong = selector.clone();
    if let SignerKeyQuerySelector::HistoricalEvent {
        sender:
            HistoricalSignerKeyQuerySender::AccountDevice {
                committed_event_ref,
                ..
            },
    } = &mut wrong
    {
        committed_event_ref.stream_position += 1;
    }
    assert!(
        store
            .historical_producer_signer_key(
                &head.event.require_realm_id().expect("Realm fixture"),
                &wrong
            )
            .await
            .unwrap()
            .is_none()
    );
    let mut foreign = selector.clone();
    if let SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::AccountDevice { actor, .. },
    } = &mut foreign
    {
        let mut account = actor.as_account_id().unwrap().clone();
        account.station_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:foreign.example").unwrap();
        *actor = arkret_wire::ActorId::account(account);
    }
    assert!(
        store
            .historical_producer_signer_key(
                &head.event.require_realm_id().expect("Realm fixture"),
                &foreign
            )
            .await
            .unwrap()
            .is_none(),
        "foreign source coordinates cannot be inferred from a local frozen key"
    );
    drop(store);
    let reopened = PgAuthorityCommitStore { pool: pool.clone() };
    assert_eq!(
        reopened
            .historical_producer_signer_key(
                &head.event.require_realm_id().expect("Realm fixture"),
                &selector
            )
            .await
            .unwrap(),
        Some(frozen)
    );
}

#[tokio::test]
async fn historical_human_frozen_fact_survives_current_device_gate_revocation() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-history-revoke.example").unwrap(),
    )
    .await;
    fixture.admit(&pool).await;
    let transaction = fixture.unit.transactions.last().unwrap();
    let selector = fixture.selector(transaction);
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let frozen = store
        .historical_producer_signer_key(
            &transaction.event.require_realm_id().expect("Realm fixture"),
            &selector,
        )
        .await
        .unwrap()
        .unwrap();
    PgDeviceRevocationStore { pool: pool.clone() }
        .commit_revocation(&coland_storage::DeviceRevocationTransition {
            selector: fixture.guard.clone(),
            revoke_ref: CommittedEventRef {
                event_id: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x70; 32],
                ),
                commit_id: arkret_wire::StreamCommitId::from_digest([0x71; 32]),
                stream_ref: fixture.guard.authorization_ref.stream_ref.clone(),
                stream_position: fixture.guard.authorization_ref.stream_position + 1,
            },
            committed_at: transaction.commit.committed_at,
        })
        .await
        .unwrap();
    let before = footprint(&pool).await;
    let fresh = fixture.next(
        transaction,
        fixture.pcr.history.founding_device_signing_seed,
    );
    assert!(
        store
            .admit_self_event_transaction(
                &fresh.authority_commit,
                &SelfProducerCommitGuard::HumanDevice(fixture.guard.clone()),
                fresh.authority_commit.commit.committed_at
            )
            .await
            .is_err(),
        "revoked endpoint cannot authorize a fresh producer"
    );
    assert_eq!(footprint(&pool).await, before);
    assert!(
        matches!(
            store
                .admit_self_event_transaction(
                    transaction,
                    &SelfProducerCommitGuard::HumanDevice(fixture.guard.clone()),
                    transaction.commit.committed_at
                )
                .await
                .unwrap(),
            AuthorityCommitWriteOutcome::Duplicate
        ),
        "exact accepted original is returned without today's revoked key gate"
    );
    assert_eq!(
        footprint(&pool).await,
        before,
        "exact retry writes no historical repair"
    );
    let reopened = PgAuthorityCommitStore { pool: pool.clone() };
    assert_eq!(
        reopened
            .historical_producer_signer_key(
                &transaction.event.require_realm_id().expect("Realm fixture"),
                &selector
            )
            .await
            .unwrap(),
        Some(frozen),
        "historical authorization remains frozen after current revocation"
    );
}

#[tokio::test]
async fn historical_human_locked_full_source_equality_rejects_resigned_substitutions_without_writes()
 {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-source-equality.example").unwrap(),
    )
    .await;
    fixture.admit(&pool).await;
    let head = fixture.unit.transactions.last().unwrap();
    let original = fixture.next(head, fixture.pcr.history.founding_device_signing_seed);
    let before = footprint(&pool).await;
    // Each changed fact is actually digested, given a new correct Commit ID
    // and re-signed. Rejection therefore tests the locked original-source
    // comparison, rather than merely a stale content ID or forged signature.
    for variant in 0..4 {
        let mut request = original.clone();
        let fact = request
            .authority_commit
            .producer_signer_fact
            .as_mut()
            .and_then(|fact| fact.as_account_device_mut())
            .unwrap();
        match variant {
            0 => {
                fact.key.revision_anchor.stream_position += 1;
                fact.key.revision_anchor.commit_id =
                    arkret_wire::StreamCommitId::from_digest([0x9b; 32]);
            }
            1 => fact.key.governance_generation += 1,
            2 => fact.accepted_at += jiff::SignedDuration::from_secs(1),
            3 => {
                fact.key.authorization_ref.event_id = arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x9c; 32],
                )
            }
            _ => unreachable!(),
        }
        request.authority_commit.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
        historical_human::seal_commit(
            &mut request.authority_commit.commit,
            &fixture.pcr.history.station_did,
        );
        assert!(
            PgEventCommitUnitOfWork::new(pool.clone())
                .commit_event(request)
                .await
                .is_err(),
            "variant {variant}"
        );
        assert_eq!(
            footprint(&pool).await,
            before,
            "variant {variant} must leave zero writes"
        );
    }
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(original)
        .await
        .unwrap();
}

#[tokio::test]
async fn peer_full_scan_carries_each_original_fact_and_never_repairs_missing_archive() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-peer-facts.example").unwrap(),
    )
    .await;
    fixture.admit(&pool).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let head = fixture.unit.transactions.last().unwrap();
    let issuer = fixture.pcr.history.account.station_id.clone();
    // Existing PG interval tests also use the actual joined Account's Station
    // as peer and issuer. This tests the genuine authorization/read port;
    // it is not an HTTP federation authentication or live cold-scan claim.
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: head.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 32,
    };
    let coland_storage::PeerStreamScan::Page(page) = store
        .scan_stream_for_peer(&request, &issuer, &issuer)
        .await
        .unwrap()
    else {
        panic!("actual joined Station has a peer read interval");
    };
    page.validate_for_request(&request).unwrap();
    let full = page
        .committed_events
        .iter()
        .filter_map(|row| match row {
            arkret_wire::CommittedEventView::Full(view)
                if view.commit.producer_signer_fact_digest.is_some() =>
            {
                Some(view)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !full.is_empty(),
        "positive reader must disclose actual Full bytes"
    );
    assert_eq!(page.producer_signer_facts.len(), full.len());
    for (row, entry) in full.iter().zip(&page.producer_signer_facts) {
        assert_eq!(row.event.event_id, row.commit.event_ref);
        assert_eq!(row.commit.stream_ref, request.stream_ref);
        assert_eq!(
            entry.as_account_device().cloned(),
            store
                .account_device_signer_fact(&row.event, &row.commit)
                .await
                .unwrap()
        );
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(
            &row.event,
            entry.as_account_device().unwrap(),
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
    }
    let missing_commit = full[0].commit.commit_id.clone();
    let mut conn = pool.get().await.unwrap();
    // Deliberately damaged test database: current PCR and the signed Commit
    // remain intact. The read must fail instead of reconstructing provenance.
    diesel::sql_query(
        "UPDATE producer_signer_keys SET producer_source_fact=NULL WHERE commit_id=$1",
    )
    .bind::<diesel::sql_types::Text, _>(missing_commit.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let before = footprint(&pool).await;
    assert!(
        store
            .scan_stream_for_peer(&request, &issuer, &issuer)
            .await
            .is_err()
    );
    assert_eq!(footprint(&pool).await, before);
    let mut conn = pool.get().await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct Missing {
        #[diesel(sql_type=diesel::sql_types::Bool)]
        absent: bool,
    }
    let row = diesel::sql_query("SELECT producer_source_fact IS NULL AS absent FROM producer_signer_keys WHERE commit_id=$1")
        .bind::<diesel::sql_types::Text,_>(missing_commit.as_str()).get_result::<Missing>(&mut *conn).await.unwrap();
    assert!(
        store
            .historical_producer_signer_key(
                &full[0].event.require_realm_id().expect("Realm fixture"),
                &fixture.selector(
                    fixture
                        .unit
                        .transactions
                        .iter()
                        .find(|t| t.commit.commit_id == missing_commit)
                        .unwrap()
                )
            )
            .await
            .unwrap()
            .is_none(),
        "historical query also requires complete original source, not merely its old key outcome"
    );
    assert!(
        row.absent,
        "a read never repairs a missing original from current PCR"
    );
}

#[tokio::test]
async fn production_uow_exact_accepted_retry_precedes_current_revocation_and_never_rewrites() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-exact-uow.example").unwrap(),
    )
    .await;
    fixture.admit(&pool).await;
    let request = fixture.next(
        fixture.unit.transactions.last().unwrap(),
        fixture.pcr.history.founding_device_signing_seed,
    );
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    assert!(
        uow.commit_event(request.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let original_fact = store
        .account_device_signer_fact(
            &request.authority_commit.event,
            &request.authority_commit.commit,
        )
        .await
        .unwrap();
    PgDeviceRevocationStore { pool: pool.clone() }
        .commit_revocation(&coland_storage::DeviceRevocationTransition {
            selector: fixture.guard.clone(),
            revoke_ref: CommittedEventRef {
                event_id: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0xa7; 32],
                ),
                commit_id: arkret_wire::StreamCommitId::from_digest([0xa8; 32]),
                stream_ref: fixture.guard.authorization_ref.stream_ref.clone(),
                stream_position: fixture.guard.authorization_ref.stream_position + 1,
            },
            committed_at: request.authority_commit.commit.committed_at,
        })
        .await
        .unwrap();
    let before = footprint(&pool).await;
    let replay = uow.commit_event(request.clone()).await.unwrap();
    assert!(!replay.event_inserted);
    assert_eq!(replay.projections_inserted, 0);
    assert_eq!(replay.outbox_inserted, 0);
    assert_eq!(footprint(&pool).await, before);
    assert_eq!(
        store
            .account_device_signer_fact(
                &request.authority_commit.event,
                &request.authority_commit.commit
            )
            .await
            .unwrap(),
        original_fact
    );
    // A changed original Commit is not an exact accepted witness, even when
    // the caller re-signs it using the same real Station fixture key.
    let mut changed = request;
    changed.authority_commit.commit.committed_at += jiff::SignedDuration::from_millis(1);
    historical_human::seal_commit(
        &mut changed.authority_commit.commit,
        &fixture.pcr.history.station_did,
    );
    assert!(uow.commit_event(changed).await.is_err());
    assert_eq!(footprint(&pool).await, before);
}

/// Hold the same Realm row as peer delivery. The concurrent forwarding
/// response must wait without blocking the peer's erasure registration.
async fn install_join_while_authority_is_locked(
    member: &PgAuthorityCommitStore,
    opening: &coland_storage::CommittedReplica,
    account: &arkret_wire::AccountId,
) {
    use diesel::sql_types::Text;
    use diesel_async::SimpleAsyncConnection as _;

    #[derive(diesel::QueryableByName)]
    struct Found {
        #[diesel(sql_type = Text)]
        value: String,
    }

    let authority = &opening.authority;
    member
        .record_remote_authority(authority, &opening.local_service_id)
        .await
        .unwrap();
    let mut conn = member.pool.get().await.unwrap();
    conn.batch_execute("BEGIN").await.unwrap();
    let locked = diesel::sql_query(
        "SELECT realm_id AS value FROM realm_authorities WHERE realm_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(authority.realm_id.as_str())
    .get_result::<Found>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(locked.value, authority.realm_id.as_str());
    let probe = async {
        clock_support::observe_wait(&member.pool, &mut conn).await;
        let result = diesel::sql_query(
            "SELECT pcr_realm_id AS value FROM erasure_history_origins
             WHERE principal_id=$1 AND station_id=$2 FOR UPDATE NOWAIT",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .get_result::<Found>(&mut *conn)
        .await;
        conn.batch_execute("ROLLBACK").await.unwrap();
        result.expect("a join waiting on Realm authority must not lock the erasure origin");
    };
    let (installed, ()) = tokio::join!(member.install_committed_replica(opening), probe);
    assert_eq!(
        installed.unwrap(),
        coland_storage::CommittedReplicaOutcome::Stored
    );
    diesel::sql_query(
        "SELECT service_id AS value FROM erasure_peer_history
         WHERE principal_id=$1 AND station_id=$2 AND service_id=$3",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Text, _>(authority.service_id.as_str())
    .get_result::<Found>(&mut *conn)
    .await
    .expect("the opening join must retain its governing peer");
}

#[tokio::test]
async fn bootstrap_genesis_and_withheld_upgrade_retain_sources_without_head_or_floor_rewrite() {
    use coland_storage::{
        CommittedChainNode, CommittedReplica, CommittedReplicaOutcome, CommittedReplicaRole,
        MemberCommittedEventRead, ReplicaAnchorInstall, ReplicaBootstrapInstall,
    };
    let mut source_config = coland_test_support::app_config();
    source_config.public_base_url = "https://full-upgrade-governance.example".into();
    let (source_state, pool) = coland_test_support::app_state_with_pool(source_config);
    let mut member_config = coland_test_support::app_config();
    member_config.public_base_url = "https://full-upgrade-member.example".into();
    let (member_state, member_pool) = coland_test_support::app_state_with_pool(member_config);
    let source = historical_human::HumanFixture::new(&pool, source_state.service_did()).await;
    source.admit(&pool).await;
    // The foreign PCR is accepted only by its true Origin; governance receives
    // the registered fresh whole forward evidence, never a foreign devices row.
    let joining =
        historical_human::HumanFixture::new(&member_pool, member_state.service_did()).await;
    let member_account = joining.pcr.history.account.clone();
    let previous = source.unit.transactions.last().unwrap();
    let at = previous.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let actor = arkret_wire::ActorId::account(member_account.clone());
    let event = historical_human::signed_ordinary_event(
        &joining,
        previous,
        arkret_wire::EventKind::MemberState,
        serde_json::json!({"realm_id":previous.event.require_realm_id().expect("Realm fixture"),"member_actor_id":actor,"membership":"join","reason":"true source upgrade reader"}),
        at,
    );
    let mut join = historical_human::request_for_event(&joining, previous, event, at);
    let forward = coland_http::test_fresh_producer_forward_request(
        &member_state,
        &join.authority_commit.event,
        &source.pcr.history.account.station_id,
    )
    .await
    .unwrap();
    let evidence = forward.producer_device_evidence.unwrap();
    let attestation = &evidence.endpoint_liveness_attestation;
    let fact = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
        (&evidence, &forward.producer_service_resolution, &forward.endpoint_auth_bundles),
        &join.authority_commit.event,
        &member_account.station_id,
        &source.pcr.history.account.station_id,
        &evidence.event_authorization.forward_body_digest,
        arkret_canonical::DigestSuite::Sha256,
        attestation.attested_at,
    )
    .unwrap()
    .into_fact();
    let attested_at = attestation.attested_at;
    let bundle_entry = forward.endpoint_auth_bundles.as_slice().first().cloned();
    join.authority_commit.producer_signer_fact = Some(fact.clone().into());
    join.authority_commit.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    join.authority_commit.commit.committed_at = attested_at;
    join.self_producer_guard = None;
    let mut retained = coland_storage::ForwardedProducerDeviceEvidence::new(
        evidence,
        forward.producer_service_resolution,
        fact,
    )
    .unwrap();
    retained.endpoint_auth_bundle = bundle_entry;
    join.forwarded_producer_evidence = Some(retained);
    // The author is the member; the governance Station seals the actual target.
    historical_human::seal_commit(
        &mut join.authority_commit.commit,
        &source.pcr.history.station_did,
    );
    join.realm_fanout_source = Some(arkret_wire::EventAdmissionSubmission::new(
        join.authority_commit.event.clone(),
    ));
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(join.clone()).await.unwrap();
    let source_store = PgAuthorityCommitStore { pool: pool.clone() };
    let member = PgAuthorityCommitStore {
        pool: member_pool.clone(),
    };
    let authority = join.authority_commit.expected_authority.clone();
    let replica = |request: &coland_storage::EventCommitRequest, role| CommittedReplica {
        scan_redaction: None,
        endpoint_auth_bundle: None,
        join_grant: None,
        local_service_id: member_account.station_id.clone(),
        authority: authority.clone(),
        historical_commit: None,
        event: request.authority_commit.event.clone(),
        commit: request.authority_commit.commit.clone(),
        producer_signer_fact: request.authority_commit.producer_signer_fact.clone(),
        role,
        genesis_event_ref: None,
        welcomes: Vec::new(),
        received_at: request.authority_commit.commit.committed_at,
    };
    let opening = replica(
        &join,
        CommittedReplicaRole::OpeningJoin {
            member_account_id: member_account.clone(),
        },
    );
    Box::pin(install_join_while_authority_is_locked(
        &member,
        &opening,
        &member_account,
    ))
    .await;
    let genesis_original = coland_test_support::member_bootstrap::genesis_original(
        &source_store,
        &previous.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let anchor = |material: coland_storage::RealmStateSnapshotMaterial| {
        let key =
            ed25519_dalek::SigningKey::from_bytes(&historical_human::station_authority_seed());
        let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
            &material,
            arkret_wire::DidUrl::new(format!("{}#authority", source.pcr.history.station_did))
                .unwrap(),
            &key,
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &arkret_canonical::canonical::unsigned_value(&snapshot, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        ReplicaAnchorInstall {
            realm_id: material.realm_id,
            genesis_original: genesis_original.clone(),
            join_commit_id: join.authority_commit.commit.commit_id.clone(),
            governance_generation: material.governance_generation,
            snapshot_head: material.visible_stream_heads[0].clone(),
            visible_stream_heads: material.visible_stream_heads,
            current_state_entries: material.current_state_entries,
            verified_snapshot: snapshot,
        }
    };
    let material = source_store
        .member_station_bootstrap_material(
            &previous.event.require_realm_id().expect("Realm fixture"),
            &member_account,
            &join.authority_commit.commit.commit_id,
        )
        .await
        .unwrap()
        .unwrap();
    // The receiver's leased database contains an opening join but no
    // authenticated Genesis. Compare the exact bytes, not just row counts.
    async fn bootstrap_rows(pool: &coland_storage_postgres::PgPool) -> serde_json::Value {
        #[derive(diesel::QueryableByName)]
        struct Cut {
            #[diesel(sql_type = diesel::sql_types::Jsonb)]
            rows: serde_json::Value,
        }
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "SELECT jsonb_build_array(
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY revision) FROM endpoint_remote_bundles r),
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY stream_key) FROM replica_stream_anchors r),
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY snapshot_id) FROM realm_state_snapshots r),
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY pk) FROM canonical_events r),
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY commit_id) FROM stream_commits r),
              (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM producer_signer_keys r)
             ) AS rows",
        )
        .get_result::<Cut>(&mut *conn)
        .await
        .unwrap()
        .rows
    }
    let pending = bootstrap_rows(&member_pool).await;
    // A governor's new signature and recomputed digest still cannot
    // backdate an authorization which took effect only after Genesis.
    let mut future = anchor(material.clone());
    let (original, fact, _) = &mut future.genesis_original;
    let device = fact.as_mut().unwrap().as_account_device_mut().unwrap();
    device.accepted_at = original.commit.committed_at + jiff::SignedDuration::from_secs(1);
    original.commit.producer_signer_fact_digest = Some(device.digest().unwrap());
    historical_human::seal_commit(&mut original.commit, &source.pcr.history.station_did);
    original.commit.validate_content_address().unwrap();
    let failure = member.install_replica_anchor(&future).await.unwrap_err();
    assert!(
        matches!(
            failure,
            coland_storage::PersistenceError::SchemaViolation(_)
        ),
        "{failure}"
    );
    assert!(bootstrap_rows(&member_pool).await == pending);
    let mut missing_bundle = anchor(material.clone());
    let entry = missing_bundle.genesis_original.2.take().unwrap();
    assert!(
        member
            .install_replica_anchor(&missing_bundle)
            .await
            .is_err()
    );
    assert!(bootstrap_rows(&member_pool).await == pending);
    let mut corrupted = anchor(material.clone());
    corrupted
        .genesis_original
        .2
        .as_mut()
        .unwrap()
        .bundle
        .account_id = member_account.clone();
    assert!(member.install_replica_anchor(&corrupted).await.is_err());
    assert!(bootstrap_rows(&member_pool).await == pending);

    // Fail after the verified package and Genesis have been retained in the
    // transaction. The same input must be retriable without manual cleanup.
    let mut fault = member_pool.get().await.unwrap();
    diesel::sql_query("ALTER TABLE realm_state_snapshots ADD CONSTRAINT fail_bootstrap_snapshot CHECK (false) NOT VALID")
        .execute(&mut *fault).await.unwrap();
    drop(fault);
    let failure = member
        .install_replica_anchor(&anchor(material.clone()))
        .await
        .unwrap_err();
    let mut fault = member_pool.get().await.unwrap();
    diesel::sql_query("ALTER TABLE realm_state_snapshots DROP CONSTRAINT fail_bootstrap_snapshot")
        .execute(&mut *fault)
        .await
        .unwrap();
    drop(fault);
    assert!(
        failure.to_string().contains("fail_bootstrap_snapshot"),
        "{failure}"
    );
    assert!(bootstrap_rows(&member_pool).await == pending);
    // The integrated anchor command now requires the verified founding
    // original itself. Its first transaction must retain that source; the
    // upstream bootstrap wrapper below must name the identical original.
    member
        .install_replica_anchor(&anchor(material.clone()))
        .await
        .unwrap();
    let installed = bootstrap_rows(&member_pool).await;
    assert!(
        installed[0]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["original"] == serde_json::to_value(&entry).unwrap())
    );
    assert!(installed[1] != pending[1] && installed[2] != pending[2]);
    let founding = source.unit.transactions.as_slice().first().unwrap();
    let original = arkret_wire::CommittedEventFullView {
        event: founding.event.clone(),
        commit: founding.commit.clone(),
    };
    assert!(matches!(
        member
            .committed_event_for_member(
                &original.event.event_id,
                &actor,
                &member_account.station_id
            )
            .await
            .unwrap(),
        MemberCommittedEventRead::Read(ref view)
            if view.as_ref()==&arkret_wire::CommittedEventView::Full(original.clone())
    ));
    let bootstrap = ReplicaBootstrapInstall {
        anchor: anchor(material),
        genesis: original.clone(),
        producer_signer_fact: source_store
            .producer_signer_fact(&original.event, &original.commit)
            .await
            .unwrap(),
    };
    let held_head = member
        .held_stream_head_commit(&join.authority_commit.commit.stream_ref)
        .await
        .unwrap();
    let held_anchor = member
        .replica_stream_anchor(&original.event.require_realm_id().expect("Realm fixture"))
        .await
        .unwrap();
    let before = footprint(&member_pool).await;
    let mut missing = bootstrap.clone();
    missing.producer_signer_fact = None;
    assert!(member.install_replica_bootstrap(&missing).await.is_err());
    assert_eq!(footprint(&member_pool).await, before);
    assert_eq!(
        member
            .replica_stream_anchor(&original.event.require_realm_id().expect("Realm fixture"))
            .await
            .unwrap(),
        held_anchor
    );
    let mut substituted = bootstrap.clone();
    substituted
        .producer_signer_fact
        .as_mut()
        .unwrap()
        .as_account_device_mut()
        .unwrap()
        .event_id = join.authority_commit.event.event_id.clone();
    assert!(
        member
            .install_replica_bootstrap(&substituted)
            .await
            .is_err()
    );
    assert_eq!(footprint(&member_pool).await, before);
    let mut other_realm = bootstrap.clone();
    other_realm.anchor.realm_id = arkret_wire::RealmId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x79; 32]),
    );
    assert!(
        member
            .install_replica_bootstrap(&other_realm)
            .await
            .is_err()
    );
    assert_eq!(footprint(&member_pool).await, before);
    member.install_replica_bootstrap(&bootstrap).await.unwrap();
    assert!(matches!(
        member.committed_event_for_member(&original.event.event_id, &actor, &member_account.station_id)
            .await.unwrap(), MemberCommittedEventRead::Read(ref view)
            if view.as_ref() == &arkret_wire::CommittedEventView::Full(original.clone())
    ));
    assert_eq!(
        member
            .producer_signer_fact(&original.event, &original.commit)
            .await
            .unwrap(),
        bootstrap.producer_signer_fact
    );
    assert_eq!(
        member
            .held_stream_head_commit(&join.authority_commit.commit.stream_ref)
            .await
            .unwrap(),
        held_head
    );
    assert_eq!(
        member
            .replica_stream_anchor(&original.event.require_realm_id().expect("Realm fixture"))
            .await
            .unwrap(),
        held_anchor
    );
    // The disclosed position-zero original is not the member's stream floor.
    // Restart must preserve the sparse suffix and every independent current cell.
    let current_before_restart = member
        .realm_state_snapshot_material(&original.event.require_realm_id().expect("Realm fixture"))
        .await
        .unwrap();
    let footprint_before_restart = footprint(&member_pool).await;
    for _ in 0..2 {
        let restarted = coland_services::projection::ProjectionService::new(
            &"ak:did_core:web:disclosed-genesis-restart.example"
                .parse()
                .unwrap(),
            &[1; 32],
        )
        .unwrap();
        restarted
            .hydrate_from_persistence(
                &coland_storage_postgres::PgPersistenceStore::new(member_pool.clone()),
                &hydration::BootstrapHydrationAdapter,
                [original.event.require_realm_id().expect("Realm fixture")],
            )
            .await
            .unwrap();
        assert!(
            restarted
                .snapshot()
                .realm_create_log(
                    original
                        .event
                        .require_realm_id()
                        .expect("Realm fixture")
                        .as_str()
                )
                .is_none(),
            "member custody must not execute the Genesis reducer"
        );
        assert_eq!(
            member
                .realm_state_snapshot_material(
                    &original.event.require_realm_id().expect("Realm fixture")
                )
                .await
                .unwrap(),
            current_before_restart
        );
        assert_eq!(
            member
                .replica_stream_anchor(&original.event.require_realm_id().expect("Realm fixture"))
                .await
                .unwrap(),
            held_anchor
        );
        assert_eq!(
            member
                .held_stream_head_commit(&join.authority_commit.commit.stream_ref)
                .await
                .unwrap(),
            held_head
        );
        assert_eq!(footprint(&member_pool).await, footprint_before_restart);
    }
    let outsider = arkret_wire::ActorId::account(arkret_wire::AccountId {
        principal_id: arkret_wire::DidCoreId::new("ak:did_core:web:not-a-member.example").unwrap(),
        station_id: member_account.station_id.clone(),
    });
    assert!(matches!(
        member
            .committed_event_for_member(
                &original.event.event_id,
                &outsider,
                &member_account.station_id
            )
            .await
            .unwrap(),
        MemberCommittedEventRead::NotVisible
    ));
    assert!(matches!(
        member
            .committed_event_for_member(
                &source.unit.transactions[1].event.event_id,
                &actor,
                &member_account.station_id
            )
            .await
            .unwrap(),
        MemberCommittedEventRead::NotVisible
    ));
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: original.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 128,
    };
    let page = member
        .scan_stream_for_actor(&scan, &actor, &member_account.station_id)
        .await
        .unwrap();
    let coland_storage::AccountStreamScan::Page(page) = page else {
        panic!("joined reader keeps its original scan");
    };
    assert_eq!(
        page.readable_floor.as_ref().unwrap().oldest_position,
        join.authority_commit.commit.stream_position
    );
    assert!(
        page.committed_events
            .iter()
            .all(|view| view.commit().stream_position
                >= join.authority_commit.commit.stream_position)
    );
    let after = footprint(&member_pool).await;
    member.install_replica_bootstrap(&bootstrap).await.unwrap();
    assert_eq!(footprint(&member_pool).await, after);
    let mut target = source.next(
        &join.authority_commit,
        source.pcr.history.founding_device_signing_seed,
    );
    target.realm_fanout_source = Some(arkret_wire::EventAdmissionSubmission::new(
        target.authority_commit.event.clone(),
    ));
    uow.commit_event(target.clone()).await.unwrap();
    let original_fact = source_store
        .account_device_signer_fact(
            &target.authority_commit.event,
            &target.authority_commit.commit,
        )
        .await
        .unwrap()
        .unwrap();
    member
        .install_committed_chain_node(&CommittedChainNode {
            local_service_id: member_account.station_id.clone(),
            authority: authority.clone(),
            historical_commit: None,
            commit: target.authority_commit.commit.clone(),
        })
        .await
        .unwrap();
    // Before the snapshot covers this effect, upgrading must roll back all bytes/facts.
    let full = replica(&target, CommittedReplicaRole::HeldStream);
    let before = footprint(&member_pool).await;
    assert!(member.install_committed_replica(&full).await.is_err());
    assert_eq!(footprint(&member_pool).await, before);
    let material = source_store
        .member_station_bootstrap_material(
            &previous.event.require_realm_id().expect("Realm fixture"),
            &member_account,
            &join.authority_commit.commit.commit_id,
        )
        .await
        .unwrap()
        .unwrap();
    member
        .install_replica_anchor(&anchor(material))
        .await
        .unwrap();
    let head_before = member
        .stream_head(&target.authority_commit.commit.stream_ref)
        .await
        .unwrap();
    let current_before = member
        .realm_state_snapshot_material(&previous.event.require_realm_id().expect("Realm fixture"))
        .await
        .unwrap();
    assert_eq!(
        member.install_committed_replica(&full).await.unwrap(),
        CommittedReplicaOutcome::Stored
    );
    assert_eq!(
        member
            .committed_event(&target.authority_commit.event.event_id)
            .await
            .unwrap()
            .unwrap()
            .event,
        target.authority_commit.event
    );
    assert_eq!(
        member
            .account_device_signer_fact(
                &target.authority_commit.event,
                &target.authority_commit.commit
            )
            .await
            .unwrap(),
        Some(original_fact.clone())
    );
    assert_eq!(
        member
            .stream_head(&target.authority_commit.commit.stream_ref)
            .await
            .unwrap(),
        head_before
    );
    assert_eq!(
        member
            .realm_state_snapshot_material(
                &previous.event.require_realm_id().expect("Realm fixture")
            )
            .await
            .unwrap(),
        current_before
    );
    let before = footprint(&member_pool).await;
    assert_eq!(
        member.install_committed_replica(&full).await.unwrap(),
        CommittedReplicaOutcome::Duplicate
    );
    let mut changed = full;
    changed
        .producer_signer_fact
        .as_mut()
        .and_then(|fact| fact.as_account_device_mut())
        .unwrap()
        .accepted_at += jiff::SignedDuration::from_secs(1);
    assert!(member.install_committed_replica(&changed).await.is_err());
    assert_eq!(footprint(&member_pool).await, before);
}

mod forward_retention {
    //! Real accepted source originals retained as non-authoritative forwarding
    //! witnesses. These PG ports do not establish peer HTTP authority verification.
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    use arkret_wire::{Did, EventAdmissionSubmission};
    use coland_storage::authority_ports::*;
    use coland_storage::{ForwardAttemptStatus, QueuedEventStatus};
    use coland_storage_postgres::test_database::TestDatabase;
    use coland_storage_postgres::{PgAuthorityCommitStore, PgPool};
    use diesel::sql_query;
    use diesel::sql_types::Jsonb;
    use diesel_async::RunQueryDsl;

    use super::historical_human;

    #[derive(diesel::QueryableByName)]
    struct InstalledFootprint {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }

    async fn installed(pool: &PgPool) -> serde_json::Value {
        let mut conn = pool.get().await.unwrap();
        sql_query("SELECT jsonb_build_object(        'commits',(SELECT count(*) FROM stream_commits),        'authorities',(SELECT count(*) FROM realm_authorities),        'anchors',(SELECT count(*) FROM replica_stream_anchors),'cuts',(SELECT count(*) FROM replica_authorization_cuts),'rows',(SELECT count(*) FROM replica_authorization_rows),'current_heads',(SELECT count(*) FROM current_state_heads),        'snapshots',(SELECT count(*) FROM realm_state_snapshots),        'members',(SELECT count(*) FROM member_state_current_states),        'facts',(SELECT count(*) FROM producer_signer_keys),        'outbox',(SELECT count(*) FROM federation_outbox)) AS value")
            .get_result::<InstalledFootprint>(&mut *conn).await.unwrap().value
    }

    #[tokio::test]
    async fn genuine_accepted_originals_reopen_without_installing_or_overwriting_forward_witness() {
        let source_db = TestDatabase::lease().await;
        let source_pool = source_db.pool();
        let source = historical_human::HumanFixture::new(
            &source_pool,
            Did::new("did:web:forward-source.example").unwrap(),
        )
        .await;
        source.admit(&source_pool).await;
        let governor = PgAuthorityCommitStore {
            pool: source_pool.clone(),
        };
        let origin_db = TestDatabase::lease().await;
        let pool = origin_db.pool();
        // This is H's real hosting Account row, not a replica installation.
        let mut conn = pool.get().await.unwrap();
        for transaction in &source.unit.transactions {
            if let Some(owner) = transaction.event.actual_signer().as_account_id() {
                sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2) ON CONFLICT(principal_id,station_id) DO NOTHING")
                    .bind::<diesel::sql_types::Text,_>(owner.principal_id.as_str())
                    .bind::<diesel::sql_types::Text,_>(owner.station_id.as_str())
                    .execute(&mut *conn).await.unwrap();
            }
        }
        drop(conn);
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        let before = installed(&pool).await;
        assert!(
            before
                .as_object()
                .unwrap()
                .values()
                .all(|v| v == &serde_json::json!(0))
        );
        for transaction in &source.unit.transactions {
            let original = governor
                .committed_event(&transaction.event.event_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(original.event, transaction.event);
            assert_eq!(original.commit, transaction.commit);
            let intent = SelfAuthoritySubmitRequestBody::Event(EventAdmissionSubmission::new(
                original.event.clone(),
            ));
            store
                .queue_event(&original.event, original.commit.committed_at)
                .await
                .unwrap();
            let missing_intent = store
                .retain_forwarded_outcome(
                    &original.event,
                    &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit: original.commit.clone(),
                    },
                    original.commit.committed_at,
                )
                .await
                .unwrap_err();
            assert_eq!(
                missing_intent.conflict_code(),
                Some(coland_storage::ConflictCode::DuplicateConflict)
            );
            assert!(
                store
                    .queued_event(&original.event.event_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .forward_attempt
                    .is_none()
            );
            assert_eq!(installed(&pool).await, before);
            store
                .retain_forwarded_submission(&original.event, &intent, original.commit.committed_at)
                .await
                .unwrap();
            store
                .retain_forwarded_outcome(
                    &original.event,
                    &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit: original.commit.clone(),
                    },
                    original.commit.committed_at,
                )
                .await
                .unwrap();
            drop(original);
            let reopened = PgAuthorityCommitStore { pool: pool.clone() };
            let queued = reopened
                .queued_event(&transaction.event.event_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(queued.status, QueuedEventStatus::Queued);
            assert!(queued.committed.is_none());
            let attempt = queued.forward_attempt.unwrap();
            assert_eq!(attempt.original_submission, Some(intent.clone()));
            assert_eq!(
                attempt.accepted_commit().cloned(),
                Some(transaction.commit.clone())
            );
            assert_eq!(attempt.status, ForwardAttemptStatus::Forwarding);
            reopened
                .record_forward_attempt(
                    &transaction.event.event_id,
                    ForwardAttemptStatus::Rejected,
                    Some("not_authorized"),
                    transaction.commit.committed_at,
                )
                .await
                .unwrap();
            // A scan Duplicate witness and an actual Committed response
            // denote the same ordinary Event result, preserving the first.
            reopened
                .retain_forwarded_outcome(
                    &transaction.event,
                    &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Duplicate,
                        commit: transaction.commit.clone(),
                    },
                    transaction.commit.committed_at + jiff::SignedDuration::from_secs(1),
                )
                .await
                .unwrap();
            let retained = reopened
                .queued_event(&transaction.event.event_id)
                .await
                .unwrap()
                .unwrap()
                .forward_attempt
                .unwrap();
            assert_eq!(retained.original_submission, Some(intent));
            assert_eq!(
                retained.accepted_commit().cloned(),
                Some(transaction.commit.clone())
            );
            assert_eq!(retained.terminal_outcome, attempt.terminal_outcome);
            assert_eq!(retained.attempted_at, attempt.attempted_at);
            assert_eq!(retained.status, ForwardAttemptStatus::Forwarding);
            assert!(retained.reason_code.is_none());
            let mut fork = transaction.commit.clone();
            fork.committed_at += jiff::SignedDuration::from_millis(1);
            historical_human::seal_commit(&mut fork, &source.pcr.history.station_did);
            let error = reopened
                .retain_forwarded_outcome(
                    &transaction.event,
                    &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit: fork.clone(),
                    },
                    fork.committed_at,
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.conflict_code(),
                Some(coland_storage::ConflictCode::DuplicateConflict)
            );
            let unchanged = reopened
                .queued_event(&transaction.event.event_id)
                .await
                .unwrap()
                .unwrap()
                .forward_attempt
                .unwrap();
            assert_eq!(unchanged, retained);
            let mut wrong_id = transaction.commit.clone();
            wrong_id.commit_id = arkret_wire::StreamCommitId::from_digest([42; 32]);
            assert!(
                reopened
                    .retain_forwarded_outcome(
                        &transaction.event,
                        &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                            status: arkret_wire::AuthorityCommitStatus::Committed,
                            commit: wrong_id.clone()
                        },
                        wrong_id.committed_at
                    )
                    .await
                    .is_err()
            );
            assert_eq!(installed(&pool).await, before);
            assert!(
                reopened
                    .committed_event(&transaction.event.event_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(installed(&pool).await, before);
    }
}

#[tokio::test]
async fn later_pcr_revision_is_retryable_without_rewriting_or_authorizing_the_original() {
    use coland_storage::ActorProfileStore as _;
    use historical_human::ordinary_realm;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = historical_human::HumanFixture::new(
        &pool,
        Did::new("did:web:human-history-cut-race.example").unwrap(),
    )
    .await;
    let history = &fixture.pcr.history;
    ordinary_realm::human_profile::register_fixture_signer(
        &history.account,
        history.device_verification_method.clone(),
        history.founding_device_signing_seed,
    );
    let pcr_head = fixture.pcr.unit.transactions.last().unwrap();
    let profile_at = pcr_head.commit.committed_at + jiff::SignedDuration::from_secs(2);
    let mut profile = ordinary_realm::next_human_request_for_actor(
        pcr_head,
        arkret_wire::EventKind::ActorProfileCreate,
        arkret_wire::ActorId::account(history.account.clone()),
        serde_json::json!({"object":{"principal_id":history.account.principal_id,
            "actor_kind":"user","display_name":"Verified cut race fixture"}}),
        profile_at,
    );
    ordinary_realm::seal_final_commit(&mut profile.authority_commit.commit);
    coland_storage_postgres::PgActorProfileStore { pool: pool.clone() }
        .admit_profile(coland_storage::ActorProfileAdmissionWrite {
            commit: profile.authority_commit,
            queued_at: profile_at,
        })
        .await
        .unwrap();
    let stale_at = profile_at - jiff::SignedDuration::from_millis(500);
    let probe = ordinary_realm::next_human_request_for_actor(
        fixture.unit.transactions.last().unwrap(),
        arkret_wire::EventKind::RealmProfile,
        arkret_wire::ActorId::account(history.account.clone()),
        serde_json::json!({
            "expected_commit_id": fixture.unit.transactions[1].commit.commit_id,
            "profile": {"schema":"ak.schema.realm_profile.v1","title":"Original cut probe"}
        }),
        stale_at,
    );
    let original = probe.authority_commit.event;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let before = footprint(&pool).await;
    let error = store
        .prepare_account_device_signer_fact(&original, stale_at)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .ends_with("Account Device source revision is after the admission cut"),
        "the real signed fixture must reach the newer-PCR-revision branch: {error}"
    );
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::TemporarilyUnavailable),
        "a verified newer PCR revision cannot establish the earlier admission cut"
    );
    assert_eq!(footprint(&pool).await, before);
    let fresh = store
        .prepare_account_device_signer_fact(
            &original,
            profile_at + jiff::SignedDuration::from_secs(1),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh.event_id, original.event_id);
    assert_eq!(
        fresh.key.authorization_ref.event_id,
        history.events[1].event_id
    );
    assert_eq!(footprint(&pool).await, before);
}

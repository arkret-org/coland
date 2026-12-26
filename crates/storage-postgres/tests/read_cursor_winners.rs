//! `ak.private.read_cursor.v1` over PostgreSQL (actor-private-effects.md
//! §3.4, read-receipts.md §6.5): causal-first merge against committed
//! positions, exact retry, and zero-write refusals.

use coland_storage::{
    EventCommitUnitOfWork, ReadCursorAdvance, ReadCursorAdvanceOutcome, ReadCursorAdvanceRefusal,
    ReadCursorStore,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgEventCommitUnitOfWork, PgPool, PgReadCursorStore};
use ordinary_realm::{Discussion, event_for_actor, open_human_discussion, station};

const DEVICE_A: &str = "ak:device:01964137-0000-7000-8000-00000000000a";
const DEVICE_B: &str = "ak:device:01964137-0000-7000-8000-00000000000b";
const DEVICE_C: &str = "ak:device:01964137-0000-7000-8000-00000000000c";

fn owner(principal: &arkret_wire::DidCoreId) -> arkret_wire::AccountId {
    arkret_wire::AccountId::new(principal.clone(), station())
}

fn advance(
    discussion: &Discussion,
    principal: &arkret_wire::DidCoreId,
    device: &str,
    position: &arkret_wire::EventId,
    hlc: &str,
    offset_ms: i64,
) -> ReadCursorAdvance {
    let owner = owner(principal);
    let actor = arkret_wire::ActorId::account(owner.clone());
    let realm_id = discussion.realm_id();
    let at = discussion.committed_at() + jiff::SignedDuration::from_millis(offset_ms);
    let event = event_for_actor(
        arkret_wire::EventKind::ReadCursorAdvance,
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        actor.clone(),
        serde_json::json!({
            "read_scope": {"kind": "realm"},
            "position": {"event_id": position, "hlc": hlc},
        }),
        at,
    );
    with_event(event, owner, station(), device)
}

fn with_event(
    event: arkret_wire::Event,
    owner: arkret_wire::AccountId,
    station_id: arkret_wire::DidCoreId,
    device: &str,
) -> ReadCursorAdvance {
    let cursor = arkret_models_collaboration::objects::read_receipts::BoundReadCursor::from_event(
        &event,
        arkret_wire::EndpointId::Device {
            device_id: arkret_wire::DeviceId::new(device).unwrap(),
        },
    )
    .unwrap();
    ReadCursorAdvance {
        canonical_event_digest: arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&event).unwrap(),
        )
        .to_vec(),
        per_device_queue_capacity: 100,
        accepted_at: event.created_at,
        event,
        cursor,
        owner,
        producer_guard: None,
        station_id,
    }
}

fn accepted(outcome: ReadCursorAdvanceOutcome) -> (arkret_wire::EventId, String, bool) {
    match outcome {
        ReadCursorAdvanceOutcome::Accepted {
            marker,
            candidate_won,
        } => (
            marker.position.event_id,
            match marker.endpoint {
                arkret_wire::EndpointId::Device { device_id } => device_id.to_string(),
                _ => panic!("expected device endpoint"),
            },
            candidate_won,
        ),
        other => panic!("expected an accepted advance, got {other:?}"),
    }
}

fn refused(outcome: ReadCursorAdvanceOutcome) -> ReadCursorAdvanceRefusal {
    match outcome {
        ReadCursorAdvanceOutcome::Refused(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(format!("SELECT count(*) AS count FROM {table}"))
        .get_result::<Count>(&mut *conn)
        .await
        .unwrap()
        .count
}

/// Two Messages committed after the default Strand: `first` precedes
/// `second` on the Realm stream.
async fn two_messages(
    pool: &PgPool,
    discussion: &Discussion,
) -> (arkret_wire::EventId, arkret_wire::EventId) {
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let at = discussion.committed_at();
    let first = discussion.message_after(&discussion.head.authority_commit, "first", at);
    uow.commit_event(first.clone()).await.unwrap();
    let second = discussion.message_after(&first.authority_commit, "second", at);
    uow.commit_event(second.clone()).await.unwrap();
    (
        first.authority_commit.event.event_id,
        second.authority_commit.event.event_id,
    )
}

#[tokio::test]
async fn causal_position_wins_over_hlc_and_exact_retry_returns_the_first_outcome() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-causal").await;
    let principal = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let (first, second) = two_messages(&pool, &discussion).await;
    let store = PgReadCursorStore::new(pool.clone());
    let owner_id = owner(principal);

    // The first candidate for a key always wins.
    let low_hlc_later = advance(
        &discussion,
        principal,
        DEVICE_A,
        &second,
        "019641370000-0000-00000001",
        1,
    );
    let (position, device, won) = accepted(store.advance(&low_hlc_later).await.unwrap());
    assert_eq!(
        (position, device.as_str(), won),
        (second.clone(), DEVICE_A, true)
    );

    // A causally earlier position loses even with a greater HLC; the loser
    // is an accepted no-op that reports the kept winner.
    let high_hlc_earlier = advance(
        &discussion,
        principal,
        DEVICE_B,
        &first,
        "0196413700ff-0000-00000001",
        2,
    );
    let (position, device, won) = accepted(store.advance(&high_hlc_earlier).await.unwrap());
    assert_eq!(
        (position, device.as_str(), won),
        (second.clone(), DEVICE_A, false)
    );
    let ledger = count(&pool, "actor_private_events").await;

    // The byte-identical retry returns the first saved outcome and writes
    // nothing more.
    match store.advance(&high_hlc_earlier).await.unwrap() {
        ReadCursorAdvanceOutcome::Replayed(marker) => {
            assert_eq!(marker.position.event_id, second);
            assert!(
                matches!(&marker.endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str() == DEVICE_A)
            );
            assert_eq!(marker.winner_sequence, 1);
        }
        other => panic!("expected the first outcome, got {other:?}"),
    }
    assert_eq!(count(&pool, "actor_private_events").await, ledger);

    // The same Event identity with other canonical bytes is a duplicate
    // conflict with zero writes.
    let mut divergent = high_hlc_earlier.clone();
    divergent.canonical_event_digest = vec![7; 32];
    assert_eq!(
        refused(store.advance(&divergent).await.unwrap()),
        ReadCursorAdvanceRefusal::DuplicateConflict
    );
    assert_eq!(count(&pool, "actor_private_events").await, ledger);

    // Positions that are causally equal are concurrent: the greater HLC
    // wins, and an equal HLC falls to the greater device id.
    let concurrent = advance(
        &discussion,
        principal,
        DEVICE_B,
        &second,
        "019641370001-0000-00000001",
        3,
    );
    let (_, device, won) = accepted(store.advance(&concurrent).await.unwrap());
    assert_eq!((device.as_str(), won), (DEVICE_B, true));
    let tie = advance(
        &discussion,
        principal,
        DEVICE_C,
        &second,
        "019641370001-0000-00000001",
        4,
    );
    let (_, device, won) = accepted(store.advance(&tie).await.unwrap());
    assert_eq!((device.as_str(), won), (DEVICE_C, true));
    let lower_device_tie = advance(
        &discussion,
        principal,
        DEVICE_A,
        &second,
        "019641370001-0000-00000001",
        5,
    );
    let (_, device, won) = accepted(store.advance(&lower_device_tie).await.unwrap());
    assert_eq!((device.as_str(), won), (DEVICE_C, false));

    // The winner is durable account-private state: a fresh store over the
    // same database reads it back, with `updated_at` from the winning
    // advance's envelope.
    let restarted = PgReadCursorStore::new(pool.clone());
    let markers = restarted.list(&owner_id, None).await.unwrap();
    assert_eq!(markers.len(), 1);
    assert!(
        matches!(&markers[0].endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str() == DEVICE_C)
    );
    assert_eq!(markers[0].position.event_id, second);
    assert_eq!(markers[0].updated_at, tie.event.created_at);
    assert_eq!(markers[0].winner_sequence, 3);
    assert!(matches!(
        restarted.advance(&high_hlc_earlier).await.unwrap(),
        ReadCursorAdvanceOutcome::Replayed(saved) if saved.winner_sequence == 1
    ));
    assert_eq!(
        restarted
            .list(&owner_id, Some(&discussion.realm_id()))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(count(&pool, "read_cursor_winners").await, 1);
}

#[tokio::test]
async fn unprovable_or_foreign_positions_are_refused_with_zero_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-refusals").await;
    let principal = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let (_, second) = two_messages(&pool, &discussion).await;
    let store = PgReadCursorStore::new(pool.clone());
    let hlc = "019641370000-0000-00000001";

    // A position that names no committed Event of the Realm.
    let unknown = arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(b"not an Event of this Realm"),
    );
    let missing = advance(&discussion, principal, DEVICE_A, &unknown, hlc, 1);
    assert_eq!(
        refused(store.advance(&missing).await.unwrap()),
        ReadCursorAdvanceRefusal::Unproved("position unavailable in the authorized Realm stream")
    );

    // An Account that is not a joined member owns no cursor here.
    let stranger = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &station(),
        "read-cursor-non-member",
    ))
    .await;
    let outsider = advance(
        &discussion,
        &stranger.principal_id,
        DEVICE_A,
        &second,
        hlc,
        2,
    );
    assert_eq!(
        refused(store.advance(&outsider).await.unwrap()),
        ReadCursorAdvanceRefusal::NotMember
    );

    // A Station that does not govern the Realm cannot classify the position.
    let elsewhere = advance(&discussion, principal, DEVICE_A, &second, hlc, 4);
    let elsewhere = with_event(
        elsewhere.event,
        owner(principal),
        arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        DEVICE_A,
    );
    assert!(matches!(
        refused(store.advance(&elsewhere).await.unwrap()),
        ReadCursorAdvanceRefusal::Unproved(_)
    ));

    assert_eq!(count(&pool, "actor_private_events").await, 0);
    assert_eq!(count(&pool, "read_cursor_winners").await, 0);

    // An owner that is not the payload actor never reaches the transaction.
    let mut unbound = advance(&discussion, principal, DEVICE_A, &second, hlc, 5);
    unbound.owner = stranger;
    assert!(store.advance(&unbound).await.is_err());
    assert_eq!(count(&pool, "actor_private_events").await, 0);
}

#[tokio::test]
async fn read_cursor_uses_the_same_readable_floor_as_stream_scans() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-history-floor").await;
    let founder = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let genesis = &discussion.unit.transactions[0].event.event_id;
    let store = PgReadCursorStore::new(pool.clone());
    let hlc = "019641370000-0000-00000001";
    // The founder's join and position zero belong to one accepted atomic unit;
    // since_join therefore starts at stream position zero, not its join slot.
    let (position, _, won) = accepted(
        store
            .advance(&advance(&discussion, founder, DEVICE_A, genesis, hlc, 1))
            .await
            .unwrap(),
    );
    assert_eq!(&position, genesis);
    assert!(won);

    let member = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &station(),
        "read-cursor-late-member",
    ))
    .await;
    let joined_at = arkret_canonical::Timestamp::now();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let joined = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::MemberState,
            &member.principal_id,
            serde_json::json!({
                "realm_id": discussion.realm_id(),
                "member_actor_id": arkret_wire::ActorId::account(member.clone()),
                "membership": "join"
            }),
            joined_at,
        ),
    ))
    .await;
    uow.commit_event(joined.clone()).await.unwrap();
    let before = (
        count(&pool, "actor_private_events").await,
        count(&pool, "read_cursor_winners").await,
    );
    assert_eq!(
        refused(
            store
                .advance(&advance(
                    &discussion,
                    &member.principal_id,
                    DEVICE_B,
                    genesis,
                    hlc,
                    3
                ))
                .await
                .unwrap()
        ),
        ReadCursorAdvanceRefusal::PositionNotReadable
    );
    assert_eq!(
        (
            count(&pool, "actor_private_events").await,
            count(&pool, "read_cursor_winners").await
        ),
        before
    );
    let joined_id = &joined.authority_commit.event.event_id;
    assert_eq!(
        accepted(
            store
                .advance(&advance(
                    &discussion,
                    &member.principal_id,
                    DEVICE_B,
                    joined_id,
                    hlc,
                    4
                ))
                .await
                .unwrap()
        )
        .0,
        *joined_id
    );
}

#[tokio::test]
async fn all_history_positions_are_admitted_until_policy_tightens_without_rewriting_winners() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_discussion_with_history(
        &pool,
        "read-cursor-all-history",
        "all_history_for_current_members",
    )
    .await;
    let founder = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let member = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &station(),
        "read-cursor-history-member",
    ))
    .await;
    let at = arkret_canonical::Timestamp::now();
    let joined = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::MemberState,
            &member.principal_id,
            serde_json::json!({
                "realm_id": discussion.realm_id(),
                "member_actor_id": arkret_wire::ActorId::account(member.clone()),
                "membership": "join"
            }),
            at,
        ),
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(joined.clone()).await.unwrap();
    let genesis = &discussion.unit.transactions[0].event.event_id;
    let store = PgReadCursorStore::new(pool.clone());
    let hlc = "019641370000-0000-00000001";
    assert_eq!(
        accepted(
            store
                .advance(&advance(
                    &discussion,
                    &member.principal_id,
                    DEVICE_B,
                    genesis,
                    hlc,
                    1
                ))
                .await
                .unwrap()
        )
        .0,
        *genesis
    );
    let history = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request(
            &joined.authority_commit,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(
                &pool,
                &joined.authority_commit,
                "history_access",
                serde_json::json!("since_join"),
            )
            .await,
            at + jiff::SignedDuration::from_millis(1),
        ),
    ))
    .await;
    uow.commit_event(history).await.unwrap();
    let before = (
        count(&pool, "actor_private_events").await,
        count(&pool, "read_cursor_winners").await,
    );
    assert_eq!(
        refused(
            store
                .advance(&advance(
                    &discussion,
                    &member.principal_id,
                    DEVICE_B,
                    genesis,
                    hlc,
                    2
                ))
                .await
                .unwrap()
        ),
        ReadCursorAdvanceRefusal::PositionNotReadable
    );
    assert_eq!(
        (
            count(&pool, "actor_private_events").await,
            count(&pool, "read_cursor_winners").await
        ),
        before
    );
    assert_eq!(
        store
            .list(&member, Some(&discussion.realm_id()))
            .await
            .unwrap()[0]
            .position
            .event_id,
        *genesis
    );
}

/// Stop between the winner commit and the first queue read. A fresh pool
/// must deliver exactly the accepted projection, even with competing readers.
#[tokio::test]
async fn read_cursor_sibling_recovers_after_restart_and_never_replays_dispatch() {
    use coland_storage::{DeviceMessageStore, RecipientQueueSelector};
    use coland_storage_postgres::{Db, PgDeviceMessageStore};
    use diesel_async::SimpleAsyncConnection;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-recovery").await;
    let principal = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let (first, second) = two_messages(&pool, &discussion).await;
    let target = ordinary_realm::human_profile::fixture(&station(), "ordinary-founder")
        .history
        .founding_device_id
        .to_string();
    let store = PgReadCursorStore::new(pool.clone());
    let first_advance = advance(
        &discussion,
        principal,
        DEVICE_A,
        &first,
        "019641370000-0000-00000001",
        1,
    );
    let mut winner = advance(
        &discussion,
        principal,
        DEVICE_B,
        &second,
        "019641370001-0000-00000001",
        2,
    );
    winner.per_device_queue_capacity = 1;

    let mut conn = pool.get().await.unwrap();
    conn.batch_execute(
        "ALTER TABLE read_cursor_device_updates ADD CONSTRAINT fail_stage CHECK(FALSE) NOT VALID",
    )
    .await
    .unwrap();
    assert!(store.advance(&first_advance).await.is_err());
    assert_eq!(count(&pool, "actor_private_events").await, 0);
    assert_eq!(count(&pool, "read_cursor_winners").await, 0);
    conn.batch_execute("ALTER TABLE read_cursor_device_updates DROP CONSTRAINT fail_stage")
        .await
        .unwrap();
    drop(conn);
    assert!(accepted(store.advance(&first_advance).await.unwrap()).2);
    // A device writer already holds the first lock in normal enqueue order.
    // Winner admission must abort, not wait while holding the Account barrier.
    let mut blocker = pool.get().await.unwrap();
    blocker.batch_execute("BEGIN; SELECT pg_advisory_xact_lock(hashtextextended(
        concat_ws(chr(31),recipient,recipient_device_authorization->>'station_id',device_id,
        recipient_device_authorization#>>'{authorization_ref,event_id}'),0)) FROM read_cursor_device_updates").await.unwrap();
    let contended =
        tokio::time::timeout(std::time::Duration::from_secs(4), store.advance(&winner)).await;
    blocker.batch_execute("ROLLBACK").await.unwrap();
    drop(blocker);
    assert_eq!(
        contended
            .expect("device contention waited under Account lock")
            .unwrap_err()
            .conflict_code(),
        Some(coland_storage::ConflictCode::TemporarilyUnavailable)
    );
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 1);
    assert_eq!(count(&pool, "actor_private_events").await, 1);

    let ReadCursorAdvanceOutcome::Accepted {
        marker,
        candidate_won: true,
    } = store.advance(&winner).await.unwrap()
    else {
        panic!("later position did not win")
    };
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 1);
    assert_eq!(count(&pool, "device_messages").await, 0);
    drop(store);
    drop(pool);

    let pool = Db::connect(database.url(), Default::default())
        .await
        .unwrap()
        .pool;
    let store = PgReadCursorStore::new(pool.clone());
    let queue = PgDeviceMessageStore { pool: pool.clone() };
    let recipient = principal.as_str();
    let selector = RecipientQueueSelector::HumanDevice {
        recipient: recipient.into(),
        device_id: target.clone(),
    };
    assert!(
        matches!(store.advance(&winner).await.unwrap(),ReadCursorAdvanceOutcome::Replayed(saved) if saved==marker)
    );
    let loser = advance(
        &discussion,
        principal,
        DEVICE_C,
        &first,
        "019641370002-0000-00000001",
        3,
    );
    assert!(!accepted(store.advance(&loser).await.unwrap()).2);
    let mut conn = pool.get().await.unwrap();
    conn.batch_execute(
        "ALTER TABLE device_messages ADD CONSTRAINT fail_transfer CHECK(FALSE) NOT VALID",
    )
    .await
    .unwrap();
    assert!(queue.list_after(recipient, &target, 0, 10).await.is_err());
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 1);
    assert_eq!(count(&pool, "device_messages").await, 0);
    conn.batch_execute("ALTER TABLE device_messages DROP CONSTRAINT fail_transfer")
        .await
        .unwrap();
    drop(conn);
    let (rows, deliveries) = tokio::join!(
        queue.list_after(recipient, &target, 0, 10),
        queue.list_recipient_deliveries(&selector, 0, 10)
    );
    let rows = rows.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(deliveries.unwrap().len(), 1);
    let queued = &rows[0];
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 0);
    assert_eq!(count(&pool, "device_messages").await, 1);
    let mut expected = serde_json::to_value(&marker).unwrap();
    assert_eq!(marker.winner_sequence, 2);
    expected["schema"] = serde_json::json!("ak.schema.read_cursor_update.v1");
    expected["actor_id"] = serde_json::json!(winner.event.actor_id);
    assert!(
        matches!(&queued.envelope.sender, arkret_models_kernel::device_messages::DeviceMessageSender::Station { sender_station_id } if sender_station_id == &queued.envelope.recipient_account_id.station_id)
    );
    assert_eq!(
        serde_json::to_value(&queued.envelope.content).unwrap(),
        expected
    );
    assert_eq!(queued.envelope.kind.as_str(), "ak.read_cursor.update");
    assert_eq!(queued.envelope.recipient_device_id.as_str(), target);
    assert!(
        queued
            .idempotency_key
            .contains(winner.event.event_id.as_str())
    );

    // Queue backpressure must not block the newer winner or lose the intent.
    let mut newer = advance(
        &discussion,
        principal,
        DEVICE_B,
        &second,
        "019641370003-0000-00000001",
        4,
    );
    newer.per_device_queue_capacity = 1;
    assert!(accepted(store.advance(&newer).await.unwrap()).2);
    assert!(
        queue
            .list_after(recipient, &target, queued.position, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 1);
    let token = queue
        .issue_ack_token(recipient, &target, queued.position)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        queue
            .ack_with_token(recipient, &target, &token, &[0])
            .await
            .unwrap(),
        Some(1)
    );
    let rows = queue
        .list_after(recipient, &target, queued.position, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0]
            .idempotency_key
            .contains(newer.event.event_id.as_str())
    );
    assert!(
        matches!(store.advance(&winner).await.unwrap(),ReadCursorAdvanceOutcome::Replayed(saved) if saved==marker)
    );
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 0);
    assert_eq!(count(&pool, "device_messages").await, 1);
}

#[tokio::test]
async fn read_cursor_origin_and_revoked_sibling_are_not_delivery_targets() {
    use coland_storage::{DeviceMessageStore, DeviceRevocationStore, DeviceRevocationTransition};
    use coland_storage_postgres::{PgDeviceMessageStore, PgDeviceRevocationStore};
    use diesel_async::RunQueryDsl;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-revoke").await;
    let principal = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let (first, second) = two_messages(&pool, &discussion).await;
    let target = ordinary_realm::human_profile::fixture(&station(), "ordinary-founder")
        .history
        .founding_device_id
        .to_string();
    let store = PgReadCursorStore::new(pool.clone());
    let origin = advance(
        &discussion,
        principal,
        &target,
        &first,
        "019641370000-0000-00000001",
        1,
    );
    assert!(accepted(store.advance(&origin).await.unwrap()).2);
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 0);
    let winner = advance(
        &discussion,
        principal,
        DEVICE_A,
        &second,
        "019641370001-0000-00000001",
        2,
    );
    assert!(accepted(store.advance(&winner).await.unwrap()).2);
    #[derive(diesel::QueryableByName)]
    struct Bound {
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        recipient_device_authorization: serde_json::Value,
    }
    let binding =
        diesel::sql_query("SELECT recipient_device_authorization FROM read_cursor_device_updates")
            .get_result::<Bound>(&mut *pool.get().await.unwrap())
            .await
            .unwrap();
    let selector: coland_storage::DeviceRevocationGateSelector =
        serde_json::from_value(binding.recipient_device_authorization).unwrap();
    let revoke_ref = arkret_wire::CommittedEventRef {
        event_id: arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [111; 32],
        ),
        commit_id: arkret_wire::StreamCommitId::from_digest([112; 32]),
        stream_ref: selector.authorization_ref.stream_ref.clone(),
        stream_position: selector.authorization_ref.stream_position + 2,
    };
    PgDeviceRevocationStore { pool: pool.clone() }
        .commit_revocation(&DeviceRevocationTransition {
            selector,
            revoke_ref,
            committed_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .unwrap();
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 0);
    let later = advance(
        &discussion,
        principal,
        DEVICE_B,
        &second,
        "019641370002-0000-00000001",
        3,
    );
    assert!(accepted(store.advance(&later).await.unwrap()).2);
    assert_eq!(count(&pool, "read_cursor_device_updates").await, 0);
    assert!(
        PgDeviceMessageStore { pool: pool.clone() }
            .list_after(principal.as_str(), &target, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn only_registered_tracks_on_visible_strands_create_cursor_keys() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = open_human_discussion(&pool, "read-cursor-track").await;
    let principal = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let (first, _) = two_messages(&pool, &discussion).await;
    let owner_id = owner(principal);
    let store = PgReadCursorStore::new(pool.clone());
    let make = |strand: &str, track: &str| {
        let event = event_for_actor(
            arkret_wire::EventKind::ReadCursorAdvance,
            arkret_wire::ScopeRef::Realm {
                realm_id: discussion.realm_id(),
            },
            arkret_wire::ActorId::account(owner_id.clone()),
            serde_json::json!({
                "read_scope": {"kind":"strand","container_ref":strand,"track_name":track},
                "position": {"event_id":first,"hlc":"019641370000-0000-00000001"}
            }),
            discussion.committed_at() + jiff::SignedDuration::from_millis(1),
        );
        with_event(event, owner_id.clone(), station(), DEVICE_A)
    };
    let unknown = make(discussion.strand_id.as_str(), "unknown_track");
    let absent = make(
        "ak:strand:AT_TSQZlyY7Fu85J33nzo3fSau9RjJOeu21RspghP1gC",
        "discussion",
    );
    for candidate in [unknown, absent] {
        assert!(matches!(
            store.advance(&candidate).await,
            Err(coland_storage::PersistenceError::SchemaViolation(_))
        ));
    }
    assert!(store.list(&owner_id, None).await.unwrap().is_empty());
    let valid = make(discussion.strand_id.as_str(), "discussion");
    assert!(matches!(
        store.advance(&valid).await.unwrap(),
        ReadCursorAdvanceOutcome::Accepted {
            candidate_won: true,
            ..
        }
    ));
}

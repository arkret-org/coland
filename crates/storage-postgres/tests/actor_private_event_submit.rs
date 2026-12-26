//! `ak.self.actor_private_events.command.submit.v1` over PostgreSQL
//! (actor-private-effects.md §2.1, §3.2, §3.3): each branch writes its private
//! value projection and the exact-retry ledger in one transaction, an exact
//! retry returns the first outcome, and every refusal writes nothing.

use arkret_wire::{
    AccountId, ActorId, ActorPrivateEventSubmitResponseBody, DidCoreId, Event, EventKind,
};
use coland_storage::{
    ActorPrivateEventEffect, ActorPrivateEventRefusal, ActorPrivateEventStore,
    ActorPrivateEventSubmission, ActorPrivateEventSubmitResult,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgActorPrivateEventStore, PgPool};
use ordinary_realm::{event_for_actor, station};
use serde_json::json;

const DEVICE: &str = "ak:device:01964137-0000-7000-8000-00000000000a";
const ROUTE: &str = "apns_main";
const GATEWAY: &str = "ak:did_core:web:gateway.example";
const AGENT: &str = "ak:did_core:web:agent.example";

fn account(principal: &str) -> AccountId {
    AccountId::new(DidCoreId::new(principal).unwrap(), station())
}

fn holder() -> AccountId {
    account("ak:did_core:web:holder.example")
}

fn agent() -> AccountId {
    account(AGENT)
}

fn base_time() -> arkret_canonical::Timestamp {
    "2026-09-26T00:00:00.000Z".parse().unwrap()
}

fn signed(kind: EventKind, actor: &AccountId, payload: serde_json::Value, offset_ms: i64) -> Event {
    let realm_id = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x5a; 32],
    ));
    event_for_actor(
        kind,
        arkret_wire::ScopeRef::Realm { realm_id },
        ActorId::account(actor.clone()),
        payload,
        base_time() + jiff::SignedDuration::from_millis(offset_ms),
    )
}

fn digest(event: &Event) -> Vec<u8> {
    arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(event).unwrap()).to_vec()
}

fn submission(
    event: Event,
    owner: AccountId,
    effect: ActorPrivateEventEffect,
) -> ActorPrivateEventSubmission {
    ActorPrivateEventSubmission {
        canonical_event_digest: digest(&event),
        accepted_at: event.created_at,
        event,
        owner,
        effect,
        producer_guard: None,
    }
}

fn push_route_payload(expected: u64, revoked: bool) -> serde_json::Value {
    if revoked {
        json!({
            "account_id": holder(),
            "device_id": DEVICE,
            "push_route": ROUTE,
            "registration_intent_digest":format!("sha256:{}", "a".repeat(64)),
            "revoked": true,
            "expected_server_revision": (expected).to_string(),
        })
    } else {
        json!({
            "account_id": holder(),
            "device_id": DEVICE,
            "push_route": ROUTE,
            "registration_intent_digest":format!("sha256:{}", "a".repeat(64)),
            "push_gateway_id": GATEWAY,
            "encryption_key": "base64url-public-key",
            "capabilities": ["chat"],
            "expected_server_revision": (expected).to_string(),
        })
    }
}

fn push_route(expected: u64, revoked: bool, offset_ms: i64) -> ActorPrivateEventSubmission {
    push_route_named(expected, revoked, offset_ms, ROUTE)
}

fn push_route_named(
    expected: u64,
    revoked: bool,
    offset_ms: i64,
    route: &str,
) -> ActorPrivateEventSubmission {
    let mut payload = push_route_payload(expected, revoked);
    payload["push_route"] = json!(route);
    let event = signed(
        EventKind::DevicePushRoute,
        &holder(),
        payload.clone(),
        offset_ms,
    );
    submission(
        event,
        holder(),
        ActorPrivateEventEffect::DevicePushRoute(serde_json::from_value(payload).unwrap()),
    )
}

#[tokio::test]
async fn participation_replays_the_signed_events_own_revision() {
    use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
    use arkret_models_identity::{ParticipationBits, ParticipationScope};
    use arkret_wire::ActorPrivateEventSubmitRequestBody;

    let database = TestDatabase::lease().await;
    let pool = database.pool();
    seed_owner(&pool, &holder()).await;
    let store = PgActorPrivateEventStore::new(pool.clone());
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl as _;
    let agent_id = DidCoreId::new("ak:did_core:key:z6mkfixtureparticipation".to_owned()).unwrap();
    let pcr = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x5b; 32],
    ));
    diesel::sql_query(
        "INSERT INTO agent_principals (id,controller_principal_id,principal_control_realm_id,
        created_at,updated_at)
        VALUES ($1,$2,$3,NOW(),NOW())",
    )
    .bind::<Text, _>(agent_id.as_str())
    .bind::<Text, _>(holder().principal_id.as_str())
    .bind::<Text, _>(pcr.as_str())
    .execute(&mut *pool.get().await.unwrap())
    .await
    .unwrap();
    let change = |revision, selection, offset_ms| {
        let payload = AgentParticipationSetPayload {
            agent_id: agent_id.clone(),
            target_scope: ParticipationScope::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x5a; 32],
                )),
            },
            selection,
            expected_server_revision: revision,
        };
        let event = signed(
            EventKind::AgentParticipationSet,
            &holder(),
            json!(payload),
            offset_ms,
        );
        submission(
            event,
            holder(),
            ActorPrivateEventEffect::AgentParticipationSet(payload),
        )
    };
    let first = change(0, ParticipationBits::ALL, 1);
    let second = change(1, ParticipationBits::NONE, 2);
    assert_eq!(
        refused(store.submit(&second).await.unwrap()),
        ActorPrivateEventRefusal::ParticipationConflict {
            revision: 0,
            selection: None,
        }
    );
    assert_eq!(count(&pool, "actor_private_events").await, 0);
    for (input, expected, replay) in [(&first, 1, false), (&second, 2, false), (&first, 1, true)] {
        let request = ActorPrivateEventSubmitRequestBody::new(input.event.clone());
        request.validate().unwrap();
        let receipt = match store.submit(input).await.unwrap() {
            ActorPrivateEventSubmitResult::Accepted(receipt) if !replay => receipt,
            ActorPrivateEventSubmitResult::Replayed(receipt) if replay => receipt,
            other => panic!("unexpected participation result {other:?}"),
        };
        receipt.validate_for_request(&request).unwrap();
        let ActorPrivateEventSubmitResponseBody::AgentParticipationSet {
            accepted_event_id,
            revision,
        } = receipt
        else {
            panic!("expected participation receipt")
        };
        assert_eq!(accepted_event_id, input.event.event_id);
        assert_eq!(revision, expected);
    }
    assert_eq!(
        text(
            &pool,
            "SELECT version::text AS value FROM agent_participation"
        )
        .await,
        "2"
    );
    assert_eq!(count(&pool, "actor_private_events").await, 2);

    // Seed the last writable revision directly. Timestamps are independent
    // of the revision so the fixture also works beyond JS safe integers.
    let last = i64::MAX - 1;
    diesel::sql_query("UPDATE agent_participation SET version=$1 WHERE agent_id=$2")
        .bind::<diesel::sql_types::BigInt, _>(last)
        .bind::<Text, _>(agent_id.as_str())
        .execute(&mut *pool.get().await.unwrap())
        .await
        .unwrap();
    let left = change(last as u64, ParticipationBits::ALL, 3);
    let right = change(last as u64, ParticipationBits::NONE, 4);
    let (a, b) = tokio::join!(store.submit(&left), store.submit(&right));
    let (winner, receipt, loser) = match (a.unwrap(), b.unwrap()) {
        (ActorPrivateEventSubmitResult::Accepted(receipt), loser) => (&left, receipt, loser),
        (loser, ActorPrivateEventSubmitResult::Accepted(receipt)) => (&right, receipt, loser),
        other => panic!("expected one last write: {other:?}"),
    };
    let ActorPrivateEventEffect::AgentParticipationSet(payload) = &winner.effect else {
        unreachable!()
    };
    assert_eq!(
        refused(loser),
        ActorPrivateEventRefusal::ParticipationConflict {
            revision: i64::MAX as u64,
            selection: Some(payload.selection)
        }
    );
    let request = ActorPrivateEventSubmitRequestBody::new(winner.event.clone());
    request.validate().unwrap();
    receipt.validate_for_request(&request).unwrap();
    assert_eq!(json!(receipt)["revision"], i64::MAX.to_string());
    let ActorPrivateEventSubmitResult::Replayed(replay) = store.submit(winner).await.unwrap()
    else {
        panic!("last successful event must remain replayable after exhaustion")
    };
    assert_eq!(json!(replay), json!(receipt));
    assert_eq!(
        text(
            &pool,
            "SELECT version::text AS value FROM agent_participation"
        )
        .await,
        i64::MAX.to_string()
    );
    assert_eq!(count(&pool, "actor_private_events").await, 3);
}

#[tokio::test]
async fn push_route_budget_serializes_distinct_routes_and_exact_replay_costs_nothing() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    seed_owner(&pool, &holder()).await;
    let store = PgActorPrivateEventStore::new(pool.clone());
    let mut tasks = Vec::new();
    for index in 0..12 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let input = push_route_named(0, false, index + 1, &format!("route_{index}"));
            let result = store.submit(&input).await.unwrap();
            (input, result)
        }));
    }
    let mut accepted_inputs = Vec::new();
    for task in tasks {
        let (input, result) = task.await.unwrap();
        match result {
            ActorPrivateEventSubmitResult::Accepted(_) => accepted_inputs.push(input),
            ActorPrivateEventSubmitResult::Refused(
                ActorPrivateEventRefusal::PushRouteRegistrationRateLimited,
            ) => {}
            other => panic!("unexpected admission: {other:?}"),
        }
    }
    assert_eq!(accepted_inputs.len(), 8);
    assert_eq!(count(&pool, "actor_private_events").await, 8);
    assert_eq!(count(&pool, "device_push_routes").await, 8);
    assert!(matches!(
        store.submit(&accepted_inputs[0]).await.unwrap(),
        ActorPrivateEventSubmitResult::Replayed(_)
    ));
    assert_eq!(count(&pool, "actor_private_events").await, 8);
    for index in 0..8 {
        accepted(
            store
                .submit(&push_route_named(
                    0,
                    false,
                    60_020 + index,
                    &format!("next_{index}"),
                ))
                .await
                .unwrap(),
        );
    }
    assert_eq!(count(&pool, "actor_private_events").await, 16);
    assert_eq!(
        refused(
            store
                .submit(&push_route_named(0, false, 120_040, "over_capacity"))
                .await
                .unwrap()
        ),
        ActorPrivateEventRefusal::PushRouteLimitExceeded
    );
    assert_eq!(count(&pool, "actor_private_events").await, 16);
    assert_eq!(count(&pool, "device_push_routes").await, 16);
    let ActorPrivateEventEffect::DevicePushRoute(payload) = &accepted_inputs[0].effect else {
        unreachable!()
    };
    accepted(
        store
            .submit(&push_route_named(
                1,
                true,
                120_041,
                &payload.scope().push_route,
            ))
            .await
            .unwrap(),
    );
    accepted(
        store
            .submit(&push_route_named(0, false, 120_042, "replacement"))
            .await
            .unwrap(),
    );
    assert_eq!(count(&pool, "actor_private_events").await, 18);
}

fn action_request(
    request_id: &str,
    expires_in_ms: i64,
    offset_ms: i64,
) -> ActorPrivateEventSubmission {
    let created_at = base_time() + jiff::SignedDuration::from_millis(offset_ms);
    let payload = json!({
        "request_id": request_id,
        "agent_id": AGENT,
        "controller_account_id": holder(),
        "proposed_action": "ak.message.create",
        "target": {"kind": "realm", "realm_id": "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb"},
        "request_canonical_digest": format!("sha256:{}", "1".repeat(64)),
        "expires_at": arkret_canonical::format_timestamp_canonical(
            created_at + jiff::SignedDuration::from_millis(expires_in_ms)
        ),
        "created_at": arkret_canonical::format_timestamp_canonical(created_at),
    });
    let event = signed(
        EventKind::AgentActionRequest,
        &agent(),
        payload.clone(),
        offset_ms,
    );
    let effect = coland_storage_postgres::test_fixtures::signed_action_request(&event);
    submission(event, holder(), effect)
}

fn reject(rejection_handle: &str, request_id: &str, offset_ms: i64) -> ActorPrivateEventSubmission {
    let payload = json!({
        "rejection_handle": rejection_handle,
        "request_id": request_id,
        "agent_id": AGENT,
        "rejected_at": arkret_canonical::format_timestamp_canonical(
            base_time() + jiff::SignedDuration::from_millis(offset_ms)
        ),
    });
    let event = signed(
        EventKind::AgentActionReject,
        &holder(),
        payload.clone(),
        offset_ms,
    );
    submission(
        event,
        holder(),
        ActorPrivateEventEffect::AgentActionReject {
            payload: serde_json::from_value(payload).unwrap(),
            request_id: request_id.to_owned(),
        },
    )
}

// These rows establish private-cache ownership only. The storage fixture
// still omits a PCR producer guard and earns no native authority credit.
async fn seed_owner(pool: &PgPool, owner: &AccountId) {
    use diesel_async::RunQueryDsl as _;
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO accounts(principal_id,station_id,payload) VALUES($1,$2,'{}'::jsonb) ON CONFLICT(station_id,principal_id) DO NOTHING")
        .bind::<diesel::sql_types::Text, _>(owner.principal_id.as_str())
        .bind::<diesel::sql_types::Text, _>(owner.station_id.as_str())
        .execute(&mut *conn).await.unwrap();
}

async fn terminal_owner(pool: &PgPool, owner: &AccountId, state: &str) {
    use diesel_async::RunQueryDsl as _;
    let mut conn = pool.get().await.unwrap();
    // Match the lifecycle owner's actual Account X barrier and status-only
    // mutation. The accepted-record/receipt authority is verified elsewhere.
    diesel::sql_query("WITH held AS MATERIALIZED (SELECT pk FROM accounts WHERE principal_id=$1 AND station_id=$2 FOR UPDATE) INSERT INTO account_lifecycle(account_pk,state,changed_at) SELECT pk,$3,NOW() FROM held ON CONFLICT(account_pk) DO UPDATE SET state=EXCLUDED.state,changed_at=EXCLUDED.changed_at")
        .bind::<diesel::sql_types::Text, _>(owner.principal_id.as_str())
        .bind::<diesel::sql_types::Text, _>(owner.station_id.as_str())
        .bind::<diesel::sql_types::Text, _>(state)
        .execute(&mut *conn).await.unwrap();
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

async fn text(pool: &PgPool, query: &str) -> String {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Value {
        #[diesel(sql_type = diesel::sql_types::Text)]
        value: String,
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(query)
        .get_result::<Value>(&mut *conn)
        .await
        .unwrap()
        .value
}

fn accepted(result: ActorPrivateEventSubmitResult) -> ActorPrivateEventSubmitResponseBody {
    match result {
        ActorPrivateEventSubmitResult::Accepted(outcome) => outcome,
        other => panic!("expected an accepted submission, got {other:?}"),
    }
}

fn refused(result: ActorPrivateEventSubmitResult) -> ActorPrivateEventRefusal {
    match result {
        ActorPrivateEventSubmitResult::Refused(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn push_route_revision_cas_replays_exactly_and_refuses_stale_writes_with_zero_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    seed_owner(&pool, &holder()).await;
    let store = PgActorPrivateEventStore::new(pool.clone());

    let create = push_route(0, false, 1);
    let first = accepted(store.submit(&create).await.unwrap());
    assert_eq!(
        first,
        ActorPrivateEventSubmitResponseBody::DevicePushRoute {
            accepted_event_id: create.event.event_id.clone(),
            revision: 1,
        }
    );
    // The byte-identical retry returns the first outcome and writes nothing.
    assert_eq!(
        store.submit(&create).await.unwrap(),
        ActorPrivateEventSubmitResult::Replayed(first)
    );
    assert_eq!(count(&pool, "actor_private_events").await, 1);

    // The same Event identity with other canonical bytes is a duplicate.
    let mut divergent = create.clone();
    divergent.canonical_event_digest = vec![7; 32];
    assert!(matches!(
        refused(store.submit(&divergent).await.unwrap()),
        ActorPrivateEventRefusal::DuplicateConflict(_)
    ));

    // A second Event naming the occupied revision 0 is a CAS conflict.
    let stale = push_route(0, false, 2);
    assert_eq!(
        refused(store.submit(&stale).await.unwrap()),
        ActorPrivateEventRefusal::PushRevisionConflict(1)
    );
    let skipped = push_route(5, false, 3);
    assert_eq!(
        refused(store.submit(&skipped).await.unwrap()),
        ActorPrivateEventRefusal::PushRevisionConflict(1)
    );
    assert_eq!(count(&pool, "actor_private_events").await, 1);
    assert_eq!(
        text(
            &pool,
            "SELECT revision::text AS value FROM device_push_routes"
        )
        .await,
        "1"
    );

    // The revoked tombstone keeps the revision high-water and drops every
    // route secret.
    let revoke = push_route(1, true, 4);
    assert_eq!(
        accepted(store.submit(&revoke).await.unwrap()),
        ActorPrivateEventSubmitResponseBody::DevicePushRoute {
            accepted_event_id: revoke.event.event_id.clone(),
            revision: 2,
        }
    );
    assert_eq!(
        text(
            &pool,
            "SELECT (revoked AND NOT route_value ? 'push_target_id' \
             AND NOT route_value ? 'encryption_key')::text AS value FROM device_push_routes"
        )
        .await,
        "true"
    );
    assert_eq!(count(&pool, "device_push_routes").await, 1);
    assert_eq!(count(&pool, "actor_private_events").await, 2);

    // An effect whose owner is not the named owner never reaches storage.
    let mut unbound = push_route(2, false, 5);
    unbound.owner = agent();
    assert!(store.submit(&unbound).await.is_err());
    assert_eq!(count(&pool, "actor_private_events").await, 2);
}

#[tokio::test]
async fn action_request_and_rejection_are_create_once_and_the_target_state_is_terminal() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    seed_owner(&pool, &holder()).await;
    let store = PgActorPrivateEventStore::new(pool.clone());

    // A rejection of a request that does not exist writes nothing.
    let req_1 = "ak:request:0198ff00-0000-7000-8000-000000000001";
    let req_2 = "ak:request:0198ff00-0000-7000-8000-000000000002";
    let orphan = reject("rejection-0", req_1, 1);
    assert!(matches!(
        refused(store.submit(&orphan).await.unwrap()),
        ActorPrivateEventRefusal::FailedPrecondition(_)
    ));

    let request = action_request(req_1, 60_000, 2);
    assert_eq!(
        accepted(store.submit(&request).await.unwrap()),
        ActorPrivateEventSubmitResponseBody::AgentActionRequest {
            accepted_event_id: request.event.event_id.clone(),
        }
    );
    assert!(matches!(
        store.submit(&request).await.unwrap(),
        ActorPrivateEventSubmitResult::Replayed(_)
    ));
    // Another Event at the occupied request key is a duplicate.
    let occupied = action_request(req_1, 60_000, 3);
    assert!(matches!(
        refused(store.submit(&occupied).await.unwrap()),
        ActorPrivateEventRefusal::DuplicateConflict(_)
    ));
    // An expired request is refused before any write.
    let expired = action_request(req_2, 1, 4);
    let mut expired = expired;
    expired.accepted_at += jiff::SignedDuration::from_secs(1);
    assert!(matches!(
        refused(store.submit(&expired).await.unwrap()),
        ActorPrivateEventRefusal::FailedPrecondition(_)
    ));
    assert_eq!(count(&pool, "agent_action_requests").await, 1);
    assert_eq!(count(&pool, "actor_private_events").await, 1);

    let rejection = reject("rejection-1", req_1, 5);
    assert_eq!(
        accepted(store.submit(&rejection).await.unwrap()),
        ActorPrivateEventSubmitResponseBody::AgentActionReject {
            accepted_event_id: rejection.event.event_id.clone(),
        }
    );
    assert_eq!(
        text(
            &pool,
            "SELECT workflow_state||':'||rejection_handle AS value FROM agent_action_requests"
        )
        .await,
        "rejected:rejection-1"
    );
    // The exact retry returns the first outcome without a second transition.
    assert!(matches!(
        store.submit(&rejection).await.unwrap(),
        ActorPrivateEventSubmitResult::Replayed(_)
    ));
    // A reused rejection id is a duplicate; a new rejection of the terminal
    // target is a failed precondition. Neither writes.
    let reused = reject("rejection-1", req_1, 6);
    assert!(matches!(
        refused(store.submit(&reused).await.unwrap()),
        ActorPrivateEventRefusal::DuplicateConflict(_)
    ));
    let terminal = reject("rejection-2", req_1, 7);
    assert!(matches!(
        refused(store.submit(&terminal).await.unwrap()),
        ActorPrivateEventRefusal::WorkflowConflict {
            revision: 2,
            state: "rejected"
        }
    ));
    assert_eq!(count(&pool, "agent_action_rejections").await, 1);
    assert_eq!(count(&pool, "actor_private_events").await, 2);
}

#[tokio::test]
async fn terminal_private_owner_refuses_both_new_effects_and_old_private_ledger_disclosure() {
    for (state, expected) in [
        (
            "deactivated",
            coland_storage::ConflictCode::AccountDeactivated,
        ),
        (
            "erasure_pending",
            coland_storage::ConflictCode::AccountErased,
        ),
    ] {
        let database = TestDatabase::lease().await;
        let pool = database.pool();
        seed_owner(&pool, &holder()).await;
        seed_owner(&pool, &agent()).await;
        let store = PgActorPrivateEventStore::new(pool.clone());
        let original = push_route(0, false, 1);
        accepted(store.submit(&original).await.unwrap());
        let ledger_before = count(&pool, "actor_private_events").await;
        terminal_owner(&pool, &holder(), state).await;
        // Even an exact old private outcome is gated before the ledger read.
        assert_eq!(
            store.submit(&original).await.unwrap_err().conflict_code(),
            Some(expected)
        );
        let next = push_route(1, false, 2);
        assert_eq!(
            store.submit(&next).await.unwrap_err().conflict_code(),
            Some(expected)
        );
        // The signer is an active Agent Account, but the private owner is the
        // terminal controller Account. Signer activity cannot grant ownership.
        let agent_request =
            action_request("ak:request:0198ff00-0000-7000-8000-000000000003", 60_000, 3);
        assert_ne!(
            agent_request.event.actor_id.as_account_id(),
            Some(&agent_request.owner)
        );
        assert_eq!(
            store
                .submit(&agent_request)
                .await
                .unwrap_err()
                .conflict_code(),
            Some(expected)
        );
        assert_eq!(count(&pool, "actor_private_events").await, ledger_before);
        assert_eq!(count(&pool, "agent_action_requests").await, 0);
        assert_eq!(count(&pool, "device_push_routes").await, 1);
        assert_eq!(count(&pool, "canonical_events").await, 0);
        assert_eq!(count(&pool, "stream_commits").await, 0);
    }
}

#[tokio::test]
async fn private_owner_gate_keeps_the_full_account_pair_and_does_not_reclassify_agent_targets() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    seed_owner(&pool, &holder()).await;
    seed_owner(&pool, &agent()).await;
    let other = AccountId::new(
        holder().principal_id,
        DidCoreId::new("ak:did_core:web:other-owner-station.example").unwrap(),
    );
    seed_owner(&pool, &other).await;
    terminal_owner(&pool, &other, "erasure_pending").await;
    let store = PgActorPrivateEventStore::new(pool.clone());
    // Another Station's same principal is terminal; this controller's complete
    // Account pair is active. A Realm-shaped pending target is not its owner.
    accepted(
        store
            .submit(&action_request(
                "ak:request:0198ff00-0000-7000-8000-000000000004",
                60_000,
                1,
            ))
            .await
            .unwrap(),
    );
    let mut payload = push_route_payload(0, false);
    payload["account_id"] = serde_json::to_value(agent()).unwrap();
    let event = signed(EventKind::DevicePushRoute, &agent(), payload.clone(), 2);
    let agent_route = submission(
        event,
        agent(),
        ActorPrivateEventEffect::DevicePushRoute(serde_json::from_value(payload).unwrap()),
    );
    accepted(store.submit(&agent_route).await.unwrap());
    assert_eq!(count(&pool, "actor_private_events").await, 2);
    assert_eq!(count(&pool, "agent_action_requests").await, 1);
    assert_eq!(count(&pool, "canonical_events").await, 0);
    assert_eq!(count(&pool, "stream_commits").await, 0);
}

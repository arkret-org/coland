//! Private request and exact confirmation consumers on imported shared history.
//! Ownership uses the existing native PostgreSQL Origin fixture: a real
//! controller PCR, accepted provision/Agent genesis, binding and accountability.
//! Imported target history isolates consumption; HTTP producer tests are separate.
use coland_storage::{ActorPrivateEventStore, ActorPrivateEventSubmission};
use coland_test_support::agent_origin as origin_fixture;
use diesel::sql_types::Binary;
use serde_json::json;

use super::*;
use crate::{PgActorPrivateEventStore, PgPool};

struct Fixture {
    origin: Box<origin_fixture::OriginFixture>,
}
impl Fixture {
    async fn new() -> Self {
        let origin = Box::new(Box::pin(origin_fixture::OriginFixture::new()).await);
        origin.stage(&origin.provision).await;
        origin.admit_provision().await;
        origin.stage(&origin.genesis).await;
        origin.admit_genesis().await.unwrap();
        origin.publish_agent_binding().await;
        origin
            .controller
            .register_private_owner(&crate::PgPersistenceStore::new(origin.pool.clone()))
            .await
            .unwrap();
        Self { origin }
    }
}
fn owner(f: &Fixture) -> arkret_wire::AccountId {
    f.origin.controller.history.account.clone()
}
fn agent(f: &Fixture) -> arkret_wire::AccountId {
    f.origin.agent.clone()
}
fn at(f: &Fixture) -> arkret_canonical::Timestamp {
    f.origin.genesis.commit.committed_at + jiff::SignedDuration::from_mins(1)
}
fn realm(_f: &Fixture) -> arkret_wire::RealmId {
    arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [21; 32],
    ))
}
fn event(
    f: &Fixture,
    kind: EventKind,
    actor: &arkret_wire::AccountId,
    payload: serde_json::Value,
    offset: i64,
) -> Event {
    let realm_id = if kind.wire_scope() == arkret_wire::EventWireScope::ActorPrivateEvent {
        if actor == &agent(f) {
            f.origin
                .genesis
                .event
                .require_realm_id()
                .expect("Realm fixture")
        } else {
            f.origin.controller.history.events[0]
                .require_realm_id()
                .unwrap()
                .clone()
        }
    } else {
        realm(f)
    };
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        kind.as_str(),
        if kind.as_str() == arkret_wire::event_kind_str::REALM_CREATE {
            arkret_wire::ScopeRef::RealmGenesis
        } else {
            arkret_wire::ScopeRef::Realm { realm_id }
        },
        ActorId::account(actor.clone()),
        payload,
        at(f) + jiff::SignedDuration::from_secs(offset),
    )
    .unwrap();
    let created_at = event.created_at;
    signed(f, event, actor, created_at)
}
fn signed(
    f: &Fixture,
    mut event: Event,
    actor: &arkret_wire::AccountId,
    proof_at: arkret_canonical::Timestamp,
) -> Event {
    event.producer_proof = None;
    let (seed, method) = if actor == &agent(f) {
        ([0x61; 32], format!("{}#runtime", f.origin.agent_did))
    } else {
        (
            f.origin.controller.history.founding_device_signing_seed,
            f.origin
                .controller
                .history
                .device_verification_method
                .to_string(),
        )
    };
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::from_seed(seed, method);
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(proof_at),
    )
    .unwrap();
    authored.into_event()
}
fn commit(f: &Fixture, event: &Event, position: u64) -> StreamCommit {
    let mut value = StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: arkret_wire::StreamCommitId::from_digest([position as u8 + 80; 32]),

        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: event.require_realm_id().expect("Realm fixture"),
        },
        stream_position: position,
        previous_commit_ref: position
            .checked_sub(1)
            .map(|p| arkret_wire::StreamCommitId::from_digest([p as u8 + 80; 32])),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            event.event_id.clone(),
        ),
        committed_at: event.created_at,
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new("did:web:station.example#authority")
                .unwrap(),
            created_at: event.created_at,
            signature: arkret_wire::Base64UrlString::new("c2lnbmF0dXJl").unwrap(),
        },
    };
    origin_fixture::origin_seal(&mut value, &f.origin.method, &f.origin.issuer);
    value
}
async fn history(conn: &mut AsyncPgConnection, event: &Event, commit: &StreamCommit) {
    sql_query("INSERT INTO canonical_events(id,digest_suite,digest,actor_id,realm_id,scope_ref,kind,canonical_bytes,envelope,state,committed_at) VALUES($1,1,$2,$3,$4,$5,$6,$7,$8,'committed',$9)")
        .bind::<Binary,_>(event.event_id.token_bytes().to_vec()).bind::<Binary,_>(event.event_id.digest_bytes().to_vec())
        .bind::<Text,_>(event.actor_id.to_string()).bind::<Text,_>(event.require_realm_id().expect("Realm fixture").as_str()).bind::<Jsonb,_>(json!(event.scope_ref)).bind::<Text,_>(event.kind.as_str())
        .bind::<Binary,_>(arkret_canonical::canonical_json_bytes(event).unwrap()).bind::<Jsonb,_>(json!(event)).bind::<Timestamptz,_>(commit.committed_at).execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,event_pk,governance_generation,commit_json,committed_at) SELECT $1,$2,$3,$4,$5,$6,pk,0,$7,$8 FROM canonical_events WHERE id=$9")
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<Text,_>(commit.require_realm_id().expect("Realm fixture").as_str()).bind::<Text,_>(arkret_canonical::canonical_json_string(&commit.stream_ref).unwrap())
        .bind::<Jsonb,_>(json!(commit.stream_ref)).bind::<BigInt,_>(commit.stream_position as i64)
        .bind::<Nullable<Text>,_>(commit.previous_commit_ref.as_ref().map(|id|id.as_str())).bind::<Jsonb,_>(json!(commit)).bind::<Timestamptz,_>(commit.committed_at)
        .bind::<Binary,_>(event.event_id.token_bytes().to_vec()).execute(&mut *conn).await.unwrap();
}
async fn seed(f: &Fixture, conn: &mut AsyncPgConnection) {
    sql_query("INSERT INTO realm_authorities(realm_id,generation,service_id,authority_ref) VALUES($1,0,$2,'{}')")
        .bind::<Text,_>(realm(f).as_str()).bind::<Text,_>(f.origin.station.as_str()).execute(&mut *conn).await.unwrap();
    let genesis = event(f, EventKind::RealmCreate, &owner(f), json!({}), 0);
    let source = commit(f, &genesis, 0);
    history(conn, &genesis, &source).await;
    sql_query("INSERT INTO agent_principals(id,controller_principal_id,principal_control_realm_id,created_at,updated_at) VALUES($1,$2,$3,$4,$4) ON CONFLICT(id) DO NOTHING")
        .bind::<Text,_>(agent(f).principal_id.as_str()).bind::<Text,_>(owner(f).principal_id.as_str())
        .bind::<Text,_>(f.origin.genesis.event.require_realm_id().expect("Realm fixture").as_str())
        .bind::<Timestamptz,_>(f.origin.provision.event.created_at).execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO realm_authority_root_current_states(realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref,current_commit_id,current_stream_position,updated_at) VALUES($1,$2,0,0,$3,$4,0,$5)")
        .bind::<Text,_>(realm(f).as_str()).bind::<Jsonb,_>(json!(ActorId::account(owner(f))))
        .bind::<Text,_>(genesis.event_id.as_str()).bind::<Text,_>(source.commit_id.as_str())
        .bind::<Timestamptz,_>(at(f)).execute(&mut *conn).await.unwrap();
}
fn message(f: &Fixture) -> Event {
    event(
        f,
        EventKind::MessageCreate,
        &agent(f),
        json!({"strand_id":arkret_wire::StrandId::from_event_id(&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[31;32])),"track_name":"discussion","content":{"kind":"ak.content.text","format":"plain","body":"requested publication"}}),
        10,
    )
}
async fn request(f: &Fixture, pool: &PgPool, target: &Event) {
    let action = if target.kind == EventKind::AgentKeyRevoke {
        "ak.agent.key.revoke"
    } else {
        "ak.message.create"
    };
    let payload = json!({"request_id":"ak:request:0198ff00-0000-7000-8000-000000000001","agent_id":agent(f).principal_id,"controller_account_id":owner(f),"proposed_action":action,
        "target":{"kind":"realm","realm_id":realm(f)},"request_canonical_digest":arkret_canonical::canonical_sha256(target).unwrap(),
        "expires_at":arkret_canonical::format_timestamp_canonical(at(f)+jiff::SignedDuration::from_secs(120))});
    let source = event(
        f,
        EventKind::AgentActionRequest,
        &agent(f),
        payload.clone(),
        1,
    );
    let submission = ActorPrivateEventSubmission {
        canonical_event_digest: arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&source).unwrap(),
        )
        .to_vec(),
        accepted_at: source.created_at,
        event: source.clone(),
        owner: owner(f),
        producer_guard: None,
        effect: crate::test_fixtures::signed_action_request(&source),
    };
    assert!(matches!(
        PgActorPrivateEventStore::new(pool.clone())
            .submit(&submission)
            .await
            .unwrap(),
        coland_storage::ActorPrivateEventSubmitResult::Accepted(_)
    ));
}
fn approval(f: &Fixture, target: &Event, id: &str, nonce: &str) -> Event {
    let action = if target.kind == EventKind::AgentKeyRevoke {
        "ak.agent.key.revoke"
    } else {
        "ak.message.create"
    };
    event(
        f,
        EventKind::AgentActionApprove,
        &owner(f),
        json!({"approval_handle":id,"request_id":"ak:request:0198ff00-0000-7000-8000-000000000001","agent_id":agent(f).principal_id,"proposed_action":action,
        "target":{"kind":"realm","realm_id":realm(f)},"approved_event_id":target.event_id,"approval_nonce":nonce,
        "expires_at":arkret_canonical::format_timestamp_canonical(at(f)+jiff::SignedDuration::from_secs(10))}),
        2,
    )
}
async fn install(f: &Fixture, conn: &mut AsyncPgConnection, confirmation: &Event, position: u64) {
    if confirmation.payload.contains_key("request_id") {
        let stored = sql_query(
            "SELECT attestation,jsonb_build_object('request_id', request->'request_id', 'proposed_action', request->'proposed_action', 'target_descriptor', request->'target', 'request_canonical_digest', request->'request_canonical_digest') AS descriptor FROM agent_action_requests WHERE request_id='ak:request:0198ff00-0000-7000-8000-000000000001'",
        );
        #[derive(QueryableByName)]
        struct HomeRow {
            #[diesel(sql_type=Jsonb)]
            attestation: serde_json::Value,
            #[diesel(sql_type=Jsonb)]
            descriptor: serde_json::Value,
        }
        let row = stored.get_result::<HomeRow>(&mut *conn).await.unwrap();
        stage_verified_request_attestation(
            conn,
            &confirmation.event_id,
            &serde_json::from_value(row.descriptor).unwrap(),
            &serde_json::from_value(row.attestation).unwrap(),
        )
        .await
        .unwrap();
    }
    let source = commit(f, confirmation, position);
    history(conn, confirmation, &source).await;
    commit_confirmation(conn, confirmation, &source)
        .await
        .unwrap();
}
fn assert_required(target: &Event, result: PersistenceResult<()>) {
    let failure = result.unwrap_err();
    let PersistenceError::ApprovalShortfall(problem) = &failure else {
        panic!("missing typed controller confirmation shortfall: {failure:?}")
    };
    problem.validate().unwrap();
    let body = serde_json::to_value(problem).unwrap();
    assert_eq!(body["action"], target.kind.as_str());
    assert_eq!(body["effective_min_approver_count"], 1);
    assert_eq!(body["counted_approver_count"], 0);
    assert_eq!(
        failure.conflict_code(),
        Some(coland_storage::ConflictCode::ApprovalRequired),
        "{failure:?}"
    );
}

#[tokio::test]
async fn private_request_selects_agent_actor_and_confirmation_uses_covering_commit() {
    let f = Fixture::new().await;
    let pool = f.origin.pool.clone();
    let mut conn = pool.get().await.unwrap();
    seed(&f, &mut conn).await;
    let target = message(&f);
    let mut covering = commit(&f, &target, 2);
    // A direct reply retains its own admission. Attributed Agent execution
    // still owes fresh controller approval when it omits a private selection.
    require_publication(&mut conn, &target, &covering)
        .await
        .unwrap();
    let mut delegated = target.clone();
    delegated.actor_id = ActorId::account(owner(&f));
    delegated.executed_by = Some(ActorId::account(agent(&f)));
    delegated.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(
            event(&f, EventKind::RealmCreate, &owner(&f), json!({}), 0)
                .event_id
                .to_string(),
        )
        .unwrap(),
    );
    let delegated = signed(&f, delegated, &agent(&f), target.created_at);
    assert_required(
        &delegated,
        require_publication(&mut conn, &delegated, &covering).await,
    );
    request(&f, &pool, &target).await;
    assert_required(
        &target,
        require_publication(&mut conn, &target, &covering).await,
    );
    let mut wrong = approval(&f, &target, "approval-wrong", "BBBBBBBBBBBBBBBBBBBBBB");
    wrong.payload.insert(
        "request_id".into(),
        json!("ak:request:0198ff00-0000-7000-8000-000000000002"),
    );
    let wrong = signed(
        &f,
        wrong,
        &owner(&f),
        at(&f) + jiff::SignedDuration::from_secs(2),
    );
    assert!(
        commit_confirmation(&mut conn, &wrong, &commit(&f, &wrong, 1))
            .await
            .is_err()
    );
    assert_required(
        &target,
        require_publication(&mut conn, &target, &covering).await,
    );
    let confirmed = approval(&f, &target, "approval-1", "AAAAAAAAAAAAAAAAAAAAAA");
    install(&f, &mut conn, &confirmed, 2).await;
    // The publication created_at is irrelevant. Equality at expires_at admits.
    covering.committed_at = at(&f) + jiff::SignedDuration::from_secs(10);
    require_publication(&mut conn, &target, &covering)
        .await
        .unwrap();
    covering.committed_at += jiff::SignedDuration::from_millis(1);
    assert_required(
        &target,
        require_publication(&mut conn, &target, &covering).await,
    );
    covering.committed_at = at(&f) + jiff::SignedDuration::from_secs(10);
    let changed = signed(
        &f,
        target.clone(),
        &agent(&f),
        at(&f) + jiff::SignedDuration::from_secs(11),
    );
    assert_eq!(changed.event_id, target.event_id);
    assert_ne!(
        arkret_canonical::canonical_sha256(&changed).unwrap(),
        arkret_canonical::canonical_sha256(&target).unwrap()
    );
    changed
        .validate_proof_bindings_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    assert_required(
        &changed,
        require_publication(&mut conn, &changed, &covering).await,
    );
    // No nonce is newly allocated while the publication gate is evaluated.
    let reused = approval(&f, &target, "approval-2", "AAAAAAAAAAAAAAAAAAAAAA");
    assert!(
        commit_confirmation(&mut conn, &reused, &commit(&f, &reused, 2))
            .await
            .unwrap_err()
            .to_string()
            .contains("nonce has already been allocated")
    );
    let mut foreign = reused.clone();
    let foreign_realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [22; 32],
    ));
    foreign.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: foreign_realm,
    };
    let foreign = signed(
        &f,
        foreign,
        &owner(&f),
        at(&f) + jiff::SignedDuration::from_secs(2),
    );
    assert!(
        commit_confirmation(&mut conn, &foreign, &commit(&f, &foreign, 1))
            .await
            .unwrap_err()
            .to_string()
            .contains("nonce has already been allocated")
    );
    sql_query("UPDATE agent_action_requests SET workflow_state='rejected',rejection_handle='rejection-1' WHERE request_id='ak:request:0198ff00-0000-7000-8000-000000000001'").execute(&mut conn).await.unwrap();
    // A local rejection cannot undo a durable governor approval.
    require_publication(&mut conn, &target, &covering)
        .await
        .unwrap();
}

// A direct confirmation needs the controller and Agent's current accepted
// membership generations. The private request fixture only imports history.
#[tokio::test]
async fn direct_confirmation_with_joined_members_expires_after_covering_commit_boundary() {
    use arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding;
    use arkret_models_kernel::governance::membership_invite::MembershipPayload;
    use coland_storage::EventCommitUnitOfWork;
    use coland_storage::authority_ports::*;

    use crate::test_fixtures::ordinary_realm;

    let f = Box::pin(Fixture::new()).await;
    let pool = &f.origin.pool;
    let controller = &f.origin.controller.history;
    ordinary_realm::human_profile::register_fixture_signer(
        &controller.account,
        controller.device_verification_method.clone(),
        controller.founding_device_signing_seed,
    );
    let bootstrap = ordinary_realm::bootstrap_unit_for_account_at(
        "direct-agent-confirmation",
        &controller.account,
        &f.origin.station_did,
        at(&f) - jiff::SignedDuration::from_secs(10),
    );
    let unit = Box::pin(ordinary_realm::source_bootstrap(pool, bootstrap)).await;
    let store = crate::PgAuthorityCommitStore { pool: pool.clone() };
    Box::pin(
        store.admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at),
    )
    .await
    .unwrap();
    let controller_join = unit
        .transactions
        .iter()
        .find(|tx| tx.event.kind == EventKind::MemberState)
        .unwrap();
    let head = unit.transactions.last().unwrap();
    let realm_id = head.event.require_realm_id().unwrap();
    let mut membership = MembershipPayload::join(
        realm_id.clone(),
        ActorId::account(agent(&f)),
        "controller-authorized join",
    );
    membership.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: owner(&f),
        controller_membership_generation_ref: controller_join.event.event_id.clone(),
        controller_terminal_event_ref: None,
    });
    let join = ordinary_realm::next_human_request_for_actor(
        head,
        EventKind::MemberState,
        ActorId::account(owner(&f)),
        membership.to_value().unwrap(),
        head.commit.committed_at,
    );
    let join = Box::pin(ordinary_realm::source_request(pool, join)).await;
    let previous = join.authority_commit.commit.clone();
    Box::pin(crate::PgEventCommitUnitOfWork::new(pool.clone()).commit_event(join))
        .await
        .unwrap();

    let mut target = message(&f);
    target.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let target = signed(
        &f,
        target,
        &agent(&f),
        at(&f) + jiff::SignedDuration::from_secs(10),
    );
    let mut direct = approval(&f, &target, "approval-direct", "AAAAAAAAAAAAAAAAAAAAAA");
    direct.scope_ref = target.scope_ref.clone();
    direct.payload.remove("request_id");
    direct
        .payload
        .insert("target".into(), json!({"kind":"realm","realm_id":realm_id}));
    let direct = signed(
        &f,
        direct,
        &owner(&f),
        at(&f) + jiff::SignedDuration::from_secs(2),
    );
    let mut covering = commit(&f, &direct, previous.stream_position + 1);
    covering.previous_commit_ref = Some(previous.commit_id);
    covering.authority_ref = previous.authority_ref;
    covering.committed_at = at(&f) + jiff::SignedDuration::from_secs(10);
    origin_fixture::origin_seal(&mut covering, &f.origin.method, &f.origin.issuer);
    let mut conn = pool.get().await.unwrap();
    admit_confirmation(&mut conn, &direct, &covering, None)
        .await
        .expect("the exact expires_at instant admits");
    covering.committed_at += jiff::SignedDuration::from_millis(1);
    origin_fixture::origin_seal(&mut covering, &f.origin.method, &f.origin.issuer);
    let failure = admit_confirmation(&mut conn, &direct, &covering, None)
        .await
        .unwrap_err();
    assert!(
        failure
            .to_string()
            .contains("covering committed_at is after expires_at"),
        "{failure:?}"
    );
}

#[tokio::test]
async fn private_request_selects_agent_actor_when_controller_is_the_producer() {
    let f = Fixture::new().await;
    let pool = f.origin.pool.clone();
    let mut conn = pool.get().await.unwrap();
    seed(&f, &mut conn).await;
    let mut target = event(
        &f,
        EventKind::AgentKeyRevoke,
        &agent(&f),
        json!({"agent_id":agent(&f).principal_id,"key_id":"runtime-key","revoked_by":owner(&f).principal_id,
            "revoked_at":arkret_canonical::format_timestamp_canonical(at(&f)+jiff::SignedDuration::from_secs(10))}),
        10,
    );
    target.executed_by = Some(ActorId::account(owner(&f)));
    target.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(format!("{}#managed-controller", f.origin.agent_did))
            .unwrap(),
    );
    let target = signed(
        &f,
        target,
        &owner(&f),
        at(&f) + jiff::SignedDuration::from_secs(10),
    );
    target
        .validate_proof_bindings_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    request(&f, &pool, &target).await;
    assert_required(
        &target,
        require_publication(&mut conn, &target, &commit(&f, &target, 2)).await,
    );
    install(
        &f,
        &mut conn,
        &approval(&f, &target, "approval-1", "AAAAAAAAAAAAAAAAAAAAAA"),
        1,
    )
    .await;
    require_publication(&mut conn, &target, &commit(&f, &target, 2))
        .await
        .unwrap();
    // A same-principal controller at another Station is another Actor.
    let mut other = owner(&f);
    other.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
    sql_query(
        "UPDATE realm_authority_root_current_states SET controller_actor_id=$1 WHERE realm_id=$2",
    )
    .bind::<Jsonb, _>(json!(ActorId::account(other.clone())))
    .bind::<Text, _>(realm(&f).as_str())
    .execute(&mut conn)
    .await
    .unwrap();
    require_publication(&mut conn, &target, &commit(&f, &target, 2))
        .await
        .unwrap();
    sql_query("UPDATE agent_action_approval_current_states SET controller_actor_key=$1 WHERE approved_event_id=$2")
        .bind::<Text,_>(ActorId::account(other).to_string()).bind::<Text,_>(target.event_id.as_str())
        .execute(&mut conn).await.unwrap();
    assert_required(
        &target,
        require_publication(&mut conn, &target, &commit(&f, &target, 2)).await,
    );
}

#[tokio::test]
async fn private_request_selection_holds_its_workflow_lock_until_transaction_end() {
    let f = Fixture::new().await;
    let pool = f.origin.pool.clone();
    let mut conn = pool.get().await.unwrap();
    seed(&f, &mut conn).await;
    let target = message(&f);
    request(&f, &pool, &target).await;
    install(
        &f,
        &mut conn,
        &approval(&f, &target, "approval-1", "AAAAAAAAAAAAAAAAAAAAAA"),
        1,
    )
    .await;
    sql_query("BEGIN").execute(&mut conn).await.unwrap();
    require_publication(&mut conn, &target, &commit(&f, &target, 2))
        .await
        .unwrap();
    let rejection_pool = pool.clone();
    let mut rejection = tokio::spawn(async move {
        let mut conn = rejection_pool.get().await.unwrap();
        sql_query("UPDATE agent_action_requests SET workflow_state='rejected',rejection_handle='rejection-1' WHERE request_id='ak:request:0198ff00-0000-7000-8000-000000000001'").execute(&mut conn).await.unwrap()
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut rejection)
            .await
            .is_err()
    );
    sql_query("ROLLBACK").execute(&mut conn).await.unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(5), rejection)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    require_publication(&mut conn, &target, &commit(&f, &target, 2))
        .await
        .unwrap();
}

// This test exercises audit transaction semantics using imported accepted
// history. Approval qualification and native signatures have separate cases.
#[tokio::test]
async fn approval_audit_merges_independent_consumers_only_in_the_accepting_transaction() {
    use arkret_wire::{
        ApprovalContext, ApprovalSignature, ApprovalSignatureInput, ApprovalSignatureProof,
        ApprovalTarget, CapabilityActionId,
    };
    let f = Fixture::new().await;
    let pool = f.origin.pool.clone();
    let mut conn = crate::pg_conn(&pool).await.unwrap();
    seed(&f, &mut conn).await;
    let target = message(&f);
    let covering = commit(&f, &target, 1);
    history(&mut conn, &target, &covering).await;
    let mut signature = ApprovalSignature {
        input: ApprovalSignatureInput {
            approval_context: ApprovalContext::RealmGovernance {},
            approval_target: ApprovalTarget::Event {
                event_id: target.event_id.clone(),
            },
            request_canonical_digest: arkret_canonical::canonical_sha256(&target)
                .unwrap()
                .parse()
                .unwrap(),
            operation: "ak.self.events.command.submit.v1".to_owned(),
            action: CapabilityActionId::MessageCreate,
            realm_id: target.require_realm_id().unwrap().clone(),
            initiating_actor_id: target.actor_id.clone(),
            approver_did: "did:web:controller.example".parse().unwrap(),
            approved_at: covering.committed_at,
            nonce: "audit-independent-consumers-128-bit".to_owned(),
        },
        proof: ApprovalSignatureProof {
            verification_method: arkret_wire::DidUrl::new("did:web:controller.example#approval")
                .unwrap(),
            signature: "audit-input-already-qualified".to_owned(),
        },
    };
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::from_seed(
        [19; 32],
        signature.proof.verification_method.as_str(),
    );
    signature.proof.signature = signer.sign_raw_base64url(
        &arkret_signatures::approval_signature::approval_signature_signing_bytes(&signature)
            .unwrap(),
    );
    let method = coland_storage::ApprovalHistoricalMethod {
        signature,
        public_key: signer.verifying_key().to_bytes(),
        native_control: None,
        control_history: None,
    };
    let mut qualified = crate::approval_admission::QualifiedApproval {
        method,
        qualification_basis: json!({"gate":"grant"}),
    };
    sql_query("BEGIN").execute(&mut conn).await.unwrap();
    crate::approval_admission::consume_and_audit(
        &mut conn,
        &target,
        &covering,
        &[qualified.clone()],
        &json!({"consumer":"producer"}),
    )
    .await
    .unwrap();
    qualified.qualification_basis = json!({"gate":"governance"});
    crate::approval_admission::consume_and_audit(
        &mut conn,
        &target,
        &covering,
        &[qualified.clone()],
        &json!({"consumer":"writer"}),
    )
    .await
    .unwrap();
    let mut substituted = qualified.clone();
    substituted.method.public_key = [20; 32];
    let error = crate::approval_admission::consume_and_audit(
        &mut conn,
        &target,
        &covering,
        &[substituted],
        &json!({"consumer":"substituted"}),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::ApprovalNonceReused)
    );
    #[derive(diesel::QueryableByName)]
    struct AuditBasis {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    let row = sql_query(
        "SELECT accepted_basis AS value FROM event_approval_private_audit WHERE event_id=$1",
    )
    .bind::<Text, _>(target.event_id.as_str())
    .get_result::<AuditBasis>(&mut conn)
    .await
    .unwrap();
    assert_eq!(row.value["qualifications"].as_array().unwrap().len(), 2);
    sql_query("COMMIT").execute(&mut conn).await.unwrap();
    let error = crate::approval_admission::consume_and_audit(
        &mut conn,
        &target,
        &covering,
        &[qualified],
        &json!({"consumer":"later_transaction"}),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::ApprovalNonceReused)
    );
    let later = sql_query(
        "SELECT accepted_basis AS value FROM event_approval_private_audit WHERE event_id=$1",
    )
    .bind::<Text, _>(target.event_id.as_str())
    .get_result::<AuditBasis>(&mut conn)
    .await
    .unwrap();
    assert_eq!(row.value, later.value);
}

#[tokio::test]
async fn exact_pre_authored_confirmation_needs_no_retired_draft_or_private_request() {
    let f = Fixture::new().await;
    let pool = f.origin.pool.clone();
    let mut conn = pool.get().await.unwrap();
    seed(&f, &mut conn).await;
    let target = message(&f);
    let mut payload =
        serde_json::to_value(approval(&f, &target, "exact-approval", "exact-nonce").payload)
            .unwrap();
    payload.as_object_mut().unwrap().remove("request_id");
    let confirmation = event(&f, EventKind::AgentActionApprove, &owner(&f), payload, 2);
    install(&f, &mut conn, &confirmation, 2).await;
    let mut covering = commit(&f, &target, 3);
    require_publication(&mut conn, &target, &covering)
        .await
        .unwrap();
    covering.committed_at = at(&f) + jiff::SignedDuration::from_secs(11);
    assert_required(
        &target,
        require_publication(&mut conn, &target, &covering).await,
    );
}

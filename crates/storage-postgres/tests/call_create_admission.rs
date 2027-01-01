//! Real PostgreSQL Call genesis and capability admission. These UoW fixtures
//! are structural TCB inputs; HTTP tests separately prove producer signatures.
use arkret_wire::{ActorId, EventKind};
use coland_storage::authority_ports::*;
use coland_storage::{EventCommitRequest, EventCommitUnitOfWork};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use diesel::sql_types::{Jsonb, Text};
use diesel_async::RunQueryDsl;
use ordinary_realm::human_profile;
use serde_json::{Value, json};

#[derive(diesel::QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

async fn footprint(pool: &PgPool) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('events',(SELECT count(*) FROM canonical_events),'commits',(SELECT count(*) FROM stream_commits),'token_nonces',(SELECT count(*) FROM call_voluntary_join_nonces),'issuer_keys',(SELECT count(*) FROM call_participant_issuer_sources),'calls',(SELECT count(*) FROM call_state_current_states),'stop_intents',(SELECT count(*) FROM call_media_stop_intents),'axes',(SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY realm_id,call_id,selector),'[]') FROM call_component_current_states t)) AS value")
        .get_result::<ValueRow>(&mut *conn).await.unwrap().value
}

#[tokio::test]
async fn two_initial_states_derive_call_ids_and_exact_replay_preserves_current() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-initial").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let mut head = discussion.head.clone();
    for state in ["ringing", "connecting"] {
        let request = ordinary_realm::source_request(
            &pool,
            ordinary_realm::next_request(
                &head.authority_commit,
                EventKind::CallCreate,
                head.authority_commit
                    .event
                    .actor_id
                    .signing_principal_id()
                    .unwrap(),
                json!({"initial_state":state}),
                head.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(1),
            ),
        )
        .await;
        uow.commit_event(request.clone()).await.unwrap();
        let before = footprint(&pool).await;
        uow.commit_event(request.clone()).await.unwrap();
        assert_eq!(footprint(&pool).await, before);
        let mut conn = pool.get().await.unwrap();
        let record = diesel::sql_query("SELECT jsonb_build_object('value',value,'source',source_stream_ref,'commit',current_commit_id,'position',current_stream_position,'create',create_event_id) AS value FROM call_state_current_states WHERE realm_id=$1 AND call_id=$2")
            .bind::<Text,_>(discussion.realm_id().as_str())
            .bind::<Text,_>(arkret_wire::CallId::from_event_id(&request.authority_commit.event.event_id).as_str())
            .get_result::<ValueRow>(&mut *conn).await.unwrap().value;
        assert_eq!(record["value"], json!({"from":null,"to":state}));
        assert_eq!(
            record["source"],
            json!(request.authority_commit.commit.stream_ref)
        );
        assert_eq!(
            record["commit"],
            json!(request.authority_commit.commit.commit_id)
        );
        assert_eq!(
            record["create"],
            json!(request.authority_commit.event.event_id)
        );
        assert_eq!(
            record["position"],
            json!(request.authority_commit.commit.stream_position)
        );
        drop(conn);
        let snapshot = PgAuthorityCommitStore { pool: pool.clone() }
            .realm_state_snapshot_material_for_account(
                &discussion.realm_id(),
                request
                    .authority_commit
                    .event
                    .actor_id
                    .as_account_id()
                    .unwrap(),
            )
            .await
            .unwrap()
            .expect("joined caller sees the accepted Call current");
        assert!(snapshot.current_state_entries.iter().any(|entry| matches!(entry,
            arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::CallState {call_id}, value, .. }
            if call_id == &arkret_wire::CallId::from_event_id(&request.authority_commit.event.event_id)
                && value == &json!({"from":null,"to":state}))));
        head = request;
    }
}

#[tokio::test]
async fn accepted_call_scope_is_not_inherited_by_another_realm_or_the_home_pcr() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let first = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "call-scope-original",
    ))
    .await;
    let other = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "call-scope-other",
    ))
    .await;
    let actor = &first.head.authority_commit.event.actor_id;
    assert_eq!(actor, &other.head.authority_commit.event.actor_id);
    let home = Box::new(human_profile::fixture(
        &ordinary_realm::station(),
        "ordinary-founder",
    ));
    assert_eq!(actor.as_account_id(), Some(&home.history.account));
    let home_realm = &home.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let uow = PgEventCommitUnitOfWork::new(pool.clone());

    let create = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &first.head.authority_commit,
            EventKind::CallCreate,
            actor.clone(),
            json!({"initial_state":"ringing"}),
            first.committed_at() + jiff::SignedDuration::from_secs(1),
        ),
    ))
    .await;
    let event_id = create.authority_commit.event.event_id.clone();
    Box::pin(uow.commit_event(create)).await.unwrap();
    let call = arkret_wire::CallId::from_event_id(&event_id);
    assert!(
        store
            .has_accepted_call_creation(&first.realm_id(), &call)
            .await
            .unwrap()
    );
    assert!(
        store
            .accepted_ordinary_realm(&other.realm_id())
            .await
            .unwrap()
    );
    assert!(store.current_authority(home_realm).await.unwrap().is_some());
    assert!(!store.accepted_ordinary_realm(home_realm).await.unwrap());
    for realm in [&other.realm_id(), home_realm] {
        assert!(
            !store
                .has_accepted_call_creation(realm, &call)
                .await
                .unwrap()
        );
        assert!(
            store
                .call_current_cut(realm, &call, actor)
                .await
                .unwrap()
                .is_none()
        );
    }

    let wrong = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &other.head.authority_commit,
            EventKind::CallState,
            actor.clone(),
            json!({"call_id":call,"state_transition":{"from":"ringing","to":"connecting"}}),
            other.committed_at() + jiff::SignedDuration::from_secs(1),
        ),
    ))
    .await;
    Box::pin(refused(&uow, &pool, wrong)).await;
}

#[tokio::test]
async fn timeout_and_late_answer_cannot_both_commit_from_the_same_head() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-timeout-race").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let actor = discussion.head.authority_commit.event.actor_id.clone();
    let anchor = discussion.committed_at() + jiff::SignedDuration::from_secs(1);
    let create = ordinary_realm::next_request_for_actor(
        &discussion.head.authority_commit,
        EventKind::CallCreate,
        actor.clone(),
        json!({"initial_state":"ringing"}),
        anchor,
    );
    uow.commit_event(create.clone()).await.unwrap();
    let call_id = arkret_wire::CallId::from_event_id(&create.authority_commit.event.event_id);
    let deadline = anchor + jiff::SignedDuration::from_secs(60);
    let answer = ordinary_realm::next_request_for_actor(
        &create.authority_commit,
        EventKind::CallState,
        actor.clone(),
        json!({"call_id":call_id,"state_transition":{"from":"ringing","to":"active"}}),
        deadline,
    );
    let expiry = ordinary_realm::next_request_for_actor(
        &create.authority_commit,
        EventKind::CallState,
        actor,
        json!({"call_id":call_id,"state_transition":{"from":"ringing","to":"missed"}}),
        deadline,
    );
    let (answer_result, expiry_result) = tokio::join!(
        uow.commit_event(answer.clone()),
        uow.commit_event(expiry.clone()),
    );
    assert_ne!(answer_result.is_ok(), expiry_result.is_ok());
    let winner = if answer_result.is_ok() {
        answer
    } else {
        expiry
    };
    let mut conn = pool.get().await.unwrap();
    let current = diesel::sql_query(
        "SELECT jsonb_build_object('commit',current_commit_id,'value',value) AS value
         FROM call_state_current_states WHERE realm_id=$1 AND call_id=$2",
    )
    .bind::<Text, _>(discussion.realm_id().as_str())
    .bind::<Text, _>(call_id.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .unwrap()
    .value;
    assert_eq!(
        current["commit"],
        json!(winner.authority_commit.commit.commit_id)
    );
    assert_eq!(
        current["value"],
        json!(winner.authority_commit.event.payload["state_transition"])
    );
}

#[tokio::test]
async fn unverified_track_control_never_becomes_an_accepted_stop_projection() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(ordinary_realm::open_human_discussion(
        &pool,
        "unverified-track-stop",
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let actor = discussion.head.authority_commit.event.actor_id.clone();
    let at = discussion.committed_at();
    let create = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &discussion.head.authority_commit,
            EventKind::CallCreate,
            actor.clone(),
            json!({"initial_state":"ringing"}),
            at,
        ),
    ))
    .await;
    uow.commit_event(create.clone()).await.unwrap();
    let device = create
        .authority_commit
        .event
        .account_device_producer()
        .unwrap()
        .unwrap()
        .device_id;
    let stop = Box::pin(ordinary_realm::source_request(&pool, ordinary_realm::next_request_for_actor(
        &create.authority_commit, EventKind::CallState, actor.clone(),
        json!({"call_id":arkret_wire::CallId::from_event_id(&create.authority_commit.event.event_id),
            "moderation_delta":{"operation":"stop_track","actor_id":actor,"endpoint":{"kind":"device","device_id":device},
                "track_id":"unverified-track","media":"audio"}}), at,
    ))).await;
    let before = footprint(&pool).await;
    assert_eq!(
        uow.commit_event(stop).await.unwrap_err().conflict_code(),
        Some(coland_storage::ConflictCode::UnsupportedFeature)
    );
    assert_eq!(footprint(&pool).await, before);
}

async fn refused(uow: &PgEventCommitUnitOfWork, pool: &PgPool, request: EventCommitRequest) {
    let before = footprint(pool).await;
    uow.commit_event(request).await.unwrap_err();
    assert_eq!(
        footprint(pool).await,
        before,
        "refusal leaves no Event, Commit or Call current"
    );
}

#[tokio::test]
async fn retired_schedule_other_invalid_creates_and_wrong_scope_have_no_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-refusal").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let head = &discussion.head.authority_commit;
    for payload in [
        json!({"initial_state":"scheduled"}),
        json!({"initial_state":"ringing","schedule_binding":{
            "strand_id":arkret_wire::StrandId::from_event_id(&head.event.event_id),
            "schedule_source_ref":{
                "event_id":head.event.event_id,
                "commit_id":head.commit.commit_id,
                "stream_ref":head.commit.stream_ref,
                "stream_position":head.commit.stream_position
            },
            "occurrence":null
        }}),
        json!({"initial_state":"active"}),
        json!({"initial_state":"ended"}),
        json!({"initial_state":"missed"}),
        json!({"initial_state":"failed"}),
        json!({"initial_state":"cancelled"}),
        json!({"initial_state":"unknown"}),
        json!({"initial_state":false}),
        json!({}),
        json!({"initial_state":"ringing","call_id":arkret_wire::CallId::from_event_id(&head.event.event_id)}),
    ] {
        let before = footprint(&pool).await;
        // Give every invalid shape the same genuine, accepted AccountDevice
        // source as a valid create, so refusal cannot be explained by auth.
        let request = ordinary_realm::source_request(
            &pool,
            ordinary_realm::next_request(
                head,
                EventKind::CallCreate,
                head.event.actor_id.signing_principal_id().unwrap(),
                payload,
                head.commit.committed_at + jiff::SignedDuration::from_secs(1),
            ),
        )
        .await;
        let error = uow.commit_event(request).await.unwrap_err();
        assert!(
            matches!(error, coland_storage::PersistenceError::SchemaViolation(_)),
            "{error}"
        );
        assert_eq!(footprint(&pool).await, before);
    }
    let before = footprint(&pool).await;
    let error = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::CallCreate.as_str(),
        arkret_wire::ScopeRef::RealmGenesis,
        head.event.actor_id.clone(),
        json!({"initial_state":"ringing"}),
        head.commit.committed_at,
    )
    .expect_err("the SDK's closed Call envelope rejects non-Realm scope before submission");
    assert_eq!(
        error.error_code(),
        Some(arkret_wire::ErrorCode::SchemaViolation)
    );
    assert_eq!(footprint(&pool).await, before);
}

#[tokio::test]
async fn joined_account_needs_call_join_grant_and_other_station_cannot_borrow_it() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-capability").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let founder = discussion.head.authority_commit.event.actor_id.clone();
    let member = human_profile::admit(&pool, &ordinary_realm::station(), "call-member").await;
    let mut head = discussion.head;
    let at = head.authority_commit.commit.committed_at;
    let invite = ordinary_realm::next_request_for_actor(
        &head.authority_commit,
        EventKind::InviteCreate,
        founder.clone(),
        json!({
        "invitee_account_id":member,"introduction_evidence_digest":format!("sha256:{}","a".repeat(64)),
        "expires_at":arkret_canonical::format_timestamp_canonical(at+jiff::SignedDuration::from_hours((7) * 24))}),
        at,
    );
    uow.commit_event(invite.clone()).await.unwrap();
    let join = ordinary_realm::next_request_for_actor(
        &invite.authority_commit,
        EventKind::InviteAccept,
        ActorId::account(member.clone()),
        json!({
        "invite_id":arkret_wire::InviteId::from_event_id(&invite.authority_commit.event.event_id),"expected_state":"pending"}),
        at,
    );
    uow.commit_event(join.clone()).await.unwrap();
    head = join;
    let no_grant = ordinary_realm::next_request_for_actor(
        &head.authority_commit,
        EventKind::CallCreate,
        ActorId::account(member.clone()),
        json!({"initial_state":"ringing"}),
        at,
    );
    let before = footprint(&pool).await;
    let error = uow.commit_event(no_grant).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::CapabilityDenied)
    );
    assert_eq!(footprint(&pool).await, before);
    let realm = head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    #[derive(diesel::QueryableByName)]
    struct RootRow {
        #[diesel(sql_type = Text)]
        authority_event_ref: String,
    }
    let mut conn = pool.get().await.unwrap();
    let root = diesel::sql_query(
        "SELECT authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<RootRow>(&mut *conn)
    .await
    .unwrap()
    .authority_event_ref;
    drop(conn);
    let grant = ordinary_realm::next_request_for_actor(
        &head.authority_commit,
        EventKind::CapabilityGrant,
        founder.clone(),
        json!({"grant":{
        "schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":discussion.unit.transactions[0].event.actor_id,
        "subject":ActorId::account(member.clone()),"actions":["ak.call.join"],"resources":[{"kind":"realm","realm_id":realm}],
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":realm,"authority_event_id":root,"authority_generation":"0"}],
        "issued_at":arkret_canonical::format_timestamp_canonical(at)}}),
        at,
    );
    uow.commit_event(grant.clone()).await.unwrap();
    let call = ordinary_realm::next_request_for_actor(
        &grant.authority_commit,
        EventKind::CallCreate,
        ActorId::account(member.clone()),
        json!({"initial_state":"ringing"}),
        at,
    );
    uow.commit_event(call.clone()).await.unwrap();
    let unauthorized_moderation = ordinary_realm::next_request_for_actor(
        &call.authority_commit,
        EventKind::CallState,
        ActorId::account(member.clone()),
        json!({"call_id":arkret_wire::CallId::from_event_id(&call.authority_commit.event.event_id),
        "moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":ActorId::account(member.clone()),"action":"ban",
            "removed_by":member.principal_id,"removed_at":arkret_canonical::format_timestamp_canonical(at)
        }}}),
        at,
    );
    let before = footprint(&pool).await;
    assert_eq!(
        uow.commit_event(unauthorized_moderation)
            .await
            .unwrap_err()
            .conflict_code(),
        Some(coland_storage::ConflictCode::CapabilityDenied)
    );
    assert_eq!(footprint(&pool).await, before);
    let other = arkret_wire::AccountId::new(
        member.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:other-call-station.example").unwrap(),
    );
    refused(
        &uow,
        &pool,
        ordinary_realm::next_request_for_actor(
            &call.authority_commit,
            EventKind::CallCreate,
            ActorId::account(other),
            json!({"initial_state":"ringing"}),
            at,
        ),
    )
    .await;
    // Exercise the actual storage final permission cut after accepted revokes.
    // Voluntary ingress proof verification belongs to the real HTTP suite;
    // this isolates membership and grants without a stale/missing roster leg.
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let call_id = arkret_wire::CallId::from_event_id(&call.authority_commit.event.event_id);
    let issuer = ordinary_realm::station();
    let media = ordinary_realm::next_request_for_actor(
        &call.authority_commit,
        EventKind::RealmSettingsUpdate,
        founder.clone(),
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&call.authority_commit,"media_service",json!({"service_id":issuer,"foci":[{            "focus_handle":"permission-cut","focus_kind":"livekit",            "token_endpoint":"https://media.example/token","connect_url":"wss://media.example"        }]})).await,
        at,
    );
    uow.commit_event(media.clone()).await.unwrap();
    let focus = ordinary_realm::next_request_for_actor(
        &media.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"focus":{"call_topology_kind":"sfu","session_focus":"permission-cut"}}),
        at,
    );
    uow.commit_event(focus.clone()).await.unwrap();
    let member_history = human_profile::fixture(&ordinary_realm::station(), "call-member").history;
    assert_eq!(member_history.account, member);
    let device = member_history.founding_device_id;
    let now = arkret_canonical::canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now(),
    );
    let mut request = arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody {
        scope_ref:arkret_wire::ScopeRef::realm(realm.clone()), call_id, actor_id: ActorId::account(member.clone()), endpoint:arkret_wire::EndpointId::Device{device_id:device},
        focus_handle: "permission-cut".to_owned(), capability_refs: None, desired_media: None,
        join_context: arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(
            arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
                kind: arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
                created_at: now, expires_at: now+jiff::SignedDuration::from_secs(60),
                nonce: arkret_canonical::base64url_encode([71;32]),
                proof: None,
            }),
    };
    let mut before_create = request.clone();
    before_create.call_id =
        arkret_wire::CallId::from_event_id(&media.authority_commit.event.event_id);
    let before = footprint(&pool).await;
    assert!(
        !store
            .check_call_media_release(&before_create, &issuer)
            .await
            .unwrap()
    );
    assert_eq!(
        footprint(&pool).await,
        before,
        "no token nonce is consumed without accepted CallCreate"
    );

    assert!(
        store
            .check_call_media_release(&request, &issuer)
            .await
            .unwrap()
    );
    let revoked = ordinary_realm::next_request_for_actor(
        &focus.authority_commit,
        EventKind::CapabilityRevoke,
        founder.clone(),
        json!({"grant_id":arkret_wire::GrantId::from_event_id(&grant.authority_commit.event.event_id),
            "expected_commit_id":grant.authority_commit.commit.commit_id}),
        at,
    );
    uow.commit_event(revoked.clone()).await.unwrap();
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent) =
        &mut request.join_context
    {
        intent.nonce = arkret_canonical::base64url_encode([72; 32]);
    }
    assert!(
        !store
            .check_call_media_release(&request, &issuer)
            .await
            .unwrap()
    );
    let renewed = ordinary_realm::next_request_for_actor(
        &revoked.authority_commit,
        EventKind::CapabilityGrant,
        founder,
        {
            let mut payload = serde_json::to_value(&grant.authority_commit.event.payload).unwrap();
            payload["grant"]["issued_at"] = json!(arkret_canonical::format_timestamp_canonical(
                at + jiff::SignedDuration::from_millis(1),
            ));
            payload
        },
        at + jiff::SignedDuration::from_millis(1),
    );
    uow.commit_event(renewed.clone()).await.unwrap();
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent) =
        &mut request.join_context
    {
        intent.nonce = arkret_canonical::base64url_encode([73; 32]);
    }
    assert!(
        store
            .check_call_media_release(&request, &issuer)
            .await
            .unwrap()
    );
    let membership =
        arkret_models_kernel::governance::membership_invite::MembershipPayload::transition(
            arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Leave,
            ActorId::account(member),
            "Call final membership cut",
        )
        .with_realm_id(realm)
        .to_value()
        .unwrap();
    let left = ordinary_realm::next_request_for_actor(
        &renewed.authority_commit,
        EventKind::MemberState,
        request.actor_id.clone(),
        membership,
        at + jiff::SignedDuration::from_millis(1),
    );
    uow.commit_event(left).await.unwrap();
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent) =
        &mut request.join_context
    {
        intent.nonce = arkret_canonical::base64url_encode([74; 32]);
    }
    assert!(
        !store
            .check_call_media_release(&request, &issuer)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn moderation_entries_retain_bans_kicks_and_guard_the_whole_axis() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-moderation-current").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let founder = discussion.head.authority_commit.event.actor_id.clone();
    let at = discussion.head.authority_commit.commit.committed_at;
    let call = ordinary_realm::next_request_for_actor(
        &discussion.head.authority_commit,
        EventKind::CallCreate,
        founder.clone(),
        json!({"initial_state":"ringing"}),
        at,
    );
    uow.commit_event(call.clone()).await.unwrap();
    let call_id = arkret_wire::CallId::from_event_id(&call.authority_commit.event.event_id);
    let ban = ordinary_realm::next_request_for_actor(
        &call.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":founder,"action":"ban","removed_by":founder.signing_principal_id().unwrap(),
            "removed_at":arkret_canonical::format_timestamp_canonical(at)
        }}}),
        at,
    );
    uow.commit_event(ban.clone()).await.unwrap();
    let kick = ordinary_realm::next_request_for_actor(
        &ban.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":founder,"endpoint":{"kind":"device","device_id":"ak:device:01904100-0000-7000-8000-00000000000a"},
            "action":"kick","removed_by":founder.signing_principal_id().unwrap(),
            "removed_at":arkret_canonical::format_timestamp_canonical(at)
        }}}),
        at,
    );
    uow.commit_event(kick.clone()).await.unwrap();
    let restore = |revision: &arkret_wire::StreamCommit| {
        ordinary_realm::next_request_for_actor(
            &kick.authority_commit,
            EventKind::CallState,
            founder.clone(),
            json!({"call_id":call_id,"moderation_delta":{"operation":"restore_participant",
                "actor_id":founder,"restored_by":founder.signing_principal_id().unwrap(),
                "restored_at":arkret_canonical::format_timestamp_canonical(at),
                "expected_commit_id":revision.commit_id
            }}),
            at,
        )
    };
    let before = footprint(&pool).await;
    assert!(
        uow.commit_event(restore(&ban.authority_commit.commit))
            .await
            .is_err()
    );
    assert_eq!(footprint(&pool).await, before);
    let restored = restore(&kick.authority_commit.commit);
    uow.commit_event(restored.clone()).await.unwrap();
    let mut conn = pool.get().await.unwrap();
    let value = diesel::sql_query("SELECT value FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector->>'kind'='call_moderation'")
        .bind::<Text,_>(discussion.realm_id().as_str()).bind::<Text,_>(call_id.as_str())
        .get_result::<ValueRow>(&mut *conn).await.unwrap().value;
    let current: arkret_models_collaboration::events_payloads::call::CallModerationCurrentValue =
        serde_json::from_value(value).unwrap();
    current
        .validate_for_axis(
            &restored.authority_commit.commit.stream_ref,
            &arkret_wire::CurrentRevision {
                commit_id: restored.authority_commit.commit.commit_id.clone(),
                stream_position: restored.authority_commit.commit.stream_position,
            },
        )
        .unwrap();
    assert_eq!(current.entries.len(), 1);
    assert_eq!(
        current.last_source.source_commit,
        restored.authority_commit.commit
    );
    let effective = current.effective_removals().unwrap();
    assert_eq!(effective.len(), 1);
    assert_eq!(
        effective[0].action,
        arkret_models_collaboration::events_payloads::call::CallParticipantRemovalAction::Kick
    );
    assert_eq!(
        current.entries[0].source_commit,
        kick.authority_commit.commit
    );
    for original in [&ban, &kick, &restored] {
        let retained = diesel::sql_query("SELECT EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.commit_json->>'commit_id'=$1) AS found")
            .bind::<Text,_>(original.authority_commit.commit.commit_id.as_str())
            .get_result::<RetainedSource>(&mut *conn).await.unwrap();
        assert!(retained.found);
    }
    drop(conn);
    let snapshot = PgAuthorityCommitStore { pool: pool.clone() }
        .realm_state_snapshot_material_for_account(
            &discussion.realm_id(),
            founder.as_account_id().unwrap(),
        )
        .await
        .unwrap()
        .expect("moderator receives the complete accepted current");
    assert!(snapshot.current_state_entries.iter().any(|row| matches!(row,
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CallModeration { call_id: selected }, value, ..
        } if selected == &call_id && value == &serde_json::to_value(&current).unwrap()
    )));
    // Keep one effective kick while repeated ban/restore history grows.
    // The actual PG writer and read remain bounded by effective entries.
    let mut latest = restored;
    for index in 1..=16 {
        let started = std::time::Instant::now();
        let changed_at = at + jiff::SignedDuration::from_secs(index * 2);
        let remove = ordinary_realm::next_request_for_actor(
            &latest.authority_commit,
            EventKind::CallState,
            founder.clone(),
            json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
                "actor_id":founder,"action":"ban","removed_by":founder.signing_principal_id().unwrap(),
                "removed_at":arkret_canonical::format_timestamp_canonical(changed_at)
            }}}),
            changed_at,
        );
        uow.commit_event(remove.clone()).await.unwrap();
        let restore = ordinary_realm::next_request_for_actor(
            &remove.authority_commit,
            EventKind::CallState,
            founder.clone(),
            json!({"call_id":call_id,"moderation_delta":{"operation":"restore_participant",
                "actor_id":founder,"restored_by":founder.signing_principal_id().unwrap(),
                "restored_at":arkret_canonical::format_timestamp_canonical(changed_at),
                "expected_commit_id":remove.authority_commit.commit.commit_id
            }}),
            changed_at,
        );
        uow.commit_event(restore.clone()).await.unwrap();
        let mut conn = pool.get().await.unwrap();
        let value = diesel::sql_query("SELECT value FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector->>'kind'='call_moderation'")
            .bind::<Text,_>(discussion.realm_id().as_str()).bind::<Text,_>(call_id.as_str())
            .get_result::<ValueRow>(&mut *conn).await.unwrap().value;
        assert_eq!(value["entries"].as_array().unwrap().len(), 1);
        assert_eq!(
            value["entries"][0]["source_commit"],
            json!(kick.authority_commit.commit)
        );
        assert_eq!(
            value["last_source"]["source_commit"],
            json!(restore.authority_commit.commit)
        );
        let bytes = arkret_canonical::canonical_json_bytes(&value)
            .unwrap()
            .len();
        assert!(bytes < 8192);
        if matches!(index, 1 | 8 | 16) {
            eprintln!(
                "call_effective_moderation_cost ban_restore_pairs={index} entries=1 wire_bytes={bytes} actual_pg_us={}",
                started.elapsed().as_micros()
            );
        }
        latest = restore;
    }
}

#[tokio::test]
async fn full_actor_roster_refresh_rejects_other_station_old_leg_kick_and_leave() {
    exercise_actor_roster(false).await;
}

#[tokio::test]
async fn bound_livekit_leg_cannot_release_before_call_genesis() {
    exercise_actor_roster(true).await;
}

async fn exercise_actor_roster(plaintext: bool) {
    use std::sync::Arc;

    use arkret_models_collaboration::call_invitation::{
        CallInvitationMedia, CallMediaJoinContext, CallRefreshJoinContext, CallRefreshJoinKind,
    };
    use arkret_models_collaboration::objects::media::{
        CallMediaDesiredMedia, CallMediaTokenExchangeRequestBody,
    };
    use ed25519_dalek::Signer as _;
    use salvo::http::StatusCode;
    use salvo::test::{ResponseExt as _, TestClient};

    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = ordinary_realm::open_human_discussion(&pool, "call-full-actor-roster").await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let founder = discussion.head.authority_commit.event.actor_id.clone();
    let at = discussion.head.authority_commit.commit.committed_at;
    let call = ordinary_realm::next_request_for_actor(
        &discussion.head.authority_commit,
        EventKind::CallCreate,
        founder.clone(),
        json!({"initial_state":"ringing"}),
        at,
    );
    uow.commit_event(call.clone()).await.unwrap();
    let call_id = arkret_wire::CallId::from_event_id(&call.authority_commit.event.event_id);
    let device = call
        .authority_commit
        .event
        .account_device_producer()
        .unwrap()
        .unwrap()
        .device_id;
    let key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
    use rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(2115);
    let endpoint = url::Url::parse("https://media.example/").unwrap();
    let inception = arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
        &mut rng,
        &arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: at - jiff::SignedDuration::from_secs(60),
            did_key_fragment: Some("issuer"),
        },
        &[23; 32],
    )
    .unwrap();
    let did = arkret_wire::Did::new(inception.did.clone()).unwrap();
    let issuer = arkret_wire::project_did_to_core_id(&did).unwrap();
    let mut rtc_config = coland_test_support::app_config();
    let callback_secret = "private-test-media-admission-secret";
    rtc_config.livekit.admission_token = Some(callback_secret.to_owned());
    let mut media_identity = coland_test_support::fixture_service_identity(&rtc_config);
    let arkret_identity::service_identity::DidCoreIdentityState::Ready { identity } =
        &mut media_identity
    else {
        panic!("fixture did not create a service identity");
    };
    identity.did = did.clone();
    identity.service_id = issuer.clone();
    let rtc_state = coland_test_support::app_state_with_identity(
        rtc_config,
        Arc::new(coland_storage_postgres::PgPersistenceStore::new(
            pool.clone(),
        )),
        media_identity,
        [23; 32],
    );
    let rtc_service = salvo::Service::new(coland_http::routing::router(rtc_state.clone()));
    let issuer_kid = inception.did_key_id.clone();
    let first_history = arkret_identity::build_authenticated_webvh_service_resolution(
        issuer.clone(),
        "media_service".into(),
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap(),
        vec![inception.log_entry.clone()],
        vec![],
        at,
    )
    .unwrap();
    let rotated_key = ed25519_dalek::SigningKey::from_bytes(&[24; 32]);
    let mut rotated_state = inception.log_entry["state"].clone();
    rotated_state["verificationMethod"][0]["publicKeyMultibase"] =
        json!(arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            rotated_key.verifying_key().as_bytes()
        ));
    let next_update = ed25519_dalek::SigningKey::from_bytes(&[25; 32]);
    let next_update_public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        next_update.verifying_key().as_bytes(),
    );
    let previous_entries = vec![inception.log_entry.clone()];
    let rotation = arkret_signatures::webvh::prepare_service_rotation(
        &arkret_signatures::webvh::ServiceRotationInput {
            did: did.as_str(),
            previous_entries: &previous_entries,
            state: &rotated_state,
            current_update_seed: &inception.next_update_key_seed,
            next_update_public_key_multibase: &next_update_public,
            version_created_at: at + jiff::SignedDuration::from_secs(2),
        },
    )
    .unwrap();
    let rotated_history = arkret_identity::build_authenticated_webvh_service_resolution(
        issuer.clone(),
        "media_service".into(),
        serde_json::from_value(rotated_state).unwrap(),
        vec![inception.log_entry.clone(), rotation.log_entry],
        vec![],
        at + jiff::SignedDuration::from_secs(3),
    )
    .unwrap();
    let service = ordinary_realm::next_request_for_actor(
        &call.authority_commit,
        EventKind::RealmSettingsUpdate,
        founder.clone(),
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&call.authority_commit,"media_service",json!({"service_id":issuer,"foci":[{            "focus_handle":"direct-actor","focus_kind":"livekit",            "token_endpoint":"https://media.example/token","connect_url":"wss://media.example"        }]})).await,
        at,
    );
    uow.commit_event(service.clone()).await.unwrap();
    let realm_id = discussion.realm_id();
    let service = if plaintext {
        let visible = ordinary_realm::next_request_for_actor(
            &service.authority_commit,
            EventKind::RealmSettingsUpdate,
            founder.clone(),
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&service.authority_commit,"plaintext_visible_services",json!([{"service_id":issuer,"service_kind":"media_service","purposes":["recording"],            "data_classes":[arkret_wire::PlaintextDataClassKind::MediaPlaintext],"visibility":"private_plaintext"}])).await,
            at,
        );
        uow.commit_event(visible.clone()).await.unwrap();
        let mut bundle = diesel::sql_query(
            "SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<ValueRow>(&mut *pool.get().await.unwrap())
        .await
        .unwrap()
        .value;
        bundle["policy_revision"] = json!(bundle["policy_revision"].as_u64().unwrap() + 1);
        bundle["media_service_decryption_allowed"] = json!(true);
        let policy = ordinary_realm::next_request_for_actor(
            &visible.authority_commit,
            EventKind::RealmSettingsUpdate,
            founder.clone(),
            coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(
                &pool,
                &visible.authority_commit,
                "policy_components",
                bundle,
            )
            .await,
            at,
        );
        uow.commit_event(policy.clone()).await.unwrap();
        policy
    } else {
        service
    };
    let join = async |previous: &coland_storage::AuthorityCommitTransaction,
                      index: u32,
                      identity_index: u32| {
        let key = if index < 3 { &key } else { &rotated_key };
        let history = if index < 3 {
            &first_history
        } else {
            &rotated_history
        };
        let participant =
            format!("ak:rtc_participant:01964137-0000-7000-8000-{identity_index:012x}");
        let expires_at = at + jiff::SignedDuration::from_secs(300 + i64::from(index));
        let fields = arkret_signatures::media::ParticipantBindingContext {
            actor_id: &founder,
            endpoint: &arkret_wire::EndpointId::Device {
                device_id: (&device).clone(),
            },
            call_id: &call_id,
            scope_ref: &arkret_wire::ScopeRef::realm((&realm_id).clone()),
            focus_handle: "direct-actor",
            participant_id: &participant,
            expires_at,
            issuer_kid: &issuer_kid,
            media: CallInvitationMedia {
                audio: true,
                video: false,
                screen: false,
            },
        };
        let signature = arkret_canonical::base64url_encode(
            key.sign(
                &arkret_signatures::media::participant_binding_signing_input(&fields).unwrap(),
            )
            .to_bytes(),
        );
        let request = ordinary_realm::next_request_for_actor(
            previous,
            EventKind::CallState,
            founder.clone(),
            json!({"call_id":call_id,"focus":{"call_topology_kind":"sfu","session_focus":"direct-actor"},
            "roster_delta":{"operation":"join","participant":{
                "actor_id":founder,"endpoint":{"kind":"device","device_id":device},"focus_handle":"direct-actor",
                "participant_id":participant,"media":{"audio_enabled":true,"video_enabled":false,"screen_share_enabled":false},
                "participant_binding":{"expires_at":arkret_canonical::format_timestamp_canonical(expires_at),
                    "issuer_kid":issuer_kid,"signature":signature}
            }}}),
            at + jiff::SignedDuration::from_secs(i64::from(index)),
        );
        let mut request = ordinary_realm::source_request(&pool, request).await;
        request.verified_media_participant =
            arkret_signatures::media::VerifiedCallParticipant::verify(
                &request.authority_commit.event,
                &issuer,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: key.verifying_key().to_bytes().to_vec(),
                },
            )
            .unwrap()
            .map(|verified| verified.with_issuer_history(history.clone()));
        request
    };
    let joined = join(&service.authority_commit, 1, 1).await;
    let mut missing_native_history = joined.clone();
    missing_native_history.verified_media_participant =
        arkret_signatures::media::VerifiedCallParticipant::verify(
            &missing_native_history.authority_commit.event,
            &issuer,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
    let before_missing_history = footprint(&pool).await;
    assert!(uow.commit_event(missing_native_history).await.is_err());
    assert_eq!(
        footprint(&pool).await,
        before_missing_history,
        "missing native history must roll back the focus, issuer material and original Event/Commit together"
    );
    let joined = if plaintext {
        // Two signed first-leg bindings compete from the same accepted head.
        // Either may win, but only that exact binding can replay.
        let other = join(&service.authority_commit, 2, 2).await;
        let (a, b) = tokio::join!(
            uow.commit_event(joined.clone()),
            uow.commit_event(other.clone()),
        );
        assert_ne!(a.is_ok(), b.is_ok(), "expected one first leg");
        let (winner, loser) = if a.is_ok() {
            (joined, other)
        } else {
            (other, joined)
        };
        let accepted = footprint(&pool).await;
        uow.commit_event(winner.clone()).await.unwrap();
        assert!(uow.commit_event(loser).await.is_err());
        assert_eq!(footprint(&pool).await, accepted);
        winner
    } else {
        uow.commit_event(joined.clone()).await.unwrap();
        joined
    };
    let cut = store
        .call_current_cut(&discussion.realm_id(), &call_id, &founder)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cut.participants.len(), 1);
    assert_eq!(cut.participants[0].0.actor_id, founder);
    assert_eq!(
        cut.participants[0].0.endpoint,
        arkret_wire::EndpointId::Device {
            device_id: device.clone()
        }
    );
    let room =
        coland_storage::livekit_room_name(realm_id.as_str(), call_id.as_str(), "direct-actor");
    let original_identity = cut.participants[0].0.participant_id.clone().unwrap();
    assert_eq!(
        cut.participants[0].1.commit_id,
        joined.authority_commit.commit.commit_id
    );
    let publish = CallInvitationMedia {
        audio: true,
        video: false,
        screen: false,
    };
    if plaintext {
        let before = footprint(&pool).await;
        let err = store
            .check_livekit_admission(None, &room, &original_identity, &publish, &issuer)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("live media release requires an established Call-dedicated MLS group"),
            "{err}"
        );
        assert_eq!(before, footprint(&pool).await);
        return;
    }
    let callback = async |identity: &str, operation: &str, secret: &str| {
        TestClient::post("http://server.test/_coland/media/livekit/admission")
            .add_header("authorization", format!("Bearer {secret}"), true)
            .json(&json!({"room":room,"identity":identity,"media":{"audio":true,"screen":false,"video":false},"operation":operation}))
            .send(&rtc_service)
            .await
    };
    assert_eq!(
        callback(&original_identity, "join", "wrong-secret")
            .await
            .status_code,
        Some(StatusCode::UNAUTHORIZED),
    );
    assert!(
        store
            .check_livekit_admission(None, &room, &original_identity, &publish, &issuer)
            .await
            .unwrap()
            .is_some()
    );
    let mut authorized = callback(&original_identity, "join", callback_secret).await;
    assert_eq!(authorized.status_code, Some(StatusCode::OK));
    assert_eq!(
        authorized.take_json::<Value>().await.unwrap(),
        json!({"retired_cids":[]})
    );

    assert!(
        !store
            .check_livekit_admission(
                None,
                "ak_call_0000000000000000",
                &original_identity,
                &publish,
                &issuer
            )
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !store
            .check_livekit_admission(
                None,
                &room,
                &original_identity,
                &CallInvitationMedia {
                    audio: true,
                    video: true,
                    screen: false
                },
                &issuer,
            )
            .await
            .unwrap()
            .is_some()
    );
    let mut refresh = CallMediaTokenExchangeRequestBody {
        scope_ref: arkret_wire::ScopeRef::realm(discussion.realm_id()),
        call_id: call_id.clone(),
        actor_id: founder.clone(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: device.clone(),
        },
        focus_handle: "direct-actor".into(),
        capability_refs: None,
        desired_media: Some(CallMediaDesiredMedia {
            audio: Some(true),
            video: Some(false),
            screen: Some(false),
        }),
        join_context: CallMediaJoinContext::Refresh(CallRefreshJoinContext {
            kind: CallRefreshJoinKind::Refresh,
            participant_id: cut.participants[0].0.participant_id.clone().unwrap(),
        }),
    };
    assert!(
        store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let mut other_station = refresh.clone();
    let mut account = founder.as_account_id().unwrap().clone();
    account.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
    other_station.actor_id = ActorId::account(account);
    assert!(
        !store
            .check_call_media_release(&other_station, &issuer)
            .await
            .unwrap()
    );
    let mut other_device = refresh.clone();
    other_device.endpoint = arkret_wire::EndpointId::Device {
        device_id: "ak:device:01964137-0000-7000-8000-00000000dead"
            .parse()
            .unwrap(),
    };
    assert!(
        !store
            .check_call_media_release(&other_device, &issuer)
            .await
            .unwrap()
    );
    let mut expansion = refresh.clone();
    expansion.desired_media.as_mut().unwrap().video = Some(true);
    assert!(
        !store
            .check_call_media_release(&expansion, &issuer)
            .await
            .unwrap()
    );
    let renewed = join(&joined.authority_commit, 2, 1).await;
    uow.commit_event(renewed.clone()).await.unwrap();
    assert!(
        store
            .check_livekit_admission(None, &room, &original_identity, &publish, &issuer)
            .await
            .unwrap()
            .is_some()
    );
    let kick = ordinary_realm::next_request_for_actor(
        &renewed.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":founder,"endpoint":{"kind":"device","device_id":device},"action":"kick",
            "removed_by":founder.signing_principal_id().unwrap(),"removed_at":arkret_canonical::format_timestamp_canonical(at)
        }}}),
        at + jiff::SignedDuration::from_secs(2),
    );
    // The optional joint probe owns its SFU and uses the real Coland callback
    // over loopback for the admission under test.
    let joint = if let (Some(inkson_test), Some(artifact_root)) = (
        std::env::var_os("COLAND_INKSON_FRAME_TEST"),
        std::env::var_os("COLAND_INKSON_FRAME_ARTIFACTS"),
    ) {
        use salvo::conn::{Acceptor as _, Listener as _, TcpListener};
        let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
        let address = acceptor.holdings()[0]
            .local_addr
            .clone()
            .into_std()
            .unwrap();
        let server = salvo::Server::new(acceptor);
        let handle = server.handle();
        let server_task = tokio::spawn(server.serve(coland_http::routing::router(rtc_state)));
        let signal_dir =
            std::path::PathBuf::from(artifact_root).join(uuid::Uuid::now_v7().to_string());
        std::fs::create_dir(&signal_dir).unwrap();
        let log = std::fs::File::create(signal_dir.join("browser.log")).unwrap();
        let mut child = std::process::Command::new(inkson_test)
            .args([
                "removing_one_device_preserves_its_siblings_new_epoch_audio",
                "--nocapture",
            ])
            .env(
                "INKSON_JOINT_AUTHORITY_URL",
                format!("http://{address}/_coland/media/livekit/admission"),
            )
            .env("INKSON_JOINT_AUTHORITY_TOKEN", callback_secret)
            .env("INKSON_JOINT_RECEIVER_ID", &original_identity)
            .env("INKSON_JOINT_ROOM", &room)
            .env("INKSON_JOINT_SIGNAL_DIR", &signal_dir)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(35), async {
            while !signal_dir.join("receiving").is_file() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "browser probe exited before media: {signal_dir:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("browser did not receive initial media: {signal_dir:?}"));
        Some((signal_dir, child, handle, server_task))
    } else {
        None
    };
    uow.commit_event(kick.clone()).await.unwrap();
    if let Some((signal_dir, mut child, handle, server_task)) = joint {
        std::fs::write(signal_dir.join("revoked"), "accepted").unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(45), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("browser did not finish joint acceptance: {signal_dir:?}"));
        handle.stop_graceful(Some(std::time::Duration::from_secs(1)));
        server_task.await.unwrap();
        assert!(
            status.success(),
            "browser joint probe failed: {signal_dir:?}"
        );
    }
    assert!(
        !store
            .check_livekit_admission(None, &room, &original_identity, &publish, &issuer)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let rejected = join(&kick.authority_commit, 3, 1).await;
    refused(&uow, &pool, rejected).await;
    let rejoined = join(&kick.authority_commit, 3, 3).await;
    uow.commit_event(rejoined.clone()).await.unwrap();
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let current = store
        .call_current_cut(&discussion.realm_id(), &call_id, &founder)
        .await
        .unwrap()
        .unwrap();
    if let CallMediaJoinContext::Refresh(context) = &mut refresh.join_context {
        context.participant_id = current.participants[0].0.participant_id.clone().unwrap();
        assert!(
            store
                .check_livekit_admission(None, &room, &context.participant_id, &publish, &issuer)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        !store
            .check_livekit_admission(None, &room, &original_identity, &publish, &issuer)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let mut latest = rejoined;
    for index in 4..=35 {
        let next = join(&latest.authority_commit, index, index).await;
        let started = std::time::Instant::now();
        uow.commit_event(next.clone()).await.unwrap();
        let mut conn = pool.get().await.unwrap();
        let value=diesel::sql_query("SELECT value FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector->>'kind'='call_roster'")
            .bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(call_id.as_str()).get_result::<ValueRow>(&mut *conn).await.unwrap().value;
        let projected: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
            serde_json::from_value(value.clone()).unwrap();
        assert_eq!(projected.entries.len(), 1);
        assert_eq!(
            projected.last_source.source_commit,
            next.authority_commit.commit
        );
        assert!(
            arkret_canonical::canonical_json_bytes(&value)
                .unwrap()
                .len()
                < 8192
        );
        if matches!(index, 4 | 11 | 19 | 35) {
            eprintln!(
                "call_effective_cost accepted_join={index} entries=1 wire_bytes={} actual_pg_us={}",
                arkret_canonical::canonical_json_bytes(&value)
                    .unwrap()
                    .len(),
                started.elapsed().as_micros()
            );
        }
        latest = next;
    }
    let latest_cut = store
        .call_current_cut(&realm_id, &call_id, &founder)
        .await
        .unwrap()
        .unwrap();
    if let CallMediaJoinContext::Refresh(context) = &mut refresh.join_context {
        context.participant_id = latest_cut.participants[0].0.participant_id.clone().unwrap();
    }
    assert!(
        store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let mut stop = ordinary_realm::next_request_for_actor(
        &latest.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"stop_track",
            "actor_id":founder,"endpoint":{"kind":"device","device_id":device},"track_id":"TR_exact","media":"audio"}}),
        at + jiff::SignedDuration::from_secs(36),
    );
    let (target, admitted) = &latest_cut.participants[0];
    let control_focus = store
        .realm_media_service_current(&realm_id)
        .await
        .unwrap()
        .unwrap();
    stop.verified_livekit_stop = Some(coland_storage::VerifiedLiveKitStop {
        event_id: stop.authority_commit.event.event_id.clone(),
        realm_id: realm_id.clone(),
        focus_handle: "direct-actor".to_owned(),
        connect_url: control_focus.foci[0].connect_url.to_string(),
        room: room.clone(),
        participant_id: target.participant_id.clone().unwrap(),
        participant_sid: "PA_exact".to_owned(),
        join_commit_id: admitted.commit_id.clone(),
        track_sid: "TR_exact".to_owned(),
        capture_ids: vec!["old-capture".to_owned()],
        media: arkret_models_collaboration::events_payloads::call::CallModeratedTrackMedia::Audio,
    });
    let mut stale = stop.clone();
    stale.verified_livekit_stop.as_mut().unwrap().join_commit_id =
        joined.authority_commit.commit.commit_id.clone();
    refused(&uow, &pool, stale).await;
    uow.commit_event(stop.clone()).await.unwrap();
    assert_eq!(
        store
            .check_livekit_admission(
                None,
                &room,
                target.participant_id.as_deref().unwrap(),
                &publish,
                &issuer
            )
            .await
            .unwrap(),
        Some(vec!["old-capture".to_owned()]),
    );
    let mut recovered_capture = callback(
        target.participant_id.as_deref().unwrap(),
        "resume",
        callback_secret,
    )
    .await;
    assert_eq!(recovered_capture.status_code, Some(StatusCode::OK));
    assert_eq!(
        recovered_capture.take_json::<Value>().await.unwrap(),
        json!({"retired_cids":["old-capture"]})
    );
    let governor = &stop.authority_commit.expected_authority.service_id;
    let intent = store
        .claim_livekit_stops(governor)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(intent.participant_sid, "PA_exact");
    assert_eq!(intent.track_sid, "TR_exact");
    assert_eq!(intent.capture_ids, ["old-capture"]);
    assert_eq!(intent.event_id, stop.authority_commit.event.event_id);
    assert!(
        store
            .claim_livekit_stops(governor)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .confirm_livekit_stop(governor, &intent.event_id)
        .await
        .unwrap();
    let banned = ordinary_realm::next_request_for_actor(
        &stop.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"remove_participant","removal":{
            "actor_id":founder,"action":"ban","removed_by":founder.signing_principal_id().unwrap(),
            "removed_at":arkret_canonical::format_timestamp_canonical(at)
        }}}),
        at + jiff::SignedDuration::from_secs(36),
    );
    uow.commit_event(banned.clone()).await.unwrap();
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let restored = ordinary_realm::next_request_for_actor(
        &banned.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"moderation_delta":{"operation":"restore_participant",
            "actor_id":founder,"restored_by":founder.signing_principal_id().unwrap(),
            "restored_at":arkret_canonical::format_timestamp_canonical(at),
            "expected_commit_id":banned.authority_commit.commit.commit_id
        }}),
        at + jiff::SignedDuration::from_secs(37),
    );
    uow.commit_event(restored.clone()).await.unwrap();
    assert_eq!(
        callback(
            latest_cut.participants[0]
                .0
                .participant_id
                .as_deref()
                .unwrap(),
            "active",
            callback_secret
        )
        .await
        .status_code,
        Some(StatusCode::FORBIDDEN),
    );
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    assert!(
        !store
            .check_livekit_admission(
                None,
                &room,
                latest_cut.participants[0]
                    .0
                    .participant_id
                    .as_deref()
                    .unwrap(),
                &publish,
                &issuer
            )
            .await
            .unwrap()
            .is_some()
    );
    let moderation = store
        .call_current_cut(&realm_id, &call_id, &founder)
        .await
        .unwrap()
        .unwrap()
        .moderation_current
        .unwrap();
    assert_eq!(moderation.entries.len(), 2);
    assert!(
        moderation
            .entries
            .iter()
            .any(|entry| entry.source_commit == kick.authority_commit.commit)
    );
    assert!(
        moderation
            .entries
            .iter()
            .any(|entry| entry.source_commit == stop.authority_commit.commit)
    );
    latest = restored;
    let left = ordinary_realm::next_request_for_actor(
        &latest.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"roster_delta":{"operation":"leave","actor_id":founder,
            "endpoint":{"kind":"device","device_id":device},"expected_commit_id":latest_cut.roster_revision.unwrap().commit_id}}),
        at + jiff::SignedDuration::from_secs(38),
    );
    uow.commit_event(left.clone()).await.unwrap();
    let mut conn = pool.get().await.unwrap();
    let retained=diesel::sql_query("SELECT jsonb_build_object('current',(SELECT value FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector->>'kind'='call_roster'),'original_keys',(SELECT count(*) FROM call_participant_issuer_sources WHERE realm_id=$1 AND call_id=$2)) AS value")
        .bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(call_id.as_str()).get_result::<ValueRow>(&mut *conn).await.unwrap().value;
    assert_eq!(retained["current"]["entries"], json!([]));
    assert_eq!(
        retained["current"]["last_source"]["source_commit"],
        json!(left.authority_commit.commit)
    );
    assert_eq!(retained["original_keys"], json!(35));
    let original_key=diesel::sql_query("SELECT jsonb_build_object('key',public_key_base64url,'history',issuer_history) AS value FROM call_participant_issuer_sources WHERE source_commit_id=$1")
        .bind::<Text,_>(joined.authority_commit.commit.commit_id.as_str()).get_result::<ValueRow>(&mut *conn).await.unwrap().value;
    assert_eq!(
        original_key["key"],
        json!(arkret_canonical::base64url_encode(
            key.verifying_key().as_bytes()
        ))
    );
    assert_ne!(
        original_key["key"],
        json!(arkret_canonical::base64url_encode(
            rotated_key.verifying_key().as_bytes()
        ))
    );
    assert!(original_key["history"].is_object());

    drop(conn);
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let joined_again = join(&left.authority_commit, 39, 39).await;
    uow.commit_event(joined_again.clone()).await.unwrap();
    let active = store
        .call_current_cut(&realm_id, &call_id, &founder)
        .await
        .unwrap()
        .unwrap();
    if let CallMediaJoinContext::Refresh(context) = &mut refresh.join_context {
        context.participant_id = active.participants[0].0.participant_id.clone().unwrap();
    }
    assert!(
        store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
    let hangup = ordinary_realm::next_request_for_actor(
        &joined_again.authority_commit,
        EventKind::CallState,
        founder.clone(),
        json!({"call_id":call_id,"roster_delta":{"operation":"leave","actor_id":founder,
            "endpoint":{"kind":"device","device_id":device},"end_if_empty":true,
            "expected_commit_id":active.roster_revision.unwrap().commit_id}}),
        at + jiff::SignedDuration::from_secs(40),
    );
    uow.commit_event(hangup.clone()).await.unwrap();
    let ended = store
        .call_current_cut(&realm_id, &call_id, &founder)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(json!(ended.lifecycle), json!("ended"));
    assert!(ended.participants.is_empty());
    assert_eq!(
        ended.roster_revision.unwrap().commit_id,
        hangup.authority_commit.commit.commit_id
    );
    assert!(
        !store
            .check_call_media_release(&refresh, &issuer)
            .await
            .unwrap()
    );
}

#[derive(diesel::QueryableByName)]
struct RetainedSource {
    #[diesel(sql_type=diesel::sql_types::Bool)]
    found: bool,
}

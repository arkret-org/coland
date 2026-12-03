//! Private Sidecar provenance and its separation from source-project disclosure.
//! Public RFC state is genuine; ordinary serving verification enters at its
//! existing trusted PG port. These tests do not claim native HTTP or Blob IO.

use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_wire::{ActorId, CommitStreamRef, ScopeRef};
use coland_storage::AccountStreamScan;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::RunQueryDsl as _;
use serde_json::{Value, json};

use super::*;

struct ControllerGroup {
    owner: OwnedConsumerFixture,
    sidecar: SidecarId,
    create: coland_storage::AuthorityCommitTransaction,
    genesis: coland_storage::EventCommitRequest,
    sidecar_head: coland_storage::AuthorityCommitTransaction,
}

async fn controller_group() -> Box<ControllerGroup> {
    let owner = fixture_step(boxed_owned_consumer_fixture(0)).await;
    let pool = &owner.pool;
    let controller = &owner.controller.history.account;
    let at = arkret_canonical::normalize_timestamp_canonical(
        chrono::Utc::now().max(owner.head.commit.committed_at + chrono::TimeDelta::milliseconds(1)),
    );
    // The founder publishes the source Strand. Its reader remains an ordinary
    // joined account and independently controls the private Sidecar.
    let founder = ActorId::account(owner.founder.clone());
    let strand = ordinary_realm::next_request_for_actor(
        &owner.head,
        EventKind::StrandCreate,
        founder.clone(),
        json!({"object":{
            "schema":"ak.schema.strand.v1","realm_id":owner.head.event.realm_id,
            "tracks":{"discussion":{"is_primary":true,"profile":"discussion"}},
            "metadata":{"title":"Controller membership source"},"state":"active",
            "created_by":founder,
            "created_at":arkret_canonical::format_timestamp_canonical(at)}}),
        at,
    );
    let strand = ordinary_realm::source_request(pool, strand).await;
    fixture_commit_step(pool, strand.clone()).await.unwrap();
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        pool,
        &strand.authority_commit,
        controller,
    ))
    .await;
    let at = create.authority_commit.commit.committed_at + chrono::TimeDelta::milliseconds(1);
    fixture_commit_step(pool, create.clone()).await.unwrap();
    let realm = &create.authority_commit.event.realm_id;
    let sidecar = SidecarId::from_event_id(&create.authority_commit.event.event_id);
    let scope = ScopeRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let cut = read(pool, realm, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(cut.desired_agent_ids.is_empty());
    let binding = MlsGovernanceBindingPayload::sidecar(
        realm.clone(),
        sidecar.clone(),
        None,
        0,
        0,
        0,
        cut.participant_authority_digest,
    )
    .unwrap();
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        ActorId::account(controller.clone()),
        owner.controller.history.founding_device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(
                &owner.controller.history.founding_device_signing_seed,
            ),
        ),
    )
    .unwrap();
    let group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        group.group_id().as_str(),
        0,
    )
    .unwrap();
    let blob = |bytes: &[u8]| {
        arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(bytes)
        ))
        .unwrap()
    };
    let authorization = owner
        .controller
        .history
        .events
        .iter()
        .find(|event| event.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let payload = json!({
        "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        "group_info_ref":blob(&info),"ratchet_tree_ref":blob(&tree),
        "creator_leaf_authority":{
            "leaf_signature_key_base64url":arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&owner.controller.history.founding_device_signing_seed)
                    .verifying_key().as_bytes()),
            "endpoint":{"kind":"device","device_id":owner.controller.history.founding_device_id},
            "authorization_event_ref":authorization.event_id},
        "governance_binding":binding,"created_at":arkret_canonical::format_timestamp_canonical(at)});
    let event = device_authorization_history::sign_event(
        ordinary_realm::event_for_actor(
            EventKind::MlsGenesis,
            scope.clone(),
            ActorId::account(controller.clone()),
            payload,
            at,
        ),
        owner.controller.history.device_verification_method.clone(),
        owner.controller.history.founding_device_signing_seed,
    );
    let mut genesis = ordinary_realm::request_for_event(&create.authority_commit, event, at);
    genesis.authority_commit.commit.stream_ref = CommitStreamRef::from_scope(&scope, None).unwrap();
    genesis.authority_commit.commit.stream_position = 0;
    genesis.authority_commit.commit.previous_commit_ref = None;
    let public_blob = |bytes: &[u8]| {
        let sha256 = arkret_canonical::sha256_digest(bytes)
            .trim_start_matches("sha256:")
            .to_owned();
        coland_storage::MlsPublicBlob {
            blob_ref: blob(bytes),
            size_bytes: bytes.len() as i64,
            storage_backend: "local".into(),
            storage_key: format!("sha256/{sha256}"),
            sha256,
        }
    };
    genesis.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope,
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: tracker
            .leaves()
            .unwrap()
            .into_iter()
            .map(|leaf| leaf.actor_id)
            .collect(),
        consumed_proposals: vec![],
        public_blobs: vec![public_blob(&info), public_blob(&tree)],
    });
    let genesis = ordinary_realm::source_pcr_request(pool, genesis).await;
    assert!(
        fixture_commit_step(pool, genesis.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let mut context_event = ordinary_realm::event_for_actor(
        EventKind::SidecarContextAttach,
        genesis.authority_commit.event.scope_ref.clone(),
        ActorId::account(controller.clone()),
        json!({"sidecar_id":sidecar,
            "source_context_ref":{"kind":"strand","strand_id":strand_id},"version":1}),
        at + chrono::TimeDelta::milliseconds(1),
    );
    context_event.semantic_refs = vec![arkret_wire::SemanticRef::new(
        create.authority_commit.event.event_id.to_string(),
        "after",
    )];
    let context_event = device_authorization_history::sign_event(
        context_event,
        owner.controller.history.device_verification_method.clone(),
        owner.controller.history.founding_device_signing_seed,
    );
    let mut context = ordinary_realm::request_for_event(
        &genesis.authority_commit,
        context_event,
        at + chrono::TimeDelta::milliseconds(1),
    );
    context.authority_commit.commit.stream_ref = genesis.authority_commit.commit.stream_ref.clone();
    let context = ordinary_realm::source_pcr_request(pool, context).await;
    fixture_commit_step(pool, context.clone()).await.unwrap();
    Box::new(ControllerGroup {
        owner,
        sidecar,
        create: create.authority_commit,
        genesis,
        sidecar_head: context.authority_commit,
    })
}

#[derive(diesel::QueryableByName)]
struct StoredSource {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

async fn stored(fixture: &ControllerGroup) -> Value {
    let mut conn = fixture.owner.pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('basis',c.sidecar_membership_basis,'event',e.envelope, \
        'commit',c.commit_json,'current',g.value,'public_state',encode(g.public_state,'hex'), \
        'events',(SELECT count(*) FROM canonical_events),'commits',(SELECT count(*) FROM realm_commits)) AS value \
        FROM realm_commits c JOIN canonical_events e ON e.pk=c.event_pk \
        JOIN mls_group_current_states g ON g.current_commit_id=c.commit_id WHERE c.commit_id=$1")
        .bind::<Text,_>(fixture.genesis.authority_commit.commit.commit_id.as_str())
        .get_result::<StoredSource>(&mut *conn).await.unwrap().value
}

#[tokio::test]
async fn controller_only_mls_source_is_frozen_and_exact_replay_preserves_it() {
    fixture_step(fixture_future(controller_only_source_case)).await;
}

async fn controller_only_source_case() {
    let fixture = fixture_step(fixture_future(controller_group)).await;
    let before = stored(&fixture).await;
    assert_eq!(
        before["basis"],
        json!({
        "controller_create_event_ref":fixture.create.event.event_id,
        "agent_join_event_refs":[]})
    );
    let mut conn = fixture.owner.pool.get().await.unwrap();
    assert_eq!(
        diesel::sql_query(
            "UPDATE realm_commits SET sidecar_membership_basis=$1 WHERE commit_id=$2"
        )
        .bind::<Jsonb, _>(&before["basis"])
        .bind::<Text, _>(fixture.genesis.authority_commit.commit.commit_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap(),
        1
    );
    drop(conn);
    let replay = fixture_commit_step(&fixture.owner.pool, fixture.genesis.clone())
        .await
        .unwrap();
    assert!(!replay.event_inserted);
    assert_eq!(replay.projections_inserted, 0);
    assert_eq!(replay.outbox_inserted, 0);
    assert_eq!(stored(&fixture).await, before);
}

#[tokio::test]
async fn project_rejoin_preserves_controller_private_membership_and_history() {
    fixture_step(fixture_future(controller_rejoin_case)).await;
}

async fn controller_rejoin_case() {
    let fixture = fixture_step(fixture_future(controller_group)).await;
    let pool = &fixture.owner.pool;
    let controller = &fixture.owner.controller.history.account;
    let realm = &fixture.genesis.authority_commit.event.realm_id;
    let before = stored(&fixture).await;
    let previous = PgAuthorityCommitStore { pool: pool.clone() }
        .held_stream_head_commit(&CommitStreamRef::Realm {
            realm_id: fixture.owner.head.event.realm_id.clone(),
        })
        .await
        .unwrap()
        .unwrap();
    let mut head = fixture.owner.head.clone();
    head.event = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&previous.event_ref)
        .await
        .unwrap()
        .unwrap()
        .event;
    head.commit = previous;
    let at = arkret_canonical::normalize_timestamp_canonical(
        chrono::Utc::now().max(head.commit.committed_at + chrono::TimeDelta::milliseconds(1)),
    );
    let leave = ordinary_realm::next_request_for_actor(
        &head,
        EventKind::MemberState,
        ActorId::account(fixture.owner.founder.clone()),
        json!({"member_id":ActorId::account(controller.clone()),"membership":"leave"}),
        at,
    );
    let leave = ordinary_realm::source_request(pool, leave).await;
    fixture_commit_step(pool, leave.clone()).await.unwrap();
    let away = stored(&fixture).await;
    assert_eq!(away["basis"], before["basis"]);
    assert_eq!(
        away["basis"]["controller_create_event_ref"],
        json!(fixture.create.event.event_id)
    );
    assert_eq!(away["current"], before["current"]);
    assert_eq!(away["public_state"], before["public_state"]);
    let local_cut = read(pool, realm, &fixture.sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(local_cut.desired_agent_ids.is_empty());
    let private_history = PgAuthorityCommitStore { pool: pool.clone() }
        .scan_stream_for_account(
            &arkret_wire::StreamScanRequestBody {
                realm_id: realm.clone(),
                stream_ref: fixture.sidecar_head.commit.stream_ref.clone(),
                direction: arkret_wire::StreamScanDirection::Before(None),
                limit: 1,
            },
            controller,
            &fixture.owner.station.core,
        )
        .await
        .unwrap();
    let AccountStreamScan::Page(history) = private_history else {
        panic!("the controller retains local history while away from the project")
    };
    assert_eq!(history.committed_events.len(), 1);
    assert_eq!(
        history.committed_events[0].reducer_input(),
        Some(&fixture.sidecar_head.event)
    );
    assert_eq!(
        history.committed_events[0].commit(),
        &fixture.sidecar_head.commit
    );
    let controller_head = PgAuthorityCommitStore { pool: pool.clone() }
        .held_stream_head_commit(&fixture.create.commit.stream_ref)
        .await
        .unwrap()
        .expect("controller PCR must retain its current device revision");
    let rejoin_at = leave
        .authority_commit
        .commit
        .committed_at
        .max(controller_head.committed_at)
        + chrono::TimeDelta::milliseconds(1);
    let rejoin = ordinary_realm::next_request_for_actor(
        &leave.authority_commit,
        EventKind::MemberState,
        ActorId::account(controller.clone()),
        json!({"member_id":ActorId::account(controller.clone()),"membership":"join"}),
        rejoin_at,
    );
    let rejoin = ordinary_realm::source_request(pool, rejoin).await;
    fixture_commit_step(pool, rejoin.clone()).await.unwrap();
    assert_ne!(
        rejoin.authority_commit.event.event_id,
        fixture.owner.controller_join.event.event_id
    );
    let after = stored(&fixture).await;
    assert_eq!(after["basis"], before["basis"]);
    assert_eq!(after["current"], before["current"]);
    assert_eq!(after["public_state"], before["public_state"]);
    let cut = read(pool, realm, &fixture.sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(cut.desired_agent_ids.is_empty());
    let binding: arkret_models_collaboration::events_payloads::MlsGenesisPayload =
        serde_json::from_value(
            serde_json::to_value(&fixture.genesis.authority_commit.event.payload).unwrap(),
        )
        .unwrap();
    assert_eq!(
        cut.participant_authority_digest,
        binding
            .governance_binding
            .sidecar_binding()
            .unwrap()
            .participant_authority_digest
    );
    let mut changed = before["basis"].clone();
    changed["controller_join_event_ref"] = json!(rejoin.authority_commit.event.event_id);
    let mut conn = pool.get().await.unwrap();
    let error = diesel::sql_query(
        "UPDATE realm_commits SET sidecar_membership_basis=$1 WHERE commit_id=$2",
    )
    .bind::<Jsonb, _>(changed)
    .bind::<Text, _>(fixture.genesis.authority_commit.commit.commit_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("accepted Sidecar membership provenance is immutable"),
        "{error}"
    );
    drop(conn);
    assert_eq!(stored(&fixture).await, after);
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .member_station_bootstrap_material(
                &fixture.owner.head.event.realm_id,
                controller,
                &fixture.owner.controller_join.commit.commit_id,
            )
            .await
            .unwrap()
            .is_none(),
        "a superseded project join cannot anchor a new project bootstrap",
    );
    Box::pin(assert_project_and_home_reads(
        &fixture,
        &rejoin.authority_commit,
    ))
    .await;
}

#[tokio::test]
async fn project_bootstrap_and_scan_exclude_controller_private_originals() {
    fixture_step(fixture_future(|| async {
        let fixture = fixture_step(fixture_future(controller_group)).await;
        Box::pin(assert_project_and_home_reads(
            &fixture,
            &fixture.owner.controller_join,
        ))
        .await;
    }))
    .await;
}

async fn assert_project_and_home_reads(
    fixture: &ControllerGroup,
    current_join: &coland_storage::AuthorityCommitTransaction,
) {
    use arkret_wire::{StreamScanDirection, StreamScanRequestBody};
    let controller = &fixture.owner.controller.history.account;
    let project_member = &fixture.owner.founder;
    let station = &fixture.owner.station;
    let project = &current_join.event.realm_id;
    let home = &fixture.create.event.realm_id;
    assert_ne!(project, home);
    let store = PgAuthorityCommitStore {
        pool: fixture.owner.pool.clone(),
    };
    let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            material,
            arkret_wire::DidUrl::new(format!("{}#notary-key", station.did)).unwrap(),
            &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
            chrono::Utc::now(),
        )
        .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
    };
    // This is the ordinary membership-anchored snapshot served by the project
    // bootstrap handler when no history stream is requested.
    let material = store
        .member_station_bootstrap_material(project, controller, &current_join.commit.commit_id)
        .await
        .unwrap()
        .unwrap();
    let project_snapshot = sign(&material).unwrap();
    project_snapshot.require_full_recovery().unwrap();
    let project_stream = CommitStreamRef::Realm {
        realm_id: project.clone(),
    };
    assert!(
        project_snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == project_stream)
    );
    assert!(
        project_snapshot
            .visible_stream_heads
            .iter()
            .all(|head| head.stream_ref.realm_id() == project)
    );
    assert!(
        project_snapshot
            .retention_and_history_floor
            .stream_floors
            .iter()
            .any(|floor| floor.stream_ref == project_stream
                && floor.oldest_position == current_join.commit.stream_position)
    );
    let scan_request = |stream: &CommitStreamRef| StreamScanRequestBody {
        realm_id: stream.realm_id().clone(),
        stream_ref: stream.clone(),
        direction: StreamScanDirection::After(None),
        limit: 100,
    };
    let request = scan_request(&project_stream);
    let AccountStreamScan::Page(page) = store
        .scan_stream_for_account(&request, controller, &station.core)
        .await
        .unwrap()
    else {
        panic!("project member must receive a project page")
    };
    page.validate_for_request(&request).unwrap();
    assert!(!page.truncated);
    assert!(
        page.committed_events
            .iter()
            .any(|item| item.reducer_input() == Some(&current_join.event)
                && item.commit() == &current_join.commit)
    );
    assert!(
        page.committed_events
            .iter()
            .all(|item| item.commit().stream_ref == project_stream)
    );
    let private_originals = [
        &fixture.create,
        &fixture.genesis.authority_commit,
        &fixture.sidecar_head,
    ];
    for disclosed in [json!(project_snapshot), json!(page)] {
        let wire = serde_json::to_string(&disclosed).unwrap();
        assert!(!wire.contains(fixture.sidecar.as_str()));
        for original in private_originals {
            assert!(!wire.contains(original.event.event_id.as_str()));
            assert!(!wire.contains(original.commit.commit_id.as_str()));
        }
    }

    let before = stored(fixture).await;
    let ledger_before = snapshot_ledger(&fixture.owner.pool).await;
    let cut = store
        .sidecar_participant_authority_cut(home, &fixture.sidecar, controller)
        .await
        .unwrap()
        .expect("H has accepted the owner's private Sidecar definition");
    assert_eq!(&cut.controller_account_id, controller);
    assert_eq!(&cut.realm_id, home);
    assert_eq!(cut.sidecar_id, fixture.sidecar);
    assert!(
        cut.visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == fixture.create.commit.stream_ref
                && head.commit_id == fixture.create.commit.commit_id
                && head.stream_position == fixture.create.commit.stream_position)
    );
    let private_stream = &fixture.sidecar_head.commit.stream_ref;
    let coland_storage::AccountRealmStreamList::Listed(heads) = store
        .list_realm_streams_for_account(home, controller, &station.core)
        .await
        .unwrap()
    else {
        panic!("H must list the owner's private stream")
    };
    let head = heads
        .iter()
        .find(|head| &head.stream_ref == private_stream)
        .unwrap();
    assert_eq!(head.head_commit_ref, fixture.sidecar_head.commit.commit_id);
    assert_eq!(
        head.next_position,
        fixture.sidecar_head.commit.stream_position + 1
    );
    let floor = head.readable_floor.as_ref().unwrap();
    assert_eq!(
        floor.oldest_position,
        fixture.genesis.authority_commit.commit.stream_position
    );
    assert_eq!(
        floor.floor_commit_id,
        fixture.genesis.authority_commit.commit.commit_id
    );

    let request = scan_request(private_stream);
    let AccountStreamScan::Page(page) = store
        .scan_stream_for_account(&request, controller, &station.core)
        .await
        .unwrap()
    else {
        panic!("the owner must receive the locally authorized private stream")
    };
    page.validate_for_request(&request).unwrap();
    assert!(!page.truncated);
    for original in [&fixture.genesis.authority_commit, &fixture.sidecar_head] {
        assert!(
            page.committed_events
                .iter()
                .any(|item| item.reducer_input() == Some(&original.event)
                    && item.commit() == &original.commit)
        );
    }

    assert!(matches!(
        store
            .scan_stream_for_peer(&request, &station.core, &station.core)
            .await
            .unwrap(),
        coland_storage::PeerStreamScan::NotAuthorized
    ));
    assert!(matches!(
        store
            .list_realm_streams_for_account(home, project_member, &station.core)
            .await
            .unwrap(),
        coland_storage::AccountRealmStreamList::NotVisible
    ));
    assert!(matches!(
        store
            .scan_stream_for_account(&scan_request(private_stream), project_member, &station.core)
            .await
            .unwrap(),
        AccountStreamScan::NotAuthorized
    ));
    for account in [controller, project_member] {
        assert!(matches!(
            store.issue_realm_state_snapshot_for_account(home, account, &station.core,
                &|_| panic!("the general snapshot must not sign the owner's PCR")).await,
            Err(coland_storage::PersistenceError::SchemaViolation(reason))
                if reason == "snapshot disclosure is unproved: a current family outside the disclosure subset has a row"
        ));
    }
    assert_eq!(snapshot_ledger(&fixture.owner.pool).await, ledger_before);
    assert_eq!(stored(fixture).await, before);
}

async fn snapshot_ledger(pool: &coland_storage_postgres::PgPool) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT jsonb_build_object(
            'snapshots', (SELECT jsonb_agg(to_jsonb(s) ORDER BY snapshot_id)
                          FROM realm_state_snapshots s),
            'issuances', (SELECT jsonb_agg(to_jsonb(i) ORDER BY account_id, snapshot_id)
                          FROM realm_state_snapshot_issuances i),
            'reservations', (SELECT jsonb_agg(to_jsonb(r) ORDER BY window_cursor, stream_key)
                             FROM realm_state_snapshot_window_reservations r)) AS value",
    )
    .get_result::<StoredSource>(&mut *conn)
    .await
    .unwrap()
    .value
}

/// Called only after the existing real Add, Welcome join and durable consume
/// have completed. Future/refused/unknown delivery branches return None before
/// the parent reaches this call; their state machines are not duplicated here.
pub(super) async fn assert_accepted_agent_source_after_consume(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent: &AccountId,
    accepted_add: &coland_storage::AuthorityCommitTransaction,
    sidecar: &SidecarId,
    group: &arkret_mls::ArkretMlsGroup,
    recipient: &arkret_mls::ArkretMlsGroup,
) {
    use coland_storage::MlsGroupCurrentStore as _;
    let controller = &principal.history.account;
    let realm = &accepted_add.event.realm_id;
    let scope = ScopeRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let groups = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() };
    let original_source = source_for_event(pool, &accepted_add.event.event_id).await;
    let [join_ref]: [arkret_wire::EventId; 1] =
        serde_json::from_value(original_source["basis"]["agent_join_event_refs"].clone()).unwrap();
    let enrollment = store.committed_event(&join_ref).await.unwrap().unwrap();
    assert_eq!(enrollment.event.kind, EventKind::SidecarMemberState);
    assert_eq!(enrollment.event.actor_id.as_account_id(), Some(controller));
    assert_eq!(enrollment.event.scope_ref, scope);
    let membership: arkret_models_collaboration::events_payloads::sidecar::SidecarMemberStatePayload =
        serde_json::from_value(json!(enrollment.event.payload)).unwrap();
    assert_eq!(&membership.agent_account_id, agent);
    assert_eq!(
        membership.membership,
        arkret_models_collaboration::events_payloads::sidecar::SidecarMembership::Join
    );
    let controller_create: arkret_wire::EventId =
        serde_json::from_value(original_source["basis"]["controller_create_event_ref"].clone())
            .unwrap();
    let original = store
        .committed_event(&controller_create)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event.kind, EventKind::SidecarCreate);
    assert_eq!(original.event.actor_id.as_account_id(), Some(controller));
    assert_eq!(&original.event.realm_id, realm);
    assert_eq!(&SidecarId::from_event_id(&original.event.event_id), sidecar);
    let before = groups.current(&scope).await.unwrap().unwrap();
    assert_eq!(
        before.value.current_mls_commit_event_ref,
        accepted_add.event.event_id
    );
    assert_eq!(group.epoch(), before.value.epoch);
    assert_eq!(recipient.epoch(), before.value.epoch);
}

async fn source_for_event(
    pool: &coland_storage_postgres::PgPool,
    event: &arkret_wire::EventId,
) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('basis',c.sidecar_membership_basis,'event',e.envelope,'commit',c.commit_json) AS value \
        FROM realm_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.envelope->>'event_id'=$1 AND e.state='committed'")
        .bind::<Text,_>(event.as_str()).get_result::<StoredSource>(&mut *conn).await.unwrap().value
}

use super::*;

pub(super) async fn case_ordinary_member_can_join_own_agent_without_permission_to_add_humans() {
    boxed_ordinary_member_owned_agent_join().await;
}

// Keep the expanded real-transaction scenario outside the harness poll frame.
fn boxed_ordinary_member_owned_agent_join() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(ordinary_member_owned_agent_join_scenario)
}

async fn ordinary_member_owned_agent_join_scenario() {
    use diesel::sql_types::{Bool, Text};
    use diesel_async::RunQueryDsl;

    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let principal = fixture_future(|| accepted_controller(&pool, station.did.clone())).await;
    let controller = &principal.history.account;
    let founder = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        station.did.clone(),
        "agent-self-add-founder",
    )
    .await;
    let realm = ordinary_realm::bootstrap_unit_with_history_for_account(
        "ordinary-member-agent-self-add",
        "public",
        "since_join",
        &founder,
        &station.did,
    );
    let realm = fixture_future(|| ordinary_realm::source_bootstrap(&pool, realm)).await;
    fixture_bootstrap_step(&pool, &realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let member_join = ordinary_realm::next_request_for_actor(
        parent,
        EventKind::MemberState,
        arkret_wire::ActorId::account(controller.clone()),
        serde_json::json!({"realm_id":parent.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"join"}),
        parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let member_join = ordinary_realm::source_request(&pool, member_join).await;
    fixture_commit_step(&pool, member_join.clone())
        .await
        .unwrap();
    let outsider = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        station.did.clone(),
        "agent-self-add-human-target",
    )
    .await;
    let human_add = ordinary_realm::next_request_for_actor(
        &member_join.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(controller.clone()),
        serde_json::json!({"realm_id":member_join.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(outsider.clone()),"membership":"join"}),
        member_join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let human_add = ordinary_realm::source_request(&pool, human_add).await;
    let error = fixture_commit_step(&pool, human_add).await.unwrap_err();
    assert!(
        error.to_string().contains("only the target itself"),
        "{error}"
    );
    let (agent, genesis, _) = fixture_future(|| provision_owned_agent(&pool, &principal)).await;
    let agent_join = ordinary_realm::next_request_for_actor(
        &member_join.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(controller.clone()),
        serde_json::json!({"realm_id":member_join.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
            "agent_controller_binding":{"controller_account_id":controller,
            "controller_membership_generation_event_id":member_join.authority_commit.event.event_id}}),
        genesis
            .commit
            .committed_at
            .max(member_join.authority_commit.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let agent_join = ordinary_realm::source_request(&pool, agent_join).await;
    fixture_commit_step(&pool, agent_join.clone())
        .await
        .unwrap();

    // Exercise admitted Policy writes, not imported management projections.
    // The all-target join rule is the default for new Agents only; an explicit
    // higher-priority controller exception must not relax another operation.
    let realm_id = &agent_join
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let policy_id = "ak:policy:0198ff00-0000-7000-8000-000000000001";
    let make_policy = |previous: &coland_storage::AuthorityCommitTransaction,
                       revision: Option<arkret_wire::CurrentRevision>,
                       exception: bool| {
        let mut rules = vec![serde_json::json!({
            "rule_id":"new_agents", "kind":"agent", "effect":"deny",
            "agent_target":{"kind":"all"}, "agent_operations":["join"]
        })];
        if exception {
            rules.push(serde_json::json!({
                "rule_id":"controller_exception", "kind":"agent", "priority":10,
                "effect":"allow", "agent_target":{"kind":"controller", "controller_account_id":controller},
                "agent_operations":["join"]
            }));
        }
        ordinary_realm::next_request_for_actor(
            previous,
            EventKind::PolicySet,
            arkret_wire::ActorId::account(founder.clone()),
            serde_json::json!({"policy_id":policy_id, "expected_commit_id":revision.as_ref().map(|value| &value.commit_id),
                "value":{"schema":"ak.schema.policy.v1", "id":policy_id, "realm_id":realm_id,
                    "policy_kind":"agent", "rules":rules, "default_effect":"allow",
                    "created_by":arkret_wire::ActorId::account(founder.clone()),
                    "created_at":arkret_canonical::format_timestamp_canonical(previous.commit.committed_at)}}),
            previous.commit.committed_at + jiff::SignedDuration::from_millis(1),
        )
    };
    let ban = ordinary_realm::source_request(
        &pool,
        make_policy(&agent_join.authority_commit, None, false),
    )
    .await;
    let before_ban = agent_mode_footprint(&pool, realm_id).await;
    fixture_commit_step(&pool, ban.clone()).await.unwrap();
    let revision = arkret_wire::CurrentRevision {
        commit_id: ban.authority_commit.commit.commit_id.clone(),
        stream_position: ban.authority_commit.commit.stream_position,
    };
    // Accepted retries retain their exact outcome rather than repeating CAS.
    let before_retry = agent_mode_footprint(&pool, realm_id).await;
    assert_eq!(before_retry["membership"], before_ban["membership"]);
    fixture_commit_step(&pool, ban.clone()).await.unwrap();
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, before_retry);
    fixture_commit_step(&pool, agent_join.clone())
        .await
        .unwrap();
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, before_retry);
    let removal = ordinary_realm::next_request_for_actor(
        &ban.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(founder.clone()),
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"}),
        ban.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let removal = ordinary_realm::source_request(&pool, removal).await;
    fixture_commit_step(&pool, removal.clone()).await.unwrap();
    let make_rejoin = |previous: &coland_storage::AuthorityCommitTransaction| {
        ordinary_realm::next_request_for_actor(
            previous,
            EventKind::MemberState,
            arkret_wire::ActorId::account(controller.clone()),
            serde_json::json!({"realm_id":previous.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
                "agent_controller_binding":{"controller_account_id":controller,
                "controller_membership_generation_event_id":member_join.authority_commit.event.event_id}}),
            previous.commit.committed_at + jiff::SignedDuration::from_millis(1),
        )
    };
    let rejected =
        ordinary_realm::source_request(&pool, make_rejoin(&removal.authority_commit)).await;
    let before_rejection = agent_mode_footprint(&pool, realm_id).await;
    let error = fixture_commit_step(&pool, rejected).await.unwrap_err();
    assert!(error.to_string().contains("forbids joining"), "{error}");
    assert_eq!(
        agent_mode_footprint(&pool, realm_id).await,
        before_rejection
    );
    let stale =
        ordinary_realm::source_request(&pool, make_policy(&removal.authority_commit, None, true))
            .await;
    assert!(fixture_commit_step(&pool, stale).await.is_err());
    assert_eq!(
        agent_mode_footprint(&pool, realm_id).await,
        before_rejection
    );
    let exception = ordinary_realm::source_request(
        &pool,
        make_policy(&removal.authority_commit, Some(revision), true),
    )
    .await;
    fixture_commit_step(&pool, exception.clone()).await.unwrap();
    let rejoin =
        ordinary_realm::source_request(&pool, make_rejoin(&exception.authority_commit)).await;
    fixture_commit_step(&pool, rejoin).await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct ResultRow {
        #[diesel(sql_type = Bool)]
        correct: bool,
    }
    let mut conn = pool.get().await.unwrap();
    let result = diesel::sql_query(
        "SELECT EXISTS(SELECT 1 FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND membership='join') \
         AND NOT EXISTS(SELECT 1 FROM member_state_current_states WHERE realm_id=$1 AND member_id=$3) \
         AND NOT EXISTS(SELECT 1 FROM capability_grant_current_states WHERE realm_id=$1) AS correct",
    )
    .bind::<Text, _>(parent.event.require_realm_id().expect("Realm fixture").as_str())
    .bind::<Text, _>(arkret_wire::ActorId::account(agent).to_string())
    .bind::<Text, _>(arkret_wire::ActorId::account(outsider).to_string())
    .get_result::<ResultRow>(&mut *conn)
    .await
    .unwrap();
    assert!(result.correct);
}

pub(super) async fn case_administrator_can_remove_agent_without_controller_join_binding() {
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl;

    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let principal = accepted_controller(&pool, station.did.clone()).await;
    let controller = &principal.history.account;
    let realm = ordinary_realm::bootstrap_unit_for_account(
        "administrator-agent-removal",
        controller,
        &station.did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let (agent, genesis, _) = provision_owned_agent(&pool, &principal).await;
    let join = ordinary_realm::next_request(
        parent,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":parent.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),
            "membership":"join","agent_controller_binding":{
                "controller_account_id":controller,
                "controller_membership_generation_event_id":parent.event.event_id}}),
        genesis.commit.committed_at.max(parent.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let join = ordinary_realm::source_request(&pool, join).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(join.clone()).await.unwrap();
    let outsider = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        station.did.clone(),
        "agent-removal-outsider",
    )
    .await;
    let outsider_join = ordinary_realm::next_request_for_actor(
        &join.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(outsider.clone()),
        serde_json::json!({"realm_id":join.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(outsider.clone()),"membership":"join"}),
        join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let outsider_join = ordinary_realm::source_request(&pool, outsider_join).await;
    uow.commit_event(outsider_join.clone()).await.unwrap();
    let unauthorized_leave = ordinary_realm::next_request_for_actor(
        &outsider_join.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(outsider),
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"}),
        outsider_join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let unauthorized_leave = ordinary_realm::source_request(&pool, unauthorized_leave).await;
    let error = uow.commit_event(unauthorized_leave).await.unwrap_err();
    assert!(error.to_string().contains("capability_denied"));
    let leave = ordinary_realm::next_request(
        &outsider_join.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"}),
        outsider_join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let leave = ordinary_realm::source_request(&pool, leave).await;
    uow.commit_event(leave).await.unwrap();

    #[derive(diesel::QueryableByName)]
    struct MembershipRow {
        #[diesel(sql_type = Text)]
        membership: String,
    }
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT membership FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2",
    )
    .bind::<Text, _>(
        parent
            .event
            .require_realm_id()
            .expect("Realm fixture")
            .as_str(),
    )
    .bind::<Text, _>(arkret_wire::ActorId::account(agent).to_string())
    .get_result::<MembershipRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(row.membership, "leave");
}

pub(super) async fn case_encrypted_agent_join_rechecks_claimability_and_writes_nothing_on_refusal()
{
    use coland_storage::{AgentControlAdmissionWrite, MlsKeyPackageStore};
    use diesel::sql_types::{BigInt, Text};
    use diesel_async::RunQueryDsl;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    let principal = accepted_controller(&pool, station_did.clone()).await;
    let controller = &principal.history.account;
    let realm = ordinary_realm::bootstrap_unit_with_history_for_account(
        "agent-mls-join",
        "invite",
        "since_join",
        controller,
        &station_did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let realm_id = &parent.event.require_realm_id().expect("Realm fixture");
    let (agent, genesis, _) = provision_owned_agent(&pool, &principal).await;
    let original_genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.event.payload).unwrap()).unwrap();
    let agent_did = original_genesis.object.initial_resolution.unwrap().did;
    let delegation = genesis.event.event_id.to_string();
    // The controller history is intentionally historical. Authorize this
    // runtime at the live Realm cut so its seven-day lease covers admission.
    let issued = genesis.commit.committed_at.max(parent.commit.committed_at);
    let offset = issued.as_second() - genesis.commit.committed_at.as_second() + 1;
    let key_event = sidecar_agent::agent_control_event(
        &principal.history,
        &agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        &delegation,
        sidecar_agent::runtime_key_authorization(
            &agent_did,
            controller,
            &genesis.commit.commit_id,
            issued,
        ),
        issued,
    );
    let key_commit =
        sidecar_agent::station_successor(&genesis.commit, &key_event, &station_did, offset);
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    historical_control_source::admit_control(
        &profiles,
        &pool,
        AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: genesis.expected_authority.clone(),
                event: key_event.clone(),
                commit: key_commit.clone(),
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: key_commit.committed_at,
            agent_runtime_key_claim: Some(sidecar_agent::first_runtime_key_claim(
                &agent,
                controller,
                &genesis.event.require_realm_id().unwrap(),
                issued,
            )),
        },
    )
    .await
    .unwrap();

    let at = key_commit.committed_at.max(parent.commit.committed_at)
        + jiff::SignedDuration::from_millis(1);
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let binding =
        arkret_models_crypto::MlsGovernanceBindingPayload::realm(realm_id.clone(), None, 0, 0, 0)
            .unwrap();
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        arkret_wire::ActorId::account(controller.clone()),
        principal.history.founding_device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(principal.history.founding_endpoint())
    .unwrap();
    let founding_group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = founding_group.public_group_state_bytes().unwrap();
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        founding_group.group_id().as_str(),
        0,
    )
    .unwrap();
    let mut group = ordinary_realm::next_request(
        parent,
        EventKind::MlsGenesis,
        &controller.principal_id,
        serde_json::json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref":arkret_wire::BlobRef::from_bytes(&info),
            "ratchet_tree_ref":arkret_wire::BlobRef::from_bytes(&tree),
            "creator_leaf_authority":{
                "leaf_signature_key_base64url":arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed).verifying_key().as_bytes()),
                "endpoint":{"kind":"device","device_id":principal.history.founding_device_id},
                "authorization_event_id":principal.unit.transactions[1].event.event_id
            },
            "governance_binding":binding,

        }),
        at,
    );
    group.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: group.authority_commit.event.scope_ref.clone(),
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: std::collections::BTreeSet::from([arkret_wire::ActorId::account(
            controller.clone(),
        )]),
        consumed_proposals: Vec::new(),
        public_blobs: [info.as_slice(), tree.as_slice()]
            .into_iter()
            .map(|bytes| coland_storage::MlsPublicBlob {
                blob_ref: arkret_wire::BlobRef::from_bytes(bytes),
                bytes: bytes.to_vec(),
            })
            .collect(),
    });
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let group = ordinary_realm::source_request(&pool, group).await;
    uow.commit_event(group.clone()).await.unwrap();
    let join = ordinary_realm::next_request(
        &group.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({
            "realm_id":group.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
            "agent_controller_binding":{"controller_account_id":controller,
                "controller_membership_generation_event_id":parent.event.event_id}
        }),
        at,
    );
    let join = ordinary_realm::source_request(&pool, join).await;
    #[derive(diesel::QueryableByName, Debug, PartialEq)]
    struct Footprint {
        #[diesel(sql_type=BigInt)]
        events: i64,
        #[diesel(sql_type=BigInt)]
        commits: i64,
        #[diesel(sql_type=BigInt)]
        members: i64,
        #[diesel(sql_type=BigInt)]
        revision: i64,
        #[diesel(sql_type=BigInt)]
        covered: i64,
        #[diesel(sql_type=BigInt)]
        epoch: i64,
    }
    async fn footprint(
        pool: &coland_storage_postgres::PgPool,
        realm: &arkret_wire::RealmId,
    ) -> Footprint {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("SELECT (SELECT COUNT(*) FROM canonical_events) AS events, \
            (SELECT COUNT(*) FROM stream_commits) AS commits, \
            (SELECT COUNT(*) FROM member_state_current_states) AS members, \
            (SELECT (value->>'current_key_access_revision')::bigint FROM mls_group_current_states WHERE realm_id=$1) AS revision, \
            (SELECT (value->>'covered_key_access_revision')::bigint FROM mls_group_current_states WHERE realm_id=$1) AS covered, \
            (SELECT (value->>'epoch')::bigint FROM mls_group_current_states WHERE realm_id=$1) AS epoch")
            .bind::<Text,_>(realm.as_str()).get_result(&mut *conn).await.unwrap()
    }
    let before = footprint(&pool, realm_id).await;
    assert!(
        uow.commit_event(join.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("claimable membership KeyPackage")
    );
    assert_eq!(footprint(&pool, realm_id).await, before);
    #[derive(diesel::QueryableByName)]
    struct Account {
        #[diesel(sql_type=BigInt)]
        pk: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let _owner =
        diesel::sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2) ON CONFLICT(principal_id,station_id) DO UPDATE SET principal_id=EXCLUDED.principal_id RETURNING pk")
            .bind::<Text, _>(controller.principal_id.as_str())
            .bind::<Text, _>(controller.station_id.as_str())
            .get_result::<Account>(&mut *conn)
            .await
            .unwrap()
            .pk;
    drop(conn);
    let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };
    let actor = arkret_wire::ActorId::account(agent.clone());
    let method = arkret_wire::DidUrl::new(format!("{agent_did}#runtime-1")).unwrap();
    let identity = arkret_mls::ArkretMlsIdentity::new_agent(
        actor.clone(),
        method.clone(),
        key_event.event_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
            controller,
            &key_event.event_id,
            at,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let package = identity.key_package_record().unwrap();
    let package = coland_storage::MlsKeyPackageRow {
        id: package.keypackage_id.clone(),
        keypackage_ref: package.keypackage_ref.to_string(),
        keypackage_digest: package.keypackage_ref.to_string(),
        owner_actor_id: arkret_wire::ActorId::account(controller.clone()),
        effective_scope: None,
        actor_id: agent.principal_id.to_string(),
        device_id: None,
        endpoint_verification_method: Some(method.to_string()),
        key_package_bytes: arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
        capabilities: package.capabilities.clone(),
        capabilities_digest: arkret_canonical::canonical_sha256(&package.capabilities).unwrap(),
        last_resort: false,
        last_resort_realm_id: None,
        lifetime_not_before: at.as_second() - 1,
        lifetime_not_after: at.as_second() + 3600,
        claimed_by_mls_group_id: None,
        device_authorize_event_id: None,
        agent_key_authorize_event_id: Some(key_event.event_id.to_string()),
        claimed_at: None,
        claim_expires_at_unix_ms: None,
        consumed_at: None,
        created_at: at.as_second(),
    };
    packages.put(&package).await.unwrap();
    let mut mutations = vec![
        "lifetime_not_after=0",
        "claimed_by_mls_group_id='already-claimed',claimed_at=1,claim_expires_at_unix_ms=2",
        "capabilities='[]'::jsonb",
        "actor_id='ak:did_core:web:foreign-agent.example'",
        "agent_key_authorize_event_id=(SELECT id FROM canonical_events WHERE kind='ak.realm.create' ORDER BY pk LIMIT 1)",
        "endpoint_verification_method='did:web:wrong-agent.example#runtime-1'",
    ].into_iter().map(str::to_owned).collect::<Vec<_>>();
    mutations.push(format!(
        "owner_actor_id='{}'::jsonb",
        serde_json::to_string(&arkret_wire::ActorId::account(agent.clone()))
            .unwrap()
            .replace('\'', "''")
    ));
    for mutation in mutations {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(format!(
            "UPDATE mls_key_packages SET {mutation} WHERE id=$1"
        ))
        .bind::<Text, _>(&package.id)
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        let before = footprint(&pool, realm_id).await;
        assert!(
            uow.commit_event(join.clone()).await.is_err(),
            "mutation {mutation}"
        );
        assert_eq!(
            footprint(&pool, realm_id).await,
            before,
            "mutation {mutation}"
        );
        let mut conn = pool.get().await.unwrap();
        // Keep the published endpoint's signature history attached to the same row.
        use diesel::sql_types::{Binary, Jsonb};
        let restored = diesel::sql_query(
            "UPDATE mls_key_packages SET lifetime_not_after=$2, claimed_by_mls_group_id=NULL,
             claimed_at=NULL, claim_expires_at_unix_ms=NULL, capabilities=$3, actor_id=$4,
             agent_key_authorize_event_id=$5, endpoint_verification_method=$6,
             owner_actor_id=$7 WHERE id=$1",
        )
        .bind::<Text, _>(&package.id)
        .bind::<BigInt, _>(package.lifetime_not_after)
        .bind::<Jsonb, _>(serde_json::json!(package.capabilities))
        .bind::<Text, _>(&package.actor_id)
        .bind::<Binary, _>(key_event.event_id.token_bytes().to_vec())
        .bind::<Text, _>(method.as_str())
        .bind::<Jsonb, _>(serde_json::json!(package.owner_actor_id))
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(restored, 1);
    }
    let mut stale_payload = serde_json::to_value(&join.authority_commit.event.payload).unwrap();
    // A valid current KeyPackage does not revive an old controller generation.
    stale_payload["agent_controller_binding"]["controller_membership_generation_event_id"] =
        serde_json::to_value(key_event.event_id.clone()).unwrap();
    let stale = ordinary_realm::next_request(
        &group.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        stale_payload,
        at,
    );
    let stale = ordinary_realm::source_request(&pool, stale).await;
    let before = footprint(&pool, realm_id).await;
    assert!(uow.commit_event(stale).await.is_err());
    assert_eq!(footprint(&pool, realm_id).await, before);
    uow.commit_event(join.clone()).await.unwrap();
    let after = footprint(&pool, realm_id).await;
    assert_eq!(after.events, before.events + 1);
    assert_eq!(after.commits, before.commits + 1);
    assert_eq!(after.members, before.members + 1);
    // An ordinary join admits the membership but cannot revoke or install a leaf.
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.covered, before.covered);
    assert_eq!(after.epoch, before.epoch);
}

use super::*;

pub(super) async fn case_sidecar_cut_requires_exact_controller_and_survives_source_project_leave() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    let principal = accepted_controller(&pool, station_did.clone()).await;
    let controller = principal.history.account.clone();
    let founder = accepted_controller(&pool, station_did.clone()).await;
    let realm = ordinary_realm::bootstrap_unit_for_account(
        "sidecar-participant-cut",
        &founder.history.account,
        &station_did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let last = realm.transactions.last().unwrap();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let join = ordinary_realm::next_request(
        last,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":last.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"join"}),
        last.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let join = Box::pin(ordinary_realm::source_request(&pool, join)).await;
    uow.commit_event(join.clone()).await.unwrap();
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool,
        &join.authority_commit,
        &founder.history.account,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &project_strand.authority_commit,
        &controller,
    ))
    .await;
    Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    let cut = read(&pool, realm_id, &sidecar, &controller)
        .await
        .unwrap()
        .unwrap();
    assert!(cut.desired_agents.is_empty());
    assert_eq!(cut.visible_stream_heads.len(), 1);
    assert_eq!(
        cut.visible_stream_heads[0].commit_id,
        project_strand.authority_commit.commit.commit_id
    );
    assert_eq!(
        cut.participant_authority_digest,
        arkret_models_collaboration::sidecar::sidecar_participant_authority_digest(
            &arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
            realm_id,
            &controller,
            &join.authority_commit.event.event_id,
            &[]
        )
        .unwrap()
    );
    let (device_cut, effective, group, ready) = store
        .sidecar_access_cut(
            realm_id,
            &sidecar,
            &controller,
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .expect("the original owner's device has a private Sidecar view at H");
    assert_eq!(device_cut, cut);
    assert_eq!(device_cut.realm_id, sidecar);
    assert_eq!(device_cut.source_realm_id, *realm_id);
    assert_eq!(device_cut.controller_account_id, controller);
    assert!(effective.is_empty());
    assert!(group.is_none());
    assert!(!ready);
    let project_snapshot = store
        .realm_state_snapshot_material_for_account(realm_id, &controller)
        .await
        .unwrap()
        .expect("a joined controller can read the source project");
    assert_eq!(
        project_snapshot.visible_stream_heads,
        cut.visible_stream_heads
    );
    assert!(project_snapshot.current_state_entries.iter().all(|row| {
        !matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Sidecar { realm_id }
                    | arkret_wire::CurrentSelector::SidecarContext { realm_id, .. }
                    | arkret_wire::CurrentSelector::SidecarExchangeControls { realm_id, .. },
                ..
            } if realm_id == &sidecar
        )
    }));
    let another_station = AccountId::new(
        controller.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:foreign-controller.example").unwrap(),
    );
    assert!(matches!(
        read(&pool, realm_id, &sidecar, &another_station).await,
        Err(coland_storage::PersistenceError::Conflict(reason))
            if reason.starts_with("temporarily_unavailable:")
    ));
    assert!(
        read(&pool, realm_id, &sidecar, &founder.history.account)
            .await
            .unwrap()
            .is_none()
    );
    let unknown = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [113; 32],
    ));
    assert!(
        read(&pool, realm_id, &unknown, &controller)
            .await
            .unwrap()
            .is_none()
    );
    let leave = ordinary_realm::next_request(
        &project_strand.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),
            "membership":"leave","reason":"Sidecar authority current matrix"}),
        create.authority_commit.commit.committed_at,
    );
    let leave = ordinary_realm::source_request(&pool, leave).await;
    uow.commit_event(leave).await.unwrap();
    assert!(
        read(
            &pool,
            &last.event.require_realm_id().expect("Realm fixture"),
            &sidecar,
            &controller
        )
        .await
        .unwrap()
        .is_none()
    );
}

pub(super) async fn case_sidecar_eligibility_tracks_project_membership_generation() {
    use coland_storage::AgentControlAdmissionWrite;
    let fixture = fixture_step(boxed_owned_consumer_fixture(0)).await;
    let pool = fixture.pool.clone();
    let station_did = &fixture.station.did;
    let principal = &fixture.controller;
    let controller = &principal.history.account;
    let parent = &fixture.controller_join;
    let project = &parent.event.require_realm_id().expect("Realm fixture");
    let (agent, genesis, provision_ref) = Box::pin(provision_owned_agent(&pool, principal)).await;
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool,
        parent,
        &fixture.founder,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &project_strand.authority_commit,
        controller,
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    assert_eq!(realm_id, project);
    assert_ne!(
        &principal.unit.transactions[0]
            .event
            .require_realm_id()
            .unwrap(),
        project
    );
    let no_key = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(no_key.desired_agents.is_empty());
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&provision_ref)
            .await
            .unwrap()
            .is_some()
    );
    let original_genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.event.payload).unwrap()).unwrap();
    let agent_did = original_genesis.object.initial_resolution.unwrap().did;
    let delegation = genesis.event.event_id.to_string();
    let key_at = create
        .authority_commit
        .commit
        .committed_at
        .max(genesis.commit.committed_at);
    let key_event = sidecar_agent::agent_control_event(
        &principal.history,
        &agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        &delegation,
        sidecar_agent::runtime_key_authorization(
            &agent_did,
            controller,
            &genesis.commit.commit_id,
            key_at,
        ),
        key_at,
    );
    let key_commit = sidecar_agent::station_successor(
        &genesis.commit,
        &key_event,
        station_did,
        (key_at - genesis.commit.committed_at).as_secs() + 1,
    );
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
                key_at,
            )),
        },
    )
    .await
    .unwrap();
    // Both admissions must preserve the original provision and full Human
    // controller. Their different authorization refs belong to the signatures.
    {
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct Witness {
            #[diesel(sql_type = diesel::sql_types::Jsonb)]
            source: serde_json::Value,
        }
        let mut conn = pool.get().await.unwrap();
        for (accepted, kind) in [
            (&genesis.commit, "agent_pcr_genesis"),
            (&key_commit, "agent_pcr_controller"),
        ] {
            let source = diesel::sql_query("SELECT self_admission_provenance AS source FROM producer_signer_keys WHERE commit_id=$1 AND self_admission_kind=$2")
                .bind::<diesel::sql_types::Text,_>(accepted.commit_id.as_str())
                .bind::<diesel::sql_types::Text,_>(kind)
                .get_result::<Witness>(&mut *conn).await.unwrap().source;
            assert_eq!(source["controller_account"], serde_json::json!(controller));
            assert_eq!(
                source["provision_ref"]["event_id"],
                serde_json::json!(provision_ref)
            );
        }
        assert_eq!(
            genesis.event.authorization_ref.as_deref(),
            Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
        );
        assert_eq!(
            key_event.authorization_ref.as_deref(),
            Some(genesis.event.event_id.as_str())
        );
    }
    let not_joined = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(not_joined.desired_agents.is_empty());
    assert_eq!(
        not_joined.participant_authority_digest,
        no_key.participant_authority_digest
    );
    let join = ordinary_realm::next_request(
        &project_strand.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":project_strand.authority_commit.event.require_realm_id().unwrap(),"member_actor_id": arkret_wire::ActorId::account(agent.clone()), "membership":"join",
            "agent_controller_binding": {"controller_account_id":controller,
                "controller_membership_generation_event_id":parent.event.event_id}}),
        key_commit.committed_at.max(parent.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let join = ordinary_realm::source_request(&pool, join).await;
    uow.commit_event(join.clone()).await.unwrap();
    let joined = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        joined
            .desired_agents
            .iter()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>(),
        vec![&agent]
    );
    assert_eq!(
        joined.participant_authority_digest,
        arkret_models_collaboration::sidecar::sidecar_participant_authority_digest(
            &arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
            realm_id,
            controller,
            &parent.event.event_id,
            &[
                arkret_models_collaboration::sidecar::SidecarParticipantAuthorityAgent {
                    agent_account_id: agent.clone(),
                    agent_join_event_ref: join.authority_commit.event.event_id.clone(),
                    admission_generation: 1,
                }
            ],
        )
        .unwrap()
    );
    assert_ne!(
        joined.participant_authority_digest,
        not_joined.participant_authority_digest
    );
    // The member read below samples the live clock at delivery.
    if let Ok(delay) = std::time::Duration::try_from(
        join.authority_commit.commit.committed_at - arkret_canonical::Timestamp::now(),
    ) {
        tokio::time::sleep(delay).await;
    }
    let member_reader = PgAuthorityCommitStore { pool: pool.clone() };
    let grant_reader =
        coland_storage_postgres::PgCapabilityGrantCurrentStateStore { pool: pool.clone() };
    let authorization = coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
        &grant_reader,
        project,
        &arkret_wire::ActorId::account(agent.clone()),
        join.authority_commit.commit.committed_at,
    )
    .await
    .unwrap();
    assert_eq!(
        authorization
            .agent_ceiling
            .as_ref()
            .unwrap()
            .controller
            .actor
            .as_account_id(),
        Some(controller)
    );
    assert!(matches!(
        member_reader
            .committed_event_for_member(
                &join.authority_commit.event.event_id,
                &arkret_wire::ActorId::account(agent.clone()),
                &controller.station_id,
            )
            .await
            .unwrap(),
        coland_storage::MemberCommittedEventRead::Read(view)
            if matches!(*view, arkret_wire::CommittedEventView::Full(_))
    ));
    let controller_leave = ordinary_realm::next_request(
        &join.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"leave"}),
        join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let controller_leave = ordinary_realm::source_request(&pool, controller_leave).await;
    uow.commit_event(controller_leave.clone()).await.unwrap();
    assert!(
        coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
            &grant_reader,
            project,
            &arkret_wire::ActorId::account(agent.clone()),
            controller_leave.authority_commit.commit.committed_at,
        )
        .await
        .is_err()
    );
    // Project snapshot and discovery cannot retain membership-derived access after
    // the exact controller incarnation terminates, including after reopening.
    let reopened_reader = PgAuthorityCommitStore { pool: pool.clone() };
    assert!(
        reopened_reader
            .realm_state_snapshot_material_for_account(project, &agent)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .list_realm_streams_for_account(project, &agent, &controller.station_id)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .accepted_realm_reader(project, &arkret_wire::ActorId::account(agent.clone()))
            .await
            .is_err()
    );
    let read_error = member_reader
        .committed_event_for_member(
            &join.authority_commit.event.event_id,
            &arkret_wire::ActorId::account(agent.clone()),
            &controller.station_id,
        )
        .await
        .unwrap_err();
    assert!(
        read_error
            .to_string()
            .contains("controller binding is unavailable"),
        "{read_error}"
    );
    assert!(
        read(&pool, realm_id, &sidecar, controller)
            .await
            .unwrap()
            .is_none()
    );
    let controller_rejoin = ordinary_realm::next_request(
        &controller_leave.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":controller_leave.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"join"}),
        controller_leave.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    let controller_rejoin = ordinary_realm::source_request(&pool, controller_rejoin).await;
    uow.commit_event(controller_rejoin.clone()).await.unwrap();
    assert!(
        coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
            &grant_reader,
            project,
            &arkret_wire::ActorId::account(agent.clone()),
            controller_rejoin.authority_commit.commit.committed_at,
        )
        .await
        .is_err()
    );
    assert!(
        reopened_reader
            .realm_state_snapshot_material_for_account(project, &agent)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .list_realm_streams_for_account(project, &agent, &controller.station_id)
            .await
            .is_err()
    );
    let read_error = member_reader
        .committed_event_for_member(
            &join.authority_commit.event.event_id,
            &arkret_wire::ActorId::account(agent.clone()),
            &controller.station_id,
        )
        .await
        .unwrap_err();
    assert!(
        read_error
            .to_string()
            .contains("controller binding is unavailable"),
        "{read_error}"
    );
    let after_rejoin = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(after_rejoin.desired_agents.is_empty());
    assert_ne!(
        after_rejoin.participant_authority_digest,
        joined.participant_authority_digest
    );
    let leave = ordinary_realm::next_request_for_actor(
        &controller_rejoin.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(agent.clone()),
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"}),
        controller_rejoin.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    // The v1 ingress has no Agent cleanup carrier. An invalidated Agent
    // self-leave cannot rewrite canonical membership or revive its generation.
    let error = uow.commit_event(leave.clone()).await.unwrap_err();
    assert!(error.to_string().contains("unsupported_feature"));
    let left = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(left.desired_agents.is_empty());
    assert_eq!(
        left.participant_authority_digest,
        after_rejoin.participant_authority_digest
    );
    let fresh_join = ordinary_realm::next_request(
        &controller_rejoin.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":controller_rejoin.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
            "agent_controller_binding":{"controller_account_id":controller,
                "controller_membership_generation_event_id":controller_rejoin.authority_commit.event.event_id}}),
        controller_rejoin.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    // A new controller generation cannot turn the existing Agent join into
    // another join without an accepted canonical leave transition.
    let error = uow.commit_event(fresh_join.clone()).await.unwrap_err();
    assert!(error.to_string().contains("invalid_membership_transition"));
    assert_eq!(
        member_reader
            .held_stream_head_commit(&controller_rejoin.authority_commit.commit.stream_ref)
            .await
            .unwrap()
            .as_ref(),
        Some(&controller_rejoin.authority_commit.commit),
    );
    let fresh = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(fresh.desired_agents.is_empty());
    assert_eq!(
        fresh.participant_authority_digest,
        after_rejoin.participant_authority_digest
    );
}

pub(super) async fn case_pending_sidecar_handshake_reads_keep_content_private_and_reject_stale_authority()
 {
    boxed_pending_sidecar_handshake().await;
}

// Construct the large scenario outside the harness Future's poll frame.
fn boxed_pending_sidecar_handshake() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(|| pending_sidecar_handshake::run(PendingHandshakeChecks::Full))
}

// Construct the large scenario outside the harness Future's poll frame.
pub(super) fn boxed_consumed_sidecar_agent() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(|| consumed_sidecar_agent_scenario(None, AgentScenario::Consume))
}

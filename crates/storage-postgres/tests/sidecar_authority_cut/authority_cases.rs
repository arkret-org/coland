use super::*;

fn sibling_request(
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
    group: &arkret_wire::MlsGroupValue,
    token: u8,
) -> arkret_models_crypto::KeyPackagesClaimRequestBody {
    use arkret_models_crypto::KeyOperationSignature;
    let scope = &group.effective_scope;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let controller = &principal.history.account;
    let requester_method = principal.history.device_verification_method.clone();
    let requester_authorize = principal
        .history
        .events
        .iter()
        .find(|event| event.kind == EventKind::DeviceAuthorize)
        .unwrap()
        .event_id
        .clone();
    let mut claim_command = arkret_models_crypto::KeyPackagesClaimRequestBody {
        sidecar_device_allocation: Some(Box::new(arkret_models_crypto::SidecarDeviceAllocation {
            device_generation: 1,
            device_authorize_event_id: target.authorization.authorization_ref.event_id.clone(),
            genesis_event_id: group.genesis_event_ref.clone(),
            base_group_state_event_id: group.current_mls_commit_event_ref.clone(),
            epoch: group.epoch,
            permission_commit_id: None,
        })),
        leaf_allocation: None,
        target_membership_commit_id: None,
        claim_request_token: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            [token; 32],
        ))
        .unwrap(),
        target_account_id: Some(controller.clone()),
        target_actor_id: None,
        requester_account_id: Some(controller.clone()),
        requester_actor_id: None,
        intended_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id().unwrap(),
        claim_purpose: arkret_models_crypto::PeerKeyPackageClaimPurpose::RealmMembership,
        required_capabilities: vec![arkret_wire::NonEmptyString::new("ak.content.v1").unwrap()],
        expires_at: now + jiff::SignedDuration::from_mins(4),
        target_device_ids: vec![
            arkret_wire::DeviceId::new(target.authorization.device_id.clone()).unwrap(),
        ],
        target_keypackage_ref: None,
        target_agent_account_id: None,
        target_agent_verification_method: None,
        target_agent_key_authorize_event_id: None,
        timeout_ms: None,
        strand_id: None,
        pair_key: None,
        last_resort_allowed: None,
        service_binding: arkret_models_crypto::KeyPackagesClaimServiceBinding {
            source_id: controller.station_id.clone(),
            destination_id: controller.station_id.clone(),
        },
        requester_authorization:
            arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device {
                verification_method: requester_method.clone(),
                requester_device_id: principal.history.founding_device_id.clone(),
                device_authorize_event_id: requester_authorize,
                signed_at: now,
                signature: KeyOperationSignature {
                    kid: arkret_wire::NonEmptyString::new(requester_method.to_string()).unwrap(),
                    signature_algorithm: None,
                    signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
                },
            },
    };
    let claim_bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &claim_command.unsigned_request(),
        &claim_command.service_binding,
        &claim_command.requester_authorization,
    )
    .unwrap();
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut claim_command.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &principal.history.founding_device_signing_seed,
        requester_method.as_str(),
        &claim_bytes,
    )
    .unwrap();
    claim_command.validate_shape().unwrap();
    claim_command
}

async fn exercise_slot(
    pool: &coland_storage_postgres::PgPool,
    station: &historical_control_source::HistoricalControlStation,
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
    group: &arkret_wire::MlsGroupValue,
    original: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) {
    use coland_storage::{MlsKeyPackageStore, PeerKeyPackageClaimAttemptResult as Outcome};
    let controller = &principal.history.account;
    let authorization = &target.authorization.authorization_ref.event_id;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        arkret_wire::ActorId::account(controller.clone()),
        original.target_device_ids[0].clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&target.signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &PgPersistenceStore::new(pool.clone()),
            controller,
            authorization,
            now,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };
    let other = sibling_request(principal, target, group, 30);
    for (i, command) in [original, &other].into_iter().enumerate() {
        let package = identity.key_package_record().unwrap();
        packages
            .put(&coland_storage::MlsKeyPackageRow {
                id: package.keypackage_id.clone(),
                keypackage_ref: package.keypackage_ref.to_string(),
                keypackage_digest: package.keypackage_ref.to_string(),
                owner_actor_id: arkret_wire::ActorId::account(controller.clone()),
                effective_scope: None,
                actor_id: controller.principal_id.to_string(),
                device_id: Some(target.authorization.device_id.clone()),
                endpoint_verification_method: None,
                key_package_bytes: arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
                capabilities: package.capabilities.clone(),
                capabilities_digest: arkret_canonical::canonical_sha256(&package.capabilities)
                    .unwrap(),
                last_resort: false,
                last_resort_realm_id: None,
                lifetime_not_before: now.as_second() - 1,
                lifetime_not_after: now.as_second() + 3600,
                claimed_by_mls_group_id: None,
                device_authorize_event_id: Some(authorization.to_string()),
                agent_key_authorize_event_id: None,
                claimed_at: None,
                claim_expires_at_unix_ms: None,
                consumed_at: None,
                created_at: now.as_second(),
            })
            .await
            .unwrap();
        let claim_id = arkret_wire::KeypackageClaimId::new(format!(
            "ak:keypackage_claim:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap();

        let outcome = sidecar_readiness::claim_outcome(
            &station.did,
            &package,
            &claim_id,
            &command.claim_request_token,
            controller,
            controller,
            &target.verification_method,
            authorization,
            &command.intended_scope,
            now,
            Some(command),
        );
        let (ledger, admission) = welcome_queue::claim_inputs(
            &packages,
            station,
            &package,
            command.clone(),
            &outcome,
            now,
        )
        .await;
        let attempt = || coland_storage::PeerKeyPackageClaimAttempt {
            welcome_queue_capacity: 10000,
            admission: Some(admission.clone()),
            applet_device_scope_guard: None,
            keypackage_id: &package.keypackage_id,
            mls_group_id: command.mls_group_id.as_str(),
            device_authorize_event_id: Some(authorization.as_str()),
            agent_key_authorize_event_id: None,
            device_revocation_gate: Some(target.authorization.clone()),
            claimed_at_unix_ms: now.as_millisecond(),
            claim_expires_at_unix_ms: command.expires_at.as_millisecond(),
            ledger: &ledger,
        };
        let result = packages.try_claim_peer(attempt()).await;
        if i == 0 {
            let Outcome::Claimed(_, accepted) = result.unwrap() else {
                panic!("fresh sibling claim was not allocated")
            };
            let Outcome::Existing(replay) = packages.try_claim_peer(attempt()).await.unwrap()
            else {
                panic!("lost reply was not replayed")
            };
            assert_eq!(replay.request_digest, accepted.request_digest);
            assert_eq!(replay.outcome, accepted.outcome);
        } else {
            let error = result
                .err()
                .expect("a second token must not consume the same slot");
            assert!(error.to_string().contains("capability_denied"), "{error}");
            let row = packages.get(&package.keypackage_id).await.unwrap().unwrap();
            assert!(row.claimed_by_mls_group_id.is_none());
            assert!(row.claimed_at.is_none());
        }
    }
}

pub(super) async fn case_sidecar_cut_requires_exact_controller_and_survives_source_project_leave() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    // The sibling capability is valid for 90 days from the PCR's last Commit.
    // Use a live PCR for this case rather than the historical signing fixture.
    let created_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_hours(1),
    );
    let principal = register_controller(
        &pool,
        pcr_genesis::PcrGenesisFixture::new_with(
            station_did.clone(),
            device_authorization_history::DeviceHistoryFixtureOptions {
                local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
                founding_not_before: created_at,
                created_at,
                ..Default::default()
            },
        ),
    )
    .await;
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
        cut.controller_join_event_ref,
        join.authority_commit.event.event_id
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
    assert!(group.is_some());
    assert!(ready);
    // A newly authorized sibling has no leaf and cannot use current group
    // traffic until its own explicit allocation, Add, and signed consume.
    let persistence = PgPersistenceStore::new(pool.clone());
    let mut principal = principal;
    let target = fixture_future(|| principal.admit_accepted_device(&persistence, [113; 32]))
        .await
        .unwrap();
    let original = sibling_request(&principal, &target, group.as_ref().unwrap(), 29);
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(true)
    );
    let (_, _, _, target_ready) = store
        .sidecar_access_cut(
            realm_id,
            &sidecar,
            &controller,
            &original.target_device_ids[0],
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!target_ready);
    let mut missing = original.clone();
    missing.sidecar_device_allocation = None;
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&missing)
            .await
            .unwrap(),
        Some(false)
    );
    let alternate = principal.history.events[1].event_id.clone();
    for key in [
        "device_generation",
        "device_authorize_event_id",
        "epoch",
        "genesis_event_id",
        "base_group_state_event_id",
        "permission_commit_id",
    ] {
        let mut changed = original.clone();
        let a = changed.sidecar_device_allocation.as_mut().unwrap();
        match key {
            "device_generation" => a.device_generation += 1,
            "device_authorize_event_id" => a.device_authorize_event_id = alternate.clone(),
            "epoch" => a.epoch += 1,
            "genesis_event_id" => a.genesis_event_id = alternate.clone(),
            "base_group_state_event_id" => a.base_group_state_event_id = alternate.clone(),
            _ => a.permission_commit_id = Some(join.authority_commit.commit.commit_id.clone()),
        }
        changed.validate_shape().unwrap();
        assert_eq!(
            store
                .personal_keypackage_claim_allowed(&changed)
                .await
                .unwrap(),
            Some(false),
            "{key}"
        );
    }
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(true)
    );
    fixture_future(|| {
        exercise_slot(
            &pool,
            &historical_station,
            &principal,
            &target,
            group.as_ref().unwrap(),
            &original,
        )
    })
    .await;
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
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(false)
    );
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
    assert_eq!(not_joined.desired_agents, no_key.desired_agents);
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
        joined.desired_agents[0].agent_join_event_ref,
        join.authority_commit.event.event_id
    );
    assert_eq!(joined.desired_agents[0].admission_generation, 1);
    assert_ne!(joined.desired_agents, not_joined.desired_agents);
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
    assert_ne!(after_rejoin.desired_agents, joined.desired_agents);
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
    assert_eq!(left.desired_agents, after_rejoin.desired_agents);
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
    assert_eq!(fresh.desired_agents, after_rejoin.desired_agents);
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

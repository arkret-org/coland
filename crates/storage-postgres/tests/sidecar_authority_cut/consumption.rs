use super::*;
mod private_write;

pub(super) async fn consumed_sidecar_agent_scenario(
    future_case: Option<OwnedWelcomeCase>,
    scenario: AgentScenario,
) {
    use coland_storage::AgentControlAdmissionWrite;
    let private_writer = matches!(
        scenario,
        AgentScenario::PrivateWrite | AgentScenario::NativePrivateWrite
    );
    eprintln!("[2135-stage] consumed_scenario_poll_started=1");
    let (database, resolution, principal, create, initial_main, source_strand, agent_did, agent, genesis,
        key_event, key_commit, join, project_parent, station_did, historical_station, content_scope) = fixture_step(fixture_future(move || async move {
        let database = TestDatabase::lease().await;
        let pool = database.pool();
        let station_public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&[83; 32]).verifying_key().as_bytes(),
        );
        let historical_station = if future_case.is_some() {
            historical_control_source::HistoricalControlStation::new_with_assertion_keys(
                "sidecar-owned-welcome", [83; 32], &[("station-signing", &station_public)],
            )
        } else {
            historical_control_source::HistoricalControlStation::new(
                "sidecar-consumed-control", [83; 32],
            )
        };
        let resolution = historical_station.history.clone();
        let station_did = historical_station.did.clone();
        let principal = std::sync::Arc::new(fixture_future(|| accepted_controller(&pool, station_did.clone())).await);
        let controller = &principal.history.account;
        let realm = ordinary_realm::bootstrap_unit_for_account(
            "sidecar-agent-matrix",
            controller,
            &station_did,
        );
        let realm = fixture_future(|| ordinary_realm::source_bootstrap(&pool, realm)).await;
        fixture_bootstrap_step(&pool, &realm, realm.transactions[0].commit.committed_at)
            .await
            .unwrap();
        let parent = realm.transactions.last().unwrap();
        let project_strand=Box::pin(ordinary_realm::sidecar_project_strand(&pool,parent,controller)).await;
        let source_strand=arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
        let mut create=Box::pin(ordinary_realm::sourced_private_create(&pool,&project_strand.authority_commit,controller)).await;
        create.authority_commit.commit.signature.verification_method =
            arkret_wire::DidUrl::new(format!("{station_did}#authority")).unwrap();
        ordinary_realm::seal_final_commit(&mut create.authority_commit.commit);
        create.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
            principal.admit_founding_device(&PgPersistenceStore::new(pool.clone())).await.unwrap(),
        ));

        let initial_main=Box::pin(ordinary_realm::ensure_private_unit(&pool,&create,&source_strand)).await;
        let realm_id = &ordinary_realm::source_realm(&create);
        let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
        let content_scope = Some({
            let mut scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
                serde_json::from_value(serde_json::json!({
                    "actions":[arkret_wire::ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
                        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
                        arkret_wire::ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
                        arkret_wire::CapabilityActionId::EventRead],
                    "resources":[{"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1},
                        {"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1},
                        {"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1},
                        {"kind":"realm","realm_id":realm_id}]
                })).unwrap();
            scope.actions = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(&scope.actions).unwrap();
            scope
        });
        let agent_did = owned_agent_birth_did();
        let (agent, genesis, provision_ref) = fixture_future(|| provision_owned_agent_binding_phase_at_head(
            &pool, &principal, agent_did.clone(), content_scope.as_ref(),
            &[102; 32],
        )).await;
        let no_key = read(&pool, realm_id, &sidecar, controller)
            .await
            .unwrap()
            .unwrap();
        assert!(no_key.desired_agents.is_empty());
        assert!(PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&provision_ref).await.unwrap().is_some());
        let delegation = genesis.event.event_id.to_string();
        let key_at = arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(2),
        ).max(genesis.commit.committed_at);
        let mut authorization = sidecar_agent::runtime_key_authorization(
            &agent_did, controller, &genesis.commit.commit_id, key_at,
        );
        if let Some(scope) = &content_scope {
            let mut key_scope = scope.clone();
            if private_writer {
                private_write::enable_reply(&mut key_scope);
            }
            authorization["agent_key_scope"] = serde_json::to_value(&key_scope).unwrap();
            authorization["audience"] = serde_json::json!([historical_station.core]);
        }
        let key_event = sidecar_agent::agent_control_event(
            &principal.history, &agent, &genesis.event.require_realm_id().expect("Realm fixture"), &delegation,
            authorization, key_at,
        );
        let key_commit = sidecar_agent::station_successor(&genesis.commit, &key_event, &station_did, (key_at - genesis.commit.committed_at).as_secs() + 1);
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
                    &genesis.event.require_realm_id().expect("Agent PCR"),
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
            assert_eq!(source["provision_ref"]["event_id"], serde_json::json!(provision_ref));
        }
        assert_eq!(genesis.event.authorization_ref.as_deref(), Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF));
        assert_eq!(key_event.authorization_ref.as_deref(), Some(genesis.event.event_id.as_str()));
    }
    let not_joined = read(&pool, realm_id, &sidecar, controller)
            .await
            .unwrap()
            .unwrap();
        assert!(not_joined.desired_agents.is_empty());
        assert_eq!(not_joined.desired_agents, no_key.desired_agents);
let join=project_agent_change(&pool,&project_strand.authority_commit,controller,&agent,Some(&parent.event.event_id),key_commit.committed_at).await;
        let project_parent = parent.clone();
        (database, resolution, principal, create, initial_main, source_strand, agent_did, agent, genesis,
            key_event, key_commit, join, project_parent, station_did, historical_station, content_scope)
    }))
        .await;
    eprintln!("[2135-stage] consumed_initial_setup_ready=1");

    let pool = database.pool();
    let controller = &principal.history.account;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    let initial_strand_id =
        arkret_wire::StrandId::from_event_id(&initial_main.main.authority_commit.event.event_id);
    let (head, mut group, mut tracker) = fixture_future(|| {
        pending_agent_handshake_reads(
            &pool,
            &principal,
            initial_main,
            &project_parent,
            &source_strand,
            &create.authority_commit.event.event_id,
            &agent,
            if matches!(scenario, AgentScenario::NativePrivateWrite) {
                PendingHandshakeChecks::NativeConversation
            } else {
                PendingHandshakeChecks::Full
            },
        )
    })
    .await;
    let completed = fixture_future(|| async {
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        use arkret_models_crypto::{
            KeyOperationSignature, KeyPackageConsumeReceipt, MlsGovernanceBindingPayload,
            RecipientMlsDurableReceipt,
        };
        use arkret_wire::{ActorId, ScopeRef};
        use diesel::sql_types::{BigInt, Jsonb, Text};
        use diesel_async::RunQueryDsl;
        use coland_storage::{MlsGroupCurrentStore, MlsKeyPackageStore};
        let scope = ScopeRef::Realm {
            realm_id: sidecar.clone(),
        };
        let cut = read(&pool, realm_id, &sidecar, controller)
            .await
            .unwrap()
            .unwrap();
        let groups = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() };
        let base = groups.current(&scope).await.unwrap().unwrap().value;
        let head = fixture_future(|| grant_welcome_permission(
            &pool, &head, &cut, &principal.history.founding_device_id, &base.genesis_event_ref,
        )).await;
        // The second admission starts from the actual accepted Add and the
        // same Agent runtime. Its original signed receipt stays in storage.
        let (mut head, mut cut, mut base) = (head, cut, base);
        let mut prior_add = None;
        loop {
        let solo_note = if matches!(scenario, AgentScenario::Resume) || prior_add.is_some() {
            let (resumed, note) = fixture_future(|| owner_only::remove_then_reauthorize(
                &pool, &principal, &head, &cut, &base, &mut group, &mut tracker,
            )).await;
            head = resumed;
            cut = read(&pool, realm_id, &sidecar, controller).await.unwrap().unwrap();
            base = groups.current(&scope).await.unwrap().unwrap().value;
            Some(note)
        } else {
            None
        };
        let actor = ActorId::account(agent.clone());
        let method = arkret_wire::DidUrl::new(format!("{agent_did}#runtime-1")).unwrap();
        let identity = arkret_mls::ArkretMlsIdentity::new_agent(
            actor.clone(),
            method.clone(),
            key_event.event_id.clone(),
            arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
                ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]),
            ),
        )
        .unwrap().with_endpoint_auth_bundle(coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(&coland_storage_postgres::PgPersistenceStore::new(pool.clone()),controller,&key_event.event_id,arkret_canonical::Timestamp::now()).await.unwrap()).unwrap();
        let mut package = identity.key_package_record().unwrap();
        let now =
            arkret_canonical::Timestamp::from_millisecond(arkret_canonical::Timestamp::now().as_millisecond()).ok().unwrap();
        #[derive(diesel::QueryableByName)]
        struct LocalAccount {
            #[diesel(sql_type=BigInt)]
            pk: i64,
        }
        let mut conn = pool.get().await.unwrap();
        let owner = diesel::sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2) ON CONFLICT(principal_id,station_id) DO UPDATE SET principal_id=EXCLUDED.principal_id RETURNING pk")
            .bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
            .get_result::<LocalAccount>(&mut conn).await.unwrap().pk;
        drop(conn);
        // Materialize the serving layer's local endpoint index from the same
        // accepted Agent PCR and runtime authorization used by the cut above.
        let mut record = coland_storage::AgentStore::get(
            &coland_storage_postgres::PgAgentStore { pool: pool.clone() }, agent.principal_id.as_str(),
        ).await.unwrap().unwrap();
        record.controller_account_pk = Some(coland_storage::AccountPk(owner));
        record.authorized_event_ref = Some(key_event.event_id.to_string());
        record.authorized_verification_method = Some(method.to_string());
        record.authorized_key_event = Some(key_event.clone());
        let evidence = arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
            agent.principal_id.clone(), method.clone(),
            serde_json::from_value(serde_json::json!({
                "kty":"OKP", "crv":"Ed25519", "x":arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[0x61;32]).verifying_key().as_bytes())
            })).unwrap(), key_commit.commit_id.clone(), key_commit.committed_at,
        ).unwrap();
        record.signer_resolution_evidence_ref = Some(evidence.signer_evidence_ref().unwrap());
        record.current_signer_evidence = Some(evidence);
        // Preserve the accepted key commitment when binding the local owner.
        let key = arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
            &key_event,
        ).unwrap();
        assert_eq!(
            record.authorized_public_key_digest.as_deref(),
            Some(key.public_key_digest.as_str()),
            "local owner indexing must retain the original runtime key digest",
        );

        coland_storage::AgentStore::put(
            &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
            record,
        )
        .await
        .unwrap();
        let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };
        packages
            .put(&coland_storage::MlsKeyPackageRow {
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
                lifetime_not_before: now.as_second() - 1,
                lifetime_not_after: now.as_second() + 3600,
                claimed_by_mls_group_id: None,
                device_authorize_event_id: None,
                agent_key_authorize_event_id: Some(key_event.event_id.to_string()),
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
        let request_id =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([if prior_add.is_some() { 40 } else { 39 }; 32])).unwrap();
        let (claim_outcome, ledger) = Box::pin(claim_owned_welcome_package(
            &packages, &historical_station, &principal, &agent, &key_event, &method, &package,
            &scope, &request_id, &claim_id, now,
        )).await;
        let group_id = scope.canonical_mls_group_id().unwrap();
        package.state = arkret_models_crypto::MlsKeyPackageState::Claimed;
        package.claim_id = Some(claim_id.to_string());
        let binding = MlsGovernanceBindingPayload::realm(
            sidecar.clone(),
            Some(base.current_mls_commit_event_ref.clone()),
            base.epoch,
            base.epoch + 1,
            0)
        .unwrap();
        let add = group
            .add_member_with_governance_binding(&package, &binding)
            .unwrap();
        let (add_info, add_tree) = group
            .pending_public_group_state_bytes(&add.commit, &binding).unwrap();
        let transition = tracker
            .process_public_handshake(&arkret_canonical::base64url_decode(&add.commit.commit).unwrap())
            .unwrap();
        let arkret_mls::MlsPublicHandshakeTransition::Commit {
            consumed_proposals, ..
        } = transition
        else {
            panic!("real Add required")
        };
        let event = device_authorization_history::sign_event(
            ordinary_realm::event_for_actor(
                EventKind::MlsCommit,
                scope.clone(),
                ActorId::account(controller.clone()),
                serde_json::to_value(
                    coland_test_support::mls_content::commit_payload(&group,
                        base.current_mls_commit_event_ref.clone(),
                        base.current_key_access_revision,
                        &add.commit,
                        binding,
                    )
                    .unwrap(),
                )
                .unwrap(),
                now,
            ),
            principal.history.device_verification_method.clone(),
            principal.history.founding_device_signing_seed,
        );
        let mut request = ordinary_realm::request_for_event(&head, event, now);
        request.authority_commit.commit.stream_ref = head.commit.stream_ref.clone();
        request.authority_commit.commit.stream_position = head.commit.stream_position + 1;
        request.authority_commit.commit.previous_commit_ref = Some(head.commit.commit_id.clone());
        assert_eq!(tracker.ratchet_tree_bytes().unwrap(), add_tree);
        let leaf = |l: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
            leaf_index: l.leaf_index,
            actor_id: l.actor_id,
            signature_key: l.signature_key,
        };
        request.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
            recovery_source: None,
            effective_scope: scope.clone(),
            base: Some(coland_storage::MlsInstalledBase {
                current_mls_commit_event_ref: base.current_mls_commit_event_ref.clone(),
                epoch: base.epoch,
            }),
            epoch: base.epoch + 1,
            public_state: tracker.export_state().unwrap(),
            member_principals: tracker
                .leaves()
                .unwrap()
                .into_iter()
                .map(|l| l.actor_id)
                .collect(),
            consumed_proposals: consumed_proposals
                .into_iter()
                .map(|p| coland_storage::MlsConsumedProposalInstallation {
                    ordinal: p.ordinal,
                    proposal_ref: p.proposal_ref,
                    proposal_type: p.proposal_type,
                    proposal_wire: p.proposal_wire,
                    sender_leaf: leaf(p.sender_leaf),
                    target_before: p.target_before.map(leaf),
                    target_after: p.target_after.map(leaf),
                })
                .collect(),
            public_blobs: welcome_public_blobs(&add_info, &add_tree),
        });
        let placeholder = arkret_wire::DetachedObjectSignature {
            verification_method: principal.history.device_verification_method.clone(),
            created_at: now,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        };
        let mut delivery = arkret_wire::MlsWelcomeDelivery {
            welcome_id: arkret_wire::MlsWelcomeDeliveryId::new(format!(
                "ak:mls_welcome_delivery:{}",
                uuid::Uuid::now_v7()
            ))
            .unwrap(),

            effective_scope: scope.clone(),
            commit_event_ref: request.authority_commit.event.event_id.clone(),
            recipient_actor_id: actor,
            recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
                verification_method: method.clone(),
            },
            keypackage_claim_ref: claim_id.clone(),
            ciphertext_base64url: add.welcome.ciphertext_base64url,
            producer_proof: placeholder,
        };
        let mut unsigned = serde_json::to_value(&delivery).unwrap();
        unsigned.as_object_mut().unwrap().remove("producer_proof");
        delivery.producer_proof = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            principal.history.device_verification_method.clone(),
            now,
            &ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
        )
        .unwrap();
        request.authority_commit.welcomes = vec![coland_storage::VerifiedMlsWelcome {
            delivery: delivery.clone(),
            claim: Some(coland_storage::MlsWelcomeClaimLedgerKey {
                source_id: ledger.source_id.clone(),
                claim_request_token: ledger.claim_request_token.clone(),
                request_digest: ledger.request_digest.clone(),
            }),
            applet_device_scope_guard: None,

            claim_bundle: None,
            claim_source: Some(sidecar_readiness::claim_source(
                claim_outcome,
                &delivery,
                tracker
                    .leaves()
                    .unwrap()
                    .into_iter()
                    .find(|l| l.actor_id == arkret_wire::ActorId::account(agent.clone()))
                    .unwrap()
                    .signature_key,
                resolution.clone(),
            )),
        }];
        request.authority_commit.recipient_queue_capacity = 8;
        request.authority_commit.commit.signature.verification_method =
            arkret_wire::DidUrl::new(format!("{station_did}#authority")).unwrap();
        source_candidate(&pool, &mut request).await;
        let request = ordinary_realm::source_pcr_request(&pool, request).await;
        Box::pin(submit_sidecar_mls(&pool, &request)).await;
        let accepted = arkret_wire::CommittedEventFullView {
            event: request.authority_commit.event.clone(),
            commit: request.authority_commit.commit.clone(),
        };
        {
            let pending = PgAuthorityCommitStore { pool: pool.clone() };
            let status = pending.sidecar_access_cut(
                realm_id, &sidecar, controller, &principal.history.founding_device_id,
            ).await.unwrap().unwrap();
            assert!(status.1.is_empty(), "a real Add is not a consume receipt");
            assert!(status.0.desired_agents.iter().any(|a|a.agent_account_id == agent));
            assert_no_general_pcr_snapshot(pending.realm_state_snapshot_material_for_account(&principal.unit.transactions[0].event.require_realm_id().unwrap(), &agent).await);
            let selected = ActorId::account(agent.clone());
            assert!(matches!(
                pending.committed_event_for_member(&accepted.event.event_id,
                    &selected, &controller.station_id).await.unwrap(),
                coland_storage::MemberCommittedEventRead::NotVisible
            ), "an actor alone does not prove the pending endpoint");
            let original_genesis = pending.committed_event(&base.genesis_event_ref)
                .await.unwrap().unwrap();
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(serde_json::to_value(&original_genesis.event.payload).unwrap()).unwrap();
            let material = arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody {
                 effective_scope: scope.clone(),
                epoch: 0,
                group_state_event_id: original_genesis.event.event_id.clone(),
                caller_actor_id: Some(selected),
                target_commit_event_ref: Some(accepted.event.event_id.clone()),
                target_epoch: Some(base.epoch + 1),
                group_info_ref: payload.group_info_ref,
                ratchet_tree_ref: payload.ratchet_tree_ref,
                max_response_bytes: None,
            };
            assert!(matches!(
                pending.mls_member_group_state_material_read(&material, &controller.station_id, None)
                    .await.unwrap(),
                coland_storage::MlsMemberGroupStateMaterialRead::Authorized { group_state_event: Some(row) }
                    if row.event == original_genesis.event
            ));
        }
        group.install_accepted_commit(&accepted, &base).unwrap();
        let mut recipient_group = arkret_mls::ArkretMlsGroup::join_from_verified_welcome_delivery(
            identity, &delivery, &accepted,
        )
        .unwrap();
        let device_authorization = principal
            .history
            .events
            .iter()
            .find(|e| e.kind == EventKind::DeviceAuthorize)
            .unwrap();
        let bindings = tracker
            .leaves()
            .unwrap()
            .into_iter()
            .map(|l| {
                let is_controller = l.actor_id == ActorId::account(controller.clone());
                arkret_mls::MlsVerifiedLeafBinding {
                    leaf_index: l.leaf_index,
                    actor_id: l.actor_id,
                    signature_key: l.signature_key,
                    endpoint: if is_controller {
                        arkret_models_crypto::MlsEndpointIdentity::human_device(
                            controller.principal_id.clone(),
                            principal.history.founding_device_id.clone(),
                        )
                    } else {
                        arkret_models_crypto::MlsEndpointIdentity::agent_runtime(
                            agent.principal_id.clone(),
                            method.clone(),
                            key_event.event_id.clone(),
                        )
                        .unwrap()
                    },
                    device_authorize_event_id: is_controller
                        .then(|| device_authorization.event_id.clone()),
                }
            })
            .collect::<Vec<_>>();
        // Both actual private groups inherit the exact accepted Add/claim
        // endpoint bindings; the public tree alone is not an authority map.
        group
            .install_verified_leaf_bindings(bindings.clone())
            .unwrap();
        recipient_group
            .install_verified_leaf_bindings(bindings)
            .unwrap();
        assert_eq!(
            recipient_group.export_state_record().unwrap().epoch,
            base.epoch + 1
        );
        if let Some(case) = future_case {
            let endpoint = coland_storage::AgentEndpointGuard {
                pcr_realm_id: genesis.event.require_realm_id().expect("Realm fixture"), agent_id: agent.principal_id.clone(),
                authorization_ref: arkret_wire::CommittedEventRef {
                    event_id: key_event.event_id.clone(), commit_id: key_commit.commit_id.clone(),
                    stream_ref: key_commit.stream_ref.clone(), stream_position: key_commit.stream_position,
                },
                verification_method: method.clone(),
            };
            let scope = content_scope.as_ref().unwrap();
            let (vault, evidence) = fixture_future(|| retain_delivery_scope(agent_scope_custody::DeliveryScopeFixture { pool: &pool, station: &historical_station, principal: &principal.history, agent: &agent, key_event: &key_event, scope, endpoint: &endpoint })).await;
            if matches!(case, OwnedWelcomeCase::DeviceMessagesContinuationOwnerLeave | OwnedWelcomeCase::DeviceMessagesContinuationPolicyDeny | OwnedWelcomeCase::DeviceMessagesOwnerLeave | OwnedWelcomeCase::DeviceMessagesPolicyDeny) {
                let input = Box::new(OwnedConsumerDeviceFlow {
                    pool: pool.clone(), station: historical_station.clone(),
                    principal: principal.clone(), agent: agent.clone(), endpoint,
                    vault, delivery: delivery.clone(), realm: realm_id.clone(),
                    controller_group: group, public_tracker: tracker,
                    realm_template: join.authority_commit.clone(),
                    key_event: key_event.clone(), key_commit: key_commit.clone(),
                    continuation: matches!(case, OwnedWelcomeCase::DeviceMessagesContinuationOwnerLeave | OwnedWelcomeCase::DeviceMessagesContinuationPolicyDeny),
                    policy_deny: matches!(case, OwnedWelcomeCase::DeviceMessagesContinuationPolicyDeny | OwnedWelcomeCase::DeviceMessagesPolicyDeny),
                });
                // Keep the complete accepted fixture, but do not poll recipient
                // HTTP/MLS work beneath the large original Welcome scenario.
                fixture_step(fixture_future(|| owned_consumer_device_flow(input))).await;
                return None;
            }
            let future_pool = pool.clone();
            let future_principal = principal.clone();
            let future_agent = agent.clone();
            let future_genesis = genesis.clone();
            let future_key_event = key_event.clone();
            let future_key_commit = key_commit.clone();
            let future_parent = join.authority_commit.clone();
            let future_head = request.authority_commit.clone();
            let future_mls_genesis = base.genesis_event_ref.clone();
            let future_delivery = delivery.clone();
            let future_scope = scope.clone();
            let station_history = historical_station.history.clone();
            // Poll the delivery cut on its own ordinary Tokio task rather
            // than nesting it beneath the large real MLS preparation frame.
            tokio::spawn(async move {
                fixture_future(|| owned_welcome_held_delivery_scenario(HeldWelcomeDelivery { station_history, sidecar_head: &future_head, mls_genesis: &future_mls_genesis, pool: &future_pool, principal: &future_principal, agent: &future_agent, genesis: &future_genesis, key_event: &future_key_event, key_commit: &future_key_commit, realm_parent: &future_parent, welcome: &future_delivery, endpoint, evidence, scope: &future_scope }, case)).await;
            }).await.unwrap();
            // The real recipient joined these exact producer-signed Welcome
            // bytes above. No consume/ACK is synthesized by this delivery test.
            return None;
        }
        let status = || {
            store.sidecar_access_cut(
                realm_id,
                &sidecar,
                controller,
                &principal.history.founding_device_id,
            )
        };
        assert!(
            status().await.unwrap().unwrap().1.is_empty(),
            "Add without durable consume stays pending"
        );
        if private_writer {
            let issue = private_write::issue_request(controller, &agent, realm_id, &key_event);
            fixture_future(|| expect_content_session_current_denial(&pool, &issue)).await;
        }
        let durable = recipient_group
            .identity()
            .sign_recipient_mls_durable_receipt(RecipientMlsDurableReceipt {
                claim_id: claim_id.clone(),
                domain: arkret_wire::NonEmptyString::new(
                    arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
                )
                .unwrap(),
                claim_request_token: request_id,
                keypackage_ref: arkret_wire::NonEmptyString::new(package.keypackage_ref.to_string())
                    .unwrap(),
                recipient_actor_id:arkret_wire::ActorId::account(agent.clone()),
recipient_endpoint:arkret_wire::EndpointId::AgentRuntime { verification_method: method.clone().clone() },
authorization_event_id:key_event.event_id.clone(),
                recipient_id: controller.station_id.clone(),
                effective_scope: scope.clone(),
                mls_epoch: base.epoch + 1,
                welcome_ref: delivery.welcome_id.clone(),
                welcome_digest: delivery.durable_receipt_digest().unwrap(),
                durable_at: now,
                signature: KeyOperationSignature {
                    kid: arkret_wire::NonEmptyString::new(method.to_string()).unwrap(),
                    signature_algorithm: None,
                    signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
                },
            })
            .unwrap();
        let consume = durable.clone();
        let new_key = [84; 32];
        let claim_history = &resolution;
        let rotation_at = now + jiff::SignedDuration::from_secs(1);
        let consumed_at = rotation_at + jiff::SignedDuration::from_secs(1);
        let resolution = historical_station.rotated_authority_history(rotation_at, &new_key);
        let mut receipt = KeyPackageConsumeReceipt {
            domain: arkret_wire::NonEmptyString::new(
                arkret_wire::DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1,
            )
            .unwrap(),
            request_digest: arkret_wire::Hash::new(
                arkret_models_crypto::keypackages_consume_request_digest(&consume).unwrap(),
            )
            .unwrap(),
            recipient_durable_receipt: durable,
            consumed_at,
            signature: KeyOperationSignature {
                kid: arkret_wire::NonEmptyString::new(format!("{station_did}#authority")).unwrap(),
                signature_algorithm: None,
                signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
            },
        };
        receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &new_key,
            &format!("{station_did}#authority"),
            &receipt.canonical_signing_bytes().unwrap(),
        )
        .unwrap();
        assert_ne!(receipt.request_digest.as_str(), ledger.request_digest);
        assert!(arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
            &receipt, &controller.station_id, claim_history,
        ).is_err());
        let mut missing_history = resolution.clone();
        let arkret_models_identity::ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &mut missing_history.method_history_evidence else { panic!("expected WebVH fixture") };
        log_entries.clear();
        let mut swapped_key = receipt.clone();
        swapped_key.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[83; 32],
            receipt.signature.kid.as_str(),
            &receipt.canonical_signing_bytes().unwrap(),
        ).unwrap();
        for (candidate, issuer_resolution) in [(&receipt, &missing_history), (&swapped_key, &resolution)] {
            assert!(packages.consume_claim(
                &package.keypackage_id, group_id.as_str(), consumed_at.as_millisecond(),
                Some(coland_storage::MlsKeyPackageConsumeEvidence {
                    request: &consume,
                    receipt: candidate,
                    issuer_resolution,
                }),
            ).await.is_err(), "incomplete history or another key under the same kid must roll back");
            let binding = packages.get_claim_welcome_binding(consume.claim_id.as_str()).await.unwrap().unwrap();
            assert!(binding.consume_receipt_digest.is_none() && binding.consume_issuer_resolution.is_none());
            assert!(packages.get(&package.keypackage_id).await.unwrap().unwrap().consumed_at.is_none());
        }
        let mut changed_command = consume.clone();
        changed_command.signature.signature = arkret_wire::Base64UrlString::new("AQ").unwrap();
        assert!(packages.consume_claim(
            &package.keypackage_id, group_id.as_str(), consumed_at.as_millisecond(),
            Some(coland_storage::MlsKeyPackageConsumeEvidence { request:&changed_command,receipt:&receipt,issuer_resolution:&resolution }),
        ).await.is_err(), "changing only the recipient signature must not reuse a consume receipt");
        assert!(packages.get(&package.keypackage_id).await.unwrap().unwrap().consumed_at.is_none());
        let mut unsigned = serde_json::to_value(&consume).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature").unwrap();
        let unsigned_digest = arkret_canonical::canonical_sha256(&unsigned).unwrap();
        assert_ne!(
            receipt.request_digest.as_str(),
            unsigned_digest,
            "the consume identity includes the recipient signature"
        );
        let receipt_json = serde_json::to_value(&receipt).unwrap();
        packages
            .consume_claim(
                &package.keypackage_id,
                group_id.as_str(),
                consumed_at.as_millisecond(),
                Some(coland_storage::MlsKeyPackageConsumeEvidence {
                    request: &consume,
                    receipt: &receipt,
                    issuer_resolution: &resolution,
                }),
            )
            .await
            .unwrap()
            .unwrap();
        let retained = packages.get_claim_welcome_binding(consume.claim_id.as_str()).await.unwrap().unwrap();
        assert_eq!(retained.consume_receipt_digest.unwrap().as_str(), arkret_canonical::canonical_sha256(&receipt).unwrap());
        let frozen = retained.consume_issuer_resolution.unwrap();
        assert_eq!(frozen, resolution);
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(&receipt, &controller.station_id, &frozen).unwrap();
        assert_eq!(
            status().await.unwrap().unwrap().1,
            vec![agent.principal_id.clone()]
        );
        if private_writer || matches!(scenario, AgentScenario::Consume) {
            let issue = private_write::issue_request(controller, &agent, realm_id, &key_event);
            if private_writer {
                fixture_future(|| private_write::check_consumed(
                    &pool, &issue, &initial_strand_id, &head, &request.authority_commit,
                )).await;
                return None;
            }
            // This otherwise effective runtime has a genuine read-only key.
            fixture_future(|| expect_content_session_current_denial(&pool, &issue)).await;
        }
        if matches!(scenario, AgentScenario::Rejoin) && prior_add.is_none() {
            fixture_future(|| membership_provenance::assert_accepted_agent_source_after_consume(
                &pool, &principal, &agent, &request.authority_commit, &sidecar, &group, &recipient_group,
            )).await;
            assert!(matches!(
                store.committed_event_for_member(
                    &accepted.event.event_id, &ActorId::account(agent.clone()), &controller.station_id,
                ).await.unwrap(),
                coland_storage::MemberCommittedEventRead::Read(_)
            ));
            prior_add = Some(accepted.event.event_id.clone());
            head = request.authority_commit;
            base = groups.current(&scope).await.unwrap().unwrap().value;
            continue;
        }
        let mut conn = pool.get().await.unwrap();
        if matches!(scenario, AgentScenario::Rejoin) {
            // Model an incomplete local projection without changing either signed Add.
            #[derive(diesel::QueryableByName)]
            struct SavedClaim {
                #[diesel(sql_type = Jsonb)]
                payload: serde_json::Value,
            }
            let saved = diesel::sql_query(
                "DELETE FROM mls_roster_add_claims AS a WHERE claim_id=$1 RETURNING to_jsonb(a) AS payload",
            )
            .bind::<Text, _>(consume.claim_id.as_str())
            .get_result::<SavedClaim>(&mut conn)
            .await
            .unwrap();
            drop(conn);
            let observed = status().await;
            conn = pool.get().await.unwrap();
            diesel::sql_query(
                "INSERT INTO mls_roster_add_claims SELECT * FROM jsonb_populate_record(NULL::mls_roster_add_claims, $1)",
            )
            .bind::<Jsonb, _>(saved.payload)
            .execute(&mut conn).await.unwrap();
            assert!(matches!(observed, Err(coland_storage::PersistenceError::SchemaViolation(_))));
        }
        for (label, mutation) in [
            (
                "owner Station",
                "station_id='ak:did_core:web:wrong-sidecar-owner.example'",
            ),
            (
                "owner principal",
                "principal_id='ak:did_core:web:wrong-sidecar-owner.example'",
            ),
        ] {
            diesel::sql_query(format!("UPDATE accounts SET {mutation} WHERE pk=$1"))
                .bind::<BigInt, _>(owner)
                .execute(&mut conn)
                .await
                .unwrap();
            drop(conn);
            assert!(status().await.unwrap().unwrap().1.is_empty(), "{label}");
            conn = pool.get().await.unwrap();
            diesel::sql_query("UPDATE accounts SET principal_id=$2,station_id=$3 WHERE pk=$1")
                .bind::<BigInt, _>(owner)
                .bind::<Text, _>(controller.principal_id.as_str())
                .bind::<Text, _>(controller.station_id.as_str())
                .execute(&mut conn)
                .await
                .unwrap();
        }
        // The claim proof remains intact. A different signing history under
        // the terminal binding must not fall back to the claim-time method.
        let replace_history = "UPDATE keypackage_claim_welcome_bindings SET consume_issuer_resolution=$1 WHERE claim_id=$2";
        // Corrupt the persisted JSON directly. An empty WebVH log is no
        // longer a serializable SDK value.
        let mut missing_log = serde_json::json!(resolution);
        missing_log["method_history_evidence"]["log_entries"] = serde_json::json!([]);
        for (history, ready) in [
            (serde_json::json!(claim_history), Some(false)),
            (missing_log, None),
            (serde_json::json!(resolution), Some(true)),
        ] {
            let count = diesel::sql_query(replace_history)
                .bind::<Jsonb, _>(history)
                .bind::<Text, _>(consume.claim_id.as_str())
                .execute(&mut conn).await.unwrap();
            assert_eq!(count, 1);
            drop(conn);
            let observed = status().await;
            match ready {
                Some(true) => assert_eq!(observed.unwrap().unwrap().1, vec![agent.principal_id.clone()]),
                Some(false) => assert!(observed.unwrap().unwrap().1.is_empty()),
                None => assert!(matches!(
                    observed,
                    Err(coland_storage::PersistenceError::Database(reason))
                        if reason.contains("invalid WebVH log length")
                )),
            }
            conn = pool.get().await.unwrap();
        }
        for digest in [
            ledger.request_digest.clone(),
            unsigned_digest,
            format!("sha256:{}", "f".repeat(64)),
        ] {
        let mut wrong_digest = receipt_json.clone();
        wrong_digest["request_digest"] = serde_json::json!(digest);
        diesel::sql_query("UPDATE peer_keypackage_claims SET consume_receipt=$1 WHERE source_id=$2 AND claim_request_token=$3")
            .bind::<Jsonb,_>(wrong_digest).bind::<Text,_>(&ledger.source_id).bind::<Text,_>(&ledger.claim_request_token).execute(&mut conn).await.unwrap();
        drop(conn);
        assert!(
            status().await.unwrap().unwrap().1.is_empty(),
            "a mutated claim, unsigned or arbitrary digest cannot stand in for the signed consume fact"
        );
        conn = pool.get().await.unwrap();
        }
        let mut wrong_signer = receipt_json.clone();
        wrong_signer["signature"]["verification_method"] = serde_json::json!("did:web:another-station.example#station-signing");
        diesel::sql_query("UPDATE peer_keypackage_claims SET consume_receipt=$1 WHERE source_id=$2 AND claim_request_token=$3")
            .bind::<Jsonb,_>(wrong_signer).bind::<Text,_>(&ledger.source_id).bind::<Text,_>(&ledger.claim_request_token).execute(&mut conn).await.unwrap();
        drop(conn);
        assert!(status().await.unwrap().unwrap().1.is_empty(), "another Station cannot attest consumption");
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("UPDATE peer_keypackage_claims SET consume_receipt=$1 WHERE source_id=$2 AND claim_request_token=$3")
            .bind::<Jsonb,_>(receipt_json).bind::<Text,_>(&ledger.source_id).bind::<Text,_>(&ledger.claim_request_token).execute(&mut conn).await.unwrap();
        drop(conn);
        assert_eq!(
            status().await.unwrap().unwrap().1,
            vec![agent.principal_id.clone()]
        );
        for note in solo_note.into_iter().chain(prior_add) {
            // Neither the private epoch nor an earlier admission is in the new interval.
            assert!(matches!(
                store.committed_event_for_member(
                    &note, &ActorId::account(agent.clone()), &controller.station_id,
                ).await.unwrap(),
                coland_storage::MemberCommittedEventRead::NotVisible
            ));
        }
        sidecar_exchange_controls::assert_current(
            &pool,
            &historical_station,
            &principal,
            &sidecar,
            &initial_strand_id,
            &request.authority_commit,
            &project_parent.event.require_realm_id().expect("Realm fixture"),
            &mut group,
            &agent.principal_id,
        )
        .await;
        break Some((request, group, recipient_group));
        }
    })
        .await;
    let Some((request, mut group, mut recipient_group)) = completed else {
        return;
    };
    fixture_future(|| {
        membership_provenance::assert_accepted_agent_source_after_consume(
            &pool,
            &principal,
            &agent,
            &request.authority_commit,
            &sidecar,
            &group,
            &recipient_group,
        )
    })
    .await;
    if !matches!(scenario, AgentScenario::Consume) {
        let endpoint = coland_storage::AgentEndpointGuard {
            pcr_realm_id: genesis.event.require_realm_id().expect("Realm fixture"),
            agent_id: agent.principal_id.clone(),
            verification_method: arkret_wire::DidUrl::new(format!("{agent_did}#runtime-1"))
                .unwrap(),
            authorization_ref: arkret_wire::CommittedEventRef {
                event_id: key_event.event_id.clone(),
                commit_id: key_commit.commit_id.clone(),
                stream_ref: key_commit.stream_ref.clone(),
                stream_position: key_commit.stream_position,
            },
        };
        let scope = content_scope.as_ref().unwrap();
        let (_vault, evidence) = fixture_future(|| {
            retain_delivery_scope(agent_scope_custody::DeliveryScopeFixture {
                pool: &pool,
                station: &historical_station,
                principal: &principal.history,
                agent: &agent,
                key_event: &key_event,
                scope,
                endpoint: &endpoint,
            })
        })
        .await;
        let details = serde_json::from_value(serde_json::json!({
            "controller_principal_id":controller.principal_id, "agent_key_authorization_event_id":key_event.event_id,
            "realm_ids":[realm_id],"strand_ids":[], "resources":{"realm_ids":[realm_id],"strand_ids":[]},
            "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
            "capability_grant_ids":[],"policy_refs":[]
        })).unwrap();
        let credentials = coland_storage::AccountContentDeliveryInput {
            agent_session_scope: Some((scope.actions.clone(), details)),
            agent_endpoint: Some(endpoint),
            qualified_agent_scope_evidence: Some(evidence),
            credential_expires_at: Some(
                arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
            ),
            ..Default::default()
        };
        let reader = coland_storage::OwnerSidecarHistoryReader {
            holder: coland_storage::SidecarHistoryHolder::Agent {
                account: agent.clone(),
                controller: controller.clone(),
                credentials: Box::new(credentials),
            },
            station_history: historical_station.history.clone(),
        };
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        let stream = &request.authority_commit.commit.stream_ref;
        let material = store
            .owner_sidecar_history_material(&reader, stream, &controller.station_id)
            .await
            .expect("current effective endpoint has its own read interval");
        assert_eq!(material.visible_stream_heads.len(), 1);
        assert_eq!(material.visible_stream_heads[0].stream_ref, *stream);
        let home = principal.history.events[0].require_realm_id().unwrap();
        let initial_heads = store
            .owner_sidecar_visible_heads(&reader, &home, &controller.station_id, &[])
            .await
            .unwrap();
        assert_eq!(initial_heads, material.visible_stream_heads);
        assert_eq!(material.retention_and_history_floor.stream_floors.len(), 1);
        assert_eq!(
            material.retention_and_history_floor.stream_floors[0].oldest_position,
            request.authority_commit.commit.stream_position
        );
        // A project publish restriction leaves read and deliver eligibility intact.
        let head = store
            .held_stream_head_commit(&project_parent.commit.stream_ref)
            .await
            .unwrap()
            .unwrap();
        let mut project = project_parent.clone();
        project.event = store
            .committed_event(&head.event_ref)
            .await
            .unwrap()
            .unwrap()
            .event;
        project.commit = head;
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let id = format!("ak:policy:{}", uuid::Uuid::now_v7());
        let founder = arkret_wire::ActorId::account(controller.clone());
        let policy = ordinary_realm::next_request_for_actor(
            &project,
            EventKind::PolicySet,
            founder.clone(),
            serde_json::json!({"policy_id":id,"expected_commit_id":null,
                "value":{"schema":"ak.schema.policy.v1","id":id,"realm_id":project.event.require_realm_id().expect("Realm fixture"),
                    "policy_kind":"agent","default_effect":"allow","created_by":founder,
                    "created_at":arkret_canonical::format_timestamp_canonical(at),
                    "rules":[{"rule_key":"source_project_publish","kind":"agent","effect":"deny",
                        "agent_target":{"kind":"controller","controller_account_id":controller},
                        "agent_operations":["publish"]}]}}),
            at,
        );
        let policy = ordinary_realm::source_request(&pool, policy).await;
        fixture_commit_step(&pool, policy.clone()).await.unwrap();
        assert_eq!(
            store
                .owner_sidecar_history_material(&reader, stream, &controller.station_id)
                .await
                .unwrap(),
            material
        );
        let mut missing_scope = reader.clone();
        if let coland_storage::SidecarHistoryHolder::Agent { credentials, .. } =
            &mut missing_scope.holder
        {
            credentials.agent_session_scope.as_mut().unwrap().0.clear();
        }
        assert!(
            store
                .owner_sidecar_history_material(&missing_scope, stream, &controller.station_id)
                .await
                .is_err()
        );
        assert!(
            store
                .owner_sidecar_visible_heads(&missing_scope, &home, &controller.station_id, &[])
                .await
                .is_err(),
            "empty discovery cannot replace reader qualification"
        );
        let leave = project_agent_change(
            &pool,
            &policy.authority_commit,
            controller,
            &agent,
            None,
            arkret_canonical::Timestamp::now(),
        )
        .await;
        assert!(
            store
                .owner_sidecar_history_material(&reader, stream, &controller.station_id)
                .await
                .is_err()
        );
        assert!(
            store
                .owner_sidecar_visible_heads(&reader, &home, &controller.station_id, &[])
                .await
                .expect("a revoked enrollment must not look like a storage outage")
                .is_empty()
        );
        assert!(
            store
                .owner_sidecar_visible_heads(&reader, &home, &controller.station_id, &initial_heads)
                .await
                .is_err(),
            "a departed Agent cannot resume its old private checkpoint"
        );
        let rejoin = project_agent_change(
            &pool,
            &leave.authority_commit,
            controller,
            &agent,
            Some(&project_parent.event.event_id),
            arkret_canonical::Timestamp::now(),
        )
        .await;
        assert_ne!(
            join.authority_commit.event.event_id,
            rejoin.authority_commit.event.event_id
        );
        assert!(
            store
                .owner_sidecar_history_material(&reader, stream, &controller.station_id)
                .await
                .is_err(),
            "enrolling again requires a fresh effective endpoint and floor"
        );
        assert!(
            store
                .owner_sidecar_visible_heads(&reader, &home, &controller.station_id, &[])
                .await
                .unwrap()
                .is_empty(),
            "rejoining without a new consumed Welcome cannot restore visibility"
        );
        assert!(
            store
                .owner_sidecar_visible_heads(&reader, &home, &controller.station_id, &initial_heads)
                .await
                .is_err()
        );
        return;
    }
    let source_project = project_parent
        .event
        .require_realm_id()
        .expect("Realm fixture");
    fixture_future(|| {
        sidecar_post_tree_rejects_superseded_and_paused_endpoints(
            &pool,
            &principal,
            &agent,
            &agent_did,
            &genesis,
            &key_event,
            &key_commit,
            &request.authority_commit,
            &source_project,
            &sidecar,
            &mut group,
            &mut recipient_group,
        )
    })
    .await;
}

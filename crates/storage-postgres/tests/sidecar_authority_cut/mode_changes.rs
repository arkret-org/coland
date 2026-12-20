use super::*;

pub(super) async fn agent_mode_controller_cas_scenario() -> AgentModeScenario {
    use coland_storage::AgentControlAdmissionWrite;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    eprintln!("[2135-stage] database_ready=1");
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    let principal = accepted_controller(&pool, station_did.clone()).await;
    eprintln!("[2135-stage] controller_ready=1");
    let controller = &principal.history.account;
    let realm =
        ordinary_realm::bootstrap_unit_for_account("agent-mode-cas", controller, &station_did);
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    fixture_bootstrap_step(&pool, &realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    eprintln!("[2135-stage] realm_bootstrap_ready=1");
    let parent = realm.transactions.last().unwrap();
    let agent_did = owned_agent_birth_did();
    let (agent, genesis, provision_ref) = Box::pin(provision_owned_agent_with_did(
        &pool,
        &principal,
        agent_did.clone(),
    ))
    .await;
    eprintln!("[2135-stage] owned_binding_ready=1");
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool, parent, controller,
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

    Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let home = &ordinary_realm::source_realm(&create);
    let realm_id = &parent.event.require_realm_id().expect("Realm fixture");
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    let no_key = read(&pool, home, &sidecar, controller)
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
    let delegation = genesis.event.event_id.to_string();
    let key_at = genesis
        .commit
        .committed_at
        .max(create.authority_commit.commit.committed_at);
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
        &station_did,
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
                &genesis.event.require_realm_id().expect("Realm fixture"),
                key_at,
            )),
        },
    )
    .await
    .unwrap();
    let not_joined = read(&pool, home, &sidecar, controller)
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
        key_commit
            .committed_at
            .max(create.authority_commit.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let join = ordinary_realm::source_request(&pool, join).await;
    fixture_commit_step(&pool, join.clone()).await.unwrap();

    let joined = read(&pool, home, &sidecar, controller)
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
            home,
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

    let guard = principal
        .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
        .await
        .unwrap();
    let make_mode = |previous: &coland_storage::AuthorityCommitTransaction,
                     mode: &str,
                     expected: Option<arkret_wire::CurrentRevision>| {
        agent_mode_request(previous, mode, expected, &principal, &agent, &guard)
    };
    // A membership Commit can win after the Station builds a candidate. The
    // exact signed mode Event remains valid; only its Station Commit is stale.
    let retry_at = join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let stale_candidate =
        agent_mode_request_at(parent, "public", None, &principal, &agent, &guard, retry_at);
    let stale_candidate = ordinary_realm::source_request(&pool, stale_candidate).await;
    let exact_retry_event = stale_candidate.authority_commit.event.clone();
    let exact_retry_bytes = arkret_canonical::canonical_json_bytes(&exact_retry_event).unwrap();
    let before_head_race = agent_mode_footprint(&pool, realm_id).await;
    let error = fixture_commit_step(&pool, stale_candidate)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("temporarily_unavailable"),
        "{error}"
    );
    assert_eq!(
        agent_mode_footprint(&pool, realm_id).await,
        before_head_race
    );

    let historical_at = create.authority_commit.commit.committed_at;
    assert!(historical_at < key_commit.committed_at);
    let mut historical = agent_mode_request_at(
        &join.authority_commit,
        "public",
        None,
        &principal,
        &agent,
        &guard,
        historical_at,
    );
    source_candidate(&pool, &mut historical).await;
    let historical = ordinary_realm::source_request(&pool, historical).await;
    let before = agent_mode_footprint(&pool, realm_id).await;
    assert!(
        fixture_commit_step(&pool, historical)
            .await
            .unwrap_err()
            .to_string()
            .contains("owned current source coordinates differ")
    );
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, before);
    let mut public =
        ordinary_realm::request_for_event(&join.authority_commit, exact_retry_event, retry_at);
    public.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
        guard.clone(),
    ));
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&public.authority_commit.event).unwrap(),
        exact_retry_bytes,
    );
    source_candidate(&pool, &mut public).await;
    let mut unguarded = public.clone();
    unguarded.self_producer_guard = None;
    assert!(
        fixture_commit_step(&pool, unguarded)
            .await
            .unwrap_err()
            .to_string()
            .contains("capability_denied")
    );
    let public = ordinary_realm::source_request(&pool, public).await;
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&public.authority_commit.event).unwrap(),
        exact_retry_bytes,
    );
    fixture_commit_step(&pool, public.clone()).await.unwrap();
    let selector = arkret_wire::CurrentSelector::AgentInteraction {
        agent_account_id: agent.clone(),
    };
    let row = store
        .current_agent_result(realm_id, &selector)
        .await
        .unwrap()
        .unwrap();
    let arkret_wire::CurrentState::Value {
        revision, value, ..
    } = row;
    assert_eq!(value["interaction_mode"], "public");
    let public_cut = read(&pool, home, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.desired_agents, public_cut.desired_agents);
    assert_eq!(
        joined.participant_authority_digest,
        public_cut.participant_authority_digest
    );
    let mut stale = make_mode(&public.authority_commit, "private", None);
    source_candidate(&pool, &mut stale).await;
    let before_missing_revision = agent_mode_footprint(&pool, realm_id).await;
    assert!(
        fixture_commit_step(&pool, stale)
            .await
            .unwrap_err()
            .to_string()
            .contains("failed_precondition")
    );
    assert_eq!(
        agent_mode_footprint(&pool, realm_id).await,
        before_missing_revision
    );
    let mut private = make_mode(&public.authority_commit, "private", Some(revision));
    source_candidate(&pool, &mut private).await;
    let private = ordinary_realm::source_request(&pool, private).await;
    fixture_commit_step(&pool, private.clone()).await.unwrap();
    let arkret_wire::CurrentState::Value { value, .. } = store
        .current_agent_result(realm_id, &selector)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(value["interaction_mode"], "private");
    let private_cut = read(&pool, home, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.desired_agents, private_cut.desired_agents);
    assert_eq!(
        joined.participant_authority_digest,
        private_cut.participant_authority_digest
    );
    // This serving index copies only the accepted native provisioning identity.
    // The actual ownership/status cut is independently read by require_current.
    use coland_storage::{AgentParticipationStore, AgentStore};
    let original_provision = store
        .committed_event(&provision_ref)
        .await
        .unwrap()
        .unwrap();
    let original_payload =
        arkret_models_collaboration::events_payloads::agent::AgentProvisionPayload::try_from(
            &original_provision.event,
        )
        .unwrap();
    assert_eq!(original_payload.agent_id, agent.principal_id);
    assert_eq!(
        original_payload.controller_principal_id,
        controller.principal_id
    );
    assert_eq!(
        original_payload.principal_control_realm_id,
        genesis.event.require_realm_id().expect("Realm fixture")
    );
    assert!(
        original_provision
            .event
            .payload
            .get("controller_authorization_ref")
            .is_none()
    );
    coland_storage_postgres::PgAgentStore { pool: pool.clone() }
        .put(coland_storage::AgentPrincipalRecord::new(
            original_payload.agent_id.to_string(),
            original_payload.controller_principal_id.to_string(),
            original_payload.principal_control_realm_id.to_string(),
            arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
            original_provision.commit.committed_at,
        ))
        .await
        .unwrap();
    assert!(
        coland_storage_postgres::PgAgentParticipationStore { pool: pool.clone() }
            .compare_and_swap_selection(
                serde_json::json!({
                    "agent_id": agent.principal_id,
                    "scope_kind": "realm", "scope_key": format!("realm:{realm_id}"),
                    "realm_id": realm_id, "scope": {"kind":"realm", "realm_id":realm_id},
                    "version": 1, "message_creation_allowed": true,
                    "reaction_addition_allowed": false, "reaction_removal_allowed": false,
                    "third_party_mention_delivery_allowed": false, "acting_on_behalf_allowed": false,
                }),
                0
            )
            .await
            .unwrap()
    );
    let private_write = ordinary_realm::next_request(
        &private.authority_commit,
        EventKind::MessageCreate,
        &agent.principal_id,
        serde_json::json!({}),
        private.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let agent_event = device_authorization_history::sign_event(
        private_write.authority_commit.event,
        arkret_wire::DidUrl::new(format!("{agent_did}#runtime-1")).unwrap(),
        [0x61; 32],
    );
    let mut private_write = ordinary_realm::request_for_event(
        &private.authority_commit,
        agent_event,
        private.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    assert!(
        private_write
            .authority_commit
            .producer_signer_fact
            .is_none()
    );
    private_write.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::Agent {
        pcr_realm_id: genesis.event.require_realm_id().expect("Realm fixture"),
        agent_id: agent.principal_id.clone(),
        authorization_ref: arkret_wire::CommittedEventRef {
            event_id: key_event.event_id.clone(),
            commit_id: key_commit.commit_id.clone(),
            stream_ref: key_commit.stream_ref.clone(),
            stream_position: key_commit.stream_position,
        },
        verification_method: arkret_wire::DidUrl::new(format!("{agent_did}#runtime-1")).unwrap(),
    });
    private_write.agent_deployment_ceiling =
        arkret_models_kernel::governance::agent_participation::ParticipationBits {
            message_creation_allowed: true,
            ..arkret_models_kernel::governance::agent_participation::ParticipationBits::NONE
        };
    assert_eq!(
        key_event.payload["public_key"]["key"],
        serde_json::json!(arkret_canonical::base64url_encode(
            ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .as_bytes()
        ))
    );
    let commit = &mut private_write.authority_commit.commit;
    let identity =
        arkret_canonical::canonical::unsigned_value(commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::StreamCommit,
        commit.signature.verification_method.clone(),
        commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(
            &device_authorization_history::STATION_AUTHORITY_SEED,
        ),
    )
    .unwrap();
    commit.validate_content_address().unwrap();

    let private_write_before = agent_mode_footprint(&pool, realm_id).await;
    assert!(
        fixture_commit_step(&pool, private_write)
            .await
            .unwrap_err()
            .to_string()
            .contains("shared Agent authority is unavailable")
    );
    assert_eq!(
        agent_mode_footprint(&pool, realm_id).await,
        private_write_before
    );
    let arkret_wire::CurrentState::Value {
        revision: private_revision,
        ..
    } = store
        .current_agent_result(realm_id, &selector)
        .await
        .unwrap()
        .unwrap();
    let mut same_value = make_mode(
        &private.authority_commit,
        "private",
        Some(private_revision.clone()),
    );
    source_candidate(&pool, &mut same_value).await;
    let same_value = ordinary_realm::source_request(&pool, same_value).await;
    fixture_commit_step(&pool, same_value.clone())
        .await
        .unwrap();
    let arkret_wire::CurrentState::Value {
        revision: advanced, ..
    } = store
        .current_agent_result(realm_id, &selector)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        advanced.stream_position,
        private_revision.stream_position + 1
    );
    assert_eq!(
        advanced.commit_id,
        same_value.authority_commit.commit.commit_id
    );
    // A new same-value intent must still carry the current revision. An old
    // revision is not an exact retry of the already accepted original Event.
    let mut stale = make_mode(
        &same_value.authority_commit,
        "private",
        Some(private_revision),
    );
    source_candidate(&pool, &mut stale).await;
    let before_stale_cut = read(&pool, home, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    let before_stale = agent_mode_footprint(&pool, realm_id).await;
    let error = fixture_commit_step(&pool, stale).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Agent mode expected_commit_id differs from current"),
        "{error}"
    );
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, before_stale);
    let after_stale_cut = read(&pool, home, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_stale_cut.desired_agents,
        before_stale_cut.desired_agents
    );
    assert_eq!(
        after_stale_cut.participant_authority_digest,
        before_stale_cut.participant_authority_digest
    );
    assert_eq!(
        after_stale_cut.visible_stream_heads,
        before_stale_cut.visible_stream_heads
    );
    eprintln!(
        "[2135-return] missing_expected_revision_rejected=1 stale_same_value_revision_rejected=1 full_persisted_row_groups_equal=11 derived_roster_and_observed_heads_equal=1"
    );
    let snapshot = store
        .realm_state_snapshot_material_for_account(realm_id, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.current_state_entries.iter().any(|row| matches!(row, arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::AgentInteraction { agent_account_id }, value, .. } if agent_account_id == &agent && value["interaction_mode"] == "private")));

    (
        database,
        principal,
        agent,
        same_value.authority_commit,
        advanced,
        guard,
    )
}

pub(super) async fn agent_publish_policy_scenario<F>(
    pool: &coland_storage_postgres::PgPool,
    controller: &AccountId,
    agent: &AccountId,
    initial: &coland_storage::AuthorityCommitTransaction,
    mut mode_revision: arkret_wire::CurrentRevision,
    make_mode: &F,
) where
    F: Fn(
            &coland_storage::AuthorityCommitTransaction,
            &str,
            Option<arkret_wire::CurrentRevision>,
        ) -> coland_storage::EventCommitRequest
        + Sync,
{
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let realm_id = &initial.event.require_realm_id().expect("Realm fixture");
    let selector = arkret_wire::CurrentSelector::AgentInteraction {
        agent_account_id: agent.clone(),
    };
    // Publish Policy configurations enter through the production UOW. The
    // following mode writes still require their own exact approvals.
    let mut previous = initial.clone();
    let mut policy_revision = None;
    for effect in ["deny", "require_review", "allow"] {
        previous = commit_agent_management_policy(
            pool,
            &previous,
            controller,
            policy_revision,
            effect,
            "publish",
        )
        .await;
        policy_revision = Some(arkret_wire::CurrentRevision {
            commit_id: previous.commit.commit_id.clone(),
            stream_position: previous.commit.stream_position,
        });
        let mut opening = make_mode(&previous, "public", Some(mode_revision.clone()));
        source_candidate(pool, &mut opening).await;
        let before = agent_mode_footprint(pool, realm_id).await;
        if effect != "allow" {
            let error = fixture_commit_step(pool, opening).await.unwrap_err();
            let expected = if effect == "deny" {
                "forbids publishing"
            } else {
                "approval_required"
            };
            assert!(error.to_string().contains(expected), "{error}");
            if effect == "require_review" {
                assert!(
                    error
                        .to_string()
                        .contains("requires current management review"),
                    "{error}"
                );
            }
            assert_eq!(agent_mode_footprint(pool, realm_id).await, before);
        } else {
            let opening = ordinary_realm::source_request(pool, opening).await;
            fixture_commit_step(pool, opening.clone()).await.unwrap();
            previous = opening.authority_commit.clone();
            mode_revision = arkret_wire::CurrentRevision {
                commit_id: previous.commit.commit_id.clone(),
                stream_position: previous.commit.stream_position,
            };
            previous = commit_agent_management_policy(
                pool,
                &previous,
                controller,
                policy_revision.take(),
                "deny",
                "publish",
            )
            .await;
            let before_replay = agent_mode_footprint(pool, realm_id).await;
            fixture_commit_step(pool, opening).await.unwrap();
            assert_eq!(agent_mode_footprint(pool, realm_id).await, before_replay);
            let mut unchanged = make_mode(&previous, "public", Some(mode_revision));
            source_candidate(pool, &mut unchanged).await;
            let unchanged = ordinary_realm::source_request(pool, unchanged).await;
            fixture_commit_step(pool, unchanged.clone()).await.unwrap();
            previous = unchanged.authority_commit;
            mode_revision = arkret_wire::CurrentRevision {
                commit_id: previous.commit.commit_id.clone(),
                stream_position: previous.commit.stream_position,
            };
        }
        // With a deny/review policy present, private remains an unreviewed
        // controller choice; switching off never needs publish permission.
        let mut private = make_mode(&previous, "private", Some(mode_revision));
        source_candidate(pool, &mut private).await;
        let private = ordinary_realm::source_request(pool, private).await;
        fixture_commit_step(pool, private.clone()).await.unwrap();
        previous = private.authority_commit;
        mode_revision = arkret_wire::CurrentRevision {
            commit_id: previous.commit.commit_id.clone(),
            stream_position: previous.commit.stream_position,
        };
        let arkret_wire::CurrentState::Value { value, .. } = store
            .current_agent_result(realm_id, &selector)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(value["interaction_mode"], "private");
    }
    // A corrupt projection must not turn the last accepted private intent into
    // an already-public exception to the publish gate.
    {
        use diesel::sql_types::{Jsonb, Text};
        use diesel_async::RunQueryDsl;
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("UPDATE agent_interaction_current_states SET value=jsonb_set(value,'{interaction_mode}','\"public\"'::jsonb) WHERE realm_id=$1 AND agent_account_id=$2")
            .bind::<Text,_>(realm_id.as_str()).bind::<Jsonb,_>(serde_json::json!(agent)).execute(&mut *conn).await.unwrap();
    }
    let mut opening = make_mode(&previous, "public", Some(mode_revision));
    source_candidate(pool, &mut opening).await;
    let before = agent_mode_footprint(pool, realm_id).await;
    let error = fixture_commit_step(pool, opening).await.unwrap_err();
    assert!(
        error.to_string().contains("revision_unavailable"),
        "{error}"
    );
    assert_eq!(agent_mode_footprint(pool, realm_id).await, before);
}

/// Real RFC transitions, accepted ownership/key/membership and real PostgreSQL
/// UOW gates. No fabricated post-tree fact is used as the crypto proof.
#[allow(clippy::too_many_arguments)]
pub(super) async fn sidecar_post_tree_preserves_historical_endpoint_and_rejects_paused_self_update(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent: &AccountId,
    agent_did: &arkret_wire::Did,
    agent_genesis: &coland_storage::AuthorityCommitTransaction,
    key_event: &arkret_wire::Event,
    key_commit: &arkret_wire::StreamCommit,
    template: &coland_storage::AuthorityCommitTransaction,
    source_project: &arkret_wire::RealmId,
    sidecar: &RealmId,
    group: &mut arkret_mls::ArkretMlsGroup,
    paused_group: &mut arkret_mls::ArkretMlsGroup,
) {
    use arkret_models_crypto::MlsGovernanceBindingPayload;
    use arkret_wire::{ActorId, ScopeRef};
    use coland_storage::{ActorProfileStore, AgentControlAdmissionWrite, MlsGroupCurrentStore};
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;
    let controller = &principal.history.account;
    let controller_pcr = principal.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("controller PCR");
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let groups = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() };
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    group
        .install_verified_leaf_bindings(paused_group.verified_leaf_bindings().unwrap())
        .unwrap();
    let stream = arkret_wire::StreamRef::from_scope(&scope, None).unwrap();
    let head_commit = store
        .held_stream_head_commit(&stream)
        .await
        .unwrap()
        .unwrap();
    let head_event = store
        .committed_event(&head_commit.event_ref)
        .await
        .unwrap()
        .unwrap()
        .event;
    let mut head = template.clone();
    head.event = head_event;
    head.commit = head_commit;
    let baseline = store
        .sidecar_access_cut(
            source_project,
            sidecar,
            controller,
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(baseline.3);
    assert_eq!(baseline.1, vec![agent.principal_id.clone()]);
    let now = key_commit.committed_at + jiff::SignedDuration::from_secs(10);
    let mut authorization =
        sidecar_agent::runtime_key_authorization(agent_did, controller, &key_commit.commit_id, now);
    authorization["agent_key_scope"] = key_event.payload["agent_key_scope"].clone();
    authorization["audience"] = key_event.payload["audience"].clone();
    authorization["supersedes"] = serde_json::json!([{"key_id":key_event.payload["key_id"],"authorized_event_id":key_event.event_id}]);
    let renewal = sidecar_agent::agent_control_event(
        &principal.history,
        agent,
        &agent_genesis
            .event
            .require_realm_id()
            .expect("Realm fixture"),
        agent_genesis.event.event_id.as_str(),
        authorization,
        now,
    );
    let renewal_commit =
        sidecar_agent::station_successor(key_commit, &renewal, &principal.history.station_did, 10);
    historical_control_source::admit_control(
        &profiles,
        pool,
        AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: agent_genesis.expected_authority.clone(),
                event: renewal.clone(),
                commit: renewal_commit.clone(),
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: renewal_commit.committed_at,
            agent_runtime_key_claim: None,
        },
    )
    .await
    .unwrap();
    let renewed_cut = read(pool, source_project, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        renewed_cut
            .desired_agents
            .iter()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>(),
        vec![agent]
    );
    let status = store
        .sidecar_access_cut(
            source_project,
            sidecar,
            controller,
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status.2, baseline.2,
        "renewal cannot rewrite the accepted tree"
    );
    assert_eq!(
        status.0.desired_agents, baseline.0.desired_agents,
        "renewal keeps the same project admission"
    );
    assert!(
        status.3,
        "the controller can retain a historical Agent leaf"
    );
    assert!(
        status.1.is_empty(),
        "the old Agent authorization cannot receive current delivery"
    );
    #[derive(diesel::QueryableByName, Debug, PartialEq)]
    struct Counts {
        #[diesel(sql_type=BigInt)]
        events: i64,
        #[diesel(sql_type=BigInt)]
        commits: i64,
        #[diesel(sql_type = BigInt)]
        outbox: i64,
    }
    async fn counts(pool: &coland_storage_postgres::PgPool) -> Counts {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("SELECT (SELECT count(*) FROM canonical_events) AS events,(SELECT count(*) FROM stream_commits) AS commits,(SELECT count(*) FROM event_federation_outbox) AS outbox")
            .get_result(&mut conn).await.unwrap()
    }
    let make = |head: &coland_storage::AuthorityCommitTransaction,
                binding: MlsGovernanceBindingPayload,
                envelope: &arkret_models_crypto::MlsCommitEnvelope,
                tracker: &arkret_mls::MlsPublicGroupTracker,
                private: &arkret_mls::ArkretMlsGroup,
                proposals: Vec<arkret_mls::MlsVerifiedConsumedProposal>| {
        let base = binding.base_group_state_ref().unwrap().clone();
        let (group_info, pending_tree) = private
            .pending_public_group_state_bytes(envelope, &binding)
            .unwrap();
        let payload = coland_test_support::mls_content::commit_payload(
            private,
            base.clone(),
            binding.key_access_revision(),
            envelope,
            binding,
        )
        .unwrap();
        let event = device_authorization_history::sign_event(
            ordinary_realm::event_for_actor(
                EventKind::MlsCommit,
                scope.clone(),
                ActorId::account(controller.clone()),
                serde_json::to_value(payload).unwrap(),
                head.commit.committed_at,
            ),
            principal.history.device_verification_method.clone(),
            principal.history.founding_device_signing_seed,
        );
        let mut request = ordinary_realm::request_for_event(head, event, head.commit.committed_at);
        let leaf =
            |l: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
                leaf_index: l.leaf_index,
                actor_id: l.actor_id,
                signature_key: l.signature_key,
            };
        let tree = tracker.ratchet_tree_bytes().unwrap();
        assert_eq!(tree, pending_tree);
        let public_blobs = [group_info, tree]
            .into_iter()
            .map(|bytes| {
                let digest = arkret_canonical::sha256_digest(&bytes);
                coland_storage::MlsPublicBlob {
                    blob_ref: arkret_wire::BlobRef::new(format!("ak:blob:{digest}")).unwrap(),
                    bytes: bytes.to_vec(),
                }
            })
            .collect();
        request.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
            recovery_source: None,
            effective_scope: scope.clone(),
            base: Some(coland_storage::MlsInstalledBase {
                current_mls_commit_event_ref: base,
                epoch: envelope.epoch - 1,
            }),
            epoch: envelope.epoch,
            public_state: tracker.export_state().unwrap(),
            member_principals: tracker
                .leaves()
                .unwrap()
                .into_iter()
                .map(|l| l.actor_id)
                .collect(),
            consumed_proposals: proposals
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
            public_blobs,
        });
        request
    };
    let before = groups.current(&scope).await.unwrap().unwrap();
    let binding = |cut: &arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
                   base: &arkret_wire::MlsGroupValue| {
        MlsGovernanceBindingPayload::sidecar(
            sidecar.clone(),
            Some(base.current_mls_commit_event_ref.clone()),
            base.epoch,
            base.epoch + 1,
            base.current_key_access_revision,
            cut.participant_authority_digest.clone(),
        )
        .unwrap()
    };
    let previous_bindings = group.verified_leaf_bindings().unwrap();
    let frozen = group.export_state_record().unwrap();
    // A true controller SelfUpdate may retain the original, accepted Add
    // endpoint after native key renewal. That historical source is not a lease
    // for actual Agent delivery or a new Agent-authored operation.
    let mut stale = arkret_mls::ArkretMlsGroup::restore_from_state_record(&frozen).unwrap();
    let envelope = stale
        .self_update_commit_with_governance_binding(&binding(&renewed_cut, &before.value))
        .unwrap();
    let mut tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &before.public_state,
        group.group_id().as_str(),
        before.value.epoch,
    )
    .unwrap();
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        consumed_proposals, ..
    } = tracker
        .process_public_handshake(&arkret_canonical::base64url_decode(&envelope.commit).unwrap())
        .unwrap()
    else {
        panic!("real SelfUpdate required")
    };
    let request = make(
        &head,
        binding(&renewed_cut, &before.value),
        &envelope,
        &tracker,
        &stale,
        consumed_proposals,
    );
    let request = ordinary_realm::source_pcr_request(pool, request).await;
    Box::pin(submit_sidecar_mls(pool, &request)).await;
    let retained = arkret_wire::CommittedEventFullView {
        event: request.authority_commit.event.clone(),
        commit: request.authority_commit.commit.clone(),
    };
    stale
        .install_accepted_commit(&retained, &before.value)
        .unwrap();
    stale
        .install_verified_leaf_bindings(previous_bindings.clone())
        .unwrap();
    // Keep the actual recipient at the same accepted pre-Remove epoch, so the
    // final decryption refusal demonstrates removal rather than a missed Update.
    paused_group
        .install_accepted_commit(&retained, &before.value)
        .unwrap();
    paused_group
        .install_verified_leaf_bindings(previous_bindings)
        .unwrap();
    *group = stale;
    head = request.authority_commit;
    let before = groups.current(&scope).await.unwrap().unwrap();
    assert_eq!(
        before.value.current_mls_commit_event_ref,
        head.event.event_id
    );
    let previous_bindings = group.verified_leaf_bindings().unwrap();
    let frozen = group.export_state_record().unwrap();
    let mut pause = ordinary_realm::event_for_actor(
        EventKind::SelfAgentPause,
        ScopeRef::Realm {
            realm_id: agent_genesis
                .event
                .require_realm_id()
                .expect("Realm fixture"),
        },
        ActorId::account(agent.clone()),
        serde_json::json!({"transition":"pause","expected_status":"active","status_changed_at":arkret_canonical::format_timestamp_canonical(now)}),
        now,
    );
    pause.executed_by = key_event.executed_by.clone();
    pause.authorization_ref = key_event.authorization_ref.clone();
    let pause = device_authorization_history::sign_event(
        pause,
        principal.history.device_verification_method.clone(),
        principal.history.founding_device_signing_seed,
    );
    let pause_commit = sidecar_agent::station_successor(
        &renewal_commit,
        &pause,
        &principal.history.station_did,
        1,
    );
    let pause_write = AgentControlAdmissionWrite {
        commit: coland_storage::AuthorityCommitTransaction {
            expected_authority: agent_genesis.expected_authority.clone(),
            event: pause,
            commit: pause_commit.clone(),
            producer_signer_fact: None,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        },
        queued_at: pause_commit.committed_at,
        agent_runtime_key_claim: None,
    };
    historical_control_source::stage_registered(pool, &pause_write.commit).await;
    let mut parent_writer = pool.get().await.unwrap();
    diesel::sql_query("BEGIN")
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<diesel::sql_types::Text, _>(source_project.as_str())
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    // Keep the source project's lock independently while H releases its private cut.
    assert_ne!(source_project, &controller_pcr);
    diesel::sql_query("SAVEPOINT controller_cut")
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<diesel::sql_types::Text, _>(controller_pcr.as_str())
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    #[derive(diesel::QueryableByName)]
    struct LockObservation {
        #[diesel(sql_type = BigInt)]
        number: i64,
    }
    let writer_pid = diesel::sql_query("SELECT pg_backend_pid()::bigint AS number")
        .get_result::<LockObservation>(&mut *parent_writer)
        .await
        .unwrap()
        .number;
    let pause_admission = profiles.admit_agent_control_event(pause_write);
    tokio::pin!(pause_admission);
    let mut probe = pool.get().await.unwrap();
    let wait_for_pause = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting = diesel::sql_query(
                "SELECT COUNT(*) AS number FROM pg_stat_activity \
                 WHERE $1::bigint::integer=ANY(pg_blocking_pids(pid)) AND wait_event_type='Lock'",
            )
            .bind::<BigInt, _>(writer_pid)
            .get_result::<LockObservation>(&mut *probe)
            .await
            .unwrap()
            .number;
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    tokio::select! {
        _ = &mut pause_admission => panic!("Agent pause must wait for the controller PCR writer"),
        waiting = wait_for_pause => waiting.expect("PostgreSQL did not observe the blocked pause"),
    }
    drop(probe);
    let agent_cut = diesel::sql_query(
        "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR SHARE NOWAIT",
    )
    .bind::<diesel::sql_types::Text, _>(
        agent_genesis
            .event
            .require_realm_id()
            .expect("Realm fixture")
            .as_str(),
    )
    .execute(&mut *parent_writer)
    .await;
    diesel::sql_query("ROLLBACK TO SAVEPOINT controller_cut")
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    let paused = tokio::time::timeout(std::time::Duration::from_secs(10), pause_admission).await;
    diesel::sql_query("ROLLBACK")
        .execute(&mut *parent_writer)
        .await
        .unwrap();
    drop(parent_writer);
    assert!(
        agent_cut.is_ok(),
        "pause must wait for the controller before locking the Agent PCR: {agent_cut:?}"
    );
    paused
        .expect("Agent lifecycle admission must not wait for the source project writer")
        .unwrap();
    let paused_cut = read(pool, source_project, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(paused_cut.desired_agents.is_empty());
    assert_ne!(
        paused_cut.participant_authority_digest,
        renewed_cut.participant_authority_digest
    );
    let mut malicious = arkret_mls::ArkretMlsGroup::restore_from_state_record(&frozen).unwrap();
    let envelope = malicious
        .self_update_commit_with_governance_binding(&binding(&paused_cut, &before.value))
        .unwrap();
    let mut tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &before.public_state,
        group.group_id().as_str(),
        before.value.epoch,
    )
    .unwrap();
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        consumed_proposals, ..
    } = tracker
        .process_public_handshake(&arkret_canonical::base64url_decode(&envelope.commit).unwrap())
        .unwrap()
    else {
        panic!("real SelfUpdate required")
    };
    assert!(
        tracker
            .leaves()
            .unwrap()
            .iter()
            .any(|leaf| leaf.actor_id == ActorId::account(agent.clone()))
    );
    let request = make(
        &head,
        binding(&paused_cut, &before.value),
        &envelope,
        &tracker,
        &malicious,
        consumed_proposals,
    );
    let request = ordinary_realm::source_pcr_request(pool, request).await;
    let footprint = counts(pool).await;
    let error = Box::pin(try_submit_sidecar_mls(pool, &request))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, coland_storage::PersistenceError::SchemaViolation(detail)
            if detail == "Sidecar membership provenance: resulting tree contains an ineligible principal"),
        "paused extra-leaf SelfUpdate must reach the private membership gate: {error}"
    );
    assert_eq!(counts(pool).await, footprint);
    let unchanged = groups.current(&scope).await.unwrap().unwrap();
    assert_eq!(unchanged.value, before.value);
    assert_eq!(unchanged.public_state, before.public_state);
    let remove = group
        .remove_members_by_actor_with_governance_binding(
            &[ActorId::account(agent.clone())],
            &binding(&paused_cut, &before.value),
        )
        .unwrap();
    let mut tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &before.public_state,
        group.group_id().as_str(),
        before.value.epoch,
    )
    .unwrap();
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        consumed_proposals, ..
    } = tracker
        .process_public_handshake(
            &arkret_canonical::base64url_decode(&remove.commit.commit).unwrap(),
        )
        .unwrap()
    else {
        panic!("real Remove required")
    };
    assert!(consumed_proposals.iter().any(|p| p.proposal_type == 3));
    assert_eq!(
        tracker
            .leaves()
            .unwrap()
            .into_iter()
            .map(|l| l.actor_id)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([ActorId::account(controller.clone())])
    );
    let request = make(
        &head,
        binding(&paused_cut, &before.value),
        &remove.commit,
        &tracker,
        group,
        consumed_proposals,
    );
    let request = ordinary_realm::source_pcr_request(pool, request).await;
    Box::pin(submit_sidecar_mls(pool, &request)).await;
    let accepted = arkret_wire::CommittedEventFullView {
        event: request.authority_commit.event,
        commit: request.authority_commit.commit,
    };
    group
        .install_accepted_commit(&accepted, &before.value)
        .unwrap();
    let remaining = tracker.leaves().unwrap();
    group
        .install_verified_leaf_bindings(
            previous_bindings
                .into_iter()
                .filter(|binding| {
                    remaining.iter().any(|leaf| {
                        leaf.leaf_index == binding.leaf_index
                            && leaf.actor_id == binding.actor_id
                            && leaf.signature_key == binding.signature_key
                    })
                })
                .collect(),
        )
        .unwrap();
    let current = groups.current(&scope).await.unwrap().unwrap();
    assert_eq!(current.value.epoch, before.value.epoch + 1);
    assert_eq!(
        current.value.current_mls_commit_event_ref,
        accepted.event.event_id
    );
    let status = store
        .sidecar_access_cut(
            source_project,
            sidecar,
            controller,
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(status.3);
    assert!(status.1.is_empty());
    let header = arkret_models_crypto::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "text/plain",
        arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        EventKind::MessageCreate.as_str(),
        group.epoch(),
        current.value.current_mls_commit_event_ref.clone(),
        group.local_content_sender_domain().unwrap(),
        arkret_models_crypto::EventContentRoutingContext::None,
        coland_test_support::mls_content::local_material(
            group,
            EventKind::MessageCreate.as_str(),
            &current.value.current_mls_commit_event_ref.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let encrypted = group.encrypt_payload(header, b"after removal").unwrap();
    assert!(
        paused_group.decrypt_payload(&encrypted).is_err(),
        "removed endpoint cannot decrypt the accepted post-Remove epoch"
    );
}

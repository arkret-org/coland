use super::*;

pub(super) async fn case_owned_agent_delivery_holds_current_cut_until_finish_and_cancel() {
    tokio::spawn(Box::pin(owned_agent_delivery_cut_scenario(
        DeliveryExpiryCase::NoExpiry,
    )))
    .await
    .unwrap();
}

pub(super) async fn case_owned_agent_delivery_rechecks_key_expiry_after_waiting_for_producer_lock()
{
    tokio::spawn(Box::pin(owned_agent_delivery_cut_scenario(
        DeliveryExpiryCase::LockWait,
    )))
    .await
    .unwrap();
}

pub(super) async fn case_owned_agent_delivery_rechecks_key_expiry_at_physical_handoff() {
    tokio::spawn(Box::pin(owned_agent_delivery_cut_scenario(
        DeliveryExpiryCase::HeldLease,
    )))
    .await
    .unwrap();
}

// This native delivery fixture imports the exact receipt after real accepted
// key history. The public custody owner still verifies the disclosure's real
// current Device proof and the signed native DID binding before it can be used.
async fn owned_agent_delivery_cut_scenario(expiry_case: DeliveryExpiryCase) {
    use arkret_wire::{ActorId, CommittedEventFullView, CommittedEventView};
    use coland_storage::{AccountContentDeliveryInput, AgentControlAdmissionWrite};
    use diesel_async::RunQueryDsl;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let station_public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(&[83; 32])
            .verifying_key()
            .as_bytes(),
    );
    let station = historical_control_source::HistoricalControlStation::new_with_assertion_keys(
        "agent-delivery-cut",
        [83; 32],
        &[("station-signing", &station_public)],
    );
    let principal = accepted_controller(&pool, station.did.clone()).await;
    let controller = &principal.history.account;
    let founder = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        station.did.clone(),
        "delivery-founder",
    )
    .await;
    let realm = ordinary_realm::bootstrap_unit_with_history_for_account(
        "agent-delivery-cut",
        "public",
        "since_join",
        &founder,
        &station.did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    fixture_bootstrap_step(&pool, &realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let controller_join = ordinary_realm::next_request_for_actor(
        parent,
        EventKind::MemberState,
        ActorId::account(controller.clone()),
        serde_json::json!({"realm_id":parent.event.require_realm_id().unwrap(),"member_actor_id":ActorId::account(controller.clone()),"membership":"join"}),
        parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let controller_join = ordinary_realm::source_request(&pool, controller_join).await;
    fixture_commit_step(&pool, controller_join.clone())
        .await
        .unwrap();
    let mut content_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_value(serde_json::json!({
            "actions":[arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                arkret_wire::CapabilityActionId::EventRead,
                arkret_wire::CapabilityActionId::ObjectRead,
                arkret_wire::CapabilityActionId::StrandRead],
            "resources":[{"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1},
                {"kind":"realm","realm_id":parent.event.require_realm_id().expect("Realm fixture")}]
        })).unwrap();
    content_scope.actions =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(&content_scope.actions)
            .unwrap();
    let agent_did = owned_agent_birth_did();
    let (agent, genesis, _) = provision_owned_agent_with_did_and_scope(
        &pool,
        &principal,
        agent_did,
        Some(&content_scope),
    )
    .await;
    let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.event.payload).unwrap()).unwrap();
    let agent_did = payload.object.initial_resolution.unwrap().did;
    let key_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(2),
    )
    .max(genesis.commit.committed_at);
    let expiry = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(10);
    let mut authorization = sidecar_agent::runtime_key_authorization(
        &agent_did,
        controller,
        &genesis.commit.commit_id,
        key_at,
    );
    authorization["agent_key_scope"] = serde_json::to_value(&content_scope).unwrap();
    authorization["audience"] = serde_json::json!([station.core]);
    if !matches!(expiry_case, DeliveryExpiryCase::NoExpiry) {
        authorization["expires_at"] =
            serde_json::json!(arkret_canonical::format_timestamp_canonical(expiry));
    }
    let key_event = sidecar_agent::agent_control_event(
        &principal.history,
        &agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        genesis.event.event_id.as_str(),
        authorization,
        key_at,
    );
    let key_commit = sidecar_agent::station_successor(
        &genesis.commit,
        &key_event,
        &station.did,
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
    let agent_join = ordinary_realm::next_request_for_actor(
        &controller_join.authority_commit,
        EventKind::MemberState,
        ActorId::account(controller.clone()),
        serde_json::json!({"realm_id":controller_join.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":ActorId::account(agent.clone()),"membership":"join",
        "agent_controller_binding":{"controller_account_id":controller,"controller_membership_generation_event_id":controller_join.authority_commit.event.event_id}}),
        key_commit
            .committed_at
            .max(controller_join.authority_commit.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let agent_join = ordinary_realm::source_request(&pool, agent_join).await;
    fixture_commit_step(&pool, agent_join.clone())
        .await
        .unwrap();
    let full = CommittedEventView::Full(CommittedEventFullView {
        event: agent_join.authority_commit.event.clone(),
        commit: agent_join.authority_commit.commit.clone(),
    });
    let mut input = AccountContentDeliveryInput::committed(std::slice::from_ref(&full));
    input.agent_endpoint = Some(coland_storage::AgentEndpointGuard {
        pcr_realm_id: genesis.event.require_realm_id().expect("Realm fixture"),
        agent_id: agent.principal_id.clone(),
        authorization_ref: arkret_wire::CommittedEventRef {
            event_id: key_event.event_id.clone(),
            commit_id: key_commit.commit_id.clone(),
            stream_ref: key_commit.stream_ref.clone(),
            stream_position: key_commit.stream_position,
        },
        verification_method: arkret_wire::DidUrl::new(
            key_event.payload["verification_method"].as_str().unwrap(),
        )
        .unwrap(),
    });
    let (_vault, evidence) = retain_delivery_scope(agent_scope_custody::DeliveryScopeFixture {
        pool: &pool,
        station: &station,
        principal: &principal.history,
        agent: &agent,
        key_event: &key_event,
        scope: &content_scope,
        endpoint: input.agent_endpoint.as_ref().unwrap(),
    })
    .await;
    let missing = fixture_delivery_step(&pool, &agent, &agent.station_id, &input).await;
    assert!(
        missing.is_err(),
        "a private Agent row and matching digest cannot authorize delivery"
    );
    input.qualified_agent_scope_evidence = Some(evidence.clone());
    let mut wrong_custody = input.clone();
    let mut different_ref = (&evidence
        .legacy()
        .expect("legacy custody fixture")
        .custody_ref)
        .clone();
    different_ref.content_digest =
        arkret_wire::Hash::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    wrong_custody.qualified_agent_scope_evidence = Some(
        coland_storage::VerifiedAgentScopeEvidence::from_verified_custody(
            different_ref,
            (&evidence.legacy().expect("legacy custody fixture").command).clone(),
            evidence.accepted_binding().clone(),
            (&evidence
                .legacy()
                .expect("legacy custody fixture")
                .runtime_key_binding_digest)
                .to_owned(),
            (&evidence
                .legacy()
                .expect("legacy custody fixture")
                .request_digest)
                .to_owned(),
            evidence.accepted_authorization_ref().clone(),
        ),
    );
    assert!(
        fixture_delivery_step(&pool, &agent, &agent.station_id, &wrong_custody)
            .await
            .is_err(),
        "a substituted custody reference cannot inherit the durable receipt"
    );
    let mut delivery_parent = agent_join.authority_commit.clone();
    if matches!(expiry_case, DeliveryExpiryCase::NoExpiry) {
        let snapshot = fixture_snapshot_step(
            &pool,
            &delivery_parent
                .event
                .require_realm_id()
                .expect("Realm fixture"),
            &agent,
            &agent.station_id,
            arkret_wire::DidUrl::new(format!("{}#station-signing", station.did)).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        input.snapshots.push(snapshot);
        let created_at = delivery_parent.commit.committed_at + jiff::SignedDuration::from_millis(1);
        let strand = ordinary_realm::next_request_for_actor(
            &delivery_parent,
            EventKind::StrandCreate,
            ActorId::account(founder.clone()),
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1",
                "realm_id":delivery_parent.event.require_realm_id().expect("Realm fixture"),
                "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Delivery watch target"},"state":"active",
                "created_by":ActorId::account(founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(created_at)}}),
            created_at,
        );
        let mut strand = ordinary_realm::source_request(&pool, strand).await;
        let operation_id = format!("ak:operation:{}", uuid::Uuid::now_v7());
        assert_eq!(strand.projections.len(), 1);
        assert_eq!(
            strand.projections[0].event_id,
            strand.authority_commit.event.event_id.as_str()
        );
        strand.projections[0].operation_id = Some(operation_id.clone());
        fixture_commit_step(&pool, strand.clone()).await.unwrap();
        delivery_parent = strand.authority_commit;
        let request = coland_storage::WatchCellKey {
            realm_id: delivery_parent
                .event
                .require_realm_id()
                .expect("Realm fixture"),
            strand_id: arkret_wire::StrandId::from_event_id(&delivery_parent.event.event_id),
            watcher_actor_id: ActorId::account(agent.clone()),
        };
        let coland_storage::SelfExactCurrentRead::Answer(outcome) =
            fixture_strand_watch_current_step(&pool, &request, &agent, &agent.station_id)
                .await
                .unwrap()
        else {
            panic!("native watch absence must be proved");
        };
        assert!(matches!(
            outcome,
            coland_storage::WatchCellRead::NeverWritten { .. }
        ));
        input.watch_reads.push((request.clone(), outcome.clone()));
        let mut wrong_watcher = input.clone();
        wrong_watcher.watch_reads[0].0.watcher_actor_id = ActorId::account(controller.clone());
        let before = agent_mode_footprint(&pool, &request.realm_id).await;
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &wrong_watcher)
                .await
                .is_err(),
            "owner watch identity cannot replace the actual Agent"
        );
        assert_eq!(agent_mode_footprint(&pool, &request.realm_id).await, before);
    }
    let realm_id = &agent_join
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let before = agent_mode_footprint(&pool, realm_id).await;
    if matches!(expiry_case, DeliveryExpiryCase::NoExpiry) {
        let scope_details = serde_json::from_value(serde_json::json!({
            "controller_principal_id":controller.principal_id,
            "agent_key_authorization_event_id":key_event.event_id,
            "realm_ids":[realm_id],"strand_ids":[],
            "resources":{"realm_ids":[realm_id],"strand_ids":[]},
            "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
            "capability_grant_ids":[],"policy_refs":[]
        }))
        .unwrap();
        input.credential_expires_at =
            Some(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10));
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
                .await
                .is_err(),
            "credential delivery requires the issuer's complete scope"
        );
        input.agent_session_scope = Some((content_scope.actions.clone(), scope_details));
        let snapshot_guard = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
            .await
            .expect("a disclosable signed Snapshot survives later accepted structure")
            .expect("historical Snapshot delivery retains the current permission cut");
        assert!(snapshot_guard.permits_handoff());
        snapshot_guard.finish().await.unwrap();
        let mut forged_snapshot = input.clone();
        forged_snapshot.snapshots[0].visible_stream_heads[0].commit_id =
            arkret_wire::StreamCommitId::from_digest([0xed; 32]);
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &forged_snapshot)
                .await
                .is_err(),
            "an unaccepted head cannot inherit a signed Snapshot's disclosure proof"
        );
        let mut widened_floor = input.clone();
        let floor = widened_floor.snapshots[0]
            .retention_and_history_floor
            .stream_floors
            .iter_mut()
            .find(|floor| floor.stream_ref.require_realm_id().expect("Realm fixture") == realm_id)
            .unwrap();
        assert!(
            floor.oldest_position > 0,
            "the Agent joined after Realm genesis"
        );
        floor.oldest_position -= 1;
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &widened_floor)
                .await
                .is_err(),
            "a signed Snapshot cannot disclose a floor below current readable history"
        );
        let mut missing_genesis = input.clone();
        let original_rows = missing_genesis.snapshots[0].current_state_entries.len();
        missing_genesis.snapshots[0]
            .current_state_entries
            .retain(|row| {
                !matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::RealmGenesis,
                        ..
                    }
                )
            });
        assert_eq!(
            missing_genesis.snapshots[0].current_state_entries.len() + 1,
            original_rows
        );
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &missing_genesis)
                .await
                .is_err(),
            "a subset of disclosed rows must still retain its required genesis"
        );
        let mut operation_only = input.clone();
        operation_only
            .agent_session_scope
            .as_mut()
            .unwrap()
            .0
            .retain(|action| action != arkret_wire::CapabilityActionId::EventRead.as_str());
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &operation_only)
                .await
                .is_err(),
            "the export operation scope cannot replace EventRead for exported content"
        );
        assert_eq!(agent_mode_footprint(&pool, realm_id).await, before);
        let mut other_realm = input.clone();
        let details = &mut other_realm.agent_session_scope.as_mut().unwrap().1;
        details.realm_ids = vec![
            principal.unit.transactions[0]
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .clone(),
        ];
        details.resources.realm_ids = details.realm_ids.clone();
        details.resources.strand_ids.clear();
        assert!(
            fixture_delivery_step(&pool, &agent, &agent.station_id, &other_realm)
                .await
                .is_err(),
            "another Realm's valid session cannot disclose this Realm"
        );
        assert_eq!(agent_mode_footprint(&pool, realm_id).await, before);
    }
    if !matches!(expiry_case, DeliveryExpiryCase::NoExpiry) {
        let guard = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
            .await
            .unwrap()
            .unwrap();
        assert!(
            guard.permits_handoff(),
            "the same accepted key is initially current"
        );
        if matches!(expiry_case, DeliveryExpiryCase::HeldLease) {
            while arkret_canonical::Timestamp::now() <= expiry {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(
                !guard.permits_handoff(),
                "a held lock cannot keep an expired key alive"
            );
            guard.finish().await.unwrap();
        } else {
            guard.finish().await.unwrap();
            let mut blocker = pool.get().await.unwrap();
            diesel::sql_query("BEGIN")
                .execute(&mut *blocker)
                .await
                .unwrap();
            diesel::sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<diesel::sql_types::Text, _>(format!(
                    "agent-producer-current:{}:{}",
                    genesis.event.require_realm_id().expect("Realm fixture"),
                    agent.principal_id
                ))
                .execute(&mut *blocker)
                .await
                .unwrap();
            let waiting_store = PgAuthorityCommitStore { pool: pool.clone() };
            let waiting_agent = agent.clone();
            let mut waiting = tokio::spawn(async move {
                waiting_store
                    .acquire_committed_content_delivery(
                        &waiting_agent,
                        &waiting_agent.station_id,
                        &input,
                    )
                    .await
            });
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), &mut waiting)
                    .await
                    .is_err()
            );
            while arkret_canonical::Timestamp::now() <= expiry {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            diesel::sql_query("ROLLBACK")
                .execute(&mut *blocker)
                .await
                .unwrap();
            assert!(
                waiting.await.unwrap().is_err(),
                "pre-wait time cannot authorize the expired key"
            );
        }
        assert_eq!(agent_mode_footprint(&pool, realm_id).await, before);
        return;
    }
    let acquisition_started = std::time::Instant::now();
    let cancelled = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
        .await
        .unwrap()
        .unwrap();
    eprintln!(
        "owned delivery cancellation phase=baseline_acquired elapsed_ms={} at={}",
        acquisition_started.elapsed().as_millis(),
        arkret_canonical::Timestamp::now().format_rfc3339(false),
    );
    #[derive(diesel::QueryableByName)]
    struct DeliveryLockOwner {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        number: i64,
    }
    let mut observer = pool.get().await.unwrap();
    // Protocol bigint advisory keys use objsubid=1. The test database lease
    // holds a separate two-integer key (objsubid=2) for the whole test.
    let owners = diesel::sql_query("SELECT DISTINCT pid::bigint AS number FROM pg_locks WHERE locktype='advisory' AND objsubid=1 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
        .load::<DeliveryLockOwner>(&mut *observer).await.unwrap();
    assert!(
        !owners.is_empty(),
        "the delivery must hold its real database cut"
    );
    let owners = owners.into_iter().map(|row| row.number).collect::<Vec<_>>();
    drop(cancelled);
    let release_started = std::time::Instant::now();
    // Bound cancellation itself, independently of complete authorization cost.
    // Every transaction/advisory/tuple lock of the original owners must leave.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let held = diesel::sql_query("SELECT COUNT(*)::bigint AS number FROM pg_locks WHERE pid::bigint=ANY($1) AND locktype IN ('advisory','transactionid','tuple')")
                .bind::<diesel::sql_types::Array<diesel::sql_types::BigInt>, _>(&owners)
                .get_result::<DeliveryLockOwner>(&mut *observer).await.unwrap();
            if held.number == 0 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("cancelled delivery must release its actual cut within five seconds");
    eprintln!(
        "owned delivery cancellation phase=locks_released elapsed_ms={}",
        release_started.elapsed().as_millis()
    );
    drop(observer);
    // Reacquire through the complete original verifier after observing release.
    // A healthy acquisition can itself exceed the cancellation-only deadline.
    let guard = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
        .await
        .unwrap()
        .unwrap();
    guard.finish().await.unwrap();
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, before);
    let leave = ordinary_realm::next_request_for_actor(
        &delivery_parent,
        EventKind::MemberState,
        ActorId::account(controller.clone()),
        serde_json::json!({"member_actor_id":ActorId::account(controller.clone()),"membership":"leave"}),
        delivery_parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let leave = ordinary_realm::source_request(&pool, leave).await;
    let guard = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
        .await
        .unwrap()
        .unwrap();
    let leave_pool = pool.clone();
    let mut leaving = tokio::spawn(async move {
        PgEventCommitUnitOfWork::new(leave_pool)
            .commit_event(leave)
            .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut leaving)
            .await
            .is_err(),
        "withdrawal must wait for the active delivery cut"
    );
    guard.finish().await.unwrap();
    leaving.await.unwrap().unwrap();
    let terminal = agent_mode_footprint(&pool, realm_id).await;
    let error = fixture_delivery_step(&pool, &agent, &agent.station_id, &input)
        .await
        .err()
        .expect("queued bytes cannot survive owner leaving");
    assert!(
        error.to_string().contains("capability_denied")
            || error.to_string().contains("revision_unavailable"),
        "{error}"
    );
    assert_eq!(agent_mode_footprint(&pool, realm_id).await, terminal);
}

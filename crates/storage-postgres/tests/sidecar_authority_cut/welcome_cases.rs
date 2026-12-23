use super::*;

pub(super) async fn owned_welcome_footprint(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
    pcr: &arkret_wire::RealmId,
) -> String {
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let ordinary = agent_mode_footprint(pool, realm).await;
    let control = agent_mode_footprint(pool, pcr).await;
    let mut connection = pool.get().await.unwrap();
    let deliveries = diesel::sql_query(
        "SELECT jsonb_build_object( \
         'welcomes',(SELECT COALESCE(jsonb_agg(to_jsonb(w) ORDER BY welcome_id),'[]'::jsonb) FROM mls_welcome_deliveries w WHERE w.realm_id=$1 OR EXISTS (SELECT 1 FROM sidecar_current_states s WHERE s.source_realm_id=$1 AND s.sidecar_id=w.delivery_json#>>'{effective_scope,sidecar_id}')), \
         'quota_counters',(SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY to_jsonb(q)::text),'[]'::jsonb) FROM capability_quota_counters q), \
         'quota_buckets',(SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY to_jsonb(q)::text),'[]'::jsonb) FROM capability_quota_buckets q), \
         'quota_consumptions',(SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY to_jsonb(q)::text),'[]'::jsonb) FROM capability_quota_consumptions q), \
         'notifications',(SELECT COALESCE(jsonb_agg(to_jsonb(n) ORDER BY to_jsonb(n)::text),'[]'::jsonb) FROM notifications n), \
         'relay',(SELECT COALESCE(jsonb_agg(to_jsonb(n) ORDER BY to_jsonb(n)::text),'[]'::jsonb) FROM event_notification_relay n) \
         ) AS value",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<Row>(&mut *connection)
    .await
    .unwrap()
    .value;
    // Assert digests rather than rendering private Welcome bytes on failure.
    arkret_canonical::canonical_sha256(&serde_json::json!([ordinary, control, deliveries])).unwrap()
}

pub(super) async fn confirm_welcome_audience(
    pool: &coland_storage_postgres::PgPool,
    head: &coland_storage::AuthorityCommitTransaction,
    cut: &coland_storage_postgres::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    device: &arkret_wire::DeviceId,
    genesis: &arkret_wire::EventId,
) -> coland_storage::AuthorityCommitTransaction {
    use arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload;
    use arkret_models_collaboration::sidecar::{
        SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN, SidecarAudienceUnsigned,
        SidecarParticipantAuthorityPreimage,
    };
    use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
    // The public projection also accounts for interruptions since the last
    // confirmation that are invisible in the raw SQL revision.
    let sign = |unsigned: SidecarAudienceUnsigned| {
        unsigned
            .into_authenticated_view(&cut.controller_account_id.station_id)
            .map_err(coland_storage::PersistenceError::wire_validation)
    };
    let view = PgAuthorityCommitStore { pool: pool.clone() }
        .sidecar_views_for_controller(
            &cut.controller_account_id,
            Some(&cut.source_realm_id),
            device,
            &sign,
        )
        .await
        .unwrap()
        .into_iter()
        .find(|view| view.participant_authority.realm_id == cut.realm_id)
        .expect("current private audience");
    let expected_audience_revision = view.audience_state.audience_revision;
    let payload = SidecarAudienceConfirmPayload {
        epoch: None,
        expected_audience_revision,
        participant_authority: SidecarParticipantAuthorityPreimage {
            domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.to_owned(),
            realm_id: arkret_wire::RealmId::from_event_id(&cut.realm_id.event_id()),
            mode: arkret_models_collaboration::sidecar::SidecarAudienceMode::Project,
            solo_intent_event_ref: None,
            source_realm_id: cut.source_realm_id.clone(),
            controller_account_id: cut.controller_account_id.clone(),
            controller_join_event_ref: Some(cut.controller_join_event_ref.clone()),
            desired_agents: Some(cut.desired_agents.clone()),
        },

        encryption_mode: SidecarEncryptionMode::MlsRequired,
        genesis_event_ref: Some(genesis.clone()),
    };
    payload.validate().unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
        .max(head.commit.committed_at);
    let event = ordinary_realm::event_for_actor(
        EventKind::SidecarAudienceConfirm,
        arkret_wire::ScopeRef::Realm {
            realm_id: cut.realm_id.clone(),
        },
        arkret_wire::ActorId::account(cut.controller_account_id.clone()),
        serde_json::to_value(payload).unwrap(),
        at,
    );
    let mut request = ordinary_realm::request_for_event(head, event, at);
    request.authority_commit.commit.stream_ref = head.commit.stream_ref.clone();
    request.authority_commit.commit.stream_position = head.commit.stream_position + 1;
    request.authority_commit.commit.previous_commit_ref = Some(head.commit.commit_id.clone());
    let confirmation = ordinary_realm::source_pcr_request(pool, request).await;
    Box::pin(ordinary_realm::submit_private(pool, &confirmation))
        .await
        .unwrap();
    confirmation.authority_commit
}

pub(super) async fn owned_welcome_held_delivery_scenario(
    delivery: HeldWelcomeDelivery<'_>,
    case: OwnedWelcomeCase,
) {
    let HeldWelcomeDelivery {
        sidecar_head,
        mls_genesis,
        pool,
        principal,
        agent,
        genesis,
        key_event,
        key_commit,
        realm_parent,
        welcome,
        endpoint,
        evidence,
        scope,
    } = delivery;
    use coland_storage::AccountContentDeliveryInput;
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl;
    let controller = &principal.history.account;
    let realm = &realm_parent
        .event
        .require_realm_id()
        .expect("source project");
    assert!(matches!(
        welcome.effective_scope,
        arkret_wire::ScopeRef::Realm { .. }
    ));
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    // Read the project cut independently of the Sidecar MLS stream.
    let realm_stream = arkret_wire::StreamRef::from_scope(
        &arkret_wire::ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        None,
    )
    .unwrap();
    let realm_head = store
        .held_stream_head_commit(&realm_stream)
        .await
        .unwrap()
        .unwrap();
    let realm_head_event = store
        .committed_event(&realm_head.event_ref)
        .await
        .unwrap()
        .unwrap()
        .event;
    let mut current_parent = realm_parent.clone();
    current_parent.event = realm_head_event;
    current_parent.commit = realm_head;
    current_parent.mls_state = None;
    current_parent.welcomes.clear();
    let realm_parent = &current_parent;
    let details = serde_json::from_value(serde_json::json!({
        "controller_principal_id":controller.principal_id,
        "agent_key_authorization_event_id":key_event.event_id,
        "realm_ids":[realm],"strand_ids":[],
        "resources":{"realm_ids":[realm],"strand_ids":[]},
        "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
        "capability_grant_ids":[],"policy_refs":[]
    }))
    .unwrap();
    let input = AccountContentDeliveryInput {
        future_materials: vec![welcome.clone()],
        credential_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        ),
        agent_session_scope: Some((scope.actions.clone(), details)),
        agent_endpoint: Some(endpoint),
        qualified_agent_scope_evidence: Some(evidence),
        ..Default::default()
    };
    assert!(input.committed_events.is_empty());
    let before = owned_welcome_footprint(
        pool,
        realm,
        &genesis.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let guard = fixture_delivery_step(pool, agent, &agent.station_id, &input)
        .await
        .expect("the exact accepted Add permits its pending recipient's Welcome")
        .expect("an owned future material must retain its current cut");
    assert!(guard.permits_handoff());
    guard.finish().await.unwrap();
    assert_eq!(
        owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture")
        )
        .await,
        before
    );

    if matches!(case, OwnedWelcomeCase::HeldOwnerWithdrawal) {
        let leave = ordinary_realm::next_request_for_actor(
            realm_parent,
            EventKind::MemberState,
            arkret_wire::ActorId::account(controller.clone()),
            serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"leave"}),
            realm_parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
        );
        let leave = Box::pin(ordinary_realm::source_request(pool, leave)).await;
        let guard = fixture_delivery_step(pool, agent, &agent.station_id, &input)
            .await
            .unwrap()
            .unwrap();
        let leave_pool = pool.clone();
        let mut leaving = tokio::spawn(async move {
            Box::pin(PgEventCommitUnitOfWork::new(leave_pool).commit_event(leave)).await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut leaving)
                .await
                .is_err(),
            "owner withdrawal must wait until the Welcome physical handoff finishes"
        );
        assert!(guard.permits_handoff());
        guard.finish().await.unwrap();
        leaving.await.unwrap().unwrap();
        let terminal = owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture"),
        )
        .await;
        assert!(
            fixture_delivery_step(pool, agent, &agent.station_id, &input)
                .await
                .is_err(),
            "an undelivered Welcome cannot inherit its controller's old membership"
        );
        assert_eq!(
            owned_welcome_footprint(
                pool,
                realm,
                &genesis.event.require_realm_id().expect("Realm fixture")
            )
            .await,
            terminal
        );
        return;
    }
    if matches!(case, OwnedWelcomeCase::AcceptedKeyRevoke) {
        let at = arkret_canonical::Timestamp::now()
            .max(key_commit.committed_at + jiff::SignedDuration::from_millis(1));
        let payload = arkret_models_collaboration::events_payloads::agent::AgentKeyRevokePayload {
            agent_id: agent.principal_id.clone(),
            key_id: arkret_wire::NonEmptyString::new(
                key_event.payload["verification_method"].as_str().unwrap(),
            )
            .unwrap(),
            revoked_by: controller.principal_id.clone(),
            revoked_at: at,
            reason: None,
        };
        let mut revoke = ordinary_realm::event_for_actor(
            EventKind::AgentKeyRevoke,
            arkret_wire::ScopeRef::Realm {
                realm_id: genesis.event.require_realm_id().expect("Realm fixture"),
            },
            arkret_wire::ActorId::account(agent.clone()),
            serde_json::to_value(payload).unwrap(),
            at,
        );
        revoke.executed_by = key_event.executed_by.clone();
        revoke.authorization_ref = key_event.authorization_ref.clone();
        let revoke = device_authorization_history::sign_event(
            revoke,
            principal.history.device_verification_method.clone(),
            principal.history.founding_device_signing_seed,
        );
        let commit = sidecar_agent::station_successor(
            key_commit,
            &revoke,
            &principal.history.station_did,
            (at - key_commit.committed_at)
                .as_secs()
                .saturating_add(1)
                .max(1),
        );
        Box::pin(historical_control_source::admit_control(
            &coland_storage_postgres::PgActorProfileStore { pool: pool.clone() },
            pool,
            coland_storage::AgentControlAdmissionWrite {
                commit: coland_storage::AuthorityCommitTransaction {
                    expected_authority: genesis.expected_authority.clone(),
                    event: revoke,
                    commit: commit.clone(),
                    producer_signer_fact: None,
                    content_backup_source: None,
                    mls_state: None,
                    welcomes: Vec::new(),
                    recipient_queue_capacity: 0,
                },
                queued_at: commit.committed_at,
                agent_runtime_key_claim: None,
            },
        ))
        .await
        .unwrap();
        let terminal = owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture"),
        )
        .await;
        assert!(
            fixture_delivery_step(pool, agent, &agent.station_id, &input)
                .await
                .is_err(),
            "accepted key revocation forbids the old endpoint's future Welcome"
        );
        assert_eq!(
            owned_welcome_footprint(
                pool,
                realm,
                &genesis.event.require_realm_id().expect("Realm fixture")
            )
            .await,
            terminal
        );
        return;
    }

    let mut mixed = input.clone();
    mixed.realms.push(realm.clone());
    let mut missing = input.clone();
    missing.qualified_agent_scope_evidence = None;
    let mut recipient = input.clone();
    recipient.future_materials[0].recipient_actor_id =
        arkret_wire::ActorId::account(controller.clone());
    let mut changed = input.clone();
    changed.future_materials[0].ciphertext_base64url =
        arkret_wire::Base64UrlString::new("AQ").unwrap();
    let mut unsigned = serde_json::to_value(&changed.future_materials[0]).unwrap();
    unsigned.as_object_mut().unwrap().remove("producer_proof");
    changed.future_materials[0].producer_proof =
        arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            principal.history.device_verification_method.clone(),
            welcome.producer_proof.created_at,
            &ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
        )
        .unwrap();
    let mut service_only = input.clone();
    service_only
        .agent_session_scope
        .as_mut()
        .unwrap()
        .0
        .retain(|action| action != arkret_wire::CapabilityActionId::EventRead.as_str());
    let mut expired = input.clone();
    expired.credential_expires_at =
        Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1));
    let mut foreign = input.clone();
    let foreign_realm = &principal.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let scope = &mut foreign.agent_session_scope.as_mut().unwrap().1;
    scope.realm_ids = vec![foreign_realm.clone()];
    scope.resources.realm_ids = vec![foreign_realm.clone()];
    scope.resources.strand_ids.clear();
    for (label, rejected) in [
        ("mixed project and private delivery", mixed),
        ("missing verified custody", missing),
        ("wrong recipient", recipient),
        (
            "same Welcome id with validly signed different bytes",
            changed,
        ),
        ("queue operation without the content ceiling", service_only),
        ("expired original credential", expired),
        ("another Realm's issuer scope", foreign),
    ] {
        assert!(
            fixture_delivery_step(pool, agent, &agent.station_id, &rejected)
                .await
                .is_err(),
            "{label}"
        );
        assert_eq!(
            owned_welcome_footprint(
                pool,
                realm,
                &genesis.event.require_realm_id().expect("Realm fixture")
            )
            .await,
            before,
            "{label}"
        );
    }

    // Fault injection changes only the exact source being queried. Restoration
    // is followed by a real positive to exclude blanket rejection of Welcomes.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE mls_welcome_deliveries SET state='delivered',delivered_at=now() WHERE welcome_id=$1")
        .bind::<Text,_>(welcome.welcome_id.as_str()).execute(&mut *conn).await.unwrap();
    drop(conn);
    let terminal = owned_welcome_footprint(
        pool,
        realm,
        &genesis.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let error = fixture_delivery_step(pool, agent, &agent.station_id, &input)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(reason)
        if reason == "revision_unavailable: Welcome is not currently deliverable"),
        "{error}"
    );
    assert_eq!(
        owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture")
        )
        .await,
        terminal
    );
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE mls_welcome_deliveries SET state='queued',delivered_at=NULL WHERE welcome_id=$1",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let restored = fixture_delivery_step(pool, agent, &agent.station_id, &input)
        .await
        .unwrap()
        .unwrap();
    assert!(restored.permits_handoff());
    restored.finish().await.unwrap();
    assert_eq!(
        owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture")
        )
        .await,
        before
    );

    let sidecar = welcome.effective_scope.require_realm_id().unwrap();
    let prior = read(pool, realm, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    let generation =
        |cut: &coland_storage_postgres::sidecar_authority_cut::SidecarParticipantAuthorityCut| {
            cut.desired_agents
                .iter()
                .find(|entry| &entry.agent_account_id == agent)
                .unwrap()
                .admission_generation
        };
    let mut previous = realm_parent.clone();
    let mut revision = None;
    for operation in ["read", "deliver"] {
        previous = Box::pin(commit_agent_management_policy(
            pool, &previous, controller, revision, "deny", operation,
        ))
        .await;
        revision = Some(arkret_wire::CurrentRevision {
            commit_id: previous.commit.commit_id.clone(),
            stream_position: previous.commit.stream_position,
        });
        let denied = owned_welcome_footprint(
            pool,
            realm,
            &genesis.event.require_realm_id().expect("Realm fixture"),
        )
        .await;
        let error = fixture_delivery_step(pool, agent, &agent.station_id, &input)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&error, coland_storage::PersistenceError::Conflict(reason)
                if reason == "revision_unavailable: Welcome is not currently deliverable"),
            "the {operation} ceiling must stop disclosure at the queued Welcome gate: {error}"
        );
        assert_eq!(
            owned_welcome_footprint(
                pool,
                realm,
                &genesis.event.require_realm_id().expect("Realm fixture")
            )
            .await,
            denied
        );
    }
    // Consecutive read and delivery restrictions constitute one interruption.
    Box::pin(commit_agent_management_policy(
        pool, &previous, controller, revision, "allow", "deliver",
    ))
    .await;
    let resumed = read(pool, realm, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(generation(&resumed), generation(&prior) + 1);
    Box::pin(confirm_welcome_audience(
        pool,
        sidecar_head,
        &resumed,
        &principal.history.founding_device_id,
        mls_genesis,
    ))
    .await;
    let confirmed = read(pool, realm, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(confirmed.desired_agents, resumed.desired_agents);
}

pub(super) fn boxed_owned_welcome(
    case: OwnedWelcomeCase,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(move || consumed_sidecar_agent_scenario(Some(case), AgentScenario::Consume))
}

use super::*;

pub(super) async fn owned_welcome_footprint(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
    pcr: &arkret_wire::RealmId,
) -> String {
    expected_welcome_footprint(pool, realm, pcr, false).await
}

pub(super) async fn expected_welcome_footprint(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
    pcr: &arkret_wire::RealmId,
    defer_queued: bool,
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
    let mut deliveries = diesel::sql_query(
        "SELECT jsonb_build_object( \
         'welcomes',(SELECT COALESCE(jsonb_agg(to_jsonb(w) ORDER BY welcome_id),'[]'::jsonb) FROM mls_welcome_deliveries w WHERE w.realm_id=$1 OR EXISTS (SELECT 1 FROM sidecar_current_states s WHERE s.source_realm_id=$1 AND s.sidecar_id=w.delivery_json#>>'{effective_scope,realm_id}')), \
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
    // A recoverable delivery policy refusal must defer each affected queued
    // Welcome. Project only this transition onto the expected (pre-read) rows.
    if defer_queued {
        for welcome in deliveries["welcomes"].as_array_mut().unwrap() {
            if welcome["state"] == "queued" {
                welcome["state"] = serde_json::json!("deferred");
            }
        }
    }
    // Assert digests rather than rendering private Welcome bytes on failure.
    arkret_canonical::canonical_sha256(&serde_json::json!([ordinary, control, deliveries])).unwrap()
}

pub(super) async fn grant_welcome_permission(
    pool: &coland_storage_postgres::PgPool,
    head: &coland_storage::AuthorityCommitTransaction,
    cut: &coland_storage_postgres::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    device: &arkret_wire::DeviceId,
    genesis: &arkret_wire::EventId,
) -> coland_storage::AuthorityCommitTransaction {
    let agent = cut.desired_agents.first().unwrap();
    let view = PgAuthorityCommitStore { pool: pool.clone() }
        .sidecar_views_for_controller(
            &cut.controller_account_id,
            Some(&cut.source_realm_id),
            device,
        )
        .await
        .unwrap()
        .into_iter()
        .find(|v| v.sidecar.id == cut.realm_id)
        .unwrap();
    assert_eq!(view.mls_context.genesis_event_ref, *genesis);
    let expected_commit_id = view
        .current_permissions
        .unwrap()
        .into_iter()
        .find(|p| p.agent_account_id == agent.agent_account_id)
        .unwrap()
        .permission_commit_id;
    let payload =
        arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload {
            agent_account_id: agent.agent_account_id.clone(),
            controller_join_event_id: cut.controller_join_event_ref.clone(),
            agent_join_event_id: agent.agent_join_event_ref.clone(),
            admission_generation: agent.admission_generation,
            expected_commit_id,
            reply_allowed: true,
            call_initiate_allowed: false,
            allowed_call_media: arkret_models_collaboration::call_invitation::CallInvitationMedia {
                audio: false,
                video: false,
                screen: false,
            },
            recording_allowed: false,
            transcription_allowed: false,
        };
    submit_reply_permission(
        pool,
        head,
        arkret_wire::ScopeRef::Realm {
            realm_id: cut.realm_id.clone(),
        },
        arkret_wire::ActorId::account(cut.controller_account_id.clone()),
        payload,
    )
    .await
}

pub(super) async fn submit_reply_permission(
    pool: &coland_storage_postgres::PgPool,
    head: &coland_storage::AuthorityCommitTransaction,
    scope: arkret_wire::ScopeRef,
    actor: arkret_wire::ActorId,
    payload: arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload,
) -> coland_storage::AuthorityCommitTransaction {
    payload.validate().unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
        .max(head.commit.committed_at);
    let event = ordinary_realm::event_for_actor(
        EventKind::SidecarPermissionSet,
        scope,
        actor,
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
        station_history,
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
    let home = principal.unit.transactions[0]
        .event
        .require_realm_id()
        .unwrap();
    let mut credentials = input.clone();
    credentials.future_materials.clear();
    let reader = coland_storage::OwnerSidecarHistoryReader {
        holder: coland_storage::SidecarHistoryHolder::Agent {
            account: agent.clone(),
            controller: controller.clone(),
            credentials: Box::new(credentials),
        },
        station_history,
    };
    let handshake = |allowed| {
        fixture_future(|| check_pending_originals(&store, &reader, &home, sidecar_head, allowed))
    };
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

    assert_queued_claim(pool, welcome).await;
    handshake(true).await;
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
        handshake(false).await;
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
            key_id: arkret_wire::AgentKeyId::new(key_event.payload["key_id"].as_str().unwrap())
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
        // This is a committed PCR key revocation, not a substituted selector.
        handshake(false).await;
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

    fixture_future(|| check_reader_substitutions(&store, &reader, &home, sidecar_head, genesis))
        .await;
    assert_queued_claim(pool, welcome).await;
    handshake(true).await;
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
    handshake(false).await;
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
    handshake(true).await;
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
        handshake(false).await;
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
    // Allowing access again cannot carry an old Add into a new admission.
    assert_queued_claim(pool, welcome).await;
    handshake(false).await;
    Box::pin(grant_welcome_permission(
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
    // Even a newly signed permission for this new generation is not an Add.
    assert_queued_claim(pool, welcome).await;
    handshake(false).await;
}

pub(super) fn boxed_owned_welcome(
    case: OwnedWelcomeCase,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(move || consumed_sidecar_agent_scenario(Some(case), AgentScenario::Consume))
}

async fn assert_queued_claim(
    pool: &coland_storage_postgres::PgPool,
    welcome: &arkret_wire::MlsWelcomeDelivery,
) {
    use diesel::sql_types::{BigInt, Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let row = diesel::sql_query(
        "SELECT count(*) AS n FROM mls_welcome_deliveries d
         JOIN keypackage_claim_welcome_bindings b
           ON b.welcome_id=d.welcome_id AND b.claim_id=d.keypackage_claim_ref
         JOIN peer_keypackage_claims p USING (source_id,claim_request_token)
         WHERE d.welcome_id=$1 AND d.delivery_json=$2 AND d.state='queued'
           AND b.commit_event_ref=$3 AND b.claim_id=$4
           AND b.consume_receipt IS NULL AND p.consume_receipt IS NULL AND p.state='claimed'",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(welcome))
    .bind::<Text, _>(welcome.commit_event_ref.as_str())
    .bind::<Text, _>(welcome.keypackage_claim_ref.as_str())
    .get_result::<Count>(&mut *pool.get().await.unwrap())
    .await
    .unwrap();
    assert_eq!(
        row.n, 1,
        "the original claim and Welcome must still be pending"
    );
}

/// Deliberately present mismatched credentials against the same unmodified
/// queue. These are reader substitutions, not accepted authorization changes.
async fn check_reader_substitutions(
    store: &PgAuthorityCommitStore,
    reader: &coland_storage::OwnerSidecarHistoryReader,
    home: &RealmId,
    add: &coland_storage::AuthorityCommitTransaction,
    agent_genesis: &coland_storage::AuthorityCommitTransaction,
) {
    enum Mismatch {
        Method,
        AuthorizationEvent,
        AuthorizationCommit,
        Project,
    }
    use Mismatch::*;
    for change in [Method, AuthorizationEvent, AuthorizationCommit, Project] {
        let mut wrong = reader.clone();
        let coland_storage::SidecarHistoryHolder::Agent { credentials, .. } = &mut wrong.holder
        else {
            unreachable!()
        };
        let endpoint = credentials.agent_endpoint.as_mut().unwrap();
        let details = &mut credentials.agent_session_scope.as_mut().unwrap().1;
        match change {
            Method => {
                let (did, _) = endpoint
                    .verification_method
                    .as_str()
                    .split_once('#')
                    .unwrap();
                let other =
                    arkret_wire::DidUrl::new(format!("{did}#other-pending-runtime")).unwrap();
                assert_ne!(endpoint.verification_method, other);
                endpoint.verification_method = other;
            }
            AuthorizationEvent => {
                // Use a real, different Event in this Agent's accepted PCR.
                assert_eq!(
                    endpoint.authorization_ref.stream_ref,
                    agent_genesis.commit.stream_ref
                );
                assert_ne!(
                    endpoint.authorization_ref.event_id,
                    agent_genesis.event.event_id
                );
                endpoint.authorization_ref = arkret_wire::CommittedEventRef {
                    event_id: agent_genesis.event.event_id.clone(),
                    commit_id: agent_genesis.commit.commit_id.clone(),
                    stream_position: agent_genesis.commit.stream_position,
                    stream_ref: agent_genesis.commit.stream_ref.clone(),
                };
                details.agent_key_authorization_ref = agent_genesis.event.event_id.clone();
            }
            AuthorizationCommit => {
                assert_ne!(
                    endpoint.authorization_ref.commit_id,
                    agent_genesis.commit.commit_id
                );
                endpoint.authorization_ref.commit_id = agent_genesis.commit.commit_id.clone();
            }
            Project => {
                assert_ne!(details.realm_ids.as_slice(), std::slice::from_ref(home));
                details.realm_ids = vec![home.clone()];
                details.resources.realm_ids = vec![home.clone()];
            }
        }
        fixture_future(|| check_pending_originals(store, &wrong, home, add, false)).await;
    }
}

async fn check_pending_originals(
    store: &PgAuthorityCommitStore,
    reader: &coland_storage::OwnerSidecarHistoryReader,
    home: &RealmId,
    add: &coland_storage::AuthorityCommitTransaction,
    allowed: bool,
) {
    use arkret_models_identity::{
        HistoricalSignerKeyQuerySender, HistoricalTargetRef, SignerKeyQuerySelector,
    };
    use diesel_async::RunQueryDsl;
    // A storage failure must never be mistaken for a successful rejection.
    fn withheld<T>(result: coland_storage::PersistenceResult<Option<T>>) {
        use coland_storage::PersistenceError;
        match result {
            Ok(None)
            | Err(
                PersistenceError::Conflict(_)
                | PersistenceError::NotFound(_)
                | PersistenceError::SchemaViolation(_),
            ) => {}
            Ok(Some(_)) => panic!("unexpected pending disclosure"),
            Err(error) => panic!("pending disclosure lookup failed: {error}"),
        }
    }
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        commit_json: serde_json::Value,
    }
    let stream = &add.commit.stream_ref;
    let station = &reader.account().station_id;
    let rows = diesel::sql_query(
        "SELECT commit_json FROM stream_commits WHERE stream_ref=$1 ORDER BY stream_position",
    )
    .bind::<diesel::sql_types::Jsonb, _>(serde_json::json!(stream))
    .load::<Row>(&mut *store.pool.get().await.unwrap())
    .await
    .unwrap();
    assert!(rows.len() >= 5);
    let mut selectors = Vec::new();
    let mut expected = Vec::new();
    for row in rows {
        let commit: arkret_wire::StreamCommit = serde_json::from_value(row.commit_json).unwrap();
        let event = &commit.event_ref;
        let target = allowed && (commit.stream_position == 0 || event == &add.event.event_id);
        let result = store
            .private_sidecar_originals(reader, home, std::slice::from_ref(event), &[], station)
            .await;
        if target {
            let (originals, mut guard) = result
                .unwrap_or_else(|error| {
                    panic!("pending position {}: {error}", commit.stream_position)
                })
                .unwrap_or_else(|| {
                    panic!("missing pending original at {}", commit.stream_position)
                });
            assert_eq!(originals.len(), 1);
            assert_eq!(originals[0].0.commit, commit);
            assert!(guard.prepare_handoff().await);
            guard.finish().await.unwrap();
        } else {
            withheld(result);
        }
        let original = store.committed_event(event).await.unwrap().unwrap();
        let device = original.event.account_device_producer().unwrap().unwrap();
        let selector = |position, commit_id| SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::AccountDevice {
                actor: original.event.actor_id.clone(),
                device_id: device.device_id.clone(),
                verification_method: original
                    .event
                    .producer_proof
                    .as_ref()
                    .unwrap()
                    .verification_method
                    .clone(),
                committed_event_ref: HistoricalTargetRef {
                    event_id: event.clone(),
                    commit_id,
                    stream_position: position,
                },
            },
        };
        selectors.push(selector(
            commit.stream_position + 1,
            commit.commit_id.clone(),
        ));
        // A correct EventId and position do not qualify a different Commit.
        if commit.stream_position == 0 {
            selectors.push(selector(0, add.commit.commit_id.clone()));
        } else if event == &add.event.event_id {
            selectors.push(selector(
                commit.stream_position,
                commit.previous_commit_ref.clone().unwrap(),
            ));
        }
        let exact = selector(commit.stream_position, commit.commit_id.clone());
        if target {
            expected.push((event.clone(), exact.clone()));
        }
        selectors.push(exact);
    }
    let result = store
        .private_sidecar_originals(reader, home, &[], &selectors, station)
        .await;
    if allowed {
        assert_eq!(expected.len(), 2);
        let (originals, mut guard) = result.unwrap().expect("both exact signer slots");
        assert_eq!(
            originals
                .iter()
                .map(|(full, key)| (full.event.event_id.clone(), key.selector().clone()))
                .collect::<Vec<_>>(),
            expected
        );
        assert!(guard.prepare_handoff().await);
        guard.finish().await.unwrap();
    } else {
        withheld(result);
    }
    assert!(
        store
            .owner_sidecar_history_material(reader, stream, station)
            .await
            .is_err(),
        "the pending Add does not authorize a snapshot"
    );
}

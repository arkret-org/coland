use super::*;

pub(super) async fn native_reply_human_scoped_request(
    pool: &coland_storage_postgres::PgPool,
    template: &coland_storage::AuthorityCommitTransaction,
    previous: Option<&coland_storage::AuthorityCommitTransaction>,
    kind: EventKind,
    scope: arkret_wire::ScopeRef,
    actor: arkret_wire::ActorId,
    payload: serde_json::Value,
) -> coland_storage::EventCommitRequest {
    let at =
        previous.unwrap_or(template).commit.committed_at + jiff::SignedDuration::from_millis(1);
    let event = ordinary_realm::event_for_actor(kind, scope.clone(), actor, payload, at);
    let mut request = ordinary_realm::request_for_event(template, event, at);
    request.authority_commit.commit.stream_ref =
        arkret_wire::StreamRef::from_scope(&scope, None).unwrap();
    request.authority_commit.commit.stream_position =
        previous.map(|p| p.commit.stream_position + 1).unwrap_or(0);
    request.authority_commit.commit.previous_commit_ref =
        previous.map(|p| p.commit.commit_id.clone());
    Box::pin(ordinary_realm::source_request(pool, request)).await
}

pub(super) async fn native_reply_key_revoke_request(
    fixture: &NativeReplyPreparationFixture,
) -> coland_storage::AgentControlAdmissionWrite {
    let agent = &fixture.original.agents[0];
    let store = PgAuthorityCommitStore {
        pool: fixture.original.pool.clone(),
    };
    let key = store
        .committed_event(&agent.endpoint.authorization_ref.event_id)
        .await
        .unwrap()
        .unwrap();
    let at = arkret_canonical::Timestamp::now()
        .max(key.commit.committed_at + jiff::SignedDuration::from_millis(1));
    let payload = arkret_models_collaboration::events_payloads::agent::AgentKeyRevokePayload {
        agent_id: agent.account.principal_id.clone(),
        key_id: arkret_wire::AgentKeyId::new(
            agent
                .endpoint
                .verification_method
                .as_str()
                .split_once('#')
                .unwrap()
                .1,
        )
        .unwrap(),
        revoked_by: fixture
            .original
            .controller
            .history
            .account
            .principal_id
            .clone(),
        revoked_at: at,
        reason: None,
    };
    let mut event = ordinary_realm::event_for_actor(
        EventKind::AgentKeyRevoke,
        arkret_wire::ScopeRef::Realm {
            realm_id: agent.endpoint.pcr_realm_id.clone(),
        },
        arkret_wire::ActorId::account(agent.account.clone()),
        serde_json::to_value(payload).unwrap(),
        at,
    );
    event.executed_by = key.event.executed_by.clone();
    event.authorization_ref = key.event.authorization_ref.clone();
    let event = device_authorization_history::sign_event(
        event,
        fixture
            .original
            .controller
            .history
            .device_verification_method
            .clone(),
        fixture
            .original
            .controller
            .history
            .founding_device_signing_seed,
    );
    let commit = sidecar_agent::station_successor(
        &key.commit,
        &event,
        &fixture.original.station.did,
        (at - key.commit.committed_at)
            .as_secs()
            .saturating_add(1)
            .max(1),
    );
    let authority = store
        .current_authority(&agent.endpoint.pcr_realm_id)
        .await
        .unwrap()
        .unwrap();
    coland_storage::AgentControlAdmissionWrite {
        commit: coland_storage::AuthorityCommitTransaction {
            expected_authority: authority,
            event,
            commit: commit.clone(),
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        },
        queued_at: commit.committed_at,
        agent_runtime_key_claim: None,
    }
}

pub(super) async fn fixture_agent_control_step(
    pool: coland_storage_postgres::PgPool,
    request: coland_storage::AgentControlAdmissionWrite,
) -> coland_storage::PersistenceResult<coland_storage::AgentControlAdmissionOutcome> {
    fixture_step(fixture_future(|| async move {
        Box::pin(historical_control_source::admit_control(
            &coland_storage_postgres::PgActorProfileStore { pool: pool.clone() },
            &pool,
            request,
        ))
        .await
    }))
    .await
}

pub(super) async fn native_reply_preparation_fixture(
    controller_constraints: Option<serde_json::Value>,
    grant_message: bool,
    lifetime: jiff::SignedDuration,
) -> NativeReplyPreparationFixture {
    native_reply_preparation_fixture_with_body(
        controller_constraints,
        grant_message,
        lifetime,
        true,
    )
    .await
}

pub(super) fn native_reply_preparation_fixture_with_body(
    controller_constraints: Option<serde_json::Value>,
    grant_message: bool,
    lifetime: jiff::SignedDuration,
    grant_body: bool,
) -> Pin<Box<dyn Future<Output = NativeReplyPreparationFixture> + Send>> {
    fixture_step(fixture_future(|| async move {
        Box::pin(build_native_reply_preparation_fixture(
            controller_constraints,
            grant_message,
            lifetime,
            grant_body,
        ))
        .await
    }))
}

async fn build_native_reply_preparation_fixture(
    controller_constraints: Option<serde_json::Value>,
    grant_message: bool,
    lifetime: jiff::SignedDuration,
    grant_body: bool,
) -> NativeReplyPreparationFixture {
    use coland_storage::AgentParticipationStore;
    let original = fixture_step(boxed_owned_consumer_fixture(1)).await;
    let realm = original
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let mut head = original.head.clone();
    if grant_message {
        for actor in [
            arkret_wire::ActorId::account(original.controller.history.account.clone()),
            arkret_wire::ActorId::account(original.agents[0].account.clone()),
        ] {
            let constraints = if actor.as_account_id() == Some(&original.controller.history.account)
            {
                controller_constraints.clone()
            } else {
                None
            };
            let request = Box::pin(owned_consumer_root_grant(
                &original,
                &head,
                &actor,
                &["ak.message.create"],
                serde_json::json!([{"kind":"realm","realm_id":realm}]),
                constraints,
            ))
            .await;
            fixture_commit_step(&original.pool, request.clone())
                .await
                .unwrap();
            head = request.authority_commit;
        }
    }
    if grant_body {
        for actor in [
            arkret_wire::ActorId::account(original.controller.history.account.clone()),
            arkret_wire::ActorId::account(original.agents[0].account.clone()),
        ] {
            let request = Box::pin(owned_consumer_root_grant(
                &original,
                &head,
                &actor,
                &[arkret_wire::CapabilityActionId::ObjectReadContent.as_str()],
                serde_json::json!([{"kind":"realm","realm_id":realm}]),
                None,
            ))
            .await;
            fixture_commit_step(&original.pool, request.clone())
                .await
                .unwrap();
            head = request.authority_commit;
        }
    }
    assert!(
        coland_storage_postgres::PgAgentParticipationStore {
            pool: original.pool.clone(),
        }
        .compare_and_swap_selection(
            serde_json::json!({"agent_id":original.agents[0].account.principal_id,
            "scope_kind":"realm","scope_key":format!("realm:{realm}"),
            "realm_id":realm,"scope":{"kind":"realm","realm_id":realm},
            "version":2,"message_creation_allowed":true,"reaction_addition_allowed":false,
            "reaction_removal_allowed":false,"third_party_mention_delivery_allowed":true,
            "acting_on_behalf_allowed":false}),
            1,
        )
        .await
        .unwrap()
    );
    let _effective_scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let at = head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let strand_request = Box::pin(ordinary_realm::source_request(
        &original.pool,
        ordinary_realm::next_request_for_actor(
            &head,
            EventKind::StrandCreate,
            arkret_wire::ActorId::account(original.founder.clone()),
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1",
                "realm_id":realm,"tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Native public reply input"},"state":"active",
                "created_by":arkret_wire::ActorId::account(original.founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(at)}}),
            at,
        ),
    ))
    .await;
    fixture_commit_step(&original.pool, strand_request.clone())
        .await
        .unwrap();
    let strand =
        arkret_wire::StrandId::from_event_id(&strand_request.authority_commit.event.event_id);
    let message = Box::pin(ordinary_realm::source_request(
        &original.pool,
        ordinary_realm::next_request_for_actor(
            &strand_request.authority_commit,
            EventKind::MessageCreate,
            arkret_wire::ActorId::account(original.founder.clone()),
            ordinary_realm::message_payload(&strand, "Accepted third-party native reply source"),
            at + jiff::SignedDuration::from_millis(1),
        ),
    ))
    .await;
    fixture_commit_step(&original.pool, message.clone())
        .await
        .unwrap();
    let source = PgAuthorityCommitStore {
        pool: original.pool.clone(),
    }
    .committed_event(&message.authority_commit.event.event_id)
    .await
    .unwrap()
    .unwrap();
    let source = arkret_wire::CommittedEventFullView {
        event: source.event,
        commit: source.commit,
    };
    source.validate_shape().unwrap();
    assert_eq!(
        source.event.event_id,
        message.authority_commit.event.event_id
    );
    assert_eq!(
        source.commit.commit_id,
        message.authority_commit.commit.commit_id
    );
    assert_eq!(
        source.event.actor_id.as_account_id(),
        Some(&original.founder)
    );
    let agent = &original.agents[0];
    let http = Box::pin(owned_consumer_http_for_endpoint_with_storage(
        ConsumerEndpointFixture {
            pool: &original.pool,
            station: &original.station,
            controller: &original.controller.history.account,
            realm: &realm,
            agent: &agent.account,
            endpoint: &agent.endpoint,
            vault: &agent._vault,
        },
        None,
        lifetime,
        None,
    ))
    .await;
    let mut response = Box::pin(owned_consumer_http_get(
        &http,
        &format!("/_arkret/self/committed-events/{}", source.event.event_id),
        "ak.self.committed_event.resource.get.v1",
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "native_reply_exact_input_authenticated_baseline",
    )
    .await;
    let delivered =
        owned_consumer_take_response_json::<arkret_wire::CommittedEventView>(&mut response)
            .await
            .unwrap();
    assert!(
        delivered == arkret_wire::CommittedEventView::Full(source.clone()),
        "normal DPoP route returns the same complete accepted source before native preparation"
    );
    let evidence = Box::pin(http.state.qualified_agent_scope_evidence(&agent.endpoint))
        .await
        .unwrap();
    let observed = Box::pin(management_current_for_accounts(
        &original.pool,
        &original.station,
        &[
            original.controller.history.account.clone(),
            original.founder.clone(),
        ],
    ))
    .await;
    let input = coland_storage::AccountContentDeliveryInput {
        realms: vec![realm],
        committed_events: vec![arkret_wire::CommittedEventView::Full(source.clone())],
        agent_endpoint: Some(agent.endpoint.clone()),
        qualified_agent_scope_evidence: Some(evidence),
        credential_expires_at: Some(http.grant_expires_at),
        agent_session_scope: Some(http.delivery_session_scope.clone()),
        account_status_observations: observed.observations,
        ..Default::default()
    };
    NativeReplyPreparationFixture {
        original,
        _http: http,
        head: message.authority_commit,
        strand,
        source,
        input,
    }
}

pub(super) fn native_reply_preparation_step(
    fixture: &NativeReplyPreparationFixture,
    input: &coland_storage::AccountContentDeliveryInput,
    deployment: arkret_models_kernel::governance::agent_participation::ParticipationBits,
) -> FixtureStoreFuture<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
    let pool = fixture.original.pool.clone();
    let agent = fixture.original.agents[0].account.clone();
    let controller = fixture.original.controller.history.account.clone();
    let caller = fixture.original.founder.clone();
    let station = fixture.original.station.core.clone();
    let source = fixture.source.clone();
    let strand = fixture.strand.clone();
    let input = input.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgAuthorityCommitStore { pool }
                .acquire_native_message_reply_preparation(
                    coland_storage::NativeMessageReplyPreparation {
                        agent: &agent,
                        controller: &controller,
                        caller: &caller,
                        station: &station,
                        source: &source,
                        strand: &strand,
                        input: &input,
                        deployment,
                    },
                )
                .await
        }))
        .await
    })
}

pub(super) async fn native_reply_refused_unchanged(
    fixture: &NativeReplyPreparationFixture,
    input: &coland_storage::AccountContentDeliveryInput,
    deployment: arkret_models_kernel::governance::agent_participation::ParticipationBits,
) {
    let realm = &fixture
        .source
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let before = owned_consumer_footprint(&fixture.original.pool, realm).await;
    let result = native_reply_preparation_step(fixture, input, deployment).await;
    assert!(
        result.is_err(),
        "native authoring must not return a provider preparation guard"
    );
    drop(result);
    assert!(before == owned_consumer_footprint(&fixture.original.pool, realm).await);
}

pub(super) async fn native_reply_policy_deny(
    fixture: &NativeReplyPreparationFixture,
    operation: &str,
) {
    let at = fixture.head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let policy = format!("ak:policy:{}", uuid::Uuid::now_v7());
    let request = Box::pin(ordinary_realm::source_request(&fixture.original.pool,
        ordinary_realm::next_request_for_actor(&fixture.head, EventKind::PolicySet,
            arkret_wire::ActorId::account(fixture.original.founder.clone()),
            serde_json::json!({"policy_id":policy,"expected_commit_id":null,
                "value":{"schema":"ak.schema.policy.v1","id":policy,
                    "realm_id":fixture.source.event.require_realm_id().expect("Realm fixture"),"policy_kind":"agent",
                    "default_effect":"allow",
                    "created_by":arkret_wire::ActorId::account(fixture.original.founder.clone()),
                    "created_at":arkret_canonical::format_timestamp_canonical(at),
                    "rules":[{"rule_key":"native_reply_current_deny","kind":"agent","effect":"deny",
                        "agent_target":{"kind":"controller","controller_account_id":fixture.original.controller.history.account},
                        "agent_operations":[operation]}]}}), at))).await;
    fixture_commit_step(&fixture.original.pool, request)
        .await
        .unwrap();
}

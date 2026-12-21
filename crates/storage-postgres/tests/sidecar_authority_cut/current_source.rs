use super::*;

// Attach the production-verified private ceiling before exercising grant
// current reducers. Tampered source projections must still fail in the UOW.
async fn owned_current_signed_request(
    fixture: &OwnedConsumerFixture,
    request: coland_storage::EventCommitRequest,
    evidence: &coland_storage::VerifiedAgentScopeEvidence,
) -> coland_storage::EventCommitRequest {
    let mut request = Box::pin(ordinary_realm::source_request(&fixture.pool, request)).await;
    if request.authority_commit.event.kind == EventKind::CapabilityGrant {
        request.agent_grant_scope_evidence = Some(evidence.clone());
    }
    request
}

pub(super) async fn owned_agent_signed_current_source_journey() {
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
    use arkret_wire::{ActorId, CapabilityActionId};
    use coland_storage::{CapabilityGrantCurrentStateStore, CapabilityGrantCurrentStatus};
    use coland_storage_postgres::PgCapabilityGrantCurrentStateStore;
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    let fixture = boxed_owned_consumer_fixture(1).await;
    let pool = &fixture.pool;
    let controller = &fixture.controller.history.account;
    let agent = &fixture.agents[0];
    let authority = PgAuthorityCommitStore { pool: pool.clone() };
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let evidence =
        owned_consumer_grant_scope_step(agent._vault.state.clone(), agent.endpoint.clone()).await;
    let at = fixture
        .head
        .commit
        .committed_at
        .max(arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ));
    let source = IssuerAuthorityRef::OwnedAgent {
        realm_id: realm.clone(),
        controller_account_id: controller.clone(),
        controller_join_event_id: fixture.controller_join.event.event_id.clone(),
        agent_join_event_id: agent.join.event.event_id.clone(),
    };
    let body = serde_json::json!({"schema":"ak.schema.capability.v1","realm_id":realm,
        "issuer_actor_id":ActorId::account(controller.clone()),"subject":ActorId::account(agent.account.clone()),
        "actions":[CapabilityActionId::EventRead],"resources":[{"kind":"realm","realm_id":realm}],
        "constraints":[{"constraint_kind":"authority_control","effect":"allow",
            "max_authority_depth":0,"authority_regrant_allowed":false}],
        "issuer_authority_refs":[source],
        "issued_at":arkret_canonical::format_timestamp_canonical(at + jiff::SignedDuration::from_secs(2))});
    let currents = PgCapabilityGrantCurrentStateStore { pool: pool.clone() };
    // A wrong immutable generation and an unsupported admin action cannot
    // turn the current principal projection into an issuance source.
    for (name, invalid_body) in [
        ("stale_join", {
            let mut value = body.clone();
            value["issuer_authority_refs"][0]["agent_join_event_id"] = serde_json::json!(
                arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [92; 32])
            );
            value
        }),
        ("admin_action", {
            let mut value = body.clone();
            value["actions"] = serde_json::json!(["ak.capability.grant"]);
            value
        }),
    ] {
        let candidate = ordinary_realm::next_request_for_actor(
            &fixture.head,
            EventKind::CapabilityGrant,
            ActorId::account(controller.clone()),
            serde_json::json!({"grant":invalid_body}),
            at + jiff::SignedDuration::from_secs(2),
        );
        let candidate = owned_current_signed_request(&fixture, candidate, &evidence).await;
        assert!(
            fixture_commit_step(pool, candidate.clone()).await.is_err(),
            "{name}"
        );
        assert!(
            authority
                .queued_event(&candidate.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            currents
                .get(
                    realm,
                    &arkret_wire::GrantId::from_event_id(
                        &candidate.authority_commit.event.event_id
                    )
                )
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            authority
                .stream_head(&fixture.head.commit.stream_ref)
                .await
                .unwrap()
                .unwrap()
                .commit_id,
            fixture.head.commit.commit_id
        );
    }
    #[derive(diesel::QueryableByName)]
    struct CurrentValue {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    // Corrupt only the fixture's private current projection. Its actual
    // canonical signed source stays intact, so liveness cannot use raw rows.
    for (name, read, update, broken) in [
        (
            "provision_whole_value",
            "SELECT value FROM agent_provisioning_current_states WHERE agent_id=$1",
            "UPDATE agent_provisioning_current_states SET value=$2 WHERE agent_id=$1",
            "provision",
        ),
        (
            "status_whole_value",
            "SELECT value FROM agent_status_current_states WHERE agent_id=$1",
            "UPDATE agent_status_current_states SET value=$2 WHERE agent_id=$1",
            "status",
        ),
        (
            "accountability_whole_value",
            "SELECT value FROM identity_accountability_current_states WHERE subject_id=$1",
            "UPDATE identity_accountability_current_states SET value=$2 WHERE subject_id=$1",
            "accountability",
        ),
    ] {
        let mut conn = pool.get().await.unwrap();
        let original = diesel::sql_query(read)
            .bind::<Text, _>(agent.account.principal_id.as_str())
            .get_result::<CurrentValue>(&mut *conn)
            .await
            .unwrap()
            .value;
        let mut forged = original.clone();
        match broken {
            "provision" => {
                forged["requested_scope_digest"] =
                    serde_json::json!(format!("sha256:{}", "e".repeat(64)))
            }
            "status" => forged = serde_json::json!("paused"),
            "accountability" => {
                forged["not_before"] = serde_json::json!("2099-01-01T00:00:00.000Z")
            }
            _ => unreachable!(),
        }
        diesel::sql_query(update)
            .bind::<Text, _>(agent.account.principal_id.as_str())
            .bind::<Jsonb, _>(&forged)
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        let candidate = ordinary_realm::next_request_for_actor(
            &fixture.head,
            EventKind::CapabilityGrant,
            ActorId::account(controller.clone()),
            serde_json::json!({"grant":body}),
            at + jiff::SignedDuration::from_secs(2),
        );
        let candidate = owned_current_signed_request(&fixture, candidate, &evidence).await;
        assert!(
            fixture_commit_step(pool, candidate.clone()).await.is_err(),
            "{name}"
        );
        assert!(
            authority
                .queued_event(&candidate.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none(),
            "{name}"
        );
        assert!(
            currents
                .get(
                    realm,
                    &arkret_wire::GrantId::from_event_id(
                        &candidate.authority_commit.event.event_id
                    )
                )
                .await
                .unwrap()
                .is_none(),
            "{name}"
        );
        assert_eq!(
            authority
                .stream_head(&fixture.head.commit.stream_ref)
                .await
                .unwrap()
                .unwrap()
                .commit_id,
            fixture.head.commit.commit_id,
            "{name}"
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(update)
            .bind::<Text, _>(agent.account.principal_id.as_str())
            .bind::<Jsonb, _>(&original)
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    // Even an otherwise identical projection cannot prove acceptance when its
    // original native signer witness was lost.
    let mut conn = pool.get().await.unwrap();
    let original = diesel::sql_query(
        "SELECT self_admission_provenance AS value FROM producer_signer_keys WHERE commit_id=$1",
    )
    .bind::<Text, _>(agent.genesis.commit.commit_id.as_str())
    .get_result::<CurrentValue>(&mut *conn)
    .await
    .unwrap()
    .value;
    diesel::sql_query(
        "UPDATE producer_signer_keys SET self_admission_provenance='{}'::jsonb WHERE commit_id=$1",
    )
    .bind::<Text, _>(agent.genesis.commit.commit_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let missing = ordinary_realm::next_request_for_actor(
        &fixture.head,
        EventKind::CapabilityGrant,
        ActorId::account(controller.clone()),
        serde_json::json!({"grant":body}),
        at + jiff::SignedDuration::from_secs(2),
    );
    let missing = owned_current_signed_request(&fixture, missing, &evidence).await;
    assert!(fixture_commit_step(pool, missing.clone()).await.is_err());
    assert!(
        authority
            .queued_event(&missing.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        currents
            .get(
                realm,
                &arkret_wire::GrantId::from_event_id(&missing.authority_commit.event.event_id)
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        authority
            .stream_head(&fixture.head.commit.stream_ref)
            .await
            .unwrap()
            .unwrap()
            .commit_id,
        fixture.head.commit.commit_id
    );
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE producer_signer_keys SET self_admission_provenance=$2 WHERE commit_id=$1",
    )
    .bind::<Text, _>(agent.genesis.commit.commit_id.as_str())
    .bind::<Jsonb, _>(original)
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let create = ordinary_realm::next_request_for_actor(
        &fixture.head,
        EventKind::CapabilityGrant,
        ActorId::account(controller.clone()),
        serde_json::json!({"grant":body}),
        at + jiff::SignedDuration::from_secs(2),
    );
    let create = owned_current_signed_request(&fixture, create, &evidence).await;
    fixture_commit_step(pool, create.clone()).await.unwrap();
    let grant_id = arkret_wire::GrantId::from_event_id(&create.authority_commit.event.event_id);
    let current = currents.get(realm, &grant_id).await.unwrap().unwrap();
    assert_eq!(current.value.authority_depth, 1);
    assert_eq!(
        serde_json::to_value(&current.value.authority_root_ref).unwrap(),
        serde_json::json!(source)
    );
    assert_eq!(
        current.source.event_id,
        create.authority_commit.event.event_id
    );
    assert_eq!(
        current.revision.commit_id,
        create.authority_commit.commit.commit_id
    );
    assert_eq!(
        current.value.issuer_id,
        ActorId::account(controller.clone())
    );
    let leave = ordinary_realm::next_request_for_actor(
        &create.authority_commit,
        EventKind::MemberState,
        ActorId::account(controller.clone()),
        serde_json::json!({"member_actor_id":ActorId::account(controller.clone()),"membership":"leave"}),
        at + jiff::SignedDuration::from_secs(3),
    );
    let leave = owned_current_signed_request(&fixture, leave, &evidence).await;
    fixture_commit_step(pool, leave.clone()).await.unwrap();
    let revoke = ordinary_realm::next_request_for_actor(
        &leave.authority_commit,
        EventKind::CapabilityRevoke,
        ActorId::account(controller.clone()),
        serde_json::json!({"grant_id":grant_id,"expected_commit_id":current.revision.commit_id}),
        at + jiff::SignedDuration::from_secs(4),
    );
    let revoke = owned_current_signed_request(&fixture, revoke, &evidence).await;
    fixture_commit_step(pool, revoke.clone()).await.unwrap();
    let terminal = currents.get(realm, &grant_id).await.unwrap().unwrap();
    assert_eq!(terminal.status, CapabilityGrantCurrentStatus::Revoked);
    assert_eq!(
        terminal.source.event_id,
        revoke.authority_commit.event.event_id
    );
    assert_eq!(
        terminal.revision.commit_id,
        revoke.authority_commit.commit.commit_id
    );
    let _ = fixture_commit_step(pool, create).await;
    assert_eq!(
        currents
            .get(realm, &grant_id)
            .await
            .unwrap()
            .unwrap()
            .revision,
        terminal.revision
    );
    assert_eq!(
        currents
            .get(realm, &grant_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        CapabilityGrantCurrentStatus::Revoked
    );
}

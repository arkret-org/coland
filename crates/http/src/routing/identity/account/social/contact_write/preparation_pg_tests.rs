//! Production prestate and signed Contact commands over accepted Device/PCR histories.
use coland_storage::IdentityStoreRegistry as _;
use diesel_async::RunQueryDsl as _;
use futures_util::FutureExt as _;

use super::*;
use crate::routing::identity::contact_federation::pg_contracts::{admit_peer, fixture_and_state};

async fn session(fixture: &coland_test_support::agent_origin::OriginFixture) -> SessionRecord {
    session_for(fixture, &fixture.controller).await
}

async fn session_for(
    fixture: &coland_test_support::agent_origin::OriginFixture,
    principal: &coland_test_support::pcr_genesis::PcrGenesisFixture,
) -> SessionRecord {
    let account = &principal.history.account;
    let store = coland_storage_postgres::PgPersistenceStore::new(fixture.pool.clone());
    let actual = store.accounts().get(account).await.unwrap().unwrap();
    SessionRecord {
        token_hash: "contact-handler-port".into(),
        account_pk: Some(actual.pk),
        actor: account.principal_id.to_string(),
        endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
            device_id: principal.history.founding_device_id.to_string(),
        },
        audience: account.station_id.to_string(),
        session_public_key: None,
        issuer_clock: None,
        session_grant: Some(
            crate::routing::identity::auth_grant_dpop::tests::founding_device_grant(
                &principal.history.account,
                &principal.history.founding_device_id,
                &principal.history.events[1].event_id,
            ),
        ),
        expires_at: now() + jiff::SignedDuration::from_mins(10),
        created_at: now(),
        revoked_at: None,
    }
}

async fn command(
    fixture: &coland_test_support::agent_origin::OriginFixture,
    state: &AppState,
    session: &SessionRecord,
    seed: u8,
) -> (
    ContactPrestateRequestBody,
    ContactOperationRequestBody,
    IdempotencyKey,
    Box<coland_test_support::pcr_genesis::PcrGenesisFixture>,
) {
    let peer = Box::pin(admit_peer(fixture, seed)).await;
    // Same-Station routing requires a local Account in addition to PCR history.
    let account = &peer.history.account;
    coland_storage_postgres::PgPersistenceStore::new(fixture.pool.clone())
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: account.principal_id.clone(),
            station_id: account.station_id.clone(),
            localpart: format!("contact-peer-{seed}"),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: now(),
        })
        .await
        .unwrap();
    let query = ContactPrestateRequestBody {
        trust_domain: state.config().trust_domain.clone(),
        peer: ContactPeer::Human {
            account_id: peer.history.account.clone(),
        },
    };
    let initial = Box::pin(prestate(state, session, query.clone()))
        .await
        .unwrap();
    assert_eq!(initial.state, ContactPrestateState::NeverWritten);
    assert!(initial.own_direction_head.is_none());
    let history = &fixture.controller.history;
    let holder = holder_peer(state, session).await.unwrap();
    let realm_id = contact_authority_realm(state, session, &holder)
        .await
        .unwrap();
    let payload = ContactRequestedPayload {
        trust_domain_id: query.trust_domain.clone(),
        initial_contact_round_digest: None,
        revision: 1,
        predecessor_event_ref: None,
        peer: query.peer.clone(),
        granted_to_peer_scopes: vec![ContactScope::Presence],
        introduction_evidence_digest: contact_hash(
            "ak.contact.introduction_evidence.v1",
            &ContactIntroductionEvidence::SameStation,
        )
        .unwrap(),
        message: Some("  é  ".into()),
    };
    let event = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::ContactRequested.as_str(),
        arkret_wire::ScopeRef::Realm { realm_id },
        history.account.principal_id.clone(),
        history.account.station_id.clone(),
        serde_json::to_value(payload).unwrap(),
        now(),
    )
    .unwrap();
    let signed_event = coland_test_support::device_authorization_history::sign_event(
        event,
        history.device_verification_method.clone(),
        history.founding_device_signing_seed,
    );
    (
        query,
        ContactOperationRequestBody {
            signed_event,
            introduction_evidence: None,
        },
        IdempotencyKey::new(format!("contact-{}", uuid::Uuid::now_v7())).unwrap(),
        Box::new(peer),
    )
}

#[tokio::test]
async fn concurrent_signed_contact_requests_retain_one_durable_original() {
    let (fixture, state) = Box::pin(fixture_and_state()).await;
    let session = session(&fixture).await;
    let (query, body, key, _) = Box::pin(command(&fixture, &state, &session, 151)).await;
    let submit = || Box::pin(request(&state, &session, body.clone(), key.clone()));
    let (left, right) = tokio::join!(submit(), submit());
    let outcome = left.or(right).unwrap().0;
    assert!(matches!(
        outcome,
        ContactRequestResponseBody::Accepted { .. }
    ));
    let replay = submit().await.unwrap().0;
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&outcome).unwrap(),
        arkret_canonical::canonical_json_bytes(&replay).unwrap()
    );
    let current = Box::pin(prestate(&state, &session, query)).await.unwrap();
    assert_eq!(current.state, ContactPrestateState::WrittenPending);
    let head = current.own_direction_head.unwrap();
    assert_eq!(head.revision, 1);
    assert_eq!(head.head_event_id, body.signed_event.event_id);
    let mut conflict = body.clone();
    conflict.introduction_evidence = Some(ContactIntroductionEvidence::SameStation);
    let error = Box::pin(request(&state, &session, conflict, key.clone()))
        .await
        .err()
        .expect("same key with changed private material must conflict");
    assert_eq!(error.http_status().as_u16(), 409);
    assert_eq!(error.wire_code(), "duplicate_conflict");
    assert_eq!(submit().await.unwrap().0, outcome);
}

#[tokio::test]
async fn completion_failure_rolls_back_signed_command_and_prestate() {
    let (fixture, state) = Box::pin(fixture_and_state()).await;
    let session = session(&fixture).await;
    let (query, body, key, _) = Box::pin(command(&fixture, &state, &session, 152)).await;
    let target = query.peer.contact_actor_id();
    let target = target.as_account_id().unwrap();
    let ledger = state.persistence().invite_new_source_ledger_store();
    let before = ledger.retained_source_count(target).await.unwrap();
    let id = body.signed_event.event_id.to_string().replace('\'', "''");
    let trigger = format!("contact_fault_{}", uuid::Uuid::now_v7().simple());
    let mut conn = fixture.pool.get().await.unwrap();
    diesel::sql_query(format!("CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id='{id}' THEN RAISE EXCEPTION 'owned completion fault' USING ERRCODE='40001'; END IF; RETURN NEW; END; $$")).execute(&mut *conn).await.unwrap();
    diesel::sql_query(format!("CREATE TRIGGER {trigger} BEFORE INSERT ON contact_completion_intents FOR EACH ROW EXECUTE FUNCTION {trigger}()")).execute(&mut *conn).await.unwrap();
    drop(conn);
    let submit = || Box::pin(request(&state, &session, body.clone(), key.clone()));
    let result = std::panic::AssertUnwindSafe(async {
        assert!(submit().await.is_err());
        assert_eq!(ledger.retained_source_count(target).await.unwrap(), before);
        let current = Box::pin(prestate(&state, &session, query)).await.unwrap();
        assert_eq!(current.state, ContactPrestateState::NeverWritten);
        assert!(current.own_direction_head.is_none());
    })
    .catch_unwind()
    .await;
    let mut conn = fixture.pool.get().await.unwrap();
    diesel::sql_query(format!(
        "DROP TRIGGER {trigger} ON contact_completion_intents"
    ))
    .execute(&mut *conn)
    .await
    .unwrap();
    diesel::sql_query(format!("DROP FUNCTION {trigger}()"))
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    let recovered = submit().await.unwrap().0;
    let replay = submit().await.unwrap().0;
    assert_eq!(
        ledger.retained_source_count(target).await.unwrap(),
        before + 1
    );
    assert!(matches!(
        recovered,
        ContactRequestResponseBody::Accepted { .. }
    ));
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&recovered).unwrap(),
        arkret_canonical::canonical_json_bytes(&replay).unwrap()
    );
}

#[test]
fn contact_admission_preserves_problem_parent_and_reason() {
    for (reason, code, status) in [
        ("contact_lineage_conflict", "failed_precondition", 409),
        ("contact_scope_stale", "failed_precondition", 409),
        ("revision_unavailable", "temporarily_unavailable", 503),
    ] {
        let error = contact_admission_error(coland_services::ServiceError::Conflict(format!(
            "{reason}: cut changed"
        )));
        assert_eq!(error.http_status().as_u16(), status);
        assert_eq!(error.wire_code(), code);
        assert_eq!(error.reason_code.as_deref(), Some(reason));
    }
}

#[tokio::test]
async fn failed_contact_result_replays_only_for_its_exact_binding() {
    let (fixture, state) = Box::pin(fixture_and_state()).await;
    let session = session(&fixture).await;
    let (query, body, key, target) = Box::pin(command(&fixture, &state, &session, 153)).await;
    let accepted = Box::pin(request(&state, &session, body.clone(), key.clone()))
        .await
        .unwrap()
        .0;
    let event = &body.signed_event;
    let peer = query.peer.contact_actor_id();
    let pair = contact_record_for_lineage(&state, &event.actor_id, &peer)
        .await
        .unwrap()
        .unwrap();
    let binding = coland_storage::ContactCompletionBinding {
        authenticated_actor: event.actor_id.clone(),
        idempotency_key: format!("contact:{}:{}", event.kind.as_str(), key.as_str()),
        request_hash: arkret_canonical::canonical_sha256(&body).unwrap(),
    };
    let reason = ContactOperationRejectReason::ContactRoundConflict;
    assert!(
        state
            .consent_requests()
            .record_contact_failure(&binding, &peer, pair.updated_at, reason)
            .await
            .is_err()
    );
    assert_eq!(
        replay::<ContactRequestResponseBody>(&state, &binding, event)
            .await
            .unwrap(),
        Some(accepted)
    );
    let recipient = session_for(&fixture, &target).await;
    let realm_id = contact_authority_realm(&state, &recipient, &query.peer)
        .await
        .unwrap();
    let receipt = &pair.request_receipts[0];
    let payload = ContactAcceptedPayload {
        trust_domain_id: query.trust_domain,
        initial_contact_round_digest: None,
        revision: 1,
        predecessor_event_ref: None,
        peer: receipt.core.holder.clone(),
        contact_round_digest: canonical_contact_digest(&"unrelated round").unwrap(),
        request_event_ref: event.event_id.clone(),
        request_acceptance_receipt_digest: canonical_contact_digest(receipt).unwrap(),
        granted_to_peer_scopes: vec![ContactScope::Presence],
    };
    let signed_response = |payload: &ContactAcceptedPayload| {
        let draft = arkret_wire::test_support::raw_event_at(
            arkret_wire::EventKind::ContactAccepted.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            target.history.account.principal_id.clone(),
            target.history.account.station_id.clone(),
            serde_json::to_value(payload).unwrap(),
            now(),
        )
        .unwrap();
        ContactAcceptRequestBody {
            signed_event: coland_test_support::device_authorization_history::sign_event(
                draft,
                target.history.device_verification_method.clone(),
                target.history.founding_device_signing_seed,
            ),
        }
    };
    let response = signed_response(&payload);
    for _ in 0..2 {
        let result = Box::pin(respond(&state, &recipient, response.clone(), key.clone()))
            .await
            .unwrap()
            .0;
        assert_eq!(
            result,
            ContactRespondResponseBody::Failed {
                reason_code: reason
            }
        );
    }
    let mut changed = payload;
    changed.contact_round_digest = normal_basis(receipt).unwrap().1;
    let error = Box::pin(respond(&state, &recipient, signed_response(&changed), key))
        .await
        .err()
        .expect("same key cannot replace a failed business outcome");
    assert_eq!(error.wire_code(), "duplicate_conflict");
    let after = contact_record_for_lineage(&state, &event.actor_id, &peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pair.updated_at, after.updated_at);
    assert_eq!(pair.request_slot_states, after.request_slot_states);
}

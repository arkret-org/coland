//! Production prestate and signed Contact commands over accepted Device/PCR histories.
use coland_storage::IdentityStoreRegistry as _;
use diesel_async::RunQueryDsl as _;
use futures_util::FutureExt as _;

use super::*;
use crate::routing::identity::contact_federation::pg_contracts::{admit_peer, fixture_and_state};

async fn session(fixture: &coland_test_support::agent_origin::OriginFixture) -> SessionRecord {
    let account = &fixture.controller.history.account;
    let store = coland_storage_postgres::PgPersistenceStore::new(fixture.pool.clone());
    let actual = store.accounts().get(account).await.unwrap().unwrap();
    SessionRecord {
        token_hash: "contact-handler-port".into(),
        account_pk: Some(actual.pk),
        actor: account.principal_id.to_string(),
        endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
            device_id: fixture.controller.history.founding_device_id.to_string(),
        },
        audience: account.station_id.to_string(),
        session_public_key: None,
        issuer_clock: None,
        session_grant: Some(
            crate::routing::identity::auth_grant_dpop::tests::founding_device_grant(
                &fixture.controller.history.account,
                &fixture.controller.history.founding_device_id,
                &fixture.controller.history.events[1].event_id,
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
) {
    let peer = Box::pin(admit_peer(fixture, seed)).await;
    let query = ContactPrestateRequestBody {
        trust_domain: state.config().trust_domain.clone(),
        peer: ContactPeer::Human {
            account_id: peer.history.account,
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
        initial_contact_round_id: None,
        revision: 1,
        predecessor_event_ref: None,
        peer: query.peer.clone(),
        granted_to_peer_scopes: vec![ContactScope::Presence],
        introduction_evidence_digest: contact_hash(
            "ak.contact.introduction-evidence.v1",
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
    )
}

#[tokio::test]
async fn concurrent_signed_contact_requests_retain_one_durable_original() {
    let (fixture, state) = Box::pin(fixture_and_state()).await;
    let session = session(&fixture).await;
    let (query, body, key) = Box::pin(command(&fixture, &state, &session, 151)).await;
    let submit = || Box::pin(request(&state, &session, body.clone(), key.clone()));
    let (left, right) = tokio::join!(submit(), submit());
    let outcome = left.or(right).unwrap().0;
    assert!(matches!(
        outcome,
        ContactOperationResponseBody::Accepted { .. }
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
    assert!(
        Box::pin(request(&state, &session, conflict, key))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn completion_failure_rolls_back_signed_command_and_prestate() {
    let (fixture, state) = Box::pin(fixture_and_state()).await;
    let session = session(&fixture).await;
    let (query, body, key) = Box::pin(command(&fixture, &state, &session, 152)).await;
    let id = body.signed_event.event_id.to_string().replace('\'', "''");
    let trigger = format!("contact_fault_{}", uuid::Uuid::now_v7().simple());
    let mut conn = fixture.pool.get().await.unwrap();
    diesel::sql_query(format!("CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id='{id}' THEN RAISE EXCEPTION 'owned completion fault' USING ERRCODE='40001'; END IF; RETURN NEW; END; $$")).execute(&mut *conn).await.unwrap();
    diesel::sql_query(format!("CREATE TRIGGER {trigger} BEFORE INSERT ON contact_completion_intents FOR EACH ROW EXECUTE FUNCTION {trigger}()")).execute(&mut *conn).await.unwrap();
    drop(conn);
    let submit = || Box::pin(request(&state, &session, body.clone(), key.clone()));
    let result = std::panic::AssertUnwindSafe(async {
        assert!(submit().await.is_err());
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
    assert!(matches!(
        recovered,
        ContactOperationResponseBody::Accepted { .. }
    ));
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&recovered).unwrap(),
        arkret_canonical::canonical_json_bytes(&replay).unwrap()
    );
}

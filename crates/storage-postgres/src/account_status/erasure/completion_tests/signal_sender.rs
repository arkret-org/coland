//! Real relay storage and signed status transitions. The Applet and peer
//! admission checks run outside this transaction and are not simulated here.
use arkret_wire::SignalEnvelope;
use coland_storage::{InvitationLookup, SignalRelayRecord, SignalRelayStore as _};

use super::*;

fn record(envelope: &SignalEnvelope) -> SignalRelayRecord {
    SignalRelayRecord {
        realm_id: envelope.scope_ref.require_realm_id().unwrap().to_string(),
        scope_ref: envelope.scope_ref.clone(),
        sender_actor_id: envelope.sender_actor_id.to_string(),
        sender_device_id: envelope
            .sender_endpoint
            .device_id()
            .map(ToString::to_string),
        signal_class: envelope.signal_class,
        envelope_digest: envelope.envelope_digest().unwrap().to_string(),
        sent_at: envelope.sent_at,
        expires_at: envelope.expires_at,
        envelope: envelope.clone(),
        position: 0,
    }
}

#[tokio::test]
async fn first_foreign_signal_waits_for_its_exact_account_tuple_before_allocating_progress() {
    use crate::account_content_delivery::DeliveryGuard;

    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let holder = AccountId::new(
        "ak:did_core:web:holder.example".parse().unwrap(),
        "ak:did_core:web:foreign.example".parse().unwrap(),
    );
    let prior = signed_invitation(&holder);
    let sender = prior.envelope.sender_actor_id.as_account_id().unwrap();
    let mut guard = DeliveryGuard::begin(&pool).await.unwrap();
    crate::pcr_private_authority::lock_account_private_tuple_for_erasure(
        guard.connection(),
        sender,
    )
    .await
    .unwrap();
    let pid = sql_query("SELECT pg_backend_pid()::bigint AS value")
        .get_result::<Count>(guard.connection())
        .await
        .unwrap()
        .value;
    let relay = crate::PgSignalRelayStore { pool: pool.clone() };
    let item = record(&prior.envelope);
    let writer = tokio::spawn(async move { relay.append(item).await });
    let blocked =
        mimi_tuple_tests::actual_blocked_pid(&pool, pid, "%account_private_tuple_key%").await;
    guard.commit().await.unwrap();
    assert!(writer.await.unwrap().unwrap());
    assert!(
        blocked.is_some(),
        "first-contact relay append skipped the tuple lock"
    );
}

#[tokio::test]
async fn terminal_sender_purges_both_live_copies_and_cannot_replay_or_consume_a_position() {
    let fixture = Box::pin(OriginFixture::new()).await;
    let holder = AccountId::new(
        "ak:did_core:web:holder.example".parse().unwrap(),
        "ak:did_core:web:foreign.example".parse().unwrap(),
    );
    let other = AccountId::new(holder.principal_id.clone(), fixture.station.clone());
    let prior = signed_invitation(&holder);
    let late = signed_invitation(&holder);
    let unrelated = signed_invitation(&other);
    let sender = prior.envelope.sender_actor_id.as_account_id().unwrap();
    let second = unrelated.envelope.sender_actor_id.as_account_id().unwrap();
    assert_eq!(sender.principal_id, second.principal_id);
    assert_ne!(sender.station_id, second.station_id);
    assert_ne!(
        prior.invitation.envelope_digest,
        late.invitation.envelope_digest
    );
    let relay = crate::PgSignalRelayStore {
        pool: fixture.pool.clone(),
    };
    let realm = record(&prior.envelope).realm_id;
    for request in [&prior, &unrelated] {
        assert!(relay.append(record(&request.envelope)).await.unwrap());
        assert!(!relay.append(record(&request.envelope)).await.unwrap());
        assert!(relay.retain_invitation(request).await.unwrap());
    }
    assert_eq!(relay.list_for_realm(&realm).await.unwrap().len(), 2);

    let pending = intent(&fixture, sender, &fixture.station).await;
    assert!(
        late.envelope
            .is_fresh_at(arkret_canonical::Timestamp::now())
    );
    assert!(!relay.append(record(&late.envelope)).await.unwrap());
    assert!(!relay.retain_invitation(&late).await.unwrap());
    let sign = |at| completion(&pending, &fixture, at);
    complete(&fixture.pool, &pending, &sign).await.unwrap();

    let reopened = crate::PgSignalRelayStore {
        pool: fixture.pool.clone(),
    };
    for request in [&prior, &late] {
        assert!(
            request
                .envelope
                .is_fresh_at(arkret_canonical::Timestamp::now())
        );
        assert!(!reopened.append(record(&request.envelope)).await.unwrap());
        assert!(!reopened.retain_invitation(request).await.unwrap());
        assert!(
            reopened
                .invitation(
                    &holder,
                    InvitationLookup::Signal(&request.invitation.envelope_digest)
                )
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        reopened
            .invitation(
                &other,
                InvitationLookup::Signal(&unrelated.invitation.envelope_digest)
            )
            .await
            .unwrap()
            .as_ref(),
        Some(&unrelated)
    );
    assert!(!reopened.append(record(&unrelated.envelope)).await.unwrap());
    let next = signed_invitation(&other);
    assert!(reopened.append(record(&next.envelope)).await.unwrap());
    let remaining = reopened.list_for_realm(&realm).await.unwrap();
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].envelope, unrelated.envelope);
    assert_eq!(remaining[0].position, 2);
    assert_eq!(remaining[1].envelope, next.envelope);
    assert_eq!(remaining[1].position, 3);

    let purged = sql_query(
        "SELECT NOT EXISTS(SELECT 1 FROM signal_relay WHERE sender_actor_id=$1)
        AND NOT EXISTS(SELECT 1 FROM signal_invitation WHERE holder=$2) AS value",
    )
    .bind::<Text, _>(prior.envelope.sender_actor_id.to_string())
    .bind::<Text, _>(holder.to_string())
    .get_result::<Present>(&mut *fixture.pool.get().await.unwrap())
    .await
    .unwrap();
    assert!(purged.value);
}

#[tokio::test]
async fn an_unprojected_agent_sender_keeps_its_signed_runtime_endpoint() {
    let database = crate::test_database::TestDatabase::lease().await;
    let relay = crate::PgSignalRelayStore {
        pool: database.pool(),
    };
    let holder = AccountId::new(
        "ak:did_core:web:holder.example".parse().unwrap(),
        "ak:did_core:web:foreign.example".parse().unwrap(),
    );
    let mut envelope = signed_invitation(&holder).envelope;
    let method = arkret_wire::DidUrl::new("did:web:caller.example#runtime-key").unwrap();
    envelope.sender_endpoint = arkret_wire::EndpointId::AgentRuntime {
        verification_method: method.clone(),
    };
    envelope.proof.verification_method = method;
    envelope.proof.signature = None;
    let input = envelope.proof_binding_bytes().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[73; 32]);
    let signature = ed25519_dalek::Signer::sign(&key, &input);
    key.verifying_key()
        .verify_strict(&input, &signature)
        .unwrap();
    envelope.proof.signature = Some(arkret_canonical::base64url_encode(signature.to_bytes()));
    envelope.validate_structural().unwrap();
    let item = record(&envelope);
    assert!(item.sender_device_id.is_none());
    assert!(relay.append(item.clone()).await.unwrap());
    assert!(!relay.append(item.clone()).await.unwrap());
    let retained = relay.list_for_realm(&item.realm_id).await.unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].envelope, envelope);
    assert!(retained[0].sender_device_id.is_none());
}

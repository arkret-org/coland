//! Shared exact-digest suppression at the transient relay storage boundary.
use std::sync::Arc;

use arkret_wire::*;
use coland_storage::{SignalRelayRecord, SignalRelayStore};
use coland_storage_postgres::PgSignalRelayStore;
use coland_storage_postgres::test_database::TestDatabase;
use diesel::sql_types::{BigInt, Text};
use diesel_async::RunQueryDsl;

fn record() -> SignalRelayRecord {
    let realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [31; 32],
    ));
    let actor = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-000000002801").unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let envelope = SignalEnvelope {
        scope_ref: ScopeRef::Realm { realm_id: realm },
        sender_actor_id: actor,
        sender_endpoint: arkret_wire::EndpointId::Device {
            device_id: device.clone(),
        },
        authority_commit_id: StreamCommitId::from_digest([32; 32]),
        signal_class: SignalClass::Session,
        sent_at: at,
        expires_at: at + jiff::SignedDuration::from_secs(30),
        encrypted_payload: SignalEncryptedPayload {
            scheme: SIGNAL_AEAD_SCHEME.to_owned(),
            key_ref: SignalKeyRef {
                group_state_ref: EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [33; 32],
                )
                .to_string(),
            },
            purpose: SIGNAL_AEAD_PURPOSE.to_owned(),
            aead_profile: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned(),
            epoch: 0,
            nonce: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext: "Q2lwaGVydGV4dFBsYWNlaG9sZGVy".to_owned(),
        },
        proof: SignalProof {
            signature: Some(arkret_canonical::base64url_encode([0x41; 64])),
            verification_method: DidUrl::new(format!("did:web:alice.example#{device}")).unwrap(),

            domain: None,
            audience: None,
        },
    };
    envelope.validate_structural().unwrap();
    SignalRelayRecord {
        realm_id: envelope
            .scope_ref
            .require_realm_id()
            .expect("Realm signal")
            .clone()
            .to_string(),
        scope_ref: envelope.scope_ref.clone(),
        sender_actor_id: envelope.sender_actor_id.to_string(),
        sender_device_id: Some(device.to_string()),
        signal_class: envelope.signal_class,
        envelope_digest: envelope.envelope_digest().unwrap().to_string(),
        sent_at: at,
        expires_at: envelope.expires_at,
        envelope,
        position: 0,
    }
}

#[derive(diesel::QueryableByName)]
struct Progress {
    #[diesel(sql_type=BigInt)]
    next_position: i64,
}

#[tokio::test]
async fn eight_process_equivalent_racers_allocate_and_insert_exactly_once() {
    let database = TestDatabase::lease().await;
    let relay = Arc::new(PgSignalRelayStore {
        pool: database.pool(),
    });
    let record = record();
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let relay = relay.clone();
        let barrier = barrier.clone();
        let record = record.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            relay.append(record).await.unwrap()
        }));
    }
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap());
    }
    assert_eq!(winners, 1);
    assert!(!relay.append(record.clone()).await.unwrap());
    let rows = relay.list_for_realm(&record.realm_id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].position, 1);
    assert_eq!(rows[0].envelope, record.envelope);
    let mut conn = database.pool().get().await.unwrap();
    let progress =
        diesel::sql_query("SELECT next_position FROM signal_relay_position WHERE realm_id=$1")
            .bind::<Text, _>(&record.realm_id)
            .get_result::<Progress>(&mut *conn)
            .await
            .unwrap();
    assert_eq!(progress.next_position, 1);
}

#[tokio::test]
async fn same_principal_at_two_stations_keeps_distinct_admitted_relay_envelopes() {
    let database = TestDatabase::lease().await;
    let relay = PgSignalRelayStore {
        pool: database.pool(),
    };
    let first = record();
    let mut second = first.clone();
    let mut account = second
        .envelope
        .sender_actor_id
        .as_account_id()
        .unwrap()
        .clone();
    account.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
    second.envelope.sender_actor_id = ActorId::account(account);
    second.envelope.validate_structural().unwrap();
    second.sender_actor_id = second.envelope.sender_actor_id.to_string();
    second.envelope_digest = second.envelope.envelope_digest().unwrap().to_string();
    assert_ne!(first.envelope_digest, second.envelope_digest);
    assert!(relay.append(first.clone()).await.unwrap());
    assert!(!relay.append(first.clone()).await.unwrap());
    assert!(relay.append(second.clone()).await.unwrap());
    assert!(!relay.append(second.clone()).await.unwrap());
    let rows = relay.list_for_realm(&first.realm_id).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].sender_actor_id, rows[1].sender_actor_id);
    assert_eq!(
        rows[0]
            .envelope
            .sender_actor_id
            .signing_principal_id()
            .unwrap(),
        rows[1]
            .envelope
            .sender_actor_id
            .signing_principal_id()
            .unwrap()
    );
    assert_ne!(
        rows[0]
            .envelope
            .sender_actor_id
            .as_account_id()
            .unwrap()
            .station_id,
        rows[1]
            .envelope
            .sender_actor_id
            .as_account_id()
            .unwrap()
            .station_id
    );
}

#[tokio::test]
async fn applet_signal_progress_rolls_back_with_the_relay_and_fences_repeats() {
    let database = TestDatabase::lease().await;
    let relay = PgSignalRelayStore {
        pool: database.pool(),
    };
    let mut conn = database.pool().get().await.unwrap();
    diesel::sql_query(
        "INSERT INTO applet_transactions
        (applet_id,source_id,idempotency_key,delivery_authentication_record,
         delivery_authentication_record_digest,request_digest,worker_token,worker_until)
        VALUES ('applet','source','key','{}','binding','body','worker',now()+interval '1 minute')",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let cursor = coland_storage::AppletReplayCursor {
        token: "worker".into(),
        offset: 0,
    };
    let valid = record();
    // Fail the insert after the progress update. PostgreSQL rejects a NUL in text.
    let mut invalid = valid.clone();
    invalid.sender_actor_id.push('\0');
    assert!(
        relay
            .append_with_progress(invalid, Some(&cursor))
            .await
            .is_err()
    );
    assert!(
        relay
            .append_with_progress(valid.clone(), Some(&cursor))
            .await
            .unwrap()
    );
    assert!(
        relay
            .append_with_progress(valid.clone(), Some(&cursor))
            .await
            .is_err()
    );
    let saved = diesel::sql_query(
        "SELECT jsonb_array_length(progress)::bigint AS next_position
        FROM applet_transactions WHERE worker_token='worker'",
    )
    .get_result::<Progress>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(saved.next_position, 1);
    assert_eq!(
        relay.list_for_realm(&valid.realm_id).await.unwrap().len(),
        1
    );
}

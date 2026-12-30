//! Exercise retention on immutable, admitted envelopes. No test mutates a
//! stored signed packet in place to simulate a release.
use arkret_models_crypto::{KeyBackup, KeysBackupsDeleteChallenge};
use arkret_models_kernel::events_payloads::key_backup::{
    ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
};
use arkret_wire::{ActorId, BackupSeriesId, Base64UrlString, ServiceOperationId};
use coland_storage::{
    KeyBackupActiveSeriesCommitWrite, KeyBackupDeleteGate, KeyBackupPointerBasis,
    SecurityTransactionStore as _, SeriesEraseWrite,
};
use coland_test_support::agent_origin::{OriginFixture, origin_seal, origin_tx, station_successor};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;

use super::root_index_tests::native_backup_series::{active_holder_fixture, private_packet};
use super::*;

fn sign_retention(fixture: &OriginFixture, packet: &mut KeyBackup, held: bool) {
    packet.retention = Some(serde_json::from_value(json!({"legal_hold_active":held})).unwrap());
    let key = SigningKey::from_bytes(&fixture.controller.history.founding_device_signing_seed);
    packet.signature_proof.signature = Base64UrlString::new(arkret_canonical::base64url_encode(
        key.sign(&packet.signing_payload_bytes().unwrap())
            .to_bytes(),
    ))
    .unwrap();
}

fn backups(fixture: &OriginFixture) -> PgKeyBackupStore {
    PgKeyBackupStore {
        pool: fixture.pool.clone(),
    }
}

pub(crate) async fn seed_held_backup() -> OriginFixture {
    let fixture = Box::pin(active_holder_fixture()).await;
    insert_packet(&fixture, true).await;
    fixture
}

async fn insert_packet(fixture: &OriginFixture, held: bool) -> KeyBackup {
    let mut packet = private_packet(&fixture);
    sign_retention(fixture, &mut packet, held);
    backups(fixture)
        .put(packet.backup_id.to_string(), json!(packet))
        .await
        .unwrap()
}

fn assert_held(error: PersistenceError) {
    assert!(matches!(error, PersistenceError::Conflict(reason)
        if reason.starts_with("failed_precondition:") && reason.contains("legal hold")));
}

#[tokio::test]
async fn held_packet_survives_exact_retry_overwrite_and_individual_delete() {
    let fixture = Box::pin(seed_held_backup()).await;
    let store = backups(&fixture);
    let actor = ActorId::account(fixture.controller.history.account.clone());
    let originals = store.list_for_actor(&actor.to_string()).await.unwrap();
    assert_eq!(originals.len(), 1);
    let mut changed: KeyBackup = serde_json::from_value(originals[0].clone()).unwrap();
    let id = changed.backup_id.to_string();
    store.put(id.clone(), originals[0].clone()).await.unwrap();
    sign_retention(&fixture, &mut changed, false);
    assert!(store.put(id.clone(), json!(changed)).await.is_err());
    assert_held(store.delete(&id).await.unwrap_err());
    assert!(store.list_for_actor(&actor.to_string()).await.unwrap() == originals);
    let mut conn = fixture.pool.get().await.unwrap();
    conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
        lock_backup_series_in_connection(conn, &actor).await?;
        assert_held(
            ensure_actor_backups_releasable(conn, &actor)
                .await
                .unwrap_err(),
        );
        Ok(())
    })
    .await
    .unwrap();
}

/// Install a signed primary pointer using the original PCR and the current
/// Device. The second call retires the prior series in the actual commit unit.
async fn activate(fixture: &OriginFixture, packet: &KeyBackup, prior: Option<BackupSeriesId>) {
    let history = &fixture.controller.history;
    let (head, _) = coland_test_support::sidecar_agent::controller_recovery_recipient(
        &fixture.pool,
        &fixture.controller,
    )
    .await;
    let unsigned = UnsignedKeyBackupActiveSeries::new(
        packet.actor_id.clone(),
        arkret_models_crypto::BackupKind::SecretStorage,
        packet.series_id.clone(),
        prior.as_ref().map(|_| head.commit_id.clone()),
        if prior.is_some() { 2 } else { 1 },
        prior.into_iter().collect(),
        head.commit_id.clone(),
        head.committed_at,
        history.device_verification_method.clone(),
        ControllerBackupTrustAnchor {
            authorize_event_id: history.events[1].event_id.clone(),
            generation_ref: 1,
        },
    )
    .unwrap();
    let key = SigningKey::from_bytes(&history.founding_device_signing_seed);
    let signature = key
        .sign(&unsigned.signing_payload_bytes().unwrap())
        .to_bytes();
    let record = unsigned
        .attach_signature(
            Base64UrlString::new(arkret_canonical::base64url_encode(signature)).unwrap(),
        )
        .unwrap();
    let event = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::KeyBackupActiveSeries.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: head.require_realm_id().unwrap().clone(),
        },
        history.account.principal_id.clone(),
        history.account.station_id.clone(),
        json!(record),
        head.committed_at,
    )
    .unwrap();
    let event = coland_test_support::device_authorization_history::sign_event(
        event,
        history.device_verification_method.clone(),
        history.founding_device_signing_seed,
    );
    let mut commit = station_successor(&head, &event, &fixture.station_did, 1);
    origin_seal(&mut commit, &fixture.method, &fixture.issuer);
    backups(fixture)
        .commit_active_series_pointer(KeyBackupActiveSeriesCommitWrite {
            queued_at: commit.committed_at,
            commit: origin_tx(event, commit, &fixture.station),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn active_tail_hold_does_not_consume_the_delete_challenge() {
    let fixture = Box::pin(active_holder_fixture()).await;
    let store = backups(&fixture);
    let packet = insert_packet(&fixture, true).await;
    Box::pin(activate(&fixture, &packet, None)).await;
    let account = &fixture.controller.history.account;
    let before = store
        .confirmed_active_series_basis(account)
        .await
        .unwrap()
        .unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let operation = ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1;
    let challenge = KeysBackupsDeleteChallenge {
        challenge_token: Base64UrlString::new(arkret_canonical::base64url_encode([4; 16])).unwrap(),
        challenge: Base64UrlString::new(arkret_canonical::base64url_encode([5; 32])).unwrap(),
        operation: operation.to_owned(),
        account_id: account.clone(),
        backup_id: packet.backup_id.clone(),
        tail_backup_id: packet.backup_id.clone(),
        policy_authority_commit_ref: None,
        root_authority_commit_ref: before.committed_ref.commit_id.clone(),
        active_series_id: packet.series_id.clone(),
        series_pointer_revision: 1,
        series_tail_mutation_revision: 0,
        audience: arkret_wire::NonEmptyString::new("https://origin.example").unwrap(),
        service_id: fixture.station.clone(),
        request_id: arkret_wire::new_prefixed_uuid7("ak:request:")
            .parse()
            .unwrap(),
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(120),
    };
    let issued = store
        .issue_delete_challenge(
            KeyBackupDeleteChallengeRecord {
                challenge_token: challenge.challenge_token.as_str().to_owned(),
                account_id: account.clone(),
                backup_id: packet.backup_id.to_string(),
                request_id: challenge.request_id.to_string(),
                issued_at: now,
                expires_at: challenge.expires_at,
                consumed_at: None,
                challenge,
            },
            now,
        )
        .await
        .unwrap();
    let gate = KeyBackupDeleteGate {
        basis: KeyBackupPointerBasis {
            account_id: account.clone(),
            secret_storage: before.state.secret_storage.clone(),
        },
        tail_backup_id: packet.backup_id.clone(),
        root_authority_commit_ref: issued.challenge.root_authority_commit_ref.clone(),
        policy_authority_commit_ref: issued.challenge.policy_authority_commit_ref.clone(),
        require_active_policy: false,
        quorum_devices: vec![],
        initiating_device: Some(fixture.controller.history.founding_device_id.clone()),
        expected_policy: None,
        replay: coland_storage::IdempotencyRecord {
            authenticated_actor: packet.actor_id.clone(),
            operation: operation.to_owned(),
            idempotency_key: issued.request_id.clone(),
            request_hash: arkret_canonical::canonical_sha256(&issued.challenge).unwrap(),
            response_status: 204,
            response_body: Value::Null,
            created_at: now,
            expires_at: issued.expires_at,
        },
    };
    assert_held(
        store
            .consume_delete_challenge(&gate, &issued.challenge_token, json!(packet), now)
            .await
            .unwrap_err(),
    );
    assert!(
        store
            .delete_challenge(&issued.challenge_token)
            .await
            .unwrap()
            .as_ref()
            == Some(&issued)
    );
    assert!(store.confirmed_active_series_basis(account).await.unwrap() == Some(before));
    assert!(store.get(packet.backup_id.as_str()).await.unwrap() == Some(json!(packet)));
}

#[tokio::test]
async fn series_erase_retains_the_held_generation_and_its_retirement_marker() {
    let fixture = Box::pin(active_holder_fixture()).await;
    let store = backups(&fixture);
    let held = insert_packet(&fixture, true).await;
    Box::pin(activate(&fixture, &held, None)).await;
    let active = insert_packet(&fixture, false).await;
    Box::pin(activate(&fixture, &active, Some(held.series_id.clone()))).await;
    let account = &fixture.controller.history.account;
    let pointer = store
        .confirmed_active_series_basis(account)
        .await
        .unwrap()
        .unwrap();
    let service = crate::PgSecurityTransactionStore {
        pool: fixture.pool.clone(),
    };
    let write = SeriesEraseWrite {
        account: account.clone(),
        device: fixture.controller.history.founding_device_id.clone(),
        series: held.series_id.clone(),
        request: arkret_wire::new_prefixed_uuid7("ak:request:")
            .parse()
            .unwrap(),
        digest: arkret_canonical::canonical_sha256(&held.series_id).unwrap(),
    };
    for _ in 0..2 {
        assert_held(
            service
                .erase_superseded_series(write.clone())
                .await
                .unwrap_err(),
        );
        assert!(
            store
                .confirmed_active_series_basis(account)
                .await
                .unwrap()
                .as_ref()
                == Some(&pointer)
        );
        assert!(store.get(held.backup_id.as_str()).await.unwrap() == Some(json!(held)));
        assert!(store.get(active.backup_id.as_str()).await.unwrap() == Some(json!(active)));
    }
}

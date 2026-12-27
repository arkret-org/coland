//! Real recipient overlap, root rewrap, old-package deletion and history-only
//! delivery against the unchanged original Profile protection.

use std::sync::Arc;

use arkret_models_crypto::*;
use coland_storage::{
    DeliveryPolicyStoreRegistry as _, EventProjectionStoreRegistry as _, PersistenceStore as _,
};
use coland_storage_postgres::{PgPersistenceStore, PgPool};
use ed25519_dalek::{Signer as _, SigningKey};
use horme::RunQueryDsl as _;

use super::{RootFixture, consume, proof, random, sign_with};
use crate::persistence_identity::key_backup_tests::device_authorization_history::sign_event;
use crate::persistence_identity::key_backup_tests::{fresh_deposit, policy_payload};

async fn prepare_policy(
    pool: &PgPool,
    fixture: &RootFixture,
    mut policy: RecoveryPolicy,
    method: &arkret_wire::DidUrl,
    seed: &[u8; 32],
) -> (
    RecoveryPolicy,
    coland_storage::RecoveryPolicyPublicationWrite,
) {
    policy.signature_proof.verification_method = method.clone();
    policy.signature_proof.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(seed)
                .sign(&recovery_policy_signature_transcript_bytes(&policy).unwrap())
                .to_bytes(),
        ))
        .unwrap();
    let event = sign_event(
        fixture.pcr.history.raw_event(
            arkret_wire::EventKind::PolicySet,
            policy_payload(&fixture.pcr, &fixture.policy, &policy),
            &fixture.pcr.history.events[0]
                .require_realm_id()
                .expect("fixture Realm"),
        ),
        method.clone(),
        *seed,
    );
    let app = crate::authority_commit::AuthorityCommitApplication::new(
        crate::persistence::PersistenceHandle::new(Arc::new(PgPersistenceStore::new(pool.clone()))),
        64,
    );
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let commit = app
        .prepare_self_event_transaction(
            &event,
            &fixture.pcr.history.account.station_id,
            fixture.pcr.history.authority_method(),
            &SigningKey::from_bytes(&[83; 32]),
            at,
        )
        .await
        .unwrap();
    (
        policy,
        coland_storage::RecoveryPolicyPublicationWrite {
            approval: None,
            commit,
            queued_at: at,
        },
    )
}

fn next_policy(fixture: &RootFixture) -> RecoveryPolicy {
    let mut policy = fixture.policy.clone();
    policy.policy_id =
        arkret_wire::PolicyId::new(format!("ak:policy:{}", uuid::Uuid::now_v7())).unwrap();
    policy.policy_revision += 1;
    policy.supersedes_id = Some(fixture.policy.policy_id.clone());
    policy.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    policy
}

async fn publish(
    pool: &PgPool,
    fixture: &mut RootFixture,
    policy: RecoveryPolicy,
    method: &arkret_wire::DidUrl,
    seed: &[u8; 32],
) {
    let (policy, write) = prepare_policy(pool, fixture, policy, method, seed).await;
    PgPersistenceStore::new(pool.clone())
        .recovery_policies()
        .commit_publication(write.clone())
        .await
        .unwrap();
    fixture.pcr.history.events.push(write.commit.event);
    fixture.pcr.history.commits.push(write.commit.commit);
    fixture.policy = policy;
}

fn open(
    backup: &KeyBackup,
    private: &[u8],
    signer: &[u8; 32],
) -> arkret_crypto::Result<KeyBackupPlaintext> {
    arkret_crypto::content_history::open_content_root_backup(backup, private, |bytes, signature| {
        if arkret_signatures::verify_detached_ed25519_signature(
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: SigningKey::from_bytes(signer)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
            bytes,
            signature.signature.as_str(),
        ) {
            Ok(())
        } else {
            Err(arkret_crypto::Error::Protocol(
                "replacement original signature differs".into(),
            ))
        }
    })
}

pub(super) async fn exercise(
    pool: &PgPool,
    fixture: &mut RootFixture,
    reader: &coland_storage::HumanPcrHistoryReader,
    previous_proof: &AccountKeyBackupUnlockProof,
    seed: &[u8; 32],
    original: &KeyBackup,
    bag: &KeyBackupPlaintext,
) -> (ContentRootBackupEntry, arkret_wire::BackupId) {
    let words = arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic().unwrap();
    let material = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &words, "", 1,
    )
    .unwrap();
    let old_material =
        arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
            fixture.recovery_words.as_deref().unwrap(),
            "",
            1,
        )
        .unwrap();
    let RecoveryMethod::RecoveryUnlock { keys } = &fixture.policy.methods[0] else {
        unreachable!()
    };
    let mut new_key = keys[0].clone();
    let factor = &material.recovery_proof_public_key_multikey;
    new_key.verification_method =
        arkret_wire::DidUrl::new(format!("did:key:{factor}#{factor}")).unwrap();
    new_key.public_key_multibase = factor.clone();
    let recipient = &material.backup_hpke_public_key_multikey;
    new_key.backup_hpke.key_agreement_ref =
        arkret_wire::DidUrl::new(format!("did:key:{recipient}#{recipient}")).unwrap();
    new_key.backup_hpke.public_key_multibase = recipient.clone();
    let method = &previous_proof.signature_proof.verification_method;
    let mut premature = next_policy(fixture);
    premature.methods = vec![RecoveryMethod::RecoveryUnlock {
        keys: vec![new_key.clone()],
    }];
    let persistence = PgPersistenceStore::new(pool.clone());
    let (.., write) = prepare_policy(pool, fixture, premature, method, seed).await;
    let head = persistence
        .authority_commits()
        .stream_head(&write.commit.commit.stream_ref)
        .await
        .unwrap();
    let error = persistence
        .recovery_policies()
        .commit_publication(write.clone())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("would strand a retained PCR content root"),
        "{error}"
    );
    assert_eq!(
        persistence
            .authority_commits()
            .stream_head(&write.commit.commit.stream_ref)
            .await
            .unwrap(),
        head
    );
    assert!(
        persistence
            .authority_commits()
            .committed_event(&write.commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let mut overlap = next_policy(fixture);
    let RecoveryMethod::RecoveryUnlock { keys } = &mut overlap.methods[0] else {
        unreachable!()
    };
    keys.push(new_key.clone());
    publish(pool, fixture, overlap, method, seed).await;
    let mut replacement = fresh_deposit(original);
    replacement.created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    replacement.recovery_policy_ref = Some(RecoveryPolicyRef {
        policy_id: fixture.policy.policy_id.clone(),
        policy_revision: fixture.policy.policy_revision,
    });
    replacement.device_id = Some(reader.device_id.clone());
    replacement.signature_proof.device_id = Some(reader.device_id.clone());
    replacement.signature_proof.device_authorize_event_id = Some(
        reader
            .credential_device_binding
            .as_ref()
            .unwrap()
            .authorization_event_id
            .clone(),
    );
    replacement.signature_proof.verification_method = method.clone();
    replacement.source_commit_ref = Some(KeyBackupSourceCommitRef {
        stream_commit_id: fixture
            .pcr
            .history
            .commits
            .last()
            .unwrap()
            .commit_id
            .clone(),
        device_generation_ref: 2,
    });
    replacement.encryption.recipient_key_ref =
        Some(new_key.backup_hpke.key_agreement_ref.to_string());
    let mut rewrapped_bag = bag.clone();
    rewrapped_bag.backup_id = replacement.backup_id.clone();
    rewrapped_bag.series_id = replacement.series_id.clone();
    rewrapped_bag.backup_kind = replacement.backup_kind;
    rewrapped_bag.series_sequence = replacement.series_sequence;
    let replacement = arkret_crypto::content_history::seal_content_root_backup(
        replacement,
        &rewrapped_bag,
        &material.backup_hpke_public_key,
        |bytes| Ok(SigningKey::from_bytes(seed).sign(bytes).to_bytes().to_vec()),
    )
    .unwrap();
    let store = persistence.key_backups();
    store
        .put(
            replacement.backup_id.to_string(),
            serde_json::to_value(&replacement).unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        replacement.encryption.aead.enc,
        original.encryption.aead.enc
    );
    assert!(
        open(
            &replacement,
            &old_material.backup_hpke_serialized_private_key,
            seed
        )
        .is_err()
    );
    let verified = open(
        &replacement,
        &material.backup_hpke_serialized_private_key,
        seed,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&verified.items).unwrap(),
        serde_json::to_value(&bag.items).unwrap()
    );
    for package in [original, &replacement] {
        assert_eq!(
            store
                .delete(package.backup_id.as_str())
                .await
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::FailedPrecondition)
        );
    }
    let mut final_policy = next_policy(fixture);
    final_policy.methods = vec![RecoveryMethod::RecoveryUnlock {
        keys: vec![new_key],
    }];
    publish(pool, fixture, final_policy, method, seed).await;
    fixture.recovery_words = Some(words);
    assert!(store.delete(original.backup_id.as_str()).await.unwrap());
    assert!(
        store
            .get(original.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    let listed = store
        .confirmed_list_page_for_device(
            &reader.account_id,
            &reader.device_id,
            arkret_canonical::Timestamp::now(),
            &coland_storage::KeyBackupListQuery {
                actor_id: replacement.actor_id.to_string(),
                backup_kind: None,
                series_id: None,
                after: None,
                limit: 200,
            },
        )
        .await
        .unwrap();
    assert!(
        listed
            .page
            .payloads
            .iter()
            .any(|row| row["backup_id"] == replacement.backup_id.as_str())
    );
    let challenge = KeysBackupsUnlockChallenge {
        challenge_token: random(),
        challenge: random(),

        operation: arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1.into(),
        account_id: reader.account_id.clone(),
        requesting_device_id: reader.device_id.clone(),
        backup_id: replacement.backup_id.clone(),
        series_id: replacement.series_id.clone(),
        ciphertext_digest: replacement.ciphertext_digest.clone(),
        audience: previous_proof.audience.clone(),
        service_id: previous_proof.service_id.clone(),
        request_id: arkret_wire::RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))
            .unwrap(),
        content_history: previous_proof.content_history.clone(),
        issued_at: replacement.created_at,
        expires_at: replacement.created_at + jiff::SignedDuration::from_secs(300),
    };
    let issued = store
        .issue_human_pcr_history_unlock_challenge(reader, &challenge)
        .await
        .unwrap();
    let mut signed = proof(&issued, fixture);
    signed.signature_proof.verification_method = method.clone();
    sign_with(&mut signed, seed);
    consume(pool, reader, &signed, &replacement).await.unwrap();
    let (delivered, guard) = store
        .human_pcr_history_unlock_delivery(reader, &signed, "authenticated-session:jkt")
        .await
        .unwrap();
    guard.finish().await.unwrap();
    assert_eq!(delivered, replacement);
    // A signed Event binds the root, not the ID of a later backup.
    // Both the original Event mapping and the replacement admission are
    // independently required, even when retrying an already consumed proof.
    let history = signed.content_history.as_ref().unwrap();
    let event = history.source.event_id.as_str();
    let root = history.root_refs[0].as_str();
    let id = uuid::Uuid::parse_str(
        replacement
            .backup_id
            .as_str()
            .strip_prefix("ak:backup:")
            .unwrap(),
    )
    .unwrap();
    for (mapping, expected) in [
        (true, "original root context unavailable"),
        (false, "retained root package unavailable"),
    ] {
        use diesel::sql_types::{Jsonb, Text, Uuid};
        let mut conn = pool.get().await.unwrap();
        let saved = if mapping {
            diesel::sql_query("DELETE FROM content_original_roots WHERE event_id=$1 AND root_ref=$2 RETURNING root_context AS payload")
                .bind::<Text,_>(event).bind::<Text,_>(root)
                .get_result::<super::super::BindingRow>(&mut *conn).await.unwrap().payload
        } else {
            let saved=diesel::sql_query("SELECT content_index AS payload FROM key_backup_identities WHERE id=$1 AND deleted_at IS NULL")
                .bind::<Uuid,_>(id).get_result::<super::super::BindingRow>(&mut *conn).await.unwrap().payload;
            assert_eq!(
                diesel::sql_query(
                    "UPDATE key_backup_identities SET content_index='[]'::jsonb WHERE id=$1"
                )
                .bind::<Uuid, _>(id)
                .execute(&mut *conn)
                .await
                .unwrap(),
                1
            );
            saved
        };
        drop(conn);
        let error = store
            .human_pcr_history_unlock_delivery(reader, &signed, "authenticated-session:jkt")
            .await
            .err()
            .expect("missing root mapping must refuse");
        assert!(error.to_string().contains(expected), "{error}");
        let mut conn = pool.get().await.unwrap();
        let restored = if mapping {
            diesel::sql_query("INSERT INTO content_original_roots(event_id,root_ref,root_context) VALUES($1,$2,$3)")
                .bind::<Text,_>(event).bind::<Text,_>(root).bind::<Jsonb,_>(saved).execute(&mut *conn).await.unwrap()
        } else {
            diesel::sql_query("UPDATE key_backup_identities SET content_index=$2 WHERE id=$1")
                .bind::<Uuid, _>(id)
                .bind::<Jsonb, _>(saved)
                .execute(&mut *conn)
                .await
                .unwrap()
        };
        assert_eq!(restored, 1);
    }
    let (retried, guard) = store
        .human_pcr_history_unlock_delivery(reader, &signed, "authenticated-session:jkt")
        .await
        .unwrap();
    guard.finish().await.unwrap();
    assert_eq!(retried, delivered);
    let bag = open(
        &delivered,
        &material.backup_hpke_serialized_private_key,
        seed,
    )
    .unwrap();
    let SecretStorageEntry::ContentRoot(root) = bag.items.into_iter().next().unwrap() else {
        unreachable!()
    };
    (root, delivered.backup_id)
}

#[tokio::test]
async fn first_put_root_requires_recipient_overlap_before_any_encrypted_original() {
    use coland_storage_postgres::TestDatabase;

    use crate::persistence_identity::key_backup_tests::{put, service};

    let database = TestDatabase::lease().await;
    let station = arkret_wire::project_did_to_core_id(
        &arkret_wire::Did::new("did:web:backup-test.example").unwrap(),
    )
    .unwrap();
    database.bind_device_inventory_station(station.as_str());
    let pool = database.pool();
    let mut fixture = RootFixture::new_with_recovery_words(pool.clone()).await;
    let store = service(pool.clone());
    put(&store, &fixture.package).await.unwrap();
    let replacement = fresh_recovery_factor(&fixture);
    let method = fixture.package.signature_proof.verification_method.clone();
    let mut premature = next_policy(&fixture);
    premature.methods = vec![RecoveryMethod::RecoveryUnlock {
        keys: vec![replacement.clone()],
    }];
    let persistence = PgPersistenceStore::new(pool.clone());
    let (_, write) = prepare_policy(&pool, &fixture, premature, &method, &[81; 32]).await;
    let head = persistence
        .authority_commits()
        .stream_head(&write.commit.commit.stream_ref)
        .await
        .unwrap();
    let error = persistence
        .recovery_policies()
        .commit_publication(write.clone())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("would strand a retained PCR content root"),
        "{error}"
    );
    assert_eq!(
        persistence
            .authority_commits()
            .stream_head(&write.commit.commit.stream_ref)
            .await
            .unwrap(),
        head
    );
    assert!(
        persistence
            .authority_commits()
            .committed_event(&write.commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let mut overlap = next_policy(&fixture);
    let RecoveryMethod::RecoveryUnlock { keys } = &mut overlap.methods[0] else {
        unreachable!()
    };
    let original_key = keys[0].clone();
    keys.push(replacement.clone());
    publish(&pool, &mut fixture, overlap, &method, &[81; 32]).await;
    let deposit = |recipient: &RecoveryKeyEntry| {
        let mut package = fresh_deposit(&fixture.package);
        package.created_at = fixture.policy.issued_at;
        package.recovery_policy_ref = Some(RecoveryPolicyRef {
            policy_id: fixture.policy.policy_id.clone(),
            policy_revision: fixture.policy.policy_revision,
        });
        package.encryption.recipient_key_ref =
            Some(recipient.backup_hpke.key_agreement_ref.to_string());
        crate::persistence_identity::key_backup_tests::sealed(package)
    };
    let first = deposit(&original_key);
    let second = deposit(&replacement);
    let retry = deposit(&replacement);
    assert_ne!(second.encryption.aead.enc, retry.encryption.aead.enc);
    let (one, two, repeated) = tokio::join!(
        store.store_backup(first.backup_id.to_string(), serde_json::json!(first), None),
        store.store_backup(
            second.backup_id.to_string(),
            serde_json::json!(second),
            None
        ),
        store.store_backup(retry.backup_id.to_string(), serde_json::json!(retry), None)
    );
    assert_eq!(one.unwrap(), first);
    let winner = two.unwrap();
    assert_eq!(winner, repeated.unwrap());
    assert!(winner == second || winner == retry);
    assert_ne!(first.backup_id, winner.backup_id);
    let mut rollback = next_policy(&fixture);
    rollback.methods = vec![RecoveryMethod::RecoveryUnlock {
        keys: vec![original_key],
    }];
    publish(&pool, &mut fixture, rollback, &method, &[81; 32]).await;
    assert!(
        persistence
            .key_backups()
            .delete(winner.backup_id.as_str())
            .await
            .unwrap()
    );
    assert!(
        store
            .backup(fixture.package.backup_id.as_str())
            .await
            .unwrap()
            .is_some()
    );
}

fn fresh_recovery_factor(fixture: &RootFixture) -> RecoveryKeyEntry {
    let words = arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic().unwrap();
    let material = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &words, "", 1,
    )
    .unwrap();
    let RecoveryMethod::RecoveryUnlock { keys } = &fixture.policy.methods[0] else {
        panic!("recovery factor expected")
    };
    let mut replacement = keys[0].clone();
    let proof = &material.recovery_proof_public_key_multikey;
    replacement.verification_method =
        arkret_wire::DidUrl::new(format!("did:key:{proof}#{proof}")).unwrap();
    replacement.public_key_multibase = proof.clone();
    let recipient = &material.backup_hpke_public_key_multikey;
    replacement.backup_hpke.key_agreement_ref =
        arkret_wire::DidUrl::new(format!("did:key:{recipient}#{recipient}")).unwrap();
    replacement.backup_hpke.public_key_multibase = recipient.clone();
    replacement
}

#[tokio::test]
async fn first_put_racing_recipient_rotation_cannot_strand_a_new_root() {
    use coland_storage_postgres::TestDatabase;

    use crate::persistence_identity::key_backup_tests::{put, service};

    let database = TestDatabase::lease().await;
    let station = arkret_wire::project_did_to_core_id(
        &arkret_wire::Did::new("did:web:backup-test.example").unwrap(),
    )
    .unwrap();
    database.bind_device_inventory_station(station.as_str());
    let pool = database.pool();
    let fixture = RootFixture::new_with_recovery_words(pool.clone()).await;
    let store = service(pool.clone());
    let mut rotation = next_policy(&fixture);
    rotation.methods = vec![RecoveryMethod::RecoveryUnlock {
        keys: vec![fresh_recovery_factor(&fixture)],
    }];
    let method = fixture.package.signature_proof.verification_method.clone();
    let (_, write) = prepare_policy(&pool, &fixture, rotation, &method, &[81; 32]).await;
    let persistence = PgPersistenceStore::new(pool.clone());
    let policies = persistence.recovery_policies();
    let (root, rotation) = tokio::join!(
        put(&store, &fixture.package),
        policies.commit_publication(write.clone()),
    );
    assert_eq!(
        usize::from(root.is_ok()) + usize::from(rotation.is_ok()),
        1,
        "only the root admission or the disjoint factor rotation may win: root={root:?}, rotation={rotation:?}"
    );
    assert_eq!(
        store
            .backup(fixture.package.backup_id.as_str())
            .await
            .unwrap()
            .is_some(),
        root.is_ok()
    );
    assert_eq!(
        persistence
            .authority_commits()
            .committed_event(&write.commit.event.event_id)
            .await
            .unwrap()
            .is_some(),
        rotation.is_ok()
    );
}

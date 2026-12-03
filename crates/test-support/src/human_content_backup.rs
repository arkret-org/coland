//! Native backup publication for enrolled Human devices with a committed recovery policy.

use arkret::crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
use arkret_models_crypto::*;
use coland_storage::KeyBackupStore as _;
use coland_storage_postgres::{PgKeyBackupStore, PgPool};
use ed25519_dalek::Signer as _;

use crate::pcr_genesis::PcrGenesisFixture;

/// Seal the actual exporter roots, submit the signed envelope and read its original back.
pub async fn publish(
    pool: &PgPool,
    principal: &PcrGenesisFixture,
    head: arkret_wire::RealmCommit,
    custody: AgentHistoryCustody,
    roots: Vec<ContentRootBackupEntry>,
) -> KeyBackup {
    let created_at =
        arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now().max(head.committed_at));
    let recovery =
        arkret::crypto::identity_root::derive_identity_recovery_key_material(&[149; 32], 0)
            .unwrap();
    let key =
        ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed);
    let authorization: arkret_models_collaboration::events_payloads::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&principal.history.events[1].payload).unwrap())
            .unwrap();
    let package = ContentRootBackupDraft {
        backup_id: arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7()))
            .unwrap(),
        actor_id: arkret_wire::ActorId::account(principal.history.account.clone()),
        created_at,
        expires_at: None,
        author: ContentRootBackupAuthor::Device {
            binding: arkret::crypto::backup::KeyBackupAuthorizationBinding {
                device_id: principal.history.founding_device_id.clone(),
                verification_method: principal.history.device_verification_method.clone(),
                signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                device_authorize_event_id: principal.history.events[1].event_id.clone(),
            },
            source: KeyBackupSourceCommitRef {
                realm_commit_id: head.commit_id,
                device_generation_ref: authorization.authorized_generation_ref,
            },
        },
        recipient_key_ref: custody.recipient_key_ref.to_string(),
        recovery_policy_ref: custody.recovery_policy_ref,
        domain_separation: KeyBackupDomainSeparation {
            subdomain: "key_backup".into(),
            aead_aad_extensions: Default::default(),
        },
        series_id: arkret_wire::BackupSeriesId::new(format!(
            "ak:backup_series:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),
        series_sequence: 0,
        supersedes: None,
        custody: None,
    }
    .seal(roots, &recovery.backup_hpke_public_key, |bytes| {
        Ok(key.sign(bytes).to_bytes().to_vec())
    })
    .unwrap();
    package.validate().unwrap();
    package.validate_ciphertext_digest().unwrap();
    let store = PgKeyBackupStore { pool: pool.clone() };
    store
        .put(
            package.backup_id.to_string(),
            serde_json::to_value(&package).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .get(package.backup_id.as_str())
            .await
            .unwrap()
            .unwrap(),
        serde_json::to_value(&package).unwrap()
    );
    package
}

/// Publish this device's root for the accepted native epoch through the native backup store.
pub async fn publish_epoch(
    pool: &PgPool,
    principal: &PcrGenesisFixture,
    group: &arkret::ArkretMlsGroup,
    reference: &arkret_wire::EventId,
) -> KeyBackup {
    use coland_storage::MlsGroupCurrentStore as _;
    let current = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() }
        .current(group.scope())
        .await
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(current.epoch, group.epoch());
    assert_eq!(&current.current_mls_commit_event_ref, reference);
    let context = ContentRootContext {
        effective_scope: group.scope().clone(),
        genesis_event_ref: current.genesis_event_ref,
        epoch: group.epoch(),
        group_state_ref: reference.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id().unwrap().into(),
        encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
        backup_strategy_ref: group.scope().realm_id().event_id(),
    };
    let root = group.export_content_root(&context).unwrap();
    let entry = ContentRootBackupEntry {
        item_kind: ContentRootItemKind::ContentEpochRoot,
        secret_id: format!("epoch_root_{}", group.epoch()),
        root_ref: arkret::crypto::content_history::content_root_ref(&root, &context).unwrap(),
        root_context: context,
        root_base64url: root,
    };
    let key = ed25519_dalek::SigningKey::from_bytes(
        &crate::device_authorization_history::STATION_AUTHORITY_SEED,
    );
    let (head, custody) = crate::agent_origin::admit_controller_history_custody(
        pool,
        principal,
        &principal.history.authority_method(),
        &key,
    )
    .await;
    publish(pool, principal, head, custody, vec![entry]).await
}

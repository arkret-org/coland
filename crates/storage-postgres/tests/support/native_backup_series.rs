//! Admitted PCR, authenticated holder and SDK-signed private packets.
use arkret::crypto::backup;
use arkret_models_crypto::{
    BackupKind, KeyBackup, KeyBackupSignatureAlgorithm, SecretStorageItemKind,
};
use arkret_wire::{ActorId, BackupId, Base64UrlString};
use coland_storage::IdentityStoreRegistry as _;
use coland_test_support::agent_origin::OriginFixture;
use ed25519_dalek::{Signer as _, SigningKey};
pub async fn active_holder_fixture() -> OriginFixture {
    let fixture = Box::pin(OriginFixture::new()).await;
    let persistence = coland_storage_postgres::PgPersistenceStore::new(fixture.pool.clone());
    let owner = &fixture.controller.history.account;
    // Genuine PCR/Device/policy admission is already complete. Its hosting
    // Account projection is a separate owner-private storage prerequisite.
    persistence
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: owner.principal_id.clone(),
            station_id: owner.station_id.clone(),
            localpart: String::new(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: fixture.controller.history.commits[0].committed_at,
        })
        .await
        .unwrap();
    fixture
}

pub fn author(fixture: &OriginFixture) -> backup::KeyBackupAuthorizationBinding {
    backup::KeyBackupAuthorizationBinding {
        device_id: fixture.controller.history.founding_device_id.clone(),
        verification_method: fixture
            .controller
            .history
            .device_verification_method
            .clone(),
        signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: fixture.controller.history.events[1].event_id.clone(),
    }
}

pub fn private_packet(fixture: &OriginFixture) -> KeyBackup {
    let key = SigningKey::from_bytes(&fixture.controller.history.founding_device_signing_seed);
    let kek = backup::derive_vault_kek(b"storage-index-regression-passphrase").unwrap();
    let items = [
        (
            SecretStorageItemKind::RecoveryKeyShare,
            "private_recovery_name",
        ),
        (
            SecretStorageItemKind::PrivateAccountState,
            "private_account_name",
        ),
    ]
    .into_iter()
    .map(
        |(item_kind, secret_id)| arkret_models_crypto::SecretStorageSecret {
            item_kind,
            secret_id: secret_id.into(),
            secret_base64url: Base64UrlString::new(arkret_canonical::base64url_encode([41; 32]))
                .unwrap(),
            secret_generation: Some(1),
            extra: Default::default(),
        },
    )
    .collect();
    backup::build_key_backup_envelope(
        BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7())).unwrap(),
        ActorId::account(fixture.controller.history.account.clone()),
        Some(fixture.controller.history.founding_device_id.clone()),
        BackupKind::SecretStorage,
        "kb_private_index",
        "secret_storage",
        &kek,
        items,
        &author(fixture),
        &|bytes| Ok(key.sign(bytes).to_bytes().to_vec()),
    )
    .unwrap()
}

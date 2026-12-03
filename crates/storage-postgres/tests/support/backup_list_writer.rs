//! Real accepted device and its signing key for private backup list fixtures.
use arkret_models_crypto::KeyBackup;
use arkret_wire::{ActorId, Base64UrlString, RealmCommit};
use coland_storage_postgres::PgPersistenceStore;
use coland_storage_postgres::test_database::TestDatabase;
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use diesel::sql_types::Text;
use diesel_async::RunQueryDsl;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

pub struct BackupListWriter {
    pub database: TestDatabase,
    pub principal: PcrGenesisFixture,
}

impl BackupListWriter {
    pub async fn new() -> Self {
        Self::with_principal(PcrGenesisFixture::new(
            "did:web:backup-list.example".parse().unwrap(),
        ))
        .await
    }

    pub async fn with_principal(principal: PcrGenesisFixture) -> Self {
        let database = TestDatabase::lease().await;
        let persistence = PgPersistenceStore::new(database.pool());
        let mut conn = database.pool().get().await.unwrap();
        diesel::sql_query(
            "INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)",
        )
        .bind::<Text, _>(principal.history.account.station_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        principal.admit_founding_device(&persistence).await.unwrap();
        principal
            .register_private_owner(&persistence)
            .await
            .unwrap();
        Self {
            database,
            principal,
        }
    }

    pub fn head(&self) -> &RealmCommit {
        &self.principal.unit.transactions[1].commit
    }

    pub fn sign(&self, mut payload: Value) -> KeyBackup {
        let history = &self.principal.history;
        payload["actor_id"] = json!(ActorId::account(history.account.clone()));
        payload["device_id"] = json!(history.founding_device_id);
        payload["signature_proof"] = json!({
            "device_id": history.founding_device_id,
            "verification_method": history.device_verification_method,
            "signature_algorithm": "Ed25519",
            "signature": "AA",
            "device_authorize_event_id": self.head().event_ref,
        });
        let mut backup: KeyBackup = serde_json::from_value(payload).unwrap();
        backup.signature_proof.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&history.founding_device_signing_seed)
                    .sign(&backup.signing_payload_bytes().unwrap())
                    .to_bytes(),
            ))
            .unwrap();
        backup.validate().unwrap();
        backup.validate_ciphertext_digest().unwrap();
        backup
    }
}

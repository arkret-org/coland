//! `KeysBackupsPage.backups[]` rows have the closed `backup_metadata` shape on
//! real PostgreSQL.
//!
//! `keys-operations.schema.json#/$defs/backup_metadata` is a closed allowlist
//! projection of the signed envelope (key-management §7.6.1): the ciphertext,
//! `domain_separation`, `signature_proof`, `plaintext_commitment`,
//! `mixed_secret_storage`, `x_*` extensions and every `encryption` member other
//! than `recipient_kind` / `recipient_key_ref` are withheld. The signed public
//! `contents` index is required for recovery coverage. The initial
//! schema generates the list row from the stored envelope, so every page row
//! is decided twice here: by the live Spec schema and by the SDK DTO.

#[path = "support/native_backup_series.rs"]
mod native_backup_series;
use std::fs;

use arkret::crypto::backup;
use arkret_models_crypto::{BackupActiveSeriesPointer, KeyBackupSummary, KeysBackupsPage};
use arkret_schema::ProtocolSchemaRegistry;
use arkret_schema_conformance::{default_spec_artifacts_dir, schema_registry_from_spec_artifacts};
use arkret_wire::{AccountId, ActorId};
use coland_storage::{KeyBackupListQuery, KeyBackupStore};
use coland_storage_postgres::PgKeyBackupStore;
use diesel::sql_types::{Jsonb, Text, Uuid};
use diesel_async::RunQueryDsl;
use ed25519_dalek::{Signer as _, SigningKey};
use native_backup_series::{active_holder_fixture, author, private_packet};
use serde_json::{Value, json};

const METADATA_SCHEMA: &str = "test:backup_metadata";
const LIST_SCHEMA: &str = "test:keys_backups_page";
fn registry() -> ProtocolSchemaRegistry {
    let artifacts = default_spec_artifacts_dir().expect("arkret artifacts checkout");
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/keys-operations.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(METADATA_SCHEMA, schema.clone(), "#/$defs/backup_metadata")
        .unwrap();
    registry
        .register_fragment(LIST_SCHEMA, schema, "#/$defs/keys_backups_page")
        .unwrap();
    registry
}

fn page_query(actor: &ActorId) -> KeyBackupListQuery {
    KeyBackupListQuery {
        actor_id: actor.to_string(),
        backup_kind: None,
        series_id: None,
        after: None,
        limit: 51,
    }
}

/// The schema and the SDK DTO both accept the row, and the DTO round-trips it.
fn assert_closed_summary(registry: &ProtocolSchemaRegistry, row: &Value) -> KeyBackupSummary {
    registry
        .validate_value(METADATA_SCHEMA, row)
        .unwrap_or_else(|error| panic!("schema rejects list row {row}: {error}"));
    let summary = serde_json::from_value::<KeyBackupSummary>(row.clone())
        .unwrap_or_else(|error| panic!("SDK rejects list row {row}: {error}"));
    assert_eq!(&serde_json::to_value(&summary).unwrap(), row);
    summary
}

fn list_page(account: &AccountId, backups: Vec<Value>) -> Value {
    json!({
        "backups": backups,
        "active_series": {
            "account_id": account,
            "control_realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
            "authority_commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "secret_storage": {"state": "absent"}
        },
        "has_more": false
    })
}

#[tokio::test]
async fn stored_envelopes_list_as_the_closed_backup_metadata_projection() {
    let registry = registry();
    let fixture = Box::pin(active_holder_fixture()).await;
    let pool = fixture.pool.clone();
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let account = fixture.controller.history.account.clone();
    let actor = ActorId::account(account.clone());
    let genesis = private_packet(&fixture);

    let first = genesis.backup_id.to_string();
    let key = SigningKey::from_bytes(&fixture.controller.history.founding_device_signing_seed);
    let kek = backup::derive_vault_kek(b"storage-index-regression-passphrase").unwrap();
    let items = vec![arkret_models_crypto::SecretStorageSecret {
        item_kind: arkret_models_crypto::SecretStorageItemKind::RecoveryKeyShare,
        secret_id: "private_recovery_name".into(),
        secret_base64url: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            [52; 32],
        ))
        .unwrap(),
        secret_generation: Some(2),
        extra: Default::default(),
    }];
    let successor = backup::build_key_backup_successor_envelope(
        arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7())).unwrap(),
        &genesis,
        Some(fixture.controller.history.founding_device_id.clone()),
        "kb_next",
        &kek,
        items,
        &author(&fixture),
        &|bytes| Ok(key.sign(bytes).to_bytes().to_vec()),
        None,
    )
    .unwrap();
    for packet in [&genesis, &successor] {
        backups
            .put(
                packet.backup_id.to_string(),
                serde_json::to_value(packet).unwrap(),
            )
            .await
            .unwrap();
    }
    let page = backups.list_page(&page_query(&actor)).await.unwrap();
    assert_eq!(page.payloads.len(), 2);
    for (packet, row) in [&genesis, &successor].into_iter().zip(&page.payloads) {
        let source = serde_json::to_value(packet).unwrap();
        let mut expected = json!({"backup_kind":"secret_storage","ciphertext_digest":packet.ciphertext_digest,
         "encryption":{"recipient_kind":source["encryption"]["recipient_kind"]}});
        for field in [
            "backup_id",
            "actor_id",
            "device_id",
            "backup_version",
            "series_id",
            "series_sequence",
            "supersedes_id",
            "supersedes_digest",
            "created_at",
            "updated_at",
            "expires_at",
            "retention",
            "contents",
        ] {
            if let Some(value) = source.get(field).filter(|v| !v.is_null()) {
                expected[field] = value.clone();
            }
        }
        assert_eq!(row, &expected);
    }
    let genesis_summary = assert_closed_summary(&registry, &page.payloads[0]);
    assert_eq!(genesis_summary.supersedes_id, None);
    assert_eq!(genesis_summary.expires_at, None);
    for omitted in ["supersedes_id", "expires_at"] {
        let mut forbidden = page.payloads[0].clone();
        assert!(forbidden.get(omitted).is_none());
        forbidden[omitted] = Value::Null;
        assert!(
            registry
                .validate_value(METADATA_SCHEMA, &forbidden)
                .is_err()
        );
        assert!(serde_json::from_value::<KeyBackupSummary>(forbidden).is_err());
    }
    let successor_summary = assert_closed_summary(&registry, &page.payloads[1]);
    assert_eq!(
        successor_summary.supersedes_id.map(|id| id.to_string()),
        Some(first.clone())
    );
    assert!(page.payloads[1].get("source_commit_ref").is_none());
    assert!(page.payloads[1].get("recovery_policy_ref").is_none());

    // The whole page is the closed `KeysBackupsPage`.
    let wire = list_page(&account, page.payloads.clone());
    registry.validate_value(LIST_SCHEMA, &wire).unwrap();
    let list = serde_json::from_value::<KeysBackupsPage>(wire).unwrap();
    assert_eq!(list.backups.len(), 2);
    assert_eq!(
        list.active_series.secret_storage,
        BackupActiveSeriesPointer::Absent {}
    );
}

#[tokio::test]
async fn list_row_is_generated_and_cannot_be_supplied_or_widened() {
    let registry = registry();
    let fixture = Box::pin(active_holder_fixture()).await;
    let pool = fixture.pool.clone();
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let account = fixture.controller.history.account.clone();
    let actor = ActorId::account(account.clone());
    let genesis = private_packet(&fixture);
    let backup_id = genesis.backup_id.to_string();
    let envelope = serde_json::to_value(&genesis).unwrap();
    let row_id = coland_storage::ids::typed_uuid_part_expect_internal(&backup_id);
    let mut conn = pool.get().await.unwrap();

    // The legacy "envelope minus ciphertext" row cannot be written: the list
    // row has no writer.
    let mut legacy = envelope.clone();
    legacy.as_object_mut().unwrap().remove("ciphertext");
    let error = diesel::sql_query(
        "INSERT INTO key_backups(id,actor_id,payload,metadata) VALUES($1,$2,$3,$4)",
    )
    .bind::<Uuid, _>(row_id)
    .bind::<Text, _>(actor.to_string())
    .bind::<Jsonb, _>(&envelope)
    .bind::<Jsonb, _>(&legacy)
    .execute(&mut conn)
    .await
    .expect_err("a supplied list row must be refused");
    assert!(error.to_string().contains("metadata"), "{error}");

    backups.put(backup_id.clone(), envelope).await.unwrap();
    let error = diesel::sql_query("UPDATE key_backups SET metadata=$2 WHERE id=$1")
        .bind::<Uuid, _>(row_id)
        .bind::<Jsonb, _>(&legacy)
        .execute(&mut conn)
        .await
        .expect_err("the list row cannot be rewritten");
    assert!(error.to_string().contains("metadata"), "{error}");

    // Even a raw payload rewrite with unregistered members and extra
    // encryption material still projects to the closed row.
    let mut widened = serde_json::to_value(&genesis).unwrap();
    widened["legacy_member"] = json!("kept out");
    widened["schema"] = json!("ak.schema.key_backup.v1");
    widened["encryption"]["kdf"] = json!({"name": "argon2id"});
    widened["encryption"]["x_private"] = json!(true);
    diesel::sql_query("UPDATE key_backups SET payload=$2 WHERE id=$1")
        .bind::<Uuid, _>(row_id)
        .bind::<Jsonb, _>(&widened)
        .execute(&mut conn)
        .await
        .unwrap();
    let page = backups.list_page(&page_query(&actor)).await.unwrap();
    assert_eq!(page.payloads.len(), 1);
    let row = &page.payloads[0];
    for withheld in [
        "legacy_member",
        "schema",
        "ciphertext",
        "domain_separation",
        "signature_proof",
        "plaintext_commitment",
        "x_client_hint",
    ] {
        assert!(row.get(withheld).is_none(), "{withheld} leaked: {row}");
    }
    assert_eq!(
        row["encryption"],
        json!({"recipient_kind": widened["encryption"]["recipient_kind"]})
    );
    assert_eq!(row["contents"], widened["contents"]);
    assert_closed_summary(&registry, row);
    let mut missing_index = row.clone();
    missing_index.as_object_mut().unwrap().remove("contents");
    assert!(
        registry
            .validate_value(METADATA_SCHEMA, &missing_index)
            .is_err()
    );
    assert!(serde_json::from_value::<KeyBackupSummary>(missing_index).is_err());

    // The pre-fix producer shape is what the schema and the DTO both refuse.
    let mut old_shape = widened.clone();
    old_shape.as_object_mut().unwrap().remove("ciphertext");
    assert!(
        registry
            .validate_value(METADATA_SCHEMA, &old_shape)
            .is_err()
    );
    assert!(serde_json::from_value::<KeyBackupSummary>(old_shape).is_err());
}

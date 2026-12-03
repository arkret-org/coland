//! `KeysBackupsPage` has exactly one backup class on real PostgreSQL.
//!
//! key-management §7.5.0 / §7.6.1 (decision 0097): the list producer returns
//! the confirmed `secret_storage` pointer and nothing else, and the metadata
//! page it serves can only hold `secret_storage` envelopes. `mls_history`,
//! private classes and class-less rows are rejected by the initial schema,
//! not filtered out at read time.

#[path = "support/backup_list_writer.rs"]
mod backup_list_writer;

use arkret_models_crypto::{BackupActiveSeriesPointer, BackupActiveSeriesState};
use arkret_wire::{AccountId, ActorId, RealmCommit};
use backup_list_writer::BackupListWriter;
use coland_storage::{KeyBackupListQuery, KeyBackupStore};
use coland_storage_postgres::PgKeyBackupStore;
use diesel::sql_types::{Jsonb, Text, Uuid};
use diesel_async::RunQueryDsl;

fn envelope(id: &str, actor: &ActorId, series: &str, backup_kind: &str) -> serde_json::Value {
    serde_json::json!({
        "backup_id":id, "actor_id":actor, "backup_kind":backup_kind, "backup_version":"kb_1",
        "created_at":"2026-09-15T00:00:00.000Z", "series_id":series, "series_sequence":0,
        "encryption":{"recipient_method":"secret_storage_key", "recipient_key_ref":"backup-key", "aead":{"name":"xchacha20_poly1305", "nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
        "domain_separation":{"subdomain":"secret_storage"},
        "contents":[{"item_kind":"recovery_key_share", "secret_id":"share"}],
        "ciphertext":"AAAA", "ciphertext_digest":"sha256:709e80c88487a2411e1ee4dfb9f22a861492d20c4765150c0c794abd70f8147c",
        "signature_proof":{
            "device_id":"ak:device:01904100-0000-7000-8000-000000000001",
            "verification_method":"did:web:backup.example#device-signer",
            "signature_algorithm":"Ed25519", "signature":"AAAA",
            "device_authorize_event_id":"ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD"
        }
    })
}

fn assert_closed_absent_state(
    state: &BackupActiveSeriesState,
    account: &AccountId,
    head: &RealmCommit,
) {
    assert_eq!(&state.account_id, account);
    assert_eq!(state.control_realm_id, head.realm_id);
    assert_eq!(state.authority_commit_id, head.commit_id);
    assert_eq!(state.secret_storage, BackupActiveSeriesPointer::Absent {});
    let wire = serde_json::to_value(state).unwrap();
    let members = wire
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        members,
        [
            "account_id",
            "authority_commit_id",
            "control_realm_id",
            "secret_storage"
        ]
    );
    assert_eq!(
        wire["secret_storage"],
        serde_json::json!({"state": "absent"})
    );
    let reparsed: BackupActiveSeriesState = serde_json::from_value(wire).unwrap();
    assert_eq!(&reparsed, state);
}

fn page_query(actor: &ActorId, backup_kind: Option<&str>) -> KeyBackupListQuery {
    KeyBackupListQuery {
        actor_id: actor.to_string(),
        backup_kind: backup_kind.map(ToOwned::to_owned),
        series_id: None,
        after: None,
        limit: 51,
    }
}

#[tokio::test]
async fn confirmed_list_pointer_is_the_single_secret_storage_class() {
    let writer = BackupListWriter::new().await;
    let pool = writer.database.pool();
    let account = writer.principal.history.account.clone();
    let head = writer.head();
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let actor = ActorId::account(account.clone());

    let initial = backups
        .confirmed_active_series(&account)
        .await
        .unwrap()
        .expect("confirmed PCR head yields a pointer result");
    assert_closed_absent_state(&initial, &account, head);

    let series = format!("ak:backup_series:{}", uuid::Uuid::now_v7());
    let backup_id = format!("ak:backup:{}", uuid::Uuid::now_v7());
    backups
        .put(
            backup_id.clone(),
            serde_json::to_value(writer.sign(envelope(
                &backup_id,
                &actor,
                &series,
                "secret_storage",
            )))
            .unwrap(),
        )
        .await
        .unwrap();

    let all = backups.list_page(&page_query(&actor, None)).await.unwrap();
    let filtered = backups
        .list_page(&page_query(&actor, Some("secret_storage")))
        .await
        .unwrap();
    for page in [&all, &filtered] {
        assert_eq!(page.payloads.len(), 1);
        assert_eq!(page.payloads[0]["backup_id"], backup_id);
        assert_eq!(page.payloads[0]["backup_kind"], "secret_storage");
    }
    assert!(
        backups
            .list_page(&page_query(&actor, Some("mls_history")))
            .await
            .unwrap()
            .payloads
            .is_empty()
    );

    // The pointer does not follow envelopes or list filters.
    let after_put = backups
        .confirmed_active_series(&account)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_put, initial);
}

#[tokio::test]
async fn initial_schema_rejects_every_other_backup_class() {
    let writer = BackupListWriter::new().await;
    let pool = writer.database.pool();
    let account = writer.principal.history.account.clone();
    let head = writer.head();
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let actor = ActorId::account(account.clone());
    let series = format!("ak:backup_series:{}", uuid::Uuid::now_v7());

    // The typed write path refuses the class before SQL.
    for class in ["mls_history", "org.example.private"] {
        let backup_id = format!("ak:backup:{}", uuid::Uuid::now_v7());
        assert!(
            backups
                .put(
                    backup_id.clone(),
                    envelope(&backup_id, &actor, &series, class)
                )
                .await
                .is_err(),
            "{class}"
        );
    }

    // A raw row cannot bypass it: the envelope table admits only secret_storage.
    let mut conn = pool.get().await.unwrap();
    let mut raw_payloads = Vec::new();
    for class in ["mls_history", "org.example.private", ""] {
        let backup_id = format!("ak:backup:{}", uuid::Uuid::now_v7());
        raw_payloads.push((
            class.to_owned(),
            backup_id.clone(),
            envelope(&backup_id, &actor, &series, class),
        ));
    }
    let class_less_id = format!("ak:backup:{}", uuid::Uuid::now_v7());
    let mut class_less = envelope(&class_less_id, &actor, &series, "secret_storage");
    class_less.as_object_mut().unwrap().remove("backup_kind");
    raw_payloads.push(("<missing>".to_owned(), class_less_id, class_less));
    for (class, backup_id, payload) in raw_payloads {
        let error =
            diesel::sql_query("INSERT INTO key_backups(id,actor_id,payload) VALUES($1,$2,$3)")
                .bind::<Uuid, _>(coland_storage::ids::typed_uuid_part_expect_internal(
                    &backup_id,
                ))
                .bind::<Text, _>(actor.to_string())
                .bind::<Jsonb, _>(&payload)
                .execute(&mut conn)
                .await
                .expect_err(&format!("{class} envelope row must be rejected"));
        assert!(
            error.to_string().contains("key_backups_backup_kind_check"),
            "{class}: {error}"
        );
    }

    // The typed current pointer table has the same single class.
    let error = diesel::sql_query(
        "INSERT INTO key_backup_active_series_current_states \
         (realm_id,current_key,actor_id,backup_kind,current_event_id,current_commit_id, \
          current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,'mls_history',$4,$5,0,$6,now())",
    )
    .bind::<Text, _>(head.realm_id.as_str())
    .bind::<Text, _>(format!("mls-history-{}", uuid::Uuid::now_v7().simple()))
    .bind::<Jsonb, _>(serde_json::to_value(&actor).unwrap())
    .bind::<Text, _>(head.event_ref.as_str())
    .bind::<Text, _>(head.commit_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!({
        "schema": "ak.schema.key_backup_active_series.v1",
        "actor_id": actor,
        "backup_kind": "mls_history",
        "series_pointer_version": 1
    }))
    .execute(&mut conn)
    .await
    .expect_err("mls_history pointer row must be rejected");
    assert!(
        error
            .to_string()
            .contains("key_backup_active_series_current_states_backup_kind_check"),
        "{error}"
    );

    assert!(
        backups
            .list_page(&page_query(&actor, None))
            .await
            .unwrap()
            .payloads
            .is_empty()
    );
    let state = backups
        .confirmed_active_series(&account)
        .await
        .unwrap()
        .unwrap();
    assert_closed_absent_state(&state, &account, &head);
}

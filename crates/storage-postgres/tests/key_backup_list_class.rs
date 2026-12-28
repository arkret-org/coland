//! The confirmed pointer tracks secret storage. Independent root deposits
//! have their own metadata rows and do not advance that pointer.

#[path = "support/native_backup_series.rs"]
mod native_backup_series;

use arkret_models_crypto::{BackupActiveSeriesPointer, BackupActiveSeriesState};
use arkret_wire::{AccountId, ActorId, StreamCommit};
use coland_storage::{KeyBackupListQuery, KeyBackupStore};
use coland_storage_postgres::PgKeyBackupStore;
use diesel::sql_types::{Jsonb, Text, Uuid};
use diesel_async::RunQueryDsl;

async fn confirmed_head(
    fixture: &coland_test_support::agent_origin::OriginFixture,
) -> StreamCommit {
    use coland_storage::authority_ports::*;
    let pool = &fixture.pool;
    let stream = &fixture.controller.history.commits[0].stream_ref;
    coland_storage_postgres::PgAuthorityCommitStore { pool: pool.clone() }
        .held_stream_head_commit(stream)
        .await
        .unwrap()
        .unwrap()
}

fn assert_closed_absent_state(
    state: &BackupActiveSeriesState,
    account: &AccountId,
    head: &StreamCommit,
) {
    assert_eq!(&state.account_id, account);
    assert_eq!(
        state.control_realm_id,
        head.require_realm_id().expect("Realm commit").clone()
    );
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
async fn confirmed_list_pointer_tracks_secret_storage() {
    let fixture = Box::pin(native_backup_series::active_holder_fixture()).await;
    let pool = fixture.pool.clone();
    let account = fixture.controller.history.account.clone();
    let head = confirmed_head(&fixture).await;
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let actor = ActorId::account(account.clone());

    let initial = backups
        .confirmed_active_series(&account)
        .await
        .unwrap()
        .expect("confirmed PCR head yields a pointer result");
    assert_closed_absent_state(&initial, &account, &head);

    let packet = native_backup_series::private_packet(&fixture);
    let backup_id = packet.backup_id.to_string();
    backups
        .put(backup_id.clone(), serde_json::to_value(&packet).unwrap())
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
async fn initial_schema_rejects_unknown_envelopes_and_non_storage_pointers() {
    let fixture = Box::pin(native_backup_series::active_holder_fixture()).await;
    let account = fixture.controller.history.account.clone();
    let head = confirmed_head(&fixture).await;
    let pool = &fixture.pool;
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let actor = ActorId::account(account.clone());
    let packet = native_backup_series::private_packet(&fixture);
    let backup_id = packet.backup_id.to_string();
    let original = serde_json::to_value(&packet).unwrap();

    // Change only the class of a genuine envelope. Also test a payload
    // that has neither a class nor the ciphertext needed to derive one.
    for class in ["mls_history", "org.example.private", "", "<missing>"] {
        let mut payload = original.clone();
        if class == "<missing>" {
            let map = payload.as_object_mut().unwrap();
            map.remove("backup_kind");
            map.remove("ciphertext");
        } else {
            payload["backup_kind"] = serde_json::json!(class);
        }
        assert!(
            backups
                .put(backup_id.clone(), payload.clone())
                .await
                .is_err(),
            "{class}"
        );
        let mut conn = pool.get().await.unwrap();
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

    // A root deposit is a valid independent backup, never an active series.
    let mut conn = pool.get().await.unwrap();
    for kind in ["mls_history", "content_epoch_root_deposit"] {
        let error = diesel::sql_query(
            "INSERT INTO key_backup_active_series_current_states \
         (realm_id,current_key,actor_id,backup_kind,current_event_id,current_commit_id, \
          current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())",
        )
        .bind::<Text, _>(
            head.require_realm_id()
                .expect("Realm commit")
                .clone()
                .as_str(),
        )
        .bind::<Text, _>(format!("invalid-{kind}"))
        .bind::<Jsonb, _>(serde_json::to_value(&actor).unwrap())
        .bind::<Text, _>(kind)
        .bind::<Text, _>(head.event_ref.as_str())
        .bind::<Text, _>(head.commit_id.as_str())
        .bind::<diesel::sql_types::BigInt, _>(i64::try_from(head.stream_position).unwrap())
        .bind::<Jsonb, _>(serde_json::json!({
            "schema": "ak.schema.key_backup_active_series.v1",
            "actor_id": actor,
            "backup_kind": kind,
            "expected_commit_id":null, "series_pointer_revision": "1"
        }))
        .execute(&mut conn)
        .await
        .expect_err("non-storage pointer row must be rejected");
        assert!(
            error
                .to_string()
                .contains("key_backup_active_series_current_states_backup_kind_check"),
            "{kind}: {error}"
        );
    }
    drop(conn);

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

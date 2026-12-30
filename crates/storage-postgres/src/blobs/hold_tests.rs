use std::time::Duration;

use coland_storage::ConflictCode;

use super::tests::upload_fixture;
use super::*;
use crate::account_content_delivery::DeliveryGuard;
use crate::test_database::TestDatabase;

#[tokio::test]
async fn held_blob_allows_replay_and_redaction_but_no_replacement_or_deletion() {
    let database = TestDatabase::lease().await;
    let store = PgBlobStore {
        pool: database.pool(),
    };
    let (reference, mut original, _) = upload_fixture(b"held", "ak:did_core:web:owner.example");
    let id = reference.as_str();
    original.legal_hold = true;
    store.put(id, &original).await.unwrap();
    let held = store.get(id).await.unwrap().unwrap();
    store.put(id, &held).await.unwrap();

    let mut replacement = held.clone();
    replacement.storage_key = "other".into();
    let mut renamed = held.clone();
    renamed.filename = Some("other".into());
    let mut released = held.clone();
    released.legal_hold = false;
    for attempted in [replacement, renamed, released] {
        assert_eq!(
            store.put(id, &attempted).await.unwrap_err().conflict_code(),
            Some(ConflictCode::FailedPrecondition)
        );
    }
    assert_eq!(
        store.delete(id).await.unwrap_err().conflict_code(),
        Some(ConflictCode::FailedPrecondition)
    );
    assert_eq!(store.get(id).await.unwrap().unwrap(), held);
    let mut redacted = held.clone();
    redacted.redacted = true;
    store.put(id, &redacted).await.unwrap();
    store.put(id, &held).await.unwrap();
    assert_eq!(store.get(id).await.unwrap().unwrap(), redacted);

    let (other, live, _) = upload_fixture(b"unheld", &held.uploaded_by);
    store.put(other.as_str(), &live).await.unwrap();
    store.delete(other.as_str()).await.unwrap();
    store.delete(other.as_str()).await.unwrap();
    assert!(store.get(other.as_str()).await.unwrap().is_none());
}

#[derive(QueryableByName)]
struct Blocker {
    #[diesel(sql_type = BigInt)]
    pid: i64,
}

#[tokio::test]
async fn capture_audit_lock_prevents_delete_even_without_a_dynamic_blob_hold() {
    let database = TestDatabase::lease().await;
    let store = PgBlobStore {
        pool: database.pool(),
    };
    let (reference, mut record, _) = upload_fixture(&[0; 16], "ak:did_core:web:media.example");
    let id = reference.as_str();
    record.storage_backend = "capture".into();
    store.put(id, &record).await.unwrap();
    // Exercise the storage association only. Capture acceptance validates
    // the complete artifact, producer and Stop commit independently.
    let mut conn = store.pool.get().await.unwrap();
    sql_query(
        "INSERT INTO capture_blob_commits
        (artifact,stopped_state_commit_id,start_event_id,source_service_id,governor_did,
         governance_generation,idempotency_key,blob_ref,size_bytes,charged_bytes,committed_at)
        VALUES (jsonb_build_object('schema','ak.schema.call_recording_artifact.v1',
            'recording_start_event_id','start','blob_ref',$1::text,'size_bytes',16,
            'produced_by',jsonb_build_object('kind','media_service','service_id',$2::text),
            'retention',jsonb_build_object('audit_locked',true)),
            'stop','start',$2,'governor',1,'capture',$1,16,16,NOW())",
    )
    .bind::<Text, _>(id)
    .bind::<Text, _>(&record.uploaded_by)
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert_eq!(
        store.delete(id).await.unwrap_err().conflict_code(),
        Some(ConflictCode::FailedPrecondition)
    );
    assert!(store.get(id).await.unwrap().is_some());
}

#[tokio::test]
async fn hold_committing_while_put_or_delete_waits_protects_the_locked_row() {
    let database = TestDatabase::lease().await;
    let store = PgBlobStore {
        pool: database.pool(),
    };
    let mut observer = store.pool.get().await.unwrap();
    for delete in [false, true] {
        let (reference, stale, _) =
            upload_fixture(&[u8::from(delete)], "ak:did_core:web:owner.example");
        let id = reference.as_str();
        store.put(id, &stale).await.unwrap();
        let mut expected = store.get(id).await.unwrap().unwrap();
        expected.legal_hold = true;
        let mut writer = DeliveryGuard::begin(&store.pool).await.unwrap();
        let blocker = sql_query(
            "UPDATE blobs SET legal_hold=TRUE WHERE id=$1 RETURNING pg_backend_pid()::bigint AS pid"
        )
        .bind::<Text, _>(id)
        .get_result::<Blocker>(writer.connection())
        .await
        .unwrap();
        let mutation = async {
            if delete {
                store.delete(id).await
            } else {
                store.put(id, &stale).await
            }
        };
        // Commit only after the competing operation really waits on this
        // row. Observe from a separate connection to avoid cached stats.
        let commit = async {
            let blocked = async {
                loop {
                    let row = sql_query("SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid))) AS present")
                        .bind::<BigInt, _>(blocker.pid)
                        .get_result::<crate::query_rows::ExistsRow>(&mut *observer)
                        .await.unwrap();
                    if row.present {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            };
            let waited = tokio::time::timeout(Duration::from_secs(10), blocked).await;
            writer.commit().await.unwrap();
            waited.expect("competing mutation did not wait on the hold");
        };
        let (attempted, ()) = tokio::join!(mutation, commit);
        assert_eq!(
            attempted.unwrap_err().conflict_code(),
            Some(ConflictCode::FailedPrecondition)
        );
        assert_eq!(store.get(id).await.unwrap().unwrap(), expected);
    }
}

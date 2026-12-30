//! Real accepted terminal intent and physical completion transaction. The
//! relational fixtures model stored recovery bytes, not a signed hold/release.
use super::*;

async fn seed(
    fixture: &OriginFixture,
    account: &AccountId,
    uploader: &AccountId,
    cleanup: bool,
    held_inventory: bool,
) -> String {
    let mut conn = fixture.pool.get().await.unwrap();
    let key = uuid::Uuid::now_v7().to_string();
    let actor = ActorId::account(account.clone());
    sql_query(
        "WITH tx AS (
             INSERT INTO security_transactions(id,kind,principal_id,station_id,created_at,recovery_completion,canonical_request)
             VALUES($1::text::uuid,'recovery',$2,$3,NOW(),'{}','{}') RETURNING id
         ) INSERT INTO content_recovery_episodes(authorization_event_ref,transaction_id,actor_id,state,replacement,pcr_cut,created_at)
         SELECT $1,id,$4,'pending',
            jsonb_build_object('actor_id',$4::jsonb,'endpoint',jsonb_build_object('kind','device'),'authorization_event_id',$1::text),
            jsonb_build_object('event_id',$1::text),NOW() FROM tx",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(actor).unwrap())
    .execute(&mut *conn).await.unwrap();
    for suffix in ["inventory", "cleanup"] {
        if suffix == "cleanup" && !cleanup {
            break;
        }
        sql_query(
            "INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,visibility,legal_hold)
             VALUES($1,'sha256:'||repeat('a',64),'application/json',$2,2,'recovery_inventory',$3,'device_bound',$4)",
        )
        .bind::<Text, _>(format!("{key}-{suffix}"))
        .bind::<Text, _>(ActorId::account(uploader.clone()).to_string())
        .bind::<Text, _>(&key)
        .bind::<Bool, _>(suffix == "inventory" && held_inventory)
        .execute(&mut *conn).await.unwrap();
        let sql = if suffix == "inventory" {
            "INSERT INTO content_recovery_inventory_blobs(blob_ref,authorization_event_ref,inventory_digest,canonical_bytes)
             VALUES($1||'-inventory',$1,'sha256:'||repeat('b',64),'{}')"
        } else {
            "INSERT INTO content_recovery_cleanup_blobs(blob_ref,authorization_event_ref,cleanup_digest,canonical_bytes)
             VALUES($1||'-cleanup',$1,'sha256:'||repeat('c',64),'{}')"
        };
        sql_query(sql)
            .bind::<Text, _>(&key)
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    sql_query("UPDATE content_recovery_episodes SET state='prepared',inventory_blob_ref=$1||'-inventory' WHERE authorization_event_ref=$1")
        .bind::<Text, _>(&key).execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO content_recovery_census_sources(authorization_event_ref,source_kind,source_key,effective_scope,source)
        VALUES($1,'admission','sha256:'||repeat('d',64),'{}','{}')")
        .bind::<Text, _>(&key).execute(&mut *conn).await.unwrap();
    if cleanup {
        sql_query("INSERT INTO content_recovery_endpoint_sets(authorization_event_ref,effective_scope,genesis_event_ref,superseded_endpoints)
            VALUES($1,'{}',$1,'[]')")
            .bind::<Text, _>(&key).execute(&mut *conn).await.unwrap();
    }
    key
}

async fn assert_intact(fixture: &OriginFixture, key: &str, cleanup: bool) {
    let mut conn = fixture.pool.get().await.unwrap();
    let row = sql_query(
        "SELECT EXISTS(
            SELECT 1 FROM content_recovery_episodes e
            JOIN content_recovery_census_sources s USING(authorization_event_ref)
            JOIN content_recovery_inventory_blobs i USING(authorization_event_ref)
            JOIN blobs b ON b.id=i.blob_ref
            WHERE e.authorization_event_ref=$1 AND e.inventory_blob_ref=i.blob_ref AND i.canonical_bytes='{}'
         ) AND (NOT $2 OR EXISTS(
            SELECT 1 FROM content_recovery_cleanup_blobs c
            JOIN content_recovery_endpoint_sets d USING(authorization_event_ref)
            JOIN blobs b ON b.id=c.blob_ref
            WHERE c.authorization_event_ref=$1 AND c.canonical_bytes='{}'
         )) AS value",
    )
    .bind::<Text, _>(key)
    .bind::<Bool, _>(cleanup)
    .get_result::<Present>(&mut *conn).await.unwrap();
    assert!(row.value);
}

async fn assert_pending(fixture: &OriginFixture, pending: &AccountErasureExecution) {
    let mut conn = fixture.pool.get().await.unwrap();
    for phase in [
        AccountErasureExecutionState::Pending,
        AccountErasureExecutionState::Completed,
    ] {
        let row = execution_row(&mut conn, pending, phase).await.unwrap();
        assert_eq!(
            row.is_some(),
            phase == AccountErasureExecutionState::Pending
        );
    }
}

fn never_sign(_: arkret_canonical::Timestamp) -> PersistenceResult<ErasureReceiptPackage> {
    panic!("held or unproved recovery must not reach the completion signer")
}

#[tokio::test]
async fn held_inventory_vetoes_episode_cascade_and_completion() {
    let fixture = Box::pin(OriginFixture::new()).await;
    let account = &fixture.controller.history.account;
    let key = seed(&fixture, account, account, false, true).await;
    let pending = intent(&fixture, account, &fixture.station).await;
    let error = complete(&fixture.pool, &pending, &never_sign)
        .await
        .unwrap_err();
    assert!(matches!(error, PersistenceError::Conflict(reason) if reason.contains("legal hold")));
    assert_intact(&fixture, &key, false).await;
    assert_pending(&fixture, &pending).await;
}

#[tokio::test]
async fn cleanup_hold_committing_during_purge_wins_before_any_cascade() {
    let fixture = Box::pin(OriginFixture::new()).await;
    let account = &fixture.controller.history.account;
    let key = seed(&fixture, account, account, true, false).await;
    let pending = intent(&fixture, account, &fixture.station).await;
    let mut writer = crate::account_content_delivery::DeliveryGuard::begin(&fixture.pool)
        .await
        .unwrap();
    let pid = sql_query("UPDATE blobs SET legal_hold=TRUE WHERE id=$1||'-cleanup' RETURNING pg_backend_pid()::bigint AS value")
        .bind::<Text, _>(&key).get_result::<Count>(writer.connection()).await.unwrap().value;
    let commit = async {
        let blocked = mimi_tuple_tests::actual_blocked_pid(
            &fixture.pool,
            pid,
            "%FROM content_recovery_cleanup_blobs d%",
        )
        .await;
        writer.commit().await.unwrap();
        assert!(
            blocked.is_some(),
            "purge did not wait on the cleanup Blob writer"
        );
    };
    let (result, ()) = tokio::join!(
        Box::pin(complete(&fixture.pool, &pending, &never_sign)),
        commit
    );
    assert!(
        matches!(result, Err(PersistenceError::Conflict(reason)) if reason.contains("legal hold"))
    );
    assert_intact(&fixture, &key, true).await;
    assert_pending(&fixture, &pending).await;
}

#[tokio::test]
async fn unproved_uploader_refuses_deletion_and_completion() {
    let fixture = Box::pin(OriginFixture::new()).await;
    let account = &fixture.controller.history.account;
    let key = seed(&fixture, account, &fixture.agent, false, false).await;
    let pending = intent(&fixture, account, &fixture.station).await;
    let error = complete(&fixture.pool, &pending, &never_sign)
        .await
        .unwrap_err();
    assert!(matches!(error, PersistenceError::Conflict(reason) if reason.contains("ownership")));
    assert_intact(&fixture, &key, false).await;
    assert_pending(&fixture, &pending).await;
}

#[tokio::test]
async fn unheld_completion_removes_both_private_blobs_only_at_the_accepted_station() {
    let fixture = Box::pin(OriginFixture::new()).await;
    let account = &fixture.controller.history.account;
    let other = AccountId::new(
        account.principal_id.clone(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    let foreign = seed(&fixture, &other, &other, true, true).await;
    let key = seed(&fixture, account, account, true, false).await;
    let pending = intent(&fixture, account, &fixture.station).await;
    let sign = |at| completion(&pending, &fixture, at);
    let result = complete(&fixture.pool, &pending, &sign).await.unwrap();
    assert_eq!(result.state, AccountErasureExecutionState::Completed);
    assert_intact(&fixture, &foreign, true).await;
    let mut conn = fixture.pool.get().await.unwrap();
    let erased = sql_query(
        "SELECT NOT EXISTS(SELECT 1 FROM content_recovery_episodes WHERE authorization_event_ref=$1)
            AND NOT EXISTS(SELECT 1 FROM blobs WHERE storage_key=$1)
            AND EXISTS(SELECT 1 FROM security_transactions WHERE id=$1::text::uuid) AS value",
    )
    .bind::<Text, _>(key).get_result::<Present>(&mut *conn).await.unwrap();
    assert!(erased.value);
    drop(conn);
    let replay = complete(&fixture.pool, &pending, &never_sign)
        .await
        .unwrap();
    assert_eq!(replay, result);
}

#[tokio::test]
async fn signed_backup_hold_preserves_unlock_dependencies_and_vetoes_completion_on_reopen() {
    let fixture = Box::pin(crate::key_backup::retention_tests::seed_held_backup()).await;
    let account = &fixture.controller.history.account;
    let actor = ActorId::account(account.clone());
    let other = AccountId::new(
        account.principal_id.clone(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    let unrelated = intent(&fixture, &other, &fixture.station).await;
    let sign = |at| completion(&unrelated, &fixture, at);
    complete(&fixture.pool, &unrelated, &sign).await.unwrap();
    let pending = intent(&fixture, account, &fixture.station).await;
    {
        let mut conn = fixture.pool.get().await.unwrap();
        sql_query("WITH authority AS (
            INSERT INTO key_backup_unlock_authorities(authority_id,identity_key,account_id,device_id,kind,challenge,expires_at,remaining_bytes,verified_at,rate_per_minute)
            VALUES ('held','held',$1,'device','current_device','{}',NOW()+INTERVAL '1 hour',1,NOW(),1)
            RETURNING authority_id
        ) INSERT INTO key_backup_unlock_entries(authority_id,backup_id,object_digest,charge)
          SELECT authority_id,'ak:backup:'||b.id::text,i.envelope_digest,1 FROM authority CROSS JOIN key_backups b
          JOIN key_backup_identities i USING(id) WHERE b.actor_id=$2")
            .bind::<Text,_>(account.to_string())
            .bind::<Text,_>(actor.to_string())
            .execute(&mut *conn).await.unwrap();
    }
    for _ in 0..2 {
        let cold = PgAccountStatusReplicaStore {
            pool: fixture.pool.clone(),
        };
        let result = cold.complete_erasure(&pending, &never_sign).await;
        assert!(
            matches!(result,Err(PersistenceError::Conflict(reason)) if reason.contains("legal hold"))
        );
        assert_pending(&fixture, &pending).await;
        let mut conn = fixture.pool.get().await.unwrap();
        let intact = sql_query("SELECT EXISTS (
            SELECT 1 FROM key_backup_unlock_authorities a
            JOIN key_backup_unlock_entries e USING(authority_id)
            JOIN key_backups b ON e.backup_id='ak:backup:'||b.id::text
            JOIN key_backup_identities i ON i.id=b.id AND i.envelope_digest=e.object_digest
            JOIN key_backup_tail_revisions t ON t.actor_id=b.actor_id AND t.series_id=b.series_id
            WHERE a.account_id=$1 AND b.actor_id=$2 AND b.metadata#>'{retention,legal_hold_active}'='true'::jsonb
              AND i.deleted_at IS NULL
        ) AS value")
            .bind::<Text,_>(account.to_string())
            .bind::<Text,_>(actor.to_string())
            .get_result::<Present>(&mut *conn).await.unwrap();
        assert!(intact.value);
    }
}

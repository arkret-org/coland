//! Relational inventory fixtures only. The receiver tests exercise the signed
//! chain, admission transaction and enqueue; these isolate each storage probe.
use arkret_wire::DidCoreId;

use super::*;
use crate::test_database::TestDatabase;

fn subject(station: &str) -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:inventory.example").unwrap(),
        DidCoreId::new(format!("ak:did_core:web:{station}.example")).unwrap(),
    )
}

fn pcr() -> RealmId {
    RealmId::new("ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir").unwrap()
}

async fn fence(conn: &mut AsyncPgConnection, account: &AccountId) {
    crate::pcr_private_authority::lock_account_private_tuple_for_erasure(conn, account)
        .await
        .unwrap();
    sql_query(
        "WITH shell AS (
        INSERT INTO accounts(principal_id,station_id,disabled_at) VALUES($1,$2,NOW()) RETURNING pk
    ) INSERT INTO account_lifecycle(account_pk,state,reason,changed_at)
      SELECT pk,'erasure_pending','account_status_erasure',NOW() FROM shell",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .execute(conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn only_a_fenced_empty_tuple_can_clear_and_late_private_writes_are_denied() {
    let db = TestDatabase::lease().await;
    let mut conn = db.pool().get().await.unwrap();
    let target = subject("target");
    let other = subject("other");
    assert!(inspect(&mut conn, &target, &pcr()).await.is_err());
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query(
            "INSERT INTO blob_creation_keys(key_hash,actor_id,intent) VALUES('pending',$1,'tus')",
        )
        .bind::<Text, _>(ActorId::account(other.clone()).to_string())
        .execute(&mut *conn)
        .await?;
        fence(conn, &target).await;
        fence(conn, &other).await;
        assert!(inspect(conn, &target, &pcr()).await?.is_empty()?);
        let inventory = inspect(conn, &other, &pcr()).await?;
        assert_eq!(
            inventory.boundaries().collect::<Vec<_>>(),
            [ErasureStorageBoundary::AccountPrivateStore]
        );
        assert!(!inventory.is_empty()?);
        Ok(())
    })
    .await
    .unwrap();
    assert!(
        crate::pcr_private_authority::require_active_account_owner(&mut conn, &target)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bare_quota_principal_is_unresolved_and_an_exact_held_blob_blocks_clearance() {
    let db = TestDatabase::lease().await;
    let mut conn = db.pool().get().await.unwrap();
    let target = subject("target");
    let other = subject("other");
    conn.transaction::<_,PgTransactionError,_>(async |conn| {
        sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,legal_hold)
            VALUES('held',repeat('a',64),'application/octet-stream',$1,2,'local','address',TRUE)")
            .bind::<Text,_>(target.principal_id.as_str()).execute(&mut *conn).await?;
        fence(conn,&target).await;
        assert!(inspect(conn,&target,&pcr()).await?.is_empty().is_err());
        sql_query("INSERT INTO blob_creation_keys(key_hash,actor_id,intent,outcome)
            VALUES('original',$1,'upload',jsonb_build_object('blob_ref','held'))")
            .bind::<Text,_>(ActorId::account(other.clone()).to_string()).execute(&mut *conn).await?;
        fence(conn,&other).await;
        assert!(inspect(conn,&target,&pcr()).await?.is_empty()?);
        let inventory=inspect(conn,&other,&pcr()).await?;
        assert!(inventory.blob_store && inventory.held_blobs == ["held"]);
        assert!(!inventory.is_empty()?);
        Ok(())
    }).await.unwrap();
}

#[tokio::test]
async fn only_a_committed_resumable_blob_resolves_the_exact_station() {
    let db = TestDatabase::lease().await;
    let mut conn = db.pool().get().await.unwrap();
    let owner = subject("owner");
    let other = subject("other");
    conn.transaction::<_,PgTransactionError,_>(async |conn|{
        fence(conn,&owner).await;
        fence(conn,&other).await;
        sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,legal_hold)
            VALUES('finished',repeat('b',64),'application/octet-stream',$1,2,'local','address',TRUE)")
            .bind::<Text,_>(owner.principal_id.as_str()).execute(&mut *conn).await?;
        sql_query("INSERT INTO blob_creation_keys(key_hash,actor_id,intent) VALUES('upload',$1,'confirmed-intent')")
            .bind::<Text,_>(ActorId::account(owner.clone()).to_string()).execute(&mut *conn).await?;
        assert!(inspect(conn,&owner,&pcr()).await?.is_empty().is_err());
        assert!(inspect(conn,&other,&pcr()).await?.is_empty().is_err());
        sql_query("INSERT INTO resumable_blob_completions(upload_id,outcome,expires_at)
            VALUES ('upload',jsonb_build_object('blob_ref','finished'),NOW()+INTERVAL '1 hour')")
            .execute(&mut *conn).await?;
        let actual=inspect(conn,&owner,&pcr()).await?;
        assert!(!actual.is_empty()?);
        assert!(actual.blob_store && actual.held_blobs==["finished"]);
        assert!(inspect(conn,&other,&pcr()).await?.is_empty()?);
        Ok(())
    }).await.unwrap();
}

#[tokio::test]
async fn independent_copies_are_counted_even_without_an_account_profile() {
    use ErasureStorageBoundary::*;
    let db = TestDatabase::lease().await;
    let mut conn = db.pool().get().await.unwrap();
    let target = subject("target");
    let actor = ActorId::account(target.clone());
    conn.transaction::<_,PgTransactionError,_>(async |conn| {
        sql_query("INSERT INTO canonical_events(id,digest_suite,digest,actor_id,scope_ref,kind,canonical_bytes,envelope)
            SELECT decode('01','hex') || d,1,d,$1,'{}','ak.message.create',d,
                jsonb_build_object('actor_id',$1::jsonb,'payload',jsonb_build_object('thumbnails',jsonb_build_array()))
            FROM (SELECT sha256('inventory'::bytea) d) digest")
            .bind::<Text,_>(actor.to_string()).execute(&mut *conn).await?;
        sql_query("INSERT INTO endpoint_remote_bundles(endpoint_bundle_ref,account_key,authorization_ref,original,observed_at)
            VALUES('remote',$1,'ref','{}',NOW())")
            .bind::<Text,_>(target.to_string()).execute(&mut *conn).await?;
        sql_query("INSERT INTO account_data_changes(actor_id,account_data_key,payload,revision,tombstone,updated_at)
            VALUES($1,$2,'{}',1,FALSE,NOW())")
            .bind::<Text,_>(actor.to_string())
            .bind::<Text,_>(format!("{}.{}",AccountDataKey::SEARCH_INDEX_MANIFEST,"A".repeat(43)))
            .execute(&mut *conn).await?;
        sql_query("INSERT INTO device_push_routes(account_key,device_id,push_route,route_value,revoked,revision,accepted_event_id)
            VALUES($1,'device','route',jsonb_build_object('device_id','device','push_route','route','expected_server_revision',0),FALSE,1,'push')")
            .bind::<Text,_>(target.to_string()).execute(&mut *conn).await?;
        sql_query("INSERT INTO security_transactions(id,kind,principal_id,station_id,created_at,recovery_completion,canonical_request)
            VALUES(gen_random_uuid(),'recovery',$1,$2,NOW(),'{}','{}')")
            .bind::<Text,_>(target.principal_id.as_str()).bind::<Text,_>(target.station_id.as_str()).execute(&mut *conn).await?;
        sql_query("INSERT INTO audit_logs(id,actor_id,action,outcome,payload) VALUES(gen_random_uuid(),$1,'admission','accepted','{}')")
            .bind::<Text,_>(actor.to_string()).execute(&mut *conn).await?;
        fence(conn,&target).await;
        let inventory=inspect(conn,&target,&pcr()).await?;
        assert!(!inventory.is_empty()?);
        assert_eq!(inventory.boundaries().collect::<Vec<_>>(),[
            AccountPrivateStore,CanonicalLogMinimization,DeviceSecretStore,MediaDerivatives,
            ProjectionStore,PushRoutes,SearchIndex,ServiceDefined,
        ]);
        Ok(())
    }).await.unwrap();
}

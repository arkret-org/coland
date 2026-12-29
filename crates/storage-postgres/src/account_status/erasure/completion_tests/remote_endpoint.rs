//! Exercise the production remote-certificate cut against a signed foreign
//! account-status chain. No PCR or login row is imported into the receiver.
use coland_storage::ConflictCode;

use super::*;
use crate::account_content_delivery::DeliveryGuard;
use crate::endpoint_authority as endpoint;

async fn remote_count(pool: &PgPool, entry: &arkret_wire::EndpointAuthBundleEntry) -> i64 {
    sql_query("SELECT count(*) AS value FROM endpoint_remote_bundles WHERE endpoint_bundle_ref=$1")
        .bind::<Text, _>(entry.endpoint_bundle_ref.as_str())
        .get_result::<Count>(&mut *pool.get().await.unwrap())
        .await
        .unwrap()
        .value
}

#[tokio::test]
async fn remote_endpoint_first_contact_and_erasure_serialize_without_an_account_row() {
    let receiver = Box::pin(OriginFixture::new()).await;
    let source = Box::pin(mimi_tuple_tests::source_fixture()).await;
    let history = &source.controller.history;
    let account = &history.account;
    let auth = &history.events[1].event_id;
    let at = history.commits[1].committed_at;
    let entry = endpoint::resolve(&source.pool, account, auth, at)
        .await
        .unwrap();
    let store = PgAccountStatusReplicaStore {
        pool: receiver.pool.clone(),
    };
    let pcr = history.events[0].require_realm_id().unwrap();
    let active = signed_status(&source, account, None, AccountStatus::Active, &pcr);
    append(&store, &receiver, &active, &receiver.station).await;
    assert!(
        crate::PgPersistenceStore::new(receiver.pool.clone())
            .accounts()
            .get(account)
            .await
            .unwrap()
            .is_none()
    );
    let pending = signed_status(
        &source,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let receipt = signed_receipt(&receiver, &pending, &receiver.station);

    // Leave a real authenticated INSERT uncommitted. An eraser that took only
    // an accounts row lock would not wait for this writer.
    let other_station = AccountId::new(account.principal_id.clone(), receiver.station.clone());
    let mut unrelated = DeliveryGuard::begin(&receiver.pool).await.unwrap();
    crate::pcr_private_authority::lock_account_private_tuple_for_erasure(
        unrelated.connection(),
        &other_station,
    )
    .await
    .unwrap();
    let mut writer = DeliveryGuard::begin(&receiver.pool).await.unwrap();
    endpoint::retain_remote(
        writer.connection(),
        &entry,
        account,
        &history.founding_device_id,
        auth,
        at,
    )
    .await
    .unwrap();
    unrelated.commit().await.unwrap();
    let pid = sql_query("SELECT pg_backend_pid()::bigint AS value")
        .get_result::<Count>(writer.connection())
        .await
        .unwrap()
        .value;
    let eraser = tokio::spawn(async move { store.append(&pending, &receipt).await });
    let wait =
        mimi_tuple_tests::actual_blocked_pid(&receiver.pool, pid, "%account_private_tuple_key%")
            .await;
    writer.commit().await.unwrap();
    let outcome = eraser.await.unwrap().unwrap();
    assert!(
        wait.is_some(),
        "terminal append skipped the first-contact writer"
    );
    assert!(matches!(outcome, AccountStatusReplicaAppend::Accepted(_)));

    let later = at + jiff::SignedDuration::from_secs(1);
    let err = endpoint::cache_remote(
        &receiver.pool,
        &entry,
        account,
        &history.founding_device_id,
        auth,
        later,
    )
    .await
    .unwrap_err();
    assert_eq!(err.conflict_code(), Some(ConflictCode::AccountErased));
    let unchanged = sql_query(
        "SELECT observed_at=$2 AS value FROM endpoint_remote_bundles WHERE endpoint_bundle_ref=$1",
    )
    .bind::<Text, _>(entry.endpoint_bundle_ref.as_str())
    .bind::<Timestamptz, _>(at)
    .get_result::<Present>(&mut *receiver.pool.get().await.unwrap())
    .await
    .unwrap();
    assert!(unchanged.value);
    assert_eq!(
        endpoint::by_id(&receiver.pool, &entry.endpoint_bundle_ref)
            .await
            .unwrap(),
        entry
    );
}

async fn verify_replica(
    pool: &PgPool,
    tx: &coland_storage::AuthorityCommitTransaction,
    entry: &arkret_wire::EndpointAuthBundleEntry,
) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        endpoint::verify_replica_endpoint(
            conn,
            tx.producer_signer_fact.as_ref(),
            Some(entry),
            &tx.event,
            &tx.commit,
        )
        .await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

async fn verify_snapshot_replica(
    pool: &PgPool,
    realm: &arkret_wire::RealmId,
    tx: &coland_storage::AuthorityCommitTransaction,
    entry: &arkret_wire::EndpointAuthBundleEntry,
    use_other_session: bool,
) -> PersistenceResult<()> {
    let mut guard =
        crate::issued_realm_snapshots::SnapshotIssuanceConnection::acquire(pool, realm).await?;
    guard.lock_endpoint_before_snapshot(entry).await?;
    let mut other = if use_other_session {
        Some(pg_conn(pool).await?)
    } else {
        None
    };
    let (connection, locks) = guard.endpoint_cut();
    let conn = other.as_deref_mut().unwrap_or(connection);
    let result = conn
        .transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            endpoint::verify_replica_endpoint_at_cut(
                conn,
                tx.producer_signer_fact.as_ref(),
                Some(entry),
                &tx.event,
                &tx.commit,
                Some(locks),
            )
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence);
    guard.finish(result).await
}

#[tokio::test]
async fn remote_endpoint_erasure_rejects_first_materialization_but_not_exact_held_audit() {
    let receiver = Box::pin(OriginFixture::new()).await;
    let source = Box::pin(mimi_tuple_tests::source_fixture()).await;
    let human = Box::pin(crate::historical_human::HumanFixture::new(
        &source.pool,
        source.station_did.clone(),
    ))
    .await;
    Box::pin(human.admit(&source.pool)).await;
    let history = &human.pcr.history;
    let account = &history.account;
    let auth = &history.events[1].event_id;
    let original = human.unit.transactions.last().unwrap();
    let at = original.commit.committed_at;
    let entry = endpoint::resolve(&source.pool, account, auth, at)
        .await
        .unwrap();
    let pcr = history.events[0].require_realm_id().unwrap();
    let active = signed_status(&source, account, None, AccountStatus::Active, &pcr);
    let pending = signed_status(
        &source,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let store = PgAccountStatusReplicaStore {
        pool: receiver.pool.clone(),
    };
    append(&store, &receiver, &active, &receiver.station).await;

    // Simulate the eraser-first lock order. Forwarders can already hold
    // other locks and must fail retryably instead of waiting for the eraser.
    let mut barrier = DeliveryGuard::begin(&receiver.pool).await.unwrap();
    crate::pcr_private_authority::lock_account_private_tuple_for_erasure(
        barrier.connection(),
        account,
    )
    .await
    .unwrap();
    let contention = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        endpoint::cache_remote(
            &receiver.pool,
            &entry,
            account,
            &history.founding_device_id,
            auth,
            at,
        ),
    )
    .await;
    let conflict = verify_snapshot_replica(&receiver.pool, &pcr, original, &entry, false)
        .await
        .unwrap_err();
    assert_eq!(
        conflict.conflict_code(),
        Some(ConflictCode::RevisionUnavailable)
    );
    barrier.commit().await.unwrap();
    assert_eq!(
        contention.unwrap().unwrap_err().conflict_code(),
        Some(ConflictCode::RevisionUnavailable)
    );
    assert_eq!(remote_count(&receiver.pool, &entry).await, 0);
    // A lock on the correct account in a different session must not
    // authorize a fixed snapshot, even before any lifecycle transition.
    let mismatch = verify_snapshot_replica(&receiver.pool, &pcr, original, &entry, true)
        .await
        .unwrap_err();
    assert_eq!(
        mismatch.conflict_code(),
        Some(ConflictCode::RevisionUnavailable)
    );
    assert_eq!(remote_count(&receiver.pool, &entry).await, 0);
    append(&store, &receiver, &pending, &receiver.station).await;
    let denied = endpoint::cache_remote(
        &receiver.pool,
        &entry,
        account,
        &history.founding_device_id,
        auth,
        at,
    )
    .await
    .unwrap_err();
    assert_eq!(denied.conflict_code(), Some(ConflictCode::AccountErased));
    let denied = verify_replica(&receiver.pool, original, &entry)
        .await
        .unwrap_err();
    assert_eq!(denied.conflict_code(), Some(ConflictCode::AccountErased));
    assert_eq!(remote_count(&receiver.pool, &entry).await, 0);

    let denied = verify_snapshot_replica(&receiver.pool, &pcr, original, &entry, false)
        .await
        .unwrap_err();
    assert_eq!(denied.conflict_code(), Some(ConflictCode::AccountErased));
    assert_eq!(remote_count(&receiver.pool, &entry).await, 0);

    // The admitting Station has the complete original, including its frozen
    // producer fact. Reverification must not manufacture a second archive.
    let home = PgAccountStatusReplicaStore {
        pool: source.pool.clone(),
    };
    append(&home, &source, &active, &source.station).await;
    append(&home, &source, &pending, &source.station).await;
    assert_eq!(remote_count(&source.pool, &entry).await, 0);
    verify_replica(&source.pool, original, &entry)
        .await
        .unwrap();
    verify_snapshot_replica(&source.pool, &pcr, original, &entry, false)
        .await
        .unwrap();
    let next = human.next(original, history.founding_device_signing_seed);
    let denied = verify_replica(&source.pool, &next.authority_commit, &entry)
        .await
        .unwrap_err();
    assert_eq!(denied.conflict_code(), Some(ConflictCode::AccountErased));
    assert_eq!(remote_count(&source.pool, &entry).await, 0);
    assert_eq!(
        endpoint::by_id(&source.pool, &entry.endpoint_bundle_ref)
            .await
            .unwrap(),
        entry
    );
}

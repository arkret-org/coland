//! Exercise the upload ledger inside the real erasure rollback/reopen test.
use coland_storage::{BlobStore as _, ConflictCode};

use super::*;
use crate::blobs::PgBlobStore;
use crate::blobs::tests::upload_fixture;

pub(super) struct Uploads {
    store: PgBlobStore,
    owner: ActorId,
    other: ActorId,
    expires: arkret_canonical::Timestamp,
}

impl Uploads {
    pub(super) async fn prepare(fixture: &OriginFixture, account: &AccountId) -> Self {
        let other = AccountId::new(
            account.principal_id.clone(),
            DidCoreId::new("ak:did_core:web:other-upload.example").unwrap(),
        );
        let store = PgBlobStore {
            pool: fixture.pool.clone(),
        };
        let mut conn = store.pool.get().await.unwrap();
        sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2)")
            .bind::<Text, _>(other.principal_id.as_str())
            .bind::<Text, _>(other.station_id.as_str())
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        let owner = ActorId::account(account.clone());
        let other = ActorId::account(other);
        let expires = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5);
        for (creator, id) in [(&owner, "pending"), (&owner, "done"), (&other, "foreign")] {
            store
                .reserve_resumable_upload(id, creator, None, 1, expires, 100, 100)
                .await
                .unwrap();
            store
                .confirm_resumable_upload(id, creator, "original")
                .await
                .unwrap();
        }
        let (_, blob, result) = upload_fixture(b"x", account.principal_id.as_str());
        store
            .complete_resumable_blob_upload("done", expires, &owner, blob, 100, 100, result)
            .await
            .unwrap();
        let (reference, blob, _) = upload_fixture(b"y", account.principal_id.as_str());
        store
            .commit_blob_upload(
                &reference,
                blob,
                100,
                100,
                ("multipart", "original", &owner),
            )
            .await
            .unwrap();
        let this = Self {
            store,
            owner,
            other,
            expires,
        };
        this.assert_ledger(false).await;
        this
    }

    pub(super) async fn assert_fenced(&self) {
        let owner = &self.owner;
        let principal = owner.as_account_id().unwrap().principal_id.as_str();
        let (reference, blob, result) = upload_fixture(b"z", principal);
        let erased =
            |e: PersistenceError| assert_eq!(e.conflict_code(), Some(ConflictCode::AccountErased));
        erased(
            self.store
                .reserve_resumable_upload("late", owner, None, 1, self.expires, 100, 100)
                .await
                .unwrap_err(),
        );
        erased(
            self.store
                .confirm_resumable_upload("pending", owner, "original")
                .await
                .unwrap_err(),
        );
        erased(
            self.store
                .complete_resumable_blob_upload(
                    "pending",
                    self.expires,
                    owner,
                    blob.clone(),
                    100,
                    100,
                    result,
                )
                .await
                .unwrap_err(),
        );
        erased(
            self.store
                .commit_blob_upload(
                    &reference,
                    blob,
                    100,
                    100,
                    ("late-multipart", "late", owner),
                )
                .await
                .unwrap_err(),
        );
        assert!(self.store.get(reference.as_str()).await.unwrap().is_none());
    }

    pub(super) async fn assert_ledger(&self, erased: bool) {
        let mut conn = self.store.pool.get().await.unwrap();
        let rows=sql_query("SELECT jsonb_build_object(
            'keys',(SELECT count(*) FROM blob_creation_keys WHERE actor_id=$1),
            'pending',(SELECT count(*) FROM resumable_blob_reservations WHERE upload_id='pending'),
            'done',(SELECT count(*) FROM resumable_blob_completions WHERE upload_id='done'),
            'other',(SELECT count(*) FROM blob_creation_keys k JOIN resumable_blob_reservations r ON k.key_hash=r.upload_id
                WHERE k.actor_id=$2 AND r.upload_id='foreign')) AS payload")
            .bind::<Text,_>(self.owner.to_string()).bind::<Text,_>(self.other.to_string())
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.unwrap();
        let n = i32::from(!erased);
        assert_eq!(
            rows.payload,
            serde_json::json!({"keys":3*n,"pending":n,"done":n,"other":1})
        );
    }
}

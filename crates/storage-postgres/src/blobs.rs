use arkret_models_collaboration::objects::blob::BlobUploadResponseBody;
use diesel_async::AsyncConnection as _;

use super::{
    BigInt, BlobRecord, BlobStore, Bool, Jsonb, Nullable, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, QueryableByName, RunQueryDsl, Text, Timestamptz, Value, async_trait,
    pg_conn, sql_query,
};

#[derive(QueryableByName)]
struct Completion {
    #[diesel(sql_type = Text)]
    actor_id: String,
    #[diesel(sql_type = Jsonb)]
    outcome: Value,
}

// Reservations share the multipart quota ledger. Station accounts are charged
// to the local principal, but a receipt belongs to the complete authenticated
// Actor, including its Station, even if another account uses the same DID.
fn upload_quota_owner(actor: &arkret_wire::ActorId) -> String {
    match actor.as_account_id() {
        Some(account) => account.principal_id.to_string(),
        None => actor.to_string(),
    }
}

// Take the same Account SHARE lock as other private writers, before any Blob
// table or reservation lock. A delayed request cannot publish after the
// terminal cut, even if it passed HTTP authorization before the erasure.
async fn lock_upload_creator(
    conn: &mut diesel_async::AsyncPgConnection,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    if let Some(account) = actor.as_account_id() {
        crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    }
    Ok(())
}

async fn completion(
    conn: &mut diesel_async::AsyncPgConnection,
    id: &str,
    cut: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<Completion>> {
    sql_query("SELECT k.actor_id, c.outcome FROM resumable_blob_completions c
        JOIN blob_creation_keys k ON k.key_hash=c.upload_id WHERE c.upload_id=$1 AND c.expires_at > $2")
        .bind::<Text,_>(id).bind::<diesel::sql_types::Timestamptz,_>(cut).get_result(conn).await.optional().map_err(PersistenceError::database)
}

pub struct PgBlobStore {
    pub pool: PgPool,
}

fn metadata(record: &BlobRecord) -> PersistenceResult<Value> {
    let mut value = serde_json::json!({"encryption":record.encryption});
    if let Some(scope) = &record.scope_ref {
        if !matches!(scope, arkret_wire::ScopeRef::Realm { .. }) {
            return Err(PersistenceError::SchemaViolation(
                "Blob scope requires the parent stream".into(),
            ));
        }
        value["scope_ref"] = serde_json::json!(scope);
    }
    Ok(value)
}

pub(crate) async fn blob_for_delivery_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    blob_ref: &arkret_wire::BlobRef,
) -> PersistenceResult<Option<BlobRecord>> {
    sql_query("SELECT sha256,size_bytes,storage_backend,storage_key,media_type,filename,NULLIF(payload->'scope_ref','null'::jsonb) AS scope_ref,NULLIF(payload->'encryption','null'::jsonb) AS encryption,legal_hold,redacted,visibility,uploaded_by,created_at FROM blobs WHERE id=$1 FOR SHARE")
        .bind::<Text,_>(blob_ref.as_str()).get_result::<BlobRow>(&mut *conn).await.optional()
        .map_err(PersistenceError::database).and_then(|row| row.map(BlobRecord::try_from).transpose())
}

pub(crate) async fn blob_at_snapshot(
    conn: &mut diesel_async::AsyncPgConnection,
    reference: &arkret_wire::BlobRef,
) -> PersistenceResult<Option<BlobRecord>> {
    let sql = "SELECT sha256,size_bytes,storage_backend,storage_key,media_type,filename,NULLIF(payload->'scope_ref','null'::jsonb) AS scope_ref,\
               NULLIF(payload->'encryption','null'::jsonb) AS encryption,legal_hold,redacted,visibility,uploaded_by,created_at \
               FROM blobs WHERE id=$1";
    sql_query(sql)
        .bind::<Text, _>(reference.as_str())
        .get_result::<BlobRow>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(BlobRecord::try_from)
        .transpose()
}

pub(crate) async fn put_blob_if_absent_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    blob_ref: &str,
    record: &BlobRecord,
) -> PersistenceResult<bool> {
    crate::realm_identity::ensure_optional_realm_pk(conn, record.realm_id()).await?;
    let payload = metadata(record)?;
    let written = sql_query(
        "INSERT INTO blobs \
             (id,sha256,media_type,filename,uploaded_by,realm_id,size_bytes, \
              storage_backend,storage_key,payload,legal_hold,redacted,visibility,created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
             ON CONFLICT (id) DO NOTHING",
    )
    .bind::<Text, _>(blob_ref)
    .bind::<Text, _>(&record.sha256)
    .bind::<Text, _>(&record.media_type)
    .bind::<Nullable<Text>, _>(&record.filename)
    .bind::<Text, _>(&record.uploaded_by)
    .bind::<Nullable<Text>, _>(record.realm_id())
    .bind::<BigInt, _>(record.size_bytes)
    .bind::<Text, _>(&record.storage_backend)
    .bind::<Text, _>(&record.storage_key)
    .bind::<Jsonb, _>(&payload)
    .bind::<Bool, _>(record.legal_hold)
    .bind::<Bool, _>(record.redacted)
    .bind::<Text, _>(record.visibility.as_str())
    .bind::<Timestamptz, _>(record.created_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if written == 0 {
        let reserved=sql_query("SELECT to_jsonb(id) AS payload FROM blobs WHERE id=$1 AND storage_backend='recovery_inventory'")
            .bind::<Text,_>(blob_ref).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        if reserved.is_some() {
            return Err(PersistenceError::Conflict(
                "failed_precondition: Blob address belongs to a private recovery inventory".into(),
            ));
        }
    }
    Ok(written == 1)
}
// The caller holds the exclusive quota/write table lock and owns the transaction.
pub(crate) async fn bind_creation(
    conn: &mut diesel_async::AsyncPgConnection,
    creation: Option<(&str, &str, &arkret_wire::ActorId)>,
) -> PersistenceResult<()> {
    let Some((key, intent, creator)) = creation else {
        return Ok(());
    };
    let rows = sql_query(
        "INSERT INTO blob_creation_keys(key_hash,intent,actor_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(key)
    .bind::<Text, _>(intent)
    .bind::<Text, _>(creator.to_string())
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if rows == 0 {
        let retained=sql_query("UPDATE blob_creation_keys k SET intent=$2 WHERE key_hash=$1 AND intent=$2 AND actor_id=$3 AND $2 <> 'tus'
            AND EXISTS (SELECT 1 FROM blobs b WHERE b.id=k.outcome->>'blob_ref' AND NOT b.redacted)")
            .bind::<Text,_>(key).bind::<Text,_>(intent).bind::<Text,_>(creator.to_string()).execute(conn).await.map_err(PersistenceError::database)?;
        if retained != 1 {
            return Err(PersistenceError::Conflict("duplicate_conflict".into()));
        }
    }
    Ok(())
}

pub(crate) async fn retain_creation(
    conn: &mut diesel_async::AsyncPgConnection,
    creation: Option<(&str, &str)>,
    reference: &arkret_wire::BlobRef,
    blob: &BlobRecord,
) -> PersistenceResult<()> {
    let Some((key, intent)) = creation else {
        return Ok(());
    };
    let outcome = serde_json::json!({"blob_ref":reference,"size_bytes":blob.size_bytes,"media_type":blob.media_type});
    let changed=sql_query("UPDATE blob_creation_keys SET outcome=$3 WHERE key_hash=$1 AND intent=$2 AND (outcome IS NULL OR outcome=$3)")
        .bind::<Text,_>(key).bind::<Text,_>(intent).bind::<Jsonb,_>(outcome).execute(conn).await.map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict("duplicate_conflict".into()));
    }
    Ok(())
}

async fn check_available_quota(
    cut: arkret_canonical::Timestamp,
    conn: &mut diesel_async::AsyncPgConnection,
    actor: &str,
    realm: Option<&str>,
    bytes: u64,
    account_limit: u64,
    scope_limit: u64,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Usage {
        #[diesel(sql_type = BigInt)]
        actor_bytes: i64,
        #[diesel(sql_type = BigInt)]
        realm_bytes: i64,
    }
    let usage = sql_query("SELECT
                    (COALESCE(SUM(GREATEST(size_bytes,0)) FILTER (WHERE uploaded_by=$1 OR payload->'confirmed_uploaders' ? $1),0) + (SELECT COALESCE(sum(reserved_bytes),0) FROM resumable_blob_reservations WHERE quota_owner=$1 AND expires_at>$3))::bigint AS actor_bytes,
                    (COALESCE(SUM(GREATEST(size_bytes,0)) FILTER (WHERE realm_id=$2 AND storage_backend<>'capture'),0)
                     + (SELECT COALESCE(sum(reserved_bytes),0) FROM resumable_blob_reservations WHERE realm_id=$2 AND expires_at>$3)
                     + COALESCE((SELECT SUM(charged_bytes) FROM capture_blob_commits WHERE artifact#>>'{scope_ref,realm_id}'=$2),0)
                     + COALESCE((SELECT SUM(reserved_bytes) FROM capture_blob_attempts WHERE scope_ref->>'realm_id'=$2 AND expires_at>$3),0))::bigint AS realm_bytes FROM blobs")
                    .bind::<Text,_>(actor)
                    .bind::<Nullable<Text>,_>(realm).bind::<diesel::sql_types::Timestamptz,_>(cut)
                    .get_result::<Usage>(conn).await.map_err(PersistenceError::database)?;
    if (usage.actor_bytes as u64).saturating_add(bytes) > account_limit
        || (realm.is_some() && (usage.realm_bytes as u64).saturating_add(bytes) > scope_limit)
    {
        return Err(PersistenceError::Conflict(
            "blob_quota_exceeded: final Blob upload quota exceeded".into(),
        ));
    }
    Ok(())
}
// Only a complete upload of matching bytes under a validated local session
// can add another reader. Keep these bindings on the object itself so a
// deleted BlobRef cannot transfer rights to a newly created record.
async fn confirmed_uploader(
    conn: &mut diesel_async::AsyncPgConnection,
    reference: &arkret_wire::BlobRef,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<bool> {
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    let row = sql_query(
        "SELECT to_jsonb(true) AS payload FROM blobs WHERE id=$1
        AND realm_id IS NULL AND visibility=$2 AND NOT redacted AND NOT legal_hold
        AND NULLIF(payload->'scope_ref','null'::jsonb) IS NULL
        AND NULLIF(payload->'encryption','null'::jsonb) IS NULL
        AND payload->'confirmed_uploaders'->$3::text=$4",
    )
    .bind::<Text, _>(reference.as_str())
    .bind::<Text, _>(arkret_models_collaboration::objects::blob::BlobVisibility::Public.as_str())
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(actor))
    .get_result::<crate::JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    Ok(row.is_some())
}

async fn charge_blob_upload(
    conn: &mut diesel_async::AsyncPgConnection,
    reference: &arkret_wire::BlobRef,
    blob: &BlobRecord,
    uploader: &arkret_wire::ActorId,
    account_limit: u64,
    scope_limit: u64,
) -> PersistenceResult<BlobRecord> {
    if blob.size_bytes < 0
        || blob.redacted
        || blob.legal_hold
        || reference.content_digest().as_str().strip_prefix("sha256:") != Some(blob.sha256.as_str())
    {
        return Err(PersistenceError::SchemaViolation(
            "Blob upload differs from verified content metadata".into(),
        ));
    }
    let existing = blob_for_delivery_in_connection(conn, reference).await?;
    if let Some(existing) = existing {
        if existing.size_bytes != blob.size_bytes
            || existing.sha256 != blob.sha256
            || existing.scope_ref != blob.scope_ref
            || existing.encryption != blob.encryption
            || existing.media_type != blob.media_type
            || existing.visibility != blob.visibility
            || existing.storage_backend == "recovery_inventory"
            || existing.redacted
        {
            return Err(PersistenceError::Conflict("failed_precondition: Blob address already has a different immutable classification".into()));
        }
        if existing.uploaded_by != blob.uploaded_by
            && existing.scope_ref.is_none()
            && existing.encryption.is_none()
            && existing.visibility
                == arkret_models_collaboration::objects::blob::BlobVisibility::Public
            && !existing.legal_hold
            && let Some(account) = uploader.as_account_id()
            && account.principal_id.as_str() == blob.uploaded_by
            && !confirmed_uploader(conn, reference, uploader).await?
        {
            check_available_quota(
                arkret_canonical::Timestamp::now(),
                conn,
                &blob.uploaded_by,
                None,
                blob.size_bytes as u64,
                account_limit,
                scope_limit,
            )
            .await?;
            let changed=sql_query("UPDATE blobs SET payload=jsonb_set(payload,'{confirmed_uploaders}',
                COALESCE(payload->'confirmed_uploaders','{}'::jsonb) || jsonb_build_object($2::text,$3::jsonb))
                WHERE id=$1 AND NOT COALESCE(payload->'confirmed_uploaders' ? $2,false)")
                .bind::<Text,_>(reference.as_str())
                .bind::<Text,_>(&blob.uploaded_by)
                .bind::<Jsonb,_>(serde_json::json!(uploader))
                .execute(conn).await.map_err(PersistenceError::database)?;
            if changed != 1 {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: Blob uploader binding changed".into(),
                ));
            }
        }
        return Ok(existing);
    } else {
        check_available_quota(
            arkret_canonical::Timestamp::now(),
            conn,
            &blob.uploaded_by,
            blob.realm_id(),
            blob.size_bytes as u64,
            account_limit,
            scope_limit,
        )
        .await?;
        if !put_blob_if_absent_in_connection(conn, reference.as_str(), blob).await? {
            return Err(PersistenceError::Conflict(
                "conflict: Blob metadata was not published".into(),
            ));
        }
    }
    Ok(blob.clone())
}
#[async_trait]
impl BlobStore for PgBlobStore {
    async fn media_usage(
        &self,
        station: &arkret_wire::DidCoreId,
        actors_only: bool,
    ) -> PersistenceResult<coland_storage::MediaUsage> {
        #[derive(QueryableByName)]
        struct Bucket {
            #[diesel(sql_type = Nullable<Text>)]
            uploaded_by: Option<String>,
            #[diesel(sql_type = Nullable<Text>)]
            display_name: Option<String>,
            #[diesel(sql_type = Nullable<Text>)]
            media_type: Option<String>,
            #[diesel(sql_type = Nullable<Text>)]
            realm_id: Option<String>,
            #[diesel(sql_type = BigInt)]
            count: i64,
            #[diesel(sql_type = BigInt)]
            bytes: i64,
            #[diesel(sql_type = BigInt)]
            encrypted: i64,
        }
        let (dimensions, grouping) = if actors_only {
            (
                "NULL::text AS media_type, NULL::text AS realm_id",
                "GROUP BY uploaded_by",
            )
        } else {
            (
                "media_type, realm_id",
                "GROUP BY GROUPING SETS ((), (media_type), (realm_id), (uploaded_by))
             HAVING GROUPING(realm_id) = 1 OR realm_id IS NOT NULL",
            )
        };
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(format!("WITH usage AS (
            SELECT uploaded_by, {dimensions}, count(*) AS count,
                   COALESCE(sum(GREATEST(size_bytes, 0)), 0)::bigint AS bytes,
                   count(*) FILTER (WHERE NULLIF(payload->'encryption','null'::jsonb) IS NOT NULL) AS encrypted
            FROM blobs {grouping}
        ) SELECT u.*, a.display_name FROM usage u
          LEFT JOIN accounts a ON a.station_id = $1 AND a.principal_id = u.uploaded_by
          ORDER BY u.uploaded_by COLLATE \"C\""))
            .bind::<Text,_>(station.as_str()).load::<Bucket>(&mut conn).await.map_err(PersistenceError::database)?;
        let mut usage = coland_storage::MediaUsage::default();
        for row in rows {
            let totals = coland_storage::MediaTotals {
                count: row.count as u64,
                bytes: row.bytes as u64,
            };
            if let Some(actor) = row.uploaded_by {
                usage.by_actor.push((actor, row.display_name, totals));
            } else if let Some(media_type) = row.media_type {
                usage.by_media_type.push((media_type, totals));
            } else if let Some(realm) = row.realm_id {
                usage.by_realm.push((realm, totals));
            } else {
                usage.total = totals;
                usage.encrypted = row.encrypted as u64;
            }
        }
        Ok(usage)
    }

    async fn confirmed_blob_uploader(
        &self,
        reference: &arkret_wire::BlobRef,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        confirmed_uploader(&mut conn, reference, actor).await
    }
    async fn commit_blob_upload(
        &self,
        reference: &arkret_wire::BlobRef,
        blob: BlobRecord,
        account_limit: u64,
        scope_limit: u64,
        creation: (&str, &str, &arkret_wire::ActorId),
    ) -> PersistenceResult<BlobRecord> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            let (key, intent, uploader) = creation;
            if blob.uploaded_by != upload_quota_owner(uploader) {
                return Err(PersistenceError::SchemaViolation(
                    "Blob uploader differs from authenticated creator".into(),
                )
                .into());
            }
            lock_upload_creator(conn, uploader).await?;
            sql_query("LOCK TABLE blobs IN SHARE ROW EXCLUSIVE MODE")
                .execute(conn)
                .await?;
            bind_creation(conn, Some(creation)).await?;
            let creation = Some((key, intent));
            let retained =
                charge_blob_upload(conn, reference, &blob, uploader, account_limit, scope_limit)
                    .await?;
            retain_creation(conn, creation, reference, &retained).await?;
            Ok(retained)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }
    async fn resumable_blob_upload_result(
        &self,
        upload_id: &str,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<BlobUploadResponseBody>> {
        let mut conn = pg_conn(&self.pool).await?;
        let actor = actor.to_string();
        completion(&mut conn, upload_id, arkret_canonical::Timestamp::now())
            .await?
            .filter(|record| record.actor_id == actor)
            .map(|record| {
                serde_json::from_value(record.outcome).map_err(PersistenceError::database)
            })
            .transpose()
    }

    async fn confirm_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        identity: &str,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            lock_upload_creator(conn, actor).await?;
            let rows = sql_query("UPDATE blob_creation_keys SET intent=$3
                WHERE key_hash=$1 AND actor_id=$2 AND intent IN ('tus',$3) AND (
                    EXISTS(SELECT 1 FROM resumable_blob_reservations WHERE upload_id=$1 AND expires_at>$4) OR
                    EXISTS(SELECT 1 FROM resumable_blob_completions WHERE upload_id=$1 AND expires_at>$4))")
                .bind::<Text,_>(id)
                .bind::<Text,_>(actor.to_string())
                .bind::<Text,_>(identity)
                .bind::<Timestamptz,_>(arkret_canonical::Timestamp::now())
                .execute(conn).await?;
            if rows != 1 {
                return Err(PersistenceError::Conflict("upload unavailable".into()).into());
            }
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }
    async fn reserve_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        realm: Option<&str>,
        bytes: u64,
        expires: arkret_canonical::Timestamp,
        account_limit: u64,
        scope_limit: u64,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        let bytes = i64::try_from(bytes)
            .map_err(|_| PersistenceError::SchemaViolation("excessive upload length".into()))?;
        conn.transaction::<_,crate::PgTransactionError,_>(async move |conn| {
            lock_upload_creator(conn, actor).await?;
            let quota_owner = upload_quota_owner(actor);
            sql_query("LOCK TABLE blobs IN SHARE ROW EXCLUSIVE MODE").execute(conn).await?;
            // The caller exclusively holds the creator directory and found no published metadata.
            sql_query("DELETE FROM blob_creation_keys WHERE key_hash=$1 AND actor_id=$2 AND intent='tus'
                AND EXISTS(SELECT 1 FROM resumable_blob_reservations WHERE upload_id=$1)")
                .bind::<Text,_>(id).bind::<Text,_>(actor.to_string()).execute(conn).await?;
            let cut = arkret_canonical::Timestamp::now();
            sql_query("DELETE FROM resumable_blob_reservations WHERE expires_at <= $1").bind::<diesel::sql_types::Timestamptz,_>(cut).execute(conn).await?;
            bind_creation(conn,Some((id,"tus",actor))).await?;
            check_available_quota(cut,conn, &quota_owner, realm, bytes as u64, account_limit, scope_limit).await?;
            let reserved = sql_query("INSERT INTO resumable_blob_reservations(upload_id,quota_owner,realm_id,reserved_bytes,expires_at)
                SELECT $1,$2,$3,$4,$5 WHERE $5::timestamptz > $6
                AND (SELECT count(*) FROM resumable_blob_reservations WHERE quota_owner=$2) < 64
                AND ($3::text IS NULL OR (SELECT count(*) FROM resumable_blob_reservations WHERE realm_id=$3) < 256)")
                .bind::<Text,_>(id).bind::<Text,_>(&quota_owner).bind::<Nullable<Text>,_>(realm)
                .bind::<BigInt,_>(bytes).bind::<Timestamptz,_>(expires).bind::<diesel::sql_types::Timestamptz,_>(cut).execute(conn).await?;
            if reserved != 1 {
                return Err(PersistenceError::Conflict("blob_quota_exceeded: upload reservation unavailable".into()).into());
            }
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }
    async fn release_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        unpublished: bool,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        sql_query("WITH released AS (DELETE FROM resumable_blob_reservations r USING blob_creation_keys k
            WHERE r.upload_id=$1 AND k.key_hash=r.upload_id AND k.actor_id=$2 RETURNING r.upload_id)
           DELETE FROM blob_creation_keys WHERE $3 AND intent='tus' AND key_hash IN (SELECT upload_id FROM released)")
            .bind::<Text,_>(id).bind::<Text,_>(actor.to_string()).bind::<Bool,_>(unpublished).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        Ok(())
    }
    async fn complete_resumable_blob_upload(
        &self,
        upload_id: &str,
        expires_at: arkret_canonical::Timestamp,
        creator: &arkret_wire::ActorId,
        blob: BlobRecord,
        account_limit: u64,
        scope_limit: u64,
        outcome: BlobUploadResponseBody,
    ) -> PersistenceResult<BlobUploadResponseBody> {
        if blob.size_bytes < 0
            || blob.redacted
            || blob.legal_hold
            || outcome
                .blob_ref
                .content_digest()
                .as_str()
                .strip_prefix("sha256:")
                != Some(blob.sha256.as_str())
            || blob.uploaded_by != upload_quota_owner(creator)
            || outcome.size_bytes != blob.size_bytes as u64
            || outcome.media_type.as_deref() != Some(blob.media_type.as_str())
        {
            return Err(PersistenceError::SchemaViolation(
                "resumable Blob completion differs from verified content metadata".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            lock_upload_creator(conn, creator).await?;
            // This interlocks every Blob metadata INSERT, including managed-device
            // and capture storage. Only the transaction makes the object visible.
            sql_query("LOCK TABLE blobs IN SHARE ROW EXCLUSIVE MODE")
                .execute(conn)
                .await?;
            let cut = arkret_canonical::Timestamp::now();
            if let Some(existing) = completion(conn, upload_id, cut).await? {
                if existing.actor_id != creator.to_string()
                    || existing.outcome
                        != serde_json::to_value(&outcome).map_err(PersistenceError::database)?
                {
                    return Err(PersistenceError::Conflict(
                        "conflict: resumable Blob upload belongs to a different exact upload"
                            .into(),
                    )
                    .into());
                }
                return Ok(
                    serde_json::from_value(existing.outcome).map_err(PersistenceError::database)?
                );
            }

            let consumed = sql_query(
                "DELETE FROM resumable_blob_reservations r USING blob_creation_keys k
                WHERE r.upload_id=$1 AND k.key_hash=r.upload_id AND k.actor_id=$2
                AND r.realm_id IS NOT DISTINCT FROM $3 AND r.reserved_bytes=$4 AND r.expires_at>$5
                AND r.quota_owner=$6",
            )
            .bind::<Text, _>(upload_id)
            .bind::<Text, _>(creator.to_string())
            .bind::<Nullable<Text>, _>(blob.realm_id())
            .bind::<BigInt, _>(blob.size_bytes)
            .bind::<diesel::sql_types::Timestamptz, _>(cut)
            .bind::<Text, _>(&blob.uploaded_by)
            .execute(conn)
            .await?;
            if consumed != 1 {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: missing upload reservation".into(),
                )
                .into());
            }
            let retained = charge_blob_upload(
                conn,
                &outcome.blob_ref,
                &blob,
                creator,
                account_limit,
                scope_limit,
            )
            .await?;
            let outcome = BlobUploadResponseBody {
                blob_ref: outcome.blob_ref,
                size_bytes: retained.size_bytes as u64,
                media_type: Some(retained.media_type),
            };
            let encoded = serde_json::to_value(&outcome).map_err(PersistenceError::database)?;
            let stored = sql_query(
                "INSERT INTO resumable_blob_completions (upload_id,outcome,expires_at)
                SELECT $1,$2,$3 WHERE $3>$4",
            )
            .bind::<Text, _>(upload_id)
            .bind::<Jsonb, _>(encoded)
            .bind::<Timestamptz, _>(expires_at)
            .bind::<diesel::sql_types::Timestamptz, _>(cut)
            .execute(conn)
            .await?;
            if stored != 1 {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: resumable Blob upload has expired".into(),
                )
                .into());
            }
            Ok(outcome)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn recording_lease(
        &self,
        start: &arkret_wire::EventId,
        cut: &arkret_wire::StreamCommitId,
        governor: &arkret_wire::DidCoreId,
        service: &arkret_wire::DidCoreId,
        focus: &str,
        issue: &(dyn Fn(String, arkret_canonical::Timestamp) -> Vec<u8> + Send + Sync),
    ) -> PersistenceResult<Vec<u8>> {
        crate::call_state_current_states::capture::upload::recording_lease(
            self, start, cut, governor, service, focus, issue,
        )
        .await
    }
    async fn reserve_capture(
        &self,
        i: &coland_storage::CaptureIntent<'_>,
    ) -> PersistenceResult<coland_storage::CaptureAttempt> {
        crate::call_state_current_states::capture::upload::begin(self, i).await
    }
    async fn finish_capture(
        &self,
        i: &coland_storage::CaptureIntent<'_>,
        attempt: coland_storage::CaptureAttempt,
        content: &[u8],
    ) -> PersistenceResult<()> {
        crate::call_state_current_states::capture::upload::commit(self, i, attempt, content).await
    }
    async fn cancel_capture(&self, attempt: uuid::Uuid) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        sql_query(
            "UPDATE capture_blob_attempts SET attempt_id=NULL,reserved_bytes=0 WHERE attempt_id=$1",
        )
        .bind::<diesel::sql_types::Uuid, _>(attempt)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(())
    }
    async fn capture_bytes(&self, reference: &str) -> PersistenceResult<Option<Vec<u8>>> {
        #[derive(QueryableByName)]
        struct Data {
            #[diesel(sql_type=diesel::sql_types::Binary)]
            capture_bytes: Vec<u8>,
        }
        let mut conn = pg_conn(&self.pool).await?;
        Ok(sql_query("SELECT capture_bytes FROM blobs WHERE id=$1 AND capture_bytes IS NOT NULL AND NOT redacted")
            .bind::<Text,_>(reference).get_result::<Data>(&mut *conn).await.optional().map_err(PersistenceError::database)?.map(|r|r.capture_bytes))
    }

    async fn mls_public_bytes(&self, blob_ref: &str) -> PersistenceResult<Option<Vec<u8>>> {
        #[derive(QueryableByName)]
        struct MaterialRow {
            #[diesel(sql_type=diesel::sql_types::Binary)]
            mls_public_bytes: Vec<u8>,
        }
        let mut conn = crate::pg_db(&self.pool);
        Ok(sql_query("SELECT mls_public_bytes FROM blobs WHERE id=$1 AND mls_public_bytes IS NOT NULL AND NOT redacted")
            .bind::<Text,_>(blob_ref).get_result::<MaterialRow>(&mut conn)
            .await.optional().map_err(PersistenceError::database)?.map(|r|r.mls_public_bytes))
    }
    async fn get(&self, blob_ref: &str) -> PersistenceResult<Option<BlobRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT sha256, size_bytes, storage_backend, storage_key, media_type, filename, \
             NULLIF(payload->'scope_ref','null'::jsonb) AS scope_ref, NULLIF(payload->'encryption', 'null'::jsonb) AS encryption, \
             legal_hold, redacted, visibility, \
             uploaded_by AS uploaded_by, created_at \
             FROM blobs WHERE id = $1",
        )
        .bind::<Text, _>(blob_ref)
        .get_result::<BlobRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)
        .and_then(|row| row.map(BlobRecord::try_from).transpose())
    }

    async fn put(&self, blob_ref: &str, record: &BlobRecord) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::realm_identity::ensure_optional_realm_pk(&mut conn, record.realm_id()).await?;
        let payload = metadata(record)?;
        conn.transaction::<_,crate::PgTransactionError,_>(async |conn| {
            // Serialize with profile admission, then read the current avatar
            // reference in the next statement's snapshot. Also enforce the
            // hold on the conflict row: a concurrent insert may win after a
            // miss here. Ordinary writes can only replay held metadata or
            // strengthen its redaction, never release the hold.
            sql_query("SELECT '{}'::jsonb AS payload FROM blobs WHERE id=$1 FOR UPDATE")
                .bind::<Text,_>(blob_ref)
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await.optional()?;
            let written = sql_query(
                "INSERT INTO blobs \
                 (id, sha256, media_type, filename, uploaded_by, realm_id, size_bytes, \
                  storage_backend, storage_key, payload, legal_hold, redacted, visibility, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
                 ON CONFLICT (id) DO UPDATE SET \
                 sha256 = EXCLUDED.sha256, \
                 media_type = EXCLUDED.media_type, \
                 filename = EXCLUDED.filename, \
                 uploaded_by = EXCLUDED.uploaded_by, \
                 realm_id = EXCLUDED.realm_id, \
                 size_bytes = EXCLUDED.size_bytes, \
                 storage_backend = EXCLUDED.storage_backend, \
                 storage_key = EXCLUDED.storage_key, \
                 payload = blobs.payload, \
                 legal_hold = blobs.legal_hold OR EXCLUDED.legal_hold, \
                 redacted = blobs.redacted OR EXCLUDED.redacted, \
                 visibility = EXCLUDED.visibility, \
                 created_at = EXCLUDED.created_at \
                 WHERE blobs.payload - 'confirmed_uploaders' = EXCLUDED.payload AND blobs.storage_backend NOT IN ('recovery_inventory','capture')
                 AND (NOT blobs.legal_hold OR
                      (EXCLUDED.legal_hold AND (blobs.filename, blobs.realm_id, blobs.created_at)
                       IS NOT DISTINCT FROM (EXCLUDED.filename, EXCLUDED.realm_id, EXCLUDED.created_at)))
                 AND ((NOT blobs.legal_hold AND NOT (blobs.payload ? 'confirmed_uploaders')) OR
                      (blobs.sha256, blobs.size_bytes, blobs.media_type, blobs.uploaded_by, blobs.visibility, blobs.storage_backend, blobs.storage_key)
                      IS NOT DISTINCT FROM
                      (EXCLUDED.sha256, EXCLUDED.size_bytes, EXCLUDED.media_type, EXCLUDED.uploaded_by, EXCLUDED.visibility, EXCLUDED.storage_backend, EXCLUDED.storage_key))
                 AND ((blobs.sha256, blobs.size_bytes, blobs.media_type, blobs.redacted)
                        IS NOT DISTINCT FROM (EXCLUDED.sha256, EXCLUDED.size_bytes, EXCLUDED.media_type, EXCLUDED.redacted)
                     OR NOT EXISTS (SELECT 1 FROM actor_profile_current_states p WHERE p.value->>'avatar_blob_ref'=blobs.id))",
            )
            .bind::<Text, _>(blob_ref)
            .bind::<Text, _>(&record.sha256)
            .bind::<Text, _>(&record.media_type)
            .bind::<Nullable<Text>, _>(&record.filename)
            .bind::<Text, _>(&record.uploaded_by)
            .bind::<Nullable<Text>, _>(record.realm_id())
            .bind::<BigInt, _>(record.size_bytes)
            .bind::<Text, _>(&record.storage_backend)
            .bind::<Text, _>(&record.storage_key)
            .bind::<Jsonb, _>(&payload)
            .bind::<Bool, _>(record.legal_hold)
            .bind::<Bool, _>(record.redacted)
            .bind::<Text, _>(record.visibility.as_str())
            .bind::<Timestamptz, _>(record.created_at)
            .execute(&mut *conn)
            .await?;
            if written == 1 {
                Ok(())
            } else {
                Err(PersistenceError::Conflict(
                    "failed_precondition: protected Blob metadata or current avatar cannot change".to_owned(),
                ).into())
            }
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn put_if_absent(&self, blob_ref: &str, record: &BlobRecord) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        put_blob_if_absent_in_connection(&mut conn, blob_ref, record).await
    }

    async fn delete(&self, blob_ref: &str) -> PersistenceResult<()> {
        #[derive(QueryableByName)]
        struct ProtectedBlob {
            #[diesel(sql_type = Text)]
            storage_backend: String,
            #[diesel(sql_type = Bool)]
            legal_hold: bool,
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,crate::PgTransactionError,_>(async |conn| {
            let live = sql_query("SELECT storage_backend,legal_hold FROM blobs WHERE id=$1 FOR UPDATE")
                .bind::<Text,_>(blob_ref).get_result::<ProtectedBlob>(&mut *conn).await.optional()?;
            let Some(live)=live else {return Ok(())};
            if live.legal_hold {
                return Err(PersistenceError::Conflict("failed_precondition: Blob is protected by legal hold".into()).into());
            }
            if live.storage_backend=="recovery_inventory" {
                return Err(PersistenceError::Conflict("failed_precondition: Blob is required by a prepared recovery".into()).into());
            }
            // The immutable capture lock is independent of the local hold.
            // Read associations after a wait on the capture writer's row.
            let referenced = sql_query("SELECT '{}'::jsonb AS payload WHERE
                EXISTS(SELECT 1 FROM content_original_blobs WHERE blob_ref=$1)
                OR EXISTS(SELECT 1 FROM actor_profile_current_states WHERE value->>'avatar_blob_ref'=$1)
                OR EXISTS(SELECT 1 FROM capture_blob_commits WHERE blob_ref=$1 AND artifact#>>'{retention,audit_locked}'='true')")
                .bind::<Text,_>(blob_ref).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?;
            if referenced.is_some() {
                return Err(PersistenceError::Conflict("failed_precondition: Blob is required by retained original content".into()).into());
            }
            sql_query("DELETE FROM blobs WHERE id=$1").bind::<Text,_>(blob_ref).execute(&mut *conn).await?;
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn snapshot_all(&self) -> PersistenceResult<Vec<BlobRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT sha256, size_bytes, storage_backend, storage_key, media_type, filename, \
             NULLIF(payload->'scope_ref','null'::jsonb) AS scope_ref, NULLIF(payload->'encryption', 'null'::jsonb) AS encryption, \
             legal_hold, redacted, visibility, \
             uploaded_by AS uploaded_by, created_at \
             FROM blobs ORDER BY created_at ASC, id ASC",
        )
        .load::<BlobRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)
        .and_then(|rows| rows.into_iter().map(BlobRecord::try_from).collect())
    }
}
#[derive(QueryableByName)]
struct BlobRow {
    #[diesel(sql_type = Text)]
    sha256: String,
    #[diesel(sql_type = BigInt)]
    size_bytes: i64,
    #[diesel(sql_type = Text)]
    storage_backend: String,
    #[diesel(sql_type = Text)]
    storage_key: String,
    #[diesel(sql_type = Text)]
    media_type: String,
    #[diesel(sql_type = Nullable<Text>)]
    filename: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    scope_ref: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    encryption: Option<Value>,
    #[diesel(sql_type = Bool)]
    legal_hold: bool,
    #[diesel(sql_type = Bool)]
    redacted: bool,
    #[diesel(sql_type = Text)]
    visibility: String,
    #[diesel(sql_type = Text)]
    uploaded_by: String,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
}
impl TryFrom<BlobRow> for BlobRecord {
    type Error = PersistenceError;

    fn try_from(row: BlobRow) -> PersistenceResult<Self> {
        let encryption = row
            .encryption
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "invalid stored blob encryption: {error}"
                ))
            })?;
        Ok(Self {
            sha256: row.sha256,
            size_bytes: row.size_bytes,
            storage_backend: row.storage_backend,
            storage_key: row.storage_key,
            media_type: row.media_type,
            filename: row.filename,
            scope_ref: row
                .scope_ref
                .map(serde_json::from_value)
                .transpose()
                .map_err(PersistenceError::database)?,
            encryption,
            legal_hold: row.legal_hold,
            redacted: row.redacted,
            visibility: serde_json::from_value(Value::String(row.visibility))
                .expect("database enforces blob visibility"),
            uploaded_by: row.uploaded_by,
            created_at: row.created_at,
        })
    }
}

/// Revalidate a native private upload or select a disclosed signed attachment
/// at the caller's own interval. A content address never widens that interval.
pub(crate) async fn protected_access(
    conn: &mut diesel_async::AsyncPgConnection,
    scope: &arkret_wire::ScopeRef,
    actor: &arkret_wire::ActorId,
    endpoint: &arkret_wire::EndpointId,
    reference: Option<&arkret_wire::BlobRef>,
    upload_encrypted: Option<bool>,
) -> PersistenceResult<Option<bool>> {
    let capture = if let Some(reference) = reference {
        Box::pin(crate::call_state_current_states::capture_blob_access(
            conn, scope, actor, endpoint, reference,
        ))
        .await?
    } else {
        None
    };
    if let Some(ref sidecar_id) = crate::sidecar_authority_cut::private_id(conn, scope).await? {
        if capture == Some(false) {
            return Ok(Some(false));
        }
        return Ok(Some(
            private_access(
                conn,
                sidecar_id,
                actor,
                endpoint,
                reference,
                capture.is_some(),
                upload_encrypted,
            )
            .await?,
        ));
    }
    match scope {
        arkret_wire::ScopeRef::Realm { .. } => Ok(capture),
        _ => Ok(Some(false)),
    }
}

async fn private_access(
    conn: &mut diesel_async::AsyncPgConnection,
    sidecar: &arkret_wire::RealmId,
    actor: &arkret_wire::ActorId,
    endpoint: &arkret_wire::EndpointId,
    reference: Option<&arkret_wire::BlobRef>,
    capture: bool,
    upload_encrypted: Option<bool>,
) -> PersistenceResult<bool> {
    use arkret_wire::{EndpointId, StreamRef};
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    let project = crate::sidecar_authority_cut::source_project(conn, sidecar).await?;
    let Some(floor) =
        crate::sidecar_authority_cut::caller_floor_in_connection(conn, &project, sidecar, actor)
            .await?
    else {
        return Ok(false);
    };
    let stream = StreamRef::Realm {
        realm_id: sidecar.clone(),
    };
    // A locally eligible owner retains accepted history even when the
    // upstream project is closed. Uploads and Agent reads use the live cut.
    let retained_owner = reference.is_some()
        && matches!(endpoint, EndpointId::Device { .. })
        && crate::sidecar_access::controller_account_in_connection(conn, &project, sidecar)
            .await?
            .as_ref()
            == Some(account);
    if retained_owner {
        crate::pcr_private_authority::require_active_human_account(conn, account).await?;
    } else {
        let Some(cut) = crate::sidecar_access::cut_in_connection(conn, &project, sidecar).await?
        else {
            return Ok(false);
        };
        if account.station_id != cut.controller_account_id.station_id {
            return Ok(false);
        }
        let key = crate::mls_group_current_states::scope_key(&stream.scope_ref())?;
        let group: Option<arkret_wire::MlsGroupValue> =
            sql_query("SELECT value AS payload FROM mls_group_current_states WHERE scope_key=$1")
                .bind::<Text, _>(&key)
                .get_result::<crate::JsonPayloadRow>(conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?
                .map(|row| serde_json::from_value(row.payload))
                .transpose()
                .map_err(PersistenceError::database)?;
        if reference.is_none() && upload_encrypted != Some(group.is_some()) {
            return Ok(false);
        }
        if let Some(group) = &group {
            if group.effective_scope != stream.scope_ref()
                || (reference.is_none()
                    && (group.current_key_access_revision != group.covered_key_access_revision))
            {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
        let live = match endpoint {
            EndpointId::Device { device_id } if account == &cut.controller_account_id => {
                crate::pcr_private_authority::require_active_human_account(conn, account).await?;
                if let Some(group) = &group {
                    crate::sidecar_mls_readiness::controller_device_ready_in_connection(
                        conn, &cut, group, device_id,
                    )
                    .await?
                } else {
                    true
                }
            }
            EndpointId::AgentRuntime {
                verification_method,
            } if account != &cut.controller_account_id => {
                (reference.is_some()
                    || crate::sidecar_access::reply_allowed(conn, &cut, account, i64::MAX as u64)
                        .await?)
                    && crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
                        conn,
                        &cut,
                        Some((&account.principal_id, verification_method, None)),
                    )
                    .await?
                    .contains(&account.principal_id)
            }
            _ => false,
        };
        if !live {
            return Ok(false);
        }
    }
    let Some(reference) = reference else {
        return Ok(true);
    };
    let Some(blob) = blob_at_snapshot(conn, reference).await? else {
        return Ok(false);
    };
    if blob.scope_ref.as_ref() != Some(&stream.scope_ref())
        || blob.redacted
        || blob.legal_hold
        || (capture && blob.encryption.is_none())
    {
        return Ok(false);
    }
    if capture {
        return Ok(true);
    }
    let rows=sql_query("SELECT e.envelope->'event_id' AS payload FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.stream_ref=$1 AND c.stream_position>=$2 AND e.state='committed' AND e.kind='ak.message.create'
           AND e.envelope->'scope_ref'=$3 AND e.envelope->'payload'->'blob_refs' ? $4 AND (e.envelope->'payload' ? 'encrypted_content')=$5")
        .bind::<Jsonb,_>(serde_json::json!(stream)).bind::<BigInt,_>(i64::try_from(floor.oldest_position).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(serde_json::json!(stream.scope_ref())).bind::<Text,_>(reference.as_str()).bind::<Bool,_>(blob.encryption.is_some())
        .load::<crate::JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let id = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let Some(full) =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, &id).await?
        else {
            continue;
        };
        if crate::committed_disclosure::withheld_commit_ids_in_connection(
            conn,
            &[full.commit.commit_id.to_string()],
        )
        .await?
        .is_empty()
            && crate::committed_disclosure::full_event_for_member_in_connection(
                conn,
                &full,
                actor,
                arkret_canonical::Timestamp::now(),
            )
            .await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod hold_tests;
#[cfg(test)]
pub(crate) mod tests {
    use arkret_models_collaboration::objects::blob::BlobVisibility;

    use super::*;
    use crate::test_database::TestDatabase;

    fn blob_ref_for_bytes(bytes: &[u8]) -> String {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    }

    async fn install_account(pool: &PgPool, actor: &arkret_wire::ActorId) {
        let account = actor.as_account_id().unwrap();
        let mut conn = pg_conn(pool).await.unwrap();
        sql_query("INSERT INTO accounts(principal_id,station_id) VALUES ($1,$2)")
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .execute(&mut *conn)
            .await
            .unwrap();
    }

    pub(crate) fn upload_fixture(
        bytes: &[u8],
        owner: &str,
    ) -> (arkret_wire::BlobRef, BlobRecord, BlobUploadResponseBody) {
        let digest = arkret_canonical::sha256_digest(bytes);
        let reference = arkret_wire::BlobRef::new(blob_ref_for_bytes(bytes)).unwrap();
        let blob = BlobRecord {
            sha256: digest.trim_start_matches("sha256:").into(),
            size_bytes: bytes.len() as i64,
            storage_backend: "local".into(),
            storage_key: digest.to_string(),
            media_type: "application/octet-stream".into(),
            filename: None,
            scope_ref: None,
            encryption: None,
            legal_hold: false,
            redacted: false,
            visibility: BlobVisibility::Public,
            uploaded_by: owner.into(),
            created_at: arkret_canonical::Timestamp::now(),
        };
        let outcome = BlobUploadResponseBody {
            blob_ref: reference.clone(),
            size_bytes: bytes.len() as u64,
            media_type: Some(blob.media_type.clone()),
        };
        (reference, blob, outcome)
    }

    #[tokio::test]
    async fn resumable_and_multipart_share_quota_and_preserve_original_receipt() {
        let database = TestDatabase::lease().await;
        let store = PgBlobStore {
            pool: database.pool(),
        };
        let actor = arkret_wire::ActorId::service(
            arkret_wire::DidCoreId::new("ak:did_core:web:quota.example").unwrap(),
        );
        let expires = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(3);
        let owner = actor.to_string();
        let (left, right) = tokio::join!(
            store.reserve_resumable_upload("left", &actor, None, 60, expires, 100, 100),
            store.reserve_resumable_upload("right", &actor, None, 60, expires, 100, 100)
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let key = if left.is_ok() { "left" } else { "right" };
        store
            .release_resumable_upload(key, &actor, true)
            .await
            .unwrap();
        store
            .reserve_resumable_upload(key, &actor, None, 100, expires, 100, 100)
            .await
            .unwrap();
        store
            .confirm_resumable_upload(key, &actor, "published")
            .await
            .unwrap();
        assert!(
            store
                .confirm_resumable_upload(key, &actor, "different")
                .await
                .is_err()
        );
        store
            .release_resumable_upload(key, &actor, false)
            .await
            .unwrap();
        store
            .release_resumable_upload(key, &actor, false)
            .await
            .unwrap();
        assert!(
            matches!(store.reserve_resumable_upload(key,&actor,None,0,expires,100,100).await,Err(PersistenceError::Conflict(reason)) if reason=="duplicate_conflict")
        );
        let (a, ab, ao) = upload_fixture(b"a", &owner);
        let (b, bb, _) = upload_fixture(b"b", &owner);
        store
            .reserve_resumable_upload("resumable", &actor, None, 1, expires, 1, 1)
            .await
            .unwrap();
        assert!(
            store
                .reserve_resumable_upload("second", &actor, None, 1, expires, 1, 1)
                .await
                .is_err()
        );
        let (resumable, multipart) = tokio::join!(
            store.complete_resumable_blob_upload(
                "resumable",
                expires,
                &actor,
                ab.clone(),
                1,
                1,
                ao.clone()
            ),
            store.commit_blob_upload(&b, bb.clone(), 1, 1, ("b", "first", &actor)),
        );
        if let Ok(outcome) = resumable {
            assert!(
                matches!(multipart, Err(PersistenceError::Conflict(s)) if s.starts_with("blob_quota_exceeded:"))
            );
            assert!(store.get(b.as_str()).await.unwrap().is_none());
            let reopened = PgBlobStore {
                pool: database.pool(),
            };
            let recovered = reopened
                .resumable_blob_upload_result("resumable", &actor)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(recovered).unwrap(),
                serde_json::to_value(outcome).unwrap()
            );
            assert_eq!(
                store.get(a.as_str()).await.unwrap().unwrap().uploaded_by,
                actor.to_string()
            );
        } else {
            assert!(
                matches!(resumable, Err(PersistenceError::Conflict(s)) if s.starts_with("blob_quota_exceeded:"))
            );
            assert!(store.get(a.as_str()).await.unwrap().is_none());
            assert!(
                store
                    .resumable_blob_upload_result("resumable", &actor)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(multipart.unwrap().uploaded_by, actor.to_string());
            let mut duplicate = bb;
            duplicate.filename = Some("different-name".into());
            let retained = store
                .commit_blob_upload(&b, duplicate, 0, 0, ("b2", "again", &actor))
                .await
                .unwrap();
            assert_eq!(retained.uploaded_by, actor.to_string());
            assert!(retained.filename.is_none());
        }
    }

    #[tokio::test]
    async fn repeated_public_upload_charges_and_authorizes_only_its_verified_uploader() {
        let database = TestDatabase::lease().await;
        let store = PgBlobStore {
            pool: database.pool(),
        };
        let account = |station: &str| {
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:second.example").unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            ))
        };
        let first_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:first.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        ));
        let second = account("ak:did_core:web:home.example");
        install_account(&store.pool, &first_actor).await;
        install_account(&store.pool, &second).await;
        let foreign = account("ak:did_core:web:foreign.example");
        let (reference, first, _) = upload_fixture(b"x", "ak:did_core:web:first.example");
        store
            .commit_blob_upload(
                &reference,
                first.clone(),
                1,
                1,
                ("first", "original", &first_actor),
            )
            .await
            .unwrap();
        let (_, duplicate, _) = upload_fixture(b"x", "ak:did_core:web:second.example");
        let creation = ("second", "same-bytes", &second);
        assert!(
            !store
                .confirmed_blob_uploader(&reference, &second)
                .await
                .unwrap()
        );
        assert!(matches!(
            store.commit_blob_upload(&reference, duplicate.clone(), 0, 1, creation).await,
            Err(PersistenceError::Conflict(s)) if s.starts_with("blob_quota_exceeded:")
        ));
        assert!(
            !store
                .confirmed_blob_uploader(&reference, &second)
                .await
                .unwrap()
        );
        for _ in 0..2 {
            let original = store
                .commit_blob_upload(&reference, duplicate.clone(), 1, 1, creation)
                .await
                .unwrap();
            assert_eq!(original.uploaded_by, first.uploaded_by);
            assert!(
                store
                    .confirmed_blob_uploader(&reference, &second)
                    .await
                    .unwrap()
            );
            assert!(
                !store
                    .confirmed_blob_uploader(&reference, &foreign)
                    .await
                    .unwrap()
            );
        }
        let mut protected = first;
        protected.legal_hold = true;
        store.put(reference.as_str(), &protected).await.unwrap();
        assert!(
            !store
                .confirmed_blob_uploader(&reference, &second)
                .await
                .unwrap()
        );
        protected.legal_hold = false;
        assert_eq!(
            store
                .put(reference.as_str(), &protected)
                .await
                .unwrap_err()
                .conflict_code(),
            Some(coland_storage::ConflictCode::FailedPrecondition)
        );
        assert!(
            !store
                .confirmed_blob_uploader(&reference, &second)
                .await
                .unwrap()
        );
        let (next_ref, next, _) = upload_fixture(b"y", "ak:did_core:web:second.example");
        assert!(matches!(
            store.commit_blob_upload(&next_ref, next, 1, 1, ("next","next-byte",&second)).await,
            Err(PersistenceError::Conflict(s)) if s.starts_with("blob_quota_exceeded:")
        ));
    }

    #[tokio::test]
    async fn completed_tus_receipt_requires_the_original_station_account() {
        let database = TestDatabase::lease().await;
        let store = PgBlobStore {
            pool: database.pool(),
        };
        let account = |station: &str| {
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            ))
        };
        let uploader = account("ak:did_core:web:first.example");
        let other = account("ak:did_core:web:second.example");
        install_account(&store.pool, &uploader).await;
        install_account(&store.pool, &other).await;
        let owner = "ak:did_core:web:owner.example";
        let expires = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(3);
        let (_, blob, outcome) = upload_fixture(b"x", owner);
        store
            .reserve_resumable_upload("tus", &uploader, None, 1, expires, 1, 1)
            .await
            .unwrap();
        // Both Accounts are active and share the same quota principal.
        // A foreign retry must not reset, confirm, release or consume this reservation.
        assert!(
            store
                .reserve_resumable_upload("tus", &other, None, 1, expires, 10, 10)
                .await
                .is_err()
        );
        assert!(
            store
                .confirm_resumable_upload("tus", &other, "published")
                .await
                .is_err()
        );
        store
            .release_resumable_upload("tus", &other, true)
            .await
            .unwrap();
        assert!(
            store
                .complete_resumable_blob_upload(
                    "tus",
                    expires,
                    &other,
                    blob.clone(),
                    1,
                    1,
                    outcome.clone()
                )
                .await
                .is_err()
        );
        assert!(
            store
                .get(outcome.blob_ref.as_str())
                .await
                .unwrap()
                .is_none()
        );
        store
            .confirm_resumable_upload("tus", &uploader, "published")
            .await
            .unwrap();
        store
            .complete_resumable_blob_upload(
                "tus",
                expires,
                &uploader,
                blob.clone(),
                1,
                1,
                outcome.clone(),
            )
            .await
            .unwrap();
        let reopened = PgBlobStore {
            pool: database.pool(),
        };
        reopened
            .confirm_resumable_upload("tus", &uploader, "published")
            .await
            .unwrap();
        let recovered = reopened
            .resumable_blob_upload_result("tus", &uploader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(recovered).unwrap(),
            serde_json::to_value(&outcome).unwrap()
        );
        assert!(
            reopened
                .confirm_resumable_upload("tus", &other, "published")
                .await
                .is_err()
        );
        assert!(
            reopened
                .resumable_blob_upload_result("tus", &other)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            reopened
                .complete_resumable_blob_upload("tus", expires, &other, blob, 1, 1, outcome)
                .await,
            Err(PersistenceError::Conflict(_))
        ));

        // A corrupted key naming only the quota principal cannot prove
        // which Station issued the account. Never infer it from the reader.
        let mut conn = pg_conn(&reopened.pool).await.unwrap();
        let changed = sql_query(
            "UPDATE blob_creation_keys SET actor_id=$1 WHERE key_hash='tus' AND actor_id=$2",
        )
        .bind::<Text, _>(owner)
        .bind::<Text, _>(uploader.to_string())
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(changed, 1);
        drop(conn);
        for actor in [&uploader, &other] {
            assert!(matches!(
                reopened
                    .confirm_resumable_upload("tus", actor, "published")
                    .await,
                Err(PersistenceError::Conflict(_))
            ));
            assert!(
                reopened
                    .resumable_blob_upload_result("tus", actor)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn public_material_cache_is_create_only_and_preserves_redaction_and_metadata() {
        let database = TestDatabase::lease().await;
        let store = PgBlobStore {
            pool: database.pool(),
        };
        let digest = arkret_canonical::sha256_digest(b"public cache fixture");
        let blob_ref = blob_ref_for_bytes(b"public cache fixture");
        let original = BlobRecord {
            sha256: digest.trim_start_matches("sha256:").into(),
            size_bytes: 20,
            storage_backend: "local".into(),
            storage_key: "existing-public-material".into(),
            media_type: "application/octet-stream".into(),
            filename: Some("original".into()),
            scope_ref: None,
            encryption: None,
            legal_hold: true,
            redacted: true,
            visibility: BlobVisibility::Public,
            uploaded_by: "ak:did_core:web:original.example".into(),
            created_at: arkret_canonical::Timestamp::now(),
        };
        store.put(&blob_ref, &original).await.unwrap();
        let mut cached = original.clone();
        cached.legal_hold = false;
        cached.redacted = false;
        cached.filename = None;
        cached.storage_key = "replacement".into();
        cached.uploaded_by = "ak:did_core:web:replacement.example".into();
        assert!(!store.put_if_absent(&blob_ref, &cached).await.unwrap());
        let retained = store.get(&blob_ref).await.unwrap().unwrap();
        assert!(retained.redacted && retained.legal_hold);
        assert_eq!(retained.filename, original.filename);
        assert_eq!(retained.storage_key, original.storage_key);
        assert_eq!(retained.uploaded_by, original.uploaded_by);
        assert_eq!(retained.visibility, original.visibility);
        let new_ref = blob_ref_for_bytes(b"new public cache fixture");
        let (first, second) = tokio::join!(
            store.put_if_absent(&new_ref, &cached),
            store.put_if_absent(&new_ref, &cached)
        );
        assert_ne!(first.unwrap(), second.unwrap());
        assert!(!store.put_if_absent(&new_ref, &original).await.unwrap());
        assert!(!store.get(&new_ref).await.unwrap().unwrap().redacted);
    }
}

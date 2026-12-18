use diesel_async::AsyncConnection as _;

use super::{
    BigInt, BlobRecord, BlobStore, Bool, Jsonb, Nullable, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, QueryableByName, RunQueryDsl, Text, Timestamptz, Value, async_trait,
    pg_conn, sql_query,
};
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
#[async_trait]
impl BlobStore for PgBlobStore {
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
            // reference in the next statement's snapshot.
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
                 payload = EXCLUDED.payload, \
                 legal_hold = EXCLUDED.legal_hold, \
                 redacted = blobs.redacted OR EXCLUDED.redacted, \
                 visibility = EXCLUDED.visibility, \
                 created_at = EXCLUDED.created_at \
                 WHERE blobs.payload = EXCLUDED.payload AND blobs.storage_backend NOT IN ('recovery_inventory','capture')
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
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,crate::PgTransactionError,_>(async |conn| {
            let live = sql_query("SELECT to_jsonb(storage_backend) AS payload FROM blobs WHERE id=$1 FOR UPDATE")
                .bind::<Text,_>(blob_ref).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?;
            let Some(live)=live else {return Ok(())};
            if live.payload.as_str()==Some("recovery_inventory") {
                return Err(PersistenceError::Conflict("failed_precondition: Blob is required by a prepared recovery".into()).into());
            }
            let referenced = sql_query("SELECT '{}'::jsonb AS payload WHERE EXISTS(SELECT 1 FROM content_original_blobs WHERE blob_ref=$1) OR EXISTS(SELECT 1 FROM actor_profile_current_states WHERE value->>'avatar_blob_ref'=$1)")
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
    created_at: chrono::DateTime<chrono::Utc>,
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
                    && (group.current_key_access_revision != group.covered_key_access_revision
                        || !crate::sidecar_current_states::confirmed_audience(
                            conn,
                            &cut,
                            &group.genesis_event_ref,
                        )
                        .await?))
            {
                return Ok(false);
            }
        } else if !crate::sidecar_current_states::plaintext_confirmed(conn, &cut).await? {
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
                chrono::Utc::now(),
            )
            .await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::objects::blob::BlobVisibility;

    use super::*;
    use crate::test_database::TestDatabase;

    #[tokio::test]
    async fn public_material_cache_is_create_only_and_preserves_redaction_and_metadata() {
        let database = TestDatabase::lease().await;
        let store = PgBlobStore {
            pool: database.pool(),
        };
        let digest = arkret_canonical::sha256_digest(b"public cache fixture");
        let blob_ref = format!("ak:blob:{digest}");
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
            created_at: chrono::Utc::now(),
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
        let new_ref = format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(b"new public cache fixture")
        );
        let (first, second) = tokio::join!(
            store.put_if_absent(&new_ref, &cached),
            store.put_if_absent(&new_ref, &cached)
        );
        assert_ne!(first.unwrap(), second.unwrap());
        assert!(!store.put_if_absent(&new_ref, &original).await.unwrap());
        assert!(!store.get(&new_ref).await.unwrap().unwrap().redacted);
    }
}

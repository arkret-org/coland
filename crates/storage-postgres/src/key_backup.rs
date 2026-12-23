pub(crate) mod core_keys;

use diesel_async::AsyncConnection;

use super::{
    JsonPayloadRow, Jsonb, KeyBackupDeleteChallengeRecord, KeyBackupStore, Nullable,
    OptionalExtension, PersistenceError, PersistenceResult, PgPool, QueryableByName, RunQueryDsl,
    Text, Timestamptz, Value, async_trait, ids, pg_conn, sql_query, sql_types,
};

#[derive(QueryableByName)]
struct KeyBackupDeleteChallengeRow {
    #[diesel(sql_type = Text)]
    challenge_token: String,
    #[diesel(sql_type = Text)]
    principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    station_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    backup_id: String,
    #[diesel(sql_type = Text)]
    request_id: String,
    #[diesel(sql_type = Jsonb)]
    challenge: Value,
    #[diesel(sql_type = Timestamptz)]
    issued_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    consumed_at: Option<arkret_canonical::Timestamp>,
}

impl From<KeyBackupDeleteChallengeRow> for KeyBackupDeleteChallengeRecord {
    fn from(row: KeyBackupDeleteChallengeRow) -> Self {
        Self {
            challenge_token: row.challenge_token,
            account_id: arkret_wire::AccountId::new(row.principal_id, row.station_id),
            backup_id: row.backup_id,
            request_id: row.request_id,
            challenge: row.challenge,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
            consumed_at: row.consumed_at,
        }
    }
}

const DELETE_CHALLENGE_COLUMNS: &str = "challenge_token, principal_id, station_id, backup_id, request_id, challenge, issued_at, expires_at, consumed_at";
/// SOL-02-004 — classify a `key_backups` INSERT failure. A unique violation on
/// `key_backups_series_seq_key` means a concurrent successor PUT already
/// claimed this `(actor_id, series_id, series_sequence)` tuple; surface it as a
/// [`PersistenceError::Conflict`] so the receive path can reject the loser of
/// the race with the §7.6 `series_seq_not_monotonic` wire code instead of a
/// generic 5xx. Every other diesel error stays a `Database` error.
fn map_key_backup_put_error(error: horme::Error) -> PersistenceError {
    use diesel::result::{DatabaseErrorKind, Error as DieselError};
    if let horme::Error::Query(DieselError::DatabaseError(
        DatabaseErrorKind::UniqueViolation,
        info,
    )) = &error
    {
        let constraint = info.constraint_name().unwrap_or_default();
        if constraint.is_empty()
            || matches!(
                constraint,
                "key_backups_series_seq_key" | "key_backup_identities_series_seq_key"
            )
        {
            return PersistenceError::Conflict(format!(
                "series_seq_not_monotonic: {}",
                info.message()
            ));
        }
    }
    PersistenceError::database(error)
}

/// Every backup writer takes this lock before locking any envelope row.
/// Rotation uses the same ordering even for its reserved replacement series.
pub(crate) async fn lock_backup_series_in_connection(
    conn: &mut crate::AsyncPgConnection,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    if let Some(account) = actor.as_account_id() {
        core_keys::lock_account(conn, account).await?;
    }
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!("key-backup-series:{actor}"))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

#[derive(QueryableByName)]
struct BackupIdentityRow {
    #[diesel(sql_type = Text)]
    backup_id: String,
    #[diesel(sql_type = Text)]
    actor_id: String,
    #[diesel(sql_type = Text)]
    envelope_digest: String,
    #[diesel(sql_type = Text)]
    signing_payload_digest: String,
    #[diesel(sql_type = super::BigInt)]
    series_sequence: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    deleted_at: Option<arkret_canonical::Timestamp>,
}

const IDENTITY_COLUMNS: &str = "'ak:backup:' || id::text AS backup_id, actor_id, envelope_digest, signing_payload_digest, series_sequence, deleted_at";

/// Retain the signed public root and capture coordinates needed after body deletion.
/// Other secret names remain solely inside the signed live envelope.
pub(crate) fn content_root_index(
    backup: &arkret_models_crypto::KeyBackup,
) -> Vec<arkret_models_crypto::SecretStorageContentIndex> {
    backup
        .contents
        .iter()
        .filter(|item| {
            item.item_kind == arkret_models_crypto::SecretStorageItemKind::ContentEpochRoot
                || item.capture_segment.is_some()
        })
        .cloned()
        .collect()
}

/// First publication of a personal epoch root is an exact native write.
async fn require_personal_root_writer(
    conn: &mut diesel_async::AsyncPgConnection,
    admission: &crate::key_backup_authority::BackupWriterAdmission,
    backup: &arkret_models_crypto::KeyBackup,
) -> PersistenceResult<()> {
    let denied =
        || PersistenceError::Conflict("capability_denied: private root writer unavailable".into());
    for item in &backup.contents {
        if let Some(segment) = &item.capture_segment {
            if admission.deposit_agent().is_some() {
                let original = crate::committed_disclosure::accepted_full_event_in_connection(
                    conn,
                    &segment.start_event_ref,
                )
                .await?
                .ok_or_else(denied)?;
                let opening = serde_json::from_value(serde_json::json!(original.event.payload))
                    .map_err(PersistenceError::database)?;
                Box::pin(crate::call_state_current_states::capture::require_pending(
                    conn,
                    &original.commit,
                    &opening,
                ))
                .await?;
                continue;
            }
            let owner = backup.actor_id.as_account_id().ok_or_else(denied)?;
            let device = backup
                .signature_proof
                .device_id
                .as_ref()
                .ok_or_else(denied)?;
            // A device can reseal an accepted segment, never introduce a new one.
            let known = sql_query("SELECT EXISTS(SELECT 1 FROM key_backup_identities WHERE actor_id=$1 AND content_index=$2 AND writer_admission ? 'agent_method' AND writer_admission ? 'subject') AS present")
                .bind::<Text,_>(backup.actor_id.to_string()).bind::<Jsonb,_>(serde_json::json!([item]))
                .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
            if !known {
                return Err(denied());
            }
            Box::pin(crate::key_backup_history::require_private_item_access(
                conn, owner, device, item,
            ))
            .await?;
            continue;
        }
        let Some(context) = &item.root_context else {
            continue;
        };
        let private =
            crate::sidecar_authority_cut::private_id(conn, &context.effective_scope).await?;
        let Some(sidecar_id) = private.as_ref() else {
            continue;
        };
        let realm_id = &crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        let subject = backup.actor_id.as_account_id().ok_or_else(denied)?;
        let owner =
            crate::sidecar_access::controller_account_in_connection(conn, realm_id, sidecar_id)
                .await?
                .ok_or_else(denied)?;
        if !crate::sidecar_access::is_owning_station_in_connection(conn, &owner).await? {
            return Err(denied());
        }
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm_id).await?;
        if subject != &owner {
            return Err(denied());
        }
        // Rewraps retain the first admitted owner/context even if the original
        // ciphertext or its first business use is unavailable.
        let root = item.root_ref.as_ref().ok_or_else(denied)?;
        if backup.backup_kind == arkret_models_crypto::BackupKind::ContentEpochRootDeposit {
            let known = sql_query("SELECT to_jsonb(id) AS payload FROM key_backup_identities
                WHERE actor_id=$1 AND content_index @> $2 ORDER BY id LIMIT 1 FOR SHARE")
                .bind::<Text,_>(backup.actor_id.to_string())
                .bind::<Jsonb,_>(serde_json::json!([{"item_kind":"content_epoch_root","root_ref":root,"root_context":context}]))
                .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if let Some(known) = known {
                let id = arkret_wire::BackupId::new(format!(
                    "ak:backup:{}",
                    known.payload.as_str().ok_or_else(denied)?
                ))
                .map_err(PersistenceError::database)?;
                crate::content_root_packages::require_original_binding(
                    conn,
                    &[id],
                    &backup.actor_id,
                    &root.clone().into(),
                    context,
                )
                .await?;
                continue;
            }
        }
        let group = crate::mls_group_current_states::held_current_value_in_connection(
            conn,
            &context.effective_scope,
            None,
        )
        .await?
        .ok_or_else(denied)?;
        if group.effective_scope != context.effective_scope
            || group.epoch != context.epoch
            || group.genesis_event_ref != context.genesis_event_ref
            || group.current_mls_commit_event_ref != context.group_state_ref
            || group.cipher_suite.as_str() != context.cipher_suite
        {
            return Err(denied());
        }
        if &crate::agent_root_backup::sidecar_context(conn, sidecar_id).await? != context {
            return Err(denied());
        }
        if admission.deposit_agent().is_none() {
            let cut = crate::sidecar_authority_cut::locked_in_connection(
                conn, realm_id, sidecar_id, &owner,
            )
            .await?
            .ok_or_else(denied)?;
            let device = backup
                .signature_proof
                .device_id
                .as_ref()
                .ok_or_else(denied)?;
            if !crate::sidecar_mls_readiness::controller_device_ready_in_connection(
                conn, &cut, &group, device,
            )
            .await?
            {
                return Err(denied());
            }
        } else {
            let key = backup
                .signature_proof
                .agent_authorization_event_ref
                .as_ref()
                .ok_or_else(denied)?;
            if !crate::sidecar_access::can_reply_in_connection(
                conn,
                realm_id,
                sidecar_id,
                admission.deposit_agent().ok_or_else(denied)?,
                &backup.signature_proof.verification_method,
                Some(key),
            )
            .await?
            {
                return Err(denied());
            }
        }
    }
    Ok(())
}

/// Store a verified immutable envelope together with its first-admission
/// record. Ordinary deletion does not make either the identity or series new.
pub(crate) async fn put_key_backup_in_connection(
    conn: &mut crate::AsyncPgConnection,
    backup_id: &str,
    payload: &Value,
    admission: &crate::key_backup_authority::BackupWriterAdmission,
) -> PersistenceResult<()> {
    let typed: arkret_models_crypto::KeyBackup =
        serde_json::from_value(payload.clone()).map_err(PersistenceError::database)?;
    typed
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    typed
        .validate_ciphertext_digest()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if typed.backup_id.as_str() != backup_id {
        return Err(PersistenceError::SchemaViolation(
            "backup path and immutable identity differ".into(),
        ));
    }
    let digest = arkret_canonical::canonical_sha256(payload).map_err(PersistenceError::database)?;
    if !admission.matches_envelope(&digest) {
        return Err(PersistenceError::SchemaViolation(
            "backup differs from its verified native admission".into(),
        ));
    }
    let actor = typed.actor_id.to_string();
    let uuid = ids::typed_uuid_part_expect_internal(backup_id);
    if let Some(account) = typed.actor_id.as_account_id() {
        crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    }
    let deposit = typed.backup_kind == arkret_models_crypto::BackupKind::ContentEpochRootDeposit;
    if !deposit {
        lock_backup_series_in_connection(conn, &typed.actor_id).await?;
    }
    let identity = sql_query(format!(
        "SELECT {IDENTITY_COLUMNS} FROM key_backup_identities WHERE id=$1 FOR SHARE"
    ))
    .bind::<sql_types::Uuid, _>(uuid)
    .get_result::<BackupIdentityRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if let Some(identity) = identity {
        if identity.actor_id != actor || identity.envelope_digest != digest {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: backup identity already binds another immutable envelope"
                    .into(),
            ));
        }
        if identity.deleted_at.is_some() {
            return Err(PersistenceError::Conflict(
                "failed_precondition: deleted backup identity cannot be resurrected".into(),
            ));
        }
        let stored = sql_query("SELECT payload FROM key_backups WHERE id=$1 FOR SHARE")
            .bind::<sql_types::Uuid, _>(uuid)
            .get_result::<JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
        return match stored {
            Some(stored) if stored.payload == *payload => {
                crate::boxed_future(|| {
                    crate::security_transactions::personal_rekey::finish_root(conn, &typed)
                })
                .await
            }
            _ => Err(PersistenceError::SchemaViolation(
                "live backup differs from its immutable admission record".into(),
            )),
        };
    }
    if !deposit {
        core_keys::guard_put(conn, &typed).await?;
    }
    require_personal_root_writer(conn, admission, &typed).await?;
    if !deposit {
        let predecessor = sql_query(format!("SELECT {IDENTITY_COLUMNS} FROM key_backup_identities WHERE actor_id=$1 AND series_id=$2 ORDER BY series_sequence DESC LIMIT 1 FOR SHARE"))
        .bind::<Text,_>(&actor).bind::<Text,_>(typed.series_id.as_str())
        .get_result::<BackupIdentityRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        match predecessor {
            None if typed.series_sequence == 0 => {}
            Some(previous) => {
                let sequence =
                    u64::try_from(previous.series_sequence).map_err(PersistenceError::database)?;
                if sequence.checked_add(1) != Some(typed.series_sequence) {
                    return Err(PersistenceError::Conflict(
                        "series_seq_not_monotonic: successor must follow the admitted series head"
                            .into(),
                    ));
                }
                if previous.deleted_at.is_some() {
                    return Err(PersistenceError::Conflict(
                        "series_predecessor_not_found: the admitted predecessor was deleted".into(),
                    ));
                }
                if typed
                    .supersedes_id
                    .as_ref()
                    .map(arkret_wire::BackupId::as_str)
                    != Some(previous.backup_id.as_str())
                    || typed
                        .supersedes_digest
                        .as_ref()
                        .map(arkret_wire::Hash::as_str)
                        != Some(previous.signing_payload_digest.as_str())
                {
                    return Err(PersistenceError::Conflict(
                        "series_chain_broken: successor does not bind the admitted predecessor"
                            .into(),
                    ));
                }
            }
            None => {
                return Err(PersistenceError::Conflict(
                    "series_predecessor_not_found: backup successor has no durable predecessor"
                        .into(),
                ));
            }
        }
    }
    let signing_digest = arkret_canonical::sha256_digest(
        typed
            .signing_payload_bytes()
            .map_err(PersistenceError::database)?,
    );
    let account = typed.actor_id.as_account_id();
    sql_query("INSERT INTO key_backup_identities(id,actor_id,series_id,series_sequence,envelope_digest,signing_payload_digest,content_index,writer_admission,subject_principal_id,subject_station_id,core_secret_index) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(id) DO NOTHING")
        .bind::<sql_types::Uuid,_>(uuid).bind::<Text,_>(&actor).bind::<Text,_>(typed.series_id.as_str())
        .bind::<super::BigInt,_>(i64::try_from(typed.series_sequence).map_err(PersistenceError::database)?)
        .bind::<Text,_>(&digest).bind::<Text,_>(&signing_digest)
        .bind::<Jsonb,_>(serde_json::to_value(content_root_index(&typed)).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(serde_json::to_value(admission).map_err(PersistenceError::database)?)
        .bind::<Nullable<Text>,_>(account.map(|account| account.principal_id.as_str()))
        .bind::<Nullable<Text>,_>(account.map(|account| account.station_id.as_str()))
        .bind::<Jsonb,_>(serde_json::to_value(typed.contents.iter().filter(|entry| entry.key_ref.is_some()).collect::<Vec<_>>()).map_err(PersistenceError::database)?)
        .execute(&mut *conn).await.map_err(map_key_backup_put_error)?;
    // Different subjects have different actor locks; UUID reservation still
    // compares the winner after the global identity constraint serializes them.
    let winner = sql_query(format!(
        "SELECT {IDENTITY_COLUMNS} FROM key_backup_identities WHERE id=$1 FOR SHARE"
    ))
    .bind::<sql_types::Uuid, _>(uuid)
    .get_result::<BackupIdentityRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if winner.actor_id != actor || winner.envelope_digest != digest || winner.deleted_at.is_some() {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: another subject reserved this backup identity".into(),
        ));
    }
    sql_query("INSERT INTO key_backups(id,actor_id,device_id,backup_version,payload,created_at,last_accessed_at) VALUES($1,$2,$3,$4,$5,NOW(),NULL)")
        .bind::<sql_types::Uuid,_>(uuid).bind::<Text,_>(&actor)
        .bind::<Nullable<Text>,_>(typed.device_id.as_ref().map(arkret_wire::DeviceId::as_str))
        .bind::<Text,_>(&typed.backup_version).bind::<Jsonb,_>(payload)
        .execute(&mut *conn).await.map_err(map_key_backup_put_error)?;
    crate::boxed_future(|| crate::security_transactions::personal_rekey::finish_root(conn, &typed))
        .await?;
    Ok(())
}

mod private_page;

pub struct PgKeyBackupStore {
    pub pool: PgPool,
}
async fn list_page_in_connection(
    conn: &mut crate::AsyncPgConnection,
    query: &coland_storage::KeyBackupListQuery,
) -> PersistenceResult<coland_storage::KeyBackupListPage> {
    list_filtered_page(conn, query, None).await
}

async fn list_filtered_page(
    conn: &mut crate::AsyncPgConnection,
    query: &coland_storage::KeyBackupListQuery,
    recovery_session: Option<&str>,
) -> PersistenceResult<coland_storage::KeyBackupListPage> {
    #[derive(QueryableByName)]
    struct PageRow {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        revision: i64,
        #[diesel(sql_type = diesel::sql_types::Bool)]
        byte_limited: bool,
        #[diesel(sql_type = Jsonb)]
        payloads: Value,
    }
    if !(1..=201).contains(&query.limit) {
        return Err(PersistenceError::database(
            "backup storage page limit must be 1..201",
        ));
    }
    let actor = serde_json::from_str::<arkret_wire::ActorId>(&query.actor_id)
        .map_err(|_| PersistenceError::database("invalid backup page actor"))?
        .to_string();
    let after = query.after.as_ref();
    let row = sql_query(r#"
            WITH candidates AS MATERIALIZED (
                SELECT metadata, backup_kind, series_id, series_sequence, id FROM key_backups
                WHERE actor_id=$1 AND ($2::text IS NULL OR backup_kind=$2) AND ($3::text IS NULL OR series_id=$3)
                AND ($9::text IS NULL OR EXISTS (
                    SELECT 1 FROM key_backup_unlock_entries e
                    WHERE e.authority_id=$9 AND e.backup_id='ak:backup:' || key_backups.id::text))
                AND ($4::text IS NULL OR (backup_kind COLLATE "C",series_id COLLATE "C",series_sequence,id) >
                     ($4::text COLLATE "C",$5::text COLLATE "C",$6::bigint,$7::uuid))
                ORDER BY backup_kind COLLATE "C",series_id COLLATE "C",series_sequence,id LIMIT $8
            ), sized AS MATERIALIZED (
                SELECT *, SUM(octet_length(metadata::text)+1) OVER (
                    ORDER BY backup_kind COLLATE "C",series_id COLLATE "C",series_sequence,id
                    ROWS UNBOUNDED PRECEDING) AS running_bytes FROM candidates
            )
            SELECT CASE WHEN $9::text IS NULL THEN COALESCE((SELECT revision FROM key_backup_list_revisions WHERE actor_id=$1),0) ELSE 0 END::bigint AS revision,
                EXISTS(SELECT 1 FROM sized WHERE running_bytes > 900000) AS byte_limited,
                COALESCE((SELECT jsonb_agg(metadata ORDER BY backup_kind COLLATE "C",series_id COLLATE "C",series_sequence,id)
                    FROM sized WHERE running_bytes <= 900000), '[]'::jsonb) AS payloads
        "#)
        .bind::<Text,_>(actor)
        .bind::<Nullable<Text>,_>(query.backup_kind.as_deref())
        .bind::<Nullable<Text>,_>(query.series_id.as_deref())
        .bind::<Nullable<Text>,_>(after.map(|p| p.backup_kind.as_str()))
        .bind::<Text,_>(after.map_or("", |p| p.series_id.as_str()))
        .bind::<diesel::sql_types::BigInt,_>(after.map_or(0, |p| p.series_sequence))
        .bind::<Text,_>(after.map_or("00000000-0000-0000-0000-000000000000", |p| p.backup_id.trim_start_matches("ak:backup:")))
        .bind::<diesel::sql_types::BigInt,_>(i64::from(query.limit))
        .bind::<Nullable<Text>,_>(recovery_session)
        .get_result::<PageRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let payloads = serde_json::from_value(row.payloads).map_err(PersistenceError::database)?;
    Ok(coland_storage::KeyBackupListPage {
        revision: row.revision,
        byte_limited: row.byte_limited,
        payloads,
    })
}

#[async_trait]
impl KeyBackupStore for PgKeyBackupStore {
    async fn prepare_sidecar_backup(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        sidecar: &arkret_wire::RealmId,
    ) -> PersistenceResult<(
        arkret_models_crypto::SidecarBackupSeriesContextResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::agent_root_backup::prepare(&self.pool, input, sidecar).await
    }

    async fn prepare_sidecar_capture(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        query: &arkret_models_crypto::realm_actor_content_backup::SidecarCapturePrepareQuery,
    ) -> PersistenceResult<(
        arkret_models_crypto::realm_actor_content_backup::SidecarCaptureSeriesContextResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::agent_root_backup::prepare_capture(&self.pool, input, query).await
    }

    async fn put_agent_root_backup(
        &self,
        writer: coland_storage::AgentRootBackupWriter<'_>,
        backup: &arkret_models_crypto::KeyBackup,
        idempotency_key: &str,
    ) -> PersistenceResult<arkret_models_crypto::KeysBackupsReplaceResponseBody> {
        match writer {
            coland_storage::AgentRootBackupWriter::Runtime(input) => {
                crate::agent_root_backup::put(&self.pool, input, backup, idempotency_key).await
            }
        }
    }

    async fn issue_native_unlock(
        &self,
        reader: &coland_storage::RealmActorBackupReader,
        id: &arkret_wire::BackupId,
        request: &arkret_models_crypto::RealmActorBackupIssueUnlockChallengeRequestBody,
        audience: &str,
        service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupUnlockChallenge> {
        crate::realm_actor_content_backup::issue_native_unlock(
            &self.pool, reader, id, request, audience, service_id,
        )
        .await
    }
    async fn consume_native_unlock(
        &self,
        reader: &coland_storage::RealmActorBackupReader,
        proof: &arkret_models_crypto::KeyBackupUnlockProof,
    ) -> PersistenceResult<(
        arkret_models_applet::KeysBackupsUnlockResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::realm_actor_content_backup::consume_native_unlock(&self.pool, reader, proof).await
    }
    async fn native_head(
        &self,
        context: &coland_storage::RealmActorBackupPutContext,
    ) -> PersistenceResult<(
        arkret_models_crypto::RealmActorBackupSeriesHeadResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::realm_actor_content_backup::native_head(&self.pool, context).await
    }
    async fn native_inventory_commits(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
    ) -> PersistenceResult<Vec<arkret_wire::StreamCommit>> {
        crate::realm_actor_content_backup::native_inventory_commits(&self.pool, reader).await
    }
    async fn native_inventory(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
    ) -> PersistenceResult<arkret_models_applet::RealmActorArchiveInventoryManifest> {
        crate::realm_actor_content_backup::native_inventory(&self.pool, reader).await
    }
    async fn native_inventory_delivery(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
        manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    ) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        crate::realm_actor_content_backup::native_inventory_delivery(&self.pool, reader, manifest)
            .await
    }
    async fn put_native(
        &self,
        backup: &arkret_models_crypto::KeyBackup,
        context: &coland_storage::RealmActorBackupPutContext,
        sign: coland_storage::RealmActorBackupAdmissionSigner<'_>,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupPutResponseBody> {
        crate::realm_actor_content_backup::put_native(&self.pool, backup, context, sign).await
    }
    async fn commit_native_active_series_pointer(
        &self,
        write: coland_storage::KeyBackupActiveSeriesCommitWrite,
        producer: &coland_storage::AppletEventProducerGuard,
    ) -> PersistenceResult<coland_storage::KeyBackupActiveSeriesCommitOutcome> {
        crate::realm_actor_content_backup::admit_series(&self.pool, &write, producer).await
    }
    async fn recover_native_put(
        &self,
        backup: &arkret_models_crypto::KeyBackup,
        credential: &coland_storage::AppletManagedDeviceAuthority,
        effective_scope: &arkret_wire::ScopeRef,
        credential_expires_at: arkret_canonical::Timestamp,
        idempotency_key: &str,
    ) -> PersistenceResult<Option<arkret_models_crypto::RealmActorBackupPutResponseBody>> {
        crate::realm_actor_content_backup::recover_put(
            &self.pool,
            backup,
            credential,
            effective_scope,
            credential_expires_at,
            idempotency_key,
        )
        .await
    }
    async fn recovery_list_page(
        &self,
        account_id: &arkret_wire::AccountId,
        session_id: &str,
        query: &coland_storage::KeyBackupListQuery,
    ) -> PersistenceResult<coland_storage::ConfirmedKeyBackupListPage> {
        if query.actor_id != arkret_wire::ActorId::account(account_id.clone()).to_string() {
            return Err(PersistenceError::SchemaViolation(
                "KeyBackup page actor differs from authenticated account".to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            crate::recovery::lock_recovery_session_authority(conn, session_id).await?;
            let owner = arkret_canonical::canonical_json_string(account_id)
                .map_err(PersistenceError::database)?;
            // IDs are immutable. Reject a removed or expired original rather
            // than silently shortening the manifest or serving a successor.
            #[derive(QueryableByName)]
            struct RecoveryAuthority {
                #[diesel(sql_type = Text, column_name = authority_id)]
                _id: String,
            }
            sql_query(
                "SELECT authority_id FROM key_backup_unlock_authorities
                 WHERE authority_id=$1 AND account_id=$2 AND kind='recovery_session' FOR SHARE",
            )
            .bind::<Text, _>(session_id)
            .bind::<Text, _>(&owner)
            .get_result::<RecoveryAuthority>(&mut *conn)
            .await?;
            // Compare all signed deadlines at one application cut after the row lock.
            let cut =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            sql_query(
                "SELECT authority_id FROM key_backup_unlock_authorities a
                 WHERE a.authority_id=$1 AND a.account_id=$2 AND a.kind='recovery_session'
                   AND a.expires_at>$4 AND NOT EXISTS (
                    SELECT 1 FROM key_backup_unlock_entries e LEFT JOIN key_backups b
                      ON e.backup_id='ak:backup:' || b.id::text AND b.actor_id=$3
                    WHERE e.authority_id=a.authority_id AND (b.id IS NULL
                        OR (b.payload->>'expires_at')::timestamptz <= $4))",
            )
            .bind::<Text, _>(session_id)
            .bind::<Text, _>(owner)
            .bind::<Text, _>(&query.actor_id)
            .bind::<diesel::sql_types::Timestamptz, _>(cut)
            .get_result::<RecoveryAuthority>(conn)
            .await?;
            let active_series =
                crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(
                    conn, account_id,
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "KeyBackup list has no confirmed PCR cut".to_owned(),
                    )
                })?;
            let page = list_filtered_page(conn, query, Some(session_id)).await?;
            Ok(coland_storage::ConfirmedKeyBackupListPage {
                active_series,
                page,
            })
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn confirmed_list_page_for_account(
        &self,
        account_id: &arkret_wire::AccountId,
        query: &coland_storage::KeyBackupListQuery,
    ) -> PersistenceResult<coland_storage::ConfirmedKeyBackupListPage> {
        if query.actor_id != arkret_wire::ActorId::account(account_id.clone()).to_string() {
            return Err(PersistenceError::SchemaViolation(
                "KeyBackup page actor differs from authenticated account".to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            let active_series =
                crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(
                    conn, account_id,
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "KeyBackup list has no confirmed PCR cut".to_owned(),
                    )
                })?;
            let page = list_page_in_connection(conn, query).await?;
            Ok(coland_storage::ConfirmedKeyBackupListPage {
                active_series,
                page,
            })
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn confirmed_list_page_for_device(
        &self,
        account_id: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
        query: &coland_storage::KeyBackupListQuery,
    ) -> PersistenceResult<coland_storage::ConfirmedKeyBackupListPage> {
        let expected_actor = arkret_wire::ActorId::account(account_id.clone()).to_string();
        if query.actor_id != expected_actor {
            return Err(PersistenceError::SchemaViolation(
                "KeyBackup page actor differs from authenticated account".to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<coland_storage::ConfirmedKeyBackupListPage, crate::PgTransactionError, _>(
            async |conn| {
                sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .execute(&mut *conn)
                    .await?;
                let active_series = crate::key_backup_current_states::confirmed_key_backup_pointer_for_active_device_in_connection(
                    conn, account_id, device_id, now,
                )
                .await?
                .ok_or_else(|| PersistenceError::SchemaViolation(
                    "KeyBackup list has no confirmed PCR cut".to_owned(),
                ))?;
                let mut page = list_page_in_connection(conn, query).await?;
                Box::pin(private_page::project(conn,account_id,device_id,&active_series,&mut page)).await?;
                Ok(coland_storage::ConfirmedKeyBackupListPage { active_series, page })
            },
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn commit_active_series_pointer(
        &self,
        write: coland_storage::KeyBackupActiveSeriesCommitWrite,
    ) -> PersistenceResult<coland_storage::KeyBackupActiveSeriesCommitOutcome> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<coland_storage::KeyBackupActiveSeriesCommitOutcome, crate::PgTransactionError, _>(
            async |conn| {
                // An active-series Event a SecurityRotation reserved moves the
                // pointer only through that rotation's switch step, after its
                // replacement material is accepted (security-transactions §3).
                crate::security_transactions::refuse_rotation_reserved_pointer_in_connection(
                    conn,
                    &write.commit.event.event_id,
                )
                .await?;
                crate::key_backup_current_states::commit_key_backup_pointer_unit_in_connection(
                    conn, &write,
                )
                .await
            },
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn confirmed_active_series_for_device(
        &self,
        account_id: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_models_crypto::BackupActiveSeriesState>> {
        crate::key_backup_current_states::confirmed_key_backup_pointer_for_active_device(
            &self.pool, account_id, device_id, now,
        )
        .await
    }

    async fn confirmed_active_series(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<arkret_models_crypto::BackupActiveSeriesState>> {
        crate::key_backup_current_states::confirmed_key_backup_pointer(&self.pool, account_id).await
    }
    async fn confirmed_active_series_basis(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<coland_storage::ConfirmedKeyBackupAuthorityBasis>> {
        crate::key_backup_current_states::confirmed_key_backup_pointer_basis(&self.pool, account_id)
            .await
    }
    async fn issue_unlock_challenge(
        &self,
        challenge: Value,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Value> {
        self.issue_unlock(challenge, now).await
    }
    async fn reserve_recovery_unlock_attempt(
        &self,
        authority_id: &str,
        holder: &str,
        request_digest: &str,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.reserve_recovery_attempt(authority_id, holder, request_digest, now)
            .await
    }
    async fn issue_human_pcr_history_unlock_challenge(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        challenge: &arkret_models_crypto::KeysBackupsUnlockChallenge,
    ) -> PersistenceResult<arkret_models_crypto::KeysBackupsUnlockChallenge> {
        crate::key_backup_history::issue(&self.pool, reader, challenge).await
    }
    async fn human_pcr_history_unlock_delivery(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        proof: &arkret_models_crypto::AccountKeyBackupUnlockProof,
        holder: &str,
    ) -> PersistenceResult<(
        arkret_models_crypto::KeyBackup,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::key_backup_history::delivery(&self.pool, reader, proof, holder).await
    }
    async fn unlock_challenge(&self, authority_id: &str) -> PersistenceResult<Option<Value>> {
        self.read_unlock(authority_id).await
    }
    async fn consume_unlock(
        &self,
        command: coland_storage::KeyBackupUnlockCommand<'_>,
    ) -> PersistenceResult<Value> {
        self.consume_unlock_entry(command).await
    }
    async fn put_unit(
        &self,
        backup_id: String,
        payload: Value,
        initial: Option<(
            coland_storage::KeyBackupActiveSeriesCommitWrite,
            coland_storage::IdempotencyRecord,
        )>,
    ) -> PersistenceResult<arkret_models_crypto::KeyBackup> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            let backup: arkret_models_crypto::KeyBackup =
                serde_json::from_value(payload.clone()).map_err(PersistenceError::database)?;
            let admission =
                crate::key_backup_authority::verify_backup_writer(conn, &backup).await?;
            if let Some((write,replay))=&initial {
                let event=&write.commit.event;
                let record:arkret_models_kernel::events_payloads::key_backup::KeyBackupActiveSeries =
                    serde_json::from_value(serde_json::to_value(&event.payload).map_err(PersistenceError::database)?)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                if backup.backup_kind != arkret_models_crypto::BackupKind::SecretStorage
                    || backup.series_sequence!=0 || backup.actor_id!=event.actor_id || backup.actor_id!=replay.authenticated_actor
                    || backup.series_id!=record.active_series_id || record.series_pointer_revision!=1
                    || !record.previous_series_ids.is_empty() || record.source_commit_ref!=backup.source_commit_ref
                    || record.signature_proof.verification_method!=backup.signature_proof.verification_method
                    || record.signature_proof.device_authorize_event_id!=backup.signature_proof.device_authorize_event_id {
                    return Err(PersistenceError::SchemaViolation("initial series does not match backup writer and checkpoint".into()).into());
                }
                crate::security_transactions::refuse_rotation_reserved_pointer_in_connection(conn,&event.event_id).await?;
            }
            if backup.backup_kind == arkret_models_crypto::BackupKind::ContentEpochRootDeposit {
                lock_backup_series_in_connection(conn, &backup.actor_id).await?;
                let actor = backup.actor_id.to_string();
                let root = &backup.contents[0];
                let context = root.root_context.as_ref().ok_or_else(|| PersistenceError::SchemaViolation("deposit lacks root context".into()))?;
                if let Some(identity) = sql_query(format!("SELECT {IDENTITY_COLUMNS} FROM key_backup_identities WHERE id=$1 FOR SHARE"))
                    .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(&backup_id))
                    .get_result::<BackupIdentityRow>(&mut *conn).await.optional()? {
                    if identity.deleted_at.is_some() || identity.actor_id != actor {
                        return Err(PersistenceError::Conflict("duplicate_conflict: unavailable backup identity".into()).into());
                    }
                    let retained = crate::content_root_packages::read_retained_envelope(conn, &backup.backup_id).await?;
                    if retained != backup || retained.expires_at.is_some_and(|until| until <= arkret_canonical::Timestamp::now()) {
                        return Err(PersistenceError::Conflict("duplicate_conflict: immutable deposit differs or expired".into()).into());
                    }
                    return Ok(retained);
                }
                let key = arkret_canonical::canonical_sha256(&(&actor, &context.effective_scope, &backup.recovery_policy_ref, &root.root_ref))
                    .map_err(PersistenceError::database)?;
                sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                    .bind::<Text,_>(key).execute(&mut *conn).await?;
                let existing = sql_query("SELECT payload FROM key_backups
                    WHERE actor_id=$1 AND backup_kind='content_epoch_root_deposit'
                    AND payload#>'{contents,0,root_context,effective_scope}'=$2::jsonb#>'{contents,0,root_context,effective_scope}'
                    AND payload->'recovery_policy_ref'=$2::jsonb->'recovery_policy_ref'
                    AND payload#>>'{contents,0,root_ref}'=$2::jsonb#>>'{contents,0,root_ref}'
                    AND payload#>>'{encryption,recipient_key_ref}'=$2::jsonb#>>'{encryption,recipient_key_ref}'
                    FOR SHARE")
                    .bind::<Text,_>(&actor).bind::<Jsonb,_>(&payload)
                    .get_result::<JsonPayloadRow>(&mut *conn).await.optional()?;
                if let Some(existing) = existing {
                    let winner: arkret_models_crypto::KeyBackup = serde_json::from_value(existing.payload)
                        .map_err(PersistenceError::database)?;
                    if winner.contents[0].root_context != root.root_context
                        || winner.expires_at.is_some_and(|at| at <= arkret_canonical::Timestamp::now())
                        || (winner.backup_id == backup.backup_id && serde_json::json!(&winner) != payload) {
                        return Err(PersistenceError::Conflict("duplicate_conflict: root deposit differs".into()).into());
                    }
                    return Ok(winner);
                }
            }
            put_key_backup_in_connection(conn, &backup_id, &payload, &admission).await?;
            if let Some((write,replay))=initial {
                if !matches!(crate::key_backup_current_states::commit_key_backup_pointer_unit_in_connection(conn,&write).await?,
                    coland_storage::KeyBackupActiveSeriesCommitOutcome::Committed(_)) {
                    return Err(PersistenceError::Conflict("duplicate_conflict: initial pointer already exists".into()).into());
                }
                crate::idempotency::record_exact_idempotency_in_connection(conn,&replay).await?;
            }
            Ok(backup)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn get(&self, backup_id: &str) -> PersistenceResult<Option<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        // last_accessed_at side-effect on read is informational; failure here
        // must not crash the get path.
        let _ = sql_query("UPDATE key_backups SET last_accessed_at = NOW() WHERE id = $1")
            .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(backup_id))
            .execute(&mut conn)
            .await;
        sql_query("SELECT payload FROM key_backups WHERE id = $1")
            .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(backup_id))
            .get_result::<JsonPayloadRow>(&mut conn)
            .await
            .optional()
            .map(|row| row.map(|r| r.payload))
            .map_err(PersistenceError::database)
    }

    async fn delete(&self, backup_id: &str) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        let uuid = ids::typed_uuid_part_expect_internal(backup_id);
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            let packet = sql_query("SELECT payload FROM key_backups WHERE id=$1")
                .bind::<sql_types::Uuid, _>(uuid)
                .get_result::<JsonPayloadRow>(&mut *conn)
                .await
                .optional()?;
            let Some(packet) = packet else {
                return Ok(false);
            };
            let actor: arkret_wire::ActorId =
                serde_json::from_value(packet.payload["actor_id"].clone())
                    .map_err(PersistenceError::database)?;
            let typed: arkret_models_crypto::KeyBackup =
                serde_json::from_value(packet.payload.clone())
                    .map_err(PersistenceError::database)?;
            if typed.actor_id != actor {
                return Err(PersistenceError::SchemaViolation(
                    "backup deletion actor mismatch".into(),
                )
                .into());
            }
            core_keys::guard_delete(conn, &typed).await?;
            crate::content_dependencies::guard_delete_in_connection(conn, &typed).await?;
            let deleted = sql_query("DELETE FROM key_backups WHERE id=$1 AND payload=$2")
                .bind::<sql_types::Uuid, _>(uuid)
                .bind::<Jsonb, _>(&packet.payload)
                .execute(&mut *conn)
                .await?;
            Ok(deleted > 0)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn snapshot_all(&self) -> PersistenceResult<Vec<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("SELECT payload FROM key_backups ORDER BY created_at ASC, id ASC")
            .load::<JsonPayloadRow>(&mut conn)
            .await
            .map(|rows| rows.into_iter().map(|r| r.payload).collect())
            .map_err(PersistenceError::database)
    }

    async fn list_for_actor(&self, actor_id: &str) -> PersistenceResult<Vec<Value>> {
        let actor_id = serde_json::from_str::<arkret_wire::ActorId>(actor_id)
            .map_err(|_| PersistenceError::database("key backup actor selector is invalid"))?
            .to_string();
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT payload FROM key_backups WHERE actor_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind::<Text, _>(actor_id)
        .load::<JsonPayloadRow>(&mut conn)
        .await
        .map(|rows| rows.into_iter().map(|r| r.payload).collect())
        .map_err(PersistenceError::database)
    }

    async fn list_page(
        &self,
        query: &coland_storage::KeyBackupListQuery,
    ) -> PersistenceResult<coland_storage::KeyBackupListPage> {
        let mut conn = pg_conn(&self.pool).await?;
        list_page_in_connection(&mut conn, query).await
    }

    async fn issue_delete_challenge(
        &self,
        record: KeyBackupDeleteChallengeRecord,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<KeyBackupDeleteChallengeRecord> {
        #[derive(QueryableByName)]
        struct TailRevisionRow {
            #[diesel(sql_type = super::BigInt)]
            series_tail_mutation_revision: i64,
        }

        let mut challenge: arkret_models_crypto::KeysBackupsDeleteChallenge =
            serde_json::from_value(record.challenge.clone())
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        challenge
            .validate_at(now)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if challenge.challenge_token.as_str() != record.challenge_token
            || challenge.account_id != record.account_id
            || challenge.backup_id.as_str() != record.backup_id
            || challenge.tail_backup_id != challenge.backup_id
            || challenge.request_id.as_str() != record.request_id
            || challenge.issued_at != record.issued_at
            || challenge.expires_at != record.expires_at
            || record.consumed_at.is_some()
        {
            return Err(PersistenceError::SchemaViolation(
                "delete challenge ledger columns differ from its exact closed challenge".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async |conn| {
            crate::pcr_private_authority::require_active_account_owner(conn, &record.account_id)
                .await?;
            let actor = arkret_wire::ActorId::account(record.account_id.clone());
            lock_backup_series_in_connection(conn, &actor).await?;

            // Re-issue the exact held challenge while unconsumed and unexpired;
            // a consumed or expired row permanently closes this request_id.
            let existing = sql_query(format!(
                "SELECT {DELETE_CHALLENGE_COLUMNS} FROM key_backup_delete_challenges \
                 WHERE principal_id = $1 AND station_id = $2 AND backup_id = $3 AND request_id = $4 \
                 FOR UPDATE"
            ))
            .bind::<Text, _>(&record.account_id.principal_id)
            .bind::<Text, _>(&record.account_id.station_id)
            .bind::<Text, _>(&record.backup_id)
            .bind::<Text, _>(&record.request_id)
            .get_result::<KeyBackupDeleteChallengeRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            if let Some(held) = existing {
                let cutoff = arkret_canonical::Timestamp::now().max(now);
                if held.consumed_at.is_some() || held.expires_at <= cutoff {
                    return Err(PersistenceError::Conflict(
                        "duplicate_conflict: delete issuance is terminal".into(),
                    )
                    .into());
                }
                return Ok(KeyBackupDeleteChallengeRecord::from(held));
            }

            let stale = || {
                PersistenceError::Conflict(format!(
                    "{}: active backup tail changed",
                    coland_storage::ConflictCode::BackupRevisionStale
                ))
            };
            let basis =
                crate::key_backup_current_states::confirmed_key_backup_pointer_basis_in_connection(
                    conn,
                    &record.account_id,
                )
                .await?
                .ok_or_else(stale)?;
            let arkret_models_crypto::BackupActiveSeriesPointer::Active {
                active_series_id,
                series_pointer_revision,
                ..
            } = basis.state.secret_storage
            else {
                return Err(stale().into());
            };
            let version = i64::try_from(series_pointer_revision).map_err(|_| stale())?;
            let policy =
                crate::pcr_recovery_policy_unit::current_policy(conn, &record.account_id).await?;
            let tail_row = sql_query(
                "SELECT r.series_tail_mutation_revision \
                 FROM key_backup_tail_revisions r \
                 WHERE r.actor_id = $1 AND r.series_id = $2 AND $3 = ( \
                     SELECT payload->>'backup_id' FROM key_backups \
                     WHERE actor_id = r.actor_id AND series_id = r.series_id \
                     ORDER BY series_sequence DESC LIMIT 1) \
                 FOR SHARE",
            )
            .bind::<Text, _>(actor.to_string())
            .bind::<Text, _>(active_series_id.as_str())
            .bind::<Text, _>(&record.backup_id)
            .get_result::<TailRevisionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(stale)?;
            let tail_mutation_revision =
                u64::try_from(tail_row.series_tail_mutation_revision).map_err(|_| stale())?;

            challenge.tail_backup_id = challenge.backup_id.clone();
            challenge.policy_authority_commit_ref = policy.map(|entry| entry.acceptance_basis);
            challenge.root_authority_commit_ref = basis.committed_ref.commit_id;
            challenge.active_series_id = active_series_id.clone();
            challenge.series_pointer_revision = series_pointer_revision;
            challenge.series_tail_mutation_revision = tail_mutation_revision;
            challenge
                .validate_at(now)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let challenge_json =
                serde_json::to_value(&challenge).map_err(PersistenceError::database)?;

            let issued = sql_query(format!(
                "INSERT INTO key_backup_delete_challenges \
                 ({DELETE_CHALLENGE_COLUMNS}, active_series_id, series_pointer_revision, series_tail_mutation_revision) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, $11) \
                 RETURNING {DELETE_CHALLENGE_COLUMNS}"
            ))
            .bind::<Text, _>(&record.challenge_token)
            .bind::<Text, _>(&record.account_id.principal_id)
            .bind::<Text, _>(&record.account_id.station_id)
            .bind::<Text, _>(&record.backup_id)
            .bind::<Text, _>(&record.request_id)
            .bind::<Jsonb, _>(&challenge_json)
            .bind::<Timestamptz, _>(record.issued_at)
            .bind::<Timestamptz, _>(record.expires_at)
            .bind::<Text, _>(active_series_id.as_str())
            .bind::<sql_types::BigInt, _>(version)
            .bind::<sql_types::BigInt, _>(tail_row.series_tail_mutation_revision)
            .get_result::<KeyBackupDeleteChallengeRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;

            Ok(KeyBackupDeleteChallengeRecord::from(issued))
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn delete_challenge(
        &self,
        challenge_token: &str,
    ) -> PersistenceResult<Option<KeyBackupDeleteChallengeRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(format!(
            "SELECT {DELETE_CHALLENGE_COLUMNS} FROM key_backup_delete_challenges              WHERE challenge_token = $1"
        ))
        .bind::<Text, _>(challenge_token)
        .get_result::<KeyBackupDeleteChallengeRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(KeyBackupDeleteChallengeRecord::from))
        .map_err(PersistenceError::database)
    }

    async fn consume_delete_challenge(
        &self,
        gate: &coland_storage::KeyBackupDeleteGate,
        challenge_token: &str,
        backup: Value,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        #[derive(QueryableByName)]
        struct LockedDeleteChallengeRow {
            #[diesel(sql_type = Text)]
            principal_id: arkret_identifiers::DidCoreId,
            #[diesel(sql_type = Text)]
            station_id: arkret_identifiers::DidCoreId,
            #[diesel(sql_type = Text)]
            backup_id: String,
            #[diesel(sql_type = Jsonb)]
            challenge: Value,
            #[diesel(sql_type = Timestamptz)]
            expires_at: arkret_canonical::Timestamp,
            #[diesel(sql_type = Nullable<Timestamptz>)]
            consumed_at: Option<arkret_canonical::Timestamp>,
            #[diesel(sql_type = Text)]
            active_series_id: String,
            #[diesel(sql_type = super::BigInt)]
            series_pointer_revision: i64,
            #[diesel(sql_type = super::BigInt)]
            series_tail_mutation_revision: i64,
        }

        #[derive(QueryableByName)]
        struct TailRevisionRow {
            #[diesel(sql_type = super::BigInt)]
            series_tail_mutation_revision: i64,
        }

        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        use diesel_async::AsyncConnection;
        conn.transaction::<_, super::PgTransactionError, _>(async move |conn| {
            let stale = |detail: &str| {
                PersistenceError::Conflict(format!(
                    "{}: {detail}",
                    coland_storage::ConflictCode::BackupRevisionStale
                ))
            };
            let actor: arkret_wire::ActorId = serde_json::from_value(backup["actor_id"].clone())
                .map_err(PersistenceError::database)?;
            let typed: arkret_models_crypto::KeyBackup =
                serde_json::from_value(backup.clone()).map_err(PersistenceError::database)?;
            let expected_actor = arkret_wire::ActorId::account(gate.basis.account_id.clone());
            if typed.actor_id != actor || typed.actor_id != expected_actor {
                return Err(PersistenceError::SchemaViolation(
                    "backup deletion actor mismatch".into(),
                )
                .into());
            }
            if typed.backup_id != gate.tail_backup_id {
                return Err(stale("backup does not match challenge tail_backup_id").into());
            }

            crate::pcr_private_authority::require_active_account_owner(
                conn,
                &gate.basis.account_id,
            )
            .await?;
            lock_backup_series_in_connection(conn, &actor).await?;

            let mut verified_devices = gate.quorum_devices.clone();
            if let Some(initiating_device) = &gate.initiating_device {
                verified_devices.push(initiating_device.clone());
            }
            verified_devices.sort_unstable();
            verified_devices.dedup();
            super::key_backup_unlock::recheck_pointer_basis(
                conn,
                &gate.basis,
                &verified_devices,
                None,
            )
            .await?;

            let current_basis =
                crate::key_backup_current_states::confirmed_key_backup_pointer_basis_in_connection(
                    conn,
                    &gate.basis.account_id,
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::Conflict(format!(
                        "{}: confirmed KeyBackup pointer basis is absent",
                        coland_storage::ConflictCode::TemporarilyUnavailable
                    ))
                })?;
            if current_basis.committed_ref.commit_id != gate.root_authority_commit_ref {
                return Err(
                    stale("PCR root authority commit changed after challenge issuance").into(),
                );
            }

            let tx_now = arkret_canonical::Timestamp::now().max(now);
            let current_policy =
                crate::pcr_recovery_policy_unit::current_policy(conn, &gate.basis.account_id)
                    .await?;
            if current_policy.as_ref().map(|entry| &entry.acceptance_basis)
                != gate.policy_authority_commit_ref.as_ref()
            {
                return Err(
                    stale("recovery policy commit changed after challenge issuance").into(),
                );
            }
            if gate.require_active_policy {
                let (Some(current), Some(expected)) = (&current_policy, &gate.expected_policy)
                else {
                    return Err(stale("active recovery policy is unavailable").into());
                };
                if &current.raw_payload != expected {
                    return Err(
                        stale("recovery policy payload changed after challenge issuance").into(),
                    );
                }
                super::key_backup_unlock::ensure_policy_payload_active(
                    &current.raw_payload,
                    tx_now,
                )?;
            } else if let Some(current) = &current_policy {
                if let Some(expected) = &gate.expected_policy
                    && &current.raw_payload != expected
                {
                    return Err(
                        stale("recovery policy payload changed after challenge issuance").into(),
                    );
                }
                if current
                    .raw_payload
                    .get("methods")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
                {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: recovery policy is revoked".into(),
                    )
                    .into());
                }
            }

            core_keys::guard_delete(conn, &typed).await?;
            crate::content_dependencies::guard_delete_in_connection(conn, &typed).await?;

            // Under the shared series lock, verify the target envelope is still
            // the live series tail before consuming the single-use challenge.
            let tail = sql_query(
                "SELECT payload FROM key_backups WHERE actor_id = $1 AND series_id = $2 \
                 ORDER BY series_sequence DESC LIMIT 1 FOR UPDATE",
            )
            .bind::<Text, _>(typed.actor_id.to_string())
            .bind::<Text, _>(typed.series_id.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            if tail.as_ref().map(|row| &row.payload) != Some(&backup) {
                return Err(stale("backup is no longer the current series tail").into());
            }

            let arkret_models_crypto::BackupActiveSeriesPointer::Active {
                active_series_id,
                series_pointer_revision,
                series_tail_mutation_revision,
            } = &gate.basis.secret_storage
            else {
                return Err(stale("no active key backup series is selected").into());
            };
            if active_series_id != &typed.series_id {
                return Err(stale("backup is outside the active series").into());
            }
            let version =
                i64::try_from(*series_pointer_revision).map_err(PersistenceError::database)?;

            let row = sql_query(
                "SELECT principal_id, station_id, backup_id, challenge, expires_at, consumed_at, \
                        active_series_id, series_pointer_revision, series_tail_mutation_revision \
                 FROM key_backup_delete_challenges \
                 WHERE challenge_token = $1 FOR UPDATE",
            )
            .bind::<Text, _>(challenge_token)
            .get_result::<LockedDeleteChallengeRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let Some(row) = row else {
                return Ok(false);
            };
            if row.consumed_at.is_some() || row.expires_at <= tx_now {
                return Ok(false);
            }
            let stored_challenge: arkret_models_crypto::KeysBackupsDeleteChallenge =
                serde_json::from_value(row.challenge)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let current_tail = sql_query(
                "SELECT series_tail_mutation_revision FROM key_backup_tail_revisions \
                 WHERE actor_id = $1 AND series_id = $2 FOR UPDATE",
            )
            .bind::<Text, _>(actor.to_string())
            .bind::<Text, _>(active_series_id.as_str())
            .get_result::<TailRevisionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| stale("series tail revision is missing"))?;
            let current_tail_u64 = u64::try_from(current_tail.series_tail_mutation_revision)
                .map_err(PersistenceError::database)?;

            if row.active_series_id != active_series_id.as_str()
                || row.series_pointer_revision != version
                || row.series_tail_mutation_revision != current_tail.series_tail_mutation_revision
                || current_tail_u64 != *series_tail_mutation_revision
                || stored_challenge.tail_backup_id != typed.backup_id
                || stored_challenge.active_series_id != *active_series_id
                || stored_challenge.series_pointer_revision != *series_pointer_revision
                || stored_challenge.series_tail_mutation_revision != *series_tail_mutation_revision
                || stored_challenge.root_authority_commit_ref != gate.root_authority_commit_ref
                || stored_challenge.policy_authority_commit_ref != gate.policy_authority_commit_ref
            {
                return Err(
                    stale("backup pointer or series tail mutation revision changed").into(),
                );
            }
            if row.backup_id != typed.backup_id.as_str()
                || row.principal_id != gate.basis.account_id.principal_id
                || row.station_id != gate.basis.account_id.station_id
            {
                return Err(PersistenceError::Conflict(
                    "delete challenge backup binding mismatch".into(),
                )
                .into());
            }

            let uuid = ids::typed_uuid_part_expect_internal(&row.backup_id);
            let deleted = sql_query("DELETE FROM key_backups WHERE id = $1 AND payload = $2")
                .bind::<sql_types::Uuid, _>(uuid)
                .bind::<Jsonb, _>(&backup)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            if deleted != 1 {
                return Err(
                    PersistenceError::Conflict("backup changed before deletion".into()).into(),
                );
            }
            // Retain the deleted backup UUID tombstone while freeing the tail
            // sequence slot for subsequent same-series appends after tail erase.
            sql_query(
                "UPDATE key_backup_identities \
                 SET series_id = series_id || '#erased:' || id::text, \
                     deleted_at = COALESCE(deleted_at, $2) \
                 WHERE id = $1",
            )
            .bind::<sql_types::Uuid, _>(uuid)
            .bind::<Timestamptz, _>(tx_now)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;

            sql_query(
                "UPDATE key_backup_delete_challenges SET consumed_at = $2 WHERE challenge_token = $1",
            )
            .bind::<Text, _>(challenge_token)
            .bind::<Timestamptz, _>(tx_now)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            if gate.replay.authenticated_actor != expected_actor
                || gate.replay.response_status != 204
                || !gate.replay.response_body.is_null()
            {
                return Err(PersistenceError::Conflict(
                    "delete replay record differs from its accepting transaction".into(),
                )
                .into());
            }
            super::idempotency::record_exact_idempotency_in_connection(conn, &gate.replay).await?;
            Ok(true)
        })
        .await
        .map_err(super::PgTransactionError::into_persistence)
    }

    async fn prune_expired_delete_challenges(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query("UPDATE key_backup_delete_challenges SET challenge = '{}'::jsonb WHERE expires_at <= $1 AND challenge <> '{}'::jsonb")
            .bind::<Timestamptz, _>(now)
            .execute(&mut conn)
            .await
            .map_err(PersistenceError::database)
    }
}

#[cfg(test)]
#[path = "key_backup/root_index_tests.rs"]
mod root_index_tests;

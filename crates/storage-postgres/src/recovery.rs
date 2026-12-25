use diesel_async::AsyncConnection;

use super::{
    Integer, Jsonb, Nullable, OptionalExtension, PersistenceError, PersistenceResult, PgPool,
    QueryableByName, RecoveryPolicyRecord, RecoveryPolicyStore, RecoverySessionLifecycle,
    RecoverySessionRecord, RecoverySessionStore, RunQueryDsl, Text, Timestamptz, Uuid, Value,
    async_trait, ids, pg_conn, sql_query, sql_types,
};
// ── Phase 2 in-memory sub-stores ────────────────────────────────────────────

pub struct PgRecoveryPolicyStore {
    pub pool: PgPool,
}
#[derive(QueryableByName)]
pub(crate) struct RecoveryPolicyRow {
    #[diesel(sql_type = sql_types::Uuid)]
    policy_id: Uuid,
    #[diesel(sql_type = Text)]
    principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    station_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Integer)]
    version: i32,
    #[diesel(sql_type = Jsonb)]
    acceptance_basis: Value,
    #[diesel(sql_type = Text)]
    trust_domain: String,

    #[diesel(sql_type = Nullable<sql_types::Uuid>)]
    supersedes: Option<Uuid>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    expires_at: Option<arkret_canonical::Timestamp>,
    #[diesel(sql_type = Timestamptz)]
    issued_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Text)]
    verification_method: String,
    #[diesel(sql_type = Jsonb)]
    raw_payload: Value,
    #[diesel(sql_type = Timestamptz)]
    accepted_at: arkret_canonical::Timestamp,
}
impl TryFrom<RecoveryPolicyRow> for RecoveryPolicyRecord {
    type Error = PersistenceError;

    fn try_from(row: RecoveryPolicyRow) -> Result<Self, Self::Error> {
        let version = u32::try_from(row.version).map_err(|_| {
            PersistenceError::Internal(format!(
                "recovery policy `{}` has invalid version {}",
                row.policy_id, row.version
            ))
        })?;
        let acceptance_basis = serde_json::from_value(row.acceptance_basis).map_err(|error| {
            PersistenceError::Internal(format!(
                "recovery policy `{}` has invalid acceptance_basis: {error}",
                row.policy_id
            ))
        })?;
        Ok(Self {
            policy_id: ids::format_typed_uuid("policy", &row.policy_id),
            account_id: arkret_wire::AccountId::new(row.principal_id, row.station_id),
            version,
            acceptance_basis,
            trust_domain: row.trust_domain,
            supersedes: row.supersedes.map(|u| ids::format_typed_uuid("policy", &u)),
            expires_at: row.expires_at,
            issued_at: row.issued_at,
            raw_payload: row.raw_payload,
            accepted_at: row.accepted_at,
            verification_method: row.verification_method,
        })
    }
}
#[async_trait]
impl RecoveryPolicyStore for PgRecoveryPolicyStore {
    async fn get_by_policy_id(
        &self,
        policy_id: &str,
    ) -> PersistenceResult<Option<RecoveryPolicyRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT id AS policy_id, principal_id, station_id, version, acceptance_basis, trust_domain, supersedes, \
                    expires_at, issued_at, verification_method, raw_payload, accepted_at \
             FROM recovery_policies p JOIN policy_current_states c \
               ON c.policy_id=('ak:policy:' || p.id::text) \
              AND c.current_commit_id=(p.acceptance_basis #>> '{}') \
              AND c.value=p.raw_payload \
             WHERE p.id = $1",
        )
        .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(policy_id))
        .get_result::<RecoveryPolicyRow>(&mut conn)
        .await
        .optional().map_err(PersistenceError::database)?
        .map(RecoveryPolicyRecord::try_from)
        .transpose()
    }

    async fn get_active_for_account(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<RecoveryPolicyRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT id AS policy_id, principal_id, station_id, version, acceptance_basis, trust_domain, supersedes, \
                    expires_at, issued_at, verification_method, raw_payload, accepted_at \
             FROM recovery_policies p JOIN policy_current_states c \
               ON c.policy_id=('ak:policy:' || p.id::text) \
              AND c.current_commit_id=(p.acceptance_basis #>> '{}') \
              AND c.value=p.raw_payload \
             WHERE p.principal_id = $1 AND p.station_id = $2 \
             ORDER BY p.version DESC, p.accepted_at DESC LIMIT 1",
        )
        .bind::<Text, _>(&account_id.principal_id)
        .bind::<Text, _>(&account_id.station_id)
        .get_result::<RecoveryPolicyRow>(&mut conn)
        .await
        .optional().map_err(PersistenceError::database)?
        .map(RecoveryPolicyRecord::try_from)
        .transpose()
    }

    async fn list_for_account(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Vec<RecoveryPolicyRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "SELECT id AS policy_id, principal_id, station_id, version, acceptance_basis, trust_domain, supersedes, \
                    expires_at, issued_at, verification_method, raw_payload, accepted_at \
             FROM recovery_policies WHERE principal_id = $1 AND station_id = $2 \
             ORDER BY version DESC, accepted_at DESC",
        )
        .bind::<Text, _>(&account_id.principal_id)
        .bind::<Text, _>(&account_id.station_id)
        .get_results::<RecoveryPolicyRow>(&mut conn)
        .await.map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(RecoveryPolicyRecord::try_from)
            .collect()
    }

    async fn commit_publication(
        &self,
        write: coland_storage::RecoveryPolicyPublicationWrite,
    ) -> PersistenceResult<coland_storage::RecoveryPolicyPublicationOutcome> {
        write.commit.validate().map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "invalid recovery policy authority transaction: {error}"
            ))
        })?;
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            crate::pcr_recovery_policy_unit::commit_recovery_policy_unit_in_connection(
                conn, &write, false,
            )
            .await
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }
}
pub struct PgRecoverySessionStore {
    pub pool: PgPool,
}
#[derive(QueryableByName)]
struct RecoverySessionRow {
    #[diesel(sql_type = sql_types::Uuid)]
    recovery_session_id: Uuid,
    #[diesel(sql_type = Text)]
    request_id: String,
    #[diesel(sql_type = Text)]
    create_intent_digest: String,
    #[diesel(sql_type = Text)]
    session_grant_issuer_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    session_grant_id: String,
    #[diesel(sql_type = Text)]
    session_grant_cnf_jkt: String,
    #[diesel(sql_type = Text)]
    principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    station_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    requesting_device_id: String,
    #[diesel(sql_type = Text)]
    requesting_device_public_key_did: String,
    #[diesel(sql_type = Text)]
    trust_domain: String,
    #[diesel(sql_type = sql_types::Uuid)]
    policy_id: Uuid,
    #[diesel(sql_type = Integer)]
    policy_version: i32,
    #[diesel(sql_type = Text)]
    identity_model: String,
    #[diesel(sql_type = sql_types::BigInt)]
    current_device_generation: i64,
    #[diesel(sql_type = Jsonb)]
    accepted_stream_head: Value,
    #[diesel(sql_type = Jsonb)]
    policy_payload: Value,
    #[diesel(sql_type = Jsonb)]
    authority_context: Value,
    #[diesel(sql_type = Jsonb)]
    publication_authority_context: Value,
    #[diesel(sql_type = Text)]
    publication_authority_context_digest: String,
    #[diesel(sql_type = Text)]
    challenge: String,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    proof_payload: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    create_response: Option<Value>,
    #[diesel(sql_type = Jsonb)]
    proof_failures: Value,
    #[diesel(sql_type = Nullable<sql_types::Uuid>)]
    transaction_id: Option<Uuid>,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    updated_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}
impl TryFrom<RecoverySessionRow> for RecoverySessionRecord {
    type Error = PersistenceError;

    fn try_from(row: RecoverySessionRow) -> Result<Self, Self::Error> {
        let policy_version = u32::try_from(row.policy_version).map_err(|_| {
            PersistenceError::Internal(format!(
                "recovery session `{}` has invalid policy_version {}",
                row.recovery_session_id, row.policy_version
            ))
        })?;
        let identity_model =
            serde_json::from_value(Value::String(row.identity_model)).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session `{}` has invalid identity_model: {error}",
                    row.recovery_session_id
                ))
            })?;
        let current_device_generation = u64::try_from(row.current_device_generation)
            .ok()
            .filter(|generation| *generation > 0)
            .ok_or_else(|| {
                PersistenceError::Internal(format!(
                    "recovery session `{}` has no positive current_device_generation",
                    row.recovery_session_id
                ))
            })?;
        let accepted_stream_head =
            serde_json::from_value(row.accepted_stream_head).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session `{}` has invalid accepted_stream_head: {error}",
                    row.recovery_session_id
                ))
            })?;
        let authority_context = serde_json::from_value(row.authority_context).map_err(|error| {
            PersistenceError::Internal(format!(
                "recovery session `{}` has invalid authority_context: {error}",
                row.recovery_session_id
            ))
        })?;
        let publication_authority_context =
            serde_json::from_value(row.publication_authority_context).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session `{}` has invalid publication_authority_context: {error}",
                    row.recovery_session_id
                ))
            })?;
        let publication_authority_context_digest = arkret_identifiers::Hash::new(
            row.publication_authority_context_digest,
        )
        .map_err(|error| {
            PersistenceError::Internal(format!(
                "recovery session `{}` has invalid publication_authority_context_digest: {error}",
                row.recovery_session_id
            ))
        })?;
        let actual_context_digest = arkret_canonical::canonical_sha256(
            &publication_authority_context,
        )
        .map_err(|error| {
            PersistenceError::Internal(format!(
                "recovery session `{}` publication authority context is not canonical: {error}",
                row.recovery_session_id
            ))
        })?;
        if actual_context_digest != publication_authority_context_digest.as_str() {
            return Err(PersistenceError::Internal(format!(
                "recovery session `{}` publication authority context digest mismatch",
                row.recovery_session_id
            )));
        }
        let state = serde_json::from_value(Value::String(row.state)).map_err(|error| {
            PersistenceError::Internal(format!(
                "recovery session `{}` has invalid state: {error}",
                row.recovery_session_id
            ))
        })?;
        Ok(Self {
            request_id: row.request_id,
            create_intent_digest: row.create_intent_digest,
            recovery_session_id: ids::format_typed_uuid(
                "recovery_session",
                &row.recovery_session_id,
            ),
            session_grant_ref: arkret_wire::SessionGrantRef {
                issuer_id: row.session_grant_issuer_id,
                id: arkret_wire::SessionGrantId::new(row.session_grant_id)
                    .map_err(|e| PersistenceError::Internal(e.to_string()))?,
            },
            session_grant_cnf_jkt: row.session_grant_cnf_jkt,
            principal_id: row.principal_id,
            station_id: row.station_id,
            requesting_device_id: row.requesting_device_id,
            requesting_device_public_key_did: row.requesting_device_public_key_did,
            trust_domain: row.trust_domain,
            policy_id: ids::format_typed_uuid("policy", &row.policy_id),
            policy_version,
            identity_model,
            current_device_generation,
            accepted_stream_head,
            policy_payload: row.policy_payload,
            authority_context,
            publication_authority_context,
            publication_authority_context_digest,
            challenge: row.challenge,
            state,
            proof_payload: row.proof_payload,
            create_response: row.create_response,
            proof_failures: serde_json::from_value(row.proof_failures)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            transaction_id: row
                .transaction_id
                .map(|id| ids::format_typed_uuid("transaction", &id)),
            created_at: row.created_at,
            updated_at: row.updated_at,
            expires_at: row.expires_at,
        })
    }
}
const RECOVERY_SESSION_COLUMNS: &str = "id AS recovery_session_id, request_id, create_intent_digest, session_grant_issuer_id, session_grant_id, session_grant_cnf_jkt, principal_id, station_id, requesting_device_id, requesting_device_public_key_did, \
     trust_domain, policy_id, policy_version, identity_model, \
     current_device_generation, accepted_stream_head, \
     policy_payload, authority_context, publication_authority_context, publication_authority_context_digest, \
     challenge, state, proof_payload, create_response, proof_failures, transaction_id, created_at, updated_at, expires_at";

/// Snake_case wire name of the canonical SDK `SessionState`, matching the
/// `identity_model` text-column encoding above.
fn session_state_label(state: RecoverySessionLifecycle) -> &'static str {
    match state {
        RecoverySessionLifecycle::Pending => "pending",
        RecoverySessionLifecycle::Verified => "verified",
        RecoverySessionLifecycle::Completed => "completed",
        RecoverySessionLifecycle::Rejected => "rejected",
        RecoverySessionLifecycle::Expired => "expired",
    }
}
#[async_trait]
impl RecoverySessionStore for PgRecoverySessionStore {
    async fn get(
        &self,
        recovery_session_id: &str,
    ) -> PersistenceResult<Option<RecoverySessionRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(format!(
            "SELECT {RECOVERY_SESSION_COLUMNS} FROM recovery_sessions \
             WHERE id = $1"
        ))
        .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(recovery_session_id))
        .get_result::<RecoverySessionRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(RecoverySessionRecord::try_from)
        .transpose()
    }

    async fn get_by_grant_id(
        &self,
        session_grant_ref: &arkret_wire::SessionGrantRef,
    ) -> PersistenceResult<Option<RecoverySessionRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(format!(
            "SELECT {RECOVERY_SESSION_COLUMNS} FROM recovery_sessions \
             WHERE session_grant_issuer_id = $1 AND session_grant_id = $2 ORDER BY created_at DESC LIMIT 1"
        ))
        .bind::<Text, _>(session_grant_ref.issuer_id.as_str())
        .bind::<Text, _>(session_grant_ref.id.as_str())
        .get_result::<RecoverySessionRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(RecoverySessionRecord::try_from)
        .transpose()
    }

    async fn get_by_grant_request(
        &self,
        session_grant_ref: &arkret_wire::SessionGrantRef,
        request_id: &str,
    ) -> PersistenceResult<Option<RecoverySessionRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(format!(
            "SELECT {RECOVERY_SESSION_COLUMNS} FROM recovery_sessions \
             WHERE session_grant_issuer_id = $1 AND session_grant_id = $2 AND request_id = $3 LIMIT 1"
        ))
        .bind::<Text, _>(session_grant_ref.issuer_id.as_str())
        .bind::<Text, _>(session_grant_ref.id.as_str())
        .bind::<Text, _>(request_id)
        .get_result::<RecoverySessionRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(RecoverySessionRecord::try_from)
        .transpose()
    }

    async fn insert(&self, record: RecoverySessionRecord) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            crate::key_backup_unlock::validate_recovery_unlock_policy(
                conn,
                &recovery_policy_session_value(&record),
                arkret_canonical::Timestamp::now(),
            )
            .await?;
            insert_new_session(conn, &record).await?;
            Ok(())
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn save_verified_with_unlock_manifest(
        &self,
        record: RecoverySessionRecord,
        manifest: Value,
    ) -> PersistenceResult<()> {
        if record.state != RecoverySessionLifecycle::Verified {
            return Err(PersistenceError::Conflict(
                "unlock manifest requires verified transition".to_owned(),
            ));
        }
        let mut total = 0u64;
        let mut entries = Vec::new();
        let snapshot = manifest.clone();
        for backup in manifest
            .get("backups")
            .and_then(Value::as_array)
            .ok_or_else(|| PersistenceError::Conflict("unlock manifest incomplete".to_owned()))?
            .iter()
            .cloned()
        {
            let (digest, charge) = crate::key_backup_unlock::object_charge(&backup)?;
            total = total.checked_add(charge as u64).ok_or_else(|| {
                PersistenceError::Conflict("recovery unlock budget overflow".to_owned())
            })?;
            entries.push((backup, digest, charge));
        }
        // One of four dedicated slots: 1 request/s and 4 MiB/s per slot.
        // Even serialized delivery and a rolling minute quota fit this bound.
        let delivery_ms = recovery_delivery_ms(entries.len(), total)?;
        let rate = 60_i64;
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,crate::PgTransactionError,_>(async move |conn| {
            #[derive(QueryableByName)]
            struct SnapshotRevision { #[diesel(sql_type=sql_types::BigInt)] revision:i64 }
            // Shared unlock checks run before the final creation CAS. A policy
            // rotation or key expiry can already surface here, before any write.
            let inline = record.proof_payload.as_ref().and_then(|value| value.get("inline_proof"));
            let creation_error = |error| match error {
                crate::PgTransactionError::Storage(PersistenceError::Conflict(_)) if inline.is_some() =>
                    crate::PgTransactionError::Storage(inline_mismatch()),
                other => other,
            };
            crate::key_backup_unlock::validate_active_basis(conn,&snapshot).await.map_err(creation_error)?;
            crate::key_backup_unlock::validate_recovery_unlock_policy(
                conn,&recovery_policy_session_value(&record),arkret_canonical::Timestamp::now(),
            ).await.map_err(creation_error)?;
            let realm=snapshot["realm_id"].as_str().ok_or_else(||PersistenceError::Conflict("manifest Realm missing".to_owned()))?;
            // The same Realm advisory lock is held by authority-commit append; the table
            // lock also excludes backup insert/delete phantoms while the frozen manifest commits.
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))").bind::<Text,_>(realm).execute(&mut *conn).await.map_err(PersistenceError::database)?;
            sql_query("LOCK TABLE key_backups IN SHARE MODE").execute(&mut *conn).await.map_err(PersistenceError::database)?;
            let revision=sql_query("SELECT COALESCE((SELECT revision FROM key_backup_list_revisions WHERE actor_id=$1),0)::bigint AS revision")
                .bind::<Text,_>(snapshot["actor_id"].as_str().ok_or_else(||PersistenceError::Conflict("manifest actor missing".to_owned()))?).get_result::<SnapshotRevision>(&mut *conn).await.map_err(PersistenceError::database)?.revision;
            if Some(revision)!=snapshot["revision"].as_i64(){return Err(PersistenceError::Conflict("backup manifest changed before verification".to_owned()).into());}
            // Serialize allocation across Accounts. Reservations expire with the
            // original grant, including when delivery finishes early.
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended('recovery-delivery-capacity',0))")
                .execute(&mut *conn).await?;
            #[derive(QueryableByName)]
            struct Occupancy { #[diesel(sql_type=sql_types::BigInt)] occupied:i64 }
            let verified_at = arkret_canonical::Timestamp::now();
            let occupied = sql_query("SELECT count(*) AS occupied FROM key_backup_unlock_authorities WHERE kind='recovery_session' AND expires_at>$1 AND EXISTS (SELECT 1 FROM key_backup_unlock_entries e WHERE e.authority_id=key_backup_unlock_authorities.authority_id)")
                .bind::<Timestamptz,_>(verified_at).get_result::<Occupancy>(&mut *conn).await?.occupied;
            if (!entries.is_empty() && occupied >= 4) || !delivery_fits(record.expires_at - verified_at, delivery_ms) {
                return Err(PersistenceError::Conflict("insufficient guaranteed recovery delivery capacity".into()).into());
            }
            if let Some(inline) = inline {
                validate_inline_creation_cut(conn,&record,inline,realm,verified_at).await?;
                insert_new_session(conn,&record).await?;
            } else {
            let updated=sql_query("UPDATE recovery_sessions SET state='verified',proof_payload=$2,updated_at=$3 WHERE id=$1 AND principal_id=$4 AND station_id=$5 AND state='pending' AND expires_at>$3")
                .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(&record.recovery_session_id))
                .bind::<Nullable<Jsonb>,_>(record.proof_payload.as_ref()).bind::<Timestamptz,_>(record.updated_at)
                .bind::<Text,_>(record.principal_id.as_str()).bind::<Text,_>(record.station_id.as_str())
                .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            if updated!=1 {return Err(PersistenceError::Conflict("recovery session verification raced or expired".to_owned()).into());}
            }
            let account=arkret_wire::AccountId::new(record.principal_id.clone(),record.station_id.clone());
            let canonical_account=arkret_canonical::canonical_json_string(&account).map_err(PersistenceError::database)?;
            let challenge=serde_json::json!({"account_id":account,"requesting_device_id":record.requesting_device_id,"challenge":record.challenge,"recovery_session_id":record.recovery_session_id});
            sql_query("INSERT INTO key_backup_unlock_authorities(authority_id,identity_key,account_id,device_id,kind,challenge,expires_at,remaining_bytes,verified_at,rate_per_minute) VALUES($1,$1,$2,$3,'recovery_session',$4,$5,$6::numeric,$7,$8)")
                .bind::<Text,_>(&record.recovery_session_id).bind::<Text,_>(&canonical_account).bind::<Text,_>(&record.requesting_device_id)
                .bind::<Jsonb,_>(&challenge).bind::<Timestamptz,_>(record.expires_at).bind::<Text,_>(total.to_string())
                .bind::<Timestamptz,_>(verified_at).bind::<sql_types::BigInt,_>(rate)
                .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            for (backup,digest,charge) in entries {
                let backup_id=backup["backup_id"].as_str().ok_or_else(||PersistenceError::Conflict("backup id missing".to_owned()))?;
                let current=sql_query("SELECT payload FROM key_backups WHERE id=$1 FOR SHARE")
                    .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(backup_id)).get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?.payload;
                if current!=backup || backup["actor_id"]["account_id"]!=serde_json::to_value(&account).map_err(PersistenceError::database)? {
                    return Err(PersistenceError::Conflict("backup manifest changed before verification".to_owned()).into());
                }
                sql_query("INSERT INTO key_backup_unlock_entries(authority_id,backup_id,object_digest,charge) VALUES($1,$2,$3,$4)")
                    .bind::<Text,_>(&record.recovery_session_id).bind::<Text,_>(backup_id).bind::<Text,_>(&digest).bind::<sql_types::BigInt,_>(charge)
                    .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            }
            if !delivery_fits(record.expires_at - arkret_canonical::Timestamp::now(), delivery_ms) {
                return Err(PersistenceError::Conflict("recovery delivery window elapsed during verification".into()).into());
            }
            Ok(())
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }

    async fn update(&self, record: RecoverySessionRecord) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,crate::PgTransactionError,_>(async |conn| {
        let account=arkret_wire::AccountId::new(record.principal_id.clone(),record.station_id.clone());
        crate::pcr_private_authority::require_active_account_owner(conn,&account).await?;
        let result:PersistenceResult<()> = async {
        // Only a pending session can consume a new attempt. Compare the full
        // previous journal to avoid losing a concurrent failure or counting it twice.
        let affected = match record.state {
            RecoverySessionLifecycle::Pending | RecoverySessionLifecycle::Rejected => {
                sql_query("UPDATE recovery_sessions SET proof_failures=$2, state=$3, updated_at=$4
                    WHERE id=$1 AND state='pending' AND expires_at>clock_timestamp()
                    AND principal_id=$5 AND station_id=$6 AND $2::jsonb @> proof_failures
                    AND (SELECT count(*) FROM jsonb_object_keys($2::jsonb)) =
                        (SELECT count(*) FROM jsonb_object_keys(proof_failures)) + 1")
                    .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(&record.recovery_session_id))
                    .bind::<Jsonb,_>(serde_json::to_value(&record.proof_failures)
                        .map_err(|e| PersistenceError::Internal(e.to_string()))?)
                    .bind::<Text,_>(session_state_label(record.state))
                    .bind::<Timestamptz,_>(record.updated_at)
                    .bind::<Text,_>(account.principal_id.as_str())
                    .bind::<Text,_>(account.station_id.as_str())
                    .execute(&mut *conn).await.map_err(PersistenceError::database)?
            }
            RecoverySessionLifecycle::Expired => sql_query(
                "UPDATE recovery_sessions SET state='expired',updated_at=$2
                 WHERE id=$1 AND state IN ('pending','verified') AND expires_at<=$2
                 AND principal_id=$3 AND station_id=$4")
                .bind::<sql_types::Uuid,_>(ids::typed_uuid_part_expect_internal(&record.recovery_session_id))
                .bind::<Timestamptz,_>(record.updated_at)
                .bind::<Text,_>(account.principal_id.as_str())
                .bind::<Text,_>(account.station_id.as_str())
                .execute(&mut *conn).await.map_err(PersistenceError::database)?,
            _ => return Err(PersistenceError::Conflict("invalid recovery session update".into())),
        };
        if affected == 0 {
            return Err(PersistenceError::NotFound(format!(
                "recovery_session_id `{}` not found",
                record.recovery_session_id
            )));
        }
        Ok(())
        }.await;
        Ok(result?)
        }).await.map_err(crate::PgTransactionError::into_persistence)
    }
}

fn inline_mismatch() -> PersistenceError {
    PersistenceError::Conflict("recovery_policy_mismatch".into())
}

/// Rebuild after the Account, recovery policy and PCR stream are locked, before
/// inserting the session (the unique nonce reservation) or delivery manifest.
async fn validate_inline_creation_cut(
    conn: &mut crate::AsyncPgConnection,
    record: &RecoverySessionRecord,
    inline: &Value,
    realm: &str,
    verified_at: arkret_canonical::Timestamp,
) -> Result<(), crate::PgTransactionError> {
    let proof: arkret_models_crypto::InlineRecoveryProof =
        serde_json::from_value(inline.clone()).map_err(PersistenceError::database)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::InlineRecovery.accepts_window(
        proof.created_at,
        proof.expires_at,
        verified_at,
    ) || record.expires_at <= verified_at
        || record.authority_context.realm_id.as_str() != realm
    {
        return Err(inline_mismatch().into());
    }
    #[derive(QueryableByName)]
    struct Head {
        #[diesel(sql_type=Text)]
        commit_id: String,
    }
    let head=sql_query("SELECT commit_id FROM stream_commits WHERE stream_ref=$1 ORDER BY stream_position DESC LIMIT 1")
                    .bind::<Jsonb,_>(serde_json::to_value(&record.accepted_stream_head.stream_ref).map_err(PersistenceError::database)?)
                    .get_result::<Head>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if head.is_none_or(|head| head.commit_id != record.accepted_stream_head.commit_id.as_str()) {
        return Err(inline_mismatch().into());
    }
    #[derive(QueryableByName)]
    struct Generation {
        #[diesel(sql_type=Jsonb)]
        value: Value,
    }
    let generation = sql_query(
        "SELECT value FROM pcr_device_generation_current_states WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(realm)
    .get_result::<Generation>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if generation.and_then(|row| row.value["current_device_generation"].as_u64())
        != Some(record.current_device_generation)
        || Some(proof.device_generation) != record.current_device_generation.checked_add(1)
        || proof.publication_authority_context_digest != record.publication_authority_context_digest
        || record.policy_payload["cooldown_ms"].as_u64().unwrap_or(0) != 0
    {
        return Err(inline_mismatch().into());
    }

    let policy: arkret_models_crypto::RecoveryPolicy =
        serde_json::from_value(record.policy_payload.clone())
            .map_err(PersistenceError::database)?;
    let mut roots = Vec::new();
    let mut devices = std::collections::BTreeMap::new();
    if policy.methods.iter().any(|m| {
        matches!(
            m,
            arkret_models_crypto::RecoveryMethod::DidRoot
                | arkret_models_crypto::RecoveryMethod::DeviceQuorum { .. }
        )
    }) {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind::<Text, _>(record.principal_id.as_str())
            .execute(&mut *conn)
            .await?;
        #[derive(QueryableByName)]
        struct Principal {
            #[diesel(sql_type=Text)]
            did: String,
            #[diesel(sql_type=Text)]
            method_head: String,
        }
        let principal=sql_query("SELECT projection->>'did' AS did,projection->>'method_history_head' AS method_head FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2 AND pcr_realm_id=$3 FOR SHARE")
            .bind::<Text,_>(record.principal_id.as_str()).bind::<Text,_>(record.station_id.as_str()).bind::<Text,_>(realm)
            .get_result::<Principal>(&mut *conn).await.optional()?.ok_or_else(inline_mismatch)?;
        for method in &policy.methods {
            match method {
                arkret_models_crypto::RecoveryMethod::DidRoot => {
                    // The pinned DID history was verified at ingress against this exact
                    // method head. Never substitute keys from an unverified resolver.
                    let head=sql_query("SELECT id AS commit_id FROM webvh_log_events WHERE split_part(did,':',3)=split_part($1,':',3) ORDER BY sequence DESC LIMIT 1")
                        .bind::<Text,_>(&principal.did).get_result::<Head>(&mut *conn).await.optional()?;
                    if head.is_none_or(|h| h.commit_id != principal.method_head) {
                        return Err(inline_mismatch().into());
                    }
                    roots.extend(
                        record
                            .publication_authority_context
                            .authority_set_policy
                            .authorization_rules
                            .iter()
                            .filter(|r| r.rule_key == "did_root")
                            .flat_map(|r| {
                                r.issuers
                                    .iter()
                                    .map(|issuer| issuer.verification_method.clone())
                            }),
                    );
                }
                arkret_models_crypto::RecoveryMethod::DeviceQuorum { member_ids, .. } => {
                    for id in member_ids {
                        let status=crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(conn,&policy.account_id,id,verified_at).await?;
                        if status.is_some_and(|s| {
                            matches!(
                                s.admission(),
                                arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
                            )
                        }) {
                            let vm = arkret_wire::DidUrl::new(format!("{}#{id}", principal.did))
                                .map_err(PersistenceError::database)?;
                            devices.insert(id.clone(), vm);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let basis = &record.publication_authority_context.authority_commit_id;
    let recomputed = arkret_models_crypto::PublicationAuthorityContext::at_recovery_cut(
        &policy,
        basis,
        &record.authority_context.realm_id,
        verified_at,
        &roots,
        &devices,
    )
    .map_err(PersistenceError::database)?
    .ok_or_else(inline_mismatch)?;
    if recomputed != record.publication_authority_context
        || recomputed
            .checked_recovery_digest(basis)
            .map_err(PersistenceError::database)?
            != proof.publication_authority_context_digest
    {
        return Err(inline_mismatch().into());
    }
    Ok(())
}

async fn insert_new_session(
    conn: &mut crate::AsyncPgConnection,
    record: &RecoverySessionRecord,
) -> Result<(), crate::PgTransactionError> {
    #[derive(QueryableByName)]
    struct PolicyVersion {
        #[diesel(sql_type=Integer)]
        version: i32,
    }
    let head=sql_query("SELECT version FROM recovery_policies WHERE principal_id=$1 AND station_id=$2 ORDER BY version DESC LIMIT 1")
            .bind::<Text,_>(&record.principal_id).bind::<Text,_>(&record.station_id)
            .get_result::<PolicyVersion>(&mut *conn).await.map_err(PersistenceError::database)?;
    if i64::from(head.version) != i64::from(record.policy_version) {
        return Err(inline_mismatch().into());
    }
    let inserted=sql_query(
            "INSERT INTO recovery_sessions \
             (id, request_id, create_intent_digest, session_grant_issuer_id, session_grant_id, session_grant_cnf_jkt, principal_id, station_id, requesting_device_id, requesting_device_public_key_did, trust_domain, policy_id, \
              policy_version, identity_model, current_device_generation, \
              accepted_stream_head, policy_payload, \
              authority_context, publication_authority_context, publication_authority_context_digest, challenge, \
              state, proof_payload, transaction_id, created_at, updated_at, expires_at, create_response) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28) ON CONFLICT DO NOTHING",
        )
        .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(
            &record.recovery_session_id,
        ))
        .bind::<Text, _>(&record.request_id)
        .bind::<Text, _>(&record.create_intent_digest)
        .bind::<Text, _>(record.session_grant_ref.issuer_id.as_str())
        .bind::<Text, _>(record.session_grant_ref.id.as_str())
        .bind::<Text, _>(&record.session_grant_cnf_jkt)
        .bind::<Text, _>(&record.principal_id)
        .bind::<Text, _>(&record.station_id)
        .bind::<Text, _>(&record.requesting_device_id)
        .bind::<Text, _>(&record.requesting_device_public_key_did)
        .bind::<Text, _>(&record.trust_domain)
        .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(&record.policy_id))
        .bind::<Integer, _>(record.policy_version as i32)
        .bind::<Text, _>(match record.identity_model {
            arkret_models_crypto::RecoveryIdentityModel::PcrPolicy => "pcr_policy",
        })
        .bind::<Nullable<sql_types::BigInt>, _>(Some(i64::try_from(
            record.current_device_generation,
        )
        .map_err(|_| {
            PersistenceError::Internal(
                "recovery session current_device_generation exceeds PostgreSQL bigint"
                    .to_owned(),
            )
        })?))
        .bind::<Nullable<Jsonb>, _>(Some(
            serde_json::to_value(&record.accepted_stream_head).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session accepted_stream_head encode failed: {error}"
                ))
            })?,
        ))
        .bind::<Jsonb, _>(&record.policy_payload)
        .bind::<Jsonb, _>(
            serde_json::to_value(&record.authority_context).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session authority_context encode failed: {error}"
                ))
            })?,
        )
        .bind::<Jsonb, _>(
            serde_json::to_value(&record.publication_authority_context).map_err(|error| {
                PersistenceError::Internal(format!(
                    "recovery session publication_authority_context encode failed: {error}"
                ))
            })?,
        )
        .bind::<Text, _>(record.publication_authority_context_digest.as_str())
        .bind::<Text, _>(&record.challenge)
        .bind::<Text, _>(session_state_label(record.state))
        .bind::<Nullable<Jsonb>, _>(record.proof_payload.as_ref())
        .bind::<Nullable<sql_types::Uuid>, _>(
            record
                .transaction_id
                .as_deref()
                .map(ids::typed_uuid_part_expect_internal),
        )
        .bind::<Timestamptz, _>(record.created_at)
        .bind::<Timestamptz, _>(record.updated_at)
        .bind::<Timestamptz, _>(record.expires_at)
        .bind::<Nullable<Jsonb>, _>(record.create_response.as_ref())
        .execute(&mut *conn)
        .await.map_err(PersistenceError::database)?;

    if inserted != 1 {
        return Err(PersistenceError::Conflict("recovery_session_already_exists".into()).into());
    }
    Ok(())
}

fn recovery_policy_session_value(record: &RecoverySessionRecord) -> Value {
    serde_json::json!({
        "principal_id": record.principal_id,
        "station_id": record.station_id,
        "policy_payload": record.policy_payload,
        "state": session_state_label(record.state),
        "proof_payload": record.proof_payload,
    })
}

/// Lock policy authority before the session row, shared by every recovery consumer.
pub(crate) async fn load_session_in_connection(
    conn: &mut crate::AsyncPgConnection,
    session_id: &str,
) -> PersistenceResult<Option<RecoverySessionRecord>> {
    sql_query(format!(
        "SELECT {RECOVERY_SESSION_COLUMNS} FROM recovery_sessions WHERE id=$1"
    ))
    .bind::<sql_types::Uuid, _>(ids::typed_uuid_part_expect_internal(session_id))
    .get_result::<RecoverySessionRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(RecoverySessionRecord::try_from)
    .transpose()
}

pub(crate) async fn lock_recovery_session_authority(
    conn: &mut crate::AsyncPgConnection,
    session_id: &str,
) -> Result<Value, crate::PgTransactionError> {
    let id = ids::parse_typed_uuid(session_id, "recovery_session").ok_or_else(|| {
        PersistenceError::SchemaViolation("invalid recovery session id".to_owned())
    })?;
    let before = sql_query("SELECT to_jsonb(s) AS payload FROM recovery_sessions s WHERE id=$1")
        .bind::<sql_types::Uuid, _>(id)
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("recovery session missing".to_owned()))?
        .payload;
    crate::key_backup_unlock::validate_recovery_unlock_policy(
        conn,
        &before,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    #[derive(diesel::QueryableByName)]
    struct LockedSession {
        #[diesel(sql_type = sql_types::Jsonb)]
        payload: Value,
        #[diesel(sql_type = sql_types::Timestamptz)]
        expires_at: arkret_canonical::Timestamp,
    }
    let locked = sql_query("SELECT to_jsonb(s) AS payload, expires_at FROM recovery_sessions s WHERE id=$1 AND state='verified' FOR UPDATE")
        .bind::<sql_types::Uuid,_>(id).get_result::<LockedSession>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("recovery session no longer verified or current".to_owned()))?;
    if arkret_canonical::Timestamp::now() >= locked.expires_at {
        return Err(PersistenceError::Conflict(
            "recovery session expired while waiting for lock".into(),
        )
        .into());
    }
    let locked = locked.payload;
    if locked["principal_id"] != before["principal_id"]
        || locked["station_id"] != before["station_id"]
        || locked["policy_payload"] != before["policy_payload"]
        || locked["proof_payload"] != before["proof_payload"]
    {
        return Err(
            PersistenceError::Conflict("recovery session authority changed".to_owned()).into(),
        );
    }
    Ok(locked)
}

fn recovery_delivery_ms(count: usize, bytes: u64) -> PersistenceResult<i64> {
    i64::try_from(count)
        .ok()
        .and_then(|n| n.checked_add(bytes.div_ceil(4 * 1024 * 1024) as i64))
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or_else(|| PersistenceError::Conflict("recovery delivery duration overflow".into()))
}

fn delivery_fits(remaining: jiff::SignedDuration, delivery_ms: i64) -> bool {
    remaining.as_millis()
        > i128::from(delivery_ms.saturating_add(coland_storage::RECOVERY_COMPLETION_RESERVE_MS))
}

#[test]
fn recovery_delivery_budget_is_strict_and_charges_bytes_and_requests() {
    let reserve = coland_storage::RECOVERY_COMPLETION_RESERVE_MS;
    assert_eq!(recovery_delivery_ms(0, 0).unwrap(), 0);
    assert!(!delivery_fits(
        jiff::SignedDuration::from_millis(reserve),
        0
    ));
    let duration = recovery_delivery_ms(2, 4 * 1024 * 1024).unwrap();
    assert_eq!(duration, 3000);
    assert!(delivery_fits(
        jiff::SignedDuration::from_millis(reserve + duration + 1),
        duration
    ));
    assert!(!delivery_fits(
        jiff::SignedDuration::from_millis(reserve + duration),
        duration
    ));
    assert!(recovery_delivery_ms(2, 4 * 1024 * 1024 + 1).unwrap() > duration);
}

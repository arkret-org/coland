use diesel_async::AsyncConnection;

use super::{
    BigInt, Binary, Bool, Jsonb, MlsKeyPackageClaim, MlsKeyPackageClaimTarget, MlsKeyPackageRow,
    MlsKeyPackageStore, Nullable, OptionalExtension, PeerClaimTerminalTransition,
    PeerKeyPackageClaimAttempt, PeerKeyPackageClaimAttemptResult, PeerKeyPackageClaimLedgerRecord,
    PeerKeyPackageClaimLedgerWriteResult, PersistenceError, PersistenceResult, PgPool,
    PgTransactionError, QueryableByName, RunQueryDsl, Text, Value, apply_key_package_claim,
    async_trait, ids, json_string_array, pg_conn, sql_query,
};

/// Encode a key package's trust-binding Event reference for storage.
///
/// These columns hold the same 33-octet token `canonical_events.id` does, so a
/// malformed wire id is rejected here rather than stored and found on read.
fn parse_authorize_event_id(event_id: Option<&str>) -> PersistenceResult<Option<Vec<u8>>> {
    event_id
        .map(|value| {
            ids::event_token_part_or_schema_violation(value, "event").map(|token| token.to_vec())
        })
        .transpose()
}

fn format_authorize_event_id(token: &[u8]) -> String {
    ids::format_event_id(
        &<[u8; ids::EVENT_ID_BYTES]>::try_from(token)
            .expect("mls_key_packages authorize Event id is a 33-octet Event id"),
    )
}
pub(super) async fn key_package_for_delivery(
    conn: &mut diesel_async::AsyncPgConnection,
    reference: &str,
) -> PersistenceResult<Option<MlsKeyPackageRow>> {
    sql_query(
        "SELECT id,keypackage_ref,keypackage_digest,owner_actor_id,effective_scope,actor_id,device_id,endpoint_verification_method, \
         key_package_bytes,capabilities,capabilities_digest,last_resort,last_resort_realm_id,lifetime_not_before,lifetime_not_after, \
         claimed_by_mls_group_id,device_authorize_event_id,agent_key_authorize_event_id,claimed_at,claim_expires_at_unix_ms,consumed_at,created_at \
         FROM mls_key_packages WHERE keypackage_ref=$1 FOR SHARE NOWAIT",
    )
    .bind::<Text,_>(reference).get_result::<MlsKeyPackagePgRow>(conn).await.optional()
    .map_err(PersistenceError::database)?.map(validated_keypackage_row).transpose()
}

// Serialize native authority before the row lock, using the same lock order
// as publication and MLS admission. Recheck the immutable row after the CAS.
async fn claim_candidate(
    conn: &mut diesel_async::AsyncPgConnection,
    id: &str,
    group: &str,
    deadline: Option<i64>,
    guard: Option<&coland_storage::AppletManagedDeviceScopeGuard>,
) -> PersistenceResult<Option<MlsKeyPackageRow>> {
    let candidate=sql_query("SELECT id,keypackage_ref,keypackage_digest,owner_actor_id,effective_scope,actor_id,device_id,endpoint_verification_method,key_package_bytes,capabilities,capabilities_digest,last_resort,last_resort_realm_id,lifetime_not_before,lifetime_not_after,claimed_by_mls_group_id,device_authorize_event_id,agent_key_authorize_event_id,claimed_at,claim_expires_at_unix_ms,consumed_at,created_at FROM mls_key_packages WHERE id=$1")
        .bind::<Text,_>(id).get_result::<MlsKeyPackagePgRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .map(validated_keypackage_row).transpose()?;
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    match (&candidate.effective_scope, guard) {
        (Some(scope), Some(guard)) => {
            if scope
                .canonical_mls_group_id()
                .map_err(PersistenceError::database)?
                .as_str()
                != group
            {
                return Ok(None);
            }
            let Some(expires_at) = deadline
                .and_then(|millis| arkret_canonical::Timestamp::from_millisecond(millis).ok())
            else {
                return Ok(None);
            };
            crate::boxed_future(|| {
                crate::mls_keypackage_publication::require_native(
                    conn, &candidate, guard, expires_at,
                )
            })
            .await?;
        }
        (None, None) => {}
        _ => return Ok(None),
    }
    Ok(Some(candidate))
}

pub struct PgMlsKeyPackageStore {
    pub pool: PgPool,
}
impl PgMlsKeyPackageStore {
    async fn put_guarded(
        &self,
        record: &MlsKeyPackageRow,
        native: Option<(
            &coland_storage::AppletManagedDeviceScopeGuard,
            arkret_canonical::Timestamp,
            &arkret_models_crypto::KeyPackagesUploadRequestBody,
        )>,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Self::insert_publication(conn, record, native).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn insert_publication(
        conn: &mut diesel_async::AsyncPgConnection,
        record: &MlsKeyPackageRow,
        native: Option<(
            &coland_storage::AppletManagedDeviceScopeGuard,
            arkret_canonical::Timestamp,
            &arkret_models_crypto::KeyPackagesUploadRequestBody,
        )>,
    ) -> Result<bool, PgTransactionError> {
        match (&record.device_id, &record.device_authorize_event_id, &record.agent_key_authorize_event_id) {
            (Some(_), Some(_), None) | (None, None, Some(_)) | (None, None, None) => {}
            _ => return Err(PersistenceError::SchemaViolation(
                "KeyPackage producer must bind one Account Device authorization or a non-device endpoint".into(),
            ).into()),
        }
        record.lifecycle().map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "invalid MLS KeyPackage lifecycle before insert: {error}"
            ))
        })?;
        crate::content_recovery_fence::require_unfenced(conn, &record.owner_actor_id).await?;
        if let Some((guard, expires_at, body)) = native {
            crate::mls_keypackage_publication::require_native_publication(
                conn, record, guard, expires_at, body,
            )
            .await?;
        } else if record.effective_scope.is_some() {
            return Err(PersistenceError::Conflict(
                "capability_denied: scoped Device publication requires its native guard".into(),
            )
            .into());
        }
        if native.is_none() {
            let account = record.owner_actor_id.as_account_id().ok_or_else(|| {
                PersistenceError::Conflict(
                    "Realm KeyPackage requires its native authority guard".into(),
                )
            })?;
            #[derive(QueryableByName)]
            struct Owner {
                #[diesel(sql_type=Text)]
                principal_id: String,
                #[diesel(sql_type=Text)]
                station_id: String,
            }
            let owner=sql_query("SELECT principal_id,station_id FROM accounts WHERE principal_id=$1 AND station_id=$2 FOR SHARE")
                .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
                .get_result::<Owner>(&mut *conn).await.optional()?.ok_or_else(||PersistenceError::Conflict("KeyPackage Account owner is unavailable".into()))?;
            if let Some(original_authorize) = &record.device_authorize_event_id {
                let device = record.device_id.as_deref().ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "Account Device KeyPackage omits device".into(),
                    )
                })?;
                let binding = crate::device_revocations::local_device_binding_in_transaction(
                    conn,
                    &record.actor_id,
                    device,
                )
                .await?
                .ok_or_else(|| PersistenceError::Conflict("device_unauthorized".into()))?;
                if binding.authorization_ref.event_id.as_str() != original_authorize
                    || owner.principal_id != binding.principal_id.as_str()
                    || owner.station_id != binding.station_id.as_str()
                {
                    return Err(PersistenceError::Conflict(
                        "KeyPackage Account differs from its original device authorization".into(),
                    )
                    .into());
                }
                crate::ensure_gate_allowed_in_transaction(conn, &binding).await?;
            }
        }
        let inserted = sql_query(
            "INSERT INTO mls_key_packages \
             (id, keypackage_ref, keypackage_digest, owner_actor_id, actor_id, device_id, endpoint_verification_method, key_package_bytes, \
              capabilities, capabilities_digest, last_resort, \
              last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
              claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
              claim_expires_at_unix_ms, consumed_at, created_at, effective_scope) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22) \
             ON CONFLICT DO NOTHING",
        )
        .bind::<Text, _>(&record.id)
        .bind::<Text, _>(&record.keypackage_ref)
        .bind::<Text, _>(&record.keypackage_digest)
        .bind::<Jsonb, _>(serde_json::json!(record.owner_actor_id))
        .bind::<Text, _>(&record.actor_id)
        .bind::<Nullable<Text>, _>(&record.device_id)
        .bind::<Nullable<Text>, _>(&record.endpoint_verification_method)
        .bind::<Binary, _>(&record.key_package_bytes)
        .bind::<Jsonb, _>(serde_json::json!(record.capabilities))
        .bind::<Text, _>(&record.capabilities_digest)
        .bind::<Bool, _>(record.last_resort)
        .bind::<Nullable<Text>, _>(&record.last_resort_realm_id)
        .bind::<BigInt, _>(record.lifetime_not_before)
        .bind::<BigInt, _>(record.lifetime_not_after)
        .bind::<Nullable<Text>, _>(&record.claimed_by_mls_group_id)
        .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
            record.device_authorize_event_id.as_deref(),
        )?)
        .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
            record.agent_key_authorize_event_id.as_deref(),
        )?)
        .bind::<Nullable<BigInt>, _>(record.claimed_at)
        .bind::<Nullable<BigInt>, _>(record.claim_expires_at_unix_ms)
        .bind::<Nullable<BigInt>, _>(record.consumed_at)
        .bind::<BigInt, _>(record.created_at)
        .bind::<Nullable<Jsonb>, _>(record.effective_scope.as_ref().map(serde_json::to_value).transpose().map_err(PersistenceError::database)?)
        .execute(&mut *conn)
        .await.map_err(PersistenceError::database)?;
        if inserted > 0 {
            crate::content_keypackage_history::retain(conn, record).await?;
        }
        Ok(inserted > 0)
    }
}
#[async_trait]
impl MlsKeyPackageStore for PgMlsKeyPackageStore {
    async fn retire_unused_for_account(
        &self,
        account: arkret_wire::AccountId,
    ) -> PersistenceResult<usize> {
        let owner = serde_json::to_value(arkret_wire::ActorId::account(account))
            .map_err(PersistenceError::database)?;
        // The Retire transition is timestamp-free. PostgreSQL rechecks the
        // predicate after waiting for a concurrent group claim or disposal.
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "UPDATE mls_key_packages SET claimed_by_mls_group_id = 'retired',
            claimed_at = NULL, claim_expires_at_unix_ms = NULL
            WHERE owner_actor_id = $1 AND NOT last_resort AND disposal_receipt IS NULL
            AND claimed_by_mls_group_id IS NULL AND consumed_at IS NULL",
        )
        .bind::<Jsonb, _>(owner)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)
    }

    async fn retain_outbound_claim_history(
        &self,
        outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> PersistenceResult<()> {
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
            outcome, history,
        )
        .map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let receipt = &outcome.claim_receipt;
            let original = sql_query(
                "UPDATE ordinary_keypackage_claim_sources
            SET claim_issuer_resolution=COALESCE(claim_issuer_resolution,$4)
            WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3
            RETURNING claim_issuer_resolution AS payload",
            )
            .bind::<Text, _>(receipt.source_id.as_str())
            .bind::<Text, _>(outcome.claim_receipt.claim_request_token.as_str())
            .bind::<Text, _>(receipt.request_digest.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(history).map_err(PersistenceError::database)?)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            let frozen =
                serde_json::from_value(original.payload).map_err(PersistenceError::database)?;
            arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
                outcome, &frozen,
            )
            .map_err(PersistenceError::database)?;
            crate::endpoint_authority::retain_claim_bundles(conn, outcome).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn keypackage_disposal(
        &self,
        request: coland_storage::KeyPackageDisposalRead<'_>,
    ) -> PersistenceResult<arkret_wire::KeyPackageDisposalResponseBody> {
        crate::mls_keypackage_disposal::read(&self.pool, request).await
    }
    async fn resumable_claim_batches(
        &self,
        after: (&str, &str),
    ) -> PersistenceResult<
        Vec<(
            arkret_models_crypto::KeyPackagesClaimResponseBody,
            Vec<arkret_wire::KeypackageClaimId>,
        )>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        let cut =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        sql_query("WITH due AS (
            SELECT source_id, claim_request_token FROM peer_keypackage_claims
            WHERE keypackage_id IS NOT NULL AND key_package_use='single_use'
              AND outcome IS NOT NULL AND state IN ('claimed','revoked','expired','consumed')
              AND claim_expires_at_unix_ms<=$3
              AND (finality_retry_at IS NULL OR finality_retry_at<=$4)
              AND (source_id,claim_request_token)>($1,$2)
            ORDER BY source_id,claim_request_token LIMIT 16 FOR UPDATE SKIP LOCKED
        ), reserved AS (
            UPDATE peer_keypackage_claims p SET
              finality_retry_at=$4::timestamptz+interval '1 minute'*(1<<p.finality_retry_exponent),
              finality_retry_exponent=least(5,p.finality_retry_exponent+1)
            FROM due WHERE (p.source_id,p.claim_request_token)=(due.source_id,due.claim_request_token)
            RETURNING p.*
        )
        SELECT jsonb_build_array(l.outcome,COALESCE((SELECT jsonb_agg(e->'claim_id') FROM jsonb_array_elements(l.outcome->'claims') e
            WHERE NOT EXISTS(SELECT 1 FROM keypackage_claim_welcome_bindings b WHERE b.claim_id=e->>'claim_id' AND b.source_id=l.source_id AND b.claim_request_token=l.claim_request_token)
              AND NOT EXISTS(SELECT 1 FROM mls_claim_entry_finalities f WHERE f.source_id=l.source_id AND f.claim_request_token=l.claim_request_token AND f.claim_id=e->>'claim_id')), '[]'::jsonb))
            AS payload FROM reserved l ORDER BY source_id,claim_request_token").bind::<Text,_>(after.0).bind::<Text,_>(after.1)
            .bind::<BigInt,_>(cut.as_millisecond()).bind::<diesel::sql_types::Timestamptz,_>(cut)
            .get_results::<crate::JsonPayloadRow>(&mut conn).await.map_err(PersistenceError::database)?.into_iter()
            .map(|r|serde_json::from_value(r.payload).map_err(PersistenceError::database)).collect()
    }
    async fn retain_claim_finality(
        &self,
        proof: &arkret_wire::MlsClaimFinalityProof,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        authority: &serde_json::Value,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        if !proof.is_timely_at(arkret_canonical::Timestamp::now()) {
            return Err(PersistenceError::Conflict(
                "invalid finality proof observation time".into(),
            ));
        }
        let original = &proof.claim_attestation;
        sql_query("INSERT INTO mls_claim_entry_finalities(source_id,claim_request_token,claim_id,proof,governance_resolution,authority_bundle)
            SELECT l.source_id,l.claim_request_token,$3,$4,$5,$6 FROM peer_keypackage_claims l CROSS JOIN LATERAL jsonb_array_elements(l.outcome->'claims') e
            WHERE l.source_id=$1 AND l.claim_request_token=$2 AND l.keypackage_id IS NOT NULL AND l.key_package_use='single_use'
            AND l.request_digest=$7 AND e->'claim_attestation'=$4->'claim_attestation' AND e->>'claim_id'=$3
            ON CONFLICT DO NOTHING")
            .bind::<Text,_>(original.source_station_id.as_str()).bind::<Text,_>(original.claim_request_token.as_str())
            .bind::<Text,_>(original.claim_id.as_str()).bind::<Jsonb,_>(serde_json::json!(proof)).bind::<Jsonb,_>(serde_json::json!(history))
            .bind::<Jsonb,_>(authority).bind::<Text,_>(original.request_digest.as_str()).execute(&mut conn).await.map_err(PersistenceError::database)?;
        Ok(())
    }

    async fn claim_finality(
        &self,
        original: &arkret_wire::KeyPackageClaimAttestation,
        governor: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        sign: &coland_storage::ClaimSigner,
    ) -> PersistenceResult<arkret_wire::MlsClaimFinalityResponseBody> {
        crate::mls_claim_finality::read(&self.pool, original, governor, method, sign).await
    }

    async fn freeze_claim_closure(
        &self,
        source: &str,
        request: &str,
        digest: &str,
        issuer: &arkret_wire::DidCoreId,
        sign: &coland_storage::ClaimClosureSigner<'_>,
    ) -> PersistenceResult<()> {
        crate::mls_claim_closure::freeze(&self.pool, source, request, digest, issuer, sign).await
    }

    async fn join_grant(
        &self,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::MlsJoinKeypackageGrant>> {
        let mut conn = pg_conn(&self.pool).await?;
        let row = sql_query(
            "SELECT join_grant AS payload FROM mls_join_winning_grants WHERE join_commit_id=$1",
        )
        .bind::<Text, _>(join.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|r| serde_json::from_value(r.payload).map_err(PersistenceError::database))
            .transpose()
    }

    async fn pending_submitted_join_grant(
        &self,
        realm_id: &arkret_wire::RealmId,
        target_account_id: &arkret_wire::AccountId,
        target_device_id: &arkret_wire::DeviceId,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::MlsJoinKeypackageGrant>> {
        let mut conn = pg_conn(&self.pool).await?;
        let account_json =
            serde_json::to_value(target_account_id).map_err(PersistenceError::database)?;
        let row = sql_query(
            "SELECT f.original_submission_json->'mls_join_keypackage_grant' AS payload \
             FROM authority_forward_attempts f \
             WHERE f.original_submission_json ? 'mls_join_keypackage_grant' \
               AND f.original_submission_json#>>'{mls_join_keypackage_grant,realm_id}'=$1 \
               AND f.original_submission_json#>'{mls_join_keypackage_grant,target,actor_id,account_id}'=$2 \
               AND f.original_submission_json#>>'{mls_join_keypackage_grant,target,endpoint,device_id}'=$3 \
               AND (f.terminal_outcome_json IS NULL \
                    OR (COALESCE(f.terminal_outcome_json->>'status','') <> 'rejected' \
                        AND f.terminal_outcome_json#>>'{commit,commit_id}'=$4)) \
             ORDER BY f.attempted_at DESC LIMIT 1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Jsonb, _>(account_json)
        .bind::<Text, _>(target_device_id.as_str())
        .bind::<Text, _>(join.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|r| serde_json::from_value(r.payload).map_err(PersistenceError::database))
            .transpose()
    }

    async fn ordinary_human_join_replication_state(
        &self,
        realm_id: &arkret_wire::RealmId,
        target_actor: &arkret_wire::ActorId,
        join: &arkret_wire::StreamCommitId,
        station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::OrdinaryHumanJoinReplicationState> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::mls_keypackage_claim_admission::ordinary_human_join_replication_state_in_connection(
                conn,
                realm_id,
                target_actor,
                join,
                station,
            )
            .await
            .map_err(PgTransactionError::from)
        })
        .await
        .map_err(|error| error.into_persistence())
    }

    async fn claim_source_for_add(
        &self,
        claim: &arkret_wire::KeypackageClaimId,
        requester: &arkret_wire::ActorId,
        request_digest: Option<&arkret_wire::Hash>,
    ) -> PersistenceResult<Option<arkret_models_kernel::authority_commit::MlsAddClaimSource>> {
        let mut conn = pg_conn(&self.pool).await?;
        let rows = sql_query("WITH sources AS (
            SELECT c.outcome, s.claim_issuer_resolution AS history, s.request_body FROM peer_keypackage_claims c
            JOIN ordinary_keypackage_claim_sources s USING(source_id,claim_request_token,request_digest)
            UNION ALL
            SELECT c.outcome, COALESCE(h.resolution,s.claim_issuer_resolution), s.request_body FROM peer_keypackage_claims c
            JOIN keypackage_claim_sources s USING(source_id,claim_request_token,request_digest)
            LEFT JOIN realm_claim_issuer_histories h USING(source_id,claim_request_token)
            UNION ALL
            SELECT s.result->'claim_outcome', h.value, s.request_body FROM realm_keypackage_claim_sources s
            CROSS JOIN LATERAL jsonb_array_elements(s.issuer_histories) h
            WHERE h.value->>'service_id'=s.result#>>'{claim_outcome,claim_receipt,destination_id}'
        ) SELECT DISTINCT jsonb_build_object('claim_attestation',item->'claim_attestation','claim_issuer_resolution',history) || CASE WHEN request_body ? 'leaf_allocation' THEN jsonb_build_object('leaf_allocation',request_body->'leaf_allocation') ELSE '{}'::jsonb END AS payload
        FROM sources CROSS JOIN LATERAL jsonb_array_elements(outcome->'claims') item
        WHERE item->>'claim_id'=$1 AND history IS NOT NULL
            AND item#>'{claim_attestation,requester_actor_id}'=$2
            AND ($3::text IS NULL OR item#>>'{claim_attestation,request_digest}'=$3)
        ORDER BY payload LIMIT 2")
            .bind::<Text,_>(claim.as_str())
            .bind::<Jsonb,_>(serde_json::to_value(requester).map_err(PersistenceError::database)?)
            .bind::<Nullable<Text>,_>(request_digest.map(|d|d.as_str())).get_results::<crate::JsonPayloadRow>(&mut conn).await.map_err(PersistenceError::database)?;
        let mut rows = rows.into_iter();
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        if rows.next().is_some() {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: ambiguous original Add claim".into(),
            ));
        }
        serde_json::from_value(row.payload)
            .map(Some)
            .map_err(PersistenceError::database)
    }

    async fn realm_claim_source(
        &self,
        source_id: &str,
        claim_request_token: &str,
    ) -> PersistenceResult<Option<coland_storage::RealmKeyPackageClaimSource>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::realm_claim_source::read(&mut conn, source_id, claim_request_token).await
    }
    async fn retain_realm_claim_source_result(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
        result: &arkret_models_crypto::PeerKeyPackagesClaimQueryResponseBody,
        histories: &[arkret_models_identity::AuthenticatedServiceResolution],
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_crypto::PeerKeyPackagesClaimQueryResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(
                crate::realm_claim_source::retain(conn, request, result, histories, governor)
                    .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn prepare_realm_claim_source(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
        source: &coland_storage::AppletManagedDeviceScopeGuard,
        transport_expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(crate::mls_keypackage_claim_admission::prepare_source(
                conn,
                request,
                source,
                transport_expires_at,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn prepare_ordinary_claim_source(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
        transport_expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        crate::ordinary_claim_source::prepare(&self.pool, request, transport_expires_at).await
    }
    /// Check the durable local journal before resolving a claim target. This
    /// check never authorizes allocation or access to another caller's result.
    async fn claim_source_digest_matches(
        &self,
        source_id: &str,
        claim_request_token: &str,
        request_digest: &str,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::realm_claim_history::digest_matches(
            &mut conn,
            source_id,
            claim_request_token,
            request_digest,
        )
        .await
    }
    async fn peer_claim_original(
        &self,
        claim_request_token: &str,
        request_digest: &str,
    ) -> PersistenceResult<Option<arkret_models_crypto::KeyPackagesClaimRequestBody>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::realm_claim_history::original(&mut conn, claim_request_token, request_digest).await
    }
    async fn realm_claim_issuer_resolution(
        &self,
        source_id: &str,
        claim_request_token: &str,
    ) -> PersistenceResult<Option<arkret_models_identity::AuthenticatedServiceResolution>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::realm_claim_history::read(&mut conn, source_id, claim_request_token).await
    }

    async fn consume_for_applet_device(
        &self,
        command: coland_storage::AppletDeviceKeyPackageConsume<'_>,
    ) -> PersistenceResult<coland_storage::MlsKeyPackageConsumption> {
        crate::mls_keypackage_consume::consume(&self.pool, command).await
    }
    async fn peer_claim_candidates(
        &self,
        body: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> PersistenceResult<Vec<MlsKeyPackageRow>> {
        body.validate_shape().map_err(|error| {
            PersistenceError::SchemaViolation(format!("claim candidate command: {error}"))
        })?;
        let target_index = body
            .unsigned_request()
            .target_principal_id()
            .map(|principal| principal.to_string())
            .or_else(|| {
                body.target_actor_id
                    .as_ref()?
                    .as_realm_actor_id()
                    .map(|bot| bot.bot_id.to_string())
            })
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("claim target identity is incomplete".into())
            })?;
        let owner = body
            .target_account_id
            .as_ref()
            .cloned()
            .map(arkret_wire::ActorId::account)
            .or_else(|| body.target_actor_id.clone())
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(PersistenceError::database)?;
        let devices = body
            .target_device_ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let reference = body
            .target_keypackage_ref
            .as_ref()
            .map(|value| value.as_str());
        let mut conn = crate::pg_db(&self.pool);
        // A Device belongs to the complete Account or Realm Actor, whereas an
        // Agent has its own principal and stores its package under its controller.
        // An exact-reference command cannot fall back to another package.
        sql_query(
            "SELECT id,keypackage_ref,keypackage_digest,owner_actor_id,effective_scope,actor_id,device_id,endpoint_verification_method, \
             key_package_bytes,capabilities,capabilities_digest,last_resort,last_resort_realm_id,lifetime_not_before,lifetime_not_after, \
             claimed_by_mls_group_id,device_authorize_event_id,agent_key_authorize_event_id,claimed_at,claim_expires_at_unix_ms,consumed_at,created_at \
             FROM mls_key_packages WHERE actor_id=$1 AND ($2::jsonb IS NULL OR owner_actor_id=$2) \
             AND (($2::jsonb IS NOT NULL AND device_id IS NOT NULL AND agent_key_authorize_event_id IS NULL) \
                  OR ($2::jsonb IS NULL AND device_id IS NULL AND agent_key_authorize_event_id IS NOT NULL)) \
             AND (cardinality($3::text[])=0 OR device_id=ANY($3)) \
             AND ($4::text IS NULL OR keypackage_ref=$4) \
             AND consumed_at IS NULL AND disposal_receipt IS NULL AND (
                 claimed_by_mls_group_id IS NULL OR EXISTS (
                     SELECT 1 FROM mls_post_join_allocations a
                     WHERE a.join_commit_id=$5 AND a.keypackage_id=mls_key_packages.id
                 )
             ) \
             ORDER BY created_at ASC,id ASC",
        )
        .bind::<Text,_>(target_index)
        .bind::<Nullable<Jsonb>,_>(owner)
        .bind::<diesel::sql_types::Array<Text>,_>(devices)
        .bind::<Nullable<Text>,_>(reference)
        .bind::<Nullable<Text>,_>(body.target_membership_commit_id.as_ref().map(|join|join.as_str()))
        .load::<MlsKeyPackagePgRow>(&mut conn).await.map_err(PersistenceError::database)?
        .into_iter().map(validated_keypackage_row).collect()
    }
    async fn put_batch(
        &self,
        records: &[MlsKeyPackageRow],
        native: Option<(
            &coland_storage::AppletManagedDeviceScopeGuard,
            arkret_canonical::Timestamp,
        )>,
        body: &arkret_models_crypto::KeyPackagesUploadRequestBody,
    ) -> PersistenceResult<Vec<MlsKeyPackageRow>> {
        body.validate_shape()
            .map_err(|error| PersistenceError::SchemaViolation(error.into()))?;
        if records.is_empty() || records.len() != body.keypackages.len() {
            return Err(PersistenceError::SchemaViolation(
                "incomplete KeyPackage batch".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let first = &records[0];
            if first.device_id.as_deref() != body.endpoint.device_id().map(|device| device.as_str())
                || first.endpoint_verification_method.as_deref() != body.endpoint.agent_verification_method().map(|method|method.as_str())
                || first.agent_key_authorize_event_id.as_deref() != body.agent_key_authorize_event_id.as_ref().map(|event|event.as_str())
                || first.actor_id != actor_index(&body.actor_id)?
            {
                return Err(PersistenceError::SchemaViolation("KeyPackage publication endpoint differs from its records".into()).into());
            }
            let refs = records.iter().map(|r| r.keypackage_ref.as_str()).collect::<Vec<_>>();
            if records.iter().zip(&body.keypackages).any(|(r, entry)| {
                r.owner_actor_id != first.owner_actor_id || r.actor_id != first.actor_id || r.id != entry.keypackage_id
                || r.keypackage_ref != entry.keypackage_ref || r.device_id != first.device_id
                || r.effective_scope != first.effective_scope
                || r.device_authorize_event_id != first.device_authorize_event_id
                || r.agent_key_authorize_event_id != first.agent_key_authorize_event_id
                || r.endpoint_verification_method != first.endpoint_verification_method
            }) {
                return Err(PersistenceError::SchemaViolation("KeyPackage upload does not match its authorization or body".into()).into());
            }
            // Account Device and Agent uploads can wait for the holder PCR
            // before taking receipt or producer locks. The recovery fence
            // uses NOWAIT in paths that may already hold a business Realm.
            // Keep its checks for both new publications and exact retries.
            if native.is_none() {
                let holder = first.owner_actor_id.as_account_id().ok_or_else(|| {
                    PersistenceError::Conflict("KeyPackage publication requires an Account holder".into())
                })?;
                crate::pcr_private_authority::lock_holder(conn, holder, Some(&holder.station_id)).await?;
            }
            let publisher = if let (Some(method), Some(event)) = (body.endpoint.agent_verification_method(), &body.agent_key_authorize_event_id) {
                let authority = crate::mls_keypackage_claim_endpoints::agent(
                    conn, body.actor_id.require_signing_principal_id()?, method, event,
                ).await?;
                crate::realm_authorization_cut::lock_realm_authorization_cut(conn, authority.realm()).await?;
                crate::mls_keypackage_claim_endpoints::require_agent_publication(conn, first).await?
            } else {
                first.owner_actor_id.clone()
            };
            if publisher != body.actor_id {
                return Err(PersistenceError::Conflict("capability_denied: publication actor changed".into()).into());
            }
            let digest = arkret_canonical::canonical_sha256(&(
                arkret_wire::ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1, &first.owner_actor_id,
                &first.device_authorize_event_id, &first.agent_key_authorize_event_id,
                &first.effective_scope, body,
            )).map_err(PersistenceError::database)?;
            // Arbitration and publication use one transaction. A concurrent exact
            // retry waits for either the complete receipt or a rolled-back claim.
            let fresh = sql_query("INSERT INTO mls_upload_receipts(publication_digest,keypackage_refs)
                VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind::<Text,_>(&digest).bind::<Jsonb,_>(serde_json::json!(refs))
                .execute(&mut *conn).await? == 1;
            if !fresh {
                let receipt = sql_query("SELECT keypackage_refs AS payload FROM mls_upload_receipts
                    WHERE publication_digest=$1 AND accepted_at > clock_timestamp()-interval '24 hours'
                    FOR SHARE")
                    .bind::<Text,_>(&digest).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?;
                if !receipt.is_some_and(|row| row.payload == serde_json::json!(refs)) {
                    return Err(PersistenceError::Conflict("duplicate_conflict: publication retry window closed".into()).into());
                }
                crate::content_recovery_fence::require_unfenced(conn, &first.owner_actor_id).await?;
                if let Some((guard, expires)) = native {
                    crate::mls_keypackage_publication::require_current(conn,first,guard,expires,false).await?;
                } else if let (Some(device),Some(original)) = (&first.device_id,&first.device_authorize_event_id) {
                    let binding = crate::device_revocations::local_device_binding_in_transaction(conn, &first.actor_id, device).await?
                        .ok_or_else(||PersistenceError::Conflict("device_unauthorized".into()))?;
                    if binding.authorization_ref.event_id.as_str() != original {
                        return Err(PersistenceError::Conflict("device_unauthorized".into()).into());
                    }
                    crate::ensure_gate_allowed_in_transaction(conn,&binding).await?;
                }
                // No new inventory and no projection update. The response is
                // reconstructed from exactly the receipt's ordered references.
                return Ok(Vec::new());
            }
            // Retire a bounded page of expired receipts. Permanent package
            // uniqueness still rejects an old publication after collection.
            sql_query("DELETE FROM mls_upload_receipts WHERE publication_digest IN
                (SELECT publication_digest FROM mls_upload_receipts
                 WHERE accepted_at <= clock_timestamp()-interval '24 hours'
                 ORDER BY accepted_at LIMIT 64 FOR UPDATE SKIP LOCKED)")
                .execute(&mut *conn).await?;
            for record in records {
                let binding = native.map(|(guard, expires)| (guard, expires, body));
                if !Self::insert_publication(conn, record, binding).await? {
                    return Err(PersistenceError::Conflict("duplicate_conflict: KeyPackage already published".into()).into());
                }
            }
            sql_query("UPDATE mls_upload_receipts SET accepted_at=clock_timestamp() WHERE publication_digest=$1")
                .bind::<Text,_>(&digest).execute(&mut *conn).await?;
            Ok(records.to_vec())
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn put(&self, record: &MlsKeyPackageRow) -> PersistenceResult<bool> {
        self.put_guarded(record, None).await
    }
    async fn put_for_applet_device(
        &self,
        record: &MlsKeyPackageRow,
        guard: &coland_storage::AppletManagedDeviceScopeGuard,
        expires_at: arkret_canonical::Timestamp,
        body: &arkret_models_crypto::KeyPackagesUploadRequestBody,
    ) -> PersistenceResult<bool> {
        self.put_guarded(record, Some((guard, expires_at, body)))
            .await
    }

    async fn revoke_for_endpoint(
        &self,
        body: &arkret_models_crypto::KeyPackagesRevokeRequestBody,
        signer: coland_storage::MlsKeyPackageRevokeSigner<'_>,
    ) -> PersistenceResult<coland_storage::MlsKeyPackageRevocation> {
        crate::mls_keypackage_revocation::revoke(&self.pool, body, signer).await
    }

    async fn get(&self, id: &str) -> PersistenceResult<Option<MlsKeyPackageRow>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
             "SELECT id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
             last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
             claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
             claim_expires_at_unix_ms, consumed_at, created_at \
             FROM mls_key_packages WHERE id = $1",
        )
        .bind::<Text, _>(id)
        .get_result::<MlsKeyPackagePgRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(validated_keypackage_row)
        .transpose()
    }

    async fn get_by_ref(
        &self,
        keypackage_ref: &str,
    ) -> PersistenceResult<Option<MlsKeyPackageRow>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
             "SELECT id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
             last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
             claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
             claim_expires_at_unix_ms, consumed_at, created_at \
             FROM mls_key_packages WHERE keypackage_ref = $1",
        )
        .bind::<Text, _>(keypackage_ref)
        .get_result::<MlsKeyPackagePgRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(validated_keypackage_row)
        .transpose()
    }

    async fn try_claim(
        &self,
        claim: MlsKeyPackageClaim<'_>,
    ) -> PersistenceResult<Option<MlsKeyPackageRow>> {
        let gate_required = matches!(claim.target, MlsKeyPackageClaimTarget::Group(_))
            && claim.device_authorize_event_id.is_some();
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // Preserve the adapter boundary's strict wire-id validation even
            // though the shared transition compares canonical strings.
            parse_authorize_event_id(claim.device_authorize_event_id)?;
            parse_authorize_event_id(claim.agent_key_authorize_event_id)?;
            let candidate = match claim.target {
                MlsKeyPackageClaimTarget::Group(group) => claim_candidate(conn,claim.id,group,claim.claim_expires_at_unix_ms,claim.applet_device_scope_guard.as_ref()).await?,
                _ => None,
            };
            if matches!(claim.target,MlsKeyPackageClaimTarget::Group(_)) && candidate.is_none() {return Ok(None);}
            if gate_required && claim.applet_device_scope_guard.is_none() {
                let selector = claim.device_revocation_gate.as_ref().ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "device KeyPackage claim is missing revocation selector".to_owned(),
                    )
                })?;
                crate::ensure_gate_allowed_in_transaction(conn, selector).await?;
            }
            let existing = sql_query(
                "SELECT id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
                 key_package_bytes, capabilities, capabilities_digest, \
                 last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
                 claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
                 claim_expires_at_unix_ms, consumed_at, created_at \
                 FROM mls_key_packages WHERE id = $1 AND disposal_receipt IS NULL FOR UPDATE",
            )
            .bind::<Text, _>(claim.id)
            .get_result::<MlsKeyPackagePgRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(validated_keypackage_row)
            .transpose()?;
            let Some(existing) = existing else {
                return Ok(None);
            };
            if candidate.as_ref().is_some_and(|candidate|!candidate.same_publication(&existing)) {return Ok(None);}
            let Some(next) = apply_key_package_claim(&existing, &claim) else {
                return Ok(None);
            };
            let updated = sql_query(
                "UPDATE mls_key_packages \
                 SET claimed_by_mls_group_id = $2, last_resort_realm_id = $3, \
                     claimed_at = $4, claim_expires_at_unix_ms = $5, consumed_at = $6 \
                 WHERE id = $1",
            )
            .bind::<Text, _>(claim.id)
            .bind::<Nullable<Text>, _>(&next.claimed_by_mls_group_id)
            .bind::<Nullable<Text>, _>(&next.last_resort_realm_id)
            .bind::<Nullable<BigInt>, _>(next.claimed_at)
            .bind::<Nullable<BigInt>, _>(next.claim_expires_at_unix_ms)
            .bind::<Nullable<BigInt>, _>(next.consumed_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            if updated != 1 {
                return Err(PersistenceError::Internal(
                    "locked MLS KeyPackage row disappeared during claim".to_owned(),
                )
                .into());
            }
            if matches!(claim.target, MlsKeyPackageClaimTarget::Revoke) {
                crate::mls_keypackage_revocation::close_claims(conn, &next.id, claim.claimed_at).await?;
            }
            Ok::<Option<MlsKeyPackageRow>, PgTransactionError>(Some(next))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn consume_claim(
        &self,
        id: &str,
        mls_group_id: &str,
        now_unix_ms: i64,
        consumption: Option<coland_storage::MlsKeyPackageConsumeEvidence<'_>>,
    ) -> PersistenceResult<Option<MlsKeyPackageRow>> {
        let consume_digest = consumption
            .map(|evidence| evidence.request_digest())
            .transpose()?;
        if consumption.is_some_and(|evidence| {
            evidence
                .request
                .effective_scope
                .canonical_mls_group_id()
                .map_or(true, |group| group.as_str() != mls_group_id)
        }) {
            return Err(PersistenceError::SchemaViolation(
                "consume group differs from its original command".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let accepted_late = if let Some(evidence) = &consumption {
                crate::boxed_future(|| crate::mls_keypackage_consume::ordinary_winner(
                    conn, id, evidence.request,
                )).await?
            } else {
                false
            };
            let agent_deadline = if let Some(evidence) = &consumption {
                crate::boxed_future(|| crate::mls_keypackage_consume::lock_agent_consumer(
                    conn, evidence.request,
                )).await?
            } else {
                None
            };
            let row = sql_query(
                "UPDATE mls_key_packages \
             SET consumed_at = $3 / 1000 \
             WHERE id = $1 AND NOT last_resort AND owner_actor_id->>'kind'<>'realm' \
               AND claimed_by_mls_group_id = $2 \
               AND consumed_at IS NULL \
               AND ($4 OR claim_expires_at_unix_ms > $3) \
             RETURNING id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
             last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
             claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
             claim_expires_at_unix_ms, consumed_at, created_at",
                )
                .bind::<Text, _>(id)
                .bind::<Text, _>(mls_group_id)
                .bind::<BigInt, _>(now_unix_ms)
                .bind::<Bool, _>(accepted_late)
                .get_result::<MlsKeyPackagePgRow>(conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?;
            // A reusable publication remains available. Serialize its exact
            // Welcome claim with retirement and disposal without consuming the key.
            let row = match (row, consumption) {
                (Some(row), _) => row,
                (None, Some(evidence)) => {
                    let Some(realm) = evidence.request.effective_scope.realm_id() else {
                        return Ok(None);
                    };
                    let Some(row) = sql_query("SELECT * FROM mls_key_packages
                        WHERE id=$1 AND last_resort AND last_resort_realm_id=$2
                        AND owner_actor_id->>'kind'<>'realm' AND keypackage_ref=$3
                        AND disposal_receipt IS NULL AND consumed_at IS NULL
                        AND (claimed_by_mls_group_id IS NULL OR claimed_by_mls_group_id='revoked')
                        AND lifetime_not_after>$4 FOR UPDATE")
                        .bind::<Text,_>(id).bind::<Text,_>(realm.as_str())
                        .bind::<Text,_>(evidence.request.keypackage_ref.as_str())
                        .bind::<BigInt,_>(now_unix_ms.div_euclid(1000))
                        .get_result::<MlsKeyPackagePgRow>(&mut *conn).await.optional()? else {
                            return Ok(None);
                        };
                    row
                }
                (None, None) => return Ok(None),
            };
            if let Some(consumption) = consumption {
                if consumption.request.recipient_actor_id.as_realm_actor_id().is_some() {
                    return Err(PersistenceError::SchemaViolation("Realm consume requires its native authority".into()).into());
                }
                arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
                    consumption.receipt,
                    &consumption.request.recipient_id,
                    consumption.issuer_resolution,
                ).map_err(PersistenceError::database)?;
                let history = serde_json::to_value(consumption.issuer_resolution).map_err(PersistenceError::database)?;
                let receipt = serde_json::to_value(consumption.receipt).map_err(PersistenceError::database)?;
                let updated = sql_query(
                    "UPDATE peer_keypackage_claims p \
                     SET state = 'consumed', consume_receipt = $2, consume_request_digest = $4, updated_at = $3 / 1000 \
                     WHERE keypackage_id = $1 AND ((NOT $8 AND key_package_use = 'single_use' AND state = 'claimed') OR ($8 AND key_package_use = 'last_resort' AND state = 'last_resort_claimed' AND claim_expires_at_unix_ms > $3 AND expires_at > $3 / 1000)) \
                     AND EXISTS (SELECT 1 FROM keypackage_claim_welcome_bindings b \
                         WHERE b.source_id=p.source_id AND b.claim_request_token=p.claim_request_token \
                         AND b.claim_id=$5 AND b.welcome_id=$6 AND b.welcome_digest=$7)",
                )
                .bind::<Text, _>(id)
                .bind::<Jsonb, _>(&receipt)
                .bind::<BigInt, _>(now_unix_ms)
                .bind::<Text, _>(consume_digest.as_ref().unwrap())
                .bind::<Text, _>(consumption.request.claim_id.as_str())
                .bind::<Text, _>(consumption.request.welcome_ref.as_str())
                .bind::<Text, _>(consumption.request.welcome_digest.as_str())
                .bind::<Bool, _>(row.last_resort)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
                if updated == 0 && row.last_resort {
                    return Ok(None);
                }
                let recorded = sql_query("UPDATE keypackage_claim_welcome_bindings SET consume_receipt=$2, consume_issuer_resolution=$3
                    WHERE claim_id=$1 AND consume_receipt IS NULL")
                    .bind::<Text,_>(consumption.request.claim_id.as_str())
                    .bind::<Jsonb,_>(&receipt)
                    .bind::<Jsonb,_>(&history)
                    .execute(&mut *conn).await?;
                if updated != 1 || recorded != 1 {
                    return Err(PersistenceError::Conflict(
                        "consume has no unique original claim and Welcome binding".to_owned(),
                    )
                    .into());
                }
            }
            crate::mls_keypackage_consume::finish_agent_consume(conn, agent_deadline).await?;
            Ok(Some(validated_keypackage_row(row)?))
        })
        .await
        .map_err(|error| error.into_persistence())
    }

    async fn record_peer_claim_attempt(
        &self,
        body: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> PersistenceResult<coland_storage::PeerKeyPackageClaimRateDecision> {
        crate::mls_keypackage_claim_budget::record_attempt(&self.pool, body).await
    }
    async fn prune_peer_claim_attempts(&self) -> PersistenceResult<usize> {
        crate::mls_keypackage_claim_budget::prune(&self.pool).await
    }
    async fn get_peer_claim(
        &self,
        source_id: &str,
        claim_request_token: &str,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        load_peer_claim(&mut conn, source_id, claim_request_token).await
    }

    async fn get_peer_claim_by_claim_id(
        &self,
        claim_id: &str,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let rows = sql_query(
            "SELECT source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at \
             FROM peer_keypackage_claims \
             WHERE (outcome->'claims' @> jsonb_build_array(jsonb_build_object('claim_id', $1::text)) \
                    OR consume_receipt #>> '{recipient_durable_receipt,claim_id}' = $1)
 LIMIT 2",
        )
        .bind::<Text, _>(claim_id)
        .load::<PeerKeyPackageClaimPgRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        match <[PeerKeyPackageClaimPgRow; 1]>::try_from(rows) {
            Ok([row]) => Ok(Some(PeerKeyPackageClaimLedgerRecord::from(row))),
            Err(rows) if rows.is_empty() => Ok(None),
            Err(_) => Err(PersistenceError::Conflict(
                "one KeypackageClaimId names more than one claim ledger row".to_owned(),
            )),
        }
    }

    async fn get_claim_welcome_binding(
        &self,
        claim_id: &str,
    ) -> PersistenceResult<Option<coland_storage::MlsWelcomeClaimBinding>> {
        #[derive(QueryableByName)]
        struct BindingRow {
            #[diesel(sql_type = Text)]
            claim_id: String,
            #[diesel(sql_type = Text)]
            source_id: String,
            #[diesel(sql_type = Text)]
            claim_request_token: String,
            #[diesel(sql_type = Text)]
            welcome_id: String,
            #[diesel(sql_type = Text)]
            welcome_digest: String,
            #[diesel(sql_type = Text)]
            commit_event_ref: String,
            #[diesel(sql_type = Nullable<Jsonb>)]
            consume_receipt: Option<Value>,
            #[diesel(sql_type = Nullable<Jsonb>)]
            consume_issuer_resolution: Option<Value>,
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let Some(row) = sql_query(
            "SELECT claim_id,source_id,claim_request_token,welcome_id,welcome_digest,commit_event_ref,consume_receipt,consume_issuer_resolution \
             FROM keypackage_claim_welcome_bindings WHERE claim_id=$1",
        )
        .bind::<Text, _>(claim_id)
        .get_result::<BindingRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        else {
            return Ok(None);
        };
        let consume_receipt_digest = row
            .consume_receipt
            .map(|original| {
                let digest = arkret_canonical::canonical_sha256(&original)
                    .map_err(PersistenceError::database)?;
                arkret_wire::Hash::new(digest).map_err(PersistenceError::database)
            })
            .transpose()?;
        let consume_issuer_resolution = row
            .consume_issuer_resolution
            .map(serde_json::from_value)
            .transpose()
            .map_err(PersistenceError::database)?;
        Ok(Some(coland_storage::MlsWelcomeClaimBinding {
            consume_receipt_digest,
            consume_issuer_resolution,
            claim_id: row.claim_id,
            source_id: row.source_id,
            claim_request_token: row.claim_request_token,
            welcome_id: row.welcome_id,
            welcome_digest: row.welcome_digest,
            commit_event_ref: row.commit_event_ref,
        }))
    }

    async fn get_peer_claim_by_keypackage_id(
        &self,
        keypackage_id: &str,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        sql_query(
            "SELECT source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at \
             FROM peer_keypackage_claims WHERE key_package_use = 'single_use' AND keypackage_id = $1 AND reused_join_id IS NULL",
        )
        .bind::<Text, _>(keypackage_id)
        .get_result::<PeerKeyPackageClaimPgRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
        .map_err(PersistenceError::database)
    }

    async fn try_claim_peer(
        &self,
        attempt: PeerKeyPackageClaimAttempt<'_>,
    ) -> PersistenceResult<PeerKeyPackageClaimAttemptResult> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let source_id = attempt.ledger.source_id.clone();
        let claim_request_token = attempt.ledger.claim_request_token.clone();
        let result = conn
            .transaction::<_, PgTransactionError, _>(async move |conn| {
                if let Some(existing) = load_peer_claim(
                    conn,
                    &attempt.ledger.source_id,
                    &attempt.ledger.claim_request_token,
                )
                .await?
                    && (existing.state != "pending" || existing.request_digest != attempt.ledger.request_digest) {
                        return Ok(PeerKeyPackageClaimAttemptResult::Existing(Box::new(existing)));
                    }
                crate::boxed_future(|| crate::mls_keypackage_claim_admission::require_admission(conn, &attempt)).await?;
                let Some(candidate)=claim_candidate(conn,attempt.keypackage_id,attempt.mls_group_id,Some(attempt.claim_expires_at_unix_ms),attempt.applet_device_scope_guard.as_ref()).await? else {
                    return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                };
                if attempt.applet_device_scope_guard.is_some() && attempt.device_authorize_event_id != candidate.device_authorize_event_id.as_deref() {
                    return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                }
                if attempt.device_authorize_event_id.is_some() && attempt.applet_device_scope_guard.is_none() {
                    let selector = attempt.device_revocation_gate.as_ref().ok_or_else(|| {
                        PersistenceError::SchemaViolation(
                            "peer device KeyPackage claim is missing revocation selector"
                                .to_owned(),
                        )
                    })?;
                    match crate::gate_status_in_transaction(conn, selector).await? {
                        coland_storage::DeviceRevocationGateStatus::Active => {}
                        coland_storage::DeviceRevocationGateStatus::Revoked { .. }
                        | coland_storage::DeviceRevocationGateStatus::AuthorityMismatch
                        | coland_storage::DeviceRevocationGateStatus::GenerationMismatch => {
                            return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                        }
                    }
                }
                // Take the publication before the shared queue lock, matching
                // Welcome admission's package/ledger -> queue lock order.
                sql_query("SELECT id FROM mls_key_packages WHERE id=$1 FOR UPDATE")
                    .bind::<Text,_>(attempt.keypackage_id).execute(&mut *conn).await?;
                crate::devices::lock_delivery_order_in_transaction(conn).await?;
                if let Some(existing) = load_peer_claim(conn, &attempt.ledger.source_id, &attempt.ledger.claim_request_token).await?
                    && (existing.state != "pending" || existing.request_digest != attempt.ledger.request_digest) {
                        return Ok(PeerKeyPackageClaimAttemptResult::Existing(Box::new(existing)));
                    }
                if let Some(admission) = &attempt.admission
                    && let Some(grant) = admission.post_join.as_ref().and_then(|a| a.grant.as_ref())
                    && let Some(join) = &admission.request.target_membership_commit_id
                {
                    // Exact retries have already returned. Count actual issuance,
                    // never later lifecycle updates, under the delivery lock.
                    let budget = sql_query("SELECT to_jsonb(
                        (SELECT count(*) FROM peer_keypackage_claims l
                         JOIN mls_post_join_allocations a USING(keypackage_id)
                         JOIN mls_key_packages k ON k.id=a.keypackage_id
                         WHERE l.allocated_at > clock_timestamp()-interval '60 seconds'
                           AND k.actor_id=$1 AND k.device_authorize_event_id=$2) < 5
                        AND (SELECT count(*) FROM peer_keypackage_claims l
                            WHERE l.keypackage_id=$3 AND l.terminal_receipt IS NULL) < 16) AS payload")
                        .bind::<Text,_>(&candidate.actor_id)
                        .bind::<Nullable<Binary>,_>(parse_authorize_event_id(
                            candidate.device_authorize_event_id.as_deref(),
                        )?)
                        .bind::<Text,_>(attempt.keypackage_id)
                        .get_result::<crate::JsonPayloadRow>(&mut *conn).await?;
                    if budget.payload != true {
                        return Err(PersistenceError::Conflict("rate_limited: first-leaf claim budget exhausted".into()).into());
                    }
                    // Publication and delivery locks serialize first allocation and every authorized rebinding.
                    let frozen = sql_query("SELECT jsonb_build_object('id',a.keypackage_id,'outcome',p.outcome,'live',
                            p.state='claimed' AND k.consumed_at IS NULL AND k.disposal_receipt IS NULL
                            AND a.winning_claim_id IS NULL
                            AND NOT EXISTS(SELECT 1 FROM peer_keypackage_claims sibling
                                JOIN mls_claim_entry_finalities f USING(source_id,claim_request_token)
                                WHERE sibling.keypackage_id=k.id AND f.proof ? 'commit_event_id')) AS payload
                        FROM mls_post_join_allocations a JOIN peer_keypackage_claims p USING(source_id,claim_request_token)
                        JOIN mls_key_packages k ON k.id=a.keypackage_id
                        WHERE a.realm_id=$1 AND a.join_commit_id=$2 AND a.grant_digest=$3 FOR SHARE OF a,p")
                        .bind::<Text,_>(grant.realm_id.as_str()).bind::<Text,_>(join.as_str())
                        .bind::<Text,_>(arkret_canonical::canonical_sha256(grant).map_err(PersistenceError::database)?)
                        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?;
                    if let Some(frozen) = frozen {
                        if frozen.payload["id"] != attempt.keypackage_id || frozen.payload["live"] != true {
                            return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                        }
                        let existing:arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(frozen.payload["outcome"].clone()).map_err(PersistenceError::database)?;
                        let join_id = join.to_string();
                        let mut original = attempt.ledger.clone();
                        let mut response:arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(original.outcome.clone().ok_or_else(||PersistenceError::SchemaViolation("missing claim draft".into()))?).map_err(PersistenceError::database)?;
                        let [winning] = existing.claims.as_slice() else {return Err(PersistenceError::SchemaViolation("invalid join allocation".into()).into());};
                        let [draft] = response.claims.as_mut_slice() else {return Err(PersistenceError::SchemaViolation("invalid join claim".into()).into());};
                        let deadline = winning.expires_at.min(draft.expires_at);
                        if deadline <= arkret_canonical::Timestamp::now() || winning.keypackage_ref!=draft.keypackage_ref {
                            return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                        }
                        // Only the physical package and upper deadline are shared.
                        // Keep this request's own ID, digest and signer transcript.
                        if draft.claim_id == winning.claim_id {
                            return Err(PersistenceError::Conflict("duplicate_conflict: reused KeyPackage claim identity".into()).into());
                        }
                        draft.expires_at=deadline;
                        response.claim_receipt.expires_at=deadline;
                        original.claim_expires_at_unix_ms=Some(deadline.as_millisecond());
                        original.outcome=Some(serde_json::to_value(response).map_err(PersistenceError::database)?);
                        let attempt = PeerKeyPackageClaimAttempt { ledger:&original, ..attempt };
                        let ledger=crate::mls_keypackage_claim_admission::finalize_claim_ledger(&attempt,&candidate,arkret_canonical::Timestamp::now().as_millisecond())?;
                        let attempt=PeerKeyPackageClaimAttempt {ledger:&ledger,..attempt};
                        crate::mls_keypackage_claim_admission::require_outcome(&attempt,&candidate)?;
                        crate::boxed_future(||crate::mls_keypackage_claim_admission::require_admission(conn,&attempt)).await?;
                        insert_peer_claim_strict(conn,&ledger,Some(join_id.as_str())).await?;
                        crate::realm_claim_history::retain(conn,&attempt).await?;
                        return Ok(PeerKeyPackageClaimAttemptResult::Claimed(Box::new(candidate),Box::new(ledger)));
                    }
                }
                crate::devices::reserve_welcome_for_claim_in_connection(conn, attempt.ledger, attempt.welcome_queue_capacity).await?;
                // Freeze the issuance coordinate after locking the publication and authorization.
                let claimed_at_ms = if attempt.admission.is_some() {
                    arkret_canonical::Timestamp::now().as_millisecond()
                } else {
                    attempt.claimed_at_unix_ms
                };
                if attempt.ledger.key_package_use == "last_resort" {
                    if attempt.ledger.state != "last_resort_claimed"
                        || attempt.ledger.claim_expires_at_unix_ms
                            != Some(attempt.claim_expires_at_unix_ms)
                    {
                        return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                    }
                    let realm=attempt.admission.as_ref().and_then(|a|a.request.intended_scope.realm_id().map(|id|id.as_str())).or(candidate.last_resort_realm_id.as_deref()).ok_or_else(||PersistenceError::SchemaViolation("last-resort claim omits intended Realm".into()))?;
                    let claimed = sql_query(
                        "UPDATE mls_key_packages SET last_resort_realm_id=COALESCE(last_resort_realm_id,$6) \
                         WHERE id = $1 AND disposal_receipt IS NULL AND last_resort AND claimed_by_mls_group_id IS NULL AND (last_resort_realm_id IS NULL OR last_resort_realm_id=$6) \
                           AND ($2 IS NULL OR device_authorize_event_id = $2) \
                           AND ($3 IS NULL OR agent_key_authorize_event_id = $3) \
                           AND lifetime_not_after * 1000 > $4 \
                           AND $5 > $4 AND $5 <= lifetime_not_after * 1000 \
                         RETURNING id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
                         key_package_bytes, capabilities, capabilities_digest, \
                         last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
                         claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
                         claim_expires_at_unix_ms, consumed_at, created_at",
                    )
                    .bind::<Text, _>(attempt.keypackage_id)
                    .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
                        attempt.device_authorize_event_id,
                    )?)
                    .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
                        attempt.agent_key_authorize_event_id,
                    )?)
                    .bind::<BigInt, _>(claimed_at_ms)
                    .bind::<BigInt, _>(attempt.claim_expires_at_unix_ms)
                    .bind::<Text, _>(realm)
                    .get_result::<MlsKeyPackagePgRow>(conn)
                    .await
                    .optional()
                    .map_err(PersistenceError::database)?;
                    let Some(claimed) = claimed else {
                        return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                    };
                    let claimed=validated_keypackage_row(claimed)?;
                    if !candidate.same_publication(&claimed) {return Err(PersistenceError::Conflict("duplicate_conflict: KeyPackage original changed during claim".into()).into());}
                    let ledger = crate::mls_keypackage_claim_admission::finalize_claim_ledger(&attempt, &claimed, claimed_at_ms)?;
                crate::security_transactions::rekey_exclusions::guard_allocation(conn, &ledger).await?;
                let attempt = PeerKeyPackageClaimAttempt {ledger: &ledger, ..attempt};
                crate::mls_keypackage_claim_admission::require_outcome(&attempt,&claimed)?;
                    crate::boxed_future(||crate::mls_keypackage_claim_admission::require_admission(conn,&attempt)).await?;
                    if let Some(guard)=&attempt.applet_device_scope_guard {
                        let deadline=arkret_canonical::Timestamp::from_millisecond(attempt.claim_expires_at_unix_ms).ok().ok_or_else(||PersistenceError::SchemaViolation("invalid claim expiry".into()))?;
                        crate::boxed_future(||crate::mls_keypackage_claim_admission::require_target(conn,&claimed,guard,deadline)).await?;
                    }
                    insert_peer_claim_strict(conn, attempt.ledger, None).await?;
                    crate::boxed_future(||crate::mls_keypackage_claim_admission::freeze_post_join_allocation(conn,&attempt)).await?;
                    crate::realm_claim_history::retain(conn,&attempt).await?;
                    crate::boxed_future(||crate::mls_keypackage_claim_admission::require_admission(conn,&attempt)).await?;
                    return Ok(PeerKeyPackageClaimAttemptResult::Claimed(Box::new(claimed),Box::new(ledger)));
                }
                if attempt.ledger.key_package_use != "single_use"
                    || attempt.ledger.claim_expires_at_unix_ms
                        != Some(attempt.claim_expires_at_unix_ms)
                {
                    return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                }
                let claimed = sql_query(
                    "UPDATE mls_key_packages \
                 SET claimed_by_mls_group_id = $2, claimed_at = $5 / 1000, claim_expires_at_unix_ms = $6, consumed_at = NULL \
                 WHERE id = $1 \
                   AND disposal_receipt IS NULL AND NOT last_resort \
                   AND claimed_by_mls_group_id IS NULL \
                   AND ($3 IS NULL OR device_authorize_event_id = $3) \
                   AND ($4 IS NULL OR agent_key_authorize_event_id = $4) \
                   AND lifetime_not_after * 1000 > $5 \
                   AND $6 > $5 AND $6 <= lifetime_not_after * 1000 \
             RETURNING id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
                 last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
                 claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
                 claim_expires_at_unix_ms, consumed_at, created_at",
                )
                .bind::<Text, _>(attempt.keypackage_id)
                .bind::<Text, _>(attempt.mls_group_id)
                .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
                    attempt.device_authorize_event_id,
                )?)
                .bind::<Nullable<Binary>, _>(parse_authorize_event_id(
                    attempt.agent_key_authorize_event_id,
                )?)
                .bind::<BigInt, _>(claimed_at_ms)
                .bind::<BigInt, _>(attempt.claim_expires_at_unix_ms)
                .get_result::<MlsKeyPackagePgRow>(conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?;
                let Some(claimed) = claimed else {
                    return Ok(PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable);
                };
                let claimed=validated_keypackage_row(claimed)?;
                if !candidate.same_publication(&claimed) {return Err(PersistenceError::Conflict("duplicate_conflict: KeyPackage original changed during claim".into()).into());}
                let ledger = crate::mls_keypackage_claim_admission::finalize_claim_ledger(&attempt, &claimed, claimed_at_ms)?;
                crate::security_transactions::rekey_exclusions::guard_allocation(conn, &ledger).await?;
                let attempt = PeerKeyPackageClaimAttempt {ledger: &ledger, ..attempt};
                crate::mls_keypackage_claim_admission::require_outcome(&attempt,&claimed)?;
                crate::boxed_future(||crate::mls_keypackage_claim_admission::require_admission(conn,&attempt)).await?;
                if let Some(guard)=&attempt.applet_device_scope_guard {
                    let deadline=arkret_canonical::Timestamp::from_millisecond(attempt.claim_expires_at_unix_ms).ok().ok_or_else(||PersistenceError::SchemaViolation("invalid claim expiry".into()))?;
                        crate::boxed_future(||crate::mls_keypackage_claim_admission::require_target(conn,&claimed,guard,deadline)).await?;
                }
                insert_peer_claim_strict(conn, attempt.ledger, None).await?;
                    crate::boxed_future(||crate::mls_keypackage_claim_admission::freeze_post_join_allocation(conn,&attempt)).await?;
                    crate::realm_claim_history::retain(conn,&attempt).await?;
                    crate::boxed_future(||crate::mls_keypackage_claim_admission::require_admission(conn,&attempt)).await?;
                Ok(PeerKeyPackageClaimAttemptResult::Claimed(Box::new(claimed),Box::new(ledger)))
            })
            .await;
        match result {
            Ok(result) => Ok(result),
            Err(error) => {
                if let Some(existing) = self
                    .get_peer_claim(&source_id, &claim_request_token)
                    .await?
                    && existing.state != "pending"
                {
                    Ok(PeerKeyPackageClaimAttemptResult::Existing(Box::new(
                        existing,
                    )))
                } else {
                    Err(error.into_persistence())
                }
            }
        }
    }

    async fn record_peer_claim_terminal(
        &self,
        record: &PeerKeyPackageClaimLedgerRecord,
    ) -> PersistenceResult<PeerKeyPackageClaimLedgerWriteResult> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_claim_history::lock_mutation(
                conn,
                &record.source_id,
                &record.claim_request_token,
            )
            .await?;
            let inserted = insert_peer_claim(&mut *conn, record)
                .await
                .map_err(PersistenceError::database)?;
            if inserted > 0 {
                return Ok(PeerKeyPackageClaimLedgerWriteResult::Inserted);
            }
            let existing =
                load_peer_claim(&mut *conn, &record.source_id, &record.claim_request_token)
                    .await?
                    .ok_or_else(|| {
                        PersistenceError::Internal(
                            "peer KeyPackage claim ledger conflict row disappeared".to_owned(),
                        )
                    })?;
            Ok(PeerKeyPackageClaimLedgerWriteResult::Existing(Box::new(
                existing,
            )))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn attach_peer_claim_terminal_receipt(
        &self,
        source_id: &str,
        claim_request_token: &str,
        request_digest: &str,
        terminal_receipt: &Value,
        updated_at: i64,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
        crate::realm_claim_history::lock_mutation(conn,source_id,claim_request_token).await?;
        let result=sql_query(
            "UPDATE peer_keypackage_claims \
             SET terminal_receipt = COALESCE(terminal_receipt, $4), \
                 updated_at = CASE WHEN terminal_receipt IS NULL THEN $5 ELSE updated_at END \
             WHERE source_id = $1 AND claim_request_token = $2 \
               AND request_digest = $3 AND state IN ('expired', 'revoked') \
             RETURNING source_id, claim_request_token, request_digest, key_package_use, keypackage_id, \
               outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, \
               expires_at, state, updated_at",
        )
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(claim_request_token)
        .bind::<Text, _>(request_digest)
        .bind::<Jsonb, _>(terminal_receipt)
        .bind::<BigInt, _>(updated_at)
        .get_result::<PeerKeyPackageClaimPgRow>(&mut *conn)
        .await
        .optional()
        .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
        .map_err(PersistenceError::database)?;
        Ok(result)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn attach_peer_claim_consume_receipt(
        &self,
        source_id: &str,
        claim_request_token: &str,
        request_digest: &str,
        consume_receipt: &Value,
        now_unix_ms: i64,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
        crate::realm_claim_history::lock_mutation(conn,source_id,claim_request_token).await?;
        let result=sql_query(
            "WITH expired_last_resort AS ( \
               UPDATE peer_keypackage_claims \
               SET state = 'expired', updated_at = $5 / 1000 \
               WHERE source_id = $1 AND claim_request_token = $2 AND request_digest = $3 \
                 AND state = 'last_resort_claimed' \
                 AND (claim_expires_at_unix_ms IS NULL OR claim_expires_at_unix_ms <= $5) \
               RETURNING claim_request_token \
             ) \
             UPDATE peer_keypackage_claims SET state = 'consumed', consume_receipt = $4, updated_at = $5 / 1000 \
             WHERE source_id = $1 AND claim_request_token = $2 AND request_digest = $3 \
               AND state IN ('claimed', 'last_resort_claimed') \
               AND claim_expires_at_unix_ms > $5 \
             RETURNING source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at",
        )
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(claim_request_token)
        .bind::<Text, _>(request_digest)
        .bind::<Jsonb, _>(consume_receipt)
        .bind::<BigInt, _>(now_unix_ms)
        .get_result::<PeerKeyPackageClaimPgRow>(&mut *conn)
        .await
        .optional()
        .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
        .map_err(PersistenceError::database)?;
        Ok(result)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn transition_peer_claim_consumed(
        &self,
        source_id: &str,
        claim_request_token: &str,
        request_digest: &str,
        expected_outcome: &Value,
        consume_receipt: &Value,
        consumed_at_unix_ms: i64,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
        crate::realm_claim_history::lock_mutation(conn,source_id,claim_request_token).await?;
        let result=sql_query(
            "UPDATE peer_keypackage_claims \
             SET state = 'consumed', consume_receipt = $5, updated_at = $6 / 1000 \
             WHERE source_id = $1 AND claim_request_token = $2 \
               AND request_digest = $3 AND outcome = $4 \
               AND state IN ('claimed', 'last_resort_claimed', 'expired') \
               AND (state <> 'expired' OR terminal_receipt IS NULL) \
               AND claim_expires_at_unix_ms > $6 \
             RETURNING source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at",
        )
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(claim_request_token)
        .bind::<Text, _>(request_digest)
        .bind::<Jsonb, _>(expected_outcome)
        .bind::<Jsonb, _>(consume_receipt)
        .bind::<BigInt, _>(consumed_at_unix_ms)
        .get_result::<PeerKeyPackageClaimPgRow>(&mut *conn)
        .await
        .optional()
        .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
        .map_err(PersistenceError::database)?;
        Ok(result)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn transition_peer_claim_terminal(
        &self,
        transition: PeerClaimTerminalTransition<'_>,
    ) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
        let PeerClaimTerminalTransition {
            source_id,
            claim_request_token,
            request_digest,
            expected_outcome,
            terminal_state,
            terminal_receipt,
            now_unix_ms,
        } = transition;
        if !matches!(terminal_state, "expired" | "revoked") {
            return Ok(None);
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
        crate::realm_claim_history::lock_mutation(conn,source_id,claim_request_token).await?;
        let result=sql_query(
            "UPDATE peer_keypackage_claims \
             SET state = $5, terminal_receipt = $6, updated_at = $7 / 1000 \
             WHERE source_id = $1 AND claim_request_token = $2 \
               AND request_digest = $3 AND outcome = $4 \
               AND (state IN ('claimed', 'last_resort_claimed') \
                    OR (state = $5 AND terminal_receipt IS NULL)) \
             RETURNING source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at",
        )
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(claim_request_token)
        .bind::<Text, _>(request_digest)
        .bind::<Jsonb, _>(expected_outcome)
        .bind::<Text, _>(terminal_state)
        .bind::<Jsonb, _>(terminal_receipt)
        .bind::<BigInt, _>(now_unix_ms)
        .get_result::<PeerKeyPackageClaimPgRow>(&mut *conn)
        .await
        .optional()
        .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
        .map_err(PersistenceError::database)?;
        Ok(result)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn revoke_expired_peer_claims(&self, now_unix_ms: i64) -> PersistenceResult<Vec<String>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let candidates=sql_query("SELECT COALESCE(jsonb_agg(DISTINCT s.governing_realm_id) FILTER (WHERE s.governing_realm_id IS NOT NULL),'[]'::jsonb) AS payload FROM peer_keypackage_claims c JOIN keypackage_claim_sources s ON s.source_id=c.source_id AND s.claim_request_token=c.claim_request_token WHERE c.keypackage_id IS NOT NULL AND c.state='last_resort_claimed' AND c.claim_expires_at_unix_ms<=$1")
                .bind::<BigInt,_>(now_unix_ms).get_result::<crate::JsonPayloadRow>(&mut *conn).await?;
            let realms:Vec<String>=serde_json::from_value(candidates.payload).map_err(PersistenceError::database)?;
            let mutable=crate::realm_management_archive::mutable_realms(conn,&realms).await?;

            sql_query(
                "UPDATE peer_keypackage_claims \
                 SET state = 'expired', updated_at = $1 / 1000 \
                 WHERE keypackage_id IS NOT NULL AND key_package_use = 'last_resort' \
                   AND state = 'last_resort_claimed' \
                   AND claim_expires_at_unix_ms <= $1 AND NOT EXISTS(SELECT 1 FROM keypackage_claim_sources s WHERE s.source_id=peer_keypackage_claims.source_id AND s.claim_request_token=peer_keypackage_claims.claim_request_token AND s.governing_realm_id IS NOT NULL AND NOT(s.governing_realm_id=ANY($2)))",
            )
            .bind::<BigInt, _>(now_unix_ms)
            .bind::<diesel::sql_types::Array<Text>,_>(&mutable)
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
            // Expiry blocks first use at G. An ordinary package stays bound
            // until verified finality or permanent loss of its original endpoint.
            Ok(Vec::new())
        })
        .await
        .map_err(|error| error.into_persistence())
    }

    async fn snapshot_all(&self) -> PersistenceResult<Vec<MlsKeyPackageRow>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
             "SELECT id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
             last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
             claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
             claim_expires_at_unix_ms, consumed_at, created_at \
             FROM mls_key_packages ORDER BY created_at ASC, id ASC",
        )
        .load::<MlsKeyPackagePgRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(validated_keypackage_row)
        .collect()
    }

    async fn list_claimed_by_group(
        &self,
        mls_group_id: &str,
    ) -> PersistenceResult<Vec<MlsKeyPackageRow>> {
        if matches!(mls_group_id, "revoked" | "retired") {
            return Ok(Vec::new());
        }
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
             "SELECT id, keypackage_ref, keypackage_digest, owner_actor_id, effective_scope, actor_id, device_id, endpoint_verification_method, \
             key_package_bytes, capabilities, capabilities_digest, \
             last_resort, last_resort_realm_id, lifetime_not_before, lifetime_not_after, \
             claimed_by_mls_group_id, device_authorize_event_id, agent_key_authorize_event_id, claimed_at, \
             claim_expires_at_unix_ms, consumed_at, created_at \
             FROM mls_key_packages WHERE claimed_by_mls_group_id = $1 \
             ORDER BY claimed_at ASC NULLS FIRST, id ASC",
        )
        .bind::<Text, _>(mls_group_id)
        .load::<MlsKeyPackagePgRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(validated_keypackage_row)
        .collect()
    }
}

async fn insert_peer_claim(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &PeerKeyPackageClaimLedgerRecord,
) -> Result<usize, horme::Error> {
    sql_query(
        "INSERT INTO peer_keypackage_claims \
         (source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (source_id, claim_request_token) DO UPDATE SET \
           state=EXCLUDED.state, terminal_receipt=EXCLUDED.terminal_receipt, updated_at=EXCLUDED.updated_at, \
           outcome=EXCLUDED.outcome, consume_receipt=EXCLUDED.consume_receipt, key_package_use=EXCLUDED.key_package_use \
         WHERE peer_keypackage_claims.request_digest=EXCLUDED.request_digest AND ( \
           (peer_keypackage_claims.state='pending' AND EXCLUDED.state='claim_failed') OR \
           (peer_keypackage_claims.keypackage_id IS NULL AND ( \
             (EXCLUDED.state='unaccepted_expired' AND peer_keypackage_claims.key_package_use='single_use' \
               AND peer_keypackage_claims.state IN ('claimed','expired','revoked')) OR \
             (EXCLUDED.state IN ('closed_consumed','closed_invalidated','closed_mixed') \
               AND peer_keypackage_claims.key_package_use <> 'last_resort' AND peer_keypackage_claims.state IN ('pending','claimed','expired','revoked')) OR \
             (EXCLUDED.state='closed_consumed' AND peer_keypackage_claims.key_package_use='single_use' AND peer_keypackage_claims.state='consumed') OR \
             (EXCLUDED.state='closed_mixed' AND peer_keypackage_claims.key_package_use='single_use' AND peer_keypackage_claims.state='consumed' \
               AND jsonb_array_length(peer_keypackage_claims.outcome->'claims')>1))))",
    )
    .bind::<Text, _>(&record.source_id)
    .bind::<Text, _>(&record.claim_request_token)
    .bind::<Text, _>(&record.request_digest)
    .bind::<Text, _>(&record.key_package_use)
    .bind::<Nullable<Text>, _>(&record.keypackage_id)
    .bind::<Nullable<Jsonb>, _>(&record.outcome)
    .bind::<Nullable<Jsonb>, _>(&record.terminal_receipt)
    .bind::<Nullable<Jsonb>, _>(&record.consume_receipt)
    .bind::<Nullable<BigInt>, _>(record.claim_expires_at_unix_ms)
    .bind::<BigInt, _>(record.expires_at)
    .bind::<Text, _>(&record.state)
    .bind::<BigInt, _>(record.updated_at)
    .execute(conn)
    .await
}

async fn insert_peer_claim_strict(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &PeerKeyPackageClaimLedgerRecord,
    reused_join_id: Option<&str>,
) -> PersistenceResult<()> {
    let written = sql_query(
        "INSERT INTO peer_keypackage_claims \
         (source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at, reused_join_id, allocated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, clock_timestamp()) \
         ON CONFLICT (source_id, claim_request_token) DO UPDATE SET \
           allocated_at=EXCLUDED.allocated_at, reused_join_id=EXCLUDED.reused_join_id, key_package_use=EXCLUDED.key_package_use, keypackage_id=EXCLUDED.keypackage_id, \
           outcome=EXCLUDED.outcome, claim_expires_at_unix_ms=EXCLUDED.claim_expires_at_unix_ms, \
           expires_at=EXCLUDED.expires_at, state=EXCLUDED.state, updated_at=EXCLUDED.updated_at \
         WHERE peer_keypackage_claims.state='pending' \
           AND peer_keypackage_claims.request_digest=EXCLUDED.request_digest",
    )
    .bind::<Text, _>(&record.source_id)
    .bind::<Text, _>(&record.claim_request_token)
    .bind::<Text, _>(&record.request_digest)
    .bind::<Text, _>(&record.key_package_use)
    .bind::<Nullable<Text>, _>(&record.keypackage_id)
    .bind::<Nullable<Jsonb>, _>(&record.outcome)
    .bind::<Nullable<Jsonb>, _>(&record.terminal_receipt)
    .bind::<Nullable<Jsonb>, _>(&record.consume_receipt)
    .bind::<Nullable<BigInt>, _>(record.claim_expires_at_unix_ms)
    .bind::<BigInt, _>(record.expires_at)
    .bind::<Text, _>(&record.state)
    .bind::<BigInt, _>(record.updated_at)
    .bind::<Nullable<Text>,_>(reused_join_id)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: request was finalized concurrently".into(),
        ));
    }
    Ok(())
}

async fn load_peer_claim(
    conn: &mut diesel_async::AsyncPgConnection,
    source_id: &str,
    claim_request_token: &str,
) -> PersistenceResult<Option<PeerKeyPackageClaimLedgerRecord>> {
    sql_query(
        "SELECT source_id, claim_request_token, request_digest, key_package_use, keypackage_id, outcome, terminal_receipt, consume_receipt, claim_expires_at_unix_ms, expires_at, state, updated_at \
         FROM peer_keypackage_claims \
         WHERE source_id = $1 AND claim_request_token = $2",
    )
    .bind::<Text, _>(source_id)
    .bind::<Text, _>(claim_request_token)
    .get_result::<PeerKeyPackageClaimPgRow>(conn)
    .await
    .optional()
    .map(|row| row.map(PeerKeyPackageClaimLedgerRecord::from))
    .map_err(PersistenceError::database)
}
#[derive(QueryableByName)]
pub(super) struct MlsKeyPackagePgRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    keypackage_ref: String,
    #[diesel(sql_type = Text)]
    keypackage_digest: String,
    #[diesel(sql_type = Jsonb)]
    owner_actor_id: Value,
    #[diesel(sql_type = Nullable<Jsonb>)]
    effective_scope: Option<Value>,
    #[diesel(sql_type = Text)]
    actor_id: String,
    #[diesel(sql_type = Nullable<Text>)]
    device_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    endpoint_verification_method: Option<String>,
    #[diesel(sql_type = Binary)]
    key_package_bytes: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    capabilities: Value,
    #[diesel(sql_type = Text)]
    capabilities_digest: String,
    #[diesel(sql_type = Bool)]
    last_resort: bool,
    #[diesel(sql_type = Nullable<Text>)]
    last_resort_realm_id: Option<String>,
    #[diesel(sql_type = BigInt)]
    lifetime_not_before: i64,
    #[diesel(sql_type = BigInt)]
    lifetime_not_after: i64,
    #[diesel(sql_type = Nullable<Text>)]
    claimed_by_mls_group_id: Option<String>,
    #[diesel(sql_type = Nullable<Binary>)]
    device_authorize_event_id: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Binary>)]
    agent_key_authorize_event_id: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<BigInt>)]
    claimed_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    claim_expires_at_unix_ms: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    consumed_at: Option<i64>,
    #[diesel(sql_type = BigInt)]
    created_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct PeerKeyPackageClaimPgRow {
    #[diesel(sql_type = Text)]
    source_id: arkret_wire::DidCoreId,
    #[diesel(sql_type = Text)]
    claim_request_token: String,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Text)]
    key_package_use: String,
    #[diesel(sql_type = Nullable<Text>)]
    keypackage_id: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    outcome: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    terminal_receipt: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    consume_receipt: Option<Value>,
    #[diesel(sql_type = Nullable<BigInt>)]
    claim_expires_at_unix_ms: Option<i64>,
    #[diesel(sql_type = BigInt)]
    expires_at: i64,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = BigInt)]
    updated_at: i64,
}

impl From<PeerKeyPackageClaimPgRow> for PeerKeyPackageClaimLedgerRecord {
    fn from(row: PeerKeyPackageClaimPgRow) -> Self {
        Self {
            source_id: row.source_id.into_string(),
            claim_request_token: row.claim_request_token,
            request_digest: row.request_digest,
            key_package_use: row.key_package_use,
            keypackage_id: row.keypackage_id,
            outcome: row.outcome,
            terminal_receipt: row.terminal_receipt,
            consume_receipt: row.consume_receipt,
            claim_expires_at_unix_ms: row.claim_expires_at_unix_ms,
            expires_at: row.expires_at,
            state: row.state,
            updated_at: row.updated_at,
        }
    }
}
/// SQL lookup only. The typed owner and Realm scope must also match.
pub(crate) fn actor_index(actor: &arkret_wire::ActorId) -> PersistenceResult<&str> {
    match actor.as_realm_actor_id() {
        Some(bot) => Ok(bot.bot_id.as_str()),
        None => Ok(actor.require_signing_principal_id()?.as_str()),
    }
}

pub(super) fn validated_keypackage_row(
    row: MlsKeyPackagePgRow,
) -> PersistenceResult<MlsKeyPackageRow> {
    let row = MlsKeyPackageRow {
        id: row.id,
        keypackage_ref: row.keypackage_ref,
        keypackage_digest: row.keypackage_digest,
        owner_actor_id: serde_json::from_value(row.owner_actor_id)
            .map_err(PersistenceError::database)?,
        effective_scope: row
            .effective_scope
            .map(serde_json::from_value)
            .transpose()
            .map_err(PersistenceError::database)?,
        actor_id: row.actor_id,
        device_id: row.device_id,
        endpoint_verification_method: row.endpoint_verification_method,
        key_package_bytes: row.key_package_bytes,
        capabilities: json_string_array(row.capabilities),
        capabilities_digest: row.capabilities_digest,
        last_resort: row.last_resort,
        last_resort_realm_id: row.last_resort_realm_id,
        lifetime_not_before: row.lifetime_not_before,
        lifetime_not_after: row.lifetime_not_after,
        claimed_by_mls_group_id: row.claimed_by_mls_group_id,
        device_authorize_event_id: row
            .device_authorize_event_id
            .as_deref()
            .map(format_authorize_event_id),
        agent_key_authorize_event_id: row
            .agent_key_authorize_event_id
            .as_deref()
            .map(format_authorize_event_id),
        claimed_at: row.claimed_at,
        claim_expires_at_unix_ms: row.claim_expires_at_unix_ms,
        consumed_at: row.consumed_at,
        created_at: row.created_at,
    };
    // An Agent key is indexed by its own principal, while the typed owner
    // identifies its controller Account. Devices use their owner's index.
    if row.agent_key_authorize_event_id.is_some() {
        arkret_wire::DidCoreId::new(row.actor_id.clone()).map_err(PersistenceError::database)?;
        if row.owner_actor_id.as_account_id().is_none() {
            return Err(PersistenceError::SchemaViolation(
                "Agent KeyPackage has no controller Account".into(),
            ));
        }
    } else if row.actor_id != actor_index(&row.owner_actor_id)? {
        return Err(PersistenceError::SchemaViolation(
            "KeyPackage owner and lookup index disagree".into(),
        ));
    }
    row.lifecycle().map_err(|error| {
        PersistenceError::SchemaViolation(format!(
            "stored MLS KeyPackage lifecycle is invalid: {error}"
        ))
    })?;
    Ok(row)
}

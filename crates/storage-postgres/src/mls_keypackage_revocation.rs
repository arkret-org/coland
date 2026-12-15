//! Narrow own-Device cleanup, serialized with its original PCR authority.
use arkret_models_crypto::{KeyPackagesRevokeRequestBody, KeyPackagesRevokeResponseBody};
use arkret_wire::ScopeRef;
use coland_storage::MlsKeyPackageRevokeSigner;

#[derive(diesel::QueryableByName)]
struct StoredOutcome {
    #[diesel(sql_type = diesel::sql_types::Jsonb)]
    outcome: serde_json::Value,
}

use super::*;
use crate::mls::{MlsKeyPackagePgRow, validated_keypackage_row};

fn denied(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}

/// Package locks always precede claim-ledger locks, as on claim and consume.
/// Consumed audit rows and the original signed outcome are never rewritten.
pub(crate) async fn close_claims(
    conn: &mut AsyncPgConnection,
    id: &str,
    at: i64,
) -> PersistenceResult<()> {
    sql_query("UPDATE peer_keypackage_claims SET state='revoked', updated_at=$2 WHERE keypackage_id=$1 AND state IN ('claimed','last_resort_claimed')")
        .bind::<Text,_>(id).bind::<BigInt,_>(at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

fn failure(reference: &str, code: &str) -> arkret_models_crypto::artifacts_keys::Failure {
    arkret_models_crypto::artifacts_keys::Failure {
        keypackage_ref: Some(reference.to_owned()),
        device_id: None,
        reason_code: arkret_wire::ReasonCode::from_wire(code),
        retry_after_ms: None,
    }
}

pub(crate) async fn revoke(
    pool: &PgPool,
    body: &KeyPackagesRevokeRequestBody,
    signer: MlsKeyPackageRevokeSigner<'_>,
) -> PersistenceResult<MlsKeyPackageRevocation> {
    let (owner, event, scope, deadline) = match signer {
        MlsKeyPackageRevokeSigner::Session(gate) => {
            if gate.device_id != body.device_id.as_str() {
                return Err(denied("revoke differs from authenticated Device"));
            }
            (
                arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                    gate.principal_id.clone(),
                    gate.station_id.clone(),
                )),
                &gate.authorization_ref.event_id,
                None,
                None,
            )
        }
        MlsKeyPackageRevokeSigner::Managed {
            authority,
            scope,
            expires_at,
        } => {
            if body.device_id != authority.device_id
                || !matches!(scope, ScopeRef::Realm { .. })
                || !authority.scopes.contains_scope(scope)
            {
                return Err(denied("revoke differs from original Device scope"));
            }
            let input = arkret_models_crypto::keypackages_revoke_signing_input(&body.unsigned())
                .map_err(PersistenceError::database)?;
            arkret_signatures::keypackages::verify_keypackage_signing_input(
                &authority.public_key,
                body.signature.kid.as_str(),
                &input,
                &body.signature,
            )
            .map_err(|_| denied("invalid original Device revoke signature"))?;
            (
                authority.actor_id.clone(),
                &authority.authorization_ref.event_id,
                Some(scope),
                Some(expires_at.min(authority.expires_at)),
            )
        }
    };
    let digest = arkret_canonical::canonical_sha256(body).map_err(PersistenceError::database)?;
    let holder = arkret_canonical::canonical_sha256(&(&owner, &body.device_id, event, scope))
        .map_err(PersistenceError::database)?;
    let refs = body
        .keypackage_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if refs.is_empty() || refs.len() != body.keypackage_refs.len() {
        return Err(PersistenceError::SchemaViolation(
            "KeyPackage revoke refs must be nonempty and unique".into(),
        ));
    }
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        match signer {
            MlsKeyPackageRevokeSigner::Session(gate) => {
                crate::ensure_gate_allowed_in_transaction(conn, gate).await?;
            }
            MlsKeyPackageRevokeSigner::Managed { authority, .. } => {
                crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &authority.realm_id).await?;
                let current = crate::realm_actor_device_authority::current_in_connection(
                    conn, &authority.actor_id, &authority.device_id, Utc::now(),
                ).await?.ok_or_else(||denied("revoke Device is unavailable"))?;
                if current != *authority {
                    return Err(denied("revoke Device authorization instance changed").into());
                }
            }
        }
        // Serialize the exact signed intent, including a replay after package disposal.
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text,_>(&digest).execute(&mut *conn).await?;
        if deadline.is_some_and(|end| Utc::now() >= end) {
            return Err(denied("revoke authorization expired").into());
        }
        if let Some(stored) = sql_query("SELECT outcome FROM mls_keypackage_revocations WHERE holder=$1 AND request_digest=$2")
            .bind::<Text,_>(&holder).bind::<Text,_>(&digest)
            .get_result::<StoredOutcome>(&mut *conn).await.optional()? {
            return Ok(MlsKeyPackageRevocation {
                outcome: serde_json::from_value(stored.outcome).map_err(PersistenceError::database)?,
                records: Vec::new(),
            });
        }
        // Lock in stable order, then preflight the entire batch. A valid own
        // package at another signed scope must not cause partial cleanup.
        let mut rows = BTreeMap::new();
        for reference in refs {
            let row = sql_query("SELECT id,keypackage_ref,keypackage_digest,owner_actor_id,effective_scope,actor_id,device_id,endpoint_verification_method,key_package_bytes,capabilities,capabilities_digest,last_resort,last_resort_realm_id,lifetime_not_before,lifetime_not_after,claimed_by_mls_group_id,device_authorize_event_id,agent_key_authorize_event_id,claimed_at,claim_expires_at_unix_ms,consumed_at,created_at FROM mls_key_packages WHERE keypackage_ref=$1 FOR UPDATE")
                .bind::<Text,_>(&reference).get_result::<MlsKeyPackagePgRow>(&mut *conn).await.optional()?
                .map(validated_keypackage_row).transpose()?;
            let own = row.filter(|row| row.owner_actor_id == owner
                && row.actor_id == owner.signing_principal_id().as_str()
                && row.device_id.as_deref() == Some(body.device_id.as_str())
                && row.device_authorize_event_id.as_deref() == Some(event.as_str())
                && row.agent_key_authorize_event_id.is_none()
                && row.endpoint_verification_method.is_none()
                && row.effective_scope.as_ref() == scope)
                .ok_or_else(|| denied("revoke batch is unavailable to this Device"))?;
            rows.insert(reference, own);
        }
        let at = arkret_canonical::normalize_timestamp_canonical(Utc::now());
        if deadline.is_some_and(|end| at >= end) {
            return Err(denied("revoke authority expired while waiting for package locks").into());
        }
        let mut outcome = KeyPackagesRevokeResponseBody { revoked: vec![], failures: vec![] };
        let mut records = vec![];
        for reference in &body.keypackage_refs {
            let row = rows.remove(reference)
                .ok_or_else(|| PersistenceError::Internal("missing preflighted package".into()))?;
            if row.consumed_at.is_some() || row.claimed_by_mls_group_id.as_deref() == Some("retired") {
                outcome.failures.push(failure(reference, arkret_wire::ErrorCode::KEYPACKAGE_ALREADY_CONSUMED));
                continue;
            }
            // A prior status alone cannot prove this signed batch succeeded.
            if row.claimed_by_mls_group_id.as_deref() == Some("revoked") {
                return Err(PersistenceError::Conflict("revoke has no matching original result".into()).into());
            }
            let next = {
                let claim = MlsKeyPackageClaim {
                    applet_device_scope_guard: None,
                    id: &row.id,
                    target: MlsKeyPackageClaimTarget::Revoke,
                    intended_realm_id: None,
                    device_authorize_event_id: Some(event.as_str()),
                    agent_key_authorize_event_id: None,
                    device_revocation_gate: None,
                    claimed_at: at.timestamp(),
                    claim_expires_at_unix_ms: None,
                };
                let next = apply_key_package_claim(&row, &claim)
                    .ok_or_else(||PersistenceError::Internal("locked own KeyPackage cannot revoke".into()))?;
                let count = sql_query("UPDATE mls_key_packages SET claimed_by_mls_group_id='revoked', claimed_at=NULL, claim_expires_at_unix_ms=NULL WHERE id=$1 AND consumed_at IS NULL")
                    .bind::<Text,_>(&row.id).execute(&mut *conn).await?;
                if count != 1 {
                    return Err(PersistenceError::Internal("locked own KeyPackage disappeared".into()).into());
                }
                close_claims(conn, &row.id, at.timestamp()).await?;
                next
            };
            outcome.revoked.push(reference.clone());
            records.push(next);
        }
        sql_query("INSERT INTO mls_keypackage_revocations (holder,request_digest,outcome) VALUES ($1,$2,$3)")
            .bind::<Text,_>(&holder).bind::<Text,_>(&digest)
            .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(&outcome).map_err(PersistenceError::database)?)
            .execute(&mut *conn).await?;
        Ok(MlsKeyPackageRevocation { outcome, records })
    }).await.map_err(PgTransactionError::into_persistence)
}

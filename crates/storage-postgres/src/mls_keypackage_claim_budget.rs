use arkret_models_crypto::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
use coland_storage::{PeerKeyPackageClaimRateDecision, PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Nullable, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};

use crate::{PgPool, PgTransactionError, pg_conn};

#[derive(QueryableByName)]
struct Attempt {
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Nullable<Text>)]
    rejection_reason: Option<String>,
}

#[derive(QueryableByName)]
struct Clock {
    #[diesel(sql_type = Timestamptz)]
    now: arkret_canonical::Timestamp,
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

// Keep the original intent independently from its short-lived budget counter.
// A still-valid signed intent retains its first decision even if retention
// metadata is damaged; an expired intent cannot become valid by replay.
const PRUNE_ATTEMPTS_SQL: &str = "DELETE FROM keypackage_claim_attempts t WHERE expires_at<=clock_timestamp() \
     AND NOT EXISTS(SELECT 1 FROM keypackage_claim_sources s \
       WHERE s.source_id=t.source_id AND s.claim_request_token=t.claim_request_token \
         AND (s.request_body->>'expires_at')::timestamptz>clock_timestamp())";

// The handler has already authenticated both layers. Only the SDK command
// reaches this boundary; callers cannot choose a reduced identity or digest.
pub(crate) async fn record_attempt(
    pool: &PgPool,
    body: &KeyPackagesClaimRequestBody,
) -> PersistenceResult<PeerKeyPackageClaimRateDecision> {
    body.validate_shape()
        .map_err(|error| PersistenceError::Conflict(format!("claim budget shape: {error}")))?;
    let requester = match (&body.requester_account_id, &body.requester_authorization) {
        (Some(account), PeerKeyPackageRequesterAuthorization::Device { .. }) => {
            format!(
                "account:{}",
                account
                    .canonical_key()
                    .map_err(PersistenceError::database)?
            )
        }
        (
            None,
            PeerKeyPackageRequesterAuthorization::Agent {
                requester_agent_id, ..
            },
        ) => {
            format!("agent:{requester_agent_id}")
        }
        (None, PeerKeyPackageRequesterAuthorization::RealmDevice { .. }) => {
            let actor = body
                .requester_actor_id
                .as_ref()
                .ok_or_else(|| PersistenceError::Conflict("Realm requester absent".into()))?;
            format!(
                "realm:{}",
                arkret_canonical::canonical_json_string(actor)
                    .map_err(PersistenceError::database)?
            )
        }
        _ => {
            return Err(PersistenceError::Conflict(
                "claim budget requester branch".into(),
            ));
        }
    };
    let target = match (&body.target_account_id, &body.target_agent_id) {
        (Some(account), None) => format!(
            "account:{}",
            account
                .canonical_key()
                .map_err(PersistenceError::database)?
        ),
        (None, Some(agent)) => format!("agent:{agent}"),
        (None, None) if body.target_actor_id.is_some() => {
            format!(
                "realm:{}",
                arkret_canonical::canonical_json_string(body.target_actor_id.as_ref().unwrap())
                    .map_err(PersistenceError::database)?
            )
        }
        _ => {
            return Err(PersistenceError::Conflict(
                "claim budget target branch".into(),
            ));
        }
    };
    let requester =
        arkret_canonical::canonical_sha256(&requester).map_err(PersistenceError::database)?;
    let target = arkret_canonical::canonical_sha256(&target).map_err(PersistenceError::database)?;
    let signed_at = match &body.requester_authorization {
        PeerKeyPackageRequesterAuthorization::Device { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::Agent { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::RealmDevice { signed_at, .. } => *signed_at,
    };
    let source = body.service_binding.source_id.as_str();
    let identity = body.claim_request_token.as_str();
    let digest = arkret_canonical::canonical_sha256(body).map_err(PersistenceError::database)?;
    let source_target = arkret_canonical::canonical_sha256(&[source, &target])
        .map_err(PersistenceError::database)?;
    let transaction = arkret_canonical::canonical_json_string(&[source, identity])
        .map_err(PersistenceError::database)?;
    let mut locks = [
        format!("keypackage-claim-budget:requester:{requester}"),
        format!("keypackage-claim-budget:target:{target}"),
        format!("keypackage-claim-budget:source-target:{source_target}"),
        format!("keypackage-claim-budget:transaction:{transaction}"),
    ];
    locks.sort();
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        if let Some(target) = body.target_actor_id.as_ref().and_then(|actor| actor.as_realm_actor_id()) {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &target.realm_id).await?;
            crate::realm_management_archive::require_unfrozen(conn, &target.realm_id).await?;
        }
        for key in locks {
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind::<Text,_>(key).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        }
        // Evaluate after acquiring all writer locks. Process clocks, startup
        // hydration and key rotation cannot reset a shared identity's budget.
        let now = sql_query("SELECT clock_timestamp() AS now").get_result::<Clock>(&mut *conn).await.map_err(PersistenceError::database)?.now;
        if body.expires_at <= now || signed_at > now + jiff::SignedDuration::from_secs(60)
            || body.expires_at <= signed_at || body.expires_at - signed_at > jiff::SignedDuration::from_secs(300) {
            return Ok(PeerKeyPackageClaimRateDecision::Unavailable);
        }
        // Every authenticated branch leaves an exact pre-allocation intent,
        // including Human and Agent claims with no allocated package yet.
        // This records an obligation to reconcile, not accepted membership or
        // permission to install any endpoint in the recovery inventory.
        sql_query("INSERT INTO keypackage_claim_sources(source_id,claim_request_token,request_digest,request_body,governing_realm_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
            .bind::<Text,_>(source).bind::<Text,_>(identity).bind::<Text,_>(&digest)
            .bind::<Jsonb,_>(serde_json::to_value(body).map_err(PersistenceError::database)?)
            .bind::<Nullable<Text>,_>(body.target_actor_id.as_ref().and_then(|actor|actor.as_realm_actor_id()).map(|actor|actor.realm_id.as_str()))
            .execute(&mut *conn).await?;
        let original=sql_query("SELECT request_digest,NULL::text AS rejection_reason FROM keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2")
            .bind::<Text,_>(source).bind::<Text,_>(identity).get_result::<Attempt>(&mut *conn).await?;
        if original.request_digest != digest { return Ok(PeerKeyPackageClaimRateDecision::DuplicateConflict); }
        sql_query(PRUNE_ATTEMPTS_SQL)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if let Some(existing) = sql_query("SELECT request_digest,rejection_reason FROM keypackage_claim_attempts WHERE source_id=$1 AND claim_request_token=$2")
            .bind::<Text,_>(source).bind::<Text,_>(identity).get_result::<Attempt>(&mut *conn).await.optional().map_err(PersistenceError::database)? {
            return Ok(if existing.request_digest != digest { PeerKeyPackageClaimRateDecision::DuplicateConflict }
                else if existing.rejection_reason.is_none() { PeerKeyPackageClaimRateDecision::Allowed }
                else { PeerKeyPackageClaimRateDecision::RateLimited });
        }
        let since = now - jiff::SignedDuration::from_secs(60);
        let mut allowed = true;
        for (column, key) in [("requester_identity", requester.as_str()), ("target_identity", target.as_str()), ("source_target_identity", source_target.as_str())] {
            // All identifiers are compile-time closed literals above.
            let count = sql_query(format!("SELECT COUNT(*) AS count FROM keypackage_claim_attempts WHERE {column}=$1 AND attempted_at>$2"))
                .bind::<Text,_>(key).bind::<Timestamptz,_>(since).get_result::<Count>(&mut *conn).await.map_err(PersistenceError::database)?.count;
            allowed &= count < 5;
        }
        sql_query("INSERT INTO keypackage_claim_attempts(source_id,claim_request_token,request_digest,requester_identity,target_identity,source_target_identity,rejection_reason,attempted_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind::<Text,_>(source).bind::<Text,_>(identity).bind::<Text,_>(&digest).bind::<Text,_>(&requester).bind::<Text,_>(&target).bind::<Text,_>(&source_target)
            .bind::<Nullable<Text>,_>(if allowed { None } else { Some("keypackage_claim_rate_limited") }).bind::<Timestamptz,_>(now).bind::<Timestamptz,_>(body.expires_at + jiff::SignedDuration::from_mins(10))
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        Ok(if allowed { PeerKeyPackageClaimRateDecision::Allowed } else { PeerKeyPackageClaimRateDecision::RateLimited })
    }).await.map_err(|error| error.into_persistence())
}

pub(crate) async fn prune(pool: &PgPool) -> PersistenceResult<usize> {
    let mut conn = crate::pg_db(pool);
    sql_query(PRUNE_ATTEMPTS_SQL)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)
}

//! Recheck the receiving reader and exact signed response before publishing any personal result.
use arkret_models_crypto::{
    ContentRecoveryInventory, ContentRecoveryScopeCleanupRequestBody as Request,
    ContentRecoveryScopeCleanupResponseBody as Response,
};
use coland_storage::{
    PersistenceError, PersistenceResult, RecoveryScopeCleanupAdmission as Admission,
    RecoveryScopeCleanupDelivery as Delivery, RecoveryScopeCleanupSource as Source,
};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Binary, Jsonb, Nullable, Text, Timestamptz};
use horme::RunQueryDsl as _;
use serde_json::json;

use super::unavailable;
use crate::{AsyncPgConnection, JsonPayloadRow};

pub(super) async fn accept(
    conn: &mut AsyncPgConnection,
    intent: i64,
    request: &Request,
    inventory: &ContentRecoveryInventory,
    source: &Source,
    delivery: &Delivery<'_>,
) -> PersistenceResult<Admission> {
    let at = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let authority = delivery.authority;
    let route = &delivery.bundle;
    let account = inventory
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing owning Station"))?;
    if route.realm_id != *request.effective_scope.realm_id()
        || route.realm_id != *authority.realm_id()
        || route.current_generation != authority.current_generation()
        || &route.current_service_id != authority.current_service_id()
        || authority
            .current_assertion_expires_at()
            .is_none_or(|until| at >= until)
    {
        return Err(unavailable(
            "accepted route differs from the current authority",
        ));
    }
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        source,
        &account.station_id,
        authority.current_service_id(),
        at,
    )
    .map_err(unavailable)?;
    let attestation = &source.attestation;
    let (outcome, result) = if let Some(response) = delivery.response {
        let projected =
            arkret_identity::content_scope_cleanup::verify_content_scope_cleanup_delivery(
                response,
                source,
                delivery.original_resolution,
                delivery.delivery_resolution,
                authority,
                at,
            )
            .map_err(unavailable)?;
        let state = if matches!(response, Response::Pending(_)) {
            "pending"
        } else {
            "retired"
        };
        (state, Some(projected))
    } else {
        ("failed_precondition", None)
    };
    let bytes = result
        .as_ref()
        .map(arkret_canonical::canonical_json_bytes)
        .transpose()
        .map_err(unavailable)?;
    let hash = arkret_canonical::canonical_sha256(attestation).map_err(unavailable)?;
    sql_query("SELECT record_content_recovery_cleanup_observation($1,$2,$3,$4,$5)")
        .bind::<BigInt, _>(intent)
        .bind::<Text, _>(&request.delivery_challenge_base64url)
        .bind::<Text, _>(hash)
        .bind::<Text, _>(outcome)
        .bind::<Nullable<Binary>, _>(bytes)
        .execute(&mut *conn)
        .await
        .map_err(super::governor::conflict)?;
    sql_query("INSERT INTO content_recovery_cleanup_receipts(intent_id,challenge,accepted_at,self_request,peer_response,
        authority_bundle,original_resolution,delivery_resolution) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
        ON CONFLICT(intent_id,challenge) DO NOTHING")
        .bind::<BigInt,_>(intent).bind::<Text,_>(&request.delivery_challenge_base64url).bind::<Timestamptz,_>(at)
        .bind::<Jsonb,_>(json!(request)).bind::<Nullable<Binary>,_>(delivery.response.map(arkret_canonical::canonical_json_bytes).transpose().map_err(unavailable)?)
        .bind::<Jsonb,_>(json!(route)).bind::<Nullable<Jsonb>,_>(delivery.original_resolution.map(|r|json!(r)))
        .bind::<Nullable<Jsonb>,_>(delivery.delivery_resolution.map(|r|json!(r))).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if let Some(Response::Retired(retired)) = delivery.response {
        let cleanup = json!(retired.cleanup);
        let key = crate::mls_group_current_states::scope_key(&request.effective_scope)?;
        sql_query("INSERT INTO content_recovery_scope_results(authorization_event_ref,scope_key,winning_commit_id,scope_cleanup)
            VALUES($1,$2,NULL,$3) ON CONFLICT(authorization_event_ref,scope_key) DO NOTHING")
            .bind::<Text,_>(request.authorization_event_ref.as_str()).bind::<Text,_>(&key)
            .bind::<Jsonb,_>(&cleanup).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        let held = sql_query(
            "SELECT scope_cleanup AS payload FROM content_recovery_scope_results
            WHERE authorization_event_ref=$1 AND scope_key=$2 FOR SHARE",
        )
        .bind::<Text, _>(request.authorization_event_ref.as_str())
        .bind::<Text, _>(&key)
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if held.payload != cleanup {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: recovery scope already settled".into(),
            ));
        }
        super::super::recovery_cleanup::publish(conn, inventory).await?;
    }
    Ok(result
        .map(Admission::Accepted)
        .unwrap_or(Admission::FailedPrecondition))
}

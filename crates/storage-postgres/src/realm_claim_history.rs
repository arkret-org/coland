//! Immutable original Station method history for Realm target claims.
use arkret_models_identity::AuthenticatedServiceResolution;
use coland_storage::{PeerKeyPackageClaimAttempt, PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "capability_denied: original Realm claim history: {detail}"
    ))
}
#[derive(QueryableByName)]
struct History {
    #[diesel(sql_type = Jsonb)]
    resolution: Value,
    #[diesel(sql_type = Jsonb)]
    outcome: Value,
}
#[derive(QueryableByName)]
struct RealmRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
}

/// A local destination can have both a source and a recipient journal. A
/// conflicting digest in any one of them rules out reusing the token.
pub(crate) async fn digest_matches(
    conn: &mut AsyncPgConnection,
    source_id: &str,
    token: &str,
    digest: &str,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct Check {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        matches: bool,
    }
    Ok(sql_query("SELECT NOT EXISTS(
      SELECT FROM ordinary_keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest<>$3
      UNION ALL SELECT FROM realm_keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest<>$3
      UNION ALL SELECT FROM keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest<>$3
      UNION ALL SELECT FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_token=$2 AND request_digest<>$3
    ) AS matches")
        .bind::<Text,_>(source_id).bind::<Text,_>(token).bind::<Text,_>(digest)
        .get_result::<Check>(conn).await.map_err(PersistenceError::database)?.matches)
}

/// Serialize the source journal insert across native Realm and Account paths.
/// The forward preflight alone cannot resolve a pair of concurrent first uses.
pub(crate) async fn lock_source_token(
    conn: &mut AsyncPgConnection,
    source_id: &str,
    token: &str,
    digest: &str,
) -> PersistenceResult<()> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!("keypackage-source:{source_id}:{token}"))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    if !digest_matches(conn, source_id, token, digest).await? {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: claim source token has another request digest".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn original(
    conn: &mut AsyncPgConnection,
    claim_request_token: &str,
    request_digest: &str,
) -> PersistenceResult<Option<arkret_models_crypto::KeyPackagesClaimRequestBody>> {
    let rows = sql_query("SELECT request_body AS payload FROM keypackage_claim_sources WHERE claim_request_token=$1 AND request_digest=$2 UNION SELECT request_body AS payload FROM realm_keypackage_claim_sources WHERE claim_request_token=$1 AND request_digest=$2 UNION SELECT request_body AS payload FROM ordinary_keypackage_claim_sources WHERE claim_request_token=$1 AND request_digest=$2 LIMIT 2")
        .bind::<Text,_>(claim_request_token).bind::<Text,_>(request_digest)
        .get_results::<crate::JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    if rows.len() > 1 {
        return Err(invalid("ambiguous original request"));
    }
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let request: arkret_models_crypto::KeyPackagesClaimRequestBody =
        serde_json::from_value(row.payload).map_err(invalid)?;
    request.validate_shape().map_err(invalid)?;
    if request.claim_request_token.as_str() != claim_request_token
        || arkret_canonical::canonical_sha256(&request).map_err(invalid)? != request_digest
    {
        return Err(invalid("original request digest mismatch"));
    }
    Ok(Some(request))
}

/// Recover only the exact private command whose digest the signed receipt covers.
pub(crate) async fn verified_command(
    conn: &mut AsyncPgConnection,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
) -> PersistenceResult<arkret_models_crypto::KeyPackagesClaimRequestBody> {
    let receipt = &outcome.claim_receipt;
    let request = original(
        conn,
        receipt.claim_request_token.as_str(),
        receipt.request_digest.as_str(),
    )
    .await?
    .ok_or_else(|| invalid("original KeyPackage command unavailable"))?;
    outcome.validate_for_request(&request).map_err(invalid)?;
    Ok(request)
}

pub(crate) async fn lock_mutation(
    conn: &mut AsyncPgConnection,
    source_id: &str,
    claim_request_token: &str,
) -> PersistenceResult<()> {
    let row=sql_query("SELECT governing_realm_id AS realm_id FROM keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND governing_realm_id IS NOT NULL")
        .bind::<Text,_>(source_id).bind::<Text,_>(claim_request_token)
        .get_result::<RealmRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = row {
        let realm = arkret_wire::RealmId::new(row.realm_id).map_err(invalid)?;
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
        crate::realm_management_archive::require_unfrozen(conn, &realm).await?;
    }
    Ok(())
}

pub(crate) async fn retain(
    conn: &mut AsyncPgConnection,
    attempt: &PeerKeyPackageClaimAttempt<'_>,
) -> PersistenceResult<()> {
    let Some(admission) = &attempt.admission else {
        return Ok(());
    };
    // Keep every accepted participant command in the KeyPackage/ledger CAS.
    // Ordinary budget-only failures remain eligible for normal expiry pruning.
    let request = &admission.request;
    let original = serde_json::to_value(request).map_err(invalid)?;
    sql_query("INSERT INTO keypackage_claim_sources(source_id,claim_request_token,request_digest,request_body,governing_realm_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(&attempt.ledger.source_id)
        .bind::<Text,_>(&attempt.ledger.claim_request_token)
        .bind::<Text,_>(&attempt.ledger.request_digest)
        .bind::<Jsonb,_>(&original)
        .bind::<Nullable<Text>,_>(request.target_actor_id.as_ref().and_then(|actor|actor.as_realm_actor_id()).map(|actor|actor.realm_id.as_str()))
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let retained = sql_query("SELECT request_body AS payload FROM keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3")
        .bind::<Text,_>(&attempt.ledger.source_id).bind::<Text,_>(&attempt.ledger.claim_request_token)
        .bind::<Text,_>(&attempt.ledger.request_digest)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if retained.is_none_or(|row| row.payload != original) {
        return Err(invalid("accepted original differs from its claim ledger"));
    }
    let resolution = admission
        .claim_issuer_resolution
        .as_ref()
        .ok_or_else(|| invalid("issuing Station history is absent"))?;
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        attempt
            .ledger
            .outcome
            .clone()
            .ok_or_else(|| invalid("claim outcome absent"))?,
    )
    .map_err(invalid)?;
    arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
        &outcome, resolution,
    )
    .map_err(invalid)?;
    // The authenticated source is about to receive a hosted KeyPackage.
    // Share the exact allocation transaction, including last-resort and
    // post-join claims. A Realm target is never guessed from its principal.
    if let Some(target) = request
        .target_account_id
        .as_ref()
        .or(request.target_agent_account_id.as_ref())
        && target.station_id == request.service_binding.destination_id
        && target.station_id != request.service_binding.source_id
    {
        crate::account_status::home_seal::register(
            conn,
            std::slice::from_ref(target),
            &request.service_binding.source_id,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    }
    if admission.request.target_actor_id.is_none() {
        sql_query("UPDATE keypackage_claim_sources SET claim_issuer_resolution=$3 WHERE source_id=$1 AND claim_request_token=$2")
            .bind::<Text,_>(&attempt.ledger.source_id).bind::<Text,_>(&attempt.ledger.claim_request_token)
            .bind::<Jsonb,_>(serde_json::to_value(resolution).map_err(invalid)?)
            .execute(conn).await.map_err(PersistenceError::database)?;
        return Ok(());
    }
    let receipt = &outcome.claim_receipt;
    let authority = receipt
        .claim_authority_ref
        .as_ref()
        .ok_or_else(|| invalid("original governance reference absent"))?;
    if resolution.service_kind != "station" {
        return Err(invalid("claim issuer is not a Station"));
    }
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_claim_receipt_signature(
        receipt, resolution,
    )
    .map_err(invalid)?;
    crate::realm_management_history::require_issuer(
        conn,
        admission
            .request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &receipt.destination_id,
        Some(authority),
        receipt.claimed_at,
    )
    .await?;
    sql_query("INSERT INTO realm_claim_issuer_histories(realm_id,source_id,claim_request_token,resolution) VALUES($1,$2,$3,$4)")
        .bind::<Text,_>(admission.request.intended_scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
        .bind::<Text,_>(&attempt.ledger.source_id)
        .bind::<Text,_>(&attempt.ledger.claim_request_token)
        .bind::<Jsonb,_>(serde_json::to_value(resolution).map_err(invalid)?)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    source_id: &str,
    claim_request_token: &str,
) -> PersistenceResult<Option<AuthenticatedServiceResolution>> {
    let row = sql_query("SELECT h.resolution,COALESCE(c.outcome,h.closed_claim_outcome) AS outcome FROM realm_claim_issuer_histories h JOIN peer_keypackage_claims c ON c.source_id=h.source_id AND c.claim_request_token=h.claim_request_token WHERE h.source_id=$1 AND h.claim_request_token=$2")
        .bind::<Text,_>(source_id).bind::<Text,_>(claim_request_token)
        .get_result::<History>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(row.outcome).map_err(invalid)?;
    let resolution: AuthenticatedServiceResolution =
        serde_json::from_value(row.resolution).map_err(invalid)?;
    let request = verified_command(conn, &outcome).await?;
    let receipt = &outcome.claim_receipt;
    if receipt.source_id.as_str() != source_id
        || receipt.claim_request_token.as_str() != claim_request_token
        || request.target_actor_id.is_none()
        || resolution.service_kind != "station"
    {
        return Err(invalid("frozen history belongs to another claim"));
    }
    arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
        &outcome,
        &resolution,
    )
    .map_err(invalid)?;
    crate::realm_management_history::require_issuer(
        conn,
        request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &receipt.destination_id,
        Some(
            receipt
                .claim_authority_ref
                .as_ref()
                .ok_or_else(|| invalid("original governance reference absent"))?,
        ),
        receipt.claimed_at,
    )
    .await?;
    Ok(Some(resolution))
}

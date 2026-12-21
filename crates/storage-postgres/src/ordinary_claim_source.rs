//! Home-Station ordinary requester intents, independent of destination custody.

use arkret_models_crypto::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
use arkret_wire::DidCoreId;
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection as _;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{PgPool, PgTransactionError, pg_conn};

fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: ordinary claim origin {detail}"))
}

fn require_window(
    request: &KeyPackagesClaimRequestBody,
    transport_expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let signed_at = match &request.requester_authorization {
        PeerKeyPackageRequesterAuthorization::Device { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::Agent { signed_at, .. } => *signed_at,
        _ => return Err(denied("does not accept a Realm requester")),
    };
    let now = arkret_canonical::Timestamp::now();
    if now >= transport_expires_at
        || now >= request.expires_at
        || signed_at > now + jiff::SignedDuration::from_secs(60)
        || request.expires_at <= signed_at
        || request.expires_at - signed_at > jiff::SignedDuration::from_secs(300)
    {
        return Err(denied("request or transport window ended"));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Source {
    #[diesel(sql_type = Jsonb)]
    actor_id: serde_json::Value,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Jsonb)]
    request_body: serde_json::Value,
    #[diesel(sql_type = Text)]
    authorization_event_ref: String,
    #[diesel(sql_type = Text)]
    authorization_commit_id: String,
}

/// Include only stable slot coordinates. Renewing a signature or changing a nonce
/// cannot discard an unresolved result or reset a reservation's backoff.
fn allocation_slot(request: &KeyPackagesClaimRequestBody) -> PersistenceResult<Option<String>> {
    let tuple = if let Some(receipt) = &request.mls_join_admission_receipt {
        let reservation = &receipt.reservation;
        serde_json::json!([
            "join",
            reservation.issuer_station_id,
            reservation.admission_id
        ])
    } else if let Some(grant) = &request.leaf_allocation {
        serde_json::json!([
            "leaf",
            grant.effective_scope,
            grant.target_membership_commit_id,
            grant.target.actor_id,
            grant.target.endpoint,
            grant.target.authorization_event_ref,
            grant.replaced_leaf
        ])
    } else {
        return Ok(None);
    };
    arkret_canonical::canonical_sha256(&tuple)
        .map(Some)
        .map_err(denied)
}

async fn require_slot_retry(
    conn: &mut diesel_async::AsyncPgConnection,
    request: &KeyPackagesClaimRequestBody,
    slot: &str,
) -> PersistenceResult<()> {
    let prior = sql_query("SELECT jsonb_build_object('id', s.claim_request_token, 'state', p.state,
            'terminal', p.terminal_receipt, 'attempts', count(*) OVER (),
            'closed_at', p.updated_at) AS payload
        FROM ordinary_keypackage_claim_sources s LEFT JOIN peer_keypackage_claims p
          USING (source_id, claim_request_token, request_digest)
        WHERE s.source_id=$1 AND s.allocation_slot=$2 ORDER BY s.recorded_at DESC, s.claim_request_token DESC LIMIT 1")
        .bind::<Text,_>(request.service_binding.source_id.as_str()).bind::<Text,_>(slot)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(prior) = prior else { return Ok(()) };
    if prior.payload["id"].as_str() == Some(request.claim_request_token.as_str()) {
        return Ok(());
    }
    let terminal = &prior.payload["terminal"];
    let zero =
        prior.payload["state"] == "claim_failed" && terminal["terminal_state"] == "never_claimed";
    let unused = prior.payload["state"] == "unaccepted_expired"
        && terminal["terminal_state"] == "unaccepted_expired";
    if !zero && !(unused && request.leaf_allocation.is_some()) {
        return Err(denied(
            "previous slot attempt has no qualifying terminal receipt",
        ));
    }
    if request.mls_join_admission_receipt.is_some() {
        let failures = prior.payload["attempts"]
            .as_u64()
            .ok_or_else(|| denied("missing attempt count"))?;
        let closed = prior.payload["closed_at"]
            .as_i64()
            .ok_or_else(|| denied("missing terminal timestamp"))?;
        let wait = 60_i64.saturating_mul(1_i64 << failures.saturating_sub(1).min(56));
        // The ledger timestamp is stored in whole seconds. Round upward to avoid early dispatch.
        if arkret_canonical::Timestamp::now().as_second()
            < closed.saturating_add(1).saturating_add(wait)
        {
            return Err(denied("original reservation is in backoff"));
        }
    }
    Ok(())
}

/// This is pre-dispatch retention, not a reservation, membership proof or a
/// permission to install a remote leaf. Even a crash before outbox enqueue
/// leaves an obligation for the recovery coordinator to reconcile.
pub(crate) async fn prepare(
    pool: &PgPool,
    request: &KeyPackagesClaimRequestBody,
    transport_expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    let request_realm_id = request
        .intended_scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    request.validate_shape().map_err(denied)?;
    if arkret_canonical::Timestamp::now() >= transport_expires_at {
        return Err(denied("transport window ended"));
    }
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let local = sql_query("SELECT to_jsonb(station_id) AS payload FROM device_inventory_station WHERE singleton")
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()
            .map_err(PersistenceError::database)?.ok_or_else(|| denied("has no native Station"))?;
        let station: DidCoreId = serde_json::from_value(local.payload).map_err(denied)?;
        let (endpoint, actor, authorization) = crate::mls_keypackage_claim_endpoints::ordinary_requester(
            conn, request, &station
        ).await?;
        let mut realms = vec![endpoint.realm()];
        if request.mls_join_admission_receipt.is_some() {
            realms.push(&request_realm_id);
        }
        realms.sort_unstable();
        realms.dedup();
        for realm in realms {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            crate::realm_management_archive::require_unfrozen(conn, realm).await?;
        }
        let authority = crate::authority_commit::locked_authority(conn, endpoint.realm()).await?
            .ok_or_else(|| denied("PCR authority is absent"))?;
        if authority.service_id != station {
            return Err(denied("PCR is not governed by this home Station").into());
        }
        crate::boxed_future(|| endpoint.require_current(conn)).await?;
        crate::mls_keypackage_claim_endpoints::require_local_requester_signature(conn, request).await?;
        let digest = arkret_canonical::canonical_sha256(request).map_err(denied)?;
        let body = serde_json::to_value(request).map_err(denied)?;
        let actor = serde_json::to_value(actor).map_err(denied)?;
        // Only the authenticated original may be relayed after its execution
        // window. The destination then returns its ledger or refuses allocation.
        if let Some(receipt) = &request.mls_join_admission_receipt {
            let r = &receipt.reservation;
            let registered = sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM mls_join_receipt_attempts a
                JOIN mls_join_receipt_journals j USING(issuer_station_id,admission_id)
                WHERE a.issuer_station_id=$1 AND a.admission_id=$2 AND a.claim_request_token=$3 AND j.receipt=$4 AND j.claim_terminal_receipt IS NULL)) AS payload")
                .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Text,_>(request.claim_request_token.as_str()).bind::<Jsonb,_>(serde_json::json!(receipt))
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            if registered.payload != true { return Err(denied("claim differs from its issued journal attempt").into()); }
        }
        let original = sql_query("SELECT s.actor_id,s.request_digest,s.request_body,e.envelope->>'event_id' AS authorization_event_ref,s.authorization_commit_id FROM ordinary_keypackage_claim_sources s JOIN canonical_events e ON e.pk=s.authorization_event_pk WHERE s.source_id=$1 AND s.claim_request_token=$2 FOR SHARE OF s,e")
            .bind::<Text, _>(station.as_str()).bind::<Text, _>(request.claim_request_token.as_str())
            .get_result::<Source>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        if let Some(original) = original {
            if original.actor_id != actor || original.request_digest != digest || original.request_body != body
                || original.authorization_event_ref != authorization.event_id.as_str()
                || original.authorization_commit_id != authorization.commit_id.as_str()
            {
                return Err(PersistenceError::Conflict("duplicate_conflict: ordinary claim source identity already has another intent".into()).into());
            }
            if arkret_canonical::Timestamp::now() >= transport_expires_at {
                return Err(denied("transport window ended").into());
            }
            return Ok(false);
        }
        require_window(request, transport_expires_at)?;
        let slot = allocation_slot(request)?;
        if let Some(slot) = slot.as_deref() {
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind::<Text,_>(slot).execute(&mut *conn).await.map_err(PersistenceError::database)?;
            require_slot_retry(conn, request, slot).await?;
        }
        let inserted = sql_query("INSERT INTO ordinary_keypackage_claim_sources(source_id,claim_request_token,actor_id,request_digest,request_body,authorization_event_pk,authorization_commit_id,allocation_slot) SELECT $1,$2,$3,$4,$5,e.pk,$7,$8 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$6 AND e.state='committed' AND c.commit_id=$7 ON CONFLICT(source_id,claim_request_token) DO NOTHING")
            .bind::<Text, _>(station.as_str()).bind::<Text, _>(request.claim_request_token.as_str())
            .bind::<Jsonb, _>(&actor).bind::<Text, _>(&digest).bind::<Jsonb, _>(&body)
            .bind::<Binary, _>(authorization.event_id.token_bytes().to_vec())
            .bind::<Text, _>(authorization.commit_id.as_str())
            .bind::<diesel::sql_types::Nullable<Text>, _>(slot)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if inserted != 1 {
            // A concurrent writer or a missing authorization must never
            // authorize a dispatch with unverified source bytes.
            return Err(PersistenceError::Conflict("temporarily_unavailable: retry original claim source".into()).into());
        }
        if let Some(receipt) = &request.mls_join_admission_receipt {
            let r = &receipt.reservation;
            let join = request.target_membership_commit_id.as_ref().ok_or_else(|| denied("missing membership commit"))?;
            crate::mls_keypackage_claim_admission::require_current_generation(
                conn, &r.realm_id, &r.target.actor_id, join, &station, true,
            ).await?;
            // C has the signed Event in its own private journal. Bind this
            // exact original to the accepted J before dispatch becomes possible.
            let observed = sql_query("SELECT to_jsonb(e.envelope=j.reservation_request->'event') AS payload
                FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                JOIN mls_join_receipt_journals j ON j.issuer_station_id=$3 AND j.admission_id=$4
                WHERE c.realm_id=$1 AND c.commit_id=$2")
                .bind::<Text,_>(r.realm_id.as_str()).bind::<Text,_>(join.as_str())
                .bind::<Text,_>(station.as_str()).bind::<Text,_>(&r.admission_id)
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(|| PersistenceError::Conflict("temporarily_unavailable: accepted membership original unavailable".into()))?;
            if observed.payload != true { return Err(denied("membership commit differs from the original signed reservation").into()); }
        }
        // All writer waits happened under the same PCR fence as recovery.
        crate::boxed_future(|| endpoint.require_current(conn)).await?;
        require_window(request, transport_expires_at)?;
        Ok(true)
    }).await.map_err(PgTransactionError::into_persistence)
}

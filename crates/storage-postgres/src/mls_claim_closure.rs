//! H freezes a minimal original-C receipt at one cut of the claim ledger.
use arkret_models_crypto::{
    KeyPackageClaimRecord, KeyPackageClaimTerminalState as Terminal, KeyPackagesClaimResponseBody,
};
use coland_storage::ClaimClosureSigner;

use crate::*;

pub(crate) async fn entry_state(
    conn: &mut AsyncPgConnection,
    source: &str,
    request: &str,
    entry: &KeyPackageClaimRecord,
) -> PersistenceResult<Option<Terminal>> {
    let proof = &entry.claim_attestation;
    let facts=sql_query("SELECT jsonb_build_object(
        'consume', COALESCE(b.consume_receipt,CASE WHEN l.consume_receipt #>> '{recipient_durable_receipt,claim_id}'=$3
            AND l.consume_receipt->>'request_digest'=l.consume_request_digest THEN l.consume_receipt END),
        'welcome', b.welcome_id, 'digest', b.welcome_digest, 'delivery', w.state,
        'governance', f.proof, 'winner', rw.commit_event_ref, 'slot_winner', a.winning_claim_id)
        AS payload FROM peer_keypackage_claims l
        LEFT JOIN mls_post_join_allocations a ON a.keypackage_id=l.keypackage_id
        LEFT JOIN keypackage_claim_welcome_bindings b ON b.source_id=l.source_id AND b.claim_request_token=l.claim_request_token AND b.claim_id=$3
        LEFT JOIN mls_welcome_deliveries w ON w.welcome_id=b.welcome_id AND w.keypackage_claim_ref=b.claim_id
        LEFT JOIN mls_recipient_claim_winners rw ON rw.source_id=l.source_id AND rw.claim_request_token=l.claim_request_token AND rw.claim_id=$3
        LEFT JOIN mls_claim_entry_finalities f ON f.source_id=l.source_id AND f.claim_request_token=l.claim_request_token AND f.claim_id=$3
        WHERE l.source_id=$1 AND l.claim_request_token=$2")
        .bind::<Text,_>(source).bind::<Text,_>(request).bind::<Text,_>(&entry.claim_id)
        .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?.payload;
    if facts["slot_winner"]
        .as_str()
        .is_some_and(|winner| winner != proof.claim_id.as_str())
    {
        return Ok(Some(Terminal::ClosedInvalidated));
    }
    let consumed = if !facts["consume"].is_null() {
        let receipt: arkret_models_crypto::KeyPackageConsumeReceipt =
            serde_json::from_value(facts["consume"].clone()).map_err(PersistenceError::database)?;
        if receipt.validate_shape().is_err()
            || receipt.recipient_durable_receipt.claim_id != proof.claim_id
            || Some(receipt.recipient_durable_receipt.welcome_ref.as_str())
                != facts["welcome"].as_str()
            || Some(receipt.recipient_durable_receipt.welcome_digest.as_str())
                != facts["digest"].as_str()
        {
            return Ok(None);
        }
        if facts["delivery"] == "delivered" {
            return Ok(Some(Terminal::ClosedConsumed));
        }
        true
    } else {
        false
    };
    if !consumed && !facts["governance"].is_null() {
        let g: arkret_wire::MlsClaimFinalityProof =
            serde_json::from_value(facts["governance"].clone())
                .map_err(PersistenceError::database)?;
        if g.claim_attestation != *proof {
            return Err(PersistenceError::Internal(
                "stored finality differs from original H proof".into(),
            ));
        }
        if g.commit_event_ref.is_none() {
            return Ok((g.checked_at >= proof.expires_at
                && facts["welcome"].is_null()
                && facts["winner"].is_null())
            .then_some(Terminal::UnacceptedExpired));
        }
    }
    if facts["delivery"] != "invalidated" && !permanently_invalidated(conn, proof).await? {
        return Ok(None);
    }
    // The exact old endpoint can never receive this ciphertext again. Retain the
    // independent consume receipt, even when revocation ended the ACK obligation.
    if facts["delivery"] == "queued" {
        sql_query("UPDATE mls_welcome_deliveries SET state='invalidated' WHERE keypackage_claim_ref=$1 AND welcome_id=$2 AND state IN ('queued','deferred')")
            .bind::<Text,_>(proof.claim_id.as_str()).bind::<Nullable<Text>,_>(facts["welcome"].as_str())
            .execute(conn).await.map_err(PersistenceError::database)?;
    }
    Ok(Some(if consumed {
        Terminal::ClosedConsumed
    } else {
        Terminal::ClosedInvalidated
    }))
}

async fn permanently_invalidated(
    conn: &mut AsyncPgConnection,
    proof: &arkret_wire::KeyPackageClaimAttestation,
) -> PersistenceResult<bool> {
    let closed = sql_query(
        "SELECT EXISTS(SELECT 1 FROM mls_recipient_claim_winners w
        JOIN canonical_events e ON e.envelope->>'event_id'=w.commit_event_ref
        WHERE w.claim_id=$1 AND own_terminal_covers_commit(e.pk,$2)
        UNION ALL SELECT 1 FROM stream_commits j WHERE j.commit_id=$3 AND j.realm_id=$4
        AND own_terminal_covers_commit(j.event_pk,$2)) AS present",
    )
    .bind::<Text, _>(proof.claim_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(proof.actor_id))
    .bind::<Nullable<Text>, _>(
        proof
            .target_membership_commit_id
            .as_ref()
            .map(|j| j.as_str()),
    )
    .bind::<Text, _>(
        proof
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .get_result::<Presence>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if closed.present {
        return Ok(true);
    }
    // A later, accepted departure on this same authoritative stream ends exactly J.
    // A missing current row or incomplete replica supplies no such fact.
    if let Some(join) = &proof.target_membership_commit_id {
        let ended = sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits j JOIN canonical_events je ON je.pk=j.event_pk
            JOIN stream_commits d ON d.stream_key=j.stream_key AND d.stream_position>j.stream_position
            JOIN canonical_events de ON de.pk=d.event_pk
            WHERE j.commit_id=$1 AND je.realm_id=$2 AND je.kind='ak.member.state' AND je.state='committed'
            AND je.envelope#>'{payload,member_actor_id}'=$3 AND je.envelope#>>'{payload,membership}'='join'
            AND de.kind='ak.member.state' AND de.state='committed' AND de.envelope#>'{payload,member_actor_id}'=$3
            AND de.envelope#>>'{payload,membership}' IN ('leave','ban')) AS present")
            .bind::<Text,_>(join.as_str()).bind::<Text,_>(proof.intended_scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(serde_json::json!(proof.actor_id))
            .get_result::<Presence>(&mut *conn).await.map_err(PersistenceError::database)?;
        if ended.present {
            return Ok(true);
        }
    }
    if let arkret_wire::EndpointId::AgentRuntime {
        verification_method,
    } = &proof.endpoint
    {
        let ended = sql_query("SELECT EXISTS(SELECT 1 FROM canonical_events a JOIN stream_commits ca ON ca.event_pk=a.pk
            JOIN stream_commits cb ON cb.stream_key=ca.stream_key AND cb.stream_position>ca.stream_position
            JOIN canonical_events b ON b.pk=cb.event_pk WHERE a.id=$1 AND a.kind='ak.agent.key.authorize' AND a.state='committed'
            AND a.envelope#>>'{payload,agent_id}'=$2 AND a.envelope#>>'{payload,public_key,verification_method}'=$3
            AND b.state='committed' AND b.envelope#>>'{payload,agent_id}'=$2 AND
            ((b.kind='ak.agent.key.revoke' AND b.envelope#>>'{payload,key_id}'=a.envelope#>>'{payload,key_id}')
             OR (b.kind='ak.agent.key.authorize' AND b.envelope#>>'{payload,expected_control_commit_id}' IS NOT NULL))) AS present")
            .bind::<Binary,_>(proof.authorization_event_ref.token_bytes().to_vec())
            .bind::<Text,_>(proof.actor_id.require_signing_principal_id()?.as_str()).bind::<Text,_>(verification_method.as_str())
            .get_result::<Presence>(&mut *conn).await.map_err(PersistenceError::database)?;
        if ended.present {
            return Ok(true);
        }
    }
    // An accepted replacement roster ends the old authorization instance.
    // A pause alone is reversible and is not evidence of final rejection.
    if let (Some(subject), arkret_wire::EndpointId::Device { device_id }) =
        (proof.actor_id.as_realm_actor_id(), &proof.endpoint)
    {
        let ended = sql_query("SELECT EXISTS(
            SELECT 1 FROM canonical_events a JOIN stream_commits ca ON ca.event_pk=a.pk
            JOIN stream_commits cb ON cb.stream_key=ca.stream_key AND cb.stream_position>ca.stream_position
            JOIN canonical_events b ON b.pk=cb.event_pk
            WHERE a.id=$1 AND ca.realm_id=$2 AND ca.stream_ref->>'kind'='realm_control'
            AND a.state='committed' AND b.state='committed'
            AND ((a.kind='ak.realm.actor.create' AND a.envelope->>'event_id'=$3)
              OR (a.kind='ak.realm.actor.update' AND a.envelope#>>'{payload,bot_id}'=$4))
            AND a.envelope#>'{payload,active_endpoint_keys}' @> $5
            AND ((b.kind='ak.realm.actor.update' AND b.envelope#>>'{payload,bot_id}'=$4
                  AND jsonb_typeof(b.envelope#>'{payload,active_endpoint_keys}')='array')
              OR (b.kind='ak.realm.actor.status.set' AND b.envelope#>'{payload,target_actor_id}'=$6
                  AND b.envelope#>>'{payload,state}'='retired'))) AS present")
            .bind::<Binary,_>(proof.authorization_event_ref.token_bytes().to_vec())
            .bind::<Text,_>(subject.realm_id.as_str())
            .bind::<Text,_>(subject.bot_id.event_id().as_str())
            .bind::<Text,_>(subject.bot_id.as_str())
            .bind::<Jsonb,_>(serde_json::json!([{"device_id":device_id}]))
            .bind::<Jsonb,_>(serde_json::json!(proof.actor_id))
            .get_result::<Presence>(&mut *conn).await.map_err(PersistenceError::database)?;
        if ended.present {
            return Ok(true);
        }
    }
    // A signed, committed revocation of this exact authorization instance is
    // conclusive even if G's Add decision has not been replicated to H.
    if let (Some(account), arkret_wire::EndpointId::Device { device_id }) =
        (proof.actor_id.as_account_id(), &proof.endpoint)
    {
        let revoked = sql_query(
            "SELECT to_jsonb(event_id) AS payload FROM device_revocation_targets
            WHERE selector->>'principal_id'=$1 AND selector->>'station_id'=$2
            AND selector->>'device_id'=$3 AND selector#>>'{authorization_ref,event_id}'=$4 LIMIT 1",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .bind::<Text, _>(device_id.as_str())
        .bind::<Text, _>(proof.authorization_event_ref.as_str())
        .get_result::<JsonPayloadRow>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if revoked.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(diesel::QueryableByName)]
struct Presence {
    #[diesel(sql_type=diesel::sql_types::Bool)]
    present: bool,
}

pub(crate) async fn freeze(
    pool: &PgPool,
    source: &str,
    request: &str,
    digest: &str,
    issuer: &arkret_wire::DidCoreId,
    sign: &ClaimClosureSigner<'_>,
) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_,PgTransactionError,_>(async |conn| {
        let Some(row)=sql_query("SELECT outcome AS payload FROM peer_keypackage_claims
            WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3 AND keypackage_id IS NOT NULL
            AND key_package_use='single_use' AND state IN ('claimed','consumed','revoked','expired')
            AND outcome IS NOT NULL AND expires_at<=$4 FOR UPDATE")
            .bind::<Text,_>(source).bind::<Text,_>(request).bind::<Text,_>(digest)
            .bind::<BigInt,_>(arkret_canonical::Timestamp::now().as_second()).get_result::<JsonPayloadRow>(&mut *conn)
            .await.optional()? else {return Ok(())};
        let batch:KeyPackagesClaimResponseBody=serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let intent_row = sql_query("SELECT request_body AS payload FROM keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3 FOR SHARE")
.bind::<Text,_>(source).bind::<Text,_>(request).bind::<Text,_>(digest)
.get_result::<JsonPayloadRow>(&mut *conn).await?;
let intent: arkret_models_crypto::KeyPackagesClaimRequestBody=serde_json::from_value(intent_row.payload).map_err(PersistenceError::database)?;
batch.validate_for_request(&intent).map_err(PersistenceError::database)?;
        let at=arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let original=&batch.claim_receipt;
        if original.source_id.as_str()!=source || original.claim_request_token.as_str()!=request || original.request_digest.as_str()!=digest
            || at < original.expires_at+jiff::SignedDuration::from_mins(10) {return Ok(())}
        if let Some(actor) = intent.target_actor_id.as_ref().and_then(arkret_wire::ActorId::as_realm_actor_id) {
            let authority = sql_query("SELECT to_jsonb(service_id) AS payload FROM realm_authorities WHERE realm_id=$1 FOR SHARE")
                .bind::<Text,_>(actor.realm_id.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional()?;
            if authority.is_none_or(|row| row.payload != issuer.as_str()) ||
                crate::realm_management_archive::is_frozen(conn, &actor.realm_id).await? {
                return Ok(());
            }
            if crate::realm_claim_history::read(conn,source,request).await?.is_none() {
                return Ok(());
            }
        } else if &original.destination_id != issuer {
            return Ok(());
        }
        let mut result=None;
        for entry in &batch.claims {
            if crate::content_recovery_fence::locked_active(conn,&entry.actor_id).await? {return Ok(())}
            let Some(state)=entry_state(conn,source,request,entry).await? else {return Ok(())};
            result=Some(match result {Some(prior) if prior!=state=>Terminal::ClosedMixed,_=>state});
        }
        let Some(state)=result else { return Ok(()) };
        let receipt=sign(state,at,&original.destination_id)?;
        receipt.validate_shape().map_err(PersistenceError::database)?;
        if receipt.terminal_at!=at || receipt.terminal_state!=state || receipt.source_id!=original.source_id || receipt.destination_id!=original.destination_id
            || receipt.claim_request_token!=original.claim_request_token || receipt.request_digest!=original.request_digest {
            return Err(PersistenceError::Internal("receipt issuer changed the original closure".into()).into());
        }
        let value=serde_json::to_value(&receipt).map_err(PersistenceError::database)?;
        // Terminal queries redact the allocation. Exact consume replay still
        // needs the original claim and its independent issuance history.
        if intent.target_actor_id.as_ref().and_then(arkret_wire::ActorId::as_realm_actor_id).is_some() {
            let moved = sql_query("UPDATE realm_claim_issuer_histories h SET closed_claim_outcome=c.outcome
                FROM peer_keypackage_claims c WHERE h.source_id=$1 AND h.claim_request_token=$2
                AND c.source_id=h.source_id AND c.claim_request_token=h.claim_request_token
                AND c.consume_receipt IS NOT NULL AND h.closed_claim_outcome IS NULL")
                .bind::<Text,_>(source).bind::<Text,_>(request).execute(&mut *conn).await?;
            if moved == 0 && sql_query("SELECT EXISTS(SELECT 1 FROM peer_keypackage_claims
                WHERE source_id=$1 AND claim_request_token=$2 AND consume_receipt IS NOT NULL) AS present")
                .bind::<Text,_>(source).bind::<Text,_>(request)
                .get_result::<Presence>(&mut *conn).await?.present {
                return Err(PersistenceError::Conflict("Realm consume original cannot be archived".into()).into());
            }
        }
        if state==Terminal::UnacceptedExpired {
            // Serialize sibling closures on their shared physical allocation.
            // The last negative result must observe the previous ones.
            sql_query("SELECT a.claim_id FROM mls_leaf_allocations a
                JOIN peer_keypackage_claims original ON original.source_id=a.source_id
                    AND original.claim_request_token=a.claim_request_token
                JOIN peer_keypackage_claims current_claim ON original.keypackage_id=current_claim.keypackage_id
                WHERE current_claim.source_id=$1 AND current_claim.claim_request_token=$2 FOR UPDATE OF a")
                .bind::<Text,_>(source).bind::<Text,_>(request).execute(&mut *conn).await?;
        }
        sql_query("UPDATE peer_keypackage_claims SET state=$4->>'terminal_state', terminal_receipt=$4,outcome=NULL,updated_at=$5
            WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3")
            .bind::<Text,_>(source).bind::<Text,_>(request).bind::<Text,_>(digest).bind::<Jsonb,_>(value)
            .bind::<BigInt,_>(at.as_second()).execute(&mut *conn).await?;
        if state==Terminal::UnacceptedExpired {
            sql_query("DELETE FROM mls_leaf_allocations a USING peer_keypackage_claims current_claim, peer_keypackage_claims original
                WHERE current_claim.source_id=$1 AND current_claim.claim_request_token=$2
                AND original.source_id=a.source_id AND original.claim_request_token=a.claim_request_token
                AND original.keypackage_id=current_claim.keypackage_id
                AND NOT EXISTS (SELECT 1 FROM peer_keypackage_claims sibling
                    WHERE sibling.keypackage_id=current_claim.keypackage_id AND sibling.state<>'unaccepted_expired')
                AND NOT EXISTS (SELECT 1 FROM mls_post_join_allocations slot
                    WHERE slot.keypackage_id=current_claim.keypackage_id AND slot.winning_claim_id IS NOT NULL)")
                .bind::<Text,_>(source).bind::<Text,_>(request).execute(conn).await?;
        }
        Ok(())
    }).await.map_err(PgTransactionError::into_persistence)
}

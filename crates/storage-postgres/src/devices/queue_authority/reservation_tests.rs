//! PostgreSQL reservation races at the claim-service/queue transaction port.
use arkret_models_crypto::{
    ARKRET_CONTENT_V1, KeyPackageClaimRecord, KeyPackagesClaimResponseBody,
    PeerKeyPackageClaimReceipt,
};
use coland_storage::PeerKeyPackageClaimLedgerRecord;
use serde_json::json;

use super::*;

fn ledger(index: u8) -> PeerKeyPackageClaimLedgerRecord {
    use arkret_wire::*;
    let actor = AccountId::new(
        DidCoreId::new("ak:did_core:web:queue-agent.example").unwrap(),
        DidCoreId::new("ak:did_core:web:queue-station.example").unwrap(),
    );
    let scope = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [if index == 13 { 45 } else { 43 }; 32],
        )),
    };
    let method = DidUrl::new("did:web:queue-agent.example#runtime").unwrap();
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [44; 32]);
    let request_id = Base64UrlString::new(arkret_canonical::base64url_encode([index; 32])).unwrap();
    let claim_id =
        KeypackageClaimId::new(format!("ak:keypackage_claim:{}", uuid::Uuid::now_v7())).unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    // The peer receipt and portable MLS proof share the same short claim window.
    let expires_at = now + jiff::SignedDuration::from_mins(4);
    let request: arkret_models_crypto::PeerKeyPackagesClaimFields = serde_json::from_value(json!({
        "claim_request_token": request_id, "requester_account_id": actor,
        "intended_scope": scope,
        "mls_group_id": scope.canonical_mls_group_id().unwrap(),
        "claim_kind": "realm_membership", "required_capabilities": [ARKRET_CONTENT_V1],
        "expires_at": arkret_canonical::format_timestamp_canonical(expires_at),
        "target_agent_id": actor.principal_id, "target_agent_verification_method": method,
        "target_agent_key_authorize_event_id": authorization
    }))
    .unwrap();
    request.validate_shape().unwrap();
    let digest = Hash::new(arkret_canonical::canonical_sha256(&request).unwrap()).unwrap();
    let package = format!("reservation-package-{index}");
    let keypackage_ref = arkret_canonical::sha256_digest(package.as_bytes());
    let proof = coland_test_support::signed_claim::issue(
        None,
        &scope,
        &ActorId::account(actor.clone()),
        &ActorId::account(actor.clone()),
        EndpointId::AgentRuntime {
            verification_method: method.clone(),
        },
        &authorization,
        &request_id,
        digest.clone(),
        &claim_id,
        &keypackage_ref,
        Base64UrlString::new(arkret_canonical::base64url_encode([47; 32])).unwrap(),
        now,
        expires_at,
        "did:web:queue-station.example#authority",
        &[83; 32],
    );
    proof.validate_shape().unwrap();
    let record = KeyPackageClaimRecord {
        claim_attestation: proof,
        claim_id: claim_id.to_string(),
        keypackage_ref,
        actor_id: ActorId::account(actor.clone()),
        principal_id: Some(actor.principal_id.clone()),
        device_id: None,
        agent_id: Some(actor.principal_id.clone()),
        agent_verification_method: Some(method),
        // This queue-port test does not parse MLS TLS or issue a native claim.
        keypackage: arkret_canonical::base64url_encode(package.as_bytes()),
        capabilities: vec![ARKRET_CONTENT_V1.into()],
        device_authorize_event_id: None,
        agent_key_authorize_event_id: Some(authorization),
        expires_at,
        revocation_status: None,
        last_resort: None,
    };
    record.validate_shape().unwrap();
    let mut receipt = PeerKeyPackageClaimReceipt {
        claim_request_token: request_id.clone(),
        request_digest: digest.clone(),
        claims_digest: Hash::new(arkret_canonical::canonical_sha256(&[&record]).unwrap()).unwrap(),
        source_id: actor.station_id.clone(),
        destination_id: actor.station_id.clone(),
        claim_authority_ref: None,
        claimed_at: now,
        expires_at,
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: NonEmptyString::new("did:web:queue-station.example#authority").unwrap(),
            signature_algorithm: None,
            signature: Base64UrlString::new("AA").unwrap(),
        },
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[83; 32],
        "did:web:queue-station.example#authority",
        &arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(&receipt).unwrap(),
    )
    .unwrap();
    assert!(receipt.is_live_at(now));
    let outcome = KeyPackagesClaimResponseBody {
        endpoint_auth_bundles: Vec::new(),
        claims: vec![record],
        claim_receipt: receipt,
    };
    outcome.validate_shape().unwrap();
    PeerKeyPackageClaimLedgerRecord {
        source_id: actor.station_id.to_string(),
        claim_request_token: request_id.to_string(),
        request_digest: digest.to_string(),
        key_package_use: "single_use".into(),
        keypackage_id: None,
        outcome: Some(serde_json::to_value(outcome).unwrap()),
        terminal_receipt: None,
        consume_receipt: None,
        claim_expires_at_unix_ms: Some(expires_at.as_millisecond()),
        expires_at: expires_at.as_second(),
        state: "claimed".into(),
        updated_at: now.as_second(),
    }
}

async fn reserve_and_retain(
    pool: &crate::PgPool,
    ledger: PeerKeyPackageClaimLedgerRecord,
) -> PersistenceResult<()> {
    let mut conn = pool.get().await.unwrap();
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        reserve_welcome_for_claim_in_connection(conn, &ledger, 3).await?;
        // The claim-service port retains its accepted outcome before releasing the queue lock.
        sql_query("INSERT INTO peer_keypackage_claims (source_id,claim_request_token,request_digest,key_package_use,keypackage_id,outcome,claim_expires_at_unix_ms,expires_at,state,updated_at) VALUES($1,$2,$3,'single_use',NULL,$4,$5,$6,'claimed',$7)")
            .bind::<Text,_>(&ledger.source_id).bind::<Text,_>(&ledger.claim_request_token)
            .bind::<Text,_>(&ledger.request_digest).bind::<Jsonb,_>(ledger.outcome.unwrap())
            .bind::<BigInt,_>(ledger.claim_expires_at_unix_ms.unwrap())
            .bind::<BigInt,_>(ledger.expires_at).bind::<BigInt,_>(ledger.updated_at)
            .execute(&mut *conn).await?;
        Ok(())
    }).await.map_err(PgTransactionError::into_persistence)
}

#[tokio::test]
async fn concurrent_claim_reservations_do_not_overfill_one_recipient() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let ready = std::sync::Arc::new(tokio::sync::Barrier::new(12));
    let attempts = (1..=12).map(|index| {
        let pool = pool.clone();
        let ready = ready.clone();
        let ledger = ledger(index);
        async move {
            ready.wait().await;
            reserve_and_retain(&pool, ledger).await
        }
    });
    let outcomes = futures_util::future::join_all(attempts).await;
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 2);
    reserve_and_retain(&pool, ledger(13))
        .await
        .expect("one independent Realm retains capacity");
    for error in outcomes.into_iter().filter_map(Result::err) {
        assert_eq!(
            error.conflict_code(),
            Some(coland_storage::ConflictCode::RecipientQueueAtCapacity),
            "{error}"
        );
    }
    let mut conn = pool.get().await.unwrap();
    let saved = sql_query("SELECT count(*)::bigint AS count FROM peer_keypackage_claims")
        .get_result::<OutstandingCountRow>(&mut *conn)
        .await
        .unwrap();
    assert_eq!(saved.count, 3, "rejected reservations retain no claim row");
    assert_eq!(
        sql_query("SELECT count(*)::bigint AS count FROM mls_welcome_deliveries")
            .get_result::<OutstandingCountRow>(&mut *conn)
            .await
            .unwrap()
            .count,
        0
    );
}

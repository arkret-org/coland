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
    challenge: &str,
    request: &Request,
    inventory: &ContentRecoveryInventory,
    source: &Source,
    delivery: &Delivery<'_>,
) -> PersistenceResult<Admission> {
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let account = inventory
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing owning Station"))?;
    let (destination, bundle, methods) = if let Some((authority, route, keys)) = delivery.realm {
        if route.current_assertion.realm_id
            != *request
                .effective_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
            || route.current_assertion.realm_id != *authority.realm_id()
            || route.current_assertion.current_generation != authority.current_generation()
            || &route.current_assertion.current_service_id != authority.current_service_id()
            || authority
                .current_assertion_expires_at()
                .is_none_or(|until| at >= until)
        {
            return Err(unavailable(
                "accepted route differs from the current authority",
            ));
        }
        (
            authority.current_service_id(),
            json!(route),
            json!(route_methods(route, keys)?),
        )
    } else {
        if crate::sidecar_authority_cut::private_id(conn, &request.effective_scope)
            .await?
            .is_none()
            || !crate::sidecar_access::is_owning_station_in_connection(conn, account).await?
        {
            return Err(unavailable("private retirement requires its local holder"));
        }
        (&account.station_id, serde_json::Value::Null, json!([]))
    };
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        source,
        &account.station_id,
        destination,
        at,
    )
    .map_err(unavailable)?;
    let attestation = &source.attestation;
    let (outcome, result) = if let Some(response) = delivery.response {
        let projected = if let Some((authority, ..)) = delivery.realm {
            arkret_identity::content_scope_cleanup::verify_content_scope_cleanup_delivery(
                response,
                source,
                delivery.original_resolution,
                delivery.delivery_resolution,
                authority,
                at,
            )
        } else {
            arkret_identity::content_scope_cleanup::verify_private_content_scope_cleanup_delivery(
                response,
                source,
                delivery.original_resolution,
                delivery.delivery_resolution,
                destination,
                at,
            )
        }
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
        .bind::<Text, _>(challenge)
        .bind::<Text, _>(hash)
        .bind::<Text, _>(outcome)
        .bind::<Nullable<Binary>, _>(bytes)
        .execute(&mut *conn)
        .await
        .map_err(super::governor::conflict)?;
    sql_query("INSERT INTO content_recovery_cleanup_receipts(intent_id,challenge,accepted_at,self_request,peer_response,
        authority_bundle,original_resolution,delivery_resolution,authority_methods) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
        ON CONFLICT(intent_id,challenge) DO NOTHING")
        .bind::<BigInt,_>(intent).bind::<Text,_>(challenge).bind::<Timestamptz,_>(at)
        .bind::<Jsonb,_>(json!(request)).bind::<Nullable<Binary>,_>(delivery.response.map(arkret_canonical::canonical_json_bytes).transpose().map_err(unavailable)?)
        .bind::<Jsonb,_>(bundle).bind::<Nullable<Jsonb>,_>(delivery.original_resolution.map(|r|json!(r)))
        .bind::<Nullable<Jsonb>,_>(delivery.delivery_resolution.map(|r|json!(r))).bind::<Jsonb,_>(methods).execute(&mut *conn).await.map_err(PersistenceError::database)?;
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
        .map(|response| Admission::Accepted(Box::new(response)))
        .unwrap_or(Admission::FailedPrecondition))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct HistoricalMethod {
    method: arkret_wire::DidUrl,
    at: arkret_canonical::Timestamp,
    key: arkret_signatures::PublicKeyMaterial,
}

fn route_methods(
    bundle: &arkret_wire::RealmAuthorityBundle,
    keys: &arkret_identity::RealmAuthorityKeyMap,
) -> PersistenceResult<Vec<HistoricalMethod>> {
    use arkret_identity::realm_authority_chain::RealmAuthorityKeyDirectory as _;
    let mut signatures = vec![&bundle.genesis_commit.signature];
    for transition in &bundle.authority_transitions {
        signatures.extend([
            &transition.change_commit.signature,
            &transition.handoff.old_authority_signature,
            &transition.handoff.new_authority_acceptance_signature,
        ]);
    }
    signatures
        .into_iter()
        .map(|s| {
            Ok(HistoricalMethod {
                method: s.verification_method.clone(),
                at: s.created_at,
                key: keys
                    .public_key_at(&s.verification_method, s.created_at)
                    .ok_or_else(|| unavailable("native historical route signer missing"))?,
            })
        })
        .collect()
}

/// Replay the Station's first qualified delivery at its accepted cut. A later
/// expiry or Station key rotation does not invalidate an accepted result.
pub(in super::super) async fn verify_retained(
    conn: &mut AsyncPgConnection,
    inventory: &ContentRecoveryInventory,
    item: &arkret_models_crypto::ContentScopeCleanup,
) -> PersistenceResult<()> {
    use arkret_models_crypto::ContentScopeCleanup;
    let (scope, genesis) = match item {
        ContentScopeCleanup::Retired(cleanup) => match &cleanup.retirement_proof {
            arkret_models_crypto::ContentScopeRetirementProof::Removed {
                effective_scope,
                genesis_event_ref,
                ..
            }
            | arkret_models_crypto::ContentScopeRetirementProof::Terminated {
                effective_scope,
                genesis_event_ref,
                ..
            } => (effective_scope, genesis_event_ref),
        },
        ContentScopeCleanup::Rekeyed { .. } => return Ok(()),
    };
    #[derive(diesel::QueryableByName)]
    struct Receipt {
        #[diesel(sql_type=Timestamptz)]
        accepted_at: arkret_canonical::Timestamp,
        #[diesel(sql_type=Jsonb)]
        self_request: serde_json::Value,
        #[diesel(sql_type=Binary)]
        source_bytes: Vec<u8>,
        #[diesel(sql_type=Binary)]
        peer_response: Vec<u8>,
        #[diesel(sql_type=Binary)]
        response_bytes: Vec<u8>,
        #[diesel(sql_type=Jsonb)]
        authority_bundle: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        authority_methods: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        original_resolution: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        delivery_resolution: serde_json::Value,
    }
    let r=sql_query("SELECT r.accepted_at,r.self_request,c.source_bytes,r.peer_response,c.response_bytes,
        r.authority_bundle,r.authority_methods,r.original_resolution,r.delivery_resolution FROM content_recovery_cleanup_intents i
        JOIN content_recovery_cleanup_challenges c ON c.intent_id=i.id
        JOIN content_recovery_cleanup_receipts r ON r.intent_id=c.intent_id AND r.challenge=c.challenge_base64url
        WHERE i.custodian='origin' AND i.replacement=$1 AND i.effective_scope=$2 AND i.genesis_event_ref=$3
        AND c.observed_state='retired' ORDER BY r.accepted_at,r.challenge LIMIT 1 FOR SHARE OF i,c,r")
        .bind::<Jsonb,_>(json!(inventory.replacement)).bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(genesis.as_str())
        .get_result::<Receipt>(&mut *conn).await.map_err(unavailable)?;
    let request: Request = serde_json::from_value(r.self_request).map_err(unavailable)?;
    let source: Source = serde_json::from_slice(&r.source_bytes).map_err(unavailable)?;
    let response: Response = serde_json::from_slice(&r.peer_response).map_err(unavailable)?;
    let Response::Retired(retired) = &response else {
        return Err(unavailable("unexpected retained pending observation"));
    };
    let delivery = &retired.delivery_attestation;
    if !arkret_wire::ProtocolTimeToleranceScenario::ContentDeliveryReplay.accepts_window(
        delivery.attested_at,
        delivery.expires_at,
        r.accepted_at,
    ) || !arkret_wire::ProtocolTimeToleranceScenario::ContentCleanupReplay.accepts_window(
        source.attestation.attested_at,
        source.attestation.expires_at,
        r.accepted_at,
    ) {
        return Err(unavailable(
            "retained cleanup or delivery did not cover its original acceptance",
        ));
    }
    let digest = arkret_crypto::content_history::recovery_inventory_digest(inventory)
        .map_err(unavailable)?;
    if source.attestation.replacement != inventory.replacement
        || source.attestation.inventory_digest != digest
        || !inventory
            .entries
            .contains(&source.attestation.inventory_entry)
        || request.authorization_event_ref != inventory.replacement.authorization_event_ref
        || source.attestation.inventory_entry.effective_scope != *scope
        || source.attestation.inventory_entry.genesis_event_ref != *genesis
        || json!(retired.cleanup) != json!(item)
    {
        return Err(unavailable(
            "retained proof differs from its native inventory",
        ));
    }
    let original = serde_json::from_value(r.original_resolution).map_err(unavailable)?;
    let delivery = serde_json::from_value(r.delivery_resolution).map_err(unavailable)?;
    let projected = if crate::sidecar_authority_cut::private_id(conn, scope)
        .await?
        .is_some()
    {
        let home = &inventory
            .replacement
            .actor_id
            .as_account_id()
            .ok_or_else(|| unavailable("missing private holder"))?
            .station_id;
        arkret_identity::content_scope_cleanup::verify_private_content_scope_cleanup_delivery(
            &response,
            &source,
            Some(&original),
            Some(&delivery),
            home,
            r.accepted_at,
        )
        .map_err(unavailable)?
    } else {
        let methods: Vec<HistoricalMethod> =
            serde_json::from_value(r.authority_methods).map_err(unavailable)?;
        let mut keys = arkret_identity::RealmAuthorityKeyMap::new();
        for m in methods {
            keys.insert_at(&m.method, m.at, m.key);
        }
        let bundle: arkret_wire::RealmAuthorityBundle =
            serde_json::from_value(r.authority_bundle).map_err(unavailable)?;
        let freshness = arkret_identity::RealmAuthorityFreshness::new(
            r.accepted_at,
            bundle.current_assertion.nonce.clone(),
        );
        let authority = arkret_identity::verify_realm_authority_bundle(&bundle, &freshness, &keys)
            .map_err(unavailable)?;
        arkret_identity::content_scope_cleanup::verify_content_scope_cleanup_delivery(
            &response,
            &source,
            Some(&original),
            Some(&delivery),
            &authority,
            r.accepted_at,
        )
        .map_err(unavailable)?
    };
    projected
        .validate_for_request(&request)
        .map_err(unavailable)?;
    if arkret_canonical::canonical_json_bytes(&projected).map_err(unavailable)? != r.response_bytes
    {
        // Earlier local receipts retained the whole verified Peer response as
        // the Self projection. Verify those exact historical bytes against
        // the independently checked peer exchange; do not expose them anew.
        let legacy =
            json!({"delivery": response, "attestor_signing_key": projected.attestor_signing_key});
        if arkret_canonical::canonical_json_bytes(&legacy).map_err(unavailable)? != r.response_bytes
        {
            return Err(unavailable(
                "retained qualified projection differs from original",
            ));
        }
    }
    Ok(())
}

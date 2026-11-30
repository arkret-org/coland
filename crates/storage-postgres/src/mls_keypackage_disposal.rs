//! Read one original publication at H under the same row lock as allocation.
use arkret_wire::{
    ClaimFinalityPending, DidCoreId, DidUrl, KeyOperationSignature, KeyPackageDisposalProof,
    KeyPackageDisposalResponseBody as Response, MlsJoinSigner, MlsWelcomeRecipientEndpoint,
    NonEmptyString,
};
use coland_storage::{AppletManagedDeviceScopeGuard, ClaimSigner};

use crate::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn read(
    pool: &PgPool,
    reference: &NonEmptyString,
    owner: &MlsJoinSigner,
    issuer: &DidCoreId,
    method: &DidUrl,
    expires_at: chrono::DateTime<Utc>,
    native: Option<&AppletManagedDeviceScopeGuard>,
    sign: &ClaimSigner,
) -> PersistenceResult<Response> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_,PgTransactionError,_>(async |conn| {
        let pending = Response::Pending {pending: ClaimFinalityPending};
        let (device, agent_method) = match &owner.endpoint {
            MlsWelcomeRecipientEndpoint::Device {device_id} => (Some(device_id.as_str()), None),
            MlsWelcomeRecipientEndpoint::AgentRuntime {verification_method} => (None, Some(verification_method.as_str())),
        };
        if let Some(native) = native {
            crate::applet_content_delivery::require_mls_scope_read(conn, native, expires_at, None).await?;
        } else {
            let authority = match (&owner.endpoint, owner.actor_id.as_account_id()) {
                (MlsWelcomeRecipientEndpoint::Device {device_id}, Some(account)) =>
                    crate::mls_keypackage_claim_endpoints::device(conn,account,device_id,&owner.authorization_event_ref).await?,
                (MlsWelcomeRecipientEndpoint::AgentRuntime {verification_method}, _) =>
                    crate::mls_keypackage_claim_endpoints::agent(conn,owner.actor_id.signing_principal_id(),verification_method,&owner.authorization_event_ref).await?,
                _ => return Ok(pending),
            };
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, authority.realm()).await?;
            authority.require_current(conn).await?;
        }
        let recovery_fenced = crate::content_recovery_fence::locked_active(conn, &owner.actor_id).await?;
        let package = sql_query("SELECT jsonb_build_object('id',id,'proof',disposal_proof,
            'allocated',claimed_at IS NOT NULL OR consumed_at IS NOT NULL OR last_resort_realm_id IS NOT NULL,
            'closed',lifetime_not_after<=extract(epoch FROM clock_timestamp()) OR (NOT last_resort AND claimed_by_mls_group_id IS NOT NULL)) AS payload
            FROM mls_key_packages WHERE keypackage_ref=$1 AND actor_id=$2
            AND (($3 IS NOT NULL AND device_id=$3 AND owner_actor_id=$4 AND device_authorize_event_id=$5)
               OR ($6 IS NOT NULL AND endpoint_verification_method=$6 AND agent_key_authorize_event_id=$5))
            AND ($7 IS NULL OR effective_scope=$7) FOR UPDATE")
            .bind::<Text,_>(reference.as_str()).bind::<Text,_>(owner.actor_id.signing_principal_id().as_str())
            .bind::<Nullable<Text>,_>(device).bind::<Jsonb,_>(serde_json::json!(owner.actor_id))
            .bind::<Binary,_>(owner.authorization_event_ref.token_bytes().to_vec()).bind::<Nullable<Text>,_>(agent_method)
            .bind::<Nullable<Jsonb>,_>(native.map(|n|serde_json::json!(n.effective_scope)))
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional()?;
        let Some(package) = package else {return Ok(pending)};
        let at = arkret_canonical::normalize_timestamp_canonical(Utc::now());
        if at >= expires_at {return Ok(pending);}
        if !package.payload["proof"].is_null() {
            let proof: KeyPackageDisposalProof = serde_json::from_value(package.payload["proof"].clone()).map_err(PersistenceError::database)?;
            if proof.owner != *owner || proof.keypackage_ref != *reference || proof.issuer_station_id != *issuer {return Ok(pending);}
            return Ok(Response::Proof{proof:Box::new(proof)});
        }
        if package.payload["closed"] != true || recovery_fenced {return Ok(pending);}
        let id = package.payload["id"].as_str().ok_or_else(||PersistenceError::Internal("missing original package identity".into()))?;
        let claims = sql_query("SELECT jsonb_build_object('source',source_id,'request',claim_request_id,'outcome',outcome,
            'terminal',terminal_receipt) AS payload FROM peer_keypackage_claims
            WHERE keypackage_id=$1 OR EXISTS(SELECT 1 FROM jsonb_array_elements(outcome->'claims') c WHERE c->>'keypackage_ref'=$2)")
            .bind::<Text,_>(id).bind::<Text,_>(reference.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await?;
        if claims.is_empty() && package.payload["allocated"] == true {return Ok(pending);}
        for row in claims {
            let value = row.payload;
            if value["outcome"].is_null() {
                let Ok(closed) = serde_json::from_value::<arkret_models_crypto::KeyPackageClaimTerminalReceipt>(value["terminal"].clone()) else {return Ok(pending)};
                use arkret_models_crypto::KeyPackageClaimTerminalState as S;
                if closed.validate_shape().is_err() || !matches!(closed.terminal_state,S::UnacceptedExpired|S::ClosedConsumed|S::ClosedInvalidated|S::ClosedMixed)
                    || value["source"]!=closed.source_id.as_str() || value["request"]!=closed.claim_request_id.as_str() {return Ok(pending);}
                continue;
            }
            let batch:arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(value["outcome"].clone()).map_err(PersistenceError::database)?;
            batch.validate_shape().map_err(PersistenceError::database)?;
            let entries:Vec<_>=batch.claims.iter().filter(|c| c.keypackage_ref==reference.as_str()).collect();
            if entries.is_empty() {return Ok(pending);}
            for entry in entries {
                let c=&entry.claim_attestation;
                if c.actor_id!=owner.actor_id || c.endpoint!=owner.endpoint || c.authorization_event_ref!=owner.authorization_event_ref ||
                    crate::mls_claim_closure::entry_state(conn,c.source_station_id.as_str(),c.claim_request_id.as_str(),entry).await?.is_none() {return Ok(pending);}
            }
        }
        let mut proof=KeyPackageDisposalProof{issuer_station_id:issuer.clone(),owner:owner.clone(),keypackage_ref:reference.clone(),issued_at:at,
            signature:KeyOperationSignature{kid:NonEmptyString::new(method.as_str()).map_err(PersistenceError::database)?,
            signature_algorithm:Some(NonEmptyString::new("Ed25519").map_err(PersistenceError::database)?),
            signature:arkret_wire::Base64UrlString::new("AA").map_err(PersistenceError::database)?}};
        proof.signature.signature=arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(sign(&proof.signing_bytes().map_err(PersistenceError::database)?))).map_err(PersistenceError::database)?;
        sql_query("UPDATE mls_key_packages SET disposal_proof=$2 WHERE id=$1").bind::<Text,_>(id)
            .bind::<Jsonb,_>(serde_json::json!(proof)).execute(conn).await?;
        Ok(Response::Proof{proof:Box::new(proof)})
    }).await.map_err(PgTransactionError::into_persistence)
}

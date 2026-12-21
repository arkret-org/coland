//! Background GC uses the original H proof and current verified G. Delivery
//! and first consume do not wait for this worker.
use arkret_wire::{
    KeyPackageClaimAttestation, MlsClaimFinalityRequestBody, MlsClaimFinalityResponseBody,
};

use super::*;

pub fn spawn_mls_claim_maintenance(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::join!(advance_clocks(&state), maintain_claims(&state));
    })
}

fn maintenance_interval() -> tokio::time::Interval {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

async fn advance_clocks(state: &AppState) {
    let mut tick = maintenance_interval();
    let mut drain = state.subscribe_connection_drain();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            changed = drain.changed() => {
                if changed.is_err() || drain.borrow().is_some() {
                    break;
                }
                continue;
            }
        }
        if state.is_draining() {
            break;
        }
        if let Err(error) = state
            .mls_admission()
            .advance_mls_admission_clocks(&state.service_core_id())
            .await
        {
            tracing::warn!(%error, "MLS admission clock maintenance failed");
        }
    }
}

async fn maintain_claims(state: &AppState) {
    let mut tick = maintenance_interval();
    let mut drain = state.subscribe_connection_drain();
    let mut cursor = (String::new(), String::new());
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            changed = drain.changed() => {
                if changed.is_err() || drain.borrow().is_some() {
                    break;
                }
                continue;
            }
        }
        if state.is_draining() {
            break;
        }
        let Ok(batches) = state
            .mls_admission()
            .resumable_claim_batches((&cursor.0, &cursor.1))
            .await
        else {
            continue;
        };
        if batches.is_empty() {
            cursor = (String::new(), String::new());
            continue;
        }
        for (batch, unresolved) in batches {
            if state.is_draining() {
                break;
            }
            let r = &batch.claim_receipt;
            cursor = (r.source_id.to_string(), r.claim_request_token.to_string());
            if batch.validate_shape().is_err() {
                continue;
            }
            for p in batch
                .claims
                .iter()
                .map(|e| &e.claim_attestation)
                .filter(|p| unresolved.contains(&p.claim_id))
            {
                // Failure is unresolved. In particular no response or timeout is a negative
                // proof.
                if let Err(error) = check_entry(state, p).await {
                    tracing::debug!(%error,"MLS claim finality is unresolved");
                }
            }
            if let Err(error) = state
                .mls_admission()
                .freeze_claim_closure(
                    &cursor.0,
                    &cursor.1,
                    r.request_digest.as_str(),
                    &state.service_core_id(),
                    &|kind, at, destination| {
                        build_peer_claim_terminal_receipt(
                            state,
                            r.claim_request_token.clone(),
                            r.request_digest.clone(),
                            kind,
                            None,
                            r.source_id.clone(),
                            destination.clone(),
                            at,
                        )
                        .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
                    },
                )
                .await
            {
                tracing::debug!(%error,"MLS claim closure awaits its retained facts");
            }
        }
    }
}

async fn check_entry(state: &AppState, p: &KeyPackageClaimAttestation) -> Result<(), AppError> {
    let local = state.service_core_id();
    if let Some(actor) = p.actor_id.as_realm_actor_id() {
        let current = state
            .authority_commits()
            .current_authority(&actor.realm_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?;
        if current.is_none_or(|authority| authority.service_id != local) {
            return Ok(());
        }
    } else if p.issuer_station_id != local {
        return Ok(());
    }
    let Some(source) = state
        .mls_admission()
        .claim_source_for_add(&p.claim_id)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    else {
        return Ok(());
    };
    if source.claim_attestation != *p
        || arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            p,
            &p.issuer_station_id,
            &source.claim_issuer_resolution,
        )
        .is_err()
    {
        return Ok(());
    }
    let Some(current) = state
        .authority_commits()
        .current_authority(
            p.intended_scope
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        )
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    else {
        return Ok(());
    };
    let g = current.service_id;
    let located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        p.intended_scope
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        &g,
    )
    .await?;
    let response = if g == local {
        let key = state.station_signing_key();
        let method = state
            .service_verification_method("station-signing")
            .map_err(AppError::internal)?;
        state
            .mls_admission()
            .claim_finality(p, &g, &method, &move |b| key.sign(b).to_bytes())
            .await
            .map_err(|e| AppError::internal(e.to_string()))?
    } else {
        if !state.config().federation_outbound_enabled {
            return Ok(());
        }
        let bytes = arkret_canonical::canonical_json_bytes(&MlsClaimFinalityRequestBody {
            claim_attestation: p.clone(),
        })
        .map_err(|e| AppError::internal(e.to_string()))?;
        let response = crate::routing::federation::outbox::signed_peer_request(
            state,
            g.as_str(),
            arkret_wire::PATH_PEER_MLS_CLAIM_FINALITY,
            &bytes,
            65536,
        )
        .await
        .map_err(AppError::internal)?;
        if response.status != 200 {
            return Ok(());
        }
        serde_json::from_slice(&response.body).map_err(|e| AppError::internal(e.to_string()))?
    };
    let MlsClaimFinalityResponseBody::Proof { proof } = response else {
        return Ok(());
    };
    if proof.governance_station_id != g
        || located.current_authority().generation != proof.governance_generation
    {
        return Ok(());
    }
    let history = if g == local {
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?
    } else {
        crate::routing::identity::agents::evidence::fetch_service_resolution(state, &g, None)
            .await
            .map_err(|_| AppError::internal("authenticated governance key history unavailable"))?
    };
    arkret_identity::keypackage_claim_receipt::verify_mls_claim_finality(
        &proof,
        p,
        &located.authority,
        &history,
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    state
        .mls_admission()
        .retain_claim_finality(&proof, &history, &serde_json::json!(located.bundle))
        .await
        .map_err(|e| AppError::internal(e.to_string()))
}

/// Verify a governor-signed `MlsJoinClaimTerminalReceipt` (`ak.mls_join_claim_terminal_receipt.v1`)
/// against the current verified governor of `receipt.realm_id`.
pub async fn verify_join_claim_terminal_receipt(
    state: &AppState,
    receipt: &arkret_wire::MlsJoinClaimTerminalReceipt,
) -> Result<arkret_models_identity::AuthenticatedServiceResolution, AppError> {
    let located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &receipt.realm_id,
        &receipt.governor_service_id,
    )
    .await?;
    if located.current_authority().service_id != receipt.governor_service_id {
        return Err(AppError::new(
            arkret_wire::ErrorCode::FailedPrecondition,
            "terminal receipt governor is not the verified Realm governor",
        ));
    }
    let history = if receipt.governor_service_id == state.service_core_id() {
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?
    } else {
        crate::routing::identity::agents::evidence::fetch_service_resolution(
            state,
            &receipt.governor_service_id,
            None,
        )
        .await
        .map_err(|_| {
            AppError::new(
                arkret_wire::ErrorCode::FailedPrecondition,
                "governor key history unavailable",
            )
        })?
    };
    arkret_identity::mls_join_delegation::verify_mls_join_claim_terminal_receipt(receipt, &history)
        .map_err(|e| AppError::new(arkret_wire::ErrorCode::SignatureInvalid, e.to_string()))?;
    Ok(history)
}

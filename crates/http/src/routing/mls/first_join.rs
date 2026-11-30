//! Verify the recipient's signed intent before disclosing a private claim to its governor.

use super::*;
use arkret_models_crypto::{MlsFirstJoinClaimEvidence, MlsFirstJoinClaimRequestBody, MlsFirstJoinClaimResponseBody};
use coland_storage::FirstJoinAllocation;
use crate::routing::identity::device_signing;

async fn target_key(
    state: &AppState,
    evidence: &MlsFirstJoinClaimEvidence,
) -> Result<[u8;32], AppError> {
    let reservation = &evidence.reservation;
    let signer = &reservation.target;
    let account = signer.actor_id.as_account_id().ok_or_else(peer_claim_failed)?;
    let arkret_wire::MlsWelcomeRecipientEndpoint::Device { device_id } = &signer.endpoint else {
        return Err(peer_claim_failed());
    };
    if account.station_id != state.service_core_id()
        || !verification_method_binds_core_device(&signer.verification_method, &account.principal_id, device_id) {
        return Err(peer_claim_failed());
    }
    ensure_keypackage_owner_account_active(state, account).await.map_err(|_| peer_claim_failed())?;
    let facet = device_signing::try_resolve_device_signing_directory_facet(
        state, account.principal_id.as_str(), device_id.as_str()
    ).await.map_err(|_| peer_claim_failed())?;
    if facet.device_authorize_event_id.as_ref() != Some(&signer.authorization_event_ref) {
        return Err(peer_claim_failed());
    }
    let authorization = device_signing::current_device_authorization(state, &signer.actor_id, device_id, &facet)
        .await.map_err(|_| peer_claim_failed())?.ok_or_else(peer_claim_failed)?;
    let accepted = state.authority_commits().committed_event(&signer.authorization_event_ref)
        .await.map_err(|_| peer_claim_failed())?.ok_or_else(peer_claim_failed)?;
    let at = now();
    if accepted.commit.committed_at > reservation.issued_at || reservation.issued_at > at
        || at >= reservation.expires_at
        || !device_signing::device_authorization_is_effective_at(&authorization, reservation.issued_at)
        || !device_signing::device_authorization_is_effective_at(&authorization, at) {
        return Err(peer_claim_failed());
    }
    let multibase = authorization.device_public_key_did.as_str().strip_prefix("did:key:").ok_or_else(peer_claim_failed)?;
    let key = device_signing::decode_ed25519_key(multibase,"multibase").map_err(|_| peer_claim_failed())?.to_bytes();
    for (bytes, signature) in [(reservation.signing_bytes(), &reservation.signature),
                                (evidence.consent.signing_bytes(), &evidence.consent.signature)] {
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &key, signer.verification_method.as_str(), &bytes.map_err(|_|peer_claim_failed())?, signature
        ).map_err(|_|peer_claim_failed())?;
    }
    Ok(key)
}

pub(super) async fn authorize_allocation(
    state: &AppState, claim: &KeyPackagesClaimRequestBody, evidence: &MlsFirstJoinClaimEvidence,
) -> Result<FirstJoinAllocation,AppError> {
    evidence.validate_binding(claim).map_err(|_|peer_claim_failed())?;
    let public_key = target_key(state,evidence).await?;
    let nonce = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(rand::random::<[u8;32]>()))
        .map_err(|_|peer_claim_failed())?;
    let located = crate::routing::realm_join::resolve_verified_authority(
        state,&claim.intended_realm_id,&evidence.authority_locator_hints,&nonce
    ).await.map_err(|_|peer_claim_failed())?;
    let governor = located.authority.current_service_id();
    if located.authority.current_generation() != evidence.reservation.governance_generation ||
        state.authority_commits().current_authority(&claim.intended_realm_id)
            .await.map_err(|_|peer_claim_failed())?.is_some_and(|current|
                current.generation > located.authority.current_generation()
                || (current.generation == located.authority.current_generation() && current != located.current_authority())) {
        return Err(peer_claim_failed());
    }
    let query = MlsFirstJoinClaimRequestBody {
        request_id: arkret_wire::RequestId::new_v7_at(now().timestamp_millis() as u64),
        claim: claim.clone(),
    };
    let body = arkret_canonical::canonical_json_bytes(&query).map_err(|_|peer_claim_failed())?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,governor.as_str(),"/_arkret/peer/mls/first-join-claim/query",&body,
        arkret_wire::event_envelope::MAX_OPERATION_CANONICAL_BODY_BYTES,
    ).await.map_err(|_|peer_claim_failed())?;
    if response.status != 200 { return Err(peer_claim_failed()); }
    let response: MlsFirstJoinClaimResponseBody = serde_json::from_slice(&response.body).map_err(|_|peer_claim_failed())?;
    let resolution = crate::routing::identity::agents::evidence::fetch_service_resolution(state,governor,None)
        .await.map_err(|_|peer_claim_failed())?;
    let cutoff = arkret::verify_first_join_claim_grant(&query,&response.grant,&located.authority,&resolution)
        .map_err(|_|peer_claim_failed())?;
    let at = now();
    if at < response.grant.checked_at || at >= cutoff {return Err(peer_claim_failed());}
    Ok(FirstJoinAllocation { grant: response.grant, bundle: located.bundle, signer_history: resolution, target_key: public_key })
}

#[salvo::oapi::endpoint(
    operation_id = "ak.peer.mls.read.first_join_claim",
    request_body = MlsFirstJoinClaimRequestBody,
    tags("governance")
)]
pub(super) async fn read_first_join_claim(
    depot: &mut Depot, req: &mut Request,
) -> JsonResult<MlsFirstJoinClaimResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state,req,true).await?;
    let query = req.parse_json::<MlsFirstJoinClaimRequestBody>().await.map_err(|_| peer_claim_failed())?;
    let claim = &query.claim;
    claim.validate_shape().map_err(|_| peer_claim_failed())?;
    let evidence = claim.first_join_evidence.as_ref().ok_or_else(peer_claim_failed)?;
    evidence.validate_binding(claim).map_err(|_|peer_claim_failed())?;
    if peer.source_service_id != claim.service_binding.destination_id
        || evidence.reservation.target.actor_id.as_account_id().is_none_or(|account|account.station_id != peer.source_service_id) {
        return Err(peer_claim_failed());
    }
    let authority = state.authority_commits().current_authority(&claim.intended_realm_id).await.map_err(|_|peer_claim_failed())?.ok_or_else(peer_claim_failed)?;
    if authority.service_id != state.service_core_id() || authority.generation != evidence.reservation.governance_generation {return Err(peer_claim_failed());}
    let verified = crate::join_gate_proofs::verify(state,&evidence.event).await.map_err(|_|peer_claim_failed())?;
    let (checked_at,expires_at) = state.persistence().first_join_claim_window(claim,&authority,verified.as_ref()).await.map_err(|_|peer_claim_failed())?;
    let method = format!("{}#notary-key",state.service_resolution_commitment().did);
    let mut grant = arkret_models_crypto::MlsFirstJoinClaimGrant {
        request_id:query.request_id,request_digest:Hash::new(arkret_canonical::canonical_sha256(claim).map_err(|_|peer_claim_failed())?).map_err(|_|peer_claim_failed())?,
        issuer_station_id:authority.service_id,checked_at,expires_at,
        signature: arkret_signatures::keypackages::keypackage_signature_from_bytes(&method,&[0;64]).map_err(|_|peer_claim_failed())?,
    };
    grant.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(&state.notary_signing_key().to_bytes(),&method,&grant.signing_bytes().map_err(|_|peer_claim_failed())?).map_err(|_|peer_claim_failed())?;
    Ok(salvo::writing::Json(MlsFirstJoinClaimResponseBody{grant}))
}

//! Verify the local recipient authorization in the exact signed winning grant.

use arkret_wire::{KeyOperationSignature, MlsJoinSigner};
use coland_storage::PostJoinAllocation;

use super::*;
use crate::routing::identity::device_signing;

pub(super) async fn authorize_allocation(
    state: &AppState,
    signer: &MlsJoinSigner,
    issued_at: Timestamp,
    expires_at: Timestamp,
    signing_bytes: &[u8],
    signature: &KeyOperationSignature,
) -> Result<PostJoinAllocation, AppError> {
    let account = signer
        .actor_id
        .as_account_id()
        .ok_or_else(peer_claim_failed)?;
    let arkret_wire::EndpointId::Device { device_id } = &signer.endpoint else {
        return Err(peer_claim_failed());
    };
    if account.station_id != state.service_core_id()
        || !signer
            .verification_method
            .binds_device(&account.principal_id, device_id)
    {
        return Err(peer_claim_failed());
    }
    ensure_keypackage_owner_account_active(state, account)
        .await
        .map_err(|_| peer_claim_failed())?;
    let facet = device_signing::try_resolve_device_signing_directory_facet(
        state,
        account.principal_id.as_str(),
        device_id.as_str(),
    )
    .await
    .map_err(|_| peer_claim_failed())?;
    if facet.device_authorize_event_id.as_ref() != Some(&signer.authorization_event_ref) {
        return Err(peer_claim_failed());
    }
    let authorization =
        device_signing::current_device_authorization(state, &signer.actor_id, device_id, &facet)
            .await
            .map_err(|_| peer_claim_failed())?
            .ok_or_else(peer_claim_failed)?;
    let accepted = state
        .authority_commits()
        .committed_event(&signer.authorization_event_ref)
        .await
        .map_err(|_| peer_claim_failed())?
        .ok_or_else(peer_claim_failed)?;
    let at = now();
    if accepted.commit.committed_at > issued_at
        || !arkret_wire::ProtocolTimeToleranceScenario::MlsJoinGrant
            .accepts_window(issued_at, expires_at, at)
        || !device_signing::device_authorization_is_effective_at(&authorization, issued_at)
        || !device_signing::device_authorization_is_effective_at(&authorization, at)
    {
        return Err(peer_claim_failed());
    }
    let multibase = authorization
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(peer_claim_failed)?;
    let key = device_signing::decode_ed25519_key(multibase, "multibase")
        .map_err(|_| peer_claim_failed())?
        .to_bytes();
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key,
        signer.verification_method.as_str(),
        signing_bytes,
        signature,
    )
    .map_err(|_| peer_claim_failed())?;
    Ok(PostJoinAllocation {
        grant: None,
        target_key: key,
        leaf_history: None,
    })
}

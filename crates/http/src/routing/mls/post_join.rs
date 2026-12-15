//! Verify the local recipient authorization in the exact signed winning reservation.

use arkret_wire::{KeyOperationSignature, MlsJoinSigner};
use coland_storage::PostJoinAllocation;

use super::*;
use crate::routing::identity::device_signing;

pub(super) async fn authorize_allocation(
    state: &AppState,
    signer: &MlsJoinSigner,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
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
        || issued_at > at
        || at >= expires_at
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
        target_key: key,
        leaf_history: None,
    })
}

/// Only the already authenticated, reservation-bound requester may receive this projection.
pub(crate) async fn device_check(
    state: &AppState,
    request: &arkret_models_crypto::PeerKeysQueryRequestBody,
    reservation: &arkret_wire::MlsJoinReservation,
) -> Result<arkret_wire::MlsJoinDeviceCheck, AppError> {
    let hidden = || AppError::not_found("reservation device unavailable");
    let verified = authorize_allocation(
        state,
        &reservation.target,
        reservation.issued_at,
        reservation.expires_at,
        &reservation.signing_bytes().map_err(|_| hidden())?,
        &reservation.signature,
    )
    .await
    .map_err(|_| hidden())?;
    let checked_at = state
        .persistence()
        .check_join_device(
            &reservation.target,
            reservation.issued_at,
            reservation.expires_at,
        )
        .await
        .map_err(|_| hidden())?;
    let kid = format!(
        "{}#station-signing",
        state.service_resolution_commitment().did
    );
    let signing_key = state.station_signing_key();
    let mut check = arkret_wire::MlsJoinDeviceCheck {
        issuer_station_id: state.service_core_id(),
        request_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(request).map_err(|_| hidden())?,
        )
        .map_err(|_| hidden())?,
        checked_at,
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(verified.target_key),
        )
        .map_err(|_| hidden())?,
        signature: reservation.signature.clone(),
    };
    check.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &signing_key.to_bytes(),
        &kid,
        &check.signing_bytes().map_err(|_| hidden())?,
    )
    .map_err(|_| hidden())?;
    Ok(check)
}

#[handler]
pub(super) async fn issue_receipt(
    req: &mut Request,
    depot: &mut Depot,
) -> JsonResult<arkret_wire::MlsJoinReceiptIssueResponseBody> {
    use arkret_wire::{
        MlsJoinReceiptIssueRequestBody as Command, MlsJoinReceiptIssueResponseBody as ResultBody,
    };
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = AuthArgs.authenticated_session(state, req).await?;
    let command: Command = req
        .parse_json()
        .await
        .map_err(|_| AppError::json_invalid("invalid join receipt request"))?;
    let (event, r) = command.originals();
    r.verify_member_event(event)
        .map_err(|e| peer_claim_schema_violation(e.to_string()))?;
    let account = local_keypackage_owner_account_id(state, &session).await?;
    let denied = || AppError::capability_denied("join receipt unavailable to this endpoint");
    if session.agent_session().is_some()
        || r.committer.actor_id.as_account_id() != Some(&account)
        || !matches!(&r.committer.endpoint, arkret_wire::EndpointId::Device {device_id} if Some(device_id.as_str()) == session.human_device_id().map(String::as_str))
        || r.issuer_station_id != state.service_core_id()
        || r.post_join_claim_max_count != Some(1)
        || r.effective_scope.canonical_mls_group_id().ok().as_ref() != Some(&r.mls_group_id)
    {
        return Err(denied());
    }
    state
        .persistence()
        .check_join_device(&r.committer, r.issued_at, session.expires_at)
        .await
        .map_err(|_| denied())?;
    let map_store = |e: coland_storage::PersistenceError| {
        if e.conflict_code() == Some(coland_storage::ConflictCode::DuplicateConflict) {
            peer_claim_duplicate_conflict()
        } else {
            AppError::conflict(e.to_string()).with_wire_code("failed_precondition")
        }
    };
    if let Some(saved) = state
        .persistence()
        .join_receipt_stage(&command, None)
        .await
        .map_err(map_store)?
    {
        return json_ok(saved);
    }
    let target = r.target.actor_id.as_account_id().ok_or_else(denied)?;
    let arkret_wire::EndpointId::Device { device_id } = &r.target.endpoint else {
        return Err(denied());
    };
    let query = arkret_models_crypto::PeerKeysQueryRequestBody {
        request_id: arkret_wire::RequestId::new_v7_at(now().timestamp_millis() as u64),
        requester_account_id: Some(account),
        requester_actor_id: None,
        purpose: arkret_models_crypto::PeerKeysQueryPurpose::MlsGroupAdmission,
        relationship_basis: arkret_models_crypto::PeerKeysRelationshipBasis::MlsJoinReservation {
            reservation: Box::new(r.clone()),
        },
        device_keys: vec![arkret_models_crypto::QueryAccountDeviceSelector {
            account_id: target.clone(),
            device_ids: vec![device_id.clone()],
        }],
        owner_transfer_acceptance: None,
    };
    query.validate().map_err(|_| denied())?;
    let response = if target.station_id == state.service_core_id() {
        arkret_models_crypto::PeerKeysQueryResponseBody {
            request_id: query.request_id.clone(),
            requester_account_id: query.requester_account_id.clone(),
            requester_actor_id: None,
            reservation_check: Some(device_check(state, &query, r).await?),
            device_keys: vec![],
            device_generations: vec![],
            failures: vec![],
        }
    } else {
        crate::routing::identity::keys::proxy_peer_keys_query(state, &query, &target.station_id)
            .await?
    };
    let history = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &target.station_id,
        None,
    )
    .await
    .map_err(|_| AppError::conflict("device-check issuer history unavailable"))?;
    arkret::verify_mls_join_device_check(&query, &response, &history, now())
        .map_err(|_| denied())?;
    let roster = super::mls_roster_read::reservation_roster(state, r).await?;
    let result = match &command {
        Command::Reserve {
            claim_request_id, ..
        } => {
            if !(22..=128).contains(&claim_request_id.as_str().len()) {
                return Err(peer_claim_schema_violation("invalid claim request id"));
            }
            ResultBody::Reserved {
                reservation: Box::new(r.clone()),
            }
        }
        Command::Issue { commitment, .. } => {
            if commitment.claim_attestation.is_some() {
                return Err(peer_claim_schema_violation(
                    "pre-join commitment carries a claim",
                ));
            }
            authorize_allocation(
                state,
                &r.committer,
                r.issued_at,
                r.expires_at,
                &commitment.signing_bytes().map_err(|_| denied())?,
                &commitment.signature,
            )
            .await?;
            let mut receipt = arkret_wire::MlsJoinAdmissionReceipt {
                commitment: commitment.as_ref().clone(),
                issued_at: arkret_canonical::normalize_timestamp_canonical(now()),
                signature: commitment.signature.clone(),
            };
            let key = state.station_signing_key();
            receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
                &key.to_bytes(),
                &format!(
                    "{}#station-signing",
                    state.service_resolution_commitment().did
                ),
                &receipt.signing_bytes().map_err(|_| denied())?,
            )
            .map_err(|err| AppError::internal(err.to_string()))?;
            ResultBody::Issued {
                admission_receipt: Box::new(receipt),
            }
        }
    };
    let evidence =
        serde_json::json!({"request":query,"response":response,"issuer_history":history});
    json_ok(
        state
            .persistence()
            .join_receipt_stage(
                &command,
                Some(coland_storage::VerifiedJoinReceiptStage {
                    device_evidence: &evidence,
                    roster: roster.as_ref(),
                    result: &result,
                }),
            )
            .await
            .map_err(map_store)?
            .ok_or_else(|| AppError::internal("join receipt stage did not persist"))?,
    )
}

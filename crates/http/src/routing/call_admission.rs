//! Transient per-holder invitation delivery and authoritative Consent cuts.

use arkret_models_collaboration::call_invitation::*;
use arkret_models_kernel::events_payloads::consent::ConsentPeer;
use arkret_signatures::proof::{PublicKeyMaterial, verify_detached_ed25519_signature};
use arkret_wire::{AccountId, ActorId, DidUrl, ProtocolTimeToleranceScenario as Time};
use coland_http::error::AppError;
use ed25519_dalek::Signer as _;
use jiff::SignedDuration;
use salvo::prelude::*;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::{JsonResult, json_ok};

fn lifetime(scenario: Time) -> SignedDuration {
    SignedDuration::from_millis(
        scenario
            .rule()
            .max_lifetime_ms
            .expect("bounded Consent lifetime"),
    )
}

fn invalid(error: impl std::fmt::Display) -> AppError {
    AppError::param_invalid(error.to_string())
}
fn unavailable(error: impl std::fmt::Display) -> AppError {
    crate::app_error!(TemporarilyUnavailable, error.to_string())
}

pub(super) fn self_router() -> Router {
    Router::new()
        .push(Router::with_path("consents/current").post(self_current))
        .push(Router::with_path("calls/invitations").post(self_send))
}
pub(super) fn peer_router() -> Router {
    Router::new()
        .push(Router::with_path("consents/current").post(peer_current))
        .push(Router::with_path("calls/invitations/admission/resolve").post(peer_admission))
        .push(Router::with_path("calls/invitations/relay").post(peer_relay))
        .push(
            Router::with_path("calls/media-tokens/issue")
                .post(super::interop::webrtc::peer_rtc_token),
        )
}

fn method(state: &AppState) -> Result<DidUrl, AppError> {
    DidUrl::new(super::federation::federation_service_signature_key_id(
        state.service_did().as_str(),
    ))
    .map_err(invalid)
}

async fn targeted_cut(
    state: &AppState,
    request: &ConsentCurrentReadRequestBody,
    device: Option<&arkret_wire::DeviceId>,
) -> Result<coland_storage::ConsentCurrentCut, AppError> {
    if request.audience_actor_id != ActorId::service(request.holder_account_id.station_id.clone())
        || !valid_nonce(&request.nonce)
    {
        return Err(invalid("invalid holder current audience or nonce"));
    }
    state
        .consent_requests()
        .consent_current_cut(&request.holder_account_id, &request.peer, device)
        .await
        .map_err(unavailable)
}

struct HolderLocation {
    realm_id: arkret_wire::RealmId,
    service_id: arkret_wire::DidCoreId,
    human_fixed_origin: bool,
}

pub(crate) async fn holder_location(
    state: &AppState,
    holder: &AccountId,
) -> Result<(arkret_wire::RealmId, arkret_wire::DidCoreId), AppError> {
    let location = verified_holder_location(state, holder).await?;
    Ok((location.realm_id, location.service_id))
}

async fn verified_holder_location(
    state: &AppState,
    holder: &AccountId,
) -> Result<HolderLocation, AppError> {
    let origin = state
        .principal_directory()
        .principal_resolution_by_account_id(holder)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("accepted holder PCR origin is unavailable"))?;
    if &origin.account_id != holder {
        return Err(unavailable("registered PCR belongs to another account"));
    }
    let governance =
        arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event).map_err(unavailable)?;
    if let arkret_wire::GenesisGovernance::Human(account)
    | arkret_wire::GenesisGovernance::Agent(account) = &governance
    {
        let subject = if governance.is_human() {
            "Human"
        } else {
            "Agent"
        };
        if account != holder {
            return Err(unavailable(format!(
                "{subject} inception differs from the full holder"
            )));
        }
        let current = state
            .authority_commits()
            .current_authority(&origin.pcr_realm_id)
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable(format!("{subject} PCR authority is unavailable")))?;
        governance
            .validate_current(&current.service_id, current.generation)
            .map_err(unavailable)?;
        return Ok(HolderLocation {
            realm_id: origin.pcr_realm_id,
            service_id: holder.station_id.clone(),
            human_fixed_origin: governance.is_human(),
        });
    }
    let endpoint_url = if holder.station_id == state.service_core_id() {
        None
    } else {
        Some(
            super::federation::resolved_peer_route(
                state,
                holder.station_id.as_str(),
                "station",
                false,
            )
            .await
            .map_err(unavailable)?
            .base_url()
            .to_owned(),
        )
    };
    let candidate=arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidate {
        service_kind:arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidateServiceKind::Station,
        service_id:holder.station_id.clone(),endpoint_url,source:arkret_models_kernel::governance::realm_join_intake::AuthorityLocatorSource::Cache,
    };
    let located = super::realm_join::resolve_verified_authority(
        state,
        &origin.pcr_realm_id,
        &[candidate],
        &arkret_wire::Base64UrlString::new(nonce()).map_err(invalid)?,
    )
    .await?;
    Ok(HolderLocation {
        realm_id: origin.pcr_realm_id,
        service_id: located.authority.current_service_id().clone(),
        human_fixed_origin: false,
    })
}

fn current_value(
    records: Vec<coland_storage::ConsentCurrentRecord>,
) -> Result<ConsentCurrentReadState, AppError> {
    if records.len() > 1 {
        return Err(unavailable(
            "exact peer has multiple Consent current values",
        ));
    }
    Ok(match records.into_iter().next() {
        Some(r) => ConsentCurrentReadState::Present {
            current_state: CurrentConsent {
                selector: ConsentCurrentSelector {
                    kind: ConsentCurrentSelectorKind::Consent,
                    peer_id: r.peer.actor_id().clone(),
                },
                revision: arkret_wire::CurrentRevision {
                    commit_id: r.commit.commit_id,
                    stream_position: r.commit.stream_position,
                },
                value: r.value,
            },
        },
        None => ConsentCurrentReadState::NeverWritten,
    })
}

fn human_current_from_cut(
    request: &ConsentCurrentReadRequestBody,
    realm: &arkret_wire::RealmId,
    cut: coland_storage::ConsentCurrentCut,
    session_expires_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> Result<HumanSelfConsentCurrentReadResponseBody, AppError> {
    if !cut.device_admitted {
        return Err(AppError::capability_denied(
            "current read requires an active holder device",
        ));
    }
    if &cut.realm_id != realm
        || cut.service_id != request.holder_account_id.station_id
        || cut.generation != 0
    {
        return Err(unavailable(
            "current cut differs from the registered Human PCR",
        ));
    }
    let outcome = HumanSelfConsentCurrentReadResponseBody {
        request_digest: canonical_request_digest(request).map_err(invalid)?,
        realm_id: cut.realm_id,
        effective_stream_head: cut.head,
        current: current_value(cut.records)?,
        evaluated_at: cut.evaluated_at,
        expires_at: (cut.evaluated_at + lifetime(Time::ConsentHumanRead)).min(session_expires_at),
    };
    outcome
        .validate_for_request(request, now)
        .map_err(unavailable)?;
    Ok(outcome)
}

async fn current_at_authority(
    state: &AppState,
    request: &ConsentCurrentReadRequestBody,
) -> Result<ConsentCurrentReadResponseBody, AppError> {
    let cut = targeted_cut(state, request, None).await?;
    if cut.service_id != state.service_core_id() {
        return Err(unavailable("this Station no longer governs holder PCR"));
    }
    let mut outcome = ConsentCurrentReadResponseBody {
        request_digest: canonical_request_digest(request).map_err(invalid)?,
        realm_id: cut.realm_id,
        governance_generation: cut.generation,
        effective_stream_head: cut.head,
        current: current_value(cut.records)?,
        evaluated_at: cut.evaluated_at,
        expires_at: cut.evaluated_at + lifetime(Time::ConsentSignedRead),
        proof: ConsentCurrentReadProof {
            verification_method: method(state)?,
            signature: String::new(),
        },
    };
    outcome.proof.signature = arkret_canonical::base64url_encode(
        state
            .station_signing_key()
            .sign(&outcome.signature_input().map_err(invalid)?)
            .to_bytes(),
    );
    Ok(outcome)
}

pub(crate) async fn remote_post<T: serde::Serialize, O: serde::de::DeserializeOwned>(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
    path: &str,
    request: &T,
) -> Result<O, AppError> {
    let bytes = arkret_canonical::canonical_json_bytes(request).map_err(invalid)?;
    let response = super::federation::outbox::signed_peer_request(
        state,
        service.as_str(),
        path,
        &bytes,
        1024 * 1024,
    )
    .await
    .map_err(unavailable)?;
    read_peer_response(response)
}

pub(crate) fn read_peer_response<O: serde::de::DeserializeOwned>(
    response: super::federation::outbox::PeerSubmitResponse,
) -> Result<O, AppError> {
    if response.status != 200 {
        if let Ok(problem) =
            serde_json::from_slice::<arkret_wire::problem_details::Problem>(&response.body)
            && let Some(code) = problem.error_code()
            && code.http_status() == response.status
        {
            return Err(AppError::from_rejection(
                code,
                "peer refused the call request",
            ));
        }
        return Err(unavailable("peer could not complete the call request"));
    }
    serde_json::from_slice(&response.body).map_err(unavailable)
}

async fn verify_verdict(
    state: &AppState,
    realm: &arkret_wire::RealmId,
    service: &arkret_wire::DidCoreId,
    generation: u64,
    signed_at: arkret_canonical::Timestamp,
    method: &DidUrl,
    signature: &str,
    bytes: &[u8],
) -> Result<(), AppError> {
    if service == &state.service_core_id() {
        let current = state
            .authority_commits()
            .current_authority(realm)
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("local PCR authority is unavailable"))?;
        if current.service_id != *service || current.generation != generation {
            return Err(unavailable("local PCR authority cut changed"));
        }
        let signer = arkret_wire::project_did_to_core_id(
            &arkret_identity::verification_method_did(method.as_str()).map_err(unavailable)?,
        )
        .map_err(unavailable)?;
        if signer != *service {
            return Err(unavailable(
                "verdict signer differs from the owning Station",
            ));
        }
        return verify_verdict_signature(state, service, signed_at, method, signature, bytes).await;
    }
    let located =
        super::realm_join::resolve_verified_authority_of_service(state, realm, service).await?;
    if located.authority.current_generation() != generation {
        return Err(unavailable("holder authority generation changed"));
    }
    let signer = arkret_wire::project_did_to_core_id(
        &arkret_identity::verification_method_did(method.as_str()).map_err(unavailable)?,
    )
    .map_err(unavailable)?;
    if &signer != located.authority.current_service_id() {
        return Err(unavailable(
            "verdict signer is not current holder authority",
        ));
    }
    verify_verdict_signature(state, service, signed_at, method, signature, bytes).await?;
    if located.authority.current_service_id() != &state.service_core_id() {
        state
            .authority_commits()
            .record_remote_authority(&located.current_authority(), &state.service_core_id())
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

pub(crate) async fn read_current_for_holder(
    state: &AppState,
    request: &ConsentCurrentReadRequestBody,
) -> Result<ConsentCurrentReadResponseBody, AppError> {
    let location = verified_holder_location(state, &request.holder_account_id).await?;
    read_signed_current(state, request, location).await
}

async fn read_signed_current(
    state: &AppState,
    request: &ConsentCurrentReadRequestBody,
    location: HolderLocation,
) -> Result<ConsentCurrentReadResponseBody, AppError> {
    let HolderLocation {
        realm_id: realm,
        service_id: service,
        ..
    } = location;
    let started = std::time::Instant::now();
    let outcome = if service == state.service_core_id() {
        current_at_authority(state, request).await?
    } else {
        remote_post(state, &service, "/_arkret/peer/consents/current", request).await?
    };
    if outcome.realm_id != realm {
        return Err(unavailable("current result names another holder PCR"));
    }
    outcome
        .validate_for_request(
            request,
            outcome.governance_generation,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(unavailable)?;
    verify_verdict(
        state,
        &realm,
        &service,
        outcome.governance_generation,
        outcome.evaluated_at,
        &outcome.proof.verification_method,
        &outcome.proof.signature,
        &outcome.signature_input().map_err(invalid)?,
    )
    .await?;
    Time::ConsentSignedRead
        .remaining(
            outcome.evaluated_at,
            outcome.expires_at,
            arkret_canonical::Timestamp::now(),
            started.elapsed(),
        )
        .ok_or_else(|| unavailable("Consent response expired before release"))?;
    Ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.consent.read.current")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn self_current(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SelfConsentCurrentReadResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let request: ConsentCurrentReadRequestBody = req.parse_json().await.map_err(invalid)?;
    let holder =
        super::identity::auth_grant_dpop::authenticated_session_account_id(state, &session).await?;
    if holder != request.holder_account_id {
        return Err(AppError::capability_denied(
            "current read belongs only to exact holder",
        ));
    }
    let location = verified_holder_location(state, &holder).await?;
    let outcome = if location.human_fixed_origin {
        if location.service_id != state.service_core_id() {
            return Err(AppError::capability_denied(
                "current read requires the original holder Station",
            ));
        }
        let device = session
            .human_device_id()
            .and_then(|device| arkret_wire::DeviceId::new(device.clone()).ok())
            .ok_or_else(|| AppError::capability_denied("current read requires a holder device"))?;
        let cut = targeted_cut(state, &request, Some(&device)).await?;
        SelfConsentCurrentReadResponseBody::HumanSelf(human_current_from_cut(
            &request,
            &location.realm_id,
            cut,
            session.expires_at,
            arkret_canonical::Timestamp::now(),
        )?)
    } else {
        SelfConsentCurrentReadResponseBody::Signed(
            read_signed_current(state, &request, location).await?,
        )
    };
    super::identity::session_actor::validated_session_actor(state, &session).await?;
    json_ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.consent.read.current")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_current(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ConsentCurrentReadResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let request: ConsentCurrentReadRequestBody = req.parse_json().await.map_err(invalid)?;
    if peer.source_service_id != request.holder_account_id.station_id {
        return Err(AppError::capability_denied(
            "only exact holder hosting Station may read current",
        ));
    }
    super::consent_private::require_peer_holder(state, &request.holder_account_id).await?;
    json_ok(current_at_authority(state, &request).await?)
}

async fn admission_at_authority(
    state: &AppState,
    request: &CallInvitationAdmissionRequestBody,
) -> Result<CallInvitationAdmissionDecision, AppError> {
    request.validate().map_err(invalid)?;
    require_invitation_scope(&request.invitation, &request.envelope)?;
    // This path attests only the holder's PCR Consent, not Call eligibility.
    // The Station releasing an invitation/media checks its own exact Call basis.
    let peer = ConsentPeer::Actor {
        actor_id: request.invitation.inviter_actor_id.clone(),
    };
    let cut = state
        .consent_requests()
        .consent_current_cut(
            &request.invitation.holder_account_id,
            &peer,
            Some(match &request.subject_endpoint {
                arkret_wire::EndpointId::Device { device_id } => device_id,
                _ => return Err(invalid("human consent requires a device endpoint")),
            }),
        )
        .await
        .map_err(unavailable)?;
    if cut.service_id != state.service_core_id() {
        return Err(unavailable(
            "this Station is not the current holder authority",
        ));
    }
    let admitted = cut.device_admitted
        && request.invitation.expires_at > cut.evaluated_at
        && match cut.records.as_slice() {
            [record] => record.permits(
                &request.invitation.inviter_actor_id,
                request.invitation.media.consent_scope(),
                cut.evaluated_at,
            ),
            _ => false,
        };
    let mut outcome = CallInvitationAdmissionDecision {
        request_digest: canonical_request_digest(request).map_err(invalid)?,
        admitted,
        authority_generation: cut.generation,
        evaluated_at: cut.evaluated_at,
        expires_at: (cut.evaluated_at + lifetime(Time::CallInvitationAdmission))
            .min(request.invitation.expires_at),
        proof: CallInvitationAdmissionProof {
            verification_method: method(state)?,
            signature: String::new(),
        },
    };
    outcome.proof.signature = arkret_canonical::base64url_encode(
        state
            .station_signing_key()
            .sign(&outcome.signature_input().map_err(invalid)?)
            .to_bytes(),
    );
    Ok(outcome)
}

/// The home Station attests a human device only after checking its private
/// inception and fixed generation-zero authority.
pub(crate) async fn require_human_home(
    state: &AppState,
    holder: &AccountId,
) -> Result<(), AppError> {
    let origin = state
        .principal_directory()
        .principal_resolution_by_account_id(holder)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("holder inception unavailable"))?;
    let governance =
        arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event).map_err(unavailable)?;
    if !matches!(&governance, arkret_wire::GenesisGovernance::Human(account) if account == holder && account.station_id == state.service_core_id())
    {
        return Err(AppError::capability_denied(
            "peer media exchange requires the local human account",
        ));
    }
    let current = state
        .authority_commits()
        .current_authority(&origin.pcr_realm_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("holder authority unavailable"))?;
    governance
        .validate_current(&current.service_id, current.generation)
        .map_err(unavailable)
}

/// The authenticated holder Station issues the short-lived consent cut.
pub(crate) async fn media_admission(
    state: &AppState,
    body: &crate::wire::CallMediaTokenExchangeRequestBody,
    issuer: &arkret_wire::DidCoreId,
) -> Result<Option<arkret_models_collaboration::objects::media::ConsentAdmissionCut>, AppError> {
    let CallMediaJoinContext::Invitation(context) = &body.join_context else {
        return Ok(None);
    };
    let request = CallInvitationSendRequestBody {
        invitation: context.invitation.clone(),
        envelope: context.envelope.clone(),
    };
    let invitation = &request.invitation;
    let holder = &invitation.holder_account_id;
    let desired = body
        .desired_media
        .as_ref()
        .map(|media| CallInvitationMedia {
            audio: media.audio.unwrap_or(true),
            video: media.video.unwrap_or(true),
            screen: media.screen.unwrap_or(false),
        })
        .unwrap_or(CallInvitationMedia {
            audio: true,
            video: true,
            screen: false,
        });
    if holder.station_id != state.service_core_id()
        || body.actor_id.as_account_id() != Some(holder)
        || invitation.call_id != body.call_id
        || invitation.scope_ref != body.scope_ref
        || invitation.expires_at <= arkret_canonical::Timestamp::now()
        || !desired.is_subset_of(&invitation.media)
    {
        return Err(AppError::capability_denied(
            "media invitation does not authorize this request",
        ));
    }
    validate_relation(state, &request).await?;
    {
        let current = state
            .authority_commits()
            .call_current_cut(
                request
                    .invitation
                    .scope_ref
                    .require_realm_id()
                    .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
                &request.invitation.call_id,
                &body.actor_id,
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("holder Call scope is unavailable"))?;
        if current.scope_ref != request.invitation.scope_ref || matches!(current.lifecycle,arkret_models_collaboration::events_payloads::call::CallLifecycleState::Ended|arkret_models_collaboration::events_payloads::call::CallLifecycleState::Missed|arkret_models_collaboration::events_payloads::call::CallLifecycleState::Cancelled|arkret_models_collaboration::events_payloads::call::CallLifecycleState::Failed) {return Err(AppError::capability_denied("holder Call scope or lifecycle changed"));}
        let resource = current
            .scope_ref
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            .as_str();
        for action in [
            Some(arkret_wire::CapabilityActionId::CALL_JOIN),
            Some(&desired).and_then(|m| {
                m.screen
                    .then_some(arkret_wire::CapabilityActionId::CALL_SCREEN_SHARE)
            }),
        ]
        .into_iter()
        .flatten()
        {
            if !crate::authz::authorize(
                state,
                current
                    .scope_ref
                    .require_realm_id()
                    .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
                    .as_str(),
                &body.actor_id,
                &[action],
                resource,
                arkret_canonical::Timestamp::now(),
            )
            .await?
            .allowed()
            {
                return Err(AppError::capability_denied(
                    "holder lacks current media capability",
                ));
            }
        }
        if current
            .focus
            .as_ref()
            .and_then(|f| f.session_focus.as_ref())
            .is_some_and(|f| Some(body.focus_handle.as_str()) != Some(f.as_str()))
            || current.moderation.iter().any(|r| {
                r.actor_id == body.actor_id && r.action==arkret_models_collaboration::events_payloads::call::CallParticipantRemovalAction::Ban
            })
        {
            return Err(AppError::capability_denied(
                "holder focus or moderation changed",
            ));
        }
        let descriptor = state
            .authority_commits()
            .realm_media_service_current(
                current
                    .scope_ref
                    .require_realm_id()
                    .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("media issuer binding is unavailable"))?;
        if issuer != &descriptor.service_id
            || !descriptor
                .foci
                .iter()
                .any(|f| Some(body.focus_handle.as_str()) == Some(f.focus_handle.as_str()))
        {
            return Err(AppError::capability_denied(
                "media audience or focus is not current",
            ));
        }
    }

    let arkret_wire::EndpointId::Device { device_id } = &body.endpoint else {
        return Err(invalid("media consent requires a device"));
    };
    let peer = ConsentPeer::Actor {
        actor_id: invitation.inviter_actor_id.clone(),
    };
    let cut = state
        .consent_requests()
        .consent_current_cut(holder, &peer, Some(device_id))
        .await
        .map_err(unavailable)?;
    if cut.service_id != state.service_core_id()
        || !cut.device_admitted
        || !matches!(cut.records.as_slice(),[record] if record.permits(&invitation.inviter_actor_id,invitation.media.consent_scope(),cut.evaluated_at))
    {
        return Err(AppError::capability_denied(
            "media invitation consent is unavailable",
        ));
    }
    let cut = arkret_models_collaboration::objects::media::ConsentAdmissionCut {
        evaluated_at: cut.evaluated_at,
        expires_at: (cut.evaluated_at + lifetime(Time::ConsentAdmissionCut))
            .min(invitation.expires_at),
    };
    cut.validate(arkret_canonical::Timestamp::now(), invitation.expires_at)
        .map_err(invalid)?;
    Ok(Some(cut))
}

/// Each caller creates a new nonce immediately before its actual release.
pub(crate) async fn fresh_admission(
    state: &AppState,
    request: &CallInvitationAdmissionRequestBody,
) -> Result<CallInvitationAdmissionDecision, AppError> {
    request.validate().map_err(invalid)?;
    let holder = &request.invitation.holder_account_id;
    if holder.station_id != state.service_core_id() {
        let started = std::time::Instant::now();
        let outcome: CallInvitationAdmissionDecision = remote_post(
            state,
            &holder.station_id,
            "/_arkret/peer/calls/invitations/admission/resolve",
            request,
        )
        .await?;
        outcome
            .validate_for_request(
                request,
                outcome.authority_generation,
                arkret_canonical::Timestamp::now(),
            )
            .map_err(unavailable)?;
        let origin = state
            .principal_directory()
            .principal_resolution_by_account_id(holder)
            .await
            .map_err(unavailable)?
            .ok_or_else(|| {
                unavailable("independently accepted holder PCR origin is unavailable")
            })?;
        let route = super::federation::resolved_peer_route(
            state,
            holder.station_id.as_str(),
            "station",
            false,
        )
        .await
        .map_err(unavailable)?;
        let hint=arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidate {
            service_kind: arkret_models_kernel::governance::realm_join_intake::RealmJoinCandidateServiceKind::Station,
            service_id:holder.station_id.clone(), endpoint_url:Some(route.base_url().to_owned()), source:arkret_models_kernel::governance::realm_join_intake::AuthorityLocatorSource::Cache,
        };
        let located = super::realm_join::resolve_verified_authority(
            state,
            &origin.pcr_realm_id,
            &[hint],
            &arkret_wire::Base64UrlString::new(nonce()).map_err(invalid)?,
        )
        .await?;
        verify_verdict(
            state,
            &origin.pcr_realm_id,
            located.authority.current_service_id(),
            outcome.authority_generation,
            outcome.evaluated_at,
            &outcome.proof.verification_method,
            &outcome.proof.signature,
            &outcome.signature_input().map_err(invalid)?,
        )
        .await?;
        outcome
            .validate_release_time(arkret_canonical::Timestamp::now(), started.elapsed())
            .map_err(unavailable)?;
        return Ok(outcome);
    }
    validate_relation(
        state,
        &CallInvitationSendRequestBody {
            invitation: request.invitation.clone(),
            envelope: request.envelope.clone(),
        },
    )
    .await?;
    let (realm, service) = holder_location(state, holder).await?;
    let started = std::time::Instant::now();
    let outcome = if service == state.service_core_id() {
        admission_at_authority(state, request).await?
    } else {
        remote_post(
            state,
            &service,
            "/_arkret/peer/calls/invitations/admission/resolve",
            request,
        )
        .await?
    };
    outcome
        .validate_for_request(
            request,
            outcome.authority_generation,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(unavailable)?;
    verify_verdict(
        state,
        &realm,
        &service,
        outcome.authority_generation,
        outcome.evaluated_at,
        &outcome.proof.verification_method,
        &outcome.proof.signature,
        &outcome.signature_input().map_err(invalid)?,
    )
    .await?;
    outcome
        .validate_release_time(arkret_canonical::Timestamp::now(), started.elapsed())
        .map_err(unavailable)?;
    Ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.call.invitation_admission.read.resolve")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_admission(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<CallInvitationAdmissionDecision> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let request: CallInvitationAdmissionRequestBody = req.parse_json().await.map_err(invalid)?;
    request.validate().map_err(invalid)?;
    let hosting = &request.invitation.holder_account_id.station_id;
    if &peer.source_service_id == hosting {
        if request.admission_phase == CallInvitationAdmissionPhase::ProductDelivery
            && request.audience_actor_id != ActorId::service(hosting.clone())
        {
            return Err(AppError::capability_denied(
                "product audience is not exact holder hosting Station",
            ));
        }
        return json_ok(admission_at_authority(state, &request).await?);
    }
    Err(AppError::capability_denied(
        "only the holder Station may request product delivery admission",
    ))
}

pub(crate) fn nonce() -> String {
    let bytes: [u8; 32] = rand::random();
    arkret_canonical::base64url_encode(bytes)
}

fn require_invitation_scope(
    invitation: &CallInvitationEnvelope,
    envelope: &arkret_wire::SignalEnvelope,
) -> Result<(), AppError> {
    if matches!(&invitation.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        && invitation.scope_ref == envelope.scope_ref
    {
        return Ok(());
    }
    Err(invalid("Call invitation requires the same parent scope"))
}

pub(crate) async fn validate_relation(
    state: &AppState,
    request: &CallInvitationSendRequestBody,
) -> Result<(), AppError> {
    require_invitation_scope(&request.invitation, &request.envelope)?;
    request
        .invitation
        .validate_for_envelope(&request.envelope)
        .map_err(invalid)?;
    super::events::sync::signal::admit_signal_outer(
        state,
        request
            .invitation
            .inviter_actor_id
            .as_account_id()
            .ok_or_else(|| invalid("call invitation requires an Account sender"))?
            .station_id
            .as_str(),
        &request.envelope,
    )
    .await?;
    super::events::sync::signal::verify_signal_scope_authority(
        state,
        &request.envelope,
        &request.invitation.inviter_actor_id,
    )
    .await?;
    let key = if matches!(
        request.envelope.sender_endpoint,
        arkret_wire::EndpointId::AgentRuntime { .. }
    ) {
        super::events::sync::signal::invitation_agent_key(state, &request.envelope).await?
    } else {
        let key = super::events::sync::signal::resolve_signal_delivery_device_key(
            state,
            &request.invitation.holder_account_id,
            &request.envelope,
        )
        .await?;
        let key = PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(key.public_key_base64url.as_str())
                .map_err(invalid)?,
        };
        arkret_signatures::verify_ed25519_signal_proof(&request.envelope, &key).map_err(invalid)?;
        key
    };
    if !verify_detached_ed25519_signature(
        &key,
        &request.invitation.signature_input().map_err(invalid)?,
        &request.invitation.proof.signature,
    ) {
        return Err(invalid("invalid invitation signature"));
    }
    let invite = &request.invitation;
    let is_sidecar = state
        .authority_commits()
        .sidecar_private_realm_id(&invite.scope_ref)
        .await
        .map_err(unavailable)?
        .is_some();
    let accepted = match &invite.scope_ref {
        arkret_wire::ScopeRef::Realm { realm_id } if is_sidecar => {
            let stream = arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            };
            invite.holder_account_id.station_id == state.service_core_id()
                && invite
                    .inviter_actor_id
                    .as_account_id()
                    .is_some_and(|a| a.station_id == state.service_core_id())
                && state
                    .authority_commits()
                    .committed_event(
                        &arkret_wire::EventId::from_token_bytes(invite.call_id.token_bytes())
                            .map_err(invalid)?,
                    )
                    .await
                    .map_err(unavailable)?
                    .is_some_and(|full| {
                        full.event.kind == arkret_wire::EventKind::CallCreate
                            && full.event.scope_ref == invite.scope_ref
                            && full.commit.stream_ref == stream
                            && full.commit.event_ref == full.event.event_id
                    })
        }
        arkret_wire::ScopeRef::Realm { realm_id } => state
            .authority_commits()
            .has_accepted_call_creation(realm_id, &invite.call_id)
            .await
            .map_err(unavailable)?,
        _ => false,
    };
    if !accepted {
        return Err(AppError::capability_denied(
            "invitation Call is not accepted in exact scope",
        ));
    }
    Ok(())
}

/// The holder Station runs this before committing locally or signing any
/// forward (including a transport retry) for an answering device.
pub(crate) async fn check_answer_at_origin(
    state: &AppState,
    event: &arkret_wire::Event,
) -> coland_services::ServiceResult<Option<CallInvitationEnvelope>> {
    use arkret_models_collaboration::events_payloads::call::{
        CallAnswerInvitation, CallRosterDelta, CallStatePayload,
    };
    use coland_services::ServiceError;
    if event.kind != arkret_wire::EventKind::CallState {
        return Ok(None);
    }
    let payload: CallStatePayload = serde_json::from_value(serde_json::json!(event.payload))
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let Some(CallRosterDelta::Join { participant }) = payload.roster_delta else {
        return Ok(None);
    };
    let Some(binding) = &participant.answer_invitation else {
        return Ok(None);
    };
    let denied =
        || ServiceError::Conflict("P2P answer invitation is unavailable or unauthorized".into());
    let holder = event.actor_id.as_account_id().ok_or_else(denied)?;
    let signer_matches = match &participant.endpoint {
        arkret_wire::EndpointId::Device { device_id } => event
            .account_device_producer()
            .map_err(|_| denied())?
            .is_some_and(|p| &p.account_id == holder && &p.device_id == device_id),
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => event
            .producer_proof
            .as_ref()
            .is_some_and(|proof| &proof.verification_method == verification_method),
    };
    if holder.station_id != state.service_core_id()
        || !signer_matches
        || event.executed_by.is_some()
        || event.applet_id.is_some()
        || participant.actor_id != event.actor_id
        || binding.expires_at <= arkret_canonical::Timestamp::now()
    {
        return Err(denied());
    }
    let desired = participant.signed_media().map_err(|_| denied())?;
    let original = state
        .invite_requests()
        .pending_call(
            holder,
            coland_storage::InvitationLookup::Answer(&binding.invitation_digest),
        )
        .await
        .map_err(|_| denied())?
        .filter(|record| {
            let invite = &record.invitation;
            &invite.holder_account_id == holder
                && invite.call_id == payload.call_id
                && invite.scope_ref == event.scope_ref
                && desired.is_subset_of(&invite.media)
                && CallAnswerInvitation::from_invitation(invite).as_ref().ok() == Some(binding)
        })
        .ok_or_else(denied)?;
    let request = CallInvitationAdmissionRequestBody {
        invitation: original.invitation,
        envelope: original.envelope,
        admission_phase: CallInvitationAdmissionPhase::ProductDelivery,
        audience_actor_id: ActorId::service(state.service_core_id()),
        subject_actor_id: participant.actor_id,
        subject_endpoint: participant.endpoint,
        nonce: nonce(),
        focus_handle: None,
        desired_media: None,
    };
    let decision = fresh_admission(state, &request)
        .await
        .map_err(|_| denied())?;
    if !decision.admitted || decision.expires_at <= arkret_canonical::Timestamp::now() {
        return Err(denied());
    }
    Ok(Some(request.invitation))
}

fn deferred() -> CallInvitationSendResponseBody {
    CallInvitationSendResponseBody {
        status: CallInvitationSendStatus::Deferred,
    }
}

async fn accept_local_invitation(
    state: &AppState,
    source: &str,
    request: CallInvitationSendRequestBody,
) -> Result<(), AppError> {
    if request.invitation.holder_account_id.station_id != state.service_core_id() {
        return Err(AppError::capability_denied(
            "relay destination differs from exact holder Station",
        ));
    }
    // A peer invitation and its governing Commit travel independently. Retain
    // the original envelope while that exact basis catches up, then run the
    // ordinary checks against both the declared and current authority cuts.
    require_invitation_scope(&request.invitation, &request.envelope)?;
    let envelope = &request.envelope;
    let mut delay = std::time::Duration::from_millis(100);
    loop {
        let awaiting_basis = source != request.invitation.holder_account_id.station_id.as_str()
            && matches!(
                state
                    .authority_commits()
                    .committed_event_by_commit_id(&envelope.authority_commit_id)
                    .await,
                Ok(None)
            );
        match super::events::sync::signal::admit_signal_outer(state, source, envelope).await {
            Ok(()) => break,
            Err(error)
                if awaiting_basis
                    && error.wire_code() == arkret_wire::ReasonCode::SIGNAL_CLASS_DENIED =>
            {
                if std::time::Duration::try_from(
                    envelope.expires_at.min(request.invitation.expires_at)
                        - arkret_canonical::Timestamp::now(),
                )
                .ok()
                .is_none_or(|remaining| remaining <= delay)
                {
                    return Err(error);
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(2));
            }
            Err(error) => return Err(error),
        }
    }
    validate_relation(state, &request).await?;
    if !state
        .invite_requests()
        .retain_call(&request)
        .await
        .map_err(|_| unavailable("temporary invitation relay unavailable"))?
    {
        return Err(unavailable("temporary invitation relay rejected binding"));
    }
    super::events::sync::signal::accept_peer_signal(state, source, &request.envelope).await
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.call.invitation.command.send")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn self_send(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<CallInvitationSendResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let request: CallInvitationSendRequestBody = req.parse_json().await.map_err(invalid)?;
    require_invitation_scope(&request.invitation, &request.envelope)?;
    super::events::sync::signal::admit_signal(state, &session, &request.envelope).await?;
    validate_relation(state, &request).await?;
    if request.invitation.holder_account_id.station_id == state.service_core_id() {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = accept_local_invitation(&state, state.service_id(), request).await {
                tracing::warn!(code=error.wire_code(), %error, "local Call invitation failed closed");
            }
        });
    } else {
        let destination = request.invitation.holder_account_id.station_id.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let result: Result<CallInvitationSendResponseBody, _> = remote_post(
                &state,
                &destination,
                "/_arkret/peer/calls/invitations/relay",
                &request,
            )
            .await;
            if let Err(error) = result {
                tracing::warn!(code=error.wire_code(), %error, "remote Call invitation relay failed closed");
            }
        });
    }
    json_ok(deferred())
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.call.invitation.command.relay")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_relay(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<CallInvitationSendResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let request: CallInvitationSendRequestBody = req.parse_json().await.map_err(invalid)?;
    if request
        .invitation
        .inviter_actor_id
        .as_account_id()
        .map(|account| &account.station_id)
        != Some(&peer.source_service_id)
    {
        return Err(AppError::capability_denied(
            "invitation relay caller is not actual producer Station",
        ));
    }
    require_invitation_scope(&request.invitation, &request.envelope)?;
    request
        .invitation
        .validate_for_envelope(&request.envelope)
        .map_err(invalid)?;
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(error) =
            accept_local_invitation(&state, peer.source_service_id.as_str(), request).await
        {
            tracing::warn!(code=error.wire_code(), %error, "peer Call invitation failed closed");
        }
    });
    json_ok(deferred())
}

pub(crate) async fn delivery_for_device(
    state: &AppState,
    envelope: &arkret_wire::SignalEnvelope,
    holder: &AccountId,
    device: &arkret_wire::DeviceId,
) -> Result<Option<Box<CallInvitationEnvelope>>, AppError> {
    let digest = canonical_request_digest(envelope).map_err(invalid)?;
    let request = state
        .invite_requests()
        .pending_call(holder, coland_storage::InvitationLookup::Signal(&digest))
        .await
        .map_err(|_| unavailable("temporary invitation relay unavailable"))?
        .filter(|item| {
            item.invitation.holder_account_id == *holder
                && item.invitation.expires_at > arkret_canonical::Timestamp::now()
                && item.envelope == *envelope
        });
    let Some(request) = request else {
        return Ok(None);
    };
    validate_relation(state, &request).await?;
    let admission = CallInvitationAdmissionRequestBody {
        invitation: request.invitation.clone(),
        envelope: envelope.clone(),
        admission_phase: CallInvitationAdmissionPhase::ProductDelivery,
        audience_actor_id: ActorId::service(state.service_core_id()),
        subject_actor_id: ActorId::account(holder.clone()),
        subject_endpoint: arkret_wire::EndpointId::Device {
            device_id: device.clone(),
        },
        nonce: nonce(),
        focus_handle: None,
        desired_media: None,
    };
    let outcome = fresh_admission(state, &admission).await?;
    Ok(outcome.admitted.then(|| Box::new(request.invitation)))
}

pub(in crate::routing) async fn verify_verdict_signature(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
    signed_at: arkret_canonical::Timestamp,
    method: &DidUrl,
    signature: &str,
    bytes: &[u8],
) -> Result<(), AppError> {
    if !verify_authority_signature(state, service, signed_at, method, signature, bytes).await? {
        return Err(unavailable("invalid verdict signature"));
    }
    Ok(())
}

pub(in crate::routing) async fn verify_authority_signature(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
    signed_at: arkret_canonical::Timestamp,
    method: &DidUrl,
    signature: &str,
    bytes: &[u8],
) -> Result<bool, AppError> {
    // The independently located authority chooses the source. A signature's
    // method only selects its exact assertion key within that native history.
    let resolution =
        super::identity::agents::evidence::fetch_service_resolution(state, service, None)
            .await
            .map_err(|error| {
                unavailable(format!("verdict signer history is unavailable: {error:?}"))
            })?;
    let document =
        arkret_identity::authenticated_service_document_at(&resolution, service, signed_at)
            .map_err(unavailable)?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(unavailable)?;
    let key = arkret_identity::public_key_material_from_document(&document, method)
        .map_err(unavailable)?;
    Ok(verify_detached_ed25519_signature(&key, bytes, signature))
}

#[cfg(test)]
mod verdict_tests {
    use super::*;

    #[test]
    fn human_self_consent_current_requires_exact_active_cut_and_omits_proof() {
        let station =
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();
        let holder = AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:holder.example".to_owned()).unwrap(),
            station.clone(),
        );
        let request = ConsentCurrentReadRequestBody {
            holder_account_id: holder,
            peer: ConsentPeer::Actor {
                actor_id: ActorId::service(
                    arkret_wire::DidCoreId::new("ak:did_core:web:peer.example".to_owned()).unwrap(),
                ),
            },
            audience_actor_id: ActorId::service(station.clone()),
            nonce: arkret_canonical::base64url_encode([7; 32]),
        };
        let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [3; 32],
        ));
        let now: arkret_canonical::Timestamp = "2026-12-17T00:00:00Z".parse().unwrap();
        let expiry = now + SignedDuration::from_secs(15);
        let cut = coland_storage::ConsentCurrentCut {
            realm_id: realm.clone(),
            generation: 0,
            service_id: station,
            head: arkret_wire::CommitStreamHead {
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                commit_id: arkret_wire::StreamCommitId::from_digest([4; 32]),
                stream_position: 0,
            },
            records: Vec::new(),
            evaluated_at: now,
            device_admitted: true,
        };
        let outcome = human_current_from_cut(&request, &realm, cut.clone(), expiry, now).unwrap();
        assert_eq!(outcome.expires_at, expiry);
        assert!(matches!(
            outcome.current,
            ConsentCurrentReadState::NeverWritten
        ));
        assert!(
            serde_json::to_value(outcome)
                .unwrap()
                .get("proof")
                .is_none()
        );

        let mut invalid = cut.clone();
        invalid.device_admitted = false;
        assert!(human_current_from_cut(&request, &realm, invalid, expiry, now).is_err());
        let mut invalid = cut.clone();
        invalid.generation = 1;
        assert!(human_current_from_cut(&request, &realm, invalid, expiry, now).is_err());
        let mut invalid = cut.clone();
        invalid.service_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:other.example".to_owned()).unwrap();
        assert!(human_current_from_cut(&request, &realm, invalid, expiry, now).is_err());
        let mut invalid = cut.clone();
        invalid.head.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [5; 32],
            )),
        };
        assert!(human_current_from_cut(&request, &realm, invalid, expiry, now).is_err());
        assert!(human_current_from_cut(&request, &realm, cut, now, now).is_err());
    }

    #[tokio::test]
    async fn verdict_signature_uses_registered_native_history_and_exact_assertion_method() {
        use coland_test_support::AppStateTestExt as _;
        let (external, pool) =
            coland_test_support::app_state_with_pool(coland_test_support::app_config());
        let mut config = crate::config::AppConfig::test_default();
        config.public_base_url = external.config().public_base_url.clone();
        let state = AppState::new_with_service_identity(
            config,
            None,
            external.test_persistence(),
            external.service_identity_state().as_ref().clone(),
            external.service_resolution_commitment().as_ref().clone(),
            external.station_signing_key().to_bytes(),
        );
        let service = state.service_core_id();
        let method = method(&state).unwrap();
        let at = arkret_canonical::Timestamp::now();
        let bytes = b"exact outstanding consent read";
        let signature =
            arkret_canonical::base64url_encode(state.station_signing_key().sign(bytes).to_bytes());
        verify_verdict_signature(&state, &service, at, &method, &signature, bytes)
            .await
            .unwrap();
        assert!(
            verify_verdict_signature(&state, &service, at, &method, &signature, b"another read")
                .await
                .is_err()
        );
        let other_method = DidUrl::new("did:web:foreign.example#assertion").unwrap();
        assert!(
            verify_verdict_signature(&state, &service, at, &other_method, &signature, bytes)
                .await
                .is_err()
        );
        let absent_method = DidUrl::new(format!("{}#absent", state.service_did())).unwrap();
        assert!(
            verify_verdict_signature(&state, &service, at, &absent_method, &signature, bytes)
                .await
                .is_err()
        );
        let before_inception = "2025-12-31T23:59:59Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        assert!(
            verify_verdict_signature(
                &state,
                &service,
                before_inception,
                &method,
                &signature,
                bytes
            )
            .await
            .is_err()
        );
        use diesel_async::RunQueryDsl as _;
        let mut conn = pool.get().await.unwrap();
        assert_eq!(
            diesel::sql_query("DELETE FROM webvh_log_events WHERE did=$1")
                .bind::<diesel::sql_types::Text, _>(state.service_did().as_str())
                .execute(&mut conn)
                .await
                .unwrap(),
            1
        );
        assert!(
            verify_verdict_signature(&state, &service, at, &method, &signature, bytes)
                .await
                .is_err(),
            "a current registration document cannot replace missing native history"
        );
    }
}

//! Route the exact five originals to the immutable Contact anchor. Only G_0
//! executes admission. A lost acknowledgement reuses the original signed body.

use arkret_models_collaboration::authority_commit::{
    DirectConversationFoundingForward, FoundingUnitDeviceEvidence,
    PeerAuthorityForwardDirectConversationRequestBody, PeerAuthoritySubmitHttpBody,
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
    direct_founding_device_forward_body_digest,
};
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, ForwardedAuthorityResponseBody,
};
use arkret_wire::{ErrorCode, Hash};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_storage::{
    DirectConversationFoundingFacts, DirectForwardAdmission, DirectForwardKey,
    DirectForwardProducer,
};

use super::super::authority_forward::{
    fresh_non_managed_device_evidence, fresh_producer_agent_evidence, relayed_refusal,
    resolve_forwarded_producer, verify_forwarded_acknowledgement, wire_refusal,
};
use super::super::authority_self_event_unit::AdmittedProducer;
use super::*;

fn invalid(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::SchemaViolation(error.to_string())
}
fn missing(reason: impl std::fmt::Display) -> ServiceError {
    ServiceError::protocol(ErrorCode::StreamResyncRequired, reason.to_string())
}
fn digest<T: serde::Serialize>(value: &T) -> ServiceResult<Hash> {
    Hash::new(arkret_canonical::canonical_sha256(value).map_err(invalid)?).map_err(invalid)
}
async fn freeze(
    session: &SessionIdentityState,
    state: &AppState,
    unit: &DirectConversationFoundingUnitSubmission,
    facts: &DirectConversationFoundingFacts,
) -> ServiceResult<Vec<u8>> {
    let target = &facts.governance_station_id;
    let evidence = crate::routing::identity::account::direct_forward_contact(
        state,
        &facts.founder_id,
        &facts.peer_id,
    )
    .await
    .map_err(|e| ServiceError::protocol(ErrorCode::TemporarilyUnavailable, e.to_string()))?
    .ok_or_else(|| missing("missing live two-direction Contact evidence"))?;
    let authority = DirectConversationFoundingAuthorityEvidence::Human {
        contact_round_evidence: evidence,
    };
    check_anchor(facts, &authority)?;
    let first = &unit.events[0].event;
    let mut bundles = Vec::new();
    let mut resolutions = None;
    let agent = fresh_producer_agent_evidence(state, first).await?;
    let device = if let Some(source) = &agent {
        bundles.push(
            state
                .endpoint_authority()
                .endpoint_auth_bundle_by_id(&source.endpoint_bundle_ref)
                .await?,
        );
        None
    } else {
        let origin = state
            .authority_commits()
            .direct_forward_device_fact(unit, crate::wire::now())
            .await?;
        bundles.push(
            state
                .endpoint_authority()
                .endpoint_auth_bundle_by_id(&origin.endpoint_bundle_ref)
                .await?,
        );
        resolutions = Some(
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|e| ServiceError::protocol(ErrorCode::TemporarilyUnavailable, e.message))?,
        );
        let hash = direct_founding_device_forward_body_digest(
            &unit.http_body(),
            &authority,
            &resolutions,
            &bundles,
            crate::routing::session_budget::anchor(session),
        )
        .map_err(wire_refusal)?;
        let source = fresh_non_managed_device_evidence(state, first, target, &hash, &resolutions)
            .await?
            .ok_or_else(|| missing("missing founding unit producer authorization"))?;
        let auth = &source.event_authorization;
        if source.endpoint_liveness_attestation.endpoint_bundle_ref != origin.endpoint_bundle_ref
            || auth.authorization_ref != origin.key.authorization_ref
            || auth.revision != origin.key.revision_anchor
            || auth.governance_generation != origin.key.governance_generation
            || auth.accepted_at != origin.accepted_at
            || auth.verification_method != origin.verification_method
        {
            return Err(invalid(
                "founding Device authority changed before attestation",
            ));
        }
        let evidence =
            FoundingUnitDeviceEvidence::from_origin(source, unit).map_err(wire_refusal)?;
        // The first slot was retained when issuing the attestation. Archive
        // the other four originals under that same pinned authorization.
        for (slot, item) in unit.events.iter().enumerate().skip(1) {
            let projected = evidence
                .for_slot(slot, &item.event.event_id)
                .map_err(wire_refusal)?;
            state
                .device_credentials()
                .retain_forward_current_signer_evidence(
                    &item.event,
                    target,
                    &hash,
                    &projected,
                    &resolutions,
                )
                .await?;
        }
        Some(evidence)
    };
    let request = PeerAuthoritySubmitRequestBody::AuthorityForwardDirectConversation(Box::new(
        PeerAuthorityForwardDirectConversationRequestBody {
            session_anchor_at: crate::routing::session_budget::anchor(session),
            branch: AuthorityForwardBranch::AuthorityForward,
            direct_conversation_founding_forward: DirectConversationFoundingForward {
                unit: unit.clone(),
                founding_authority_evidence: authority,
                producer_device_evidence: device,
                producer_agent_evidence: agent,
            },
            endpoint_auth_bundles: bundles,
            producer_service_resolution: resolutions,
        },
    ));
    request.validate().map_err(wire_refusal)?;
    arkret_canonical::canonical_json_bytes(&request.http_body()).map_err(invalid)
}

fn check_anchor(
    facts: &DirectConversationFoundingFacts,
    authority: &DirectConversationFoundingAuthorityEvidence,
) -> ServiceResult<()> {
    let (participants, anchor) = authority.participants_and_founder().map_err(invalid)?;
    let coland_storage::DirectConversationFoundingAuthorityRef::ContactRound(round) =
        &facts.authority_ref
    else {
        return Err(invalid("only Contact founding crosses Stations"));
    };
    if anchor.fixed_route_service_id() != Some(&facts.governance_station_id)
        || !participants.contains(&facts.founder_id)
        || !participants.contains(&facts.peer_id)
        || authority.founding_ref().id != round.to_string()
    {
        return Err(ServiceError::Conflict(format!(
            "{}: Contact does not authorize this pair and anchor",
            ConflictCode::DirectConversationFoundingUnitInvalid
        )));
    }
    Ok(())
}

pub(super) async fn send(
    state: &AppState,
    session: &SessionIdentityState,
    unit: &DirectConversationFoundingUnitSubmission,
    facts: &DirectConversationFoundingFacts,
) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
    let intent = DirectForwardKey {
        peer: facts.governance_station_id.clone(),
        key: unit.idempotency_key,
        digest: digest(&unit.http_body())?,
    };
    let app = state.authority_commits();
    let bytes = match app.direct_forward_intent(&intent, None).await? {
        Some(original) => original,
        None => {
            let candidate = freeze(session, state, unit, facts).await?;
            app.direct_forward_intent(&intent, Some(&candidate))
                .await?
                .ok_or_else(|| missing("lost frozen founding intent"))?
        }
    };
    let wire: PeerAuthoritySubmitHttpBody = serde_json::from_slice(&bytes).map_err(invalid)?;
    let request = wire
        .into_submission(Some(intent.key))
        .map_err(wire_refusal)?;
    request.validate().map_err(wire_refusal)?;
    let PeerAuthoritySubmitRequestBody::AuthorityForwardDirectConversation(stored) = &request
    else {
        return Err(invalid("wrong frozen branch"));
    };
    if stored.session_anchor_at != crate::routing::session_budget::anchor(session) {
        return Err(ServiceError::protocol(
            ErrorCode::CapabilityDenied,
            "founding retry belongs to another session",
        ));
    }
    if stored.direct_conversation_founding_forward.unit != *unit {
        return Err(invalid("frozen forward changed original Events"));
    }
    if session.expires_at <= crate::wire::now() {
        return Err(ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "session expired before founding forward",
        ));
    }
    let reply = crate::routing::federation::outbox::submit_authority_forward_with_key(
        state,
        intent.peer.as_str(),
        &bytes,
        Some(&intent.key),
    )
    .await
    .map_err(|e| ServiceError::protocol(ErrorCode::TemporarilyUnavailable, e))?;
    if reply.status != 200 {
        return Err(relayed_refusal(reply.status, &reply.body));
    }
    let response: PeerAuthoritySubmitResponseBody =
        serde_json::from_slice(&reply.body).map_err(invalid)?;
    response.validate_for_request(&request).map_err(invalid)?;
    let PeerAuthoritySubmitResponseBody::AuthorityForward(response) = response else {
        return Err(invalid("wrong forward response branch"));
    };
    let ForwardedAuthorityResponseBody::DirectConversationFounding(result) = response.response_body
    else {
        return Err(invalid("missing five-Commit founding outcome"));
    };
    result.validate().map_err(invalid)?;
    for (item, commit) in unit.events.iter().zip(&result.commits) {
        verify_forwarded_acknowledgement(state, &intent.peer, &item.event, commit).await?;
    }
    Ok(*result)
}

pub(in crate::state) async fn accept(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: Box<PeerAuthorityForwardDirectConversationRequestBody>,
) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
    let forward = &request.direct_conversation_founding_forward;
    let facts =
        DirectConversationFoundingCommitUnit::submission_facts(&forward.unit).map_err(invalid)?;
    let local = state.service_core_id();
    if facts.governance_station_id != local
        || peer.source_service_id == local
        || facts.trust_domain_id.as_str() != state.config().trust_domain.as_str()
        || facts.founder_id.fixed_route_service_id() != Some(&peer.source_service_id)
        || facts.peer_id.fixed_route_service_id() != Some(&local)
        || forward
            .unit
            .events
            .iter()
            .any(|e| e.event.actor_id != facts.founder_id || e.event.executed_by.is_some())
    {
        return Err(ServiceError::protocol(
            ErrorCode::CapabilityDenied,
            "founding forward source, pair, or governance mismatch",
        ));
    }
    let origin = DirectForwardKey {
        peer: peer.source_service_id.clone(),
        key: forward.unit.idempotency_key,
        digest: digest(&request.http_body())?,
    };
    if let Some(commits) = state
        .authority_commits()
        .direct_forward_replay(&origin)
        .await?
    {
        return Ok(DirectConversationFoundingAcceptanceOutcome {
            unit_kind: forward.unit.unit_kind,
            status: AggregateAcceptanceStatus::Duplicate,
            commits,
        });
    }
    let authority = &forward.founding_authority_evidence;
    check_anchor(&facts, authority)?;
    let DirectConversationFoundingAuthorityEvidence::Human {
        contact_round_evidence,
    } = authority
    else {
        return Err(invalid("expected Contact authority"));
    };
    crate::routing::identity::contact_federation::verify_contact_bundle(
        state,
        contact_round_evidence,
    )
    .await
    .map_err(invalid)?;
    let hash = if forward.producer_device_evidence.is_some() {
        direct_founding_device_forward_body_digest(
            &forward.unit.http_body(),
            authority,
            &request.producer_service_resolution,
            &request.endpoint_auth_bundles,
            request.session_anchor_at,
        )
        .map_err(wire_refusal)?
    } else {
        origin.digest.clone()
    };
    let mut producers = Vec::with_capacity(4);
    let now = arkret_canonical::Timestamp::now();
    for (i, item) in forward.unit.events.iter().enumerate() {
        let projected = forward
            .producer_device_evidence
            .as_ref()
            .map(|evidence| evidence.for_slot(i, &item.event.event_id))
            .transpose()
            .map_err(wire_refusal)?;
        let device = projected.as_ref();
        let id = device
            .map(|d| &d.endpoint_liveness_attestation.endpoint_bundle_ref)
            .or_else(|| {
                forward
                    .producer_agent_evidence
                    .as_ref()
                    .map(|a| &a.endpoint_bundle_ref)
            })
            .ok_or_else(|| missing("unbound founding producer"))?;
        let entry = request
            .endpoint_auth_bundles
            .iter()
            .find(|entry| &entry.endpoint_bundle_ref == id)
            .ok_or_else(|| missing("missing founding endpoint certificate"))?;
        let (producer, _) = resolve_forwarded_producer(
            state,
            peer,
            &item.event,
            device,
            &request.producer_service_resolution,
            std::slice::from_ref(entry),
            forward.producer_agent_evidence.as_ref(),
            &hash,
            now,
        )
        .await?;
        producers.push(match producer {
            AdmittedProducer::Forwarded(device) => DirectForwardProducer::Device(device),
            AdmittedProducer::ForwardedAgent(agent) => DirectForwardProducer::Agent(agent),
            _ => return Err(invalid("unsupported founding producer")),
        });
    }
    let admission = DirectForwardAdmission {
        origin,
        authority: authority.clone(),
        producers: producers
            .try_into()
            .map_err(|_| invalid("expected five independently verified producers"))?,
    };
    commit(
        state,
        request.direct_conversation_founding_forward.unit,
        Source::Forwarded(&admission),
    )
    .await
}

//! First admission of the designated executor's one-use membership reduction.
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, AuthorityForwardBranch, ForwardedAuthorityResponseBody,
    MembershipCompensationAcceptanceOutcome, MembershipCompensationUnitSubmission,
    PeerAuthorityForwardCompensationRequestBody, authority_forward_body_digest,
};
use arkret_wire::{ActorId, DidUrl, ErrorCode};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::MembershipCompensationExecutorSource;

use super::AppState;

fn invalid(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::protocol(ErrorCode::MembershipCompensationConflict, error.to_string())
}
fn bad_signature(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::protocol(ErrorCode::SignatureInvalid, error.to_string())
}

async fn station_history(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
) -> ServiceResult<arkret_models_identity::AuthenticatedServiceResolution> {
    crate::routing::identity::agents::evidence::fetch_service_resolution(state, service, None)
        .await
        .map_err(|_| {
            ServiceError::protocol(
                ErrorCode::RevisionUnavailable,
                "original Station history unavailable",
            )
        })
}

async fn require_private_originals(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
) -> ServiceResult<()> {
    let event = &unit.event_submission.event;
    let evidence = &unit.membership_compensation_evidence;
    let delegation = &evidence.delegation;
    let cert = &evidence.terminal_certificate;
    let join = cert
        .join_commit_ref
        .as_ref()
        .or(delegation.core.join_commit_ref.as_ref())
        .ok_or_else(|| invalid("missing original membership Commit"))?;
    let original = state
        .authority_commits()
        .compensation_activation(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            join,
        )
        .await?
        .filter(|source| source.delegation == *delegation && &source.join.commit.commit_id == join)
        .ok_or_else(|| invalid("compensation has no matching activated delegation"))?;
    let source = &original.join;
    let fact = state
        .authority_commits()
        .producer_signer_fact(&source.event, &source.commit)
        .await?
        .ok_or_else(|| invalid("original membership signer unavailable"))?;
    let suite = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
        .digest_suite_code()
        .digest_suite();
    fact.validate_commit_binding(
        &arkret_wire::CommittedEventFullView {
            event: source.event.clone(),
            commit: source.commit.clone(),
        },
        suite,
    )
    .map_err(invalid)?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        &source.event,
        &fact,
        suite,
    )
    .map_err(bad_signature)?;
    let author = fact
        .as_account_device()
        .filter(|f| f.verification_method == delegation.proof.verification_method)
        .ok_or_else(|| invalid("delegation is not signed by the original member Event Device"))?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(author.key.public_key_base64url.as_str())
            .map_err(bad_signature)?,
    };
    let verifier = arkret_signatures::Ed25519DetachedJwsVerifier::new();
    verifier
        .verify_detached_jws(
            &delegation.proof.jws,
            &delegation.signing_bytes().map_err(invalid)?,
            &key,
        )
        .map_err(bad_signature)?;
    let issuer = &original.receipt.reservation.issuer_station_id;
    if issuer != &cert.issuer_id || cert.certified_at != cert.proof.created_at {
        return Err(invalid(
            "terminal certificate signer or time differs from the receipt",
        ));
    }
    let history = station_history(state, issuer).await?;
    arkret_identity::keypackage_claim_receipt::verify_mls_join_receipt_signature(
        &original.receipt,
        &history,
    )
    .map_err(bad_signature)?;
    let document =
        arkret_identity::authenticated_service_document_at(&history, issuer, cert.certified_at)
            .map_err(bad_signature)?;
    let method = &cert.proof.verification_method;
    arkret_identity::validate_verification_method_relationship(
        &document,
        method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(bad_signature)?;
    let key = arkret_identity::public_key_material_from_document(&document, method)
        .map_err(bad_signature)?;
    verifier
        .verify_detached_jws(
            &cert.proof.jws,
            &cert.signing_bytes().map_err(invalid)?,
            &key,
        )
        .map_err(bad_signature)
}

async fn existing(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
) -> ServiceResult<Option<MembershipCompensationAcceptanceOutcome>> {
    Ok(state
        .authority_commits()
        .accepted_compensation(unit)
        .await?
        .map(|commit| MembershipCompensationAcceptanceOutcome {
            unit_kind: unit.unit_kind,
            status: AggregateAcceptanceStatus::Duplicate,
            commit,
        }))
}

async fn accept(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
    source: &MembershipCompensationExecutorSource,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    require_private_originals(state, unit).await?;
    let event = &unit.event_submission.event;
    let operation = crate::routing::events::event_log::event_operation_id(
        &serde_json::to_value(event).map_err(invalid)?,
        event.event_id.as_str(),
    )
    .ok_or_else(|| invalid("invalid original operation identity"))?;
    let method = DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(invalid)?;
    state
        .authority_commits()
        .commit_compensation(
            unit,
            source,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            &operation,
        )
        .await
}

pub(super) async fn peer(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: PeerAuthorityForwardCompensationRequestBody,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    request.validate().map_err(invalid)?;
    let unit = &request.atomic_submission;
    let core = &unit.membership_compensation_evidence.delegation.core;
    if core.executor_service_id != peer.source_service_id
        || super::authority_locator::verified_governor(
            state,
            &unit
                .event_submission
                .event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .service_id
            != state.service_core_id()
    {
        return Err(invalid("compensation origin or current governor differs"));
    }
    if let Some(original) = existing(state, unit).await? {
        return Ok(original);
    }
    let source = match (&core.executor_id, request.producer_device_evidence) {
        (ActorId::Service { service_id }, None) => MembershipCompensationExecutorSource::Station(
            Box::new(station_history(state, service_id).await?),
        ),
        (ActorId::Account { .. }, Some(device)) => {
            MembershipCompensationExecutorSource::ForwardedDevice(
                Box::new(device),
                request.service_resolutions,
                request.endpoint_auth_bundles,
                request.content_backup_sources.is_some(),
            )
        }
        _ => return Err(invalid("invalid compensation executor source")),
    };
    accept(state, unit, &source).await
}

pub(super) async fn submit_self(
    state: &AppState,
    session: &SessionIdentityState,
    unit: MembershipCompensationUnitSubmission,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    unit.validate().map_err(invalid)?;
    let event = &unit.event_submission.event;
    let core = &unit.membership_compensation_evidence.delegation.core;
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(invalid)?;
    if core.executor_service_id != state.service_core_id()
        || core.executor_id != actor
        || event.executed_by.as_ref() != Some(&actor)
    {
        return Err(invalid("compensation requires the designated executor"));
    }
    let governor = super::authority_locator::verified_governor(
        state,
        &event
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
    )
    .await?;
    if governor.service_id == state.service_core_id()
        && let Some(result) = existing(state, &unit).await?
    {
        return Ok(result);
    }
    let (guard, _) =
        super::authority_producer_validation::verify_compensation_executor(state, session, event)
            .await?;
    let selector = match guard {
        coland_storage::SelfProducerCommitGuard::HumanDevice(selector)
        | coland_storage::SelfProducerCommitGuard::HumanDeviceEvidence { selector, .. } => selector,
        _ => return Err(invalid("compensation requires a native Account Device")),
    };
    if governor.service_id == state.service_core_id() {
        return accept(
            state,
            &unit,
            &MembershipCompensationExecutorSource::LocalDevice(selector),
        )
        .await;
    }
    let mut request = PeerAuthorityForwardCompensationRequestBody {
        endpoint_auth_bundles: Vec::new(),
        branch: AuthorityForwardBranch::AuthorityForward,
        atomic_submission: unit,
        content_backup_sources: None,
        service_resolutions: vec![
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|e| invalid(e.message))?,
        ],
        producer_device_evidence: None,
    };
    let bundle_id = state
        .authority_commits()
        .direct_forward_device_bundle_id(
            &request.atomic_submission.event_submission.event,
            crate::wire::now(),
        )
        .await?;
    request.endpoint_auth_bundles = vec![
        state
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(&bundle_id)
            .await?,
    ];
    let digest = authority_forward_body_digest(&request).map_err(invalid)?;
    request.producer_device_evidence = super::authority_forward::fresh_non_managed_device_evidence(
        state,
        &request.atomic_submission.event_submission.event,
        &governor.service_id,
        &digest,
        &request.service_resolutions,
    )
    .await?;
    request.validate().map_err(invalid)?;
    let body = PeerAuthoritySubmitRequestBody::AuthorityForwardCompensation(request);
    let bytes = arkret_canonical::canonical_json_bytes(&body).map_err(invalid)?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        governor.service_id.as_str(),
        "/_arkret/peer/events",
        &bytes,
        2 * 1024 * 1024,
    )
    .await
    .map_err(|e| ServiceError::protocol(ErrorCode::TemporarilyUnavailable, e.to_string()))?;
    if response.status != 200 {
        return Err(super::authority_forward::relayed_refusal(
            response.status,
            &response.body,
        ));
    }
    let result: PeerAuthoritySubmitResponseBody =
        serde_json::from_slice(&response.body).map_err(invalid)?;
    result.validate_for_request(&body).map_err(invalid)?;
    let PeerAuthoritySubmitResponseBody::AuthorityForward(result) = result else {
        return Err(invalid("incorrect compensation reply branch"));
    };
    let ForwardedAuthorityResponseBody::MembershipCompensation(result) = result.response_body
    else {
        return Err(invalid("incorrect compensation result"));
    };
    let PeerAuthoritySubmitRequestBody::AuthorityForwardCompensation(request) = body else {
        unreachable!()
    };
    super::authority_forward::verify_forwarded_acknowledgement(
        state,
        &governor.service_id,
        &request.atomic_submission.event_submission.event,
        &result.commit,
    )
    .await?;
    Ok(result)
}

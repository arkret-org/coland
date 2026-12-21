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

impl AppState {
    /// Private operator import at H. H compares the complete signed claim
    /// with its retained result before sharing C's claim-time evidence with G.
    pub async fn escrow_join(
        &self,
        admission: arkret_wire::EventAdmissionSubmission,
    ) -> ServiceResult<arkret_wire::StreamCommit> {
        admission
            .validate()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let claim = admission
            .post_join_claim_attestation
            .as_deref()
            .ok_or_else(|| ServiceError::SchemaViolation("missing post-join claim".into()))?;
        let comp = admission
            .mls_join_timeout_compensation
            .as_deref()
            .ok_or_else(|| {
                ServiceError::SchemaViolation("missing post-join compensation".into())
            })?;
        let source = self
            .mls_admission()
            .claim_source_for_add(&claim.claim_id)
            .await?
            .ok_or_else(|| invalid("unavailable original claim"))?;
        if claim.source_station_id != self.service_core_id()
            || source.claim_attestation != *claim
            || source.leaf_allocation.is_some()
        {
            return Err(invalid("different post-join claim"));
        }
        let target = claim
            .actor_id
            .as_account_id()
            .ok_or_else(|| invalid("expected Human recipient"))?;
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            claim,
            &target.station_id,
            &source.claim_issuer_resolution,
        )
        .map_err(bad_signature)?;
        let governor = super::authority_locator::verified_governor(self, &comp.realm_id).await?;
        if governor.service_id == self.service_core_id() {
            return self
                .authority_commits()
                .escrow_join_compensation(
                    &admission,
                    &source.claim_issuer_resolution,
                    &governor.service_id,
                )
                .await;
        }
        let expected = comp.join_commit_id.clone();
        let request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
            arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody {
                branch: AuthorityForwardBranch::AuthorityForward,
                event_submission: admission,
                claim_issuer_resolution: Some(Box::new(source.claim_issuer_resolution)),
                session_anchor_at: None,
                mls_group_state_material: None,
                content_backup_sources: None,
                producer_device_evidence: None,
                producer_agent_evidence: None,
                successor_device_evidence: None,
                service_resolutions: Vec::new(),
                endpoint_auth_bundles: Vec::new(),
            },
        );
        request.validate().map_err(invalid)?;
        let bytes = arkret_canonical::canonical_json_bytes(&request).map_err(invalid)?;
        let reply = crate::routing::federation::outbox::submit_authority_forward_with_key(
            self,
            governor.service_id.as_str(),
            &bytes,
            None,
        )
        .await
        .map_err(|e| ServiceError::protocol(ErrorCode::TemporarilyUnavailable, e))?;
        let outcome = super::authority_forward::relay_governance_response(&request, reply)?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
            return Err(invalid("governor refused escrow"));
        };
        if commit.commit_id != expected {
            return Err(invalid("different membership Commit"));
        }
        let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) = request else {
            unreachable!()
        };
        super::authority_forward::verify_forwarded_acknowledgement(
            self,
            &governor.service_id,
            &request.event_submission.event,
            &commit,
        )
        .await?;
        Ok(commit)
    }

    /// Resolve the current governor independently of an operator-supplied receipt.
    pub async fn join_claim_governor_history(
        &self,
        terminal: &arkret_wire::MlsJoinClaimTerminalReceipt,
    ) -> ServiceResult<arkret_models_identity::AuthenticatedServiceResolution> {
        let governor =
            super::authority_locator::verified_governor(self, &terminal.realm_id).await?;
        if governor.service_id != terminal.governor_service_id {
            return Err(invalid("terminal signer is not the current governor"));
        }
        station_history(self, &governor.service_id).await
    }
}

async fn require_private_originals(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
) -> ServiceResult<()> {
    let event = &unit.event_submission.event;
    let comp = &unit
        .membership_compensation_evidence
        .mls_join_timeout_compensation;
    let join = &comp.join_commit_id;
    let realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    let original = state
        .authority_commits()
        .compensation_activation(&realm_id, join)
        .await?
        .filter(|source| source.delegation == *comp && &source.join.commit.commit_id == join)
        .ok_or_else(|| invalid("compensation has no matching activated delegation"))?;
    let executor = event
        .executed_by
        .as_ref()
        .ok_or_else(|| invalid("compensation requires an explicit executor"))?;
    let r = &original.receipt.reservation;
    let allowed_executor = match executor {
        ActorId::Service { service_id } => {
            service_id == &r.issuer_station_id || service_id == &state.service_core_id()
        }
        ActorId::Account { .. } => {
            executor == &r.committer.actor_id
                || executor == &r.successor.actor_id
                || executor == &r.target.actor_id
        }
        _ => false,
    };
    if !allowed_executor {
        return Err(invalid(
            "compensation executor is not authorized by the join reservation",
        ));
    }
    let source = &original.join;
    let fact = state
        .authority_commits()
        .producer_signer_fact(&source.event, &source.commit)
        .await?
        .ok_or_else(|| invalid("original membership signer unavailable"))?;
    let suite = realm_id.digest_suite_code().digest_suite();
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
        .filter(|f| f.verification_method == comp.verification_method)
        .ok_or_else(|| invalid("compensation is not signed by the original member Event Device"))?;
    let author_bytes: [u8; 32] =
        arkret_canonical::base64url_decode(author.key.public_key_base64url.as_str())
            .map_err(bad_signature)?
            .try_into()
            .map_err(|_| bad_signature("expected 32-byte Ed25519 author key"))?;
    arkret_identity::mls_join_delegation::verify_mls_join_timeout_compensation_signature(
        comp,
        &author_bytes,
    )
    .map_err(bad_signature)?;
    let issuer = &r.issuer_station_id;
    let history = station_history(state, issuer).await?;
    arkret_identity::keypackage_claim_receipt::verify_mls_join_receipt_signature(
        &original.receipt,
        &history,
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
    let executor = unit
        .event_submission
        .event
        .executed_by
        .as_ref()
        .ok_or_else(|| invalid("compensation requires an explicit executor"))?;
    let executor_service_id = match executor {
        ActorId::Service { service_id } => service_id,
        ActorId::Account { account_id } => &account_id.station_id,
        _ => return Err(invalid("invalid compensation executor actor class")),
    };
    if executor_service_id != &peer.source_service_id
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
    let source = match (executor, request.producer_device_evidence) {
        (ActorId::Service { service_id }, None) => MembershipCompensationExecutorSource::Station(
            Box::new(station_history(state, service_id).await?),
        ),
        (ActorId::Account { .. }, Some(device)) => {
            MembershipCompensationExecutorSource::ForwardedDevice(
                Box::new(device),
                request.service_resolutions,
                request.endpoint_auth_bundles,
                request.content_backup_sources.is_some(),
                request.session_anchor_at,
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
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(invalid)?;
    if actor.as_account_id().map(|a| &a.station_id) != Some(&state.service_core_id())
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
        session_anchor_at: crate::routing::session_budget::anchor(session),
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

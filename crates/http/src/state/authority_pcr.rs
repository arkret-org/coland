//! Native PCR forwarding keeps the original device/root proof and atomic unit.

use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody;
use arkret_wire::{
    AuthorityCommitStatus, AuthoritySubmitResponseBody, EventAdmissionSubmission, EventKind,
};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::AppState;

fn unavailable(detail: impl std::fmt::Display) -> ServiceError {
    ServiceError::Conflict(format!("temporarily_unavailable: native PCR {detail}"))
}

pub(crate) async fn admit_forwarded(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: &PeerAuthorityForwardEventRequestBody,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    request
        .validate()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let event = &request.event_submission.event;
    let origin = state
        .principal_directory()
        .principal_resolution_for_realm(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| unavailable("inception is unavailable"))?;
    arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
        .and_then(|origin| origin.require_transferable())
        .map_err(|error| {
            ServiceError::protocol(arkret_wire::ErrorCode::FailedPrecondition, error)
        })?;
    if !request.is_native_pcr_candidate()
        || origin.account_id.station_id != peer.source_service_id
        || event.actor_id.as_account_id() != Some(&origin.account_id)
        || event.executed_by.is_some()
        || request.event_submission.approval_signatures.is_some()
        || request.mls_group_state_material.is_some()
    {
        return Err(ServiceError::SchemaViolation(
            "native PCR forward does not bind the independently accepted holder inception".into(),
        ));
    }
    commit(state, &request.event_submission).await
}

pub(crate) async fn commit(
    state: &AppState,
    request: &EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.event;
    if let Some(outcome) = super::authority_self_event_unit::exact_replay(state, event).await? {
        return Ok(outcome);
    }
    if !matches!(
        event.kind,
        EventKind::ConsentReplace
            | EventKind::RealmGovernanceStationChange
            | EventKind::IdentityResolutionUpdate
    ) {
        return Err(unavailable("registered native unit is not connected"));
    }
    if event.kind == EventKind::IdentityResolutionUpdate {
        return super::authority_resolution::commit(state, request).await;
    }
    if matches!(event.kind, EventKind::ConsentReplace) {
        let (status, record) = match super::authority_consent::commit(state, request).await? {
            coland_storage::ConsentAdmissionOutcome::Committed(record) => {
                (AuthorityCommitStatus::Committed, record)
            }
            coland_storage::ConsentAdmissionOutcome::Duplicate(record) => {
                (AuthorityCommitStatus::Duplicate, record)
            }
        };
        return Ok(AuthoritySubmitResponseBody::Accepted {
            status,
            commit: record.commit,
        });
    }
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let transaction = state
        .authority_commits()
        .prepare_self_event_transaction(
            event,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await?;
    match state
        .authority_commits()
        .admit_pcr_governance_change(&transaction)
        .await?
    {
        coland_storage::AuthorityCommitWriteOutcome::Committed => {
            Ok(AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                commit: transaction.commit,
            })
        }
        coland_storage::AuthorityCommitWriteOutcome::Duplicate => {
            super::authority_self_event_unit::exact_replay(state, event)
                .await?
                .ok_or_else(|| unavailable("duplicate original is missing"))
        }
        coland_storage::AuthorityCommitWriteOutcome::StaleAuthority(_) => {
            Err(unavailable("authority moved before acceptance"))
        }
    }
}

/// `None` means this is an ordinary Realm; its existing admission stays in force.
pub(crate) async fn submit_self(
    state: &AppState,
    session: &SessionIdentityState,
    request: &EventAdmissionSubmission,
) -> ServiceResult<Option<AuthoritySubmitResponseBody>> {
    let event = &request.event;
    let Some(origin) = state
        .principal_directory()
        .principal_resolution_for_realm(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
    else {
        if event.actor_id.as_account_id().is_some()
            && matches!(
                event.kind,
                EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
            )
        {
            return Err(ServiceError::protocol(
                arkret_wire::ErrorCode::CapabilityDenied,
                "Account Profile Events require the subject's Principal Control Realm (PCR)",
            ));
        }
        return Ok(None);
    };
    if matches!(
        event.kind,
        EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
    ) && arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?
        .is_human()
    {
        return crate::boxed_future(|| {
            submit_account_profile(state, session, request, &origin.account_id)
        })
        .await
        .map(Some);
    }
    if !matches!(
        event.kind,
        EventKind::ConsentReplace
            | EventKind::RealmGovernanceStationChange
            | EventKind::IdentityResolutionUpdate
            | EventKind::DeviceAuthorize
            | EventKind::DeviceRevoke
    ) {
        return Ok(None);
    }
    if event.kind == EventKind::RealmGovernanceStationChange {
        arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
            .and_then(|governance| governance.require_transferable())
            .map_err(|error| {
                ServiceError::protocol(arkret_wire::ErrorCode::FailedPrecondition, error)
            })?;
    }
    if event.kind == EventKind::IdentityResolutionUpdate
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event),
            Ok(arkret_wire::GenesisGovernance::Agent(_))
        )
    {
        return Err(ServiceError::protocol(
            arkret_wire::ErrorCode::FailedPrecondition,
            "owned Agent PCR uses did:key birth anchor and forbids ak.identity.resolution.update",
        ));
    }
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(|e| unavailable(e.to_string()))?;
    let producer = event
        .account_device_producer()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?
        .ok_or_else(|| {
            ServiceError::SchemaViolation(
                "native holder Event requires an actual Device producer".into(),
            )
        })?;
    if actor.as_account_id() != Some(&origin.account_id)
        || event.actor_id != actor
        || event.executed_by.is_some()
        || origin.account_id.station_id != state.service_core_id()
    {
        return Err(ServiceError::SchemaViolation(
            "native Event differs from the authenticated full holder and Device".into(),
        ));
    }
    if event.kind == EventKind::ConsentReplace {
        super::authority_consent::require_replay_holder(state, session, request).await?;
        if let Some(original) = super::authority_consent::accepted_original(state, request).await? {
            return Ok(Some(original));
        }
    }
    if session.human_device_id().map(String::as_str) != Some(producer.device_id.as_str()) {
        return Err(ServiceError::SchemaViolation(
            "native Event differs from the authenticated holder Device".into(),
        ));
    }
    if event.kind == EventKind::DeviceRevoke {
        request
            .validate()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let approval = request.device_revoke_approval.as_deref().ok_or_else(|| {
            ServiceError::SchemaViolation("missing device revocation approval".into())
        })?;
        if !arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?
            .is_human()
            || approval.account_id != origin.account_id
            || approval.authorizing_device_id != producer.device_id
        {
            return Err(ServiceError::protocol(
                arkret_wire::ErrorCode::CapabilityDenied,
                "incorrect revocation authority",
            ));
        }
        crate::routing::identity::recovery::verify_device_revoke_approval(state, approval)
            .await
            .map_err(|e| {
                ServiceError::protocol(arkret_wire::ErrorCode::CapabilityDenied, e.message)
            })?;
        let now = arkret_canonical::Timestamp::now();
        let method = state
            .service_verification_method("station-signing")
            .map_err(unavailable)?;
        let prepared = state
            .authority_commits()
            .prepare_self_event_transaction(
                event,
                &state.service_core_id(),
                method,
                state.station_signing_key().as_ref(),
                now,
            )
            .await?;
        let candidate = prepared.commit.commit_id.clone();
        let commit = state
            .security_transactions()
            .commit_device_revoke(coland_services::identity::DeviceRevokeWrite {
                approval: approval.clone(),
                commit: prepared,
                queued_at: now,
            })
            .await?;
        let status = if commit.commit_id == candidate {
            AuthorityCommitStatus::Committed
        } else {
            AuthorityCommitStatus::Duplicate
        };
        return Ok(Some(AuthoritySubmitResponseBody::Accepted {
            status,
            commit,
        }));
    }
    if event.kind == EventKind::DeviceAuthorize {
        use coland_services::authority_commit::AuthorityEventAdmissionOutcome;
        if !arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?
            .is_human()
            || event
                .payload
                .get("authorization_binding_kind")
                .and_then(|value| value.as_str())
                != Some("reconfirmation")
            || request != &EventAdmissionSubmission::new(event.clone())
        {
            return Err(ServiceError::SchemaViolation(
                "human PCR self admission requires a bare device reconfirmation Event".into(),
            ));
        }
        let method = state
            .service_verification_method("station-signing")
            .map_err(unavailable)?;
        let (status, commit) = match state
            .authority_commits()
            .admit_accepted_device_authorization(
                event,
                &state.service_core_id(),
                method,
                state.station_signing_key().as_ref(),
                arkret_canonical::Timestamp::now(),
            )
            .await?
        {
            AuthorityEventAdmissionOutcome::Committed(commit) => {
                (AuthorityCommitStatus::Committed, commit)
            }
            AuthorityEventAdmissionOutcome::Duplicate(commit) => {
                (AuthorityCommitStatus::Duplicate, commit)
            }
            AuthorityEventAdmissionOutcome::NotCurrentAuthority => {
                return Err(unavailable("device authority moved before acceptance"));
            }
        };
        return Ok(Some(AuthoritySubmitResponseBody::Accepted {
            status,
            commit,
        }));
    }
    submit_from_host(state, request).await.map(Some)
}

async fn submit_account_profile(
    state: &AppState,
    session: &SessionIdentityState,
    request: &EventAdmissionSubmission,
    holder: &arkret_wire::AccountId,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    use arkret_models_kernel::account_operations::validate_account_profile_submission;
    use arkret_models_kernel::events_payloads::actor_profile::{
        ActorProfileCreatePayload, ActorProfileUpdatePayload,
    };
    use arkret_wire::ErrorCode;

    let event = &request.event;
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(|error| ServiceError::protocol(ErrorCode::CapabilityDenied, error.message))?;
    let producer = event
        .account_device_producer()
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if actor.as_account_id() != Some(holder)
        || event.actor_id != actor
        || holder.station_id != state.service_core_id()
        || producer
            .as_ref()
            .map(|producer| producer.device_id.as_str())
            != session.human_device_id().map(String::as_str)
        || producer.is_none()
    {
        return Err(ServiceError::protocol(
            ErrorCode::CapabilityDenied,
            "Profile Event requires its exact local Human Account and signing Device",
        ));
    }
    let payload = serde_json::to_value(&event.payload)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let avatar = match event.kind {
        EventKind::ActorProfileCreate => {
            let create: ActorProfileCreatePayload = serde_json::from_value(payload)
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            if create.object.handle.is_some()
                || create.object.agent_slug.is_some()
                || create.object.accountable_principal_ids.is_some()
            {
                return Err(ServiceError::protocol(
                    ErrorCode::SchemaViolation,
                    "Profile creation includes a reserved account field",
                ));
            }
            create.object.avatar_blob_ref
        }
        EventKind::ActorProfileUpdate => {
            let update: ActorProfileUpdatePayload = serde_json::from_value(payload)
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            update
                .validate_for_account_self_service()
                .map_err(|error| ServiceError::protocol(ErrorCode::SchemaViolation, error))?;
            update
                .patch
                .iter()
                .find_map(|(path, operation)| {
                    (path.as_str() == "avatar_blob_ref")
                        .then(|| operation.value())
                        .flatten()
                })
                .map(|value| serde_json::from_value::<arkret_wire::BlobRef>(value.clone()))
                .transpose()
                .map_err(|error| ServiceError::protocol(ErrorCode::SchemaViolation, error))?
        }
        _ => unreachable!("Profile dispatcher only admits create and update"),
    };
    validate_account_profile_submission(request)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if let Some(outcome) = super::authority_self_event_unit::exact_replay(state, event).await? {
        return Ok(outcome);
    }
    if let Some(avatar) = avatar
        && !state
            .deliveries()
            .blob(avatar.as_str())
            .await?
            .is_some_and(|blob| {
                blob.scope_ref.is_none()
                    && blob.encryption.is_none()
                    && !blob.redacted
                    && blob.visibility
                        == arkret_models_collaboration::objects::blob::BlobVisibility::Public
                    && blob.media_type.starts_with("image/")
            })
    {
        return Err(ServiceError::protocol(
            ErrorCode::SchemaViolation,
            "Profile avatar must reference an existing public unencrypted image",
        ));
    }
    let now = arkret_canonical::Timestamp::now();
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let transaction = state
        .authority_commits()
        .prepare_self_event_transaction(
            event,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            now,
        )
        .await?;
    let (status, record) = match state
        .actor_control()
        .admit_actor_profile(coland_storage::ActorProfileAdmissionWrite {
            commit: transaction,
            queued_at: now,
        })
        .await?
    {
        coland_storage::ActorProfileAdmissionOutcome::Committed(record) => {
            (AuthorityCommitStatus::Committed, record)
        }
        coland_storage::ActorProfileAdmissionOutcome::Duplicate(record) => {
            (AuthorityCommitStatus::Duplicate, record)
        }
    };
    Ok(AuthoritySubmitResponseBody::Accepted {
        status,
        commit: record.commit,
    })
}

/// Caller authentication was checked by the registered self or MIMI ingress.
/// The native accepting unit independently verifies the original Device/root.
pub(crate) async fn submit_from_host(
    state: &AppState,
    request: &EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.event;
    let origin = state
        .principal_directory()
        .principal_resolution_for_realm(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| unavailable("holder inception is unavailable"))?;
    if origin.account_id.station_id != state.service_core_id()
        || event.actor_id.as_account_id() != Some(&origin.account_id)
        || event.executed_by.is_some()
        || request.approval_signatures.is_some()
    {
        return Err(ServiceError::SchemaViolation(
            "native PCR forward does not bind its exact hosting holder".into(),
        ));
    }
    let (_, service) = crate::routing::call_admission::holder_location(state, &origin.account_id)
        .await
        .map_err(|e| unavailable(e.to_string()))?;
    if service == state.service_core_id() {
        return commit(state, request).await;
    }
    state
        .authority_commits()
        .retain_forwarded_submission(
            event,
            &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
                request.clone(),
            ),
            crate::wire::now(),
        )
        .await?;
    let mut resolutions = Vec::new();
    let forward = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
        PeerAuthorityForwardEventRequestBody::new(request.clone(), None, None, resolutions)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
    );
    let bytes = arkret_canonical::canonical_json_bytes(&forward)
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let response = crate::routing::federation::outbox::submit_authority_forward(
        state,
        service.as_str(),
        &bytes,
    )
    .await
    .map_err(unavailable)?;
    let outcome = super::authority_forward::relay_governance_response(&forward, response)?;
    if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
        super::authority_forward::verify_forwarded_acknowledgement(state, &service, event, commit)
            .await?;
        state
            .authority_commits()
            .retain_forwarded_outcome(event, &outcome, crate::wire::now())
            .await?;
    }
    // This witness authorizes no replica read or private current.
    Ok(outcome)
}

/// Dedicated Consent and MIMI adapters must not report a native refusal as success.
pub(crate) fn require_accepted(
    outcome: AuthoritySubmitResponseBody,
) -> ServiceResult<arkret_wire::StreamCommit> {
    match outcome {
        AuthoritySubmitResponseBody::Accepted { commit, .. } => Ok(commit),
        AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code,
        } => {
            let code = arkret_wire::ErrorCode::from_wire(&reason_code)
                .ok_or_else(|| unavailable("unrecognized native authority refusal"))?;
            Err(ServiceError::protocol(
                code,
                "native Consent authority refused the original",
            ))
        }
        AuthoritySubmitResponseBody::Rejected { .. } => {
            Err(unavailable("native authority outcome remains retryable"))
        }
    }
}

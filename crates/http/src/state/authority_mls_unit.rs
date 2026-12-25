//! The MLS Genesis and Commit admission unit.
//!
//! `ak.mls.genesis` (encryption-and-audit.md §5.1) and `ak.mls.commit` with
//! every Welcome of its Add proposals (§2.2) are admitted by the current
//! governance Station in the guarded Event unit, extended with the public
//! group transition and the recipient queue writes.
//!
//! Before the transaction this Station verifies the signed Event and its
//! private submission evidence:
//!
//! - the RFC 9420 public transition. A Genesis is its GroupInfo and ratchet tree Blobs at epoch 0
//!   with only the creator's leaf; a Commit is one member-sent `PublicMessage` processed by the
//!   public tracker restored from the scope's current group. The GroupContext `0xF1C0` binding must
//!   equal the Event payload binding and the current group field for field (§2.5.1).
//! - every Welcome. It is producer-signed by the Commit's producer method (§2.6.1) and names the
//!   exact Commit. A recipient on this Station names a live claim of this Station's claim ledger
//!   whose destination-signed receipt binds the requester, target, Realm, group, endpoint and
//!   KeyPackage (device-lifecycle.md claim ledger rules), and its claimed KeyPackage is exactly one
//!   leaf the Commit adds. For a remote recipient G verifies H's signed per-package proof against
//!   the frozen issuer resolution and the RFC leaf. G can accept while H is offline.
//!
//! The accepting transaction then re-decides everything that can change
//! concurrently at one cut: same-cut authorization, the current group the
//! transition was verified against, the current key-access revision, every
//! claim row, recipient endpoint authorization and queue capacity. Any
//! refusal leaves zero writes.

use std::collections::BTreeMap;

use arkret_mls::{
    MlsPublicEndpointLeaf, MlsPublicGroupTracker, MlsPublicHandshakeTransition,
    MlsVerifiedAddProposalLeaf,
};
use arkret_models_crypto::{KeyPackageClaimRecord, KeyPackagesClaimResponseBody, MlsCommitPayload};
use arkret_models_kernel::authority_commit::{MlsAddClaimSource, MlsGroupStateMaterial};
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_models_kernel::events_payloads::mls_proposal_admission::MlsProposalSenderClass;
use arkret_wire::{
    AuthoritySubmitResponseBody, Base64UrlString, DetachedSignatureContext, EndpointId, Event,
    EventAdmissionSubmission, EventKind, MlsWelcomeDelivery, ScopeRef,
};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{
    ConflictCode, MlsConsumedProposalInstallation, MlsInstalledBase, MlsProposalLeafProvenance,
    MlsPublicBlob, MlsStateInstallation, MlsWelcomeClaimLedgerKey, VerifiedMlsWelcome,
};

use super::AppState;
use super::authority_self_event_unit::{AdmittedProducer, SelfEventUnitEffects};

/// The verified public transition and Welcomes an MLS Event commits with.
pub(super) struct MlsUnitInstallation {
    pub(super) state: MlsStateInstallation,
    pub(super) welcomes: Vec<VerifiedMlsWelcome>,
    pub(super) native_request: Option<super::authority_managed_device::mls::MlsRequest>,
}

fn refused(code: ConflictCode, detail: impl std::fmt::Display) -> ServiceError {
    ServiceError::Conflict(format!("{code}: {detail}"))
}

fn failed_precondition(detail: impl std::fmt::Display) -> ServiceError {
    refused(ConflictCode::FailedPrecondition, detail)
}

fn binding_mismatch(detail: impl std::fmt::Display) -> ServiceError {
    refused(ConflictCode::GovernanceBindingMismatch, detail)
}

fn schema(detail: impl std::fmt::Display) -> ServiceError {
    ServiceError::SchemaViolation(detail.to_string())
}

fn payload<T: serde::de::DeserializeOwned>(event: &Event) -> ServiceResult<T> {
    serde_json::from_value(serde_json::to_value(&event.payload).map_err(schema)?).map_err(schema)
}

/// Admit one producer-verified MLS Event with its Welcomes.
///
/// `producer_key` is the key the Event producer proof verified under; every
/// Welcome must be sealed by the same method (§2.6.1).
///
/// `group_state_material` carries the exact signed GroupInfo and ratchet tree
/// for a forwarded Genesis or Commit. Local submissions read their Blobs.
pub(super) fn admit_mls_event<'a>(
    state: &'a AppState,
    event: &'a Event,
    welcomes: &'a [MlsWelcomeDelivery],
    group_state_material: Option<&'a MlsGroupStateMaterial>,
    producer: AdmittedProducer,
    producer_key: &'a arkret_signatures::PublicKeyMaterial,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a>,
> {
    // Keep the public-transition future out of ordinary submit-port frames.
    Box::pin(admit_mls_event_inner(
        state,
        event,
        welcomes,
        group_state_material,
        producer,
        producer_key,
        None,
        None,
        None,
    ))
}

type ForwardedAdds<'a> = (
    &'a arkret_wire::DidCoreId,
    &'a [MlsAddClaimSource],
    &'a [arkret_wire::EndpointAuthBundleEntry],
);

#[inline(never)]
pub(super) fn admit_native_mls_event<'a>(
    state: &'a AppState,
    event: &'a Event,
    welcomes: &'a [MlsWelcomeDelivery],
    group_state_material: Option<&'a MlsGroupStateMaterial>,
    producer: AdmittedProducer,
    producer_key: &'a arkret_signatures::PublicKeyMaterial,
    forwarded_recovery: Option<arkret_models_kernel::content_history::ContentRecoverySource>,
    native_request: Option<super::authority_managed_device::mls::MlsRequest>,
    forwarded_sources: Option<ForwardedAdds<'a>>,
) -> impl std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a {
    crate::boxed_future(move || {
        admit_mls_event_inner(
            state,
            event,
            welcomes,
            group_state_material,
            producer,
            producer_key,
            native_request,
            forwarded_recovery,
            forwarded_sources,
        )
    })
}

/// The private group has its own H, without a governance forward or a
/// Realm recovery ledger. Its MLS retry is still a complete signed unit.
pub(super) async fn admit_private_commit(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    request: &arkret_wire::MlsCommitSubmission,
    retry: &super::authority_managed_device::mls::MlsRequest,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.commit_event;
    let (guard, key) =
        super::authority_producer_validation::verify_self_event_producer_key(state, session, event)
            .await?;
    let payload: MlsCommitPayload = payload(event)?;
    if request.approval_signatures.is_some()
        || request.recovery_source.is_some()
        || session.agent_session().is_some() && !matches!(event.scope_ref, ScopeRef::Call { .. })
    {
        return Err(failed_precondition(
            "private group reconciliation requires its controller device",
        ));
    }
    let recovery_source = if let Some(recovery) = payload.recovery_binding() {
        let selector = guard.human_device_selector().ok_or_else(|| {
            failed_precondition("private replacement requires its authenticated device")
        })?;
        if !matches!(event.scope_ref, ScopeRef::Realm { .. })
            || !request.welcomes.is_empty()
            || recovery.replacement.actor_id != event.actor_id
            || event.actual_signer() != &event.actor_id
            || event.actor_id.as_account_id().is_none_or(|account| {
                account.station_id != state.service_core_id()
                    || account.principal_id != selector.principal_id
                    || account.station_id != selector.station_id
            })
            || !matches!(&recovery.replacement.endpoint,EndpointId::Device{device_id} if device_id.as_str()==selector.device_id)
            || selector.authorization_ref.event_id != recovery.replacement.authorization_event_ref
        {
            return Err(failed_precondition(
                "private recovery must bind the exact home controller",
            ));
        }
        Some(local_recovery_source(state, event, payload.base_group_state_ref(), recovery).await?)
    } else {
        None
    };
    let PreparedCommit::Ready(installation, adds) = prepare_commit(
        state,
        event,
        request.mls_group_state_material.as_ref(),
        recovery_source,
    )
    .await?
    else {
        return Err(binding_mismatch("private key-access revision changed"));
    };
    require_own_sidecar_authoring(
        state,
        event,
        &installation.member_principals,
        &request.welcomes,
    )
    .await?;
    let welcomes = verify_welcomes(state, event, &request.welcomes, &adds, &key, None).await?;
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(schema)?;
    let record = |commit: &arkret_wire::StreamCommit| {
        let response = retry.accepted_response(commit)?;
        Ok(coland_storage::IdempotencyRecord {
            authenticated_actor: response.authenticated_actor,
            operation: response.operation,
            idempotency_key: response.key,
            request_hash: response.request_hash,
            response_status: response.status,
            response_body: response.body,
            created_at: response.created_at,
            expires_at: response.expires_at,
        })
    };
    state
        .authority_commits()
        .commit_sidecar_control(
            event,
            None,
            Some(*installation),
            welcomes,
            Some(&record),
            guard,
            method,
            state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
}

async fn admit_mls_event_inner(
    state: &AppState,
    event: &Event,
    welcomes: &[MlsWelcomeDelivery],
    group_state_material: Option<&MlsGroupStateMaterial>,
    producer: AdmittedProducer,
    producer_key: &arkret_signatures::PublicKeyMaterial,
    native_request: Option<super::authority_managed_device::mls::MlsRequest>,
    forwarded_recovery: Option<arkret_models_kernel::content_history::ContentRecoverySource>,
    forwarded_sources: Option<ForwardedAdds<'_>>,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    if let Some(context) = native_request.as_ref()
        && let Some(original) = context.replay(state).await?
    {
        return ordinary_retry_outcome(original);
    }
    if let Some(outcome) = super::authority_self_event_unit::exact_replay(state, event).await? {
        super::authority_forward::verify_genesis_replay(event, group_state_material)?;
        return match native_request.as_ref() {
            Some(context) => match context.replay(state).await? {
                Some(original) => ordinary_retry_outcome(original),
                None => Err(ServiceError::Conflict(
                    "duplicate_conflict: MLS Event already has a different complete retry unit"
                        .into(),
                )),
            },
            None => Ok(outcome),
        };
    }
    if !matches!(
        &event.scope_ref,
        ScopeRef::Realm { .. } | ScopeRef::Call { .. }
    ) {
        return Err(ServiceError::Internal(
            "the MLS effective scope has no supported authority cut".to_owned(),
        ));
    }
    let native_guard = match &producer {
        AdmittedProducer::Local(guard) => match guard.as_ref() {
            coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard) => {
                Some(guard.clone())
            }
            _ => None,
        },
        _ => None,
    };
    let refusal_record = native_request
        .as_ref()
        .map(|context| context.refusal_record(arkret_wire::ReasonCode::GOVERNANCE_BINDING_MISMATCH))
        .transpose()?;
    let refusal_source = native_guard
        .as_deref()
        .map(coland_storage::ManagedMlsRefusalSource::Local);
    let native_refusal = refusal_source;
    let refusal_authority = if event.kind == EventKind::MlsCommit {
        state
            .authority_commits()
            .current_authority(
                &event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
    } else {
        None
    };
    let (installation, added_leaves) = match event.kind {
        EventKind::MlsGenesis => {
            if !welcomes.is_empty() {
                return Err(schema("an MLS Genesis carries no Welcome"));
            }
            (
                verify_genesis(state, event, group_state_material).await?,
                Vec::new(),
            )
        }
        EventKind::MlsCommit => {
            let payload: MlsCommitPayload = payload(event)?;
            let recovery_source = if let Some(source) = forwarded_recovery {
                let endpoint_matches = matches!(
                    (&producer, &source.attestation.replacement.endpoint),
                    (AdmittedProducer::Forwarded(_), EndpointId::Device { .. })
                        | (
                            AdmittedProducer::ForwardedAgent(_),
                            EndpointId::AgentRuntime { .. }
                        )
                );
                if !endpoint_matches
                    || !arkret_wire::ProtocolTimeToleranceScenario::ContentRecovery.accepts_window(
                        source.attestation.attested_at,
                        source.attestation.expires_at,
                        arkret_canonical::Timestamp::now(),
                    )
                    || !welcomes.is_empty()
                    || !matches!(event.scope_ref, ScopeRef::Realm { .. })
                {
                    return Err(failed_precondition(
                        "foreign recovery requires evidence for the exact replacement endpoint",
                    ));
                }
                source.validate_submission_binding(event).map_err(schema)?;
                arkret_identity::content_scope_cleanup::verify_mls_recovery_source(&source)
                    .map_err(schema)?;
                Some(source)
            } else if let Some(recovery) = payload.recovery_binding() {
                let AdmittedProducer::Local(guard) = &producer else {
                    return Err(failed_precondition("recovery requires its native origin"));
                };
                let account = event
                    .actor_id
                    .as_account_id()
                    .ok_or_else(|| schema("missing Account"))?;
                let bound = match (&recovery.replacement.endpoint, guard.as_ref()) {
                    (
                        EndpointId::AgentRuntime {
                            verification_method,
                        },
                        coland_storage::SelfProducerCommitGuard::Agent {
                            agent_id,
                            authorization_ref,
                            verification_method: method,
                            ..
                        },
                    ) => {
                        &account.principal_id == agent_id
                            && method == verification_method
                            && authorization_ref.event_id
                                == recovery.replacement.authorization_event_ref
                    }
                    (EndpointId::Device { device_id }, guard) => {
                        guard.human_device_selector().is_some_and(|selector| {
                            selector.principal_id == account.principal_id
                                && selector.station_id == account.station_id
                                && selector.authorization_ref.event_id
                                    == recovery.replacement.authorization_event_ref
                                && device_id.as_str() == selector.device_id
                        })
                    }
                    _ => false,
                };
                if !bound
                    || recovery.replacement.actor_id != event.actor_id
                    || event.actual_signer() != &event.actor_id
                    || account.station_id != state.service_core_id()
                    || !welcomes.is_empty()
                    || !matches!(event.scope_ref, ScopeRef::Realm { .. })
                {
                    return Err(failed_precondition(
                        "recovery differs from the authenticated local replacement",
                    ));
                }
                Some(
                    local_recovery_source(state, event, payload.base_group_state_ref(), recovery)
                        .await?,
                )
            } else {
                None
            };
            match prepare_commit(state, event, group_state_material, recovery_source).await? {
                PreparedCommit::Ready(installation, added_leaves) => (*installation, added_leaves),
                PreparedCommit::KeyAccessRefused(added_leaves) => {
                    // A malformed or unsealed Welcome is a request refusal,
                    // never a durable Event-level rejection.
                    verify_welcomes(
                        state,
                        event,
                        welcomes,
                        &added_leaves,
                        producer_key,
                        forwarded_sources,
                    )
                    .await?;
                    let authority = refusal_authority.as_ref().ok_or_else(|| {
                        failed_precondition("MLS refusal has no current authority")
                    })?;
                    return state
                        .authority_commits()
                        .finalize_mls_rejection(
                            event,
                            authority,
                            arkret_wire::ReasonCode::GOVERNANCE_BINDING_MISMATCH,
                            native_refusal,
                            refusal_record.as_ref(),
                        )
                        .await;
                }
            }
        }
        _ => {
            return Err(ServiceError::Internal(
                "the MLS unit admits only ak.mls.genesis and ak.mls.commit".to_owned(),
            ));
        }
    };
    require_own_sidecar_authoring(state, event, &installation.member_principals, welcomes).await?;
    let welcomes = verify_welcomes(
        state,
        event,
        welcomes,
        &added_leaves,
        producer_key,
        forwarded_sources,
    )
    .await?;
    let outcome = super::authority_self_event_unit::commit_event_unit(
        state,
        &EventAdmissionSubmission {
            device_revoke_approval: None,
            request_attestation: None,
            request_descriptor: None,
            recovery_policy_approval: None,
            mls_group_state_material: None,
            mls_join_keypackage_grant: None,
            authority_locator_hints: None,
            event: event.clone(),
            approval_signatures: native_request
                .as_ref()
                .and_then(|request| request.approval_signatures())
                .map(<[_]>::to_vec),
            agent_runtime_key_claim: None,
        },
        producer,
        SelfEventUnitEffects {
            mimi_mapping: None,
            owner_transfer_successor: None,
            mls: Some(MlsUnitInstallation {
                state: installation,
                welcomes,
                native_request: native_request.clone(),
            }),
        },
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error)
            if event.kind == EventKind::MlsCommit
                && error.conflict_code() == Some(ConflictCode::GovernanceBindingMismatch) =>
        {
            // The complete request was verified above; a revision race at the
            // locked admission cut needs the same exclusive refusal fence.
            let authority = refusal_authority
                .as_ref()
                .ok_or_else(|| failed_precondition("MLS refusal has no current authority"))?;
            return state
                .authority_commits()
                .finalize_mls_rejection(
                    event,
                    authority,
                    arkret_wire::ReasonCode::GOVERNANCE_BINDING_MISMATCH,
                    native_refusal,
                    refusal_record.as_ref(),
                )
                .await;
        }
        Err(error) => return Err(error),
    };
    if let AuthoritySubmitResponseBody::Rejected {
        status: arkret_wire::AuthorityRejectionStatus::Rejected,
        reason_code,
    } = &outcome
        && event.kind == EventKind::MlsCommit
    {
        let authority = refusal_authority
            .ok_or_else(|| failed_precondition("MLS refusal has no current authority"))?;
        return state
            .authority_commits()
            .finalize_mls_rejection(
                event,
                &authority,
                reason_code,
                native_refusal,
                refusal_record.as_ref(),
            )
            .await;
    }
    if let Some(context) = native_request.as_ref() {
        return match context.replay(state).await? {
            Some(original) => ordinary_retry_outcome(original),
            None => Err(ServiceError::Conflict(
                "duplicate_conflict: MLS Event completed under a different complete retry unit"
                    .into(),
            )),
        };
    }
    Ok(outcome)
}

/// The owning H checks its participant intent and only the selected native
/// endpoints. G's complete transition verification stays in the existing unit.
pub(super) async fn require_own_sidecar_authoring(
    state: &AppState,
    event: &Event,
    actors: &std::collections::BTreeSet<arkret_wire::ActorId>,
    welcomes: &[MlsWelcomeDelivery],
) -> ServiceResult<()> {
    if state
        .authority_commits()
        .sidecar_private_realm_id(&event.scope_ref)
        .await?
        .is_none()
        || matches!(event.scope_ref, ScopeRef::Call { .. })
        || event
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.station_id != state.service_core_id())
    {
        return Ok(());
    }
    let mut endpoints = Vec::with_capacity(welcomes.len());
    let mut selected_deadline: Option<i64> = None;
    for welcome in welcomes {
        let account = welcome
            .recipient_actor_id
            .as_account_id()
            .filter(|account| account.station_id == state.service_core_id())
            .ok_or_else(|| {
                failed_precondition("a personal Sidecar recipient is not hosted by its owning H")
            })?;
        let (_, claim, deadline, _) = resolve_claim(state, event, welcome, None).await?;
        let deadline = deadline
            .ok_or_else(|| {
                failed_precondition("the selected Sidecar claim has no original deadline")
            })?
            .min(claim.expires_at.as_millisecond());
        selected_deadline = Some(selected_deadline.map_or(deadline, |known| known.min(deadline)));
        let authorization = match &welcome.recipient_endpoint {
            EndpointId::Device { .. } => claim.device_authorize_event_id,
            EndpointId::AgentRuntime { .. } => claim.agent_key_authorize_event_id,
        }
        .ok_or_else(|| {
            failed_precondition("the selected Sidecar claim has no native authorization original")
        })?;
        endpoints.push((
            account.clone(),
            welcome.recipient_endpoint.clone(),
            authorization,
        ));
    }
    if !state
        .authority_commits()
        .sidecar_mls_authoring_is_current(event, actors, &endpoints)
        .await?
        || selected_deadline.is_some_and(|deadline| deadline <= crate::wire::now().as_millisecond())
    {
        return Err(failed_precondition(
            "the owning H participant intent or selected endpoint is no longer current",
        ));
    }
    Ok(())
}

fn ordinary_retry_outcome(
    outcome: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    match outcome {
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
            outcome,
        ) => Ok(outcome),
        _ => Err(ServiceError::internal(
            "complete MLS retry stored an aggregate outcome",
        )),
    }
}

/// Sign the original local claim's Add proof after the covering Commit has
/// received its exact stream position, but before the accepting transaction.
/// The transaction rechecks all selectors against its locked accepted cut.
pub(super) async fn verify_genesis(
    state: &AppState,
    event: &Event,
    genesis_material: Option<&MlsGroupStateMaterial>,
) -> ServiceResult<MlsStateInstallation> {
    verify_genesis_material(state, event, genesis_material, false).await
}

pub(super) async fn verify_founding_genesis(
    state: &AppState,
    event: &Event,
    genesis_material: Option<&MlsGroupStateMaterial>,
) -> ServiceResult<MlsStateInstallation> {
    verify_genesis_material(state, event, genesis_material, true).await
}

async fn verify_genesis_material(
    state: &AppState,
    event: &Event,
    genesis_material: Option<&MlsGroupStateMaterial>,
    founding: bool,
) -> ServiceResult<MlsStateInstallation> {
    let payload: MlsGenesisPayload = payload(event)?;
    payload.validate().map_err(schema)?;
    let authority = &payload.creator_leaf_authority;
    if payload.effective_scope() != &event.scope_ref {
        return Err(binding_mismatch("Genesis scope mismatch"));
    }
    // The pair slot, not the current MLS epoch, decides exact founding replay.
    // H checks duplicates against the original signed Event before
    // rejecting a second private Genesis under the locked stream head.
    if !founding
        && state
            .authority_commits()
            .sidecar_private_realm_id(&event.scope_ref)
            .await?
            .is_none()
        && state
            .mls_groups()
            .current(&event.scope_ref)
            .await?
            .is_some()
    {
        return Err(refused(
            ConflictCode::MlsActivationIrreversible,
            "the scope's MLS Genesis is already accepted",
        ));
    }
    let group_id = payload.mls_group_id().map_err(schema)?;
    let (group_info, tree) = inline_public_material(genesis_material, event)?;
    let tracker = MlsPublicGroupTracker::from_external(&group_info, &tree, group_id.as_str(), 0)
        .map_err(|error| schema(format!("MLS Genesis public state is invalid: {error}")))?;
    tracker
        .verify_publication(&group_info, &tree)
        .map_err(schema)?;
    let suite = tracker
        .ciphersuite_canonical_id()
        .map_err(|error| schema(error.to_string()))?;
    if payload.cipher_suite.as_str() != suite || !ciphersuite_is_active(suite) {
        return Err(schema(
            "MLS Genesis cipher_suite is not the group's active registered suite",
        ));
    }
    let extension = tracker
        .governance_binding()
        .map_err(|error| binding_mismatch(error.to_string()))?;
    if extension != payload.governance_binding {
        return Err(binding_mismatch(
            "the GroupContext binding differs from the Genesis payload binding",
        ));
    }
    let leaves = tracker
        .leaves()
        .map_err(|error| schema(error.to_string()))?;
    let creator = event.actual_signer();
    if event.executed_by.is_some() {
        verify_agent_pcr_genesis_controller(state, event, creator).await?;
    }
    if leaves.len() != 1
        || &leaves[0].actor_id != creator
        || leaves[0].signature_key != authority.leaf_signature_key_base64url
    {
        return Err(failed_precondition(
            "the MLS Genesis public tree does not match the creator leaf authority",
        ));
    }
    let member_principals = leaves.iter().map(|leaf| leaf.actor_id.clone()).collect();
    let public_state = tracker
        .export_state()
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let public_blobs = vec![
        mls_public_blob(&payload.group_info_ref, group_info),
        mls_public_blob(&payload.ratchet_tree_ref, tree),
    ];
    Ok(MlsStateInstallation {
        recovery_source: None,
        effective_scope: event.scope_ref.clone(),
        base: None,
        epoch: 0,
        public_state,
        member_principals,
        consumed_proposals: Vec::new(),
        public_blobs,
    })
}

/// §5.1.2: public bytes address their signed ref under the ref's own digest
/// suite, or the forward is `digest_mismatch`.
#[cfg(test)]
fn carried_blob_addresses(blob_ref: &arkret_wire::BlobRef, bytes: &[u8]) -> ServiceResult<()> {
    let token = arkret_identifiers::decode_digest_token(blob_ref.as_str(), "ak:blob:")
        .ok_or_else(|| schema("MLS public Blob ref is not an ak:blob ref"))?;
    let suite = match token[0] {
        1 => "sha256",
        2 => "blake3",
        _ => return Err(schema("MLS public Blob ref suite is invalid")),
    };
    let digest = format!("{suite}:{}", hex::encode(&token[1..]));
    arkret_canonical::verify_digest(bytes, &digest).map_err(|_| {
        ServiceError::protocol(
            arkret_wire::ErrorCode::SchemaViolation,
            format!("MLS public material does not address {blob_ref}"),
        )
    })
}

/// A controller can create the MLS group only in its provisioned Agent's own
/// PCR. The commit transaction independently rechecks the provision, lifecycle,
/// Device signature and the actual creator leaf against accepted originals.
pub(super) async fn verify_agent_pcr_genesis_controller(
    state: &AppState,
    event: &Event,
    controller: &arkret_wire::ActorId,
) -> ServiceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    let agent = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| failed_precondition("Agent PCR Genesis has no Agent Account"))?;
    let owner = controller
        .as_account_id()
        .ok_or_else(|| failed_precondition("Agent PCR Genesis has no controller Account"))?;
    let record = state
        .agent_principals()
        .agent(agent.principal_id.as_str())
        .await?
        .ok_or_else(|| failed_precondition("Agent PCR Genesis has no accepted provision"))?;
    if event.kind != EventKind::MlsGenesis
        || event.executed_by.as_ref() != Some(controller)
        || agent == owner
        || agent.station_id != state.service_core_id()
        || owner.station_id != agent.station_id
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || record.principal_control_realm_id != event_realm_id.as_str()
        || record.controller_principal_id != owner.principal_id.as_str()
        || event.authorization_ref.as_ref().map(|r| r.as_str())
            != Some(event_realm_id.event_id().as_str())
    {
        return Err(failed_precondition(
            "MLS creator differs from the Agent PCR controller",
        ));
    }
    Ok(())
}

/// Put verified carried or post-transition public bytes into the object store
/// ahead of the accepting transaction, which writes the Blob row serving it.
fn mls_public_blob(reference: &arkret_wire::BlobRef, bytes: Vec<u8>) -> MlsPublicBlob {
    MlsPublicBlob {
        blob_ref: reference.clone(),
        bytes,
    }
}

/// §2.2 and §2.5: one member-sent public Commit processed against the
/// scope's current group, whose resulting GroupContext binding is the
/// payload binding and names the current base, epoch and key-access revision.
enum PreparedCommit {
    Ready(Box<MlsStateInstallation>, Vec<MlsVerifiedAddProposalLeaf>),
    KeyAccessRefused(Vec<MlsVerifiedAddProposalLeaf>),
}

#[cfg(test)]
async fn verify_commit(
    state: &AppState,
    event: &Event,
    material: &MlsGroupStateMaterial,
) -> ServiceResult<(MlsStateInstallation, Vec<MlsVerifiedAddProposalLeaf>)> {
    match prepare_commit(state, event, Some(material), None).await? {
        PreparedCommit::Ready(installation, leaves) => Ok((*installation, leaves)),
        PreparedCommit::KeyAccessRefused(_) => Err(binding_mismatch(
            "the Commit does not cover the current key-access revision",
        )),
    }
}

pub(super) async fn local_recovery_source(
    state: &AppState,
    event: &Event,
    base: &arkret_wire::EventId,
    recovery: &arkret_models_crypto::ContentRecoveryBinding,
) -> ServiceResult<arkret_models_kernel::content_history::ContentRecoverySource> {
    let method = format!("{}#station-signing", state.service_did());
    let now = arkret_canonical::Timestamp::now();
    let mut source = arkret_models_kernel::content_history::ContentRecoverySource {
        attestation: arkret_models_crypto::ContentRecoverySourceAttestation {
            event_ref: event.event_id.clone(),
            replacement: recovery.replacement.clone(),
            effective_scope: event.scope_ref.clone(),
            base_group_state_ref: base.clone(),
            previous_epoch: recovery.expected_epoch,
            inventory_digest: recovery.inventory_digest.clone(),
            verification_method: arkret_wire::DidUrl::new(method.clone()).map_err(schema)?,
            attested_at: now,
            expires_at: now + jiff::SignedDuration::from_mins(5),
            signature: Base64UrlString::new("AA").map_err(schema)?,
        },
        origin_resolution:
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|e| failed_precondition(format!("missing Station signer history: {e}")))?,
    };
    source.attestation.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &state.station_signing_key().to_bytes(),
        &method,
        &source.signing_payload_bytes().map_err(schema)?,
    )
    .map_err(schema)?
    .signature;
    source.validate_submission_binding(event).map_err(schema)?;
    arkret_identity::content_scope_cleanup::verify_mls_recovery_source(&source).map_err(schema)?;
    Ok(source)
}

async fn prepare_commit(
    state: &AppState,
    event: &Event,
    material: Option<&MlsGroupStateMaterial>,
    recovery_source: Option<arkret_models_kernel::content_history::ContentRecoverySource>,
) -> ServiceResult<PreparedCommit> {
    let payload: MlsCommitPayload = payload(event)?;
    let binding = payload.governance_binding();
    if binding.effective_scope() != &event.scope_ref {
        return Err(binding_mismatch(
            "the Commit binding names another effective scope",
        ));
    }
    let current = state
        .mls_groups()
        .current(&event.scope_ref)
        .await?
        .ok_or_else(|| failed_precondition("the scope has no accepted MLS Genesis"))?;
    let group = &current.value;
    let recovery = payload.recovery_binding();
    if recovery.is_some() != recovery_source.is_some() {
        return Err(failed_precondition(
            "recovery requires its native inventory admission",
        ));
    }
    // A valid competing Commit can arrive after its base was superseded. Feeding
    // it to the successor tree would misreport an RFC validation error. This
    // request-level refusal does not establish a terminal outcome for the Event.
    if payload.base_group_state_ref() != &group.current_mls_commit_event_ref
        || payload.base_epoch() != group.epoch
    {
        return Err(binding_mismatch(
            "the Commit base is not the scope's current MLS group",
        ));
    }
    let group_id = event.scope_ref.canonical_mls_group_id().map_err(schema)?;
    let mut tracker =
        MlsPublicGroupTracker::restore(&current.public_state, group_id.as_str(), group.epoch)
            .map_err(|error| {
                ServiceError::Internal(format!("stored public MLS state is unusable: {error}"))
            })?;
    let commit_bytes =
        arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(schema)?;
    let public_cut = arkret_mls::MlsGovernanceBindingPublicState::new(
        event.scope_ref.clone(),
        Some(group.current_mls_commit_event_ref.clone()),
        group.epoch,
        group.current_key_access_revision,
    );
    let external = if let Some(replacement) = recovery {
        let leaves = tracker.leaves().map_err(schema)?;
        let present = leaves.iter().any(|leaf| {
            leaf.signature_key.as_str() == replacement.replacement.signature_key_base64url
        });
        (!present).then_some(replacement)
    } else {
        None
    };
    let transition = match external {
        Some(r) => tracker.process_recovery_external_commit(&commit_bytes, r, &public_cut, binding),
        None => tracker.process_public_handshake(&commit_bytes),
    }
    .map_err(|error| {
        if matches!(error, arkret_mls::MlsError::UnsupportedFeature(_)) {
            ServiceError::protocol(
                arkret_wire::ErrorCode::Unsupported,
                format!("MLS Commit public transition is unsupported: {error}"),
            )
        } else {
            schema(format!("MLS Commit public transition is invalid: {error}"))
        }
    })?;
    let MlsPublicHandshakeTransition::Commit {
        sender_class,
        sender_leaf,
        previous_epoch,
        epoch,
        added_leaves,
        consumed_proposals,
        ..
    } = transition
    else {
        return Err(schema(
            "ak.mls.commit carries an MLS Commit, not a Proposal",
        ));
    };
    if external.is_none()
        && (sender_class != MlsProposalSenderClass::Member
            || sender_leaf.is_none_or(|leaf| {
                leaf.actor_id != event.actor_id
                    || recovery.is_some_and(|r| {
                        leaf.signature_key.as_str() != r.replacement.signature_key_base64url
                    })
            }))
    {
        return Err(ServiceError::protocol(
            arkret_wire::ErrorCode::CapabilityDenied,
            "the Commit is not sent by the Event actor's own member leaf",
        ));
    }
    let (info, tree) = inline_public_material(material, event)?;
    tracker.verify_publication(&info, &tree).map_err(schema)?;
    let extension = tracker
        .governance_binding()
        .map_err(|error| binding_mismatch(error.to_string()))?;
    // A runtime may sign several different KeyPackages with the same leaf key.
    // Retain the actual Add bytes even on a governance refusal: a correctable
    // Welcome mismatch must be identified before recording an Event decision.
    let expected_welcomes = if external.is_some() {
        Vec::new()
    } else {
        let mut expected = Vec::with_capacity(added_leaves.len());
        for proposal in consumed_proposals.iter().filter(|p| p.proposal_type == 1) {
            let add =
                arkret_mls::verify_add_proposal_leaf(&proposal.proposal_wire).map_err(schema)?;
            if !added_leaves.iter().any(|leaf| {
                leaf.actor_id == add.actor_id && leaf.signature_key == add.leaf_signature_key
            }) {
                return Err(schema(
                    "consumed Add differs from the verified post-transition leaf",
                ));
            }
            expected.push(add);
        }
        if expected.len() != added_leaves.len() {
            return Err(schema(
                "consumed Add count differs from the verified post-transition tree",
            ));
        }
        expected
    };
    let binding_check = arkret_mls::verify_governance_binding_against_public_state_and_payload(
        &extension,
        &arkret_mls::MlsGovernanceBindingPublicState::new(
            event.scope_ref.clone(),
            Some(group.current_mls_commit_event_ref.clone()),
            group.epoch,
            group.current_key_access_revision,
        ),
        binding,
    );
    if external.is_none()
        && let Err(rejection) = binding_check
    {
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(
            extension_matches_payload = &extension == binding,
            scope_matches = extension.effective_scope() == &event.scope_ref,
            group_matches =
                extension.mls_group_id().ok() == event.scope_ref.canonical_mls_group_id().ok(),
            base_matches =
                extension.base_group_state_ref() == Some(&group.current_mls_commit_event_ref),
            previous_epoch_matches = extension.previous_epoch() == group.epoch,
            next_epoch_matches = group.epoch.checked_add(1) == Some(extension.next_epoch()),
            key_access_matches =
                extension.key_access_revision() == group.current_key_access_revision,
            extension_key_access = extension.key_access_revision(),
            current_key_access = group.current_key_access_revision,
            "MLS public binding coordinate refusal"
        );
        // Only the current membership revision may differ. The real public
        // base, member-sent handshake and complete payload remain exact.
        if recovery.is_none()
            && extension.key_access_revision() != group.current_key_access_revision
            && &extension == binding
            && extension.effective_scope() == &event.scope_ref
            && extension.base_group_state_ref() == Some(&group.current_mls_commit_event_ref)
            && previous_epoch == group.epoch
            && epoch == payload.next_epoch()
            && arkret_mls::verify_next_epoch_governance_binding(&group_id, group.epoch, &extension)
                .is_ok()
        {
            return Ok(PreparedCommit::KeyAccessRefused(expected_welcomes));
        }
        return Err(binding_mismatch(rejection.code()));
    }
    if previous_epoch != group.epoch
        || epoch != payload.next_epoch()
        || payload.covered_key_access_revision() != group.current_key_access_revision
    {
        return Err(binding_mismatch(
            "the Commit does not advance the current group by one covering epoch",
        ));
    }
    let member_principals = tracker
        .leaves()
        .map_err(|error| schema(error.to_string()))?
        .into_iter()
        .map(|leaf| leaf.actor_id)
        .collect();
    let consumed_proposals = consumed_proposals
        .into_iter()
        .map(|proposal| MlsConsumedProposalInstallation {
            ordinal: proposal.ordinal,
            proposal_ref: proposal.proposal_ref,
            proposal_type: proposal.proposal_type,
            proposal_wire: proposal.proposal_wire,
            sender_leaf: installed_leaf(proposal.sender_leaf),
            target_before: proposal.target_before.map(installed_leaf),
            target_after: proposal.target_after.map(installed_leaf),
        })
        .collect();
    let public_blobs = vec![
        mls_public_blob(payload.group_info_ref(), info),
        mls_public_blob(payload.ratchet_tree_ref(), tree),
    ];
    Ok(PreparedCommit::Ready(
        Box::new(MlsStateInstallation {
            recovery_source,
            effective_scope: event.scope_ref.clone(),
            base: Some(MlsInstalledBase {
                current_mls_commit_event_ref: group.current_mls_commit_event_ref.clone(),
                epoch: group.epoch,
            }),
            epoch,
            public_state: tracker
                .export_state()
                .map_err(|error| ServiceError::Internal(error.to_string()))?,
            member_principals,
            consumed_proposals,
            public_blobs,
        }),
        expected_welcomes,
    ))
}

fn installed_leaf(leaf: MlsPublicEndpointLeaf) -> MlsProposalLeafProvenance {
    MlsProposalLeafProvenance {
        leaf_index: leaf.leaf_index,
        actor_id: leaf.actor_id,
        signature_key: leaf.signature_key,
    }
}

/// Every Welcome, and exactly one per leaf the Commit adds.
///
/// Match the producer-signed Welcome to its Commit and the issuer-signed
/// claim to the added RFC leaf. The accepting Station uses the frozen proof
/// from the forwarding Station or its own source ledger. A local recipient
/// also requires its live claim and current endpoint authorization.
async fn verify_welcomes(
    state: &AppState,
    event: &Event,
    welcomes: &[MlsWelcomeDelivery],
    added_leaves: &[MlsVerifiedAddProposalLeaf],
    producer_key: &arkret_signatures::PublicKeyMaterial,
    forward: Option<ForwardedAdds<'_>>,
) -> ServiceResult<Vec<VerifiedMlsWelcome>> {
    if welcomes.len() != added_leaves.len() {
        return Err(failed_precondition(
            "a Welcome is required for exactly every leaf the Commit adds",
        ));
    }
    let producer_method = event
        .producer_proof
        .as_ref()
        .map(|proof| &proof.verification_method)
        .ok_or_else(|| schema("an MLS Commit carries its producer proof"))?;
    let mut unmatched = added_leaves
        .iter()
        .map(|leaf| (leaf.leaf_signature_key.as_str().to_owned(), leaf))
        .collect::<BTreeMap<_, _>>();
    let local = state.service_core_id();
    let mut received = forward.into_iter().flat_map(|(_, sources, _)| sources);
    let mut verified = Vec::with_capacity(welcomes.len());
    for welcome in welcomes {
        verify_welcome_proof(welcome, producer_method, producer_key)?;
        if welcome.effective_scope != event.scope_ref || welcome.commit_event_ref != event.event_id
        {
            return Err(failed_precondition(
                "Welcome does not name its Commit and scope",
            ));
        }
        let owner = crate::routing::actor_delivery_station(state, &welcome.recipient_actor_id)
            .await
            .map_err(|error| failed_precondition(error.to_string()))?;
        let source = if owner != local && forward.is_some() {
            received.next().cloned()
        } else {
            state
                .mls_admission()
                .claim_source_for_add(&welcome.keypackage_claim_ref, &event.actor_id, None)
                .await?
        }
        .ok_or_else(|| failed_precondition("missing original Add claim source"))?;
        let proof = &source.claim_attestation;
        match (&source.leaf_allocation, &proof.leaf_allocation_digest) {
            (None, None) => {}
            (Some(grant), Some(digest))
                if grant.validate_shape().is_ok()
                    && arkret_canonical::canonical_sha256(grant)
                        .is_ok_and(|actual| actual == digest.as_str())
                    && grant.target.actor_id == proof.actor_id
                    && grant.target.endpoint == proof.endpoint
                    && grant.target.authorization_event_ref == proof.authorization_event_ref
                    && Some(&grant.target_membership_commit_id)
                        == proof.target_membership_commit_id.as_ref()
                    && grant.effective_scope == proof.intended_scope
                    && grant.effective_scope.canonical_mls_group_id().ok().as_ref()
                        == Some(&proof.mls_group_id)
                    && match &grant.committer {
                        arkret_wire::MlsLeafCommitter::Current(_) => true,
                        arkret_wire::MlsLeafCommitter::Exact(signer) => {
                            signer.actor_id == event.actor_id
                                && signer.verification_method.as_str() == producer_method.as_str()
                        }
                    }
                    && grant.is_live_at(proof.claimed_at)
                    && proof.expires_at <= grant.expires_at => {}
            _ => {
                return Err(failed_precondition(
                    "private leaf authorization differs from the issuer proof or Commit",
                ));
            }
        }
        if !proof.is_live_at(arkret_canonical::Timestamp::now())
            || proof.claim_id != welcome.keypackage_claim_ref
            || proof.actor_id != welcome.recipient_actor_id
            || proof.endpoint != welcome.recipient_endpoint
            || proof.requester_actor_id != event.actor_id
            || proof.intended_scope != event.scope_ref
            || forward.is_some_and(|(origin, ..)| &proof.source_station_id != origin)
        {
            return Err(failed_precondition(
                "Add claim source differs from the ordered Welcome",
            ));
        }
        // A Realm recipient is local to its current governor. Its original
        // issuer is checked against imported governance tenure by resolve_claim.
        let issuer = if proof.actor_id.as_realm_actor_id().is_some() {
            &proof.issuer_station_id
        } else {
            &owner
        };
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            proof,
            issuer,
            &source.claim_issuer_resolution,
        )
        .map_err(|e| ServiceError::protocol(arkret_wire::ErrorCode::SignatureInvalid, e))?;
        let leaf = unmatched
            .remove(proof.leaf_signature_key_base64url.as_str())
            .ok_or_else(|| {
                failed_precondition("claimed leaf key does not occur once in the Add")
            })?;
        if leaf.actor_id != proof.actor_id
            || proof.keypackage_ref.as_str()
                != arkret_canonical::sha256_digest(&leaf.key_package_bytes)
        {
            return Err(failed_precondition(
                "Welcome claim does not name the consumed Add KeyPackage",
            ));
        }
        let (claim, guard) = if owner == local {
            let (claim, record, ..) = resolve_claim(state, event, welcome, None).await?;
            if record.claim_attestation != *proof {
                return Err(failed_precondition(
                    "local outcome differs from its portable claim",
                ));
            }
            (Some(claim), native_welcome_target(state, welcome).await?)
        } else {
            (None, None)
        };
        let claim_bundle = match (forward, proof.endpoint_bundle_ref.as_ref()) {
            (Some((_, _, entries)), Some(id)) if owner != local => Some(
                entries
                    .iter()
                    .find(|e| &e.endpoint_bundle_ref == id)
                    .ok_or_else(|| failed_precondition("missing forwarded claim endpoint"))?
                    .clone(),
            ),
            _ => None,
        };
        verified.push(VerifiedMlsWelcome {
            claim_bundle,
            delivery: welcome.clone(),
            claim_source: Some(source),
            claim,
            applet_device_scope_guard: guard,
        });
    }
    if received.next().is_some() {
        return Err(failed_precondition("surplus Add claim sources"));
    }
    Ok(verified)
}

/// §2.6.1: the producer proof seals the exact delivery minus the proof, under
/// the method that verified the Commit Event's own producer proof.
fn verify_welcome_proof(
    welcome: &MlsWelcomeDelivery,
    producer_method: &arkret_wire::DidUrl,
    producer_key: &arkret_signatures::PublicKeyMaterial,
) -> ServiceResult<()> {
    if &welcome.producer_proof.verification_method != producer_method {
        return Err(ServiceError::protocol(
            arkret_wire::ErrorCode::SignatureInvalid,
            "the Welcome is not sealed by the Commit producer's method",
        ));
    }
    let mut unsigned = serde_json::to_value(welcome).map_err(schema)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| schema("a Welcome delivery is a JSON object"))?
        .remove("producer_proof");
    arkret_signatures::detached_object::verify_detached_object_signature(
        &welcome.producer_proof,
        &unsigned,
        DetachedSignatureContext::MlsWelcomeDelivery,
        producer_key,
    )
    .map_err(|error| {
        ServiceError::protocol(
            arkret_wire::ErrorCode::SignatureInvalid,
            format!("the Welcome producer proof does not verify: {error}"),
        )
    })
}

/// device-lifecycle.md claim ledger rules: resolve `keypackage_claim_ref` to
/// the exact durable ledger row, verify its destination-signed receipt and
/// bind every coordinate it covers to the Welcome and its Commit. The claim
/// destination runs it: the governance Station for a recipient it hosts, the
/// recipient's Account Station for a replicated Welcome (§9.2.3).
pub(super) async fn resolve_claim(
    state: &AppState,
    event: &Event,
    welcome: &MlsWelcomeDelivery,
    accepted_at: Option<arkret_canonical::Timestamp>,
) -> ServiceResult<(
    MlsWelcomeClaimLedgerKey,
    KeyPackageClaimRecord,
    Option<i64>,
    arkret_models_identity::AuthenticatedServiceResolution,
)> {
    let local = state.service_core_id();
    let source = state
        .mls_admission()
        .claim_source_for_add(&welcome.keypackage_claim_ref, &event.actor_id, None)
        .await?
        .ok_or_else(|| failed_precondition("missing claim source for the accepted requester"))?;
    let proof = &source.claim_attestation;
    let row = state
        .mls_key_packages()
        .peer_claim(
            proof.source_station_id.as_str(),
            proof.claim_request_token.as_str(),
        )
        .await?
        .ok_or_else(|| {
            failed_precondition("the Welcome's KeyPackage claim is not in the ledger")
        })?;
    let historical = row.key_package_use == "single_use"
        && accepted_at.is_some_and(|at| {
            row.claim_expires_at_unix_ms
                .is_some_and(|end| at.as_millisecond() < end)
        });
    if !matches!(row.state.as_str(), "claimed" | "last_resort_claimed")
        && !(historical && matches!(row.state.as_str(), "revoked" | "consumed" | "expired"))
    {
        return Err(failed_precondition(
            "the Welcome's KeyPackage claim is no longer live",
        ));
    }
    let outcome: KeyPackagesClaimResponseBody = row
        .outcome
        .clone()
        .ok_or_else(|| failed_precondition("the claim ledger row holds no success outcome"))
        .and_then(|outcome| serde_json::from_value(outcome).map_err(schema))?;
    let receipt = &outcome.claim_receipt;
    outcome.validate_shape().map_err(schema)?;
    if receipt.source_id.as_str() != row.source_id
        || receipt.claim_request_token.as_str() != row.claim_request_token
        || receipt.request_digest.as_str() != row.request_digest
    {
        return Err(failed_precondition(
            "the stored claim receipt does not bind its ledger row",
        ));
    }
    let original = state
        .mls_key_packages()
        .peer_claim_original(&row.claim_request_token, &row.request_digest)
        .await?
        .ok_or_else(|| failed_precondition("the original participant command is absent"))?;
    if original.service_binding.source_id != receipt.source_id
        || original.service_binding.destination_id != receipt.destination_id
        || outcome.validate_for_request(&original).is_err()
    {
        return Err(failed_precondition(
            "the original participant command differs from the claim",
        ));
    }
    let owner = crate::routing::actor_delivery_station(state, &welcome.recipient_actor_id)
        .await
        .map_err(|error| failed_precondition(error.to_string()))?;
    if owner != local {
        return Err(failed_precondition("the recipient is not governed here"));
    }
    let resolution = if let Some(actor) = welcome.recipient_actor_id.as_realm_actor_id() {
        if Some(&actor.realm_id) != event.scope_ref.realm_id() {
            return Err(failed_precondition(
                "Realm recipient belongs to another Realm",
            ));
        }
        let authority = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &actor.realm_id,
            &local,
        )
        .await
        .map_err(|error| failed_precondition(error.to_string()))?;
        if !authority.authority.authorizes_issuer_at(
            &receipt.destination_id,
            receipt.claim_authority_ref.as_ref(),
            receipt.claimed_at,
        ) {
            return Err(failed_precondition(
                "claim issuer has no original governing tenure",
            ));
        }
        state
            .mls_key_packages()
            .realm_claim_issuer_resolution(&row.source_id, &row.claim_request_token)
            .await?
            .ok_or_else(|| failed_precondition("original claim issuer history is absent"))?
    } else {
        if receipt.destination_id != local {
            return Err(failed_precondition(
                "ordinary recipient changed its origin Station",
            ));
        }
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await
            .map_err(|error| failed_precondition(error.to_string()))?
    };
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_claim_receipt_signature(
        receipt,
        &resolution,
    )
    .map_err(|error| failed_precondition(error.to_string()))?;
    let request = &original.unsigned_request();
    let group_id = event.scope_ref.canonical_mls_group_id().map_err(schema)?;
    let target_matches = match (
        &welcome.recipient_endpoint,
        &request.target_account_id,
        &request.target_actor_id,
        &request.target_agent_id,
    ) {
        (EndpointId::Device { .. }, Some(account), None, None) => {
            welcome.recipient_actor_id.as_account_id() == Some(account)
        }
        (EndpointId::Device { .. }, None, Some(actor), None) => {
            actor == &welcome.recipient_actor_id
        }
        (EndpointId::AgentRuntime { .. }, None, None, Some(agent_id)) => welcome
            .recipient_actor_id
            .as_account_id()
            .is_some_and(|account| {
                agent_id == &account.principal_id && account.station_id == receipt.destination_id
            }),
        _ => false,
    };
    let requester = match &original.requester_authorization {
        arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { .. } => original
            .requester_account_id
            .clone()
            .map(arkret_wire::ActorId::account),
        arkret_models_crypto::PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
            original.requester_actor_id.clone()
        }
        arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Agent {
            requester_agent_id,
            ..
        } => Some(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            requester_agent_id.clone(),
            original.service_binding.source_id.clone(),
        ))),
    };
    if request.intended_scope != event.scope_ref
        || request.mls_group_id != group_id
        || requester.as_ref() != Some(&event.actor_id)
        || !target_matches
    {
        return Err(failed_precondition(
            "the claim was not made by this committer for this recipient, Realm and group",
        ));
    }
    let record = outcome
        .claims
        .into_iter()
        .find(|record| record.claim_id == welcome.keypackage_claim_ref.as_str())
        .ok_or_else(|| failed_precondition("the claim outcome does not hold the claim id"))?;
    let endpoint_matches = match &welcome.recipient_endpoint {
        EndpointId::Device { device_id } => {
            record.device_id.as_ref() == Some(device_id)
                && record.agent_verification_method.is_none()
        }
        EndpointId::AgentRuntime {
            verification_method,
        } => {
            record.agent_verification_method.as_ref() == Some(verification_method)
                && record.device_id.is_none()
        }
    };
    let keypackage = arkret_canonical::base64url_decode(&record.keypackage).map_err(schema)?;
    if record.actor_id != welcome.recipient_actor_id
        || !endpoint_matches
        || arkret_canonical::sha256_digest(&keypackage) != record.keypackage_ref
    {
        return Err(failed_precondition(
            "the claimed KeyPackage is not the Welcome recipient's endpoint package",
        ));
    }
    Ok((
        MlsWelcomeClaimLedgerKey {
            source_id: row.source_id,
            claim_request_token: row.claim_request_token,
            request_digest: row.request_digest,
        },
        record,
        row.claim_expires_at_unix_ms,
        resolution,
    ))
}

fn ciphersuite_is_active(canonical_id: &str) -> bool {
    arkret_wire::MLS_CIPHERSUITES
        .iter()
        .any(|suite| suite.canonical_id == canonical_id && suite.status == "active")
}

fn inline_public_material(
    material: Option<&MlsGroupStateMaterial>,
    event: &Event,
) -> ServiceResult<(Vec<u8>, Vec<u8>)> {
    material
        .ok_or_else(|| schema("MLS admission requires inline group state material"))?
        .decode_for_event(event)
        .map_err(|error| {
            ServiceError::protocol(
                error
                    .error_code()
                    .unwrap_or(arkret_wire::ErrorCode::SchemaViolation),
                error,
            )
        })
}

/// Resolver evidence for a real native recipient. Storage independently checks
/// that evidence and refuses an omitted proof for a native publication.
pub(super) async fn native_welcome_target(
    state: &AppState,
    welcome: &MlsWelcomeDelivery,
) -> ServiceResult<Option<coland_storage::AppletManagedDeviceScopeGuard>> {
    let EndpointId::Device { device_id } = &welcome.recipient_endpoint else {
        return Ok(None);
    };
    if welcome.recipient_actor_id.as_realm_actor_id().is_none() {
        return Ok(None);
    }
    let Some(authority) = state
        .device_credentials()
        .applet_managed_device_authority(
            &welcome.recipient_actor_id,
            device_id,
            arkret_canonical::Timestamp::now(),
        )
        .await?
    else {
        // A Realm Welcome must keep its original, current managed endpoint.
        // Only Account recipients may proceed without a native scope guard.
        return Err(ServiceError::Conflict(
            "device_unauthorized: Realm recipient has no current Device authority".into(),
        ));
    };
    crate::routing::identity::applet_managed_device::scope_guard_for_authority(
        state,
        &authority,
        &welcome.effective_scope,
    )
    .await
    .map(Some)
    .map_err(|error| {
        ServiceError::protocol(
            arkret_wire::ErrorCode::TemporarilyUnavailable,
            error.to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use arkret_mls::{ArkretMlsGroup, ArkretMlsIdentity};
    use arkret_models_crypto::{MlsGovernanceBindingPayload, MlsKeyPackageState};
    use arkret_wire::{AccountId, ActorId, DeviceId, DidCoreId, EventId, MlsGroupValue, RealmId};
    use coland_storage::MlsGroupCurrentRecord;

    use super::*;

    const REALM: &str = "ak:realm:ASZ1iAvlGxgLC_-P6WHoR9vfijpaxbI5hoSwBx8zWTcT";
    const CREATOR: &str = "ak:did_core:web:mls-creator.example";
    const MEMBER: &str = "ak:did_core:web:mls-member.example";

    fn actor(principal: &str) -> ActorId {
        ActorId::account(AccountId::new(
            DidCoreId::new(principal).unwrap(),
            DidCoreId::new("ak:did_core:web:mls-unit-station.example").unwrap(),
        ))
    }

    fn identity(principal: &str, device: &str) -> ArkretMlsIdentity {
        ArkretMlsIdentity::new_test_human_device(actor(principal), DeviceId::new(device).unwrap())
            .unwrap()
    }

    fn realm_scope() -> ScopeRef {
        ScopeRef::Realm {
            realm_id: RealmId::new(REALM).unwrap(),
        }
    }

    fn test_state() -> AppState {
        AppState::new(
            crate::config::AppConfig {
                seed_demo_data: false,
                ..crate::config::AppConfig::test_default()
            },
            None,
        )
    }

    fn event_ref(seed: u8) -> EventId {
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32])
    }

    /// The creator's accepted epoch-0 group, installed as the scope's
    /// current `mls_group` with the public tracker its Genesis verified into.
    async fn accepted_genesis(state: &AppState) -> (ArkretMlsGroup, EventId) {
        accepted_genesis_in_scope(
            state,
            realm_scope(),
            MlsGovernanceBindingPayload::realm(RealmId::new(REALM).unwrap(), None, 0, 0, 0)
                .unwrap(),
        )
        .await
    }

    async fn accepted_genesis_in_scope(
        state: &AppState,
        scope: ScopeRef,
        genesis_binding: MlsGovernanceBindingPayload,
    ) -> (ArkretMlsGroup, EventId) {
        let group = identity(CREATOR, "ak:device:01904100-0000-7000-8000-000000000081")
            .create_group_with_governance_binding(&scope, &genesis_binding)
            .unwrap();
        let (group_info, tree) = group.public_group_state_bytes().unwrap();
        let tracker =
            MlsPublicGroupTracker::from_external(&group_info, &tree, group.group_id().as_str(), 0)
                .unwrap();
        let genesis = event_ref(0x71);
        state
            .mls_groups()
            .seed_test_current(&MlsGroupCurrentRecord {
                value: MlsGroupValue {
                    effective_scope: scope,
                    genesis_event_ref: genesis.clone(),
                    cipher_suite: arkret_wire::NonEmptyString::new(
                        "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
                    )
                    .unwrap(),
                    current_mls_commit_event_ref: genesis.clone(),
                    epoch: 0,
                    current_key_access_revision: 0,
                    covered_key_access_revision: 0,
                    public_tree_ref: arkret_wire::BlobRef::new({
                        let mut token = [0_u8; 33];
                        token[0] = 1;
                        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&tree));
                        arkret_identifiers::encode_digest_token("ak:blob:", token)
                    })
                    .unwrap(),
                },
                current_commit_id: arkret_wire::StreamCommitId::from_digest([0x72; 32]),
                current_stream_position: 9,
                public_state: tracker.export_state().unwrap(),
            })
            .await
            .unwrap();
        (group, genesis)
    }

    fn commit_event(actor: ActorId, payload: &MlsCommitPayload) -> Event {
        let scope = payload.governance_binding().effective_scope().clone();
        let serde_json::Value::Object(payload) = serde_json::to_value(payload).unwrap() else {
            unreachable!("an MLS Commit payload is an object")
        };
        Event {
            event_id: event_ref(0x73),
            kind: EventKind::MlsCommit,

            scope_ref: scope,
            actor_id: actor,
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
            semantic_refs: Vec::new(),
            payload: payload.into_iter().collect(),
            producer_proof: None,
        }
    }

    /// The creator adds the member under `binding`; the returned payload is
    /// the exact `ak.mls.commit` payload a client submits.
    fn add_member(
        group: &mut ArkretMlsGroup,
        base: &EventId,
        binding: &MlsGovernanceBindingPayload,
    ) -> (MlsCommitPayload, MlsGroupStateMaterial) {
        let mut keypackage = identity(MEMBER, "ak:device:01904100-0000-7000-8000-000000000082")
            .key_package_record()
            .unwrap();
        keypackage.state = MlsKeyPackageState::Claimed;
        keypackage.claim_id =
            Some("ak:keypackage_claim:01904100-0000-7000-8000-000000000083".to_owned());
        let added = group
            .add_member_with_governance_binding(&keypackage, binding)
            .unwrap();
        let (info, tree) = group
            .pending_public_group_state_bytes(&added.commit, binding)
            .unwrap();
        let blob_ref_for = |bytes: &[u8]| {
            let mut token = [0_u8; 33];
            token[0] = 1;
            token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
            arkret_wire::BlobRef::new(arkret_identifiers::encode_digest_token("ak:blob:", token))
                .unwrap()
        };
        let payload = MlsCommitPayload::new(
            base.clone(),
            binding.key_access_revision(),
            &added.commit,
            binding.clone(),
            blob_ref_for(&info),
            blob_ref_for(&tree),
        )
        .unwrap();
        (payload, MlsGroupStateMaterial::from_bytes(&info, &tree))
    }

    #[tokio::test]
    async fn an_inline_add_commit_is_verified_against_the_current_group() {
        let state = test_state();
        let (mut group, genesis) = accepted_genesis(&state).await;
        let binding = MlsGovernanceBindingPayload::realm(
            RealmId::new(REALM).unwrap(),
            Some(genesis.clone()),
            0,
            1,
            0,
        )
        .unwrap();
        let (payload, material) = add_member(&mut group, &genesis, &binding);
        let (installation, added) =
            verify_commit(&state, &commit_event(actor(CREATOR), &payload), &material)
                .await
                .unwrap();
        assert_eq!(installation.epoch, 1);
        assert_eq!(
            installation.base,
            Some(MlsInstalledBase {
                current_mls_commit_event_ref: genesis,
                epoch: 0,
            })
        );
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].actor_id, actor(MEMBER));
        let tracker = MlsPublicGroupTracker::restore(
            &installation.public_state,
            group.group_id().as_str(),
            1,
        )
        .expect("the installed public state is the tracker at the new epoch");
        let tree = tracker.ratchet_tree_bytes().unwrap();
        assert_eq!(installation.public_blobs.len(), 2);
        assert_eq!(
            &installation.public_blobs[0].blob_ref,
            payload.group_info_ref()
        );
        let blob = &installation.public_blobs[1];
        assert_eq!(&blob.blob_ref, payload.ratchet_tree_ref());
        carried_blob_addresses(&blob.blob_ref, &tree).unwrap();
        assert_eq!(blob.bytes, tree);
        let previous = state
            .mls_groups()
            .current(&installation.effective_scope)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(blob.blob_ref, previous.value.public_tree_ref);

        let error = verify_commit(&state, &commit_event(actor(MEMBER), &payload), &material)
            .await
            .unwrap_err();
        assert_eq!(error.conflict_code(), Some(ConflictCode::CapabilityDenied));
    }

    #[tokio::test]
    async fn a_sidecar_add_verifies_its_actual_transition_and_exact_signed_binding() {
        let state = test_state();
        let sidecar_id =
            arkret_wire::RealmId::new("ak:realm:ASZ1iAvlGxgLC_-P6WHoR9vfijpaxbI5hoSwBx8zWTcT")
                .unwrap();
        let scope = ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        };
        let binding_for = |base, previous, next| {
            MlsGovernanceBindingPayload::realm(sidecar_id.clone(), base, previous, next, 0).unwrap()
        };
        let (mut group, genesis) =
            accepted_genesis_in_scope(&state, scope.clone(), binding_for(None, 0, 0)).await;
        let binding = binding_for(Some(genesis.clone()), 0, 1);
        let (payload, material) = add_member(&mut group, &genesis, &binding);
        let event = commit_event(actor(CREATOR), &payload);
        let (installation, added) = verify_commit(&state, &event, &material).await.unwrap();
        assert_eq!(installation.effective_scope, scope);
        assert_eq!(installation.epoch, 1);
        assert_eq!(added[0].actor_id, actor(MEMBER));
        let tracker = MlsPublicGroupTracker::restore(
            &installation.public_state,
            group.group_id().as_str(),
            1,
        )
        .unwrap();
        assert_eq!(tracker.governance_binding().unwrap(), binding);
        assert!(installation.consumed_proposals.iter().any(|p| {
            p.target_after
                .as_ref()
                .is_some_and(|leaf| leaf.actor_id == actor(MEMBER))
        }));

        let mut wrong_binding = event.clone();
        wrong_binding.payload.get_mut("governance_binding").unwrap()["realm_id"] =
            serde_json::json!(arkret_wire::RealmId::from_event_id(&event.event_id));
        let error = verify_commit(&state, &wrong_binding, &material)
            .await
            .unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(ConflictCode::GovernanceBindingMismatch)
        );

        let error = verify_commit(&state, &commit_event(actor(MEMBER), &payload), &material)
            .await
            .unwrap_err();
        assert_eq!(error.conflict_code(), Some(ConflictCode::CapabilityDenied));
        let mut corrupted = event;
        let mut bytes = arkret_canonical::base64url_decode(payload.commit_base64url()).unwrap();
        bytes[20] ^= 1;
        corrupted.payload.insert(
            "commit_base64url".to_owned(),
            serde_json::json!(arkret_canonical::base64url_encode(&bytes)),
        );
        assert!(verify_commit(&state, &corrupted, &material).await.is_err());
        let current = state.mls_groups().current(&scope).await.unwrap().unwrap();
        assert_eq!(current.value.epoch, 0);
        assert_eq!(current.value.current_mls_commit_event_ref, genesis);
    }

    #[tokio::test]
    async fn a_commit_binding_other_than_the_current_group_is_governance_binding_mismatch() {
        let state = test_state();
        let (mut group, genesis) = accepted_genesis(&state).await;
        let stale_revision = MlsGovernanceBindingPayload::realm(
            RealmId::new(REALM).unwrap(),
            Some(genesis.clone()),
            0,
            1,
            3,
        )
        .unwrap();
        let (payload, material) = add_member(&mut group, &genesis, &stale_revision);
        let event = commit_event(actor(CREATOR), &payload);
        let prepared = prepare_commit(&state, &event, Some(&material), None)
            .await
            .unwrap();
        let PreparedCommit::KeyAccessRefused(leaves) = prepared else {
            panic!("a revision mismatch must not produce an installable state");
        };
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].actor_id, actor(MEMBER));
        let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: vec![0x44; 32],
        };
        assert!(
            verify_welcomes(&state, &event, &[], &leaves, &key, None)
                .await
                .is_err()
        );
        let mut inconsistent_payload = event.clone();
        inconsistent_payload
            .payload
            .get_mut("governance_binding")
            .unwrap()["key_access_revision"] = serde_json::json!(4);
        assert!(
            prepare_commit(&state, &inconsistent_payload, Some(&material), None)
                .await
                .is_err()
        );
        let error = verify_commit(&state, &event, &material).await.unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(ConflictCode::GovernanceBindingMismatch),
            "{error}"
        );
    }

    #[test]
    fn a_welcome_is_sealed_by_the_commit_producer_method_only() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
        let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        };
        let method = arkret_wire::DidUrl::new("did:web:mls-creator.example#device").unwrap();
        let mut delivery = MlsWelcomeDelivery {
            welcome_id: arkret_wire::MlsWelcomeDeliveryId::new(
                "ak:mls_welcome_delivery:01904100-0000-7000-8000-000000000084".to_owned(),
            )
            .unwrap(),

            effective_scope: realm_scope(),
            commit_event_ref: event_ref(0x73),
            recipient_actor_id: actor(MEMBER),
            recipient_endpoint: EndpointId::Device {
                device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000082").unwrap(),
            },
            keypackage_claim_ref: arkret_wire::KeypackageClaimId::new(
                "ak:keypackage_claim:01904100-0000-7000-8000-000000000083".to_owned(),
            )
            .unwrap(),
            ciphertext_base64url: arkret_wire::Base64UrlString::new("V2VsY29tZQ".to_owned())
                .unwrap(),
            producer_proof: arkret_wire::DetachedObjectSignature {
                verification_method: method.clone(),
                created_at: arkret_canonical::Timestamp::now(),
                signature: arkret_wire::Base64UrlString::new("AA".to_owned()).unwrap(),
            },
        };
        let mut unsigned = serde_json::to_value(&delivery).unwrap();
        unsigned.as_object_mut().unwrap().remove("producer_proof");
        delivery.producer_proof = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            DetachedSignatureContext::MlsWelcomeDelivery,
            method.clone(),
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            &signing_key,
        )
        .unwrap();
        verify_welcome_proof(&delivery, &method, &key).unwrap();

        let other = arkret_wire::DidUrl::new("did:web:mls-creator.example#other").unwrap();
        assert_eq!(
            verify_welcome_proof(&delivery, &other, &key)
                .unwrap_err()
                .conflict_code(),
            Some(ConflictCode::SignatureInvalid)
        );
        let mut tampered = delivery.clone();
        tampered.ciphertext_base64url =
            arkret_wire::Base64UrlString::new("VGFtcGVy".to_owned()).unwrap();
        assert_eq!(
            verify_welcome_proof(&tampered, &method, &key)
                .unwrap_err()
                .conflict_code(),
            Some(ConflictCode::SignatureInvalid)
        );
    }
}

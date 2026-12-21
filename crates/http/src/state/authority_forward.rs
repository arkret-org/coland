//! `authority_forward` on both Stations of device-lifecycle §8.2.2.
//!
//! A real Account Device producer is resolved by one rule for every Event kind. When
//! the producer's Account lives on another Station, the forwarding Station
//! (the Account Station, "A") signs a fresh `account_device_signer_evidence`
//! from its own live PCR gate for every forwarding attempt and persists it
//! before sending; the governance Station ("B") admits the producer only from
//! that `producer_device_evidence`.
//!
//! B's order is fixed: an exact duplicate Event returns its original outcome;
//! then the Event-decided presence rule; then the evidence (source Station,
//! Service history at `attested_at`, expiry, authorization window over the
//! Event `created_at` and now, device status, producer/fragment/key binding);
//! then the ordinary membership, capability, policy and revision admission
//! with the complete evidence retained in the Event's Commit transaction.
//! Every refusal writes nothing.

use arkret_canonical::Timestamp;
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_identity::{AccountDeviceSignerEvidence, ForwardAccountDeviceSignerEvidence};
use arkret_models_kernel::authority_commit::{
    PeerAuthorityForwardEventRequestBody, PeerAuthorityForwardMlsRequestBody,
    SelfAuthoritySubmitRequestBody,
};
use arkret_wire::{
    AuthoritySubmitResponseBody, DidCoreId, ErrorCode, Event, EventAdmissionSubmission,
    MlsCommitSubmission,
};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{ConflictCode, ForwardAttemptStatus, ForwardedProducerDeviceEvidence};

use super::AppState;

pub(crate) mod capture_host;
pub(super) mod own_membership;
pub(super) mod owner_transfer;
mod recovery;

fn temporarily_unavailable(detail: impl std::fmt::Display) -> ServiceError {
    ServiceError::Conflict(format!(
        "{}: {detail}",
        ConflictCode::TemporarilyUnavailable
    ))
}

use coland_services::forward_evidence::verify_mls_public_material;
pub(super) use coland_services::forward_evidence::{verify_genesis_replay, wire_refusal};

/// Governance Station check of one forwarded Account Device producer.
///
/// `evidence` has already passed the Event-decided presence rule, so `None`
/// means the producer is not an Account Device producer.
pub(super) fn verify_forwarded_producer(
    state: &AppState,
    source: &DidCoreId,
    event: &Event,
    evidence: Option<&ForwardAccountDeviceSignerEvidence>,
    service_resolutions: &[arkret_models_identity::AuthenticatedServiceResolution],
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    body_digest: &arkret_wire::Hash,
    now: Timestamp,
) -> ServiceResult<Option<ForwardedProducerDeviceEvidence>> {
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let digest_suite = state.projections().realm_digest_suite(
        event
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
            .as_str(),
    );
    event
        .verify_event_id_matches_content_with_digest_suite(digest_suite)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let Some(evidence) = evidence else {
        return Ok(None);
    };
    let verified =
        arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
            (evidence, service_resolutions, bundles),
            event,
            source,
            &state.service_core_id(),
            body_digest,
            digest_suite,
            now,
        )
        .map_err(|error| {
            ServiceError::protocol(
                error.error_code().unwrap_or(ErrorCode::SignatureInvalid),
                error,
            )
        })?;
    let fact = verified.into_fact();
    arkret_wire::validate_endpoint_auth_dictionary(bundles, [&fact.endpoint_bundle_id])
        .map_err(wire_refusal)?;
    let entry = bundles
        .first()
        .ok_or_else(|| temporarily_unavailable("missing forwarded user authority"))?;
    let recovered = evidence
        .endpoint_liveness_attestation
        .recover_device_projection(entry)
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let anchor = &entry
        .bundle
        .generation_entries
        .last()
        .ok_or_else(|| temporarily_unavailable("missing user generation"))?
        .certificate;
    let subject = entry
        .bundle
        .capability_certificates
        .last()
        .map(|c| c.endpoint_subject.clone())
        .unwrap_or_else(|| arkret_wire::EndpointSubject::HumanDevice {
            device_id: anchor.anchor_device_id.clone(),
            signing_key: anchor.anchor_signing_key.clone(),
            hpke_key: anchor.anchor_hpke_key.clone(),
            algorithms: anchor.anchor_algorithms.clone(),
        });
    if recovered.signing_key_base64url != fact.key.public_key_base64url {
        return Err(ServiceError::SchemaViolation(
            "user endpoint differs from device attestation".into(),
        ));
    }
    let pins = arkret_wire::EndpointAuthPins::default();
    let verifier =
        arkret_identity::WebvhEndpointVerifier::new(entry, &recovered.account_id, now, &pins)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        entry,
        &recovered.account_id,
        &subject,
        now,
        &verifier,
    )
    .map_err(wire_refusal)?;
    let mut retained =
        ForwardedProducerDeviceEvidence::new(evidence.clone(), service_resolutions.to_vec(), fact)?;
    retained.endpoint_auth_bundle = Some(entry.clone());
    Ok(Some(retained))
}

pub(super) async fn resolve_forwarded_producer(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    event: &Event,
    device: Option<&ForwardAccountDeviceSignerEvidence>,
    service_resolutions: &[arkret_models_identity::AuthenticatedServiceResolution],
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    agent: Option<&arkret_models_identity::AgentProducerEvidence>,
    body_digest: &arkret_wire::Hash,
    now: Timestamp,
) -> ServiceResult<(
    super::authority_self_event_unit::AdmittedProducer,
    arkret_signatures::PublicKeyMaterial,
)> {
    // Structural PCR candidates must never weaken ordinary producer admission.
    arkret_models_kernel::authority_commit::validate_producer_agent_evidence_presence(event, agent)
        .map_err(wire_refusal)?;
    arkret_models_kernel::authority_commit::validate_producer_device_evidence_presence(
        event, device,
    )
    .map_err(wire_refusal)?;
    if let Some(device) = verify_forwarded_producer(
        state,
        &peer.source_service_id,
        event,
        device,
        service_resolutions,
        bundles,
        body_digest,
        now,
    )? {
        let key = forwarded_producer_key(&device)?;
        return Ok((
            super::authority_self_event_unit::AdmittedProducer::Forwarded(Box::new(device)),
            key,
        ));
    }
    if let Some(agent) = agent {
        let verified = arkret_identity::agent_authority_evidence::verify_forwarded_agent_producer(
            event,
            agent,
            &peer.source_service_id,
            now,
            None,
        )
        .map_err(|error| {
            ServiceError::protocol(
                error.error_code().unwrap_or(ErrorCode::SignatureInvalid),
                error,
            )
        })?;
        let [entry] = bundles else {
            return Err(ServiceError::SchemaViolation(
                "forwarded Agent requires one user certificate".into(),
            ));
        };
        let verified = verified
            .bind_endpoint_authority(entry.clone(), now)
            .map_err(|e| {
                ServiceError::protocol(e.error_code().unwrap_or(ErrorCode::SignatureInvalid), e)
            })?;
        let key = verified.key().clone();
        return Ok((
            super::authority_self_event_unit::AdmittedProducer::ForwardedAgent(Box::new(verified)),
            key,
        ));
    }
    if !bundles.is_empty() {
        return Err(ServiceError::SchemaViolation(
            "unrelated user authority for Service".into(),
        ));
    }
    if let Some(mut service) = resolve_service_producer(state, event).await? {
        if let super::authority_self_event_unit::AdmittedProducer::Applet(ref mut guard) = service.0
        {
            guard.capture_host = capture_host::check(state, peer, event)?;
        }
        return Ok(service);
    }
    Err(ServiceError::protocol(
        ErrorCode::DependencyMissing,
        "forwarded producer authority is unavailable",
    ))
}

pub(super) async fn resolve_service_producer(
    state: &AppState,
    event: &Event,
) -> ServiceResult<
    Option<(
        super::authority_self_event_unit::AdmittedProducer,
        arkret_signatures::PublicKeyMaterial,
    )>,
> {
    if matches!(event.actual_signer(), arkret_wire::ActorId::Service { .. }) {
        let proof = event.producer_proof.as_ref().ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::SignatureInvalid,
                "Service producer proof is absent",
            )
        })?;
        crate::jws_verify::validate_verification_method_controller(
            event
                .actual_signer()
                .require_signing_principal_id()?
                .as_str(),
            proof.verification_method.as_str(),
        )
        .map_err(|error| ServiceError::protocol(ErrorCode::SignatureInvalid, error))?;
        let (controller, _) = proof
            .verification_method
            .as_str()
            .rsplit_once('#')
            .ok_or_else(|| {
                ServiceError::protocol(
                    ErrorCode::SignatureInvalid,
                    "Service method has no fragment",
                )
            })?;
        let did = arkret_wire::Did::new(controller.to_owned())
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let document = Box::pin(crate::jws_verify::resolve_did_document_async(state, &did))
            .await
            .map_err(temporarily_unavailable)?;
        let key = arkret_identity::public_key_material_from_document(
            &document,
            &proof.verification_method,
        )
        .map_err(temporarily_unavailable)?;
        // Registration epoch, installation, grant, producer proof and source
        // fact are independently rechecked under the accepting transaction.
        return Ok(Some((
            super::authority_self_event_unit::AdmittedProducer::Applet(
                coland_storage::AppletEventProducerGuard {
                    capture_host: None,
                    service_did_document: document,
                },
            ),
            key,
        )));
    }
    Ok(None)
}

fn is_native_device(event: &arkret_wire::Event) -> bool {
    event.applet_id.is_some()
        && event.executed_by.is_none()
        && event.actor_id.as_account_id().is_some()
}

async fn require_native_origin(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    event: &arkret_wire::Event,
) -> ServiceResult<()> {
    require_federated_scope(state, event).await?;
    capture_host::check(state, peer, event)?;
    if is_native_device(event)
        && event
            .actor_id
            .as_account_id()
            .is_some_and(|account| account.station_id != peer.source_service_id)
    {
        return Err(ServiceError::Conflict(
            "capability_denied: native forwarding peer is not the producer Account Station".into(),
        ));
    }
    Ok(())
}

pub(super) fn refuse_bare_mls_commit(event: &arkret_wire::Event) -> ServiceResult<()> {
    if event.kind == arkret_wire::EventKind::MlsCommit {
        return Err(ServiceError::SchemaViolation(
            "MLS Commit requires the complete MlsCommitSubmission".into(),
        ));
    }
    Ok(())
}

/// The actual Account Device producer determines whether this original
/// requires a keeper source. Producer proof validation remains independent.
fn needs_content_source(event: &Event) -> ServiceResult<bool> {
    use arkret_event_draft::EventContentEnvelopesExt as _;
    Ok(!event
        .event_content_envelopes()
        .map_err(wire_refusal)?
        .is_empty()
        && event
            .account_device_producer()
            .map_err(wire_refusal)?
            .is_some())
}

pub(super) fn require_content_backup_source_presence(
    events: &[&Event],
    sources: Option<&[arkret_models_kernel::content_history::ContentBackupSource]>,
) -> ServiceResult<()> {
    let mut required = Vec::new();
    for event in events {
        if needs_content_source(event)? {
            required.push(&event.event_id);
        }
    }
    let valid = match sources {
        None => required.is_empty(),
        Some(sources) => {
            sources.len() == required.len()
                && sources
                    .iter()
                    .zip(required)
                    .all(|(source, event)| &source.attestation.event_ref == event)
        }
    };
    if !valid {
        return Err(ServiceError::SchemaViolation(
            "missing, extra or unordered original root custody sources".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn admit_forwarded_event(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: PeerAuthorityForwardEventRequestBody,
    now: Timestamp,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.event_submission.event;
    super::authority_agent_pcr_genesis::refuse_standalone_birth(event)?;
    require_native_origin(state, peer, event).await?;
    request.validate().map_err(wire_refusal)?;
    let stream = event.stream_ref().map_err(wire_refusal)?;
    if state
        .authority_commits()
        .is_stream_quarantined(&stream)
        .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: stream is frozen due to persisted federation equivocation evidence",
            coland_storage::ConflictCode::ForkQuarantine
        )));
    }
    // This is custody of an existing J. A normal Event replay cannot
    // acknowledge it before the private supplement has been persisted.
    if let Some(history) = request.claim_issuer_resolution.as_ref() {
        let claim = request
            .event_submission
            .post_join_claim_attestation
            .as_deref()
            .ok_or_else(|| ServiceError::SchemaViolation("missing signed claim".into()))?;
        if peer.source_service_id != claim.source_station_id {
            return Err(ServiceError::protocol(
                ErrorCode::CapabilityDenied,
                "escrow relay is not the claimant Station",
            ));
        }
        return accept_escrow(state, &request.event_submission, history).await;
    }
    if request.is_organization_pcr_genesis_candidate() {
        return super::authority_organization_pcr_genesis::admit_forwarded(state, peer, request)
            .await;
    }
    refuse_bare_mls_commit(event)?;
    super::authority_port::refuse_actor_private_event(&event.kind)?;
    if event.kind == arkret_wire::EventKind::RealmGovernanceStationChange
        && let Some(origin) = state
            .principal_directory()
            .principal_resolution_for_realm(
                &event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
                .map_err(wire_refusal)?,
            arkret_wire::GenesisGovernance::Organization
        )
    {
        return super::authority_organization_pcr_governance_change::admit_forwarded(
            state, peer, request, &origin,
        )
        .await;
    }
    if request.is_native_pcr_candidate()
        && state
            .principal_directory()
            .principal_resolution_for_realm(
                &event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
            .is_some()
    {
        return super::authority_pcr::admit_forwarded(state, peer, &request).await;
    }
    if let Some(outcome) = super::authority_self_event_unit::exact_replay(state, event).await? {
        verify_genesis_replay(event, request.mls_group_state_material.as_ref())?;
        return Ok(outcome);
    }
    require_content_backup_source_presence(&[event], request.content_backup_sources.as_deref())?;
    let producer_id = request
        .producer_device_evidence
        .as_ref()
        .map(|e| &e.endpoint_liveness_attestation.endpoint_bundle_id)
        .or_else(|| {
            request
                .producer_agent_evidence
                .as_ref()
                .map(|e| &e.endpoint_bundle_id)
        });
    let successor_id = request
        .successor_device_evidence
        .as_ref()
        .map(|e| &e.endpoint_liveness_attestation.endpoint_bundle_id);
    if successor_id.is_some() {
        arkret_wire::validate_endpoint_auth_dictionary(
            &request.endpoint_auth_bundles,
            producer_id.into_iter().chain(successor_id),
        )
        .map_err(wire_refusal)?;
    }
    let producer_entries: Vec<_> = if successor_id.is_some() {
        request
            .endpoint_auth_bundles
            .iter()
            .filter(|entry| Some(&entry.endpoint_bundle_id) == producer_id)
            .cloned()
            .collect()
    } else {
        request.endpoint_auth_bundles.clone()
    };
    let (producer, key) = resolve_forwarded_producer(
        state,
        peer,
        event,
        request.producer_device_evidence.as_ref(),
        &request.service_resolutions,
        &producer_entries,
        request.producer_agent_evidence.as_ref(),
        &arkret_models_kernel::authority_commit::authority_forward_body_digest(&request)
            .map_err(wire_refusal)?,
        now,
    )
    .await?;

    if let Some(succ) = request.successor_device_evidence.as_ref()
        && let Some(entry) = request
            .endpoint_auth_bundles
            .iter()
            .find(|e| e.endpoint_bundle_id == succ.endpoint_liveness_attestation.endpoint_bundle_id)
    {
        let recovered = succ
            .endpoint_liveness_attestation
            .recover_device_projection(entry)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if recovered.account_id.station_id != state.service_core_id() {
            state
                .endpoint_authority()
                .verify_and_store_remote_endpoint_bundle(
                    entry,
                    &recovered.account_id,
                    &recovered.device_id,
                    &succ.endpoint_liveness_attestation.device_authorize_event_id,
                    now,
                )
                .await?;
        }
    }

    if let Some(outcome) = super::authority_port::refuse_unrouted_event(state, event).await? {
        return Ok(outcome);
    }
    if event.kind == arkret_wire::EventKind::MlsGenesis {
        if request.event_submission.approval_signatures.is_some() {
            return Err(ServiceError::SchemaViolation(
                "an MLS Event carries no approval signatures".to_owned(),
            ));
        }
        return super::authority_mls_unit::admit_mls_event(
            state,
            event,
            &[],
            request.mls_group_state_material.as_ref(),
            producer,
            &key,
        )
        .await;
    }
    super::authority_port::require_guarded_unit_event(&request.event_submission)?;
    let anchor = request.session_anchor_at.filter(|_| {
        request.producer_device_evidence.is_some() || request.producer_agent_evidence.is_some()
    });
    coland_storage::session_budget::SessionBudgetAdmission::forwarded(
        event,
        anchor,
        super::authority_self_event_unit::commit_event_unit(
            state,
            &request.event_submission,
            producer,
            super::authority_self_event_unit::SelfEventUnitEffects {
                owner_transfer_successor: match request.successor_device_evidence.clone() {
                    Some(evidence) => {
                        Some(owner_transfer::received(state, event, evidence, now).await?)
                    }
                    None => None,
                },
                content_backup_source: request
                    .content_backup_sources
                    .as_ref()
                    .and_then(|sources| sources.first())
                    .cloned()
                    .map(|source| coland_storage::BoundContentBackupSource {
                        source,
                        service_resolutions: request.service_resolutions.clone(),
                    }),
                ..Default::default()
            },
        ),
    )
    .await
}

/// B: admit one forwarded MLS Commit submission at `now`. The Commit Event's
/// producer is verified exactly like an ordinary Event, then the Commit and
/// every Welcome enter the same MLS unit as a self submission.
pub(crate) async fn admit_forwarded_mls(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: PeerAuthorityForwardMlsRequestBody,
    now: Timestamp,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &request.mls_submission.commit_event;
    require_native_origin(state, peer, event).await?;
    let mls_stream = event.stream_ref().map_err(wire_refusal)?;
    if state
        .authority_commits()
        .is_stream_quarantined(&mls_stream)
        .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: stream is frozen due to persisted federation equivocation evidence",
            coland_storage::ConflictCode::ForkQuarantine
        )));
    }
    if request.is_original_result_probe() {
        request.validate_replay_shape().map_err(wire_refusal)?;
    } else {
        // Every non-probe keeps the original complete closed evidence gate,
        // even when an earlier unit result is already known.
        request.validate().map_err(wire_refusal)?;
    }
    let native_request = super::authority_managed_device::mls::MlsRequest::from_forwarded(
        &request,
        &peer.source_service_id,
    )?;
    // A replay bypasses today's business gates, never the original source identity.
    if native_request.is_some()
        && event
            .actual_signer()
            .as_account_id()
            .is_some_and(|account| account.station_id != peer.source_service_id)
    {
        return Err(ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "MLS original must come from its actual producer Account Station",
        ));
    }
    if let Some(context) = native_request.as_ref()
        && let Some(original) = context.replay(state).await?
    {
        return match original {
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
                outcome,
            ) => Ok(outcome),
            _ => Err(ServiceError::internal(
                "native MLS stored an incompatible outcome",
            )),
        };
    }
    if let Some(outcome) = super::authority_self_event_unit::exact_replay(state, event).await? {
        if let Some(context) = native_request.as_ref() {
            if let Some(original) = context.replay(state).await? {
                return match original {
                    arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(outcome) => Ok(outcome),
                    _ => Err(ServiceError::internal("complete MLS retry stored an aggregate outcome")),
                };
            }
            return Err(ServiceError::Conflict(
                "duplicate_conflict: forwarded MLS differs from its accepted complete unit".into(),
            ));
        }
        return Ok(outcome);
    }
    request
        .mls_group_state_material
        .decode_for_event(event)
        .map_err(wire_refusal)?;
    if request.is_original_result_probe() {
        return Err(ServiceError::NotFound(
            "the exact complete MLS original has no terminal result".into(),
        ));
    }
    require_content_backup_source_presence(&[event], request.content_backup_sources.as_deref())?;
    // The transport dictionary covers both the producer and forwarded Adds.
    // Keep the producer verifier's exact single-subject contract.
    let producer_id = request
        .producer_device_evidence
        .as_ref()
        .map(|e| &e.endpoint_liveness_attestation.endpoint_bundle_id)
        .or_else(|| {
            request
                .producer_agent_evidence
                .as_ref()
                .map(|e| &e.endpoint_bundle_id)
        });
    let claim_ids = request
        .mls_add_claim_sources
        .iter()
        .flatten()
        .filter_map(|source| source.claim_attestation.endpoint_bundle_id.as_ref());
    arkret_wire::validate_endpoint_auth_dictionary(
        &request.endpoint_auth_bundles,
        producer_id.into_iter().chain(claim_ids),
    )
    .map_err(wire_refusal)?;
    let producer_entries: Vec<_> = request
        .endpoint_auth_bundles
        .iter()
        .filter(|entry| Some(&entry.endpoint_bundle_id) == producer_id)
        .cloned()
        .collect();
    let (producer, key) = resolve_forwarded_producer(
        state,
        peer,
        event,
        request.producer_device_evidence.as_ref(),
        &request.service_resolutions,
        &producer_entries,
        request.producer_agent_evidence.as_ref(),
        &arkret_models_kernel::authority_commit::authority_forward_body_digest(&request)
            .map_err(wire_refusal)?,
        now,
    )
    .await?;

    super::authority_mls_unit::admit_native_mls_event(
        state,
        event,
        &request.mls_submission.welcomes,
        Some(&request.mls_group_state_material),
        producer,
        &key,
        request.mls_submission.recovery_source,
        native_request,
        Some((
            &peer.source_service_id,
            request.mls_add_claim_sources.as_deref().unwrap_or_default(),
            &request.endpoint_auth_bundles,
        )),
    )
    .await
}

/// The attested device key a verified forwarded producer proof verified
/// under; the same producer seals the Commit's Welcomes with it.
fn forwarded_producer_key(
    retained: &ForwardedProducerDeviceEvidence,
) -> ServiceResult<arkret_signatures::PublicKeyMaterial> {
    let raw = arkret_canonical::base64url_decode(
        retained
            .producer_signer_fact
            .key
            .public_key_base64url
            .as_str(),
    )
    .map_err(|_| {
        ServiceError::protocol(
            ErrorCode::SignatureInvalid,
            "attested device signing key is not base64url",
        )
    })?;
    let raw: [u8; 32] = raw.try_into().map_err(|_| {
        ServiceError::protocol(
            ErrorCode::SignatureInvalid,
            "attested device signing key must be 32 bytes",
        )
    })?;
    Ok(arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw),
    })
}

/// Human controller dependency for the independently registered native Agent unit.
async fn prepare_directory_device_evidence(
    state: &AppState,
    event: &Event,
    retain: bool,
) -> ServiceResult<Option<AccountDeviceSignerEvidence>> {
    let Some(producer) = event.account_device_producer().map_err(wire_refusal)? else {
        return Ok(None);
    };
    if producer.account_id.station_id != state.service_core_id() {
        return Err(ServiceError::SchemaViolation(
            "only the producer's Account Station forwards its device evidence".to_owned(),
        ));
    }
    let admission = state
        .device_credentials()
        .pcr_device_admission(
            &producer.account_id,
            &producer.device_id,
            crate::wire::now(),
        )
        .await
        .map_err(|error| temporarily_unavailable(format!("PCR device status: {error}")))?;
    if let Some(refusal) = ServiceError::device_admission_refusal(
        admission,
        "producer device is not active at the forwarding Station",
    ) {
        return Err(refusal);
    }
    let facet =
        crate::routing::identity::device_signing::try_resolve_device_signing_directory_facet(
            state,
            producer.account_id.principal_id.as_str(),
            producer.device_id.as_str(),
        )
        .await
        .map_err(|error| temporarily_unavailable(format!("device directory: {error}")))?;
    let issued = if retain {
        crate::routing::identity::keys::issue_current_account_device_signer_evidence(
            state,
            &producer.account_id,
            &producer.device_id,
            &facet,
        )
        .await
        .map(|value| value.map(|(evidence, _)| evidence))
    } else {
        crate::routing::identity::keys::prepare_current_account_device_signer_evidence(
            state,
            &producer.account_id,
            &producer.device_id,
            &facet,
        )
        .await
        .map(|value| value.map(|(evidence, _)| evidence))
    }
    .map_err(|error| match error.conflict_code() {
        Some(_) => error,
        None => temporarily_unavailable(format!("producer device evidence: {error}")),
    })?;
    let evidence = issued.ok_or_else(|| {
        temporarily_unavailable("current producer device material is unavailable")
    })?;
    Ok(Some(evidence))
}

/// Freeze Account Device authorization before signing the complete forward body.
pub(crate) fn fresh_device_request<'a>(
    state: &'a AppState,
    destination: &'a DidCoreId,
    request: &'a mut PeerAuthoritySubmitRequestBody,
) -> impl std::future::Future<Output = ServiceResult<()>> + Send + 'a {
    crate::boxed_future(move || fresh_device_request_inner(state, destination, request))
}

async fn include_add_bundles(
    state: &AppState,
    request: &mut PeerAuthorityForwardMlsRequestBody,
) -> ServiceResult<()> {
    for id in request
        .mls_add_claim_sources
        .iter()
        .flatten()
        .filter_map(|source| source.claim_attestation.endpoint_bundle_id.as_ref())
    {
        if !request
            .endpoint_auth_bundles
            .iter()
            .any(|e| &e.endpoint_bundle_id == id)
        {
            request.endpoint_auth_bundles.push(
                state
                    .endpoint_authority()
                    .endpoint_auth_bundle_by_id(id)
                    .await?,
            );
        }
    }
    request
        .endpoint_auth_bundles
        .sort_by(|a, b| a.endpoint_bundle_id.cmp(&b.endpoint_bundle_id));
    Ok(())
}

async fn fresh_device_request_inner(
    state: &AppState,
    destination: &DidCoreId,
    request: &mut PeerAuthoritySubmitRequestBody,
) -> ServiceResult<()> {
    let event = match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => &v.event_submission.event,
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => &v.mls_submission.commit_event,
        _ => {
            return Err(ServiceError::SchemaViolation(
                "Device source requires authority_forward".into(),
            ));
        }
    };
    let Some(producer) = event.account_device_producer().map_err(wire_refusal)? else {
        let (evidence, bundles) = match request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => {
                (&v.producer_agent_evidence, &mut v.endpoint_auth_bundles)
            }
            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => {
                (&v.producer_agent_evidence, &mut v.endpoint_auth_bundles)
            }
            _ => unreachable!("checked forward branch"),
        };
        bundles.clear();
        if let Some(agent) = evidence {
            let original = agent
                .agent_authority_state_evidence
                .state
                .as_ref()
                .ok_or_else(|| temporarily_unavailable("missing accepted Agent authorization"))?;
            let controller = arkret_wire::AccountId::new(
                original.authorization.controller_principal_id.clone(),
                state.service_core_id(),
            );
            let entry = state
                .endpoint_authority()
                .endpoint_auth_bundle(
                    &controller,
                    &original.key_authorization_event.event_id,
                    crate::wire::now(),
                )
                .await?;
            if agent.endpoint_bundle_id != entry.endpoint_bundle_id {
                return Err(temporarily_unavailable(
                    "Agent endpoint changed while signing",
                ));
            }
            bundles.push(entry);
        }
        if let PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) = request {
            include_add_bundles(state, v).await?;
        }
        return Ok(());
    };
    if producer.account_id.station_id != state.service_core_id() {
        return Err(ServiceError::SchemaViolation(
            "only the producer's Account Station may issue its forward source".into(),
        ));
    }
    crate::routing::call_admission::check_answer_at_origin(state, event).await?;
    let grant_scope =
        super::authority_agent_grant::prepare_owned_forward_scope(state, event, crate::wire::now())
            .await?;
    let (resolutions, has_backup) = match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => (
            &mut v.service_resolutions,
            v.content_backup_sources.is_some(),
        ),
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => (
            &mut v.service_resolutions,
            v.content_backup_sources.is_some(),
        ),
        _ => unreachable!("checked branch"),
    };
    // A backup source already froze the issuer version hashed by the business
    // transcript. Ordinary retries without a backup refresh the current root.
    if !has_backup {
        resolutions.clear();
        resolutions.push(
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|e| temporarily_unavailable(e.message))?,
        );
    }
    let mut prepared = state
        .content_authority()
        .prepare_forward_request(request, destination, grant_scope.as_ref())
        .await?
        .ok_or_else(|| temporarily_unavailable("locked origin source is unavailable"))?;
    // The attached original participates in the same business digest as the
    // authorization. Freeze it before signing and recheck the locked origin
    // cut in retain_forward_request.
    let entry = state
        .endpoint_authority()
        .endpoint_auth_bundle_by_id(&prepared.endpoint_bundle_id)
        .await?;
    prepared.event_authorization.forward_body_digest = match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => {
            v.endpoint_auth_bundles = vec![entry];
            if let Some(succ) = v.successor_device_evidence.as_ref() {
                let succ_id = &succ.endpoint_liveness_attestation.endpoint_bundle_id;
                if !v
                    .endpoint_auth_bundles
                    .iter()
                    .any(|b| &b.endpoint_bundle_id == succ_id)
                {
                    v.endpoint_auth_bundles.push(
                        state
                            .endpoint_authority()
                            .endpoint_auth_bundle_by_id(succ_id)
                            .await?,
                    );
                    v.endpoint_auth_bundles
                        .sort_by(|a, b| a.endpoint_bundle_id.cmp(&b.endpoint_bundle_id));
                }
            }
            arkret_models_kernel::authority_commit::authority_forward_body_digest(v)
        }
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => {
            v.endpoint_auth_bundles = vec![entry];
            include_add_bundles(state, v).await?;
            arkret_models_kernel::authority_commit::authority_forward_body_digest(v)
        }
        _ => unreachable!("checked forward branch"),
    }
    .map_err(wire_refusal)?;
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        prepared.endpoint_bundle_id,
        prepared.device_authorize_event_id,
        prepared.attested_at,
        prepared.expires_at,
        prepared.min_chain_cert_expires_at,
        None,
        state
            .service_verification_method("station-signing")
            .map_err(ServiceError::internal)?,
        state.station_signing_key().as_ref(),
    )
    .map_err(wire_refusal)?;
    let evidence = ForwardAccountDeviceSignerEvidence {
        endpoint_liveness_attestation: attestation,
        service_resolution_index: 0,
        event_authorization: prepared.event_authorization,
    };
    match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => {
            v.producer_device_evidence = Some(evidence);
            v.validate().map_err(wire_refusal)?;
        }
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => {
            v.producer_device_evidence = Some(evidence);
            v.validate().map_err(wire_refusal)?;
        }
        _ => unreachable!("checked forward branch"),
    }
    state
        .device_credentials()
        .retain_forward_request(request)
        .await?;
    Ok(())
}

pub(crate) async fn fresh_non_managed_device_evidence(
    state: &AppState,
    event: &Event,
    destination: &DidCoreId,
    body_digest: &arkret_wire::Hash,
    service_resolutions: &[arkret_models_identity::AuthenticatedServiceResolution],
) -> ServiceResult<Option<ForwardAccountDeviceSignerEvidence>> {
    let Some(producer) = event.account_device_producer().map_err(wire_refusal)? else {
        return Ok(None);
    };
    if producer.account_id.station_id != state.service_core_id() {
        return Err(ServiceError::SchemaViolation(
            "only the producer's Account Station may issue its forward source".into(),
        ));
    }
    let admission = state
        .device_credentials()
        .pcr_device_admission(
            &producer.account_id,
            &producer.device_id,
            crate::wire::now(),
        )
        .await
        .map_err(|error| temporarily_unavailable(format!("PCR Device status: {error}")))?;
    if let Some(refusal) = ServiceError::device_admission_refusal(
        admission,
        "producer Device is not active at its origin Station",
    ) {
        return Err(refusal);
    }
    let Some(prepared) = state
        .device_credentials()
        .prepare_non_managed_forward_current_signer_evidence(event, destination, body_digest)
        .await?
    else {
        return Ok(None);
    };
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        prepared.endpoint_bundle_id,
        prepared.device_authorize_event_id,
        prepared.attested_at,
        prepared.expires_at,
        prepared.min_chain_cert_expires_at,
        None,
        state
            .service_verification_method("station-signing")
            .map_err(ServiceError::internal)?,
        state.station_signing_key().as_ref(),
    )
    .map_err(wire_refusal)?;
    let evidence = ForwardAccountDeviceSignerEvidence {
        endpoint_liveness_attestation: attestation,
        service_resolution_index: 0,
        event_authorization: prepared.event_authorization,
    };
    // Same original PCR lock re-prepares every immutable field and checks the
    // fresh projection before retaining the complete signed origin root.
    state
        .device_credentials()
        .retain_forward_current_signer_evidence(event, &evidence, service_resolutions)
        .await?;
    Ok(Some(evidence))
}

/// Use the existing deployment-private AA operation. Request identity comes
/// from the registered exact endpoint/credential, never from an Event header.
async fn request_origin_controller_gate(
    state: &AppState,
    principal: &DidCoreId,
    request_id: arkret_wire::RequestId,
) -> ServiceResult<arkret_models_identity::agent_signer_evidence::ControllerAccountGateAttestation>
{
    use arkret_models_identity::agent_signer_evidence::{
        ControllerAccountGateAttestationIssueResponseBody, ControllerAccountGateIssuanceInput,
    };
    let channel = state
        .config()
        .internal_authority_channel
        .as_ref()
        .ok_or_else(|| {
            temporarily_unavailable("Agent Origin has no registered controller gate channel")
        })?;
    let input = ControllerAccountGateIssuanceInput {
        request_id: request_id.clone(),
        principal_id: principal.clone(),
        agent_authority_id: state.service_core_id(),
    };
    let body = arkret_canonical::canonical_json_bytes(&input).map_err(temporarily_unavailable)?;
    let (url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        channel.controller_gate_url(),
        "registered controller gate issuance",
        state.config().development_mode,
        std::time::Duration::from_secs(10),
    )
    .map_err(|_| temporarily_unavailable("controller gate egress is unavailable"))?;
    // The client is pinned and redirect-disabled by the common egress helper.
    let mut response = client
        .post(url)
        .bearer_auth(channel.credential())
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| temporarily_unavailable("controller gate response is unavailable"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(temporarily_unavailable(
            "controller gate issuance was refused",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| temporarily_unavailable("controller gate response is unavailable"))?
    {
        if bytes.len().saturating_add(chunk.len())
            > arkret_models_identity::AGENT_AUTHORITY_EVIDENCE_MAX_CANONICAL_BYTES
        {
            return Err(temporarily_unavailable(
                "controller gate response exceeds formal carrier bound",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let outcome: ControllerAccountGateAttestationIssueResponseBody = serde_json::from_slice(&bytes)
        .map_err(|_| {
            temporarily_unavailable("controller gate outcome is not closed typed material")
        })?;
    let gate = outcome.controller_account_gate_attestation;
    gate.validate().map_err(wire_refusal)?;
    if outcome.request_id != request_id
        || gate.principal_id != *principal
        || gate.authority_id != state.service_core_id()
        || !gate.is_valid_at(crate::wire::now())
    {
        return Err(wire_refusal(arkret_wire::WireError::ProtocolCode {
            code: ErrorCode::SignatureInvalid,
            message: "controller gate response differs from registered request".into(),
        }));
    }
    // Signature, actual assertion method and observation history are verified
    // by the full Agent verifier, not inferred from HTTP success or this shape.
    Ok(gate)
}

/// Assemble, independently verify, then retain a full Origin Agent sibling.
/// The default storage port refuses until the same-cut PG assembler exists.
pub(crate) async fn fresh_producer_agent_evidence(
    state: &AppState,
    event: &Event,
) -> ServiceResult<Option<arkret_models_identity::AgentProducerEvidence>> {
    if event
        .account_device_producer()
        .map_err(wire_refusal)?
        .is_some()
        || event.actual_signer().as_account_id().is_none()
    {
        return Ok(None);
    }
    let account = event
        .actual_signer()
        .as_account_id()
        .expect("checked above");
    if account.station_id != state.service_core_id() {
        return Err(wire_refusal(arkret_wire::WireError::ProtocolCode {
            code: ErrorCode::SignatureInvalid,
            message: "Agent Origin differs from producer Account Station".into(),
        }));
    }
    use arkret_models_identity::agent_signer_evidence::AgentDetachedJws;
    use arkret_models_identity::{
        AgentAuthorityStateAttestation, AgentAuthorityStateEvidence, AgentProducerEvidence,
    };
    let at = crate::wire::now();
    let original = state
        .authority_commits()
        .prepare_agent_origin_state(event, at)
        .await?;
    original.validate_binding(account).map_err(wire_refusal)?;
    let request_id = state
        .authority_commits()
        .agent_origin_controller_gate_request(event, &original)
        .await?;
    let gate = request_origin_controller_gate(
        state,
        &original.authorization.controller_principal_id,
        request_id,
    )
    .await?;
    let issued_at = crate::wire::now();
    let state_digest = original.digest().map_err(wire_refusal)?;
    let mut attestation = AgentAuthorityStateAttestation {
        authority_id: state.service_core_id(),
        verification_method: state
            .service_verification_method("station-signing")
            .map_err(|_| temporarily_unavailable("Agent state issuer method is unavailable"))?,
        state_digest: state_digest.clone(),
        issued_at,
        expires_at: issued_at + jiff::SignedDuration::from_secs(300),
        proof: AgentDetachedJws {
            jws: arkret_wire::NonEmptyString::new("pending").map_err(temporarily_unavailable)?,
        },
    };
    attestation.proof.jws = arkret_wire::NonEmptyString::new(
        arkret_signatures::sign_ed25519_detached_jws(
            state.station_signing_key().as_ref(),
            &attestation.signing_bytes().map_err(wire_refusal)?,
        )
        .map_err(|_| temporarily_unavailable("Agent state signing failed"))?,
    )
    .map_err(temporarily_unavailable)?;
    let jwk =
        arkret_signatures::jwk::JsonWebKey::ed25519(original.authorization.public_key.key.clone());
    let signer = arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
        original.agent_id.clone(),original.authorization.verification_method.clone(),
        serde_json::from_value(serde_json::to_value(jwk).map_err(temporarily_unavailable)?)
            .map_err(temporarily_unavailable)?,
        original.authorization.accepted_commit_id.clone(),original.authorization.accepted_at,
    ).map_err(wire_refusal)?;
    let resolution =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await
            .map_err(|_| temporarily_unavailable("Agent current issuer history is unavailable"))?;
    let controller = arkret_wire::AccountId::new(
        original.authorization.controller_principal_id.clone(),
        state.service_core_id(),
    );
    let entry = state
        .endpoint_authority()
        .endpoint_auth_bundle(
            &controller,
            &original.key_authorization_event.event_id,
            crate::wire::now(),
        )
        .await?;
    let evidence = AgentProducerEvidence {
        endpoint_bundle_id: entry.endpoint_bundle_id.clone(),
        authenticated_signer_evidence: signer,
        agent_authority_state_evidence: AgentAuthorityStateEvidence {
            schema: arkret_wire::NonEmptyString::new(
                arkret_wire::SchemaId::AGENT_AUTHORITY_STATE_EVIDENCE_V1,
            )
            .map_err(temporarily_unavailable)?,
            state: Some(original),
            state_digest,
            attestation,
        },
        controller_account_gate_attestation: gate,
        authority_resolution: resolution,
    };
    let verified = arkret_identity::agent_authority_evidence::verify_forwarded_agent_producer(
        event,
        &evidence,
        &state.service_core_id(),
        crate::wire::now(),
        None,
    )
    .map_err(|error| {
        ServiceError::protocol(
            error.error_code().unwrap_or(ErrorCode::SignatureInvalid),
            error,
        )
    })?;
    state
        .authority_commits()
        .retain_agent_forward_evidence_at_same_cut(event, verified.evidence(), crate::wire::now())
        .await?;
    Ok(Some(verified.evidence().clone()))
}

/// A: forward one self-submitted Event to its current governance Station and
/// relay that Station's outcome.
#[cfg(feature = "test-support")]
pub(crate) async fn forward_self_event(
    state: &AppState,
    governance: &DidCoreId,
    submission: EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    crate::boxed_future(|| forward_self_event_inner(state, governance, submission, None)).await
}

pub(crate) async fn forward_self_event_with_session(
    state: &AppState,
    governance: &DidCoreId,
    submission: EventAdmissionSubmission,
    session: &coland_services::identity::SessionIdentityState,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    crate::boxed_future(|| forward_self_event_inner(state, governance, submission, Some(session)))
        .await
}

async fn require_federated_scope(state: &AppState, event: &Event) -> ServiceResult<()> {
    if event.is_sidecar_genesis()
        || state
            .authority_commits()
            .sidecar_private_realm_id(&event.scope_ref)
            .await?
            .is_some()
    {
        return Err(ServiceError::Conflict(
            "capability_denied: private Sidecar material requires the owning Station".into(),
        ));
    }
    Ok(())
}

async fn require_live_forward(
    state: &AppState,
    event: &arkret_wire::Event,
    own_context: Option<(&coland_services::identity::SessionIdentityState, &DidCoreId)>,
) -> ServiceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    require_federated_scope(state, event).await?;
    super::authority_self_event_unit::require_governance_change_eligibility(state, event).await?;
    state
        .authority_commits()
        .require_held_replica_write_lifecycle(event)
        .await?;
    // First joins acquire authority through their own
    // registered admission. They never reuse a departed replica's old basis.
    if super::committed_replication::hosted_member_join_event(state, event)
        .is_some_and(|member| event.actor_id.as_account_id() == Some(&member))
    {
        return Ok(());
    }
    let stream = event.stream_ref().map_err(wire_refusal)?;
    if state
        .authority_commits()
        .is_stream_quarantined(&stream)
        .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: stream is frozen due to persisted federation equivocation evidence",
            coland_storage::ConflictCode::ForkQuarantine
        )));
    }
    let parent = arkret_wire::StreamRef::Realm {
        realm_id: event_realm_id.clone(),
    };
    if stream != parent
        && state
            .authority_commits()
            .is_stream_quarantined(&parent)
            .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: stream is frozen due to persisted federation equivocation evidence",
            coland_storage::ConflictCode::ForkQuarantine
        )));
    }
    for checked in std::iter::once(&parent).chain((stream != parent).then_some(&stream)) {
        if state
            .authority_commits()
            .replica_stream_has_hosted_member(checked, &state.service_core_id())
            .await?
            == Some(false)
        {
            if let Some((session, governor)) = own_context
                && own_membership::action(event, session).is_some()
            {
                let located = crate::routing::realm_join::resolve_verified_authority_of_service(
                    state,
                    &event_realm_id,
                    governor,
                )
                .await
                .map_err(|error| temporarily_unavailable(error.message))?;
                if matches!(
                    arkret_wire::GenesisGovernance::from_genesis(&located.bundle.genesis_event)
                        .map_err(wire_refusal)?,
                    arkret_wire::GenesisGovernance::Collaboration
                ) {
                    // This is a request to G, not a write based on the old replica.
                    continue;
                }
            }
            return Err(ServiceError::protocol(
                ErrorCode::FailedPrecondition,
                "held stream has no live hosted-member authority",
            ));
        }
    }
    Ok(())
}

/// Freeze root custody sources before computing any producer body evidence.
async fn content_backup_public_evidence(
    state: &AppState,
    destination: &DidCoreId,
    event: &Event,
) -> ServiceResult<Option<coland_storage::ContentBackupSourcePublicEvidence>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    use arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody;
    if state
        .mls_groups()
        .current(&event.scope_ref)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    let missing = || temporarily_unavailable("content source public MLS evidence is unavailable");
    let group = state
        .mls_groups()
        .held_current_value(&event.scope_ref)
        .await?
        // Known groups lacking a verified cut return an error above. An
        // absent group cannot authorize ciphertext, even before forwarding.
        .ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::FailedPrecondition,
                "ciphertext requires an accepted MLS group",
            )
        })?;
    let original = state
        .event_queries()
        .canonical_event(group.current_mls_commit_event_ref.as_str())
        .await?
        .ok_or_else(missing)?;
    let invalid = |error: serde_json::Error| ServiceError::SchemaViolation(error.to_string());
    let original: Event = serde_json::from_value(original.envelope).map_err(invalid)?;
    let value = serde_json::to_value(&original.payload).map_err(invalid)?;
    let (group_info_ref, ratchet_tree_ref) = match original.kind {
        arkret_wire::EventKind::MlsGenesis => {
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(value).map_err(invalid)?;
            (payload.group_info_ref, payload.ratchet_tree_ref)
        }
        arkret_wire::EventKind::MlsCommit => {
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(value).map_err(invalid)?;
            (
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Err(missing()),
    };
    let request = MlsMemberGroupStateMaterialReadRequestBody {
        effective_scope: event.scope_ref.clone(),
        epoch: group.epoch,
        group_state_event_id: group.current_mls_commit_event_ref.clone(),
        caller_actor_id: event.actual_signer().clone(),
        target_commit_event_ref: group.current_mls_commit_event_ref.clone(),
        target_epoch: group.epoch,
        group_info_ref,
        ratchet_tree_ref,
        max_response_bytes: None,
    };
    let material = crate::routing::mls::read_member_group_state_material(state, &request)
        .await
        .map_err(|error| temporarily_unavailable(error.message))?;
    let located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &event_realm_id,
        destination,
    )
    .await
    .map_err(|error| temporarily_unavailable(error.message))?;
    Ok(Some(coland_storage::ContentBackupSourcePublicEvidence {
        expected_authority: located.current_authority(),
        group,
        realm_declaration: located.bundle.genesis_event,
        request,
        material,
    }))
}

pub(crate) async fn content_backup_sources(
    state: &AppState,
    destination: &DidCoreId,
    events: &[&Event],
    service_resolutions: &mut Vec<arkret_models_identity::AuthenticatedServiceResolution>,
) -> ServiceResult<Option<Vec<arkret_models_kernel::content_history::ContentBackupSource>>> {
    use ed25519_dalek::Signer as _;
    if events.is_empty() || events.len() > 2 {
        return Err(ServiceError::SchemaViolation(
            "content sources require one original or an audit pair".into(),
        ));
    }
    let mut sources = Vec::new();
    for event in events {
        if !needs_content_source(event)? {
            continue;
        }
        let method = state
            .service_verification_method("station-signing")
            .map_err(ServiceError::internal)?;
        let public_evidence = content_backup_public_evidence(state, destination, event).await?;
        let draft = state
            .authority_commits()
            .prepare_content_backup_source(
                event,
                &state.service_core_id(),
                destination,
                &method,
                public_evidence.as_ref(),
            )
            .await?;
        let bytes = draft.signing_payload_bytes().map_err(wire_refusal)?;
        let signature = arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(method.as_str())
                .map_err(temporarily_unavailable)?,
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                state.station_signing_key().as_ref().sign(&bytes).to_bytes(),
            ))
            .map_err(temporarily_unavailable)?,
        };
        if service_resolutions.is_empty() {
            service_resolutions.push(crate::routing::system::service_resolution::current_authenticated_service_resolution(state).await.map_err(|e|temporarily_unavailable(e.message))?);
        }
        let source = arkret_models_kernel::content_history::ContentBackupSource {
            attestation: draft.into_attestation(signature).map_err(wire_refusal)?,
            service_resolution_index: 0,
        };
        arkret_identity::content_backup_source::verify_content_backup_source_signature(
            &source,
            service_resolutions,
        )
        .map_err(wire_refusal)?;
        source
            .attestation
            .validate_at(crate::wire::now())
            .map_err(wire_refusal)?;
        sources.push(source);
    }
    Ok((!sources.is_empty()).then_some(sources))
}

async fn accept_escrow(
    state: &AppState,
    submission: &EventAdmissionSubmission,
    history: &arkret_models_identity::AuthenticatedServiceResolution,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let commit = state
        .authority_commits()
        .accept_join_escrow(submission, history, &state.service_core_id())
        .await?;
    Ok(AuthoritySubmitResponseBody::Accepted {
        status: arkret_wire::AuthorityCommitStatus::Duplicate,
        commit,
    })
}

pub(super) async fn escrow_from_holder(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    submission: EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &submission.event;
    let _guard = super::verify_self_event_producer(state, session, event).await?;
    escrow_with_claim(state, Some(session), submission).await
}

impl AppState {
    /// Private operator import has no caller session. Require the local claim,
    /// the signed author original and the same independent G checks as a relay.
    pub async fn import_join_escrow(
        &self,
        submission: EventAdmissionSubmission,
    ) -> ServiceResult<arkret_wire::StreamCommit> {
        submission.validate().map_err(wire_refusal)?;
        match Box::pin(escrow_with_claim(self, None, submission)).await? {
            AuthoritySubmitResponseBody::Accepted { commit, .. } => Ok(commit),
            _ => Err(ServiceError::Conflict(
                "escrow has no accepted membership".into(),
            )),
        }
    }
}

async fn escrow_with_claim(
    state: &AppState,
    session: Option<&coland_services::identity::SessionIdentityState>,
    submission: EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &submission.event;
    let claim = submission
        .post_join_claim_attestation
        .as_deref()
        .ok_or_else(|| ServiceError::SchemaViolation("missing post-join claim".into()))?;
    if claim.source_station_id != state.service_core_id()
        || submission.mls_join_timeout_compensation.is_none()
    {
        return Err(ServiceError::protocol(
            ErrorCode::CapabilityDenied,
            "wrong private escrow origin",
        ));
    }
    let source = state
        .mls_admission()
        .claim_source_for_add(&claim.claim_id)
        .await?
        .filter(|source| &source.claim_attestation == claim)
        .ok_or_else(|| {
            ServiceError::Conflict("claim_required: missing original post-join claim".into())
        })?;
    let realm = event.require_realm_id().map_err(wire_refusal)?;
    if let Some(governance) = super::authority_port::remote_governance(state, &realm).await? {
        require_federated_scope(state, event).await?;
        let comp = submission
            .mls_join_timeout_compensation
            .as_deref()
            .ok_or_else(|| ServiceError::SchemaViolation("missing compensation".into()))?;
        // The original author may be offline at C. H attests its own
        // allocation, never fresh producer evidence on behalf of C.
        let forward = PeerAuthorityForwardEventRequestBody {
            branch:
                arkret_models_kernel::authority_commit::AuthorityForwardBranch::AuthorityForward,
            event_submission: submission.clone(),
            session_anchor_at: session
                .and_then(|s| s.session_grant.as_ref())
                .map(|g| g.session_anchor_at),
            claim_issuer_resolution: Some(Box::new(source.claim_issuer_resolution)),
            service_resolutions: Vec::new(),
            endpoint_auth_bundles: Vec::new(),
            mls_group_state_material: None,
            producer_device_evidence: None,
            producer_agent_evidence: None,
            successor_device_evidence: None,
            content_backup_sources: None,
        };
        forward.validate().map_err(wire_refusal)?;
        let request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(forward);
        let (body, key) = forward_http_body(&request)?;
        let response = crate::routing::federation::outbox::submit_authority_forward_with_key(
            state,
            governance.as_str(),
            &body,
            key,
        )
        .await
        .map_err(temporarily_unavailable)?;
        let outcome = relay_mls_approval_result(state, &request, response).await?;
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
            if commit.commit_id != comp.join_commit_id {
                return Err(ServiceError::Conflict(
                    "escrow returned another membership Commit".into(),
                ));
            }
            verify_forwarded_acknowledgement(state, &governance, &submission.event, commit).await?;
        }
        return Ok(outcome);
    }
    accept_escrow(state, &submission, &source.claim_issuer_resolution).await
}

async fn forward_self_event_inner(
    state: &AppState,
    governance: &DidCoreId,
    submission: EventAdmissionSubmission,
    session: Option<&coland_services::identity::SessionIdentityState>,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    require_live_forward(
        state,
        &submission.event,
        session.map(|caller| (caller, governance)),
    )
    .await?;
    // Device admission and Genesis material are preflight gates.  In
    // particular, a revoked/pending/fenced producer must leave no queued
    // Event behind at the forwarding Station.
    let mut inner = submission.clone();
    let material = inner.mls_group_state_material.take();
    if let Some(material) = &material {
        verify_mls_public_material(&submission.event, material)?;
    }
    let mut service_resolutions = Vec::new();
    let mut request = PeerAuthorityForwardEventRequestBody {
        session_anchor_at: session
            .and_then(|s| s.session_grant.as_ref())
            .map(|g| g.session_anchor_at),
        claim_issuer_resolution: None,
        endpoint_auth_bundles: Vec::new(),
        branch: arkret_models_kernel::authority_commit::AuthorityForwardBranch::AuthorityForward,
        event_submission: inner,
        mls_group_state_material: material,
        content_backup_sources: content_backup_sources(
            state,
            governance,
            &[&submission.event],
            &mut service_resolutions,
        )
        .await?,
        service_resolutions,
        producer_device_evidence: None,
        producer_agent_evidence: None,
        successor_device_evidence: if submission.event.kind
            == arkret_wire::EventKind::RealmOwnerTransfer
        {
            Some(
                owner_transfer::acquire(state, &submission.event)
                    .await?
                    .evidence()
                    .clone(),
            )
        } else {
            None
        },
    };
    request.producer_agent_evidence =
        fresh_producer_agent_evidence(state, &submission.event).await?;
    let mut request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request);
    fresh_device_request(state, governance, &mut request).await?;
    if let Some(caller) = session {
        validate_recovery_caller(state, caller, &submission.event).await?;
    }
    require_live_forward(
        state,
        &submission.event,
        session.map(|caller| (caller, governance)),
    )
    .await?;
    let session = session.ok_or_else(|| {
        ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "forward transport requires the authenticated request context",
        )
    })?;
    // Retain the producer's exact signed Event before any forwarding attempt.
    // A transport failure leaves this row queued for an exact replay or a
    // later committed replica; neither path makes it visible as accepted.

    state
        .authority_commits()
        .retain_forwarded_submission(
            &submission.event,
            &SelfAuthoritySubmitRequestBody::Event(submission.clone()),
            crate::wire::now(),
        )
        .await?;
    send_forward(state, governance, request, session).await
}

async fn forward_claim_sources(
    state: &AppState,
    governance: &DidCoreId,
    submission: &MlsCommitSubmission,
) -> ServiceResult<Option<Vec<arkret_models_kernel::authority_commit::MlsAddClaimSource>>> {
    let mut sources = Vec::new();
    for welcome in &submission.welcomes {
        let recipient = crate::routing::actor_delivery_station(state, &welcome.recipient_actor_id)
            .await
            .map_err(|error| temporarily_unavailable(error.message))?;
        if &recipient == governance {
            continue;
        }
        let source = state
            .mls_admission()
            .claim_source_for_add(&welcome.keypackage_claim_ref)
            .await?
            .ok_or_else(|| {
                ServiceError::protocol(
                    ErrorCode::FailedPrecondition,
                    "the requester has no frozen source for this Welcome",
                )
            })?;
        let proof = &source.claim_attestation;
        if proof.actor_id != welcome.recipient_actor_id
            || proof.endpoint != welcome.recipient_endpoint
            || proof.requester_actor_id != submission.commit_event.actor_id
            || proof.intended_scope != submission.commit_event.scope_ref
            || proof.source_station_id != state.service_core_id()
        {
            return Err(ServiceError::protocol(
                ErrorCode::FailedPrecondition,
                "the original claim does not bind this Welcome",
            ));
        }
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            proof,
            &recipient,
            &source.claim_issuer_resolution,
        )
        .map_err(|e| ServiceError::protocol(ErrorCode::SignatureInvalid, e))?;
        sources.push(source);
    }
    Ok((!sources.is_empty()).then_some(sources))
}

/// A: forward one self-submitted MLS Commit; the Commit Event's producer
/// decides the evidence exactly as for an ordinary Event.
pub(super) async fn forward_self_mls(
    state: &AppState,
    governance: &DidCoreId,
    submission: MlsCommitSubmission,
    session: &coland_services::identity::SessionIdentityState,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    require_live_forward(state, &submission.commit_event, None).await?;
    // Match ordinary forwarding: the live device gate precedes every durable
    // forwarding effect, including the local queued Event.
    let public = submission.mls_group_state_material.clone().ok_or_else(|| {
        ServiceError::SchemaViolation("MLS Commit requires exact public material".into())
    })?;
    let payload = submission
        .commit_event
        .as_mls_commit()
        .map_err(wire_refusal)?;
    let source = if let Some(recovery) = payload.recovery_binding() {
        // Holding the previous winner is not proof that its authorization
        // projection has advanced. Re-establish this reader's signed cut.
        let base = state
            .authority_commits()
            .committed_event(&recovery.base_group_state_ref)
            .await?
            .ok_or_else(|| temporarily_unavailable("recovery base original not yet replicated"))?;
        let account = submission
            .commit_event
            .actor_id
            .as_account_id()
            .ok_or_else(|| {
                ServiceError::SchemaViolation("expected recovery Account producer".into())
            })?;
        if base.event.scope_ref != submission.commit_event.scope_ref
            || base
                .event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                != submission
                    .commit_event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
        {
            return Err(ServiceError::SchemaViolation(
                "recovery base is outside the requested group".into(),
            ));
        }
        crate::boxed_future(|| {
            super::replica_anchor::refresh_current_baseline(state, &base.commit, Some(account))
        })
        .await
        .map_err(temporarily_unavailable)?;
        recovery::verify_inline_transition(state, governance, &base.event, &submission, &public)
            .await?;
        let candidate = super::authority_mls_unit::local_recovery_source(
            state,
            &submission.commit_event,
            recovery,
        )
        .await?;
        Some(
            state
                .device_credentials()
                .freeze_human_recovery_forward(&submission, &public, &candidate)
                .await?,
        )
    } else {
        verify_mls_public_material(&submission.commit_event, &public)?;
        None
    };
    let mut service_resolutions = Vec::new();
    let mut request = PeerAuthorityForwardMlsRequestBody {
        session_anchor_at: session.session_grant.as_ref().map(|g| g.session_anchor_at),
        endpoint_auth_bundles: Vec::new(),
        branch: arkret_models_kernel::authority_commit::AuthorityForwardBranch::AuthorityForward,
        mls_submission: submission.clone().for_origin_forward(source),
        mls_group_state_material: public,
        mls_add_claim_sources: forward_claim_sources(state, governance, &submission).await?,
        content_backup_sources: content_backup_sources(
            state,
            governance,
            &[&submission.commit_event],
            &mut service_resolutions,
        )
        .await?,
        service_resolutions,
        producer_device_evidence: None,
        producer_agent_evidence: None,
    };
    request.producer_agent_evidence =
        fresh_producer_agent_evidence(state, &submission.commit_event).await?;
    let mut request = PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request);
    fresh_device_request(state, governance, &mut request).await?;
    require_live_forward(state, &submission.commit_event, None).await?;

    state
        .authority_commits()
        .retain_forwarded_submission(
            &submission.commit_event,
            &SelfAuthoritySubmitRequestBody::MlsCommit(submission.clone()),
            crate::wire::now(),
        )
        .await?;
    send_forward(state, governance, request, session).await
}

/// Recover an exact frozen remote submission before today's producer admission.
/// The HTTP boundary still authenticates the full Account and standard holder.
pub(crate) async fn recover_forwarded_original(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    submission: &SelfAuthoritySubmitRequestBody,
) -> ServiceResult<Option<AuthoritySubmitResponseBody>> {
    let event = match submission {
        SelfAuthoritySubmitRequestBody::Event(value) => &value.event,
        SelfAuthoritySubmitRequestBody::MlsCommit(value) => &value.commit_event,
        _ => return Ok(None),
    };
    super::authority_self_event_unit::validate_replay_event_identity(event)?;
    let commits = state.authority_commits();
    let Some(queued) = commits.queued_event(&event.event_id).await? else {
        return Ok(None);
    };
    // New local submissions never need the forwarding recovery state machine.
    // Construct it in its own frame only when a stored attempt exists.
    let Some(attempt) = queued.forward_attempt.as_ref() else {
        if matches!(submission, SelfAuthoritySubmitRequestBody::MlsCommit(_)) {
            return Ok(None);
        }
        validate_recovery_caller(state, session, event).await?;
        let outcome = super::authority_self_event_unit::exact_replay(state, event).await?;
        if outcome.is_some()
            && let SelfAuthoritySubmitRequestBody::Event(inner) = submission
        {
            verify_genesis_replay(event, inner.mls_group_state_material.as_ref())?;
        }
        return Ok(outcome);
    };
    require_federated_scope(state, event).await?;
    let Some(original) = attempt.original_submission.as_ref() else {
        return Ok(None);
    };
    if let (
        SelfAuthoritySubmitRequestBody::MlsCommit(active),
        SelfAuthoritySubmitRequestBody::MlsCommit(next),
    ) = (original, submission)
    {
        validate_recovery_caller(state, session, event).await?;
        if let Some(saved) = commits
            .forwarded_mls_approval_shortfall(event, &next.idempotency_key)
            .await?
        {
            if saved.original != *next {
                return Err(ServiceError::Conflict(
                    "duplicate_conflict: changed MLS approval attempt".into(),
                ));
            }
            return Err(ServiceError::MlsApprovalShortfall(Box::new(saved.problem)));
        }
        if active != next
            && queued.event == *event
            && attempt.terminal_outcome.is_none()
            && next.idempotency_key != active.idempotency_key
            && next.approval_signatures.is_some()
            && let Some(saved) = commits
                .forwarded_mls_approval_shortfall(event, &active.idempotency_key)
                .await?
        {
            return crate::boxed_future(|| {
                forward_approval_supplement(state, session, active, next, saved)
            })
            .await
            .map(Some);
        }
    }
    if original != submission || queued.event != *event {
        return Err(ServiceError::Conflict(
            "duplicate_conflict: forwarding recovery differs from its complete original".into(),
        ));
    }
    crate::boxed_future(|| recover_matching_attempt(state, session, submission, event, attempt))
        .await
}

async fn forward_approval_supplement(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    active: &MlsCommitSubmission,
    next: &MlsCommitSubmission,
    saved: coland_storage::ForwardMlsApprovalShortfall,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    use arkret_models_kernel::authority_commit::mls_approval_comparison_digest;
    if saved.original != *active
        || mls_approval_comparison_digest(active).map_err(wire_refusal)?
            != mls_approval_comparison_digest(next).map_err(wire_refusal)?
    {
        return Err(ServiceError::Conflict(
            "duplicate_conflict: MLS supplement changed its frozen candidate".into(),
        ));
    }
    let event = &next.commit_event;
    require_live_forward(state, event, None).await?;
    super::authority_producer_validation::verify_self_event_producer_key(state, session, event)
        .await?;
    let authority = state
        .authority_commits()
        .current_authority(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| temporarily_unavailable("MLS supplement has no current governing tenure"))?;
    let mut forward = saved.forward;
    forward.mls_submission.idempotency_key = next.idempotency_key;
    forward
        .mls_submission
        .approval_signatures
        .clone_from(&next.approval_signatures);
    forward.producer_device_evidence = None;
    forward.producer_agent_evidence = fresh_producer_agent_evidence(state, event).await?;
    let mut carrier = PeerAuthoritySubmitRequestBody::AuthorityForwardMls(forward);
    fresh_device_request(state, &authority.service_id, &mut carrier).await?;
    let PeerAuthoritySubmitRequestBody::AuthorityForwardMls(forward) = &carrier else {
        unreachable!()
    };
    state
        .authority_commits()
        .advance_forwarded_mls_supplement(&active.idempotency_key, forward, crate::wire::now())
        .await?;
    send_forward(state, &authority.service_id, carrier, session).await
}

async fn recover_matching_attempt(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    submission: &SelfAuthoritySubmitRequestBody,
    event: &Event,
    attempt: &coland_storage::ForwardAttemptRecord,
) -> ServiceResult<Option<AuthoritySubmitResponseBody>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    validate_recovery_caller(state, session, event).await?;
    if matches!(submission, SelfAuthoritySubmitRequestBody::MlsCommit(_)) {
        if let Some(outcome) = attempt.terminal_outcome.as_ref() {
            validate_frozen_mls_outcome(submission, outcome)?;
            return Ok(Some(outcome.clone()));
        }
        let Some(request) = attempt.peer_request.as_deref() else {
            return Ok(None);
        };
        return crate::boxed_future(|| {
            recover_pending_mls_forward(state, session, submission, request)
        })
        .await
        .map(Some);
    }
    super::authority_self_event_unit::require_governance_change_eligibility(state, event).await?;
    let commits = state.authority_commits();
    let authority = commits
        .current_authority(&event_realm_id)
        .await?
        .ok_or_else(|| {
            temporarily_unavailable("forward recovery has no current governing tenure")
        })?;
    let governance = authority.service_id;
    let mut located = if let Some(commit) = attempt.accepted_commit() {
        verify_forwarded_acknowledgement(state, &governance, event, commit).await?
    } else {
        crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &event_realm_id,
            &governance,
        )
        .await
        .map_err(|e| temporarily_unavailable(e.message))?
    };
    validate_recovery_caller(state, session, event).await?;

    if let Some(request) = attempt.peer_request.as_deref()
        && own_membership::action(event, session).is_some()
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&located.bundle.genesis_event)
                .map_err(wire_refusal)?,
            arkret_wire::GenesisGovernance::Collaboration
        )
    {
        if let Some(commit) = attempt.accepted_commit() {
            if own_membership::confirm(state, session, request, commit, &located).await? {
                return Ok(attempt.terminal_outcome.clone());
            }
        } else {
            // Re-admit the same frozen business request with fresh device evidence.
            return Ok(None);
        }
    }

    if attempt.accepted_commit().is_none() {
        let stream = event.stream_ref().map_err(wire_refusal)?;
        if commits.replica_anchor_for_stream(&stream).await?.is_none() {
            // A queued first join has no accepted result to recover. Continue
            // through current admission and exact forwarding; the replica
            // recovery helper must still require an Accepted opening join.
            return Ok(None);
        }
    }
    let original_commit = crate::boxed_future(|| {
        super::replica_anchor::ensure_forwarded_target(
            state,
            &governance,
            event,
            attempt.accepted_commit(),
            &mut located,
            session,
        )
    })
    .await
    .map_err(temporarily_unavailable)?;
    validate_recovery_caller(state, session, event).await?;
    match original_commit {
        Some(commit) => Ok(Some(AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Duplicate,
            commit,
        })),
        None if attempt.accepted_commit().is_none() => Ok(None),
        None => Err(temporarily_unavailable(
            "accepted forward original remains unavailable",
        )),
    }
}

fn validate_frozen_mls_outcome(
    submission: &SelfAuthoritySubmitRequestBody,
    outcome: &AuthoritySubmitResponseBody,
) -> ServiceResult<()> {
    let SelfAuthoritySubmitRequestBody::MlsCommit(submission) = submission else {
        return Err(ServiceError::internal(
            "MLS recovery requires its complete original",
        ));
    };
    outcome
        .validate_for_request(&arkret_wire::AuthoritySubmitRequestBody::MlsCommit(
            submission.clone(),
        ))
        .map_err(wire_refusal)
}

fn is_original_result_miss(status: u16, error: &ServiceError) -> bool {
    status == 404 && matches!(error, ServiceError::NotFound(_))
}

async fn recover_pending_mls_forward(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    submission: &SelfAuthoritySubmitRequestBody,
    request: &PeerAuthoritySubmitRequestBody,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let PeerAuthoritySubmitRequestBody::AuthorityForwardMls(forward) = request else {
        return Err(ServiceError::Conflict(
            "duplicate_conflict: frozen MLS peer branch differs".into(),
        ));
    };
    request.validate().map_err(wire_refusal)?;
    let original = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
        mls_group_state_material: Some(forward.mls_group_state_material.clone()),
        commit_event: forward.mls_submission.commit_event.clone(),
        welcomes: forward.mls_submission.welcomes.clone(),
        idempotency_key: forward.mls_submission.idempotency_key,
        approval_signatures: forward.mls_submission.approval_signatures.clone(),
        recovery_source: None,
    });
    if &original != submission {
        return Err(ServiceError::Conflict(
            "duplicate_conflict: frozen peer body differs from the complete MLS original".into(),
        ));
    }
    let event = &forward.mls_submission.commit_event;
    validate_recovery_caller(state, session, event).await?;
    let authority = state
        .authority_commits()
        .current_authority(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| temporarily_unavailable("MLS recovery has no current governing tenure"))?;
    if forward.mls_submission.recovery_source.is_some() {
        let mut located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            &authority.service_id,
        )
        .await
        .map_err(|e| temporarily_unavailable(e.message))?;
        if let Some(commit) = super::replica_anchor::ensure_forwarded_target(
            state,
            &authority.service_id,
            event,
            None,
            &mut located,
            session,
        )
        .await
        .map_err(temporarily_unavailable)?
        {
            let outcome = AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            };
            validate_frozen_mls_outcome(submission, &outcome)?;
            state
                .authority_commits()
                .retain_forwarded_outcome(event, &outcome, crate::wire::now())
                .await?;
            return Ok(outcome);
        }
        let _ = super::authority_producer_validation::verify_self_event_producer_key(
            state, session, event,
        )
        .await?;
        let mut fresh = forward.clone();
        fresh.producer_device_evidence = None;
        let mut fresh = PeerAuthoritySubmitRequestBody::AuthorityForwardMls(fresh);
        fresh_device_request(state, &authority.service_id, &mut fresh).await?;
        return send_forward(state, &authority.service_id, fresh, session).await;
    }
    // An old still-valid proof may predate a revocation already known to H.
    // Omission of both dynamic proofs makes this request incapable of first
    // admission at G. The complete producer Event/material/unit is unchanged.
    let mut probe = forward.clone();
    probe.producer_device_evidence = None;
    probe.producer_agent_evidence = None;
    // Service resolution entries are indexed by first use. Backup sources
    // occupy the prefix; the dynamic Device proof can own a trailing row.
    // Dropping the proof also removes that now-unused lookup material while
    // retaining every frozen backup resolution and original certificate.
    let backup_resolution_count = probe
        .content_backup_sources
        .iter()
        .flatten()
        .map(|source| source.service_resolution_index as usize + 1)
        .max()
        .unwrap_or(0);
    probe.service_resolutions.truncate(backup_resolution_count);
    probe.validate_replay_shape().map_err(wire_refusal)?;
    if !probe.is_original_result_probe() {
        return Err(ServiceError::SchemaViolation(
            "ordinary MLS result recovery requires its actual Account producer".into(),
        ));
    }
    let probe = PeerAuthoritySubmitRequestBody::AuthorityForwardMls(probe);
    let (body, key) = forward_http_body(&probe)?;
    let response = crate::routing::federation::outbox::submit_authority_forward_with_key(
        state,
        authority.service_id.as_str(),
        &body,
        key,
    )
    .await
    .map_err(temporarily_unavailable)?;
    let response_status = response.status;
    let outcome = match relay_mls_approval_result(state, &probe, response).await {
        Ok(outcome) => outcome,
        Err(error) if is_original_result_miss(response_status, &error) => {
            // This is a new admission attempt after a conclusive result miss,
            // so retain the exact original Self producer/session-key rules.
            let _ = super::authority_producer_validation::verify_self_event_producer_key(
                state, session, event,
            )
            .await?;
            require_live_forward(state, event, None).await?;
            let mut fresh = forward.clone();
            fresh.producer_agent_evidence = fresh_producer_agent_evidence(state, event).await?;
            fresh.producer_device_evidence = None;
            let mut fresh = PeerAuthoritySubmitRequestBody::AuthorityForwardMls(fresh);
            fresh_device_request(state, &authority.service_id, &mut fresh).await?;
            return send_forward(state, &authority.service_id, fresh, session).await;
        }
        Err(error) => return Err(error),
    };
    validate_frozen_mls_outcome(submission, &outcome)?;
    if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
        verify_forwarded_acknowledgement(state, &authority.service_id, event, commit).await?;
    }
    state
        .authority_commits()
        .retain_forwarded_outcome(event, &outcome, crate::wire::now())
        .await?;
    validate_recovery_caller(state, session, event).await?;
    // This original authority result does not establish H replica-readiness.
    Ok(outcome)
}

pub(super) async fn validate_recovery_caller(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    event: &Event,
) -> ServiceResult<()> {
    use arkret_models_identity::session_credential::{
        SessionGrantCredentialClass, SessionGrantHolderBinding,
    };
    if session.expires_at <= crate::wire::now() {
        return Err(ServiceError::protocol(
            ErrorCode::AuthExpired,
            "the original forwarding session has expired",
        ));
    }
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(|e| ServiceError::protocol(ErrorCode::Unauthenticated, e.message))?;
    let account = actor.as_account_id().ok_or_else(|| {
        ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "recovery requires a full Account",
        )
    })?;
    let grant = session.session_grant.as_ref().ok_or_else(|| {
        ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "recovery requires a standard grant",
        )
    })?;
    // Recovery authenticates the original actual producer. Attributed Agent
    // commands retain the controller author in their immutable Event bytes;
    // they must not be mistaken for a different caller on exact retry.
    let delegated_agent = session.agent_session().is_some()
        && event.executed_by.as_ref() == Some(&actor)
        && event.actor_id != actor;
    if event.actual_signer() != &actor
        || (event.executed_by.is_some() && !delegated_agent)
        || grant.account_id != *account
        || grant.credential_class != SessionGrantCredentialClass::Standard
        || account.station_id != state.service_core_id()
        || session.revoked_at.is_some()
    {
        return Err(ServiceError::protocol(
            ErrorCode::Unauthenticated,
            "recovery credential does not bind the exact original Account",
        ));
    }
    match &grant.holder_binding {
        SessionGrantHolderBinding::HumanDevice { device_binding }
            if session
                .human_device_id()
                .is_some_and(|id| id == device_binding)
                && grant
                    .device_binding
                    .as_ref()
                    .is_some_and(|binding| binding.device_id.as_str() == device_binding) => {}
        SessionGrantHolderBinding::AgentRuntime { agent_id, .. }
            if session.agent_session().is_some()
                && agent_id == &account.principal_id
                && grant.device_binding.is_none() => {}
        _ => {
            return Err(ServiceError::protocol(
                ErrorCode::Unauthenticated,
                "recovery standard holder does not bind the authenticated endpoint",
            ));
        }
    }
    Ok(())
}

fn forwarded_device(
    request: &PeerAuthoritySubmitRequestBody,
) -> Option<&ForwardAccountDeviceSignerEvidence> {
    match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(v) => {
            v.producer_device_evidence.as_ref()
        }
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v) => {
            v.producer_device_evidence.as_ref()
        }
        _ => None,
    }
}

fn forward_http_body(
    request: &PeerAuthoritySubmitRequestBody,
) -> ServiceResult<(Vec<u8>, Option<&arkret_wire::UuidV7>)> {
    match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(submission) => {
            arkret_canonical::canonical_json_bytes(&submission.http_body())
                .map(|bytes| (bytes, Some(&submission.mls_submission.idempotency_key)))
        }
        _ => arkret_canonical::canonical_json_bytes(request).map(|bytes| (bytes, None)),
    }
    .map_err(|e| ServiceError::internal(e.to_string()))
}

async fn send_forward(
    state: &AppState,
    governance: &DidCoreId,
    request: PeerAuthoritySubmitRequestBody,
    session: &coland_services::identity::SessionIdentityState,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = match &request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) => {
            &request.event_submission.event
        }
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request) => {
            &request.mls_submission.commit_event
        }
        _ => unreachable!("only authority forwards reach send_forward"),
    };
    let mut governing_accepted = false;
    let result = async {
        validate_recovery_caller(state, session, event).await?;
        require_live_forward(state, event, Some((session, governance))).await?;
        if forwarded_device(&request).is_some() {
            state
                .device_credentials()
                .retain_forward_request(&request)
                .await?;
        }
        let frozen = state
            .authority_commits()
            .freeze_forwarded_peer_request(
                event,
                &request,
                session.agent_session().map(|s| &s.metadata),
                crate::wire::now(),
            )
            .await?;
        let (body, key) = forward_http_body(frozen.as_ref())?;
        if session.expires_at <= crate::wire::now() {
            return Err(ServiceError::protocol(
                ErrorCode::AuthExpired,
                "session expired before forwarding",
            ));
        }
        let response = crate::routing::federation::outbox::submit_authority_forward_with_key(
            state,
            governance.as_str(),
            &body,
            key,
        )
        .await
        .map_err(temporarily_unavailable)?;
        let outcome = relay_mls_approval_result(state, frozen.as_ref(), response).await?;
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
            governing_accepted = true;
            let mut located =
                verify_forwarded_acknowledgement(state, governance, event, commit).await?;
            // This durable witness is not a replica: it authorizes no read or current value.
            state
                .authority_commits()
                .retain_forwarded_outcome(event, &outcome, crate::wire::now())
                .await?;
            validate_recovery_caller(state, session, event).await?;

            if own_membership::confirm(state, session, frozen.as_ref(), commit, &located).await? {
                return Ok(outcome);
            }

            super::replica_anchor::ensure_forwarded_target(
                state,
                governance,
                event,
                Some(commit),
                &mut located,
                session,
            )
            .await
            .map_err(temporarily_unavailable)?
            .ok_or_else(|| temporarily_unavailable("accepted forward original is unavailable"))?;
        } else if event.kind == arkret_wire::EventKind::MlsCommit {
            // Only a typed response from the authenticated G transport is
            // a refusal witness; local errors never enter this branch.
            state
                .authority_commits()
                .retain_forwarded_outcome(event, &outcome, crate::wire::now())
                .await?;
        }
        Ok::<_, ServiceError>(outcome)
    }
    .await;
    record_forward_result(state, event, &result, governing_accepted).await?;
    result
}

async fn record_forward_result(
    state: &AppState,
    event: &Event,
    result: &ServiceResult<AuthoritySubmitResponseBody>,
    governing_accepted: bool,
) -> ServiceResult<()> {
    if matches!(result, Err(ServiceError::MlsApprovalShortfall(_))) {
        // The authenticated negative already belongs to its exact attempt. A
        // late response must not overwrite the status of a newer supplement.
        return Ok(());
    }
    let (status, reason_code) = if governing_accepted {
        // Materialization failure is operation availability, not an admission rejection.
        (ForwardAttemptStatus::Forwarding, None)
    } else {
        match result {
            Ok(AuthoritySubmitResponseBody::Accepted { .. }) => {
                (ForwardAttemptStatus::Forwarding, None)
            }
            Ok(AuthoritySubmitResponseBody::Rejected { reason_code, .. }) => {
                (ForwardAttemptStatus::Rejected, Some(reason_code.as_str()))
            }
            Err(error) if error.conflict_code() == Some(ConflictCode::TemporarilyUnavailable) => {
                (ForwardAttemptStatus::TemporarilyUnavailable, None)
            }
            Err(error) => match error.conflict_code() {
                Some(code) => (ForwardAttemptStatus::Rejected, Some(code.as_str())),
                None if matches!(error, ServiceError::SchemaViolation(_)) => {
                    (ForwardAttemptStatus::Rejected, Some("schema_violation"))
                }
                None if matches!(error, ServiceError::UnsupportedEventKind(_)) => (
                    ForwardAttemptStatus::Rejected,
                    Some("unsupported_event_kind"),
                ),
                None => (ForwardAttemptStatus::TemporarilyUnavailable, None),
            },
        }
    };
    state
        .authority_commits()
        .record_forward_attempt(&event.event_id, status, reason_code, crate::wire::now())
        .await?;
    Ok(())
}

pub(super) async fn verify_forwarded_acknowledgement(
    state: &AppState,
    governance: &DidCoreId,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
) -> ServiceResult<crate::routing::realm_join::LocatedRealmAuthority> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    let mut located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &event_realm_id,
        governance,
    )
    .await
    .map_err(|error| temporarily_unavailable(format!("Realm authority: {error}")))?;
    if arkret_identity::RealmAuthorityKeyDirectory::public_key_at(
        &located.keys,
        &commit.signature.verification_method,
        commit.signature.created_at,
    )
    .is_none()
    {
        crate::routing::realm_join::insert_historical_method_key(
            state,
            &mut located.keys,
            &commit.signature.verification_method,
            commit.signature.created_at,
            &located.bundle,
        )
        .await
        .map_err(|error| temporarily_unavailable(format!("StreamCommit signing key: {error}")))?;
    }
    event
        .verify_event_id_matches_content_with_digest_suite(
            event_realm_id.digest_suite_code().digest_suite(),
        )
        .map_err(wire_refusal)?;
    commit.validate_shape().map_err(wire_refusal)?;
    let stream = event.stream_ref().map_err(wire_refusal)?;
    if commit.event_ref != event.event_id
        || *commit
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
            != event_realm_id
        || commit.stream_ref != stream
    {
        return Err(ServiceError::protocol(
            ErrorCode::SignatureInvalid,
            "governing acknowledgement names another original",
        ));
    }
    located
        .authority
        .verify_commit(commit, &located.keys)
        .map_err(|e| ServiceError::protocol(ErrorCode::SignatureInvalid, e))?;
    Ok(located)
}

/// The governance Station's registered refusal of a forward, as this
/// Station's own. The problem type names the code; a registered reason the
/// refusal carries (such as `epoch_update_required` on
/// `failed_precondition`) is kept so the relayed refusal renders identically.
/// A server failure or an unregistered answer is retryable unavailability.
pub(super) fn relayed_refusal(status: u16, body: &[u8]) -> ServiceError {
    let problem = serde_json::from_slice::<arkret_wire::Problem>(body).ok();
    let code = problem.as_ref().and_then(arkret_wire::Problem::error_code);
    let (Some(problem), Some(code)) = (problem, code) else {
        return temporarily_unavailable(format!("governance Station answered HTTP {status}"));
    };
    if status >= 500 {
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(status, peer_code = %code, peer_detail = %problem.detail, "governing forward returned a registered failure");
        return temporarily_unavailable(format!("governance Station answered HTTP {status}"));
    }
    if code == ErrorCode::NotFound {
        return ServiceError::NotFound(problem.detail);
    }
    let reason = problem
        .extensions
        .get("reason_code")
        .and_then(serde_json::Value::as_str)
        .and_then(ConflictCode::from_detail);
    match reason {
        Some(reason) => ServiceError::Conflict(format!("{reason}: {}", problem.detail)),
        None => ServiceError::protocol(code, problem.detail),
    }
}

/// Only an authenticated governing response to the frozen MLS attempt can
/// authorize a supplement. This also handles a response recovered by probe.
async fn relay_mls_approval_result(
    state: &AppState,
    request: &PeerAuthoritySubmitRequestBody,
    response: crate::routing::federation::outbox::PeerSubmitResponse,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    if let PeerAuthoritySubmitRequestBody::AuthorityForwardMls(forward) = request
        && response.status == ErrorCode::ClaimRequired.http_status()
        && let Ok(problem) =
            serde_json::from_slice::<arkret_wire::problem_details::Problem>(&response.body)
        && problem.code() == ErrorCode::CLAIM_REQUIRED
        && problem.status == response.status
        && problem
            .extensions
            .get("reason_code")
            .and_then(serde_json::Value::as_str)
            == Some(arkret_wire::ReasonCode::APPROVAL_REQUIRED)
        && matches!(
            forward.mls_submission.commit_event.scope_ref,
            arkret_wire::ScopeRef::Realm { .. }
        )
        && forward
            .mls_submission
            .commit_event
            .as_mls_commit()
            .map_err(wire_refusal)?
            .recovery_binding()
            .is_none()
    {
        state
            .authority_commits()
            .retain_forwarded_mls_approval_shortfall(forward, &problem)
            .await?;
        return Err(ServiceError::MlsApprovalShortfall(Box::new(problem)));
    }
    relay_governance_response(request, response)
}

/// Relay the governance Station's answer to exactly this forward: a typed
/// outcome bound to the forwarded Event, or its registered refusal code.
pub(super) fn relay_governance_response(
    request: &PeerAuthoritySubmitRequestBody,
    response: crate::routing::federation::outbox::PeerSubmitResponse,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    if !(200..300).contains(&response.status) {
        return Err(relayed_refusal(response.status, &response.body));
    }
    let outcome = serde_json::from_slice::<PeerAuthoritySubmitResponseBody>(&response.body)
        .map_err(|error| temporarily_unavailable(format!("invalid forward outcome: {error}")))?;
    outcome
        .validate_for_request(request)
        .map_err(|error| temporarily_unavailable(format!("invalid forward outcome: {error}")))?;
    let PeerAuthoritySubmitResponseBody::AuthorityForward(value) = outcome else {
        return Err(temporarily_unavailable(
            "governance Station answered another peer branch",
        ));
    };
    let event = match request {
        PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) => {
            &request.event_submission.event
        }
        PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request) => {
            &request.mls_submission.commit_event
        }
        _ => {
            return Err(ServiceError::internal(
                "only authority_forward is relayed to a self submitter",
            ));
        }
    };
    let arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::Ordinary(outcome) =
        value.response_body
    else {
        return Err(temporarily_unavailable(
            "single Event forward received an atomic outcome",
        ));
    };
    if let AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome {
        let stream_ref = event
            .stream_ref()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        if commit.event_ref != event.event_id
            || *commit
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                != event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
            || commit.stream_ref != stream_ref
        {
            return Err(temporarily_unavailable(
                "governance Station Commit does not cover the forwarded Event",
            ));
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests;

/// Capture the original producer root before the Event acceptance timestamp.
/// This is the Directory sibling, never a repackaged Forward signature.
pub(super) async fn prepare_control_source(
    state: &AppState,
    event: &Event,
) -> ServiceResult<
    Option<(
        arkret_models_identity::AgentSignerDependency,
        arkret_models_identity::AuthenticatedServiceResolution,
    )>,
> {
    let relevant = matches!(
        event.kind,
        arkret_wire::EventKind::AgentKeyAuthorize
            | arkret_wire::EventKind::AgentKeyRevoke
            | arkret_wire::EventKind::AgentPause
            | arkret_wire::EventKind::AgentResume
            | arkret_wire::EventKind::AgentDeactivate
    ) || (matches!(
        event.kind,
        arkret_wire::EventKind::ActorProfileCreate | arkret_wire::EventKind::ActorProfileUpdate
    ) && event
        .executed_by
        .as_ref()
        .is_some_and(|actor| actor.as_account_id().is_some()))
        || (event.kind == arkret_wire::EventKind::RealmCreate
            && event
                .payload
                .get("object")
                .and_then(|v| v.get("purpose"))
                .and_then(serde_json::Value::as_str)
                == Some("agent_control"));
    if !relevant {
        return Ok(None);
    }
    let transactional_origin = matches!(
        event.kind,
        arkret_wire::EventKind::RealmCreate
            | arkret_wire::EventKind::AgentKeyAuthorize
            | arkret_wire::EventKind::AgentKeyRevoke
            | arkret_wire::EventKind::AgentPause
            | arkret_wire::EventKind::AgentResume
            | arkret_wire::EventKind::AgentDeactivate
            | arkret_wire::EventKind::ActorProfileCreate
            | arkret_wire::EventKind::ActorProfileUpdate
    );
    let dependency = if let Some(root) =
        prepare_directory_device_evidence(state, event, !transactional_origin).await?
    {
        arkret_models_identity::AgentSignerDependency::AccountDevice {
            signer_resolution_evidence_ref: root.signer_evidence_ref().map_err(wire_refusal)?,
            account_device_signer_evidence: root.into(),
        }
    } else if let Some(agent) = fresh_producer_agent_evidence(state, event).await? {
        arkret_models_identity::AgentSignerDependency::Agent {
            signer_resolution_evidence_ref: agent
                .authenticated_signer_evidence
                .signer_evidence_ref()
                .map_err(wire_refusal)?,
            agent_evidence: Box::new(agent),
        }
    } else {
        return Err(temporarily_unavailable(
            "control original registered Service dependency is unavailable",
        ));
    };
    let history =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await
            .map_err(|_| temporarily_unavailable("control issuer original history unavailable"))?;
    Ok(Some((dependency, history)))
}

pub(super) async fn stage_control_source(
    state: &AppState,
    transaction: &coland_storage::AuthorityCommitTransaction,
    original: Option<(
        arkret_models_identity::AgentSignerDependency,
        arkret_models_identity::AuthenticatedServiceResolution,
    )>,
) -> ServiceResult<()> {
    if let Some((dependency, history)) = original {
        state
            .authority_commits()
            .stage_agent_control_source(
                &arkret_wire::CommittedEventFullView {
                    event: transaction.event.clone(),
                    commit: transaction.commit.clone(),
                },
                &dependency,
                &history,
            )
            .await?;
    }
    Ok(())
}

// Routing's dedicated Agent key/lifecycle ingress uses the same authenticated
// producer source as self-events, without a second lookup or private carrier.
impl AppState {
    pub(crate) async fn exact_accepted_agent_control_original(
        &self,
        event: &Event,
    ) -> ServiceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        super::authority_self_event_unit::exact_replay(self, event).await
    }

    pub(crate) async fn prepare_agent_control_original_source(
        &self,
        event: &Event,
    ) -> ServiceResult<
        Option<(
            arkret_models_identity::AgentSignerDependency,
            arkret_models_identity::AuthenticatedServiceResolution,
        )>,
    > {
        prepare_control_source(self, event).await
    }
    pub(crate) async fn stage_agent_control_original_source(
        &self,
        transaction: &coland_storage::AuthorityCommitTransaction,
        original: Option<(
            arkret_models_identity::AgentSignerDependency,
            arkret_models_identity::AuthenticatedServiceResolution,
        )>,
    ) -> ServiceResult<()> {
        stage_control_source(self, transaction, original).await
    }
}

#[cfg(test)]
mod recovery_tests;

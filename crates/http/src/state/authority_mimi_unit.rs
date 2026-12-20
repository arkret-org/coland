//! Producer authority for a MIMI message submitted without a local client session.
use arkret_models_collaboration::mimi_operations::{
    MimiSubmitMessageRequestBody, mimi_forward_body_digest,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{DidCoreId, ErrorCode};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{MimiMappingCommit, SelfProducerCommitGuard};

use super::AppState;
use super::authority_self_event_unit::{AdmittedProducer, SelfEventUnitEffects, commit_event_unit};

fn denied(detail: impl ToString) -> ServiceError {
    ServiceError::protocol(ErrorCode::CapabilityDenied, detail.to_string())
}

pub(crate) async fn commit_mimi_event(
    state: &AppState,
    request: &MimiSubmitMessageRequestBody,
    source: &DidCoreId,
    original_request: &serde_json::Value,
    mapping: MimiMappingCommit,
) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
    let event = &request.event_submission.event;
    super::authority_port::require_guarded_unit_event(&request.event_submission)?;
    request
        .validate_for_stations(source, &state.service_core_id())
        .map_err(denied)?;
    let producer = if let Some(evidence) = &request.producer_device_evidence {
        let digest = mimi_forward_body_digest(original_request)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let id = evidence
            .device_projection_attestation
            .attestation
            .endpoint_auth_bundle_id
            .as_ref()
            .ok_or_else(|| denied("missing user endpoint ID"))?;
        let entry = required_bundle(state, request, id).await?;
        let verified = super::authority_forward::verify_forwarded_producer(
            state,
            source,
            event,
            Some(evidence),
            &request.service_resolutions,
            &[entry],
            &digest,
            arkret_canonical::Timestamp::now(),
        )?
        .ok_or_else(|| denied("missing remote Account Device producer authority"))?;
        AdmittedProducer::Forwarded(Box::new(verified))
    } else if source != &state.service_core_id() {
        if request.content_backup_source.is_some() {
            return Err(ServiceError::protocol(
                ErrorCode::DependencyMissing,
                "registered Agent evidence has no signed MIMI request digest",
            ));
        }
        let authority = request
            .producer_agent_evidence
            .as_ref()
            .ok_or_else(|| denied("missing remote Agent producer authority"))?;
        let verified = arkret_identity::agent_authority_evidence::verify_forwarded_agent_producer(
            event,
            authority,
            source,
            arkret_canonical::Timestamp::now(),
            None,
        )
        .map_err(|error| {
            ServiceError::protocol(
                error.error_code().unwrap_or(ErrorCode::SignatureInvalid),
                error,
            )
        })?;
        let entry = required_bundle(state, request, &authority.endpoint_auth_bundle_id).await?;
        let verified = verified
            .bind_endpoint_authority(entry, arkret_canonical::Timestamp::now())
            .map_err(|e| {
                ServiceError::protocol(e.error_code().unwrap_or(ErrorCode::SignatureInvalid), e)
            })?;
        AdmittedProducer::ForwardedAgent(Box::new(verified))
    } else {
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| denied("MIMI producer proof missing"))?;
        let (key, guard) = if let Some(account) = event.actual_signer().as_account_id() {
            match super::authority_producer_validation::account_device_producer_key(
                state,
                account,
                &proof.verification_method,
            )
            .await
            {
                Ok(found) => found,
                Err(_) => {
                    let (key, auth) = crate::routing::identity::current_signer_evidence::current_agent_producer_binding(state, event)
                        .await
                        .map_err(denied)?;
                    (
                        PublicKeyMaterial::Ed25519Raw {
                            bytes: key.to_vec(),
                        },
                        SelfProducerCommitGuard::Agent {
                            pcr_realm_id: auth
                                .stream_ref
                                .require_realm_id()
                                .map_err(|e| {
                                    coland_services::ServiceError::SchemaViolation(e.to_string())
                                })?
                                .clone(),
                            agent_id: account.principal_id.clone(),
                            authorization_ref: auth,
                            verification_method: proof.verification_method.clone(),
                        },
                    )
                }
            }
        } else {
            let authority = state
                .device_credentials()
                .applet_managed_event_producer(event, arkret_canonical::Timestamp::now())
                .await?
                .ok_or_else(|| denied("MIMI Realm Device has no current authority"))?;
            if &authority.actor_id != event.actual_signer()
                || authority.governance_service_id != *source
            {
                return Err(denied(
                    "MIMI Realm Device identity differs from current authority",
                ));
            }
            let record = crate::routing::extensions::applet_bridge::record::applet_record(
                state,
                authority.applet_id.as_str(),
                authority.source_service_id.as_str(),
                &event.scope_ref,
            )
            .await
            .map_err(|_| denied("MIMI Applet installation unavailable"))?
            .ok_or_else(|| denied("MIMI Applet installation missing"))?;
            let epoch =
                crate::routing::extensions::applet_bridge::registration_epoch_evidence_from_event(
                    &record.registration_event,
                )
                .map_err(|_| denied("invalid Applet registration epoch"))?;
            let service_did_document = crate::jws_verify::resolve_did_document(state, &epoch.did)
                .map_err(|_| denied("Applet Service DID unavailable"))?;
            (
                PublicKeyMaterial::Ed25519Raw {
                    bytes: authority.public_key.to_vec(),
                },
                SelfProducerCommitGuard::AppletManagedDevice(Box::new(
                    coland_storage::AppletManagedDeviceScopeGuard {
                        authority,
                        effective_scope: event.scope_ref.clone(),
                        service_did_document,
                    },
                )),
            )
        };
        let suite = event
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
            .digest_suite_code()
            .digest_suite();
        event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(denied)?;
        let bytes = arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(denied)?;
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            proof,
            &bytes,
            &event.actor_id,
            &key,
            suite,
        )
        .map_err(|e| ServiceError::protocol(ErrorCode::SignatureInvalid, e.to_string()))?;
        AdmittedProducer::Local(Box::new(guard))
    };
    commit_event_unit(
        state,
        &request.event_submission,
        producer,
        SelfEventUnitEffects {
            mimi_mapping: Some(mapping),
            content_backup_source: request.content_backup_source.clone().map(|source| {
                coland_storage::BoundContentBackupSource {
                    source,
                    service_resolutions: request.service_resolutions.clone(),
                }
            }),
            ..Default::default()
        },
    )
    .await
}

async fn required_bundle(
    state: &AppState,
    request: &MimiSubmitMessageRequestBody,
    id: &arkret_wire::EndpointAuthBundleId,
) -> ServiceResult<arkret_wire::EndpointAuthBundleEntry> {
    match request.endpoint_auth_bundles.as_slice() {
        [] => state
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(id)
            .await
            .map_err(|_| {
                ServiceError::protocol(
                    ErrorCode::DependencyMissing,
                    "MIMI user endpoint bundle is not cached",
                )
            }),
        [entry] if &entry.endpoint_auth_bundle_id == id => Ok(entry.clone()),
        _ => Err(ServiceError::SchemaViolation(
            "MIMI endpoint dictionary differs from signed reference".into(),
        )),
    }
}

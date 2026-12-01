//! Historical method authority for detached Event admission approvals.
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{ApprovalHistoricalMethod, EventApprovalCommit};

use crate::state::AppState;

pub(crate) async fn prepare_event_approvals(
    state: &AppState,
    submission: &arkret_wire::EventAdmissionSubmission,
    at: chrono::DateTime<chrono::Utc>,
) -> ServiceResult<Option<EventApprovalCommit>> {
    prepare_event_approvals_with_management_current(state, submission, at, None).await
}

pub(crate) async fn prepare_event_approvals_with_management_current(
    state: &AppState,
    submission: &arkret_wire::EventAdmissionSubmission,
    at: chrono::DateTime<chrono::Utc>,
    prepared_current: Option<&coland_storage::ManagementReviewCurrent>,
) -> ServiceResult<Option<EventApprovalCommit>> {
    let configuration_account = if submission.event.kind == arkret_wire::EventKind::RealmActorCreate
    {
        state
            .event_queries()
            .configuration_candidate_account(&submission.event)
            .await?
    } else {
        None
    };
    if submission.approval_signatures.is_none() && configuration_account.is_none() {
        return Ok(None);
    }
    submission
        .validate()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let methods = if let Some(signatures) = &submission.approval_signatures {
        if submission.event.kind == arkret_wire::EventKind::MlsCommit
            && signatures.iter().any(|vote| {
                !matches!(
                    vote.input.approval_context,
                    arkret_wire::ApprovalContext::Grant { .. }
                        | arkret_wire::ApprovalContext::RealmGovernance {}
                )
            })
        {
            return Err(ServiceError::Conflict(
                "signature_invalid: approval context is inapplicable to an ordinary MLS Commit"
                    .into(),
            ));
        }
        prepare_approval_methods(state, signatures, at).await?
    } else {
        Vec::new()
    };
    let management_ids = methods
        .iter()
        .filter_map(|method| {
            if let arkret_wire::ApprovalContext::Management { request_id, .. } =
                &method.signature.input.approval_context
            {
                Some(request_id.clone())
            } else {
                None
            }
        })
        .collect::<std::collections::BTreeSet<_>>();
    let management_current = if management_ids.is_empty() && configuration_account.is_none() {
        None
    } else if configuration_account.is_none() && prepared_current.is_some() {
        prepared_current.cloned()
    } else {
        let mut accounts = configuration_account
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(current) = prepared_current {
            accounts.extend(
                current
                    .observations
                    .iter()
                    .map(|observation| observation.record().account_id.clone()),
            );
        }
        if let Some(signatures) = &submission.approval_signatures {
            for id in management_ids {
                let material = if submission.event.applet_id.is_some()
                    && submission.event.executed_by.is_none()
                {
                    state
                        .persistence()
                        .management_review_event_material(&submission.event, &id, signatures)
                        .await
                } else {
                    state
                        .persistence()
                        .management_review_material(&submission.event.actor_id, &id, signatures)
                        .await
                }
                .map_err(ServiceError::from)?;
                accounts.extend(material.accounts);
            }
        }
        let mut current = observe_management_accounts(state, accounts).await?;
        if submission.event.applet_id.is_some() && submission.event.executed_by.is_none() {
            current.applet_event =
                crate::routing::extensions::applet_bridge::prepare_event_current(
                    state,
                    &arkret_models_integration::management_review::ManagementReviewTarget::Event {
                        event: Box::new(submission.event.clone()),
                    },
                )
                .await?;
        }
        Some(current)
    };
    Ok(Some(EventApprovalCommit {
        carrier_binding: None,
        event_id: submission.event.event_id.clone(),
        event_digest: arkret_canonical::canonical_sha256(&submission.event)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
        committed_at: at,
        methods,
        management_current,
    }))
}

/// Resolve only exact Accounts selected by authenticated private preparation;
/// never a whole Policy administrator roster. No DB cut is held across RPC.
pub(crate) async fn observe_management_accounts(
    state: &AppState,
    accounts: std::collections::BTreeSet<arkret_wire::AccountId>,
) -> coland_services::ServiceResult<coland_storage::ManagementReviewCurrent> {
    // Own the RPC future so a deep HTTP middleware poll chain cannot retain
    // its frames while the transport creates a fresh connection. This task
    // is immediately awaited without a business authorization cut held across
    // RPC. The existing refresh still appends authenticated AA replica records.
    let state = state.clone();
    tokio::spawn(async move {
        let mut observations = Vec::with_capacity(accounts.len());
        for account in accounts {
            observations.push(
                crate::routing::events::peer::refresh_current_account_status(&state, &account)
                    .await
                    .map_err(|_| {
                        coland_services::ServiceError::protocol(
                            arkret_wire::ErrorCode::TemporarilyUnavailable,
                            "management Account Authority current observation is unavailable",
                        )
                    })?,
            );
        }
        Ok(coland_storage::ManagementReviewCurrent {
            station_id: state.service_core_id(),
            observations,
            applet_candidate: None,
            applet_event: None,
        })
    })
    .await
    .map_err(|error| {
        ServiceError::Internal(format!(
            "management current observation task failed: {error}"
        ))
    })?
}

/// Resolve the same historical evidence for Event and operation approvals.
pub(crate) async fn prepare_approval_methods(
    state: &AppState,
    signatures: &[arkret_wire::ApprovalSignature],
    at: chrono::DateTime<chrono::Utc>,
) -> ServiceResult<Vec<ApprovalHistoricalMethod>> {
    let mut methods = Vec::with_capacity(signatures.len());
    for signature in signatures {
        let crypt_code = if matches!(
            signature.input.approval_context,
            arkret_wire::ApprovalContext::ListWip { .. }
        ) {
            "approval_required"
        } else {
            "signature_invalid"
        };
        signature
            .validate()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        signature
            .input
            .validate_approved_at(at)
            .map_err(|error| ServiceError::Conflict(format!("{crypt_code}: {error}")))?;
        let method = signature.proof.verification_method.as_str();
        let did = arkret_identity::verification_method_did(method)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        // Accepted-at evidence uses the signing-time authenticated DID history,
        // never current PCR devices or the target Event producer proof.
        let (public_key, native_control, control_history) = if signature.input.approver_did.method()
            == "webvh"
            && did.method() == "key"
        {
            let principal = arkret_wire::project_did_to_core_id(&signature.input.approver_did)
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
            let (key, selected) = crate::principal_control::resolve_native_identity_control(
                state,
                &signature.input.approver_did,
                &principal,
                &signature.proof.verification_method,
                signature.input.approved_at,
                arkret_identity::principal_control::DirectIdentityControlPurpose::ApprovalSignature,
            )
            .await
            .map_err(|_| {
                ServiceError::Conflict(format!(
                    "{crypt_code}: native approval control is unavailable"
                ))
            })?;
            let history = serde_json::json!({"did":selected.did,"version_id":selected.version_id,
                "log_head_digest":selected.log_head_digest,"update_keys":selected.update_keys,
                "verified_at":arkret_canonical::format_timestamp_canonical(signature.input.approved_at)});
            (*key.public_key(), Some(key), Some(history))
        } else {
            if did != signature.input.approver_did {
                return Err(ServiceError::Conflict(format!(
                    "{crypt_code}: approval method controller differs"
                )));
            }
            let public_key = crate::jws_verify::resolve_ed25519_pubkey_at(
                state,
                method,
                signature.input.approved_at,
            )
            .await
            .map_err(|_| {
                ServiceError::Conflict(format!(
                    "{crypt_code}: historical approval method is unavailable"
                ))
            })?
            .to_bytes();
            (public_key, None, None)
        };
        methods.push(ApprovalHistoricalMethod {
            signature: signature.clone(),
            public_key,
            native_control,
            control_history,
        });
    }
    Ok(methods)
}

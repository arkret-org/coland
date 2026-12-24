//! Historical method authority for detached Event admission approvals.
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{ApprovalHistoricalMethod, EventApprovalCommit};

use crate::state::AppState;

pub(crate) async fn prepare_event_approvals(
    state: &AppState,
    submission: &arkret_wire::EventAdmissionSubmission,
    at: arkret_canonical::Timestamp,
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
    let has_management = methods.iter().any(|method| {
        matches!(
            &method.signature.input.approval_context,
            arkret_wire::ApprovalContext::Management { .. }
        )
    });
    let management_current = if !has_management && configuration_account.is_none() {
        None
    } else {
        let mut accounts = configuration_account
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if has_management && let Some(signatures) = &submission.approval_signatures {
            accounts.extend(
                state
                    .management_approval_accounts(&submission.event, signatures)
                    .await
                    .map_err(ServiceError::from)?,
            );
        }
        let mut current = observe_management_accounts(state, accounts).await?;
        if submission.event.applet_id.is_some() && submission.event.executed_by.is_none() {
            current.applet_event =
                crate::routing::extensions::applet_bridge::prepare_event_current(
                    state,
                    &submission.event,
                )
                .await?;
        }
        Some(current)
    };
    Ok(Some(EventApprovalCommit {
        carrier: arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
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
    at: arkret_canonical::Timestamp,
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
        let dual = matches!(
            signature.input.approval_context,
            arkret_wire::ApprovalContext::Grant { .. }
                | arkret_wire::ApprovalContext::RealmGovernance {}
                | arkret_wire::ApprovalContext::ListWip { .. }
                | arkret_wire::ApprovalContext::Management { .. }
        );
        if dual && signature.input.approver_did.method() == "webvh" {
            crate::jws_verify::enforce_high_risk_did_freshness(
                state,
                &signature.input.approver_did,
            )
            .await
            .map_err(|_| {
                ServiceError::Conflict(format!("{crypt_code}: approval history is stale"))
            })?;
        }
        let mismatch = || {
            ServiceError::Conflict(format!(
                "{crypt_code}: approval method no longer authorized"
            ))
        };
        let mut acceptance = serde_json::json!({"accepted_at":arkret_canonical::format_timestamp_canonical(at),
            "did":signature.input.approver_did,"method":signature.proof.verification_method});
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
            if dual {
                let (current, snapshot) = crate::principal_control::resolve_native_identity_control(
                    state, &signature.input.approver_did, &principal, &signature.proof.verification_method, at,
                    arkret_identity::principal_control::DirectIdentityControlPurpose::ApprovalSignature
                ).await.map_err(|_|mismatch())?;
                if current.public_key() != key.public_key() {
                    return Err(mismatch());
                }
                acceptance["version_id"] = serde_json::json!(snapshot.version_id);
                acceptance["log_head_digest"] = serde_json::json!(snapshot.log_head_digest);
                acceptance["update_keys"] = serde_json::json!(snapshot.update_keys);
            }
            let history = serde_json::json!({"acceptance":dual.then_some(acceptance),"did":selected.did,"version_id":selected.version_id,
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
            if dual {
                let current = crate::jws_verify::resolve_ed25519_pubkey_at(state, method, at)
                    .await
                    .map_err(|_| mismatch())?;
                if did.method() == "webvh" {
                    let bytes =
                        arkret_signatures::approval_signature::approval_signature_signing_bytes(
                            signature,
                        )
                        .map_err(|_| mismatch())?;
                    for (label, cut) in
                        [("signing", signature.input.approved_at), ("receiving", at)]
                    {
                        let pinned = state
                            .dids()
                            .resolve_webvh_state_at(&did, cut)
                            .await
                            .map_err(|_| mismatch())?;
                        let doc = crate::jws_verify::decode_pinned_did_document(&pinned.document)
                            .map_err(|_| mismatch())?;
                        arkret_identity::verify_native_with_document_relationship(
                            &bytes,
                            &signature.proof.signature,
                            &signature.proof.verification_method,
                            &did,
                            &doc,
                            arkret_identity::DidVerificationRelationship::AssertionMethod,
                        )
                        .map_err(|_| mismatch())?;
                        acceptance[label] = serde_json::json!({"version_id":pinned.version_id,
                            "log_head_digest":pinned.log_head_digest,"document":pinned.document});
                    }
                }
                if current.to_bytes() != public_key {
                    return Err(mismatch());
                }
            }
            (
                public_key,
                None,
                dual.then(|| serde_json::json!({"acceptance":acceptance})),
            )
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

/// A different carrier is never a receipt. Verify evidence without observing
/// current grants or reserving any nonce, even when its inner Event is known.
pub(crate) async fn check_changed_creation_votes(
    state: &AppState,
    submission: &arkret_wire::EventAdmissionSubmission,
    votes: &[arkret_wire::ApprovalSignature],
) -> ServiceResult<()> {
    submission
        .validate()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let operation = arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1;
    for method in prepare_approval_methods(state, votes, at).await? {
        let vote = &method.signature;
        if let Some(control) = method.native_control.as_ref() {
            arkret_identity::principal_control::verify_native_control_event_approval(
                control,
                vote,
                &submission.event,
                operation,
                vote.input.action,
                at,
            )
            .map_err(|e| ServiceError::Conflict(format!("signature_invalid: {e}")))?;
        } else {
            let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: method.public_key.to_vec(),
            };
            arkret_signatures::approval_signature::verify_event_approval_signature(
                vote,
                &submission.event,
                operation,
                vote.input.action,
                at,
                &key,
            )
            .map_err(|e| ServiceError::Conflict(format!("signature_invalid: {e}")))?;
        }
    }
    Ok(())
}

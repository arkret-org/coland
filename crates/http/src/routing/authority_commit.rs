//! Canonical current-protocol authority routes.
//!
//! `POST /_arkret/self/events` is mounted by the events router; this module
//! contributes the self and peer stream scans and the open authority bundle.
//! Planned handoff installs only a complete, verified frozen migration cut.

use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_wire::{ErrorCode, RealmAuthorityBundleRequestBody, StreamScanRequestBody};
use coland_services::{ServiceError, ServiceResult};
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde::Serialize;

use crate::routing::events::sync::segment_page::SelfScan;
use crate::state::AppState;

#[cfg(feature = "conformance-harness")]
pub(crate) fn trace_submission_refusal(
    stage: &'static str,
    kind_class: &'static str,
    actor_class: &'static str,
    error: Option<&ServiceError>,
) {
    let code = error.and_then(ServiceError::conflict_code);
    let wire_code = code
        .and_then(|code| ErrorCode::from_wire(code.as_str()))
        .map(|code| code.as_str())
        .unwrap_or("unregistered");
    let reason_code = code
        .map(|code| code.as_str())
        .filter(|code| arkret_wire::ReasonCode::is_registered(code))
        .unwrap_or("unregistered");
    // Local conformance diagnostics disclose only fixed implementation
    // conditions, never request material or controller-private bindings.
    let local_condition = match error {
        Some(ServiceError::Conflict(detail)) => detail
            .strip_prefix("failed_precondition: ")
            .filter(|condition| {
                matches!(
                    *condition,
                    "Agent join lacks its controller binding"
                        | "controller is not in its bound joined generation"
                        | "Agent has no accepted provision"
                        | "Agent lifecycle is not active"
                        | "Agent accountability grant is not active"
                        | "Agent complete accepted ownership and DID binding are unavailable"
                        | "Agent has no claimable membership KeyPackage"
                        | "Agent accepted PCR genesis is unavailable"
                        | "Agent accepted genesis inception is unavailable"
                        | "Agent complete native DID history is unavailable"
                )
            })
            .unwrap_or("other"),
        _ => "other",
    };
    tracing::warn!(
        stage,
        kind_class,
        actor_class,
        wire_code,
        reason_code,
        local_condition,
        "self submission refusal boundary"
    );
}

#[cfg(feature = "conformance-harness")]
pub(crate) fn submission_kind_class(kind: &arkret_wire::EventKind) -> &'static str {
    match kind {
        arkret_wire::EventKind::KeyBackupActiveSeries => "key_backup_pointer",
        arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit => "mls",
        _ => "ordinary_event",
    }
}

#[cfg(feature = "conformance-harness")]
fn trace_stream_read_refusal(
    stage: &'static str,
    stream_class: &'static str,
    code: Option<ErrorCode>,
) {
    tracing::warn!(
        stage,
        stream_class,
        wire_code = code.map(ErrorCode::as_str).unwrap_or("unregistered"),
        "self stream read refusal boundary"
    );
}

#[cfg(feature = "conformance-harness")]
fn diagnostic_stream_class(request: &StreamScanRequestBody) -> &'static str {
    match request.stream_ref {
        arkret_wire::StreamRef::Realm { .. } => "realm",
        _ => "other",
    }
}

/// `ak.self.committed_event.read.scan.v1`, under the authenticated `self` tree.
pub(super) fn self_router() -> Router {
    Router::with_path("streams/scan").post(scan_stream)
}

/// `ak.peer.committed_event.read.scan.v1`, under the signed `peer` tree.
pub(super) fn peer_router() -> Router {
    Router::new()
        .push(
            Router::with_path("realm-actors/material/resolve")
                .post(super::identity::realm_actor_account_material::peer_read),
        )
        .push(Router::with_path("streams/scan").post(peer_scan_stream))
        .push(
            Router::with_path("current-state/exact")
                .post(super::self_current_reads::peer_exact_current_state),
        )
        .push(Router::with_path("realm-authority/handoff").post(peer_handoff))
}

/// `ak.open.realm_authority_bundle.read.resolve.v1`, under the unauthenticated `open` tree.
pub(super) fn open_router() -> Router {
    Router::with_path("realm-authority-bundles/resolve").post(authority_bundle)
}

/// Responses carrying authorization results, authority bundles, or Commits
/// are never cacheable (`service-http-binding.md` §6).
pub(super) fn no_store(res: &mut Response) {
    res.headers_mut().insert(
        salvo::http::header::CACHE_CONTROL,
        salvo::http::HeaderValue::from_static("no-store"),
    );
}

/// Decode the exact body as the closed request type: malformed JSON is
/// `json_invalid`, a well-formed body outside the schema `schema_violation`.
pub(super) async fn parse_closed_body<T: serde::de::DeserializeOwned>(
    req: &mut Request,
    res: &mut Response,
) -> Option<T> {
    parse_exact_closed_body(req, res)
        .await
        .map(|(value, _)| value)
}

/// [`parse_closed_body`] that also returns the exact request bytes.
async fn parse_exact_closed_body<T: serde::de::DeserializeOwned>(
    req: &mut Request,
    res: &mut Response,
) -> Option<(T, Vec<u8>)> {
    let body = match req.payload().await {
        Ok(body) => body.to_vec(),
        Err(error) => {
            crate::error::render_error_code(
                if matches!(error, salvo::http::ParseError::PayloadTooLarge) {
                    ErrorCode::PayloadTooLarge
                } else {
                    ErrorCode::JsonInvalid
                },
                res,
                &format!("unable to read request body: {error}"),
            );
            return None;
        }
    };
    match serde_json::from_slice::<T>(&body) {
        Ok(value) => Some((value, body)),
        Err(error) => {
            let code = if error.is_data() {
                ErrorCode::SchemaViolation
            } else {
                ErrorCode::JsonInvalid
            };
            crate::error::render_error_code(code, res, &format!("invalid request body: {error}"));
            None
        }
    }
}

pub(super) fn single_idempotency_key<T: serde::de::DeserializeOwned>(
    req: &Request,
) -> Result<Option<T>, String> {
    let mut keys = req.headers().get_all("idempotency-key").iter();
    let Some(header) = keys.next() else {
        return Ok(None);
    };
    if keys.next().is_some() {
        return Err("multiple Idempotency-Key headers".into());
    }
    let raw = header
        .to_str()
        .map_err(|_| "invalid Idempotency-Key encoding".to_string())?;
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(raw))
        .map(Some)
        .map_err(|e| format!("invalid Idempotency-Key: {e}"))
}

pub(crate) fn submission_fits(bytes: &[u8]) -> bool {
    let limits = arkret_mls::MlsSubmissionBytes::LIMITS;
    (bytes.len() as u64) <= limits.self_content
        && ((bytes.len() as u64) <= limits.self_json
            || serde_json::from_slice::<serde_json::Value>(bytes)
                .ok()
                .and_then(|v| arkret_canonical::canonical_json_bytes(&v).ok())
                .is_some_and(|j| j.len() as u64 <= limits.self_json))
}

async fn parse_self_submission(
    req: &mut Request,
    res: &mut Response,
) -> Option<(SelfAuthoritySubmitRequestBody, Vec<u8>)> {
    let (request, bytes) = parse_exact_closed_body::<
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody,
    >(req, res)
    .await?;
    if !submission_fits(&bytes) {
        crate::error::render_error_code(
            ErrorCode::PayloadTooLarge,
            res,
            "authority submission exceeds its JSON or HTTP limit",
        );
        return None;
    }
    let key = match single_idempotency_key(req) {
        Ok(key) => key,
        Err(error) => {
            crate::error::render_error_code(ErrorCode::SchemaViolation, res, &error);
            return None;
        }
    };
    let request = match request.into_submission(key) {
        Ok(request) => request,
        Err(error) => {
            let code = if error.error_code() == Some(ErrorCode::PayloadTooLarge) {
                ErrorCode::PayloadTooLarge
            } else {
                ErrorCode::SchemaViolation
            };
            crate::error::render_error_code(code, res, &validation_error(error));
            return None;
        }
    };
    Some((request, bytes))
}

fn state(depot: &Depot) -> Result<&AppState, String> {
    depot
        .get_typed::<AppState>()
        .map_err(|_| "authority service state is unavailable".to_owned())
}

fn validation_error(error: impl std::fmt::Display) -> String {
    format!("request does not match the current authority protocol: {error}")
}

fn invalid_application_output(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::Internal(format!(
        "authority application returned an invalid current-protocol response: {error}"
    ))
}

fn render_result<T: Serialize + Send>(res: &mut Response, result: ServiceResult<T>) {
    match result {
        Ok(value) => res.render(Json(value)),
        Err(error) => render_service_error(res, error),
    }
}

/// Both direct Event admission and signed Invite dispatch must identify the
/// same occupant. Never expose arbitrary storage detail through this branch.
pub(super) fn occupied_invite_problem(error: &ServiceError) -> Option<arkret_wire::Problem> {
    let ServiceError::Conflict(detail) = error else {
        return None;
    };
    let (code, id) = detail.split_once(": ")?;
    if code != coland_storage::ConflictCode::InviteLiveTargetOccupied.as_str() {
        return None;
    }
    let create_event_id = arkret_wire::EventId::new(id.to_owned()).ok()?;
    Some(arkret_wire::Problem::invite_live_target_occupied(
        "the invitee already has a live directed Invite in this Realm",
        arkret_wire::InviteLiveTargetOccupiedProblemExtensions::new(create_event_id),
    ))
}

pub(crate) fn render_service_error(res: &mut Response, error: ServiceError) {
    if let ServiceError::MlsApprovalShortfall(problem) = error {
        return crate::error::render_problem_envelope(
            res,
            crate::error::error_http_status(ErrorCode::ClaimRequired),
            *problem,
        );
    }
    if error.conflict_code() == Some(coland_storage::ConflictCode::SnapshotCapacityExceeded) {
        return crate::error::render_error_with_reason_code(
            res,
            StatusCode::CONFLICT,
            "failed_precondition",
            &error.to_string(),
            coland_storage::ConflictCode::SnapshotCapacityExceeded.as_str(),
            None,
        );
    }
    if let ServiceError::Conflict(detail) = &error {
        let (token, detail) = detail
            .split_once(": ")
            .unwrap_or((detail.as_str(), detail.as_str()));
        if let Some(
            code @ (ErrorCode::DigestMismatch
            | ErrorCode::Unauthenticated
            | ErrorCode::CapabilityDenied
            | ErrorCode::RevisionUnavailable
            | ErrorCode::RevisionStale
            | ErrorCode::UnsupportedFeature
            | ErrorCode::UnsupportedProfilePatchPath
            | ErrorCode::AvatarBlobRefInvalid
            | ErrorCode::TrackDisabled
            | ErrorCode::DiscussionTrackDisabled),
        ) = ErrorCode::from_wire(token)
        {
            return crate::error::render_error_code(code, res, detail);
        }
        if token == arkret_wire::ReasonCode::RECORDING_DENIED {
            return crate::error::render_error_with_reason_code(
                res,
                StatusCode::FORBIDDEN,
                ErrorCode::CAPABILITY_DENIED,
                detail,
                arkret_wire::ReasonCode::RECORDING_DENIED,
                None,
            );
        }
        if let Some((status, code, reason)) = match token {
            arkret_wire::ReasonCode::POLL_CLOSE_NOT_CREATOR => {
                Some((StatusCode::FORBIDDEN, ErrorCode::CAPABILITY_DENIED, token))
            }
            arkret_wire::ReasonCode::POLL_ALREADY_CLOSED
            | arkret_wire::ReasonCode::POLL_CLOSE_REDACTION_FORBIDDEN
            | arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED
            | arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE => {
                Some((StatusCode::CONFLICT, ErrorCode::FAILED_PRECONDITION, token))
            }
            arkret_wire::ReasonCode::RECOVERY_PRINCIPAL_ISOLATION => Some((
                StatusCode::FORBIDDEN,
                ErrorCode::CAPABILITY_DENIED,
                arkret_wire::ReasonCode::RECOVERY_PRINCIPAL_ISOLATION,
            )),
            arkret_wire::ReasonCode::RECOVERY_PROOF_KIND_UNKNOWN => Some((
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::SCHEMA_VIOLATION,
                arkret_wire::ReasonCode::RECOVERY_PROOF_KIND_UNKNOWN,
            )),
            _ => None,
        } {
            return crate::error::render_error_with_reason_code(
                res, status, code, detail, reason, None,
            );
        }
        match error.conflict_code() {
            Some(coland_storage::ConflictCode::RealmAlreadyExists) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::CONFLICT,
                    ErrorCode::CONFLICT,
                    detail,
                    arkret_wire::ReasonCode::REALM_ALREADY_EXISTS,
                    None,
                );
            }
            Some(
                code @ (coland_storage::ConflictCode::RealmAuthorityRootMissing
                | coland_storage::ConflictCode::RealmAuthorityControllerMismatch
                | coland_storage::ConflictCode::PrimaryTrackRequired
                | coland_storage::ConflictCode::WatchMustBeSelf),
            ) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::CONFLICT,
                    ErrorCode::FAILED_PRECONDITION,
                    detail,
                    code.as_str(),
                    None,
                );
            }
            Some(code @ coland_storage::ConflictCode::PatchAtomicConflict) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::SCHEMA_VIOLATION,
                    detail,
                    code.as_str(),
                    None,
                );
            }
            Some(
                code @ (coland_storage::ConflictCode::RecoveryPolicyGenesisNotV1
                | coland_storage::ConflictCode::RecoveryPolicySupersedesInvalid
                | coland_storage::ConflictCode::RecoveryPolicyVersionNotMonotonic),
            ) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::CONFLICT,
                    "conflict",
                    detail,
                    code.as_str(),
                    None,
                );
            }
            Some(coland_storage::ConflictCode::AccountDeactivated) => {
                return crate::error::render_error_code(ErrorCode::AccountDeactivated, res, detail);
            }
            Some(coland_storage::ConflictCode::AccountErased) => {
                return crate::error::render_error_code(ErrorCode::AccountErased, res, detail);
            }
            Some(coland_storage::ConflictCode::MembershipCompensationConflict) => {
                return crate::error::render_error_code(
                    ErrorCode::MembershipCompensationConflict,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::EventIdDigestMismatch) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(ErrorCode::SchemaViolation),
                    ErrorCode::SCHEMA_VIOLATION,
                    "Event identity does not match its canonical content",
                    arkret_wire::ReasonCode::EVENT_ID_DIGEST_MISMATCH,
                    None,
                );
            }
            Some(coland_storage::ConflictCode::ApprovalNonceReused) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(ErrorCode::FailedPrecondition),
                    ErrorCode::FAILED_PRECONDITION,
                    detail,
                    arkret_wire::ReasonCode::APPROVAL_NONCE_REUSED,
                    None,
                );
            }
            Some(coland_storage::ConflictCode::ApprovalRequired) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(arkret_wire::ErrorCode::ClaimRequired),
                    arkret_wire::ErrorCode::CLAIM_REQUIRED,
                    detail,
                    arkret_wire::ReasonCode::APPROVAL_REQUIRED,
                    None,
                );
            }
            Some(coland_storage::ConflictCode::DuplicateConflict) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::DuplicateConflict,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::EpochMismatch) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::EpochMismatch,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::TemporarilyUnavailable) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::TemporarilyUnavailable,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::DidMethodSuccessorInvalid) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::DidMethodSuccessorInvalid,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::CallAlreadyAnswered) => {
                return crate::error::render_error_code(
                    ErrorCode::CallAlreadyAnswered,
                    res,
                    "Another answer was already accepted",
                );
            }
            Some(coland_storage::ConflictCode::FailedPrecondition) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::FailedPrecondition,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::InvalidMembershipTransition) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(ErrorCode::FailedPrecondition),
                    ErrorCode::FAILED_PRECONDITION,
                    detail,
                    arkret_wire::ReasonCode::INVALID_MEMBERSHIP_TRANSITION,
                    None,
                );
            }
            Some(coland_storage::ConflictCode::InviteLiveTargetOccupied) => {
                if let Some(problem) = occupied_invite_problem(&error) {
                    return crate::error::render_problem_envelope(
                        res,
                        crate::error::error_http_status(ErrorCode::FailedPrecondition),
                        problem,
                    );
                }
            }
            Some(coland_storage::ConflictCode::CapabilityDenied) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::CapabilityDenied,
                    res,
                    detail,
                );
            }
            // capabilities.md §10.4: relinquish is subject-only; the refusal
            // does not reveal whether the target grant exists.
            Some(coland_storage::ConflictCode::GrantRelinquishNotSubject) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(arkret_wire::ErrorCode::CapabilityDenied),
                    arkret_wire::ErrorCode::CAPABILITY_DENIED,
                    "the actor is not the subject of the target grant",
                    arkret_wire::ReasonCode::GRANT_RELINQUISH_NOT_SUBJECT,
                    None,
                );
            }
            Some(coland_storage::ConflictCode::CasConflict) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::CasConflict,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::PolicyRevisionRollback) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::PolicyRevisionRollback,
                    res,
                    detail,
                );
            }
            // constraint-schema.md section 8.1: an exhausted hard quota is
            // refused before any business effect, as `rate_limited`.
            Some(coland_storage::ConflictCode::RateLimited) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::RateLimited,
                    res,
                    detail,
                );
            }
            Some(coland_storage::ConflictCode::RealmFrozen) => {
                return crate::error::render_error_code(
                    arkret_wire::ErrorCode::RealmFrozen,
                    res,
                    detail,
                );
            }
            // join-policy.md §4: an entry refused by its rule or gates is one
            // non-enumerating `gate_check_failed`, whatever gate failed.
            Some(coland_storage::ConflictCode::GateCheckFailed) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    crate::error::error_http_status(arkret_wire::ErrorCode::CapabilityDenied),
                    arkret_wire::ErrorCode::CAPABILITY_DENIED,
                    "Realm entry was not admitted",
                    arkret_wire::ReasonCode::GATE_CHECK_FAILED,
                    None,
                );
            }
            // contact-and-direct-conversation.md section 5.5: another unit
            // already closed the founder's slot; carried under `conflict`.
            Some(coland_storage::ConflictCode::DirectConversationSlotAlreadyCommitted) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::CONFLICT,
                    "conflict",
                    detail,
                    coland_storage::ConflictCode::DirectConversationSlotAlreadyCommitted.as_str(),
                    None,
                );
            }
            Some(
                code @ (coland_storage::ConflictCode::DirectConversationFoundingUnitInvalid
                | coland_storage::ConflictCode::DirectConversationSpaceForbidden
                | coland_storage::ConflictCode::CallStateTransitionInvalid
                | coland_storage::ConflictCode::EpochUpdateRequired
                | coland_storage::ConflictCode::MlsActivationRequired
                | coland_storage::ConflictCode::MlsActivationIrreversible
                | coland_storage::ConflictCode::GovernanceBindingMismatch
                | coland_storage::ConflictCode::JoinRulePolicyMismatch
                | coland_storage::ConflictCode::PolicyRevisionGap
                | coland_storage::ConflictCode::PinTargetNotPinned
                | coland_storage::ConflictCode::MimiRoomBindingMigrationProofInvalid
                | coland_storage::ConflictCode::InviteDirectedInviteeMismatch
                | coland_storage::ConflictCode::InviteAlreadyTerminal
                | coland_storage::ConflictCode::StrandNotActive
                | coland_storage::ConflictCode::StrandNotArchived
                | coland_storage::ConflictCode::StrandAlreadyTerminal
                | coland_storage::ConflictCode::SpaceNotActive
                | coland_storage::ConflictCode::SpaceNotArchived
                | coland_storage::ConflictCode::SpaceAlreadyTerminal
                | coland_storage::ConflictCode::SpaceHasLiveDependents
                | coland_storage::ConflictCode::SpaceParentMismatch
                | coland_storage::ConflictCode::SpaceParentCycle
                | coland_storage::ConflictCode::SpaceParentUnreadable
                | coland_storage::ConflictCode::SpaceRealmMismatch
                | coland_storage::ConflictCode::CrossRealmStructuralRelation
                | coland_storage::ConflictCode::GrantExceedsIssuerAuthority
                | coland_storage::ConflictCode::AuthorityRegrantDenied
                | coland_storage::ConflictCode::AuthorityExpiryWidening
                | coland_storage::ConflictCode::AccountabilityGrantMissing
                | coland_storage::ConflictCode::AgentPaused
                | coland_storage::ConflictCode::AgentDeactivated
                | coland_storage::ConflictCode::AgentGrantExceedsKeyScope
                | coland_storage::ConflictCode::AgentRequestedScopeCommitmentInvalid
                | coland_storage::ConflictCode::AgentPcrGenesisDeclarationMissing
                | coland_storage::ConflictCode::ReducerProjectionFailed),
            ) => {
                return crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::CONFLICT,
                    arkret_wire::ErrorCode::FAILED_PRECONDITION,
                    detail,
                    code.as_str(),
                    None,
                );
            }
            // Producer device and signature refusals (device-lifecycle
            // §8.2.2) keep their registered codes on both Event submit
            // operations, including an outcome relayed from the governance
            // Station.
            Some(code) => {
                let registered = match code {
                    coland_storage::ConflictCode::DeviceRevoked => {
                        Some(arkret_wire::ErrorCode::DeviceRevoked)
                    }
                    coland_storage::ConflictCode::DeviceRevocationPending => {
                        Some(arkret_wire::ErrorCode::DeviceRevocationPending)
                    }
                    coland_storage::ConflictCode::DeviceGenerationFenced => {
                        Some(arkret_wire::ErrorCode::DeviceGenerationFenced)
                    }
                    coland_storage::ConflictCode::DeviceUnauthorized => {
                        Some(arkret_wire::ErrorCode::DeviceUnauthorized)
                    }
                    coland_storage::ConflictCode::AppletRevoked => {
                        Some(arkret_wire::ErrorCode::AppletRevoked)
                    }
                    coland_storage::ConflictCode::AppletE2eeJoinUnauthorized => {
                        Some(arkret_wire::ErrorCode::AppletE2eeJoinUnauthorized)
                    }
                    coland_storage::ConflictCode::SignatureInvalid => {
                        Some(arkret_wire::ErrorCode::SignatureInvalid)
                    }
                    coland_storage::ConflictCode::SchemaViolation => {
                        Some(arkret_wire::ErrorCode::SchemaViolation)
                    }
                    _ => None,
                };
                if let Some(registered) = registered {
                    return crate::error::render_error_code(registered, res, detail);
                }
            }
            None => {}
        }
    }
    let (status, code) = match &error {
        ServiceError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        ServiceError::Conflict(_)
            if error.conflict_code()
                == Some(coland_storage::ConflictCode::RecipientQueueAtCapacity) =>
        {
            (StatusCode::FORBIDDEN, "quota_exceeded")
        }
        ServiceError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        ServiceError::SchemaViolation(_) => (
            crate::error::error_http_status(ErrorCode::SchemaViolation),
            ErrorCode::SCHEMA_VIOLATION,
        ),
        ServiceError::MlsApprovalShortfall(_) => unreachable!("frozen Problem was rendered above"),
        ServiceError::UnsupportedEventKind(_) => (
            crate::error::error_http_status(ErrorCode::UnsupportedEventKind),
            ErrorCode::UNSUPPORTED_EVENT_KIND,
        ),
        ServiceError::Database(_) | ServiceError::Internal(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    let detail = if status == StatusCode::INTERNAL_SERVER_ERROR {
        "internal error".to_owned()
    } else {
        error.to_string()
    };
    // The canonical Problem envelope (type, title, status, detail, code), the
    // same one every other refusal of this operation carries.
    crate::error::render_error(res, status, code, &detail);
}

async fn submit_managed_device(
    app_state: &AppState,
    req: &mut Request,
    device: &crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    res: &mut Response,
) {
    no_store(res);
    if device.operation != arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1 {
        return crate::error::render_error_code(
            ErrorCode::Unauthenticated,
            res,
            "managed operation differs from actual route",
        );
    }
    let Some((request, _exact_body)) = parse_self_submission(req, res).await else {
        return;
    };
    let result = app_state
        .authority()
        .submit_managed_device(&device.metadata, &device.authority, request.clone())
        .await
        .and_then(|outcome| {
            outcome
                .validate_for_request(&request)
                .map_err(invalid_application_output)?;
            Ok(outcome)
        });
    match result {
        Ok(outcome) => res.render(Json(outcome)),
        Err(error) => render_service_error(res, error),
    }
}

#[handler]
pub(crate) async fn submit_self(req: &mut Request, depot: &Depot, res: &mut Response) {
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(
        phase = "handler_entered",
        "self submission execution boundary"
    );
    let app_state = match state(depot) {
        Ok(state) => state,
        Err(error) => {
            return crate::error::render_error_code(ErrorCode::InternalError, res, &error);
        }
    };
    if let Ok(control) = depot
        .get_typed::<crate::routing::identity::realm_actor_control::VerifiedRealmActorControl>(
    ) {
        return submit_applet_control(app_state, req, control, res).await;
    }
    if let Ok(device) = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>(
    ) {
        return submit_managed_device(app_state, req, device, res).await;
    }
    if req.headers().contains_key("source-service-id") {
        return submit_realm_actor_service(app_state, req, res).await;
    }
    let Some(session) = crate::routing::auth_or_render(app_state, req, res).await else {
        #[cfg(feature = "conformance-harness")]
        trace_submission_refusal("authentication", "unparsed", "unresolved", None);
        return;
    };
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(
        phase = "authenticated",
        "self submission execution boundary"
    );
    if let Err(error) =
        crate::routing::identity::session_actor::validated_session_actor(app_state, &session).await
    {
        #[cfg(feature = "conformance-harness")]
        trace_submission_refusal("session_actor", "unparsed", "unresolved", None);
        return crate::routing::render_error(
            res,
            error.http_status(),
            error.wire_code(),
            &error.message,
        );
    }
    if let Err(error) = crate::routing::events::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
    ) {
        #[cfg(feature = "conformance-harness")]
        trace_submission_refusal("agent_operation_scope", "unparsed", "agent", None);
        return crate::routing::render_error(
            res,
            error.http_status(),
            error.wire_code(),
            &error.message,
        );
    }
    let Some((request, exact_request_body)) = parse_self_submission(req, res).await else {
        return;
    };
    let authority = app_state.authority();
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(
        phase = "authority_dispatch",
        "self submission execution boundary"
    );
    let result = authority
        .submit_self(&session, request.clone(), &exact_request_body)
        .await
        .and_then(|outcome| {
            outcome
                .validate_for_request(&request)
                .map_err(invalid_application_output)?;
            Ok(outcome)
        });
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(
        phase = "authority_returned",
        "self submission execution boundary"
    );
    #[cfg(feature = "conformance-harness")]
    if let Err(error) = &result {
        let kind_class = match &request {
            SelfAuthoritySubmitRequestBody::Event(value) => {
                submission_kind_class(&value.event.kind)
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(_) => "mls",
            SelfAuthoritySubmitRequestBody::CallFounder(_) => "call_founder",
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(_) => "realm_bootstrap",
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(_) => "direct_founding",
        };
        let actor_class = if session.agent_session().is_some() {
            "agent"
        } else {
            "human"
        };
        trace_submission_refusal("authority_dispatch", kind_class, actor_class, Some(error));
    }
    if let Ok(arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
        arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            ..
        },
    )) = &result
    {
        let event_id = match &request {
            SelfAuthoritySubmitRequestBody::Event(submission) => {
                Some(submission.event.event_id.as_str())
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(submission) => {
                Some(submission.commit_event.event_id.as_str())
            }
            _ => None,
        };
        if let Some(event_id) = event_id {
            // The guarded unit stored the projected Event in the same
            // transaction as its Commit. Broadcast only the durable row: the
            // payload is also consumed by the committed-event live rail.
            match app_state.event_queries().projected_event(event_id).await {
                Ok(Some(projected)) => {
                    let _ = app_state.publish_event_notification(
                        crate::state::EventNotification::event(
                            projected.realm_id.clone(),
                            projected.event_id.clone(),
                            crate::routing::events::projection::projection_event_json(&projected),
                        ),
                    );
                }
                Ok(None) => tracing::warn!(
                    event_id,
                    "committed Event projection is not readable for live wakeup"
                ),
                Err(error) => {
                    tracing::warn!(event_id, %error, "committed Event projection lookup failed for live wakeup")
                }
            }
        }
    }
    if let Err(error @ (ServiceError::Database(_) | ServiceError::Internal(_))) = &result {
        tracing::error!(error = %error, "self authority submission failed internally");
    }
    render_result(res, result);
}

async fn submit_realm_actor_service(state: &AppState, req: &mut Request, res: &mut Response) {
    let operation = arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1;
    if arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
        != Some(operation)
    {
        return crate::error::render_error_code(
            ErrorCode::CapabilityDenied,
            res,
            "creation operation differs from route",
        );
    }
    let service =
        match crate::routing::extensions::applet_bridge::verify_self_control_service(state, req)
            .await
        {
            Ok(service) => service,
            Err(error) => {
                return crate::routing::render_error(
                    res,
                    error.http_status(),
                    error.wire_code(),
                    &error.message,
                );
            }
        };
    let Some((request, _)) = parse_self_submission(req, res).await else {
        return;
    };
    let result = async {
        let SelfAuthoritySubmitRequestBody::Event(submission) = &request else {
            return Err(ServiceError::SchemaViolation(
                "Service creation requires one original Event".into(),
            ));
        };
        let event = &submission.event;
        if !matches!(
            event.kind,
            arkret_wire::EventKind::RealmActorCreate
                | arkret_wire::EventKind::RealmActorRecoveryBegin
                | arkret_wire::EventKind::RealmActorControlReset
        ) || event.actor_id != arkret_wire::ActorId::service(service.service_id.clone())
            || event.executed_by.is_some()
            || service.expires_at <= arkret_canonical::Timestamp::now()
        {
            return Err(ServiceError::Conflict(
                "capability_denied: creation does not match its authenticated Service".into(),
            ));
        }
        let digest = arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&request)
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
        )
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let recovery = matches!(
            event.kind,
            arkret_wire::EventKind::RealmActorRecoveryBegin
                | arkret_wire::EventKind::RealmActorControlReset
        );
        if recovery && submission.approval_signatures.is_some() {
            return Err(ServiceError::SchemaViolation(
                "recovery uses its registered maintenance authority".into(),
            ));
        }
        let replay = if recovery {
            state
                .authority_commits()
                .realm_actor_recovery_replay(event, &digest, &state.service_core_id())
                .await?
                .map(
                    |commit| arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Duplicate,
                        commit,
                    },
                )
        } else {
            let replay = state
                .authority_commits()
                .realm_actor_creation_replay(event, &digest, &state.service_core_id())
                .await;
            if let Err(error) = &replay
                && error.conflict_code() == Some(coland_storage::ConflictCode::SignatureInvalid)
                && let Some(votes) = &submission.approval_signatures
            {
                crate::approval_admission::check_changed_creation_votes(state, submission, votes)
                    .await?;
            }
            let replay = replay?;
            if replay.is_none() {
                let candidate: arkret_models_applet::RealmActorCreatePayload =
                    serde_json::from_value(serde_json::json!(event.payload))
                        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
                if arkret_canonical::Timestamp::now() >= candidate.expires_at {
                    return Err(ServiceError::Conflict(
                        "failed_precondition: Realm actor candidate expired".into(),
                    ));
                }
            }
            replay
        };
        let outcome = if let Some(outcome) = replay {
            outcome
        } else {
            let current =
                crate::routing::extensions::applet_bridge::prepare_event_current(state, event)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::Conflict(
                            "revision_unavailable: creation Service document absent".into(),
                        )
                    })?;
            let producer = coland_storage::AppletEventProducerGuard {
                capture_host: None,
                service_did_document: current.service_did_document,
            };
            let at =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let approvals =
                crate::approval_admission::prepare_event_approvals(state, submission, at).await?;
            let method = arkret_wire::DidUrl::new(
                crate::routing::federation::federation_service_signature_key_id(
                    state.service_did().as_str(),
                ),
            )
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
            if recovery {
                use coland_services::identity::DidResolverPort as _;
                let publication = if event.kind == arkret_wire::EventKind::RealmActorControlReset {
                    let payload: arkret_models_applet::RealmActorControlResetPayload =
                        serde_json::from_value(serde_json::json!(event.payload))
                            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
                    let (_, entries, _) =
                        payload.published_method_history_evidence.webvh_material();
                    let did = entries
                        .last()
                        .and_then(|entry| entry.get("state"))
                        .and_then(|state| state.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            ServiceError::SchemaViolation("published recovery DID absent".into())
                        })?;
                    let did = arkret_wire::Did::new(did.to_owned())
                        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
                    let resolver =
                        crate::state::did_resolver_chain::build_coland_did_resolver(state.config());
                    let current = resolver
                        .resolve_current_external_webvh_state(&did)
                        .await
                        .map_err(|e| {
                            ServiceError::Conflict(format!(
                                "temporarily_unavailable: recovery publication unavailable: {e}"
                            ))
                        })?;
                    Some(arkret_models_identity::ResolutionCommitment {
                        did: current.did,
                        version_id: current.version_id,
                        method_history_head: current.log_head_digest.to_string(),
                    })
                } else {
                    None
                };
                state
                    .authority_commits()
                    .admit_realm_actor_recovery(
                        event,
                        &producer,
                        publication.as_ref(),
                        &state.service_core_id(),
                        method,
                        state.station_signing_key().as_ref(),
                        at,
                        &digest,
                    )
                    .await?
            } else {
                state
                    .authority_commits()
                    .admit_realm_actor_creation(
                        event,
                        &producer,
                        &state.service_core_id(),
                        method,
                        state.station_signing_key().as_ref(),
                        at,
                        approvals.as_ref(),
                        &digest,
                    )
                    .await?
            }
        };
        let outcome =
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
                outcome,
            );
        outcome
            .validate_for_request(&request)
            .map_err(invalid_application_output)?;
        Ok(outcome)
    }
    .await;
    no_store(res);
    render_result(res, result);
}

async fn submit_applet_control(
    app_state: &AppState,
    req: &mut Request,
    control: &crate::routing::identity::realm_actor_control::VerifiedRealmActorControl,
    res: &mut Response,
) {
    let source = &control.carrier;
    let Some((request, _)) = parse_self_submission(req, res).await else {
        return;
    };
    let result = async {
        let SelfAuthoritySubmitRequestBody::Event(submission) = &request else {
            return Err(ServiceError::SchemaViolation(
                "Realm control ingress requires one original Event submission".into(),
            ));
        };
        if control.operation != arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1
            || control.expires_at <= arkret_canonical::Timestamp::now()
            || submission.event.actor_id != source.actor_id
            || !matches!(
                submission.event.kind,
                arkret_wire::EventKind::DeviceAuthorize
                    | arkret_wire::EventKind::DeviceRevoke
                    | arkret_wire::EventKind::RealmActorStatusSet
                    | arkret_wire::EventKind::RealmActorDevicesReset
                    | arkret_wire::EventKind::RealmActorControlUpdate
                    | arkret_wire::EventKind::RealmActorManagerChange
                    | arkret_wire::EventKind::ActorProfileCreate
                    | arkret_wire::EventKind::ActorProfileUpdate
            )
            || (!matches!(
                submission.event.kind,
                arkret_wire::EventKind::ActorProfileCreate
                    | arkret_wire::EventKind::ActorProfileUpdate
                    | arkret_wire::EventKind::RealmActorManagerChange
            ) && submission.approval_signatures.is_some())
        {
            return Err(ServiceError::SchemaViolation(
                "this control command does not match the authenticated subject".into(),
            ));
        }
        let method = arkret_wire::DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                app_state.service_did().as_str(),
            ),
        )
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let request_digest = arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&request)
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
        )
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let replay = app_state
            .authority_commits()
            .realm_actor_control_replay(&submission.event, source, &request_digest)
            .await?;
        let outcome = if let Some(commit) = replay {
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            }
        } else if matches!(
            submission.event.kind,
            arkret_wire::EventKind::ActorProfileCreate | arkret_wire::EventKind::ActorProfileUpdate
        ) {
            let at =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let prepared =
                crate::approval_admission::prepare_event_approvals(app_state, submission, at)
                    .await?;
            app_state
                .authority_commits()
                .admit_realm_actor_profile(
                    &submission.event,
                    source,
                    &app_state.service_core_id(),
                    method,
                    app_state.station_signing_key().as_ref(),
                    at,
                    prepared.as_ref(),
                    &request_digest,
                )
                .await?
        } else if matches!(
            submission.event.kind,
            arkret_wire::EventKind::RealmActorStatusSet
                | arkret_wire::EventKind::RealmActorDevicesReset
                | arkret_wire::EventKind::RealmActorControlUpdate
                | arkret_wire::EventKind::RealmActorManagerChange
                | arkret_wire::EventKind::DeviceRevoke
        ) {
            let publication = if matches!(
                submission.event.kind,
                arkret_wire::EventKind::RealmActorControlUpdate
                    | arkret_wire::EventKind::RealmActorManagerChange
            ) {
                use coland_services::identity::DidResolverPort as _;
                let next_resolution =
                    if submission.event.kind == arkret_wire::EventKind::RealmActorManagerChange {
                        serde_json::from_value::<
                            arkret_models_applet::RealmActorManagerChangePayload,
                        >(serde_json::json!(submission.event.payload))
                        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?
                        .next_resolution
                    } else {
                        serde_json::from_value::<
                            arkret_models_applet::RealmActorControlUpdatePayload,
                        >(serde_json::json!(submission.event.payload))
                        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?
                        .next_resolution
                    };
                let resolver =
                    crate::state::did_resolver_chain::build_coland_did_resolver(app_state.config());
                let current = resolver
                    .resolve_current_external_webvh_state(&next_resolution.did)
                    .await
                    .map_err(|e| {
                        ServiceError::Conflict(format!(
                            "temporarily_unavailable: control publication unavailable: {e}"
                        ))
                    })?;
                Some(arkret_models_identity::ResolutionCommitment {
                    did: current.did,
                    version_id: current.version_id,
                    method_history_head: current.log_head_digest.to_string(),
                })
            } else {
                None
            };
            let at =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let (manager, prepared) = if submission.event.kind
                == arkret_wire::EventKind::RealmActorManagerChange
            {
                let current = crate::routing::extensions::applet_bridge::prepare_event_current(
                    app_state,
                    &submission.event,
                )
                .await?
                .ok_or_else(|| {
                    ServiceError::Conflict("receiving Service document unavailable".into())
                })?;
                let prepared =
                    crate::approval_admission::prepare_event_approvals(app_state, submission, at)
                        .await?;
                (
                    Some(coland_storage::AppletEventProducerGuard {
                        capture_host: None,
                        service_did_document: current.service_did_document,
                    }),
                    prepared,
                )
            } else {
                (None, None)
            };
            app_state
                .authority_commits()
                .admit_realm_actor_owner_control(
                    &submission.event,
                    source,
                    publication.as_ref(),
                    manager.as_ref(),
                    prepared.as_ref(),
                    &app_state.service_core_id(),
                    method,
                    app_state.station_signing_key().as_ref(),
                    at,
                    &request_digest,
                )
                .await?
        } else {
            let outcome = app_state
                .authority_commits()
                .admit_applet_managed_device_authorization(
                    &submission.event,
                    source,
                    &app_state.service_core_id(),
                    method,
                    app_state.station_signing_key().as_ref(),
                    &request_digest,
                )
                .await?;
            use coland_services::authority_commit::AuthorityEventAdmissionOutcome;

            match outcome {
                AuthorityEventAdmissionOutcome::Committed(commit) => {
                    arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit,
                    }
                }
                AuthorityEventAdmissionOutcome::Duplicate(commit) => {
                    arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Duplicate,
                        commit,
                    }
                }
                AuthorityEventAdmissionOutcome::NotCurrentAuthority => {
                    return Err(ServiceError::Conflict(
                        "stale_realm_authority: subject Realm is not governed here".into(),
                    ));
                }
            }
        };
        let outcome =
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
                outcome,
            );
        outcome
            .validate_for_request(&request)
            .map_err(invalid_application_output)?;
        Ok(outcome)
    }
    .await;
    if let Err(error @ (ServiceError::Database(_) | ServiceError::Internal(_))) = &result {
        tracing::error!(error = %error, "Realm control submission failed internally");
    }
    render_result(res, result);
}

#[handler]
async fn scan_stream(req: &mut Request, depot: &Depot, res: &mut Response) {
    let mut signatures = None;
    for (key, value) in
        url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
    {
        if key != "include_authority_signatures"
            || signatures.is_some()
            || !matches!(value.as_ref(), "true" | "false")
        {
            return crate::error::render_error_code(
                ErrorCode::ParamInvalid,
                res,
                "invalid stream scan query",
            );
        }
        signatures = Some(value == "true");
    }
    let originals = signatures.unwrap_or(false);
    let app_state = match state(depot) {
        Ok(state) => state,
        Err(error) => {
            return crate::error::render_error_code(ErrorCode::InternalError, res, &error);
        }
    };
    if let Ok(device) = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>(
    ) {
        let Some(request) = parse_closed_body::<StreamScanRequestBody>(req, res).await else {
            return;
        };
        match native_stream_scan(app_state, device, request, originals).await {
            Ok(outcome) => {
                no_store(res);
                salvo::Scribe::render(outcome, res);
            }
            Err(error) => crate::routing::render_error(
                res,
                error.http_status(),
                error.wire_code(),
                &error.message,
            ),
        }
        return;
    }
    let Some(session) = crate::routing::auth_or_render(app_state, req, res).await else {
        #[cfg(feature = "conformance-harness")]
        trace_stream_read_refusal("authentication", "other", None);
        return;
    };
    let actor =
        match crate::routing::identity::session_actor::validated_session_actor(app_state, &session)
            .await
        {
            Ok(actor) => actor,
            Err(error) => {
                #[cfg(feature = "conformance-harness")]
                trace_stream_read_refusal(
                    "session_actor",
                    "other",
                    ErrorCode::from_wire(error.wire_code()),
                );
                return crate::routing::render_error(
                    res,
                    error.http_status(),
                    error.wire_code(),
                    &error.message,
                );
            }
        };
    if let Err(error) = crate::routing::events::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
    ) {
        #[cfg(feature = "conformance-harness")]
        trace_stream_read_refusal(
            "agent_operation_scope",
            "other",
            ErrorCode::from_wire(error.wire_code()),
        );
        return crate::routing::render_error(
            res,
            error.http_status(),
            error.wire_code(),
            &error.message,
        );
    }
    let Some(request) = parse_closed_body::<StreamScanRequestBody>(req, res).await else {
        return;
    };
    if let Err(error) = request.validate() {
        return crate::error::render_error_code(
            ErrorCode::SchemaViolation,
            res,
            &validation_error(error),
        );
    }
    // Stream readability is decided for an Account member; an actor with no
    // Account has no readable interval on any Realm stream here.
    let Some(account) = actor.as_account_id() else {
        #[cfg(feature = "conformance-harness")]
        trace_stream_read_refusal(
            "account_actor_required",
            diagnostic_stream_class(&request),
            Some(ErrorCode::CapabilityDenied),
        );
        return crate::error::render_error_code(
            ErrorCode::CapabilityDenied,
            res,
            "the stream is not readable by this caller",
        );
    };
    if let Some(outcome) =
        crate::routing::events::pcr_history::page(app_state, &session, &request, originals).await
    {
        match outcome {
            Ok(outcome) => {
                no_store(res);
                salvo::Scribe::render(outcome, res);
            }
            Err(error) => render_self_scan_target_error(res, error),
        }
        return;
    }
    if session.agent_session().is_some()
        && let arkret_wire::StreamRef::Realm { realm_id } = &request.stream_ref
    {
        match app_state
            .authority_commits()
            .current_authority(realm_id)
            .await
        {
            Ok(Some(authority)) if authority.service_id != app_state.service_core_id() => {
                if let Err(error) = hosted_project_scan(
                    app_state,
                    &session,
                    account,
                    &authority.service_id,
                    &request,
                    req,
                    res,
                )
                .await
                {
                    crate::routing::render_error(
                        res,
                        error.http_status(),
                        error.wire_code(),
                        &error.message,
                    );
                }
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) => return render_self_scan_target_error(res, self_scan_target_not_found()),
            Err(_) => {
                return crate::error::render_error_code(
                    ErrorCode::TemporarilyUnavailable,
                    res,
                    "governing history authority is unavailable",
                );
            }
        }
    }
    let result = app_state
        .authority()
        .scan_stream_for_account(account, request.clone())
        .await;
    tracing::debug!(target: "sync_network",
        after_position = match request.direction { arkret_wire::StreamScanDirection::After(position) => position, _ => None },
        stream_kind = match request.stream_ref { arkret_wire::StreamRef::Realm {..} => "realm", _ => "unknown" },
        "authorized stream scan direction");
    let is_sidecar = match app_state
        .authority_commits()
        .sidecar_private_realm_id(&request.stream_ref.scope_ref())
        .await
    {
        Ok(value) => value.is_some(),
        Err(error) => {
            render_service_error(res, error);
            return;
        }
    };
    if session.agent_session().is_some()
        && is_sidecar
        && let Ok(coland_storage::AccountStreamScan::Page(page)) = &result
    {
        let input = coland_storage::AccountContentDeliveryInput {
            realms: request.stream_ref.realm_id().cloned().into_iter().collect(),
            stream_scans: vec![(request.clone(), page.clone())],
            ..Default::default()
        };
        let output =
            match crate::routing::events::sync::content_delivery_guard(app_state, &session, &input)
                .await
            {
                Ok(Some(guard)) => coland_http::result::guarded_json_ok(
                    SelfScan(page.clone(), originals),
                    Some(guard),
                ),
                Ok(None) => Err(crate::error::AppError::capability_denied(
                    "no private delivery authority",
                )),
                Err(error) => Err(error),
            };
        match output {
            Ok(output) => {
                no_store(res);
                salvo::Scribe::render(output, res);
            }
            Err(error) => render_self_scan_target_error(res, error),
        }
        return;
    }
    render_stream_scan(res, &request, result, originals);
}

/// A loopback-only conformance observer postpones one actual transport poll.
/// It receives no request data and cannot grant or override authorization.
#[cfg(feature = "conformance-harness")]
async fn observe_agent_history_handoff(state: &AppState) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(address) = state.config().probes.agent_history_handoff else {
        return Ok(());
    };
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        let mut connection = tokio::net::TcpStream::connect(address).await?;
        connection.write_u8(1).await?;
        if connection.read_u8().await? != 1 {
            return Err(std::io::Error::other("history observation cancelled"));
        }
        Ok(())
    })
    .await
    .map_err(|_| std::io::Error::other("history observation timed out"))?
}

/// Revalidate an archived original against the current project generation when
/// its bytes are handed to transport. A reference read never advances a cursor.
struct ProjectSnapshotDelivery {
    state: AppState,
    session: coland_services::identity::SessionIdentityState,
    account: arkret_wire::AccountId,
    governor: arkret_wire::DidCoreId,
    secret: String,
    input: coland_storage::AccountContentDeliveryInput,
    snapshot: arkret_wire::RealmStateSnapshot,
    scan: StreamScanRequestBody,
    held: Option<Box<dyn coland_storage::HostedAgentHistoryRead>>,
}

impl ProjectSnapshotDelivery {
    async fn current_cut(
        &mut self,
    ) -> Result<Box<dyn coland_storage::HostedAgentHistoryRead>, crate::error::AppError> {
        let denied = || crate::error::AppError::capability_denied("project history is unavailable");
        let unavailable = || {
            crate::app_error!(
                RealmStateSnapshotUnavailable,
                "the archived project generation is unavailable",
            )
        };
        let grant = self.session.session_grant.as_ref().ok_or_else(denied)?;
        crate::routing::identity::auth::revalidate_current_read_session(
            &self.state,
            &self.session,
            Some(&self.secret),
        )
        .await
        .map_err(|_| denied())?;
        let (query, mut held) = self
            .state
            .authority_commits()
            .prepare_hosted_agent_history(
                &self.account,
                &self.state.service_core_id(),
                &self.scan,
                &grant.id,
                &self.input,
            )
            .await
            .map_err(|_| denied())?;
        if self
            .snapshot
            .active_realm_member_revision(&arkret_wire::ActorId::account(self.account.clone()))
            .is_none_or(|revision| revision.commit_id != query.membership_commit_id)
        {
            return Err(unavailable());
        }
        crate::state::read_foreign_project_page(
            &self.state,
            &self.governor,
            &self.session,
            &self.secret,
            &query,
            &mut *held,
            Some(&self.snapshot),
        )
        .await?;
        Ok(held)
    }
}

#[async_trait::async_trait]
impl coland_storage::AccountContentDeliveryGuard for ProjectSnapshotDelivery {
    async fn prepare_handoff(&mut self) -> bool {
        let Ok(mut held) = self.current_cut().await else {
            return false;
        };
        if !held.prepare_handoff().await {
            return false;
        }
        self.held = Some(held);
        true
    }
    async fn finish(mut self: Box<Self>) -> coland_storage::PersistenceResult<()> {
        if let Some(held) = self.held.take() {
            held.discard().await?;
        }
        Ok(())
    }
}

pub(crate) async fn project_snapshot_guard(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    account: &arkret_wire::AccountId,
    governor: arkret_wire::DidCoreId,
    req: &Request,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> Result<Box<dyn coland_storage::AccountContentDeliveryGuard>, crate::error::AppError> {
    let denied = || crate::error::AppError::capability_denied("project history is unavailable");
    let basis = snapshot.history_basis.as_ref().ok_or_else(denied)?;
    if basis.account_id != *account
        || !matches!(basis.stream_ref, arkret_wire::StreamRef::Realm { .. })
    {
        return Err(denied());
    }
    let secret = coland_http::util::dpop_token(req)
        .ok_or_else(denied)?
        .to_owned();
    let mut input = coland_storage::AccountContentDeliveryInput::default();
    crate::routing::events::sync::bind_agent_delivery_endpoint(
        state,
        session,
        &arkret_wire::ActorId::account(account.clone()),
        account,
        &mut input,
    )
    .await?;
    let mut delivery = ProjectSnapshotDelivery {
        state: state.clone(),
        session: session.clone(),
        account: account.clone(),
        governor,
        secret,
        input,
        snapshot: snapshot.clone(),
        scan: StreamScanRequestBody {
            stream_ref: basis.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::Before(None),
            limit: 1,
        },
        held: None,
    };
    delivery
        .current_cut()
        .await?
        .discard()
        .await
        .map_err(|_| denied())?;
    Ok(Box::new(delivery))
}

async fn hosted_project_scan(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    account: &arkret_wire::AccountId,
    governor: &arkret_wire::DidCoreId,
    scan: &StreamScanRequestBody,
    req: &Request,
    res: &mut Response,
) -> Result<(), crate::error::AppError> {
    let denied = || crate::error::AppError::capability_denied("Agent history is unavailable");
    let secret = coland_http::util::dpop_token(req)
        .ok_or_else(denied)?
        .to_owned();
    let session_id = session
        .session_grant
        .as_ref()
        .ok_or_else(denied)?
        .id
        .clone();
    let actor = arkret_wire::ActorId::account(account.clone());
    let mut input = coland_storage::AccountContentDeliveryInput::default();
    crate::routing::events::sync::bind_agent_delivery_endpoint(
        state, session, &actor, account, &mut input,
    )
    .await?;
    crate::routing::identity::auth::revalidate_current_read_session(state, session, Some(&secret))
        .await
        .map_err(|cause| {
            tracing::warn!(
                status = cause.0.as_u16(),
                code = cause.1,
                "hosted project history session revalidation failed"
            );
            denied()
        })?;
    // Check eligibility before accepting a streaming response. Release the cut
    // while the response is waiting for a transport poll.
    let (initial, mut preflight) = state
        .authority_commits()
        .prepare_hosted_agent_history(account, &state.service_core_id(), scan, &session_id, &input)
        .await
        .map_err(|cause| {
            tracing::warn!(?cause, "hosted project history preparation failed");
            self_scan_target_not_found()
        })?;
    // Resolve the governing floor before accepting the request. Business bytes
    // are requested only after dispatch, under fresh cuts at both Stations.
    if let Err(error) = crate::state::verify_foreign_project_history(
        state,
        governor,
        session,
        &secret,
        &initial,
        &mut *preflight,
        None,
    )
    .await
    {
        // A fresh session failure belongs to the operation, not the target.
        crate::routing::identity::auth::revalidate_current_read_session(
            state,
            session,
            Some(&secret),
        )
        .await
        .map_err(|_| denied())?;
        return Err(normalize_self_scan_target_error(error));
    }
    preflight.discard().await.map_err(|_| denied())?;
    let state = state.clone();
    let session = session.clone();
    let account = account.clone();
    let governor = governor.clone();
    let scan = scan.clone();
    let originals = req
        .query::<bool>("include_authority_signatures")
        .unwrap_or(false);
    no_store(res);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        salvo::http::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res.stream(async_stream::stream! {
        let refused = || std::io::Error::other("Agent history delivery is unavailable");
        let delivery = async {
            #[cfg(feature = "conformance-harness")]
            observe_agent_history_handoff(&state).await?;
            crate::routing::identity::auth::revalidate_current_read_session(
                &state, &session, Some(&secret),
            )
            .await
            .map_err(|_| refused())?;
            let (query, mut guard) = state.authority_commits()
                .prepare_hosted_agent_history(
                    &account, &state.service_core_id(), &scan, &session_id, &input,
                )
                .await
                .map_err(|_| refused())?;
            let page = crate::state::read_foreign_project_page(
                &state, &governor, &session, &secret, &query, &mut *guard, None,
            )
            .await
            .map_err(|_| refused())?;
            let bytes = arkret_canonical::canonical_json_bytes(&SelfScan(page,originals)).map_err(|_| refused())?;
            crate::routing::identity::auth::revalidate_current_read_session(
                &state, &session, Some(&secret),
            )
            .await
            .map_err(|_| refused())?;
            if !guard.prepare_handoff().await {
                return Err(refused());
            }
            Ok((bytes::Bytes::from(bytes), guard))
        }.await;
        match delivery {
            Ok((bytes, guard)) => {
                yield Ok::<_, std::io::Error>(bytes);
                if guard.finish().await.is_err() {
                    yield Err(refused());
                }
            }
            Err(error) => yield Err(error),
        }
    });
    Ok(())
}

async fn native_stream_scan(
    state: &AppState,
    device: &crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    request: StreamScanRequestBody,
    originals: bool,
) -> coland_http::result::GuardedJsonResult<SelfScan> {
    let unavailable = self_scan_target_not_found;
    request
        .validate()
        .map_err(|e| coland_http::error::AppError::schema_violation(e.to_string()))?;
    if device.operation != arkret_wire::ServiceOperationId::SelfCommittedEventReadScanV1 {
        return Err(coland_http::error::AppError::capability_denied(
            "managed Device lacks the scan operation",
        ));
    }
    if request.stream_ref.scope_ref() != device.metadata.effective_scope
        || !matches!(
            device.metadata.effective_scope,
            arkret_wire::ScopeRef::Realm { .. }
        )
    {
        return Err(unavailable());
    }
    let result = state
        .authority_commits()
        .scan_stream_for_actor(
            &request,
            &device.authority.actor_id,
            &state.service_core_id(),
        )
        .await
        .map_err(|error| {
            if error.is_not_found()
                || error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied)
            {
                unavailable()
            } else {
                crate::error::AppError::new(
                    ErrorCode::TemporarilyUnavailable,
                    "stream read is unavailable",
                )
            }
        })?;
    let outcome = match result {
        coland_storage::AccountStreamScan::Page(outcome) => outcome,
        coland_storage::AccountStreamScan::NotAuthorized => return Err(unavailable()),
        coland_storage::AccountStreamScan::Unproved(_) => {
            return Err(crate::error::AppError::new(
                ErrorCode::TemporarilyUnavailable,
                "the caller's readable interval cannot be proved at this cut",
            ));
        }
    };
    let outcome = outcome
        .into_effective_scope(&device.metadata.effective_scope)
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    outcome
        .validate_for_request(&request)
        .map_err(|_| unavailable())?;
    let input = coland_storage::AccountContentDeliveryInput {
        realms: request.stream_ref.realm_id().cloned().into_iter().collect(),
        stream_scans: vec![(request, outcome.clone())],
        ..Default::default()
    };
    let guard = crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(
        state, device, input,
    )
    .await
    .map_err(|_| unavailable())?;
    coland_http::result::guarded_json_ok(SelfScan(outcome, originals), Some(guard))
}

const SELF_SCAN_NOT_FOUND: &str = "committed stream not found";

fn self_scan_target_not_found() -> crate::error::AppError {
    crate::error::AppError::not_found(SELF_SCAN_NOT_FOUND)
}

fn normalize_self_scan_target_error(error: crate::error::AppError) -> crate::error::AppError {
    if matches!(
        error.http_status(),
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ) {
        return self_scan_target_not_found();
    }
    error
}

fn render_self_scan_target_error(res: &mut Response, error: crate::error::AppError) {
    let error = normalize_self_scan_target_error(error);
    crate::routing::render_error(res, error.http_status(), error.wire_code(), &error.message);
}

/// Render one caller-scoped scan decision. Target denials share `not_found`;
/// an interval this Station cannot prove fails closed as `temporarily_unavailable`.
fn render_stream_scan(
    res: &mut Response,
    request: &StreamScanRequestBody,
    result: ServiceResult<coland_storage::AccountStreamScan>,
    originals: bool,
) {
    match result {
        Ok(coland_storage::AccountStreamScan::Page(outcome)) => {
            if let Err(error) = outcome.validate_for_request(request) {
                return render_service_error(res, invalid_application_output(error));
            }
            no_store(res);
            res.render(Json(SelfScan(outcome, originals)));
        }
        Ok(coland_storage::AccountStreamScan::NotAuthorized) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "stream_readability",
                diagnostic_stream_class(request),
                Some(ErrorCode::NotFound),
            );
            render_self_scan_target_error(res, self_scan_target_not_found());
        }
        Ok(coland_storage::AccountStreamScan::Unproved(reason)) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "interval_unproved",
                diagnostic_stream_class(request),
                Some(ErrorCode::TemporarilyUnavailable),
            );
            tracing::info!(stream_ref=?request.stream_ref, reason,
                "stream scan interval is not provable at this cut");
            crate::error::render_error_code(
                ErrorCode::TemporarilyUnavailable,
                res,
                "the caller's readable interval cannot be proved at this cut",
            );
        }
        Err(error) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "scan_storage",
                diagnostic_stream_class(request),
                error
                    .conflict_code()
                    .and_then(|code| ErrorCode::from_wire(code.as_str())),
            );
            if matches!(&error, ServiceError::NotFound(_))
                || error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied)
            {
                render_self_scan_target_error(res, self_scan_target_not_found());
            } else {
                render_service_error(res, error);
            }
        }
    }
}
fn render_peer_stream_scan(
    res: &mut Response,
    request: &StreamScanRequestBody,
    result: ServiceResult<coland_storage::PeerStreamScan>,
) {
    match result {
        Ok(coland_storage::PeerStreamScan::Page(outcome)) => {
            if let Err(error) = outcome.validate_for_request(request) {
                return render_service_error(res, invalid_application_output(error));
            }
            no_store(res);
            res.render(Json(outcome));
        }
        Ok(coland_storage::PeerStreamScan::NotAuthorized) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "stream_readability",
                diagnostic_stream_class(request),
                Some(ErrorCode::CapabilityDenied),
            );
            crate::error::render_error_code(
                ErrorCode::CapabilityDenied,
                res,
                "the stream is not readable by this caller",
            );
        }
        Ok(coland_storage::PeerStreamScan::Unproved(reason)) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "interval_unproved",
                diagnostic_stream_class(request),
                Some(ErrorCode::TemporarilyUnavailable),
            );
            tracing::info!(stream_ref=?request.stream_ref, reason,
                "stream scan interval is not provable at this cut");
            crate::error::render_error_code(
                ErrorCode::TemporarilyUnavailable,
                res,
                "the caller's readable interval cannot be proved at this cut",
            );
        }
        Err(error) => {
            #[cfg(feature = "conformance-harness")]
            trace_stream_read_refusal(
                "scan_storage",
                diagnostic_stream_class(request),
                error
                    .conflict_code()
                    .and_then(|code| ErrorCode::from_wire(code.as_str())),
            );
            render_service_error(res, error);
        }
    }
}

/// `POST /_arkret/peer/streams/scan`. The caller is the peer Station proved
/// by the RFC 9421 service signature (with the inbound deny policy); the
/// source identity is independent of the body. Replication and delivery to
/// one hosted Agent have distinct governing authorization cuts.
#[handler]
async fn peer_scan_stream(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let app_state = match state(depot) {
        Ok(state) => state.clone(),
        Err(error) => {
            return crate::error::render_error_code(ErrorCode::InternalError, res, &error);
        }
    };
    let peer = match crate::routing::events::peer::authenticated_peer_context(&app_state, req, true)
        .await
    {
        Ok(peer) => peer,
        Err(error) => return error.write(req, depot, res).await,
    };
    use arkret_models_kernel::authority_commit::PeerStreamScanRequestBody;
    let Some((body, raw)) = parse_exact_closed_body::<PeerStreamScanRequestBody>(req, res).await
    else {
        return;
    };
    let request = match body {
        PeerStreamScanRequestBody::Replication(scan) => {
            if app_state
                .authority_commits()
                .sidecar_private_realm_id(&scan.stream_ref.scope_ref())
                .await
                .unwrap_or(None)
                .is_some()
            {
                return crate::error::render_error_code(
                    ErrorCode::CapabilityDenied,
                    res,
                    "private stream unavailable",
                );
            }
            scan
        }
        PeerStreamScanRequestBody::HeadFreshness(query) => {
            use arkret_models_kernel::authority_commit::{
                ProjectHead, ProjectHeadFreshnessUnsigned, ProjectHeadStatus,
            };
            no_store(res);
            if raw.len() > 16 * 1024 || query.validate().is_err() {
                return crate::error::render_error_code(
                    ErrorCode::SchemaViolation,
                    res,
                    "invalid project head batch",
                );
            }
            let governor = app_state.service_core_id();
            let destination = &peer.source_service_id;
            let evaluated_at = crate::wire::now();
            let rows = match app_state
                .authority_commits()
                .project_heads(&query.realm_ids, destination, &governor)
                .await
            {
                Ok(rows) => rows,
                Err(error) => return render_service_error(res, error),
            };
            let heads = query
                .realm_ids
                .iter()
                .cloned()
                .zip(rows)
                .map(|(realm_id, row)| match row {
                    Some((governance_generation, head)) => ProjectHead::Visible {
                        realm_id,
                        governance_generation,
                        stream_position: head.stream_position,
                        commit_id: head.commit_id,
                    },
                    None => ProjectHead::Restricted {
                        realm_id,
                        status: ProjectHeadStatus::Restricted,
                    },
                })
                .collect();
            let body = ProjectHeadFreshnessUnsigned {
                branch: query.branch,
                request_nonce: query.request_nonce.clone(),
                destination_station_id: destination.clone(),
                evaluated_at,
                expires_at: evaluated_at
                    + jiff::SignedDuration::from_millis(
                        arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness
                            .rule()
                            .max_lifetime_ms
                            .expect("project lease lifetime"),
                    ),
                heads,
            };
            let method = match arkret_wire::DidUrl::new(
                crate::routing::federation::federation_service_signature_key_id(
                    app_state.service_did().as_str(),
                ),
            ) {
                Ok(method) => method,
                Err(error) => return render_service_error(res, invalid_application_output(error)),
            };
            let signature = match arkret_signatures::detached_object::sign_detached_object(
                &body,
                arkret_wire::DetachedSignatureContext::ProjectHeadFreshness,
                method,
                evaluated_at,
                app_state.station_signing_key().as_ref(),
            ) {
                Ok(signature) => signature,
                Err(error) => return render_service_error(res, invalid_application_output(error)),
            };
            let response = body.into_signed(signature);
            if let Err(error) =
                response.validate_for_request(&query, &governor, destination, crate::wire::now())
            {
                return render_service_error(res, invalid_application_output(error));
            }
            res.render(Json(response));
            return;
        }
        PeerStreamScanRequestBody::OwnedAgent(agent) => {
            no_store(res);
            match app_state
                .authority_commits()
                .scan_for_remote_owned_agent(
                    &agent,
                    &peer.source_service_id,
                    &app_state.service_core_id(),
                )
                .await
            {
                Ok((page, guard)) => {
                    match coland_http::result::guarded_json_ok(page, Some(guard)) {
                        Ok(output) => salvo::Scribe::render(output, res),
                        Err(error) => error.write(req, depot, res).await,
                    }
                }
                Err(error) => render_service_error(res, error),
            }
            return;
        }
    };
    if let Err(error) = request.validate() {
        return crate::error::render_error_code(
            ErrorCode::SchemaViolation,
            res,
            &validation_error(error),
        );
    }
    let result = app_state
        .authority()
        .scan_stream_for_peer(&peer, request.clone())
        .await;
    render_peer_stream_scan(res, &request, result);
}

#[handler]
async fn peer_handoff(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let app_state = match state(depot) {
        Ok(state) => state.clone(),
        Err(error) => {
            return crate::error::render_error_code(ErrorCode::InternalError, res, &error);
        }
    };
    let peer = match crate::routing::events::peer::authenticated_peer_context(&app_state, req, true)
        .await
    {
        Ok(peer) => peer,
        Err(error) => return error.write(req, depot, res).await,
    };
    let Some(request) = parse_closed_body::<
        arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody,
    >(req, res)
    .await
    else {
        return;
    };
    // The application checks fixed-governance eligibility from the original
    // genesis before validating a successor bundle. Its typed precondition
    // refusal must retain the same error code at the HTTP boundary.
    let result = app_state
        .authority()
        .install_authority_handoff(&peer, request)
        .await;
    no_store(res);
    render_result(res, result);
}

#[handler]
async fn authority_bundle(req: &mut Request, depot: &Depot, res: &mut Response) {
    let Some(request) = parse_closed_body::<RealmAuthorityBundleRequestBody>(req, res).await else {
        return;
    };
    if let Err(error) = request.validate() {
        return crate::error::render_error_code(
            ErrorCode::SchemaViolation,
            res,
            &validation_error(error),
        );
    }
    if let Ok(app) = state(depot) {
        match app
            .principal_directory()
            .principal_resolution_for_realm(&request.realm_id)
            .await
        {
            Ok(Some(origin))
                if arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
                    .is_ok_and(|g| g.is_human()) =>
            {
                return crate::error::render_error_code(
                    ErrorCode::NotFound,
                    res,
                    "Realm authority not found",
                );
            }
            Err(error) => {
                tracing::debug!(%error,"private inception lookup unavailable");
                return crate::error::render_error_code(
                    ErrorCode::NotFound,
                    res,
                    "Realm authority not found",
                );
            }
            _ => {}
        }
    }
    let authority = match state(depot) {
        Ok(state) => state.authority(),
        Err(error) => {
            return crate::error::render_error_code(ErrorCode::InternalError, res, &error);
        }
    };
    let result = authority
        .authority_bundle(request.clone())
        .await
        .and_then(|outcome| {
            outcome
                .validate_for_request(&request, arkret_canonical::Timestamp::now())
                .map_err(invalid_application_output)?;
            match arkret_wire::GenesisGovernance::from_genesis(&outcome.genesis_event) {
                Ok(governance) if !governance.is_human() => Ok(outcome),
                _ => Err(ServiceError::NotFound("Realm authority not found".into())),
            }
        });
    match result {
        Ok(bundle) => {
            no_store(res);
            res.render(Json(bundle));
        }
        // Human PCRs and absent Realms have the same non-enumerating refusal.
        Err(ServiceError::NotFound(_)) => {
            crate::error::render_error_code(ErrorCode::NotFound, res, "Realm authority not found")
        }
        Err(error) => render_service_error(res, error),
    }
}

#[cfg(test)]
mod tests {
    use salvo::test::{ResponseExt as _, TestClient};

    use super::*;

    #[test]
    fn occupied_invite_problem_binds_only_the_exact_occupant() {
        let id = arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        let problem = occupied_invite_problem(&ServiceError::Conflict(format!(
            "invite_live_target_occupied: {id}"
        )))
        .unwrap();
        assert_eq!(problem.status, 409);
        let details = problem
            .invite_live_target_occupied_details()
            .unwrap()
            .unwrap();
        assert_eq!(details.create_event_id(), &id);
        assert_eq!(
            details.invite_id(),
            &arkret_wire::InviteId::from_event_id(&id)
        );
        for other in [
            format!("failed_precondition: {id}"),
            "invite_live_target_occupied: unconfirmed".into(),
        ] {
            assert!(occupied_invite_problem(&ServiceError::Conflict(other)).is_none());
        }
    }

    #[tokio::test]
    async fn poll_close_by_non_creator_renders_canonical_forbidden_problem() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(arkret_wire::ReasonCode::POLL_CLOSE_NOT_CREATOR.into()),
        );
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
        let problem: arkret_wire::Problem = res.take_json().await.unwrap();
        assert_eq!(problem.error_code(), Some(ErrorCode::CapabilityDenied));
        assert_eq!(problem.extensions["reason_code"], "poll_close_not_creator");
    }

    #[tokio::test]
    async fn direct_handoff_eligibility_refusal_retains_failed_precondition() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "failed_precondition: Direct Conversation governance cannot transfer".to_owned(),
            ),
        );
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let body: serde_json::Value = res.take_json().await.unwrap();
        assert_eq!(
            body["type"],
            "https://arkret.org/problems/failed_precondition"
        );
        assert_eq!(body["status"], 409);
    }

    #[test]
    fn mounted_authority_routes_are_the_registered_canonical_paths() {
        for (path, operation) in [
            (
                "/_arkret/self/streams/scan",
                arkret_wire::ServiceOperationId::SelfCommittedEventReadScanV1,
            ),
            (
                "/_arkret/peer/streams/scan",
                arkret_wire::ServiceOperationId::PeerCommittedEventReadScanV1,
            ),
            (
                "/_arkret/open/realm-authority-bundles/resolve",
                arkret_wire::ServiceOperationId::OpenRealmAuthorityBundleReadResolveV1,
            ),
        ] {
            let descriptor = operation.descriptor();
            assert_eq!(descriptor.http_path, path);
            assert_eq!(descriptor.http_method, "POST");
        }
    }

    #[tokio::test]
    async fn event_identity_mismatch_renders_schema_violation_not_duplicate_conflict() {
        for detail in [
            "event_id_digest_mismatch",
            "event_id_digest_mismatch: carried Event ID differs from its preimage",
        ] {
            let mut res = Response::new();
            render_service_error(&mut res, ServiceError::Conflict(detail.to_owned()));
            assert_eq!(res.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
            let body: serde_json::Value = res.take_json().await.expect("problem body");
            assert_eq!(body["status"], 422);
            assert_eq!(body["type"], "https://arkret.org/problems/schema_violation");
            assert_eq!(body["reason_code"], "event_id_digest_mismatch");
        }
    }

    #[tokio::test]
    async fn snapshot_capacity_overflow_renders_the_registered_precondition_reason() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "snapshot_capacity_exceeded: candidate Realm snapshot exceeds 8 MiB".to_owned(),
            ),
        );
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res)
            .await
            .expect("problem body");
        assert_eq!(body["status"], 409);
        assert_eq!(
            body["type"],
            "https://arkret.org/problems/failed_precondition"
        );
        assert_eq!(body["reason_code"], "snapshot_capacity_exceeded");
    }

    #[tokio::test]
    async fn membership_fsm_failure_renders_registered_reason() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "invalid_membership_transition: membership transition is not a listed edge"
                    .to_owned(),
            ),
        );
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res).await.unwrap();
        assert_eq!(
            body["type"],
            "https://arkret.org/problems/failed_precondition"
        );
        assert_eq!(body["reason_code"], "invalid_membership_transition");
    }

    #[tokio::test]
    async fn recovery_actor_mismatch_retains_the_registered_authentication_error() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "unauthenticated: recovery credential does not bind the exact original Account"
                    .to_owned(),
            ),
        );
        assert_eq!(res.status_code, Some(StatusCode::UNAUTHORIZED));
        let body: serde_json::Value = res.take_json().await.expect("problem body");
        assert_eq!(body["type"], "https://arkret.org/problems/unauthenticated");
    }

    #[tokio::test]
    async fn approval_nonce_rebinding_renders_registered_precondition_reason() {
        let mut res = Response::new();
        render_service_error(&mut res, ServiceError::Conflict(
            "approval_nonce_reused: a controller nonce cannot bind different confirmation bytes".to_owned(),
        ));
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let body: serde_json::Value = res.take_json().await.expect("problem body");
        assert_eq!(
            body["type"],
            "https://arkret.org/problems/failed_precondition"
        );
        assert_eq!(body["reason_code"], "approval_nonce_reused");
    }

    #[tokio::test]
    async fn list_wip_review_without_verified_vote_renders_registered_claim_reason() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "approval_required: target List WIP review has no verified approval".to_owned(),
            ),
        );
        assert_eq!(
            res.status_code,
            Some(crate::error::error_http_status(
                arkret_wire::ErrorCode::ClaimRequired
            ))
        );
        let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res)
            .await
            .expect("problem body");
        assert_eq!(body["type"], "https://arkret.org/problems/claim_required");
        assert_eq!(body["reason_code"], "approval_required");
    }

    /// `schema_violation` is registered at 422 (`error-code-registry.json`);
    /// the authority lane must not render it as a 400.
    #[tokio::test]
    async fn schema_violation_renders_at_its_registry_status() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::SchemaViolation("stream_ref is outside the closed union".to_owned()),
        );
        assert_eq!(res.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
        let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res)
            .await
            .expect("problem body");
        assert_eq!(body["status"], 422, "{body}");
        assert_eq!(
            body["type"], "https://arkret.org/problems/schema_violation",
            "{body}"
        );
    }

    #[tokio::test]
    async fn founding_same_key_different_unit_renders_duplicate_conflict() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(
                "duplicate_conflict: the idempotency key already founded another unit".to_owned(),
            ),
        );
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res)
            .await
            .expect("problem body");
        assert_eq!(
            body["type"],
            "https://arkret.org/problems/duplicate_conflict"
        );
        assert_eq!(body["status"], 409);
    }

    #[tokio::test]
    async fn precondition_refusals_render_their_registered_identities() {
        use coland_storage::ConflictCode;
        for (code, status, wire_code, reason_code) in [
            (
                ConflictCode::UnsupportedFeature,
                crate::error::error_http_status(arkret_wire::ErrorCode::UnsupportedFeature),
                "unsupported_feature",
                None,
            ),
            (
                ConflictCode::RealmAlreadyExists,
                StatusCode::CONFLICT,
                "conflict",
                Some(arkret_wire::ReasonCode::REALM_ALREADY_EXISTS),
            ),
            (
                ConflictCode::RealmAuthorityRootMissing,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::REALM_AUTHORITY_ROOT_MISSING),
            ),
            (
                ConflictCode::RealmAuthorityControllerMismatch,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::REALM_AUTHORITY_CONTROLLER_MISMATCH),
            ),
            (
                ConflictCode::PrimaryTrackRequired,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::PRIMARY_TRACK_REQUIRED),
            ),
            (
                ConflictCode::WatchMustBeSelf,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::WATCH_MUST_BE_SELF),
            ),
            (
                ConflictCode::PatchAtomicConflict,
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                Some(arkret_wire::ReasonCode::PATCH_ATOMIC_CONFLICT),
            ),
            (
                ConflictCode::RevisionStale,
                StatusCode::CONFLICT,
                "revision_stale",
                None,
            ),
            (
                ConflictCode::MembershipCompensationConflict,
                StatusCode::CONFLICT,
                "membership_compensation_conflict",
                None,
            ),
            (
                ConflictCode::EpochMismatch,
                StatusCode::CONFLICT,
                "epoch_mismatch",
                None,
            ),
            (
                ConflictCode::EpochUpdateRequired,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("epoch_update_required"),
            ),
            (
                ConflictCode::MlsActivationRequired,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("mls_activation_required"),
            ),
            (
                ConflictCode::MlsActivationIrreversible,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("mls_activation_irreversible"),
            ),
            (
                ConflictCode::GovernanceBindingMismatch,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("governance_binding_mismatch"),
            ),
            (
                ConflictCode::TemporarilyUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            ),
            (
                ConflictCode::FailedPrecondition,
                StatusCode::CONFLICT,
                "failed_precondition",
                None,
            ),
            (
                ConflictCode::StrandNotActive,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("strand_not_active"),
            ),
            (
                ConflictCode::StrandNotArchived,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("strand_not_archived"),
            ),
            (
                ConflictCode::StrandAlreadyTerminal,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("strand_already_terminal"),
            ),
            (
                ConflictCode::SpaceNotActive,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("space_not_active"),
            ),
            (
                ConflictCode::SpaceNotArchived,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("space_not_archived"),
            ),
            (
                ConflictCode::SpaceAlreadyTerminal,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("space_already_terminal"),
            ),
            (
                ConflictCode::CrossRealmStructuralRelation,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some("cross_realm_structural_relation"),
            ),
            (
                ConflictCode::SpaceHasLiveDependents,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::SPACE_HAS_LIVE_DEPENDENTS),
            ),
            (
                ConflictCode::SpaceParentMismatch,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::SPACE_PARENT_MISMATCH),
            ),
            (
                ConflictCode::SpaceParentUnreadable,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::SPACE_PARENT_UNREADABLE),
            ),
            (
                ConflictCode::SpaceRealmMismatch,
                StatusCode::CONFLICT,
                "failed_precondition",
                Some(arkret_wire::ReasonCode::SPACE_REALM_MISMATCH),
            ),
        ] {
            let mut res = Response::new();
            render_service_error(
                &mut res,
                ServiceError::Conflict(format!("{code}: gate refused")),
            );
            assert_eq!(res.status_code, Some(status), "{code}");
            let body: serde_json::Value = salvo::test::ResponseExt::take_json(&mut res)
                .await
                .expect("problem body");
            assert_eq!(body["status"], status.as_u16(), "{body}");
            assert_eq!(
                body["type"],
                format!("https://arkret.org/problems/{wire_code}"),
                "{body}"
            );
            assert_eq!(body["detail"], "gate refused", "{body}");
            match reason_code {
                Some(reason_code) => assert_eq!(body["reason_code"], reason_code, "{body}"),
                None => assert!(body.get("reason_code").is_none(), "{body}"),
            }
        }
    }

    #[tokio::test]
    async fn call_genesis_noninitial_state_renders_registered_precondition_reason() {
        let mut res = Response::new();
        render_service_error(
            &mut res,
            ServiceError::Conflict(format!(
                "{}: Call genesis cannot enter active",
                coland_storage::ConflictCode::CallStateTransitionInvalid
            )),
        );
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
        let problem: arkret_wire::Problem = salvo::test::ResponseExt::take_json(&mut res)
            .await
            .expect("typed Call Problem");
        assert_eq!(problem.status, 409);
        assert_eq!(problem.code(), arkret_wire::ErrorCode::FAILED_PRECONDITION);
        let value = serde_json::to_value(&problem).unwrap();
        assert_eq!(
            value["reason_code"],
            arkret_wire::ReasonCode::CALL_STATE_TRANSITION_INVALID
        );
        assert_eq!(
            value["type"],
            "https://arkret.org/problems/failed_precondition"
        );
    }

    #[tokio::test]
    async fn mounted_authority_reads_gate_before_delegating() {
        let state = crate::routing::webvh_test_station();
        let service = crate::service(state.clone());
        let post = |path: &str, operation: &str| {
            assert!(
                arkret_wire::ServiceOperationId::from_wire(operation)
                    .unwrap()
                    .matches_http_request("POST", path)
            );
            TestClient::post(format!("http://server{path}"))
        };
        let bundle = arkret_wire::ServiceOperationId::OPEN_REALM_AUTHORITY_BUNDLE_READ_RESOLVE_V1;
        let scan = arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1;

        // The open bundle needs no session; a body outside the closed
        // request schema never reaches the application port.
        let mut response = post("/_arkret/open/realm-authority-bundles/resolve", bundle)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
        let body: serde_json::Value = response.take_json().await.expect("problem body");
        assert_eq!(
            body["type"], "https://arkret.org/problems/schema_violation",
            "{body}"
        );
        let mut response = post("/_arkret/open/realm-authority-bundles/resolve", bundle)
            .raw_json("{")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
        let body: serde_json::Value = response.take_json().await.expect("problem body");
        assert_eq!(
            body["type"], "https://arkret.org/problems/json_invalid",
            "{body}"
        );

        // The self scan authenticates before it reads the body.
        let mut response = post("/_arkret/self/streams/scan", scan)
            .json(&serde_json::json!({}))
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        let body: serde_json::Value = response.take_json().await.expect("problem body");
        assert_eq!(
            body["type"], "https://arkret.org/problems/unauthenticated",
            "{body}"
        );

        // The peer scan is selectable (http_core) and authenticates the
        // calling Station before it reads the body: an unsigned request is
        // refused and never reaches the application port.
        let peer_scan = arkret_wire::ServiceOperationId::PEER_COMMITTED_EVENT_READ_SCAN_V1;
        let realm_id = "ak:realm:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0";
        let mut response = post("/_arkret/peer/streams/scan", peer_scan)
            .json(&serde_json::json!({
                "realm_id": realm_id,
                "stream_ref": {"kind": "realm", "realm_id": realm_id},
                "after_position": null,
                "limit": 10,
            }))
            .send(&service)
            .await;
        let status = response.status_code.expect("status");
        let body: serde_json::Value = response.take_json().await.expect("problem body");
        assert!(status.is_client_error(), "{status}: {body}");
        for unreachable in ["unrecognized_endpoint", "unsupported_operation_version"] {
            assert_ne!(
                body["type"],
                format!("https://arkret.org/problems/{unreachable}"),
                "{body}"
            );
        }

        let mut response = post(
            "/_arkret/peer/realm-authority/handoff",
            arkret_wire::ServiceOperationId::PEER_REALM_AUTHORITY_COMMAND_HANDOFF_V1,
        )
        .json(&serde_json::json!({}))
        .send(&service)
        .await;
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        let problem: serde_json::Value = response.take_json().await.unwrap();
        assert_eq!(
            problem["type"],
            "https://arkret.org/problems/http_signature_required"
        );

        // Sign the actual handoff path using the Station's registered WebVH assertion key.
        let target = format!(
            "{}/_arkret/peer/realm-authority/handoff",
            state.config().public_base_url.trim_end_matches('/')
        );
        let source = state.service_id();
        let body = b"{}".to_vec();
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("content-type", "application/json".to_owned()),
            (
                "content-digest",
                crate::http_signature::rfc9530_content_digest(&body),
            ),
            ("source-service-id", source.to_owned()),
            ("destination-service-id", state.service_id().to_owned()),
        ] {
            headers.insert(
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        {
            let method = state
                .service_verification_method("station-signing")
                .unwrap();
            let signing_key = state.station_signing_key();
            let uri: salvo::http::uri::Uri = target.parse().unwrap();
            let parts = arkret_signatures::http_signature::SignedRequestParts {
                method: "POST".into(),
                target_uri: target.clone(),
                authority: uri.authority().unwrap().as_str().to_owned(),
                path: uri.path().to_owned(),
                body_digest: Some(crate::http_signature::rfc9530_content_digest(&body)),
                headers: headers
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
                    .collect(),
            };
            let signature = arkret_signatures::http_signature::sign_http_message_for_scenario(
                &parts,
                arkret_signatures::http_signature::HttpSignatureScenario::ServiceToServiceV1,
                &["content-digest"],
                "sig1",
                method.as_str(),
                arkret_canonical::Timestamp::now().as_second(),
                signing_key.as_ref(),
            )
            .unwrap();
            headers.insert(
                "signature-input",
                signature.signature_input_header.parse().unwrap(),
            );
            headers.insert("signature", signature.signature_header.parse().unwrap());
        }

        let signed = |inject_domain: bool| {
            let mut builder = TestClient::post(target.clone()).body(body.clone());
            for (name, value) in &headers {
                builder = builder.add_header(name.clone(), value.to_str().unwrap(), true);
            }
            if inject_domain {
                builder = builder.add_header(
                    "source-trust-domain",
                    state.config().trust_domain.as_str(),
                    true,
                );
            }
            builder
        };
        // A single injected header cannot change same-domain authentication.
        let mut response = signed(true).send(&service).await;
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        let problem: serde_json::Value = response.take_json().await.unwrap();
        assert_eq!(
            problem["type"],
            "https://arkret.org/problems/http_signature_invalid"
        );

        // With all original signed headers present the request reaches the
        // closed body decoder. A missing handoff is rejected before dispatch.
        let mut response = signed(false).send(&service).await;
        let problem: serde_json::Value = response.take_json().await.unwrap();
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNPROCESSABLE_ENTITY),
            "{problem}"
        );
        assert_eq!(
            problem["type"],
            "https://arkret.org/problems/schema_violation"
        );
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("invalid request body"),
            "{problem}"
        );
        // The retired resolver is still absent.
        for path in ["/_arkret/peer/streams/resolve"] {
            let response = TestClient::post(format!("http://server{path}"))
                .json(&serde_json::json!({}))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND), "{path}");
        }
    }
}

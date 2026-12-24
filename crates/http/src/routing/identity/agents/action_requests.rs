//! `0804` cross-Station Agent action-request listing, `H` attestation signing &
//! verification, and `H(self) -> G(peer)` authoritative settlement.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, AgentActionRequestDecision, AgentActionRequestItem, AgentActionRequestPage,
    AgentActionRequestSettleRequestBody, AgentRequestTarget, ErrorCode, EventAdmissionSubmission,
    EventId, EventKind, HomeRequestDescriptorAttestation, ReasonCode,
};
use coland_services::ServiceError;
use coland_storage::{
    ActorPrivateEventSubmission, AgentActionRequestControlCommand,
    AgentActionRequestControlResponse, HomeAgentActionRequestRecord, PersistenceError,
};
use ed25519_dalek::Signer as _;

use super::*;
use crate::routing::collection_cursor;

const PEER_SETTLE_PATH: &str = "/_arkret/peer/agent-action-requests/settle";

pub(crate) fn map_persistence_error(error: PersistenceError) -> AppError {
    match error {
        PersistenceError::NotFound(message) => AppError::not_found(message),
        PersistenceError::SchemaViolation(message) => AppError::schema_violation(message),
        PersistenceError::Conflict(message) => {
            if let Some(rest) = message.strip_prefix("duplicate_conflict:") {
                let detail = rest.trim();
                let mut err = AppError::new(ErrorCode::DuplicateConflict, detail);
                if detail.starts_with("agent_request_already_approved:") {
                    err = err.with_reason_code(ReasonCode::AGENT_REQUEST_ALREADY_APPROVED);
                }
                err
            } else if let Some(rest) = message.strip_prefix("failed_precondition:") {
                let detail = rest.trim();
                let mut err = AppError::new(ErrorCode::FailedPrecondition, detail);
                if detail.starts_with("agent_request_terminal_closed:") {
                    err = err.with_reason_code(ReasonCode::AGENT_REQUEST_TERMINAL_CLOSED);
                }
                err
            } else if let Some(rest) = message.strip_prefix("temporarily_unavailable:") {
                AppError::new(ErrorCode::TemporarilyUnavailable, rest.trim())
            } else if let Some(rest) = message.strip_prefix("dependency_missing:") {
                AppError::new(ErrorCode::StreamResyncRequired, rest.trim())
            } else if let Some(rest) = message.strip_prefix("cas_conflict:") {
                AppError::new(ErrorCode::CasConflict, rest.trim())
            } else {
                AppError::conflict(message)
            }
        }
        other => AppError::internal(other.to_string()),
    }
}

async fn run_control_command(
    state: &AppState,
    owner: AccountId,
    command: AgentActionRequestControlCommand,
) -> Result<AgentActionRequestControlResponse, PersistenceError> {
    let (submission, operation) =
        ActorPrivateEventSubmission::for_agent_action_request_control(owner, command);
    state
        .actor_control()
        .submit_actor_private_event(&submission)
        .await?;
    operation.take_response()
}

/// Verify `H`'s signature and DID assertion-method authority on a
/// [`HomeRequestDescriptorAttestation`] (`ak.agent_action_request_attestation.v1`).
pub(crate) async fn verify_home_request_attestation_at_station(
    state: &AppState,
    attestation: &HomeRequestDescriptorAttestation,
) -> Result<(), AppError> {
    attestation
        .signing_bytes()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let now = Timestamp::now();
    let history =
        super::evidence::fetch_service_resolution(state, &attestation.home_station_id, None)
            .await
            .map_err(|_| {
                AppError::new(
                    ErrorCode::TemporarilyUnavailable,
                    "home Station DID resolution is unavailable",
                )
            })?;
    history
        .validate_shape(&attestation.home_station_id, now)
        .map_err(|e| AppError::new(ErrorCode::SignatureInvalid, e.to_string()))?;
    if !matches!(
        history.method_history_evidence,
        arkret_models_identity::ResolutionMethodHistoryEvidence::DidWebDocument { .. }
    ) {
        arkret_identity::service_resolution_evidence::verify_authenticated_service_resolution_history(
            &history,
            &attestation.home_station_id,
            now,
        )
        .map_err(|e| AppError::new(ErrorCode::SignatureInvalid, e.to_string()))?;
    }
    let document = &history.normalized_did_document;
    arkret_identity::validate_verification_method_relationship(
        document,
        &attestation.verification_method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|e| AppError::new(ErrorCode::SignatureInvalid, e.to_string()))?;
    let verifying_key = arkret_identity::jws::resolve_ed25519_pubkey_from_document(
        document,
        attestation.verification_method.as_str(),
    )
    .map_err(|e| AppError::new(ErrorCode::SignatureInvalid, e.to_string()))?;
    let key_material = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    };
    arkret_signatures::agent::verify_home_request_attestation(
        attestation,
        &attestation.controller_account_id,
        &attestation.target_realm_id,
        &attestation.verification_method,
        &key_material,
    )
    .map_err(|e| AppError::new(ErrorCode::SignatureInvalid, e.to_string()))
}

/// Verify and stage `submission.request_attestation` before `ak.agent.action_approve`
/// enters its authority commit transaction. Direct confirmations (`request_id: None`)
/// require `request_attestation: None`; request-bound confirmations require a valid
/// `H`-signed `HomeRequestDescriptorAttestation` and never downgrade to direct confirmation.
pub(crate) async fn verify_and_stage_approval_request_attestation(
    state: &AppState,
    submission: &EventAdmissionSubmission,
) -> Result<(), ServiceError> {
    if submission.event.kind != EventKind::AgentActionApprove {
        if submission.request_attestation.is_some() {
            return Err(ServiceError::SchemaViolation(
                "only request-driven approvals may carry request_attestation".into(),
            ));
        }
        return Ok(());
    }
    let has_request_id = submission.event.payload.contains_key("request_id");
    match (&submission.request_attestation, has_request_id) {
        (None, false) => Ok(()),
        (Some(_), false) | (None, true) => Err(ServiceError::SchemaViolation(
            "only request-driven approvals require an attestation".into(),
        )),
        (Some(attestation), true) => {
            attestation
                .matches_approval(&submission.event)
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
            let event_realm = submission
                .event
                .require_realm_id()
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
            if attestation.target_realm_id != event_realm {
                return Err(ServiceError::SchemaViolation(
                    "request_attestation target_realm_id differs from approval Realm".into(),
                ));
            }
            verify_home_request_attestation_at_station(state, attestation)
                .await
                .map_err(|err| {
                    if err.code == ErrorCode::TemporarilyUnavailable {
                        ServiceError::Conflict(format!("temporarily_unavailable: {}", err.message))
                    } else if err.code == ErrorCode::SignatureInvalid {
                        ServiceError::protocol(ErrorCode::SignatureInvalid, err.message.to_string())
                    } else {
                        ServiceError::SchemaViolation(err.message.to_string())
                    }
                })?;
            run_control_command(
                state,
                attestation.controller_account_id.clone(),
                AgentActionRequestControlCommand::StageVerifiedRequestAttestation {
                    approve_event_id: submission.event.event_id.clone(),
                    attestation: attestation.clone(),
                },
            )
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
            Ok(())
        }
    }
}

async fn build_or_load_home_attestation(
    state: &AppState,
    record: &HomeAgentActionRequestRecord,
) -> Result<HomeRequestDescriptorAttestation, AppError> {
    if let Some(existing) = &record.attestation {
        return Ok(existing.clone());
    }
    let target_descriptor: AgentRequestTarget = serde_json::from_value(
        serde_json::to_value(&record.request.target)
            .map_err(|e| AppError::internal(e.to_string()))?,
    )
    .map_err(|e| AppError::internal(format!("invalid stored action request target: {e}")))?;
    let target_realm_id = target_descriptor
        .realm_id
        .clone()
        .ok_or_else(|| AppError::internal("Realm-targeted action request lacks target.realm_id"))?;
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(AppError::internal)?;
    let mut attestation = HomeRequestDescriptorAttestation {
        home_station_id: state.service_core_id(),
        controller_account_id: record.controller_account_id.clone(),
        agent_id: record.agent_id.clone(),
        target_realm_id,
        request_id: record.request_id.clone(),
        request_event_id: record.accepted_event_id.clone(),
        request_canonical_digest: record.request.request_canonical_digest.clone(),
        proposed_action: record.request.proposed_action.clone(),
        target_descriptor,
        request_expires_at: record.request.expires_at,
        verification_method,
        signature: String::new(),
    };
    let signing_bytes = attestation
        .signing_bytes()
        .map_err(|e| AppError::internal(e.to_string()))?;
    let key = state.station_signing_key();
    let sig = key.sign(&signing_bytes).to_bytes();
    attestation.signature = arkret_canonical::base64url_encode(sig);

    let cached = run_control_command(
        state,
        record.controller_account_id.clone(),
        AgentActionRequestControlCommand::CacheHomeRequestAttestation {
            request_event_id: record.accepted_event_id.clone(),
            attestation: Box::new(attestation),
        },
    )
    .await
    .map_err(map_persistence_error)?;
    match cached {
        AgentActionRequestControlResponse::Attestation(att) => Ok(*att),
        _ => Err(AppError::internal("unexpected attestation cache response")),
    }
}

/// `GET /_arkret/self/agent-action-requests` (`ak.self.agent.action_request.read.list.v1`).
///
/// Enforces the 5-item bounded-snapshot continuation contract: page 1 freezes
/// `(accepted_through, subscribe_after_cursor)`, every subsequent page with
/// `cursor` echoes the exact same `subscribe_after_cursor`, and the final page
/// returns `has_more: false, next_cursor: None`.
#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.self.agent.action_request.read.list.v1"))]
pub(super) async fn list_self_agent_action_requests(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentActionRequestPage> {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct ActionRequestPosition {
        accepted_at: Timestamp,
        accepted_event_id: EventId,
        accepted_through: Timestamp,
        subscribe_after_cursor: String,
    }

    for key in req.queries().keys() {
        if key != "cursor" && key != "limit" {
            return Err(AppError::param_invalid(format!(
                "unsupported query parameter `{key}`"
            )));
        }
    }
    if req
        .queries()
        .get_vec("cursor")
        .is_some_and(|vals| vals.len() > 1)
        || req
            .queries()
            .get_vec("limit")
            .is_some_and(|vals| vals.len() > 1)
    {
        return Err(AppError::param_invalid(
            "duplicate pagination query parameter",
        ));
    }

    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let account = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if account.station_id != state.service_core_id() {
        return Err(AppError::capability_denied(
            "Agent action requests must be read on the controller's home Station",
        ));
    }
    let device = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Agent action request listing requires a controller Device")
    })?;
    let limit = collection_cursor::limit(req)?;
    let filter = arkret_server::cursor_filter_digest(
        &arkret_wire::ServiceOperationId::SELF_AGENT_ACTION_REQUEST_READ_LIST_V1,
    )
    .map_err(collection_cursor::cursor_error)?;
    let context =
        arkret_server::CursorBindingContext::for_account(&account, device.clone(), filter)
            .map_err(collection_cursor::cursor_error)?;
    let prior = collection_cursor::position::<ActionRequestPosition>(state, req, &context).await?;

    let (accepted_through, subscribe_after_cursor) = match &prior {
        Some((pos, _)) => (pos.accepted_through, pos.subscribe_after_cursor.clone()),
        None => {
            let frozen_at = Timestamp::now();
            let sub_cursor = crate::routing::events::sync::sync_token_for_account_positions(
                state,
                Some(&session),
                None,
                BTreeMap::new(),
                BTreeMap::new(),
                0,
                0,
                0,
                None,
                BTreeMap::new(),
                false,
                None,
                &[],
                None,
            )
            .await
            .map_err(crate::routing::events::sync::cursor_revoke_error)?;
            (frozen_at, sub_cursor)
        }
    };

    let after = prior
        .as_ref()
        .map(|(pos, _)| (pos.accepted_at, pos.accepted_event_id.clone()));

    let response = run_control_command(
        state,
        account.clone(),
        AgentActionRequestControlCommand::ListHomeAgentActionRequests {
            through_accepted_at: accepted_through,
            after,
            limit: usize::from(limit) + 1,
        },
    )
    .await
    .map_err(map_persistence_error)?;

    let mut records = match response {
        AgentActionRequestControlResponse::Listed(rows) => rows,
        _ => {
            return Err(AppError::internal(
                "unexpected action request list response",
            ));
        }
    };

    let has_more = records.len() > usize::from(limit);
    records.truncate(usize::from(limit));

    let next_position = records
        .last()
        .filter(|_| has_more)
        .map(|last| ActionRequestPosition {
            accepted_at: last.accepted_at,
            accepted_event_id: last.accepted_event_id.clone(),
            accepted_through,
            subscribe_after_cursor: subscribe_after_cursor.clone(),
        });

    let mut requests = Vec::with_capacity(records.len());
    for record in &records {
        let attestation = build_or_load_home_attestation(state, record).await?;
        requests.push(AgentActionRequestItem {
            attestation,
            terminal_decision: record.terminal_decision.clone(),
        });
    }

    let next_cursor = match next_position {
        Some(position) => Some(
            collection_cursor::issue(
                state,
                context,
                position,
                prior.map(|(_, expiry)| expiry),
                Some(session.token_hash.clone()),
            )
            .await?,
        ),
        None => None,
    };

    json_ok(AgentActionRequestPage {
        requests,
        subscribe_after_cursor,
        next_cursor,
        has_more,
    })
}

fn validate_returned_decision(
    attestation: &HomeRequestDescriptorAttestation,
    decision: &AgentActionRequestDecision,
) -> Result<(), AppError> {
    match decision {
        AgentActionRequestDecision::Approved {
            request_event_id,
            committed_at,
            ..
        } => {
            if request_event_id != &attestation.request_event_id
                || *committed_at > attestation.request_expires_at
            {
                return Err(AppError::new(
                    ErrorCode::FailedPrecondition,
                    "governance Station returned an invalid Approved decision for this request",
                ));
            }
        }
        AgentActionRequestDecision::ClosedExpired {
            request_event_id,
            committed_at,
            ..
        } => {
            if request_event_id != &attestation.request_event_id
                || *committed_at <= attestation.request_expires_at
            {
                return Err(AppError::new(
                    ErrorCode::FailedPrecondition,
                    "governance Station returned an invalid ClosedExpired decision before request expiry",
                ));
            }
        }
    }
    Ok(())
}

/// Execute `G`-side settlement directly (`G == H` or authenticated peer call on `G`).
pub(crate) async fn execute_governed_settle(
    state: &AppState,
    attestation: &HomeRequestDescriptorAttestation,
    require_member_relation: bool,
) -> Result<AgentActionRequestDecision, AppError> {
    let response = run_control_command(
        state,
        attestation.controller_account_id.clone(),
        AgentActionRequestControlCommand::SettleGovernedAgentActionRequest {
            governor_service_id: state.service_core_id(),
            attestation: Box::new(attestation.clone()),
            now: Timestamp::now(),
            require_member_relation,
        },
    )
    .await
    .map_err(map_persistence_error)?;
    match response {
        AgentActionRequestControlResponse::Settled(decision) => {
            validate_returned_decision(attestation, &decision)?;
            Ok(decision)
        }
        _ => Err(AppError::internal("unexpected governed settle response")),
    }
}

/// `POST /_arkret/self/agent-action-requests/settle`
/// (`ak.self.agent.action_request.command.settle.v1`).
#[salvo::handler]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.agent.action_request.command.settle.v1")
)]
pub(super) async fn settle_self_agent_action_request(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentActionRequestDecision> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let account = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if session.human_device_id().is_none() {
        return Err(AppError::capability_denied(
            "Agent action request settlement requires a human controller Device",
        ));
    }

    let raw_body = req
        .payload()
        .await
        .map_err(|e| AppError::json_invalid(format!("unable to read request body: {e}")))?;
    let parsed_value = arkret_canonical::parse_json_rejecting_duplicate_keys(raw_body)
        .map_err(|_| AppError::json_invalid("invalid JSON body"))?;
    let body: AgentActionRequestSettleRequestBody = serde_json::from_value(parsed_value)
        .map_err(|e| AppError::schema_violation(format!("invalid settle request body: {e}")))?;
    let attestation = &body.attestation;
    attestation
        .signing_bytes()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;

    let local_station = state.service_core_id();
    if attestation.controller_account_id != account || attestation.home_station_id != local_station
    {
        return Err(AppError::not_found("Agent action request not found"));
    }

    verify_home_request_attestation_at_station(state, attestation).await?;

    let found = run_control_command(
        state,
        account.clone(),
        AgentActionRequestControlCommand::GetHomeAgentActionRequest {
            request_event_id: attestation.request_event_id.clone(),
        },
    )
    .await
    .map_err(map_persistence_error)?;
    let local_row = match found {
        AgentActionRequestControlResponse::Found(Some(row)) => *row,
        AgentActionRequestControlResponse::Found(None) => {
            return Err(AppError::not_found("Agent action request not found"));
        }
        _ => {
            return Err(AppError::internal(
                "unexpected action request lookup response",
            ));
        }
    };

    let expected_target = serde_json::to_value(&local_row.request.target)
        .map_err(|e| AppError::internal(e.to_string()))?;
    let presented_target = serde_json::to_value(&attestation.target_descriptor)
        .map_err(|e| AppError::internal(e.to_string()))?;
    if local_row.request_id != attestation.request_id
        || local_row.agent_id != attestation.agent_id
        || local_row.request.request_canonical_digest != attestation.request_canonical_digest
        || local_row.request.proposed_action != attestation.proposed_action
        || local_row.request.expires_at != attestation.request_expires_at
        || expected_target != presented_target
    {
        return Err(AppError::new(
            ErrorCode::FailedPrecondition,
            "attestation does not match the accepted private request on H",
        ));
    }
    if local_row.workflow_state == "rejected" {
        return Err(AppError::new(
            ErrorCode::FailedPrecondition,
            "Agent action request was already privately rejected",
        ));
    }
    if local_row.attestation.is_none() {
        let _ = run_control_command(
            state,
            account.clone(),
            AgentActionRequestControlCommand::CacheHomeRequestAttestation {
                request_event_id: attestation.request_event_id.clone(),
                attestation: Box::new(attestation.clone()),
            },
        )
        .await
        .map_err(map_persistence_error)?;
    }

    if let Some(existing_decision) = local_row.terminal_decision {
        validate_returned_decision(attestation, &existing_decision)?;
        return json_ok(existing_decision);
    }

    let authority = state
        .authority_commits()
        .current_authority(&attestation.target_realm_id)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::not_found("target Realm authority is unavailable"))?;
    let governor = authority.service_id;

    let decision = if governor == local_station {
        execute_governed_settle(state, attestation, false).await?
    } else {
        if !state.config().federation_outbound_enabled {
            return Err(AppError::new(
                ErrorCode::TemporarilyUnavailable,
                "outbound federation is disabled while settling remote Realm action request",
            ));
        }
        let located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &attestation.target_realm_id,
            &governor,
        )
        .await?;
        let verified_governor = located.current_authority().service_id;
        let peer_bytes = arkret_canonical::canonical_json_bytes(&body)
            .map_err(|e| AppError::internal(e.to_string()))?;
        let response = crate::routing::federation::outbox::signed_peer_request(
            state,
            verified_governor.as_str(),
            PEER_SETTLE_PATH,
            &peer_bytes,
            65_536,
        )
        .await
        .map_err(|e| {
            AppError::new(
                ErrorCode::TemporarilyUnavailable,
                format!("remote governance Station settlement unreachable: {e}"),
            )
        })?;
        if response.status != 200 {
            if let Ok(problem) =
                serde_json::from_slice::<arkret_wire::problem_details::Problem>(&response.body)
            {
                return Err(AppError::from_frozen_problem(problem));
            }
            return Err(AppError::new(
                ErrorCode::TemporarilyUnavailable,
                format!(
                    "remote governance Station returned HTTP {} during request settlement",
                    response.status
                ),
            ));
        }
        let decision: AgentActionRequestDecision =
            serde_json::from_slice(&response.body).map_err(|e| {
                AppError::new(
                    ErrorCode::TemporarilyUnavailable,
                    format!("invalid settlement decision from governance Station: {e}"),
                )
            })?;
        validate_returned_decision(attestation, &decision)?;
        run_control_command(
            state,
            account,
            AgentActionRequestControlCommand::RecordHomeRequestTerminalDecision {
                request_event_id: attestation.request_event_id.clone(),
                decision: decision.clone(),
            },
        )
        .await
        .map_err(map_persistence_error)?;
        decision
    };

    json_ok(decision)
}

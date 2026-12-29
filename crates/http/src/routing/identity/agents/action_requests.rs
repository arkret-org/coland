//! `0804` cross-Station Agent action-request listing, `H` attestation signing &
//! verification, and `H(self) -> G(peer)` authoritative settlement.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, AgentActionRequestDecision, AgentActionRequestPage, AgentActionRequestView,
    AgentRequestTarget, ErrorCode, EventAdmissionSubmission, EventId, EventKind,
    HomeRequestAttestation, HomeRequestDescriptor, PeerAgentActionRequestSettleRequestBody,
    ReasonCode, SelfAgentActionRequestSettleRequestBody,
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
            if message.starts_with("failed_precondition: agent_request_not_expired:") {
                return not_expired();
            }
            if message.starts_with("revision_unavailable:") {
                return revision_unavailable();
            }
            match coland_storage::ConflictCode::from_detail(&message) {
                Some(reason @ coland_storage::ConflictCode::AgentRequestAlreadyApproved) => {
                    return crate::app_error!(DuplicateConflict, message)
                        .with_reason_code(reason.as_str());
                }
                Some(reason @ coland_storage::ConflictCode::AgentRequestTerminalClosed) => {
                    return crate::app_error!(FailedPrecondition, message)
                        .with_reason_code(reason.as_str());
                }
                _ => {}
            }
            if let Some(rest) = message.strip_prefix("duplicate_conflict:") {
                crate::app_error!(DuplicateConflict, rest.trim())
            } else if let Some(rest) = message.strip_prefix("failed_precondition:") {
                crate::app_error!(FailedPrecondition, rest.trim())
            } else if let Some(rest) = message.strip_prefix("temporarily_unavailable:") {
                crate::app_error!(TemporarilyUnavailable, rest.trim())
            } else if let Some(rest) = message.strip_prefix("dependency_missing:") {
                crate::app_error!(StreamResyncRequired, rest.trim())
            } else if message.starts_with("cas_conflict:") {
                crate::app_error!(CasConflict, "Agent settlement slot changed")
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
/// [`HomeRequestAttestation`] (`ak.agent_action_request_attestation.v1`).
pub(crate) async fn verify_home_request_attestation_at_station(
    state: &AppState,
    attestation: &HomeRequestAttestation,
) -> Result<(), AppError> {
    attestation
        .signing_bytes()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let now = Timestamp::now();
    let history =
        super::evidence::fetch_service_resolution(state, &attestation.home_station_id, None)
            .await
            .map_err(|_| {
                crate::app_error!(
                    TemporarilyUnavailable,
                    "home Station DID resolution is unavailable",
                )
            })?;
    history
        .validate_shape(&attestation.home_station_id, now)
        .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))?;
    if !matches!(
        history.method_history_evidence,
        arkret_models_identity::ResolutionMethodHistoryEvidence::DidWebDocument { .. }
    ) {
        arkret_identity::service_resolution_evidence::verify_authenticated_service_resolution_history(
            &history,
            &attestation.home_station_id,
            now,
        )
        .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))?;
    }
    let document = &history.normalized_did_document;
    arkret_identity::validate_verification_method_relationship(
        document,
        &attestation.verification_method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))?;
    let verifying_key = arkret_identity::jws::resolve_ed25519_pubkey_from_document(
        document,
        attestation.verification_method.as_str(),
    )
    .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))?;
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
    .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))
}

/// Verify and stage `submission.request_attestation` before `ak.agent.action_approve`
/// enters its authority commit transaction. Direct confirmations (`request_id: None`)
/// require `request_attestation: None`; request-bound confirmations require a valid
/// `H`-signed `HomeRequestAttestation` and never downgrade to direct confirmation.
pub(crate) async fn verify_and_stage_approval_request_attestation(
    state: &AppState,
    submission: &EventAdmissionSubmission,
) -> Result<(), ServiceError> {
    if submission.event.kind != EventKind::AgentActionApprove {
        if submission.request_attestation.is_some() || submission.request_descriptor.is_some() {
            return Err(ServiceError::SchemaViolation(
                "only request-driven approvals may carry request_attestation".into(),
            ));
        }
        return Ok(());
    }
    let has_request_id = submission.event.payload.contains_key("request_id");
    if submission.request_descriptor.is_some() != has_request_id {
        return Err(ServiceError::SchemaViolation(
            "invalid request descriptor presence".into(),
        ));
    }
    match (&submission.request_attestation, has_request_id) {
        (None, false) => Ok(()),
        (Some(_), false) | (None, true) => Err(ServiceError::SchemaViolation(
            "only request-driven approvals require an attestation".into(),
        )),
        (Some(attestation), true) => {
            let descriptor = submission.request_descriptor.as_ref().ok_or_else(|| {
                ServiceError::SchemaViolation("missing request descriptor".into())
            })?;
            attestation
                .matches_approval(descriptor, &submission.event)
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
                    descriptor: descriptor.clone(),
                },
            )
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
            Ok(())
        }
    }
}

fn descriptor_for(
    payload: &arkret_models_collaboration::events_payloads::agent::AgentActionRequestPayload,
) -> Result<HomeRequestDescriptor, AppError> {
    let target_descriptor: AgentRequestTarget = serde_json::from_value(
        serde_json::to_value(&payload.target).map_err(|e| AppError::internal(e.to_string()))?,
    )
    .map_err(|e| AppError::schema_violation(e.to_string()))?;
    Ok(HomeRequestDescriptor {
        request_id: payload.request_id.clone(),
        request_canonical_digest: payload.request_canonical_digest.clone(),
        proposed_action: payload.proposed_action.clone(),
        target_descriptor,
    })
}

pub(crate) fn attest_home_request(
    state: &AppState,
    owner: &AccountId,
    event_id: &EventId,
    payload: &arkret_models_collaboration::events_payloads::agent::AgentActionRequestPayload,
) -> Result<HomeRequestAttestation, AppError> {
    let descriptor = descriptor_for(payload)?;
    let mut attestation = HomeRequestAttestation {
        home_station_id: state.service_core_id(),
        controller_account_id: owner.clone(),
        agent_id: payload.agent_id.clone(),
        request_event_id: event_id.clone(),
        target_realm_id: descriptor
            .target_descriptor
            .realm_id
            .clone()
            .ok_or_else(|| AppError::schema_violation("missing target Realm"))?,
        descriptor_digest: descriptor
            .digest()
            .map_err(|e| AppError::schema_violation(e.to_string()))?,
        request_expires_at: payload.expires_at,
        verification_method: state
            .service_verification_method("station-signing")
            .map_err(AppError::internal)?,
        signature: String::new(),
    };
    let bytes = attestation
        .signing_bytes()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    attestation.signature =
        arkret_canonical::base64url_encode(state.station_signing_key().sign(&bytes).to_bytes());
    Ok(attestation)
}

fn validated_local_descriptor(
    record: &HomeAgentActionRequestRecord,
) -> Result<HomeRequestDescriptor, AppError> {
    let descriptor = descriptor_for(&record.request)?;
    let a = &record.attestation;
    if a.controller_account_id != record.controller_account_id
        || a.agent_id != record.agent_id
        || a.request_event_id != record.accepted_event_id
        || a.request_expires_at != record.request.expires_at
        || record.request_id != descriptor.request_id.as_str()
        || a.verify_descriptor(&descriptor).is_err()
    {
        return Err(AppError::internal("invalid stored request binding"));
    }
    Ok(descriptor)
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
        let attestation = record.attestation.clone();
        requests.push(AgentActionRequestView {
            attestation,
            terminal_decision: record.terminal_decision.clone(),
            descriptor: validated_local_descriptor(record)?,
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
    attestation: &HomeRequestAttestation,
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
                return Err(crate::app_error!(
                    FailedPrecondition,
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
                return Err(crate::app_error!(
                    FailedPrecondition,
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
    attestation: &HomeRequestAttestation,
) -> Result<AgentActionRequestDecision, AppError> {
    let response = run_control_command(
        state,
        attestation.controller_account_id.clone(),
        AgentActionRequestControlCommand::SettleGovernedAgentActionRequest {
            governor_service_id: state.service_core_id(),
            attestation: Box::new(attestation.clone()),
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
        return Err(AppError::not_found("Agent action request not found"));
    }

    let raw_body = req
        .payload()
        .await
        .map_err(|e| AppError::json_invalid(format!("unable to read request body: {e}")))?;
    let parsed_value = arkret_canonical::parse_json_rejecting_duplicate_keys(raw_body)
        .map_err(|_| AppError::json_invalid("invalid JSON body"))?;
    let body: SelfAgentActionRequestSettleRequestBody = serde_json::from_value(parsed_value)
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let found = run_control_command(
        state,
        account.clone(),
        AgentActionRequestControlCommand::GetHomeAgentActionRequest {
            agent_id: body.agent_id,
            request_id: body.request_id.into_string(),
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

    if local_row.workflow_state == "rejected" {
        return Err(crate::app_error!(
            FailedPrecondition,
            "Agent action request was privately rejected",
        ));
    }
    validated_local_descriptor(&local_row)?;
    let attestation = &local_row.attestation;
    verify_home_request_attestation_at_station(state, attestation).await?;
    let authority = state
        .authority_commits()
        .current_authority(&attestation.target_realm_id)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(revision_unavailable)?;
    let decision = if authority.service_id == state.service_core_id() {
        execute_governed_settle(state, attestation).await?
    } else {
        reconcile_remote(state, attestation, &authority).await?
    };
    validate_returned_decision(attestation, &decision)?;
    if let Some(prior) = local_row.terminal_decision {
        if prior != decision {
            return Err(revision_unavailable());
        }
    } else {
        run_control_command(
            state,
            account,
            AgentActionRequestControlCommand::RecordHomeRequestTerminalDecision {
                workflow_revision: local_row.workflow_revision,
                request_event_id: attestation.request_event_id.clone(),
                decision: decision.clone(),
            },
        )
        .await
        .map_err(map_persistence_error)?;
    }
    json_ok(decision)
}

fn not_expired() -> AppError {
    AppError::from_frozen_problem(
        arkret_wire::problem_details::Problem::from_code(
            ReasonCode::AGENT_REQUEST_NOT_EXPIRED,
            "Agent action request remains open",
        )
        .with_retry_after_ms(Some(1000)),
    )
}

fn revision_unavailable() -> AppError {
    AppError::from_frozen_problem(arkret_wire::problem_details::Problem::from_code(
        ReasonCode::REVISION_UNAVAILABLE,
        "Agent request coverage unavailable",
    ))
}

async fn peer_answer<T: serde::de::DeserializeOwned>(
    state: &AppState,
    authority: &coland_storage::CurrentRealmAuthority,
    path: &str,
    body: &impl serde::Serialize,
) -> Result<T, AppError> {
    let bytes = arkret_canonical::canonical_json_bytes(body)
        .map_err(|e| AppError::internal(e.to_string()))?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        authority.service_id.as_str(),
        path,
        &bytes,
        65_536,
    )
    .await
    .map_err(|_| revision_unavailable())?;
    if response.status == 404 {
        return Err(AppError::not_found("Agent action request not found"));
    }
    if response.status != 200 {
        if path == PEER_SETTLE_PATH
            && response.status == 409
            && let Ok(problem) =
                serde_json::from_slice::<arkret_wire::problem_details::Problem>(&response.body)
            && problem.status == response.status
        {
            if problem.code() == arkret_wire::ErrorCode::CAS_CONFLICT
                && problem.extensions.is_empty()
            {
                return Err(crate::app_error!(
                    CasConflict,
                    "Agent settlement slot changed"
                ));
            }
            if problem.diagnostic_code() == ReasonCode::AGENT_REQUEST_NOT_EXPIRED
                && problem.retry_after_ms().is_some()
            {
                return Err(AppError::from_frozen_problem(problem));
            }
        }
        return Err(revision_unavailable());
    }
    let current = state
        .authority_commits()
        .current_authority(&authority.realm_id)
        .await
        .map_err(|_| revision_unavailable())?
        .ok_or_else(revision_unavailable)?;
    if current.generation != authority.generation || current.service_id != authority.service_id {
        return Err(revision_unavailable());
    }
    serde_json::from_slice(&response.body).map_err(|_| revision_unavailable())
}

async fn reconcile_remote(
    state: &AppState,
    a: &HomeRequestAttestation,
    authority: &coland_storage::CurrentRealmAuthority,
) -> Result<AgentActionRequestDecision, AppError> {
    use arkret_models_applet::exact_current_state::*;
    if !state.config().federation_outbound_enabled {
        return Err(revision_unavailable());
    }
    let located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &a.target_realm_id,
        &authority.service_id,
    )
    .await?;
    let expiry = located
        .authority
        .current_assertion_expires_at()
        .filter(|expiry| *expiry > Timestamp::now())
        .ok_or_else(revision_unavailable)?;
    let located = located.current_authority();
    if located.service_id != authority.service_id || located.generation != authority.generation {
        return Err(revision_unavailable());
    }
    let selector = ExactCurrentStateSelector::AgentActionRequestDecision(AgentRequestSelector {
        kind: AgentRequestSelectorKind::AgentActionRequestDecision,
        controller_actor_id: arkret_wire::ActorId::account(a.controller_account_id.clone()),
        realm_id: a.target_realm_id.clone(),
        request_event_id: a.request_event_id.clone(),
    });
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: a.target_realm_id.clone(),
        },
        selector: selector.clone(),
    };
    let peer = PeerExactCurrentStateReadRequestBody {
        realm_id: a.target_realm_id.clone(),
        requester_account_id: a.controller_account_id.clone(),
        selector,
    };
    let outcome: ExactCurrentStateReadResponseBody =
        peer_answer(state, authority, "/_arkret/peer/current-state/exact", &peer).await?;
    if Timestamp::now() >= expiry {
        return Err(revision_unavailable());
    }
    outcome
        .validate_for_request(&request, authority.generation)
        .map_err(|_| revision_unavailable())?;
    match outcome {
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::AgentActionRequestDecision(row),
            ..
        } => Ok(row.value),
        ExactCurrentStateReadResponseBody::NeverWritten { .. }
            if Timestamp::now() > a.request_expires_at =>
        {
            peer_answer(
                state,
                authority,
                PEER_SETTLE_PATH,
                &PeerAgentActionRequestSettleRequestBody {
                    attestation: a.clone(),
                },
            )
            .await
        }
        ExactCurrentStateReadResponseBody::NeverWritten { .. } => Err(not_expired()),
        _ => Err(revision_unavailable()),
    }
}

#[cfg(test)]
mod settlement_errors {
    use super::*;

    #[test]
    fn slot_race_returns_a_base_conflict_without_private_state() {
        let race = map_persistence_error(PersistenceError::Conflict(
            "cas_conflict: private workflow details".into(),
        ));
        assert_eq!(race.http_status().as_u16(), 409);
        assert_eq!(race.wire_code(), "cas_conflict");
        assert!(race.reason_code.is_none());
        assert!(race.wire_details.is_none());
        assert!(!race.message.contains("private workflow details"));
    }
}

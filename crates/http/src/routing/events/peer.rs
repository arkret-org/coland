use std::collections::BTreeMap;

#[cfg(test)]
use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerRegisteredAtomicUnit,
};
use arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence;
use arkret_models_identity::service_identity::CanonicalServiceUrl;
use arkret_models_kernel::account_lifecycle::{
    AccountStatusPropagationState, AccountStatusPublicationRequestBody,
    AccountStatusPublicationResponseBody, AccountStatusPublicationStatus,
    AccountStatusResolveRequestBody, AccountStatusResolveResponseBody,
};
use arkret_models_kernel::account_status::UnsignedAccountStatusReceipt;
use arkret_models_kernel::authority_commit::DirectConversationFoundingMissingDependency;
use arkret_models_kernel::principal_operations::{
    PcrGenesisAdmissionInput, PcrGenesisAdmissionResponseBody,
};
use arkret_wire::SignalRelayRequestBody;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
#[cfg(test)]
use coland_services::events::AcceptedEvent;
#[cfg(test)]
use coland_services::events::RealmMetadata as RealmMetaRecord;
use jiff::SignedDuration;
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

use super::{render_error, validate_did};
use crate::state::AppState;

const HEADER_SOURCE_SERVICE_ID: &str = "source-service-id";
const HEADER_DESTINATION_SERVICE_ID: &str = "destination-service-id";

pub(super) fn router() -> Router {
    Router::new()
        .push(Router::with_path("events").post(peer_events_submit))
        .push(
            Router::with_path("agent-action-requests/settle")
                .post(peer_agent_action_requests_settle),
        )
        .push(Router::with_path("account-status").post(peer_account_status_submit))
        .push(Router::with_path("account-status/resolve").post(peer_account_status_resolve))
        .push(Router::with_path("signals/relay").post(peer_signal_relay))
}

#[salvo::handler]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.peer.agent.action_request.command.settle.v1")
)]
async fn peer_agent_action_requests_settle(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_wire::AgentActionRequestDecision> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = authenticated_peer_context(state, req, true).await?;
    let raw_body = req
        .payload()
        .await
        .map_err(|e| AppError::json_invalid(format!("unable to read peer settle body: {e}")))?;
    let parsed_value = arkret_canonical::parse_json_rejecting_duplicate_keys(raw_body)
        .map_err(|_| AppError::json_invalid("invalid peer settle JSON"))?;
    let body: arkret_wire::PeerAgentActionRequestSettleRequestBody =
        serde_json::from_value(parsed_value)
            .map_err(|e| schema_violation(format!("invalid peer settle request body: {e}")))?;
    let attestation = &body.attestation;
    attestation
        .signing_bytes()
        .map_err(|e| schema_violation(e.to_string()))?;
    if peer.source_service_id != attestation.home_station_id
        || attestation.controller_account_id.station_id != peer.source_service_id
    {
        return Err(AppError::not_found("Agent action request not found"));
    }
    crate::routing::identity::agents::action_requests::verify_home_request_attestation_at_station(
        state,
        attestation,
    )
    .await?;
    let decision = crate::routing::identity::agents::action_requests::execute_governed_settle(
        state,
        attestation,
    )
    .await?;
    json_ok(decision)
}

#[handler]
pub(super) async fn admit_private_principal_genesis(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PcrGenesisAdmissionResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    authenticate_account_authority_private_request(state, req)?;
    let header_idempotency_key = required_header(req, "idempotency-key")?;
    // Preserve the authenticated HTTP bytes for the PCR genesis UoW's exact
    // replay comparison. Re-encoding the typed DTO would merge distinct
    // requests under one idempotency key.
    let exact_request_body = req
        .payload()
        .await
        .map_err(|error| {
            AppError::json_invalid(format!("unable to read principal genesis body: {error}"))
        })?
        .to_vec();
    let value = arkret_canonical::parse_json_rejecting_duplicate_keys(&exact_request_body)
        .map_err(|_| AppError::json_invalid("invalid private PCR genesis JSON"))?;
    let request: PcrGenesisAdmissionInput = serde_json::from_value(value)
        .map_err(|_| schema_violation("invalid private principal genesis admission body"))?;
    if header_idempotency_key != request.idempotency_key.as_str() {
        return Err(cross_domain_replay(
            "principal genesis private adapter idempotency binding mismatch",
        ));
    }
    request
        .validate()
        .map_err(|error| schema_violation(error.to_string()))?;
    let configured_authority = trusted_account_authority_id(state).await?;
    if configured_authority != request.account_authority_id {
        return Err(AppError::capability_denied(
            "principal genesis caller is not the configured Account Authority",
        ));
    }
    let authority_origin = state.config().account_authority_origin().map_err(|error| {
        AppError::internal(format!(
            "configured Account Authority origin is invalid: {error}"
        ))
    })?;
    let registration_domain = request
        .identity_creation_control_proof
        .as_ref()
        .map(|p| (&p.origin, &p.trust_domain))
        .or_else(|| {
            request
                .account_registration_control_proof
                .as_ref()
                .map(|p| (&p.origin, &p.trust_domain))
        });
    if registration_domain != Some((&authority_origin, &state.config().trust_domain)) {
        return Err(cross_domain_replay(
            "principal genesis proof origin or trust domain does not match this deployment",
        ));
    }
    super::event_log::submit_peer_pcr_genesis(state, &request, exact_request_body)
        .await
        .map_err(|error| {
            error.rejection().cloned().unwrap_or_else(|| {
                crate::app_error!(FailedPrecondition, error.message())
                    .with_internal_reason(error.code())
            })
        })
        .and_then(json_ok)
}

async fn trusted_account_authority_binding(
    state: &AppState,
) -> Result<(DidCoreId, CanonicalServiceUrl), AppError> {
    let authority_url = state
        .config()
        .account_authority_url
        .as_deref()
        .ok_or_else(|| AppError::capability_denied("Account Authority is not configured"))?;
    // A split Account Authority uses this Station's authorized assertion key.
    // Its endpoint location never establishes a second service identity.
    let authority_id = state.service_core_id();
    let authority_url = CanonicalServiceUrl::canonicalize(authority_url).map_err(|error| {
        AppError::internal(format!(
            "configured Account Authority URL is invalid: {error}"
        ))
    })?;
    Ok((authority_id, authority_url))
}

pub(crate) async fn trusted_account_authority_id(state: &AppState) -> Result<DidCoreId, AppError> {
    trusted_account_authority_binding(state)
        .await
        .map(|(service_id, _)| service_id)
}

fn constant_time_credential_eq(expected: &str, presented: &str) -> bool {
    use subtle::ConstantTimeEq as _;

    expected.len() == presented.len() && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

/// Authenticate a product-private Account Authority adapter call.
///
/// Unlike the retired canonical self-call operations this edge is not keyed by
/// an Arkret operation id and is never advertised in protocol discovery. The
/// deployment's fixed shared-secret channel is the whole caller identity.
pub(in crate::routing) fn authenticate_account_authority_private_request(
    state: &AppState,
    req: &Request,
) -> Result<(), AppError> {
    let channel = state
        .config()
        .internal_authority_channel
        .as_ref()
        .ok_or_else(|| {
            AppError::capability_denied("Account Authority private channel is not configured")
        })?;
    if !internal_channel_request_is_authentic(channel.credential(), req.headers()) {
        return Err(AppError::unauthenticated(
            "caller is not authenticated on the Account Authority private channel",
        ));
    }
    Ok(())
}

/// The credential and transport-input half of the private-channel check, separated from
/// configuration resolution so both halves are directly testable.
fn internal_channel_request_is_authentic(
    credential: &str,
    headers: &salvo::http::HeaderMap,
) -> bool {
    let presented = headers
        .get(salvo::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(presented) = presented else {
        return false;
    };
    if !constant_time_credential_eq(credential, presented) {
        return false;
    }
    // §2.5.1: with no signature covering the transport shell, the request MUST
    // NOT carry a `Content-Digest` that exists only for an HTTP signature, and
    // the receiver MUST NOT treat shell digests or whole-body byte equality as
    // an authentication means. Reject rather than silently ignore, so there is
    // never a second, weaker-looking acceptance path beside the channel.
    if headers.contains_key("content-digest") {
        return false;
    }
    true
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.account_status.command.submit", tags("events"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_account_status_submit(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AccountStatusPublicationResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    validate_peer_request(state, req, true).await?;
    let source_id = source_id_from_request(req)?;
    required_header(req, "idempotency-key")?;
    let request = parse_json_body::<AccountStatusPublicationRequestBody>(
        req,
        "invalid ak.peer.account_status.command.submit.v1 request body",
    )
    .await?;
    if request.record().account_id.station_id == state.service_core_id()
        && request.record().status
            == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        return Err(AppError::capability_denied(
            "home erasure requires private Account Authority admission",
        ));
    }
    admit_status(state, &source_id, request, None)
        .await
        .map(|result| Json(result.outcome))
}

mod home_admission;
use home_admission::HomeAdmission;
pub(super) use home_admission::{admit_home_erasure, read_home_receipt};

async fn admit_status(
    state: &AppState,
    source_id: &str,
    request: AccountStatusPublicationRequestBody,
    home: Option<home_admission::HomeContext>,
) -> Result<HomeAdmission, AppError> {
    request
        .validate_shape()
        .map_err(|error| schema_violation(error.to_string()))?;
    let record = request.record();
    validate_account_status_publication(state, source_id, &request).await?;
    // The durable replica head decides every replay, including stale submissions.
    let append = append_validated_account_status_record(state, record).await?;
    let (status, current, required_status_sequence, receipt) = match append {
        coland_storage::AccountStatusReplicaAppend::Accepted(receipt) => (
            AccountStatusPublicationStatus::Accepted,
            Some(record.clone()),
            None,
            receipt,
        ),
        coland_storage::AccountStatusReplicaAppend::Duplicate(receipt) => (
            AccountStatusPublicationStatus::Duplicate,
            Some(record.clone()),
            None,
            receipt,
        ),
        coland_storage::AccountStatusReplicaAppend::DependencyMissing {
            current_material,
            required_status_sequence,
        } => {
            let outcome = publication_outcome(
                record,
                AccountStatusPublicationStatus::DependencyMissing,
                current_material.as_ref(),
                Some(required_status_sequence),
                None,
            );
            return Ok(HomeAdmission {
                outcome,
                seal: None,
            });
        }
        coland_storage::AccountStatusReplicaAppend::Stale { current_material } => {
            return Err(crate::app_error!(
                FailedPrecondition,
                format!(
                    "account-status record is stale; current status_sequence is {}",
                    current_material.status_sequence
                ),
            )
            .with_reason_code(arkret_wire::ReasonCode::ACCOUNT_STATUS_RECORD_STALE));
        }
        coland_storage::AccountStatusReplicaAppend::Conflict { kind, .. } => {
            use coland_storage::AccountStatusReplicaConflictKind;
            return Err(match kind {
                AccountStatusReplicaConflictKind::Fork => {
                    crate::app_error!(FailedPrecondition, "account-status ledger fork",)
                        .with_reason_code(arkret_wire::ReasonCode::ACCOUNT_STATUS_RECORD_FORK)
                }
                AccountStatusReplicaConflictKind::BindingRollback => crate::app_error!(
                    FailedPrecondition,
                    "account-status binding version rollback",
                )
                .with_reason_code(arkret_wire::ReasonCode::ACCOUNT_STATUS_BINDING_ROLLBACK),
                AccountStatusReplicaConflictKind::TransitionInvalid => {
                    crate::app_error!(FailedPrecondition, "account-status transition is invalid",)
                        .with_reason_code(
                            arkret_wire::ReasonCode::ACCOUNT_STATUS_TRANSITION_INVALID,
                        )
                }
                AccountStatusReplicaConflictKind::ErasurePendingTerminal => crate::app_error!(
                    FailedPrecondition,
                    "account-status erasure_pending state is terminal",
                )
                .with_reason_code(arkret_wire::ReasonCode::ERASURE_PENDING_IS_TERMINAL),
            });
        }
    };
    if record.status == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        crate::account_erasure_worker::ensure_intent(
            state,
            record.account_authority_id.as_str(),
            &record.account_id,
            &record.account_id.principal_id,
            &record.account_status_record_id,
        )
        .await?;
    }
    let seal = if let Some(home) = home {
        Some(home_admission::seal(state, record, &receipt, home).await?)
    } else {
        None
    };
    let (propagation_state, pending_destination_count) =
        enqueue_account_status_fanout(state, record).await?;
    let outcome = AccountStatusPublicationResponseBody {
        status,
        account_status_record_id: record.account_status_record_id.clone(),
        status_sequence: record.status_sequence,
        account_id: record.account_id.clone(),
        current_account_status_record_id: current
            .as_ref()
            .map(|record| record.account_status_record_id.clone()),
        current_status_sequence: current.as_ref().map(|record| record.status_sequence),
        required_status_sequence,
        barrier_cursor: None,
        propagation_state,
        pending_destination_count,
        receipt: Some(receipt),
    };
    outcome
        .validate_for_request(&request)
        .map_err(|e| AppError::internal(e.to_string()))?;
    Ok(HomeAdmission { outcome, seal })
}

// Both publication ingress and authenticated issuer refresh use this original
// replica path. Duplicate results retain the receiver's original receipt.
async fn append_validated_account_status_record(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) -> Result<coland_storage::AccountStatusReplicaAppend, AppError> {
    let candidate_receipt = sign_account_status_receipt(state, record)?;
    state
        .account_lifecycle()
        .append_account_status_record(record, &candidate_receipt)
        .await
        .map_err(|_| AppError::internal("account-status replica unavailable"))
}

/// Refresh before any content-delivery connection or authorization cut is held.
/// This surface conservatively observes the issuer on each request; it does not
/// invent a protocol-wide age limit for an already verified monotonic replica.
pub(crate) async fn refresh_current_account_status(
    state: &AppState,
    account: &arkret_wire::AccountId,
) -> Result<coland_storage::AccountStatusCurrentObservation, AppError> {
    tokio::time::timeout(
        crate::routing::federation::outbox::REQUEST_TIMEOUT,
        refresh_current_account_status_inner(state, account),
    )
    .await
    .map_err(|_| AppError::internal("Account Authority current resolve timed out"))?
}

async fn refresh_current_account_status_inner(
    state: &AppState,
    account: &arkret_wire::AccountId,
) -> Result<coland_storage::AccountStatusCurrentObservation, AppError> {
    let authority = account.station_id.clone();
    let local = authority == state.service_core_id();
    let endpoint = if local {
        Some(trusted_account_authority_binding(state).await?.1)
    } else {
        None
    };
    let mut expected = state
        .account_lifecycle()
        .current_account_status_record(authority.as_str(), account)
        .await
        .map_err(|_| AppError::internal("Account lifecycle replica unavailable"))?;
    loop {
        let from_status_sequence = match expected.as_ref() {
            Some(head) => head
                .status_sequence
                .checked_add(1)
                .ok_or_else(|| AppError::internal("Account lifecycle sequence overflow"))?,
            None => 1,
        };
        let request = AccountStatusResolveRequestBody {
            account_authority_id: authority.clone(),
            account_id: account.clone(),
            from_status_sequence,
            limit: 128,
        };
        request
            .validate()
            .map_err(|_| AppError::internal("Account lifecycle resolve bounds invalid"))?;
        let body = arkret_canonical::canonical_json_bytes(&request)
            .map_err(|_| AppError::internal("Account lifecycle request encoding failed"))?;
        let response = if let Some(endpoint) = &endpoint {
            crate::routing::federation::outbox::signed_deployment_account_status_resolve(
                state, &authority, endpoint, &body,
            )
            .await
        } else {
            crate::routing::federation::outbox::signed_peer_request(
                state,
                authority.as_str(),
                "/_arkret/peer/account-status/resolve",
                &body,
                2 * 1024 * 1024,
            )
            .await
        }
        .map_err(|_| AppError::internal("Account Authority current resolve unavailable"))?;
        if response.status != StatusCode::OK.as_u16() {
            return Err(AppError::capability_denied(
                "Account Authority current resolve refused",
            ));
        }
        let outcome: AccountStatusResolveResponseBody = serde_json::from_slice(&response.body)
            .map_err(|_| AppError::internal("Account Authority current resolve answer invalid"))?;
        if outcome
            .records
            .iter()
            .any(|record| record.status_sequence.checked_add(1).is_none())
            || request
                .from_status_sequence
                .checked_add(outcome.records.len() as u64)
                .is_none()
        {
            return Err(AppError::internal(
                "Account lifecycle resolve sequence overflow",
            ));
        }
        outcome.validate_for_request(&request).map_err(|_| {
            AppError::capability_denied("Account Authority current resolve binding invalid")
        })?;
        for record in &outcome.records {
            let publication = AccountStatusPublicationRequestBody {
                record: record.clone(),
            };
            if local {
                validate_account_status_publication(state, authority.as_str(), &publication)
                    .await?;
            } else {
                verify_foreign_account_status(state, account, record).await?;
            }
            match append_validated_account_status_record(state, record).await? {
                coland_storage::AccountStatusReplicaAppend::Accepted(_)
                | coland_storage::AccountStatusReplicaAppend::Duplicate(_) => {}
                _ => {
                    return Err(AppError::capability_denied(
                        "Account lifecycle refresh did not converge",
                    ));
                }
            };
            if record.status
                == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
            {
                crate::account_erasure_worker::ensure_intent(
                    state,
                    authority.as_str(),
                    account,
                    &account.principal_id,
                    &record.account_status_record_id,
                )
                .await?;
            }
            // A refresh may install the barrier ahead of the private admission.
            // Only the latter can supply the retention horizon and freeze fanout.
            if record.status
                != arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
            {
                enqueue_account_status_fanout(state, record).await?;
            }
            expected = Some(record.clone());
        }
        if outcome.has_more {
            continue;
        }
        let expected = expected.ok_or_else(|| {
            AppError::capability_denied("Account Authority has no current lifecycle head")
        })?;
        let current = state
            .account_lifecycle()
            .current_account_status_record(authority.as_str(), account)
            .await
            .map_err(|_| AppError::internal("Account lifecycle replica unavailable"))?
            .ok_or_else(|| {
                AppError::capability_denied("Account lifecycle current head is unavailable")
            })?;
        if current != expected {
            return Err(AppError::capability_denied(
                "Account lifecycle changed during current resolve",
            ));
        }
        return Ok(
            coland_storage::AccountStatusCurrentObservation::after_authenticated_resolve(current),
        );
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.account_status.read.resolve", tags("events"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_account_status_resolve(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AccountStatusResolveResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    validate_peer_request(state, req, true).await?;
    let source_id = source_id_from_request(req)?;
    let request = parse_json_body::<AccountStatusResolveRequestBody>(
        req,
        "invalid ak.peer.account_status.read.resolve.v1 request body",
    )
    .await?;
    request
        .validate()
        .map_err(|error| schema_violation(error.to_string()))?;

    use coland_storage::PeerAccountStatusPage;
    if request.account_id.station_id != state.service_core_id()
        || request.account_authority_id != trusted_account_authority_id(state).await?
    {
        return Err(account_status_resolve_not_found());
    }
    // A terminal seal survives loss of membership, directory and private state.
    // Check it first without querying the ledger or expanding the historical index.
    let lifecycle = state.account_lifecycle();
    let page = lifecycle
        .peer_status_page(&request, &source_id, false)
        .await
        .map_err(|_| account_status_revision_unavailable())?;
    let mut records = match page {
        PeerAccountStatusPage::Hidden => return Err(account_status_resolve_not_found()),
        PeerAccountStatusPage::Records(records) => records,
        PeerAccountStatusPage::RequiresActiveRelationship => {
            let targets = crate::routing::identity::account::lifecycle::
                deactivation_peer_service_targets_for_account(state, &request.account_id);
            if !account_status_resolve_source_authorized(
                &source_id,
                &request.account_authority_id,
                &request.account_id,
                &targets,
            ) || state
                .principal_directory()
                .principal_resolution_by_account_id(&request.account_id)
                .await
                .map_err(|_| account_status_revision_unavailable())?
                .is_none()
            {
                return Err(account_status_resolve_not_found());
            }
            refresh_current_account_status(state, &request.account_id).await?;
            // Recheck inside the same transaction as the read: refresh can seal E.
            let PeerAccountStatusPage::Records(records) = lifecycle
                .peer_status_page(&request, &source_id, true)
                .await
                .map_err(|_| account_status_revision_unavailable())?
            else {
                return Err(account_status_resolve_not_found());
            };
            records
        }
    };
    let has_more = records.len() > usize::from(request.limit);
    records.truncate(usize::from(request.limit));
    let next_status_sequence = if has_more {
        Some(
            records
                .last()
                .expect("positive resolve limit retains one row when has_more")
                .status_sequence
                .checked_add(1)
                .ok_or_else(|| AppError::internal("account-status sequence overflow"))?,
        )
    } else {
        None
    };
    // A current head can legitimately precede from_status_sequence; that is an
    // authorized empty freshness observation, not an unknown-account signal.
    let outcome = AccountStatusResolveResponseBody {
        account_authority_id: request.account_authority_id.clone(),
        account_id: request.account_id.clone(),
        records,
        has_more,
        next_status_sequence,
    };
    outcome.validate_for_request(&request).map_err(|error| {
        AppError::internal(format!("account-status resolve invariant: {error}"))
    })?;
    json_ok(outcome)
}

fn account_status_resolve_not_found() -> AppError {
    AppError::not_found("account-status records not found")
}

fn account_status_resolve_source_authorized(
    source_id: &str,
    account_authority_id: &DidCoreId,
    account_id: &arkret_wire::AccountId,
    affected_services: &[Value],
) -> bool {
    source_id == account_authority_id.as_str()
        || source_id == account_id.station_id.as_str()
        || affected_services
            .iter()
            .any(|target| target.get("service_id").and_then(Value::as_str) == Some(source_id))
}

async fn enqueue_account_status_fanout(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) -> Result<(AccountStatusPropagationState, Option<u64>), AppError> {
    if record.account_id.station_id.as_str() != state.service_id() {
        return Ok((AccountStatusPropagationState::NotRequired, None));
    }
    let target_ids = if record.status
        == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        state
            .account_lifecycle()
            .erasure_home_seal(record)
            .await
            .map_err(|_| account_status_revision_unavailable())?
            .ok_or_else(account_status_revision_unavailable)?
            .peers
            .into_iter()
            .map(|peer| peer.service_id)
            .collect::<Vec<_>>()
    } else {
        let targets = crate::routing::identity::account::lifecycle::
        durable_deactivation_peer_service_targets_for_account(state, &record.account_id)
        .await?;
        targets
            .iter()
            .map(|target| {
                target
                    .get("service_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AppError::internal(
                            "account-status affected-service projection has no service_id",
                        )
                    })
                    .and_then(|service_id| {
                        arkret_wire::DidCoreId::new(service_id.to_owned()).map_err(|error| {
                            AppError::internal(format!("affected service id is invalid: {error}"))
                        })
                    })
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let now = arkret_canonical::Timestamp::now();
    let window_ms = i64::try_from(state.config().deactivation_propagation_window_ms)
        .map_err(|_| AppError::internal("deactivation propagation window exceeds i64"))?;
    let projection = state
        .account_lifecycle()
        .begin_account_status_propagation(
            record,
            &target_ids,
            now + SignedDuration::from_millis(window_ms),
            now,
        )
        .await
        .map_err(|error| {
            AppError::internal(format!(
                "account-status propagation initialization: {error}"
            ))
        })?;
    // The terminal cut has already committed every outbox row with the
    // projection. A replay must not recreate an acknowledged delivery.
    if target_ids.is_empty()
        || record.status
            == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        return Ok((
            account_status_propagation_state(projection.state),
            Some(projection.pending_destination_count),
        ));
    }
    let configured = crate::routing::federation::configured_peer_targets(state)
        .into_iter()
        .map(|peer| (peer.service_id.clone(), peer))
        .collect::<BTreeMap<_, _>>();
    let body = AccountStatusPublicationRequestBody {
        record: record.clone(),
    };
    let payload = arkret_canonical::canonical_json_string(&body)
        .map_err(|error| AppError::internal(format!("account-status fanout encode: {error}")))?;
    for service_id in &target_ids {
        // The worker resolves the current verified Service route from the
        // stable service id before every send. `peer_url` is historical
        // diagnostics only; an absent configured locator must not suppress
        // the durable intent.
        let peer_url = configured.get(service_id).map(|peer| peer.url.as_str());
        crate::routing::federation::outbox::enqueue_coalesced_outbound(
            state,
            peer_url,
            service_id.as_str(),
            "/_arkret/peer/account-status",
            &format!(
                "account-status:{}:{}:{}:{}",
                record.account_authority_id,
                record.account_id,
                service_id,
                record.account_status_record_id,
            ),
            &payload,
            &format!(
                "account-status:{}:{}",
                record.account_authority_id, record.account_id,
            ),
            i64::try_from(record.status_sequence).map_err(|_| {
                AppError::internal("account-status sequence exceeds outbox lane range")
            })?,
        )
        .await
        .map_err(|error| AppError::internal(format!("account-status fanout enqueue: {error}")))?;
    }
    Ok((
        account_status_propagation_state(projection.state),
        Some(projection.pending_destination_count),
    ))
}

fn account_status_propagation_state(
    state: coland_storage::AccountStatusPropagationProjectionState,
) -> AccountStatusPropagationState {
    match state {
        coland_storage::AccountStatusPropagationProjectionState::Scheduled => {
            AccountStatusPropagationState::Scheduled
        }
        coland_storage::AccountStatusPropagationProjectionState::Complete => {
            AccountStatusPropagationState::Complete
        }
        coland_storage::AccountStatusPropagationProjectionState::Incomplete => {
            AccountStatusPropagationState::Incomplete
        }
    }
}

fn publication_outcome(
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
    status: AccountStatusPublicationStatus,
    current: Option<&arkret_models_kernel::account_status::AccountStatusRecord>,
    required_status_sequence: Option<u64>,
    receipt: Option<arkret_models_kernel::account_status::AccountStatusReceipt>,
) -> AccountStatusPublicationResponseBody {
    AccountStatusPublicationResponseBody {
        status,
        account_status_record_id: record.account_status_record_id.clone(),
        status_sequence: record.status_sequence,
        account_id: record.account_id.clone(),
        current_account_status_record_id: current
            .map(|record| record.account_status_record_id.clone()),
        current_status_sequence: current.map(|record| record.status_sequence),
        required_status_sequence,
        barrier_cursor: None,
        propagation_state: AccountStatusPropagationState::NotRequired,
        pending_destination_count: None,
        receipt,
    }
}

fn sign_account_status_receipt(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) -> Result<arkret_models_kernel::account_status::AccountStatusReceipt, AppError> {
    let accepted_at = arkret_canonical::Timestamp::now();
    let unsigned = UnsignedAccountStatusReceipt {
        receipt_id: arkret_wire::ReceiptId::new(crate::ids::generate("receipt"))
            .map_err(|error| AppError::internal(error.to_string()))?,
        account_status_record_id: record.account_status_record_id.clone(),
        record_digest: record
            .signed_record_digest()
            .map_err(|error| AppError::internal(error.to_string()))?,
        account_authority_id: record.account_authority_id.clone(),
        account_id: record.account_id.clone(),
        status_sequence: record.status_sequence,
        receiver_id: DidCoreId::new(state.service_id().clone())
            .map_err(|error| AppError::internal(error.to_string()))?,
        accepted_at,
        verification_method: state
            .service_verification_method("station-signing")
            .map_err(AppError::internal)?,
    };
    arkret_signatures::account_status::sign_account_status_receipt(
        unsigned,
        state.station_signing_key().as_ref(),
    )
    .map_err(|error| AppError::internal(format!("account-status receipt signing failed: {error}")))
}

async fn historical_account_status_service_key(
    state: &AppState,
    service_id: &DidCoreId,
    pinned_base_url: Option<&CanonicalServiceUrl>,
    verification_method: &str,
    at: arkret_canonical::Timestamp,
    label: &str,
) -> Result<ed25519_dalek::VerifyingKey, AppError> {
    crate::jws_verify::validate_verification_method_controller(
        service_id.as_str(),
        verification_method,
    )
    .map_err(|error| {
        AppError::capability_denied(format!(
            "account-status {label} method controller mismatch: {error}"
        ))
    })?;
    let method = arkret_wire::DidUrl::new(verification_method.to_owned()).map_err(|error| {
        schema_violation(format!(
            "account-status {label} verification method invalid: {error}"
        ))
    })?;
    if let Some(pinned_base_url) = pinned_base_url {
        let (configured_id, configured_base_url) = trusted_account_authority_binding(state).await?;
        if configured_id != *service_id || configured_base_url != *pinned_base_url {
            return Err(AppError::capability_denied(format!(
                "account-status {label} identity does not match the deployment-private Account Authority pin"
            )));
        }
    }
    let resolution = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state, service_id, None,
    )
    .await
    .map_err(|error| {
        AppError::capability_denied(format!(
            "account-status {label} historical signer evidence unavailable: {error:?}"
        ))
    })?;
    let document = arkret_identity::authenticated_service_document_at(&resolution, service_id, at)
        .map_err(|error| {
            AppError::capability_denied(format!(
                "account-status {label} historical service document invalid: {error}"
            ))
        })?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| {
        AppError::capability_denied(format!(
            "account-status {label} lacks a historical assertion method: {error}"
        ))
    })?;
    arkret_identity::jws::resolve_ed25519_pubkey_from_document(&document, verification_method)
        .map_err(|error| {
            AppError::capability_denied(format!(
                "account-status {label} historical key unavailable: {error}"
            ))
        })
}

pub(crate) async fn recovery_policy_approval_key(
    state: &AppState,
    core: &arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalCore,
) -> Result<ed25519_dalek::VerifyingKey, AppError> {
    use arkret_models_identity::service_identity::ACCOUNT_AUTHORITY_ASSERTION_METHOD_FRAGMENT;
    let (issuer, url) = trusted_account_authority_binding(state).await?;
    let method = state
        .service_verification_method(ACCOUNT_AUTHORITY_ASSERTION_METHOD_FRAGMENT)
        .map_err(AppError::internal)?;
    if issuer != core.session_grant_ref.issuer_id || method != core.verification_method {
        return Err(AppError::capability_denied(
            "unexpected recovery-policy approval issuer",
        ));
    }
    historical_account_status_service_key(
        state,
        &issuer,
        Some(&url),
        method.as_str(),
        core.issued_at,
        "Account Authority",
    )
    .await
}

// Pull and push consume the same original AA assertion. The remote AA binds
// the private PCR coordinate, without importing its private history.
async fn verify_foreign_account_status(
    state: &AppState,
    account: &arkret_wire::AccountId,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) -> Result<(), AppError> {
    record
        .validate_shape()
        .map_err(|error| schema_violation(error.to_string()))?;
    if record.account_id != *account || record.account_authority_id != account.station_id {
        return Err(AppError::capability_denied(
            "foreign Account Authority binding differs",
        ));
    }
    let key = historical_account_status_service_key(
        state,
        &account.station_id,
        None,
        record.proof.verification_method.as_str(),
        record.issued_at,
        "foreign Account Authority",
    )
    .await?;
    arkret_signatures::account_status::verify_account_status_record(
        record,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.to_bytes().to_vec(),
        },
    )
    .map_err(|_| AppError::capability_denied("foreign Account Authority proof is invalid"))
}

fn account_status_revision_unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "Account status evidence unavailable"
    )
    .with_rejection_code(arkret_wire::ReasonCode::REVISION_UNAVAILABLE)
}

async fn erasure_gap_page(
    state: &AppState,
    terminal: &arkret_models_kernel::account_status::AccountStatusRecord,
    from_status_sequence: u64,
    limit: u16,
) -> Result<AccountStatusResolveResponseBody, AppError> {
    let request = AccountStatusResolveRequestBody {
        account_authority_id: terminal.account_authority_id.clone(),
        account_id: terminal.account_id.clone(),
        from_status_sequence,
        limit,
    };
    let body = arkret_canonical::canonical_json_bytes(&request)
        .map_err(|_| account_status_revision_unavailable())?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        terminal.account_id.station_id.as_str(),
        "/_arkret/peer/account-status/resolve",
        &body,
        2 * 1024 * 1024,
    )
    .await
    .map_err(|_| account_status_revision_unavailable())?;
    if response.status == 404 || response.status == 403 {
        return Err(AppError::capability_denied(
            "no sealed relationship with this Account",
        ));
    }
    if response.status != 200 {
        return Err(account_status_revision_unavailable());
    }
    let page: AccountStatusResolveResponseBody = serde_json::from_slice(&response.body)
        .map_err(|_| account_status_revision_unavailable())?;
    if page.records.is_empty()
        || page.records.iter().any(|r| r.status_sequence == u64::MAX)
        || from_status_sequence
            .checked_add(page.records.len() as u64)
            .is_none()
        || page.validate_for_request(&request).is_err()
    {
        return Err(account_status_revision_unavailable());
    }
    Ok(page)
}

async fn recover_erasure_gap(
    state: &AppState,
    terminal: &arkret_models_kernel::account_status::AccountStatusRecord,
    mut next: u64,
) -> Result<(), AppError> {
    let end = terminal.status_sequence;
    let proof = erasure_gap_page(state, terminal, end, 1).await?;
    if proof.has_more || proof.records.as_slice() != std::slice::from_ref(terminal) {
        return Err(AppError::capability_denied(
            "Account erasure seal does not match publication",
        ));
    }
    // The ordinary submission owns E. Append only missing predecessors and
    // let the existing replica transaction enforce sequence, binding and chain.
    while next < end {
        let page = erasure_gap_page(state, terminal, next, (end - next).min(128) as u16).await?;
        if !page.has_more {
            return Err(account_status_revision_unavailable());
        }
        for prior in &page.records {
            if prior.status
                == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
            {
                return Err(AppError::capability_denied(
                    "earlier erasure terminal in status chain",
                ));
            }
            verify_foreign_account_status(state, &terminal.account_id, prior).await?;
            match append_validated_account_status_record(state, prior).await? {
                coland_storage::AccountStatusReplicaAppend::Accepted(_)
                | coland_storage::AccountStatusReplicaAppend::Duplicate(_) => next += 1,
                _ => return Err(account_status_revision_unavailable()),
            }
        }
    }
    Ok(())
}

async fn require_affected_account_status_receiver(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) -> Result<(), AppError> {
    let account = &record.account_id;
    let local = state.service_core_id();
    // An already accepted replica remains affected after a terminal record
    // removes the original membership or private data. An unverified claim
    // in the incoming request cannot establish that first relationship.
    let lifecycle = state.account_lifecycle();
    let head = lifecycle
        .current_account_status_record(account.station_id.as_str(), account)
        .await
        .map_err(|_| account_status_revision_unavailable())?;
    let terminal = record.status
        == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending;
    if let Some(head) = head {
        if head.account_id != *account || head.account_authority_id != account.station_id {
            return Err(AppError::capability_denied(
                "foreign account-status head differs",
            ));
        }
        if terminal && head.status_sequence.saturating_add(1) < record.status_sequence {
            return recover_erasure_gap(state, record, head.status_sequence + 1).await;
        }
        return Ok(());
    }
    if terminal {
        // Even a validly signed terminal message cannot create its own relation.
        // H must disclose the exact same E to this Station over a verified route.
        return recover_erasure_gap(state, record, 1).await;
    }
    let observed = lifecycle
        .discover_account_status_affected_services(
            account,
            &local,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(|_| AppError::internal("account-status affected-service evidence unavailable"))?;
    if !observed
        .iter()
        .any(|observation| observation.service_id == local)
    {
        return Err(AppError::capability_denied(
            "account-status receiver has no relationship with this Account",
        ));
    }
    Ok(())
}

async fn validate_account_status_publication(
    state: &AppState,
    source_id: &str,
    request: &AccountStatusPublicationRequestBody,
) -> Result<(), AppError> {
    let record = request.record();
    record
        .validate_shape()
        .map_err(|error| schema_violation(error.to_string()))?;
    let local_server = state.service_core_id();
    if record.account_id.station_id != local_server {
        if source_id != record.account_id.station_id.as_str()
            || record.account_authority_id != record.account_id.station_id
        {
            return Err(AppError::capability_denied(
                "account-status fanout source is not the origin Station",
            ));
        }
        verify_foreign_account_status(state, &record.account_id, record).await?;
        return tokio::time::timeout(
            crate::routing::federation::outbox::REQUEST_TIMEOUT,
            require_affected_account_status_receiver(state, record),
        )
        .await
        .map_err(|_| account_status_revision_unavailable())?;
    }
    let (configured, authority_url) = trusted_account_authority_binding(state).await?;
    if configured != record.account_authority_id || source_id != configured.as_str() {
        return Err(AppError::capability_denied(
            "account-status record Account Authority mismatch",
        ));
    }
    let method = record.proof.verification_method.as_str();
    let public_key = historical_account_status_service_key(
        state,
        &record.account_authority_id,
        Some(&authority_url),
        method,
        record.proof.created_at,
        "Account Authority",
    )
    .await?;
    arkret_signatures::account_status::verify_account_status_record(
        record,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_bytes().to_vec(),
        },
    )
    .map_err(|error| {
        AppError::capability_denied(format!("account-status authority proof invalid: {error}"))
    })?;

    let authority =
        arkret_wire::AccountId::new(record.account_id.principal_id.clone(), local_server);
    let resolution = state
        .principal_directory()
        .principal_resolution_by_account_id(&authority)
        .await
        .map_err(|error| {
            AppError::internal(format!("account-status PCR binding unavailable: {error}"))
        })?
        .ok_or_else(|| AppError::capability_denied("account-status PCR binding is not accepted"))?;
    // `account_id` is the Account Authority's own deployment-local service
    // account id (account-lifecycle.md §3.1); a Station never mints or
    // stores it, so it can only be bound to the Event payload and to the
    // monotonic authority floor below. The local `AccountRecord.id` is an
    // unrelated coland-local identifier and comparing the two rejects every
    // lawful publication.
    if resolution.pcr_realm_id != record.principal_control_realm_id {
        return Err(AppError::capability_denied(
            "account-status principal/PCR binding mismatch",
        ));
    }
    Ok(())
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.signal.command.relay", tags("events"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.signal.command.relay.v1"))]
async fn peer_signal_relay(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> coland_http::result::AppResult<()> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    if req.headers().contains_key("idempotency-key") {
        return Err(schema_violation(
            "ak.peer.signal.command.relay.v1 forbids Idempotency-Key",
        ));
    }
    // Preserve the Signal byte-ceiling code before the shared canonical JSON
    // verifier can classify its generic ingress budget as a schema failure.
    let maximum_body_bytes =
        arkret_wire::MAX_SIGNAL_RELAY_CANONICAL_BODY_BYTES.min(req.secure_max_size());
    let payload = req
        .payload_with_max_size(maximum_body_bytes)
        .await
        .map_err(|error| match error {
            salvo::http::ParseError::PayloadTooLarge => crate::app_error!(
                PayloadTooLarge,
                "Signal relay request exceeds the body byte ceiling",
            ),
            _ => AppError::json_invalid("unable to read the Signal relay request body"),
        })?;
    if payload.len() > maximum_body_bytes {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "Signal relay request exceeds the body byte ceiling",
        ));
    }
    validate_peer_request(state, req, true).await?;
    validate_signal_signature_window(req)?;
    let raw = parse_json_body::<serde_json::Value>(
        req,
        "invalid ak.peer.signal.command.relay.v1 request body",
    )
    .await?;
    let request: SignalRelayRequestBody =
        serde_json::from_value(raw).map_err(|e| schema_violation(e.to_string()))?;
    request.validate().map_err(|error| {
        if error.error_code() == Some(arkret_wire::ErrorCode::PayloadTooLarge) {
            crate::app_error!(PayloadTooLarge, error.to_string(),)
        } else {
            schema_violation(error.to_string())
        }
    })?;
    let source_id = source_id_from_request(req)?;
    for envelope in request.signals {
        if let Err(error) =
            super::sync::signal::accept_peer_signal(state, &source_id, &envelope).await
        {
            tracing::debug!(
                %error,
                realm_id = %request.realm_id,
                "peer signal item silently dropped"
            );
        }
    }
    res.status_code(StatusCode::NO_CONTENT);
    Ok(())
}

fn validate_signal_signature_window(req: &Request) -> Result<(), AppError> {
    let signature_input =
        coland_http::http_signature::parse_signature_input_header(req).map_err(|error| {
            schema_violation(format!("invalid Signal relay Signature-Input: {error}"))
        })?;
    if signature_input.expires < signature_input.created
        || signature_input.expires - signature_input.created > 5
    {
        return Err(AppError::capability_denied(
            "Signal relay signature validity window must be at most 5 seconds",
        ));
    }
    Ok(())
}

/// Valid JSON outside the registered closed carrier is a schema failure;
/// only malformed JSON uses the transport's `json_invalid` code.
fn parse_peer_event_submission(
    body: &[u8],
    key: Option<arkret_wire::UuidV7>,
) -> Result<PeerAuthoritySubmitRequestBody, AppError> {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitHttpBody;
    if !crate::routing::authority_commit::submission_fits(body) {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "peer submission exceeds its JSON or HTTP limit"
        ));
    }
    let parsed =
        serde_json::from_slice::<PeerAuthoritySubmitHttpBody>(body).map_err(|error| match error
            .classify()
        {
            serde_json::error::Category::Data => {
                schema_violation("invalid ak.peer.events.command.submit.v1 closed request body")
            }
            _ => AppError::json_invalid("invalid ak.peer.events.command.submit.v1 JSON body"),
        })?;
    parsed.into_submission(key).map_err(|e| {
        if e.error_code() == Some(arkret_wire::ErrorCode::PayloadTooLarge) {
            crate::app_error!(PayloadTooLarge, e.to_string())
        } else {
            schema_violation(e.to_string())
        }
    })
}

#[cfg(test)]
mod peer_event_submission_parse_tests {
    use super::*;

    #[test]
    fn valid_json_outside_the_closed_peer_carrier_is_schema_violation() {
        for body in [
            json!({"submission_kind":"committed_replication", "replications":[{}]}),
            json!({"submission_kind":"committed_replication", "replications":[], "processing":{}}),
            json!({"submission_kind":"authority_forward", "event_submission":{}}),
            json!({"submission_kind":"retired_generic_batch", "events":[]}),
        ] {
            let error =
                parse_peer_event_submission(&serde_json::to_vec(&body).unwrap(), None).unwrap_err();
            assert_eq!(error.wire_code(), "schema_violation");
        }
    }

    #[test]
    fn malformed_peer_json_retains_json_invalid() {
        for body in [b"{".as_slice(), b"not-json".as_slice()] {
            let error = parse_peer_event_submission(body, None).unwrap_err();
            assert_eq!(error.wire_code(), "invalid_request");
        }
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.events.command.submit", tags("events"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.events.command.submit.v1"))]
async fn peer_events_submit(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = match authenticated_peer_context(state, req, true).await {
        Ok(peer) => peer,
        Err(error) => {
            render_app_error(res, error);
            return;
        }
    };
    let key = match crate::routing::authority_commit::single_idempotency_key::<arkret_wire::UuidV7>(
        req,
    ) {
        Ok(key) => key,
        Err(error) => {
            render_app_error(res, schema_violation(error));
            return;
        }
    };
    let exact_body = match req.payload().await {
        Ok(body) => body,
        Err(_) => {
            render_app_error(
                res,
                AppError::json_invalid("unable to read peer Event body"),
            );
            return;
        }
    };
    let submission = match parse_peer_event_submission(exact_body, key) {
        Ok(body) => body,
        Err(error) => {
            render_app_error(res, error);
            return;
        }
    };
    // The authority port validates each closed branch in its own order and
    // checks the outcome it returns: an `authority_forward` answers an exact
    // duplicate Event before its evidence rule (device-lifecycle §8.2.2).
    let founding_missing_dependency =
        match &submission {
            PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(request) => {
                match &request.unit {
                    PeerRegisteredAtomicUnit::DirectConversationFounding(unit) => {
                        match &unit.founding_authority_evidence {
                    DirectConversationFoundingAuthorityEvidence::Human {
                        contact_round_evidence,
                        ..
                    } => contact_round_evidence.request_receipts.first().map(|receipt| {
                        DirectConversationFoundingMissingDependency::ContactRoundEvidence {
                            source_event_ref: receipt.core.request_event_ref.clone(),
                        }
                    }),
                    DirectConversationFoundingAuthorityEvidence::ControllerAgent {
                        agent_provision_ref,
                        ..
                    } => Some(DirectConversationFoundingMissingDependency::AgentProvisionRef {
                        source_event_ref: agent_provision_ref.clone(),
                    }),
                }
                    }
                    _ => None,
                }
            }
            _ => None,
        };
    match state.authority().submit_peer(&peer, submission).await {
        Ok(outcome) => res.render(Json(outcome)),
        Err(error) => {
            if error.conflict_code() == Some(coland_storage::ConflictCode::DependencyMissing)
                && let Some(dependency) = founding_missing_dependency
            {
                crate::error::render_problem_envelope(
                    res,
                    StatusCode::CONFLICT,
                    arkret_wire::problem_details::Problem::new(
                        "dependency_missing",
                        409,
                        "the peer Station lacks a founding authority dependency",
                    )
                    .with_extension(
                        "missing_dependencies",
                        serde_json::to_value(vec![dependency])
                            .expect("typed dependency list serializes"),
                    ),
                );
                return;
            }
            if matches!(
                error,
                coland_services::ServiceError::Internal(_)
                    | coland_services::ServiceError::Database(_)
            ) {
                tracing::warn!(?error, "peer authority submission unavailable");
            }
            crate::routing::authority_commit::render_service_error(res, error);
        }
    }
}

#[cfg(test)]
#[derive(Clone, Debug)]
#[expect(
    dead_code,
    reason = "The test fixture retains its complete envelope while each unit case inspects only its relevant fields."
)]
struct PeerReadAuthz {
    source_id: String,
    realm_meta: BTreeMap<String, RealmMetaRecord>,
    realm_members: BTreeMap<String, BTreeMap<String, PeerMembership>>,
    pending_realm_invites: BTreeMap<(String, String), PendingPeerInvite>,
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct PeerMembership {
    joined_at: Timestamp,
    invited_at: Option<Timestamp>,
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct PendingPeerInvite {
    invitee_account_id: arkret_wire::AccountId,
    invited_at: Timestamp,
}

#[cfg(test)]
impl PeerReadAuthz {
    fn apply_invite_record(&mut self, record: &AcceptedEvent) {
        let Some(realm_id) = super::event_log::canonical_realm_id_for_record(record) else {
            return;
        };
        let Some(payload) = record_payload(record) else {
            return;
        };
        match arkret_wire::EventKind::from_wire(&record.kind) {
            arkret_wire::EventKind::InviteCreate => {
                let Some(invite_id) = payload.get("invite_id").and_then(Value::as_str) else {
                    return;
                };
                let Some(invitee_account) = payload.get("invitee_account_id").and_then(|value| {
                    serde_json::from_value::<arkret_wire::AccountId>(value.clone()).ok()
                }) else {
                    return;
                };
                let source_matches = invitee_account.station_id.as_str() == self.source_id;
                if source_matches {
                    self.pending_realm_invites.insert(
                        (realm_id, invite_id.to_owned()),
                        PendingPeerInvite {
                            invitee_account_id: invitee_account,
                            invited_at: record_event_time(record),
                        },
                    );
                }
            }
            arkret_wire::EventKind::InviteAccept
            | arkret_wire::EventKind::RealmInviteLinkAccept => {
                let Some(invite_id) = payload
                    .get("invite_id")
                    .or_else(|| payload.get("invite_ref"))
                    .and_then(Value::as_str)
                else {
                    return;
                };
                let Some(invite) = self
                    .pending_realm_invites
                    .remove(&(realm_id.clone(), invite_id.to_owned()))
                else {
                    return;
                };
                let invitee = arkret_wire::ActorId::account(invite.invitee_account_id).to_string();
                if record.actor_id != invitee {
                    return;
                }
                self.realm_members.entry(realm_id).or_default().insert(
                    invitee,
                    PeerMembership {
                        joined_at: record_event_time(record),
                        invited_at: Some(invite.invited_at),
                    },
                );
            }
            _ => {}
        }
    }

    fn apply_member_record(&mut self, record: &AcceptedEvent) {
        if record.kind != arkret_wire::EventKind::MemberState.as_str() {
            return;
        }
        let Some(realm_id) = super::event_log::canonical_realm_id_for_record(record) else {
            return;
        };
        let Some(payload) = record_payload(record) else {
            return;
        };
        let Some(actor_id) = payload
            .get("member_actor_id")
            .and_then(|value| serde_json::from_value::<arkret_wire::ActorId>(value.clone()).ok())
        else {
            return;
        };
        let actor = actor_id.to_string();
        let membership = payload
            .get("membership")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match membership {
            "join" | "active" => {
                if actor_id
                    .fixed_route_service_id()
                    .is_none_or(|station| station.as_str() != self.source_id)
                {
                    self.remove_realm_member(&realm_id, &actor);
                    return;
                }
                let previous = self
                    .realm_members
                    .get(&realm_id)
                    .and_then(|members| members.get(&actor));
                let membership = PeerMembership {
                    joined_at: previous
                        .map(|member| member.joined_at)
                        .unwrap_or_else(|| record_event_time(record)),
                    invited_at: previous.and_then(|member| member.invited_at),
                };
                self.realm_members
                    .entry(realm_id)
                    .or_default()
                    .insert(actor, membership);
            }
            "invite" | "invited" => {
                if let Some(member) = self
                    .realm_members
                    .entry(realm_id)
                    .or_default()
                    .get_mut(&actor)
                {
                    member
                        .invited_at
                        .get_or_insert_with(|| record_event_time(record));
                }
            }
            "leave" | "ban" | "removed" | "banned" | "left" => {
                self.remove_realm_member(&realm_id, &actor);
            }
            _ => {}
        }
    }

    fn remove_realm_member(&mut self, realm_id: &str, actor: &str) {
        if let Some(members) = self.realm_members.get_mut(realm_id) {
            members.remove(actor);
            if members.is_empty() {
                self.realm_members.remove(realm_id);
            }
        }
    }
}

#[cfg(test)]
fn record_requires_private_plaintext_visibility(record: &AcceptedEvent) -> bool {
    if serde_json::from_value::<arkret_wire::Event>(record.envelope.clone())
        .ok()
        .is_some_and(|event| matches!(event.kind, arkret_wire::EventKind::MemberState))
    {
        // Membership changes are the accepted routing control facts used to
        // decide which peer hosts a joined member. Other plaintext payloads
        // stay behind the stricter visibility check.
        return false;
    }
    let Some(payload) = record_payload(record) else {
        return true;
    };
    !(payload.get("encrypted_content").is_some() || payload.get("encrypted_payload").is_some())
}

#[cfg(test)]
fn record_payload(record: &AcceptedEvent) -> Option<&serde_json::Map<String, Value>> {
    record.envelope.get("payload").and_then(Value::as_object)
}

#[cfg(test)]
fn record_event_time(record: &AcceptedEvent) -> Timestamp {
    record
        .envelope
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339)
        .unwrap_or(record.received_at)
}

#[cfg(test)]
fn parse_rfc3339(value: &str) -> Option<Timestamp> {
    value
        .parse::<arkret_canonical::Timestamp>()
        .ok()
        .map(|dt| dt)
}

async fn parse_json_body<T>(req: &mut Request, message: &'static str) -> Result<T, AppError>
where
    T: serde::de::DeserializeOwned,
{
    req.parse_json::<T>()
        .await
        .map_err(|_| AppError::json_invalid(message))
}

pub(in crate::routing) async fn validate_peer_request(
    state: &AppState,
    req: &mut Request,
    has_body: bool,
) -> Result<(), AppError> {
    if !has_body {
        if req.headers().contains_key("content-digest") {
            return Err(schema_violation(
                "GET peer read requests must not carry body digest headers",
            ));
        }
        if let Some(signature_input) = req
            .headers()
            .get("signature-input")
            .and_then(|value| value.to_str().ok())
        {
            let signature_input = signature_input.to_ascii_lowercase();
            if signature_input.contains("\"content-digest\"") {
                return Err(schema_violation(
                    "GET peer read Signature-Input must not bind body digest components",
                ));
            }
        }
    }
    let source_id = required_header(req, HEADER_SOURCE_SERVICE_ID)?;
    if validate_did(&source_id).is_err() && arkret_wire::DidCoreId::new(source_id.clone()).is_err()
    {
        return Err(schema_violation(
            "source-service-id must be a service core_id",
        ));
    }
    let destination_id = required_header(req, HEADER_DESTINATION_SERVICE_ID)?;
    if validate_did(&destination_id).is_err()
        && arkret_wire::DidCoreId::new(destination_id.clone()).is_err()
    {
        return Err(schema_violation(
            "destination-service-id must be a service core_id",
        ));
    }
    let local_core =
        arkret_wire::project_did_to_core_id(&state.service_resolution_commitment().did)
            .map(|core| core.into_string())
            .map_err(|_| AppError::internal("local service did cannot be projected"))?;
    if destination_id != *state.service_id() && destination_id != local_core {
        return Err(cross_domain_replay(
            "destination-service-id header does not match this service",
        ));
    }
    // federation.md §3.2/§6: all `/_arkret/peer/*` requests MUST be authenticated
    // with an RFC 9421 HTTP Message Signature verified against the sender's
    // service DID key, and the local peer deny policy MUST be enforced inbound.
    // The shared verifier binds the domain pair after signature verification.
    crate::routing::federation::verify_inbound_peer_http_signature(state, req, has_body).await?;
    Ok(())
}

/// Preserve the authenticated peer identity through service admission. The
/// signature verifier above binds this header to the request body and applies
/// the inbound deny policy before the context is constructed.
pub(in crate::routing) async fn authenticated_peer_context(
    state: &AppState,
    req: &mut Request,
    has_body: bool,
) -> Result<coland_services::authority_commit::AuthenticatedPeerContext, AppError> {
    validate_peer_request(state, req, has_body).await?;
    let source_service_id =
        arkret_wire::DidCoreId::new(required_header(req, HEADER_SOURCE_SERVICE_ID)?)
            .map_err(|_| schema_violation("source-service-id must be a service core_id"))?;
    let replay_receipt = if req.uri().path() == "/_arkret/peer/events" {
        let body = req
            .payload()
            .await
            .map_err(|error| AppError::json_invalid(error.to_string()))?
            .to_vec();
        let request_hash = arkret_canonical::sha256_digest(&body).as_str().to_owned();
        let verified = req
            .extensions()
            .get::<crate::routing::federation::VerifiedPeerKeyDigest>()
            .ok_or_else(|| AppError::internal("verified peer key state is absent"))?;
        let now = arkret_canonical::Timestamp::now();
        Some(coland_storage::IdempotencyRecord {
            authenticated_actor: arkret_wire::ActorId::service(source_service_id.clone()),
            operation: arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1.to_owned(),
            // The registered request identity is canonical_hash of
            // the full body, also when no optional HTTP key is sent.
            idempotency_key: request_hash.clone(),
            request_hash,
            response_status: 200,
            response_body: serde_json::json!({
                "signing_method_digest": arkret_canonical::sha256_digest(verified.method),
                "key_state_digest": arkret_canonical::sha256_digest(verified.document),
            }),
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_hours(24),
        })
    } else {
        None
    };
    Ok(
        coland_services::authority_commit::AuthenticatedPeerContext {
            source_service_id,
            replay_receipt,
        },
    )
}

pub(in crate::routing) fn source_id_from_request(req: &Request) -> Result<String, AppError> {
    required_header(req, HEADER_SOURCE_SERVICE_ID)
}

fn required_header(req: &Request, name: &'static str) -> Result<String, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| schema_violation(format!("required federation header {name} missing")))
}

pub(in crate::routing) fn schema_violation(message: impl Into<String>) -> AppError {
    AppError::schema_violation(message)
}

pub(in crate::routing) fn cross_domain_replay(message: impl Into<String>) -> AppError {
    AppError::conflict(message).with_reason_code("cross_domain_replay_rejected")
}

fn render_app_error(res: &mut Response, error: AppError) {
    render_error(res, error.http_status(), error.wire_code(), &error.message);
}

#[cfg(test)]
mod internal_channel_tests {
    use std::collections::BTreeMap;

    use salvo::http::{HeaderMap, HeaderName, HeaderValue};

    use super::*;

    const TRUST_DOMAIN: &str = "ak:trust_domain:coland.example";
    const AUTHORITY_TRUST_DOMAIN: &str = "ak:trust_domain:auth.coland.example";
    const CREDENTIAL: &str = "shared-internal-channel-credential";

    fn configured_values() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("COLAND_TRUST_DOMAIN".to_owned(), TRUST_DOMAIN.to_owned()),
            ("COLAND_DEVELOPMENT_MODE".to_owned(), "true".to_owned()),
            (
                "COLAND_ACCOUNT_AUTHORITY_URL".to_owned(),
                "https://auth.coland.example".to_owned(),
            ),
            (
                "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET".to_owned(),
                CREDENTIAL.to_owned(),
            ),
            (
                "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN".to_owned(),
                AUTHORITY_TRUST_DOMAIN.to_owned(),
            ),
        ])
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn authentic_pairs() -> Vec<(&'static str, &'static str)> {
        vec![("authorization", "Bearer shared-internal-channel-credential")]
    }

    fn authentic(pairs: &[(&str, &str)]) -> bool {
        internal_channel_request_is_authentic(CREDENTIAL, &headers(pairs))
    }

    #[test]
    fn channel_admits_only_the_configured_credential() {
        assert!(authentic(&authentic_pairs()));

        // No credential at all, a blank one, the wrong scheme and a wrong
        // secret are all the same rejection: the credential is the whole
        // authentication contract, so there is nothing else to fall back to.
        let mut without = authentic_pairs();
        without.retain(|(name, _)| *name != "authorization");
        assert!(!authentic(&without));

        for bad in [
            "Bearer ",
            "Bearer not-the-configured-credential",
            "Basic shared-internal-channel-credential",
            "shared-internal-channel-credential",
        ] {
            let mut pairs = authentic_pairs();
            pairs[0] = ("authorization", bad);
            assert!(!authentic(&pairs), "`{bad}` must not authenticate");
        }
    }

    /// Self-reported identity fields are not part of the minimal pair binding.
    /// The configured credential decides the peer; these headers neither grant
    /// nor reduce that authority.
    #[test]
    fn self_reported_identity_headers_are_ignored() {
        let mut pairs = authentic_pairs();
        for (header, conflicting) in [
            ("source-service-id", "ak:did_core:web:attacker.example"),
            ("destination-service-id", "ak:did_core:web:other.example"),
            ("source-trust-domain", "ak:trust_domain:attacker.example"),
            ("destination-trust-domain", "ak:trust_domain:other.example"),
        ] {
            pairs.push((header, conflicting));
        }
        assert!(authentic(&pairs));
    }

    /// `service-http-binding.md` §2.5.1 — no signature covers this shell, so
    /// the request must not carry the digest that exists only for one, and the
    /// receiver must not accept it as an authentication means.
    #[test]
    fn shell_content_digest_is_rejected_not_verified() {
        let mut pairs = authentic_pairs();
        pairs.push(("content-digest", "sha-256=:UjNhZGU=:"));
        assert!(!authentic(&pairs));
    }

    #[test]
    fn channel_without_explicit_authority_trust_domain_is_not_registered() {
        let mut values = configured_values();
        values.remove("COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN");
        let config = crate::config::AppConfig::from_values(
            &values,
            crate::config::StartupOverrides::default(),
        )
        .unwrap();
        assert!(config.internal_authority_channel.is_none());
    }
}

#[cfg(test)]
mod membership_identity_tests {
    use super::*;

    fn account(station: &str) -> arkret_wire::AccountId {
        arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new(station).unwrap(),
        )
    }

    fn record(kind: &str, actor: &arkret_wire::ActorId, payload: Value) -> AcceptedEvent {
        AcceptedEvent {
            event_id: "ak:event:AYqyX_pkT3hbwKscye0o3wq75G7axNkEMZADE88iy_gD".into(),
            actor_id: actor.to_string(),
            realm_id: Some("ak:realm:AYqyX_pkT3hbwKscye0o3wq75G7axNkEMZADE88iy_gD".into()),
            kind: kind.into(),
            schema: String::new(),
            digest_suite: arkret_canonical::DigestSuite::Sha256,
            canonical_digest: String::new(),
            canonical_bytes: Vec::new(),
            envelope: json!({"payload": payload}),
            received_at: arkret_canonical::Timestamp::now(),
        }
    }

    #[test]
    fn accepted_membership_rebuild_keeps_station_accounts_exact() {
        let source = "ak:did_core:web:source.example";
        let local = arkret_wire::ActorId::account(account(source));
        let foreign = arkret_wire::ActorId::account(account("ak:did_core:web:other.example"));
        let mut authz = PeerReadAuthz {
            source_id: source.into(),
            realm_meta: BTreeMap::new(),
            realm_members: BTreeMap::new(),
            pending_realm_invites: BTreeMap::new(),
        };
        let mut member = record(
            "ak.member.state",
            &local,
            json!({"member_actor_id": foreign, "membership": "join"}),
        );
        let realm = member.realm_id.clone().unwrap();
        authz.apply_member_record(&member);
        assert!(authz.realm_members.is_empty());
        member.envelope["payload"] = json!({"actor_id": local, "membership": "join"});
        authz.apply_member_record(&member);
        assert!(
            authz.realm_members.is_empty(),
            "retired member carrier must not grant access"
        );
        member.envelope["payload"] = json!({"member_actor_id": local, "membership": "join"});
        authz.apply_member_record(&member);
        assert!(authz.realm_members[&realm].contains_key(&local.to_string()));
        assert!(!authz.realm_members[&realm].contains_key(&foreign.to_string()));

        let state_only = record(
            "ak.member.state",
            &local,
            json!({"member_actor_id": foreign, "state": "join"}),
        );
        authz.apply_member_record(&state_only);
        assert!(
            !authz.realm_members[&realm].contains_key(&foreign.to_string()),
            "retired state alias must not grant peer visibility"
        );

        authz.apply_invite_record(&record(
            "ak.invite.create",
            &local,
            json!({"invite_id": "invite", "invitee_account_id": account(source)}),
        ));
        authz.apply_invite_record(&record(
            "ak.invite.accept",
            &local,
            json!({"invite_id": "invite"}),
        ));
        assert!(
            authz.realm_members[&realm][&local.to_string()]
                .invited_at
                .is_some()
        );
        assert_eq!(authz.realm_members[&realm].len(), 1);
    }

    #[test]
    fn control_plane_visibility_is_not_treated_as_private_content_processing() {
        let source = "ak:did_core:web:source.example";
        let actor = arkret_wire::ActorId::account(account(source));
        let mut control = record(
            arkret_wire::EventKind::MemberState.as_str(),
            &actor,
            json!({"member_actor_id": actor, "membership": "leave"}),
        );
        // Only a complete accepted Event envelope proves its kind; a partial
        // envelope falls back to fail-closed payload inspection.
        control.envelope = serde_json::to_value(
            arkret_wire::test_support::raw_event_for_actor_at(
                arkret_wire::EventKind::MemberState.as_str(),
                arkret_wire::ScopeRef::Realm {
                    realm_id: arkret_wire::RealmId::new(control.realm_id.as_deref().unwrap())
                        .unwrap(),
                },
                actor.clone(),
                json!({"member_actor_id": actor, "membership": "leave"}),
                arkret_canonical::Timestamp::now(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!record_requires_private_plaintext_visibility(&control));

        let data = record(
            arkret_wire::EventKind::MessageCreate.as_str(),
            &actor,
            json!({"body": "private plaintext"}),
        );
        assert!(record_requires_private_plaintext_visibility(&data));
    }
}

#[cfg(test)]
mod account_authority_identity_tests {
    use super::*;

    fn state_with(endpoint: &str) -> AppState {
        let config = crate::config::AppConfig {
            account_authority_url: Some(endpoint.to_owned()),
            ..crate::config::AppConfig::test_default()
        };
        AppState::new(config, None)
    }

    #[tokio::test]
    async fn account_status_resolve_uses_deployment_endpoint_and_separate_trust_domain() {
        assert_signed_account_status_resolve("").await;
    }

    #[tokio::test]
    async fn account_status_resolve_signs_operation_and_target_under_auth_prefix() {
        assert_signed_account_status_resolve("/auth").await;
    }

    async fn assert_signed_account_status_resolve(prefix: &str) {
        use arkret_signatures::http_signature::{
            HttpSignatureScenario, SignatureVerificationPolicy,
            verify_signed_canonical_json_message,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = format!("http://{address}{prefix}/");
        let path = format!("{prefix}/_arkret/peer/account-status/resolve");
        let config = crate::config::AppConfig {
            development_mode: true,
            account_authority_url: Some(endpoint.clone()),
            account_authority_trust_domain: Some(
                "ak:trust_domain:authority.example".parse().unwrap(),
            ),
            ..crate::config::AppConfig::test_default()
        };
        let state = AppState::new(config, None);
        let public_key = state.station_signing_key().verifying_key();
        let authority = state.service_core_id();
        let source_domain = state.config().trust_domain.to_string();
        let destination_domain = state
            .config()
            .account_authority_trust_domain
            .as_ref()
            .unwrap()
            .to_string();
        let source = authority.to_string();
        let request = AccountStatusResolveRequestBody {
            account_authority_id: authority.clone(),
            account_id: arkret_wire::AccountId::new(
                "ak:did_core:web:human.example".parse().unwrap(),
                authority.clone(),
            ),
            from_status_sequence: 2,
            limit: 128,
        };
        let body = arkret_canonical::canonical_json_bytes(&request).unwrap();
        let expected = body.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut buffer).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
                assert!(bytes.len() < 16384);
                if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = std::str::from_utf8(&bytes[..header_end])
                .unwrap()
                .to_owned();
            assert_eq!(
                headers.lines().next().unwrap(),
                format!("POST {path} HTTP/1.1")
            );
            for (name, value) in [
                ("source-service-id", source.as_str()),
                ("destination-service-id", source.as_str()),
                ("source-trust-domain", source_domain.as_str()),
                ("destination-trust-domain", destination_domain.as_str()),
            ] {
                assert!(
                    headers
                        .lines()
                        .any(|line| line == format!("{name}: {value}")),
                    "missing {name}: {value}"
                );
            }
            assert!(
                !headers
                    .lines()
                    .any(|line| line.starts_with("idempotency-key:"))
            );
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse::<usize>()
                .unwrap();
            while bytes.len() < header_end + length {
                let n = stream.read(&mut buffer).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
            }
            let received_body = &bytes[header_end..header_end + length];
            assert_eq!(received_body, expected.as_slice());
            let policy = SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::ServiceToServiceV1,
                &[
                    "content-digest",
                    "source-trust-domain",
                    "destination-trust-domain",
                ],
            )
            .unwrap();
            verify_signed_canonical_json_message(
                "POST",
                &format!("http://{address}{path}"),
                &address.to_string(),
                &path,
                headers
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(": ")),
                false,
                received_body,
                &public_key,
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .unwrap();
            let answer = b"{}";
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",answer.len()).as_bytes()).await.unwrap();
            stream.write_all(answer).await.unwrap();
        });
        let response =
            crate::routing::federation::outbox::signed_deployment_account_status_resolve(
                &state,
                &authority,
                &CanonicalServiceUrl::canonicalize(&endpoint).unwrap(),
                &body,
            )
            .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let response = response.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{}");
    }

    #[tokio::test]
    async fn account_status_resolve_rejects_substituted_endpoint_before_network() {
        let state = state_with("https://auth.example");
        let error = crate::routing::federation::outbox::signed_deployment_account_status_resolve(
            &state,
            &state.service_core_id(),
            &CanonicalServiceUrl::canonicalize("https://substitute.example").unwrap(),
            b"{}",
        )
        .await
        .err()
        .unwrap();
        assert!(error.contains("differs from deployment configuration"));
    }

    #[tokio::test]
    async fn account_authority_endpoint_does_not_change_its_station_identity() {
        for endpoint in ["https://auth.example", "https://another-process.example"] {
            let state = state_with(endpoint);
            assert_eq!(
                trusted_account_authority_id(&state).await.unwrap(),
                state.service_core_id()
            );
        }
    }
}

#[cfg(test)]
mod account_status_resolution_tests {
    use super::*;

    fn account_id() -> arkret_wire::AccountId {
        arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:origin.example").unwrap(),
        )
    }

    #[test]
    fn resolve_admits_only_authority_origin_or_indexed_affected_service() {
        let authority = DidCoreId::new("ak:did_core:web:authority.example").unwrap();
        let account_id = account_id();
        let affected = vec![json!({
            "service_id": "ak:did_core:web:affected.example",
            "realm_ids": [],
            "membership_frontier": []
        })];

        for authorized in [
            authority.as_str(),
            account_id.station_id.as_str(),
            "ak:did_core:web:affected.example",
        ] {
            assert!(account_status_resolve_source_authorized(
                authorized,
                &authority,
                &account_id,
                &affected,
            ));
        }
        assert!(!account_status_resolve_source_authorized(
            "ak:did_core:web:unrelated.example",
            &authority,
            &account_id,
            &affected,
        ));
    }
}

#[cfg(test)]
mod account_status_refresh_http_pg_tests {
    use arkret_models_kernel::account_status::{
        AccountStatusReceipt, AccountStatusRecord, UnsignedAccountStatusRecord,
    };
    use arkret_models_kernel::objects::account_status::AccountStatus;
    use arkret_wire::{DidUrl, SchemaId, StreamCommit};
    use coland_storage_postgres::{Db, PgPersistenceStore};
    use coland_test_support::pcr_genesis::PcrGenesisFixture;
    use ed25519_dalek::SigningKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn assert_wire_equal<T: serde::Serialize>(left: &T, right: &T) {
        // Compare the entire official signed representation, including proof
        // and immutable receipt, without leaking either representation on fail.
        assert!(
            arkret_canonical::canonical_json_bytes(left).unwrap()
                == arkret_canonical::canonical_json_bytes(right).unwrap(),
            "exact canonical signed material differs",
        );
    }

    const SEED: [u8; 32] = [83; 32];
    const PATH: &str = "/_arkret/peer/account-status/resolve";

    struct Fixture {
        state: AppState,
        pcr: PcrGenesisFixture,
        method: DidUrl,
        listener: tokio::net::TcpListener,
        // Keep the original PostgreSQL lease alive for the local libtest state.
        _database_lease: Box<dyn Send + Sync>,
    }

    fn seal(commit: &mut StreamCommit, method: &DidUrl) {
        commit.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(
                    &arkret_canonical::canonical::unsigned_value(
                        commit,
                        &["commit_id", "signature"],
                    )
                    .unwrap(),
                )
                .unwrap(),
            ));
        commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            method.clone(),
            commit.committed_at,
            &SigningKey::from_bytes(&SEED),
        )
        .unwrap();
        commit.validate_content_address().unwrap();
    }

    impl Fixture {
        async fn new() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let mut config = coland_test_support::app_config();
            config.station_signing_key_seed = Some(SEED);
            config.seed_demo_data = false;
            let (leased_state, pool) = coland_test_support::app_state_with_pool(config.clone());
            let identity = coland_test_support::fixture_service_identity(&config);
            let commitment = leased_state
                .service_resolution_commitment()
                .as_ref()
                .clone();
            let local_config = crate::config::AppConfig {
                public_base_url: config.public_base_url.clone(),
                station_signing_key_seed: config.station_signing_key_seed,
                seed_demo_data: config.seed_demo_data,
                development_mode: true,
                account_authority_url: Some(endpoint),
                account_authority_trust_domain: Some(
                    "ak:trust_domain:authority.example".parse().unwrap(),
                ),
                ..crate::config::AppConfig::test_default()
            };
            assert_eq!(local_config.trust_domain, config.trust_domain);
            let state = AppState::new_with_service_identity(
                local_config,
                Db { pool: pool.clone() },
                std::sync::Arc::new(PgPersistenceStore::new(pool.clone())),
                identity,
                commitment,
                SEED,
            );
            let method = DidUrl::new(
                crate::routing::federation::federation_service_signature_key_id(
                    state.service_did().as_str(),
                ),
            )
            .unwrap();
            // Require the actual persisted, signed Station history, not a key
            // injected solely into the AccountStatus signature verifier.
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                &state,
            )
            .await
            .unwrap();
            let mut pcr = PcrGenesisFixture::new(state.service_did());
            let mut previous = None;
            for (index, tx) in pcr.unit.transactions.iter_mut().enumerate() {
                tx.commit.previous_commit_ref = previous;
                seal(&mut tx.commit, &method);
                previous = Some(tx.commit.commit_id.clone());
                pcr.history.commits[index] = tx.commit.clone();
            }
            pcr.admit_founding_device(&PgPersistenceStore::new(pool))
                .await
                .unwrap();
            Self {
                state,
                pcr,
                method,
                listener,
                _database_lease: Box::new(leased_state),
            }
        }

        fn signed_record(&self, previous: Option<&AccountStatusRecord>) -> AccountStatusRecord {
            let sequence = previous.map_or(1, |record| record.status_sequence + 1);
            arkret_signatures::account_status::sign_account_status_record(
                UnsignedAccountStatusRecord {
                    schema: SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
                    account_authority_id: self.state.service_core_id(),
                    account_id: self.pcr.history.account.clone(),
                    principal_control_realm_id: self.pcr.unit.submission.pcr_realm_id.clone(),
                    binding_revision: 1,
                    status_sequence: sequence,
                    previous_account_status_record_id: previous
                        .map(|record| record.account_status_record_id.clone()),
                    status: if sequence % 2 == 1 {
                        AccountStatus::Active
                    } else {
                        AccountStatus::SoftLoggedOut
                    },
                    reason_code: None,
                    reason: None,
                    issued_at: arkret_canonical::normalize_timestamp_canonical(
                        arkret_canonical::Timestamp::now(),
                    ),
                    expires_at: None,
                },
                self.method.clone(),
                &SigningKey::from_bytes(&SEED),
            )
            .unwrap()
        }

        fn answer(
            &self,
            records: Vec<AccountStatusRecord>,
            has_more: bool,
        ) -> AccountStatusResolveResponseBody {
            AccountStatusResolveResponseBody {
                account_authority_id: self.state.service_core_id(),
                account_id: self.pcr.history.account.clone(),
                next_status_sequence: if has_more {
                    Some(records.last().unwrap().status_sequence + 1)
                } else {
                    None
                },
                records,
                has_more,
            }
        }

        async fn rows(&self) -> Vec<AccountStatusRecord> {
            self.state
                .account_lifecycle()
                .resolve_account_status_records(
                    self.state.service_id(),
                    &self.pcr.history.account,
                    1,
                    256,
                )
                .await
                .unwrap()
        }

        async fn receipt(&self, sequence: u64) -> AccountStatusReceipt {
            let receipt = self
                .state
                .account_lifecycle()
                .account_status_receipt(
                    self.state.service_id(),
                    &self.pcr.history.account,
                    sequence,
                )
                .await
                .unwrap()
                .unwrap();
            arkret_signatures::account_status::verify_account_status_receipt(
                &receipt,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: SigningKey::from_bytes(&SEED)
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                },
            )
            .unwrap();
            receipt
        }

        fn server(
            &mut self,
            pages: Vec<(
                u64,
                AccountStatusResolveResponseBody,
                Option<AccountStatusRecord>,
            )>,
        ) -> tokio::task::JoinHandle<Vec<AccountStatusReceipt>> {
            let replacement = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            replacement.set_nonblocking(true).unwrap();
            let listener = std::mem::replace(
                &mut self.listener,
                tokio::net::TcpListener::from_std(replacement).unwrap(),
            );
            let address = listener.local_addr().unwrap().to_string();
            let state = self.state.clone();
            tokio::spawn(async move {
                let mut race_receipts = Vec::new();
                for (from, answer, concurrent) in pages {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut bytes = Vec::new();
                    let mut buffer = [0u8; 4096];
                    let header_end = loop {
                        let n = stream.read(&mut buffer).await.unwrap();
                        assert!(n > 0);
                        bytes.extend_from_slice(&buffer[..n]);
                        assert!(bytes.len() < 32768);
                        if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let header_text = std::str::from_utf8(&bytes[..header_end]).unwrap();
                    assert_eq!(
                        header_text.lines().next().unwrap(),
                        format!("POST {PATH} HTTP/1.1")
                    );
                    let headers: Vec<(String, String)> = header_text
                        .lines()
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                        .collect();
                    let header = |name: &str| {
                        headers
                            .iter()
                            .find(|(key, _)| key == name)
                            .unwrap()
                            .1
                            .as_str()
                    };
                    let length = header("content-length").parse::<usize>().unwrap();
                    assert!(length < 32768);
                    while bytes.len() < header_end + length {
                        let n = stream.read(&mut buffer).await.unwrap();
                        assert!(n > 0);
                        bytes.extend_from_slice(&buffer[..n]);
                    }
                    let body = &bytes[header_end..header_end + length];
                    let request: AccountStatusResolveRequestBody =
                        serde_json::from_slice(body).unwrap();
                    request.validate().unwrap();
                    assert_eq!(request.account_authority_id, state.service_core_id());
                    assert_eq!(request.account_id, answer.account_id);
                    assert_eq!(request.from_status_sequence, from);
                    assert_eq!(request.limit, 128);
                    assert_eq!(
                        arkret_canonical::canonical_json_bytes(&request).unwrap(),
                        body
                    );
                    assert_eq!(header("source-service-id"), state.service_id());
                    assert_eq!(header("destination-service-id"), state.service_id());
                    assert_eq!(
                        header("source-trust-domain"),
                        state.config().trust_domain.as_str()
                    );
                    assert_eq!(
                        header("destination-trust-domain"),
                        state
                            .config()
                            .account_authority_trust_domain
                            .as_ref()
                            .unwrap()
                            .as_str()
                    );
                    assert!(!headers.iter().any(|(name, _)| name == "idempotency-key"));
                    let policy = arkret_signatures::http_signature::SignatureVerificationPolicy::for_scenario(
                        arkret_signatures::http_signature::HttpSignatureScenario::ServiceToServiceV1,
                        &["content-digest", "source-trust-domain", "destination-trust-domain"],
                    ).unwrap();
                    arkret_signatures::http_signature::verify_signed_canonical_json_message(
                        "POST",
                        &format!("http://{address}{PATH}"),
                        &address,
                        PATH,
                        headers
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.as_str())),
                        false,
                        body,
                        &SigningKey::from_bytes(&SEED).verifying_key(),
                        &policy,
                        arkret_canonical::Timestamp::now().as_second(),
                    )
                    .unwrap();
                    // Exercise a real verified incoming publication between the
                    // resolve baseline read and its response; do not mock PG append.
                    if let Some(record) = concurrent {
                        validate_account_status_publication(
                            &state,
                            state.service_id(),
                            &AccountStatusPublicationRequestBody {
                                record: record.clone(),
                            },
                        )
                        .await
                        .unwrap();
                        let append = append_validated_account_status_record(&state, &record)
                            .await
                            .unwrap();
                        match append {
                            coland_storage::AccountStatusReplicaAppend::Accepted(receipt) => {
                                race_receipts.push(receipt)
                            }
                            _ => panic!("concurrent original publication was not newly accepted"),
                        }
                    }
                    let answer = arkret_canonical::canonical_json_bytes(&answer).unwrap();
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len()).as_bytes()).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                }
                race_receipts
            })
        }
    }

    #[tokio::test]
    async fn refresh_missing_replica_appends_verified_seq1_and_empty_preserves_receipt() {
        let mut fixture = Fixture::new().await;
        let first = fixture.signed_record(None);
        assert!(fixture.rows().await.is_empty());
        let server = fixture.server(vec![
            (1, fixture.answer(vec![first.clone()], false), None),
            (2, fixture.answer(vec![], false), None),
        ]);
        let observation =
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .unwrap();
        assert!(observation.is_completed());
        assert_wire_equal(observation.record(), &first);
        assert_wire_equal(&fixture.rows().await, &vec![first.clone()]);
        let receipt = fixture.receipt(1).await;
        let again = refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
            .await
            .unwrap();
        assert_wire_equal(again.record(), &first);
        assert_wire_equal(&fixture.receipt(1).await, &receipt);
        assert_wire_equal(&fixture.rows().await, &vec![first]);
        assert!(server.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn refresh_existing_head_closes_successor_pagination_over_original_store() {
        let mut fixture = Fixture::new().await;
        let mut records = vec![fixture.signed_record(None)];
        while records.len() < 131 {
            records.push(fixture.signed_record(records.last()));
        }
        let server = fixture.server(vec![
            (1, fixture.answer(records[..1].to_vec(), false), None),
            (2, fixture.answer(records[1..129].to_vec(), true), None),
            (130, fixture.answer(records[129..].to_vec(), false), None),
        ]);
        refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
            .await
            .unwrap();
        let receipt = fixture.receipt(1).await;
        let observation =
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .unwrap();
        assert_wire_equal(observation.record(), records.last().unwrap());
        assert_wire_equal(&fixture.rows().await, &records);
        assert_wire_equal(&fixture.receipt(1).await, &receipt);
        fixture.receipt(131).await;
        assert!(server.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn refresh_duplicate_arriving_during_http_keeps_original_receipt() {
        let mut fixture = Fixture::new().await;
        let first = fixture.signed_record(None);
        let server = fixture.server(vec![(
            1,
            fixture.answer(vec![first.clone()], false),
            Some(first.clone()),
        )]);
        let observation =
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .unwrap();
        let originals = server.await.unwrap();
        assert_eq!(originals.len(), 1);
        assert_wire_equal(&fixture.receipt(1).await, &originals[0]);
        assert_wire_equal(observation.record(), &first);
        assert_wire_equal(&fixture.rows().await, &vec![first]);
    }

    #[tokio::test]
    async fn refresh_wrong_authority_signature_refuses_without_replica_mutation() {
        let mut fixture = Fixture::new().await;
        let mut first = fixture.signed_record(None);
        first.proof.signature = Some(arkret_canonical::base64url_encode([0u8; 64]));
        first.validate_shape().unwrap();
        let server = fixture.server(vec![(1, fixture.answer(vec![first], false), None)]);
        assert!(
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .is_err()
        );
        server.await.unwrap();
        assert!(fixture.rows().await.is_empty());
        assert!(
            fixture
                .state
                .account_lifecycle()
                .account_status_receipt(fixture.state.service_id(), &fixture.pcr.history.account, 1)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn refresh_valid_signature_wrong_pcr_refuses_without_replica_mutation() {
        let mut fixture = Fixture::new().await;
        let first = fixture.signed_record(None);
        let mut unsigned = first.unsigned();
        unsigned.principal_control_realm_id = PcrGenesisFixture::new(fixture.state.service_did())
            .unit
            .submission
            .pcr_realm_id;
        let wrong = arkret_signatures::account_status::sign_account_status_record(
            unsigned,
            fixture.method.clone(),
            &SigningKey::from_bytes(&SEED),
        )
        .unwrap();
        let server = fixture.server(vec![(1, fixture.answer(vec![wrong], false), None)]);
        assert!(
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .is_err()
        );
        server.await.unwrap();
        assert!(fixture.rows().await.is_empty());
        assert!(
            fixture
                .state
                .account_lifecycle()
                .account_status_receipt(fixture.state.service_id(), &fixture.pcr.history.account, 1)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn refresh_empty_without_replica_never_invents_active_current() {
        let mut fixture = Fixture::new().await;
        let server = fixture.server(vec![(1, fixture.answer(vec![], false), None)]);
        assert!(
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .is_err()
        );
        server.await.unwrap();
        assert!(fixture.rows().await.is_empty());
        assert!(
            fixture
                .state
                .account_lifecycle()
                .current_account_status_record(
                    fixture.state.service_id(),
                    &fixture.pcr.history.account
                )
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn refresh_empty_cannot_certify_head_changed_during_http_observation() {
        let mut fixture = Fixture::new().await;
        let first = fixture.signed_record(None);
        let next = fixture.signed_record(Some(&first));
        let server = fixture.server(vec![
            (1, fixture.answer(vec![first.clone()], false), None),
            (2, fixture.answer(vec![], false), Some(next.clone())),
        ]);
        refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
            .await
            .unwrap();
        let receipt = fixture.receipt(1).await;
        assert!(
            refresh_current_account_status(&fixture.state, &fixture.pcr.history.account)
                .await
                .is_err()
        );
        let concurrent = server.await.unwrap();
        assert_wire_equal(&fixture.rows().await, &vec![first, next]);
        assert_wire_equal(&fixture.receipt(1).await, &receipt);
        assert_wire_equal(&fixture.receipt(2).await, &concurrent[0]);
    }
}

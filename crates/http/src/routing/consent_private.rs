//! Hosting-side private PCR proxy. No credential crosses the Station boundary.

use arkret_models_collaboration::consent_operations::{
    ConsentRequestResponseBody, PeerConsentRequestBody,
};
use arkret_models_collaboration::consent_private::*;
use arkret_wire::{AccountId, ActorId, ServiceOperationId};
use coland_http::error::AppError;
use coland_services::identity::SessionIdentityState;
use coland_storage::IdempotencyRecord;
use salvo::prelude::*;

use crate::state::AppState;
use crate::{JsonResult, json_ok};

fn invalid(error: impl std::fmt::Display) -> AppError {
    AppError::param_invalid(error.to_string())
}
fn unavailable(error: impl std::fmt::Display) -> AppError {
    crate::app_error!(TemporarilyUnavailable, error.to_string())
}

fn private_command_error(error: coland_storage::PersistenceError) -> AppError {
    if error.conflict_code() == Some(coland_storage::ConflictCode::DuplicateConflict) {
        AppError::conflict("Consent nonce already binds another request")
            .with_wire_code("duplicate_conflict")
    } else {
        unavailable(error)
    }
}

pub(super) fn peer_router() -> Router {
    Router::with_path("consents")
        .push(Router::with_path("request").post(peer_request))
        .push(Router::with_path("proxy").post(peer_proxy))
        .push(Router::with_path("effects/publish").post(peer_effects))
}
pub(in crate::routing) fn request_key(req: &Request) -> Result<String, AppError> {
    let mut headers = req.headers().get_all("idempotency-key").iter();
    let key = headers.next().and_then(|value| value.to_str().ok());
    match key {
        Some(key) if !key.is_empty() && key.len() <= 128 && headers.next().is_none() => {
            Ok(key.to_owned())
        }
        _ => Err(invalid(
            "exactly one Consent request Idempotency-Key is required",
        )),
    }
}

#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.peer.consent.command.request.v1"))]
async fn peer_request(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ConsentRequestResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let key = request_key(req)?;
    let bytes = req.payload().await.map_err(invalid)?;
    if bytes.len() > 65_536 {
        return Err(invalid("Consent request exceeds 64 KiB"));
    }
    let body: PeerConsentRequestBody = serde_json::from_slice(bytes).map_err(invalid)?;
    body.request().validate().map_err(invalid)?;
    let requester = body.requester_actor_id.as_account_id();
    if requester.is_none_or(|source| source.station_id != peer.source_service_id)
        || body.holder_account_id.station_id != state.service_core_id()
    {
        return Err(AppError::capability_denied(
            "Consent peer source or destination does not match",
        ));
    }
    request(
        state,
        ServiceOperationId::PeerConsentCommandRequestV1,
        body,
        key,
    )
    .await
}

/// The exact sender's key is recorded before any side effects. A pending
/// record allows an interrupted delivery to resume with the same stable key.
pub(in crate::routing) async fn request(
    state: &AppState,
    operation_id: ServiceOperationId,
    body: PeerConsentRequestBody,
    idempotency_key: String,
) -> JsonResult<ConsentRequestResponseBody> {
    let request_bytes = arkret_canonical::canonical_json_bytes(&body).map_err(invalid)?;
    let request_hash = arkret_canonical::sha256_digest(&request_bytes);
    let actor = &body.requester_actor_id;
    // The peer handler has already proved that this Station owns the original
    // requester. The remote Account has no local private projection to lock.
    let source_station;
    let ledger_actor = if operation_id == ServiceOperationId::PeerConsentCommandRequestV1 {
        let source = actor
            .as_account_id()
            .ok_or_else(|| invalid("Consent requester must be an Account Actor"))?;
        source_station = ActorId::service(source.station_id.clone());
        &source_station
    } else {
        actor
    };
    let operation = operation_id.as_str();
    let store = state.request_receipts();
    let accepted = ConsentRequestResponseBody::accepted();
    let existing = store
        .scoped_idempotency_record(ledger_actor, operation, &idempotency_key)
        .await
        .map_err(unavailable)?;
    let pending = match existing {
        Some(record) => record,
        None => {
            // Admit by the authenticated origin before creating durable rows
            // or scheduling traffic. Existing identical retries spend no new quota.
            if operation_id == ServiceOperationId::SelfConsentCommandRequestV1
                && state.consent_request_rate_limited(actor)
            {
                return json_ok(accepted);
            }
            let now =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            store
                .record_idempotency(&IdempotencyRecord {
                    authenticated_actor: ledger_actor.clone(),
                    operation_id: operation.to_owned(),
                    idempotency_key: idempotency_key.clone(),
                    request_hash: request_hash.clone(),
                    response_status: 202,
                    response_body: serde_json::to_value(accepted).map_err(invalid)?,
                    created_at: now,
                    expires_at: now + jiff::SignedDuration::from_hours((1) * 24),
                })
                .await
                .map_err(unavailable)?;
            store
                .scoped_idempotency_record(ledger_actor, operation, &idempotency_key)
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("Consent retry record unavailable"))?
        }
    };
    if pending.request_hash != request_hash {
        return Err(
            AppError::conflict("Consent request key has another canonical intent")
                .with_wire_code("duplicate_conflict"),
        );
    }
    if pending.response_status == 200 {
        return json_ok(accepted);
    }
    let completed = IdempotencyRecord {
        response_status: 200,
        ..pending.clone()
    };
    let result = if body.holder_account_id.station_id == state.service_core_id() {
        admit_local_request(state, body, &pending, &completed).await
    } else {
        let hop_key =
            arkret_canonical::canonical_sha256(&(actor, &idempotency_key)).map_err(invalid)?;
        super::federation::outbox::enqueue_outbound_with_lane(
            state,
            None,
            body.holder_account_id.station_id.as_str(),
            "/_arkret/peer/consents/request",
            &hop_key,
            std::str::from_utf8(&request_bytes).map_err(invalid)?,
            None,
        )
        .await
        .map(|_| ())
        .map_err(unavailable)
    };
    if result.is_ok() {
        store
            .complete_idempotency_reservation(&pending, &completed)
            .await
            .map_err(unavailable)?;
    } else {
        tracing::debug!("Consent request admission deferred without disclosure");
    }
    json_ok(accepted)
}

async fn admit_local_request(
    state: &AppState,
    body: PeerConsentRequestBody,
    pending: &IdempotencyRecord,
    completed: &IdempotencyRecord,
) -> Result<(), AppError> {
    let request = body.request();
    let origin = state
        .principal_directory()
        .principal_resolution_by_account_id(&request.holder_account_id)
        .await
        .map_err(unavailable)?;
    if origin.is_none() {
        return Ok(());
    }
    let holder = &request.holder_account_id;
    let context = ConsentPrivateContext::Station(ConsentPrivateStationContext {
        kind: ConsentPrivateStationContextKind::Station,
        actor_id: ActorId::service(state.service_core_id()),
    });
    let command = ConsentPrivateCommand::Request(ConsentPrivateRequestCommand {
        kind: ConsentPrivateRequestCommandKind::Request,
        body: ConsentPrivateRequestBody {
            requester_actor_id: body.requester_actor_id,
            request: request.clone(),
        },
    });
    execute_with_retry(
        state,
        holder,
        context,
        command,
        None,
        Some((pending, completed)),
    )
    .await?;
    Ok(())
}

fn quota(state: &AppState) -> arkret_wire::NewSourceQuotaConstraints {
    state
        .config()
        .receive_policy_constraints
        .as_ref()
        .and_then(|c| c.new_source_quota.clone())
        .unwrap_or_default()
}
#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.peer.consent.command.proxy.v1"))]
async fn peer_proxy(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> Result<(), AppError> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let bytes = req.payload().await.map_err(invalid)?;
    if bytes.len() > 65_536 {
        return Err(invalid("private PCR request exceeds 64 KiB"));
    }
    let request: ConsentPrivateProxyRequestBody = serde_json::from_slice(bytes).map_err(invalid)?;
    request
        .validate_at(&peer.source_service_id, arkret_canonical::Timestamp::now())
        .map_err(invalid)?;
    let key = if matches!(request.command, ConsentPrivateCommand::InviteDelivery(_)) {
        Some(request_key(req)?)
    } else {
        None
    };
    let outcome =
        execute_at_authority(state, &request, &peer.source_service_id, key.as_deref()).await?;
    let body = arkret_canonical::canonical_json_bytes(&outcome).map_err(unavailable)?;
    if request.command.is_read_only() {
        let mut signatures = req.headers().get_all("signature").iter();
        let signature = signatures
            .next()
            .and_then(|h| h.to_str().ok())
            .filter(|_| signatures.next().is_none())
            .ok_or_else(|| invalid("missing or duplicate request Signature"))?;
        let method = arkret_wire::DidUrl::new(
            super::federation::federation_service_signature_key_id(state.service_did().as_str()),
        )
        .map_err(unavailable)?;
        let signed = arkret_signatures::consent_proxy::ConsentReadHeaders::sign(
            signature,
            &body,
            arkret_canonical::Timestamp::now().as_second(),
            &method,
            state.station_signing_key().as_ref(),
        )
        .map_err(unavailable)?;
        for (name, value) in [
            ("content-digest", signed.content_digest),
            ("signature-input", signed.signature_input),
            ("signature", signed.signature),
        ] {
            res.headers_mut()
                .insert(name, value.parse().map_err(unavailable)?);
        }
    }
    res.headers_mut().insert(
        "content-type",
        salvo::http::HeaderValue::from_static("application/json"),
    );
    res.write_body(body).map_err(unavailable)
}

async fn verify_read_response(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
    request_signature: Option<reqwest::header::HeaderValue>,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
) -> Result<(), AppError> {
    let field = |name: &'static str| {
        let mut values = headers.get_all(name).iter();
        values
            .next()
            .and_then(|v| v.to_str().ok())
            .filter(|_| values.next().is_none())
            .map(str::to_owned)
            .ok_or_else(|| unavailable("missing or duplicate Consent signature header"))
    };
    let signed = arkret_signatures::consent_proxy::ConsentReadHeaders {
        content_digest: field("content-digest")?,
        signature: field("signature")?,
        signature_input: field("signature-input")?,
    };
    let method = signed.method().map_err(unavailable)?;
    let key = super::federation::verifying_key_for_service_id(
        state,
        service.as_str(),
        method.as_str(),
        true,
    )
    .await?;
    let signature = request_signature
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| unavailable("missing outbound Signature"))?;
    signed
        .verify(
            signature,
            body,
            arkret_canonical::Timestamp::now().as_second(),
            &method,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_bytes().to_vec(),
            },
        )
        .map_err(unavailable)?;
    coland_http::http_signature::claim_transport_nonce(
        state,
        service.as_str(),
        &signed.input().map_err(unavailable)?,
    )
    .await
}

pub(super) async fn require_peer_holder(
    state: &AppState,
    holder: &AccountId,
) -> Result<(), AppError> {
    let origin = state
        .principal_directory()
        .principal_resolution_by_account_id(holder)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("accepted holder inception is missing"))?;
    arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
        .map_err(unavailable)?
        .require_transferable()
        .map_err(|e| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::FailedPrecondition,
                e.to_string(),
            )
        })
}
async fn execute_at_authority(
    state: &AppState,
    request: &ConsentPrivateProxyRequestBody,
    source: &arkret_wire::DidCoreId,
    key: Option<&str>,
) -> Result<ConsentPrivateProxyResponseBody, AppError> {
    require_peer_holder(state, &request.holder_account_id).await?;
    let prepared = super::invites::prepare_private_invite(state, request, key).await?;
    state
        .consent_requests()
        .consent_private_command_prepared(
            request,
            source,
            &state.service_core_id(),
            &quota(state),
            prepared.as_ref(),
        )
        .await
        .map_err(private_command_error)
}

pub(crate) async fn holder_command(
    state: &AppState,
    session: &SessionIdentityState,
    command: ConsentPrivateCommand,
) -> Result<ConsentPrivateCommandResponseBody, AppError> {
    let actor = super::identity::session_actor::validated_session_actor(state, session).await?;
    let holder = actor
        .as_account_id()
        .ok_or_else(|| invalid("private read requires the holder Account"))?
        .clone();
    let device = arkret_wire::DeviceId::new(
        session
            .human_device_id()
            .ok_or_else(|| invalid("private read requires an actual holder Device"))?
            .clone(),
    )
    .map_err(invalid)?;
    execute(
        state,
        &holder,
        ConsentPrivateContext::HolderSession(ConsentPrivateHolderSessionContext {
            kind: ConsentPrivateHolderSessionContextKind::HolderSession,
            actor_id: actor,
            device_id: device,
        }),
        command,
    )
    .await
}

pub(crate) async fn execute(
    state: &AppState,
    holder: &AccountId,
    context: ConsentPrivateContext,
    command: ConsentPrivateCommand,
) -> Result<ConsentPrivateCommandResponseBody, AppError> {
    execute_with_retry(state, holder, context, command, None, None).await
}

pub(super) async fn execute_with_retry(
    state: &AppState,
    holder: &AccountId,
    context: ConsentPrivateContext,
    command: ConsentPrivateCommand,
    key: Option<&str>,
    retry: Option<(&IdempotencyRecord, &IdempotencyRecord)>,
) -> Result<ConsentPrivateCommandResponseBody, AppError> {
    execute_until(state, holder, context, command, key, retry, None).await
}

pub(super) async fn execute_until(
    state: &AppState,
    holder: &AccountId,
    context: ConsentPrivateContext,
    command: ConsentPrivateCommand,
    key: Option<&str>,
    retry: Option<(&IdempotencyRecord, &IdempotencyRecord)>,
    deadline: Option<arkret_canonical::Timestamp>,
) -> Result<ConsentPrivateCommandResponseBody, AppError> {
    if holder.station_id != state.service_core_id() {
        return Err(invalid(
            "only the holder hosting Station may originate a private proxy",
        ));
    }
    let origin = state
        .principal_directory()
        .principal_resolution_by_account_id(holder)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("accepted holder inception is missing"))?;
    if arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
        .map_err(unavailable)?
        .is_human()
    {
        super::call_admission::holder_location(state, holder).await?;
        let prepared = super::invites::prepare_native_invite(state, holder, &command, key).await?;
        return state
            .consent_requests()
            .consent_native_command(
                holder,
                &context,
                &command,
                &state.service_core_id(),
                &quota(state),
                prepared.as_ref(),
                retry,
            )
            .await
            .map_err(unavailable);
    }
    require_peer_holder(state, holder).await?;
    let (realm, service) = super::call_admission::holder_location(state, holder).await?;
    let located =
        super::realm_join::resolve_verified_authority_of_service(state, &realm, &service).await?;
    let expires =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
            + jiff::SignedDuration::from_secs(30);
    let request = ConsentPrivateProxyRequestBody {
        holder_account_id: holder.clone(),
        realm_id: realm.clone(),
        governance_generation: located.authority.current_generation(),
        nonce: super::call_admission::nonce(),
        expires_at: deadline.map_or(expires, |limit| expires.min(limit)),
        context,
        command,
    };
    request
        .validate_for_send(&state.service_core_id(), arkret_canonical::Timestamp::now())
        .map_err(invalid)?;
    let started = std::time::Instant::now();
    let outcome = if service == state.service_core_id() {
        execute_at_authority(state, &request, &state.service_core_id(), key).await?
    } else {
        let bytes = arkret_canonical::canonical_json_bytes(&request).map_err(invalid)?;
        if bytes.len() > 65_536 {
            return Err(invalid("private PCR request exceeds 64 KiB"));
        }
        let path = "/_arkret/peer/consents/proxy";
        let target =
            super::federation::resolved_peer_target(state, service.as_str(), "station", false)
                .await
                .map_err(unavailable)?;
        let (response, signature, headers) =
            super::federation::outbox::signed_peer_exchange_to_target(
                state,
                service.as_str(),
                &target,
                path,
                &bytes,
                key,
                65_536,
            )
            .await
            .map_err(unavailable)?;
        if response.status != 200 {
            return Err(unavailable(
                "private accepting authority refused the command",
            ));
        }
        if request.command.is_read_only() {
            verify_read_response(state, &service, signature, &headers, &response.body).await?;
        }
        serde_json::from_slice::<ConsentPrivateProxyResponseBody>(&response.body)
            .map_err(unavailable)?
    };
    outcome
        .validate_for_request(&request, arkret_canonical::Timestamp::now())
        .map_err(unavailable)?;
    let current =
        super::realm_join::resolve_verified_authority_of_service(state, &realm, &service).await?;
    if current.authority.current_generation() != outcome.governance_generation
        || current.authority.current_service_id() != &service
    {
        return Err(unavailable("private reply crossed an authority transition"));
    }
    let check_release = || {
        let now = arkret_canonical::Timestamp::now();
        if request.command.is_read_only() {
            outcome.validate_read_at(&request, now, started.elapsed())
        } else {
            outcome.validate_for_request(&request, now)
        }
        .map_err(unavailable)
    };
    check_release()?;
    state
        .consent_requests()
        .observe_consent_private_cut(&request, &outcome)
        .await
        .map_err(unavailable)?;
    if let ConsentPrivateCommandResponseBody::Effects(effects) = &outcome.response_body {
        let publication = ConsentPrivateEffectsPublishRequestBody {
            holder_account_id: holder.clone(),
            realm_id: outcome.realm_id.clone(),
            governance_generation: outcome.governance_generation,
            nonce: request.nonce.clone(),
            effective_stream_head: outcome.effective_stream_head.clone(),
            evaluated_at: outcome.evaluated_at,
            expires_at: outcome.expires_at,
            effects: effects.body.clone(),
        };
        // Normalize the already verified original response for the same projection.
        // This value is internal; B never sends or signs a publication as C.
        project_verified_effects(
            state,
            &publication,
            &service,
            &current.current_authority(),
            &current.bundle.current_assertion.realm_stream_head,
            Some(started),
        )
        .await?;
    }
    check_release()?;
    Ok(outcome.response_body)
}

pub(crate) async fn list(
    state: &AppState,
    session: &SessionIdentityState,
    query: &arkret_wire::cursor::PageQuery,
) -> Result<arkret_models_collaboration::consent_operations::ConsentPage, AppError> {
    match holder_command(
        state,
        session,
        ConsentPrivateCommand::List(ConsentPrivateListCommand {
            kind: ConsentPrivateListCommandKind::List,
            body: ConsentPrivateListBody {
                cursor: query.cursor.clone(),
                limit: query.limit,
            },
        }),
    )
    .await?
    {
        ConsentPrivateCommandResponseBody::List(outcome) => Ok(outcome.body),
        _ => Err(unavailable("private authority returned another command")),
    }
}

#[salvo::handler]
#[tracing::instrument(skip_all, fields(op = "ak.peer.consent.effect.command.publish.v1"))]
async fn peer_effects(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ConsentPrivateEffectsPublishResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = super::events::peer::authenticated_peer_context(state, req, true).await?;
    let bytes = req.payload().await.map_err(invalid)?;
    if bytes.len() > 1_048_576 {
        return Err(invalid("private effects exceed 1 MiB"));
    }
    let request: ConsentPrivateEffectsPublishRequestBody =
        serde_json::from_slice(bytes).map_err(invalid)?;
    json_ok(project_publication(state, &request, &peer.source_service_id).await?)
}
async fn project_publication(
    state: &AppState,
    request: &ConsentPrivateEffectsPublishRequestBody,
    source: &arkret_wire::DidCoreId,
) -> Result<ConsentPrivateEffectsPublishResponseBody, AppError> {
    require_peer_holder(state, &request.holder_account_id).await?;
    if request.holder_account_id.station_id != state.service_core_id() {
        return Err(invalid(
            "publication destination is not the holder hosting Station",
        ));
    }
    let (realm, service) =
        super::call_admission::holder_location(state, &request.holder_account_id).await?;
    if realm != request.realm_id || &service != source {
        return Err(unavailable(
            "publication Source is not the independently located authority",
        ));
    }
    let located =
        super::realm_join::resolve_verified_authority_of_service(state, &realm, &service).await?;
    project_verified_effects(
        state,
        request,
        source,
        &located.current_authority(),
        &located.bundle.current_assertion.realm_stream_head,
        None,
    )
    .await
}
async fn project_verified_effects(
    state: &AppState,
    request: &ConsentPrivateEffectsPublishRequestBody,
    source: &arkret_wire::DidCoreId,
    authority: &coland_storage::CurrentRealmAuthority,
    head: &arkret_wire::CommitStreamHead,
    read_started: Option<std::time::Instant>,
) -> Result<ConsentPrivateEffectsPublishResponseBody, AppError> {
    let projection = state
        .consent_requests()
        .project_verified_consent_effects(
            request,
            source,
            &state.service_core_id(),
            authority,
            head,
            read_started,
        )
        .await
        .map_err(private_command_error)?;
    fanout_native_updates(state, &request.holder_account_id, projection.updates).await;
    Ok(projection.outcome)
}
async fn fanout_native_updates(
    state: &AppState,
    holder: &AccountId,
    updates: Vec<coland_storage::AccountDataRecord>,
) {
    for update in updates {
        use super::identity::device_messages::{
            ActorPrivateAccountDataOperation, ActorPrivateAccountDataUpdate,
            ActorPrivateDeviceUpdate, fanout_actor_private_update, station_device_message_sender,
        };
        fanout_actor_private_update(
            state,
            holder.principal_id.as_str(),
            ActorPrivateDeviceUpdate {
                sender: station_device_message_sender(state),
                content: ActorPrivateAccountDataUpdate {
                    operation: ActorPrivateAccountDataOperation::Put,
                    account_data_key: update.account_data_key,
                    revision: update.revision,
                    content: Some(update.payload),
                    updated_at: update.updated_at,
                },
                created_at: update.updated_at,
            },
        )
        .await;
    }
}
async fn publish_pending(state: &AppState) -> Result<(), AppError> {
    // Development-only scheduler control; it never changes admission or durable state.
    #[cfg(feature = "conformance-harness")]
    if state.config().development_mode
        && let Some(path) = state.config().probes.private_effects.as_ref()
        && tokio::fs::try_exists(path).await.map_err(unavailable)?
    {
        return Ok(());
    }
    let issuer = state.service_core_id();
    let holders = state
        .consent_requests()
        .pending_consent_effect_holders(&issuer)
        .await
        .map_err(unavailable)?;
    for holder in holders {
        if state.is_draining() {
            break;
        }
        let attempt = async {
            let origin = state
                .principal_directory()
                .principal_resolution_by_account_id(&holder)
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("accepted holder inception is missing"))?;
            if arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
                .map_err(unavailable)?
                .is_human()
            {
                let updates = state
                    .consent_requests()
                    .drain_native_consent_effects(&holder, &issuer)
                    .await
                    .map_err(unavailable)?;
                fanout_native_updates(state, &holder, updates).await;
                return Ok::<(), AppError>(());
            }
            let Some(publication) = state
                .consent_requests()
                .prepare_consent_effect_publication(
                    &holder,
                    &issuer,
                    super::call_admission::nonce(),
                )
                .await
                .map_err(unavailable)?
            else {
                return Ok::<(), AppError>(());
            };
            let request = &publication.request;
            let outcome = if holder.station_id == issuer {
                project_publication(state, request, &issuer).await?
            } else {
                let bytes = arkret_canonical::canonical_json_bytes(request).map_err(invalid)?;
                if bytes.len() > 1_048_576 {
                    return Err(unavailable(
                        "private effects exceed the registered publication bound",
                    ));
                }
                let response = super::federation::outbox::signed_peer_request(
                    state,
                    holder.station_id.as_str(),
                    "/_arkret/peer/consents/effects/publish",
                    &bytes,
                    1_048_576,
                )
                .await
                .map_err(unavailable)?;
                if response.status != 200 {
                    return Err(unavailable(
                        "hosting Station has not acknowledged the private publication",
                    ));
                }
                serde_json::from_slice::<ConsentPrivateEffectsPublishResponseBody>(&response.body)
                    .map_err(unavailable)?
            };
            outcome.validate_for_request(request).map_err(unavailable)?;
            state
                .consent_requests()
                .acknowledge_consent_effect_publication(&holder, &issuer, publication.sequence)
                .await
                .map_err(unavailable)
        }
        .await;
        if let Err(error) = attempt {
            tracing::debug!(code=?error.code,"private effect publication retained for recovery");
        }
    }
    Ok(())
}
pub fn spawn_effect_publication_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut drain = state.subscribe_connection_drain();
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(error) = publish_pending(&state).await {
                        tracing::debug!(code=?error.code,"private effect recovery scan deferred");
                    }
                }
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        break;
                    }
                }
            }
        }
    })
}

pub(crate) async fn refresh_holder_effects(
    state: &AppState,
    session: &SessionIdentityState,
) -> Result<(), AppError> {
    let result = holder_command(
        state,
        session,
        ConsentPrivateCommand::Effects(ConsentPrivateEffectsCommand {
            kind: ConsentPrivateEffectsCommandKind::Effects,
            body: ConsentPrivateEmptyBody {},
        }),
    )
    .await?;
    if !matches!(result, ConsentPrivateCommandResponseBody::Effects(_)) {
        return Err(unavailable("private authority returned another command"));
    }
    Ok(())
}

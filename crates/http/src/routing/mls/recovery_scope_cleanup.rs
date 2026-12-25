//! The private self reader and authenticated peer operation use separate native cuts.
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupAuthorization as Authorization,
    ContentRecoveryScopeCleanupAuthorizationUnsigned as Unsigned,
    ContentRecoveryScopeCleanupRequestBody as RequestBody,
    ContentRecoveryScopeCleanupResponseBody as PeerResponse,
    ContentRecoveryScopeCleanupSelfResponseBody as SelfResponse, ContentScopeRetirementProof,
};
use arkret_models_kernel::content_history::ContentRecoveryScopeCleanupSource as Transfer;
use arkret_wire::{ErrorCode, ServiceOperationId};
use coland_storage::{
    RecoveryScopeCleanupAdmission as Admission, RecoveryScopeCleanupDelivery as Delivery,
    RecoveryScopeCleanupGovernor as Governor, RecoveryScopeCleanupIssuer as Issuer,
    RecoveryScopeCleanupReader as Reader, RecoveryScopeCleanupSource as Source,
};

use super::*;
use crate::routing::events::pcr_history;
use crate::routing::realm_join::{LocatedRealmAuthority, resolve_verified_authority_of_service};

fn missing() -> AppError {
    AppError::indistinguishable_not_found("recovery scope not found")
}
fn unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "native recovery scope cannot be verified"
    )
}
fn failed() -> AppError {
    crate::app_error!(
        FailedPrecondition,
        "recovery scope requires the ordinary rekey path"
    )
}
fn service_error(error: coland_services::ServiceError) -> AppError {
    use coland_services::ServiceError;
    #[cfg(feature = "conformance-harness")]
    tracing::debug!(%error, "native recovery reconciliation failed");
    match error {
        ServiceError::NotFound(_) => missing(),
        ServiceError::SchemaViolation(_) => {
            crate::app_error!(SchemaViolation, "invalid recovery scope request")
        }
        ServiceError::Conflict(detail) if detail.ends_with("census_page_missing") => {
            crate::app_error!(FailedPrecondition, "incomplete recovery census")
                .with_reason_code("census_page_missing")
        }
        ServiceError::Conflict(detail) if detail.ends_with("census_staging_capacity_exceeded") => {
            crate::app_error!(PayloadTooLarge, "recovery census exceeds capacity")
                .with_reason_code("census_staging_capacity_exceeded")
        }
        ServiceError::Conflict(detail) if detail.starts_with("rate_limited: census_retry_") => {
            let seconds = detail
                .rsplit('_')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1);
            crate::app_error!(RateLimited, "recovery lease occupied")
                .with_wire_detail("retry_after_ms", seconds * 1000)
        }
        ServiceError::Conflict(detail) => coland_storage::ConflictCode::from_detail(&detail)
            .and_then(|c| ErrorCode::from_wire(c.as_str()))
            .map(|c| AppError::from_rejection(c, "recovery scope cannot be reconciled"))
            .unwrap_or_else(unavailable),
        _ => unavailable(),
    }
}

enum Bound {
    Human(Box<coland_storage::HumanPcrHistoryReader>),
    Agent(Box<coland_storage::AccountContentDeliveryInput>),
}
impl Bound {
    fn reader(&self) -> Reader<'_> {
        match self {
            Self::Human(r) => Reader::Human(r),
            Self::Agent(i) => Reader::Agent(i),
        }
    }
    async fn delivery_guard(
        &mut self,
        state: &AppState,
        session: &SessionRecord,
        request: &RequestBody,
    ) -> Result<Box<dyn coland_storage::AccountContentDeliveryGuard>, AppError> {
        use coland_storage::HumanPcrHistoryRead;
        let authorization = &request.authorization_event_ref;
        for attempt in 0..2 {
            let read = match self {
                Self::Agent(input) => {
                    state
                        .security_transactions()
                        .agent_cleanup_handoff(input, authorization)
                        .await
                }
                Self::Human(reader) => {
                    state
                        .security_transactions()
                        .human_content_recovery_preparation(reader, authorization)
                        .await
                }
            }
            .map_err(service_error)?;
            match read {
                HumanPcrHistoryRead::Ready { guard, .. } => return Ok(guard),
                HumanPcrHistoryRead::CurrentStatusRequired => {
                    let Self::Human(reader) = self else {
                        return Err(missing());
                    };
                    if attempt == 1 {
                        return Err(unavailable());
                    }
                    pcr_history::resolve_current_status(state, session, reader)
                        .await
                        .map_err(|_| unavailable())?;
                }
                HumanPcrHistoryRead::NotApplicable => return Err(missing()),
            }
        }
        Err(unavailable())
    }

    async fn native(
        &mut self,
        state: &AppState,
        session: &SessionRecord,
        request: &RequestBody,
        issuer: Option<&Issuer<'_>>,
        delivery: Option<&Delivery<'_>>,
    ) -> Result<Admission, AppError> {
        for attempt in 0..2 {
            let native = state.security_transactions();
            let result = if let Some(confirmed) = delivery {
                native
                    .accept_recovery_scope_cleanup(self.reader(), request, confirmed)
                    .await
            } else {
                native
                    .reserve_recovery_scope_cleanup(self.reader(), request, issuer)
                    .await
            }
            .map_err(service_error)?;
            match result {
                Admission::NotFound => return Err(missing()),
                Admission::CurrentStatusRequired => {
                    let Self::Human(reader) = self else {
                        return Err(missing());
                    };
                    if attempt == 1 {
                        return Err(unavailable());
                    }
                    pcr_history::resolve_current_status(state, session, reader)
                        .await
                        .map_err(|_| unavailable())?;
                }
                other => return Ok(other),
            }
        }
        Err(unavailable())
    }
}

async fn locate(
    state: &AppState,
    scope: &arkret_wire::ScopeRef,
) -> Result<LocatedRealmAuthority, AppError> {
    let realm = scope
        .require_realm_id()
        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?;
    let cached = state
        .authority_commits()
        .current_authority(realm)
        .await
        .map_err(service_error)?
        .ok_or_else(unavailable)?;
    if cached.service_id == state.service_core_id() {
        return resolve_verified_authority_of_service(state, realm, &cached.service_id).await;
    }
    use arkret_models_kernel::governance::realm_join_intake::{
        AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
    };
    let hint = RealmJoinCandidate {
        service_kind: RealmJoinCandidateServiceKind::Station,
        service_id: cached.service_id.clone(),
        endpoint_url: None,
        source: AuthorityLocatorSource::Cache,
    };
    let nonce =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(rand::random::<
            [u8; 32],
        >()))
        .map_err(|_| unavailable())?;
    let located =
        crate::routing::realm_join::resolve_verified_authority(state, realm, &[hint], &nonce)
            .await?;
    let held = located.current_authority();
    if held.generation < cached.generation
        || (held.generation == cached.generation && held != cached)
    {
        return Err(unavailable());
    }
    Ok(located)
}

struct OriginSigner {
    destination: arkret_wire::DidCoreId,
    method: arkret_wire::DidUrl,
    history: arkret_models_identity::AuthenticatedServiceResolution,
    key: std::sync::Arc<ed25519_dalek::SigningKey>,
    authority_expires_at: arkret_canonical::Timestamp,
}

impl OriginSigner {
    fn sign(
        &self,
        request: &RequestBody,
        reservation: &coland_storage::RecoveryScopeCleanupReservation,
    ) -> coland_storage::PersistenceResult<Source> {
        let unavailable = |error: String| {
            coland_storage::PersistenceError::Conflict(format!(
                "revision_unavailable: cleanup issuer {error}"
            ))
        };
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let expires = (at + jiff::SignedDuration::from_secs(300)).min(self.authority_expires_at);
        let delivery_challenge_base64url =
            arkret_canonical::base64url_encode(rand::random::<[u8; 32]>());
        let census_commitment = arkret_models_crypto::ContentRecoveryCensusCommitment::from_arrays(
            &reservation.predecessor_authorization_event_refs,
            &reservation.superseded_endpoints,
        )
        .map_err(|error| unavailable(error.to_string()))?;
        let unsigned = Unsigned {
            replacement: &reservation.replacement,
            inventory_digest: &request.inventory_digest,
            inventory_entry: &reservation.inventory_entry,
            destination_service_id: &self.destination,
            census_commitment: &census_commitment,
            nonce_base64url: &request.nonce_base64url,
            delivery_challenge_base64url: &delivery_challenge_base64url,
            verification_method: &self.method,
            attested_at: at,
            expires_at: expires,
        };
        let bytes = Authorization::signing_bytes_for(&unsigned)
            .map_err(|error| unavailable(error.to_string()))?;
        let signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
            self.method.as_str(),
            &self.key.sign(&bytes).to_bytes(),
        )
        .map_err(|error| unavailable(error.to_string()))?
        .signature;
        Ok(Source {
            predecessor_authorization_event_refs: reservation
                .predecessor_authorization_event_refs
                .clone(),
            superseded_endpoints: reservation.superseded_endpoints.clone(),
            attestation: Authorization {
                replacement: reservation.replacement.clone(),
                inventory_digest: request.inventory_digest.clone(),
                inventory_entry: reservation.inventory_entry.clone(),
                destination_service_id: self.destination.clone(),
                census_commitment,
                nonce_base64url: request.nonce_base64url.clone(),
                delivery_challenge_base64url,
                verification_method: self.method.clone(),
                attested_at: at,
                expires_at: expires,
                signature,
            },
            origin_resolution: self.history.clone(),
        })
    }
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(operation_id="ak.self.mls.recovery_scope.command.reconcile",request_body=RequestBody,tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn reconcile(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<SelfResponse> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    // Session/operation refusal is independent of the addressed private target.
    // Only an authenticated, operation-qualified session reaches its episode.
    let session = aa.authenticated_session(state, req).await?;
    let request = req.parse_json::<RequestBody>().await.map_err(|_| {
        crate::app_error!(SchemaViolation, "invalid recovery scope cleanup request")
    })?;
    request.validate().map_err(|_| {
        crate::app_error!(SchemaViolation, "invalid recovery scope cleanup request")
    })?;
    let mut bound = if session.agent_session().is_some() {
        let input = crate::routing::events::own_agent_operation(
            state,
            &session,
            ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
        )
        .await
        .map_err(|error| {
            tracing::debug!(
                code = error.wire_code(),
                stage = "agent_session_scope",
                "recovery reconciliation refused"
            );
            missing()
        })?;
        Bound::Agent(Box::new(input))
    } else {
        let reader = pcr_history::standard_reader(state, &session)
            .await
            .map_err(|_| missing())?;
        Bound::Human(Box::new(reader))
    };
    let reserved = bound
        .native(state, &session, &request, None, None)
        .await
        .inspect_err(|error| {
            tracing::debug!(
                code = error.wire_code(),
                stage = "reserve_native_episode",
                "recovery reconciliation refused"
            );
        })?;
    let home = state.service_core_id();
    let private = state
        .authority_commits()
        .sidecar_private_realm_id(&request.effective_scope)
        .await
        .map_err(|_| unavailable())?
        .is_some();
    let located = if private {
        None
    } else {
        Some(locate(state, &request.effective_scope).await?)
    };
    let destination = located
        .as_ref()
        .map_or(&home, |v| v.authority.current_service_id());
    let (previously_accepted, staged_prefix) = match &reserved {
        Admission::Reserved(r) => (r.previously_accepted, r.staged_prefix),
        _ => (false, None),
    };
    if !matches!(reserved, Admission::Reserved(_)) {
        return Err(match reserved {
            Admission::FailedPrecondition => failed(),
            _ => unavailable(),
        });
    }
    let signer = OriginSigner {
        destination: destination.clone(),
        method: state
            .service_verification_method("station-signing")
            .map_err(|_| unavailable())?,
        history:
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await?,
        key: state.station_signing_key(),
        authority_expires_at: match &located {
            Some(v) => v
                .authority
                .current_assertion_expires_at()
                .ok_or_else(unavailable)?,
            None => arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
        },
    };
    let issue = |reservation: &coland_storage::RecoveryScopeCleanupReservation| {
        signer.sign(&request, reservation)
    };
    let mut source = match bound
        .native(state, &session, &request, Some(&issue), None)
        .await?
    {
        Admission::Issued(original) => original,
        Admission::FailedPrecondition => return Err(failed()),
        _ => return Err(unavailable()),
    };
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        &source,
        &state.service_core_id(),
        destination,
        arkret_canonical::Timestamp::now(),
    )
    .map_err(|_| unavailable())?;
    if private {
        let history =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await?;
        let method = state
            .service_verification_method("station-signing")
            .map_err(|_| unavailable())?;
        let key = state.station_signing_key();
        let signer = |bytes: &[u8]| key.sign(bytes).to_bytes();
        let governor = Governor {
            service: &home,
            generation: 0,
            method: &method,
            resolution: &history,
            assertion_expires_at: source.attestation.expires_at,
            sign: &signer,
        };
        // The home owns both records. No private selector or challenge is
        // routed to the source project's governor.
        let result = match state
            .security_transactions()
            .reconcile_peer_recovery_scope(&Transfer::Inline((*source).clone()), &home, &governor)
            .await
        {
            Ok(result) => Some(result),
            Err(error) => {
                let error = service_error(error);
                if error.wire_code() != ErrorCode::FAILED_PRECONDITION {
                    return Err(error);
                }
                None
            }
        };
        let delivery = Delivery {
            staged_prefix: None,
            source: &source,
            response: result.as_ref(),
            realm: None,
            original_resolution: result.as_ref().map(|_| &history),
            delivery_resolution: result.as_ref().map(|_| &history),
        };
        return match bound
            .native(state, &session, &request, None, Some(&delivery))
            .await?
        {
            Admission::Accepted(value) => guarded_json_ok(
                *value,
                Some(bound.delivery_guard(state, &session, &request).await?),
            ),
            Admission::FailedPrecondition => Err(failed()),
            _ => Err(unavailable()),
        };
    }
    let response = if destination == &home {
        // H and G may name the same native Station. Use its independently
        // verified ordinary Realm tenure, not the private Sidecar generation
        // and not an inter-service request addressed back to ourselves.
        let current = located.as_ref().ok_or_else(unavailable)?;
        let history =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await?;
        let method = state
            .service_verification_method("station-signing")
            .map_err(|_| unavailable())?;
        let key = state.station_signing_key();
        let signer = |bytes: &[u8]| key.sign(bytes).to_bytes();
        let governor = Governor {
            service: &home,
            generation: current.authority.current_generation(),
            method: &method,
            resolution: &history,
            assertion_expires_at: current
                .authority
                .current_assertion_expires_at()
                .ok_or_else(unavailable)?,
            sign: &signer,
        };
        match state
            .security_transactions()
            .reconcile_peer_recovery_scope(&Transfer::Inline((*source).clone()), &home, &governor)
            .await
        {
            Ok(result) => Some(result),
            Err(error) => {
                let error = service_error(error);
                if error.wire_code() != ErrorCode::FAILED_PRECONDITION {
                    return Err(error);
                }
                None
            }
        }
    } else {
        let generation = located
            .as_ref()
            .ok_or_else(unavailable)?
            .authority
            .current_generation();
        let mut parts = source
            .delivery_parts(generation)
            .map_err(|_| unavailable())?;
        let mut confirmation = if previously_accepted {
            Transfer::Finalize(source.finalize())
        } else {
            parts.pop().ok_or_else(unavailable)?
        };
        let mut response = None;
        let mut resume = staged_prefix
            .filter(|(g, _)| *g == generation)
            .map_or(0, |(_, n)| n);
        let mut transmit = !previously_accepted
            && !parts.is_empty()
            && resume < parts.len()
            && (staged_prefix.is_none() || resume > 0);
        let mut restarted = false;
        'delivery: loop {
            if !transmit {
                let bytes = arkret_canonical::canonical_json_bytes(&confirmation)
                    .map_err(|_| unavailable())?;
                let peer = crate::routing::federation::outbox::signed_peer_request(
                    state,
                    destination.as_str(),
                    arkret_wire::PATH_PEER_MLS_RECOVERY_SCOPE_CLEANUP,
                    &bytes,
                    2 * 1024 * 1024,
                )
                .await
                .map_err(|_| unavailable())?;
                if peer.status == 200 {
                    let result = serde_json::from_slice::<PeerResponse>(&peer.body)
                        .map_err(|_| unavailable())?;
                    confirmation
                        .validate_response(&result)
                        .map_err(|_| unavailable())?;
                    response = Some(result);
                    break;
                }
                let problem =
                    serde_json::from_slice::<arkret_wire::problem_details::Problem>(&peer.body)
                        .map_err(|_| unavailable())?;
                let code = problem.error_code().ok_or_else(unavailable)?;
                if code != ErrorCode::FailedPrecondition {
                    return Err(AppError::from_rejection(
                        code,
                        "governor refused recovery scope cleanup",
                    ));
                }
                if !problem
                    .extensions
                    .get("reason_code")
                    .is_some_and(|v| v == "census_page_missing")
                {
                    break;
                }
                if previously_accepted || restarted || parts.is_empty() {
                    return Err(unavailable());
                }
                resume = 0;
                restarted = true;
            }
            for (index, part) in parts.iter().enumerate().skip(resume) {
                let bytes =
                    arkret_canonical::canonical_json_bytes(part).map_err(|_| unavailable())?;
                let peer = crate::routing::federation::outbox::signed_peer_request(
                    state,
                    destination.as_str(),
                    arkret_wire::PATH_PEER_MLS_RECOVERY_SCOPE_CLEANUP,
                    &bytes,
                    2 * 1024 * 1024,
                )
                .await
                .map_err(|_| unavailable())?;
                if peer.status != 200 {
                    let problem =
                        serde_json::from_slice::<arkret_wire::problem_details::Problem>(&peer.body)
                            .map_err(|_| unavailable())?;
                    let code = problem.error_code().ok_or_else(unavailable)?;
                    if code == ErrorCode::FailedPrecondition && resume > 0 && !restarted {
                        // The governor's lease may have expired before the local checkpoint.
                        transmit = false;
                        continue 'delivery;
                    }
                    let mut error = AppError::from_rejection(code, "governor refused census page");
                    if code == ErrorCode::RateLimited
                        && let Some(ms) = problem.retry_after_ms()
                    {
                        error = error.with_wire_detail("retry_after_ms", ms);
                    }
                    if code == ErrorCode::PayloadTooLarge
                        && problem
                            .extensions
                            .get("reason_code")
                            .is_some_and(|v| v == "census_staging_capacity_exceeded")
                    {
                        error = error.with_reason_code("census_staging_capacity_exceeded");
                    }
                    return Err(error);
                }
                let result = serde_json::from_slice::<PeerResponse>(&peer.body)
                    .map_err(|_| unavailable())?;
                part.validate_response(&result).map_err(|_| unavailable())?;
                let checkpoint = Delivery {
                    staged_prefix: Some((generation, index + 1)),
                    source: &source,
                    response: Some(&result),
                    realm: None,
                    original_resolution: None,
                    delivery_resolution: None,
                };
                if !matches!(
                    bound
                        .native(state, &session, &request, None, Some(&checkpoint))
                        .await?,
                    Admission::Reserved(_)
                ) {
                    return Err(unavailable());
                }
            }
            // Issue the observation after the final page has been acknowledged.
            source = match bound
                .native(state, &session, &request, Some(&issue), None)
                .await?
            {
                Admission::Issued(fresh)
                    if fresh.attestation.census_commitment
                        == source.attestation.census_commitment =>
                {
                    fresh
                }
                _ => return Err(unavailable()),
            };
            confirmation = Transfer::Finalize(source.finalize());
            transmit = false;
        }
        response
    };
    let current = locate(state, &request.effective_scope).await?;
    if current.authority.current_service_id() != destination {
        return Err(unavailable());
    }
    let (original_history, delivery_history) = if let Some(PeerResponse::Retired(result)) =
        &response
    {
        let (ContentScopeRetirementProof::Removed {
            governance_station_id,
            ..
        }
        | ContentScopeRetirementProof::Terminated {
            governance_station_id,
            ..
        }) = &result.cleanup.retirement_proof;
        let fetch = crate::routing::identity::agents::evidence::fetch_service_resolution;
        let original = if governance_station_id == &home {
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await?
        } else {
            fetch(state, governance_station_id, None)
                .await
                .map_err(|_| unavailable())?
        };
        let delivery = if governance_station_id == destination {
            original.clone()
        } else if destination == &home {
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await?
        } else {
            fetch(state, destination, None)
                .await
                .map_err(|_| unavailable())?
        };
        (Some(original), Some(delivery))
    } else {
        (None, None)
    };
    let delivery = Delivery {
        staged_prefix: None,
        source: &source,
        response: response.as_ref(),
        realm: Some((&current.authority, &current.bundle, &current.keys)),
        original_resolution: original_history.as_ref(),
        delivery_resolution: delivery_history.as_ref(),
    };
    match bound
        .native(state, &session, &request, None, Some(&delivery))
        .await?
    {
        Admission::Accepted(value) => guarded_json_ok(
            *value,
            Some(bound.delivery_guard(state, &session, &request).await?),
        ),
        Admission::FailedPrecondition => Err(failed()),
        _ => Err(unavailable()),
    }
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(operation_id="ak.peer.mls.recovery_scope.command.reconcile",request_body=Transfer,tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn reconcile_peer(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PeerResponse> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let source = req
        .parse_json::<Transfer>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid recovery cleanup source"))?;
    let local = state.service_core_id();
    if arkret_canonical::canonical_json_bytes(&source)
        .map_err(|_| unavailable())?
        .len()
        > 8 * 1024 * 1024
    {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "recovery request exceeds 8 MiB"
        ));
    }
    source
        .validate_shape()
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid recovery census"))?;
    let entry = match &source {
        Transfer::Inline(s) => &s.attestation.inventory_entry,
        Transfer::Finalize(s) => &s.attestation.inventory_entry,
        Transfer::Predecessors(p) => &p.intent.inventory_entry,
        Transfer::Superseded(p) => &p.intent.inventory_entry,
    };
    let located = resolve_verified_authority_of_service(
        state,
        entry
            .effective_scope
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        &local,
    )
    .await?;
    let history =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?;
    let method = state
        .service_verification_method("station-signing")
        .map_err(|_| unavailable())?;
    let key = state.station_signing_key();
    let signer = |bytes: &[u8]| key.sign(bytes).to_bytes();
    let governor = Governor {
        service: &local,
        generation: located.authority.current_generation(),
        method: &method,
        resolution: &history,
        assertion_expires_at: located
            .authority
            .current_assertion_expires_at()
            .ok_or_else(unavailable)?,
        sign: &signer,
    };
    json_ok(
        state
            .security_transactions()
            .reconcile_peer_recovery_scope(&source, &peer.source_service_id, &governor)
            .await
            .map_err(service_error)?,
    )
}

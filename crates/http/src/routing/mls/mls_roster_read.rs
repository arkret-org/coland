//! Member-authorized signed MLS roster reads through Account and governance Stations.

use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityReadResponseBody,
};
use arkret_server::CursorBindingContext;
use arkret_wire::{DidCoreId, ErrorCode, ReasonCode};
use coland_services::authority_commit::{
    MlsRosterAuthorityApplicationRead as Read, MlsRosterAuthorityPreflight as Preflight,
};

use super::*;
use crate::routing::collection_cursor;

mod installation_replay;

const MAX_PEER_PAGE_BYTES: usize = 2 * 1024 * 1024;

fn not_found() -> AppError {
    AppError::not_found("MLS roster authority not found")
}

fn unavailable() -> AppError {
    crate::app_error!(
        RevisionUnavailable,
        "authorized MLS roster history is unavailable",
    )
}

fn invalid_cursor() -> AppError {
    AppError::param_invalid("invalid MLS roster cursor")
        .with_reason_code(ReasonCode::INVALID_CURSOR)
}

fn validate_cursor(cursor: Option<&str>) -> Result<(), AppError> {
    if let Some(cursor) = cursor {
        arkret_wire::cursor::validate_stream_cursor(cursor, "cursor")
            .map_err(|_| invalid_cursor())?;
    }
    Ok(())
}

struct RosterCursor {
    context: CursorBindingContext,
    session_id: Option<String>,
    expires_at_ms: Option<i64>,
}

impl RosterCursor {
    async fn resolve(
        state: &AppState,
        binding_subject: &impl serde::Serialize,
        device_id: Option<String>,
        session_id: Option<String>,
        selection: serde_json::Value,
        token: Option<&str>,
    ) -> Result<(Self, Option<String>), AppError> {
        let subject =
            arkret_canonical::canonical_json_bytes(binding_subject).map_err(|_| unavailable())?;
        let context = CursorBindingContext::new(
            String::from_utf8(subject).map_err(|_| unavailable())?,
            device_id,
            state.service_core_id(),
            arkret_server::cursor_filter_digest(&selection)
                .map_err(collection_cursor::cursor_error)?,
        );
        let (inner, expires_at_ms) = collection_cursor::resolve(state, token, &context)
            .await?
            .map_or((None, None), |(inner, expiry)| (Some(inner), Some(expiry)));
        Ok((
            Self {
                context,
                session_id,
                expires_at_ms,
            },
            inner,
        ))
    }

    async fn issue(self, state: &AppState, next: &mut Option<String>) -> Result<(), AppError> {
        if let Some(inner) = next.take() {
            *next = Some(
                collection_cursor::issue(
                    state,
                    self.context,
                    inner,
                    self.expires_at_ms,
                    self.session_id,
                )
                .await?,
            );
        }
        Ok(())
    }
}

fn internal_read_error(_error: coland_services::ServiceError, _stage: &'static str) -> AppError {
    if matches!(
        _error.conflict_code(),
        Some(
            coland_storage::ConflictCode::TemporarilyUnavailable
                | coland_storage::ConflictCode::RevisionUnavailable
        )
    ) {
        return unavailable();
    }
    #[cfg(feature = "conformance-harness")]
    {
        let cause = match &_error {
            coland_services::ServiceError::Database(detail)
                if detail.contains("Record not found") =>
            {
                "missing_row"
            }
            coland_services::ServiceError::Database(detail)
                if detail.contains("does not exist") =>
            {
                "missing_relation_or_column"
            }
            coland_services::ServiceError::Internal(detail) if detail.starts_with("stored MLS") => {
                "stored_mls"
            }
            _ => "other",
        };
        tracing::warn!(target: "conformance_harness", stage = _stage, kind = ?_error.kind(), cause, "MLS roster read failed");
    }
    AppError::internal("MLS roster authority read unavailable")
}

fn read_page(outcome: Read) -> Result<MlsRosterAuthorityReadResponseBody, AppError> {
    match outcome {
        Read::NotFound => Err(not_found()),
        Read::CursorInvalid => Err(crate::app_error!(
            CursorIntegrityInvalid,
            "MLS roster cursor does not bind the selected cut"
        )),
        Read::RevisionUnavailable | Read::ForwardRequired => Err(unavailable()),
        Read::Page(page) => Ok(page),
    }
}

async fn governance_page(
    state: &AppState,
    request: &MlsRosterAuthorityReadRequestBody,
    source_peer: Option<&DidCoreId>,
) -> Result<MlsRosterAuthorityReadResponseBody, AppError> {
    let issuer = state.service_core_id();
    let head = match state
        .authority_commits()
        .mls_roster_authority_attestors(request, &issuer, source_peer)
        .await
        .map_err(|error| internal_read_error(error, "mls_roster_authority_attestors"))?
    {
        Preflight::NotFound => return Err(not_found()),
        Preflight::RevisionUnavailable | Preflight::ForwardRequired => return Err(unavailable()),
        Preflight::Authorized {
            authority_head_commit_event_ref,
        } => authority_head_commit_event_ref,
    };
    let mut backend_request = request.clone();
    backend_request.cursor = None;
    // A governing Station owns this continuation. The selector still binds the
    // remote caller, and the governing read rechecks that caller's membership.
    let (cursor, marker) = RosterCursor::resolve(
        state, source_peer.unwrap_or(&issuer), None, None,
        serde_json::json!({"operation":"ak.peer.mls.roster_authority.read.resolve.v1", "source_station":source_peer, "selector":backend_request}),
        request.cursor.as_deref(),
    ).await?;
    backend_request.cursor = marker;
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(|_| unavailable())?;
    let key = state.station_signing_key();
    let outcome = state
        .authority_commits()
        .mls_roster_authority_read(
            &backend_request,
            &issuer,
            source_peer,
            &head,
            &verification_method,
            key.as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(|error| internal_read_error(error, "mls_roster_authority_read"))?;
    let mut page = read_page(outcome)?;
    cursor.issue(state, &mut page.next_cursor).await?;
    Ok(page)
}

fn json_page(page: MlsRosterAuthorityReadResponseBody) -> JsonResult<serde_json::Value> {
    let value = serde_json::to_value(page)
        .map_err(|_| AppError::internal("MLS roster page serialization unavailable"))?;
    json_ok(value)
}

async fn recovery_proofs(
    state: &AppState,
    page: &MlsRosterAuthorityReadResponseBody,
    request: &MlsRosterAuthorityReadRequestBody,
    governor: &DidCoreId,
) -> Result<Vec<arkret_mls::roster_authority::VerifiedMlsRosterRecoveryRecord>, AppError> {
    use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
    let mut proofs = Vec::new();
    let mut authority = None;
    for record in &page.records {
        let MlsRosterRecord::Recovery {
            covering_commit, ..
        } = record
        else {
            continue;
        };
        let material_request =
            arkret_mls::roster_authority::mls_roster_recovery_material_request(record, request)
                .map_err(|_| unavailable())?;
        let stored = state
            .authority_commits()
            .committed_event(&material_request.group_state_event_id)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let original = arkret_wire::CommittedEventFullView {
            event: stored.event,
            commit: stored.commit,
        };
        let material = if governor == &state.service_core_id() {
            super::serve_group_state_material(
                state,
                &material_request.as_peer_request(),
                &original.event,
            )
            .await
        } else {
            super::read_member_group_state_material(state, &material_request).await
        }
        .map_err(|_| unavailable())?;
        let located = match &mut authority {
            Some(located) => located,
            None => authority.insert(
                crate::routing::realm_join::resolve_verified_authority_of_service(
                    state,
                    request
                        .effective_scope
                        .require_realm_id()
                        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
                    governor,
                )
                .await
                .map_err(|_| unavailable())?,
            ),
        };
        for signature in [&original.commit.signature, &covering_commit.signature] {
            crate::state::ensure_historical_method_key(state, located, signature)
                .await
                .map_err(|_| unavailable())?;
        }
        proofs.push(
            arkret_mls::roster_authority::verify_mls_roster_recovery_record(
                record,
                &original,
                &material,
                &located.authority,
                &located.keys,
            )
            .map_err(|_| unavailable())?,
        );
    }
    Ok(proofs)
}

fn project_member_page(
    page: MlsRosterAuthorityReadResponseBody,
    request: &MlsRosterAuthorityReadRequestBody,
    authority: &DidCoreId,
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    recoveries: &[arkret_mls::roster_authority::VerifiedMlsRosterRecoveryRecord],
) -> Result<
    arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody,
    AppError,
> {
    for record in &page.records {
        if let arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Add {
            proposal_wire_base64url,
            claim_attestation: attestation,
            ..
        } = record
        {
            let proposal = arkret_mls::verify_add_proposal_leaf_at(
                &arkret_canonical::base64url_decode(proposal_wire_base64url.as_str())
                    .map_err(|_| unavailable())?,
                attestation.claimed_at,
            )
            .map_err(|_| unavailable())?;
            if proposal.actor_id != attestation.actor_id
                || proposal.leaf_signature_key != attestation.leaf_signature_key_base64url
            {
                return Err(unavailable());
            }
        }
    }
    let head = page.manifest.authority_head_commit_event_ref.clone();
    let projected =
        arkret_mls::roster_authority::project_mls_self_roster_authority_page_with_recovery(
            page, request, authority, &head, resolution, recoveries,
        )
        .map_err(|_| unavailable())?;
    Ok(projected)
}

async fn recheck_self_cut(
    state: &AppState,
    member: &MlsMemberRosterAuthorityReadRequestBody,
    selected: &MlsRosterAuthorityReadRequestBody,
    authority: &coland_storage::CurrentRealmAuthority,
) -> Result<(), AppError> {
    let cut = state
        .authority_commits()
        .mls_member_roster_selector(member, &state.service_core_id())
        .await
        .map_err(|error| internal_read_error(error, "mls_member_roster_selector"))?;
    match cut {
        coland_storage::MlsMemberRosterSelectorRead::NotFound => return Err(not_found()),
        coland_storage::MlsMemberRosterSelectorRead::Authorized {
            request,
            governance_station_id,
        } if request.as_ref() == selected && governance_station_id == authority.service_id => {}
        _ => return Err(unavailable()),
    }
    if state
        .authority_commits()
        .current_authority(
            member
                .effective_scope
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        )
        .await
        .map_err(|error| internal_read_error(error, "current_authority"))?
        .as_ref()
        != Some(authority)
    {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(
    operation_id = "ak.self.mls.roster_authority.read.resolve",
    request_body = serde_json::Value,
    tags("mls.rs")
))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.mls.roster_authority.read.resolve.v1"))]
pub(super) async fn resolve_self_mls_roster_authority(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let mut member_request = req
        .parse_json::<MlsMemberRosterAuthorityReadRequestBody>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS roster request"))?;
    let token = member_request.cursor.take();
    validate_cursor(token.as_deref())?;
    member_request
        .validate()
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS member roster selector",))?;
    let (guard, device_id, session_id, authorization) = if let Ok(device) = depot.get_typed::<
        crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    >() {
        if device.operation != arkret_wire::ServiceOperationId::SelfMlsRosterAuthorityReadResolveV1
            || member_request.caller_actor_id != device.authority.actor_id.clone()
            || device.authority.governance_service_id != state.service_core_id()
            || member_request.effective_scope != device.metadata.effective_scope
        {
            return Err(not_found());
        }
        let guard = crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(
            state,
            device,
            coland_storage::AccountContentDeliveryInput {
                realms:member_request.effective_scope.realm_id().cloned().into_iter().collect(),
                mls_roster_reads: vec![member_request.clone()],
                ..Default::default()
            },
        ).await?;
        (Some(guard), Some(device.metadata.device_id.to_string()), None, Some(&device.metadata.authorization_event_id))
    } else {
        let session = aa.authenticated_session(state, req).await?;
        let caller = crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
        if member_request.caller_actor_id != caller
            || caller.as_account_id().map(|account| &account.station_id) != Some(&state.service_core_id())
        {
            return Err(not_found());
        }
        (None, session.human_device_id().cloned(), Some(session.token_hash.clone()), None)
    };
    let selection = serde_json::json!({"operation":"ak.self.mls.roster_authority.read.resolve.v1", "authorization":authorization, "selector":member_request});
    let (cursor, governor_cursor) = match member_request.caller_actor_id.as_account_id() {
        Some(account) => {
            RosterCursor::resolve(
                state,
                account,
                device_id,
                session_id,
                selection,
                token.as_deref(),
            )
            .await?
        }
        None => {
            RosterCursor::resolve(
                state,
                &member_request.caller_actor_id,
                device_id,
                session_id,
                selection,
                token.as_deref(),
            )
            .await?
        }
    };
    let mut page = if member_request.installation_nonce.is_some() {
        Box::pin(verified_installation_page(
            state,
            &member_request,
            governor_cursor.as_deref(),
        ))
        .await?
    } else {
        member_request.cursor = governor_cursor;
        member_page(state, &member_request).await?
    };
    cursor.issue(state, &mut page.roster.next_cursor).await?;
    guarded_json_ok(
        serde_json::to_value(page).map_err(|_| unavailable())?,
        guard,
    )
}

async fn member_page(
    state: &AppState,
    member_request: &MlsMemberRosterAuthorityReadRequestBody,
) -> Result<
    arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody,
    AppError,
> {
    let local = state.service_core_id();
    let (request, selected_governance) = match state
        .authority_commits()
        .mls_member_roster_selector(member_request, &local)
        .await
        .map_err(|error| internal_read_error(error, "mls_member_roster_selector"))?
    {
        coland_storage::MlsMemberRosterSelectorRead::NotFound => return Err(not_found()),
        coland_storage::MlsMemberRosterSelectorRead::RevisionUnavailable => {
            return Err(unavailable());
        }
        coland_storage::MlsMemberRosterSelectorRead::Authorized {
            request,
            governance_station_id,
        } => (request, governance_station_id),
    };
    let authorized = state
        .authority_commits()
        .mls_roster_authority_attestors(&request, &local, None)
        .await
        .map_err(|error| internal_read_error(error, "mls_roster_authority_attestors"))?;
    match authorized {
        Preflight::NotFound => return Err(not_found()),
        Preflight::RevisionUnavailable => return Err(unavailable()),
        Preflight::Authorized { .. } | Preflight::ForwardRequired => {}
    }
    if state
        .authority_commits()
        .sidecar_private_realm_id(&request.effective_scope)
        .await
        .map_err(|error| internal_read_error(error, "sidecar_private_realm_id"))?
        .is_some()
    {
        if selected_governance != local || !matches!(authorized, Preflight::Authorized { .. }) {
            return Err(not_found());
        }
        let page = governance_page(state, &request, None).await?;
        let resolution =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|_| unavailable())?;
        let current = state
            .authority_commits()
            .mls_member_roster_selector(member_request, &local)
            .await
            .map_err(|error| internal_read_error(error, "mls_member_roster_selector"))?;
        if !matches!(current,coland_storage::MlsMemberRosterSelectorRead::Authorized{request:ref selected,governance_station_id:ref station}
            if selected==&request && station==&local)
        {
            return Err(unavailable());
        }
        return project_member_page(page, &request, &local, &resolution, &[]);
    }
    let authority = state
        .authority_commits()
        .current_authority(request.effective_scope.realm_id().ok_or_else(not_found)?)
        .await
        .map_err(|error| internal_read_error(error, "current_authority"))?
        .ok_or_else(not_found)?;
    if authority.service_id != selected_governance {
        return Err(unavailable());
    }
    if authority.service_id == local {
        let page = governance_page(state, &request, None).await?;
        let resolution =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|_| unavailable())?;
        let recoveries = recovery_proofs(state, &page, &request, &authority.service_id).await?;
        recheck_self_cut(state, member_request, &request, &authority).await?;
        return project_member_page(
            page,
            &request,
            &authority.service_id,
            &resolution,
            &recoveries,
        );
    }
    if !matches!(authorized, Preflight::ForwardRequired) {
        return Err(unavailable());
    }
    crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        request.effective_scope.realm_id().ok_or_else(not_found)?,
        &authority.service_id,
    )
    .await
    .map_err(|_| unavailable())?;
    let body = arkret_canonical::canonical_json_bytes(&request).map_err(|_| unavailable())?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        authority.service_id.as_str(),
        arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
        &body,
        MAX_PEER_PAGE_BYTES,
    )
    .await
    .map_err(|reason| {
        tracing::warn!(%reason, "MLS roster page transport failed");
        unavailable()
    })?;
    match response.status {
        404 => return Err(not_found()),
        400 | 410 => return Err(governor_cursor_problem(response.status, &response.body)),
        503 => return Err(unavailable()),
        200 => {}
        _ => return Err(unavailable()),
    }
    let page: MlsRosterAuthorityReadResponseBody =
        serde_json::from_slice(&response.body).map_err(|_| unavailable())?;
    let resolution = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &authority.service_id,
        None,
    )
    .await
    .map_err(|_| unavailable())?;
    arkret_mls::roster_authority::verify_mls_roster_authority_manifest_signature(
        &page.manifest,
        &request,
        &authority.service_id,
        &page.manifest.authority_head_commit_event_ref,
        &resolution,
    )
    .map_err(|_| unavailable())?;
    page.validate_selection(&request)
        .map_err(|_| unavailable())?;
    if page.records.is_empty()
        || page.records.len() > 256
        || page.page_index >= page.selected_page_count()
        || page.has_more != (page.page_index + 1 < page.selected_page_count())
    {
        return Err(unavailable());
    }
    let recoveries = recovery_proofs(state, &page, &request, &authority.service_id).await?;
    recheck_self_cut(state, member_request, &request, &authority).await?;
    project_member_page(
        page,
        &request,
        &authority.service_id,
        &resolution,
        &recoveries,
    )
}

fn governor_cursor_problem(status: u16, body: &[u8]) -> AppError {
    let Ok(problem) = serde_json::from_slice::<arkret_wire::Problem>(body) else {
        return unavailable();
    };
    if problem.status != status {
        return unavailable();
    }
    match (status, ErrorCode::from_wire(problem.code())) {
        (400, Some(code @ ErrorCode::CursorIntegrityInvalid))
        | (410, Some(code @ ErrorCode::CursorExpired)) => AppError::from_rejection(
            code,
            "governance Station refused the MLS roster continuation",
        ),
        (400, Some(ErrorCode::ParamInvalid))
            if problem
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                == Some(ReasonCode::INVALID_CURSOR) =>
        {
            invalid_cursor()
        }
        _ => unavailable(),
    }
}

/// A private continuation is useful only after H has verified the exact
/// signed installation binding. The caller cannot supply a verification flag
/// or substitute a governor cursor or page hash.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationContinuation {
    full_manifest_digest: arkret_wire::Hash,
    page_index: u64,
    record_index: u64,
}

async fn verified_installation_page(
    state: &AppState,
    selector: &MlsMemberRosterAuthorityReadRequestBody,
    cursor: Option<&str>,
) -> Result<
    arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody,
    AppError,
> {
    let position: Option<InstallationContinuation> = cursor
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| invalid_cursor())?;
    let (peer, mut excerpt) = Box::pin(complete_member_pages(state, selector))
        .await
        .inspect_err(|_error| {
            #[cfg(feature = "conformance-harness")]
            tracing::warn!(
                stage = "installation_excerpt",
                code = _error.wire_code(),
                "MLS installation verification unavailable"
            );
        })?;
    let manifest = &excerpt[0]
        .roster
        .installation
        .as_ref()
        .ok_or_else(unavailable)?
        .manifest;
    let digest = &manifest.full_manifest_digest;
    let index = match position {
        None => 0,
        Some(position) => {
            let index = usize::try_from(position.page_index).map_err(|_| invalid_cursor())?;
            if position.full_manifest_digest != *digest
                || index == 0
                || excerpt
                    .get(index)
                    .and_then(|page| page.roster.installation.as_ref())
                    .and_then(|view| view.sources.first())
                    .map(|source| source.record_index)
                    != Some(position.record_index)
            {
                return Err(invalid_cursor());
            }
            index
        }
    };
    let mut exact_excerpt = excerpt.clone();
    for page in &mut exact_excerpt {
        page.roster.next_cursor = None;
    }
    let cache_key = arkret_canonical::canonical_sha256(&(selector, &peer, &exact_excerpt))
        .map_err(|_| unavailable())?;
    let previously_verified = {
        let mut cache = state.verified_roster_installations.lock();
        cache.retain(|_, verified_at| verified_at.elapsed() < std::time::Duration::from_secs(120));
        cache.contains_key(&cache_key)
    };
    if !previously_verified {
        let mut full_selector = selector.clone();
        full_selector.installation_nonce = None;
        full_selector.full_manifest_digest = Some(digest.clone());
        let (full_peer, full) = Box::pin(complete_member_pages(state, &full_selector))
            .await
            .inspect_err(|_error| {
                #[cfg(feature = "conformance-harness")]
                tracing::warn!(
                    stage = "installation_frozen_full",
                    code = _error.wire_code(),
                    "MLS installation verification unavailable"
                );
            })?;
        if peer.genesis_event_ref != full_peer.genesis_event_ref {
            return Err(unavailable());
        }
        // Prefer the exact native projection when this Station retained all
        // accepted public state and allocation evidence. Otherwise replay the
        // complete independent RFC history before accepting the excerpt.
        let mut verified = state
            .authority_commits()
            .verify_roster_projection(&peer, &full, &excerpt, None)
            .await
            .map_err(|error| internal_read_error(error, "verify_native_roster_projection"))?;
        if !verified && full[0].roster.manifest.governance_station_id != state.service_core_id() {
            if let Some(projection) = installation_replay::replay_history(state, &peer, &full)
                .await
                .inspect_err(|_error| {
                    #[cfg(feature = "conformance-harness")]
                    tracing::warn!(
                        stage = "installation_public_replay",
                        code = _error.wire_code(),
                        "MLS installation verification unavailable"
                    );
                })?
            {
                verified = state
                    .authority_commits()
                    .verify_roster_projection(&peer, &full, &excerpt, Some(projection))
                    .await
                    .map_err(|error| {
                        internal_read_error(error, "verify_replayed_roster_projection")
                    })?;
            }
        }
        if !verified {
            #[cfg(feature = "conformance-harness")]
            tracing::warn!(
                stage = "installation_projection",
                "MLS installation verification unavailable"
            );
            return Err(unavailable());
        }
    }
    let authority = state
        .authority_commits()
        .current_authority(
            selector
                .effective_scope
                .as_realm_scope()
                .ok_or_else(not_found)?,
        )
        .await
        .map_err(|error| internal_read_error(error, "current_authority"))?
        .ok_or_else(not_found)?;
    if authority.generation != manifest.governance_generation
        || authority.service_id != excerpt[0].roster.manifest.governance_station_id
    {
        return Err(unavailable());
    }
    recheck_self_cut(state, selector, &peer, &authority).await?;
    if !previously_verified {
        let mut cache = state.verified_roster_installations.lock();
        if cache.len() >= 256 {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(cache_key, std::time::Instant::now());
    }
    let next = if let Some(page) = excerpt.get(index + 1) {
        let source = page
            .roster
            .installation
            .as_ref()
            .and_then(|view| view.sources.first())
            .ok_or_else(unavailable)?;
        Some(
            serde_json::to_string(&InstallationContinuation {
                full_manifest_digest: digest.clone(),
                page_index: page.roster.page_index,
                record_index: source.record_index,
            })
            .map_err(|_| unavailable())?,
        )
    } else {
        None
    };
    let mut page = excerpt.swap_remove(index);
    page.roster.next_cursor = next;
    Ok(page)
}

async fn complete_member_pages(
    state: &AppState,
    selector: &MlsMemberRosterAuthorityReadRequestBody,
) -> Result<
    (
        MlsRosterAuthorityReadRequestBody,
        Vec<arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody>,
    ),
    AppError,
> {
    let mut request = selector.clone();
    let mut pages = Vec::new();
    loop {
        let page = member_page(state, &request).await?;
        if page.roster.page_index!=pages.len() as u64 || pages.first().is_some_and(|p:&arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody|
            p.roster.manifest.signature!=page.roster.manifest.signature) {return Err(unavailable())}
        request.cursor = page.roster.next_cursor.clone();
        pages.push(page);
        if request.cursor.is_none() {
            break;
        }
    }
    let verified =
        arkret_mls::roster_authority::verify_mls_member_roster_authority_pages(&pages, selector)
            .map_err(|_| unavailable())?;
    Ok((verified, pages))
}

/// Resolve the original signers on the current public tree when the receipt
/// issuer holds a replica instead of the governor's transactional leaf index.
pub(super) async fn reservation_roster(
    state: &AppState,
    reservation: &arkret_wire::MlsJoinReservation,
) -> Result<Option<coland_storage::JoinReservationRoster>, AppError> {
    use arkret_models_crypto::MlsEndpointIdentity;
    use arkret_wire::EndpointId;
    let authority = state
        .authority_commits()
        .current_authority(&reservation.realm_id)
        .await
        .map_err(|error| internal_read_error(error, "current_authority"))?
        .ok_or_else(unavailable)?;
    if authority.generation != reservation.governance_generation {
        return Err(unavailable());
    }
    if authority.service_id == state.service_core_id() {
        return Ok(None);
    }
    let cut = state
        .mls_groups()
        .held_current_value(&reservation.effective_scope)
        .await
        .map_err(|error| internal_read_error(error, "current_authority"))?
        .ok_or_else(unavailable)?;
    if cut.current_mls_commit_event_ref != reservation.base_group_state_ref
        || cut.epoch != reservation.previous_epoch
    {
        return Err(unavailable());
    }
    let selector = MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: reservation.effective_scope.clone(),
        target_commit_event_ref: cut.current_mls_commit_event_ref.clone(),
        target_epoch: cut.epoch,
        caller_actor_id: reservation.committer.actor_id.clone(),
        cursor: None,
    };
    let (peer, pages) = complete_member_pages(state, &selector).await?;
    let manifest = &pages[0].roster.manifest;
    if manifest.governance_station_id != authority.service_id
        || peer.genesis_event_ref != cut.genesis_event_ref
    {
        return Err(unavailable());
    }
    let stored = state
        .authority_commits()
        .committed_event(&cut.current_mls_commit_event_ref)
        .await
        .map_err(|error| internal_read_error(error, "committed_event"))?
        .ok_or_else(unavailable)?;
    let original = arkret_wire::CommittedEventFullView {
        event: stored.event,
        commit: stored.commit,
    };
    let head_request =
        arkret_mls::roster_authority::mls_roster_head_material_request(&peer, &original)
            .map_err(|_| unavailable())?;
    let genesis_request =
        arkret_mls::roster_authority::mls_roster_genesis_material_request(&peer, manifest);
    let genesis = super::read_member_group_state_material(state, &genesis_request).await?;
    let head = if head_request == genesis_request {
        None
    } else {
        Some(super::read_member_group_state_material(state, &head_request).await?)
    };
    let mut recoveries = std::collections::BTreeMap::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
        if let arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Recovery {
            commit_event,
            ..
        } = record
        {
            let request =
                arkret_mls::roster_authority::mls_roster_recovery_material_request(record, &peer)
                    .map_err(|_| unavailable())?;
            recoveries.insert(
                commit_event.event_id.clone(),
                super::read_member_group_state_material(state, &request).await?,
            );
        }
    }
    let bindings = arkret_mls::roster_authority::verify_mls_current_roster_bindings(
        &selector,
        &pages,
        &cut,
        &original,
        head.as_ref().unwrap_or(&genesis),
        &genesis,
        &recoveries,
    )
    .map_err(|reason| {
        tracing::warn!(%reason, "reservation roster verification failed");
        unavailable()
    })?;
    for holder in [&reservation.committer, &reservation.successor] {
        let matches = bindings.iter().any(|binding| {
            binding.actor_id == holder.actor_id
                && match (&binding.endpoint, &holder.endpoint) {
                    (
                        MlsEndpointIdentity::HumanDevice {
                            principal_id,
                            device_id,
                        },
                        EndpointId::Device {
                            device_id: selected,
                        },
                    ) => {
                        device_id == selected
                            && binding.device_authorize_event_id.as_ref()
                                == Some(&holder.authorization_event_ref)
                            && holder
                                .verification_method
                                .binds_device(principal_id, device_id)
                    }
                    (
                        MlsEndpointIdentity::AgentRuntime {
                            verification_method,
                            agent_key_authorize_event_id,
                            ..
                        },
                        EndpointId::AgentRuntime {
                            verification_method: selected,
                        },
                    ) => {
                        verification_method == selected
                            && selected == &holder.verification_method
                            && agent_key_authorize_event_id == &holder.authorization_event_ref
                    }
                    _ => false,
                }
        });
        if !matches {
            return Err(
                AppError::conflict("reservation signer has no authorized occupied leaf")
                    .with_wire_code("failed_precondition"),
            );
        }
    }
    Ok(Some(coland_storage::JoinReservationRoster {
        cut,
        manifest: manifest.clone(),
        signing_key: pages[0].manifest_signing_key.clone(),
    }))
}

/// H uses the target's signed allocation authority and its ordinary member
/// read gate. A snapshot of today's active tree cannot prove a first creation.
pub(super) async fn leaf_creation_history(
    state: &AppState,
    grant: &arkret_wire::MlsLeafAllocation,
) -> Result<Option<coland_storage::VerifiedLeafCreationHistory>, AppError> {
    use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
    let cut = state
        .mls_groups()
        .held_current_value(&grant.effective_scope)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    if cut.genesis_event_ref != grant.genesis_event_ref {
        return Err(unavailable());
    }
    if cut.epoch == 0 {
        return Ok(None);
    }
    let selector = MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: grant.effective_scope.clone(),
        target_commit_event_ref: cut.current_mls_commit_event_ref.clone(),
        target_epoch: cut.epoch,
        caller_actor_id: grant.target.actor_id.clone(),
        cursor: None,
    };
    let (verified, pages) = complete_member_pages(state, &selector).await?;
    if verified.genesis_event_ref != cut.genesis_event_ref {
        return Err(unavailable());
    }
    let mut creations = Vec::new();
    for record in pages.into_iter().flat_map(|page| page.roster.records) {
        let (actor, endpoint, auth, at, reference) = match record {
            MlsRosterRecord::Genesis { .. } => continue,
            MlsRosterRecord::Add {
                claim_attestation: p,
                commit_stream_position,
                commit_event_ref,
                consumed_proposal_ordinal,
                ..
            } => (
                p.actor_id,
                p.endpoint,
                p.authorization_event_ref,
                commit_stream_position,
                arkret_wire::MlsReplacedLeaf {
                    commit_event_ref,
                    consumed_proposal_ordinal: Some(consumed_proposal_ordinal),
                },
            ),
            MlsRosterRecord::Recovery {
                covering_commit,
                recovery_source,
                commit_event,
                ..
            } => {
                let p = recovery_source.attestation.replacement;
                (
                    p.actor_id,
                    p.endpoint,
                    p.authorization_event_ref,
                    covering_commit.stream_position,
                    arkret_wire::MlsReplacedLeaf {
                        commit_event_ref: commit_event.event_id,
                        consumed_proposal_ordinal: None,
                    },
                )
            }
        };
        if actor == grant.target.actor_id
            && endpoint == grant.target.endpoint
            && auth == grant.target.authorization_event_ref
        {
            creations.push((at, reference));
        }
    }
    Ok(Some(coland_storage::VerifiedLeafCreationHistory {
        cut,
        creations,
    }))
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(
    operation_id = "ak.peer.mls.roster_authority.read.resolve",
    request_body = serde_json::Value,
    tags("governance")
))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.mls.roster_authority.read.resolve.v1"))]
pub(super) async fn resolve_peer_mls_roster_authority(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let request = req
        .parse_json::<MlsRosterAuthorityReadRequestBody>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS roster request"))?;
    validate_cursor(request.cursor.as_deref())?;
    request
        .validate()
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid MLS roster selector"))?;
    if crate::routing::actor_delivery_station(state, &request.caller_actor_id).await?
        != peer.source_service_id
    {
        return Err(not_found());
    }
    let page = governance_page(state, &request, Some(&peer.source_service_id)).await?;
    recovery_proofs(state, &page, &request, &state.service_core_id()).await?;
    json_page(page)
}

#[cfg(test)]
mod cursor_tests {
    use super::*;

    #[tokio::test]
    async fn roster_cursor_keeps_the_governor_position_private_and_binds_the_holder() {
        let state = AppState::new(
            crate::config::AppConfig {
                development_mode: true,
                ..crate::config::AppConfig::test_default()
            },
            coland_storage_postgres::Db { pool: None },
        );
        let caller = arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:roster-holder.example".to_owned()).unwrap(),
            state.service_core_id(),
        );
        let query =
            || serde_json::json!({"operation": "ak.self.mls.roster_authority.read.resolve.v1"});
        let device = Some("ak:device:01964137-0000-7000-8000-0000000000a1".to_owned());
        let (page, marker) =
            RosterCursor::resolve(&state, &caller, device.clone(), None, query(), None)
                .await
                .unwrap();
        assert!(marker.is_none());
        let original = "retained governor continuation".to_owned();
        let mut next = Some(original.clone());
        page.issue(&state, &mut next).await.unwrap();
        let wire = next.as_deref().unwrap();
        arkret_server::CursorAuthority::decode_stream(wire).unwrap();
        let (_, marker) = RosterCursor::resolve(&state, &caller, device, None, query(), Some(wire))
            .await
            .unwrap();
        assert_eq!(marker, Some(original));
        let refusal = RosterCursor::resolve(&state, &caller, None, None, query(), Some(wire))
            .await
            .err()
            .unwrap();
        assert_eq!(refusal.code, ErrorCode::CursorIntegrityInvalid);
    }
}

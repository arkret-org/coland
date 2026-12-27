use super::*;

// ── Session validation pipeline ─────────────────────────────────────────────

/// Standard "extract authenticated session or render 401" wrapper used by
/// nearly every protected handler. Returns `None` after rendering an error.
pub async fn auth_or_render(
    state: &AppState,
    req: &Request,
    res: &mut Response,
) -> Option<SessionRecord> {
    match authenticated_session(state, req).await {
        Ok(session) => Some(session),
        Err((status, code, message)) => {
            render_error(res, status, code, message);
            None
        }
    }
}

/// Look up the bearer-bound session and validate every gate. Development
/// sessions are resolved from coland's local session store. Production clients
/// present `ak.session.grant` with DPoP; unknown local bearer credentials fail
/// closed instead of being sent through a second authentication model.
pub async fn authenticated_session(
    state: &AppState,
    req: &Request,
) -> Result<SessionRecord, (StatusCode, &'static str, &'static str)> {
    if req
        .uri()
        .query()
        .is_some_and(arkret_wire::contains_query_auth_material)
    {
        // Spec: A.3 — auth material MUST NOT appear in query strings.
        // We log a truncated preview of the offending token so on-call
        // can correlate without persisting the full bearer in tracing
        // backends. The preview is at most 8 chars of the matched
        // `<param>=<token>` value; we never log the full token.
        tracing::warn!("auth material in query strings rejected");
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "auth material in query strings is not allowed",
        ));
    }
    // §3.3 inbound credential discriminator. A grant is request-scoped and
    // uses the RFC 9449 DPoP authorization scheme; a development login uses a
    // local Bearer SessionRecord. The two schemes are never interchangeable.
    if let Some(token) = dpop_token(req) {
        // The presented credential is request-scoped: it is validated and used
        // for this request, never persisted as a local bearer. Writes and
        // sensitive reads bypass the introspection cache so revocation is
        // observed before admitting a high-risk operation.
        let mut session = super::super::auth_grant_dpop::grant_dpop_session(
            state,
            req,
            token,
            request_requires_fresh_introspection(req),
        )
        .await?;
        // A persisted or introspected Agent holder may never fall through to
        // the Human device path when its internal session marker is missing.
        classify_agent_session(&session)?;
        if is_recovery_session_grant(&session) {
            enforce_recovery_session_grant_operation(state, req, &session).await?;
        } else {
            enforce_session_device_revocation_gate(state, &session).await?;
        }
        enforce_agent_session_operation(req, &session)?;
        bind_session_account(state, &mut session).await?;
        crate::routing::session_budget::reader(&session).bind();
        return Ok(session);
    }
    if recovery_http_operation_requires_session_grant(req.method().as_str(), req.uri().path()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "recovery policy and recovery session operations require a SessionGrant with matching DPoP",
        ));
    }
    let token = bearer_token(req).ok_or((
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "missing or unsupported authorization scheme",
    ))?;
    if req.headers().contains_key("dpop") {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "DPoP-bound session grant requires the DPoP authorization scheme",
        ));
    }
    if bearer_looks_like_session_grant(token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session grant requires DPoP proof",
        ));
    }
    let token_hash = session_credential_hash(token, state.service_id());
    let session = state.sessions().session(&token_hash).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "session store unavailable",
        )
    })?;
    let Some(mut session) = session else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "invalid bearer token",
        ));
    };
    if session.audience != *state.service_id() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session audience does not match this service",
        ));
    }
    if let Some(error) = account_existing_session_error(state, &session.actor) {
        return Err(error);
    }
    if session.revoked_at.is_some() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session revoked",
        ));
    }
    // Device lifecycle is decided only by the PCR same-cut status fold in
    // `enforce_session_device_revocation_gate`, never by the device mirror.
    classify_agent_session(&session)?;
    if session.expires_at <= now() {
        return Err((StatusCode::UNAUTHORIZED, "auth_expired", "session expired"));
    }
    enforce_session_device_revocation_gate(state, &session).await?;
    enforce_agent_session_operation(req, &session)?;
    bind_session_account(state, &mut session).await?;
    Ok(session)
}

async fn bind_session_account(
    state: &AppState,
    session: &mut SessionRecord,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    super::super::session_actor::bind_authenticated_session_account(state, session)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "authenticated session Account binding rejected");
            (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "session does not bind an Account at this Station",
            )
        })
}

/// Validate the grant's current holder gates after the socket-specific proof
/// verifier has bound its nonce, origin, target and holder key. No local
/// bearer session or HTTP DPoP replay entry is created by this read.
pub(crate) async fn websocket_session(
    state: &AppState,
    grant_secret: &str,
) -> Result<SessionRecord, (StatusCode, &'static str, &'static str)> {
    let (grant, issuer_clock) =
        super::super::auth_grant_dpop::introspect_with_clock(state, grant_secret, true).await?;
    if grant.audience_id.as_str() != state.service_id() || grant.expires_at <= now() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "socket grant is not current for this Station",
        ));
    }
    let endpoint = super::super::auth_grant_dpop::grant_session_binding(&grant)?;
    let mut session = super::super::auth_grant_dpop::session_from_verified_grant(
        state,
        grant_secret,
        grant,
        endpoint,
    );
    session.issuer_clock = issuer_clock;
    if is_recovery_session_grant(&session) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "recovery grants do not authorize realtime channels",
        ));
    }
    classify_agent_session(&session)?;
    enforce_session_device_revocation_gate(state, &session).await?;
    bind_session_account(state, &mut session).await?;
    Ok(session)
}

/// Recheck an established HTTP stream without replaying its consumed DPoP proof.
/// The original credential bounds the stream; a later lookup cannot replace its
/// account, holder, scope or expiry with a different authorization.
pub(crate) async fn revalidate_stream_session(
    state: &AppState,
    original: &SessionRecord,
    grant_secret: Option<&str>,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    revalidate_session(state, original, grant_secret, false).await
}

pub(crate) async fn revalidate_current_read_session(
    state: &AppState,
    original: &SessionRecord,
    grant_secret: Option<&str>,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    revalidate_session(state, original, grant_secret, true).await
}

async fn revalidate_session(
    state: &AppState,
    original: &SessionRecord,
    grant_secret: Option<&str>,
    force_fresh: bool,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    let rejected = (
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "stream session authorization is no longer current",
    );
    if original.expires_at <= now() || original.revoked_at.is_some() {
        return Err(rejected);
    }
    let mut current = if let Some(context) = original.session_grant.as_ref() {
        let grant_secret = grant_secret.ok_or(rejected)?;
        let (grant, issuer_clock) =
            super::super::auth_grant_dpop::introspect_with_clock(state, grant_secret, force_fresh)
                .await?;
        if grant.metadata != context.metadata
            || grant.audience_id.as_str() != original.audience
            || grant.expires_at != original.expires_at
            || Some(grant.session_public_key.as_str()) != original.session_public_key.as_deref()
        {
            return Err(rejected);
        }
        let endpoint = super::super::auth_grant_dpop::grant_session_binding(&grant)?;
        let mut current = super::super::auth_grant_dpop::session_from_verified_grant(
            state,
            grant_secret,
            grant,
            endpoint,
        );
        current.issuer_clock = issuer_clock;
        current
    } else {
        state
            .sessions()
            .session(&original.token_hash)
            .await
            .map_err(|_| rejected)?
            .ok_or(rejected)?
    };
    if current.actor != original.actor
        || current.endpoint != original.endpoint
        || current.audience != original.audience
        || current.audience != *state.service_id()
        || current.revoked_at.is_some()
        || current.expires_at <= now()
    {
        return Err(rejected);
    }
    let original_is_agent = classify_agent_session(original)?;
    let current_is_agent = classify_agent_session(&current)?;
    if original_is_agent != current_is_agent {
        return Err(rejected);
    }
    enforce_session_device_revocation_gate(state, &current).await?;
    bind_session_account(state, &mut current).await?;
    if current.account_pk != original.account_pk {
        return Err(rejected);
    }
    if let (Some(previous), Some(fresh)) = (&original.issuer_clock, &current.issuer_clock) {
        previous.refresh(fresh);
    }
    Ok(())
}

fn is_recovery_session_grant(session: &SessionRecord) -> bool {
    session.session_grant.as_ref().is_some_and(|grant| {
        grant.credential_class
            == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
    })
}

async fn enforce_recovery_session_grant_operation(
    state: &AppState,
    req: &Request,
    session: &SessionRecord,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if state.local_account_lifecycle_state(&session.actor) == "erasure_pending" {
        return Err((
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::ACCOUNT_ERASED,
            "account erasure is terminal for recovery candidates",
        ));
    }
    let grant = session.session_grant.as_ref().ok_or((
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "recovery session authorization is missing grant context",
    ))?;
    let arkret_models_identity::SessionGrantHolderBinding::RecoveryCandidateDevice { device_id } =
        &grant.holder_binding
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "recovery session grant has the wrong holder binding",
        ));
    };
    if device_id.as_str() != session.require_human_device_id() || grant.device_binding.is_some() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "recovery session grant candidate-device binding is inconsistent",
        ));
    }
    let method = req.method().as_str();
    let path = req.uri().path();
    let operation = recovery_operation_for_request(method, path).ok_or((
        StatusCode::FORBIDDEN,
        "capability_denied",
        "recovery session grant is not authorized for this operation",
    ))?;
    if !grant.scopes.iter().any(|scope| scope == operation) {
        return Err((
            StatusCode::FORBIDDEN,
            "capability_denied",
            "recovery session grant scope omits this operation",
        ));
    }
    let authority = state
        .principal_directory()
        .principal_resolution_by_account_id(&grant.account_id)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "PCR authority unavailable",
            )
        })?;
    if authority.as_ref().is_none_or(|record| {
        Some(&record.pcr_realm_id) != grant.principal_control_realm_id.as_ref()
    }) {
        return Err((
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::RECOVERY_EVIDENCE_UNBOUND,
            "recovery grant does not bind the Account PCR",
        ));
    }
    let pre_proof = matches!(
        operation,
        arkret_wire::ServiceOperationId::SELF_RECOVERY_POLICY_RESOURCE_GET_V1
            | arkret_wire::ServiceOperationId::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1
            | arkret_wire::ServiceOperationId::SELF_RECOVERY_SESSION_RESOURCE_GET_V1
            | arkret_wire::ServiceOperationId::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1
    );
    if pre_proof {
        return Ok(());
    }
    let recovery = state
        .recovery_sessions()
        .session_for_grant(&grant.grant_ref())
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "recovery session authorization state is unavailable",
            )
        })?
        .ok_or((
            StatusCode::FORBIDDEN,
            "capability_denied",
            "recovery proof has not been verified",
        ))?;
    // A lost create response can be read back only through the original
    // grant. submit_recovery_unit checks exact canonical bytes before replay.
    let completed_replay = recovery.state == coland_storage::RecoverySessionLifecycle::Completed
        && operation
            == arkret_wire::ServiceOperationId::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1;
    if (!completed_replay && recovery.state != coland_storage::RecoverySessionLifecycle::Verified)
        || recovery.expires_at <= now()
        || recovery.principal_id.as_str() != session.actor
        || recovery.station_id.as_str() != session.audience
        || recovery.requesting_device_id.as_str() != session.require_human_device_id()
        || recovery.session_grant_ref != grant.grant_ref()
        || recovery.session_grant_cnf_jkt != grant.cnf_jkt
    {
        return Err((
            StatusCode::FORBIDDEN,
            "capability_denied",
            "verified recovery session does not match the presented grant",
        ));
    }
    crate::routing::identity::recovery::validate_frozen_session_policy(state, &recovery, None)
        .await
        .map_err(|_| {
            (
                StatusCode::FORBIDDEN,
                "capability_denied",
                "recovery policy authority expired or revoked",
            )
        })?;
    Ok(())
}

fn path_template_matches(template: &str, actual: &str) -> bool {
    let template = template.trim_matches('/').split('/').collect::<Vec<_>>();
    let actual = actual.trim_matches('/').split('/').collect::<Vec<_>>();
    template.len() == actual.len()
        && template.iter().zip(actual).all(|(expected, observed)| {
            (expected.starts_with('{') && expected.ends_with('}')) || *expected == observed
        })
}

fn recovery_http_operation_requires_session_grant(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", "/_arkret/self/recovery-policy") | ("POST", "/_arkret/self/recovery-sessions")
    ) || (method == "GET"
        && path_template_matches(
            "/_arkret/self/recovery-sessions/{recovery_session_id}",
            path,
        ))
        || (method == "POST"
            && path_template_matches(
                "/_arkret/self/recovery-sessions/{recovery_session_id}/proofs",
                path,
            ))
}

fn recovery_operation_for_request(method: &str, path: &str) -> Option<&'static str> {
    use arkret_wire::ServiceOperationId;
    match (method, path) {
        ("GET", "/_arkret/self/recovery-policy") => {
            Some(ServiceOperationId::SELF_RECOVERY_POLICY_RESOURCE_GET_V1)
        }
        ("POST", "/_arkret/self/recovery-sessions") => {
            Some(ServiceOperationId::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1)
        }
        ("POST", "/_arkret/self/streams/scan") => {
            Some(ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1)
        }
        ("GET", "/_arkret/self/keys/backups") => {
            Some(ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1)
        }
        ("POST", "/_arkret/self/keys/lookup") => Some(ServiceOperationId::SELF_KEYS_READ_LOOKUP_V1),
        ("POST", "/_arkret/self/security-transactions") => {
            Some(ServiceOperationId::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1)
        }
        _ if method == "GET"
            && path_template_matches(
                "/_arkret/self/recovery-sessions/{recovery_session_id}",
                path,
            ) =>
        {
            Some(ServiceOperationId::SELF_RECOVERY_SESSION_RESOURCE_GET_V1)
        }
        _ if method == "POST"
            && path_template_matches(
                "/_arkret/self/recovery-sessions/{recovery_session_id}/proofs",
                path,
            ) =>
        {
            Some(ServiceOperationId::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1)
        }
        _ if method == "POST"
            && path_template_matches("/_arkret/self/keys/backups/{backup_id}/unlock", path) =>
        {
            Some(ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1)
        }
        _ if method == "GET"
            && path_template_matches(
                "/_arkret/self/security-transactions/{transaction_id}",
                path,
            ) =>
        {
            Some(ServiceOperationId::SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1)
        }
        _ => None,
    }
}

/// Agent sessions have no DeviceId. Only handlers that authorize the typed
/// Agent holder and its current key may receive one.
/// Each admitted endpoint maps to the exact operation its grant must cover:
/// recipient and sender queues, actor-private Events, and Agent-aware
/// KeyPackage claim, read, upload, revoke and consume handlers.
fn agent_recipient_operation(method: &str, path: &str) -> Option<&'static str> {
    use arkret_wire::ServiceOperationId;
    // The retired GET on /subscribe must never become a resource GET.
    if method == "GET" && path == "/_arkret/self/committed-events/subscribe" {
        return None;
    }
    if let Some(
        operation @ (ServiceOperationId::SelfAgentResourceGetV1
        | ServiceOperationId::SelfAccountStreamSubscribeV1
        | ServiceOperationId::SelfCommittedEventResourceGetV1
        | ServiceOperationId::SelfCommittedEventStreamSubscribeV1
        | ServiceOperationId::SelfMlsContentRecoveryResourceGetV1
        | ServiceOperationId::SelfMlsRecoveryScopeCommandReconcileV1
        | ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1
        | ServiceOperationId::SelfKeysBackupReadListV1
        | ServiceOperationId::SelfKeysBackupResourceReplaceV1
        | ServiceOperationId::SelfBlobResourceGetV1
        | ServiceOperationId::SelfBlobResourceHeadV1),
    ) = ServiceOperationId::from_http_request(method, path)
    {
        return Some(operation.as_str());
    }
    match (method, path) {
        ("POST", "/_arkret/self/contacts/prestate/resolve") => {
            Some(ServiceOperationId::SelfContactPrestateReadResolveV1.as_str())
        }
        ("GET", "/_arkret/self/contacts") => Some(ServiceOperationId::SELF_CONTACT_READ_LIST_V1),
        ("POST", "/_arkret/self/contacts/request") => {
            Some(ServiceOperationId::SELF_CONTACT_COMMAND_REQUEST_V1)
        }
        ("POST", "/_arkret/self/contacts/respond") => {
            Some(ServiceOperationId::SELF_CONTACT_COMMAND_RESPOND_V1)
        }
        ("POST", "/_arkret/self/direct-conversations/resolve") => {
            Some(ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1)
        }
        ("POST", "/_arkret/self/signer-keys/resolve") => {
            Some(ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1)
        }

        ("POST", "/_arkret/self/streams/scan") => {
            Some(ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1)
        }
        ("POST", "/_arkret/self/current-state/exact") => {
            Some(ServiceOperationId::SELF_CURRENT_STATE_READ_EXACT_V1)
        }
        ("POST", "/_arkret/self/events") => Some(ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1),

        ("POST", "/_arkret/self/signals") => Some(ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1),
        ("GET", "/_arkret/self/device-messages") => {
            Some(ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1)
        }
        ("POST", "/_arkret/self/device-messages/ack") => {
            Some(ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1)
        }
        ("POST", path)
            if path_template_matches("/_arkret/self/realm-state-snapshots/head/resolve", path) =>
        {
            Some(ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1)
        }
        ("GET", path) if path_template_matches("/_arkret/self/realms/{realm_id}/streams", path) => {
            Some(ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1)
        }
        ("GET", path)
            if path_template_matches("/_arkret/self/realm-state-snapshots/{snapshot_id}", path) =>
        {
            Some(ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1)
        }
        ("POST", "/_arkret/self/mls/group-state-material/resolve") => {
            Some(ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1)
        }
        ("POST", "/_arkret/self/mls/roster-authority/resolve") => {
            Some(ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1)
        }
        ("POST", "/_arkret/self/mls/first-leaves/reconcile") => {
            Some(ServiceOperationId::SELF_MLS_FIRST_LEAF_COMMAND_RECONCILE_V1)
        }
        ("POST", "/_arkret/self/mls/removal-targets/resolve") => {
            Some(ServiceOperationId::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1)
        }
        ("POST", "/_arkret/self/device-messages") => {
            Some(ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1)
        }
        ("POST", "/_arkret/self/actor-private-events") => {
            Some(ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1)
        }
        ("POST", "/_arkret/self/keys/keypackages/upload") => {
            Some(ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1)
        }
        ("POST", "/_arkret/self/keys/keypackages/revoke") => {
            Some(ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1)
        }
        ("POST", "/_arkret/self/keys/keypackages/claim") => {
            Some(ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1)
        }
        ("POST", "/_arkret/self/keys/keypackage-claims/resolve") => {
            Some(ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1)
        }
        ("POST", "/_arkret/self/keys/keypackages/consume") => {
            Some(ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1)
        }
        _ => None,
    }
}

/// Classify the typed holder and internal marker together. Any disagreement
/// is invalid, including an Agent marker without a durable grant.
fn classify_agent_marker(
    marker_present: bool,
    holder_is_agent: Option<bool>,
) -> Result<bool, (StatusCode, &'static str, &'static str)> {
    match (marker_present, holder_is_agent) {
        (true, Some(true)) => Ok(true),
        (false, None | Some(false)) => Ok(false),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session Agent marker disagrees with its typed holder binding",
        )),
    }
}

fn classify_agent_session(
    session: &SessionRecord,
) -> Result<bool, (StatusCode, &'static str, &'static str)> {
    classify_agent_marker(
        session.agent_session().is_some(),
        session.session_grant.as_ref().map(|grant| {
            matches!(
                &grant.holder_binding,
                arkret_models_identity::SessionGrantHolderBinding::AgentRuntime { .. }
            )
        }),
    )
}

fn enforce_agent_session_operation(
    req: &Request,
    session: &SessionRecord,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if !classify_agent_session(session)? {
        return Ok(());
    }
    require_agent_operation_scope(
        req.method().as_str(),
        req.uri().path(),
        session
            .session_grant
            .as_ref()
            .map(|grant| grant.scopes.as_slice()),
    )
}

// The endpoint operation ceiling stays independent of content action/resource
// ceilings. Classifying the typed Agent holder remains the caller's first gate.
fn require_agent_operation_scope(
    method: &str,
    path: &str,
    scopes: Option<&[String]>,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    let Some(operation) = agent_recipient_operation(method, path) else {
        return Err((
            StatusCode::FORBIDDEN,
            "capability_denied",
            "Agent operation requires a migrated endpoint authorization",
        ));
    };
    if !scopes.is_some_and(|scopes| scopes.iter().any(|scope| scope == operation)) {
        return Err((
            StatusCode::FORBIDDEN,
            "capability_denied",
            "Agent grant does not authorize this operation",
        ));
    }
    Ok(())
}

async fn enforce_session_device_revocation_gate(
    state: &AppState,
    session: &SessionRecord,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if classify_agent_session(session)? {
        return enforce_agent_session_authority(state, session).await;
    }
    let current = super::super::device_generation::active_device_revocation_gate_selector(
        state,
        &session.actor,
        session.require_human_device_id(),
    )
    .await;
    let current = match current {
        Ok(current) => current,
        #[cfg(any(test, feature = "conformance-harness"))]
        Err(error)
            if state.config().development_harness_enabled() && session.session_grant.is_none() =>
        {
            // Only an unbound bootstrap placeholder receives the local dev-login
            // exception. A previously authorized instance cannot become a
            // placeholder again after revocation or while its mirror rebuilds.
            let persisted_binding = state
                .persistence()
                .session_device_authorization(&session.token_hash)
                .await
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "session authorization binding unavailable",
                    )
                })?;
            let device = state
                .identities()
                .find_device(coland_services::identity::FindDeviceQuery {
                    actor_id: session.actor.clone(),
                    device_id: session.require_human_device_id().clone(),
                })
                .await
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "device authorization unavailable",
                    )
                })?;
            if persisted_binding.is_none()
                && device.is_some_and(|device| {
                    device.revoked_at.is_none()
                        && device.verification_state == "unverified"
                        && !device
                            .payload
                            .as_object()
                            .is_some_and(|p| p.contains_key("device_authorize_event_id"))
                })
            {
                return Ok(());
            }
            return Err(session_device_selector_error(&error));
        }
        Err(error) => return Err(session_device_selector_error(&error)),
    };
    let account = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(session.actor.clone()).map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "session principal is invalid",
            )
        })?,
        state.service_core_id(),
    );
    let device_id =
        arkret_wire::DeviceId::new(session.require_human_device_id().clone()).map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "session device is invalid",
            )
        })?;
    let admission = state
        .device_credentials()
        .pcr_device_admission(&account, &device_id, now())
        .await
        .map_err(|error| {
            tracing::warn!(%error, "PCR device status unavailable at session admission");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "PCR device status is unavailable",
            )
        })?;
    if admission != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "device is not active at the PCR cut",
        ));
    }
    let selector = if let Some(grant) = session.session_grant.as_ref() {
        let binding = grant.device_binding.as_ref().ok_or((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "human session grant omitted its exact device binding",
        ))?;
        if binding.device_id.as_str() != session.require_human_device_id() {
            return Err((
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "session grant device binding does not match the session",
            ));
        }
        let generation =
            super::super::device_generation::current_device_generation(state, &session.actor)
                .await
                .map_err(|error| session_device_selector_error(&error))?
                .ok_or((
                    StatusCode::UNAUTHORIZED,
                    "auth_expired",
                    "session device generation is unavailable",
                ))?;
        if current.authorization_ref.event_id != binding.authorization_event_id
            || generation.current_ref != binding.device_generation
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                "auth_expired",
                "session grant device binding is no longer current",
            ));
        }
        current.clone()
    } else {
        state
            .persistence()
            .session_device_authorization(&session.token_hash)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "session authorization binding unavailable",
                )
            })?
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "auth_expired",
                "session has no immutable device authorization binding",
            ))?
    };
    if selector != current {
        return Err((
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session device generation is no longer current",
        ));
    }
    let status = state
        .device_credentials()
        .device_revocation_gate_status(&selector)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "device revocation state unavailable",
            )
        })?;
    match status {
        coland_storage::DeviceRevocationGateStatus::Active => Ok(()),
        coland_storage::DeviceRevocationGateStatus::Revoked { .. } => Err((
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::DEVICE_REVOKED,
            "device generation is revoked",
        )),
        coland_storage::DeviceRevocationGateStatus::AuthorityMismatch
        | coland_storage::DeviceRevocationGateStatus::GenerationMismatch => Err((
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session device authority binding is no longer current",
        )),
    }
}

fn session_device_selector_error(
    error: &coland_services::ServiceError,
) -> (StatusCode, &'static str, &'static str) {
    if error.is_not_found() {
        (
            StatusCode::FORBIDDEN,
            arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED,
            "device authorization is not active",
        )
    } else if error.is_conflict_kind() {
        (
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session device generation is no longer current",
        )
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "device authorization projection is invalid",
        )
    }
}

async fn enforce_agent_session_authority(
    state: &AppState,
    session: &SessionRecord,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    let Some(grant) = session.session_grant.as_ref() else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Agent session is missing its typed grant authority",
        ));
    };
    enforce_agent_binding(state, grant, &session.actor).await
}

pub(in crate::routing::identity) async fn enforce_agent_binding(
    state: &AppState,
    grant: &arkret_models_kernel::session_grants::SessionGrantValidationMetadata,
    actor: &str,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    let arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
        agent_id,
        agent_key_authorization_ref,
        verification_method,
        ..
    } = &grant.holder_binding
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Agent session has a human-device grant binding",
        ));
    };
    if agent_id.as_str() != actor || *agent_id != grant.account_id.principal_id {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Agent grant principal does not match the authenticated session",
        ));
    }
    let denied = (
        StatusCode::FORBIDDEN,
        arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED,
        "Agent lifecycle or authorization is no longer current",
    );
    let unavailable = (
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ReasonCode::REVISION_UNAVAILABLE,
        "Agent authorization revision unavailable",
    );
    let record = state
        .agent_principals()
        .agent(agent_id.as_str())
        .await
        .map_err(|_| unavailable)?
        .ok_or(denied)?;
    use arkret_models_collaboration::agent_operations::AgentLifecycleState;
    match record.state {
        AgentLifecycleState::Paused => {
            return Err((
                StatusCode::FORBIDDEN,
                arkret_wire::ReasonCode::AGENT_PAUSED,
                "Agent is paused",
            ));
        }
        AgentLifecycleState::Deactivated => {
            return Err((
                StatusCode::FORBIDDEN,
                arkret_wire::ReasonCode::AGENT_DEACTIVATED,
                "Agent is deactivated",
            ));
        }
        AgentLifecycleState::Active => {}
    }
    if record.authorized_event_ref.as_deref() != Some(agent_key_authorization_ref.as_str())
        || record.authorized_verification_method.as_deref() != Some(verification_method.as_str())
    {
        return Err(denied);
    }
    let realm = arkret_wire::RealmId::new(record.principal_control_realm_id.clone())
        .map_err(|_| unavailable)?;
    let controller = super::super::agent_pcr::agent_controller_account(state, &record)
        .await
        .map_err(|_| unavailable)?;
    let evaluation = super::super::agents::evaluate_authorization(
        state,
        &grant.account_id,
        &controller,
        &realm,
        agent_key_authorization_ref,
        crate::wire::now(),
    )
    .await
    .map_err(|_| unavailable)?;
    use arkret_deployment_contracts::agent_runtime_key::RuntimeKeyStatus;
    if evaluation.verification_method.as_ref() != Some(verification_method) {
        return Err(denied);
    }
    let expired = (
        StatusCode::FORBIDDEN,
        arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
        "Agent key authorization expired",
    );
    let deadline = match evaluation.status {
        RuntimeKeyStatus::Expired => return Err(expired),
        RuntimeKeyStatus::Current => evaluation.effective_expires_at.ok_or(unavailable)?,
        _ => return Err(denied),
    };
    // The grant's key authorization must still be the Agent's one active
    // accepted key under an active accepted lifecycle at the Agent PCR head:
    // a committed revoke, supersede, pause or deactivate ends the session.
    let agent_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        agent_id.clone(),
        grant.account_id.station_id.clone(),
    ));
    let current = crate::routing::identity::current_signer_evidence::current_agent_endpoint_key(
        state,
        &agent_actor,
        verification_method,
    )
    .await
    .map_err(|_| denied)?;
    if current.1.event_id != *agent_key_authorization_ref {
        return Err(denied);
    }
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &record,
        crate::wire::now(),
    )
    .await
    .map_err(|_| denied)?;
    if crate::wire::now() >= deadline {
        return Err(expired);
    }
    Ok(())
}

/// Parsing and validating the request body may have outlasted the original
/// authority check. Reject the entire operation before dispatching any item.
pub(crate) async fn revalidate_agent_operation(
    state: &AppState,
    session: &SessionRecord,
) -> Result<(), crate::error::AppError> {
    if session.agent_session().is_some() {
        enforce_agent_session_authority(state, session)
            .await
            .map_err(|(_, reason, message)| {
                crate::error::AppError::unauthenticated(message).with_rejection_code(reason)
            })?;
    }
    Ok(())
}

/// The strictest introspection freshness this request will need.
///
/// `api-conventions.md` §3.3: the request first determines the strictest
/// freshness any of its consumers requires, and only then takes its one
/// authoritative result. Both the RFC 9421 PoP hoop and the credential gate
/// read this same predicate, so they agree on that single freshness and the
/// hoop's result is reusable by the gate.
pub(in crate::routing::identity) fn request_requires_fresh_introspection(req: &Request) -> bool {
    method_path_requires_fresh_introspection(req.method(), req.uri().path())
}

fn method_path_requires_fresh_introspection(method: &salvo::http::Method, path: &str) -> bool {
    if !matches!(
        *method,
        salvo::http::Method::GET | salvo::http::Method::HEAD | salvo::http::Method::OPTIONS
    ) {
        return true;
    }
    [
        "/_arkret/self/invite-locators",
        // A private Blob can contain a service recording. Recheck the holder
        // before returning bytes or metadata, even after an authorized read.
        "/_arkret/self/blobs/",
        "/_coland/admin/",
        "/_arkret/admin/",
        "/account",
        "/authz",
        "/device-messages",
        "/devices",
        "/keys",
        "/members",
        "/moderation",
        "/mls/content-recoveries",
        "/spaces",
        "/strands",
    ]
    .iter()
    .any(|fragment| path.contains(fragment))
}

fn bearer_looks_like_session_grant(token: &str) -> bool {
    arkret_identifiers::SessionGrantSecret::new(token).is_ok()
}

#[cfg(test)]
mod tests {
    use salvo::http::Method;

    use super::*;

    #[test]
    fn retired_realm_read_paths_have_no_agent_operation_binding() {
        for path in [
            "/_arkret/self/realms/ak:realm:example",
            "/_arkret/self/realms/ak:realm:example/export",
        ] {
            assert_eq!(agent_recipient_operation("GET", path), None);
        }
    }

    #[test]
    fn agent_holder_without_marker_fails_closed() {
        assert_eq!(classify_agent_marker(true, Some(true)), Ok(true));
        assert_eq!(classify_agent_marker(false, Some(false)), Ok(false));
        assert_eq!(classify_agent_marker(false, None), Ok(false));
        assert!(classify_agent_marker(false, Some(true)).is_err());
        assert!(classify_agent_marker(true, Some(false)).is_err());
        assert!(classify_agent_marker(true, None).is_err());
    }

    #[test]
    fn agent_contact_operations_keep_exact_scope_and_http_boundaries() {
        use arkret_wire::ServiceOperationId;
        for (method, path, operation) in [
            (
                "GET",
                "/_arkret/self/mls/content-recoveries/ak:event:example",
                ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
            ),
            (
                "GET",
                "/_arkret/self/keys/backups",
                ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
            ),
            (
                "PUT",
                "/_arkret/self/keys/backups/ak:backup:example",
                ServiceOperationId::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
            ),
            (
                "GET",
                "/_arkret/self/contacts",
                ServiceOperationId::SELF_CONTACT_READ_LIST_V1,
            ),
            (
                "POST",
                "/_arkret/self/contacts/request",
                ServiceOperationId::SELF_CONTACT_COMMAND_REQUEST_V1,
            ),
            (
                "POST",
                "/_arkret/self/contacts/respond",
                ServiceOperationId::SELF_CONTACT_COMMAND_RESPOND_V1,
            ),
            (
                "POST",
                "/_arkret/self/direct-conversations/resolve",
                ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
            ),
        ] {
            let exact = [operation.to_owned()];
            assert_eq!(
                require_agent_operation_scope(method, path, Some(&exact)),
                Ok(())
            );
            let queue = [ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1.to_owned()];
            assert!(require_agent_operation_scope(method, path, Some(&queue)).is_err());
            assert!(require_agent_operation_scope(method, path, None).is_err());
            assert!(
                require_agent_operation_scope(method, &format!("{path}/extra"), Some(&exact))
                    .is_err()
            );
            assert!(
                require_agent_operation_scope(
                    if method == "GET" { "POST" } else { "GET" },
                    path,
                    Some(&exact)
                )
                .is_err()
            );
            assert!(
                require_agent_operation_scope(
                    method,
                    &path.replace("/_arkret/", "/_coland/"),
                    Some(&exact)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn agent_endpoint_gate_admits_only_agent_aware_endpoints() {
        use arkret_wire::ServiceOperationId;
        for (method, path, operation) in [
            (
                "POST",
                "/_arkret/self/signer-keys/resolve",
                ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/streams/scan",
                ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            ),
            (
                "POST",
                "/_arkret/self/realm-state-snapshots/head/resolve",
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/realm-state-snapshots/head/resolve/",
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
            ),
            (
                "GET",
                "/_arkret/self/realms/ak:realm:example/streams",
                ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1,
            ),
            (
                "GET",
                "/_arkret/self/realm-state-snapshots/ak:realm_snapshot:example",
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1,
            ),
            (
                "POST",
                "/_arkret/self/current-state/exact",
                ServiceOperationId::SELF_CURRENT_STATE_READ_EXACT_V1,
            ),
            (
                "POST",
                "/_arkret/self/mls/group-state-material/resolve",
                ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/mls/roster-authority/resolve",
                ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/mls/removal-targets/resolve",
                ServiceOperationId::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/events",
                ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            ),
            (
                "POST",
                "/_arkret/self/signals",
                ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
            ),
            (
                "GET",
                "/_arkret/self/device-messages",
                ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
            ),
            (
                "POST",
                "/_arkret/self/device-messages/ack",
                ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
            ),
            (
                "POST",
                "/_arkret/self/device-messages",
                ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1,
            ),
            (
                "POST",
                "/_arkret/self/actor-private-events",
                ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackages/upload",
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackages/revoke",
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackages/claim",
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackage-claims/resolve",
                ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackages/consume",
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
            ),
        ] {
            assert_eq!(agent_recipient_operation(method, path), Some(operation));
        }
        for (method, path) in [
            ("PUT", "/_arkret/self/device-messages"),
            ("GET", "/_arkret/self/device-messages/ack"),
            ("GET", "/_arkret/self/account/stream"),
            ("GET", "/_arkret/self/account/subscribe"),
            ("DELETE", "/_arkret/self/keys/backups/ak:backup:example"),
            ("POST", "/_arkret/self/realms/ak:realm:example/streams"),
            ("GET", "/_arkret/self/realms/ak:realm:example/streams/extra"),
            (
                "POST",
                "/_arkret/self/realm-state-snapshots/ak:realm_snapshot:example",
            ),
            (
                "GET",
                "/_arkret/self/realm-state-snapshots/head/resolve/extra",
            ),
            ("GET", "/_arkret/self/current-state/exact"),
            ("POST", "/_arkret/self/current-state"),
            ("POST", "/_arkret/self/current-state/exact/extra"),
            ("GET", "/_arkret/self/signer-keys/resolve"),
            ("POST", "/_arkret/self/signer-keys/resolve/other"),
        ] {
            assert!(agent_recipient_operation(method, path).is_none());
        }
    }

    fn owned_content_registered_operations() -> Vec<(&'static str, String, &'static str)> {
        use arkret_wire::ServiceOperationId as Operation;
        let event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [71; 32]);
        vec![
            (
                "POST",
                "/_arkret/self/account/subscribe".into(),
                Operation::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
            ),
            (
                "GET",
                format!("/_arkret/self/committed-events/{event}"),
                Operation::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
            ),
            (
                "POST",
                "/_arkret/self/committed-events/subscribe".into(),
                Operation::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            ),
            (
                "POST",
                "/_arkret/self/mls/recovery-scopes/reconcile".into(),
                Operation::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
            ),
            (
                "POST",
                "/_arkret/self/keys/keypackage-disposals/resolve".into(),
                Operation::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
            ),
            (
                "GET",
                "/_arkret/self/blobs/{blob_ref}".into(),
                Operation::SELF_BLOB_RESOURCE_GET_V1,
            ),
            (
                "HEAD",
                "/_arkret/self/blobs/{blob_ref}".into(),
                Operation::SELF_BLOB_RESOURCE_HEAD_V1,
            ),
        ]
    }

    #[test]
    fn owned_content_operation_maps_exact_sdk_binding_with_specific_subscribe() {
        for (method, path, operation) in owned_content_registered_operations() {
            let typed = arkret_wire::ServiceOperationId::from_wire(operation).unwrap();
            assert!(typed.matches_http_request(method, &path));
            assert_eq!(agent_recipient_operation(method, &path), Some(operation));
            assert_eq!(
                require_agent_operation_scope(method, &path, Some(&[operation.to_owned()])),
                Ok(())
            );
        }
        // A selector is typed by the original handler, which returns its
        // indistinguishable 404. Operation classification does not parse IDs.
        assert_eq!(
            agent_recipient_operation(
                "GET",
                "/_arkret/self/committed-events/not-a-formal-selector"
            ),
            Some(arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1)
        );
    }

    #[test]
    fn owned_content_operation_refuses_absent_wrong_and_capability_only_scopes() {
        for (method, path, operation) in owned_content_registered_operations() {
            assert!(require_agent_operation_scope(method, &path, None).is_err());
            for scopes in [
                vec![],
                vec![arkret_wire::CapabilityActionId::EventRead.to_string()],
                vec![arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1.to_owned()],
            ] {
                assert_eq!(
                    require_agent_operation_scope(method, &path, Some(&scopes)),
                    Err((
                        StatusCode::FORBIDDEN,
                        "capability_denied",
                        "Agent grant does not authorize this operation"
                    ))
                );
            }
            let other_operations = owned_content_registered_operations()
                .into_iter()
                .map(|(_, _, other)| other.to_owned())
                .filter(|other| other != operation)
                .collect::<Vec<_>>();
            assert!(require_agent_operation_scope(method, &path, Some(&other_operations)).is_err());
        }
    }

    #[test]
    fn runtime_self_requires_the_registered_agent_read_operation() {
        use arkret_wire::ServiceOperationId;
        // The handler checks the exact holder and current authorization before
        // returning the minimal runtime_self projection.
        let path = "/_arkret/self/agents/ak:did_core:web:agent.example";
        let read = [ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1.to_owned()];
        assert_eq!(
            require_agent_operation_scope("GET", path, Some(&read)),
            Ok(())
        );
        let other = [ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1.to_owned()];
        assert!(require_agent_operation_scope("GET", path, Some(&other)).is_err());
        assert!(require_agent_operation_scope("GET", path, None).is_err());
        assert!(require_agent_operation_scope("POST", path, Some(&read)).is_err());
        assert!(
            require_agent_operation_scope("GET", &format!("{path}/participation"), Some(&read))
                .is_err()
        );
    }

    #[test]
    fn owned_content_operation_refuses_method_and_unregistered_path_neighbors() {
        for (method, path) in [
            ("GET", "/_arkret/self/committed-events/subscribe"),
            ("HEAD", "/_arkret/self/committed-events/subscribe"),
            ("QUERY", "/_arkret/self/blobs/{blob_ref}"),
            ("POST", "/_arkret/self/blobs/{blob_ref}"),
            ("GET", "/_arkret/self/blobs/{blob_ref}/extra"),
            ("GET", "/_arkret/self/blobs/{blob_ref}/"),
            ("GET", "/_arkret/self/committed-events/subscribe/extra"),
            ("GET", "/_arkret/self/mls/recovery-scopes/reconcile"),
            ("POST", "/_arkret/self/mls/recovery-scopes/reconcile/extra"),
            ("GET", "/_arkret/self/keys/keypackage-disposals/resolve"),
            (
                "POST",
                "/_arkret/self/keys/keypackage-disposals/resolve/extra",
            ),
            ("GET", "/_arkret/self/committed-events/"),
            ("GET", "/_coland/self/committed-events/subscribe"),
        ] {
            assert_eq!(agent_recipient_operation(method, path), None);
            let scopes = owned_content_registered_operations()
                .into_iter()
                .map(|(_, _, scope)| scope.to_owned())
                .collect::<Vec<_>>();
            assert!(require_agent_operation_scope(method, path, Some(&scopes)).is_err());
        }
    }

    #[test]
    fn locator_listing_rechecks_the_presenting_session() {
        assert!(method_path_requires_fresh_introspection(
            &Method::GET,
            "/_arkret/self/invite-locators"
        ));
    }

    #[test]
    fn private_blob_access_rechecks_the_presenting_session() {
        let blob_ref = {
            let mut token = [0_u8; 33];
            token[0] = 1;
            arkret_identifiers::encode_digest_token("ak:blob:", token)
        };
        let path = format!("/_arkret/self/blobs/{blob_ref}");
        for method in [Method::GET, Method::HEAD] {
            assert!(method_path_requires_fresh_introspection(&method, &path));
        }
    }

    #[test]
    fn fresh_introspection_required_for_writes() {
        assert!(method_path_requires_fresh_introspection(
            &Method::POST,
            "/_arkret/self/events"
        ));
        assert!(method_path_requires_fresh_introspection(
            &Method::DELETE,
            "/_arkret/self/account-data/ak.push_rules"
        ));
    }

    #[test]
    fn fresh_introspection_required_for_sensitive_reads() {
        for path in [
            "/_coland/admin/metrics",
            "/_arkret/admin/registry",
            "/_arkret/self/account",
            "/_arkret/self/authz/effective-grants/resolve",
            "/_arkret/self/device-messages",
            "/_arkret/self/keys/backups",
            "/_arkret/self/keys/lookup",
            "/_arkret/self/realms/r1/strands",
            "/_arkret/self/mls/content-recoveries/authorization",
        ] {
            assert!(
                method_path_requires_fresh_introspection(&Method::GET, path),
                "{path} should bypass cached grant introspection"
            );
        }
    }

    #[test]
    fn low_sensitivity_reads_can_use_cached_introspection() {
        assert!(!method_path_requires_fresh_introspection(
            &Method::GET,
            "/_arkret/self/realms/r1/links"
        ));
    }

    #[test]
    fn recovery_request_gate_is_exactly_the_sdk_closed_operation_set() {
        let admitted = [
            ("GET", "/_arkret/self/recovery-policy"),
            ("POST", "/_arkret/self/recovery-sessions"),
            (
                "POST",
                "/_arkret/self/recovery-sessions/ak:recovery_session:1/proofs",
            ),
            (
                "GET",
                "/_arkret/self/recovery-sessions/ak:recovery_session:1",
            ),
            ("POST", "/_arkret/self/streams/scan"),
            ("POST", "/_arkret/self/keys/backups/ak:key_backup:1/unlock"),
            ("GET", "/_arkret/self/keys/backups"),
            ("POST", "/_arkret/self/keys/lookup"),
            ("POST", "/_arkret/self/security-transactions"),
            (
                "GET",
                "/_arkret/self/security-transactions/ak:security_transaction:1",
            ),
        ];
        let mapped = admitted
            .into_iter()
            .map(|(method, path)| {
                recovery_operation_for_request(method, path)
                    .unwrap_or_else(|| panic!("recovery gate omitted {method} {path}"))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            mapped,
            arkret_models_identity::RECOVERY_SESSION_GRANT_OPERATIONS
        );

        for (method, path) in [
            ("GET", "/_arkret/root/identity/logs"),
            ("POST", "/_arkret/self/events"),
            // No registered operation binds QUERY on the Event submit path;
            // the recovery read of committed history is the stream scan.
            ("QUERY", "/_arkret/self/events"),
            ("QUERY", "/_arkret/self/events/frontier"),
            ("GET", "/_arkret/self/events"),
            ("GET", "/_arkret/self/keys/lookup"),
            ("GET", "/_arkret/self/mls/content-recoveries/authorization"),
            ("POST", "/_arkret/root/identity/recovery-policy"),
            ("GET", "/_arkret/self/recovery-sessions"),
            ("POST", "/_arkret/self/security-transactions/1/cancel"),
        ] {
            assert_eq!(
                recovery_operation_for_request(method, path),
                None,
                "unexpected recovery authorization for {method} {path}"
            );
        }
    }

    #[test]
    fn selector_absence_is_403_generation_conflict_is_401_and_corruption_is_500() {
        assert_eq!(
            session_device_selector_error(&coland_services::ServiceError::NotFound(
                "absent".to_owned()
            )),
            (
                StatusCode::FORBIDDEN,
                arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED,
                "device authorization is not active"
            )
        );
        assert_eq!(
            session_device_selector_error(&coland_services::ServiceError::Conflict(
                "device authorization is outside the current generation".to_owned()
            )),
            (
                StatusCode::UNAUTHORIZED,
                "auth_expired",
                "session device generation is no longer current"
            )
        );
        assert_eq!(
            session_device_selector_error(&coland_services::ServiceError::SchemaViolation(
                "corrupt".to_owned()
            )),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "device authorization projection is invalid"
            )
        );
    }

    #[test]
    fn bare_session_grant_is_only_a_canonical_opaque_secret() {
        let secret = arkret_identifiers::SessionGrantSecret::from_bytes([17; 32]);
        assert!(bearer_looks_like_session_grant(secret.as_str()));
        for token in [
            "",
            "test-grant",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "éAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!bearer_looks_like_session_grant(token));
        }
        let retired = compact_jwt(
            serde_json::json!({"kind":"ak.session.grant","sub":"ak:did_core:web:alice.example"}),
        );
        assert!(
            !bearer_looks_like_session_grant(&retired),
            "JWT claims cannot classify an opaque grant"
        );
    }

    fn compact_jwt(payload: serde_json::Value) -> String {
        use base64::Engine as _;

        let header =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"Ed25519"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).expect("payload must serialize"));
        format!("{header}.{payload}.signature")
    }
}

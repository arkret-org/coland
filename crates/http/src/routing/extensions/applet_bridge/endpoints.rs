//! HTTP endpoint handlers and router assembly for the applet bridge.

use arkret_models_applet::{
    AppletCapabilityRevokeIntent, AppletInstallPrepareRequestBody,
    AppletInstallPrepareResponseBody, AppletInstallRequestBody, AppletInstallResponseBody,
    AppletManagedActorAuthoringRequest, AppletManagedMembershipRemoval,
    AppletMembershipRemoveIntent, AppletPingResponseBody, AppletRevokePlan,
    AppletRevokePreviewRequestBody, AppletRevokePreviewResponseBody, AppletRevokeRequestBody,
    AppletRevokeResponseBody, AppletTransactionRequestBody, AppletTransactionResponseBody,
};
use arkret_models_discovery::ServiceDescribe;
use arkret_wire::{AppletRevokeMode, EventKind};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::JsonBody;
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::{Value, json};

use super::install::{
    build_install_plan, effective_scope_realm_id, register_package_install,
    registration_epoch_evidence_from_event, require_realm_admin, validate_applet_package,
    validate_formal_install_events, validate_preview_package,
};
use super::record::{applet_id_param, applet_record, encode_applet_record, idempotency_key};
use super::signature::{VerifiedAppletServiceSignature, require_inbound_transaction_signature};
use super::transaction::process_verified_transaction;
use super::types::{AppletRecord, COLAND_EDGE_APPLET_ID};
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;

fn ghost_query(raw: &str) -> Result<arkret_models_applet::AppletGhostLookupQuery, AppError> {
    let invalid = || AppError::param_invalid("invalid exact Ghost query");
    let mut fields = serde_json::Map::new();
    let decode = |part: &str| {
        let mut bytes = part.bytes();
        let mut out = Vec::new();
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'%' => {
                    let mut digit = || {
                        bytes
                            .next()
                            .and_then(|c| (c as char).to_digit(16))
                            .ok_or_else(invalid)
                    };
                    (digit()? * 16 + digit()?) as u8
                }
                b'+' => b' ',
                _ => b,
            });
        }
        String::from_utf8(out).map_err(|_| invalid())
    };
    for pair in raw.split('&') {
        let (key, value) = pair.split_once('=').ok_or_else(invalid)?;
        if fields
            .insert(decode(key)?, Value::String(decode(value)?))
            .is_some()
        {
            return Err(invalid());
        }
    }
    let query: arkret_models_applet::AppletGhostLookupQuery =
        serde_json::from_value(Value::Object(fields)).map_err(|_| invalid())?;
    query.validate().map_err(|_| invalid())?;
    Ok(query)
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(tags("extensions")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn resolve_ghost(
    req: &mut Request,
    depot: &mut Depot,
) -> JsonResult<arkret_models_applet::AppletGhostLookupResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let verified = super::signature::verify_ghost_lookup(state, req).await?;
    let query = ghost_query(req.uri().query().unwrap_or_default())?;
    let body = state
        .authority_commits()
        .resolve_applet_ghost(
            &query,
            &verified.service_id,
            &verified.authenticated_document,
            &verified.verification_method,
            verified.expires_at,
            &state.service_core_id(),
        )
        .await
        .map_err(|error| match error {
            coland_services::ServiceError::NotFound(_) => {
                AppError::not_found("Ghost mapping not found")
            }
            _ => crate::app_error!(TemporarilyUnavailable, "Ghost lookup evidence unavailable"),
        })?;
    json_ok(body)
}

pub(in crate::routing::extensions) fn protocol_router() -> Router {
    Router::new()
        .push(
            Router::with_path("peer/applets/{applet_id}/configurations")
                .post(super::configuration::peer_submit),
        )
        .push(
            Router::with_path("edge").push(
                Router::with_path("applets")
                    .push(
                        Router::with_path("{applet_id}/authority-material/resolve")
                            .hoop(super::signature::require_authority_material_signature)
                            .post(super::authority_material::read),
                    )
                    .push(Router::with_path("ping").get(protocol_ping_endpoint))
                    .push(Router::with_path("ghosts/resolve").get(resolve_ghost))
                    .push(Router::with_path("describe").get(protocol_describe_endpoint))
                    .push(
                        Router::with_path("transactions")
                            .hoop(require_inbound_transaction_signature)
                            .post(transaction_endpoint),
                    ),
            ),
        )
        .push(
            Router::with_path("self").push(
                Router::with_path("applets")
                    .push(
                        Router::with_path("install")
                            .push(Router::with_path("preview").post(install_preview_endpoint))
                            .post(install_endpoint),
                    )
                    .push(
                        Router::with_path("{applet_id}")
                            .push(
                                Router::with_path("configurations")
                                    .post(super::configuration::self_submit),
                            )
                            .push(
                                Router::with_path("revoke")
                                    .push(
                                        Router::with_path("preview").post(revoke_preview_endpoint),
                                    )
                                    .post(revoke_install_endpoint),
                            ),
                    ),
            ),
        )
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.edge.applet.read.ping", tags("extensions"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.edge.applet.read.ping.v1"))]
async fn protocol_ping_endpoint(depot: &mut Depot) -> JsonResult<AppletPingResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let service_id =
        arkret_identifiers::DidCoreId::new(state.service_id().clone()).map_err(|error| {
            AppError::internal(format!("configured service_id is invalid: {error}"))
        })?;
    json_ok(AppletPingResponseBody {
        applet_id: arkret_identifiers::AppletId::new(COLAND_EDGE_APPLET_ID.to_owned()).map_err(
            |error| AppError::internal(format!("configured applet_id is invalid: {error}")),
        )?,
        service_id,
        protocol_version: arkret_wire::ServiceProtocolVersion::V1,
    })
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.edge.applet.read.describe", tags("extensions"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.edge.applet.read.describe.v1"))]
async fn protocol_describe_endpoint(depot: &mut Depot) -> JsonResult<ServiceDescribe> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    json_ok(crate::routing::system::describe::build_server_description(
        state,
    ))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.applet.install.read.preview",
        tags("extensions")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.applet.install.read.preview.v1"))]
async fn install_preview_endpoint(
    aa: AuthArgs,
    body: JsonBody<AppletInstallPrepareRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletInstallPrepareResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let preview = body.into_inner();
    let session_actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    let basis = &preview.install_intent;
    basis
        .validate_for(&preview.applet_package)
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    if basis.target_station_id.as_str() != state.service_id()
        || basis.install_actor_id != session_actor
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "installation actor or Station mismatch"
        ));
    }
    require_realm_admin(state, &session, &basis.effective_scope).await?;
    validate_preview_package(state, &preview.applet_package).await?;
    let plan = build_install_plan(state, &preview.applet_package, basis, None).await?;
    json_ok(AppletInstallPrepareResponseBody { plan })
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.applet.command.install", tags("extensions"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.applet.command.install.v1"))]
async fn install_endpoint(
    aa: AuthArgs,
    body: JsonBody<AppletInstallRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<AppletInstallResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let idempotency_key = idempotency_key(req)
        .ok_or_else(|| AppError::param_missing("Idempotency-Key header is required"))?;
    if idempotency_key.len() > 128 {
        return Err(AppError::param_invalid(
            "Idempotency-Key length exceeds 128 bytes",
        ));
    }
    let commit = body.into_inner();
    let body = serde_json::to_value(&commit)
        .map_err(|error| AppError::internal(format!("install commit serialize: {error}")))?;
    let body_digest = crate::util::canonical_digest(&body)?;
    let basis = &commit.authoring_request_basis;
    let session_actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    if basis.install_actor_id != session_actor
        || basis.target_station_id.as_str() != state.service_id()
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "installation actor or Station mismatch"
        ));
    }
    // Hearing a replay is itself a disclosure. Check current authority before
    // consulting either the key or the original registration evidence.
    require_realm_admin(state, &session, &basis.effective_scope).await?;
    if let Some(response) = preflight_install(state, &commit, &idempotency_key).await? {
        res.status_code(StatusCode::OK);
        return json_ok(response);
    }
    let result = async {
        basis
            .validate()
            .map_err(|e| AppError::param_invalid(e.to_string()))?;
        let registration_epoch_evidence =
            registration_epoch_evidence_from_event(&basis.registration_event)?;
        let service_document =
            validate_applet_package(state, &commit.applet_package, &registration_epoch_evidence)
                .await?;
        super::install::registration_epoch_signing_key_from_document(
            &commit.applet_package,
            &registration_epoch_evidence,
            &service_document,
        )?;
        let validated_events =
            validate_formal_install_events(state, &commit, &session_actor, state.service_id())?;
        let intent = basis
            .install_intent()
            .map_err(|e| AppError::schema_violation(e.to_string()))?;
        let recomputed_plan =
            build_install_plan(state, &commit.applet_package, &intent, Some(basis)).await?;
        if commit.plan_digest
            != recomputed_plan
                .compute_plan_digest()
                .map_err(|error| AppError::internal(error.to_string()))?
        {
            return Err(plan_mismatch());
        }

        register_package_install(
            state,
            &session,
            commit.clone(),
            super::install::VerifiedInstallPlan {
                plan: recomputed_plan,
                validated_events,
                service_document,
            },
            idempotency_key.clone(),
            body_digest,
            res,
        )
        .await
    }
    .await;
    match result {
        Ok(response) => json_ok(response),
        Err(error) => {
            // A racing winner may have changed the registration while fetching
            // network evidence. Reapply the same locked priority before reporting
            // a stale planning error, including after losing the final CAS.
            if let Some(response) = preflight_install(state, &commit, &idempotency_key).await? {
                res.status_code(StatusCode::OK);
                return json_ok(response);
            }
            Err(error)
        }
    }
}

fn plan_mismatch() -> AppError {
    crate::app_error!(
        FailedPrecondition,
        "install plan digest does not match recomputed plan"
    )
    .with_reason_code(arkret_wire::ReasonCode::APPLET_INSTALL_PLAN_MISMATCH)
}

fn install_preflight_error(error: coland_services::ServiceError) -> AppError {
    use coland_storage::ConflictCode;
    match error.conflict_code() {
        Some(ConflictCode::DuplicateConflict) => crate::app_error!(
            DuplicateConflict,
            "install key already used for another request"
        ),
        Some(ConflictCode::CommitRevisionMismatch) => {
            crate::app_error!(FailedPrecondition, "registration revision changed")
                .with_reason_code(arkret_wire::ReasonCode::COMMIT_REVISION_MISMATCH)
        }
        Some(ConflictCode::CapabilityDenied) => {
            AppError::capability_denied("install administrator authority required")
                .with_reason_code(arkret_wire::ReasonCode::APPLET_REGISTRATION_UNAUTHORIZED)
        }
        Some(ConflictCode::RevisionUnavailable) => {
            crate::app_error!(TemporarilyUnavailable, "registration authority unavailable")
                .with_reason_code(arkret_wire::ReasonCode::REVISION_UNAVAILABLE)
        }
        _ => match error {
            coland_services::ServiceError::SchemaViolation(_) => {
                AppError::schema_violation("invalid installation request")
            }
            coland_services::ServiceError::Conflict(_) => {
                crate::app_error!(FailedPrecondition, "installation precondition failed")
            }
            _ => crate::app_error!(TemporarilyUnavailable, "registration authority unavailable")
                .with_reason_code(arkret_wire::ReasonCode::REVISION_UNAVAILABLE),
        },
    }
}

async fn preflight_install(
    state: &AppState,
    request: &AppletInstallRequestBody,
    key: &str,
) -> Result<Option<AppletInstallResponseBody>, AppError> {
    let outcome = state
        .event_queries()
        .preflight_applet_install(request, key)
        .await
        .map_err(install_preflight_error)?;
    outcome
        .map(|row| {
            serde_json::from_value(row.response_body)
                .map_err(|_| AppError::internal("retained installation receipt invalid"))
        })
        .transpose()
}

pub(super) fn applet_authoring_preview_subject_key(
    request: &AppletManagedActorAuthoringRequest,
) -> Result<String, AppError> {
    match &request.basis {
        arkret_models_applet::AppletManagedActorAuthoringBasis::ProvisionBot(b) => {
            coland_storage::bot_preview_subject_key(&b.applet_id, &b.effective_scope, &b.request_id)
        }
    }
    .map_err(|e| AppError::internal(e.to_string()))
}

pub(super) fn applet_authoring_preview_basis_digest(
    request: &AppletManagedActorAuthoringRequest,
) -> Result<String, AppError> {
    crate::util::canonical_digest(&json!({
        "schema": request.schema,
        "purpose": request.purpose,
        "basis": request.basis,
        "governance_station_id": request.governance_station_id,
    }))
}

pub(super) async fn issue_applet_authoring_preview(
    state: &AppState,
    request: AppletManagedActorAuthoringRequest,
) -> Result<AppletManagedActorAuthoringRequest, AppError> {
    let subject_key = applet_authoring_preview_subject_key(&request)?;
    let basis_digest = applet_authoring_preview_basis_digest(&request)?;
    let request_digest = request
        .canonical_digest()
        .map_err(|error| AppError::internal(format!("authoring request digest failed: {error}")))?
        .to_string();
    let signed_request = serde_json::to_value(&request).map_err(|error| {
        AppError::internal(format!("authoring request serialize failed: {error}"))
    })?;
    let stored = state
        .event_queries()
        .issue_applet_authoring_preview(coland_services::events::AppletAuthoringPreviewState {
            subject_key,
            basis_digest,
            request_digest,
            signed_request,
            issued_at: request.issued_at,
            expires_at: request.expires_at,
        })
        .await
        .map_err(super::configuration::service_error)?;
    verified_preview_record(&stored)
}

pub(super) fn verified_preview_record(
    stored: &coland_services::events::AppletAuthoringPreviewState,
) -> Result<AppletManagedActorAuthoringRequest, AppError> {
    let stored_request: AppletManagedActorAuthoringRequest =
        serde_json::from_value(stored.signed_request.clone()).map_err(|error| {
            AppError::internal(format!(
                "stored Applet authoring preview winner is invalid: {error}"
            ))
        })?;
    stored_request.validate_bindings().map_err(|error| {
        AppError::internal(format!(
            "stored Applet authoring preview winner bindings are invalid: {error}"
        ))
    })?;
    let stored_request_digest = stored_request
        .canonical_digest()
        .map_err(|error| AppError::internal(format!("stored request digest failed: {error}")))?
        .to_string();
    if applet_authoring_preview_subject_key(&stored_request)? != stored.subject_key
        || applet_authoring_preview_basis_digest(&stored_request)? != stored.basis_digest
        || stored_request_digest != stored.request_digest
        || stored_request.issued_at != stored.issued_at
        || stored_request.expires_at != stored.expires_at
    {
        return Err(AppError::internal(
            "stored Applet authoring preview winner metadata does not match its exact request",
        ));
    }
    Ok(stored_request)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.applet.revoke.read.preview",
        tags("extensions")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.applet.revoke.read.preview.v1"))]
async fn revoke_preview_endpoint(
    aa: AuthArgs,
    body: JsonBody<AppletRevokePreviewRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletRevokePreviewResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let applet_id = applet_id_param(req)?;
    let preview = body.into_inner();
    let record = applet_record(
        state,
        &applet_id,
        preview.service_id.as_str(),
        &preview.effective_scope,
    )
    .await?
    .ok_or_else(|| AppError::not_found("applet is not registered"))?;
    validate_revoke_scope(&record, &preview.effective_scope)?;
    require_realm_admin(state, &session, &preview.effective_scope).await?;
    json_ok(build_revoke_plan(state, &record, &preview).await?)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.applet.command.revoke", tags("extensions"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.applet.command.revoke.v1"))]
async fn revoke_install_endpoint(
    aa: AuthArgs,
    body: JsonBody<AppletRevokeRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletRevokeResponseBody> {
    revoke_install_future(aa, body, depot, req).await
}

fn revoke_install_future<'a>(
    aa: AuthArgs,
    body: JsonBody<AppletRevokeRequestBody>,
    depot: &'a mut Depot,
    req: &'a mut Request,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = JsonResult<AppletRevokeResponseBody>> + Send + 'a>,
> {
    Box::pin(revoke_install_inner(aa, body, depot, req))
}

async fn revoke_install_inner(
    aa: AuthArgs,
    body: JsonBody<AppletRevokeRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletRevokeResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = crate::boxed_future(|| aa.authenticated_session(state, req)).await?;
    let applet_id = applet_id_param(req)?;
    let idempotency_key = idempotency_key(req)
        .ok_or_else(|| AppError::param_missing("Idempotency-Key header is required"))?;
    if idempotency_key.len() > 128 {
        return Err(AppError::param_invalid(
            "Idempotency-Key length exceeds 128 bytes",
        ));
    }
    let revoke = body.into_inner();
    revoke
        .validate_shape()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    let request_value = serde_json::to_value(&revoke)
        .map_err(|error| AppError::param_invalid(format!("revoke request invalid: {error}")))?;
    let request_digest = arkret_canonical::canonical_sha256(&request_value)
        .map_err(|error| AppError::param_invalid(format!("revoke request invalid: {error}")))?;
    let admin_actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let operation = arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_REVOKE_V1;
    let key = arkret_canonical::canonical_sha256(&(&applet_id, &idempotency_key))
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let replay = || async {
        let stored = state
            .jobs()
            .scoped_idempotency_record(&admin_actor, operation, &key)
            .await
            .map_err(|e| AppError::internal(e.to_string()))?;
        stored
            .map(|record| {
                if record.request_hash != request_digest {
                    return Err(AppError::conflict(
                        "Applet revoke key is bound to another request",
                    )
                    .with_wire_code("duplicate_conflict"));
                }
                serde_json::from_value::<AppletRevokeResponseBody>(record.response_body)
                    .map_err(|e| AppError::internal(e.to_string()))
            })
            .transpose()
    };
    if let Some(receipt) = replay().await? {
        return json_ok(receipt);
    }
    let record = applet_record(
        state,
        &applet_id,
        revoke.service_id.as_str(),
        &revoke.effective_scope,
    )
    .await?
    .ok_or_else(|| AppError::not_found("applet is not registered"))?;
    validate_revoke_scope(&record, &revoke.effective_scope)?;
    crate::boxed_future(|| require_realm_admin(state, &session, &revoke.effective_scope)).await?;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: record.portal_realm_id.clone(),
    };
    let head = state
        .authority_commits()
        .stream_head(&stream)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::conflict("Realm head unavailable"))?;
    let preview = AppletRevokePreviewRequestBody {
        service_id: revoke.service_id.clone(),
        effective_scope: revoke.effective_scope.clone(),
        reason_code: revoke.reason_code.clone(),
        revoke_mode: revoke.revoke_mode,
    };
    let plan = match crate::boxed_future(|| build_revoke_plan(state, &record, &preview)).await {
        Ok(preview) => preview.revoke_plan,
        Err(error) => {
            if let Some(receipt) = replay().await? {
                return json_ok(receipt);
            }
            return Err(error);
        }
    };
    if arkret_canonical::canonical_sha256(&plan).map_err(|e| AppError::internal(e.to_string()))?
        != revoke.revoke_plan_digest.as_str()
    {
        if let Some(receipt) = replay().await? {
            return json_ok(receipt);
        }
        return Err(AppError::conflict("revoke plan changed; preview again")
            .with_wire_code("failed_precondition"));
    }
    validate_revoke_submissions(&admin_actor, &plan, &revoke)?;
    let now = arkret_canonical::Timestamp::now();
    let unit = coland_storage::AppletRevokeCommit {
        plan,
        head,
        expected: encode_applet_record(&record)?,
        approvals: Vec::new(),
        budgets: Vec::new(),
        idempotency: coland_storage::IdempotencyRecord {
            authenticated_actor: admin_actor.clone(),
            operation: operation.to_owned(),
            idempotency_key: key.clone(),
            request_hash: request_digest.clone(),
            response_status: 200,
            response_body: Value::Null,
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_hours(30 * 24),
        },
    };
    match crate::boxed_future(|| crate::state::commit_applet_revoke(state, &session, &revoke, unit))
        .await
    {
        Ok(outcome) => json_ok(outcome),
        Err(error) => {
            if let Some(receipt) = replay().await? {
                return json_ok(receipt);
            }
            if error.to_string().contains("failed_precondition") {
                return Err(AppError::conflict("revoke plan changed; preview again")
                    .with_wire_code("failed_precondition"));
            }
            use crate::routing::events::event_log::{
                guarded_unit_error, submit_one_error_to_app_error,
            };
            let mapped = guarded_unit_error(error);
            Err(submit_one_error_to_app_error(
                "Applet revoke",
                mapped.status(),
                mapped.code(),
                "atomic Applet revoke rejected",
            ))
        }
    }
}

fn validate_revoke_scope(
    record: &AppletRecord,
    effective_scope: &arkret_wire::ScopeRef,
) -> Result<(), AppError> {
    let scope_realm = effective_scope_realm_id(effective_scope);
    if record.portal_realm_id.as_str() != scope_realm || &record.effective_scope != effective_scope
    {
        return Err(
            AppError::conflict("effective_scope does not match active applet install")
                .with_internal_reason("applet_effective_scope_mismatch"),
        );
    }
    Ok(())
}

fn revoke_mode_fences_runtime(mode: AppletRevokeMode) -> bool {
    matches!(
        mode,
        AppletRevokeMode::RevokeAll | AppletRevokeMode::RevokeRuntimeOnly
    )
}

fn widget_install_selector(record: &AppletRecord) -> coland_storage::AppletWidgetInstallSelector {
    coland_storage::AppletWidgetInstallSelector {
        applet_id: record.applet_id.clone(),
        effective_scope: record.effective_scope.clone(),
        registration_event_ref: record.install_response.registration_event_ref.clone(),
        registration_epoch: record.package.registration_epoch.clone(),
    }
}

async fn build_revoke_plan(
    state: &AppState,
    record: &AppletRecord,
    preview: &AppletRevokePreviewRequestBody,
) -> Result<AppletRevokePreviewResponseBody, AppError> {
    let inventory = state
        .authority_commits()
        .applet_revoke_inventory(
            &widget_install_selector(record),
            &record.package.service_id,
            preview.revoke_mode,
        )
        .await
        .map_err(incomplete_managed_membership_projection)?;
    let widget_token_refs = inventory.widget_tokens;
    let package = &record.package;
    let mut capability_revocations = Vec::new();
    let mut membership_removals = Vec::new();
    if revoke_mode_fences_runtime(preview.revoke_mode) {
        for (grant_id, expected_commit_id) in inventory.revisions {
            capability_revocations.push(AppletCapabilityRevokeIntent {
                event_kind: EventKind::CapabilityRevoke.as_str().to_owned(),
                grant_id,
                expected_commit_id,
                registration_epoch: package.registration_epoch.clone(),
                reason_code: preview.reason_code.clone(),
            });
        }
        membership_removals =
            exact_managed_membership_removals(inventory.members, record, &preview.reason_code)?;
    }
    capability_revocations
        .sort_by(|left, right| left.grant_id.as_str().cmp(right.grant_id.as_str()));
    membership_removals.sort_by(|left, right| left.member_id.cmp(&right.member_id));
    if capability_revocations.len() > 64
        || membership_removals.len() > 64
        || widget_token_refs.len() > 256
    {
        return Err(
            AppError::conflict("Applet revoke inventory exceeds the atomic plan limit")
                .with_wire_code("failed_precondition"),
        );
    }
    let registration = &record.install_response.registration_event_ref;
    let plan = AppletRevokePlan {
        registration_event_id: registration.clone(),
        planned_fence_refs: AppletRevokePlan::fences(
            registration,
            preview.revoke_mode,
            record.status == "revoked",
            record.widget_fenced,
        ),
        applet_id: record.applet_id.clone(),
        service_id: record.package.service_id.clone(),
        effective_scope: preview.effective_scope.clone(),
        registration_epoch: package.registration_epoch.clone(),
        reason_code: preview.reason_code.clone(),
        revoke_mode: preview.revoke_mode,
        capability_revocations,
        membership_removals,
        widget_token_refs,
    };
    Ok(AppletRevokePreviewResponseBody { revoke_plan: plan })
}

fn incomplete_managed_membership_projection(detail: impl std::fmt::Display) -> AppError {
    AppError::conflict(format!(
        "Applet managed membership projection is incomplete: {detail}"
    ))
    .with_internal_reason("applet_install_projection_incomplete")
}

fn exact_managed_membership_removals(
    current_members: Vec<arkret_wire::CommittedEventFullView>,
    record: &AppletRecord,
    reason_code: &arkret_wire::ReasonCode,
) -> Result<Vec<AppletMembershipRemoveIntent>, AppError> {
    let mut removals = Vec::new();
    for accepted in current_members {
        let event = accepted.event;
        let member = match event.kind {
            EventKind::MemberState => serde_json::from_value::<arkret_wire::ActorId>(
                event
                    .payload
                    .get("member_actor_id")
                    .cloned()
                    .unwrap_or(Value::Null),
            )
            .map_err(incomplete_managed_membership_projection)?,
            EventKind::InviteAccept => event.actor_id.clone(),
            _ => {
                return Err(incomplete_managed_membership_projection(
                    "durable current is not a membership join",
                ));
            }
        };
        // The durable read verifies the current manager and winning membership
        // under the same Realm authority lock, including partial Service changes.
        let projected_member = member.to_string();
        let managed_actor_ids = std::collections::BTreeSet::from([member]);
        let membership_event_ref = event.event_id.to_string();
        if let Some(intent) = classify_current_managed_membership(
            record.applet_id.as_str(),
            &record.effective_scope,
            &managed_actor_ids,
            &projected_member,
            &membership_event_ref,
            &event,
            reason_code,
        )? {
            removals.push(intent);
        }
    }
    removals.sort_by(|left, right| left.member_id.cmp(&right.member_id));
    Ok(removals)
}

#[allow(clippy::too_many_arguments)]
fn classify_current_managed_membership(
    applet_id: &str,
    effective_scope: &arkret_wire::ScopeRef,
    managed_actor_ids: &std::collections::BTreeSet<arkret_wire::ActorId>,
    projected_member: &str,
    membership_event_ref: &str,
    event: &arkret_wire::Event,
    reason_code: &arkret_wire::ReasonCode,
) -> Result<Option<AppletMembershipRemoveIntent>, AppError> {
    // common-fields.md section 4.5: `leave -> join` is either the member's own
    // `ak.member.state{join}` or the exact target's `ak.invite.accept`. An
    // accepted invite joins its own author, so the Event actor is the member.
    let (member_id, joins) = match event.kind {
        EventKind::MemberState => {
            let member_id = event
                .payload
                .get("member_actor_id")
                .cloned()
                .and_then(|value| serde_json::from_value::<arkret_wire::ActorId>(value).ok())
                .ok_or_else(|| {
                    incomplete_managed_membership_projection(format!(
                        "winning membership Event {membership_event_ref} has no complete member_id"
                    ))
                })?;
            let joins = event.payload.get("membership").and_then(Value::as_str) == Some("join");
            (member_id, joins)
        }
        EventKind::InviteAccept => {
            let invitee_matches = match event.payload.get("invitee_account_id") {
                None => true,
                Some(value) => serde_json::from_value::<arkret_wire::AccountId>(value.clone())
                    .ok()
                    .is_some_and(|invitee| event.actor_id.as_account_id() == Some(&invitee)),
            };
            (event.actor_id.clone(), invitee_matches)
        }
        _ => {
            return Err(incomplete_managed_membership_projection(format!(
                "winning membership Event {membership_event_ref} is not a membership join"
            )));
        }
    };
    let current_generation_matches = event.event_id.as_str() == membership_event_ref
        && joins
        && event
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            == *effective_scope
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
        && member_id.to_string() == projected_member;
    if !current_generation_matches {
        return Err(incomplete_managed_membership_projection(format!(
            "current membership cell and winning Event {membership_event_ref} disagree"
        )));
    }

    let applet_matches =
        event.applet_id.as_ref().map(ToString::to_string).as_deref() == Some(applet_id);
    let scope_matches = event.scope_ref == *effective_scope;

    if !scope_matches {
        return Ok(None);
    }
    if !applet_matches {
        return Ok(None);
    }
    if !managed_actor_ids.contains(&member_id) {
        return Err(incomplete_managed_membership_projection(format!(
            "membership Event {membership_event_ref} targets an actor absent from the durable Bot/Ghost projection"
        )));
    }

    Ok(Some(AppletMembershipRemoveIntent {
        event_kind: EventKind::MemberState.as_str().to_owned(),
        member_id,
        membership: AppletManagedMembershipRemoval::Leave,
        reason_code: reason_code.clone(),
    }))
}

fn validate_revoke_submissions(
    admin_actor: &arkret_wire::ActorId,
    plan: &AppletRevokePlan,
    revoke: &AppletRevokeRequestBody,
) -> Result<(), AppError> {
    if revoke.revoke_mode == AppletRevokeMode::RevokeWidgetOnly
        && (!revoke.capability_revoke_events.is_empty()
            || !revoke.membership_state_events.is_empty())
    {
        return Err(AppError::schema_violation(
            "Widget-only revoke cannot carry Events",
        ));
    }
    let expected_grants = plan
        .capability_revocations
        .iter()
        .map(|intent| (intent.grant_id.clone(), intent))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut submitted_grants = std::collections::BTreeSet::new();
    for (index, submission) in revoke.capability_revoke_events.iter().enumerate() {
        let event = &submission.event;
        if event.kind != EventKind::CapabilityRevoke
            || &event.actor_id != admin_actor
            || event.scope_ref
                != arkret_wire::ScopeRef::realm(
                    plan.effective_scope
                        .require_realm_id()
                        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
                        .clone(),
                )
        {
            return Err(AppError::param_invalid(
                "capability revoke Event kind, actor, or scope does not match the plan",
            ));
        }
        let payload = &event.payload;
        let grant_id = payload
            .get("grant_id")
            .cloned()
            .and_then(|value| serde_json::from_value::<arkret_wire::GrantId>(value).ok())
            .ok_or_else(|| AppError::param_invalid("capability revoke payload lacks grant_id"))?;
        let expected = expected_grants.get(&grant_id).ok_or_else(|| {
            AppError::conflict("capability revoke Event target is absent from the current plan")
                .with_wire_code("failed_precondition")
        })?;
        let submitted_revision = payload
            .get("expected_commit_id")
            .cloned()
            .and_then(|value| serde_json::from_value::<arkret_wire::StreamCommitId>(value).ok())
            .ok_or_else(|| {
                AppError::param_invalid("capability revoke payload lacks expected_commit_id")
            })?;
        if submitted_revision != expected.expected_commit_id {
            return Err(AppError::conflict(
                "capability revoke expected_commit_id does not match the current plan",
            )
            .with_wire_code("failed_precondition"));
        }
        if payload.get("reason").and_then(Value::as_str) != Some(expected.reason_code.as_str()) {
            return Err(AppError::param_invalid(
                "capability revoke reason does not match the plan",
            ));
        }
        if plan
            .capability_revocations
            .get(index)
            .map(|intent| &intent.grant_id)
            != Some(&grant_id)
            || !submitted_grants.insert(grant_id)
        {
            return Err(AppError::param_invalid(
                "duplicate capability revoke target",
            ));
        }
    }
    if submitted_grants != expected_grants.keys().cloned().collect() {
        return Err(AppError::conflict(
            "capability revoke Event set does not exactly match the current plan",
        )
        .with_wire_code("failed_precondition"));
    }

    let expected_members = plan
        .membership_removals
        .iter()
        .map(|intent| {
            (
                intent.member_id.clone(),
                match intent.membership {
                    AppletManagedMembershipRemoval::Leave => "leave",
                }
                .to_owned(),
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut submitted_members = std::collections::BTreeSet::new();
    for (index, submission) in revoke.membership_state_events.iter().enumerate() {
        let event = &submission.event;
        if event.kind != EventKind::MemberState
            || &event.actor_id != admin_actor
            || event.scope_ref != plan.effective_scope
        {
            return Err(AppError::param_invalid(
                "membership Event kind, actor, or scope does not match the plan",
            ));
        }
        let payload = &event.payload;
        let member_id = payload
            .get("member_actor_id")
            .cloned()
            .and_then(|value| serde_json::from_value::<arkret_wire::ActorId>(value).ok())
            .ok_or_else(|| {
                AppError::param_invalid("membership payload lacks a complete member_id Actor")
            })?;
        let membership = payload
            .get("membership")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::param_invalid("membership payload lacks membership"))?;
        if membership != "leave"
            || payload.get("reason").and_then(Value::as_str) != Some(plan.reason_code.as_str())
        {
            return Err(AppError::param_invalid(
                "membership transition or reason does not match the plan",
            ));
        }
        if plan
            .membership_removals
            .get(index)
            .map(|intent| &intent.member_id)
            != Some(&member_id)
            || !submitted_members.insert((member_id, membership.to_owned()))
        {
            return Err(AppError::param_invalid(
                "duplicate membership revoke target",
            ));
        }
    }
    if submitted_members != expected_members {
        return Err(AppError::conflict(
            "membership Event set does not exactly match the current plan",
        )
        .with_wire_code("failed_precondition"));
    }
    Ok(())
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.edge.applet.transaction.command.submit",
        tags("extensions")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.edge.applet.transaction.command.submit.v1"))]
async fn transaction_endpoint(
    body: JsonBody<AppletTransactionRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletTransactionResponseBody> {
    let state = depot
        .get_typed::<AppState>()
        .expect("state injected")
        .clone();
    let idempotency_key = idempotency_key(req)
        .ok_or_else(|| AppError::param_missing("Idempotency-Key header is required"))?;
    if idempotency_key.len() > 128 {
        return Err(AppError::param_invalid(
            "Idempotency-Key length exceeds 128 bytes",
        ));
    }
    let AppletTransactionRequestBody::Events(transaction) = body.into_inner() else {
        return Err(AppError::schema_violation(
            "managed Actor authoring completion is allowed only from Station to Applet",
        ));
    };
    transaction
        .validate()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    // The route hoop verifies the per-delivery RFC 9421 source signature
    // against the raw canonical body before this typed extractor or any event
    // processing runs. A successful verification is consumed exactly once.
    let verified = depot
        .remove_typed::<VerifiedAppletServiceSignature>()
        .map_err(|_| AppError::internal("verified applet transaction signature is unavailable"))?;
    let outcome =
        process_verified_transaction(&state, transaction, &idempotency_key, verified).await?;
    json_ok(outcome)
}

#[cfg(test)]
mod revoke_atomic_tests {
    use arkret_wire::Hash;

    use super::*;

    const APPLET_ID: &str = "ak:applet:01904100-0000-7000-8000-000000000001";
    const REALM_ID: &str = "ak:realm:AXqIXbu56hFXteZXtkBsqJxy_puV4mhSv1U0ZkUldxAL";
    const TARGET_GRANT: &str = "ak:grant:AXqIXbu56hFXteZXtkBsqJxy_puV4mhSv1U0ZkUldxAL";

    fn admin_actor(station: &str) -> arkret_wire::ActorId {
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:admin-a.example").unwrap(),
            arkret_wire::DidCoreId::new(station).unwrap(),
        ))
    }

    fn realm_scope() -> arkret_wire::ScopeRef {
        arkret_wire::ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::new(REALM_ID).unwrap(),
        }
    }

    fn managed_bot() -> arkret_wire::ActorId {
        arkret_wire::ActorId::realm(arkret_wire::RealmActorId::from_creation(
            arkret_wire::RealmId::new(REALM_ID).unwrap(),
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [77; 32]),
        ))
    }

    fn current_join_event(
        scope: arkret_wire::ScopeRef,
        member: &arkret_wire::ActorId,
        grant: &str,
    ) -> arkret_wire::Event {
        let mut event = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::MemberState.as_str(),
            scope,
            member.clone(),
            json!({"member_actor_id": member, "membership": "join"}),
            "2026-10-21T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap();
        event.applet_id = Some(arkret_wire::AppletId::new(APPLET_ID).unwrap());
        event.authorization_ref = Some(arkret_wire::AuthorizationRef::new(grant).unwrap());
        event
            .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        event
    }

    #[test]
    fn exact_current_membership_generation_is_removed_and_cross_realm_winner_is_refused() {
        let target_scope = realm_scope();
        let member = managed_bot();
        let managed = std::collections::BTreeSet::from([member.clone()]);
        let reason = arkret_wire::ReasonCode::from_wire("requested_by_admin");
        let event = current_join_event(target_scope.clone(), &member, TARGET_GRANT);
        let intent = classify_current_managed_membership(
            APPLET_ID,
            &target_scope,
            &managed,
            &member.to_string(),
            event.event_id.as_str(),
            &event,
            &reason,
        )
        .unwrap()
        .unwrap();
        assert_eq!(intent.member_id, member);
        assert_eq!(intent.membership, AppletManagedMembershipRemoval::Leave);

        let other_scope = arkret_wire::ScopeRef::realm(arkret_wire::RealmId::from_event_id(
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [78; 32]),
        ));
        let other = current_join_event(other_scope, &member, TARGET_GRANT);
        let error = classify_current_managed_membership(
            APPLET_ID,
            &target_scope,
            &managed,
            &member.to_string(),
            other.event_id.as_str(),
            &other,
            &reason,
        )
        .unwrap_err();
        assert_eq!(error.code, arkret_wire::ErrorCode::FailedPrecondition);
        assert_eq!(
            error.reason_detail.as_deref(),
            Some("applet_install_projection_incomplete")
        );
    }

    #[test]
    fn managed_actor_invite_acceptance_is_a_current_join_generation() {
        let scope = realm_scope();
        let member = managed_bot();
        let reason = arkret_wire::ReasonCode::from_wire("requested_by_admin");
        let mut accept = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::InviteAccept.as_str(),
            scope.clone(),
            member.clone(),
            json!({
                "invite_id": "ak:invite:AXqIXbu56hFXteZXtkBsqJxy_puV4mhSv1U0ZkUldxAL",
                "expected_state": "pending",
            }),
            "2026-10-21T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap();
        accept.applet_id = Some(arkret_wire::AppletId::new(APPLET_ID).unwrap());
        accept.authorization_ref = Some(arkret_wire::AuthorizationRef::new(TARGET_GRANT).unwrap());
        let managed = std::collections::BTreeSet::from([member.clone()]);
        let intent = classify_current_managed_membership(
            APPLET_ID,
            &scope,
            &managed,
            &member.to_string(),
            accept.event_id.as_str(),
            &accept,
            &reason,
        )
        .unwrap()
        .unwrap();
        assert_eq!(intent.member_id, member);
        assert_eq!(intent.membership, AppletManagedMembershipRemoval::Leave);

        let mut foreign_invitee = accept.clone();
        foreign_invitee.payload.insert(
            "invitee_account_id".to_owned(),
            json!(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:service-a.example").unwrap(),
            )),
        );
        assert!(
            classify_current_managed_membership(
                APPLET_ID,
                &scope,
                &managed,
                &member.to_string(),
                foreign_invitee.event_id.as_str(),
                &foreign_invitee,
                &reason,
            )
            .is_err()
        );
    }

    #[test]
    fn exact_install_membership_rejects_missing_gateway_projection_and_ignores_other_applet() {
        let scope = realm_scope();
        let gateway = managed_bot();
        let ghost = arkret_wire::ActorId::ghost(arkret_wire::RealmGhostId::from_creation(
            arkret_wire::RealmId::new(REALM_ID).unwrap(),
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [79; 32]),
        ));
        let reason = arkret_wire::ReasonCode::from_wire("requested_by_admin");
        let event = current_join_event(scope.clone(), &gateway, TARGET_GRANT);
        // A represented Ghost does not supply the gateway's own membership.
        assert!(
            classify_current_managed_membership(
                APPLET_ID,
                &scope,
                &std::collections::BTreeSet::from([ghost]),
                &gateway.to_string(),
                event.event_id.as_str(),
                &event,
                &reason,
            )
            .is_err()
        );

        let mut other_applet = current_join_event(scope.clone(), &gateway, TARGET_GRANT);
        other_applet.applet_id = Some(
            arkret_wire::AppletId::new("ak:applet:01904100-0000-7000-8000-000000000002".to_owned())
                .unwrap(),
        );
        assert!(
            classify_current_managed_membership(
                APPLET_ID,
                &scope,
                &std::collections::BTreeSet::from([gateway.clone()]),
                &gateway.to_string(),
                other_applet.event_id.as_str(),
                &other_applet,
                &reason,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn revoke_submissions_bind_the_full_admin_and_member_actors() {
        let actor = admin_actor("ak:did_core:web:service-a.example");
        let member = managed_bot();
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::new(
                "ak:realm:AXqIXbu56hFXteZXtkBsqJxy_puV4mhSv1U0ZkUldxAL",
            )
            .unwrap(),
        };
        let event = arkret_wire::test_support::raw_event(
            EventKind::MemberState.as_str(),
            scope.clone(),
            actor.signing_principal_id().unwrap().clone(),
            actor.as_account_id().unwrap().station_id.clone(),
            json!({"member_actor_id": member, "membership": "leave", "reason": "requested_by_admin"}),
        )
        .unwrap();
        let plan: AppletRevokePlan = serde_json::from_value(json!({
            "applet_id": "ak:applet:01904100-0000-7000-8000-000000000001",
            "service_id": "ak:did_core:webvh:zservice",
            "effective_scope": scope,
            "registration_epoch": format!("sha256:{}", "a".repeat(64)),
            "reason_code": "requested_by_admin",
            "revoke_mode": "revoke_runtime_only",
            "capability_revocations": [],
            "membership_removals": [{"event_kind": "ak.member.state", "member_actor_id": member, "membership": "leave", "reason_code": "requested_by_admin"}],
            "registration_event_id": "ak:event:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
            "planned_fence_refs": [{
                "registration_event_id": "ak:event:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
                "fence_scope": "runtime"
            }],
            "widget_token_refs": []
        })).unwrap();
        let mut request = AppletRevokeRequestBody {
            service_id: plan.service_id.clone(),
            revoke_plan_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
            effective_scope: scope,
            reason_code: plan.reason_code.clone(),
            revoke_mode: plan.revoke_mode,
            capability_revoke_events: Vec::new(),
            membership_state_events: vec![arkret_wire::EventAdmissionSubmission::new(event)],
        };
        assert!(validate_revoke_submissions(&actor, &plan, &request).is_ok());
        assert!(
            validate_revoke_submissions(
                &admin_actor("ak:did_core:web:service-b.example"),
                &plan,
                &request,
            )
            .is_err()
        );
        let original = request.membership_state_events[0].event.payload.clone();
        assert!(member.signing_principal_id().is_none());
        let bot = member.as_realm_actor_id().unwrap();
        let other_realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [78; 32],
        ));
        for wrong in [
            json!(bot.bot_id),
            json!(arkret_wire::ActorId::realm(
                arkret_wire::RealmActorId::new(other_realm, bot.bot_id.clone()).unwrap()
            )),
            json!(arkret_wire::ActorId::service(plan.service_id.clone())),
            json!(actor),
        ] {
            request.membership_state_events[0]
                .event
                .payload
                .insert("member_actor_id".to_owned(), wrong);
            assert!(validate_revoke_submissions(&actor, &plan, &request).is_err());
        }
        request.membership_state_events[0].event.payload = original;
        request.membership_state_events[0]
            .event
            .payload
            .remove("member_actor_id");
        request.membership_state_events[0]
            .event
            .payload
            .insert("actor_id".to_owned(), json!(member));
        assert!(validate_revoke_submissions(&actor, &plan, &request).is_err());
    }

    #[test]
    fn stale_capability_revision_is_rejected_before_any_effect() {
        let actor = admin_actor("ak:did_core:web:service-a.example");
        let scope = realm_scope();
        let expected_commit_id =
            json!("ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4");
        let plan: AppletRevokePlan = serde_json::from_value(json!({
            "applet_id": APPLET_ID,
            "service_id": "ak:did_core:web:applet.example",
            "effective_scope": scope,
            "registration_epoch": format!("sha256:{}", "a".repeat(64)),
            "reason_code": "requested_by_admin",
            "revoke_mode": "revoke_runtime_only",
            "capability_revocations": [{
                "event_kind": "ak.capability.revoke",
                "grant_id": TARGET_GRANT,
                "expected_commit_id": expected_commit_id,
                "registration_epoch": format!("sha256:{}", "a".repeat(64)),
                "reason_code": "requested_by_admin"
            }],
            "membership_removals": [],
            "registration_event_id": "ak:event:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
            "planned_fence_refs": [{
                "registration_event_id": "ak:event:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
                "fence_scope": "runtime"
            }],
            "widget_token_refs": []
        }))
        .unwrap();
        let mut event = arkret_wire::test_support::raw_event(
            EventKind::CapabilityRevoke.as_str(),
            realm_scope(),
            actor.signing_principal_id().unwrap().clone(),
            actor.as_account_id().unwrap().station_id.clone(),
            json!({
                "grant_id": TARGET_GRANT,
                "expected_commit_id": expected_commit_id,
                "reason": "requested_by_admin"
            }),
        )
        .unwrap();
        event.actor_id = actor.clone();
        let mut request = AppletRevokeRequestBody {
            service_id: plan.service_id.clone(),
            revoke_plan_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
            effective_scope: realm_scope(),
            reason_code: plan.reason_code.clone(),
            revoke_mode: plan.revoke_mode,
            capability_revoke_events: vec![arkret_wire::EventAdmissionSubmission::new(event)],
            membership_state_events: Vec::new(),
        };
        assert!(validate_revoke_submissions(&actor, &plan, &request).is_ok());

        request.capability_revoke_events[0].event.payload.insert(
            "expected_commit_id".to_owned(),
            json!(arkret_wire::StreamCommitId::from_digest([40; 32])),
        );
        let error = validate_revoke_submissions(&actor, &plan, &request).unwrap_err();
        assert_eq!(error.wire_code(), "failed_precondition");
    }

    #[test]
    fn install_failures_preserve_actionable_reasons_without_disclosing_state() {
        for (reason, code, status, expected) in [
            ("duplicate_conflict", "duplicate_conflict", 409, None),
            (
                "commit_revision_mismatch",
                "failed_precondition",
                409,
                Some("commit_revision_mismatch"),
            ),
            (
                "capability_denied",
                "capability_denied",
                403,
                Some("applet_registration_unauthorized"),
            ),
            (
                "revision_unavailable",
                "temporarily_unavailable",
                503,
                Some("revision_unavailable"),
            ),
        ] {
            let error = install_preflight_error(coland_services::ServiceError::Conflict(format!(
                "{reason}: sensitive-current-commit"
            )));
            assert_eq!(error.wire_code(), code);
            assert_eq!(error.http_status().as_u16(), status);
            assert_eq!(error.reason_code.as_deref(), expected);
            assert!(!error.message.contains("sensitive-current-commit"));
        }
        let error = plan_mismatch();
        assert_eq!(error.wire_code(), "failed_precondition");
        assert_eq!(error.http_status(), StatusCode::CONFLICT);
        assert_eq!(
            error.reason_code.as_deref(),
            Some("applet_install_plan_mismatch")
        );
    }

    #[test]
    fn widget_only_never_fences_the_runtime() {
        assert!(!revoke_mode_fences_runtime(
            AppletRevokeMode::RevokeWidgetOnly
        ));
        assert!(revoke_mode_fences_runtime(
            AppletRevokeMode::RevokeRuntimeOnly
        ));
    }

    #[test]
    fn exact_ghost_query_preserves_tuple_and_rejects_ambiguous_keys() {
        let raw = "applet_id=ak%3Aapplet%3A01904100-0000-7000-8000-000000000001&realm_id=ak%3Arealm%3AAcDBmaLJmexYp8de9kbZez_sjHqo3WTTKGdS8F_Tamb6&protocol=slack&external_instance_id=T123&external_id=U%2B123";
        assert_eq!(ghost_query(raw).unwrap().external_id, "U+123");
        for suffix in ["&external%5Fid=another", "&limit=10", "%FF", "%", "%zz"] {
            assert!(ghost_query(&format!("{raw}{suffix}")).is_err());
        }
    }
}

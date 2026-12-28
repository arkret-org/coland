//! Blob upload + download handlers.
//!
//! Surfaces:
//! - `POST /_arkret/self/blobs/upload`         — `ak.self.blob.command.upload.v1`: the closed
//!   `blob-operations.schema.json#/$defs/blob_upload_request_body` carried as `multipart/form-data`
//!   parts (and nowhere else), normalises MIME / filename, enforces per-actor / per-Realm /
//!   per-upload quotas.
//! - `HEAD /_arkret/self/blobs/{blob_ref}`            — metadata + size for range planning
//! - `GET  /_arkret/self/blobs/{blob_ref}`            — content (supports `Range` and the
//!   `?purpose=` discriminator)
//!
//! Blob metadata carries the parent scope. Storing bytes on the
//! uploader's own Station forwards nothing to a third-party service, so the
//! upload is not a `plaintext_visible_services` decision (`sync/service-surface.md`
//! §5.4, `conformance/conformance-profiles.md`).

use arkret_canonical as canonical;
#[cfg(test)]
use arkret_identifiers::DidCoreId;
use arkret_identifiers::{BlobRef, RealmId};
use arkret_models_collaboration::objects::blob::{
    BlobPresignRequestBody, BlobPresignResponseBody, BlobStorageEncryption, BlobUploadResponseBody,
    BlobVisibility,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::delivery::BlobState as BlobRecord;
use coland_services::identity::SessionIdentityState as SessionRecord;
use coland_storage::{BlobPresignAccess, BlobPresignDenial, BlobPresignGrant};
use futures_util::StreamExt as _;
use salvo::extract::JsonBody;
use salvo::http::{Method, ParseError, StatusCode};
use salvo::prelude::*;
use serde_json::{Value, json};

use super::{
    append_audit_log, auth_or_render, authenticated_session, is_valid_sha256_hex, now, query_param,
    render_error, sha256_hex,
};
use crate::state::AppState;

pub(super) fn router() -> Router {
    Router::new()
        .hoop(native_blob_credentials)
        .push(Router::with_path("blobs/upload").post(blob_upload))
        .push(Router::with_path("blobs/presign").post(blob_presign))
        .push(
            Router::with_path("blobs/{blob_ref}")
                .get(blob_get)
                .head(blob_get),
        )
}

#[handler]
pub(crate) async fn normalize_blob_head_errors(req: &mut Request, res: &mut Response) {
    if req.method() == Method::HEAD
        && req
            .uri()
            .path()
            .strip_prefix("/_arkret/self/blobs/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        res.after_response_hook(|_, res| {
            if res
                .status_code
                .is_some_and(|status| status.is_client_error() || status.is_server_error())
            {
                discard_blob_head_error(res);
            }
        });
    }
}

#[handler]
async fn native_blob_credentials(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    if req.headers().contains_key("arkret-managed-device") {
        if req.method() == Method::POST && req.uri().path().ends_with("/blob/upload") {
            // The signature verifier reads and caches the exact multipart
            // body before the upload parser runs.
            req.set_secure_max_size(MAX_BLOB_UPLOAD_FORM_BYTES);
        }
        crate::routing::identity::session_pop::verify_session_pop
            .handle(req, depot, res, ctrl)
            .await;
    } else {
        ctrl.call_next(req, depot, res).await;
    }
}

pub(super) async fn blob_session_has_realm_membership(
    state: &AppState,
    realm_id: &str,
    session: &SessionRecord,
) -> Result<bool, AppError> {
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    let Ok(realm_id) = RealmId::new(realm_id.to_owned()) else {
        return Ok(false);
    };
    state
        .authority_commits()
        .accepted_realm_reader(&realm_id, &actor)
        .await
        .map_err(|error| AppError::internal(format!("Realm membership lookup failed: {error}")))
}

pub(super) fn parse_blob_scope(
    value: &str,
    canonical: bool,
) -> Result<arkret_wire::ScopeRef, &'static str> {
    let scope: arkret_wire::ScopeRef =
        serde_json::from_str(value).map_err(|_| "invalid Blob scope")?;
    if !matches!(scope, arkret_wire::ScopeRef::Realm { .. })
        || canonical
            && arkret_canonical::canonical_json_bytes(&scope).map_err(|_| "invalid Blob scope")?
                != value.as_bytes()
    {
        return Err("Blob scope requires a canonical Realm");
    }
    Ok(scope)
}

pub(super) async fn blob_scope_allowed(
    state: &AppState,
    session: &SessionRecord,
    scope: &arkret_wire::ScopeRef,
    encrypted: bool,
) -> Result<bool, AppError> {
    if state
        .authority_commits()
        .sidecar_private_realm_id(scope)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .is_some()
    {
        return Ok(
            protected_access(state, session, scope, None, Some(encrypted)).await? == Some(true),
        );
    }
    match scope {
        arkret_wire::ScopeRef::Realm { realm_id } => {
            blob_session_has_realm_membership(state, realm_id.as_str(), session).await
        }
        _ => Ok(false),
    }
}

async fn protected_access(
    state: &AppState,
    session: &SessionRecord,
    scope: &arkret_wire::ScopeRef,
    reference: Option<&BlobRef>,
    upload_encrypted: Option<bool>,
) -> Result<Option<bool>, AppError> {
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    let endpoint = if let Some(device) = session.human_device_id() {
        arkret_wire::EndpointId::Device {
            device_id: device
                .parse()
                .map_err(|_| AppError::not_found("blob not found"))?,
        }
    } else if let Some(agent) = session.agent_session()
        && let arkret_models_identity::session_credential::SessionGrantHolderBinding::AgentRuntime {
            verification_method,
            ..
        } = &agent.metadata.holder_binding
    {
        arkret_wire::EndpointId::AgentRuntime {
            verification_method: verification_method.clone(),
        }
    } else {
        return Ok(Some(false));
    };
    state
        .authority_commits()
        .protected_blob_access(scope, &actor, &endpoint, reference, upload_encrypted)
        .await
        .map_err(|_| AppError::not_found("blob not found"))
}

pub(super) fn blob_upload_response_body(
    blob_ref: String,
    size_bytes: u64,
    media_type: String,
) -> Result<BlobUploadResponseBody, AppError> {
    let blob_ref = BlobRef::new(blob_ref)
        .map_err(|error| AppError::internal(format!("blob_ref construction failed: {error}")))?;
    Ok(BlobUploadResponseBody {
        blob_ref,
        size_bytes,
        media_type: Some(media_type),
    })
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.blob.upload"))]
async fn blob_upload(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let native = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    let session = if native.is_some() {
        None
    } else {
        let Some(session) = auth_or_render(state, req, res).await else {
            return;
        };
        Some(session)
    };
    let Some(key) = creation_key(req, res) else {
        return;
    };
    let upload = match read_blob_upload_request(req).await {
        Ok(upload) => upload,
        Err(error) => {
            render_error(res, error.status, error.code, error.message.as_str());
            return;
        }
    };
    let bytes = upload.content;
    let size = bytes.len();
    if u64::try_from(size).ok() != Some(upload.size_bytes) {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "size_bytes must match the content part length",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return;
    }
    if size > MAX_BLOB_UPLOAD_BYTES {
        render_error(
            res,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "blob exceeds maximum size",
        );
        return;
    }
    let scope_ref = upload.scope_ref;
    if let Some(scope) = scope_ref.as_ref() {
        let is_sidecar = state
            .authority_commits()
            .sidecar_private_realm_id(scope)
            .await
            .ok()
            .flatten()
            .is_some();
        if is_sidecar && native.is_some() {
            render_error(
                res,
                StatusCode::FORBIDDEN,
                "capability_denied",
                "private attachments require a bound personal endpoint",
            );
            return;
        }
        if let Some(session) = session.as_ref()
            && !blob_scope_allowed(state, session, scope, upload.encryption.is_some())
                .await
                .unwrap_or(false)
        {
            render_error(
                res,
                StatusCode::FORBIDDEN,
                "capability_denied",
                "uploader is not authorized for this scope",
            );
            return;
        }
    }
    let realm_id = scope_ref
        .as_ref()
        .and_then(arkret_wire::ScopeRef::as_realm_scope)
        .map(|id| id.as_str());
    let mut native_guard = if let Some(native) = native {
        let Some(realm) = realm_id
            .as_deref()
            .and_then(|realm| RealmId::new(realm).ok())
        else {
            render_error(
                res,
                StatusCode::NOT_FOUND,
                "not_found",
                "native upload needs an exact Realm",
            );
            return;
        };
        let input = coland_storage::AccountContentDeliveryInput {
            realms: vec![realm.clone()],
            native_blob_upload: Some(realm),
            ..Default::default()
        };
        match crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(
            state, native, input,
        )
        .await
        {
            Ok(guard) => Some(guard),
            Err(error) => {
                render_error(res, error.http_status(), error.wire_code(), &error.message);
                return;
            }
        }
    } else {
        None
    };
    let uploader = if let Some(session) = session.as_ref() {
        match crate::routing::identity::session_actor::validated_session_actor(state, session).await
        {
            Ok(actor) => Some(actor),
            Err(error) => {
                error.write(req, depot, res).await;
                return;
            }
        }
    } else {
        None
    };
    let actor = native
        .map(|native| native.authority.actor_id.to_string())
        .or_else(|| session.as_ref().map(|session| session.actor.clone()))
        .expect("authenticated uploader");
    if let Some(declared) = upload.content_digest.as_deref()
        && !blob_content_digest_matches(declared, &bytes)
    {
        crate::metrics::record_digest_mismatch("blob_upload_content_digest");
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "provided content_digest does not match blob content",
            arkret_wire::ReasonCode::BLOB_DIGEST_MISMATCH,
            None,
        );
        return;
    }
    // `crypto-media/media-and-blob.md` §2: the declared MIME and filename are
    // untrusted metadata. The parser checks any two declarations agree.
    let media_type = upload
        .media_type
        .or(upload.content_part_media_type)
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let filename = upload
        .filename
        .as_deref()
        .and_then(|filename| sanitize_blob_filename_value(filename).ok());
    let sha256 = sha256_hex(&bytes);
    let creator = native
        .map(|n| &n.authority.actor_id)
        .or(uploader.as_ref())
        .expect("authenticated upload creator");
    let key_hash = upload_key_hash(creator, &key);
    let mut intent = serde_json::json!({"media_type":media_type,"encryption":upload.encryption,"size_bytes":size,"content":{"size_bytes":size,"sha256":sha256}});
    if let Some(value) = &upload.filename {
        intent["filename"] = serde_json::json!(value);
    }
    if let Some(value) = &upload.content_digest {
        intent["content_digest"] = serde_json::json!(value);
    }
    if let Some(value) = &scope_ref {
        intent["scope_ref"] = serde_json::json!(value);
    }
    let digest = arkret_canonical::canonical_sha256(&intent).expect("validated blob metadata");
    let creation = Some((key_hash.as_str(), digest.as_str()));
    let mut blob_token = [0_u8; 33];
    blob_token[0] = 1;
    blob_token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&bytes));
    let blob_ref = arkret_identifiers::encode_digest_token("ak:blob:", blob_token);
    if !validate_existing_blob_classification(
        state,
        &blob_ref,
        scope_ref.as_ref(),
        upload.encryption,
        res,
    )
    .await
    {
        return;
    }
    let storage_key = state.deliveries().object_key_for_sha256(&sha256);
    if let Some(guard) = native_guard.as_mut()
        && !guard.prepare_handoff().await
    {
        render_error(
            res,
            StatusCode::NOT_FOUND,
            "not_found",
            "native upload authority expired",
        );
        return;
    }
    if let Err(error) = state.deliveries().put_object(&storage_key, bytes).await {
        render_error(
            res,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            &error.to_string(),
        );
        return;
    }
    let received_at = now();
    let record = BlobRecord {
        sha256: sha256.clone(),
        size_bytes: size as i64,
        storage_backend: state.deliveries().object_storage_backend_name(),
        storage_key: storage_key.clone(),
        media_type: media_type.clone(),
        filename: filename.clone(),
        scope_ref: scope_ref.clone(),
        encryption: upload.encryption,
        legal_hold: false,
        redacted: false,
        visibility: if scope_ref.is_some() {
            BlobVisibility::RealmBound
        } else {
            BlobVisibility::Public
        },
        uploaded_by: actor,
        created_at: received_at,
    };
    if let Some(guard) = native_guard {
        let reference = BlobRef::new(blob_ref.clone()).expect("computed BlobRef");
        let retained = match guard
            .commit_native_blob_upload(
                &reference,
                &record,
                MAX_BLOB_ACCOUNT_BYTES as u64,
                MAX_BLOB_REALM_BYTES as u64,
                creation,
            )
            .await
        {
            Ok(retained) => retained,
            Err(coland_storage::PersistenceError::Conflict(detail))
                if detail == "duplicate_conflict" =>
            {
                render_error(
                    res,
                    StatusCode::CONFLICT,
                    "duplicate_conflict",
                    "upload intent changed",
                );
                return;
            }
            Err(coland_storage::PersistenceError::Conflict(reason))
                if reason == "blob_quota_exceeded" =>
            {
                crate::error::render_error_with_reason_code(
                    res,
                    StatusCode::FORBIDDEN,
                    "quota_exceeded",
                    "Blob quota exceeded",
                    arkret_wire::ReasonCode::BLOB_QUOTA_EXCEEDED,
                    None,
                );
                return;
            }
            Err(coland_storage::PersistenceError::Conflict(_)) => {
                render_error(
                    res,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "native Blob binding is unavailable",
                );
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "native Blob metadata commit failed");
                render_error(
                    res,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "native Blob admission is unavailable",
                );
                return;
            }
        };
        match blob_upload_response_body(blob_ref, retained.size_bytes as u64, retained.media_type) {
            Ok(outcome) => res.render(Json(outcome)),
            Err(error) => render_error(res, error.http_status(), error.wire_code(), &error.message),
        }
        return;
    }
    let reference = match BlobRef::new(blob_ref.clone()) {
        Ok(reference) => reference,
        Err(error) => {
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                &error.to_string(),
            );
            return;
        }
    };
    let retained = match state
        .deliveries()
        .commit_blob_upload(
            &reference,
            record,
            MAX_BLOB_ACCOUNT_BYTES as u64,
            MAX_BLOB_REALM_BYTES as u64,
            (key_hash.as_str(), digest.as_str(), creator),
        )
        .await
    {
        Ok(retained) => retained,
        Err(error) if render_terminal_upload(res, &error) => return,
        Err(coland_services::ServiceError::Conflict(detail)) if detail == "duplicate_conflict" => {
            render_error(
                res,
                StatusCode::CONFLICT,
                "duplicate_conflict",
                "upload intent changed",
            );
            return;
        }
        Err(coland_services::ServiceError::Conflict(detail))
            if detail.starts_with("blob_quota_exceeded:") =>
        {
            crate::error::render_error_with_reason_code(
                res,
                StatusCode::FORBIDDEN,
                "quota_exceeded",
                &detail,
                arkret_wire::ReasonCode::BLOB_QUOTA_EXCEEDED,
                None,
            );
            return;
        }
        Err(coland_services::ServiceError::Conflict(detail)) => {
            render_error(res, StatusCode::CONFLICT, "failed_precondition", &detail);
            return;
        }
        Err(error) => {
            tracing::error!(%error, "failed to persist blob");
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                &error.to_string(),
            );
            return;
        }
    };
    let outcome = match blob_upload_response_body(
        blob_ref,
        retained.size_bytes as u64,
        retained.media_type,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                &error.to_string(),
            );
            return;
        }
    };
    res.render(Json(outcome));
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.blob.get"))]
async fn blob_get(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let native = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    if query_param(req, "blob_ref").is_some() {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "blob_ref must be in the path",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return;
    }
    let Some(blob_ref) = req.param::<String>("blob_ref") else {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "blob_ref is required",
            arkret_wire::ReasonCode::PARAM_MISSING,
            None,
        );
        return;
    };
    let presign_present = query_param(req, "presign").is_some();
    if presign_present && native.is_some() {
        render_error(
            res,
            StatusCode::NOT_FOUND,
            "not_found",
            "mixed Blob credentials",
        );
        return;
    }
    if presign_present
        && req
            .headers()
            .contains_key(salvo::http::header::AUTHORIZATION)
    {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization and presign are mutually exclusive",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return;
    }
    // `purpose` is authorization-bearing on the presign path and nowhere else:
    // `validate_presign_query` compares it against the private grant, so a
    // presign URL without one cannot be checked and is refused here rather than
    // silently mismatching. On the session path nothing reads it for the access
    // decision — `blob_visible_to_session` does that — and requiring it made
    // every registered caller that follows the binding contract fail, including
    // the SDK's own realm-state-snapshot restore, which downloads its chunks
    // with `blob_download(chunk_ref, None)`. `service-http-binding.md` §3 lists
    // `purpose` as optional on this surface. Absent, it defaults the way the
    // presign issuer already defaults it, and "download" keeps
    // `Content-Disposition: attachment` — the safe direction.
    let purpose = match query_param(req, "purpose") {
        Some(purpose) => purpose,
        None if presign_present => {
            render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
            return;
        }
        None => DEFAULT_BLOB_PURPOSE.to_owned(),
    };
    if presign_present && !is_valid_blob_purpose(&purpose) {
        render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
        return;
    }
    if !is_valid_blob_purpose(&purpose) {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid blob purpose",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return;
    }
    let presign_payload = if presign_present {
        match validate_presign_query(state, req, &blob_ref, &purpose).await {
            Ok(payload) => Some(payload),
            Err(()) => {
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
        }
    } else {
        None
    };
    let session = if presign_payload.is_some() || native.is_some() {
        None
    } else {
        match authenticated_session(state, req).await {
            Ok(session) => Some(session),
            Err((_, code, message)) => {
                // api-conventions §3.3: expired or invalid presented grants
                // are unauthenticated, but authority outages and the Account
                // lifecycle's specific refusal remain their original class.
                let error = if code == crate::error::ErrorCode::AUTH_EXPIRED {
                    AppError::unauthenticated(message)
                } else {
                    AppError::from_rejection(crate::error::ErrorCode::InternalError, message)
                        .with_rejection_code(code)
                };
                if error.code == crate::error::ErrorCode::TemporarilyUnavailable {
                    res.headers_mut().insert(
                        salvo::http::header::RETRY_AFTER,
                        salvo::http::HeaderValue::from_static("1"),
                    );
                }
                error
                    .with_status_context(arkret_wire::ErrorStatusContext::ProtectedResource)
                    .write(req, depot, res)
                    .await;
                return;
            }
        }
    };
    if let Ok(wait) = depot.get_typed::<crate::route_dispatch::WaitForSyncToken>() {
        let Some(session) = session.as_ref() else {
            render_error(
                res,
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "wait-for requires the bound authenticated subject",
            );
            return;
        };
        let mut notifications = state.subscribe_event_notifications();
        let event_id = match crate::routing::events::sync::parse_and_validate_barrier_cursor(
            &wait.0,
            state,
            session,
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .await
        {
            Ok(event_id) => event_id,
            Err(error) => {
                crate::routing::events::sync::render_account_cursor_error(res, error, true);
                return;
            }
        };
        let barrier_result = crate::routing::events::sync::wait_for_account_projection_barrier(
            state,
            &mut notifications,
            &event_id,
        )
        .await;
        if let Err(error) = crate::routing::events::sync::parse_and_validate_barrier_cursor(
            &wait.0,
            state,
            session,
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .await
        {
            crate::routing::events::sync::render_account_cursor_error(res, error, true);
            return;
        }
        if !matches!(barrier_result, Ok(true)) {
            crate::app_error!(
                TemporarilyUnavailable,
                "blob authorization projection coverage unavailable"
            )
            .with_reason_code(arkret_wire::ReasonCode::REVISION_STALE)
            .write(req, depot, res)
            .await;
            return;
        }
    }
    // A read cannot recreate an erased or uncommitted Blob from orphaned
    // object bytes. The purpose parameter never supplies upload authority.
    let blob = match state.deliveries().blob(&blob_ref).await {
        Ok(blob) => blob,
        Err(error) if presign_payload.is_some() => {
            tracing::warn!(%error, "Blob presign metadata unavailable");
            render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
            return;
        }
        Err(error) => {
            tracing::warn!(%error,"Blob metadata lookup unavailable");
            render_error(
                res,
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Blob metadata unavailable",
            );
            return;
        }
    };
    match blob.as_ref() {
        Some(blob) => {
            if blob.storage_backend == "recovery_inventory" {
                let Some(session) = session.as_ref() else {
                    render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                    return;
                };
                if let Err(error) =
                    recovery_inventory_get(state, session, blob, &blob_ref, &purpose, req, res)
                        .await
                {
                    clear_blob_content_headers(res);
                    render_error(res, error.http_status(), error.wire_code(), &error.message);
                }
                return;
            }
            if let Some(payload) = presign_payload.as_ref()
                && (!presign_payload_matches_blob(blob, payload)
                    || (blob.scope_ref.is_none()
                        && !public_global_blob_allowed(state, &blob_ref, blob)))
            {
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            let protected = if let (Some(scope), Some(session), Ok(reference)) = (
                blob.scope_ref.as_ref(),
                session.as_ref(),
                BlobRef::new(blob_ref.clone()),
            ) {
                protected_access(state, session, scope, Some(&reference), None)
                    .await
                    .unwrap_or(Some(false))
            } else {
                None
            };
            let is_sidecar = if let Some(scope) = blob.scope_ref.as_ref() {
                state
                    .authority_commits()
                    .sidecar_private_realm_id(scope)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
            } else {
                false
            };
            let private = protected.is_some() || is_sidecar || blob.storage_backend == "capture";
            if private
                && (session.is_none()
                    || native.is_some()
                    || presign_payload.is_some()
                    || blob.encryption.is_none())
            {
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            let denied = if private {
                protected != Some(true)
                    || (blob.realm_id().is_some()
                        && match session.as_ref() {
                            Some(session) => {
                                !blob_visible_to_session(state, blob, session, None).await
                            }
                            None => true,
                        })
            } else if let Some(session) = session.as_ref() {
                let realm = query_param(req, "realm_id");
                !blob_visible_to_session(state, blob, session, realm.as_deref()).await
                    && !(presign_payload.is_none()
                        && realm.is_none()
                        && confirmed_upload_visible(state, blob, session, &blob_ref).await)
            } else {
                false
            };
            if denied {
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            let delivery_guard = if private && blob.realm_id().is_none() {
                None
            } else if let Some(native) = native {
                let input = coland_storage::AccountContentDeliveryInput {
                    realms: native
                        .metadata
                        .effective_scope
                        .realm_id()
                        .cloned()
                        .into_iter()
                        .collect(),
                    blobs: vec![(
                        match BlobRef::new(blob_ref.clone()) {
                            Ok(reference) => reference,
                            Err(_) => {
                                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                                return;
                            }
                        },
                        blob.clone(),
                        if req.method() == Method::HEAD {
                            arkret_wire::CapabilityActionId::SelfBlobResourceHeadV1
                        } else {
                            arkret_wire::CapabilityActionId::SelfBlobResourceGetV1
                        },
                    )],
                    ..Default::default()
                };
                match crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(state, native, input).await {
                    Ok(guard) => Some(guard),
                    Err(error) if error.code == crate::error::ErrorCode::TemporarilyUnavailable => {
                        res.headers_mut().insert(
                            salvo::http::header::RETRY_AFTER,
                            salvo::http::HeaderValue::from_static("1"),
                        );
                        error.write(req, depot, res).await;
                        return;
                    }
                    Err(_) => { render_error(res, StatusCode::NOT_FOUND, "not_found", "not found"); return; }
                }
            } else if let Some(session) = session.as_ref() {
                let Some(realm) = blob.realm_id().map(RealmId::new).transpose().ok() else {
                    render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                    return;
                };
                let input = coland_storage::AccountContentDeliveryInput {
                    realms: realm.into_iter().collect(),
                    blobs: vec![(
                        match BlobRef::new(blob_ref.clone()) {
                            Ok(reference) => reference,
                            Err(_) => {
                                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                                return;
                            }
                        },
                        blob.clone(),
                        if req.method() == Method::HEAD {
                            arkret_wire::CapabilityActionId::ObjectReadMetadata
                        } else {
                            arkret_wire::CapabilityActionId::ObjectReadContent
                        },
                    )],
                    ..Default::default()
                };
                match crate::routing::events::sync::content_delivery_guard(state, session, &input)
                    .await
                {
                    Ok(guard) => guard,
                    Err(error) if error.code == crate::error::ErrorCode::TemporarilyUnavailable => {
                        res.headers_mut().insert(
                            salvo::http::header::RETRY_AFTER,
                            salvo::http::HeaderValue::from_static("1"),
                        );
                        error.write(req, depot, res).await;
                        return;
                    }
                    Err(_) => {
                        render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                        return;
                    }
                }
            } else {
                None
            };
            if let Some(payload) = presign_payload.as_ref()
                && let Some(reason) = presign_authority_denial(
                    state,
                    &payload.blob_ref,
                    blob,
                    Some(payload.nonce.as_str()),
                )
                .await
            {
                audit_presign_denial(state, None, blob, &blob_ref, reason).await;
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            // Round R2/R3 (T11) — fail-closed gates for E2EE / legal_hold /
            // redacted / actor_private. `/blob/presign` issues a short-lived
            // local direct-serve URL that re-enters this handler without a
            // bearer session; the same gates + response headers apply here.
            let blob_value = presign_blob_policy_value(blob);
            let native_actor = native.map(|native| native.metadata.actor_id.to_string());
            let actor = native_actor
                .as_deref()
                .or_else(|| session.as_ref().map(|session| session.actor.as_str()))
                .unwrap_or("presigned");
            if let Some(block) = classify_presign_blob_block(&blob_value, actor) {
                let direct_member_e2ee_download = (session.is_some() || native.is_some())
                    && matches!(block, PresignBlobBlock::E2ee);
                if !direct_member_e2ee_download {
                    // This is a read, including reads using a previously minted
                    // presign. A newly invisible object has the missing response.
                    release_delivery_guard(delivery_guard).await;
                    render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                    return;
                }
            }
            let total_len = match usize::try_from(blob.size_bytes) {
                Ok(total_len) => total_len,
                Err(_) => {
                    release_delivery_guard(delivery_guard).await;
                    render_error(
                        res,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "invalid blob size metadata",
                    );
                    return;
                }
            };
            let digest_hex = blob.sha256.as_str();
            let header_blob =
                blob_for_download_headers(blob, session.as_ref().map(|s| s.actor.as_str()));
            let headers =
                match prepare_blob_headers(req, &header_blob, total_len, digest_hex, &purpose) {
                    Ok(headers) => headers,
                    Err(BlobHeaderPreparationError::InvalidRange(message)) => {
                        release_delivery_guard(delivery_guard).await;
                        crate::error::render_error_with_reason_code(
                            res,
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            message,
                            arkret_wire::ReasonCode::PARAM_INVALID,
                            None,
                        );
                        return;
                    }
                    Err(BlobHeaderPreparationError::InvalidMetadata) => {
                        release_delivery_guard(delivery_guard).await;
                        render_error(
                            res,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            "invalid blob metadata",
                        );
                        return;
                    }
                };
            if let Some(payload) = presign_payload.as_ref() {
                let scope_allows_range =
                    payload.access_scope.byte_range.is_none_or(|[first, last]| {
                        headers
                            .range
                            .is_some_and(|(start, end)| first <= start as u64 && end as u64 <= last)
                    });
                if !presign_is_current(payload, now())
                    || (req.method() == Method::GET && !scope_allows_range)
                {
                    render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                    return;
                }
            }
            let status = headers.status;
            let range = headers.range;
            if private
                && let (Some(scope), Some(session), Ok(reference)) = (
                    blob.scope_ref.as_ref(),
                    session.as_ref(),
                    BlobRef::new(blob_ref.clone()),
                )
                && protected_access(state, session, scope, Some(&reference), None)
                    .await
                    .ok()
                    .flatten()
                    != Some(true)
            {
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            // Response headers per T11.
            apply_prepared_blob_headers(res, headers, true);
            append_audit_log(
                state,
                Some(actor),
                "blob.get",
                json!({
                    "blob_ref": blob_ref.clone(),
                    "device_id": native.map(|native| native.metadata.device_id.to_string())
                        .or_else(|| session.as_ref().and_then(|session| session.human_device_id().cloned())),
                    "purpose": purpose,
                    "scope_ref": blob.scope_ref.clone(),
                    "presigned": presign_payload.is_some(),
                    "status": status.as_u16()
                }),
                "accepted",
            )
            .await;
            if delivery_guard
                .as_ref()
                .is_some_and(|guard| !guard.permits_handoff())
            {
                release_delivery_guard(delivery_guard).await;
                clear_blob_content_headers(res);
                render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                return;
            }
            if req.method() != Method::HEAD {
                let object_range = match range {
                    Some((start, end)) => start as u64..(end as u64 + 1),
                    None => 0..total_len as u64,
                };
                let stream = match state
                    .deliveries()
                    .get_object_range_stream(total_len, &blob.storage_key, object_range)
                    .await
                {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::error!(%error, storage_key = %blob.storage_key, "failed to read blob object");
                        release_delivery_guard(delivery_guard).await;
                        clear_blob_content_headers(res);
                        render_error(
                            res,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            "blob object unavailable",
                        );
                        return;
                    }
                };
                if let Some(guard) = delivery_guard {
                    if !guard.permits_handoff() {
                        release_delivery_guard(Some(guard)).await;
                        clear_blob_content_headers(res);
                        render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
                        return;
                    }
                    res.stream(async_stream::stream! {
                        let mut stream = stream;
                        while let Some(chunk) = stream.next().await {
                            if !guard.permits_handoff() {
                                yield Err(std::io::Error::other("attachment delivery time authority changed"));
                                return;
                            }
                            yield chunk.map_err(std::io::Error::other);
                        }
                        if guard.finish().await.is_err() {
                            yield Err(std::io::Error::other("attachment delivery cut could not be released"));
                        }
                    });
                } else {
                    res.stream(stream);
                }
            } else if let Some(guard) = delivery_guard {
                close_blob_head_cut(res, guard);
            }
        }
        None => render_error(res, StatusCode::NOT_FOUND, "not_found", "not found"),
    }
}

async fn recovery_inventory_get(
    state: &AppState,
    session: &SessionRecord,
    blob: &BlobRecord,
    blob_ref: &str,
    purpose: &str,
    req: &Request,
    res: &mut Response,
) -> Result<(), AppError> {
    use coland_storage::HumanPcrHistoryRead;

    use crate::routing::events::pcr_history;
    let missing = || AppError::indistinguishable_not_found("not found");
    if blob.visibility != BlobVisibility::DeviceBound || blob.redacted || blob.legal_hold {
        return Err(missing());
    }
    let authorization =
        arkret_wire::EventId::new(blob.storage_key.clone()).map_err(|_| missing())?;
    let reference = BlobRef::new(blob_ref.to_owned()).map_err(|_| missing())?;
    let unavailable = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "private recovery inventory evidence is unavailable"
        )
    };
    let service = state.security_transactions();
    let result = if session.agent_session().is_some() {
        let head = req.method() == salvo::http::Method::HEAD;
        let operation = if head {
            arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1
        } else {
            arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1
        };
        let input = crate::routing::events::own_agent_operation(state, session, operation)
            .await
            .map_err(|_| missing())?;
        service
            .agent_content_recovery_inventory(&input, &authorization, &reference, head)
            .await
            .map_err(|_| unavailable())?
    } else {
        let mut reader = pcr_history::standard_reader(state, session)
            .await
            .map_err(|_| missing())?;
        let mut result = service
            .read_content_inventory(&reader, &authorization, &reference)
            .await
            .map_err(|_| unavailable())?;
        if matches!(result, HumanPcrHistoryRead::CurrentStatusRequired) {
            pcr_history::resolve_current_status(state, session, &mut reader).await?;
            result = service
                .read_content_inventory(&reader, &authorization, &reference)
                .await
                .map_err(|_| unavailable())?;
        }
        result
    };
    let HumanPcrHistoryRead::Ready { value, guard } = result else {
        return Err(missing());
    };
    render_recovery_inventory_response(req, res, blob, purpose, value, guard).await
}

async fn render_recovery_inventory_response(
    req: &Request,
    res: &mut Response,
    blob: &BlobRecord,
    purpose: &str,
    value: Vec<u8>,
    mut guard: Box<dyn coland_storage::AccountContentDeliveryGuard>,
) -> Result<(), AppError> {
    let missing = || AppError::indistinguishable_not_found("not found");
    if !guard.prepare_handoff().await {
        release_delivery_guard(Some(guard)).await;
        return Err(missing());
    }
    let total = value.len();
    let headers = match prepare_blob_headers(req, blob, total, &blob.sha256, purpose) {
        Ok(headers) => headers,
        Err(BlobHeaderPreparationError::InvalidRange(message)) => {
            release_delivery_guard(Some(guard)).await;
            return Err(AppError::param_invalid(message));
        }
        Err(BlobHeaderPreparationError::InvalidMetadata) => {
            release_delivery_guard(Some(guard)).await;
            return Err(missing());
        }
    };
    let range = headers.range;
    apply_prepared_blob_headers(res, headers, false);
    let bytes = bytes::Bytes::from(value);
    let bytes = if let Some((start, end)) = range {
        bytes.slice(start..=end)
    } else {
        bytes
    };
    if req.method() == Method::HEAD {
        close_blob_head_cut(res, guard);
        return Ok(());
    }
    res.stream(async_stream::stream! {
        for offset in (0..bytes.len()).step_by(65536) {
            if !guard.permits_handoff(){yield Err(std::io::Error::other("inventory authority expired"));return;}
            yield Ok(bytes.slice(offset..(offset+65536).min(bytes.len())));
        }
        if guard.finish().await.is_err(){yield Err(std::io::Error::other("inventory cut could not be released"));}
    });
    Ok(())
}

struct PreparedBlobHeaders {
    status: StatusCode,
    range: Option<(usize, usize)>,
    content_type: salvo::http::HeaderValue,
    content_length: salvo::http::HeaderValue,
    digest: salvo::http::HeaderValue,
    content_disposition: salvo::http::HeaderValue,
    content_range: Option<salvo::http::HeaderValue>,
}

enum BlobHeaderPreparationError {
    InvalidRange(&'static str),
    InvalidMetadata,
}

fn prepare_blob_headers(
    req: &Request,
    blob: &BlobRecord,
    total_len: usize,
    digest_hex: &str,
    purpose: &str,
) -> Result<PreparedBlobHeaders, BlobHeaderPreparationError> {
    let range = parse_range(req, total_len)
        .transpose()
        .map_err(BlobHeaderPreparationError::InvalidRange)?;
    if !is_valid_sha256_hex(digest_hex) || !is_valid_sha256_hex(&blob.sha256) {
        return Err(BlobHeaderPreparationError::InvalidMetadata);
    }
    if sanitize_media_type(&blob.media_type).is_none() {
        return Err(BlobHeaderPreparationError::InvalidMetadata);
    }
    let content_type = salvo::http::HeaderValue::from_str(&blob.media_type)
        .map_err(|_| BlobHeaderPreparationError::InvalidMetadata)?;
    let digest = salvo::http::HeaderValue::from_str(&format!("sha-256={digest_hex}"))
        .map_err(|_| BlobHeaderPreparationError::InvalidMetadata)?;
    let content_disposition =
        salvo::http::HeaderValue::from_str(&blob_content_disposition(blob, purpose))
            .map_err(|_| BlobHeaderPreparationError::InvalidMetadata)?;
    let (status, content_length_val, content_range) = match range {
        Some((start, end)) => {
            let content_range =
                salvo::http::HeaderValue::from_str(&format!("bytes {start}-{end}/{total_len}"))
                    .map_err(|_| BlobHeaderPreparationError::InvalidMetadata)?;
            (
                StatusCode::PARTIAL_CONTENT,
                end.saturating_sub(start) + 1,
                Some(content_range),
            )
        }
        None => (StatusCode::OK, total_len, None),
    };
    let content_length = salvo::http::HeaderValue::from_str(&content_length_val.to_string())
        .map_err(|_| BlobHeaderPreparationError::InvalidMetadata)?;
    Ok(PreparedBlobHeaders {
        status,
        range,
        content_type,
        content_length,
        digest,
        content_disposition,
        content_range,
    })
}

fn apply_prepared_blob_headers(
    res: &mut Response,
    headers: PreparedBlobHeaders,
    include_referrer_policy: bool,
) {
    res.status_code(headers.status);
    let target = res.headers_mut();
    target.insert(
        salvo::http::header::CACHE_CONTROL,
        salvo::http::HeaderValue::from_static(PRESIGN_CACHE_CONTROL),
    );
    if include_referrer_policy {
        target.insert(
            salvo::http::header::REFERRER_POLICY,
            salvo::http::HeaderValue::from_static(PRESIGN_REFERRER_POLICY),
        );
    }
    target.insert(salvo::http::header::CONTENT_TYPE, headers.content_type);
    target.insert(salvo::http::header::CONTENT_LENGTH, headers.content_length);
    target.insert(
        salvo::http::header::HeaderName::from_static("digest"),
        headers.digest,
    );
    target.insert(
        salvo::http::header::ACCEPT_RANGES,
        salvo::http::HeaderValue::from_static("bytes"),
    );
    target.insert(
        salvo::http::header::CONTENT_DISPOSITION,
        headers.content_disposition,
    );
    if let Some(content_range) = headers.content_range {
        target.insert(salvo::http::header::CONTENT_RANGE, content_range);
    }
}

async fn release_delivery_guard(
    guard: Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>,
) {
    if let Some(guard) = guard
        && let Err(error) = guard.finish().await
    {
        tracing::warn!(%error, "failed to release Blob delivery authorization cut");
    }
}

fn close_blob_head_cut(
    res: &mut Response,
    guard: Box<dyn coland_storage::AccountContentDeliveryGuard>,
) {
    // Salvo strips HEAD bodies before handing them over to the transport. An
    // empty streaming frame would therefore never check the cut or release it.
    res.after_response_hook(move |_, res| {
        if !guard.permits_handoff() {
            render_error(res, StatusCode::NOT_FOUND, "not_found", "not found");
            discard_blob_head_error(res);
        }
        tokio::spawn(async move {
            if let Err(error) = guard.finish().await {
                tracing::warn!(%error, "failed to release Blob metadata authorization cut");
            }
        });
    });
}

fn discard_blob_head_error(res: &mut Response) {
    // Salvo derives HEAD Content-Length from buffered bodies after response
    // hooks run. Discard the problem body here so it cannot restore a length.
    res.take_body();
    clear_blob_content_headers(res);
}

fn clear_blob_content_headers(res: &mut Response) {
    for name in [
        "content-type",
        "content-length",
        "content-range",
        "content-disposition",
        "digest",
        "accept-ranges",
        "cache-control",
        "referrer-policy",
    ] {
        res.headers_mut().remove(name);
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.blob.command.presign")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.blob.command.presign.v1"))]
async fn blob_presign(
    aa: crate::routing::system::extract::AuthArgs,
    body: JsonBody<BlobPresignRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<BlobPresignResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let native = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    let session = if native.is_some() {
        None
    } else {
        Some(aa.authenticated_session(state, req).await?)
    };
    let body = body.into_inner();
    let blob_ref = body.blob_ref.as_str();
    let purpose = body.purpose.as_deref().unwrap_or(DEFAULT_BLOB_PURPOSE);
    if !is_valid_blob_purpose(purpose) {
        return Err(AppError::param_invalid("invalid blob purpose"));
    }
    let blob = state
        .deliveries()
        .blob(blob_ref)
        .await
        .ok()
        .flatten()
        .ok_or_else(|| AppError::not_found("blob not found"))?;
    if body.scope_ref != blob.scope_ref
        || blob.scope_ref.is_none() && !public_global_blob_allowed(state, blob_ref, &blob)
    {
        return Err(AppError::not_found("blob not found"));
    }
    if let Some(session) = session.as_ref()
        && !blob_visible_to_session(
            state,
            &blob,
            session,
            body.scope_ref
                .as_ref()
                .and_then(|scope| scope.realm_id())
                .map(|id| id.as_str()),
        )
        .await
    {
        return Err(AppError::not_found("blob not found"));
    }
    let native_guard = if let Some(native) = native {
        if body
            .scope_ref
            .as_ref()
            .is_some_and(|scope| scope != &native.metadata.effective_scope)
        {
            return Err(AppError::not_found("blob not found"));
        }
        let input = coland_storage::AccountContentDeliveryInput {
            realms: native
                .metadata
                .effective_scope
                .realm_id()
                .cloned()
                .into_iter()
                .collect(),
            blobs: vec![(
                body.blob_ref.clone(),
                blob.clone(),
                arkret_wire::CapabilityActionId::SelfBlobCommandPresignV1,
            )],
            ..Default::default()
        };
        Some(
            crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(
                state, native, input,
            )
            .await
            .map_err(|_| AppError::not_found("blob not found"))?,
        )
    } else {
        None
    };
    if let Some(session) = session
        .as_ref()
        .filter(|session| session.agent_session().is_some())
    {
        let realm = blob
            .realm_id()
            .map(RealmId::new)
            .transpose()
            .map_err(|_| AppError::not_found("blob not found"))?;
        let input = coland_storage::AccountContentDeliveryInput {
            realms: realm.into_iter().collect(),
            blobs: vec![(
                body.blob_ref.clone(),
                blob.clone(),
                arkret_wire::CapabilityActionId::ObjectReadContent,
            )],
            ..Default::default()
        };
        let guard = crate::routing::events::sync::content_delivery_guard(state, session, &input)
            .await
            .map_err(|_| AppError::not_found("blob not found"))?;
        if guard.is_some() {
            return Err(AppError::capability_denied(
                "Owned Agent attachments require current authenticated delivery",
            ));
        }
    }
    let blob_value = presign_blob_policy_value(&blob);
    if let Some(block) = classify_presign_blob_block(&blob_value, "presigned") {
        return Err(block.as_error());
    }
    let native_actor = native.map(|native| native.metadata.actor_id.to_string());
    let actor = native_actor
        .as_deref()
        .or_else(|| session.as_ref().map(|session| session.actor.as_str()))
        .ok_or_else(|| AppError::not_found("blob not found"))?;
    if let Some(reason) = presign_authority_denial(state, &body.blob_ref, &blob, None).await {
        audit_presign_denial(state, Some(actor), &blob, blob_ref, reason).await;
        return Err(match reason {
            arkret_wire::ReasonCode::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN
            | arkret_wire::ReasonCode::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN => {
                AppError::capability_denied("Realm policy prohibits bearer downloads")
                    .with_reason_code(reason)
            }
            arkret_wire::ReasonCode::BLOB_REDACTED => PresignBlobBlock::Redacted.as_error(),
            "blob_presign_authority_unavailable" => {
                crate::app_error!(TemporarilyUnavailable, "Blob authority unavailable")
                    .with_reason_code(arkret_wire::ReasonCode::SERVICE_UNAVAILABLE)
            }
            _ => AppError::not_found("blob not found"),
        });
    }
    let ttl_ms = body.max_age_ms.unwrap_or(300_000).clamp(1_000, 300_000);
    let issued_at = now();
    let expires_at = issued_at + jiff::SignedDuration::from_millis(ttl_ms as i64);
    let presign = issue_presign_grant(
        state,
        blob_ref,
        blob.scope_ref.as_ref(),
        purpose,
        issued_at,
        expires_at,
    )
    .await?;
    let base = state.config().public_base_url.trim_end_matches('/');
    let url = format!(
        "{base}/_arkret/self/blobs/{}?purpose={}&presign={}",
        query_escape(blob_ref),
        query_escape(purpose),
        query_escape(&presign),
    );
    if let Some(guard) = native_guard {
        if !guard.permits_handoff() {
            return Err(AppError::not_found("blob not found"));
        }
        guard
            .finish()
            .await
            .map_err(|_| AppError::not_found("blob not found"))?;
    }
    json_ok(BlobPresignResponseBody { url, expires_at })
}

pub(super) const BLOB_PRESIGN_MAX_TTL_SECONDS: i64 = 300;
const PRESIGN_TIME: arkret_wire::ProtocolTimeToleranceScenario =
    arkret_wire::ProtocolTimeToleranceScenario::BlobPresignTtl;

pub(super) async fn issue_presign_grant(
    state: &AppState,
    blob_ref: &str,
    scope_ref: Option<&arkret_wire::ScopeRef>,
    purpose: &str,
    issued_at: arkret_canonical::Timestamp,
    expires_at: arkret_canonical::Timestamp,
) -> Result<String, AppError> {
    let blob_ref = BlobRef::new(blob_ref.to_owned())
        .map_err(|error| AppError::internal(format!("blob_ref is invalid: {error}")))?;
    use rand::RngExt;
    let token: [u8; 32] = rand::rng().random();
    let nonce: [u8; 16] = rand::rng().random();
    let grant = BlobPresignGrant {
        blob_ref,
        scope_ref: scope_ref.cloned(),
        issuer_id: state.service_core_id(),
        issued_at,
        expires_at,
        purpose: purpose.to_owned(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        access_scope: BlobPresignAccess {
            method: vec!["GET".to_owned(), "HEAD".to_owned()],
            byte_range: None,
        },
    };
    if !matches!(purpose, "media_inline" | "thumbnail" | "download")
        || !presign_is_current(&grant, now())
    {
        return Err(AppError::param_invalid(
            "invalid presign purpose or lifetime",
        ));
    }
    let purge_after =
        expires_at + jiff::SignedDuration::from_millis(PRESIGN_TIME.rule().tolerance_ms());
    state
        .authority_commits()
        .store_blob_presign_grant(&canonical::sha256_bytes(token), &grant, purge_after)
        .await
        .map_err(|_| AppError::internal("presign storage unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(token))
}

fn presign_token_digest(query: &str) -> Result<[u8; 32], ()> {
    let mut tokens = url::form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k == "presign");
    let (_, token) = tokens.next().ok_or(())?;
    if tokens.next().is_some()
        || token.len() != 43
        || url::form_urlencoded::parse(query.as_bytes())
            .filter(|(k, _)| k == "purpose")
            .count()
            != 1
    {
        return Err(());
    }
    let bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())?;
    if URL_SAFE_NO_PAD.encode(bytes) != token {
        return Err(());
    }
    Ok(canonical::sha256_bytes(bytes))
}

async fn validate_presign_query(
    state: &AppState,
    req: &Request,
    blob_ref: &str,
    purpose: &str,
) -> Result<BlobPresignGrant, ()> {
    let digest = presign_token_digest(req.uri().query().ok_or(())?)?;
    let payload = state
        .authority_commits()
        .blob_presign_grant(&digest)
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    if payload.blob_ref.as_str() != blob_ref
        || payload.purpose != purpose
        || !matches!(purpose, "media_inline" | "thumbnail" | "download")
        || payload.issuer_id != state.service_core_id()
        || payload.nonce.len() < 16
    {
        return Err(());
    }
    let method = req.method().as_str();
    if payload.access_scope.method.is_empty()
        || payload
            .access_scope
            .method
            .iter()
            .any(|method| method.as_str() != "GET" && method.as_str() != "HEAD")
        || !payload
            .access_scope
            .method
            .iter()
            .any(|allowed| allowed.as_str() == method)
    {
        return Err(());
    }
    if !presign_is_current(&payload, now()) {
        return Err(());
    }
    Ok(payload)
}

fn presign_is_current(payload: &BlobPresignGrant, at: arkret_canonical::Timestamp) -> bool {
    PRESIGN_TIME.accepts_lifetime(payload.issued_at, payload.expires_at)
        && PRESIGN_TIME
            .rule()
            .accepts_future_offset_ms(payload.issued_at.as_millisecond() - at.as_millisecond())
        && PRESIGN_TIME.before_expiry(at, payload.expires_at)
        && payload.expires_at - payload.issued_at
            <= jiff::SignedDuration::from_secs(BLOB_PRESIGN_MAX_TTL_SECONDS)
}

/// The deployment-public branch is explicit and exact, never inferred from
/// a missing Realm or borrowed from an authenticated Account's permissions.
pub(super) fn public_global_blob_allowed(
    state: &AppState,
    reference: &str,
    blob: &BlobRecord,
) -> bool {
    blob.scope_ref.is_none()
        && blob.visibility == BlobVisibility::Public
        && BlobRef::new(reference)
            .is_ok_and(|reference| state.config().public_blob_refs.contains(&reference))
}

fn presign_payload_matches_blob(blob: &BlobRecord, payload: &BlobPresignGrant) -> bool {
    blob.scope_ref == payload.scope_ref
        && (blob.scope_ref.is_some() || blob.visibility == BlobVisibility::Public)
}

fn presign_blob_policy_value(blob: &BlobRecord) -> Value {
    json!({
        "encryption": blob.encryption.clone(),
        "uploaded_by": blob.uploaded_by.clone(),
        "legal_hold": blob.legal_hold,
        "redacted": blob.redacted,
        "visibility": blob.visibility.as_str(),
    })
}

fn query_escape(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace(':', "%3A")
        .replace('/', "%2F")
        .replace(' ', "%20")
        .replace('&', "%26")
        .replace('=', "%3D")
}

// An independently verified uploader knows the same bytes and MIME type,
// but not the original uploader's private filename.
fn blob_for_download_headers<'a>(
    blob: &'a BlobRecord,
    actor: Option<&str>,
) -> std::borrow::Cow<'a, BlobRecord> {
    let mut headers = std::borrow::Cow::Borrowed(blob);
    if blob.filename.is_some()
        && blob.scope_ref.is_none()
        && actor.is_some_and(|actor| blob.uploaded_by != actor)
    {
        headers.to_mut().filename = None;
    }
    headers
}

fn blob_content_disposition(blob: &BlobRecord, purpose: &str) -> String {
    let dangerous_types = ["text/html", "application/javascript", "image/svg+xml"];
    let normalized_media_type = sanitize_media_type(&blob.media_type);
    let force_attachment = normalized_media_type
        .as_deref()
        .is_none_or(|media_type| dangerous_types.contains(&media_type))
        || purpose != "profile_avatar";
    let disposition = if force_attachment {
        "attachment"
    } else {
        "inline"
    };
    match blob
        .filename
        .as_deref()
        .and_then(|filename| sanitize_blob_filename_value(filename).ok())
    {
        Some(filename) => format!("{disposition}; filename=\"{filename}\""),
        None => disposition.to_owned(),
    }
}

/// The parsed `blob-operations.schema.json#/$defs/blob_upload_request_body`.
///
/// Every member arrives as a `multipart/form-data` part named after it;
/// no header, query parameter or `Content-Disposition` filename stands in
/// for any of them.
struct BlobUploadRequest {
    content: bytes::Bytes,
    /// The content part's own `Content-Type`, the multipart default for
    /// `media_type` (`media-and-blob.md` §2).
    content_part_media_type: Option<String>,
    size_bytes: u64,
    scope_ref: Option<arkret_wire::ScopeRef>,
    content_digest: Option<String>,
    media_type: Option<String>,
    filename: Option<String>,
    encryption: Option<BlobStorageEncryption>,
}

struct BlobUploadBodyError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl BlobUploadBodyError {
    /// `service-http-binding.md` §6: a closed schema or canonical encoding
    /// failure is `schema_violation`.
    fn schema_violation(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "schema_violation",
            message: message.into(),
        }
    }

    fn too_large(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: message.into(),
        }
    }
}

/// The text members of `blob_upload_request_body`; `content` is the only
/// binary part.
const BLOB_UPLOAD_TEXT_FIELDS: [&str; 6] = [
    "size_bytes",
    "scope_ref",
    "content_digest",
    "media_type",
    "filename",
    "encryption",
];

async fn read_blob_upload_request(
    req: &mut Request,
) -> Result<BlobUploadRequest, BlobUploadBodyError> {
    let boundary =
        req.headers()
            .get(salvo::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .filter(|value| {
                value.split(';').next().is_some_and(|essence| {
                    essence.trim().eq_ignore_ascii_case("multipart/form-data")
                })
            })
            .and_then(|value| multra::parse_boundary(value).ok())
            .ok_or_else(|| {
                BlobUploadBodyError::schema_violation("blob uploads require multipart/form-data")
            })?;
    let payload = req
        .payload_with_max_size(MAX_BLOB_UPLOAD_FORM_BYTES)
        .await
        .map_err(|error| match error {
            ParseError::PayloadTooLarge => {
                BlobUploadBodyError::too_large("blob exceeds maximum size")
            }
            _ => BlobUploadBodyError::schema_violation("unreadable multipart blob upload body"),
        })?
        .clone();
    let stream =
        futures_util::stream::once(
            async move { Ok::<bytes::Bytes, std::convert::Infallible>(payload) },
        );
    let mut multipart = multra::Multipart::new(stream, boundary);

    let malformed =
        |_| BlobUploadBodyError::schema_violation("malformed multipart blob upload body");
    let mut content: Option<(bytes::Bytes, Option<String>)> = None;
    let mut text = std::collections::BTreeMap::<&'static str, String>::new();
    while let Some(field) = multipart.next_field().await.map_err(malformed)? {
        let Some(name) = field.name().map(str::to_owned) else {
            return Err(BlobUploadBodyError::schema_violation(
                "multipart part carries no field name",
            ));
        };
        if name == "content" {
            if content.is_some() {
                return Err(BlobUploadBodyError::schema_violation(
                    "multipart content part must appear exactly once",
                ));
            }
            let mut types = field
                .headers()
                .get_all(salvo::http::header::CONTENT_TYPE)
                .iter();
            let part_media_type = types
                .next()
                .map(|v| {
                    v.to_str()
                        .ok()
                        .and_then(sanitize_media_type)
                        .ok_or_else(|| {
                            BlobUploadBodyError::schema_violation("invalid content MIME")
                        })
                })
                .transpose()?;
            if types.next().is_some() {
                return Err(BlobUploadBodyError::schema_violation(
                    "duplicate content MIME",
                ));
            }
            let bytes = field.bytes().await.map_err(malformed)?;
            content = Some((bytes, part_media_type));
            continue;
        }
        let Some(key) = BLOB_UPLOAD_TEXT_FIELDS
            .iter()
            .copied()
            .find(|key| *key == name)
        else {
            return Err(BlobUploadBodyError::schema_violation(format!(
                "multipart field `{name}` is not a blob_upload_request_body member"
            )));
        };
        if text.contains_key(key) {
            return Err(BlobUploadBodyError::schema_violation(format!(
                "multipart field `{key}` must appear at most once"
            )));
        }
        let bytes = field.bytes().await.map_err(malformed)?;
        let value = String::from_utf8(bytes.to_vec()).map_err(|_| {
            BlobUploadBodyError::schema_violation(format!("multipart field `{key}` must be UTF-8"))
        })?;
        text.insert(key, value);
    }

    let (content, content_part_media_type) = content.ok_or_else(|| {
        BlobUploadBodyError::schema_violation("multipart content part is required")
    })?;
    let size_bytes = text
        .remove("size_bytes")
        .ok_or_else(|| BlobUploadBodyError::schema_violation("multipart size_bytes is required"))?;
    let size_bytes = (!size_bytes.is_empty()
        && size_bytes.bytes().all(|byte| byte.is_ascii_digit()))
    .then(|| size_bytes.parse::<u64>().ok())
    .flatten()
    .ok_or_else(|| {
        BlobUploadBodyError::schema_violation("size_bytes must be a non-negative integer")
    })?;
    let scope_ref = text
        .remove("scope_ref")
        .map(|v| parse_blob_scope(&v, false).map_err(BlobUploadBodyError::schema_violation))
        .transpose()?;
    let content_digest = text
        .remove("content_digest")
        .map(|value| {
            if is_valid_blob_upload_content_digest(&value) {
                Ok(value)
            } else {
                Err(BlobUploadBodyError::schema_violation(
                    "content_digest must be <sha256|blake3>:<64 lowercase hex>",
                ))
            }
        })
        .transpose()?;
    let media_type = text
        .remove("media_type")
        .map(|value| {
            if is_valid_blob_upload_media_type(&value) {
                Ok(value)
            } else {
                Err(BlobUploadBodyError::schema_violation(
                    "media_type must be <type>/<subtype>",
                ))
            }
        })
        .transpose()?;
    let filename = text
        .remove("filename")
        .map(|value| {
            if (1..=255).contains(&value.chars().count()) {
                Ok(value)
            } else {
                Err(BlobUploadBodyError::schema_violation(
                    "filename must be 1 to 255 characters",
                ))
            }
        })
        .transpose()?;
    let encryption_json = text
        .remove("encryption")
        .ok_or_else(|| BlobUploadBodyError::schema_violation("multipart encryption is required"))?;
    let encryption = parse_blob_storage_encryption(&encryption_json)
        .map_err(BlobUploadBodyError::schema_violation)?;
    if media_type
        .as_ref()
        .zip(content_part_media_type.as_ref())
        .is_some_and(|(form, part)| form != part)
    {
        return Err(BlobUploadBodyError::schema_violation(
            "media_type conflicts with content part Content-Type",
        ));
    }
    let effective_mime = media_type
        .as_deref()
        .or(content_part_media_type.as_deref())
        .unwrap_or("application/octet-stream");
    if encryption.is_some() && effective_mime != "application/octet-stream" {
        return Err(BlobUploadBodyError::schema_violation(
            "ciphertext media_type must be application/octet-stream",
        ));
    }
    Ok(BlobUploadRequest {
        content,
        content_part_media_type,
        size_bytes,
        scope_ref,
        content_digest,
        media_type,
        filename,
        encryption,
    })
}

pub(super) fn parse_blob_storage_encryption(
    value: &str,
) -> Result<Option<BlobStorageEncryption>, &'static str> {
    serde_json::from_str(value)
        .map_err(|_| "encryption must be null or a closed registered scheme classification")
}

pub(super) async fn validate_existing_blob_classification(
    state: &AppState,
    blob_ref: &str,
    scope: Option<&arkret_wire::ScopeRef>,
    encryption: Option<BlobStorageEncryption>,
    res: &mut Response,
) -> bool {
    match state.deliveries().blob(blob_ref).await {
        Ok(Some(existing))
            if existing.scope_ref.as_ref() != scope
                || existing.encryption != encryption
                || existing.storage_backend == "recovery_inventory" =>
        {
            render_error(
                res,
                StatusCode::CONFLICT,
                "failed_precondition",
                "blob storage classification is immutable for this content reference",
            );
            false
        }
        Ok(_) => true,
        Err(error) => {
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                &error.to_string(),
            );
            false
        }
    }
}

/// `blob_upload_request_body.media_type`: `^[a-z0-9.+-]+/[a-z0-9.+-]+$`.
fn is_valid_blob_upload_media_type(value: &str) -> bool {
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'+' | b'-')
            })
    };
    value
        .split_once('/')
        .is_some_and(|(top, sub)| token(top) && token(sub))
}

/// `blob_upload_request_body.content_digest`: the SDK `Hash` digest form,
/// `^(sha256|blake3):[0-9a-f]{64}$`.
pub(super) fn is_valid_blob_upload_content_digest(value: &str) -> bool {
    arkret_identifiers::Hash::new(value.to_owned()).is_ok()
}

/// Whether a declared `content_digest` commits to `bytes` under its own
/// suite; the stored `blob_ref` stays on this Station's suite either way.
pub(super) fn blob_content_digest_matches(declared: &str, bytes: &[u8]) -> bool {
    declared
        .split_once(':')
        .and_then(|(suite, _)| canonical::digest_with_suite(suite, bytes).ok())
        .is_some_and(|computed| computed == declared)
}

fn parse_range(req: &Request, total_len: usize) -> Option<Result<(usize, usize), &'static str>> {
    if req.method() != Method::GET {
        return None;
    }
    let header = req
        .headers()
        .get(salvo::http::header::RANGE)?
        .to_str()
        .ok()?;
    let Some(range) = header.strip_prefix("bytes=") else {
        return Some(Err("only bytes ranges are supported"));
    };
    let Some((start, end)) = range.split_once('-') else {
        return Some(Err("invalid range"));
    };
    let start = match start.parse::<usize>() {
        Ok(value) => value,
        Err(_) => return Some(Err("invalid range start")),
    };
    let end = if end.is_empty() {
        total_len.saturating_sub(1)
    } else {
        match end.parse::<usize>() {
            Ok(value) => value,
            Err(_) => return Some(Err("invalid range end")),
        }
    };
    if total_len == 0 || start > end || end >= total_len {
        return Some(Err("range is outside blob bounds"));
    }
    Some(Ok((start, end)))
}

pub(crate) const MAX_BLOB_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
const MAX_BLOB_UPLOAD_FORM_BYTES: usize = MAX_BLOB_UPLOAD_BYTES + 64 * 1024;
pub(super) const MAX_BLOB_ACCOUNT_BYTES: usize = 50 * 1024 * 1024;
pub(super) const MAX_BLOB_REALM_BYTES: usize = 100 * 1024 * 1024;

fn sanitize_media_type(raw: &str) -> Option<String> {
    let media_type = raw.split(';').next()?.trim().to_ascii_lowercase();
    let (top, sub) = media_type.split_once('/')?;
    (is_valid_mime_token(top) && is_valid_mime_token(sub)).then_some(media_type)
}

fn is_valid_mime_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '!' | '#' | '$' | '&' | '-' | '^' | '_' | '.' | '+')
        })
}

fn sanitize_blob_filename_value(value: &str) -> Result<String, &'static str> {
    let basename = value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('"');
    let mut sanitized = String::new();
    for ch in basename.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            sanitized.push(ch);
        } else if ch.is_ascii_whitespace() || ch.is_ascii_punctuation() {
            sanitized.push('_');
        }
        if sanitized.len() >= 128 {
            break;
        }
    }
    let sanitized = sanitized
        .trim_matches(|ch| matches!(ch, '.' | '_' | '-' | ' '))
        .to_owned();
    if sanitized.is_empty() {
        return Err("filename must contain at least one safe character");
    }
    Ok(sanitized)
}

/// What a download declares when it declares nothing.
///
/// The presign issuer has always defaulted this way; the download surface now
/// does too, so the two halves of one contract agree.
pub(super) const DEFAULT_BLOB_PURPOSE: &str = "download";

pub(super) fn is_valid_blob_purpose(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
}

// Duplicate uploads authorize an authenticated read only. They never grant
// a presign capability, Realm membership or access to private metadata.
async fn confirmed_upload_visible(
    state: &AppState,
    blob: &BlobRecord,
    session: &SessionRecord,
    reference: &str,
) -> bool {
    if blob.scope_ref.is_some()
        || blob.encryption.is_some()
        || blob.visibility != BlobVisibility::Public
        || blob.redacted
        || blob.legal_hold
    {
        return false;
    }
    let Ok(actor) =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await
    else {
        return false;
    };
    let Ok(reference) = BlobRef::new(reference.to_owned()) else {
        return false;
    };
    state
        .deliveries()
        .confirmed_blob_uploader(&reference, &actor)
        .await
        .unwrap_or(false)
}

async fn blob_visible_to_session(
    state: &AppState,
    blob: &BlobRecord,
    session: &SessionRecord,
    requested_realm_id: Option<&str>,
) -> bool {
    let Ok(actor) =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await
    else {
        return false;
    };
    // Upload ownership does not exempt an Agent's Realm content from its
    // current controller and management ceiling. Unscoped private uploads
    // retain the uploader's ordinary access contract.
    if blob.uploaded_by == session.actor && blob.scope_ref.is_none() {
        return requested_realm_id.is_none();
    }
    let Some(realm_id) = blob.realm_id() else {
        return false;
    };
    if requested_realm_id.is_some_and(|requested| requested != realm_id) {
        return false;
    }
    let Ok(realm_id) = RealmId::new(realm_id.to_owned()) else {
        return false;
    };
    state
        .authority_commits()
        .accepted_realm_reader(&realm_id, &actor)
        .await
        .unwrap_or(false)
}

pub(super) async fn presign_authority_denial(
    state: &AppState,
    reference: &BlobRef,
    blob: &BlobRecord,
    nonce: Option<&str>,
) -> Option<&'static str> {
    let denial = match state
        .authority_commits()
        .check_blob_presign(&state.service_core_id(), reference, blob, nonce)
        .await
    {
        Ok(denial) => denial?,
        Err(error) => {
            tracing::warn!(%error, "Blob presign authority unavailable");
            return Some("blob_presign_authority_unavailable");
        }
    };
    Some(match denial {
        BlobPresignDenial::Unconfirmed => "blob_presign_state_unconfirmed",
        BlobPresignDenial::Redacted | BlobPresignDenial::Erased => {
            arkret_wire::ReasonCode::BLOB_REDACTED
        }
        BlobPresignDenial::ReadBanned => "blob_presign_read_banned",
        BlobPresignDenial::LegalHold => arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE,
        BlobPresignDenial::NonceRevoked => "blob_presign_nonce_revoked",
        BlobPresignDenial::RoutingUnlinkability => {
            arkret_wire::ReasonCode::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN
        }
        BlobPresignDenial::DirectDownloadDisallowed => {
            arkret_wire::ReasonCode::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN
        }
    })
}

async fn audit_presign_denial(
    state: &AppState,
    actor: Option<&str>,
    blob: &BlobRecord,
    reference: &str,
    reason: &str,
) {
    append_audit_log(
        state,
        actor,
        reason,
        json!({
            "blob_ref": reference,
            "scope_ref": blob.scope_ref,
        }),
        "rejected",
    )
    .await;
}

// ────────────────────────────────────────────────────────────────────────
// Presign blob fail-closed gating (spec T11).
// ────────────────────────────────────────────────────────────────────────

/// Blob preflight classifier for presign endpoints. Spec T11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresignBlobBlock {
    /// Blob payload is end-to-end encrypted; presign would expose key
    /// material — refuse fail-closed.
    E2ee,
    /// Blob is currently subject to a legal hold.
    LegalHold,
    /// Blob has been redacted.
    Redacted,
    /// Blob is actor_private and the requester_id is not the owner.
    ActorPrivate,
    /// Blob is device_bound and this path has no bound-device verifier.
    DeviceBound,
}

impl PresignBlobBlock {
    pub fn as_error(self) -> AppError {
        match self {
            Self::E2ee => crate::app_error!(
                CapabilityDenied,
                "blob is end-to-end encrypted; presign is refused fail-closed",
            ),
            Self::LegalHold => crate::app_error!(
                FailedPrecondition,
                "blob is currently subject to a legal hold; presign refused",
            )
            .with_reason_code(arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE),
            Self::Redacted => AppError::not_found("blob not found")
                .with_reason_code(arkret_wire::ReasonCode::BLOB_REDACTED),
            Self::ActorPrivate => crate::app_error!(
                CapabilityDenied,
                "blob is actor_private; only the owner may request a presign URL",
            ),
            Self::DeviceBound => crate::app_error!(
                CapabilityDenied,
                "blob is device_bound; direct download is refused fail-closed",
            ),
        }
    }
}

/// Inspect a blob record for any of the four fail-closed classes. Spec T11.
/// Returns the matching block reason or `None`.
///
/// The blob record is taken as a JSON value so this fn stays decoupled
/// from the application blob state; presign callers pass
/// `serde_json::to_value(&record)` (cheap — BlobRecord is small).
pub fn classify_presign_blob_block(
    blob: &Value,
    requester_actor: &str,
) -> Option<PresignBlobBlock> {
    // Authenticated downloads may waive only the E2EE presign restriction.
    // An encrypted Blob must still satisfy the independent visibility checks.
    // Legal hold flag.
    if blob.get("legal_hold").and_then(Value::as_bool) == Some(true) {
        return Some(PresignBlobBlock::LegalHold);
    }
    // Redaction.
    if blob.get("redacted").and_then(Value::as_bool) == Some(true) {
        return Some(PresignBlobBlock::Redacted);
    }
    match blob.get("visibility").and_then(Value::as_str) {
        Some("actor_private") => {
            let owner = blob
                .get("uploaded_by")
                .and_then(Value::as_str)
                .unwrap_or("");
            if owner != requester_actor {
                return Some(PresignBlobBlock::ActorPrivate);
            }
        }
        Some("device_bound") => return Some(PresignBlobBlock::DeviceBound),
        _ => {}
    }
    if blob.get("encryption").is_some_and(|v| !v.is_null()) {
        return Some(PresignBlobBlock::E2ee);
    }
    None
}

/// Response headers that MUST be set on presign responses. Spec T11.
///
/// Per spec: presign URLs are short-lived bearer tokens; intermediaries
/// MUST NOT cache them and the referring page MUST NOT leak the URL.
pub const PRESIGN_CACHE_CONTROL: &str = "private, no-store";
pub const PRESIGN_REFERRER_POLICY: &str = "no-referrer";

#[cfg(test)]
mod presign_block_tests {
    use super::*;

    #[test]
    fn presign_bearer_is_unique_canonical_and_opaque() {
        let token = URL_SAFE_NO_PAD.encode([17_u8; 32]);
        let query = format!("purpose=download&presign={token}");
        assert_eq!(
            presign_token_digest(&query),
            Ok(canonical::sha256_bytes([17_u8; 32]))
        );
        for invalid in [
            format!("{query}&presign="),
            format!("{query}&%70resign={token}"),
            format!("{query}&purpose=thumbnail"),
            format!("{query}="),
            format!(
                "purpose=download&presign={}",
                URL_SAFE_NO_PAD.encode([17_u8; 31])
            ),
            format!(
                "purpose=download&presign={}",
                URL_SAFE_NO_PAD.encode(br#"{"payload":"old"}"#)
            ),
        ] {
            assert!(presign_token_digest(&invalid).is_err());
        }
    }

    #[test]
    fn presign_blob_e2ee_blocked() {
        let blob = json!({"encryption": {"encryption_profile": "ak.blob.whole_file_aead.v1"}, "uploaded_by": "ak:did_core:web:alice.example"});
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:alice.example"),
            Some(PresignBlobBlock::E2ee)
        );
    }

    #[test]
    fn presign_blob_legal_hold_blocked() {
        let blob = json!({"legal_hold": true, "uploaded_by": "ak:did_core:web:alice.example"});
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:alice.example"),
            Some(PresignBlobBlock::LegalHold)
        );
    }

    #[test]
    fn presign_blob_redacted_blocked() {
        let blob = json!({"redacted": true, "uploaded_by": "ak:did_core:web:alice.example"});
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:alice.example"),
            Some(PresignBlobBlock::Redacted)
        );
        let error = PresignBlobBlock::Redacted.as_error();
        assert_eq!(error.http_status(), StatusCode::NOT_FOUND);
        assert_eq!(error.wire_code(), "not_found");
    }

    #[tokio::test]
    async fn redacted_presign_renders_the_registered_not_found_problem() {
        use salvo::test::ResponseExt as _;

        let mut response = Response::new();
        PresignBlobBlock::Redacted
            .as_error()
            .write(&mut Request::new(), &mut Depot::new(), &mut response)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        let problem: arkret_wire::Problem = response.take_json().await.unwrap();
        problem.validate().unwrap();
        assert_eq!(problem.code(), "not_found");
        assert_eq!(
            problem.diagnostic_code(),
            arkret_wire::ReasonCode::BLOB_REDACTED
        );
    }

    #[test]
    fn presign_blob_actor_private_blocked_for_non_owner() {
        let blob =
            json!({"visibility": "actor_private", "uploaded_by": "ak:did_core:web:alice.example"});
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:bob.example"),
            Some(PresignBlobBlock::ActorPrivate)
        );
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:alice.example"),
            None
        );
    }

    #[test]
    fn encrypted_actor_private_blob_still_requires_the_issuing_actor() {
        let owner = "ak:did_core:web:alice.example";
        let blob = json!({
            "visibility": "actor_private",
            "uploaded_by": owner,
            "encryption": {"encryption_profile": "ak.blob.whole_file_aead.v1"}
        });
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:bob.example"),
            Some(PresignBlobBlock::ActorPrivate)
        );
        assert_eq!(
            classify_presign_blob_block(&blob, owner),
            Some(PresignBlobBlock::E2ee)
        );
    }

    #[test]
    fn presign_blob_device_bound_blocked() {
        let blob =
            json!({"visibility": "device_bound", "uploaded_by": "ak:did_core:web:alice.example"});
        assert_eq!(
            classify_presign_blob_block(&blob, "ak:did_core:web:alice.example"),
            Some(PresignBlobBlock::DeviceBound)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn head_errors_keep_status_and_retry_header_without_representation_metadata() {
        use salvo::test::TestClient;

        #[handler]
        async fn unavailable(res: &mut Response) {
            res.headers_mut().insert(
                salvo::http::header::RETRY_AFTER,
                salvo::http::HeaderValue::from_static("1"),
            );
            render_error(
                res,
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "retry later",
            );
        }

        let service = crate::finish_service(
            Router::with_path("_arkret/self/blobs/{blob_ref}").head(unavailable),
            None,
        );
        let response = TestClient::head("http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!(response.headers()["Retry-After"], "1");
        assert!(!response.headers().contains_key("Content-Type"));
        assert!(response.body.is_none());
    }

    #[tokio::test]
    async fn head_checks_metadata_cut_at_the_response_boundary() {
        use salvo::test::TestClient;

        struct ExpiredCut;

        #[async_trait::async_trait]
        impl coland_storage::AccountContentDeliveryGuard for ExpiredCut {
            async fn finish(self: Box<Self>) -> coland_storage::PersistenceResult<()> {
                Ok(())
            }
        }

        #[handler]
        async fn preview(req: &mut Request, res: &mut Response) {
            assert!(parse_range(req, 32).is_none(), "HEAD ignores Range");
            res.status_code(StatusCode::OK);
            for (name, value) in [
                ("content-type", "image/png"),
                ("content-length", "32"),
                ("content-disposition", "inline"),
                ("cache-control", "private, no-store"),
                ("accept-ranges", "bytes"),
            ] {
                res.headers_mut().insert(
                    salvo::http::HeaderName::from_static(name),
                    salvo::http::HeaderValue::from_static(value),
                );
            }
            close_blob_head_cut(res, Box::new(ExpiredCut));
        }

        let service = crate::finish_service(
            Router::with_path("_arkret/self/blobs/{blob_ref}").head(preview),
            None,
        );
        let response = TestClient::head("http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000")
            .add_header("Range", "bytes=0-3", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        assert!(response.body.is_none());
        for header in [
            "Content-Type",
            "Content-Length",
            "Content-Disposition",
            "Cache-Control",
            "Accept-Ranges",
        ] {
            assert!(!response.headers().contains_key(header), "{header}");
        }
    }

    #[tokio::test]
    async fn agent_uploaded_realm_blob_cannot_bypass_unavailable_current_reader() {
        let state = AppState::new(crate::config::AppConfig::test_default(), None);
        let session = SessionRecord {
            token_hash: "blob-agent-current-fixture".into(),
            account_pk: None,
            actor: "ak:did_core:web:blob-agent.example".into(),
            endpoint: coland_services::identity::SessionEndpointState::AgentRuntime {
                state: Box::new(coland_services::identity::AgentSessionState {
                    metadata: crate::routing::identity::auth_grant_dpop::tests::test_agent_metadata(
                        &["ak.self.committed_event.read.scan.v1"],
                    ),
                    freshness_state: arkret_wire::FreshnessState::Fresh,
                }),
            },
            audience: state.service_id().clone(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: now() + jiff::SignedDuration::from_mins(5),
            created_at: now(),
            revoked_at: None,
        };
        let mut blob = blob_record("application/octet-stream", None);
        blob.uploaded_by = session.actor.clone();
        assert!(!blob_visible_to_session(&state, &blob, &session, blob.realm_id()).await);
        // A private upload is not a substitute for Realm or group content.
        blob.scope_ref = None;
        assert!(blob_visible_to_session(&state, &blob, &session, None).await);
    }

    /// Realm membership itself is the durable accepted reader of the Realm
    /// (PostgreSQL `accepted_realm_reader`); a session bound to another
    /// Station never reaches it.
    #[tokio::test]
    async fn blob_membership_needs_a_session_of_this_station() {
        let state = AppState::new(crate::config::AppConfig::test_default(), None);
        let principal = DidCoreId::new("ak:did_core:web:blob-owner.example").unwrap();
        let session = SessionRecord {
            token_hash: "blob-membership-fixture".to_owned(),
            account_pk: None,
            actor: principal.to_string(),
            endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
                device_id: "ak:device:01904100-0000-7000-8000-000000000071".to_owned(),
            },
            audience: "ak:did_core:web:other-station.example".to_owned(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: now() + jiff::SignedDuration::from_mins(5),
            created_at: now(),
            revoked_at: None,
        };
        let realm_id = "ak:realm:AZAySZA7XRDeJ9cO4MqaDWrJD-rqPk6Cudk7CCzsDQz1";
        let mut blob = blob_record("text/plain", None);
        assert!(!blob_visible_to_session(&state, &blob, &session, Some(realm_id)).await);
        blob.uploaded_by = session.actor.clone();
        assert!(!blob_visible_to_session(&state, &blob, &session, Some(realm_id)).await);
        assert!(
            blob_session_has_realm_membership(&state, realm_id, &session)
                .await
                .is_err()
        );
    }

    /// Original local development bearer path: lifecycle refusal is checked
    /// before device/current lookup. This is not normal Agent OAuth evidence.
    #[tokio::test]
    async fn blob_existing_session_lifecycle_refusal_preserves_registered_code() {
        use salvo::test::{ResponseExt as _, TestClient};
        let mut config = crate::config::AppConfig::test_default();
        config.development_mode = true;
        let state = AppState::new(config, None);
        let actor = DidCoreId::new("ak:did_core:web:blob-lifecycle.example").unwrap();
        let identity = state
            .identities()
            .register_account(coland_services::identity::RegisterAccountCommand {
                account_id: arkret_wire::AccountId::new(actor.clone(), state.service_core_id()),
                localpart: "blob_lifecycle".to_owned(),
                display_name: None,
                created_at: now(),
            })
            .await
            .unwrap();
        let token = "original-local-blob-session";
        let token_hash =
            crate::routing::identity::auth::session_credential_hash(token, state.service_id());
        let session = SessionRecord {
            token_hash: token_hash.clone(),
            account_pk: Some(identity.account_pk),
            actor: actor.to_string(),
            endpoint: coland_services::identity::SessionEndpointState::HumanDevice {
                device_id: "ak:device:01904100-0000-7000-8000-000000000071".to_owned(),
            },
            audience: state.service_id().to_string(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: now() + jiff::SignedDuration::from_mins(5),
            created_at: now(),
            revoked_at: None,
        };
        state.sessions().create_session(session).await.unwrap();
        let service = crate::service(state.clone());
        use arkret_wire::{ErrorCode, ReasonCode};
        for (status, code, reason) in [
            (
                "soft_logged_out",
                ErrorCode::Unauthenticated,
                ReasonCode::SOFT_LOGGED_OUT,
            ),
            (
                "locked",
                ErrorCode::AccountStateBlocked,
                ReasonCode::ACCOUNT_LOCKED,
            ),
            (
                "deactivated",
                ErrorCode::AccountStateBlocked,
                ReasonCode::ACCOUNT_DEACTIVATED,
            ),
            (
                "erasure_pending",
                ErrorCode::AccountStateBlocked,
                ReasonCode::ACCOUNT_ERASED,
            ),
        ] {
            let lifecycle = coland_services::identity::AccountLifecycleState {
                state: status.to_owned(),
                reason: None,
                changed_by: None,
                changed_at: now(),
            };
            let account_id = arkret_wire::AccountId::new(actor.clone(), state.service_core_id());
            state
                .identities()
                .save_account_lifecycle(identity.account_pk, &account_id, lifecycle)
                .await
                .unwrap();
            let before = state.identities().account_lifecycles_snapshot();
            let mut response = TestClient::get("http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .add_header("Authorization", format!("Bearer {token}"), true)
                .send(&service).await;
            assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
            for protected in [
                "digest",
                "content-range",
                "content-disposition",
                "accept-ranges",
            ] {
                assert!(!response.headers().contains_key(protected));
            }
            let problem: arkret_wire::Problem = response.take_json().await.unwrap();
            assert_eq!(problem.error_code(), Some(code));
            assert_eq!(problem.extensions.len(), 1);
            assert_eq!(problem.extensions["reason_code"], reason);
            let after = state.identities().account_lifecycles_snapshot();
            assert_eq!(before.len(), after.len());
            for ((before_actor, before), (after_actor, after)) in before.iter().zip(&after) {
                assert_eq!(before_actor, after_actor);
                assert_eq!(before.state, after.state);
                assert_eq!(before.reason, after.reason);
                assert_eq!(before.changed_by, after.changed_by);
                assert_eq!(before.changed_at, after.changed_at);
            }
            assert!(
                state
                    .sessions()
                    .session(&token_hash)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn repeated_upload_hides_the_first_uploader_filename() {
        let mut blob = blob_record("image/jpeg", Some("private.jpg"));
        blob.scope_ref = None;
        blob.visibility = BlobVisibility::Public;
        let headers = blob_for_download_headers(&blob, Some("ak:did_core:web:other.example"));
        assert_eq!(
            blob_content_disposition(&headers, "profile_avatar"),
            "inline"
        );
        assert_eq!(
            blob_for_download_headers(&blob, Some(&blob.uploaded_by)).filename,
            blob.filename
        );
    }

    fn blob_record(media_type: &str, filename: Option<&str>) -> BlobRecord {
        BlobRecord {
            sha256: "0".repeat(64),
            size_bytes: 1,
            storage_backend: "memory".to_owned(),
            storage_key: "sha256/test".to_owned(),
            media_type: media_type.to_owned(),
            filename: filename.map(ToOwned::to_owned),
            scope_ref: Some(arkret_wire::ScopeRef::Realm {
                realm_id: "ak:realm:AZAySZA7XRDeJ9cO4MqaDWrJD-rqPk6Cudk7CCzsDQz1"
                    .parse()
                    .unwrap(),
            }),
            encryption: None,
            legal_hold: false,
            redacted: false,
            visibility: BlobVisibility::RealmBound,
            uploaded_by: "ak:did_core:web:alice.example".to_owned(),
            created_at: now(),
        }
    }

    #[test]
    fn content_disposition_for_message_attachment_sanitizes_filename() {
        let blob = blob_record("text/plain", Some("..\\report final.txt"));
        assert_eq!(
            blob_content_disposition(&blob, "message_attachment"),
            "attachment; filename=\"report_final.txt\""
        );
    }

    #[test]
    fn content_disposition_for_safe_profile_avatar_can_inline() {
        let blob = blob_record("image/png", Some("avatar.png"));
        assert_eq!(
            blob_content_disposition(&blob, "profile_avatar"),
            "inline; filename=\"avatar.png\""
        );
        let nameless = blob_record("image/png", None);
        assert_eq!(
            blob_content_disposition(&nameless, "profile_avatar"),
            "inline"
        );
    }

    #[test]
    fn content_disposition_for_dangerous_profile_avatar_forces_attachment() {
        for media_type in ["image/svg+xml", "IMAGE/SVG+XML", "text/html; charset=utf-8"] {
            let blob = blob_record(media_type, Some("avatar.svg"));
            assert_eq!(
                blob_content_disposition(&blob, "profile_avatar"),
                "attachment; filename=\"avatar.svg\"",
                "{media_type}"
            );
        }
    }

    #[test]
    fn prepare_blob_headers_rejects_corrupt_persisted_metadata() {
        let valid_digest = "0".repeat(64);
        let req = Request::new();
        for media_type in [
            "",
            "   ",
            "not-a-mime",
            "text/plain\r\nX-Evil: 1",
            "image/png\0",
        ] {
            let blob = blob_record(media_type, Some("report.txt"));
            assert!(
                matches!(
                    prepare_blob_headers(&req, &blob, 16, &valid_digest, "download"),
                    Err(BlobHeaderPreparationError::InvalidMetadata)
                ),
                "media_type={media_type:?}"
            );
        }
        let short_hex = "0".repeat(63);
        let crlf_hex = format!("00\r\n{}", "0".repeat(60));
        for sha256 in ["", "not-hex", short_hex.as_str(), crlf_hex.as_str()] {
            let mut blob = blob_record("text/plain", Some("report.txt"));
            blob.sha256 = sha256.to_owned();
            assert!(
                matches!(
                    prepare_blob_headers(&req, &blob, 16, &valid_digest, "download"),
                    Err(BlobHeaderPreparationError::InvalidMetadata)
                ),
                "blob.sha256={sha256:?}"
            );
            let clean = blob_record("text/plain", Some("report.txt"));
            assert!(
                matches!(
                    prepare_blob_headers(&req, &clean, 16, sha256, "download"),
                    Err(BlobHeaderPreparationError::InvalidMetadata)
                ),
                "digest_hex={sha256:?}"
            );
        }
    }

    #[tokio::test]
    async fn recovery_inventory_response_handles_valid_and_abnormal_metadata_with_guard_release() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use salvo::test::TestClient;

        struct TrackedGuard {
            _permit: tokio::sync::OwnedSemaphorePermit,
            finished: Arc<AtomicBool>,
            allow_prepare: bool,
            allow_handoff: bool,
        }

        #[async_trait::async_trait]
        impl coland_storage::AccountContentDeliveryGuard for TrackedGuard {
            fn permits_handoff(&self) -> bool {
                self.allow_handoff
            }

            async fn prepare_handoff(&mut self) -> bool {
                self.allow_prepare
            }

            async fn finish(self: Box<Self>) -> coland_storage::PersistenceResult<()> {
                self.finished.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        #[derive(Clone)]
        struct Fixture {
            blob: BlobRecord,
            payload: Vec<u8>,
            allow_prepare: bool,
            allow_handoff: bool,
            semaphore: Arc<tokio::sync::Semaphore>,
            finished: Arc<AtomicBool>,
        }

        #[handler]
        async fn serve_fixture(depot: &mut Depot, req: &mut Request, res: &mut Response) {
            let fixture = depot.get_typed::<Fixture>().unwrap().clone();
            let permit = fixture.semaphore.clone().try_acquire_owned().unwrap();
            let guard = Box::new(TrackedGuard {
                _permit: permit,
                finished: fixture.finished.clone(),
                allow_prepare: fixture.allow_prepare,
                allow_handoff: fixture.allow_handoff,
            });
            if let Err(error) = render_recovery_inventory_response(
                req,
                res,
                &fixture.blob,
                "download",
                fixture.payload,
                guard,
            )
            .await
            {
                clear_blob_content_headers(res);
                render_error(res, error.http_status(), error.wire_code(), &error.message);
            }
        }

        let make_service = |fixture: Fixture| {
            let router = Router::new()
                .hoop(salvo::affix_state::inject(fixture))
                .push(
                    Router::with_path("_arkret/self/blobs/{blob_ref}")
                        .get(serve_fixture)
                        .head(serve_fixture),
                );
            crate::finish_service(router, None)
        };

        let payload = b"recovery-inventory-bytes".to_vec();
        let valid_blob = blob_record("application/json", Some("inventory.json"));

        // Valid GET, Range, and HEAD release the cut.
        for (method, range) in [
            ("GET", None),
            ("GET", Some("bytes=0-7")),
            ("HEAD", Some("bytes=0-7")),
        ] {
            let sem = Arc::new(tokio::sync::Semaphore::new(1));
            let finished = Arc::new(AtomicBool::new(false));
            let service = make_service(Fixture {
                blob: valid_blob.clone(),
                payload: payload.clone(),
                allow_prepare: true,
                allow_handoff: true,
                semaphore: sem.clone(),
                finished: finished.clone(),
            });
            let mut req = match method {
                "HEAD" => TestClient::head(
                    "http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
                _ => TestClient::get(
                    "http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000",
                ),
            };
            if let Some(range) = range {
                req = req.add_header("Range", range, true);
            }
            let mut response = req.send(&service).await;
            if method == "HEAD" {
                assert_eq!(response.status_code, Some(StatusCode::OK));
                assert!(response.body.is_none());
                assert_eq!(
                    response.headers()["Content-Length"].to_str().unwrap(),
                    payload.len().to_string()
                );
                assert!(!response.headers().contains_key("Content-Range"));
                tokio::task::yield_now().await;
            } else if range.is_some() {
                assert_eq!(response.status_code, Some(StatusCode::PARTIAL_CONTENT));
                assert_eq!(
                    response.headers()["Content-Range"].to_str().unwrap(),
                    format!("bytes 0-7/{}", payload.len())
                );
                assert_eq!(
                    salvo::test::ResponseExt::take_bytes(&mut response, None)
                        .await
                        .unwrap()
                        .as_ref(),
                    &payload[..8]
                );
            } else {
                assert_eq!(response.status_code, Some(StatusCode::OK));
                assert_eq!(
                    salvo::test::ResponseExt::take_bytes(&mut response, None)
                        .await
                        .unwrap()
                        .as_ref(),
                    payload.as_slice()
                );
            }
            assert!(finished.load(Ordering::SeqCst));
            assert!(sem.try_acquire_owned().is_ok());
        }

        // Invalid Range returns 400 param_invalid with no blob headers and releases the cut.
        {
            let sem = Arc::new(tokio::sync::Semaphore::new(1));
            let finished = Arc::new(AtomicBool::new(false));
            let service = make_service(Fixture {
                blob: valid_blob.clone(),
                payload: payload.clone(),
                allow_prepare: true,
                allow_handoff: true,
                semaphore: sem.clone(),
                finished: finished.clone(),
            });
            let mut response = TestClient::get("http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .add_header("Range", "items=0-3", true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
            for header in [
                "digest",
                "content-range",
                "content-disposition",
                "accept-ranges",
                "cache-control",
            ] {
                assert!(!response.headers().contains_key(header), "{header}");
            }
            let problem: arkret_wire::Problem = salvo::test::ResponseExt::take_json(&mut response)
                .await
                .unwrap();
            assert_eq!(
                problem.error_code(),
                Some(crate::error::ErrorCode::InvalidRequest)
            );
            assert!(finished.load(Ordering::SeqCst));
            assert!(sem.try_acquire_owned().is_ok());
        }

        // Corrupt persisted media_type / sha256 return 404 not_found on GET, Range, and HEAD
        // with no representation headers, no HEAD body, and full guard release.
        let mut bad_media = blob_record("text/plain\r\nX-Injected: bad", Some("inv.json"));
        let mut empty_media = blob_record("", Some("inv.json"));
        let mut bad_sha = blob_record("application/json", Some("inv.json"));
        bad_sha.sha256 = "bad\r\nsha256".to_owned();
        for corrupt in [&mut bad_media, &mut empty_media, &mut bad_sha] {
            for (method, range) in [("GET", None), ("GET", Some("bytes=0-3")), ("HEAD", None)] {
                let sem = Arc::new(tokio::sync::Semaphore::new(1));
                let finished = Arc::new(AtomicBool::new(false));
                let service = make_service(Fixture {
                    blob: corrupt.clone(),
                    payload: payload.clone(),
                    allow_prepare: true,
                    allow_handoff: true,
                    semaphore: sem.clone(),
                    finished: finished.clone(),
                });
                let mut req = match method {
                    "HEAD" => TestClient::head(
                        "http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                    _ => TestClient::get(
                        "http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                };
                if let Some(range) = range {
                    req = req.add_header("Range", range, true);
                }
                let mut response = req.send(&service).await;
                assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
                for header in [
                    "digest",
                    "content-range",
                    "content-disposition",
                    "accept-ranges",
                    "cache-control",
                ] {
                    assert!(!response.headers().contains_key(header), "{header}");
                }
                if method == "HEAD" {
                    assert!(response.body.is_none());
                    assert!(!response.headers().contains_key("content-type"));
                    assert!(!response.headers().contains_key("content-length"));
                } else {
                    let problem: arkret_wire::Problem =
                        salvo::test::ResponseExt::take_json(&mut response)
                            .await
                            .unwrap();
                    assert_eq!(
                        problem.error_code(),
                        Some(crate::error::ErrorCode::NotFound)
                    );
                }
                assert!(finished.load(Ordering::SeqCst));
                assert!(sem.try_acquire_owned().is_ok());
            }
        }

        // Refused prepare_handoff releases the cut cleanly.
        {
            let sem = Arc::new(tokio::sync::Semaphore::new(1));
            let finished = Arc::new(AtomicBool::new(false));
            let service = make_service(Fixture {
                blob: valid_blob,
                payload,
                allow_prepare: false,
                allow_handoff: false,
                semaphore: sem.clone(),
                finished: finished.clone(),
            });
            let response = TestClient::get("http://server/_arkret/self/blobs/sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
            assert!(finished.load(Ordering::SeqCst));
            assert!(sem.try_acquire_owned().is_ok());
        }
    }

    #[test]
    fn upload_encryption_is_a_closed_registered_classification() {
        assert!(parse_blob_storage_encryption("null").unwrap().is_none());
        assert!(
            parse_blob_storage_encryption(r#"{"encryption_profile":"ak.blob.whole_file_aead.v1"}"#)
                .unwrap()
                .is_some()
        );
        assert!(
            parse_blob_storage_encryption(r#"{"encryption_profile":"ak.blob.stream_aead.v1"}"#)
                .unwrap()
                .is_some()
        );
        for invalid in [
            "",
            "{}",
            "true",
            r#"{"encryption_profile":"unknown"}"#,
            r#"{"encryption_profile":"ak.blob.stream_aead.v1","key_ref":"secret"}"#,
        ] {
            assert!(parse_blob_storage_encryption(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn upload_media_type_follows_the_request_body_pattern() {
        assert!(is_valid_blob_upload_media_type("application/octet-stream"));
        assert!(is_valid_blob_upload_media_type("image/svg+xml"));
        assert!(!is_valid_blob_upload_media_type(
            "text/plain; charset=utf-8"
        ));
        assert!(!is_valid_blob_upload_media_type("Text/Plain"));
        assert!(!is_valid_blob_upload_media_type("text/"));
        assert!(!is_valid_blob_upload_media_type("text"));
    }

    #[test]
    fn declared_content_digest_is_checked_under_its_own_suite() {
        let bytes = b"public group info";
        let sha256 = canonical::digest_with_suite("sha256", bytes).unwrap();
        let blake3 = canonical::digest_with_suite("blake3", bytes).unwrap();
        assert!(is_valid_blob_upload_content_digest(&sha256));
        assert!(is_valid_blob_upload_content_digest(&blake3));
        assert!(blob_content_digest_matches(&sha256, bytes));
        assert!(blob_content_digest_matches(&blake3, bytes));
        assert!(!blob_content_digest_matches(&sha256, b"other bytes"));
        assert!(!is_valid_blob_upload_content_digest(&format!(
            "sha512:{}",
            "0".repeat(64)
        )));
        assert!(!is_valid_blob_upload_content_digest(&format!(
            "sha256:{}",
            "A".repeat(64)
        )));
    }

    #[tokio::test]
    async fn terminal_upload_denials_keep_the_protected_resource_status() {
        use salvo::test::ResponseExt as _;
        for code in [
            coland_storage::ConflictCode::AccountErased,
            coland_storage::ConflictCode::AccountDeactivated,
        ] {
            let mut res = Response::new();
            let error =
                coland_services::ServiceError::Conflict(format!("{}: closed", code.as_str()));
            assert!(render_terminal_upload(&mut res, &error));
            assert_eq!(res.status_code, Some(StatusCode::UNAUTHORIZED));
            let problem: arkret_wire::Problem = res.take_json().await.unwrap();
            assert_eq!(problem.status, 401);
            assert_eq!(
                problem.error_code(),
                Some(arkret_wire::ErrorCode::AccountStateBlocked)
            );
            assert_eq!(problem.extensions["reason_code"], code.as_str());
        }
    }

    #[test]
    fn upload_identity_includes_the_account_station() {
        let hash = |station| {
            let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            ));
            upload_key_hash(&actor, "same-key")
        };
        assert_ne!(
            hash("ak:did_core:web:first.example"),
            hash("ak:did_core:web:other.example")
        );
    }
}

// An in-flight request can lose its Account after passing front-door auth.
// Preserve that protected-resource refusal even at the final storage write.
pub(super) fn render_terminal_upload(
    res: &mut Response,
    error: &coland_services::ServiceError,
) -> bool {
    use coland_storage::ConflictCode;
    let Some(code @ (ConflictCode::AccountErased | ConflictCode::AccountDeactivated)) =
        error.conflict_code()
    else {
        return false;
    };
    render_upload_problem(res, code.as_str(), error.to_string());
    true
}

pub(super) fn render_upload_problem(res: &mut Response, diagnostic: &str, message: String) {
    let problem = arkret_wire::Problem::from_code(diagnostic, message);
    // The reason selects the protected-resource status, even when the
    // top-level account_state_blocked code defaults to 403.
    let status = arkret_wire::error_codes::problem_status_in(
        diagnostic,
        arkret_wire::ErrorStatusContext::ProtectedResource,
    )
    .unwrap_or(problem.status);
    crate::error::render_problem_envelope(
        res,
        StatusCode::from_u16(status).expect("registered status"),
        problem,
    );
}

// Multipart and tus share the same creation namespace for one complete Actor.
pub(super) fn upload_key_hash(actor: &arkret_wire::ActorId, key: &str) -> String {
    sha256_hex(format!("{actor}\0{key}").as_bytes())
}

pub(super) fn creation_key(req: &Request, res: &mut Response) -> Option<String> {
    let mut keys = req.headers().get_all("idempotency-key").iter();
    if let Some(key) = keys
        .next()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|key| !key.is_empty())
        && keys.next().is_none()
    {
        return Some(key.to_owned());
    }
    crate::error::render_error_with_reason_code(
        res,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "one Idempotency-Key required",
        arkret_wire::ReasonCode::PARAM_INVALID,
        None,
    );
    None
}

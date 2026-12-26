//! Embedded did:webvh crypto / derivation helpers.

use super::*;

pub(super) async fn embedded_webvh_record_for_request(
    state: &AppState,
    req: &mut Request,
    res: &mut Response,
) -> Option<WebvhDocumentRecord> {
    let alias = req.param::<String>("scid");
    let service = req.uri().path().starts_with("/.well-known/");
    let Some(raw_local_id) = req
        .param::<String>("local_id")
        .or_else(|| alias.clone())
        .or_else(|| service.then(|| "service".to_owned()))
    else {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "local_id is required",
            arkret_wire::ReasonCode::PARAM_MISSING,
            None,
        );
        return None;
    };
    let Some(local_id) = (if alias.is_some() {
        (raw_local_id.len() <= 128 && raw_local_id.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then_some(raw_local_id)
    } else {
        normalize_webvh_local_id(&raw_local_id)
    }) else {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid local_id",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return None;
    };
    let Some(expected_log_url) = requested_webvh_log_url(req, &state.config().public_base_url)
    else {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid WebVH hosting URL",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return None;
    };
    match state
        .dids()
        .embedded_document(&local_id, &expected_log_url)
        .await
    {
        Ok(Some(record)) => Some(record),
        Ok(None) => {
            render_error(
                res,
                StatusCode::NOT_FOUND,
                "not_found",
                "did document not found",
            );
            None
        }
        Err(error) => {
            tracing::error!(%error, "failed to read embedded webvh document");
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to read did document",
            );
            None
        }
    }
}

// The business endpoint and DID host are independent. The ingress authority
// selects a public locator only; the store still requires an accepted native
// subject for that exact URL. Untrusted forwarded-host headers are not used.
fn requested_webvh_log_url(req: &Request, configured_base: &str) -> Option<String> {
    let authority = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    let mut url = match authority {
        Some(authority) => url::Url::parse(&format!("https://{authority}/")).ok()?,
        None => url::Url::parse(configured_base).ok()?,
    };
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let path = req.uri().path();
    let log_path = if let Some(prefix) = path
        .strip_suffix("/did.json")
        .or_else(|| path.strip_suffix("/did-witness.json"))
    {
        format!("{prefix}/did.jsonl")
    } else if path.ends_with("/did.jsonl") {
        path.to_owned()
    } else {
        return None;
    };
    url.set_path(&log_path);
    Some(url.to_string())
}

pub(super) fn normalize_webvh_local_id(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('@').to_ascii_lowercase();
    let valid = !normalized.is_empty()
        && normalized.len() <= 64
        && !normalized.contains("..")
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then_some(normalized)
}

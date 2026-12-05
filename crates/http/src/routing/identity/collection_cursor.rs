//! Bound collection continuations backed by the Station's durable cursor store.
use crate::{error::AppError, state::AppState};
use arkret_server::{CursorAuthority, CursorAuthorityError, CursorBindingContext};
use salvo::Request;
use serde::{Serialize, de::DeserializeOwned};

const CURSOR_TTL_MS: i64 = 60 * 60 * 1000;

pub(super) fn limit(request: &Request) -> Result<u16, AppError> {
    request.query::<String>("limit").map_or(Ok(100), |limit| {
        limit
            .parse::<u16>()
            .ok()
            .filter(|limit| (1..=200).contains(limit))
            .ok_or_else(|| AppError::param_invalid("limit must be between 1 and 200"))
    })
}

pub(super) async fn position<T: DeserializeOwned>(
    state: &AppState,
    request: &Request,
    context: &CursorBindingContext,
) -> Result<Option<(T, i64)>, AppError> {
    let Some(token) = request.query::<String>("cursor") else {
        return Ok(None);
    };
    let cursor = CursorAuthority::decode_stream(&token).map_err(cursor_error)?;
    let stored = state
        .sync()
        .cursor(&cursor.h)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    let record = stored
        .map(coland_http::util::cursor_binding_record_from_state)
        .transpose()
        .map_err(cursor_error)?;
    let position =
        CursorAuthority::resolve_stream(&cursor, context, record.as_ref()).map_err(cursor_error)?;
    let position =
        serde_json::from_value(position).map_err(|error| AppError::internal(error.to_string()))?;
    Ok(Some((position, cursor.expires_at.timestamp_millis())))
}

pub(super) async fn issue(
    state: &AppState,
    context: CursorBindingContext,
    position: impl Serialize,
    expires_at_ms: Option<i64>,
    session_id: Option<String>,
) -> Result<String, AppError> {
    let position =
        serde_json::to_value(position).map_err(|error| AppError::internal(error.to_string()))?;
    let (token, record) = match expires_at_ms {
        Some(expiry) => CursorAuthority::mint_stream_until(context, position, expiry),
        None => CursorAuthority::mint_stream(context, position, CURSOR_TTL_MS),
    }
    .map_err(cursor_error)?;
    state
        .sync()
        .upsert_cursor(&coland_services::sync::CursorState {
            handle: record.handle,
            binding_subject: Some(record.context.binding_subject),
            device_id: record.context.device_id,
            session_id,
            service_id: record.context.service_id,
            filter_digest: Some(record.context.filter_digest),
            purpose: "stream".to_owned(),
            positions: Some(record.positions),
            target: None,
            issued_at_ms: record.issued_at_ms,
            expires_at_ms: record.expires_at_ms,
        })
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(token)
}

pub(super) fn cursor_error(error: CursorAuthorityError) -> AppError {
    match error {
        CursorAuthorityError::ParamInvalid(message) => AppError::param_invalid(message)
            .with_reason_code(arkret_wire::ReasonCode::INVALID_CURSOR),
        CursorAuthorityError::Expired => crate::app_error!(CursorExpired, "cursor has expired"),
        CursorAuthorityError::IntegrityInvalid => {
            crate::app_error!(CursorIntegrityInvalid, "cursor does not bind this query")
        }
    }
}

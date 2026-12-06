//! Bound collection continuations backed by the Station's durable cursor store.
use arkret_server::{CursorAuthority, CursorAuthorityError, CursorBindingContext};
use salvo::Request;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::AppError;
use crate::state::AppState;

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
    let token = request.query::<String>("cursor");
    resolve(state, token.as_deref(), context).await
}

pub(super) async fn resolve<T: DeserializeOwned>(
    state: &AppState,
    token: Option<&str>,
    context: &CursorBindingContext,
) -> Result<Option<(T, i64)>, AppError> {
    let Some(token) = token else {
        return Ok(None);
    };
    let cursor = CursorAuthority::decode_stream(token).map_err(cursor_error)?;
    let stored = state
        .sync()
        .cursor(&cursor.h)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    let record = stored
        .clone()
        .map(crate::util::cursor_binding_record_from_state)
        .transpose()
        .map_err(cursor_error)?;
    let position =
        CursorAuthority::resolve_stream(&cursor, context, record.as_ref()).map_err(cursor_error)?;
    if let Some(stored) = &stored {
        check_revocation(state, &cursor, stored).await?;
    }
    let position = serde_json::from_value(position)
        .map_err(|_| crate::app_error!(CursorIntegrityInvalid, "invalid collection position"))?;
    Ok(Some((position, cursor.expires_at.timestamp_millis())))
}

pub(super) async fn issue(
    state: &AppState,
    context: CursorBindingContext,
    position: impl Serialize,
    expires_at_ms: Option<i64>,
    session_id: Option<String>,
) -> Result<String, AppError> {
    let (token, stored) = stage(context, position, expires_at_ms, session_id)?;
    persist(state, &token, &stored).await?;
    Ok(token)
}

pub(super) fn stage(
    context: CursorBindingContext,
    position: impl Serialize,
    expires_at_ms: Option<i64>,
    session_id: Option<String>,
) -> Result<(String, coland_services::sync::CursorState), AppError> {
    let position =
        serde_json::to_value(position).map_err(|error| AppError::internal(error.to_string()))?;
    let (token, record) = match expires_at_ms {
        Some(expiry) => CursorAuthority::mint_stream_until(context, position, expiry),
        None => CursorAuthority::mint_stream(context, position, CURSOR_TTL_MS),
    }
    .map_err(cursor_error)?;
    let stored = coland_services::sync::CursorState {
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
    };
    Ok((token, stored))
}

pub(super) async fn persist(
    state: &AppState,
    token: &str,
    stored: &coland_services::sync::CursorState,
) -> Result<(), AppError> {
    let cursor = CursorAuthority::decode_stream(token).map_err(cursor_error)?;
    check_revocation(state, &cursor, stored).await?;
    state
        .sync()
        .upsert_cursor(stored)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(())
}

async fn check_revocation(
    state: &AppState,
    cursor: &arkret_hlc::Cursor,
    record: &coland_services::sync::CursorState,
) -> Result<(), AppError> {
    if super::events::sync::cursor_authority_revoked(
        state,
        cursor,
        record,
        chrono::Utc::now().timestamp_millis(),
    )
    .await
    .map_err(super::events::sync::cursor_revoke_error)?
    {
        return Err(crate::app_error!(
            CursorRevoked,
            "cursor authority has been revoked"
        ));
    }
    Ok(())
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

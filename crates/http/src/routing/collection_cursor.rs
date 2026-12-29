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
    resolve_once(
        token,
        context,
        async |handle| {
            state
                .sync()
                .cursor(handle)
                .await
                .map_err(|e| AppError::internal(e.to_string()))
        },
        async |cursor, stored| check_revocation(state, cursor, stored).await,
    )
    .await
    .map(Some)
}

async fn resolve_once<T: DeserializeOwned>(
    token: &str,
    context: &CursorBindingContext,
    read: impl AsyncFnOnce(&str) -> Result<Option<coland_services::sync::CursorState>, AppError>,
    check: impl AsyncFnOnce(
        &arkret_server::cursor::Cursor,
        &coland_services::sync::CursorState,
    ) -> Result<(), AppError>,
) -> Result<(T, i64), AppError> {
    let cursor = CursorAuthority::decode_stream(token).map_err(cursor_error)?;
    let mut stored = read(&cursor.h)
        .await?
        .ok_or_else(|| cursor_error(CursorAuthorityError::IntegrityInvalid))?;
    // The revocation ledger only needs ownership metadata. Move the payload once.
    let record =
        crate::util::cursor_binding_record_from_state(coland_services::sync::CursorState {
            positions: stored.positions.take(),
            ..stored.clone()
        })
        .map_err(cursor_error)?;
    CursorAuthority::validate_binding(
        &cursor,
        &arkret_server::cursor::CursorPurpose::Stream,
        context,
        Some(&record),
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .map_err(cursor_error)?;
    check(&cursor, &stored).await?;
    let position = record.positions;
    let position = serde_json::from_value(position)
        .map_err(|_| crate::routing::collection_cursor::integrity_invalid())?;
    Ok((position, cursor.expires_at.as_millisecond()))
}

pub(super) async fn issue(
    state: &AppState,
    context: CursorBindingContext,
    position: impl Serialize,
    expires_at_ms: Option<i64>,
    session_chain_handle: Option<String>,
) -> Result<String, AppError> {
    let (token, stored) = stage(context, position, expires_at_ms, session_chain_handle)?;
    persist(state, &token, &stored).await?;
    Ok(token)
}

pub(super) fn stage(
    context: CursorBindingContext,
    position: impl Serialize,
    expires_at_ms: Option<i64>,
    session_chain_handle: Option<String>,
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
        session_chain_handle,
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
    check_staged(state, token, stored).await?;
    state
        .sync()
        .upsert_cursor(stored)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(())
}

pub(super) async fn check_staged(
    state: &AppState,
    token: &str,
    stored: &coland_services::sync::CursorState,
) -> Result<(), AppError> {
    let cursor = CursorAuthority::decode_stream(token).map_err(cursor_error)?;
    check_revocation(state, &cursor, stored).await
}

async fn check_revocation(
    state: &AppState,
    cursor: &arkret_server::cursor::Cursor,
    record: &coland_services::sync::CursorState,
) -> Result<(), AppError> {
    if super::events::sync::cursor_authority_revoked(
        state,
        cursor,
        record,
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .await
    .map_err(super::events::sync::cursor_revoke_error)?
    {
        return Err(
            crate::app_error!(StreamResyncRequired, "cursor has expired")
                .with_reason_code(arkret_wire::ReasonCode::CURSOR_EXPIRED),
        );
    }
    Ok(())
}

pub(super) fn integrity_invalid() -> AppError {
    crate::app_error!(
        StreamResyncRequired,
        "cursor does not bind the current query or snapshot"
    )
    .with_reason_code(arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID)
}

pub(super) fn cursor_error(error: CursorAuthorityError) -> AppError {
    match error {
        CursorAuthorityError::ParamInvalid(message) => crate::app_error!(InvalidRequest, message)
            .with_reason_code(arkret_wire::ReasonCode::CURSOR_INVALID),
        CursorAuthorityError::Expired => {
            crate::app_error!(StreamResyncRequired, "cursor has expired")
                .with_reason_code(arkret_wire::ReasonCode::CURSOR_EXPIRED)
        }
        CursorAuthorityError::IntegrityInvalid => integrity_invalid(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_snapshot_and_expired_cursor_have_distinct_statuses() {
        let invalid = integrity_invalid();
        assert_eq!(invalid.http_status(), salvo::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            invalid.reason_code.as_deref(),
            Some("cursor_integrity_invalid")
        );
        let expired = cursor_error(CursorAuthorityError::Expired);
        assert_eq!(expired.http_status(), salvo::http::StatusCode::CONFLICT);
        assert_eq!(expired.reason_code.as_deref(), Some("cursor_expired"));
    }

    #[tokio::test]
    async fn frozen_self_list_reads_handle_once_and_checks_revocation_after_binding() {
        let context = |subject: &str, session: &str| {
            CursorBindingContext::new(
                subject,
                None,
                "ak:did_core:web:origin.example".parse().unwrap(),
                arkret_server::cursor_filter_digest(&("list", 100, session)).unwrap(),
            )
        };
        let original = context("alice", "session");
        let (token, record) = stage(original.clone(), 42, None, Some("session".into())).unwrap();
        for (binding, missing, revoked, expected) in [
            (original.clone(), true, false, "cursor_integrity_invalid"),
            (
                context("bob", "session"),
                false,
                false,
                "cursor_integrity_invalid",
            ),
            (
                context("alice", "new"),
                false,
                false,
                "cursor_integrity_invalid",
            ),
            (original.clone(), false, true, "cursor_expired"),
            (original.clone(), false, false, "ok"),
        ] {
            let mut reads = 0;
            let mut checks = 0;
            let result = resolve_once::<u32>(
                &token,
                &binding,
                async |handle| {
                    reads += 1;
                    assert_eq!(handle, record.handle.as_str());
                    Ok((!missing).then(|| record.clone()))
                },
                async |_, owner| {
                    checks += 1;
                    assert_eq!(owner.session_chain_handle.as_deref(), Some("session"));
                    if revoked {
                        return Err(crate::app_error!(StreamResyncRequired, "revoked")
                            .with_reason_code(arkret_wire::ReasonCode::CURSOR_EXPIRED));
                    }
                    Ok(())
                },
            )
            .await;
            assert_eq!(reads, 1);
            assert_eq!(checks, usize::from(expected != "cursor_integrity_invalid"));
            match result {
                Ok((value, expiry)) => {
                    assert_eq!(expected, "ok");
                    assert_eq!(value, 42);
                    assert_eq!(expiry, record.expires_at_ms);
                }
                Err(err) => {
                    assert_eq!(err.wire_code(), "stream_resync_required");
                    assert_eq!(err.reason_code.as_deref(), Some(expected));
                }
            }
        }
        let (expired, _) =
            CursorAuthority::mint_stream(original.clone(), serde_json::json!(42), 10).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let result = resolve_once::<u32>(
            &expired,
            &original,
            async |_| panic!("read expired token"),
            async |_, _| panic!("checked expired token"),
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(err.wire_code(), "stream_resync_required");
        assert_eq!(err.reason_code.as_deref(), Some("cursor_expired"));
    }
}

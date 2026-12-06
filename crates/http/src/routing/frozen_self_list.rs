//! Typed list values frozen once in the durable opaque cursor's private state.
use arkret_server::{CursorAuthority, CursorBindingContext};
use arkret_wire::AccountId;
use coland_services::identity::SessionIdentityState;
use salvo::Request;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::collection_cursor;
use crate::error::AppError;
use crate::state::AppState;

#[derive(Serialize, Deserialize)]
struct FrozenRows<T> {
    rows: Vec<T>,
    offset: usize,
}

pub(super) fn query(
    request: &Request,
    maximum: u32,
    allowed_filters: &[&str],
) -> Result<arkret_wire::cursor::PageQuery, AppError> {
    let mut seen = std::collections::BTreeSet::new();
    for (key, _) in
        url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
    {
        if !seen.insert(key.to_string())
            || (!matches!(key.as_ref(), "cursor" | "limit")
                && !allowed_filters.contains(&key.as_ref()))
        {
            return Err(AppError::param_invalid(
                "unknown or repeated list query parameter",
            ));
        }
    }
    let limit = request
        .query::<String>("limit")
        .map(|value| {
            value
                .parse::<u32>()
                .ok()
                .filter(|value| *value > 0 && *value <= maximum)
                .ok_or_else(|| AppError::param_invalid(format!("limit must be in 1..={maximum}")))
        })
        .transpose()?;
    let query = arkret_wire::cursor::PageQuery {
        cursor: request.query::<String>("cursor"),
        limit,
    };
    query
        .validate(maximum)
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    Ok(query)
}

#[allow(
    clippy::too_many_arguments,
    reason = "One list definition binds its complete query, original credential, frozen producer and typed page envelope."
)]
pub(super) async fn page<T, P, F, Fut>(
    state: &AppState,
    request: &Request,
    session: &SessionIdentityState,
    account: &AccountId,
    operation: &'static str,
    filter: &impl Serialize,
    default: u32,
    maximum: u32,
    allowed_filters: &[&str],
    load: F,
    render: impl Fn(Vec<T>, Option<String>, bool) -> P,
) -> Result<P, AppError>
where
    T: Clone + Serialize + DeserializeOwned,
    P: Serialize,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, AppError>>,
{
    let query = query(request, maximum, allowed_filters)?;
    let limit = query.limit.unwrap_or(default);
    let query_digest = arkret_server::cursor_filter_digest(&(
        operation,
        filter,
        limit,
        session.agent_session().map(|_| session.token_hash.as_str()),
    ))
    .map_err(collection_cursor::cursor_error)?;
    let context = CursorBindingContext::new(
        arkret_canonical::canonical_json_string(account)
            .map_err(|error| AppError::internal(error.to_string()))?,
        session.human_device_id().cloned(),
        account.station_id.clone(),
        query_digest,
    );
    let token = query.cursor;
    if let Some(token) = &token {
        let cursor =
            CursorAuthority::decode_stream(token).map_err(collection_cursor::cursor_error)?;
        if state
            .sync()
            .cursor(&cursor.h)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .is_none()
        {
            return Err(crate::app_error!(
                CursorExpired,
                "the frozen list cut is unavailable; restart from the first page"
            ));
        }
    }
    let prior =
        collection_cursor::resolve::<FrozenRows<T>>(state, token.as_deref(), &context).await?;
    let (snapshot, expiry) = match prior {
        Some((snapshot, expiry)) => (snapshot, expiry),
        None => (
            FrozenRows {
                rows: load().await?,
                offset: 0,
            },
            std::cmp::min(
                chrono::Utc::now().timestamp_millis() + 3_600_000,
                session.expires_at.timestamp_millis(),
            ),
        ),
    };
    if snapshot.offset > snapshot.rows.len() {
        return Err(crate::app_error!(
            CursorIntegrityInvalid,
            "invalid frozen list position"
        ));
    }
    let mut count = (snapshot.rows.len() - snapshot.offset).min(limit as usize);
    loop {
        let next = snapshot.offset + count;
        let more = next < snapshot.rows.len();
        let staged = if more {
            Some(collection_cursor::stage(
                context.clone(),
                FrozenRows {
                    rows: snapshot.rows.iter().collect::<Vec<_>>(),
                    offset: next,
                },
                Some(expiry),
                Some(session.token_hash.clone()),
            )?)
        } else {
            None
        };
        let page = render(
            snapshot.rows[snapshot.offset..next].to_vec(),
            staged.as_ref().map(|(token, _)| token.clone()),
            more,
        );
        let bytes = arkret_canonical::canonical_json_bytes(&page)
            .map_err(|error| AppError::internal(error.to_string()))?;
        if bytes.len() <= arkret_wire::cursor::MAX_SELF_READ_PAGE_BYTES {
            if let Some((token, stored)) = staged {
                collection_cursor::persist(state, &token, &stored).await?;
            }
            super::identity::auth::revalidate_current_read_session(
                state,
                session,
                coland_http::util::dpop_token(request),
            )
            .await
            .map_err(|(_, code, detail)| AppError::internal(detail).with_wire_code(code))?;
            return Ok(page);
        }
        if count <= 1 {
            return Err(crate::app_error!(
                PayloadTooLarge,
                "one list item exceeds the complete canonical page budget"
            ));
        }
        count /= 2;
    }
}

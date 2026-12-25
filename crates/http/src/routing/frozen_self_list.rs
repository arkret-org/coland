//! Typed list values frozen once in the durable opaque cursor's private state.
use arkret_server::CursorBindingContext;
use arkret_wire::AccountId;
use coland_services::identity::SessionIdentityState;
use salvo::Request;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::collection_cursor;
use crate::error::AppError;
use crate::state::AppState;

#[derive(Serialize, Deserialize)]
struct Position {
    snapshot_id: String,
    total: usize,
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
    T: Clone + Serialize + DeserializeOwned + Send,
    P: Serialize,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, AppError>>,
{
    filtered_page(
        state,
        request,
        session,
        account,
        operation,
        filter,
        default,
        maximum,
        allowed_filters,
        load,
        |rows| async move { Ok(rows.into_iter().map(Some).collect()) },
        render,
    )
    .await
    .map(|(page, _)| page)
}

#[allow(
    clippy::too_many_arguments,
    reason = "One list definition binds its complete query, original credential, frozen producer and typed page envelope."
)]
pub(super) async fn filtered_page<T, P, F, Fut, Check>(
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
    recheck: impl Fn(Vec<T>) -> Check,
    render: impl Fn(Vec<T>, Option<String>, bool) -> P,
) -> Result<(P, Vec<T>), AppError>
where
    T: Clone + Serialize + DeserializeOwned,
    P: Serialize,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, AppError>>,
    Check: std::future::Future<Output = Result<Vec<Option<T>>, AppError>> + Send,
{
    let query = query(request, maximum, allowed_filters)?;
    let limit = query.limit.unwrap_or(default);
    let binding = match &session.session_grant {
        Some(grant) => arkret_canonical::canonical_json_string(&(
            &grant.issuer_id,
            &grant.session_chain_handle,
            &grant.audience_id,
            &grant.holder_binding,
        ))
        .map_err(|e| AppError::internal(e.to_string()))?,
        None => session.token_hash.clone(),
    };
    let query_digest =
        arkret_server::cursor_filter_digest(&(operation, filter, limit, binding.as_str()))
            .map_err(collection_cursor::cursor_error)?;
    let context = CursorBindingContext::new(
        arkret_canonical::canonical_json_string(account)
            .map_err(|error| AppError::internal(error.to_string()))?,
        session.human_device_id().cloned(),
        account.station_id.clone(),
        query_digest,
    );
    let prior =
        collection_cursor::resolve::<Position>(state, query.cursor.as_deref(), &context).await?;
    let (position, expiry, rows, initial) = match prior {
        Some((position, expiry)) => {
            if position.offset >= position.total || position.total > i64::MAX as usize {
                return Err(crate::app_error!(
                    StreamResyncRequired,
                    "invalid frozen list position"
                ));
            }
            let mut visible = Vec::new();
            let mut start = position.offset;
            // One visible lookahead distinguishes exhaustion from a hidden tail.
            while start < position.total && visible.len() <= limit as usize {
                let wanted = limit as usize + 1 - visible.len();
                let end = start.saturating_add(wanted).min(position.total);
                let values = state
                    .sync()
                    .frozen_rows(&position.snapshot_id, expiry, start as i64..end as i64)
                    .await
                    .map_err(|e| AppError::internal(e.to_string()))?;
                if values.len() != end - start {
                    return Err(crate::app_error!(
                        StreamResyncRequired,
                        "the frozen list cut is unavailable; restart from the first page"
                    ));
                }
                let batch = values
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect::<Result<Vec<T>, _>>()
                    .map_err(|_| {
                        crate::app_error!(StreamResyncRequired, "invalid frozen list item")
                    })?;
                let checked = recheck(batch).await?;
                if checked.len() != end - start {
                    return Err(AppError::internal("invalid disclosure result length"));
                }
                append_visible(&mut visible, start, checked, limit as usize);
                start = end;
            }
            (position, expiry, visible, None)
        }
        None => {
            let rows = load().await?;
            let expiry = (arkret_canonical::Timestamp::now().as_millisecond() + 3_600_000)
                .min(session.expires_at.as_millisecond());
            (
                Position {
                    snapshot_id: uuid::Uuid::new_v4().to_string(),
                    offset: 0,
                    total: rows.len(),
                },
                expiry,
                rows.iter()
                    .take(limit as usize + 1)
                    .cloned()
                    .enumerate()
                    .collect(),
                Some(rows),
            )
        }
    };
    let (page, (staged, selected)) = fit_page(&rows, limit as usize, |items| {
        let more = items.len() < rows.len();
        let next = items.last().map_or(position.offset, |(index, _)| index + 1);
        let selected = items.len();
        let items = items.into_iter().map(|(_, row)| row).collect();
        let staged = if more {
            Some(collection_cursor::stage(
                context.clone(),
                Position {
                    snapshot_id: position.snapshot_id.clone(),
                    total: position.total,
                    offset: next,
                },
                Some(expiry),
                Some(session.token_hash.clone()),
            )?)
        } else {
            None
        };
        let page = render(items, staged.as_ref().map(|(token, _)| token.clone()), more);
        Ok((page, (staged, selected)))
    })?;
    if let Some((token, stored)) = staged {
        if let Some(rows) = initial {
            collection_cursor::check_staged(state, &token, &stored).await?;
            let payload =
                serde_json::to_value(rows).map_err(|e| AppError::internal(e.to_string()))?;
            state
                .sync()
                .save_frozen_list(&stored, &position.snapshot_id, &payload)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
        } else {
            collection_cursor::persist(state, &token, &stored).await?;
        }
    }
    super::identity::auth::revalidate_current_read_session(
        state,
        session,
        coland_http::util::dpop_token(request),
    )
    .await
    .map_err(|(_, code, detail)| AppError::internal(detail).with_wire_code(code))?;
    Ok((
        page,
        rows.into_iter()
            .take(selected)
            .map(|(_, row)| row)
            .collect(),
    ))
}

fn append_visible<T>(
    visible: &mut Vec<(usize, T)>,
    start: usize,
    batch: Vec<Option<T>>,
    limit: usize,
) {
    let remaining = (limit + 1).saturating_sub(visible.len());
    visible.extend(
        batch
            .into_iter()
            .enumerate()
            .filter_map(|(index, row)| row.map(|value| (start + index, value)))
            .take(remaining),
    );
}

fn fit_page<T: Clone, P: Serialize, S>(
    rows: &[T],
    limit: usize,
    render: impl Fn(Vec<T>) -> Result<(P, S), AppError>,
) -> Result<(P, S), AppError> {
    let mut count = rows.len().min(limit);
    let mut upper = count;
    let mut best = None;
    loop {
        let (page, staged) = render(rows[..count].to_vec())?;
        let bytes = arkret_canonical::canonical_json_bytes(&page)
            .map_err(|error| AppError::internal(error.to_string()))?;
        if bytes.len() <= arkret_wire::cursor::MAX_SELF_READ_PAGE_BYTES {
            if count == upper {
                return Ok((page, staged));
            }
            best = Some((count, page, staged));
        } else if count <= 1 {
            return Err(crate::app_error!(
                PayloadTooLarge,
                "one list item exceeds the complete canonical page budget"
            ));
        } else {
            upper = count - 1;
        }
        let lower = best.as_ref().map_or(0, |(n, ..)| *n);
        if lower == upper {
            return best
                .map(|(_, page, staged)| (page, staged))
                .ok_or_else(|| AppError::internal("missing fitted page"));
        }
        count = lower + (upper - lower).div_ceil(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_self_list_skips_hidden_windows_and_keeps_original_offsets() {
        let mut visible = Vec::new();
        append_visible(&mut visible, 1, vec![None], 1);
        assert!(visible.is_empty());
        append_visible(&mut visible, 2, vec![Some("b"), None, Some("d")], 1);
        assert_eq!(visible, vec![(2, "b"), (4, "d")]);
        let mut end = Vec::<(usize, &str)>::new();
        append_visible(&mut end, 3, vec![None, None], 1);
        assert!(end.is_empty());
    }

    #[test]
    fn frozen_self_list_counts_complete_envelope_before_persisting() {
        let limit = arkret_wire::cursor::MAX_SELF_READ_PAGE_BYTES;
        let rows = vec!["x".repeat(limit / 2); 2];
        let render = |items: Vec<String>| {
            let offset = items.len();
            Ok((serde_json::json!({"items":items,"cursor":"token"}), offset))
        };
        assert_eq!(fit_page(&rows, 2, render).unwrap().1, 1);
        let rows = vec!["x".repeat(limit / 4); 4];
        assert_eq!(fit_page(&rows, 4, render).unwrap().1, 3);
        assert!(fit_page(&["y".repeat(limit)], 1, render).is_err());
        assert_eq!(fit_page(&[], 2, render).unwrap().1, 0);
    }
}

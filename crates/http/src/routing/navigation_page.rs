//! Keyset pages over the currently authorized navigation projection.

use arkret_server::CursorBindingContext;
use arkret_wire::{ActorId, Cursor};
use coland_services::identity::SessionIdentityState;

use super::collection_cursor;
use crate::error::AppError;
use crate::state::AppState;

const MAX_LIMIT: usize = 500;

pub(crate) struct NavigationPage {
    context: CursorBindingContext,
    after: Vec<String>,
    expires_at_ms: Option<i64>,
    limit: usize,
}

impl NavigationPage {
    pub(crate) async fn resolve(
        state: &AppState,
        session: &SessionIdentityState,
        actor: &ActorId,
        filter: &serde_json::Value,
        token: Option<&str>,
        limit: Option<u16>,
    ) -> Result<Self, AppError> {
        let limit = limit.map(usize::from).unwrap_or(MAX_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(crate::app_error!(
                InvalidRequest,
                "limit must be an integer in 1..=500"
            ));
        }
        let account = if let Some(agent) = session.agent_session() {
            &agent.metadata.account_id
        } else {
            actor.as_account_id().ok_or_else(|| {
                AppError::capability_denied("navigation requires an Account or Agent session")
            })?
        };
        let subject = arkret_canonical::canonical_json_bytes(account).map_err(internal)?;
        let holder = session.agent_session().map(|agent| {
            serde_json::json!({
                "key": agent.metadata.holder_binding,
                "scope": agent.metadata.scope_details,
            })
        });
        let selector = serde_json::json!({"filter": filter, "actor": actor, "holder": holder});
        let context = CursorBindingContext::new(
            String::from_utf8(subject).map_err(internal)?,
            session.human_device_id().cloned(),
            state.service_core_id(),
            arkret_server::cursor_filter_digest(&selector)
                .map_err(collection_cursor::cursor_error)?,
        );
        let previous = collection_cursor::resolve(state, token, &context).await?;
        let (after, expires_at_ms) = previous.map_or_else(
            || (Vec::new(), None),
            |(position, expiry)| (position, Some(expiry)),
        );
        Ok(Self {
            context,
            after,
            expires_at_ms,
            limit,
        })
    }

    pub(crate) async fn select<Row>(
        self,
        state: &AppState,
        session: &SessionIdentityState,
        rows: Vec<Row>,
        key: impl Fn(&Row) -> Vec<String>,
    ) -> Result<(Vec<Row>, Option<Cursor>), AppError> {
        let mut indexed: Vec<_> = rows.into_iter().map(|row| (key(&row), row)).collect();
        indexed.sort_by(|a, b| a.0.cmp(&b.0));
        let after = indexed.partition_point(|(key, _)| key <= &self.after);
        let mut page = indexed.into_iter().skip(after).peekable();
        let selected: Vec<_> = page.by_ref().take(self.limit).collect();
        let cursor = if page.peek().is_some() {
            let position = &selected.last().expect("positive page limit").0;
            let token = collection_cursor::issue(
                state,
                self.context,
                position,
                self.expires_at_ms,
                Some(session.token_hash.clone()),
            )
            .await?;
            Some(Cursor::new(token).map_err(internal)?)
        } else {
            None
        };
        Ok((selected.into_iter().map(|(_, row)| row).collect(), cursor))
    }
}

fn internal(error: impl std::fmt::Display) -> AppError {
    tracing::warn!(reason = %error, "navigation page could not be assembled");
    AppError::internal("navigation page is unavailable")
}

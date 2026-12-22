//! Live Account-scoped inventory. A page is an observation, never a reservation.
use super::*;
use crate::routing::collection_cursor;
use arkret_models_kernel::governance::invite_addressing::InviteLocatorListResponseBody;

const OPERATION: &str = "ak.self.invite_locator.read.list.v1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    expires_at: canonical::Timestamp,
    locator_id: InviteLocatorId,
}

fn parse_query(query: &str) -> Result<(Option<String>, u16), AppError> {
    let mut cursor = None;
    let mut limit = None;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match name.as_ref() {
            "limit" if limit.is_none() => {
                let parsed = value
                    .parse::<u16>()
                    .ok()
                    .filter(|n| (1..=64).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| AppError::param_invalid("limit must be in 1..=64"))?;
                limit = Some(parsed);
            }
            "cursor" if cursor.is_none() => {
                arkret_wire::cursor::validate_stream_cursor(&value, "cursor")
                    .map_err(|_| crate::app_error!(CursorInvalid, "invalid locator list cursor"))?;
                cursor = Some(value.into_owned());
            }
            _ => {
                return Err(AppError::param_invalid(
                    "unknown or repeated locator query parameter",
                ));
            }
        }
    }
    Ok((cursor, limit.unwrap_or(32)))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.invite_locator.read.list",
        summary = "List manageable invite locators",
        tags("invites")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.invite_locator.read.list.v1"))]
pub(super) async fn list_invite_locators(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<InviteLocatorListResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let device = session
        .human_device_id()
        .ok_or_else(|| AppError::capability_denied("invite locators require the owner's Device"))?;
    let owner = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let (cursor, limit) = parse_query(req.uri().query().unwrap_or_default())?;
    let grant = session.session_grant.as_ref().ok_or_else(|| {
        AppError::unauthenticated("invite locator list requires a DPoP SessionGrant")
    })?;
    let binding = (
        &grant.issuer_id,
        &grant.session_id,
        &grant.audience_id,
        &grant.holder_binding,
    );
    let filter = arkret_server::cursor_filter_digest(&(OPERATION, binding))
        .map_err(collection_cursor::cursor_error)?;
    let context = arkret_server::CursorBindingContext::for_account(&owner, device.clone(), filter)
        .map_err(collection_cursor::cursor_error)?;
    let prior = collection_cursor::resolve::<Position>(state, cursor.as_deref(), &context).await?;
    let after = prior
        .as_ref()
        .map(|(p, _)| (p.expires_at, p.locator_id.as_str()));
    let mut locators = state
        .invite_requests()
        .manageable_locators(&owner, after, limit)
        .await
        .map_err(|e| match e {
            coland_storage::PersistenceError::Conflict(_) => {
                crate::state::actor_private_refusal(e.into())
            }
            _ => AppError::internal("private locator list unavailable"),
        })?;
    let has_more = locators.len() > usize::from(limit);
    locators.truncate(usize::from(limit));
    let next_cursor = if let Some(last) = locators.last().filter(|_| has_more) {
        let position = Position {
            expires_at: last.expires_at,
            locator_id: last.locator_id.clone(),
        };
        let token = collection_cursor::issue(
            state,
            context,
            position,
            prior.map(|(_, expiry)| expiry),
            Some(session.token_hash.clone()),
        )
        .await?;
        Some(arkret_wire::Cursor::new(token).map_err(|e| AppError::internal(e.to_string()))?)
    } else {
        None
    };
    let response = InviteLocatorListResponseBody {
        locators,
        next_cursor,
        has_more,
    };
    response
        .validate_minimal()
        .map_err(|_| AppError::internal("invalid private locator metadata"))?;
    set_invite_locator_secret_response_headers(res);
    json_ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_accepts_only_one_cursor_and_one_bounded_limit() {
        assert_eq!(parse_query("").unwrap(), (None, 32));
        assert_eq!(
            parse_query("limit=64&cursor=ak%3Acursor%3AQQ").unwrap(),
            (Some("ak:cursor:QQ".into()), 64)
        );
        for query in [
            "limit=0",
            "limit=65",
            "limit=-1",
            "limit=",
            "limit=%2B1",
            "limit=1&limit=2",
            "cursor=",
            "cursor=no",
            "cursor=ak:cursor:QQ&cursor=ak:cursor:Qg",
            "account_id=foreign",
            "principal_id=p",
            "station_id=s",
            "token=secret",
        ] {
            assert!(parse_query(query).is_err(), "{query}");
        }
    }
}

use salvo::extract::JsonBody;

use super::*;
use crate::routing::collection_cursor;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryPosition {
    snapshot_digest: String,
    offset: usize,
}

fn page_start(
    position: Option<&DirectoryPosition>,
    digest: &str,
    total: usize,
) -> Result<usize, AppError> {
    let Some(position) = position else {
        return Ok(0);
    };
    if position.snapshot_digest != digest {
        return Err(crate::app_error!(
            StreamResyncRequired,
            "directory snapshot has expired"
        ));
    }
    if position.offset == 0 || position.offset >= total {
        return Err(crate::app_error!(
            StreamResyncRequired,
            "invalid directory position"
        ));
    }
    Ok(position.offset)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.find.directory.realm.read.search", tags("spaces"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.find.directory.realm.read.search.v1"))]
pub(super) async fn search_realms(
    body: JsonBody<DirectorySearchRealmsRequestBody>,
    req: &mut Request,
    depot: &mut Depot,
) -> JsonResult<DirectoryRealmSearchResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let caller = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let body = body.into_inner();
    body.validate()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let requested_limit = usize::from(body.limit.unwrap_or(20));
    let filter = arkret_server::cursor_filter_digest(&(
        arkret_wire::ServiceOperationId::FIND_DIRECTORY_REALM_READ_SEARCH_V1,
        &body.query,
    ))
    .map_err(collection_cursor::cursor_error)?;
    let context = arkret_server::CursorBindingContext::new(
        caller.source_service_id.as_str(),
        None,
        state.service_core_id(),
        filter,
    );
    let prior =
        collection_cursor::resolve::<DirectoryPosition>(state, body.cursor.as_deref(), &context)
            .await?;
    let query = body.query.to_lowercase();
    let now = arkret_canonical::Timestamp::now();
    let mut results = {
        let realms = state.realm_directory().snapshot();
        realms
            .entries_iter()
            .filter_map(|(_, entry)| public_directory_entry(entry, now))
            .filter(|entry| {
                entry
                    .public_metadata
                    .display_name
                    .to_lowercase()
                    .contains(&query)
                    || entry
                        .public_metadata
                        .summary
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&query)
            })
            .collect::<Vec<_>>()
    };
    results.sort_by(|left, right| {
        left.public_metadata
            .display_name
            .cmp(&right.public_metadata.display_name)
            .then_with(|| left.realm_id.cmp(&right.realm_id))
    });
    // Recheck visibility and TTL on each call. Never splice a new index cut into
    // a prior result set, even when the changed entries precede the page.
    let snapshot_digest = arkret_canonical::canonical_sha256(&results)
        .map_err(|error| AppError::internal(error.to_string()))?;
    let start = page_start(
        prior.as_ref().map(|(p, _)| p),
        &snapshot_digest,
        results.len(),
    )?;
    let end = start.saturating_add(requested_limit).min(results.len());
    let next_cursor = if end < results.len() {
        Some(
            collection_cursor::issue(
                state,
                context,
                DirectoryPosition {
                    snapshot_digest,
                    offset: end,
                },
                prior.map(|(_, expiry)| expiry),
                None,
            )
            .await?,
        )
    } else {
        None
    };
    let outcome = DirectoryRealmSearchResponseBody {
        realms: results.drain(start..end).collect(),
        has_more: next_cursor.is_some(),
        next_cursor,
    };
    outcome
        .validate()
        .map_err(|error| AppError::internal(error.to_string()))?;
    json_ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.find.directory.realm.read.resolve", tags("spaces"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.find.directory.realm.read.resolve.v1"))]
pub(super) async fn resolve_realm(
    body: JsonBody<DirectoryResolveRealmRequestBody>,
    req: &mut Request,
    depot: &mut Depot,
) -> JsonResult<PublicRealmDirectoryEntry> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let body = body.into_inner();
    let entry = {
        let realms = state.realm_directory().snapshot();
        realms.get(&body.realm_id).cloned()
    };
    let resolved = entry
        .as_ref()
        .and_then(|entry| public_directory_entry(entry, arkret_canonical::Timestamp::now()))
        .ok_or_else(|| AppError::not_found("not found"))?;
    json_ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_resume_requires_identical_public_snapshot_and_nonterminal_position() {
        assert_eq!(page_start(None, "empty", 0).unwrap(), 0);
        let mut position = DirectoryPosition {
            snapshot_digest: "original".into(),
            offset: 2,
        };
        assert_eq!(page_start(Some(&position), "original", 3).unwrap(), 2);
        assert!(page_start(Some(&position), "changed", 3).is_err());
        assert!(page_start(Some(&position), "original", 2).is_err());
        position.offset = 0;
        assert!(page_start(Some(&position), "original", 3).is_err());
    }
}

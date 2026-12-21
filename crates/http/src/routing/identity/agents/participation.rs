use super::*;

pub(super) fn participation_scope_kind(scope: &ParticipationScope) -> &'static str {
    match scope {
        ParticipationScope::Realm { .. } => "realm",
        ParticipationScope::Strand { .. } => "strand",
    }
}

pub(super) fn participation_from_value(row: &Value) -> ParticipationBits {
    crate::routing::agent_participation::participation_from_value(row)
}

pub(super) fn agent_participation_failed_precondition(reason: &'static str) -> AppError {
    crate::app_error!(FailedPrecondition, reason).with_rejection_code(reason)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.agent.participation.resource.get",
        summary = "Get an agent's participation policy",
        tags("agent_participation")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.agent.participation.resource.get.v1"))]
pub(super) async fn get_agent_participation(
    aa: AuthArgs,
    agent_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentParticipationResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let agent_id = agent_id.into_inner();
    let record = require_agent_controller(state, &session, &agent_id).await?;
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &record,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    use crate::routing::collection_cursor;
    let account = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let device = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Agent participation requires a controller Device")
    })?;
    let limit = req.query::<String>("limit").map_or(Ok(256), |v| {
        v.parse::<usize>()
            .ok()
            .filter(|v| (1..=256).contains(v))
            .ok_or_else(|| AppError::param_invalid("limit must be between 1 and 256"))
    })?;
    let filter = arkret_server::cursor_filter_digest(&(
        "ak.self.agent.participation.resource.get.v1",
        &agent_id,
    ))
    .map_err(collection_cursor::cursor_error)?;
    let context =
        arkret_server::CursorBindingContext::for_account(&account, device.clone(), filter)
            .map_err(collection_cursor::cursor_error)?;
    let prior = collection_cursor::position::<(String, String)>(state, req, &context).await?;
    let mut page = load_agent_participation_outcome(state, &agent_id).await?;
    if let Some((after, _)) = &prior {
        page.participation_entries
            .retain(|e| participation_order(e) > *after);
    }
    if page.participation_entries.len() > limit {
        page.participation_entries.truncate(limit);
        page.has_more = true;
        page.next_cursor = Some(
            collection_cursor::issue(
                state,
                context,
                participation_order(&page.participation_entries[limit - 1]),
                prior.map(|(_, expiry)| expiry),
                Some(session.token_hash.clone()),
            )
            .await?,
        );
    }
    json_ok(page)
}

fn participation_order(entry: &AgentParticipationView) -> (String, String) {
    let strand = match &entry.target_scope {
        ParticipationScope::Realm { .. } => String::new(),
        ParticipationScope::Strand { strand_id, .. } => strand_id.to_string(),
    };
    (entry.target_scope.realm_id().to_string(), strand)
}

pub(crate) async fn load_agent_participation_outcome(
    state: &AppState,
    agent_id: &str,
) -> Result<AgentParticipationResponseBody, AppError> {
    let agent_id = arkret_wire::DidCoreId::new(agent_id.to_owned()).map_err(|error| {
        AppError::internal(format!("Agent participation identity is invalid: {error}"))
    })?;
    let selections = state
        .agent_participations()
        .selections(agent_id.as_str())
        .await
        .map_err(|err| AppError::internal(format!("participation read failed: {err}")))?;
    let mut entries = Vec::with_capacity(selections.len());
    for row in &selections {
        let scope_value = row.get("scope").ok_or_else(|| {
            agent_participation_failed_precondition(
                arkret_wire::ReasonCode::AGENT_PARTICIPATION_CEILING_UNRESOLVED,
            )
        })?;
        let scope =
            serde_json::from_value::<ParticipationScope>(scope_value.clone()).map_err(|_| {
                agent_participation_failed_precondition(
                    arkret_wire::ReasonCode::AGENT_PARTICIPATION_CEILING_UNRESOLVED,
                )
            })?;
        let selection = participation_from_value(row);
        let version = row.get("version").and_then(Value::as_u64).unwrap_or(0);
        if version == 0
            || version > (i64::MAX as u64)
            || row.get("agent_id").and_then(Value::as_str) != Some(agent_id.as_str())
            || row.get("scope_key").and_then(Value::as_str) != Some(scope.scope_key().as_str())
            || row.get("realm_id").and_then(Value::as_str) != Some(scope.realm_id().as_str())
            || row.get("scope_kind").and_then(Value::as_str)
                != Some(participation_scope_kind(&scope))
            || [
                "message_creation_allowed",
                "reaction_addition_allowed",
                "reaction_removal_allowed",
                "third_party_mention_delivery_allowed",
                "acting_on_behalf_allowed",
            ]
            .iter()
            .any(|key| row.get(*key).and_then(Value::as_bool).is_none())
        {
            return Err(agent_participation_failed_precondition(
                arkret_wire::ReasonCode::AGENT_PARTICIPATION_CEILING_UNRESOLVED,
            ));
        }
        entries.push(AgentParticipationView {
            target_scope: scope,
            selection,
            version,
            next_replace_input: (version <= arkret_models_kernel::governance::agent_participation::MAX_PARTICIPATION_REPLACE_EXPECTED_VERSION).then_some(ParticipationNextReplaceInput {
                expected_version: version,
            }),
        });
    }
    entries.sort_by_cached_key(participation_order);
    Ok(AgentParticipationResponseBody {
        has_more: false,
        next_cursor: None,
        agent_id,
        participation_entries: entries,
    })
}

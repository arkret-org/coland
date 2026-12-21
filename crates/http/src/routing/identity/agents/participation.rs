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
    let limit = participation_limit(req)?;
    let account = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let device = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Agent participation requires a controller Device")
    })?;
    let filter = arkret_server::cursor_filter_digest(&(
        arkret_wire::ServiceOperationId::SELF_AGENT_PARTICIPATION_RESOURCE_GET_V1,
        agent_id.as_str(),
    ))
    .map_err(collection_cursor::cursor_error)?;
    let context =
        arkret_server::CursorBindingContext::for_account(&account, device.clone(), filter)
            .map_err(collection_cursor::cursor_error)?;
    let prior = collection_cursor::position::<ParticipationScope>(state, req, &context).await?;
    let mut outcome = load_agent_participation_outcome(state, &agent_id).await?;
    if let Some(last) = page_entries(
        &mut outcome.participation_entries,
        prior.as_ref().map(|(position, _)| position),
        limit,
    ) {
        outcome.next_cursor = Some(
            collection_cursor::issue(
                state,
                context,
                last,
                prior.map(|(_, expiry)| expiry),
                Some(session.token_hash.clone()),
            )
            .await?,
        );
        outcome.has_more = true;
    }
    json_ok(outcome)
}

fn participation_limit(req: &Request) -> Result<usize, AppError> {
    for key in req.queries().keys() {
        if (key != "cursor" && key != "limit")
            || req
                .queries()
                .get_vec(key)
                .is_some_and(|values| values.len() != 1)
        {
            return Err(AppError::param_invalid(
                "invalid participation pagination parameters",
            ));
        }
    }
    req.query::<String>("limit").map_or(Ok(256), |value| {
        value
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=256).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| AppError::param_invalid("limit must be between 1 and 256"))
    })
}

fn order(scope: &ParticipationScope) -> (&str, &str) {
    match scope {
        ParticipationScope::Realm { realm_id } => (realm_id.as_str(), ""),
        ParticipationScope::Strand {
            realm_id,
            strand_id,
        } => (realm_id.as_str(), strand_id.as_str()),
    }
}

fn page_entries(
    entries: &mut Vec<AgentParticipationView>,
    after: Option<&ParticipationScope>,
    limit: usize,
) -> Option<ParticipationScope> {
    if let Some(after) = after {
        let start = entries.partition_point(|e| order(&e.target_scope) <= order(after));
        entries.drain(..start);
    }
    if entries.len() <= limit {
        return None;
    }
    entries.truncate(limit);
    entries.last().map(|e| e.target_scope.clone())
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
    order_entries(&mut entries)?;
    Ok(AgentParticipationResponseBody {
        has_more: false,
        next_cursor: None,
        agent_id,
        participation_entries: entries,
    })
}

fn order_entries(entries: &mut [AgentParticipationView]) -> Result<(), AppError> {
    entries.sort_unstable_by(|a, b| order(&a.target_scope).cmp(&order(&b.target_scope)));
    if entries
        .windows(2)
        .any(|pair| pair[0].target_scope == pair[1].target_scope)
    {
        return Err(agent_participation_failed_precondition(
            arkret_wire::ReasonCode::AGENT_PARTICIPATION_CEILING_UNRESOLVED,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn participation_query_is_closed_and_bounded() {
        let read = |query: &str| {
            let mut request = Request::new();
            *request.uri_mut() = format!("/participation?{query}").parse().unwrap();
            participation_limit(&request)
        };
        assert_eq!(read("").unwrap(), 256);
        assert_eq!(read("limit=1").unwrap(), 1);
        assert_eq!(read("limit=256").unwrap(), 256);
        for query in [
            "limit=0",
            "limit=257",
            "limit=",
            "limit=1&limit=2",
            "cursor=x&cursor=y",
            "agent_id=x",
        ] {
            assert!(read(query).is_err(), "{query}");
        }
    }

    #[test]
    fn participation_pages_use_exclusive_realm_then_strand_order() {
        let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
        let realm = |n| ParticipationScope::Realm {
            realm_id: RealmId::from_event_id(&id(n)),
        };
        let strand = |n| ParticipationScope::Strand {
            realm_id: RealmId::from_event_id(&id(1)),
            strand_id: arkret_wire::StrandId::from_event_id(&id(n)),
        };
        let entry = |target_scope| AgentParticipationView {
            target_scope,
            selection: ParticipationBits::NONE,
            version: 1,
            next_replace_input: Some(ParticipationNextReplaceInput {
                expected_version: 1,
            }),
        };
        let mut all = vec![
            entry(strand(2)),
            entry(realm(2)),
            entry(strand(1)),
            entry(realm(1)),
        ];
        order_entries(&mut all).unwrap();
        let mut page = all.clone();
        let last = page_entries(&mut page, None, 2).unwrap();
        assert_eq!(page[0].target_scope, realm(1));
        assert_eq!(last, strand(1));
        assert_eq!(page.len(), 2);
        assert!(page_entries(&mut all, Some(&last), 2).is_none());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].target_scope, strand(2));
        assert_eq!(all[1].target_scope, realm(2));
        assert!(page_entries(&mut all, Some(&realm(2)), 2).is_none());
        assert!(all.is_empty());
        assert!(order_entries(&mut [entry(realm(1)), entry(realm(1))]).is_err());
    }
}

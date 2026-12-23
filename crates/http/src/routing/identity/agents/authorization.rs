use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;

use super::*;

pub(crate) async fn accepted_active_agent_key_authorizations(
    state: &AppState,
    agent: &AgentPrincipalRecord,
) -> Result<BTreeSet<(String, String)>, AppError> {
    let (keys, _, lifecycle) = accepted_agent_key_authorization_snapshot(state, agent).await?;
    validate_accepted_agent_action_lifecycle(agent.state, lifecycle)?;
    Ok(keys)
}

pub(super) fn validate_accepted_agent_action_lifecycle(
    local_intent: AgentLifecycleState,
    accepted: Option<AgentLifecycleState>,
) -> Result<(), AppError> {
    if local_intent != AgentLifecycleState::Active || accepted != Some(AgentLifecycleState::Active)
    {
        return Err(agent_failed_precondition(
            "Agent runtime action requires active accepted lifecycle",
        ));
    }
    Ok(())
}

/// Read accepted Agent status and all key dots from one durable Realm cut.
pub(super) async fn accepted_agent_key_authorization_snapshot(
    state: &AppState,
    agent: &AgentPrincipalRecord,
) -> Result<
    (
        BTreeSet<(String, String)>,
        Vec<arkret_wire::CommitStreamHead>,
        Option<AgentLifecycleState>,
    ),
    AppError,
> {
    let realm = arkret_wire::RealmId::new(agent.principal_control_realm_id.clone())
        .map_err(|error| AppError::internal(error.to_string()))?;
    let material = state
        .authority_commits()
        .realm_state_snapshot_material(&realm)
        .await
        .map_err(|error| {
            AppError::internal(format!("Agent current snapshot unavailable: {error}"))
        })?
        .ok_or_else(|| {
            agent_failed_precondition("Agent control Realm has no committed snapshot")
        })?;
    let (lifecycle, keys) = accepted_agent_keys(&material.current_state_entries, &agent.id)?;
    let active = keys
        .into_iter()
        .map(|key| (key.payload.key_id.to_string(), key.event_id.to_string()))
        .collect();
    Ok((active, material.visible_stream_heads, lifecycle))
}

pub(crate) struct ActiveAgentKey {
    pub(crate) payload: AgentKeyAuthorizePayload,
    pub(crate) event_id: EventId,
    pub(crate) revision: arkret_wire::CurrentRevision,
    pub(crate) raw_key: [u8; 32],
}

pub(crate) fn accepted_agent_keys(
    entries: &[arkret_wire::CurrentState],
    subject: &str,
) -> Result<(Option<AgentLifecycleState>, Vec<ActiveAgentKey>), AppError> {
    let now = arkret_canonical::Timestamp::now();
    let mut lifecycle = None;
    let mut active = Vec::new();
    for entry in entries {
        let arkret_wire::CurrentState::Value {
            selector,
            value,
            revision,
        } = entry;
        match selector {
            arkret_wire::CurrentSelector::AgentStatus { agent_id }
                if agent_id.as_str() == subject =>
            {
                if lifecycle.is_some() {
                    return Err(agent_failed_precondition(
                        "duplicate Agent status in accepted cut",
                    ));
                }
                lifecycle = Some(
                    serde_json::from_value::<AgentLifecycleState>(value.clone()).map_err(
                        |error| {
                            AppError::internal(format!("accepted Agent status is invalid: {error}"))
                        },
                    )?,
                );
            }
            arkret_wire::CurrentSelector::AgentKey {
                agent_id,
                agent_key_id,
            } if agent_id.as_str() == subject => {
                let entries = value
                    .get("authorizations")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        agent_failed_precondition("accepted Agent key set is invalid")
                    })?;
                for entry in entries {
                    let Some(authorization) = entry.get("value") else {
                        return Err(agent_failed_precondition(
                            "accepted Agent key dot has no value",
                        ));
                    };
                    if authorization.get("revoked_by").is_some() {
                        let revoke: arkret_models_collaboration::events_payloads::agent::AgentKeyRevokePayload =
                            serde_json::from_value(authorization.clone()).map_err(|_| agent_failed_precondition("Agent revocation is invalid"))?;
                        if revoke.agent_id != *agent_id
                            || revoke.key_id.as_str() != agent_key_id.as_str()
                        {
                            return Err(agent_failed_precondition(
                                "Agent revocation and selector disagree",
                            ));
                        }
                        continue;
                    }
                    let payload: AgentKeyAuthorizePayload =
                        serde_json::from_value(authorization.clone()).map_err(|error| {
                            AppError::internal(format!(
                                "accepted Agent key authorization is invalid: {error}"
                            ))
                        })?;
                    if payload.agent_id != *agent_id
                        || payload.key_id.as_str() != agent_key_id.as_str()
                    {
                        return Err(agent_failed_precondition(
                            "accepted Agent key selector and payload disagree",
                        ));
                    }
                    let key = arkret_signatures::agent::validate_agent_runtime_public_key(
                        &payload.public_key,
                        &payload.verification_method,
                    )
                    .map_err(|error| {
                        AppError::internal(format!("accepted Agent raw key is invalid: {error}"))
                    })?;
                    if payload.expires_at.is_some_and(|expiry| expiry <= now) {
                        continue;
                    }
                    let tag = entry
                        .get("tag_id")
                        .and_then(Value::as_str)
                        .and_then(|tag| tag.strip_suffix(":1"))
                        .ok_or_else(|| {
                            agent_failed_precondition("Agent authorization add dot is invalid")
                        })?;
                    let event_id = EventId::new(tag).map_err(|error| {
                        AppError::internal(format!(
                            "Agent authorization Event id is invalid: {error}"
                        ))
                    })?;
                    active.push(ActiveAgentKey {
                        payload,
                        event_id,
                        revision: revision.clone(),
                        raw_key: key.raw_public_key,
                    });
                }
            }
            _ => {}
        }
    }
    Ok((lifecycle, active))
}

pub(super) fn agent_failed_precondition(reason: impl Into<String>) -> AppError {
    let reason = reason.into();
    crate::app_error!(FailedPrecondition, reason.clone()).with_reason_detail(reason)
}

pub(crate) async fn qualified_agent_scope_evidence(
    state: &AppState,
    guard: &coland_storage::AgentEndpointGuard,
    accepted_at: arkret_canonical::Timestamp,
) -> Result<coland_storage::VerifiedAgentScopeEvidence, AppError> {
    let record = state
        .agent_principals()
        .agent(guard.agent_id.as_str())
        .await
        .map_err(|_| AppError::internal("Agent custody lookup failed"))?
        .ok_or_else(|| AppError::capability_denied("Agent custody is unavailable"))?;
    let binding = crate::routing::identity::agent_pcr::qualified_agent_scope_binding_at(
        state,
        &record,
        &crate::routing::identity::agent_pcr::requested_scope_digest_for_record(&record)?,
        accepted_at,
    )
    .await?;
    let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        guard.agent_id.clone(),
        state.service_core_id().clone(),
    ));
    let (_, current) =
        crate::routing::identity::current_signer_evidence::current_agent_endpoint_key(
            state,
            &actor,
            &guard.verification_method,
        )
        .await
        .map_err(|_| AppError::capability_denied("Agent current scope source is unavailable"))?;
    let source = state
        .authority_commits()
        .committed_event(&guard.authorization_ref.event_id)
        .await
        .map_err(|_| AppError::internal("Agent direct scope source lookup failed"))?
        .ok_or_else(|| AppError::capability_denied("Agent direct scope source is unavailable"))?;
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &source.event,
        )
        .map_err(|_| AppError::capability_denied("Agent direct scope source is invalid"))?;
    if current != guard.authorization_ref
        || source.commit.commit_id != current.commit_id
        || source.commit.stream_position != current.stream_position
        || source.commit.stream_ref != current.stream_ref
        || source.event.actual_signer().as_account_id() != Some(&binding.controller_account)
        || key.accountable_principal_id != binding.controller_account.principal_id
        || key.agent_id != guard.agent_id
        || key.verification_method != guard.verification_method
    {
        return Err(AppError::capability_denied(
            "Agent direct scope source differs from the current key",
        ));
    }
    Ok(
        coland_storage::VerifiedAgentScopeEvidence::from_direct_authorization(
            guard.agent_id.clone(),
            source.event,
            binding,
            current,
        ),
    )
}

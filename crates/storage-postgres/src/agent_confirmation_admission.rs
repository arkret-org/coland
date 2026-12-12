//! Immutable controller confirmations, distinct from detached grant votes.
use arkret_models_collaboration::events_payloads::agent::{
    AgentActionApprovePayload, AgentActionRequestPayload,
};
use arkret_wire::{AccountId, ActorId, Event, EventKind, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Nullable, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

#[derive(QueryableByName)]
struct Confirmation {
    #[diesel(sql_type=Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type=Timestamptz)]
    committed_at: chrono::DateTime<chrono::Utc>,
    #[diesel(sql_type = Jsonb)]
    controller_actor_id: serde_json::Value,
}

#[derive(QueryableByName)]
struct RequestSource {
    #[diesel(sql_type=Text)]
    controller_account_key: String,
    #[diesel(sql_type=Jsonb)]
    request: serde_json::Value,
    #[diesel(sql_type=Text)]
    workflow_state: String,
    #[diesel(sql_type=Nullable<Jsonb>)]
    source: Option<serde_json::Value>,
}
fn invalid(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}"))
}
fn required() -> PersistenceError {
    PersistenceError::Conflict(
        "approval_required: Agent confirmation is absent or no longer authorizes this exact Event"
            .into(),
    )
}
/// The Agent PCR root belongs to the Agent, not to its human controller.
/// Reuse the canonical accepted ownership closure, including its full Account,
/// native provision witness, lifecycle, accountability and DID/PCR binding.
async fn controller(
    conn: &mut AsyncPgConnection,
    agent: &arkret_wire::DidCoreId,
    expected: &AccountId,
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<ActorId> {
    let agent_account = AccountId::new(agent.clone(), expected.station_id.clone());
    if crate::boxed_future(|| {
        crate::agent_interaction_current_states::owned_provenance_in_connection(
            conn,
            &agent_account,
            expected,
            at,
            true,
        )
    })
    .await?
    .is_none()
    {
        return Err(invalid(
            "Agent accepted current ownership source is unavailable",
        ));
    }
    Ok(ActorId::account(expected.clone()))
}

pub(crate) async fn admit_confirmation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    _prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != EventKind::AgentActionApprove {
        return Ok(());
    }
    let payload: AgentActionApprovePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let expected = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("Agent confirmation requires a full controller Account"))?;
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.producer_proof.is_none()
        || event.scope_ref
            != (arkret_wire::ScopeRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || controller(conn, &payload.agent_id, expected, commit.committed_at).await?
            != event.actor_id
    {
        return Err(invalid(
            "Agent confirmation must be signed by its current exact controller Actor",
        ));
    }
    if !payload.admits_commit_at(commit.committed_at) {
        return Err(invalid(
            "Agent confirmation covering committed_at is after expires_at",
        ));
    }
    // This registered controller proof class has no capability grant shortcut.
    // Lock and verify the same accepted ownership/member generation as mode writes.
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let agent = AccountId::new(payload.agent_id.clone(), expected.station_id.clone());
    if crate::agent_interaction_current_states::controller_in_connection(
        conn,
        &event_realm_id,
        &agent,
        commit.committed_at,
    )
    .await?
    .as_ref()
        != Some(expected)
    {
        return Err(invalid(
            "Agent confirmation requires the current controller and Agent member generation",
        ));
    }
    require_confirmation_source(conn, event, &payload, expected).await?;
    Ok(())
}

/// The signed confirmation names immutable private input, never a caller-made
/// controller row. The complete approved Event digest is checked at publication.
async fn require_confirmation_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    payload: &AgentActionApprovePayload,
    owner: &AccountId,
) -> PersistenceResult<()> {
    let agent_actor = ActorId::account(AccountId::new(
        payload.agent_id.clone(),
        owner.station_id.clone(),
    ));
    if payload.target.realm_id.as_ref()
        != Some(
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
    {
        return Err(invalid("Agent confirmation target Realm differs"));
    }
    if let Some(request_id) = payload.request_id.as_deref() {
        let source = sql_query("SELECT r.controller_account_key,r.request,r.workflow_state,e.envelope AS source FROM agent_action_requests r LEFT JOIN actor_private_events e ON e.event_id=r.accepted_event_id AND e.kind='ak.agent.action_request' WHERE r.controller_account_key=$1 AND r.agent_id=$2 AND r.request_id=$3 FOR SHARE OF r")
            .bind::<Text,_>(owner.to_string()).bind::<Text,_>(payload.agent_id.as_str()).bind::<Text,_>(request_id)
            .get_result::<RequestSource>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| invalid("Agent confirmation request source is unavailable"))?;
        let accepted: Event = serde_json::from_value(
            source
                .source
                .ok_or_else(|| invalid("Agent confirmation accepted request is unavailable"))?,
        )
        .map_err(PersistenceError::database)?;
        let request: AgentActionRequestPayload =
            serde_json::from_value(source.request.clone()).map_err(PersistenceError::database)?;
        if accepted.kind != EventKind::AgentActionRequest
            || accepted.actor_id != agent_actor
            || accepted.executed_by.is_some()
            || serde_json::json!(accepted.payload) != source.request
            || source.workflow_state != "requested"
            || request.request_id != request_id
            || request.agent_id != payload.agent_id
            || request.controller_account_id != *owner
            || request.proposed_action != payload.proposed_action
            || serde_json::json!(request.target) != serde_json::json!(payload.target)
        {
            return Err(invalid(
                "Agent confirmation differs from its immutable request",
            ));
        }
        return Ok(());
    }
    Ok(())
}

pub(crate) async fn commit_confirmation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != EventKind::AgentActionApprove {
        return Ok(());
    }
    let value = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let payload: AgentActionApprovePayload = serde_json::from_value(value.clone())
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let inserted=sql_query("INSERT INTO agent_action_approval_current_states(realm_id,approval_id,controller_actor_key,approval_nonce,approved_event_id,current_event_id,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(&payload.approval_id).bind::<Text,_>(event.actor_id.to_string())
        .bind::<Text,_>(&payload.approval_nonce).bind::<Text,_>(payload.approved_event_id.as_str()).bind::<Text,_>(event.event_id.as_str())
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(commit.stream_position as i64).bind::<Jsonb,_>(value)
        .bind::<Timestamptz,_>(commit.committed_at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(PersistenceError::Conflict(
            "approval_nonce_reused: Agent confirmation identifier or controller nonce has already been allocated".into(),
        ));
    }
    Ok(())
}

/// An accepted private action request selects its complete pre-signed Event.
/// Direct writes with no selection retain their own admission; attributed
/// Agent execution always requires its fresh controller confirmation.
/// A direct confirmation binds the complete pre-authored Event without
/// requiring a separate private request or importing editable content.
pub(crate) async fn require_publication(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind == EventKind::AgentActionApprove {
        return Ok(());
    }
    let actor = event.actor_id.as_account_id();
    let producer = event.actual_signer().as_account_id();
    let digest = arkret_canonical::canonical_sha256(event).map_err(PersistenceError::database)?;
    // The left join distinguishes a missing private source from no request.
    // Accepted private Events are immutable; only the workflow row is locked.
    let requests = sql_query("SELECT r.controller_account_key,r.request,r.workflow_state,e.envelope AS source FROM agent_action_requests r LEFT JOIN actor_private_events e ON e.event_id=r.accepted_event_id AND e.kind='ak.agent.action_request' WHERE (r.agent_id=$1 OR r.agent_id=$2) AND r.request->>'request_canonical_digest'=$3 FOR SHARE OF r")
        .bind::<Nullable<Text>,_>(actor.map(|account| account.principal_id.as_str()))
        .bind::<Nullable<Text>,_>(producer.map(|account| account.principal_id.as_str()))
        .bind::<Text,_>(&digest)
        .load::<RequestSource>(&mut *conn).await.map_err(PersistenceError::database)?;

    if requests.is_empty() {
        if require_selected_confirmation(conn, event, commit).await? {
            return Ok(());
        }
        // Ordinary direct publication keeps its own permission gates. An
        // attributed Agent cannot manufacture a fresh controller confirmation.
        if event.actual_signer() != &event.actor_id
            && let (Some(agent), Some(expected)) = (
                event.actual_signer().as_account_id(),
                event.actor_id.as_account_id(),
            )
            && crate::realm_authorization_cut::is_owned_agent_in_connection(
                conn,
                &event_realm_id,
                agent,
            )
            .await?
        {
            controller(conn, &agent.principal_id, expected, commit.committed_at).await?;
            return Err(required());
        }
        return Ok(());
    }
    for source in requests {
        let request: AgentActionRequestPayload =
            serde_json::from_value(source.request.clone()).map_err(|_| required())?;
        let accepted: Event =
            serde_json::from_value(source.source.ok_or_else(required)?).map_err(|_| required())?;
        // Agent identity belongs to the immutable private request, rather than
        // whichever actor happened to produce the selected publication.
        let Some(agent) = accepted.actor_id.as_account_id() else {
            continue;
        };
        if source.workflow_state != "requested"
            || request.agent_id != agent.principal_id
            || request.request_canonical_digest.as_str() != digest
            || accepted.kind != EventKind::AgentActionRequest
            || accepted.executed_by.is_some()
            || serde_json::to_value(&accepted.payload).map_err(PersistenceError::database)?
                != source.request
        {
            continue;
        }
        let current_controller = controller(
            conn,
            &agent.principal_id,
            &request.controller_account_id,
            commit.committed_at,
        )
        .await?;
        let Some(controller_account) = current_controller.as_account_id() else {
            continue;
        };
        let agent_actor = ActorId::account(agent.clone());
        let agent_owned = event.actor_id == agent_actor
            && (event.executed_by.is_none()
                || event.executed_by.as_ref() == Some(&current_controller));
        let controller_owned = event.actor_id == current_controller
            && event.executed_by.as_ref() == Some(&agent_actor);
        if agent.station_id != controller_account.station_id
            || source.controller_account_key != controller_account.to_string()
            || request.controller_account_id != *controller_account
            || !(agent_owned || controller_owned)
        {
            continue;
        }
        let rows=sql_query("SELECT a.value,c.committed_at,e.envelope->'actor_id' AS controller_actor_id FROM agent_action_approval_current_states a JOIN stream_commits c ON c.commit_id=a.current_commit_id AND c.realm_id=a.realm_id AND c.stream_position=a.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk WHERE a.realm_id=$1 AND a.approved_event_id=$2 AND a.controller_actor_key=$3 AND e.state='committed' AND e.kind='ak.agent.action_approve' AND e.envelope->>'event_id'=a.current_event_id AND e.envelope->'payload'=a.value AND e.envelope->'actor_id'=$4 FOR SHARE OF a")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(current_controller.to_string())
            .bind::<Jsonb,_>(serde_json::to_value(&current_controller).map_err(PersistenceError::database)?)
            .load::<Confirmation>(&mut *conn).await.map_err(PersistenceError::database)?;
        for row in &rows {
            let payload: AgentActionApprovePayload =
                serde_json::from_value(row.value.clone()).map_err(|_| required())?;
            if payload.agent_id != agent.principal_id
                || payload.approved_event_id != event.event_id
                || !payload.admits_commit_at(commit.committed_at)
                || !payload.admits_commit_at(row.committed_at)
                || match payload.request_id.as_deref() {
                    Some(id) => id != request.request_id,
                    None => false,
                }
                || payload.proposed_action != request.proposed_action
                || serde_json::to_value(&payload.target).map_err(PersistenceError::database)?
                    != serde_json::to_value(&request.target).map_err(PersistenceError::database)?
            {
                continue;
            }
            if confirmation_target_matches(&payload, event) {
                return Ok(());
            }
        }
    }
    Err(required())
}

/// Only the accepted confirmation's exact Agent/controller relation selects a
/// direct Event. An unrelated confirmation cannot veto another Human's write.
async fn require_selected_confirmation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<bool> {
    let rows = sql_query("SELECT a.value,c.committed_at,e.envelope->'actor_id' AS controller_actor_id FROM agent_action_approval_current_states a JOIN stream_commits c ON c.commit_id=a.current_commit_id AND c.realm_id=a.realm_id AND c.stream_position=a.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk WHERE a.realm_id=$1 AND a.approved_event_id=$2 AND e.state='committed' AND e.kind='ak.agent.action_approve' AND e.envelope->>'event_id'=a.current_event_id AND e.envelope->'payload'=a.value AND e.actor_id=a.controller_actor_key AND NOT (e.envelope ? 'executed_by') FOR SHARE OF a")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(event.event_id.as_str())
        .load::<Confirmation>(conn).await.map_err(PersistenceError::database)?;
    let mut selected = false;
    for row in rows {
        let payload: AgentActionApprovePayload =
            serde_json::from_value(row.value).map_err(PersistenceError::database)?;
        let approving: ActorId =
            serde_json::from_value(row.controller_actor_id).map_err(PersistenceError::database)?;
        let Some(owner) = approving.as_account_id() else {
            continue;
        };
        let agent = ActorId::account(AccountId::new(
            payload.agent_id.clone(),
            owner.station_id.clone(),
        ));
        if !((event.actor_id == agent
            && (event.executed_by.is_none() || event.executed_by.as_ref() == Some(&approving)))
            || (event.actor_id == approving && event.executed_by.as_ref() == Some(&agent)))
        {
            continue;
        }
        selected = true;
        if payload.request_id.is_some()
            || payload.approved_event_id != event.event_id
            || !payload.admits_commit_at(commit.committed_at)
            || !payload.admits_commit_at(row.committed_at)
            || !confirmation_target_matches(&payload, event)
        {
            continue;
        }
        match controller(conn, &payload.agent_id, owner, commit.committed_at).await {
            Ok(current) if current == approving => return Ok(true),
            Ok(_) | Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    if selected { Err(required()) } else { Ok(false) }
}

fn confirmation_target_matches(payload: &AgentActionApprovePayload, event: &Event) -> bool {
    let Ok(event_realm_id) = event.require_realm_id() else {
        return false;
    };
    let Some(action) = arkret_wire::CapabilityActionId::from_wire(&payload.proposed_action) else {
        return false;
    };
    if !arkret_schema::capability_action_descriptor(action)
        .target_event_kinds
        .contains(&event.kind.as_str())
    {
        return false;
    }
    let target = &payload.target;
    if target
        .realm_id
        .as_ref()
        .is_some_and(|realm| realm != &event_realm_id)
        || target.operation_id.is_some()
        || target.account_data_key.is_some()
    {
        return false;
    }
    match target.kind.as_str() {
        "realm" => target.realm_id.as_ref() == Some(&event_realm_id),
        "strand" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::StrandId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("strand_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (matches!(
                        event.kind,
                        EventKind::StrandArchive | EventKind::StrandRestore
                    ) && event
                        .payload
                        .get("target_ref")
                        .and_then(serde_json::Value::as_str)
                        == Some(expected.as_str()))
                    || (event.kind == EventKind::StrandCreate
                        && arkret_wire::StrandId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "space" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::SpaceId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("space_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (event.kind == EventKind::SpaceCreate
                        && arkret_wire::SpaceId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "message" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::MessageId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("message_id")
                    .or_else(|| event.payload.get("target_ref"))
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (event.kind == EventKind::MessageCreate
                        && arkret_wire::MessageId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "object" => target.object_ref.as_ref().is_some_and(|expected| {
            let fields: &[&str] = match event.kind {
                EventKind::ProfileUpdate | EventKind::ProfileRealmOverride => &["actor_profile_id"],
                EventKind::StrandUpdate | EventKind::StrandTracksUpdate => &["strand_id"],
                _ => &["target_ref", "object_ref"],
            };
            fields.iter().any(|field| {
                event
                    .payload
                    .get(*field)
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
            })
        }),
        _ => false,
    }
}

#[cfg(test)]
mod pg_tests;

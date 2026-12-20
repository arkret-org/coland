use super::*;

/// Read the controller's current join generation and its exact active Agent
/// membership set under the Realm-wide batch admission lock. The typed current
/// value contains only `membership`; the bound generation is recovered from
/// each covering accepted join Event.
async fn cascade_membership_prestate(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    controller: &arkret_wire::AccountId,
) -> PersistenceResult<(
    arkret_wire::EventId,
    std::collections::BTreeSet<arkret_wire::ActorId>,
)> {
    #[derive(diesel::QueryableByName)]
    struct JoinedEventRow {
        #[diesel(sql_type = Jsonb)]
        envelope: serde_json::Value,
    }

    let rows = sql_query(
        "SELECT e.envelope FROM member_state_current_states m \
         JOIN stream_commits c ON c.commit_id = m.current_commit_id \
         JOIN canonical_events e ON e.pk = c.event_pk \
         WHERE m.realm_id = $1 AND m.membership = 'join' \
           AND c.realm_id = m.realm_id \
           AND c.stream_position = m.current_stream_position \
           AND c.stream_ref->>'kind' = 'realm' \
           AND c.stream_ref->>'realm_id' = m.realm_id \
         FOR SHARE OF m",
    )
    .bind::<Text, _>(realm_id.as_str())
    .load::<JoinedEventRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let controller_actor = arkret_wire::ActorId::account(controller.clone());
    let mut controller_generation = None;
    let mut agent_joins = Vec::new();
    for row in rows {
        let event: arkret_wire::Event = serde_json::from_value(row.envelope).map_err(|error| {
            PersistenceError::Internal(format!("current membership Event is invalid: {error}"))
        })?;
        if event.actor_id == controller_actor {
            controller_generation = Some(event.event_id.clone());
            continue;
        }
        if event.kind != arkret_wire::EventKind::MemberState {
            continue;
        }
        let payload: arkret_models_kernel::governance::membership_invite::MembershipPayload =
            serde_json::from_value(serde_json::to_value(&event.payload).map_err(|error| {
                PersistenceError::Internal(format!(
                    "current membership payload is invalid: {error}"
                ))
            })?)
            .map_err(|error| {
                PersistenceError::Internal(format!(
                    "current membership payload is invalid: {error}"
                ))
            })?;
        if let Some(binding) = payload.agent_controller_binding
            && binding.controller_account_id == *controller
        {
            agent_joins.push((event.actor_id, binding.controller_membership_generation_ref));
        }
    }
    let generation = controller_generation.ok_or_else(|| {
        PersistenceError::Conflict(
            "failed_precondition: controller current membership is not join".to_owned(),
        )
    })?;
    let agents = agent_joins
        .into_iter()
        .filter_map(|(agent, bound_generation)| (bound_generation == generation).then_some(agent))
        .collect();
    Ok((generation, agents))
}

/// Freeze or complete an Agent membership cascade intent.
///
/// The cascade is a batch-level product effect: the controller transition and
/// every Agent transition it fans out to are one command unit, and the durable
/// cleanup intent is written in the same transaction as the Events that
/// justify it.
pub(super) async fn stage_agent_membership_cascade(
    conn: &mut AsyncPgConnection,
    transition: Option<&coland_storage::AgentMembershipCascadeCommit>,
    events: &[EventCommitRequest],
) -> PersistenceResult<()> {
    use coland_storage::{
        AgentCleanupRecord, AgentMembershipCascadeCommit, MAX_AGENT_MEMBERSHIP_CASCADE_TRANSITIONS,
    };

    #[derive(diesel::QueryableByName)]
    struct AgentCleanupIntentJsonRow {
        #[diesel(sql_type = Jsonb)]
        record_json: serde_json::Value,
    }

    let Some(transition) = transition else {
        return Ok(());
    };
    let event_ids = events
        .iter()
        .map(|request| request.event.event_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    match transition {
        AgentMembershipCascadeCommit::AtomicSelfLeave {
            controller_transition_event_id,
            agent_transition_event_ids,
            expected_agent_ids,
        } => {
            if agent_transition_event_ids.is_empty()
                || agent_transition_event_ids.len() > MAX_AGENT_MEMBERSHIP_CASCADE_TRANSITIONS
            {
                return Err(PersistenceError::SchemaViolation(
                    "invalid atomic Agent cleanup cardinality".to_owned(),
                ));
            }
            let mut expected = agent_transition_event_ids
                .iter()
                .map(arkret_wire::EventId::as_str)
                .collect::<std::collections::BTreeSet<_>>();
            if expected.len() != agent_transition_event_ids.len()
                || !expected.insert(controller_transition_event_id.as_str())
                || expected != event_ids
                || expected_agent_ids.len() != agent_transition_event_ids.len()
            {
                return Err(conflict(
                    "duplicate_conflict: atomic Agent cascade Event set mismatch",
                ));
            }
            let submitted_agent_ids = events
                .iter()
                .filter(|request| request.event.event_id != controller_transition_event_id.as_str())
                .map(|request| coland_storage::admitted_cascade_agent_id(&request.event))
                .collect::<PersistenceResult<std::collections::BTreeSet<_>>>()?;
            let expected_agent_count = expected_agent_ids.len();
            let expected_agent_ids = expected_agent_ids
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if submitted_agent_ids != expected_agent_ids
                || expected_agent_ids.len() != expected_agent_count
            {
                return Err(conflict(
                    "duplicate_conflict: atomic Agent cascade actor set mismatch",
                ));
            }
            let controller_event = events
                .iter()
                .find(|request| request.event.event_id == controller_transition_event_id.as_str())
                .expect("validated cascade contains the controller Event");
            let controller: arkret_wire::Event = serde_json::from_value(
                controller_event.event.envelope.clone(),
            )
            .map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "controller cascade Event is invalid: {error}"
                ))
            })?;
            let controller_account = controller.actor_id.as_account_id().ok_or_else(|| {
                PersistenceError::SchemaViolation(
                    "controller cascade actor is not an account".to_owned(),
                )
            })?;
            let (_, active_agents) = cascade_membership_prestate(
                conn,
                &controller
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                controller_account,
            )
            .await?;
            if active_agents != expected_agent_ids {
                return Err(conflict(
                    "failed_precondition: atomic Agent cascade differs from the current exact set",
                ));
            }
        }
        AgentMembershipCascadeCommit::EmergencyTerminal { record } => {
            record.validate().map_err(|error| {
                PersistenceError::SchemaViolation(format!("invalid Agent cleanup intent: {error}"))
            })?;
            if event_ids
                != std::collections::BTreeSet::from([record.controller_terminal_event_id.as_str()])
            {
                return Err(conflict(
                    "duplicate_conflict: emergency terminal Event set mismatch",
                ));
            }
            let terminal = events
                .first()
                .expect("validated singleton terminal Event set");
            let typed =
                serde_json::from_value::<arkret_wire::Event>(terminal.event.envelope.clone())
                    .map_err(|error| {
                        PersistenceError::SchemaViolation(format!(
                            "emergency terminal Event is invalid: {error}"
                        ))
                    })?;
            let initiator = typed.executed_by.as_ref().unwrap_or(&typed.actor_id);
            let controller = arkret_wire::ActorId::account(record.controller_account_id.clone());
            if terminal.event.actor_id != controller.to_string()
                || terminal.event.realm_id.as_deref() != Some(record.realm_id.as_str())
                || typed.actor_id != controller
                || initiator != &record.initiator_actor_id
            {
                return Err(conflict(
                    "duplicate_conflict: emergency terminal Event does not bind cleanup intent",
                ));
            }
            let (generation, active_agents) =
                cascade_membership_prestate(conn, &record.realm_id, &record.controller_account_id)
                    .await?;
            if generation != record.controller_membership_generation_ref
                || active_agents
                    != record
                        .expected_agent_ids
                        .iter()
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
            {
                return Err(conflict(
                    "failed_precondition: emergency Agent cleanup intent differs from the current exact set",
                ));
            }
            let existing = sql_query(
                "SELECT record_json FROM agent_membership_cleanup_intents \
                 WHERE cleanup_intent_digest = $1 OR controller_terminal_event_id = $2 \
                 FOR UPDATE",
            )
            .bind::<Text, _>(record.cleanup_intent_digest.as_str())
            .bind::<Text, _>(record.controller_terminal_event_id.as_str())
            .get_result::<AgentCleanupIntentJsonRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            if let Some(existing) = existing {
                let existing = serde_json::from_value::<AgentCleanupRecord>(existing.record_json)
                    .map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Agent cleanup intent is invalid: {error}"
                    ))
                })?;
                if existing != **record {
                    return Err(conflict(
                        "duplicate_conflict: cleanup intent digest names different content",
                    ));
                }
            } else {
                let record_json = serde_json::to_value(record).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "Agent cleanup intent encoding failed: {error}"
                    ))
                })?;
                sql_query(
                    "INSERT INTO agent_membership_cleanup_intents \
                     (cleanup_intent_digest, realm_id, controller_terminal_event_id, \
                      record_json, accepted_at, cleanup_due_at, completed_at, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, NULL, $5, $5)",
                )
                .bind::<Text, _>(record.cleanup_intent_digest.as_str())
                .bind::<Text, _>(record.realm_id.as_str())
                .bind::<Text, _>(record.controller_terminal_event_id.as_str())
                .bind::<Jsonb, _>(record_json)
                .bind::<Timestamptz, _>(record.accepted_at)
                .bind::<Timestamptz, _>(record.cleanup_due_at)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            }
        }
        AgentMembershipCascadeCommit::EmergencyCleanup {
            cleanup_intent_digest,
            controller_terminal_event_id,
            agent_transition_event_ids,
            completed_at,
        } => {
            let existing = sql_query(
                "SELECT record_json FROM agent_membership_cleanup_intents \
                 WHERE cleanup_intent_digest = $1 FOR UPDATE",
            )
            .bind::<Text, _>(cleanup_intent_digest.as_str())
            .get_result::<AgentCleanupIntentJsonRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| conflict("failed_precondition: Agent cleanup intent is unavailable"))?;
            let mut record = serde_json::from_value::<AgentCleanupRecord>(existing.record_json)
                .map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Agent cleanup intent is invalid: {error}"
                    ))
                })?;
            let submitted_event_ids = agent_transition_event_ids
                .iter()
                .map(arkret_wire::EventId::as_str)
                .collect::<std::collections::BTreeSet<_>>();
            let actor_ids = events
                .iter()
                .map(|request| coland_storage::admitted_cascade_agent_id(&request.event))
                .collect::<PersistenceResult<std::collections::BTreeSet<_>>>()?;
            let expected_actor_ids = record
                .expected_agent_ids
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if record.controller_terminal_event_id != *controller_terminal_event_id
                || event_ids != submitted_event_ids
                || agent_transition_event_ids.len() != record.expected_agent_ids.len()
                || actor_ids != expected_actor_ids
            {
                return Err(conflict(
                    "duplicate_conflict: emergency Agent cleanup does not match frozen intent",
                ));
            }
            if record.completed_at.is_some() {
                if record.agent_transition_event_ids.as_ref() != Some(agent_transition_event_ids) {
                    return Err(conflict(
                        "duplicate_conflict: completed Agent cleanup replay differs",
                    ));
                }
                return Ok(());
            }
            record.completed_at = Some(*completed_at);
            record.agent_transition_event_ids = Some(agent_transition_event_ids.clone());
            record.validate().map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "completed Agent cleanup is invalid: {error}"
                ))
            })?;
            let record_json = serde_json::to_value(&record).map_err(|error| {
                PersistenceError::Internal(format!(
                    "completed Agent cleanup encoding failed: {error}"
                ))
            })?;
            sql_query(
                "UPDATE agent_membership_cleanup_intents SET \
                     record_json = $2, completed_at = $3, updated_at = $3 \
                 WHERE cleanup_intent_digest = $1",
            )
            .bind::<Text, _>(cleanup_intent_digest.as_str())
            .bind::<Jsonb, _>(record_json)
            .bind::<Timestamptz, _>(*completed_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        }
    }
    Ok(())
}

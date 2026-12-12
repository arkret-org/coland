//! Admission on the locked native stream. Project membership is an input to
//! the cut and never a substitute for the Sidecar's own accepted original.
use arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload;
use arkret_models_collaboration::sidecar::{Sidecar, SidecarParticipantAuthorityCut};
use arkret_wire::{ActorId, EndpointId};
use coland_storage::{PrivatePosition, SelfProducerCommitGuard};
use serde_json::json;

use super::*;

#[derive(QueryableByName)]
struct ValueRow {
    #[diesel(sql_type=Jsonb)]
    value: serde_json::Value,
}

async fn permission(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    actor: &arkret_wire::AccountId,
) -> PersistenceResult<Option<SidecarPermissionSetPayload>> {
    let admission = cut
        .desired_agents
        .iter()
        .find(|a| &a.agent_account_id == actor)
        .ok_or_else(|| conflict("current project Agent required"))?;
    let row=sql_query("SELECT e.envelope->'payload' AS value FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk
       WHERE c.stream_ref=$1 AND e.kind='ak.sidecar.permission.set' AND e.state='committed'
         AND e.envelope->'actor_id'=$2 AND e.envelope->'payload'->'agent_account_id'=$3
         AND e.envelope->'payload'->>'controller_join_event_id'=$4
         AND e.envelope->'payload'->>'agent_join_event_id'=$5
         AND e.envelope->'payload'->>'admission_generation'=$6
       ORDER BY c.stream_position DESC LIMIT 1")
    .bind::<Jsonb,_>(json!(StreamRef::Sidecar{sidecar_id:cut.sidecar_id.clone()}))
    .bind::<Jsonb,_>(json!(ActorId::account(cut.controller_account_id.clone())))
    .bind::<Jsonb,_>(json!(actor))
    .bind::<Text,_>(cut.controller_join_event_ref.as_str())
    .bind::<Text,_>(admission.agent_join_event_ref.as_str())
    .bind::<Text,_>(admission.admission_generation.to_string())
    .get_result::<ValueRow>(conn).await.optional().map_err(PersistenceError::database)?;
    row.map(|r| serde_json::from_value(r.value).map_err(PersistenceError::database))
        .transpose()
}

pub(crate) async fn admit(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
    sidecar: &Sidecar,
) -> PersistenceResult<()> {
    let commit = &position.commit;
    let owner = &sidecar.controller_account_id;
    let actor = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("private account required"))?;
    let cut = crate::sidecar_authority_cut::locked_in_connection(
        conn,
        &sidecar.source_realm_id,
        &sidecar.id,
        owner,
    )
    .await?
    .ok_or_else(|| conflict("current project participation unavailable"))?;
    let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let group = crate::mls_group_current_states::locked_group(conn, &key)
        .await?
        .ok_or_else(|| conflict("mls_activation_required"))?;
    let current = &group.value;
    if current.current_key_access_revision != current.covered_key_access_revision
        || !crate::sidecar_current_states::confirmed_audience(
            conn,
            &cut,
            &current.genesis_event_ref,
        )
        .await?
        || !crate::sidecar_mls_readiness::tree_authorized_in_connection(
            conn,
            &cut,
            current,
            &group.public_state,
            None,
        )
        .await?
    {
        return Err(conflict("private group requires reconciliation"));
    }
    let (endpoint, grant) = if actor == owner {
        let fact = position
            .fact
            .as_ref()
            .ok_or_else(|| invalid("controller device required"))?;
        if !crate::sidecar_mls_readiness::controller_device_ready_in_connection(
            conn,
            &cut,
            current,
            &fact.device_id,
        )
        .await?
        {
            return Err(conflict("controller endpoint is not effective"));
        }
        (
            EndpointId::Device {
                device_id: fact.device_id.clone(),
            },
            None,
        )
    } else {
        let SelfProducerCommitGuard::Agent {
            verification_method,
            authorization_ref,
            agent_id,
            ..
        } = &position.guard
        else {
            return Err(invalid("current Agent runtime required"));
        };
        if agent_id != &actor.principal_id
            || !crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
                conn,
                &cut,
                Some((
                    agent_id,
                    verification_method,
                    Some(&authorization_ref.event_id),
                )),
            )
            .await?
            .contains(agent_id)
        {
            return Err(conflict("Agent endpoint is not effective"));
        }
        (
            EndpointId::AgentRuntime {
                verification_method: verification_method.clone(),
            },
            permission(conn, &cut, actor).await?,
        )
    };
    let may_initiate = actor == owner || grant.as_ref().is_some_and(|p| p.call_initiate_allowed);
    if event.kind == EventKind::CallCreate {
        if !may_initiate {
            return Err(conflict("private call initiation not granted"));
        }
        let payload =
            serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
        return insert_call(conn, event, commit, payload).await;
    }
    if event.kind != EventKind::CallState {
        return Err(conflict("private capture needs an authorized segment"));
    }
    let payload: CallStatePayload =
        serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    if payload.focus.is_some()
        || payload.moderation_delta.is_some()
        || payload.recording_transition.is_some()
        || payload.transcript_transition.is_some()
        || payload
            .state_transition
            .as_ref()
            .is_some_and(|t| t.timeout_basis.is_some())
    {
        return Err(conflict("additional call authority required"));
    }
    let stream = json!(commit.stream_ref);
    let call = &payload.call_id;
    #[derive(QueryableByName)]
    struct State {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        envelope: serde_json::Value,
    }
    let row=sql_query("SELECT s.value,e.envelope FROM call_state_current_states s
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref
        JOIN canonical_events e ON e.pk=c.event_pk AND e.envelope->>'event_id'=s.create_event_id
        WHERE s.source_stream_ref=$1 AND s.call_id=$2 AND e.kind='ak.call.create' AND e.state='committed' FOR UPDATE OF s")
        .bind::<Jsonb,_>(&stream).bind::<Text,_>(call.as_str()).get_result::<State>(&mut *conn).await.optional()
        .map_err(PersistenceError::database)?.ok_or_else(||conflict("private call not found"))?;
    let create: Event = serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
    let state: CallStateCurrentValue =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    if &CallId::from_event_id(&create.event_id) != call
        || create.scope_ref != event.scope_ref
        || !matches!(
            state.to,
            CallLifecycleState::Ringing
                | CallLifecycleState::Connecting
                | CallLifecycleState::Active
        )
    {
        return Err(conflict("call_state_terminal"));
    }
    let roster=sql_query("SELECT value FROM call_component_current_states WHERE source_stream_ref=$1 AND call_id=$2 AND selector->>'kind'='call_roster' FOR UPDATE")
        .bind::<Jsonb,_>(&stream).bind::<Text,_>(call.as_str()).get_result::<ValueRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .map(|r|serde_json::from_value::<CallRosterCurrentValue>(r.value).map_err(PersistenceError::database)).transpose()?;
    let participants = roster
        .as_ref()
        .map(|r| r.active_participants().map_err(PersistenceError::database))
        .transpose()?
        .unwrap_or_default();
    let joined = participants
        .iter()
        .any(|(p, _)| p.actor_id == event.actor_id && p.endpoint == endpoint);
    match &payload.roster_delta {
        Some(CallRosterDelta::Join { participant }) => {
            if participant.actor_id != event.actor_id
                || participant.endpoint != endpoint
                || participant.participant_id.is_some()
                || participant.participant_binding.is_some()
                || participant.focus_id.is_some()
                || joined
            {
                return Err(conflict("private call leg differs from direct producer"));
            }
            let media = participant
                .signed_media()
                .map_err(PersistenceError::database)?;
            if let Some(answer) = &participant.answer_invitation {
                let invitation = position
                    .invitation
                    .as_ref()
                    .ok_or_else(|| conflict("missing holder admission"))?;
                let generation = |a: &arkret_wire::AccountId| {
                    cut.desired_agents
                        .iter()
                        .find(|e| &e.agent_account_id == a)
                        .map(|e| e.admission_generation)
                };
                let inviter = invitation
                    .inviter_actor_id
                    .as_account_id()
                    .ok_or_else(|| conflict("inviter unavailable"))?;
                if invitation.scope_ref != event.scope_ref
                    || &invitation.call_id != call
                    || &invitation.holder_account_id != actor
                    || inviter == actor
                    || (inviter != owner && actor != owner)
                    || (inviter != owner && generation(inviter).is_none())
                    || generation(inviter) != invitation.inviter_admission_generation
                    || generation(actor) != invitation.holder_admission_generation
                    || CallAnswerInvitation::from_invitation(invitation)
                        .map_err(PersistenceError::database)?
                        != *answer
                    || !invitation.media.permits(&media)
                    || answer.expires_at <= commit.committed_at
                    || answer.expires_at <= chrono::Utc::now()
                {
                    return Err(conflict("private invitation or participation changed"));
                }
                let used=sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                    WHERE c.stream_ref=$1 AND e.kind='ak.call.state' AND e.state='committed'
                    AND e.envelope#>>'{payload,call_id}'=$2 AND e.envelope#>>'{payload,roster_delta,participant,answer_invitation,invitation_digest}'=$3) AS present")
                    .bind::<Jsonb,_>(&stream).bind::<Text,_>(call.as_str()).bind::<Text,_>(&answer.invitation_digest)
                    .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                if used.present {
                    return Err(conflict("call_already_answered"));
                }
            } else if !may_initiate
                || create.actor_id != event.actor_id
                || roster.is_some()
                || create
                    .producer_proof
                    .as_ref()
                    .map(|p| &p.verification_method)
                    != event
                        .producer_proof
                        .as_ref()
                        .map(|p| &p.verification_method)
                || grant
                    .as_ref()
                    .is_some_and(|g| !g.allowed_call_media.permits(&media))
            {
                return Err(conflict("private call requires a targeted invitation"));
            }
        }
        Some(CallRosterDelta::Leave {
            actor_id,
            endpoint: leg,
            expected_commit_id,
        }) => {
            if actor_id != &event.actor_id
                || leg != &endpoint
                || !joined
                || roster
                    .as_ref()
                    .map(|r| &r.last_source.source_commit.commit_id)
                    != Some(expected_commit_id)
            {
                return Err(conflict("active roster leg or revision changed"));
            }
        }
        None if !joined
            && !(create.actor_id == event.actor_id && roster.is_none() && may_initiate) =>
        {
            return Err(conflict("active call leg required"));
        }
        None => {}
    }
    if let Some(t) = &payload.state_transition {
        validate_transition(state.to, t)?;
        write_lifecycle(conn, commit, call, t).await?;
    }
    write_axes(conn, event, commit, &payload, None).await
}

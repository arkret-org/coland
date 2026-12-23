//! Plaintext PollState inputs derived from canonical Events and their accepting Commits.
//! The durable index stores references only; selections, Actors and scopes remain
//! canonical Event facts. Its SQL view recomputes winners by stream position.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI64, Ordering};

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::events_payloads::message::PollResponseHead;
use arkret_models_collaboration::events_payloads::poll::{PollClosePayload, PollContentBlock};
use arkret_models_collaboration::poll::{PollPartition, VerifiedPollVote};
use arkret_wire::{
    CommittedEventRef, Event, EventId, EventKind, MessageId, ReasonCode, StreamCommit,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Binary, Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

fn refusal(reason: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: Poll admission: {reason}"))
}

pub(crate) fn supported_plaintext_poll(payload: &Value) -> Option<PollContentBlock> {
    let object = payload.as_object()?;
    if !object.keys().all(|key| {
        matches!(
            key.as_str(),
            "strand_id" | "track_name" | "content" | "poll_response_heads" | "reply_to_id"
        )
    }) || !object.contains_key("strand_id")
        || object.get("track_name")? != "discussion"
    {
        return None;
    }
    let poll: PollContentBlock = serde_json::from_value(object.get("content")?.clone()).ok()?;
    poll.validate().ok()?;
    if matches!(poll, PollContentBlock::Definition(_)) && object.contains_key("poll_response_heads")
    {
        return None;
    }
    Some(poll)
}

#[derive(diesel::QueryableByName)]
struct AcceptedRow {
    #[diesel(sql_type = BigInt)]
    pk: i64,
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
}

impl AcceptedRow {
    fn facts(&self) -> PersistenceResult<(Event, CommittedEventRef)> {
        let event: Event =
            serde_json::from_value(self.envelope.clone()).map_err(PersistenceError::database)?;
        let reference = CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: arkret_wire::StreamCommitId::new(self.commit_id.clone())
                .map_err(PersistenceError::database)?,
            stream_ref: serde_json::from_value(self.stream_ref.clone())
                .map_err(PersistenceError::database)?,
            stream_position: u64::try_from(self.stream_position)
                .map_err(PersistenceError::database)?,
        };
        Ok((event, reference))
    }
}

async fn accepted_event(
    conn: &mut AsyncPgConnection,
    id: &EventId,
    require_response: bool,
) -> PersistenceResult<AcceptedRow> {
    let token = crate::ids::parse_event_id(id.as_str())
        .ok_or_else(|| refusal("invalid target identity"))?;
    diesel::sql_query(
        "SELECT e.pk,e.envelope,c.commit_id,c.stream_ref,c.stream_position \
         FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.id=$1 AND e.kind='ak.message.create' AND e.state='committed' \
           AND ($2=false OR EXISTS (SELECT 1 FROM poll_response_inputs p WHERE p.response_event_pk=e.pk AND p.commit_id=c.commit_id))",
    ).bind::<Binary,_>(token.to_vec())
        .bind::<diesel::sql_types::Bool,_>(require_response)
        .get_result::<AcceptedRow>(conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| refusal("target is not an accepted poll input"))
}

pub(crate) async fn admit_control_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    approvals: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    match event.kind {
        EventKind::PollClose => {
            let payload = event
                .as_poll_close()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let strand_id = match &payload {
                PollClosePayload::Plaintext { strand_id, .. }
                | PollClosePayload::Encrypted { strand_id, .. } => strand_id,
            };
            crate::message_revision_current_states::require_active_discussion_strand(
                conn,
                &event_realm_id,
                strand_id,
                &event.scope_ref,
            )
            .await?;
            if let PollClosePayload::Plaintext {
                strand_id,
                poll_ref,
            } = payload
            {
                let original = accepted_event(conn, &poll_ref.event_id(), false).await?;
                let (poll, accepted) = original.facts()?;
                let body =
                    serde_json::to_value(&poll.payload).map_err(PersistenceError::database)?;
                if poll
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    != event_realm_id
                    || poll.scope_ref != event.scope_ref
                    || accepted.stream_ref != commit.stream_ref
                    || accepted.stream_position >= commit.stream_position
                    || body["strand_id"].as_str() != Some(strand_id.as_str())
                    || !matches!(
                        supported_plaintext_poll(&body),
                        Some(PollContentBlock::Definition(_))
                    )
                {
                    return Err(refusal("close target is not a Poll in the same discussion"));
                }
                if poll.actor_id != event.actor_id {
                    return Err(PersistenceError::Conflict(
                        ReasonCode::POLL_CLOSE_NOT_CREATOR.into(),
                    ));
                }
            }
            crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
                conn, event, commit, approvals,
            )
            .await?;
            Ok(())
        }
        EventKind::Redaction => {
            if let Some(target) = event.payload.get("target_ref").and_then(Value::as_str)
                && let Some(token) = crate::ids::parse_event_id(target)
            {
                let row = diesel::sql_query("SELECT EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed' AND e.kind='ak.poll.close' AND c.realm_id=$2 AND c.stream_ref=$3) AS present")
                    .bind::<Binary,_>(token.to_vec()).bind::<Text,_>(event_realm_id.as_str())
                    .bind::<Jsonb,_>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
                    .get_result::<crate::ExistsRow>(conn).await.map_err(PersistenceError::database)?;
                if row.present {
                    return Err(PersistenceError::Conflict(
                        ReasonCode::POLL_CLOSE_REDACTION_FORBIDDEN.into(),
                    ));
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

async fn require_open(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    poll_ref: &MessageId,
    poll_source: &CommittedEventRef,
    closes_at: Option<arkret_canonical::Timestamp>,
) -> PersistenceResult<()> {
    static PROCESS_MONOTONIC_UTC_MS: AtomicI64 = AtomicI64::new(i64::MIN);
    let stream = serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?;
    let position = i64::try_from(commit.stream_position).map_err(PersistenceError::database)?;
    let start = i64::try_from(poll_source.stream_position).map_err(PersistenceError::database)?;
    let candidate = diesel::sql_query(
        "SELECT GREATEST($6, COALESCE((SELECT committed_at FROM stream_commits
         WHERE realm_id=$1 AND stream_ref=$2 AND stream_position<$3 ORDER BY stream_position DESC LIMIT 1),
         '-infinity'::timestamptz)) AS candidate
         , EXISTS (SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
         LEFT JOIN moderation_state_current_states m ON m.realm_id=c.realm_id AND m.target_ref=e.envelope->>'event_id'
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position>$4 AND c.stream_position<$3
           AND e.state='committed' AND e.kind='ak.poll.close' AND e.envelope#>>'{payload,poll_message_id}'=$5
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(m.value->'assertions') q
             WHERE q#>>'{value,decision}'='quarantine'
             AND COALESCE((q#>>'{value,effective_at}')::timestamptz,'-infinity')<=$6
             AND COALESCE((q#>>'{value,expires_at}')::timestamptz,'infinity')>$6
             AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(m.value->'assertions') l
                WHERE (l#>>'{value,decision_event_id}')||':0'=q->>'tag_id'
                  AND COALESCE((l#>>'{value,effective_at}')::timestamptz,'-infinity')<=$6)
           )) AS manual_closed",
    )
    .bind::<Text,_>(commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(stream)
    .bind::<BigInt,_>(position).bind::<BigInt,_>(start).bind::<Text,_>(poll_ref.as_str()).bind::<diesel::sql_types::Timestamptz,_>(arkret_canonical::Timestamp::now())
    .get_result::<PollCut>(conn).await.map_err(PersistenceError::database)?;
    let now = candidate.candidate.as_millisecond();
    let monotonic = now.max(PROCESS_MONOTONIC_UTC_MS.fetch_max(now, Ordering::Relaxed));
    if candidate.manual_closed
        || closes_at.is_some_and(|deadline| monotonic > deadline.as_millisecond())
    {
        return Err(PersistenceError::Conflict(
            ReasonCode::POLL_ALREADY_CLOSED.into(),
        ));
    }
    Ok(())
}

#[derive(diesel::QueryableByName)]
struct PollCut {
    #[diesel(sql_type = diesel::sql_types::Timestamptz)]
    candidate: arkret_canonical::Timestamp,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    manual_closed: bool,
}

/// Returns true only for a response, whose MessageState materialization is forbidden.
pub(crate) async fn admit_poll_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    content: PollContentBlock,
    heads: &[PollResponseHead],
) -> PersistenceResult<bool> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let PollContentBlock::Response(response) = content else {
        return Ok(false);
    };
    let original = accepted_event(conn, &response.poll_response.poll_ref.event_id(), false).await?;
    let (poll_event, poll_commit) = original.facts()?;
    if poll_event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != event_realm_id
        || poll_event.scope_ref != event.scope_ref
        || poll_commit.stream_ref != commit.stream_ref
        || poll_commit.stream_position >= commit.stream_position
    {
        return Err(refusal(
            "poll is outside the response's accepted source scope",
        ));
    }
    let payload = serde_json::to_value(&poll_event.payload).map_err(PersistenceError::database)?;
    let Some(PollContentBlock::Definition(definition)) = supported_plaintext_poll(&payload) else {
        return Err(refusal(
            "target does not contain an admitted plaintext PollBlock",
        ));
    };
    if poll_event.payload.get("strand_id") != event.payload.get("strand_id") {
        return Err(refusal("response is outside the poll's discussion Strand"));
    }
    require_open(
        conn,
        commit,
        &response.poll_response.poll_ref,
        &poll_commit,
        definition.poll.closes_at,
    )
    .await?;
    let partition = PollPartition {
        realm_id: event_realm_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        poll_ref: response.poll_response.poll_ref.clone(),
        poll_event_ref: poll_event.event_id.clone(),
        actor_id: event.actor_id.clone(),
    };
    let mut predecessors = BTreeMap::new();
    for head in heads {
        let prior = accepted_event(conn, &head.response_event_ref, true).await?;
        let (prior_event, prior_ref) = prior.facts()?;
        let prior_payload =
            serde_json::to_value(&prior_event.payload).map_err(PersistenceError::database)?;
        let Some(PollContentBlock::Response(prior_response)) =
            supported_plaintext_poll(&prior_payload)
        else {
            return Err(refusal("head does not contain an admitted poll response"));
        };
        if prior_event.scope_ref != event.scope_ref {
            return Err(refusal("head source scope differs"));
        }
        predecessors.insert(
            prior_event.event_id.clone(),
            (
                PollPartition {
                    realm_id: prior_event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                    stream_ref: prior_ref.stream_ref.clone(),
                    poll_event_ref: prior_response.poll_response.poll_ref.event_id(),
                    poll_ref: prior_response.poll_response.poll_ref,
                    actor_id: prior_event.actor_id,
                },
                prior_ref,
            ),
        );
    }
    let answers = definition
        .poll
        .answers
        .iter()
        .map(|answer| answer.id.clone())
        .collect::<BTreeSet<_>>();
    VerifiedPollVote::new(
        partition,
        CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        },
        &response.poll_response.selections,
        &answers,
        usize::try_from(definition.poll.max_selection_count).map_err(PersistenceError::database)?,
        heads.to_vec(),
        |id| predecessors.get(id).cloned(),
    )
    .map_err(|error| refusal(&error.to_string()))?;
    let inserted = diesel::sql_query(
        "INSERT INTO poll_response_inputs (response_event_pk,poll_event_pk,commit_id) \
         SELECT e.pk,$1,$2 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE c.commit_id=$2 AND e.envelope->>'event_id'=$3 AND e.state='committed'",
    )
    .bind::<BigInt, _>(original.pk)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(refusal("response has no matching accepting Commit"));
    }
    Ok(true)
}

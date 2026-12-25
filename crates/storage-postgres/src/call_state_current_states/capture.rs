//! Native capture admission. Result production never reopens capture permission.
use arkret_models_collaboration::events_payloads::call::{
    CallTranscriptArtifact, CaptureOrigin, CaptureProducer,
};
use arkret_models_collaboration::objects::capture_blob::CaptureBlobArtifact;
use arkret_wire::{BlobRef, CurrentSelector, EventId, GrantId, PolicyId};
use serde_json::{Value, json};

use super::*;

mod closure;
pub(crate) mod upload;
pub(crate) use closure::{commit_closure, producer_revoked};
mod key_source;
mod source_authority;
#[cfg(test)]
mod tests;

#[derive(QueryableByName)]
struct Axis {
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Jsonb)]
    source_stream_ref: Value,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

fn selector(
    kind: RecordingCaptureKind,
    artifact: bool,
    call: &CallId,
    segment: &CallRecordingId,
) -> CurrentSelector {
    let call_id = call.clone();
    let recording_id = segment.clone();
    match (kind, artifact) {
        (RecordingCaptureKind::Recording, false) => CurrentSelector::CallRecordingState {
            call_id,
            recording_id,
        },
        (RecordingCaptureKind::Recording, true) => CurrentSelector::CallRecordingArtifact {
            call_id,
            recording_id,
        },
        (RecordingCaptureKind::Transcript, false) => CurrentSelector::CallTranscriptState {
            call_id,
            recording_id,
        },
        (RecordingCaptureKind::Transcript, true) => CurrentSelector::CallTranscriptArtifact {
            call_id,
            recording_id,
        },
    }
}

async fn axis(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    selector: &CurrentSelector,
) -> PersistenceResult<Option<Axis>> {
    read_axis(conn, stream, selector, true).await
}

// Protected downloads use a read-only, repeatable-read snapshot. Writers
// still lock the exact selector until their transaction finishes.
async fn read_axis(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    selector: &CurrentSelector,
    for_update: bool,
) -> PersistenceResult<Option<Axis>> {
    let call = match selector {
        CurrentSelector::CallRecordingState { call_id, .. }
        | CurrentSelector::CallRecordingArtifact { call_id, .. }
        | CurrentSelector::CallTranscriptState { call_id, .. }
        | CurrentSelector::CallTranscriptArtifact { call_id, .. } => call_id,
        _ => return Err(invalid("Not a capture current selector")),
    };
    let mut query = "SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM call_component_current_states WHERE source_stream_ref=$1 AND call_id=$2 AND selector=$3".to_owned();
    if for_update {
        query.push_str(" FOR UPDATE");
    }
    sql_query(query)
        .bind::<Jsonb, _>(json!(stream))
        .bind::<Text, _>(call.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(selector).map_err(PersistenceError::database)?)
        .get_result::<Axis>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)
}

async fn write(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    call: &CallId,
    selector: &CurrentSelector,
    value: Value,
) -> PersistenceResult<()> {
    if event.stream_ref().map_err(PersistenceError::database)? != commit.stream_ref {
        return Err(conflict("capture stream changed"));
    }
    sql_query("INSERT INTO call_component_current_states(realm_id,call_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(source_stream_ref,call_id,selector) DO UPDATE SET current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
        .bind::<diesel::sql_types::Nullable<Text>,_>(commit.realm_id().map(|r| r.as_str())).bind::<Text,_>(call.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(selector).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(json!(commit.stream_ref)).bind::<Text,_>(commit.commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(value).bind::<Timestamptz,_>(commit.committed_at)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

#[derive(QueryableByName)]
struct Source {
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
}

fn decode_source(source: Source, stream: &StreamRef) -> PersistenceResult<(Event, StreamCommit)> {
    let event: Event =
        serde_json::from_value(source.envelope).map_err(PersistenceError::database)?;
    let commit: StreamCommit =
        serde_json::from_value(source.commit_json).map_err(PersistenceError::database)?;
    if commit.event_ref != event.event_id
        || &commit.stream_ref != stream
        || StreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?
            != *stream
    {
        return Err(invalid(
            "Capture original Event and accepting Commit differ",
        ));
    }
    Ok((event, commit))
}

pub(super) async fn original_start(
    conn: &mut AsyncPgConnection,
    call: &CallId,
    segment: &CallRecordingId,
    stream: &StreamRef,
) -> PersistenceResult<(Event, CallRecordingStartPayload)> {
    let sources = sql_query("SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.stream_ref=$1 AND e.state='committed' AND e.kind='ak.call.recording.start' AND e.envelope#>>'{payload,call_id}'=$2 AND e.envelope#>>'{payload,recording_id}'=$3")
        .bind::<Jsonb,_>(json!(stream)).bind::<Text,_>(call.as_str()).bind::<Text,_>(segment.as_str())
        .load::<Source>(&mut *conn).await.map_err(PersistenceError::database)?;
    let [source]: [Source; 1] = sources
        .try_into()
        .map_err(|_| conflict("Capture has no unique retained original start"))?;
    let (event, _) = decode_source(source, stream)?;
    if event.kind != EventKind::CallRecordingStart {
        return Err(invalid("Capture original is not a start Event"));
    }
    let payload: CallRecordingStartPayload =
        serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    Ok((event, payload))
}

async fn stop_source(
    conn: &mut AsyncPgConnection,
    state: &Axis,
    call: &CallId,
    segment: &CallRecordingId,
    transcript: bool,
    stream: &StreamRef,
) -> PersistenceResult<(EventId, arkret_canonical::Timestamp)> {
    if state.value != json!("stopped") || state.source_stream_ref != json!(stream) {
        return Err(conflict(
            "Capture result requires the exact native stopped state",
        ));
    }
    let source = sql_query("SELECT e.envelope,c.commit_json FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.stream_ref=$1 AND c.commit_id=$2 AND c.stream_position=$3 AND e.state='committed'")
        .bind::<Jsonb,_>(json!(stream)).bind::<Text,_>(&state.current_commit_id).bind::<BigInt,_>(state.current_stream_position)
        .get_result::<Source>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| conflict("Capture stop native history is unavailable"))?;
    let (event, stopped) = decode_source(source, stream)?;
    if stopped.commit_id.as_str() != state.current_commit_id
        || stopped.stream_position as i64 != state.current_stream_position
    {
        return Err(conflict(
            "Capture stop revision does not match native history",
        ));
    }
    if event.kind != EventKind::CallState {
        return Err(invalid("Capture stop source is not CallState"));
    }
    let payload: CallStatePayload =
        serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    let matches = if transcript {
        payload.transcript_transition.as_ref().is_some_and(|t| {
            &t.recording_id == segment
                && t.from == CallTranscriptState::Transcribing
                && t.to == CallTranscriptState::Stopped
        })
    } else {
        payload.recording_transition.as_ref().is_some_and(|t| {
            &t.recording_id == segment
                && t.from == CallRecordingState::Recording
                && t.to == CallRecordingState::Stopped
        })
    };
    if &payload.call_id != call || !matches {
        return Err(invalid(
            "Capture stop belongs to another Call, segment or kind",
        ));
    }
    Ok((event.event_id, stopped.committed_at))
}

fn retention(
    source: &CallRecordingRetention,
    next: &CallRecordingRetention,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if next.retention_expires_at.is_some_and(|expiry| expiry <= at)
        || source
            .retention_expires_at
            .is_some_and(|old| next.retention_expires_at.is_none_or(|next| next < old))
        || (source.audit_lock == Some(true) && next.audit_lock != Some(true))
        || next.consent_confirmed == Some(false)
        || (source.consent_confirmed == Some(true) && next.consent_confirmed != Some(true))
    {
        return Err(conflict(
            "Capture retention, legal hold or consent cannot be weakened",
        ));
    }
    Ok(())
}

fn retained_result(
    previous: &Value,
    next: Option<&CallRecordingRetention>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let source = previous
        .pointer("/details/artifact/retention")
        .or_else(|| previous.pointer("/details/retention"));
    if let Some(source) = source {
        let source: CallRecordingRetention =
            serde_json::from_value(source.clone()).map_err(PersistenceError::database)?;
        if let Some(next) = next {
            retention(&source, next, at)?;
        } else if source.audit_lock == Some(true) || source.retention_expires_at.is_some() {
            return Err(conflict(
                "Capture result cannot omit retained retention or hold obligations",
            ));
        }
    }
    Ok(())
}

pub(super) async fn start(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let payload: CallRecordingStartPayload =
        serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    let direct = scope::eligible_realm(conn, &event_realm_id, commit.governance_generation)
        .await?
        .ok_or_else(|| conflict("ineligible call scope"))?
        == arkret_models_kernel::events_payloads::realm::RealmPurpose::DirectConversation;
    if direct
        && !matches!(
            payload.capture_producer,
            CaptureProducer::ParticipantEndpoint { .. }
        )
    {
        return Err(conflict("Direct capture requires a participant endpoint"));
    }
    let action = if payload.capture_kind == RecordingCaptureKind::Transcript {
        arkret_wire::CapabilityActionId::CALL_TRANSCRIBE
    } else {
        arkret_wire::CapabilityActionId::CALL_RECORD
    };
    cut.require_call_actions(conn, event, commit, prepared, &[action])
        .await
        .map_err(|error| {
            if payload.capture_kind == RecordingCaptureKind::Recording
                && error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied)
            {
                return PersistenceError::Conflict(format!(
                    "{}: recording is outside the producer's policy or capability",
                    arkret_wire::ReasonCode::RECORDING_DENIED,
                ));
            }
            error
        })?;
    let current = read_before_in_connection(
        conn,
        &event_realm_id,
        &payload.call_id,
        &event.actor_id,
        Some(&event.event_id),
        true,
    )
    .await?
    .ok_or_else(|| conflict("Capture Call is not visible"))?;
    if current.scope_ref != event.scope_ref
        || current.lifecycle != CallLifecycleState::Active
        || current.generation != commit.governance_generation
    {
        return Err(conflict(
            "Capture requires the active Call's exact accepting stream",
        ));
    }
    match &payload.capture_producer {
        CaptureProducer::MediaService { service_id } => {
            let call_scope = ScopeRef::Call {
                parent_scope: Box::new(event.scope_ref.clone()),
                call_id: payload.call_id.clone(),
            };
            crate::call_state_current_states::check_media_service_decryption_gate_in_connection(
                conn,
                &event_realm_id,
                &call_scope,
                service_id,
                commit.committed_at,
                crate::call_state_current_states::MediaDecryptionMlsContext::RecordingStart,
            )
            .await?;
            let media = media_in_connection(conn, &event_realm_id)
                .await?
                .ok_or_else(|| conflict("Capture media service is unavailable"))?;
            if service_id != &media.service_id {
                return Err(conflict("Capture source is not the assigned media service"));
            }
            if payload.capture_kind == RecordingCaptureKind::Recording
                && media.recording_supported != Some(true)
            {
                return Err(PersistenceError::Conflict(format!(
                    "{}: current media binding does not permit recording",
                    arkret_wire::ReasonCode::RECORDING_DENIED,
                )));
            }
            if payload.capture_kind == RecordingCaptureKind::Transcript
                && media.transcription_supported != Some(true)
            {
                return Err(conflict(
                    "transcription_denied: current media binding does not permit transcription",
                ));
            }
            if current
                .focus
                .as_ref()
                .and_then(|f| f.session_focus.as_ref())
                .is_none_or(|focus| !media.foci.iter().any(|f| f.focus_id == *focus))
            {
                return Err(conflict(
                    "Capture media policy or committed focus is unavailable",
                ));
            }
        }
        CaptureProducer::ParticipantEndpoint { actor_id, endpoint } => {
            if !current.participants.iter().any(|(participant, _)| {
                &participant.actor_id == actor_id && &participant.endpoint == endpoint
            }) {
                return Err(conflict("Capture source has no matching active call leg"));
            }
            require_endpoint_signer(conn, event, commit, &payload.capture_producer).await?;
        }
    }
    start_in_scope(conn, event, commit, &payload).await
}

pub(super) async fn start_in_scope(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallRecordingStartPayload,
) -> PersistenceResult<()> {
    if !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
        .accepts_at(event.created_at, commit.committed_at)
    {
        return Err(conflict("capture Start is too far ahead of commit"));
    }
    retention(
        &payload.capture_metadata.retention,
        &payload.capture_metadata.retention,
        commit.committed_at,
    )?;
    key_source::require_current(conn, event, commit, payload).await?;
    let occupied = sql_query("SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM call_component_current_states WHERE source_stream_ref=$1 AND call_id=$2 AND selector->>'recording_id'=$3 FOR UPDATE")
        .bind::<Jsonb,_>(json!(commit.stream_ref)).bind::<Text,_>(payload.call_id.as_str()).bind::<Text,_>(payload.recording_id.as_str())
        .load::<Axis>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !occupied.is_empty() {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::RecordingStateTransitionInvalid.to_string(),
        ));
    }
    let transcript = payload.capture_kind == RecordingCaptureKind::Transcript;
    let (opening, start_key) = if transcript {
        ("transcribing", "transcript_start_event_id")
    } else {
        ("recording", "recording_start_event_id")
    };
    write(
        conn,
        event,
        commit,
        &payload.call_id,
        &selector(
            payload.capture_kind,
            false,
            &payload.call_id,
            &payload.recording_id,
        ),
        json!(opening),
    )
    .await?;
    let mut details = json!(payload.capture_metadata);
    details[start_key] = json!(event.event_id);
    write(
        conn,
        event,
        commit,
        &payload.call_id,
        &selector(
            payload.capture_kind,
            true,
            &payload.call_id,
            &payload.recording_id,
        ),
        json!({"status":"pending","details":details}),
    )
    .await
}

pub(super) async fn transitions(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallStatePayload,
    current: &coland_storage::CallCurrentCut,
) -> PersistenceResult<()> {
    scoped_transitions(conn, event, commit, payload, Some(current)).await
}

pub(super) async fn scoped_transitions(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallStatePayload,
    current: Option<&coland_storage::CallCurrentCut>,
) -> PersistenceResult<()> {
    if (payload.recording_transition.is_some() || payload.transcript_transition.is_some())
        && !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(event.created_at, commit.committed_at)
    {
        return Err(conflict("capture transition is too far ahead of commit"));
    }
    if payload
        .recording_transition
        .as_ref()
        .is_some_and(|t| t.timeout_basis.is_some())
        || payload
            .transcript_transition
            .as_ref()
            .is_some_and(|t| t.timeout_basis.is_some())
    {
        return Err(invalid(
            "Only the governing service may close a capture on timeout",
        ));
    }
    if let Some(transition) = &payload.recording_transition {
        crate::boxed_future(|| {
            transition_recording(conn, event, commit, payload, transition, current)
        })
        .await?;
    }
    if let Some(transition) = &payload.transcript_transition {
        crate::boxed_future(|| {
            transition_transcript(conn, event, commit, payload, transition, current)
        })
        .await?;
    }
    Ok(())
}

async fn result_basis(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    call: &CallId,
    segment: &CallRecordingId,
    transcript: bool,
    expected: &arkret_wire::StreamCommitId,
) -> PersistenceResult<(Event, CallRecordingStartPayload, EventId, Axis)> {
    let kind = if transcript {
        RecordingCaptureKind::Transcript
    } else {
        RecordingCaptureKind::Recording
    };
    let state = axis(
        conn,
        &commit.stream_ref,
        &selector(kind, false, call, segment),
    )
    .await?
    .ok_or_else(|| conflict("Capture state is absent"))?;
    let result = axis(
        conn,
        &commit.stream_ref,
        &selector(kind, true, call, segment),
    )
    .await?
    .ok_or_else(|| conflict("Capture result is absent"))?;
    if state.value != json!("stopped") || result.value.get("status") != Some(&json!("pending")) {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::RecordingStateTransitionInvalid.to_string(),
        ));
    }
    if event.scope_ref != commit.stream_ref.scope_ref()
        || result.current_commit_id != expected.as_str()
        || result.source_stream_ref != json!(commit.stream_ref)
        || result.current_stream_position >= commit.stream_position as i64
        || state.current_stream_position >= commit.stream_position as i64
    {
        return Err(conflict("Capture result revision changed"));
    }
    let (stop, stopped_at) =
        stop_source(conn, &state, call, segment, transcript, &commit.stream_ref).await?;
    if commit.committed_at < stopped_at
        || commit.committed_at.duration_since(stopped_at)
            >= jiff::SignedDuration::from_millis(120_000)
    {
        return Err(conflict("Capture finalization window closed"));
    }
    let (start, opening) = original_start(conn, call, segment, &commit.stream_ref).await?;
    if (opening.capture_kind == RecordingCaptureKind::Transcript) != transcript {
        return Err(invalid("Capture result kind differs from original start"));
    }
    Ok((start, opening, stop, result))
}

async fn stop(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    call: &CallId,
    segment: &CallRecordingId,
    transcript: bool,
) -> PersistenceResult<()> {
    let kind = if transcript {
        RecordingCaptureKind::Transcript
    } else {
        RecordingCaptureKind::Recording
    };
    let key = selector(kind, false, call, segment);
    let current = axis(conn, &commit.stream_ref, &key)
        .await?
        .ok_or_else(|| conflict("Capture state is absent"))?;
    if current.value
        != json!(if transcript {
            "transcribing"
        } else {
            "recording"
        })
    {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::RecordingStateTransitionInvalid.to_string(),
        ));
    }
    if current.source_stream_ref != json!(commit.stream_ref)
        || current.current_stream_position >= commit.stream_position as i64
    {
        return Err(conflict("Capture belongs to another stream or revision"));
    }
    let (_, opening) = original_start(conn, call, segment, &commit.stream_ref).await?;
    if (opening.capture_kind == RecordingCaptureKind::Transcript) != transcript {
        return Err(invalid("Capture stop kind differs"));
    }
    write(conn, event, commit, call, &key, json!("stopped")).await
}

async fn transition_recording(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallStatePayload,
    transition: &CallRecordingTransition,
    current: Option<&coland_storage::CallCurrentCut>,
) -> PersistenceResult<()> {
    if transition.to == CallRecordingState::Stopped {
        return stop(
            conn,
            event,
            commit,
            &payload.call_id,
            &transition.recording_id,
            false,
        )
        .await;
    }
    let expected = transition
        .expected_commit_id
        .as_ref()
        .ok_or_else(|| invalid("Capture result has no expected commit"))?;
    let (start, opening, stop_id, old) = result_basis(
        conn,
        event,
        commit,
        &payload.call_id,
        &transition.recording_id,
        false,
        expected,
    )
    .await?;
    let details = transition
        .capture_metadata
        .as_ref()
        .ok_or_else(|| invalid("Recording result details are absent"))?;
    if transition.to == CallRecordingState::Ready {
        retained_result(
            &old.value,
            details
                .artifact
                .as_ref()
                .map(|artifact| &artifact.retention),
            commit.committed_at,
        )?;
        let artifact = details
            .artifact
            .as_ref()
            .ok_or_else(|| invalid("Recording artifact is absent"))?;
        validate_recording_artifact(
            conn, commit, &start, &opening, current, artifact, &old.value,
        )
        .await?;
        crate::boxed_future(|| {
            require_capture_initiator(
                conn,
                event,
                commit,
                &start,
                artifact.recording_initiator_capability_ref.as_ref(),
            )
        })
        .await?;
        require_ready_producer(conn, event, commit, &opening, &artifact.produced_by).await?;
        if event.applet_id.is_none()
            && let CaptureProducer::MediaService { service_id } = &artifact.produced_by
        {
            let frozen = CaptureBlobArtifact::Recording(Box::new(artifact.clone()));
            frozen
                .validate_service(service_id)
                .map_err(|_| invalid("Invalid service capture artifact"))?;
            require_capture_upload(conn, commit, &start.event_id, &stop_id, &frozen).await?;
        }
        Box::pin(require_deposit(conn, &start, &opening, commit)).await?;
    } else {
        if old.value.get("status") == Some(&json!("ready")) {
            return Err(conflict(
                "A recording failure cannot erase the published artifact and audit obligations",
            ));
        }
        if details.recording_stop_event_id.as_ref() != Some(&stop_id)
            || details
                .recording_start_event_id
                .as_ref()
                .is_some_and(|id| id != &start.event_id)
        {
            return Err(conflict(
                "Recording failure source differs from native capture",
            ));
        }
        require_capture_failure_producer(conn, event, commit, &opening).await?;
    }
    let status = if transition.to == CallRecordingState::Ready {
        "ready"
    } else {
        "failed"
    };
    write(
        conn,
        event,
        commit,
        &payload.call_id,
        &selector(
            RecordingCaptureKind::Recording,
            true,
            &payload.call_id,
            &transition.recording_id,
        ),
        json!({"status":status,"details":details}),
    )
    .await
}

async fn transition_transcript(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallStatePayload,
    transition: &CallTranscriptTransition,
    current: Option<&coland_storage::CallCurrentCut>,
) -> PersistenceResult<()> {
    if transition.to == CallTranscriptState::Stopped {
        return stop(
            conn,
            event,
            commit,
            &payload.call_id,
            &transition.recording_id,
            true,
        )
        .await;
    }
    let expected = transition
        .expected_commit_id
        .as_ref()
        .ok_or_else(|| invalid("Transcript result has no expected commit"))?;
    let (start, opening, stop_id, old) = result_basis(
        conn,
        event,
        commit,
        &payload.call_id,
        &transition.recording_id,
        true,
        expected,
    )
    .await?;
    let details = transition
        .capture_metadata
        .as_ref()
        .ok_or_else(|| invalid("Transcript result details are absent"))?;
    let status = if transition.to == CallTranscriptState::Ready {
        let artifact = details
            .artifact
            .as_ref()
            .ok_or_else(|| invalid("Transcript artifact is absent"))?;
        retained_result(&old.value, Some(&artifact.retention), commit.committed_at)?;
        crate::boxed_future(|| {
            validate_transcript_artifact(
                conn, commit, &start, &opening, current, artifact, &old.value,
            )
        })
        .await?;
        crate::boxed_future(|| {
            require_capture_initiator(
                conn,
                event,
                commit,
                &start,
                artifact.transcript_initiator_capability_ref.as_ref(),
            )
        })
        .await?;
        require_ready_producer(conn, event, commit, &opening, &artifact.produced_by).await?;
        if event.applet_id.is_none()
            && let CaptureProducer::MediaService { service_id } = &artifact.produced_by
        {
            let frozen = CaptureBlobArtifact::Transcript(Box::new(artifact.clone()));
            frozen
                .validate_service(service_id)
                .map_err(|_| invalid("Invalid service capture artifact"))?;
            require_capture_upload(conn, commit, &start.event_id, &stop_id, &frozen).await?;
        }
        Box::pin(require_deposit(conn, &start, &opening, commit)).await?;
        "ready"
    } else {
        if details.transcript_start_event_id.as_ref() != Some(&start.event_id)
            || details.transcript_stop_event_id.as_ref() != Some(&stop_id)
        {
            return Err(conflict(
                "Transcript result source differs from native capture",
            ));
        }
        if old.value.get("status") == Some(&json!("ready")) {
            return Err(conflict(
                "A transcript failure cannot erase a published artifact",
            ));
        }
        require_capture_failure_producer(conn, event, commit, &opening).await?;
        "failed"
    };
    write(
        conn,
        event,
        commit,
        &payload.call_id,
        &selector(
            RecordingCaptureKind::Transcript,
            true,
            &payload.call_id,
            &transition.recording_id,
        ),
        json!({"status":status,"details":details}),
    )
    .await
}

async fn require_endpoint_signer(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    producer: &CaptureProducer,
) -> PersistenceResult<()> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    use arkret_wire::EndpointId;
    let CaptureProducer::ParticipantEndpoint { actor_id, endpoint } = producer else {
        return Err(invalid("Expected a participant capture"));
    };
    let source =
        crate::producer_signer_keys::producer_source_for_commit_in_connection(conn, event, commit)
            .await?;
    let signed = match (source.as_ref(), endpoint) {
        (Some(Fact::AccountDevice(fact)), EndpointId::Device { device_id }) => {
            &fact.actor == actor_id && &fact.device_id == device_id
        }
        (Some(Fact::RealmDevice(fact)), EndpointId::Device { device_id }) => {
            &fact.actor_id == actor_id && &fact.device_id == device_id
        }
        (
            Some(Fact::AgentRuntime(fact)),
            EndpointId::AgentRuntime {
                verification_method,
            },
        ) => &fact.actor_id == actor_id && &fact.verification_method == verification_method,
        _ => false,
    };
    if !signed || event.actual_signer() != actor_id || &event.actor_id != actor_id {
        return Err(conflict(
            "Capture signer differs from the exact producing endpoint",
        ));
    }
    Ok(())
}

async fn require_capture_origin(
    conn: &mut AsyncPgConnection,
    current: Option<&coland_storage::CallCurrentCut>,
    opening: &CallRecordingStartPayload,
    origin: &CaptureOrigin,
) -> PersistenceResult<()> {
    if origin.producer() != opening.capture_producer {
        return Err(conflict(
            "Encryption origin differs from the opening capture source",
        ));
    }
    let Some(current) = current else {
        return if matches!(origin, CaptureOrigin::ParticipantEndpoint { .. }) {
            Ok(())
        } else {
            Err(conflict("private capture requires an endpoint"))
        };
    };
    origin
        .validate_for_scope(&current.scope_ref)
        .map_err(PersistenceError::wire_validation)?;
    let CaptureOrigin::MediaService {
        focus_id,
        media_service_id,
    } = origin
    else {
        return Ok(());
    };
    let media = media_in_connection(
        conn,
        current
            .scope_ref
            .require_realm_id()
            .map_err(PersistenceError::wire_validation)?,
    )
    .await?
    .ok_or_else(|| conflict("Capture service unavailable"))?;
    let supported = match opening.capture_kind {
        RecordingCaptureKind::Recording => media.recording_supported,
        RecordingCaptureKind::Transcript => media.transcription_supported,
    };
    if supported != Some(true)
        || media_service_id != &media.service_id
        || current
            .focus
            .as_ref()
            .and_then(|f| f.session_focus.as_ref())
            .is_none_or(|focus| focus.as_str() != focus_id)
        || !media
            .foci
            .iter()
            .any(|focus| focus.focus_id.as_str() == focus_id)
    {
        return Err(conflict(
            "Capture service or focus differs from the authorized assignment",
        ));
    }
    Ok(())
}

async fn require_capture_failure_producer(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    start: &CallRecordingStartPayload,
) -> PersistenceResult<()> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    let CaptureProducer::MediaService { service_id } = &start.capture_producer else {
        return require_endpoint_signer(conn, event, commit, &start.capture_producer).await;
    };
    let source =
        crate::producer_signer_keys::producer_source_for_commit_in_connection(conn, event, commit)
            .await?;
    let actor = match source.as_ref() {
        Some(Fact::Service(fact)) => &fact.actor,
        Some(Fact::CallService(fact)) if fact.key.media_assignment_ref.is_some() => &fact.actor,
        _ => {
            return Err(conflict(
                "Capture failure has no actual authorized service producer source",
            ));
        }
    };
    if actor.require_signing_principal_id()? != service_id || actor != event.actual_signer() {
        return Err(conflict(
            "Capture failure producer differs from the original recorder",
        ));
    }
    Ok(())
}

async fn validate_recording_artifact(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    start: &Event,
    opening: &CallRecordingStartPayload,
    current: Option<&coland_storage::CallCurrentCut>,
    artifact: &CallRecordingArtifact,
    previous: &Value,
) -> PersistenceResult<()> {
    artifact.validate().map_err(|e| invalid(&e.to_string()))?;
    artifact
        .encryption
        .validate_start_binding(&start.event_id, opening)
        .map_err(|e| conflict(&e.to_string()))?;
    require_capture_origin(conn, current, opening, &artifact.encryption.context.origin).await?;
    if artifact.scope_ref != commit.stream_ref.scope_ref()
        || artifact.call_id != opening.call_id
        || artifact.recording_id != opening.recording_id
        || artifact.recording_start_event_id != start.event_id
        || artifact.produced_by != opening.capture_producer
        || opening.capture_metadata.key_ref.as_ref() != Some(&artifact.encryption.key_ref)
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(start.created_at, artifact.created_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(artifact.created_at, commit.committed_at)
    {
        return Err(conflict(
            "Recording artifact differs from original capture or current media policy",
        ));
    }
    retention(
        &opening.capture_metadata.retention,
        &artifact.retention,
        commit.committed_at,
    )?;
    if let Some(old) = previous.pointer("/details/artifact") {
        let old: CallRecordingArtifact =
            serde_json::from_value(old.clone()).map_err(PersistenceError::database)?;
        retention(&old.retention, &artifact.retention, commit.committed_at)?;
        if &old != artifact {
            return Err(conflict(
                "Ordinary recording result cannot rewrite the original Blob, encryption or audit obligations",
            ));
        }
    }
    validate_artifact_storage(
        conn,
        commit,
        &artifact.blob_ref,
        artifact.size_bytes,
        artifact.retention_policy_id.as_ref(),
        artifact.retention.audit_lock,
    )
    .await
}

async fn validate_transcript_artifact(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    start: &Event,
    opening: &CallRecordingStartPayload,
    current: Option<&coland_storage::CallCurrentCut>,
    artifact: &CallTranscriptArtifact,
    previous: &Value,
) -> PersistenceResult<()> {
    artifact.validate().map_err(|e| invalid(&e.to_string()))?;
    require_capture_origin(conn, current, opening, &artifact.encryption.context.origin).await?;
    if artifact.scope_ref != commit.stream_ref.scope_ref()
        || artifact.call_id != opening.call_id
        || artifact.recording_id != opening.recording_id
        || artifact.transcript_start_event_id != start.event_id
        || artifact.produced_by != opening.capture_producer
        || opening.capture_metadata.key_ref.as_ref() != Some(&artifact.encryption.key_ref)
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(start.created_at, artifact.created_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(artifact.created_at, commit.committed_at)
    {
        return Err(conflict(
            "Transcript artifact differs from original capture or assigned media policy",
        ));
    }
    retention(
        &opening.capture_metadata.retention,
        &artifact.retention,
        commit.committed_at,
    )?;
    if let Some(old) = previous.pointer("/details/artifact") {
        let old: CallTranscriptArtifact =
            serde_json::from_value(old.clone()).map_err(PersistenceError::database)?;
        if &old != artifact {
            return Err(conflict(
                "Ordinary transcript result cannot rewrite its original ciphertext or audit obligations",
            ));
        }
    }
    validate_artifact_storage(
        conn,
        commit,
        &artifact.blob_ref,
        artifact.size_bytes,
        artifact.retention_policy_id.as_ref(),
        artifact.retention.audit_lock,
    )
    .await
}

async fn validate_artifact_storage(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    blob_ref: &BlobRef,
    size_bytes: u64,
    retention_policy: Option<&PolicyId>,
    audit_lock: Option<bool>,
) -> PersistenceResult<()> {
    if let Some(policy) = retention_policy {
        let row = sql_query("SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM (SELECT p.value,c.stream_ref AS source_stream_ref,p.current_commit_id,p.current_stream_position FROM policy_current_states p JOIN stream_commits c ON c.commit_id=p.current_commit_id AND c.realm_id=p.realm_id AND c.stream_position=p.current_stream_position WHERE p.realm_id=$1 AND p.policy_id=$2) p")
            .bind::<Text,_>(commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(policy.as_str()).get_result::<Axis>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        if row.is_none() {
            return Err(conflict("Capture retention policy current is unavailable"));
        }
    }
    let blob = crate::blobs::blob_for_delivery_in_connection(conn, blob_ref)
        .await?
        .ok_or_else(|| conflict("Capture Blob has not entered the Arkret pipeline"))?;
    if blob.redacted
        || blob.scope_ref.as_ref() != Some(&commit.stream_ref.scope_ref())
        || blob.visibility != arkret_models_collaboration::objects::blob::BlobVisibility::RealmBound
        || blob.encryption.is_none()
        || blob.size_bytes < 0
        || blob.size_bytes as u64 != size_bytes
        || blob.media_type != "application/octet-stream"
        || blob_ref.as_str() != format!("ak:blob:sha256:{}", blob.sha256)
        || (blob.legal_hold && audit_lock != Some(true))
    {
        return Err(conflict(
            "Capture artifact differs from its authenticated encrypted Blob",
        ));
    }
    let storage_stream = blob.encryption.is_some_and(|encryption| {
        matches!(
            encryption.scheme,
            arkret_models_collaboration::objects::blob::BlobStorageEncryptionScheme::StreamV1
        )
    });
    if !storage_stream {
        return Err(conflict(
            "Capture encryption algorithm differs from the stored ciphertext envelope",
        ));
    }
    // This checks public ciphertext metadata, never the E2EE plaintext or AEAD tag.
    Ok(())
}

// Only an authorized private commit can link a stored object to this Ready.
// Match the native Stop via its original event, never via a caller's receipt.
async fn require_capture_upload(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    start: &EventId,
    stop: &EventId,
    artifact: &CaptureBlobArtifact,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Upload {
        #[diesel(sql_type = Text)]
        blob_ref: String,
    }
    let (governor, _) = commit
        .signature
        .verification_method
        .as_str()
        .split_once('#')
        .ok_or_else(|| invalid("Capture governor method has no key fragment"))?;
    let producer = match artifact {
        CaptureBlobArtifact::Recording(a) => &a.produced_by,
        CaptureBlobArtifact::Transcript(a) => &a.produced_by,
    };
    let CaptureProducer::MediaService { service_id } = producer else {
        return Err(upload::denied());
    };
    let realm = commit.stream_ref.realm_id().ok_or_else(upload::denied)?;
    if !media_capture_permitted(conn, realm, service_id, commit.committed_at).await? {
        return Err(upload::denied());
    }
    let upload = sql_query(
        "SELECT u.blob_ref FROM capture_blob_commits u
         JOIN stream_commits c ON c.commit_id = u.stopped_state_commit_id
         JOIN blobs b ON b.id = u.blob_ref AND NOT b.redacted
            AND b.capture_bytes IS NOT NULL AND b.size_bytes = u.size_bytes
         WHERE u.start_event_id = $1 AND u.artifact = $2
           AND c.stream_ref = $3 AND c.commit_json->>'event_id' = $4
           AND u.governor_did = $5 AND u.governance_generation = $6::numeric
           AND u.committed_at >= c.committed_at
           AND u.committed_at < c.committed_at + interval '120 seconds'
           AND u.source_service_id = $8 AND octet_length(b.capture_bytes)=u.size_bytes
           AND u.blob_ref='ak:blob:sha256:' || encode(sha256(b.capture_bytes),'hex')
           AND u.committed_at <= $7 FOR SHARE OF u,b",
    )
    .bind::<Text, _>(start.as_str())
    .bind::<Jsonb, _>(json!(artifact))
    .bind::<Jsonb, _>(json!(commit.stream_ref))
    .bind::<Text, _>(stop.as_str())
    .bind::<Text, _>(governor)
    .bind::<Text, _>(commit.governance_generation.to_string())
    .bind::<Timestamptz, _>(commit.committed_at)
    .bind::<Text, _>(service_id.as_str())
    .get_result::<Upload>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if !upload.is_some_and(|row| row.blob_ref == artifact.commitment().0.as_str()) {
        return Err(conflict("Missing authorized capture upload for this Ready"));
    }
    Ok(())
}

async fn require_ready_producer(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    opening: &CallRecordingStartPayload,
    produced_by: &CaptureProducer,
) -> PersistenceResult<()> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    if produced_by != &opening.capture_producer {
        return Err(conflict("Capture producer changed"));
    }
    let CaptureProducer::MediaService { service_id } = produced_by else {
        return require_endpoint_signer(conn, event, commit, produced_by).await;
    };
    let fact =
        crate::producer_signer_keys::producer_source_for_commit_in_connection(conn, event, commit)
            .await?;
    let actor = match fact.as_ref() {
        // The native Applet UoW has already verified the actual Service proof,
        // installation and current grant before handing us the immutable fact.
        Some(Fact::Service(fact)) if event.applet_id.is_some() => &fact.actor,
        Some(Fact::CallService(fact)) if event.applet_id.is_none() => {
            let Some(assignment) = fact.key.media_assignment_ref.as_ref() else {
                return Err(conflict(
                    "Native governor authority cannot publish a media capture",
                ));
            };
            let row = sql_query("SELECT e.envelope,c.commit_json FROM realm_media_service_current_states m
                 JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id
                    AND c.stream_position=m.current_stream_position AND c.stream_ref=m.source_stream_ref
                 JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
                 WHERE m.realm_id=$1 AND e.kind='ak.realm.settings.update' AND e.envelope->'payload'->'settings'->'media_service'=m.value")
                .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).get_result::<Source>(&mut *conn)
                .await.optional().map_err(PersistenceError::database)?
                .ok_or_else(|| conflict("Current capture media assignment cannot be resolved"))?;
            let original: Event =
                serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
            let accepted: StreamCommit =
                serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?;
            if assignment.event_id != original.event_id
                || assignment.event_id != accepted.event_ref
                || assignment.commit_id != accepted.commit_id
                || assignment.stream_ref != accepted.stream_ref
                || assignment.stream_position != accepted.stream_position
            {
                return Err(conflict(
                    "Original capture signature has no exact current media assignment",
                ));
            }
            &fact.actor
        }
        _ => {
            return Err(conflict(
                "Capture result has no actual accepted Service producer source",
            ));
        }
    };
    if actor != event.actual_signer() || actor.require_signing_principal_id()? != service_id {
        return Err(conflict(
            "Capture result signer differs from its original recorder",
        ));
    }
    Ok(())
}

async fn require_capture_initiator(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    start: &Event,
    grant: Option<&GrantId>,
) -> PersistenceResult<()> {
    let native = if crate::sidecar_authority_cut::private_id(conn, &commit.stream_ref.scope_ref())
        .await?
        .is_some()
    {
        true
    } else {
        match &commit.stream_ref {
            StreamRef::Realm { realm_id } => scope::eligible_realm(
                conn,
                realm_id,
                commit.governance_generation,
            )
            .await?
            .ok_or_else(|| conflict("ineligible call scope"))?
                == arkret_models_kernel::events_payloads::realm::RealmPurpose::DirectConversation,
            _ => return Err(conflict("unsupported call parent")),
        }
    };
    if native {
        return if grant.is_none() && start.actor_id == event.actor_id {
            Ok(())
        } else {
            Err(conflict("native capture authority differs from Start"))
        };
    }
    let grant = grant.ok_or_else(|| conflict("missing original capture grant"))?;
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let cited = crate::boxed_future(|| {
        source_authority::require_source(conn, start, grant, commit.committed_at)
    })
    .await?;
    // The cited grant must already have been accepted when capture started;
    // acquiring a grant afterwards cannot retroactively invent provenance.
    let grant_event = grant.as_str().replacen("ak:grant:", "ak:event:", 1);
    let existed = sql_query("SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk JOIN canonical_events s ON s.envelope->>'event_id'=$3 AND s.state='committed' JOIN stream_commits sc ON sc.event_pk=s.pk AND sc.realm_id=c.realm_id WHERE e.realm_id=$1 AND e.envelope->>'event_id'=$2 AND e.state='committed' AND c.committed_at<=sc.committed_at")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(grant_event).bind::<Text,_>(start.event_id.as_str())
        .get_result::<Source>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if start
        .authorization_ref
        .as_ref()
        .is_some_and(|reference| reference.as_str() != grant.as_str())
    {
        return Err(conflict(
            "Capture initiator grant was not an accepted source of the original start",
        ));
    }
    let source = existed
        .ok_or_else(|| conflict("Capture initiator grant was not accepted before capture"))?;
    let source_event: Event =
        serde_json::from_value(source.envelope).map_err(PersistenceError::database)?;
    let source_commit: StreamCommit =
        serde_json::from_value(source.commit_json).map_err(PersistenceError::database)?;
    let original: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
        serde_json::from_value(json!(source_event.payload)).map_err(PersistenceError::database)?;
    let current_body =
        arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody {
            schema: cited.schema.clone(),
            realm_id: cited.realm_id.clone(),
            issuer_id: cited.issuer_id.clone(),
            subject: cited.subject.clone(),
            actions: cited.actions.clone(),
            resources: cited.resources.clone(),
            constraints: cited.constraints.clone().into(),
            issued_at: cited.issued_at,
            issuer_authority_refs: cited.issuer_authority_refs.clone(),
        };
    if source_event.kind != EventKind::CapabilityGrant
        || source_event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
        || source_commit.event_ref != source_event.event_id
        || *source_commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
        || arkret_wire::GrantId::from_event_id(&source_event.event_id) != *grant
        || source_event.actor_id != current_body.issuer_id
        || arkret_canonical::canonical_json_bytes(&original.grant)
            .map_err(PersistenceError::database)?
            != arkret_canonical::canonical_json_bytes(&current_body)
                .map_err(PersistenceError::database)?
    {
        return Err(conflict(
            "Capture initiator capability differs from its immutable accepted grant",
        ));
    }
    Ok(())
}

/// A published capture is readable only through the original accepted segment.
/// The caller checks the current session, scope ACL and Blob lifecycle as well.
pub(crate) async fn capture_blob_access(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    actor: &arkret_wire::ActorId,
    endpoint: &arkret_wire::EndpointId,
    reference: &BlobRef,
) -> PersistenceResult<Option<bool>> {
    let stream = StreamRef::from_scope(scope, None).map_err(PersistenceError::wire_validation)?;
    // Look up the original first. A missing current row must not reclassify a
    // previously published capture as a normal message attachment.
    let rows=sql_query("SELECT e.envelope,c.commit_json
        FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.stream_ref=$1 AND e.kind='ak.call.state' AND e.state='committed'
          AND (e.envelope#>>'{payload,recording_transition,capture_metadata,artifact,blob_ref}'=$2
            OR e.envelope#>>'{payload,transcript_transition,capture_metadata,artifact,blob_ref}'=$2)")
        .bind::<Jsonb,_>(json!(stream)).bind::<Text,_>(reference.as_str())
        .load::<Source>(&mut *conn).await.map_err(PersistenceError::database)?;
    if rows.is_empty() {
        let private = sql_query("SELECT EXISTS(SELECT 1 FROM blobs WHERE id=$1 AND storage_backend='capture') AS present")
            .bind::<Text,_>(reference.as_str()).get_result::<crate::query_rows::ExistsRow>(conn)
            .await.map_err(PersistenceError::database)?.present;
        return Ok(private.then_some(false));
    }
    for row in rows {
        let (event, commit) = decode_source(row, &stream)?;
        let payload: CallStatePayload =
            serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
        payload.validate().map_err(invalid)?;
        let (kind, segment, start_id, expiry, source) =
            if let Some(t) = &payload.recording_transition {
                let Some(a) = t
                    .capture_metadata
                    .as_ref()
                    .and_then(|m| m.artifact.as_ref())
                else {
                    return Ok(Some(false));
                };
                if t.to != CallRecordingState::Ready
                    || a.deletion_audit
                        .as_ref()
                        .is_some_and(|d| d.status == CallRecordingDeletionStatus::Completed)
                {
                    return Ok(Some(false));
                }
                (
                    RecordingCaptureKind::Recording,
                    &t.recording_id,
                    &a.recording_start_event_id,
                    a.retention.retention_expires_at,
                    json!(a),
                )
            } else if let Some(t) = &payload.transcript_transition {
                let Some(a) = t
                    .capture_metadata
                    .as_ref()
                    .and_then(|m| m.artifact.as_ref())
                else {
                    return Ok(Some(false));
                };
                if t.to != CallTranscriptState::Ready
                    || a.deletion_audit
                        .as_ref()
                        .is_some_and(|d| d.status == CallRecordingDeletionStatus::Completed)
                {
                    return Ok(Some(false));
                }
                (
                    RecordingCaptureKind::Transcript,
                    &t.recording_id,
                    &a.transcript_start_event_id,
                    a.retention.retention_expires_at,
                    json!(a),
                )
            } else {
                return Ok(Some(false));
            };
        if expiry.is_some_and(|t| t <= arkret_canonical::Timestamp::now())
            || source["scope_ref"] != json!(scope)
            || source["blob_ref"] != json!(reference)
        {
            return Ok(Some(false));
        }
        let key = selector(kind, true, &payload.call_id, segment);
        let Some(ready) = read_axis(conn, &stream, &key, false).await? else {
            return Ok(Some(false));
        };
        if ready.current_commit_id != commit.commit_id.as_str()
            || ready.current_stream_position != commit.stream_position as i64
            || ready.value["status"] != "ready"
            || ready.value["details"]["artifact"] != source
        {
            return Ok(Some(false));
        }
        let (start, opening) = original_start(conn, &payload.call_id, segment, &stream).await?;
        if &start.event_id != start_id
            || opening.capture_kind != kind
            || source["produced_by"] != json!(opening.capture_producer)
        {
            return Ok(Some(false));
        }
        if let Some(ref sidecar_id) = crate::sidecar_authority_cut::private_id(conn, scope).await? {
            let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            let Some(owner) =
                crate::sidecar_access::controller_account_in_connection(conn, &project, sidecar_id)
                    .await?
            else {
                return Ok(Some(false));
            };
            if actor.as_account_id() == Some(&owner) {
                continue;
            }
            let Some(floor) = crate::sidecar_authority_cut::caller_floor_in_connection(
                conn, &project, sidecar_id, actor,
            )
            .await?
            else {
                return Ok(Some(false));
            };
            // Replaying a matching Join after re-admission cannot grant an
            // earlier segment. Select the last accepted leg change before Start.
            let joined=sql_query("WITH opening AS (
                SELECT c.stream_position FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk
                WHERE c.stream_ref=$1 AND e.envelope->>'event_id'=$2 AND e.state='committed')
                SELECT COALESCE((SELECT e.envelope#>>'{payload,roster_delta,operation}'='join'
                FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk, opening s
                WHERE c.stream_ref=$1 AND c.stream_position >= $3 AND c.stream_position<s.stream_position
                  AND e.state='committed' AND e.kind='ak.call.state' AND e.envelope#>>'{payload,call_id}'=$4
                  AND COALESCE(e.envelope#>'{payload,roster_delta,participant,actor_id}',e.envelope#>'{payload,roster_delta,actor_id}')=$5
                  AND COALESCE(e.envelope#>'{payload,roster_delta,participant,endpoint}',e.envelope#>'{payload,roster_delta,endpoint}')=$6
                ORDER BY c.stream_position DESC LIMIT 1),false) AS present")
                .bind::<Jsonb,_>(json!(stream)).bind::<Text,_>(start_id.as_str())
                .bind::<BigInt,_>(i64::try_from(floor.oldest_position).map_err(PersistenceError::database)?)
                .bind::<Text,_>(payload.call_id.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(endpoint))
                .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
            if !joined {
                return Ok(Some(false));
            }
        } else if let ScopeRef::Realm { realm_id } = scope {
            if Box::pin(super::read_before_in_connection(
                conn,
                realm_id,
                &payload.call_id,
                actor,
                None,
                false,
            ))
            .await?
            .is_none()
            {
                return Ok(Some(false));
            }
        } else {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

pub(crate) fn index_for(
    start: &Event,
    opening: &CallRecordingStartPayload,
) -> PersistenceResult<Value> {
    let ScopeRef::Realm { realm_id } = &start.scope_ref else {
        return Err(conflict("private segment required"));
    };
    let key = opening
        .capture_metadata
        .key_ref
        .as_ref()
        .ok_or_else(|| conflict("missing original capture key source"))?;
    let item = arkret_models_crypto::SecretStorageContentIndex::capture(
        arkret_models_crypto::CallCaptureSegmentCoordinates {
            realm_id: realm_id.clone(),
            call_id: opening.call_id.clone(),
            recording_id: opening.recording_id.clone(),
            capture_kind: opening.capture_kind,
            start_event_ref: start.event_id.clone(),
            call_group_state_ref: key.group_state_ref.clone(),
        },
    );
    item.validate().map_err(PersistenceError::wire_validation)?;
    Ok(json!(item))
}

pub(crate) async fn require_pending(
    conn: &mut AsyncPgConnection,
    original: &StreamCommit,
    opening: &CallRecordingStartPayload,
) -> PersistenceResult<()> {
    let stream = &original.stream_ref;
    let call = &opening.call_id;
    let segment = &opening.recording_id;
    let kind = opening.capture_kind;
    let state = axis(conn, stream, &selector(kind, false, call, segment))
        .await?
        .ok_or_else(|| conflict("segment unavailable"))?;
    let result = axis(conn, stream, &selector(kind, true, call, segment))
        .await?
        .ok_or_else(|| conflict("capture result unavailable"))?;
    if result.current_commit_id != original.commit_id.as_str()
        || result.value["status"] != "pending"
    {
        return Err(conflict("capture result no longer pending"));
    }
    let (_, at) = stop_source(
        conn,
        &state,
        call,
        segment,
        kind == RecordingCaptureKind::Transcript,
        stream,
    )
    .await?;
    let now = arkret_canonical::Timestamp::now();
    if now < at || now.duration_since(at) >= jiff::SignedDuration::from_secs(120) {
        return Err(conflict("capture finalization window closed"));
    }
    Ok(())
}

async fn require_deposit(
    conn: &mut AsyncPgConnection,
    start: &Event,
    opening: &CallRecordingStartPayload,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let CaptureProducer::ParticipantEndpoint {
        endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        },
        ..
    } = &opening.capture_producer
    else {
        return Ok(());
    };
    let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &start.scope_ref).await?
    else {
        return Ok(());
    };
    let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    let owner = crate::sidecar_access::controller_account_in_connection(conn, &project, sidecar_id)
        .await?
        .ok_or_else(|| conflict("private owner unavailable"))?;
    let recipient =
        super::private::require_owner_recipient(conn, &owner, commit.committed_at).await?;
    let index = index_for(start, opening)?;
    let rows=sql_query("SELECT jsonb_build_array(b.payload,i.writer_admission) AS payload FROM key_backup_identities i
        JOIN key_backups b ON b.id=i.id WHERE i.actor_id=$1 AND i.deleted_at IS NULL
          AND i.content_index=$2 ORDER BY i.admitted_at DESC FOR SHARE OF i,b")
        .bind::<Text,_>(arkret_wire::ActorId::account(owner.clone()).to_string()).bind::<Jsonb,_>(json!([index]))
        .load::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let (backup, admission): (
            arkret_models_crypto::KeyBackup,
            crate::key_backup_authority::BackupWriterAdmission,
        ) = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        if backup.actor_id != arkret_wire::ActorId::account(owner.clone())
            || backup.encryption.recipient_key_ref.as_deref()
                != Some(recipient.backup_hpke.key_agreement_ref.as_str())
            || json!(backup.contents) != json!([index])
            || backup.expires_at.is_some_and(|t| t <= commit.committed_at)
        {
            continue;
        }
        admission.verify_retained_envelope(&backup)?;
        if let Some(agent) = admission.deposit_agent() {
            if Some(agent) != start.actor_id.as_account_id()
                || &backup.signature_proof.verification_method != verification_method
            {
                continue;
            }
        } else if !crate::agent_root_backup::active_owner_replacement(conn, &owner, &backup).await?
        {
            continue;
        }
        if crate::key_backup_authority::verify_current_backup_recipient(
            conn,
            &backup,
            commit.committed_at,
        )
        .await
        .is_ok()
        {
            return Ok(());
        }
    }
    Err(conflict(
        "capture requires an accepted deposit for the current owner recipient",
    ))
}

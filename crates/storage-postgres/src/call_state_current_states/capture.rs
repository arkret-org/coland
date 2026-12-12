//! Native capture admission. Result production never reopens capture permission.
use arkret_models_collaboration::events_payloads::call::{
    CallTranscriptArtifact, CaptureOrigin, CaptureProducer,
};
use arkret_wire::{BlobRef, CurrentSelector, EventId, GrantId, PolicyId, RealmId};
use serde_json::{Value, json};

use super::*;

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
    realm: &RealmId,
    selector: &CurrentSelector,
) -> PersistenceResult<Option<Axis>> {
    let call = match selector {
        CurrentSelector::CallRecordingState { call_id, .. }
        | CurrentSelector::CallRecordingArtifact { call_id, .. }
        | CurrentSelector::CallTranscriptState { call_id, .. }
        | CurrentSelector::CallTranscriptArtifact { call_id, .. } => call_id,
        _ => return Err(invalid("Not a capture current selector")),
    };
    sql_query("SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector=$3 FOR UPDATE")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(call.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(selector).map_err(PersistenceError::database)?)
        .get_result::<Axis>(&mut *conn).await.optional().map_err(PersistenceError::database)
}

async fn write(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    call: &CallId,
    selector: &CurrentSelector,
    value: Value,
) -> PersistenceResult<()> {
    sql_query("INSERT INTO call_component_current_states(realm_id,call_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(realm_id,call_id,selector) DO UPDATE SET source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(call.as_str())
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
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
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

async fn original_start(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    call: &CallId,
    segment: &CallRecordingId,
    stream: &StreamRef,
) -> PersistenceResult<(Event, CallRecordingStartPayload)> {
    let sources = sql_query("SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.realm_id=$1 AND e.state='committed' AND e.kind='ak.call.recording.start' AND e.envelope#>>'{payload,call_id}'=$2 AND e.envelope#>>'{payload,recording_id}'=$3")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(call.as_str()).bind::<Text,_>(segment.as_str())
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
    realm: &RealmId,
    state: &Axis,
    call: &CallId,
    segment: &CallRecordingId,
    transcript: bool,
    stream: &StreamRef,
) -> PersistenceResult<EventId> {
    if state.value != json!("stopped") || state.source_stream_ref != json!(stream) {
        return Err(conflict(
            "Capture result requires the exact native stopped state",
        ));
    }
    let source = sql_query("SELECT e.envelope,c.commit_json FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.realm_id=$1 AND c.commit_id=$2 AND c.stream_position=$3 AND e.state='committed'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(&state.current_commit_id).bind::<BigInt,_>(state.current_stream_position)
        .get_result::<Source>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| conflict("Capture stop native history is unavailable"))?;
    let (event, _) = decode_source(source, stream)?;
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
    Ok(event.event_id)
}

fn retention(
    source: &CallRecordingRetention,
    next: &CallRecordingRetention,
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    if next.retention_expires_at.is_some_and(|expiry| expiry <= at)
        || source
            .retention_expires_at
            .is_some_and(|old| next.retention_expires_at.is_none_or(|next| next < old))
        || (source.audit_lock == Some(true) && next.audit_lock != Some(true))
        || next.consent_confirmed == Some(false)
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
    at: chrono::DateTime<chrono::Utc>,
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
    retention(
        &payload.capture_metadata.retention,
        &payload.capture_metadata.retention,
        commit.committed_at,
    )?;
    key_source::require_current(conn, event, commit, &payload).await?;
    let occupied = sql_query("SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM call_component_current_states WHERE realm_id=$1 AND call_id=$2 AND selector->>'recording_id'=$3 FOR UPDATE")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(payload.call_id.as_str()).bind::<Text,_>(payload.recording_id.as_str())
        .load::<Axis>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !occupied.is_empty() {
        return Err(conflict("Capture segment identifier has already been used"));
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
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let kind = if transcript {
        RecordingCaptureKind::Transcript
    } else {
        RecordingCaptureKind::Recording
    };
    let state = axis(conn, &event_realm_id, &selector(kind, false, call, segment))
        .await?
        .ok_or_else(|| conflict("Capture state is absent"))?;
    let result = axis(conn, &event_realm_id, &selector(kind, true, call, segment))
        .await?
        .ok_or_else(|| conflict("Capture result is absent"))?;
    if result.current_commit_id != expected.as_str()
        || result.source_stream_ref != json!(commit.stream_ref)
        || result.current_stream_position >= commit.stream_position as i64
        || state.current_stream_position >= commit.stream_position as i64
    {
        return Err(conflict("Capture result revision changed"));
    }
    let stop = stop_source(
        conn,
        &event_realm_id,
        &state,
        call,
        segment,
        transcript,
        &commit.stream_ref,
    )
    .await?;
    let (start, opening) =
        original_start(conn, &event_realm_id, call, segment, &commit.stream_ref).await?;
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
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let kind = if transcript {
        RecordingCaptureKind::Transcript
    } else {
        RecordingCaptureKind::Recording
    };
    let key = selector(kind, false, call, segment);
    let current = axis(conn, &event_realm_id, &key)
        .await?
        .ok_or_else(|| conflict("Capture state is absent"))?;
    if current.value
        != json!(if transcript {
            "transcribing"
        } else {
            "recording"
        })
        || current.source_stream_ref != json!(commit.stream_ref)
        || current.current_stream_position >= commit.stream_position as i64
    {
        return Err(conflict(
            "Capture is already stopped or belongs to another stream",
        ));
    }
    let (_, opening) =
        original_start(conn, &event_realm_id, call, segment, &commit.stream_ref).await?;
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
    current: &coland_storage::CallCurrentCut,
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
                &artifact.recording_initiator_capability_ref,
            )
        })
        .await?;
        require_ready_producer(conn, event, commit, &opening, &artifact.produced_by).await?;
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
    current: &coland_storage::CallCurrentCut,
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
                &artifact.transcript_initiator_capability_ref,
            )
        })
        .await?;
        require_ready_producer(conn, event, commit, &opening, &artifact.produced_by).await?;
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
    use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact as Fact;
    use arkret_wire::EndpointId;
    let CaptureProducer::ParticipantEndpoint { actor_id, endpoint } = producer else {
        return Err(invalid("Expected a participant capture"));
    };
    let source = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
        conn, event, commit,
    )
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
    current: &coland_storage::CallCurrentCut,
    opening: &CallRecordingStartPayload,
    origin: &CaptureOrigin,
) -> PersistenceResult<()> {
    if origin.producer() != opening.capture_producer {
        return Err(conflict(
            "Encryption origin differs from the opening capture source",
        ));
    }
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
    use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact as Fact;
    let CaptureProducer::MediaService { service_id } = &start.capture_producer else {
        return require_endpoint_signer(conn, event, commit, &start.capture_producer).await;
    };
    let source = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
        conn, event, commit,
    )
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
    if actor.signing_principal_id() != service_id || actor != event.actual_signer() {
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
    current: &coland_storage::CallCurrentCut,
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
        || artifact.created_at < start.created_at
        || artifact.created_at > commit.committed_at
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
    current: &coland_storage::CallCurrentCut,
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
        || artifact.created_at < start.created_at
        || artifact.created_at > commit.committed_at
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
        || blob.realm_id.as_deref()
            != Some(
                commit
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
            )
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

async fn require_ready_producer(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    opening: &CallRecordingStartPayload,
    produced_by: &CaptureProducer,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact as Fact;
    if produced_by != &opening.capture_producer {
        return Err(conflict("Capture producer changed"));
    }
    let CaptureProducer::MediaService { service_id } = produced_by else {
        return require_endpoint_signer(conn, event, commit, produced_by).await;
    };
    let fact = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
        conn, event, commit,
    )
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
                 WHERE m.realm_id=$1 AND e.kind='ak.realm.media_service'")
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
    if actor != event.actual_signer() || actor.signing_principal_id() != service_id {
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
    grant: &GrantId,
) -> PersistenceResult<()> {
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
    let original: arkret_models_collaboration::events_payloads::CapabilityGrantPayload =
        serde_json::from_value(json!(source_event.payload)).map_err(PersistenceError::database)?;
    let current_body = arkret_models_collaboration::events_payloads::CapabilityGrantCreateBody {
        schema: cited.schema.clone(),
        realm_id: cited.realm_id.clone(),
        issuer_id: cited.issuer_id.clone(),
        subject: cited.subject.clone(),
        actions: cited.actions.clone(),
        resources: cited.resources.clone(),
        constraints: cited.constraints.clone(),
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

use arkret_canonical::Timestamp;
use coland_storage::{CallDeadline, CallDeadlineProducer};

use super::*;

// The original accepted Commit supplies the anchor. Neither the current
// projection's modification time nor the new governor's tenure can reset it.
const DEADLINES: &str = "
    WITH governed AS (
        SELECT gc.stream_ref AS source_stream_ref,a.generation,g.value->>'purpose' AS purpose
        FROM realm_authorities a
        JOIN realm_bootstrap_current_states g ON g.realm_id=a.realm_id
            AND g.state_family='realm_genesis'
            AND (g.value->>'purpose'='collaboration'
                OR (g.value->>'purpose'='direct_conversation' AND a.generation=0))
        JOIN stream_commits gc ON gc.realm_id=a.realm_id AND gc.commit_id=g.current_commit_id
            AND gc.stream_position=g.current_stream_position
            AND gc.stream_ref=jsonb_build_object('kind','realm','realm_id',a.realm_id)
        WHERE a.service_id=$1
      AND NOT EXISTS(SELECT 1 FROM realm_bootstrap_current_states lifecycle WHERE lifecycle.realm_id=a.realm_id
        AND (lifecycle.state_family='realm_tombstone'
            OR lifecycle.state_family='realm_lifecycle' AND lifecycle.value->>'archived'='true'
            OR lifecycle.state_family='realm_lifecycle' AND lifecycle.value->>'frozen'='true'))
      AND NOT EXISTS(SELECT 1 FROM stream_commits change_commit
        JOIN canonical_events change_event ON change_event.pk=change_commit.event_pk
        WHERE change_commit.realm_id=a.realm_id AND change_commit.governance_generation=a.generation
          AND change_event.kind='ak.realm.governance_station.change')
        UNION ALL
        SELECT h.source_stream_ref,0::bigint,'sidecar'
        FROM sidecar_current_states h
        JOIN device_inventory_station local_station ON local_station.singleton
            AND local_station.station_id=h.controller_account_id->>'station_id'
        WHERE local_station.station_id=$1 AND h.value->>'state'='active'
          AND h.source_stream_ref=jsonb_build_object('kind','realm','realm_id',h.sidecar_id)
    )
    SELECT s.source_stream_ref,s.call_id,s.current_commit_id,a.generation,
           s.value->>'to' AS lifecycle,
           CASE WHEN s.value->>'to'='active' THEN r.current_commit_id END AS roster_commit_id,
           CASE s.value->>'to'
             WHEN 'ringing' THEN c.committed_at + interval '60 seconds'
             WHEN 'connecting' THEN c.committed_at + interval '120 seconds'
             WHEN 'active' THEN rc.committed_at + interval '120 seconds'
           END AS expires_at
    FROM call_state_current_states s
    JOIN governed a ON a.source_stream_ref=s.source_stream_ref
    JOIN canonical_events ce ON ce.id=CASE
        WHEN s.create_event_id ~ '^ak:event:[A-Za-z0-9_-]{44}$'
        THEN decode(translate(split_part(s.create_event_id, ':', 3), '-_', '+/'), 'base64') END
        AND ce.realm_id IS NOT DISTINCT FROM s.realm_id AND ce.kind='ak.call.create' AND ce.state='committed'
        AND ce.scope_ref=s.source_stream_ref AND ce.envelope->>'event_id'=s.create_event_id
        AND s.call_id='ak:call:' || split_part(s.create_event_id, ':', 3)
    JOIN stream_commits cc ON cc.event_pk=ce.pk AND cc.realm_id IS NOT DISTINCT FROM s.realm_id
        AND cc.stream_ref=s.source_stream_ref AND cc.stream_position<=s.current_stream_position
        AND (a.purpose='collaboration' OR cc.governance_generation=0)
    JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.realm_id IS NOT DISTINCT FROM s.realm_id
        AND c.stream_ref=s.source_stream_ref AND c.stream_position=s.current_stream_position
    JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
    LEFT JOIN call_component_current_states r ON r.realm_id IS NOT DISTINCT FROM s.realm_id AND r.call_id=s.call_id
        AND r.source_stream_ref=s.source_stream_ref
        AND r.selector=jsonb_build_object('kind','call_roster','call_id',s.call_id)
    LEFT JOIN stream_commits rc ON rc.commit_id=r.current_commit_id AND rc.realm_id IS NOT DISTINCT FROM r.realm_id
        AND rc.stream_ref=r.source_stream_ref AND rc.stream_position=r.current_stream_position
    LEFT JOIN canonical_events re ON re.pk=rc.event_pk AND re.state='committed'
    WHERE (
        s.value->>'to' IN ('ringing','connecting')
        OR (s.value->>'to'='active' AND r.value->'entries'='[]'::jsonb
            AND re.kind='ak.call.state' AND re.envelope#>>'{payload,call_id}'=s.call_id
            AND re.envelope#>'{payload,roster_delta}'=r.value#>'{last_source,value}'
            AND r.value#>>'{last_source,value,operation}'='leave'
            AND rc.commit_id=r.value#>>'{last_source,source_commit,commit_id}'))

      AND (e.kind='ak.call.create' AND e.envelope->>'event_id'=s.create_event_id
             AND e.envelope#>>'{payload,initial_state}'=s.value->>'to'
        OR e.kind='ak.call.state' AND e.envelope#>>'{payload,call_id}'=s.call_id
             AND e.envelope#>>'{payload,state_transition,to}'=s.value->>'to')
";

#[derive(QueryableByName)]
struct DeadlineRow {
    #[diesel(sql_type=Jsonb)]
    source_stream_ref: serde_json::Value,
    #[diesel(sql_type=Text)]
    call_id: String,
    #[diesel(sql_type=Text)]
    current_commit_id: String,
    #[diesel(sql_type=diesel::sql_types::Nullable<Text>)]
    roster_commit_id: Option<String>,
    #[diesel(sql_type=BigInt)]
    generation: i64,
    #[diesel(sql_type=Text)]
    lifecycle: String,
    #[diesel(sql_type=Timestamptz)]
    expires_at: Timestamp,
}

impl DeadlineRow {
    fn basis(self) -> PersistenceResult<CallDeadline> {
        Ok(CallDeadline {
            stream_ref: serde_json::from_value(self.source_stream_ref)
                .map_err(PersistenceError::database)?,
            call_id: self.call_id.parse().map_err(PersistenceError::database)?,
            source_commit: self
                .current_commit_id
                .parse()
                .map_err(PersistenceError::database)?,
            roster_commit: self
                .roster_commit_id
                .map(|value| value.parse())
                .transpose()
                .map_err(PersistenceError::database)?,
            generation: u64::try_from(self.generation).map_err(PersistenceError::database)?,
            from: serde_json::from_value(serde_json::Value::String(self.lifecycle))
                .map_err(PersistenceError::database)?,
            expires_at: self.expires_at,
        })
    }
}

pub(crate) async fn due_call_deadlines(
    conn: &mut AsyncPgConnection,
    issuer: &arkret_wire::DidCoreId,
    now: Timestamp,
) -> PersistenceResult<Vec<CallDeadline>> {
    sql_query(format!(
        "SELECT * FROM ({DEADLINES}) deadlines WHERE expires_at<=$2
         ORDER BY expires_at,source_stream_ref,call_id LIMIT 32"
    ))
    .bind::<Text, _>(issuer.as_str())
    .bind::<Timestamptz, _>(now)
    .get_results::<DeadlineRow>(conn)
    .await
    .map_err(PersistenceError::database)?
    .into_iter()
    .map(DeadlineRow::basis)
    .collect()
}

pub(crate) async fn commit(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    source: &CallDeadlineProducer,
) -> PersistenceResult<()> {
    let basis = &source.basis;
    if crate::sidecar_authority_cut::private_id(conn, &basis.stream_ref.scope_ref())
        .await?
        .is_some()
        && basis.generation == 0
    {
        // The private stream writer holds the owning Sidecar row lock.
    } else if let StreamRef::Realm { realm_id } = &basis.stream_ref {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm_id).await?;
    } else {
        return Err(conflict("Call deadline requires a native Call scope"));
    }
    if event.kind != EventKind::CallState
        || event.scope_ref != basis.stream_ref.scope_ref()
        || commit.stream_ref != basis.stream_ref
        || commit.event_ref != event.event_id
        || commit.signature.verification_method != source.method
        || commit.governance_generation != basis.generation
        || event.created_at < basis.expires_at
        || commit.committed_at < event.created_at
        || event.payload.len() != 2
    {
        return Err(conflict(
            "Call deadline submission differs from its accepted basis",
        ));
    }
    commit
        .validate_content_address()
        .map_err(PersistenceError::database)?;
    let unsigned = arkret_canonical::unsigned_value(commit, &["signature"])
        .map_err(PersistenceError::database)?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &commit.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: source.public_key.to_vec(),
        },
    )
    .map_err(|error| invalid(&error.to_string()))?;
    let payload: CallStatePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    if matches!(payload.roster_delta, Some(CallRosterDelta::Leave { .. })) {
        return Box::pin(super::departure::commit_leave(
            conn, event, commit, source, &payload,
        ))
        .await;
    }
    let Some(transition) = payload.state_transition.as_ref() else {
        return Err(invalid(
            "Call deadline requires an explicit lifecycle delta",
        ));
    };
    if payload.call_id != basis.call_id
        || transition.from != basis.from
        || transition.timeout_basis.as_ref().is_none_or(|signed| {
            signed.expected_commit_id != basis.source_commit
                || signed.governance_generation != basis.generation
                || signed.expected_roster_commit_id != basis.roster_commit
        })
        || !matches!(
            (
                transition.from,
                transition.to,
                transition
                    .failure_reason_code
                    .as_ref()
                    .map(CallCaptureFailureReasonCode::as_str)
            ),
            (
                CallLifecycleState::Ringing,
                CallLifecycleState::Missed,
                None
            ) | (
                CallLifecycleState::Connecting,
                CallLifecycleState::Failed,
                Some("media_negotiation_timeout")
            ) | (CallLifecycleState::Active, CallLifecycleState::Ended, None)
        )
    {
        return Err(invalid(
            "Call deadline transition differs from the authorized transition",
        ));
    }
    let current = sql_query(format!(
        "{DEADLINES} AND s.source_stream_ref=$2 AND s.call_id=$3"
    ))
    .bind::<Text, _>(source.issuer_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(&basis.stream_ref))
    .bind::<Text, _>(basis.call_id.as_str())
    .get_result::<DeadlineRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(DeadlineRow::basis)
    .transpose()?;
    if current.as_ref() != Some(basis) || arkret_canonical::Timestamp::now() < basis.expires_at {
        return Err(conflict(
            "Call deadline or current executor changed before acceptance",
        ));
    }
    write_lifecycle(conn, commit, &basis.call_id, transition).await
}

/// Neither a timer nor a media backend can update the capture axes. Only
/// signed CallState admission consumes one candidate, after reconstructing
/// it again against the then-current governance term and exact segment.
#[derive(QueryableByName)]
struct PendingCapture {
    #[diesel(sql_type=Jsonb)]
    source_stream_ref: serde_json::Value,
    #[diesel(sql_type=Text)]
    call_id: String,
    #[diesel(sql_type=Text)]
    recording_id: String,
}

pub(crate) async fn due_capture_closures(
    conn: &mut AsyncPgConnection,
    issuer: &arkret_wire::DidCoreId,
    now: Timestamp,
) -> PersistenceResult<Vec<coland_storage::CaptureClosure>> {
    let rows = sql_query(
        "SELECT r.source_stream_ref,r.call_id,r.selector->>'recording_id' AS recording_id
        FROM call_component_current_states r
        LEFT JOIN realm_authorities a ON a.realm_id=r.realm_id
        LEFT JOIN sidecar_current_states p ON p.source_stream_ref=r.source_stream_ref
        WHERE r.selector->>'kind' IN ('call_recording_artifact','call_transcript_artifact')
          AND r.value->>'status'='pending'
          AND (a.service_id=$1 OR p.controller_account_id->>'station_id'=$1)
        ORDER BY r.updated_at,r.call_id,recording_id",
    )
    .bind::<Text, _>(issuer.as_str())
    .get_results::<PendingCapture>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut due = Vec::new();
    for row in rows {
        let stream =
            serde_json::from_value(row.source_stream_ref).map_err(PersistenceError::database)?;
        let call = CallId::new(row.call_id).map_err(PersistenceError::database)?;
        let segment = CallRecordingId::new(row.recording_id).map_err(PersistenceError::database)?;
        match Box::pin(capture_closure(conn, &stream, &call, &segment, issuer, now)).await {
            Ok(Some(candidate)) => due.push(candidate),
            Ok(None) => {}
            Err(error) => tracing::debug!(%error,"Capture closure authority unavailable"),
        }
        if due.len() == 32 {
            break;
        }
    }
    Ok(due)
}

#[derive(QueryableByName)]
struct CaptureAxes {
    #[diesel(sql_type=BigInt)]
    generation: i64,
    #[diesel(sql_type=Text)]
    phase: String,
    #[diesel(sql_type=Text)]
    state_commit_id: String,
    #[diesel(sql_type=Text)]
    result_commit_id: String,
    #[diesel(sql_type=Text)]
    lifecycle: String,
    #[diesel(sql_type=Text)]
    phase_event: String,
    #[diesel(sql_type=Timestamptz)]
    phase_time: Timestamp,
    #[diesel(sql_type=diesel::sql_types::Bool)]
    roster_changed: bool,
}

/// Preserve the accepted start and stop across restarts and handoff. A
/// dropped connection or a transient failure to read authority is not a
/// durable loss of permission.
pub(crate) async fn capture_closure(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    call: &CallId,
    segment: &CallRecordingId,
    issuer: &arkret_wire::DidCoreId,
    at: Timestamp,
) -> PersistenceResult<Option<coland_storage::CaptureClosure>> {
    use arkret_wire::EventId;
    let row=sql_query("SELECT CASE WHEN r.realm_id IS NULL THEN 0 ELSE a.generation END AS generation,
        p.value#>>'{}' AS phase,p.current_commit_id AS state_commit_id,r.current_commit_id AS result_commit_id,
        s.value->>'to' AS lifecycle,pe.envelope->>'event_id' AS phase_event,c.committed_at AS phase_time,
        EXISTS(SELECT 1 FROM call_component_current_states m WHERE m.source_stream_ref=r.source_stream_ref
            AND m.call_id=r.call_id AND m.selector->>'kind'='call_roster' AND m.current_stream_position>r.current_stream_position) AS roster_changed
        FROM call_component_current_states r
        JOIN call_component_current_states p ON p.source_stream_ref=r.source_stream_ref
            AND p.call_id=r.call_id AND p.selector->>'recording_id'=r.selector->>'recording_id'
            AND p.selector->>'kind'=CASE r.selector->>'kind' WHEN 'call_recording_artifact' THEN 'call_recording_state'
            WHEN 'call_transcript_artifact' THEN 'call_transcript_state' END
        JOIN call_state_current_states s ON s.source_stream_ref=r.source_stream_ref AND s.call_id=r.call_id
        JOIN stream_commits c ON c.stream_ref=p.source_stream_ref AND c.commit_id=p.current_commit_id
            AND c.stream_position=p.current_stream_position
        JOIN canonical_events pe ON pe.pk=c.event_pk AND pe.state='committed' AND pe.scope_ref=p.source_stream_ref
            AND pe.envelope->'payload'->>'call_id'=p.call_id
        JOIN stream_commits rc ON rc.stream_ref=r.source_stream_ref AND rc.commit_id=r.current_commit_id
            AND rc.stream_position=r.current_stream_position
        JOIN canonical_events re ON re.pk=rc.event_pk AND re.kind='ak.call.recording.start' AND re.state='committed'
            AND re.scope_ref=r.source_stream_ref AND re.envelope->'payload'->>'call_id'=r.call_id
            AND re.envelope->'payload'->>'recording_id'=r.selector->>'recording_id'
        LEFT JOIN realm_authorities a ON a.realm_id=r.realm_id
        LEFT JOIN sidecar_current_states h ON h.source_stream_ref=r.source_stream_ref
        WHERE r.source_stream_ref=$1 AND r.call_id=$2 AND r.selector->>'recording_id'=$3
          AND r.value->>'status'='pending'
          AND (a.service_id=$4 OR h.controller_account_id->>'station_id'=$4)
        FOR UPDATE OF s,p,r")
        .bind::<Jsonb,_>(serde_json::json!(stream)).bind::<Text,_>(call.as_str()).bind::<Text,_>(segment.as_str())
        .bind::<Text,_>(issuer.as_str()).get_result::<CaptureAxes>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    if at < row.phase_time {
        return Ok(None);
    }
    let (start, opening) = capture::original_start(conn, call, segment, stream).await?;
    let generation = u64::try_from(row.generation).map_err(PersistenceError::database)?;
    let transcript = opening.capture_kind == RecordingCaptureKind::Transcript;
    let stopped = row.phase == "stopped";
    let revoked = Box::pin(capture::producer_revoked(conn, &start, &opening, at)).await?;
    let mut timeout_basis = None;
    let mut expected_commit_id = None;
    let mut stop_event = None;
    let mut reason = None;
    if stopped {
        if revoked {
            reason = Some(
                CallCaptureFailureReasonCode::new("policy_revoked")
                    .map_err(PersistenceError::database)?,
            );
        } else if at.duration_since(row.phase_time) >= jiff::SignedDuration::from_secs(120) {
            timeout_basis = Some(CaptureTimeoutBasis {
                stopped_state_commit_id: row
                    .state_commit_id
                    .parse()
                    .map_err(PersistenceError::database)?,
                governance_generation: generation,
            });
            reason = Some(
                CallCaptureFailureReasonCode::new("media_source_unavailable")
                    .map_err(PersistenceError::database)?,
            );
        } else {
            return Ok(None);
        }
        expected_commit_id = Some(
            row.result_commit_id
                .parse()
                .map_err(PersistenceError::database)?,
        );
        stop_event = Some(EventId::new(row.phase_event).map_err(PersistenceError::database)?);
    } else {
        if row.phase
            != if transcript {
                "transcribing"
            } else {
                "recording"
            }
            || row.phase_event != start.event_id.as_str()
        {
            return Ok(None);
        }
        if !revoked && !row.roster_changed && row.lifecycle == "active" {
            let call_scope = ScopeRef::call(stream.scope_ref(), call.clone())
                .map_err(PersistenceError::wire_validation)?;
            let Some(group) = crate::mls_group_current_states::held_current_value_in_connection(
                conn,
                &call_scope,
                None,
            )
            .await?
            else {
                return Ok(None);
            };
            let original = opening
                .capture_metadata
                .key_ref
                .as_ref()
                .ok_or_else(|| invalid("Missing capture key basis"))?
                .group_state_ref
                .event_id()
                .map_err(PersistenceError::database)?;
            if group.effective_scope != call_scope
                || (group.current_mls_commit_event_ref == original
                    && group.current_key_access_revision == group.covered_key_access_revision)
            {
                return Ok(None);
            }
        }
    }
    let mut body = CallStatePayload {
        call_id: call.clone(),
        state_transition: None,
        focus: None,
        recording_transition: None,
        transcript_transition: None,
        roster_delta: None,
        moderation_delta: None,
    };
    if transcript {
        body.transcript_transition = Some(CallTranscriptTransition {
            recording_id: segment.clone(),
            from: if stopped {
                CallTranscriptTransitionFrom::Stopped
            } else {
                CallTranscriptTransitionFrom::Transcribing
            },
            to: if stopped {
                CallTranscriptState::Failed
            } else {
                CallTranscriptState::Stopped
            },
            timeout_basis,
            expected_commit_id,
            capture_metadata: stopped.then(|| CallTranscriptMetadata {
                transcript_start_event_id: Some(start.event_id),
                transcript_stop_event_id: stop_event,
                failure_reason_code: reason,
                ..Default::default()
            }),
        });
    } else {
        body.recording_transition = Some(CallRecordingTransition {
            recording_id: segment.clone(),
            from: if stopped {
                CallRecordingTransitionFrom::Stopped
            } else {
                CallRecordingTransitionFrom::Recording
            },
            to: if stopped {
                CallRecordingState::Failed
            } else {
                CallRecordingState::Stopped
            },
            timeout_basis,
            expected_commit_id,
            capture_metadata: stopped.then(|| CallRecordingMetadata {
                recording_start_event_id: Some(start.event_id),
                recording_stop_event_id: stop_event,
                failure_reason_code: reason,
                ..Default::default()
            }),
        });
    }
    body.validate().map_err(invalid)?;
    Ok(Some(coland_storage::CaptureClosure {
        stream_ref: stream.clone(),
        generation,
        body,
    }))
}

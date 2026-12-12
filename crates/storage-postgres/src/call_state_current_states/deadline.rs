use chrono::{DateTime, Utc};
use coland_storage::{CallDeadline, CallDeadlineProducer};

use super::*;

// The original accepted Commit supplies the anchor. Neither the current
// projection's modification time nor the new governor's tenure can reset it.
const DEADLINES: &str = "
    SELECT s.realm_id,s.call_id,s.current_commit_id,a.generation,
           s.value->>'to' AS lifecycle,
           CASE WHEN s.value->>'to'='active' THEN r.current_commit_id END AS roster_commit_id,
           CASE s.value->>'to'
             WHEN 'ringing' THEN c.committed_at + interval '60 seconds'
             WHEN 'connecting' THEN c.committed_at + interval '120 seconds'
             WHEN 'active' THEN rc.committed_at + interval '120 seconds'
           END AS expires_at
    FROM call_state_current_states s
    JOIN realm_authorities a ON a.realm_id=s.realm_id
    JOIN realm_bootstrap_current_states g ON g.realm_id=s.realm_id
        AND g.state_family='realm_genesis'
        AND (g.value->>'purpose'='collaboration'
            OR (g.value->>'purpose'='direct_conversation' AND a.generation=0))
    JOIN stream_commits gc ON gc.realm_id=s.realm_id AND gc.commit_id=g.current_commit_id
        AND gc.stream_position=g.current_stream_position AND gc.stream_ref=s.source_stream_ref
    JOIN canonical_events ce ON ce.id=CASE
        WHEN s.create_event_id ~ '^ak:event:[A-Za-z0-9_-]{44}$'
        THEN decode(translate(split_part(s.create_event_id, ':', 3), '-_', '+/'), 'base64') END
        AND ce.realm_id=s.realm_id AND ce.kind='ak.call.create' AND ce.state='committed'
        AND ce.scope_ref=s.source_stream_ref AND ce.envelope->>'event_id'=s.create_event_id
        AND s.call_id='ak:call:' || split_part(s.create_event_id, ':', 3)
    JOIN stream_commits cc ON cc.event_pk=ce.pk AND cc.realm_id=s.realm_id
        AND cc.stream_ref=s.source_stream_ref AND cc.stream_position<=s.current_stream_position
        AND (g.value->>'purpose'<>'direct_conversation' OR cc.governance_generation=0)
    JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.realm_id=s.realm_id
        AND c.stream_ref=s.source_stream_ref AND c.stream_position=s.current_stream_position
    JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
    LEFT JOIN call_component_current_states r ON r.realm_id=s.realm_id AND r.call_id=s.call_id
        AND r.source_stream_ref=s.source_stream_ref
        AND r.selector=jsonb_build_object('kind','call_roster','call_id',s.call_id)
    LEFT JOIN stream_commits rc ON rc.commit_id=r.current_commit_id AND rc.realm_id=r.realm_id
        AND rc.stream_ref=r.source_stream_ref AND rc.stream_position=r.current_stream_position
    LEFT JOIN canonical_events re ON re.pk=rc.event_pk AND re.state='committed'
    WHERE a.service_id=$1
      AND s.source_stream_ref=jsonb_build_object('kind','realm','realm_id',s.realm_id)
      AND (
        s.value->>'to' IN ('ringing','connecting')
        OR (s.value->>'to'='active' AND r.value->'entries'='[]'::jsonb
            AND re.kind='ak.call.state' AND re.envelope#>>'{payload,call_id}'=s.call_id
            AND re.envelope#>'{payload,roster_delta}'=r.value#>'{last_source,value}'
            AND r.value#>>'{last_source,value,operation}'='leave'
            AND rc.commit_id=r.value#>>'{last_source,source_commit,commit_id}'))

      AND NOT EXISTS(SELECT 1 FROM realm_bootstrap_current_states lifecycle WHERE lifecycle.realm_id=a.realm_id
        AND (lifecycle.state_family='realm_tombstone'
            OR lifecycle.state_family='realm_archive' AND lifecycle.value->>'archived'='true'
            OR lifecycle.state_family='realm_freeze' AND lifecycle.value->>'frozen'='true'))
      AND NOT EXISTS(SELECT 1 FROM stream_commits change_commit
        JOIN canonical_events change_event ON change_event.pk=change_commit.event_pk
        WHERE change_commit.realm_id=a.realm_id AND change_commit.governance_generation=a.generation
          AND change_event.kind='ak.realm.governance_station.change')
      AND (e.kind='ak.call.create' AND e.envelope->>'event_id'=s.create_event_id
             AND e.envelope#>>'{payload,initial_state}'=s.value->>'to'
        OR e.kind='ak.call.state' AND e.envelope#>>'{payload,call_id}'=s.call_id
             AND e.envelope#>>'{payload,state_transition,to}'=s.value->>'to')
";

#[derive(QueryableByName)]
struct DeadlineRow {
    #[diesel(sql_type=Text)]
    realm_id: String,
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
    expires_at: DateTime<Utc>,
}

impl DeadlineRow {
    fn basis(self) -> PersistenceResult<CallDeadline> {
        Ok(CallDeadline {
            realm_id: self.realm_id.parse().map_err(PersistenceError::database)?,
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
    now: DateTime<Utc>,
) -> PersistenceResult<Vec<CallDeadline>> {
    sql_query(format!(
        "SELECT * FROM ({DEADLINES}) deadlines WHERE expires_at<=$2
         ORDER BY expires_at,realm_id,call_id LIMIT 32"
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

pub(super) async fn commit(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    source: &CallDeadlineProducer,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let basis = &source.basis;
    let expected_stream =
        StreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?;
    if event.kind != EventKind::CallState
        || event_realm_id != basis.realm_id
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: basis.realm_id.clone(),
            })
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != basis.realm_id
        || commit.stream_ref != expected_stream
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
        .verify_commit_id_matches_content()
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
    let current = sql_query(format!("{DEADLINES} AND s.realm_id=$2 AND s.call_id=$3"))
        .bind::<Text, _>(source.issuer_id.as_str())
        .bind::<Text, _>(basis.realm_id.as_str())
        .bind::<Text, _>(basis.call_id.as_str())
        .get_result::<DeadlineRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(DeadlineRow::basis)
        .transpose()?;
    if current.as_ref() != Some(basis) || Utc::now() < basis.expires_at {
        return Err(conflict(
            "Call deadline or current executor changed before acceptance",
        ));
    }
    write_lifecycle(conn, commit, &basis.call_id, transition).await
}

use chrono::{DateTime, Utc};
use coland_storage::{CallDeadline, CallDeadlineProducer};

use super::*;

// The original lifecycle Event supplies the anchor. Neither the current
// projection's modification time nor the new governor's tenure can reset it.
const DEADLINES: &str = "
    SELECT s.realm_id,s.call_id,s.current_commit_id,a.generation,
           s.value->>'to' AS lifecycle,
           (e.envelope->>'created_at')::timestamptz
             + CASE s.value->>'to' WHEN 'ringing' THEN interval '60 seconds'
                                  WHEN 'connecting' THEN interval '120 seconds' END AS expires_at
    FROM call_state_current_states s
    JOIN realm_authorities a ON a.realm_id=s.realm_id
    JOIN realm_commits c ON c.commit_id=s.current_commit_id AND c.realm_id=s.realm_id
        AND c.stream_ref=s.source_stream_ref AND c.stream_position=s.current_stream_position
    JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
    LEFT JOIN call_component_current_states f ON f.realm_id=s.realm_id AND f.call_id=s.call_id
        AND f.source_stream_ref=s.source_stream_ref
        AND f.selector=jsonb_build_object('kind','call_focus','call_id',s.call_id)
    LEFT JOIN realm_media_service_current_states m ON m.realm_id=s.realm_id
    WHERE a.service_id=$1 AND s.value->>'to' IN ('ringing','connecting')
      AND NOT EXISTS(SELECT 1 FROM realm_bootstrap_current_states lifecycle WHERE lifecycle.realm_id=a.realm_id
        AND (lifecycle.state_family='realm_tombstone'
            OR lifecycle.state_family='realm_archive' AND lifecycle.value->>'archived'='true'
            OR lifecycle.state_family='realm_freeze' AND lifecycle.value->>'frozen'='true'))
      AND NOT EXISTS(SELECT 1 FROM realm_commits change_commit
        JOIN canonical_events change_event ON change_event.pk=change_commit.event_pk
        WHERE change_commit.realm_id=a.realm_id AND change_commit.governance_generation=a.generation
          AND change_event.kind='ak.realm.governance_station.change')
      AND (f.value->>'session_focus' IS NULL OR
        (m.value->>'service_id'=$1 AND EXISTS(SELECT 1 FROM jsonb_array_elements(m.value->'foci') focus
           WHERE focus->>'focus_id'=f.value->>'session_focus')))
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
    commit: &RealmCommit,
    source: &CallDeadlineProducer,
) -> PersistenceResult<()> {
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event.realm_id).await?;
    let basis = &source.basis;
    let expected_stream =
        CommitStreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?;
    if event.kind != EventKind::CallState
        || event.realm_id != basis.realm_id
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: basis.realm_id.clone(),
            })
        || commit.realm_id != basis.realm_id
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
        arkret_wire::DetachedSignatureContext::RealmCommit,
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
            )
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

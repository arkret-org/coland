//! Only positive authority facts can trigger a station-signed departure.
//! Failure to renew a lease or contact a project is never such a fact.
use arkret_canonical::Timestamp;
use coland_storage::{CallDeadline, CallDeadlineProducer, CallDeparture};
use serde_json::json;

use super::*;

pub(crate) async fn due_call_departures(
    conn: &mut AsyncPgConnection,
    issuer: &arkret_wire::DidCoreId,
    now: Timestamp,
) -> PersistenceResult<Vec<CallDeparture>> {
    candidates(conn, issuer, now, None).await
}

async fn candidates(
    conn: &mut AsyncPgConnection,
    issuer: &arkret_wire::DidCoreId,
    at: Timestamp,
    only: Option<&CallDeadline>,
) -> PersistenceResult<Vec<CallDeparture>> {
    let rows=sql_query("SELECT jsonb_build_array(s.source_stream_ref,s.call_id,s.value->'to',
        CASE WHEN sc.sidecar_id IS NOT NULL THEN 0 ELSE a.generation END,
        r.current_commit_id,r.value,sc.source_realm_id) AS payload
        FROM call_state_current_states s
        JOIN call_component_current_states r ON r.source_stream_ref=s.source_stream_ref
          AND r.call_id=s.call_id AND r.selector->>'kind'='call_roster'
        LEFT JOIN realm_authorities a ON a.realm_id=s.realm_id
        LEFT JOIN sidecar_current_states sc ON sc.source_stream_ref=s.source_stream_ref
        WHERE s.value->>'to' IN ('connecting','active','ringing')
        AND (CASE WHEN sc.sidecar_id IS NULL THEN a.service_id ELSE sc.controller_account_id->>'station_id' END)=$1
        AND ($2 IS NULL OR s.call_id=$2) AND r.value->'entries'<>'[]'::jsonb
        ORDER BY s.call_id FOR SHARE OF s,r")
        .bind::<Text,_>(issuer.as_str()).bind::<diesel::sql_types::Nullable<Text>,_>(only.map(|b|b.call_id.as_str()))
        .load::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut result = Vec::new();
    for row in rows {
        let (stream, call, from, generation, revision, roster, project): (
            StreamRef,
            CallId,
            CallLifecycleState,
            u64,
            arkret_wire::StreamCommitId,
            CallRosterCurrentValue,
            Option<arkret_wire::RealmId>,
        ) = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let StreamRef::Realm { ref realm_id } = stream else {
            continue;
        };
        if revision != roster.last_source.source_commit.commit_id {
            continue;
        }
        for (participant, join) in roster
            .active_participants()
            .map_err(PersistenceError::database)?
        {
            if join.stream_ref != stream || join.committed_at > at {
                continue;
            }
            let basis = CallDeadline {
                stream_ref: stream.clone(),
                call_id: call.clone(),
                from,
                generation,
                roster_commit: Some(revision.clone()),
                source_commit: join.commit_id.clone(),
                expires_at: join.committed_at,
            };
            if only.is_some_and(|current| current != &basis) {
                continue;
            }
            if lost(
                conn,
                realm_id,
                project.as_ref(),
                issuer,
                &participant,
                &join,
                at,
            )
            .await?
            {
                result.push(CallDeparture {
                    basis,
                    actor: participant.actor_id,
                    endpoint: participant.endpoint,
                });
                // The next leave needs a new roster revision.
                break;
            }
        }
    }
    Ok(result)
}

async fn disabled(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<bool> {
    sql_query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))")
        .bind::<Text, _>(format!("account-status:{}:{account}", account.station_id))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let row=sql_query("SELECT to_jsonb(true) AS payload WHERE EXISTS(
        SELECT 1 FROM accounts a LEFT JOIN account_lifecycle l ON l.account_pk=a.pk
        WHERE a.principal_id=$1 AND a.station_id=$2 AND
            (a.disabled_at IS NOT NULL OR l.state IN ('deactivated','erasure_pending','erased')) FOR SHARE OF a
    ) OR EXISTS(SELECT 1 FROM (SELECT DISTINCT ON (account_authority_id) record
        FROM account_status_replica_records WHERE account_id=$3
        ORDER BY account_authority_id,status_sequence DESC) heads
        WHERE record->>'status' IN ('deactivated','erasure_pending'))")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .bind::<Jsonb,_>(json!(account)).get_result::<crate::JsonPayloadRow>(conn)
        .await.optional().map_err(PersistenceError::database)?;
    Ok(row.is_some())
}

pub(super) async fn lost(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    project: Option<&arkret_wire::RealmId>,
    issuer: &arkret_wire::DidCoreId,
    participant: &CallParticipant,
    join: &StreamCommit,
    at: Timestamp,
) -> PersistenceResult<bool> {
    let actor = &participant.actor_id;
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    let Some(original) =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &join.event_ref)
            .await?
    else {
        return Ok(false);
    };
    if original.commit != *join || original.event.actor_id != *actor {
        return Ok(false);
    }
    let fact = crate::producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        &original.event,
        join,
    )
    .await?;
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    if disabled(conn, account).await? {
        return Ok(true);
    }
    match &participant.endpoint {
        arkret_wire::EndpointId::Device { device_id } => {
            use crate::pcr_device_status_fold::PcrDeviceLifecycle as Lifecycle;
            let Some(Fact::AccountDevice(source)) = fact else {
                return Ok(false);
            };
            if source.device_id != *device_id || source.actor != *actor {
                return Ok(false);
            }
            if &account.station_id == issuer
                && let Some(status) =
                    crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
                        conn, account, device_id, at,
                    )
                    .await
                    .map_err(crate::PgTransactionError::into_persistence)?
            {
                if matches!(
                    status.lifecycle,
                    Lifecycle::Revoked | Lifecycle::GenerationFenced | Lifecycle::Expired
                ) || status
                    .authority
                    .authorization
                    .as_ref()
                    .is_some_and(|current| {
                        current.event_id != source.key.authorization_ref.event_id
                    })
                {
                    return Ok(true);
                }
            }
            let revoked=sql_query("SELECT to_jsonb(true) AS payload FROM device_revocation_targets
                WHERE selector=$1 AND committed_at<=$2 LIMIT 1")
                .bind::<Jsonb,_>(json!({"principal_id":account.principal_id,"station_id":account.station_id,"device_id":device_id,"authorization_ref":source.key.authorization_ref}))
                .bind::<Timestamptz,_>(at)
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if revoked.is_some() {
                return Ok(true);
            }
        }
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => {
            let Some(Fact::AgentRuntime(source)) = fact else {
                return Ok(false);
            };
            if source.actor_id != *actor || source.verification_method != *verification_method {
                return Ok(false);
            }
            let inactive = sql_query(
                "SELECT to_jsonb(true) AS payload FROM agent_status_current_states s
                
                WHERE s.actor_id=$2 AND (s.value#>>'{}' IN ('paused','deactivated') OR EXISTS (
                    SELECT 1 FROM agent_key_current_states k
                    JOIN canonical_events ka ON ka.envelope->>'event_id'=$1
                      AND ka.state='committed' AND ka.kind='ak.agent.key.authorize'
                    WHERE k.agent_id=s.agent_id AND k.realm_id=s.realm_id
                      AND k.agent_key_id=ka.envelope#>>'{payload,key_id}'
                      AND ka.envelope#>'{payload,public_key,verification_method}'=$3
                      AND (k.value->>'tag_id' IS DISTINCT FROM ((ka.envelope->>'event_id')||':1')
                        OR (ka.envelope#>>'{payload,expires_at}')::timestamptz<=$4)
                )) LIMIT 1 FOR SHARE OF s",
            )
            .bind::<Text, _>(source.authorization_event_ref.as_str())
            .bind::<Jsonb, _>(json!(actor))
            .bind::<Jsonb, _>(json!(verification_method))
            .bind::<Timestamptz, _>(at)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            if inactive.is_some() {
                return Ok(true);
            }
        }
    }
    if let Some(project) = project {
        if matches!(
            participant.endpoint,
            arkret_wire::EndpointId::AgentRuntime { .. }
        ) {
            let scope = join.stream_ref.scope_ref();
            let key = crate::mls_group_current_states::scope_key(&scope)?;
            let Some(group) = crate::mls_group_current_states::locked_group(conn, &key).await?
            else {
                return Ok(false);
            };
            let active = sql_query("SELECT binding AS payload FROM mls_endpoint_current_bindings
                WHERE scope_key=$1 AND current_event_ref=$2 AND actor_id=$3 AND binding->'endpoint'=$4 FOR SHARE")
                .bind::<Text,_>(&key)
                .bind::<Text,_>(group.value.current_mls_commit_event_ref.as_str())
                .bind::<Jsonb,_>(json!(actor))
                .bind::<Jsonb,_>(json!(participant.endpoint))
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await.optional().map_err(PersistenceError::database)?;
            if active.is_none() {
                return Ok(true);
            }
        }
        if crate::project_head::require_current(conn, project, issuer)
            .await
            .is_err()
        {
            return Ok(false);
        }
    }
    let project_realm = project.unwrap_or(realm);
    let membership=sql_query("SELECT jsonb_build_array(m.membership,e.envelope#>'{payload,agent_controller_binding}',c.stream_position) AS payload
        FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE m.realm_id=$1 AND m.member_id=$2 AND c.committed_at<=$3 FOR SHARE OF m")
        .bind::<Text,_>(project_realm.as_str()).bind::<Text,_>(actor.to_string()).bind::<Timestamptz,_>(at)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = membership else {
        return Ok(false);
    };
    if matches!(row.payload[0].as_str(), Some("leave" | "ban"))
        || (project.is_none()
            && row.payload[2]
                .as_u64()
                .is_some_and(|pos| pos > join.stream_position))
    {
        return Ok(true);
    }
    let binding = &row.payload[1];
    if binding.is_null() {
        return Ok(false);
    }
    let controller: arkret_wire::AccountId =
        serde_json::from_value(binding["controller_account_id"].clone())
            .map_err(PersistenceError::database)?;
    if disabled(conn, &controller).await? {
        return Ok(true);
    }
    let owner = arkret_wire::ActorId::account(controller);
    let mismatch = sql_query(
        "SELECT to_jsonb(true) AS payload FROM member_state_current_states m
        JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE m.realm_id=$1 AND m.member_id=$2 AND c.committed_at<=$3
        AND (m.membership<>'join' OR e.envelope->'event_id'<>$4) FOR SHARE OF m",
    )
    .bind::<Text, _>(project_realm.as_str())
    .bind::<Text, _>(owner.to_string())
    .bind::<Timestamptz, _>(at)
    .bind::<Jsonb, _>(&binding["controller_membership_generation_ref"])
    .get_result::<crate::JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    Ok(mismatch.is_some())
}

pub(super) async fn commit_leave(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    source: &CallDeadlineProducer,
    payload: &CallStatePayload,
) -> PersistenceResult<()> {
    let Some(CallRosterDelta::Leave {
        actor_id,
        endpoint,
        expected_commit_id,
        end_if_empty: None,
    }) = &payload.roster_delta
    else {
        return Err(invalid("station departure requires leave"));
    };
    if payload.call_id != source.basis.call_id
        || source.basis.roster_commit.as_ref() != Some(expected_commit_id)
        || !candidates(
            conn,
            &source.issuer_id,
            commit.committed_at,
            Some(&source.basis),
        )
        .await?
        .iter()
        .any(|leg| leg.actor == *actor_id && leg.endpoint == *endpoint)
    {
        return Err(conflict(
            "Call leg, roster or authority loss changed before admission",
        ));
    }
    sql_query("DELETE FROM call_leases WHERE roster_join_commit_id=$1")
        .bind::<Text, _>(source.basis.source_commit.as_str())
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    write_axes(conn, event, commit, payload, None).await
}

//! Ephemeral grants to the authenticated endpoint. Neither a queued Signal
//! nor a stored token is a source of authority for a renewal.
use arkret_canonical::Timestamp;
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::SignalStreamFrame;
use arkret_wire::{ActorId, CapabilityActionId as Action, EndpointId, EventId};
use serde_json::json;

use super::*;

type AgentSession<'a> = Option<(&'a [String], &'a arkret_models_identity::SessionGrantScope)>;

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    issuer: &str,
    actor: &ActorId,
    endpoint: &EndpointId,
    expires: Timestamp,
    session: AgentSession<'_>,
) -> PersistenceResult<Vec<SignalStreamFrame>> {
    let now = arkret_canonical::Timestamp::now();
    if expires <= now || actor.as_account_id().is_none() {
        return Ok(vec![]);
    }
    let rows=sql_query("SELECT jsonb_build_array(s.source_stream_ref,s.call_id,r.value) AS payload
 FROM call_state_current_states s JOIN call_component_current_states r
 ON r.source_stream_ref=s.source_stream_ref AND r.call_id=s.call_id AND r.selector->>'kind'='call_roster'
 LEFT JOIN realm_authorities a ON a.realm_id=s.realm_id
 WHERE s.value->>'to' IN ('connecting','active')
 AND (a.service_id=$1 OR EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=s.realm_id AND sc.source_stream_ref=s.source_stream_ref AND sc.controller_account_id->>'station_id'=$1))
 AND r.value->'entries' @> $2 ORDER BY s.call_id FOR SHARE OF s,r")
 .bind::<Text,_>(issuer).bind::<Jsonb,_>(json!([{"value":{"operation":"join","participant":{"actor_id":actor,"endpoint":endpoint}}}]))
 .load::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut frames = Vec::new();
    for row in rows {
        let (stream, call, roster): (StreamRef, CallId, CallRosterCurrentValue) =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let Some((participant, join)) = roster
            .active_participants()
            .map_err(PersistenceError::database)?
            .into_iter()
            .find(|(p, _)| p.actor_id == *actor && p.endpoint == *endpoint)
        else {
            continue;
        };
        if join.stream_ref != stream {
            continue;
        }
        let StreamRef::Realm { realm_id } = &stream else {
            continue;
        };
        let private = crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref()).await?;
        let project = if let Some(sidecar) = private {
            Some(crate::sidecar_authority_cut::source_project(conn, &sidecar).await?)
        } else {
            None
        };
        let service = arkret_wire::DidCoreId::new(issuer).map_err(PersistenceError::database)?;
        if Box::pin(super::departure::lost(
            conn,
            realm_id,
            project.as_ref(),
            &service,
            &participant,
            &join,
            now,
        ))
        .await?
        {
            continue;
        }
        let leg = Leg {
            issuer,
            actor,
            endpoint,
            session,
            issued_at: now,
            expires,
            call,
            join,
            participant,
        };
        match Box::pin(leg.issue(conn)).await {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) | Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(frames)
}

struct Leg<'a> {
    issuer: &'a str,
    actor: &'a ActorId,
    endpoint: &'a EndpointId,
    session: AgentSession<'a>,
    issued_at: Timestamp,
    expires: Timestamp,
    call: CallId,
    join: StreamCommit,
    participant: CallParticipant,
}

/// A periodic renewal can race ahead of the Welcome. For a local P2P
/// answer, only the receipt for the exact answering leg proves installation.
/// This is independent of the recipient's queue acknowledgement.
async fn local_answer_installed(
    conn: &mut AsyncPgConnection,
    issuer: &str,
    cut: &coland_storage::CallCurrentCut,
    key: &str,
) -> PersistenceResult<bool> {
    if cut.lifecycle != CallLifecycleState::Connecting
        || cut.participants.len() != 2
        || cut
            .focus
            .as_ref()
            .is_some_and(|focus| focus.mode != CallMode::P2p || focus.session_focus.is_some())
    {
        return Ok(true);
    }
    for (participant, join) in &cut.participants {
        if participant.answer_invitation.is_none()
            || participant
                .actor_id
                .fixed_route_service_id()
                .is_none_or(|id| id.as_str() != issuer)
        {
            continue;
        }
        let installed = sql_query(
            "SELECT EXISTS (SELECT 1 FROM mls_roster_add_claims a
             JOIN keypackage_claim_welcome_bindings b USING (claim_id,commit_event_ref)
             WHERE a.scope_key=$1 AND a.claim_attestation->>'target_membership_commit_id'=$2
               AND a.claim_attestation->'actor_id'=$3 AND a.claim_attestation->'endpoint'=$4
               AND b.consume_receipt IS NOT NULL) AS present",
        )
        .bind::<Text, _>(key)
        .bind::<Text, _>(join.commit_id.as_str())
        .bind::<Jsonb, _>(json!(participant.actor_id))
        .bind::<Jsonb, _>(json!(participant.endpoint))
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if !installed.present {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Leg<'_> {
    async fn issue(
        &self,
        conn: &mut AsyncPgConnection,
    ) -> PersistenceResult<Option<SignalStreamFrame>> {
        let Some(account) = self.actor.as_account_id() else {
            return Ok(None);
        };
        let parent = self.join.stream_ref.scope_ref();
        let scope = ScopeRef::Call {
            parent_scope: Box::new(parent.clone()),
            call_id: self.call.clone(),
        };
        let key = crate::mls_group_current_states::scope_key(&scope)?;
        let Some(group) = crate::mls_group_current_states::locked_group(conn, &key).await? else {
            return Ok(None);
        };
        let group = group.value;
        if group.effective_scope != scope
            || group.current_key_access_revision != group.covered_key_access_revision
        {
            return Ok(None);
        }
        let rows=sql_query("SELECT binding->'authorization_event_id' AS payload FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND current_event_ref=$2 AND actor_id=$3 AND binding->'endpoint'=$4 FOR SHARE")
 .bind::<Text,_>(&key).bind::<Text,_>(group.current_mls_commit_event_ref.as_str()).bind::<Jsonb,_>(json!(self.actor)).bind::<Jsonb,_>(json!(self.endpoint))
 .load::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let [leaf] = rows.as_slice() else {
            return Ok(None);
        };
        let authorization: EventId =
            serde_json::from_value(leaf.payload.clone()).map_err(PersistenceError::database)?;
        if !crate::sidecar_mls_readiness::endpoint_current_in_connection(
            conn,
            account,
            self.endpoint,
            &authorization,
        )
        .await?
        {
            return Ok(None);
        }
        let Some(original) =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, &authorization)
                .await?
        else {
            return Ok(None);
        };
        let mut until = self.expires.min(
            self.issued_at
                + jiff::SignedDuration::from_millis(
                    arkret_wire::ProtocolTimeToleranceScenario::CallMediaLease
                        .rule()
                        .max_lifetime_ms
                        .expect("media lease lifetime"),
                ),
        );
        if let Some(v) = json!(original.event.payload)
            .get("expires_at")
            .filter(|v| !v.is_null())
        {
            until =
                until.min(serde_json::from_value(v.clone()).map_err(PersistenceError::database)?);
        }
        let mut media = self
            .participant
            .signed_media()
            .map_err(PersistenceError::database)?;
        let realm = match &parent {
            ScopeRef::Realm { realm_id } => {
                if let Some(ref sidecar_id) =
                    crate::sidecar_authority_cut::private_id(conn, &parent).await?
                {
                    let realm =
                        crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
                    let Some(cut) =
                        crate::sidecar_access::cut_in_connection(conn, &realm, sidecar_id).await?
                    else {
                        return Ok(None);
                    };
                    let owner = &cut.controller_account_id;
                    if owner.station_id.as_str() != self.issuer {
                        return Ok(None);
                    }
                    crate::project_head::require_current(conn, &realm, &owner.station_id).await?;
                    let Some(floor) = crate::sidecar_authority_cut::caller_floor_in_connection(
                        conn, &realm, sidecar_id, self.actor,
                    )
                    .await?
                    else {
                        return Ok(None);
                    };
                    if floor.oldest_position > self.join.stream_position {
                        return Ok(None);
                    }
                    if let EndpointId::AgentRuntime {
                        verification_method,
                    } = self.endpoint
                    {
                        if !crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(conn,&cut,Some((&account.principal_id,verification_method,Some(&authorization)))).await?.contains(&account.principal_id){return Ok(None);}
                        if self.participant.answer_invitation.is_none() {
                            let Some(permission) =
                                super::private::permission(conn, &cut, account).await?
                            else {
                                return Ok(None);
                            };
                            if !permission.call_initiate_allowed {
                                return Ok(None);
                            }
                            media.audio &= permission.allowed_call_media.audio;
                            media.video &= permission.allowed_call_media.video;
                            media.screen &= permission.allowed_call_media.screen;
                        }
                    } else if account != owner {
                        return Ok(None);
                    }
                    #[derive(diesel::QueryableByName)]
                    struct ProjectDeadline {
                        #[diesel(sql_type = Timestamptz)]
                        valid_until: Timestamp,
                    }
                    let window = sql_query(
                        "SELECT CASE WHEN a.service_id=$2 THEN $3::timestamptz
                         ELSE LEAST(h.expires_at,$4::timestamptz+(h.deadline_ms-$5)*interval '1 millisecond') END AS valid_until
                         FROM realm_authorities a LEFT JOIN project_head_observations h
                           ON h.realm_id=a.realm_id AND h.generation=a.generation
                         WHERE a.realm_id=$1 AND (a.service_id=$2 OR
                           (h.process_id=$6 AND h.deadline_ms>$5 AND h.expires_at>$4))"
                    )
                    .bind::<Text,_>(realm.as_str())
                    .bind::<Text,_>(self.issuer)
                    .bind::<Timestamptz,_>(until)
                    .bind::<Timestamptz,_>(self.issued_at)
                    .bind::<BigInt,_>(crate::project_head::ticks())
                    .bind::<diesel::sql_types::Uuid,_>(crate::project_head::clock_basis())
                    .get_result::<ProjectDeadline>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
                    let Some(window) = window else {
                        return Ok(None);
                    };
                    until = until.min(window.valid_until);
                    realm
                } else {
                    let Some(cut) =
                        read_in_connection(conn, realm_id, &self.call, self.actor).await?
                    else {
                        return Ok(None);
                    };
                    if cut.scope_ref != parent
                        || !cut.participants.iter().any(|(p, j)| {
                            p.actor_id == *self.actor
                                && p.endpoint == *self.endpoint
                                && j.commit_id == self.join.commit_id
                        })
                        || cut.moderation.iter().any(|r| {
                            r.actor_id == *self.actor
                                && r.action == CallParticipantRemovalAction::Ban
                        })
                    {
                        return Ok(None);
                    }
                    if !local_answer_installed(conn, self.issuer, &cut, &key).await? {
                        return Ok(None);
                    }
                    let auth =
                        crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
                            conn, realm_id, self.actor,
                        )
                        .await?;
                    let actor = auth
                        .bounded_actor_authorization_in_connection(conn, self.issued_at)
                        .await?;
                    let target = arkret_wire::WireResourceSelector::realm(realm_id.clone());
                    let permits = |action: &'static str| {
                        let actions = [action];
                        let facts = coland_storage::OperationFacts::default();
                        let evaluation = actor.evaluate(&actions, &target, &facts);
                        let owner = actor.holds_realm_owner()
                            && arkret_policy::owner_may_author_action(action).unwrap_or(false);
                        match &evaluation {
                            coland_storage::GrantEvaluation::Allowed(_) => {
                                !evaluation.unreserved().is_empty() || owner
                            }
                            coland_storage::GrantEvaluation::Unnamed
                            | coland_storage::GrantEvaluation::Unsatisfied => owner,
                            _ => false,
                        }
                    };
                    if !permits(Action::CALL_JOIN) || !permits(Action::CALL_SIGNAL_SEND) {
                        return Ok(None);
                    }
                    media.screen &= permits(Action::CALL_SCREEN_SHARE);
                    realm_id.clone()
                }
            }
            _ => return Ok(None),
        };
        if let EndpointId::AgentRuntime {
            verification_method,
        } = self.endpoint
        {
            let Some((actions, details)) = self.session else {
                return Ok(None);
            };
            let key = original
                .event
                .as_agent_key_authorize()
                .map_err(PersistenceError::database)?;
            if details.agent_key_authorization_ref != authorization
                || key.public_key.verification_method != *verification_method
                || !details.realm_ids.contains(&realm)
            {
                return Ok(None);
            }
            let target = arkret_wire::WireResourceSelector::realm(realm);
            let facts = coland_storage::OperationFacts {
                object_kind: Some("call".into()),
                ..Default::default()
            };
            let allows = |action: &'static str| {
                let operation = coland_storage::AuthorizationOperation {
                    actor: self.actor,
                    target: &target,
                    at: self.issued_at,
                    actions: &[action],
                    facts: &facts,
                };
                crate::agent_management_admission::require_key_scope_content_ceiling(
                    &key.agent_key_scope,
                    &operation,
                )
                .is_ok()
                    && crate::agent_management_admission::require_session_content_ceiling(
                        actions, details, &operation,
                    )
                    .is_ok()
            };
            if !allows(Action::CALL_JOIN) || !allows(Action::CALL_SIGNAL_SEND) {
                return Ok(None);
            }
            media.screen &= allows(Action::CALL_SCREEN_SHARE);
        }
        if until <= arkret_canonical::Timestamp::now()
            || !(media.audio || media.video || media.screen)
        {
            return Ok(None);
        }
        let frame = SignalStreamFrame::CallMediaLease {
            scope_ref: parent,
            call_id: self.call.clone(),
            actor_id: self.actor.clone(),
            endpoint: self.endpoint.clone(),
            roster_join_commit_id: self.join.commit_id.clone(),
            authorization_event_ref: authorization,
            granted_media: media,
            issued_at: self.issued_at,
            authority_valid_until: until,
            call_key_access_revision: group.current_key_access_revision,
        };
        frame.validate().map_err(PersistenceError::database)?;
        Ok(Some(frame))
    }
}

pub(crate) async fn record_handoff_in_connection(
    conn: &mut AsyncPgConnection,
    frame: &SignalStreamFrame,
) -> PersistenceResult<bool> {
    let now = arkret_canonical::Timestamp::now();
    let Some(lease) = coland_storage::call_lease::validate_lease_handoff(frame, now) else {
        return Ok(false);
    };
    let revision = i64::try_from(lease.call_key_access_revision).map_err(|_| {
        PersistenceError::SchemaViolation("call_key_access_revision exceeds BIGINT".to_owned())
    })?;
    sql_query("DELETE FROM public.call_leases WHERE expires_at <= $1")
        .bind::<Timestamptz, _>(now)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let changed = sql_query(
        "INSERT INTO public.call_leases \
         (roster_join_commit_id, issued_at, expires_at, call_key_access_revision, updated_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (roster_join_commit_id) DO UPDATE SET \
         issued_at = EXCLUDED.issued_at, \
         expires_at = EXCLUDED.expires_at, \
         call_key_access_revision = EXCLUDED.call_key_access_revision, \
         updated_at = EXCLUDED.updated_at \
         WHERE call_leases.issued_at < EXCLUDED.issued_at \
           AND call_leases.call_key_access_revision <= EXCLUDED.call_key_access_revision",
    )
    .bind::<Text, _>(lease.roster_join_commit_id.as_str())
    .bind::<Timestamptz, _>(lease.issued_at)
    .bind::<Timestamptz, _>(lease.expires_at)
    .bind::<BigInt, _>(revision)
    .bind::<Timestamptz, _>(now)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(changed == 1)
}

pub(crate) async fn lease_covers_in_connection(
    conn: &mut AsyncPgConnection,
    join: &arkret_wire::StreamCommitId,
    revision: u64,
    at: Timestamp,
) -> PersistenceResult<bool> {
    let Ok(revision) = i64::try_from(revision) else {
        return Ok(false);
    };
    let now = arkret_canonical::Timestamp::now();
    let cutoff = now.max(at);
    Ok(sql_query(
        "SELECT EXISTS( \
             SELECT 1 FROM public.call_leases \
             WHERE roster_join_commit_id = $1 \
               AND call_key_access_revision = $2 \
               AND issued_at <= $3 \
               AND expires_at > $4 \
         ) AS present",
    )
    .bind::<Text, _>(join.as_str())
    .bind::<BigInt, _>(revision)
    .bind::<Timestamptz, _>(at)
    .bind::<Timestamptz, _>(cutoff)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present)
}

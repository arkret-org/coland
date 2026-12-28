//! Rebuild the signed and live private cuts without disclosing project grants.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::signal_delivery::{
    RealmSignalProductAuthority, SidecarSignalAction, SidecarSignalProductAuthority,
    SidecarSignalProductKind, SidecarSignalSender, SignalProductAuthority,
};
use arkret_wire::{ActorId, CommitStreamHead, EndpointId, RealmId};
use diesel::sql_query;
use serde_json::json;

use super::*;

pub(crate) async fn streams(pool: &PgPool, actor: &ActorId) -> PersistenceResult<Vec<RealmId>> {
    let Some(account) = actor.as_account_id() else {
        return Ok(Vec::new());
    };
    let mut conn = pg_conn(pool).await?;
    crate::sidecar_access::candidates(&mut conn, account).await
}

async fn product(
    conn: &mut AsyncPgConnection,
    query: &SignalScopeAuthorityQuery<'_>,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    head: &CommitStreamHead,
    declared: &StreamCommit,
    agent_authorization: Option<&EventId>,
) -> PersistenceResult<Option<Box<SignalProductAuthority>>> {
    let sender = query
        .sender
        .as_account_id()
        .ok_or_else(|| unavailable("private sender unavailable"))?;
    let (historical_sender, current_sender) = if sender == &cut.controller_account_id {
        let owner = SidecarSignalSender::Owner {
            active: true,
            writable: true,
        };
        (owner.clone(), owner)
    } else {
        let Some((owner, scope)) = query.product_agent else {
            return Ok(None);
        };
        if owner != &cut.controller_account_id {
            return Ok(None);
        }
        let Some(agent) = cut
            .desired_agents
            .iter()
            .find(|a| &a.agent_account_id == sender)
        else {
            return Ok(None);
        };
        let Some(authorization) = agent_authorization else {
            return Ok(None);
        };
        let Some(original) =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, authorization)
                .await?
        else {
            return Ok(None);
        };
        let key = original
            .event
            .as_agent_key_authorize()
            .map_err(unavailable)?;
        if !arkret_wire::ProtocolTimeToleranceScenario::SignalCommit
            .accepts_at(original.commit.committed_at, query.sent_at)
            || original.event.actor_id != *query.sender
            || original.event.executed_by != Some(ActorId::account(owner.clone()))
            || key.agent_key_scope != *scope
            || key.expires_at.is_some_and(|expiry| expiry <= query.at)
            || !matches!(query.sender_endpoint, Some((EndpointId::AgentRuntime{verification_method},_)) if verification_method==&key.public_key.verification_method)
        {
            return Ok(None);
        }
        // A newer remote observation alone cannot establish the signed cut.
        // Local projects use the live transaction without a cache allowance.
        #[derive(diesel::QueryableByName)]
        struct Window {
            #[diesel(sql_type=diesel::sql_types::Bool)]
            local: bool,
            #[diesel(sql_type=Nullable<diesel::sql_types::Timestamptz>)]
            deadline: Option<Timestamp>,
        }
        let window=sql_query("SELECT a.service_id=$2 AS local,
            CASE WHEN h.evaluated_at<=$3 AND h.expires_at>$4 AND h.process_id=$6 AND h.deadline_ms>$5 THEN LEAST(h.expires_at,
                  $4::timestamptz + (h.deadline_ms-$5) * interval '1 millisecond') END AS deadline
            FROM realm_authorities a LEFT JOIN project_head_observations h ON h.realm_id=a.realm_id AND h.generation=a.generation
            WHERE a.realm_id=$1")
            .bind::<Text,_>(cut.source_realm_id.as_str()).bind::<Text,_>(owner.station_id.as_str())
            .bind::<diesel::sql_types::Timestamptz,_>(query.sent_at + jiff::SignedDuration::from_millis(arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness.rule().tolerance_ms())).bind::<diesel::sql_types::Timestamptz,_>(query.at)
            .bind::<diesel::sql_types::BigInt,_>(crate::project_head::ticks()).bind::<diesel::sql_types::Uuid,_>(crate::project_head::clock_basis())
            .get_result::<Window>(&mut *conn).await.map_err(PersistenceError::database)?;
        if !window.local && window.deadline.is_none_or(|deadline| deadline <= query.at) {
            return Ok(None);
        }
        let target = WireResourceSelector::realm(cut.source_realm_id.clone());
        let mut key_scope = Vec::new();
        for action in &scope.actions {
            let registered = match action.as_str() {
                arkret_wire::CapabilityActionId::MESSAGE_STREAM_SEND => {
                    SidecarSignalAction::MessageStreamSend
                }
                arkret_wire::CapabilityActionId::SIDECAR_WRITE => SidecarSignalAction::SidecarWrite,
                arkret_wire::CapabilityActionId::TYPING_BROADCAST => {
                    SidecarSignalAction::TypingBroadcast
                }
                _ => continue,
            };
            let facts = OperationFacts {
                object_kind: (action == arkret_wire::CapabilityActionId::SIDECAR_WRITE)
                    .then(|| "message".to_owned()),
                ..Default::default()
            };
            let covered = [query.sent_at, query.at].into_iter().all(|at| {
                crate::agent_management_admission::require_key_scope_content_ceiling(
                    scope,
                    &AuthorizationOperation {
                        actor: query.sender,
                        actions: &[action.as_str()],
                        target: &target,
                        at,
                        facts: &facts,
                    },
                )
                .is_ok()
            });
            if covered && !key_scope.contains(&registered) {
                key_scope.push(registered)
            }
        }
        let Some((_, expires_at)) = query.sender_endpoint else {
            return Ok(None);
        };
        let agent_at = |allowed| SidecarSignalSender::Agent {
            admission_generation: agent.admission_generation,
            effective: true,
            reply_allowed: allowed,
            project_valid_until: if window.local {
                // There is no remote project lease. This local projection is
                // tied to one frame, whose signed TTL already bounds its use.
                expires_at
            } else {
                window.deadline.expect("checked observation")
            },
            key_scope: key_scope.clone(),
        };
        (
            agent_at(
                crate::sidecar_access::reply_allowed(conn, cut, sender, declared.stream_position)
                    .await?,
            ),
            agent_at(
                crate::sidecar_access::reply_allowed(conn, cut, sender, head.stream_position)
                    .await?,
            ),
        )
    };
    let rows=sql_query("SELECT DISTINCT context_ref AS payload FROM sidecar_context_current_states
        WHERE sidecar_id=$1 AND source_stream_ref=$2 AND current_stream_position<=$3 ORDER BY payload")
        .bind::<Text,_>(cut.realm_id.as_str()).bind::<Jsonb,_>(json!(head.stream_ref))
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(head.stream_position).map_err(unavailable)?)
        .get_results::<crate::JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    let attached_context_refs = rows
        .into_iter()
        .map(|row| serde_json::from_value(row.payload))
        .collect::<Result<Vec<_>, _>>()
        .map_err(unavailable)?;
    let material = SidecarSignalProductAuthority {
        kind: SidecarSignalProductKind::Sidecar,
        authority_commit_id: query.authority_commit_id.clone(),
        sent_at: query.sent_at,
        current_scope_head: head.clone(),
        historical_sender,
        current_sender,
        attached_context_refs,
    };
    if arkret_canonical::canonical_json_bytes(&material)
        .map_err(unavailable)?
        .len()
        > RealmSignalProductAuthority::MAX_CANONICAL_BYTES
    {
        return Ok(None);
    }
    Ok(Some(Box::new(SignalProductAuthority::Sidecar(Box::new(
        material,
    )))))
}

pub(super) async fn read(
    conn: &mut AsyncPgConnection,
    query: SignalScopeAuthorityQuery<'_>,
    id: &RealmId,
) -> PersistenceResult<coland_storage::SignalScopeDecision> {
    if query.signal_class == SignalClass::Moderation {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    }
    let stream = StreamRef::Realm {
        realm_id: id.clone(),
    };
    let Some(declared) = declared_commit(conn, &stream, query.authority_commit_id).await? else {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    };
    let realm = crate::sidecar_authority_cut::source_project(conn, id).await?;
    let Some(cut) = crate::sidecar_access::cut_in_connection(conn, &realm, id).await? else {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    };
    crate::project_head::require_current(conn, &realm, &cut.controller_account_id.station_id)
        .await?;
    let Some(group) =
        crate::mls_group_current_states::held_current_value_in_connection(conn, query.scope, None)
            .await?
    else {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    };
    if group.effective_scope != *query.scope
        || group.covered_key_access_revision != group.current_key_access_revision
    {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    }
    let current = sql_query(
        "SELECT c.commit_json AS payload FROM stream_commits c
        JOIN mls_group_current_states g ON g.scope_key=$1
        JOIN stream_commits m ON m.commit_id=g.current_commit_id AND m.stream_ref=c.stream_ref
        JOIN canonical_events e ON e.pk=m.event_pk AND e.state='committed' AND e.id=$2
        WHERE c.stream_ref=$3 AND m.stream_position<=$4
        ORDER BY c.stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(crate::mls_group_current_states::scope_key(query.scope)?)
    .bind::<diesel::sql_types::Binary, _>(group.current_mls_commit_event_ref.token_bytes().to_vec())
    .bind::<Jsonb, _>(json!(stream))
    .bind::<diesel::sql_types::BigInt, _>(
        i64::try_from(declared.stream_position).map_err(unavailable)?,
    )
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = current else {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    };
    let commit: StreamCommit = serde_json::from_value(row.payload).map_err(unavailable)?;
    let head = CommitStreamHead {
        stream_ref: stream,
        stream_position: commit.stream_position,
        commit_id: commit.commit_id,
    };
    let agents =
        crate::sidecar_effective_access::effective_endpoints_in_connection(conn, &cut, None)
            .await?;
    let owner = ActorId::account(cut.controller_account_id.clone());
    let Some((sender_endpoint, _)) = query.sender_endpoint else {
        return Ok(super::denied("Sidecar Signal is not eligible"));
    };
    for (actor, endpoint) in std::iter::once((query.sender, sender_endpoint)).chain(query.recipient)
    {
        let valid = match endpoint {
            EndpointId::Device { device_id } if actor == &owner => {
                crate::sidecar_mls_readiness::controller_device_ready_in_connection(
                    conn, &cut, &group, device_id,
                )
                .await?
            }
            EndpointId::AgentRuntime { .. } => agents.iter().any(|a| {
                Some(&a.agent_account_id) == actor.as_account_id()
                    && &a.endpoint == endpoint
                    && a.history_floor <= declared.stream_position
            }),
            _ => false,
        };
        if !valid {
            return Ok(super::denied("Sidecar Signal is not eligible"));
        }
    }
    if !arkret_wire::ProtocolTimeToleranceScenario::SignalCommit
        .accepts_at(declared.committed_at, query.sent_at)
    {
        return Ok(Err(super::SignalRejectionReason::ParamInvalid));
    }
    let authorization = agents
        .iter()
        .find(|a| {
            Some(&a.agent_account_id) == query.sender.as_account_id()
                && &a.endpoint == sender_endpoint
        })
        .map(|a| a.authorization_event_ref.clone());
    let mut recipients = vec![owner];
    for agent in agents {
        let actor = ActorId::account(agent.agent_account_id);
        if !recipients.contains(&actor) {
            recipients.push(actor)
        }
    }
    let product_authority = if query.include_product_authority {
        product(conn, &query, &cut, &head, &declared, authorization.as_ref())
            .await
            .unwrap_or_else(|error| {
                tracing::debug!(%error,"private Signal product evidence unavailable");
                None
            })
    } else {
        None
    };
    Ok(Ok(SignalScopeAuthority {
        recipient_actors: recipients,
        historical_mls_event_ref: group.current_mls_commit_event_ref.clone(),
        cipher_suite: group.cipher_suite.as_str().to_owned(),
        current_mls: group,
        current_realm_head: head.clone(),
        current_scope_head: head,
        product_authority,
    }))
}

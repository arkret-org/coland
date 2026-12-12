//! Prove that a frozen predecessor was superseded in the same native PCR.
use std::collections::BTreeMap;

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentEndpoint;
use arkret_wire::{CommittedEventRef, EndpointId, EventId};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::RunQueryDsl as _;
use serde_json::json;

use super::{agent_recovery_episode, content_recovery_preparation, content_recovery_source};
use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "revision_unavailable: recovery predecessor {detail}"
    ))
}

/// A sibling on the same stream or an earlier authorization for a different
/// key cannot establish the causal link merely by having an older position.
pub(super) async fn verify(
    conn: &mut AsyncPgConnection,
    predecessor: &ContentEndpoint,
    prior_cut: &CommittedEventRef,
    parent_cut: &CommittedEventRef,
) -> PersistenceResult<()> {
    let realm = prior_cut
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if prior_cut.stream_ref != parent_cut.stream_ref
        || prior_cut.stream_position >= parent_cut.stream_position
        || predecessor.authorization_event_ref != prior_cut.event_id
    {
        return Err(invalid("scope or cut differs"));
    }
    let account = predecessor
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("missing subject"))?;
    let kind = match &predecessor.endpoint {
        EndpointId::Device { .. } => "ak.device.authorize",
        EndpointId::AgentRuntime { .. } => "ak.agent.key.authorize",
    };
    let rows = sql_query("SELECT e.envelope->'event_id' AS payload FROM stream_commits c
        JOIN canonical_events e ON e.pk=c.event_pk WHERE c.realm_id=$1 AND e.kind=$2
        AND e.state='committed' AND e.envelope->'actor_id'=$3
        AND c.stream_position BETWEEN $4 AND $5
        AND (e.kind='ak.agent.key.authorize' OR e.envelope->'payload'->>'authorization_binding_kind'='pcr_recovery')
        ORDER BY c.stream_position")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(kind)
        .bind::<Jsonb,_>(json!(predecessor.actor_id))
        .bind::<BigInt,_>(i64::try_from(prior_cut.stream_position).map_err(invalid)?)
        .bind::<BigInt,_>(i64::try_from(parent_cut.stream_position).map_err(invalid)?)
        .get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let events = rows
        .into_iter()
        .map(|row| serde_json::from_value::<EventId>(row.payload).map_err(invalid))
        .collect::<PersistenceResult<Vec<_>>>()?;
    if events.first() != Some(&prior_cut.event_id) || events.last() != Some(&parent_cut.event_id) {
        return Err(invalid("accepted chain lacks a boundary"));
    }
    let mut generation = None;
    let mut descendants = BTreeMap::<EventId, String>::new();
    for id in events {
        let (event, commit) = content_recovery_source::original(conn, &id, realm).await?;
        let cut = CommittedEventRef {
            event_id: id.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref,
            stream_position: commit.stream_position,
        };
        if (id == prior_cut.event_id && cut != *prior_cut)
            || (id == parent_cut.event_id && cut != *parent_cut)
            || cut.stream_ref != prior_cut.stream_ref
            || event.actor_id != predecessor.actor_id
        {
            return Err(invalid("accepted original differs from its frozen cut"));
        }
        let endpoint = match &predecessor.endpoint {
            EndpointId::Device { .. } => {
                let payload = event.as_device_authorize().map_err(invalid)?;
                let device = payload.device_id.clone();
                let authorization =
                    crate::pcr_device_revocation_proposals::DeviceAuthorizationAtCut {
                        event_id: id.clone(),
                        source_commit_id: cut.commit_id.clone(),
                        payload,
                    };
                let (before, verified) = content_recovery_source::archived_completion(
                    conn,
                    account,
                    &device,
                    realm,
                    &authorization,
                )
                .await?;
                if verified.device_authorization_event_ref != cut
                    || generation.is_some_and(|g| g != before)
                {
                    return Err(invalid("incomplete generation chain"));
                }
                generation = Some(verified.new_model_generation_ref);
                content_recovery_preparation::replacement(account, &event)?
            }
            EndpointId::AgentRuntime { .. } => {
                let (endpoint, _) = agent_recovery_episode::endpoint(&event)?;
                let key = event.as_agent_key_authorize().map_err(invalid)?;
                if agent_recovery_episode::receipt(conn, &event)
                    .await?
                    .as_deref()
                    != Some("active")
                {
                    return Err(invalid("missing activated original pairing"));
                }
                if id == prior_cut.event_id
                    || key.supersedes.iter().any(|prior| {
                        descendants
                            .get(&prior.authorized_event_ref)
                            .is_some_and(|key| key == prior.key_id.as_str())
                    })
                {
                    descendants.insert(id.clone(), key.key_id.as_str().to_owned());
                }
                if id == parent_cut.event_id && !descendants.contains_key(&id) {
                    return Err(invalid("parent does not supersede the predecessor"));
                }
                endpoint
            }
        };
        if id == prior_cut.event_id && endpoint != *predecessor {
            return Err(invalid("original endpoint differs"));
        }
    }
    Ok(())
}

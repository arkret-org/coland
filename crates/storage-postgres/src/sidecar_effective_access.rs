//! MLS readiness follows the desired authority cut; it never contributes refs.

use arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint;
use arkret_wire::{ActorId, DidCoreId, MlsGroupValue, ScopeRef};
use serde_json::Value;

use super::{
    AsyncPgConnection, Binary, Jsonb, OptionalExtension, PersistenceError, PersistenceResult,
    QueryableByName, RunQueryDsl, Text, sql_query,
};
use crate::sidecar_authority_cut::SidecarParticipantAuthorityCut;
use crate::sidecar_mls_readiness::DeliveryRequirement;

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
}

#[derive(QueryableByName)]
struct KeyRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

async fn accepted_group_in_connection(
    conn: &mut AsyncPgConnection,
    _realm: &arkret_wire::RealmId,
    sidecar: &arkret_wire::RealmId,
) -> PersistenceResult<Option<GroupRow>> {
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let scope_key = crate::mls_group_current_states::scope_key(&scope)?;
    let group = sql_query("SELECT g.value,g.public_state,COALESCE(e.envelope,'null'::jsonb) AS envelope FROM mls_group_current_states g \
        LEFT JOIN stream_commits c ON c.stream_ref=g.value->'effective_scope' AND c.commit_id=g.current_commit_id AND c.stream_position=g.current_stream_position \
          AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$2) \
        LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind IN ('ak.mls.genesis','ak.mls.commit') \
        WHERE g.scope_key=$1")
        .bind::<Text,_>(&scope_key).bind::<Text,_>(sidecar.as_str())
        .get_result::<GroupRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if group.as_ref().is_some_and(|group| group.envelope.is_null()) {
        return Err(PersistenceError::Conflict(format!(
            "{}: Sidecar MLS current lacks its accepted source",
            coland_storage::ConflictCode::TemporarilyUnavailable,
        )));
    }
    Ok(group)
}

fn group_leaves(
    scope: &ScopeRef,
    current: &MlsGroupValue,
    public_state: &[u8],
) -> PersistenceResult<Vec<arkret_mls::MlsPublicEndpointLeaf>> {
    let group_id = scope
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    arkret_mls::MlsPublicGroupTracker::restore(public_state, group_id.as_str(), current.epoch)
        .and_then(|tracker| tracker.leaves())
        .map_err(PersistenceError::database)
}

/// A pending desired Agent with no accepted leaf has no handshake interval.
/// This observation grants no access; an occupied leaf still needs its original
/// G membership/floor source and all existing H recipient gates.
pub(crate) async fn accepted_tree_contains_actor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    sidecar: &arkret_wire::RealmId,
    actor: &ActorId,
) -> PersistenceResult<bool> {
    let Some(group) = accepted_group_in_connection(conn, realm, sidecar).await? else {
        return Ok(false);
    };
    let current: MlsGroupValue =
        serde_json::from_value(group.value).map_err(PersistenceError::database)?;
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    if current.effective_scope != scope {
        return Err(PersistenceError::SchemaViolation(
            "Sidecar accepted group names another scope".into(),
        ));
    }
    Ok(group_leaves(&scope, &current, &group.public_state)?
        .iter()
        .any(|leaf| &leaf.actor_id == actor))
}

/// A matching public leaf alone is insufficient. Its still authorized runtime
/// endpoint must also have consumed the accepted Welcome for this exact group.
pub(crate) async fn effective_agents_in_connection(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
) -> PersistenceResult<Vec<DidCoreId>> {
    effective_agents_for_endpoint_in_connection(conn, cut, None).await
}

pub(crate) async fn effective_agents_for_endpoint_in_connection(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    endpoint: Option<(
        &DidCoreId,
        &arkret_wire::DidUrl,
        Option<&arkret_wire::EventId>,
    )>,
) -> PersistenceResult<Vec<DidCoreId>> {
    let endpoints = effective_endpoints_in_connection(conn, cut, endpoint).await?;
    let mut agents = endpoints
        .into_iter()
        .map(|v| v.agent_account_id.principal_id)
        .collect::<Vec<_>>();
    agents.dedup();
    Ok(agents)
}

pub(crate) async fn effective_endpoints_in_connection(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    endpoint: Option<(
        &DidCoreId,
        &arkret_wire::DidUrl,
        Option<&arkret_wire::EventId>,
    )>,
) -> PersistenceResult<Vec<SidecarEffectiveEndpoint>> {
    endpoints_in_connection(conn, cut, endpoint, DeliveryRequirement::Consumed).await
}

pub(crate) async fn controller_send_endpoints(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
) -> PersistenceResult<Vec<SidecarEffectiveEndpoint>> {
    endpoints_in_connection(conn, cut, None, DeliveryRequirement::ControllerSend).await
}

pub(crate) async fn pending_endpoint(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    endpoint: &coland_storage::AgentEndpointGuard,
    floor: &arkret_wire::ReadableFloor,
) -> PersistenceResult<bool> {
    let endpoints = endpoints_in_connection(
        conn,
        cut,
        Some((
            &endpoint.agent_id,
            &endpoint.verification_method,
            Some(&endpoint.authorization_ref.event_id),
        )),
        DeliveryRequirement::Pending(floor),
    )
    .await?;
    Ok(!endpoints.is_empty())
}

async fn endpoints_in_connection(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    endpoint: Option<(
        &DidCoreId,
        &arkret_wire::DidUrl,
        Option<&arkret_wire::EventId>,
    )>,
    requirement: DeliveryRequirement<'_>,
) -> PersistenceResult<Vec<SidecarEffectiveEndpoint>> {
    let scope = ScopeRef::Realm {
        realm_id: cut.realm_id.clone(),
    };
    let group = accepted_group_in_connection(conn, &cut.source_realm_id, &cut.realm_id).await?;
    let (current, leaves) = if let Some(group) = group {
        let event: arkret_wire::Event =
            serde_json::from_value(group.envelope).map_err(PersistenceError::database)?;
        let binding = match event.kind {
            arkret_wire::EventKind::MlsGenesis => {
                serde_json::from_value::<
                    arkret_models_kernel::events_payloads::mls::MlsGenesisPayload,
                >(
                    serde_json::to_value(event.payload).map_err(PersistenceError::database)?
                )
                .map_err(PersistenceError::database)?
                .governance_binding
            }
            arkret_wire::EventKind::MlsCommit => serde_json::from_value::<
                arkret_models_kernel::events_payloads::mls::MlsCommitPayload,
            >(
                serde_json::to_value(event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
            .governance_binding()
            .clone(),
            _ => {
                return Err(PersistenceError::SchemaViolation(
                    "Sidecar MLS current has no accepted MLS source".into(),
                ));
            }
        };
        if binding.effective_scope() != &scope {
            return Ok(Vec::new());
        }
        let current: MlsGroupValue =
            serde_json::from_value(group.value).map_err(PersistenceError::database)?;
        if binding.key_access_revision() != current.covered_key_access_revision
            || current.current_key_access_revision != current.covered_key_access_revision
        {
            return Ok(Vec::new());
        }
        if !crate::sidecar_mls_readiness::tree_authorized_in_connection(
            conn,
            cut,
            &current,
            &group.public_state,
            None,
        )
        .await?
        {
            return Ok(Vec::new());
        }
        let leaves = group_leaves(&scope, &current, &group.public_state)?;
        (current, leaves)
    } else {
        return Ok(Vec::new());
    };
    let mut effective = Vec::new();
    for desired in &cut.desired_agents {
        let agent = &desired.agent_account_id.principal_id;
        if endpoint.is_some_and(|(id, ..)| id != agent) {
            continue;
        }
        let actor = ActorId::account(arkret_wire::AccountId::new(
            agent.clone(),
            cut.controller_account_id.station_id.clone(),
        ));
        let keys = sql_query("SELECT k.value FROM agent_key_current_states k JOIN agent_status_current_states s ON s.realm_id=k.realm_id AND s.agent_id=k.agent_id \
            JOIN stream_commits c ON c.realm_id=k.realm_id AND c.commit_id=k.current_commit_id AND c.stream_position=k.current_stream_position \
            JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
            WHERE s.actor_id=$2::jsonb AND k.agent_id=$1 ORDER BY k.agent_key_id")
            .bind::<Text,_>(agent.as_str()).bind::<Text,_>(actor.to_string())
            .load::<KeyRow>(&mut *conn).await.map_err(PersistenceError::database)?;

        for key in keys {
            let Some(entries) = arkret_models_identity::agent_key_witnesses(&key.value) else {
                return Err(PersistenceError::SchemaViolation(
                    "runtime current has no authorization dots".into(),
                ));
            };
            for entry in entries {
                if entry
                    .pointer("/value/public_key/verification_method")
                    .and_then(Value::as_str)
                    .is_none()
                {
                    continue;
                }
                let authorization: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload = serde_json::from_value(entry["value"].clone()).map_err(PersistenceError::database)?;
                if authorization
                    .expires_at
                    .is_some_and(|expiry| expiry <= arkret_canonical::Timestamp::now())
                {
                    continue;
                }
                let value = serde_json::to_value(&authorization.public_key)
                    .map_err(PersistenceError::database)?;
                let Some(key_bytes) = value.get("key").and_then(Value::as_str) else {
                    continue;
                };
                let Some(dot) = entry
                    .get("tag_id")
                    .and_then(Value::as_str)
                    .and_then(|tag| tag.strip_suffix(":1"))
                else {
                    continue;
                };
                let event = arkret_wire::EventId::new(dot).map_err(PersistenceError::database)?;
                if endpoint.is_some_and(|(_, method, reference)| {
                    method != &authorization.public_key.verification_method
                        || reference.is_some_and(|dot| dot != &event)
                }) {
                    continue;
                }
                if !leaves
                    .iter()
                    .any(|leaf| leaf.actor_id == actor && leaf.signature_key.as_str() == key_bytes)
                {
                    continue;
                }
                let ready = crate::sidecar_mls_readiness::endpoint_delivery_in_connection(
                    conn,
                    &scope,
                    &actor,
                    &cut.controller_account_id,
                    &arkret_wire::EndpointId::AgentRuntime {
                        verification_method: authorization.public_key.verification_method.clone(),
                    },
                    &event,
                    &arkret_wire::Base64UrlString::new(key_bytes.to_owned())
                        .map_err(PersistenceError::database)?,
                    current.epoch,
                    requirement,
                )
                .await?;
                if ready {
                    let Some(floor) = Box::pin(
                        crate::sidecar_membership_provenance::agent_floor_in_connection(
                            conn,
                            &cut.source_realm_id,
                            &cut.realm_id,
                            &actor,
                        ),
                    )
                    .await?
                    else {
                        continue;
                    };
                    effective.push(SidecarEffectiveEndpoint {
                        agent_account_id: desired.agent_account_id.clone(),
                        admission_generation: desired.admission_generation,
                        endpoint: arkret_wire::EndpointId::AgentRuntime {
                            verification_method: authorization.public_key.verification_method,
                        },
                        authorization_event_ref: event,
                        history_floor: floor.oldest_position,
                    });
                }
            }
        }
    }
    Ok(effective)
}

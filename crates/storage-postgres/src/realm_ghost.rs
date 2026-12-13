//! The private, event-derived Ghost identity has no independent principal.
use arkret_models_collaboration::events_payloads::realm::{
    RealmGhostCreatePayload, RealmGhostStatus, RealmGhostStatusValue,
};
use arkret_models_integration::{
    RealmActorMaterialCurrentEntry, RealmActorMaterialPurpose, RealmGhostMaterial,
    RealmGhostMaterialRequestBody, RealmGhostMaterialResponseBody,
    RealmGhostMaterialSignatureInput, ghost_event_subject,
};
use arkret_wire::{
    AccountId, ActorId, CapabilityActionId, CommitStreamHead, CommittedEventRef, CurrentRevision,
    CurrentState, DidCoreId, Event, EventKind, Hash, RealmGhostId, ScopeRef, StreamCommit,
    StreamRef, WireResourceSelector,
};
use chrono::{DateTime, Utc};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

pub(crate) fn creation(event: &Event) -> PersistenceResult<Option<RealmGhostCreatePayload>> {
    if event.kind != EventKind::RealmGhostCreate {
        return Ok(None);
    }
    let invalid = |error: serde_json::Error| PersistenceError::SchemaViolation(error.to_string());
    let payload: RealmGhostCreatePayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(invalid)?)
            .map_err(invalid)?;
    payload
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if !matches!(event.actor_id, ActorId::Service { .. })
        || event.executed_by.is_some()
        || event.applet_id.as_ref() != Some(&payload.applet_id)
        || event.authorization_ref.as_deref() != Some(payload.authorization_ref.as_str())
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
    {
        return Err(PersistenceError::Conflict(
            "capability_denied: Ghost creation must bind the original Service, Applet, grant and Realm".into(),
        ));
    }
    Ok(Some(payload))
}

pub(crate) async fn commit_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: RealmGhostCreatePayload,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if commit.event_ref != event.event_id
        || commit.stream_ref
            != (StreamRef::RealmControl {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(PersistenceError::SchemaViolation(
            "Ghost creation must commit to its Realm's control stream".into(),
        ));
    }
    let value = RealmGhostStatusValue {
        realm_ghost_id: RealmGhostId::from_creation(event_realm_id.clone(), &event.event_id),
        status: RealmGhostStatus::Active,
        external_ref: payload.external_ref,
        display_name: payload.display_name,
        avatar_blob_ref: payload.avatar_blob_ref,
        updated_at: commit.committed_at,
    };
    let written = sql_query(
        "INSERT INTO realm_ghost_current_states
         (realm_id, ghost_id, protocol, instance_id, external_user_id, current_commit_id, value)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(value.realm_ghost_id.realm_id.as_str())
    .bind::<Text, _>(value.realm_ghost_id.ghost_id.as_str())
    .bind::<Text, _>(&value.external_ref.protocol)
    .bind::<Text, _>(&value.external_ref.instance_id)
    .bind::<Text, _>(&value.external_ref.external_user_id)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(&value).map_err(PersistenceError::database)?)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Ghost external identity is already mapped".into(),
        ));
    }
    Ok(())
}

#[derive(diesel::QueryableByName)]
struct JsonRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn hidden() -> PersistenceError {
    PersistenceError::NotFound("Realm Ghost material not found".into())
}

fn unavailable(error: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("temporarily_unavailable: {error}"))
}

pub(crate) async fn require_account_audit(
    conn: &mut AsyncPgConnection,
    ghost: &RealmGhostId,
    requester: &ActorId,
    at: DateTime<Utc>,
) -> PersistenceResult<DateTime<Utc>> {
    if requester.as_account_id().is_none() {
        return Err(hidden());
    }
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &ghost.realm_id,
        requester,
    )
    .await?;
    cut.require_open_content_read().map_err(|_| {
        tracing::debug!(phase = "realm_read_gate", "Ghost audit refused");
        hidden()
    })?;
    let target = WireResourceSelector::realm_ghost(ghost.clone());
    let facts = coland_storage::OperationFacts::default();
    let granted = !cut
        .evaluate(
            &[CapabilityActionId::REALM_GHOST_AUDIT],
            &target,
            &facts,
            at,
        )
        .unreserved()
        .is_empty();
    if !granted {
        tracing::debug!(phase = "exact_grant", "Ghost audit refused");
        return Err(hidden());
    }
    if crate::policy_action_admission::current_operation_quorum(
        conn,
        &ghost.realm_id,
        CapabilityActionId::RealmGhostAudit,
        &target,
        &facts,
        at,
    )
    .await?
    .is_some()
    {
        tracing::debug!(phase = "operation_policy", "Ghost audit refused");
        return Err(hidden());
    }
    Ok(cut.audit_material_expiry(&target, at))
}

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    request: &RealmGhostMaterialRequestBody,
    account: &AccountId,
    credential_expiry: DateTime<Utc>,
    governor: &DidCoreId,
    sign: coland_storage::RealmGhostMaterialSigner<'_>,
) -> PersistenceResult<RealmGhostMaterialResponseBody> {
    request.validate().map_err(|_| hidden())?;
    let ghost = request.realm_ghost_id();
    let realm = &ghost.realm_id;
    let authority = sql_query(
        "SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<JsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(hidden)?;
    if authority.value["service_id"] != json!(governor) {
        return Err(unavailable("Realm is governed elsewhere"));
    }
    let at = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let requester = ActorId::account(account.clone());
    let expires_at =
        credential_expiry.min(require_account_audit(conn, ghost, &requester, at).await?);
    if expires_at <= at {
        tracing::debug!(phase = "expired", "Ghost audit refused");
        return Err(hidden());
    }
    let stream = StreamRef::RealmControl {
        realm_id: realm.clone(),
    };
    let head = sql_query("SELECT commit_json AS value FROM stream_commits WHERE realm_id=$1 AND stream_ref=$2 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let (purpose, material) = match request {
        RealmGhostMaterialRequestBody::Current {
            selectors: [selector],
            ..
        } => {
            let row = sql_query("SELECT jsonb_build_object('current',g.value,'commit',c.commit_json,
                    'mapping',jsonb_build_object('protocol',g.protocol,'instance_id',g.instance_id,'external_user_id',g.external_user_id),
                    'creation',origin.commit_json) AS value
                FROM realm_ghost_current_states g LEFT JOIN stream_commits c ON c.realm_id=g.realm_id AND c.commit_id=g.current_commit_id
                LEFT JOIN realm_ghost_private_signer_facts f ON f.realm_id=g.realm_id AND f.event_id=$3
                LEFT JOIN stream_commits origin ON origin.commit_id=f.commit_id AND origin.realm_id=g.realm_id
                WHERE g.realm_id=$1 AND g.ghost_id=$2")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(ghost.ghost_id.as_str()).bind::<Text,_>(ghost.ghost_id.event_id().as_str())
                .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let Some(row) = row else {
                let event_id = ghost.ghost_id.event_id();
                let exists = sql_query("SELECT EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                    WHERE e.kind='ak.realm.ghost.create' AND e.state='committed' AND c.realm_id=$1
                    AND c.stream_ref=$2 AND e.envelope->>'event_id'=$3) AS present")
                    .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
                    .bind::<Text,_>(event_id.as_str())
                    .get_result::<crate::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                return Err(if exists.present {
                    unavailable("Ghost current row is missing")
                } else {
                    hidden()
                });
            };
            let commit: StreamCommit =
                serde_json::from_value(row.value["commit"].clone()).map_err(unavailable)?;
            let source = CommittedEventRef {
                event_id: commit.event_ref,
                commit_id: commit.commit_id,
                stream_position: commit.stream_position,
                stream_ref: commit.stream_ref,
            };
            let current: RealmGhostStatusValue =
                serde_json::from_value(row.value["current"].clone()).map_err(unavailable)?;
            let origin: StreamCommit =
                serde_json::from_value(row.value["creation"].clone()).map_err(unavailable)?;
            if current.realm_ghost_id != *ghost
                || source.stream_ref != stream
                || origin.stream_ref != stream
                || origin.event_ref != ghost.ghost_id.event_id()
                || origin.stream_position > source.stream_position
                || current.updated_at != commit.committed_at
                || serde_json::to_value(&current.external_ref).map_err(unavailable)?
                    != row.value["mapping"]
            {
                return Err(unavailable(
                    "Ghost current state does not match its mapping or control stream",
                ));
            }
            let (original, _) = crate::realm_actor_control_source::original(conn, &source)
                .await
                .map_err(unavailable)?;
            if ghost_event_subject(&original)
                .map_err(unavailable)?
                .as_ref()
                != Some(ghost)
            {
                return Err(unavailable("Ghost state writer refers to another subject"));
            }
            let created = if source.commit_id == origin.commit_id {
                original
            } else {
                let creation_source = CommittedEventRef {
                    event_id: origin.event_ref,
                    commit_id: origin.commit_id,
                    stream_position: origin.stream_position,
                    stream_ref: origin.stream_ref,
                };
                crate::realm_actor_control_source::original(conn, &creation_source)
                    .await
                    .map_err(unavailable)?
                    .0
            };
            let initial = creation(&created)
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("Ghost creation original missing"))?;
            if initial.external_ref != current.external_ref
                || (source.event_id == created.event_id
                    && (current.status != RealmGhostStatus::Active
                        || current.display_name != initial.display_name
                        || current.avatar_blob_ref != initial.avatar_blob_ref))
            {
                return Err(unavailable(
                    "Ghost mapping or initial state differs from accepted creation",
                ));
            }
            (
                RealmActorMaterialPurpose::Current,
                RealmGhostMaterial::Current {
                    entries: [RealmActorMaterialCurrentEntry::Present {
                        current_state: CurrentState::Value {
                            selector: selector.clone(),
                            source_stream_ref: source.stream_ref.clone(),
                            revision: CurrentRevision {
                                commit_id: source.commit_id.clone(),
                                stream_position: source.stream_position,
                            },
                            value: row.value["current"].clone(),
                        },
                        source_ref: source,
                    }],
                },
            )
        }
        RealmGhostMaterialRequestBody::Event { target, .. } => {
            let position = i64::try_from(target.stream_position).map_err(|_| hidden())?;
            let row = sql_query("SELECT e.envelope AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position=$3 AND c.commit_id=$4
                AND e.state='committed' AND e.envelope->>'event_id'=$5")
                .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
                .bind::<diesel::sql_types::BigInt,_>(position)
                .bind::<Text,_>(target.commit_id.as_str()).bind::<Text,_>(target.event_id.as_str())
                .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(hidden)?;
            let event: Event = serde_json::from_value(row.value).map_err(unavailable)?;
            if ghost_event_subject(&event).map_err(unavailable)?.as_ref() != Some(ghost) {
                return Err(hidden());
            }
            let (event, commit) = crate::realm_actor_control_source::original(conn, target)
                .await
                .map_err(unavailable)?;
            let producer_signer_fact =
                crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
                    conn, &event, &commit,
                )
                .await?
                .ok_or_else(|| unavailable("Ghost producer original is missing"))?;
            (
                RealmActorMaterialPurpose::Event,
                RealmGhostMaterial::Event {
                    event,
                    commit,
                    producer_signer_fact,
                },
            )
        }
    };
    let head: StreamCommit = serde_json::from_value(
        head.ok_or_else(|| unavailable("Ghost control head is missing"))?
            .value,
    )
    .map_err(unavailable)?;
    let input = RealmGhostMaterialSignatureInput {
        realm_id: realm.clone(),
        realm_ghost_id: ghost.clone(),
        purpose,
        request_digest: Hash::new(
            arkret_canonical::canonical_sha256(request).map_err(unavailable)?,
        )
        .map_err(unavailable)?,
        request_nonce: request.request_nonce().into(),
        requester_actor_id: requester.clone(),
        governance_generation: serde_json::from_value(authority.value["generation"].clone())
            .map_err(unavailable)?,
        authority_ref: serde_json::from_value(authority.value["authority_ref"].clone())
            .map_err(unavailable)?,
        control_stream_head: CommitStreamHead {
            stream_ref: head.stream_ref,
            commit_id: head.commit_id,
            stream_position: head.stream_position,
        },
        issued_at: at,
        expires_at,
        material,
    };
    let signature = sign(&input)?;
    let outcome = RealmGhostMaterialResponseBody { input, signature };
    outcome
        .validate_for_request(request, &requester, at)
        .map_err(unavailable)?;
    Ok(outcome)
}

//! Recording Start pins one actual accepted current MLS state under its native cut.
use arkret_models_collaboration::events_payloads::call::CallRecordingStartPayload;
use arkret_models_crypto::MlsCommitPayload;
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_wire::{
    CommittedEventFullView, Event, EventKind, MlsGroupValue, StreamCommit, StreamRef,
};
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};

use crate::AsyncPgConnection;

fn unavailable(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: recording key source {detail}",
        arkret_wire::ErrorCode::TemporarilyUnavailable.as_str()
    ))
}

fn refused(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: recording key source {detail}",
        ConflictCode::FailedPrecondition
    ))
}

async fn original(
    conn: &mut AsyncPgConnection,
    id: &arkret_wire::EventId,
) -> PersistenceResult<CommittedEventFullView> {
    let source = crate::committed_disclosure::accepted_full_event_in_connection(conn, id)
        .await?
        .ok_or_else(|| unavailable("has no retained accepted original"))?;
    source
        .validate_shape()
        .map_err(PersistenceError::database)?;
    if crate::producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        &source.event,
        &source.commit,
    )
    .await?
    .is_none()
    {
        return Err(unavailable("has no verified original producer source"));
    }
    Ok(source)
}

fn same_scope(
    source: &CommittedEventFullView,
    event: &Event,
    accepting: &StreamCommit,
    scope: &arkret_wire::ScopeRef,
) -> PersistenceResult<()> {
    let stream =
        StreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?;
    if &source.event.scope_ref != scope
        || source.commit.stream_ref != stream
        || accepting.stream_ref != stream
        || source.commit.stream_position >= accepting.stream_position
    {
        return Err(refused(
            "differs from the actual scope or accepting predecessor cut",
        ));
    }
    Ok(())
}

fn require_genesis(
    original: &CommittedEventFullView,
    group: &MlsGroupValue,
) -> PersistenceResult<()> {
    if original.event.kind != EventKind::MlsGenesis
        || original.event.event_id != group.genesis_event_ref
    {
        return Err(unavailable(
            "immutable Genesis is not its native accepted original",
        ));
    }
    let payload: MlsGenesisPayload = serde_json::from_value(
        serde_json::to_value(&original.event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    if payload.mls_group_id().map_err(PersistenceError::database)?
        != group
            .effective_scope
            .canonical_mls_group_id()
            .map_err(PersistenceError::database)?
    {
        return Err(unavailable("immutable Genesis has another MLS group"));
    }
    Ok(())
}

/// The caller already holds the parent stream authorization cut used by Start's
/// capability, Call, consent and lifecycle gates. This is internal provenance
/// verification; it does not grant the recorder any historical Event or key read.
pub(super) async fn require_current(
    conn: &mut AsyncPgConnection,
    event: &Event,
    accepting: &StreamCommit,
    opening: &CallRecordingStartPayload,
) -> PersistenceResult<()> {
    let key = opening
        .capture_metadata
        .key_ref
        .as_ref()
        .ok_or_else(|| refused("is missing"))?;
    let selected = key
        .group_state_ref
        .event_id()
        .map_err(PersistenceError::database)?;
    let scope = arkret_wire::ScopeRef::Call {
        parent_scope: Box::new(event.scope_ref.clone()),
        call_id: opening.call_id.clone(),
    };
    let scope_key = crate::mls_group_current_states::scope_key(&scope)?;
    let group = crate::mls_group_current_states::locked_group(conn, &scope_key)
        .await?
        .ok_or_else(|| refused("has no accepted current MLS group"))?;
    coland_domain::call_media::require_capture_key(
        &scope,
        &group.value.effective_scope,
        &selected,
        &group.value.current_mls_commit_event_ref,
    )
    .map_err(|_| refused("is not this scope's exact accepted winning state"))?;
    if group.value.current_key_access_revision != group.value.covered_key_access_revision {
        return Err(PersistenceError::Conflict(format!(
            "{}: Call MLS group covered_key_access_revision {} lags current_key_access_revision {}",
            arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE,
            group.value.covered_key_access_revision,
            group.value.current_key_access_revision,
        )));
    }
    if let super::CaptureProducer::ParticipantEndpoint { actor_id, endpoint } =
        &opening.capture_producer
    {
        use diesel::sql_query;
        use diesel::sql_types::{Jsonb, Text};
        use horme::RunQueryDsl;
        let leaf=sql_query("SELECT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND actor_id=$2 AND current_event_ref=$3 AND binding->'endpoint'=$4) AS present")
            .bind::<Text,_>(&scope_key).bind::<Jsonb,_>(serde_json::json!(actor_id))
            .bind::<Text,_>(selected.as_str()).bind::<Jsonb,_>(serde_json::json!(endpoint))
            .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        let row=sql_query("SELECT value AS payload FROM call_component_current_states WHERE source_stream_ref=$1 AND call_id=$2 AND selector->>'kind'='call_roster' FOR SHARE")
            .bind::<Jsonb,_>(serde_json::json!(accepting.stream_ref))
            .bind::<Text,_>(opening.call_id.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let mut entitled = false;
        for (p, join) in roster
            .active_participants()
            .map_err(PersistenceError::database)?
        {
            if p.actor_id == *actor_id
                && p.endpoint == *endpoint
                && join.stream_ref == accepting.stream_ref
                && crate::call_state_current_states::lease::lease_covers_in_connection(
                    conn,
                    &join.commit_id,
                    group.value.current_key_access_revision,
                    accepting.committed_at,
                )
                .await?
            {
                entitled = true;
                break;
            }
        }
        if !entitled {
            return Err(refused("producer has no current call media lease"));
        }
        if !leaf || actor_id != &event.actor_id {
            return Err(refused("producer is absent from the winning call tree"));
        }
    }
    let source = original(conn, &selected).await?;
    same_scope(&source, event, accepting, &scope)?;
    // A membership/key-access update may cover mls_group without replacing Q.
    // Its current row revision is not Q's creation Commit.
    if selected == group.value.genesis_event_ref {
        require_genesis(&source, &group.value)?;
        let payload: MlsGenesisPayload = serde_json::from_value(
            serde_json::to_value(&source.event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
        if group.value.epoch != 0 || payload.ratchet_tree_ref != group.value.public_tree_ref {
            return Err(unavailable(
                "Genesis does not match its winning public state",
            ));
        }
    } else {
        if source.event.kind != EventKind::MlsCommit {
            return Err(unavailable("winning state is not an accepted MLS Commit"));
        }
        let payload: MlsCommitPayload = serde_json::from_value(
            serde_json::to_value(&source.event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
        if payload.next_epoch() != group.value.epoch
            || payload.ratchet_tree_ref() != &group.value.public_tree_ref
            || payload.mls_group_id().map_err(PersistenceError::database)?
                != scope
                    .canonical_mls_group_id()
                    .map_err(PersistenceError::database)?
        {
            return Err(unavailable(
                "Commit does not match its winning public state",
            ));
        }
        let genesis = original(conn, &group.value.genesis_event_ref).await?;
        same_scope(&genesis, event, accepting, &scope)?;
        require_genesis(&genesis, &group.value)?;
        if genesis.commit.stream_position >= source.commit.stream_position {
            return Err(unavailable("winning Commit precedes its immutable Genesis"));
        }
    }
    Ok(())
}

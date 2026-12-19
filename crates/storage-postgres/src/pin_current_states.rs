//! Shared Pin admission and its effective ordered roster at one Commit cut.

use arkret_models_collaboration::objects::productivity::{
    PinApplyError, PinCurrentValue, PinOperation,
};
use arkret_wire::{EventKind, PinScope, ScopeRef, StreamRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

#[derive(diesel::QueryableByName)]
struct CurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

fn absent() -> PersistenceError {
    PersistenceError::NotFound("pin target not found".into())
}

async fn object_scope(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    id: &str,
) -> PersistenceResult<ScopeRef> {
    if let Ok(message) = arkret_wire::MessageId::new(id) {
        return crate::message_revision_current_states::locked_message_target(
            conn, realm, &message,
        )
        .await
        .map(|target| target.scope_ref)
        .map_err(|error| match error {
            PersistenceError::NotFound(_) => absent(),
            other => other,
        });
    }
    let (table, key) = if arkret_wire::StrandId::new(id).is_ok() {
        ("strand_current_states", "strand_id")
    } else if arkret_wire::SpaceId::new(id).is_ok() {
        ("space_current_states", "space_id")
    } else if arkret_wire::RelationId::new(id).is_ok() {
        ("relation_current_states", "relation_id")
    } else {
        return Err(absent());
    };
    let query = format!(
        "SELECT s.current_commit_id,s.value,c.stream_ref,s.current_stream_position FROM {table} s JOIN stream_commits c ON c.realm_id=s.realm_id AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position WHERE s.realm_id=$1 AND s.{key}=$2 FOR SHARE OF s"
    );
    let row = diesel::sql_query(query)
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(id)
        .get_result::<CurrentRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(absent)?;
    let stream: StreamRef =
        serde_json::from_value(row.stream_ref).map_err(PersistenceError::database)?;
    if row
        .value
        .get("scope_circle_id")
        .is_some_and(|field| !field.is_null())
    {
        return Err(absent());
    }
    match stream {
        StreamRef::Realm { realm_id } if realm_id == *realm => Ok(ScopeRef::realm(realm_id)),
        _ => Err(absent()),
    }
}

pub(crate) async fn pin_scope_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    home: &PinScope,
) -> PersistenceResult<ScopeRef> {
    match home {
        PinScope::Realm { id } if id == realm => Ok(ScopeRef::Realm {
            realm_id: realm.clone(),
        }),
        PinScope::Strand { id } => object_scope(conn, realm, id.as_str()).await,
        PinScope::Space { id } => object_scope(conn, realm, id.as_str()).await,
        _ => Err(absent()),
    }
}

pub(crate) async fn commit_pin_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if !matches!(
        event.kind,
        EventKind::PinAdd | EventKind::PinRemove | EventKind::PinReorder
    ) {
        return Ok(());
    }
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let payload = PinOperation::from_event(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if let PinOperation::Add(add) = &payload {
        add.validate().map_err(PersistenceError::database)?;
        if add.note.is_some() {
            #[derive(diesel::QueryableByName)]
            struct Activated {
                #[diesel(sql_type = diesel::sql_types::Bool)]
                present: bool,
            }
            let scope_key = arkret_canonical::canonical_json_string(&event.scope_ref)
                .map_err(PersistenceError::database)?;
            let activated = diesel::sql_query("SELECT EXISTS(SELECT 1 FROM mls_group_current_states WHERE realm_id=$1 AND scope_key=$2) AS present")
                .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(scope_key).get_result::<Activated>(&mut *conn).await.map_err(PersistenceError::database)?.present;
            if activated {
                return Err(PersistenceError::Conflict("mls_activation_required: Pin note must use encrypted_note in an activated scope".into()));
            }
        }
    }
    let home = payload.pin_scope().clone();
    let effective = pin_scope_in_connection(conn, &event_realm_id, &home).await?;
    let stream = StreamRef::from_scope(&effective, Some(event_realm_id.clone()))
        .map_err(PersistenceError::database)?;
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != event_realm_id
        || effective != event.scope_ref
        || stream != commit.stream_ref
        || commit.event_ref != event.event_id
    {
        return Err(absent());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    let target = object_scope(conn, &event_realm_id, payload.target_ref()).await?;
    if target != effective && !matches!(target, ScopeRef::Realm { .. }) {
        return Err(absent());
    }
    let subject =
        arkret_canonical::canonical_json_string(&home).map_err(PersistenceError::database)?;
    let position = i64::try_from(commit.stream_position).map_err(PersistenceError::database)?;
    let prior = diesel::sql_query("SELECT current_commit_id,value,source_stream_ref AS stream_ref,current_stream_position FROM pin_current_states WHERE realm_id=$1 AND pin_scope_key=$2 FOR UPDATE")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&subject)
        .get_result::<CurrentRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let mut value = match prior {
        Some(row) => {
            if row.stream_ref
                != serde_json::to_value(&stream).map_err(PersistenceError::database)?
                || row.current_stream_position >= position
            {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: pin source prefix differs".into(),
                ));
            }
            let value: PinCurrentValue =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            let revision = arkret_wire::CurrentRevision {
                commit_id: row
                    .current_commit_id
                    .parse()
                    .map_err(PersistenceError::database)?,
                stream_position: u64::try_from(row.current_stream_position)
                    .map_err(PersistenceError::database)?,
            };
            value
                .validate_at(&stream, &revision)
                .map_err(PersistenceError::database)?;
            value
        }
        None => PinCurrentValue::default(),
    };
    let source = arkret_wire::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: stream.clone(),
        stream_position: commit.stream_position,
    };
    value
        .apply(&payload, &source)
        .map_err(|error| match error {
            PinApplyError::TargetNotPinned => PersistenceError::Conflict(
                "pin_target_not_pinned: target is absent from the current roster".into(),
            ),
            PinApplyError::ExpectedRankMismatch => {
                PersistenceError::Conflict("failed_precondition: pin expected_rank differs".into())
            }
            PinApplyError::Invalid(error) => PersistenceError::SchemaViolation(error.to_string()),
        })?;
    diesel::sql_query("INSERT INTO pin_current_states (realm_id,pin_scope_key,pin_scope,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$8,$4,$5,$6,$7) ON CONFLICT(realm_id,pin_scope_key) DO UPDATE SET current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&subject)
        .bind::<Jsonb,_>(serde_json::to_value(&home).map_err(PersistenceError::database)?)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position)
        .bind::<Jsonb,_>(serde_json::to_value(&value).map_err(PersistenceError::database)?)
        .bind::<Timestamptz,_>(commit.committed_at)
        .bind::<Jsonb,_>(serde_json::to_value(&stream).map_err(PersistenceError::database)?)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

/// A member's signed snapshot discloses only that reader's Pin entries.
/// Preserve the verified successor and mark its one home for a fresh snapshot.
pub(crate) async fn invalidate_replica_home(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let operation = PinOperation::from_event(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let stream = event.stream_ref().map_err(PersistenceError::database)?;
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != event_realm_id
        || commit.event_ref != event.event_id
        || commit.stream_ref != stream
    {
        return Err(PersistenceError::SchemaViolation(
            "Pin replica differs from its accepted source".into(),
        ));
    }
    let home = operation.pin_scope();
    let scope_key =
        arkret_canonical::canonical_json_string(home).map_err(PersistenceError::database)?;
    let source = serde_json::to_value(&stream).map_err(PersistenceError::database)?;
    diesel::sql_query("DELETE FROM pin_current_states WHERE realm_id=$1 AND pin_scope_key=$2 AND source_stream_ref=$3")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&scope_key).bind::<Jsonb,_>(&source)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let selector = arkret_wire::CurrentSelector::Pin {
        pin_scope: home.clone(),
    };
    diesel::sql_query("DELETE FROM replica_authorization_rows WHERE realm_id=$1 AND selector=$2 AND source_stream_ref=$3")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(selector).map_err(PersistenceError::database)?).bind::<Jsonb,_>(&source)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let anchor = crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: event_realm_id.clone(),
    })?;
    diesel::sql_query("UPDATE replica_stream_anchors SET pin_refresh_pending=TRUE WHERE realm_id=$1 AND stream_key=$2")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&anchor)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

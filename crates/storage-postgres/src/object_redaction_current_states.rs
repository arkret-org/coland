//! The `object_redaction` typed current writer at the accepting StreamCommit cut.
//!
//! `models/event-and-patch.md` §4.2.4 and `sync/current-state.md` make every
//! committed redaction one assertion in the set of its verbatim target: the
//! element is tagged by the accepting Event's `<event_id>:0` dot and carries
//! the complete redact payload, and no writer removes an element. The first assertion fixes the
//! terminal state. Later writes may only narrow the effective metadata set. Only closed stubs
//! survive for Message and Event targets.
//!
//! Authorization is the same-cut evaluator of
//! [`crate::realm_authorization_cut`]: a joined member holding
//! `ak.message.redact`, or the author holding `ak.message.redact.own` inside
//! its redact window. A Blob-targeted `ak.redaction` uses the cross-object
//! redaction capability and atomically marks the owning Realm's Blob.

use arkret_models_collaboration::events_payloads::message::MessageRedactPayload;
use arkret_models_collaboration::events_payloads::redaction::{
    CrossObjectRedactionPayload, ObjectRedactionAssertionValue, ObjectRedactionCurrentValue,
    ObjectRedactionEntry,
};
use arkret_models_kernel::exact_current_state::CanonicalEventDot;
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

use crate::message_revision_current_states::{
    locked_message_target, require_active_discussion_strand, require_message_write_carrier,
};
use crate::realm_authorization_cut::{
    AuthoredTarget, RealmAuthorizationCut, lock_realm_authorization_cut,
};

fn schema_violation(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.to_string())
}

fn redaction_error(error: arkret_wire::WireError) -> PersistenceError {
    match &error {
        arkret_wire::WireError::Protocol(code)
            if code == arkret_wire::ReasonCode::REDACTION_PRESERVE_NOT_STRICT_SUBSET
                || code == arkret_wire::ReasonCode::REDACTION_PRESERVE_INVALID_PATH =>
        {
            PersistenceError::Conflict(code.clone())
        }
        _ => schema_violation(error),
    }
}

pub(crate) async fn bound_paths(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    target: &str,
    object: &serde_json::Value,
    before: i64,
) -> PersistenceResult<Vec<String>> {
    let bindings = arkret_schema::redaction_schema_bindings(target, object.get("schema_refs"))
        .map_err(schema_violation)?;
    let mut documents = Vec::new();
    for id in bindings.custom_ids() {
        let row = diesel::sql_query(
            "SELECT value AS payload FROM schema_definition_current_states \
             WHERE realm_id=$1 AND schema_id=$2 AND current_stream_position<$3 AND value->>'$id'=$2",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(id)
        .bind::<BigInt, _>(before)
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("dependency_missing: uncommitted schema_ref".into()))?;
        documents.push(row.payload);
    }
    bindings.allowed_paths(&documents).map_err(schema_violation)
}

/// Shared cross-object `ak.redaction` writer (authority admission and replica apply).
pub(crate) async fn apply_cross_object_redaction(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    enforce_authority: bool,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != arkret_wire::EventKind::Redaction {
        return Ok(());
    }
    let payload: CrossObjectRedactionPayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(schema_violation)?)
            .map_err(schema_violation)?;
    let target = payload.target_ref.as_str().to_owned();
    let before = i64::try_from(commit.stream_position).map_err(schema_violation)?;
    if enforce_authority {
        if crate::scope_access::scoped_event_stream(event)? != commit.stream_ref {
            return Err(PersistenceError::NotFound(
                "scope target not found".to_owned(),
            ));
        }
        crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
            conn, event, commit, prepared,
        )
        .await?;
        if !target.starts_with("ak:relation:")
            && !target.starts_with("ak:space:")
            && !target.starts_with("ak:actor_profile:")
        {
            crate::scope_access::ensure_scope_target(
                conn,
                &event_realm_id,
                &event.scope_ref,
                &target,
                before,
            )
            .await?;
        }
    }
    if target.starts_with("ak:message:") {
        return Err(schema_violation("Message requires ak.message.redact"));
    }
    if target.starts_with("ak:event:") {
        let forbidden = diesel::sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM canonical_events WHERE realm_id=$1 AND envelope->>'event_id'=$2 AND kind='ak.poll.close' AND state='committed')) AS payload")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&target)
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if forbidden.payload == true {
            return Err(PersistenceError::Conflict(
                "failed_precondition: poll_close_redaction_forbidden".into(),
            ));
        }
    }
    let mut value = load_redactions(conn, &event_realm_id, &target).await?;
    let first = value.assertions.is_empty();
    let family = match target
        .split(':')
        .nth(1)
        .filter(|_| target.starts_with("ak:"))
    {
        Some(f @ ("strand" | "space" | "relation" | "actor_profile")) => Some(f),
        _ => None,
    };
    let mut object = serde_json::Value::Null;
    if let Some(f) = family {
        let scope = if f == "actor_profile" {
            "scope_ref=$4"
        } else {
            "$4::jsonb IS NOT NULL"
        };
        let query = format!(
            "SELECT value AS payload FROM {f}_current_states WHERE realm_id=$1 AND {f}_id=$2 AND current_stream_position<$3 AND {scope} FOR UPDATE"
        );
        object = diesel::sql_query(query)
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(&target)
            .bind::<BigInt, _>(before)
            .bind::<Jsonb, _>(serde_json::json!(event.scope_ref))
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| PersistenceError::NotFound("redaction target unavailable".into()))?
            .payload;
    }
    let allowed = bound_paths(conn, &event_realm_id, &target, &object, before).await?;
    if target.starts_with("ak:strand:")
        && object
            .get("schema_refs")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|refs| {
                refs.iter()
                    .any(|id| id == arkret_wire::SchemaId::CALENDAR_EVENT_V1)
            })
        && payload
            .preserve
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|p| p == "metadata.fields.calendar")
    {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::RedactionProfilePathLocked
                .as_str()
                .to_string(),
        ));
    }
    if first && target.starts_with("ak:space:") {
        let space = arkret_wire::SpaceId::new(&target).map_err(schema_violation)?;
        crate::space_current_states::require_no_live_dependents_in_connection(
            conn,
            &event_realm_id,
            &space,
        )
        .await?;
    }

    let tag_id = CanonicalEventDot::new(event.event_id.clone(), 0).map_err(schema_violation)?;
    value
        .tighten_with_allowed(
            ObjectRedactionEntry {
                tag_id,
                value: ObjectRedactionAssertionValue::CrossObject(payload),
            },
            &allowed,
        )
        .map_err(redaction_error)?;
    let revision = arkret_wire::CurrentRevision {
        commit_id: commit.commit_id.clone(),
        stream_position: commit.stream_position,
    };
    if target.starts_with("ak:event:") {
        if first {
            let source=diesel::sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id WHERE e.realm_id=$1 AND e.envelope->>'event_id'=$2 AND e.state='committed' AND c.stream_ref=$3 AND c.stream_position<$4")
                .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&target)
                .bind::<Jsonb,_>(serde_json::json!(commit.stream_ref)).bind::<BigInt,_>(before)
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(||PersistenceError::Conflict("dependency_missing: Event unavailable".into()))?;
            let original: arkret_wire::Event =
                serde_json::from_value(source.payload).map_err(schema_violation)?;
            if original.scope_ref != event.scope_ref {
                return Err(PersistenceError::NotFound("Event unavailable".into()));
            }
            value.redacted_event_stub = Some(
                value
                    .event_stub(&original, revision.clone())
                    .map_err(schema_violation)?,
            );
        } else if let Some(stub) = &mut value.redacted_event_stub {
            stub.redaction_revision = revision.clone();
        }
    }
    value
        .validate_at_revision(&target, &revision)
        .map_err(schema_violation)?;
    let row = serde_json::json!({"selector":{"kind":"object_redaction","target_ref":target},
        "revision":{"stream_position":commit.stream_position,"commit_id":commit.commit_id},"value":value});
    if arkret_canonical::canonical_json_bytes(&row)
        .map_err(schema_violation)?
        .len()
        > 1_048_576
    {
        return Err(PersistenceError::Conflict(
            "state_entry_limit_exceeded".into(),
        ));
    }
    if first && target.starts_with("ak:relation:") {
        crate::unit_of_work::redact_relation(conn, event, commit, &target).await?;
    }
    diesel::sql_query(
        "INSERT INTO object_redaction_current_states \
         (realm_id,target_ref,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (realm_id,target_ref) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(&target)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(before)
    .bind::<Jsonb, _>(&serde_json::to_value(&value).map_err(PersistenceError::database)?)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if let Some(f) = family {
        if matches!(f, "strand" | "space")
            && commit.stream_ref
                != (arkret_wire::StreamRef::Realm {
                    realm_id: event_realm_id.clone(),
                })
        {
            return Err(schema_violation("object redaction requires Realm stream"));
        }
        let preserve = value
            .effective_preserve(&target)
            .map_err(schema_violation)?;
        if first {
            object
                .as_object_mut()
                .ok_or_else(|| schema_violation("invalid object"))?
                .remove("state_changed_at");
        }
        arkret_models_collaboration::events_payloads::redaction::project_redacted_object(
            &mut object,
            &target,
            &preserve,
            &arkret_canonical::format_timestamp_canonical(commit.committed_at),
            event.event_id.as_str(),
        );
        let additional = match f {
            "strand" => {
                ", calendar_schedule_source_value=CASE WHEN calendar_schedule_source_value IS NULL THEN NULL ELSE calendar_schedule_source_value || jsonb_build_object('source',NULL,'metadata_context',NULL,'strand_revision',jsonb_build_object('commit_id',$3::text,'stream_position',$4::bigint)) END"
            }
            "relation" => ", state='tombstoned'",
            _ => "",
        };
        let query = format!(
            "UPDATE {f}_current_states SET value=$6,current_commit_id=$3,current_stream_position=$4,updated_at=$5 {additional} WHERE realm_id=$1 AND {f}_id=$2 AND (current_stream_position<$4 OR current_commit_id=$3)"
        );
        let changed = diesel::sql_query(query)
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(&target)
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<BigInt, _>(before)
            .bind::<Timestamptz, _>(commit.committed_at)
            .bind::<Jsonb, _>(object)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        if changed != 1 {
            return Err(PersistenceError::Conflict(
                "cas_conflict: redaction target moved".into(),
            ));
        }
    }
    if first && target.starts_with("ak:strand:") {
        // Shared by the governing transaction and verified replica replay.
        diesel::sql_query(
            "UPDATE realm_bootstrap_current_states
            SET value=jsonb_set(value,'{default_strand_id}','null'::jsonb),current_commit_id=$3,
                current_stream_position=$4,updated_at=$5
            WHERE realm_id=$1 AND state_family='realm_settings' AND value->>'default_strand_id'=$2 AND current_stream_position<$4",
        )
        .bind::<Text, _>(event_realm_id.as_str())
        .bind::<Text, _>(&target)
        .bind::<Text, _>(commit.commit_id.as_str())
        .bind::<BigInt, _>(before)
        .bind::<Timestamptz, _>(commit.committed_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    if arkret_wire::BlobRef::new(&target).is_ok() {
        diesel::sql_query("UPDATE blobs SET redacted=true WHERE id=$1 AND realm_id=$2")
            .bind::<Text, _>(&target)
            .bind::<Text, _>(event_realm_id.as_str())
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    Ok(())
}

async fn load_redactions(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    target: &str,
) -> PersistenceResult<ObjectRedactionCurrentValue> {
    #[derive(diesel::QueryableByName)]
    struct Previous {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let value = diesel::sql_query(
        "SELECT value FROM object_redaction_current_states \
         WHERE realm_id=$1 AND target_ref=$2 FOR UPDATE",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(target)
    .get_result::<Previous>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(|previous| serde_json::from_value::<ObjectRedactionCurrentValue>(previous.value))
    .transpose()
    .map_err(PersistenceError::database)?
    .unwrap_or_else(|| ObjectRedactionCurrentValue::default());
    Ok(value)
}

pub(crate) async fn message_redaction_current_value(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    event: &arkret_wire::Event,
    payload: MessageRedactPayload,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<ObjectRedactionCurrentValue> {
    let message_id = payload.message_id.clone();
    let mut value = load_redactions(conn, realm, payload.message_id.as_str()).await?;
    value
        .tighten(ObjectRedactionEntry {
            tag_id: CanonicalEventDot::new(event.event_id.clone(), 0).map_err(schema_violation)?,
            value: ObjectRedactionAssertionValue::Message(payload),
        })
        .map_err(redaction_error)?;
    let preserve = value
        .effective_preserve(message_id.as_str())
        .map_err(redaction_error)?;
    // The private materialization shares the current row lock and revision.
    // A redaction assertion is never serialized as a message_revision payload.
    let previous=diesel::sql_query("SELECT COALESCE(m.redacted_message,
      jsonb_strip_nulls(jsonb_build_object(
        'id',m.message_id,'schema','ak.schema.message.v1','revision_root_id',m.message_id,
        'effective_scope',jsonb_build_object('kind','realm','realm_id',m.realm_id),
        'strand_id',COALESCE(m.value->'strand_id',m.value#>'{creation_context,strand_id}'),
        'created_at',COALESCE(m.value#>'{creation_context,created_at}',e.envelope->'created_at'),
        'created_by',COALESCE(m.value#>'{creation_context,created_by}',e.envelope->'actor_id'),
        'updated_at',CASE WHEN m.value ? 'creation_context' THEN e.envelope->'created_at' END,
        'updated_by',CASE WHEN m.value ? 'creation_context' THEN e.envelope->'actor_id' END))) AS payload
      FROM message_revision_current_states m
      LEFT JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
      LEFT JOIN canonical_events e ON e.pk=c.event_pk
      WHERE m.realm_id=$1 AND m.message_id=$2 AND m.current_stream_position<$3 FOR UPDATE OF m")
      .bind::<Text,_>(realm.as_str()).bind::<Text,_>(message_id.as_str())
      .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(schema_violation)?)
      .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
      .ok_or_else(||PersistenceError::Conflict("dependency_missing: Message creation unavailable".into()))?;
    let mut stub = previous.payload;
    if !stub["strand_id"].is_string() {
        return Err(schema_violation("Message creation context missing Strand"));
    }
    arkret_models_collaboration::events_payloads::redaction::project_redacted_object(
        &mut stub,
        message_id.as_str(),
        &preserve,
        &arkret_canonical::format_timestamp_canonical(commit.committed_at),
        event.event_id.as_str(),
    );
    value.redacted_message = Some(stub.clone());
    let revision = arkret_wire::CurrentRevision {
        commit_id: commit.commit_id.clone(),
        stream_position: commit.stream_position,
    };
    value
        .validate_at_revision(message_id.as_str(), &revision)
        .map_err(schema_violation)?;
    let row = serde_json::json!({"selector":{"kind":"object_redaction","target_ref":message_id},"revision":revision,"value":value});
    if arkret_canonical::canonical_json_bytes(&row)
        .map_err(schema_violation)?
        .len()
        > 1_048_576
    {
        return Err(PersistenceError::Conflict(
            "state_entry_limit_exceeded".into(),
        ));
    }
    diesel::sql_query("UPDATE message_revision_current_states SET value=NULL,redacted_message=$3,current_commit_id=$4,current_stream_position=$5,updated_at=$6 WHERE realm_id=$1 AND message_id=$2")
      .bind::<Text,_>(realm.as_str()).bind::<Text,_>(message_id.as_str()).bind::<Jsonb,_>(stub)
      .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(schema_violation)?)
      .bind::<Timestamptz,_>(commit.committed_at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(value)
}

/// Admit `ak.message.redact` and add its assertion to the Message's
/// `object_redaction` set. Every other kind is left to its own writer.
#[inline(never)]
pub(crate) fn commit_message_redact_current_state_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a arkret_wire::Event,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    if event.kind != arkret_wire::EventKind::MessageRedact {
        return Box::pin(std::future::ready(Ok(())));
    }
    crate::boxed_future(|| {
        commit_message_redact_current_state_in_connection_inner(conn, event, commit, prepared)
    })
}

async fn commit_message_redact_current_state_in_connection_inner(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    require_message_write_carrier(event, commit)?;
    let payload: MessageRedactPayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(schema_violation)?;
    lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_governed_member(&event.kind)?;
    let target = locked_message_target(conn, &event_realm_id, &payload.message_id).await?;
    if target.scope_ref != event.scope_ref {
        return Err(PersistenceError::NotFound("message not found".to_owned()));
    }
    crate::scope_access::ensure_scope_member(
        conn,
        &event_realm_id,
        &event.scope_ref,
        event.ghost_gateway().unwrap_or(&event.actor_id),
    )
    .await?;
    cut.require_authored_target_in_connection(
        conn,
        event,
        &AuthoredTarget {
            author: &target.author,
            created_at: target.created_at,
            strand_id: &target.strand_id,
        },
        commit,
        prepared,
    )
    .await?;
    // `strand-and-message.md` §4: a Message of a Strand whose discussion
    // track is not active is refused for redact as for create and revise.
    require_active_discussion_strand(conn, &event_realm_id, &target.strand_id, &event.scope_ref)
        .await?;
    let value =
        message_redaction_current_value(conn, &event_realm_id, event, payload, commit).await?;
    value
        .validate_for_subject(target.message_id.as_str())
        .map_err(schema_violation)?;
    let inserted = diesel::sql_query(
        "INSERT INTO object_redaction_current_states \
         (realm_id,target_ref,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(realm_id,target_ref) DO UPDATE SET current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(target.message_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(
        i64::try_from(commit.stream_position)
            .map_err(|_| schema_violation("redaction stream position exceeds BIGINT"))?,
    )
    .bind::<Jsonb, _>(&serde_json::to_value(&value).map_err(PersistenceError::database)?)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(PersistenceError::Internal(
            "object_redaction row appeared inside the Message lock".to_owned(),
        ));
    }
    Ok(())
}

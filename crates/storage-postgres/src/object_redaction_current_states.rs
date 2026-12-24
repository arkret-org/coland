//! The `object_redaction` typed current writer at the accepting StreamCommit cut.
//!
//! `models/event-and-patch.md` §4.2.4 and `sync/current-state.md` make every
//! committed redaction one assertion in the set of its verbatim target: the
//! element is tagged by the accepting Event's `<event_id>:0` dot and carries
//! the complete redact payload, and no writer removes an element. A Message
//! that is already redacted is terminal, so a second redact of it is refused
//! and its subject holds exactly one assertion. The Message's own state is
//! never mirrored here; every read path derives the withheld Message from
//! this family.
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
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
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
        if !target.starts_with("ak:relation:") && !target.starts_with("ak:space:") {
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
    if target.starts_with("ak:space:") {
        let space = arkret_wire::SpaceId::new(&target).map_err(schema_violation)?;
        diesel::sql_query("SELECT value AS payload FROM space_current_states WHERE realm_id=$1 AND space_id=$2 AND current_stream_position<$3 FOR UPDATE")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&target).bind::<BigInt,_>(before)
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||PersistenceError::NotFound("Space unavailable".into()))?;
        crate::space_current_states::require_no_live_dependents_in_connection(
            conn,
            &event_realm_id,
            &space,
        )
        .await?;
    }
    if target.starts_with("ak:relation:") {
        crate::unit_of_work::redact_relation(conn, event, commit, &target).await?;
    }
    let mut value = load_redactions(conn, &event_realm_id, &target).await?;
    let tag_id = CanonicalEventDot::new(event.event_id.clone(), 0).map_err(schema_violation)?;
    value
        .tighten(ObjectRedactionEntry {
            tag_id,
            value: ObjectRedactionAssertionValue::CrossObject(payload),
        })
        .map_err(schema_violation)?;
    value
        .validate_for_subject(&target)
        .map_err(schema_violation)?;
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
    if target.starts_with("ak:strand:") {
        if commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        {
            return Err(schema_violation("Strand redaction requires Realm stream"));
        }
        let revision = arkret_wire::CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        };
        let patch = serde_json::json!({"state":"redacted","state_changed_at":commit.committed_at,"updated_at":commit.committed_at,"updated_by":event.actor_id});
        let changed=diesel::sql_query("UPDATE strand_current_states
            SET value=value || $6, current_commit_id=$3,current_stream_position=$4,updated_at=$5,
            calendar_schedule_source_value=CASE WHEN calendar_schedule_source_value IS NULL THEN NULL
                ELSE calendar_schedule_source_value || jsonb_build_object('source',NULL,'metadata_context',NULL,'strand_revision',$7::jsonb) END
            WHERE realm_id=$1 AND strand_id=$2 AND current_stream_position<$4 AND value->>'state' IN ('active','archived')")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(&target).bind::<Text,_>(commit.commit_id.as_str())
            .bind::<BigInt,_>(before).bind::<Timestamptz,_>(commit.committed_at).bind::<Jsonb,_>(patch)
            .bind::<Jsonb,_>(serde_json::to_value(revision).map_err(PersistenceError::database)?)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if changed != 1 {
            return Err(PersistenceError::Conflict("strand_already_terminal".into()));
        }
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
    .unwrap_or_else(|| ObjectRedactionCurrentValue { assertions: vec![] });
    Ok(value)
}

pub(crate) async fn message_redaction_current_value(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    event: &arkret_wire::Event,
    payload: MessageRedactPayload,
) -> PersistenceResult<ObjectRedactionCurrentValue> {
    let mut value = load_redactions(conn, realm, payload.message_id.as_str()).await?;
    value
        .tighten(ObjectRedactionEntry {
            tag_id: CanonicalEventDot::new(event.event_id.clone(), 0).map_err(schema_violation)?,
            value: ObjectRedactionAssertionValue::Message(payload),
        })
        .map_err(schema_violation)?;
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
    let value = message_redaction_current_value(conn, &event_realm_id, event, payload).await?;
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

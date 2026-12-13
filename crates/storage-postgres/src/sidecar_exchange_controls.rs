//! Durable exchange controls at one accepted native Sidecar cut.

use arkret_models_collaboration::events_payloads::sidecar::SidecarExchangeControlPayload;
use arkret_models_collaboration::exact_current_state::CanonicalEventDot;
use arkret_models_collaboration::sidecar::{
    SidecarExchangeControlAssertion, SidecarExchangeControlsValue,
};
use arkret_wire::{Event, EventKind, StreamCommit, StreamRef};
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

#[derive(diesel::QueryableByName)]
struct Current {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    source_stream_ref: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

fn refused(code: ConflictCode, detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("{code}: {detail}"))
}

fn corrupt(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Internal(format!("stored Sidecar exchange controls: {detail}"))
}

pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    authorize: bool,
) -> PersistenceResult<()> {
    if event.kind != EventKind::SidecarExchangeControl {
        return Ok(());
    }
    let payload: SidecarExchangeControlPayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    payload
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let private_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
    let Some(sidecar_id) = private_id.as_ref() else {
        return Err(corrupt("private stream required"));
    };
    let stream = StreamRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&sidecar_id.event_id()),
    };
    if commit.stream_ref != stream
        || commit.event_ref != event.event_id
        || event.executed_by.is_some()
        || event.applet_id.is_some()
    {
        return Err(PersistenceError::SchemaViolation(
            "Sidecar control requires its exact native stream and direct controller".to_owned(),
        ));
    }
    let context =
        serde_json::to_value(&payload.strand_context()).map_err(PersistenceError::database)?;
    let digest = arkret_canonical::canonical_sha256(&payload.strand_context())
        .map_err(PersistenceError::database)?;
    if authorize {
        let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        let account = event.actor_id.as_account_id().ok_or_else(|| {
            refused(
                ConflictCode::CapabilityDenied,
                "Sidecar control has no controller Account",
            )
        })?;
        if crate::sidecar_membership_provenance::controller_in_connection(
            conn, &project, sidecar_id,
        )
        .await?
        .as_ref()
            != Some(account)
        {
            return Err(refused(
                ConflictCode::CapabilityDenied,
                "Sidecar controller is unavailable",
            ));
        }
        crate::pcr_private_authority::require_active_human_account(conn, account).await?;
    }
    let strand = diesel::sql_query(
        "SELECT EXISTS (SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
         WHERE c.stream_ref=$1 AND e.state='committed' AND e.kind='ak.strand.create'
         AND e.id=$2 AND c.stream_position<$3) AS present",
    )
    .bind::<Jsonb, _>(serde_json::json!(stream))
    .bind::<diesel::sql_types::Binary, _>(payload.strand_id.token_bytes().to_vec())
    .bind::<BigInt, _>(i64::try_from(commit.stream_position).map_err(PersistenceError::database)?)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if !strand.present {
        return Err(refused(
            ConflictCode::FailedPrecondition,
            "Strand does not belong to this private Realm",
        ));
    }
    let source = serde_json::to_value(&stream).map_err(PersistenceError::database)?;
    let position = i64::try_from(commit.stream_position).map_err(PersistenceError::database)?;
    let previous = diesel::sql_query(
        "SELECT value,source_stream_ref,current_stream_position \
         FROM sidecar_exchange_controls_current_states \
         WHERE sidecar_id=$1 AND context_ref_digest=$2 FOR UPDATE",
    )
    .bind::<Text, _>(sidecar_id.as_str())
    .bind::<Text, _>(&digest)
    .get_result::<Current>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let current = match previous {
        Some(previous) => {
            if previous.source_stream_ref != source || previous.current_stream_position >= position
            {
                return Err(refused(
                    ConflictCode::FailedPrecondition,
                    "Sidecar control does not extend its current stream",
                ));
            }
            serde_json::from_value::<SidecarExchangeControlsValue>(previous.value)
                .map_err(corrupt)?
        }
        None => SidecarExchangeControlsValue::new(Vec::new()).map_err(corrupt)?,
    };
    current
        .validate_for_context(&payload.strand_context())
        .map_err(corrupt)?;
    let current = current
        .with_assertion(SidecarExchangeControlAssertion {
            tag_id: CanonicalEventDot::new(event.event_id.clone(), 0).map_err(corrupt)?,
            value: payload.clone(),
        })
        .map_err(corrupt)?;
    let changed = diesel::sql_query(
        "INSERT INTO sidecar_exchange_controls_current_states \
         (sidecar_id,context_ref_digest,context_ref,current_commit_id,current_stream_position,source_stream_ref,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8) \
         ON CONFLICT(sidecar_id,context_ref_digest) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE sidecar_exchange_controls_current_states.context_ref=EXCLUDED.context_ref \
           AND sidecar_exchange_controls_current_states.source_stream_ref=EXCLUDED.source_stream_ref",
    )
    .bind::<Text, _>(sidecar_id.as_str())
    .bind::<Text, _>(digest)
    .bind::<Jsonb, _>(context)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(source)
    .bind::<Jsonb, _>(serde_json::to_value(current).map_err(PersistenceError::database)?)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(refused(
            ConflictCode::FailedPrecondition,
            "Sidecar control changes its source identity",
        ));
    }
    Ok(())
}

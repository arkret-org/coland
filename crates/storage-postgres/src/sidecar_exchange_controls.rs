//! Durable exchange controls at one accepted native Sidecar cut.

use arkret_models_collaboration::events_payloads::sidecar::SidecarExchangeControlPayload;
use arkret_wire::{Event, EventKind, StreamCommit, StreamRef};
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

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
    let changed = diesel::sql_query(
        "INSERT INTO sidecar_exchange_controls_current_states AS held
         (sidecar_id,strand_id,control_event_id,current_commit_id,current_stream_position,source_stream_ref,value,updated_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(sidecar_id,strand_id,control_event_id) DO UPDATE
         SET value=held.value WHERE held.current_commit_id=EXCLUDED.current_commit_id
           AND held.current_stream_position=EXCLUDED.current_stream_position
           AND held.source_stream_ref=EXCLUDED.source_stream_ref AND held.value=EXCLUDED.value",
    )
    .bind::<Text, _>(sidecar_id.as_str())
    .bind::<Text, _>(payload.strand_id.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(source)
    .bind::<Jsonb, _>(serde_json::to_value(payload.encrypted_payload).map_err(PersistenceError::database)?)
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

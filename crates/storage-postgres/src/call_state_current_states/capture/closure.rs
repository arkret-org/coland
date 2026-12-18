//! Only the current governing service may advance an automatic closure.
//! Recompute its decision at acceptance, including any intervening revocation.
use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact as Fact;
use arkret_wire::EndpointId;
use chrono::{DateTime, Utc};

use super::*;

pub(crate) async fn producer_revoked(
    conn: &mut AsyncPgConnection,
    start: &Event,
    opening: &CallRecordingStartPayload,
    at: DateTime<Utc>,
) -> PersistenceResult<bool> {
    let original =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &start.event_id)
            .await?
            .ok_or_else(|| conflict("capture Start unavailable"))?;
    if let CaptureProducer::ParticipantEndpoint { actor_id, endpoint } = &opening.capture_producer {
        let fact = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
            conn,
            start,
            &original.commit,
        )
        .await?;
        let authorization = match (fact, endpoint) {
            (Some(Fact::AccountDevice(f)), EndpointId::Device { device_id })
                if &f.device_id == device_id && f.actor == *actor_id =>
            {
                f.key.authorization_ref.event_id
            }
            (
                Some(Fact::AgentRuntime(f)),
                EndpointId::AgentRuntime {
                    verification_method,
                },
            ) if &f.verification_method == verification_method && f.actor_id == *actor_id => {
                f.authorization_event_ref
            }
            _ => return Err(conflict("original capture authorization unavailable")),
        };
        let account = actor_id
            .as_account_id()
            .ok_or_else(|| conflict("missing capture account"))?;
        if !crate::sidecar_mls_readiness::endpoint_current_in_connection(
            conn,
            account,
            endpoint,
            &authorization,
        )
        .await?
        {
            return Ok(true);
        }
        if let Some(ref sidecar_id) =
            crate::sidecar_authority_cut::private_id(conn, &start.scope_ref).await?
        {
            let realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            let Some(cut) =
                crate::sidecar_access::cut_in_connection(conn, &realm, sidecar_id).await?
            else {
                return Ok(true);
            };
            crate::project_head::require_current(
                conn,
                &realm,
                &cut.controller_account_id.station_id,
            )
            .await?;
            let floor = crate::sidecar_authority_cut::caller_floor_in_connection(
                conn, &realm, sidecar_id, actor_id,
            )
            .await?;
            if floor.is_none_or(|value| value.oldest_position > original.commit.stream_position) {
                return Ok(true);
            }
            if let EndpointId::AgentRuntime {
                verification_method,
            } = endpoint
            {
                if !crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
                    conn,
                    &cut,
                    Some((
                        &account.principal_id,
                        verification_method,
                        Some(&authorization),
                    )),
                )
                .await?
                .contains(&account.principal_id)
                {
                    return Ok(true);
                }
                let permission = super::super::private::permission(conn, &cut, account).await?;
                return Ok(permission.is_none_or(|v| match opening.capture_kind {
                    RecordingCaptureKind::Transcript => !v.transcription_allowed,
                    RecordingCaptureKind::Recording => !v.recording_allowed,
                }));
            }
            return Ok(account != &cut.controller_account_id);
        }
    }
    let realm = start
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    if !crate::scope_access::scope_member_at_cut(
        conn,
        &realm,
        &start.scope_ref,
        &start.actor_id,
        true,
    )
    .await?
    {
        return Ok(true);
    }
    if let CaptureProducer::MediaService { service_id } = &opening.capture_producer {
        if !media_capture_permitted(conn, &realm, service_id, at).await?
            || media_in_connection(conn, &realm)
                .await?
                .is_none_or(|media| {
                    &media.service_id != service_id
                        || match opening.capture_kind {
                            RecordingCaptureKind::Recording => {
                                media.recording_supported != Some(true)
                            }
                            RecordingCaptureKind::Transcript => {
                                media.transcription_supported != Some(true)
                            }
                        }
                })
        {
            return Ok(true);
        }
    }
    if let Some(reference) = &start.authorization_ref {
        let grant = GrantId::new(reference.as_str()).map_err(PersistenceError::database)?;
        if let Err(error) =
            Box::pin(source_authority::require_source(conn, start, &grant, at)).await
        {
            if error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied) {
                return Ok(true);
            }
            return Err(error);
        }
    }
    Ok(false)
}

pub(crate) async fn commit_closure(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    source: &coland_storage::CaptureClosureProducer,
) -> PersistenceResult<()> {
    let basis = &source.basis;
    let body = &basis.body;
    body.validate().map_err(invalid)?;
    if event.kind != EventKind::CallState
        || event.scope_ref != basis.stream_ref.scope_ref()
        || commit.stream_ref != basis.stream_ref
        || commit.governance_generation != basis.generation
        || event.created_at > commit.committed_at
        || commit.event_ref != event.event_id
        || commit.signature.verification_method != source.method
        || json!(event.payload) != json!(body)
    {
        return Err(conflict("capture timer differs from signed action"));
    }
    source.signer_fact(event, commit.committed_at)?;
    commit
        .verify_commit_id_matches_content()
        .map_err(PersistenceError::database)?;
    let unsigned = arkret_canonical::unsigned_value(commit, &["signature"])
        .map_err(PersistenceError::database)?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &commit.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: source.public_key.to_vec(),
        },
    )
    .map_err(|e| invalid(&e.to_string()))?;
    let (kind, segment, stopped, details) =
        match (&body.recording_transition, &body.transcript_transition) {
            (Some(t), None)
                if matches!(
                    t.to,
                    CallRecordingState::Stopped | CallRecordingState::Failed
                ) =>
            {
                (
                    RecordingCaptureKind::Recording,
                    &t.recording_id,
                    t.to == CallRecordingState::Stopped,
                    json!(t.capture_metadata),
                )
            }
            (None, Some(t))
                if matches!(
                    t.to,
                    CallTranscriptState::Stopped | CallTranscriptState::Failed
                ) =>
            {
                (
                    RecordingCaptureKind::Transcript,
                    &t.recording_id,
                    t.to == CallTranscriptState::Stopped,
                    json!(t.capture_metadata),
                )
            }
            _ => {
                return Err(invalid(
                    "station closure requires one stopped or failed transition",
                ));
            }
        };
    let fresh = Box::pin(super::super::deadline::capture_closure(
        conn,
        &basis.stream_ref,
        &body.call_id,
        segment,
        &source.issuer_id,
        commit.committed_at,
    ))
    .await?;
    if fresh.as_ref() != Some(basis) {
        return Err(conflict("capture closure no longer due"));
    }
    if stopped {
        return stop(
            conn,
            event,
            commit,
            &body.call_id,
            segment,
            kind == RecordingCaptureKind::Transcript,
        )
        .await;
    }
    let phase = axis(
        conn,
        &basis.stream_ref,
        &selector(kind, false, &body.call_id, segment),
    )
    .await?
    .ok_or_else(|| conflict("capture phase unavailable"))?;
    let transcript = kind == RecordingCaptureKind::Transcript;
    let (stop_id, stopped_at) = stop_source(
        conn,
        &phase,
        &body.call_id,
        segment,
        transcript,
        &basis.stream_ref,
    )
    .await?;
    let field = if transcript {
        "transcript_stop_event_id"
    } else {
        "recording_stop_event_id"
    };
    if details[field] != json!(stop_id) || stopped_at > commit.committed_at {
        return Err(conflict("capture closure differs from original Stop"));
    }
    write(
        conn,
        event,
        commit,
        &body.call_id,
        &selector(kind, true, &body.call_id, segment),
        json!({"status":"failed","details":details}),
    )
    .await
}

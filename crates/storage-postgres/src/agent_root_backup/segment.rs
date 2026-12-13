//! One stopped segment is prepared independently of the current chat epoch.
use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact;
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingStartPayload, CaptureProducer, RecordingCaptureKind,
};
use arkret_models_crypto::SecretStorageContentIndex;
use arkret_models_crypto::realm_actor_content_backup::SidecarCaptureSeriesContextResponseBody;
use arkret_wire::{EndpointId, EventKind};
use serde_json::json;

use super::*;

async fn prepare_view(
    conn: &mut AsyncPgConnection,
    input: &AccountContentDeliveryInput,
    query: &SidecarCapturePrepareQuery,
) -> PersistenceResult<(SidecarCaptureSeriesContextResponseBody, DateTime<Utc>)> {
    let cut = Box::pin(current(
        conn,
        input,
        Some(&SidecarId::from_event_id(&query.realm_id.event_id())),
        Some((query, None)),
    ))
    .await?;
    let (series_sequence, supersedes_id, supersedes_digest) = next_sequence(conn, &cut).await?;
    let result = SidecarCaptureSeriesContextResponseBody {
        realm_id: query.realm_id.clone(),
        start_event_ref: query.start_event_ref.clone(),
        series_id: cut.series_id,
        series_sequence,
        supersedes_id,
        supersedes_digest,
        recovery_policy_ref: cut.policy_ref,
        backup_hpke: cut.recipient,
    };
    result
        .validate_for_request(query, Utc::now())
        .map_err(PersistenceError::wire_validation)?;
    Ok((result, cut.valid_until))
}

pub(super) async fn require_source(
    conn: &mut AsyncPgConnection,
    input: &AccountContentDeliveryInput,
    project: &arkret_wire::RealmId,
    owner: &arkret_wire::AccountId,
    query: &SidecarCapturePrepareQuery,
    item: Option<&SecretStorageContentIndex>,
) -> PersistenceResult<&'static str> {
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let agent = arkret_wire::AccountId::new(endpoint.agent_id.clone(), owner.station_id.clone());
    let actor = ActorId::account(agent.clone());
    let original = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &query.start_event_ref,
    )
    .await?
    .ok_or_else(denied)?;
    let event = &original.event;
    if event.kind != EventKind::CallRecordingStart
        || event.actor_id != actor
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: query.realm_id.clone(),
            })
    {
        return Err(denied());
    }
    let opening: CallRecordingStartPayload =
        serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
    opening.validate().map_err(|_| denied())?;
    let leg = EndpointId::AgentRuntime {
        verification_method: endpoint.verification_method.clone(),
    };
    if opening.capture_producer
        != (CaptureProducer::ParticipantEndpoint {
            actor_id: actor.clone(),
            endpoint: leg,
        })
    {
        return Err(denied());
    }
    let Some(HistoricalProducerSignerFact::AgentRuntime(fact)) =
        crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
            conn,
            event,
            &original.commit,
        )
        .await?
    else {
        return Err(denied());
    };
    if fact.actor_id != actor
        || fact.verification_method != endpoint.verification_method
        || fact.authorization_event_ref != endpoint.authorization_ref.event_id
    {
        return Err(denied());
    }
    let floor = crate::sidecar_authority_cut::caller_floor_in_connection(
        conn,
        project,
        &SidecarId::from_event_id(&query.realm_id.event_id()),
        &actor,
    )
    .await?
    .ok_or_else(denied)?;
    if floor.oldest_position > original.commit.stream_position {
        return Err(denied());
    }
    let cut = crate::sidecar_authority_cut::locked_in_connection(
        conn,
        project,
        &SidecarId::from_event_id(&query.realm_id.event_id()),
        owner,
    )
    .await?
    .ok_or_else(denied)?;
    if !crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
        conn,
        &cut,
        Some((
            &endpoint.agent_id,
            &endpoint.verification_method,
            Some(&endpoint.authorization_ref.event_id),
        )),
    )
    .await?
    .contains(&endpoint.agent_id)
    {
        return Err(denied());
    }
    let grant = crate::call_state_current_states::private::permission(conn, &cut, &agent)
        .await?
        .ok_or_else(denied)?;
    let action = match opening.capture_kind {
        RecordingCaptureKind::Recording if grant.recording_allowed => "ak.call.record",
        RecordingCaptureKind::Transcript if grant.transcription_allowed => "ak.call.transcribe",
        _ => return Err(denied()),
    };
    if let Some(item) = item
        && json!(item) != crate::call_state_current_states::capture::index_for(event, &opening)?
    {
        return Err(denied());
    }
    // Preparation needs an open window. PUT checks it at first admission,
    // after distinguishing an exact retry of a retained signed packet.
    if item.is_none() {
        crate::call_state_current_states::capture::require_pending(
            conn,
            &original.commit,
            &opening,
        )
        .await?;
    }
    Ok(action)
}

struct SegmentDelivery {
    held: Box<DeliveryGuard>,
    input: AccountContentDeliveryInput,
    expected: SidecarCaptureSeriesContextResponseBody,
    expires: DateTime<Utc>,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for SegmentDelivery {
    fn permits_handoff(&self) -> bool {
        Utc::now() < self.expires
    }
    async fn prepare_handoff(&mut self) -> bool {
        self.permits_handoff()
            && prepare_view(
                self.held.connection(),
                &self.input,
                &SidecarCapturePrepareQuery {
                    realm_id: self.expected.realm_id.clone(),
                    start_event_ref: self.expected.start_event_ref.clone(),
                },
            )
            .await
            .is_ok_and(|(prepare, _)| prepare == self.expected)
            && self.held.probe().await.is_ok()
            && self.permits_handoff()
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

pub(crate) async fn prepare_capture(
    pool: &PgPool,
    input: &AccountContentDeliveryInput,
    id: &SidecarCapturePrepareQuery,
) -> PersistenceResult<(
    SidecarCaptureSeriesContextResponseBody,
    Box<dyn AccountContentDeliveryGuard>,
)> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let (prepare, expires) = prepare_view(held.connection(), input, id).await?;
    let delivery = SegmentDelivery {
        held,
        input: input.clone(),
        expected: prepare.clone(),
        expires,
    };
    Ok((prepare, Box::new(delivery)))
}

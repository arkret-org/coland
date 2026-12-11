//! Producer-guarded Sidecar create/attach commits as one accepted batch.

use arkret_wire::{Event, EventAdmissionSubmission};
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::AppState;

pub(crate) async fn commit_sidecar_ensure_unit(
    state: &AppState,
    session: &SessionIdentityState,
    create: Option<Event>,
    attach: Event,
) -> ServiceResult<()> {
    let mut source_events = Vec::new();
    if let Some(create) = create {
        source_events.push(create);
    }
    source_events.push(attach);
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let mut verified_events = Vec::with_capacity(source_events.len());
    for event in source_events {
        let producer = super::authority_producer_validation::verify_self_event_producer(
            state, session, &event,
        )
        .await?;
        verified_events.push((event, producer));
    }
    // Fresh native Device attestations must precede the acceptance time they
    // cover. Freeze one batch timestamp only after every producer is verified;
    // the atomic commit still rechecks the original authorization guards.
    let committed_at = chrono::Utc::now();
    let mut commands: Vec<coland_services::events::CommitAcceptedEventCommand> =
        Vec::with_capacity(verified_events.len());
    for (event, producer) in verified_events {
        let candidate = if let Some(first) = commands.first() {
            let create = &first.authority_commit.commit;
            let mut fact = state
                .authority_commits()
                .prepare_account_device_signer_fact(&event, committed_at)
                .await?;
            if let Some(fact) = &mut fact
                && fact.key.authorization_ref.stream_ref == create.stream_ref
            {
                // This atomically preceding create advances the owner's PCR before
                // attach is admitted. Its source authorization and time stay fixed.
                // The write transaction rederives the complete fact after the create.
                if create.previous_commit_ref.as_ref() != Some(&fact.key.revision.commit_id)
                    || fact.key.revision.stream_position.checked_add(1)
                        != Some(create.stream_position)
                    || fact.key.governance_generation != create.governance_generation
                {
                    return Err(ServiceError::protocol(
                        arkret_wire::ErrorCode::TemporarilyUnavailable,
                        "Sidecar ensure source changed while preparing the atomic unit",
                    ));
                }
                fact.key.revision = arkret_wire::CurrentRevision {
                    commit_id: create.commit_id.clone(),
                    stream_position: create.stream_position,
                };
            }
            fact.map(Into::into)
        } else {
            None
        };
        let transaction = state
            .authority_commits()
            .prepare_self_event_transaction_with_signer_fact(
                &event,
                &state.service_core_id(),
                method.clone(),
                state.notary_signing_key().as_ref(),
                committed_at,
                candidate.as_ref(),
            )
            .await?;
        let envelope = serde_json::to_value(&event)
            .map_err(|error| ServiceError::Internal(error.to_string()))?;
        let canonical_bytes = arkret_canonical::canonical_json_bytes(
            &event
                .digest_payload()
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
        )
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let canonical_digest = event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let record = coland_storage::CanonicalEventRecord {
            event_id: event.event_id.to_string(),
            actor_id: event.actor_id.to_string(),
            realm_id: Some(event.realm_id.to_string()),
            kind: event.kind.as_str().to_owned(),
            schema_id: arkret_wire::SchemaId::EVENT_V1.to_owned(),
            digest_suite: arkret_canonical::DigestSuite::Sha256,
            canonical_digest,
            canonical_bytes,
            envelope,
            received_at: committed_at,
        };
        commands.push(coland_services::events::CommitAcceptedEventCommand {
            owner_transfer_successor: None,
            verified_media_participant: None,
            verified_livekit_stop: None,
            authority_commit: transaction,
            self_producer_guard: Some(producer),
            applet_producer_guard: None,
            widget_token_gate: None,
            agent_grant_scope_evidence: None,
            forwarded_producer_evidence: None,
            forwarded_agent_producer: None,
            agent_deployment_ceiling: arkret_models_collaboration::governance::agent_participation::ParticipationBits::ALL,
            event: record,
            verified_join_proofs: None,
            parent_membership_admission: None,
            contact_projection: None,
            device_revocation_transition: None,
            device_revocation_gate: None,
            projections: vec![coland_services::events::ProjectedEvent {
                event_id: event.event_id.to_string(),
                realm_id: event.realm_id.to_string(),
                event_kind: event.kind.clone(),
                operation_kind: "create".into(),
                operation_id: None,
                sender: Some(event.actor_id.to_string()),
                payload: serde_json::to_value(&event.payload)
                    .map_err(|error| ServiceError::Internal(error.to_string()))?,
                created_at: event.created_at,
                received_at: committed_at,
            }],
            idempotency: None,
            deliveries: Vec::new(),
            realm_fanout_source: Some(EventAdmissionSubmission::new(event)),
        });
    }
    state
        .events()
        .commit_accepted_event_batch(coland_services::events::CommitAcceptedEventBatchCommand {
            events: commands,
            realm_organization_proof: None,
            event_approvals: None,
            mimi_mapping: None,
            applet_authoring_preview: None,
            agent_membership_cascade: None,
        })
        .await?;
    Ok(())
}

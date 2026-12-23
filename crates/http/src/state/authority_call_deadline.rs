use arkret_models_collaboration::events_payloads::call::{
    CallCaptureFailureReasonCode, CallLifecycleState, CallStatePayload, CallStateTransition,
    CallTimeoutBasis,
};
use arkret_wire::{
    ActorId, AuthoredEvent, DidUrl, Event, EventAdmissionSubmission, EventId, EventKind,
};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{CallDeadline, CallDeadlineProducer, SelfProducerCommitGuard};

use super::AppState;
use super::authority_self_event_unit::{AdmittedProducer, SelfEventUnitEffects, commit_event_unit};

pub fn spawn_call_deadline_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let issuer = state.service_core_id();
            let now = arkret_canonical::Timestamp::now();
            if state.is_draining() {
                break;
            }
            if let Err(error) = state.deliveries().prune_expired_signals().await {
                tracing::warn!(%error, "Signal and invitation TTL sweep failed");
            }
            match state
                .authority_commits()
                .due_capture_closures(&issuer, now)
                .await
            {
                Ok(closures) => {
                    for basis in closures {
                        if let Err(error) = Box::pin(submit_capture(&state, basis)).await {
                            tracing::debug!(%error,"Capture closure superseded or no longer admissible");
                        }
                    }
                }
                Err(error) => tracing::debug!(%error,"Capture closure sources unavailable"),
            }
            match state
                .authority_commits()
                .due_call_departures(&issuer, now)
                .await
            {
                Ok(legs) => {
                    for leg in legs {
                        if let Err(error) = Box::pin(submit_departure(&state, leg)).await {
                            tracing::debug!(%error,"Call departure superseded or no longer admissible");
                        }
                    }
                }
                Err(error) => tracing::debug!(%error,"Call departure evidence unavailable"),
            }
            let deadlines = match state
                .authority_commits()
                .due_call_deadlines(&issuer, now)
                .await
            {
                Ok(deadlines) => deadlines,
                Err(error) => {
                    tracing::debug!(%error, "Call deadline sources unavailable");
                    continue;
                }
            };
            for basis in deadlines {
                if let Err(error) = submit(&state, basis).await {
                    tracing::debug!(%error, "Call deadline was not accepted on the current cut");
                }
            }
        }
    })
}

async fn submit_departure(
    state: &AppState,
    leg: coland_storage::CallDeparture,
) -> ServiceResult<()> {
    let basis = leg.basis;
    let body = CallStatePayload {
        call_id: basis.call_id.clone(),
        roster_delta: Some(
            arkret_models_collaboration::events_payloads::call::CallRosterDelta::Leave {
                end_if_empty: None,
                actor_id: leg.actor,
                endpoint: leg.endpoint,
                expected_commit_id: basis
                    .roster_commit
                    .clone()
                    .ok_or_else(|| schema("missing roster commit"))?,
            },
        ),
        state_transition: None,
        focus: None,
        recording_transition: None,
        transcript_transition: None,
        moderation_delta: None,
    };
    let (event, method, public_key) = sign(state, &basis.stream_ref, &body)?;
    let guard = SelfProducerCommitGuard::CallDeadline(Box::new(CallDeadlineProducer {
        basis,
        issuer_id: state.service_core_id(),
        method: method.clone(),
        public_key,
    }));
    submit_signed(state, event, guard, method).await
}

async fn submit(state: &AppState, basis: CallDeadline) -> ServiceResult<()> {
    let (to, failure_reason_code) = match basis.from {
        CallLifecycleState::Ringing => (CallLifecycleState::Missed, None),
        CallLifecycleState::Connecting => (
            CallLifecycleState::Failed,
            Some(CallCaptureFailureReasonCode::new("media_negotiation_timeout").map_err(schema)?),
        ),
        CallLifecycleState::Active => (CallLifecycleState::Ended, None),
        _ => return Err(schema("Call does not have a supported lifecycle deadline")),
    };
    let body = CallStatePayload {
        call_id: basis.call_id.clone(),
        state_transition: Some(CallStateTransition {
            from: basis.from,
            to,
            failure_reason_code,
            timeout_basis: Some(CallTimeoutBasis {
                expected_commit_id: basis.source_commit.clone(),
                governance_generation: basis.generation,
                expected_roster_commit_id: basis.roster_commit.clone(),
            }),
        }),
        focus: None,
        recording_transition: None,
        transcript_transition: None,
        roster_delta: None,
        moderation_delta: None,
    };
    let (event, method, public_key) = sign(state, &basis.stream_ref, &body)?;
    let guard = SelfProducerCommitGuard::CallDeadline(Box::new(CallDeadlineProducer {
        basis,
        issuer_id: state.service_core_id(),
        method: method.clone(),
        public_key,
    }));
    submit_signed(state, event, guard, method).await
}

fn schema(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::SchemaViolation(error.to_string())
}

fn sign(
    state: &AppState,
    stream: &arkret_wire::StreamRef,
    body: &CallStatePayload,
) -> ServiceResult<(Event, DidUrl, [u8; 32])> {
    body.validate().map_err(schema)?;
    let serde_json::Value::Object(payload) = serde_json::to_value(body).map_err(schema)? else {
        return Err(schema("Call lifecycle delta is not an object"));
    };
    let suite = match stream {
        arkret_wire::StreamRef::Realm { realm_id } => realm_id.digest_suite_code().digest_suite(),
        _ => return Err(schema("unsupported Call parent")),
    };
    let issuer_id = state.service_core_id();
    let method = DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(schema)?;
    let signing_key = state.station_signing_key();
    let event = Event {
        event_id: EventId::from_digest(suite, [0; 32]),
        kind: EventKind::CallState,

        scope_ref: stream.scope_ref(),
        actor_id: ActorId::Service {
            service_id: issuer_id.clone(),
        },
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        semantic_refs: Vec::new(),
        payload: payload.into_iter().collect(),
        producer_proof: None,
    };
    let mut authored = AuthoredEvent::finalize_with_digest_suite(event, suite).map_err(schema)?;
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(
        signing_key.as_ref().clone(),
        method.as_str(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new(),
    )
    .map_err(schema)?;

    let event = authored.into_event();
    let public_key = signing_key.verifying_key().to_bytes();
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| schema("missing governance signature"))?;
    let bytes = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(&event)
        .map_err(schema)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_vec(),
        },
        suite,
    )
    .map_err(schema)?;
    Ok((event, method, public_key))
}

async fn submit_capture(
    state: &AppState,
    basis: coland_storage::CaptureClosure,
) -> ServiceResult<()> {
    let (event, method, public_key) = sign(state, &basis.stream_ref, &basis.body)?;
    let guard =
        SelfProducerCommitGuard::CaptureClosure(Box::new(coland_storage::CaptureClosureProducer {
            basis,
            issuer_id: state.service_core_id(),
            method: method.clone(),
            public_key,
        }));
    submit_signed(state, event, guard, method).await
}

async fn submit_signed(
    state: &AppState,
    event: Event,
    guard: SelfProducerCommitGuard,
    method: DidUrl,
) -> ServiceResult<()> {
    if state
        .authority_commits()
        .sidecar_private_realm_id(&event.scope_ref)
        .await?
        .is_some()
    {
        state
            .authority_commits()
            .commit_sidecar_control(
                &event,
                None,
                None,
                Vec::new(),
                None,
                guard,
                method,
                state.station_signing_key().as_ref(),
                arkret_canonical::Timestamp::now(),
            )
            .await?;
    } else {
        let submission = EventAdmissionSubmission::new(event);
        commit_event_unit(
            state,
            &submission,
            AdmittedProducer::Local(Box::new(guard)),
            SelfEventUnitEffects::default(),
        )
        .await?;
    }
    Ok(())
}

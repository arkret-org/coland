use arkret_identifiers::EventId;
#[cfg(test)]
use arkret_models_applet::AppletTransactionStatus;
use arkret_models_applet::applet_models::AppletEventTransactionRequestBody;
use arkret_models_applet::{AppletEventRejection, AppletTransactionResponseBody};
use arkret_wire::CommittedEventRef;
use coland_http::error::AppError;
use coland_services::events::{AppletTransactionReplayResult, AppletTransactionReplayState};
use coland_storage::{AppletReplayCursor, AppletReplayDecision};

use super::signature::VerifiedAppletServiceSignature;
use crate::state::AppState;

pub(super) async fn process_verified_transaction(
    state: &AppState,
    transaction: AppletEventTransactionRequestBody,
    idempotency_key: &str,
    verified: VerifiedAppletServiceSignature,
) -> Result<AppletTransactionResponseBody, AppError> {
    // applet-integration.md 7.3: a saturated inbound queue is a protocol
    // outcome. The shed delivery comes back as a per-event `queue_full` with
    // `retry_after_ms`, and the slot is claimed BEFORE the replay record is
    // begun so the rejection leaves the idempotency identity unconsumed and the
    // sender may re-deliver the same bytes under the same key.
    let Some(admission_slot) = state.try_claim_applet_transaction_slot() else {
        return Ok(queue_full_outcome(&transaction));
    };
    // Once a slot is reserved the worker owns completion. Dropping the HTTP
    // request must not cancel it between side effects and outcome persistence.
    let state = state.clone();
    let key = idempotency_key.to_owned();
    tokio::spawn(async move {
        let _slot = admission_slot;
        finish_transaction(&state, transaction, &key, verified).await
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "applet transaction worker stopped");
        crate::app_error!(TemporarilyUnavailable, "transaction worker unavailable")
    })?
}

async fn finish_transaction(
    state: &AppState,
    transaction: AppletEventTransactionRequestBody,
    idempotency_key: &str,
    verified: VerifiedAppletServiceSignature,
) -> Result<AppletTransactionResponseBody, AppError> {
    let applet_id = transaction.applet_id.clone();
    let source_id = transaction.source_id.to_string();
    let begin = state
        .event_queries()
        .begin_applet_transaction(AppletTransactionReplayState {
            applet_id: applet_id.clone(),
            source_id: source_id.clone(),
            idempotency_key: idempotency_key.to_owned(),
            delivery_authentication_record: verified.delivery_authentication_record.clone(),
            delivery_authentication_record_digest: verified
                .delivery_authentication_record_digest
                .clone(),
            request_digest: verified.request_digest.clone(),
            outcome: None,
            received_at: arkret_canonical::Timestamp::now(),
            completed_at: None,
        })
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to begin applet transaction replay record");
            AppError::internal("applet transaction replay store unavailable")
        })?;
    let (token, progress) = match begin {
        AppletTransactionReplayResult::Claimed { token, progress } => (token, progress),
        AppletTransactionReplayResult::Existing(existing) => {
            return replayed_transaction_outcome(*existing, &verified);
        }
    };
    let item_count = transaction.events.len() + transaction.signals.len();
    if progress.len() > item_count || i32::try_from(item_count).is_err() {
        return Err(AppError::internal("invalid Applet transaction progress"));
    }
    let mut cursor = AppletReplayCursor { token, offset: 0 };
    let mut saved = progress.into_iter();
    let mut committed_event_refs = Vec::new();
    let mut rejected = Vec::new();
    for event in transaction.events {
        let event_id = event.event_id.to_string();
        let decision = if let Some(saved) = saved.next() {
            saved
        } else {
            let decision = if let Some(native) = &verified.native_maintenance
                && (event.kind != arkret_wire::EventKind::KeyBackupActiveSeries
                    || event
                        .require_realm_id()
                        .map_err(|e| AppError::schema_violation(e.to_string()))?
                        != native.realm_id
                    || event.applet_id.as_ref() != Some(&native.applet_id)
                    || event.actor_id != arkret_wire::ActorId::service(native.service_id.clone())
                    || native.service_id.as_str() != source_id)
            {
                AppletReplayDecision::Rejected(rejected_event(
                    &event_id,
                    "applet_registration_unauthorized",
                ))
            } else {
                match crate::state::submit_applet_event(
                    state,
                    event.clone(),
                    &cursor,
                    verified.authenticated_document.clone(),
                )
                .await
                {
                    Ok(_) => AppletReplayDecision::Accepted,
                    Err(error) => {
                        tracing::warn!(%event_id, %error, "applet transaction event rejected");
                        AppletReplayDecision::Rejected(rejected_event_with_detail(
                            &event_id,
                            error
                                .conflict_code()
                                .map(|code| code.as_str())
                                .unwrap_or("schema_violation"),
                            error.to_string(),
                        ))
                    }
                }
            };
            // Exact Event replays may return before opening a write transaction.
            checkpoint_item(state, &cursor, &decision).await?;
            decision
        };
        match decision {
            AppletReplayDecision::Accepted => committed_event_refs.push(
                durable_transaction_event_ref(state, &event.event_id, event.event_id.as_str())
                    .await?,
            ),
            AppletReplayDecision::Rejected(reason) => rejected.push(reason),
        }
        cursor.offset += 1;
    }

    for signal in &transaction.signals {
        let decision = if let Some(saved) = saved.next() {
            saved
        } else {
            let digest = signal
                .envelope_digest()
                .map_err(|error| AppError::schema_violation(error.to_string()))?;
            match crate::routing::events::sync::signal::submit_applet_signal(
                state,
                &cursor,
                signal,
                &transaction.applet_id,
                &transaction.source_id,
            )
            .await
            {
                // The relay and progress share one transaction, including duplicate suppression.
                Ok(()) => AppletReplayDecision::Accepted,
                Err(error) => {
                    tracing::warn!(%error, applet_id = %applet_id, "applet transaction Signal rejected");
                    let decision =
                        AppletReplayDecision::Rejected(AppletEventRejection::for_signal(
                            digest,
                            crate::routing::events::sync::signal::applet_signal_rejection_reason(
                                &error,
                            ),
                            None,
                        ));
                    checkpoint_item(state, &cursor, &decision).await?;
                    decision
                }
            }
        };
        if let AppletReplayDecision::Rejected(reason) = decision {
            rejected.push(reason);
        }
        cursor.offset += 1;
    }

    let outcome = if rejected.is_empty() {
        AppletTransactionResponseBody::Accepted {
            committed_event_refs,
            retry_after_ms: None,
        }
    } else if rejected.len() == item_count {
        AppletTransactionResponseBody::Rejected {
            rejections: rejected,
            retry_after_ms: None,
        }
    } else {
        AppletTransactionResponseBody::Partial {
            committed_event_refs,
            rejections: rejected,
            retry_after_ms: None,
        }
    };
    let outcome_value = serde_json::to_value(&outcome).map_err(|error| {
        AppError::internal(format!("applet transaction outcome serialize: {error}"))
    })?;
    state
        .event_queries()
        .complete_applet_transaction(&cursor, outcome_value)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to complete applet transaction replay record");
            AppError::internal("applet transaction replay store unavailable")
        })?;
    Ok(outcome)
}

async fn checkpoint_item(
    state: &AppState,
    cursor: &AppletReplayCursor,
    decision: &AppletReplayDecision,
) -> Result<(), AppError> {
    state
        .persistence()
        .checkpoint_applet_item(cursor, decision)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "applet transaction checkpoint failed");
            crate::app_error!(
                TemporarilyUnavailable,
                "applet transaction progress unavailable"
            )
        })
}

pub(super) async fn require_signal_installation(
    state: &AppState,
    applet: &arkret_wire::AppletId,
    service: &arkret_wire::DidCoreId,
    document: &arkret_identity::W3cDidDocument,
    scope: &arkret_wire::ScopeRef,
) -> Result<(), AppError> {
    use arkret_models_applet::applet_installation_authority::{
        AppletAuthorityMaterialRequestBody, AppletInstallationCurrentBinding,
    };
    let record = super::record::applet_record(state, applet.as_str(), service.as_str(), scope)
        .await?
        .ok_or_else(|| {
            AppError::capability_denied("Applet is not installed on this exact scope")
                .with_rejection_code("applet_registration_unauthorized")
        })?;
    super::record::ensure_not_revoked(&record)?;
    // The internal, same-cut reader proves current instance/epoch, issuer and
    // parent grant continuity. A stored install response alone is not authority.
    let material = state
        .content_authority()
        .applet_authority_material(
            applet,
            service,
            document,
            &state.service_core_id(),
            &AppletAuthorityMaterialRequestBody {
                effective_scope: scope.clone(),
                grant_ids: record
                    .install_response
                    .capability_grant_refs
                    .iter()
                    .take(64)
                    .cloned()
                    .collect(),
            },
        )
        .await
        .map_err(|error| AppError::capability_denied(error.to_string()))?;
    if !matches!(
        material.current_binding,
        AppletInstallationCurrentBinding::Active { .. }
    ) {
        return Err(
            AppError::capability_denied("Applet installation is not currently effective")
                .with_rejection_code("applet_revoked"),
        );
    }
    Ok(())
}

async fn durable_transaction_event_ref(
    state: &AppState,
    submitted_event_id: &EventId,
    accepted_event_id: &str,
) -> Result<CommittedEventRef, AppError> {
    if accepted_event_id != submitted_event_id.as_str() {
        return Err(AppError::internal(
            "Event admission returned an identity different from the submitted Event",
        ));
    }
    let record = state
        .content_authority()
        .committed_event(submitted_event_id)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| {
            AppError::internal(
                "Event admission succeeded without a durable governing-Station commit",
            )
        })?;
    if record.event.event_id != *submitted_event_id {
        return Err(AppError::internal(
            "durable committed Event record disagrees with the submitted Event identity",
        ));
    }
    Ok(CommittedEventRef {
        event_id: submitted_event_id.clone(),
        commit_id: record.commit.commit_id,
        stream_ref: record.commit.stream_ref,
        stream_position: record.commit.stream_position,
    })
}

fn replayed_transaction_outcome(
    existing: AppletTransactionReplayState,
    verified: &VerifiedAppletServiceSignature,
) -> Result<AppletTransactionResponseBody, AppError> {
    let stored: arkret_models_applet::AppletDeliveryAuthenticationRecord = serde_json::from_value(
        existing.delivery_authentication_record.clone(),
    )
    .map_err(|error| AppError::internal(format!("stored delivery record is invalid: {error}")))?;
    let current: arkret_models_applet::AppletDeliveryAuthenticationRecord = serde_json::from_value(
        verified.delivery_authentication_record.clone(),
    )
    .map_err(|error| AppError::internal(format!("verified delivery record is invalid: {error}")))?;
    let stored_digest = stored.stable_digest().map_err(AppError::internal)?;
    let current_digest = current.stable_digest().map_err(AppError::internal)?;
    if stored_digest.as_str() != existing.delivery_authentication_record_digest
        || current_digest.as_str() != verified.delivery_authentication_record_digest
    {
        return Err(AppError::internal(
            "delivery authentication digest does not bind its record",
        ));
    }
    if existing.request_digest != verified.request_digest || stored_digest != current_digest {
        return Err(AppError::conflict(
            "Idempotency-Key was already used for a different applet transaction",
        )
        .with_wire_code("duplicate_conflict"));
    }
    let Some(outcome) = existing.outcome else {
        return Err(
            AppError::conflict("applet transaction is already in progress")
                .with_internal_reason("applet_transaction_in_progress"),
        );
    };
    serde_json::from_value(outcome).map_err(|error| {
        AppError::internal(format!(
            "stored applet transaction outcome invalid: {error}"
        ))
    })
}

/// Retry window advertised with a shed delivery. It is a fixed, small window:
/// the sender re-delivers the exact same bytes under the same idempotency
/// identity, so a longer wait only delays work the Station still has to do.
const QUEUE_FULL_RETRY_AFTER_MS: u64 = 1_000;

/// Reject every event in the delivery for inbound backpressure, without
/// consuming the idempotency identity.
fn queue_full_outcome(
    transaction: &AppletEventTransactionRequestBody,
) -> AppletTransactionResponseBody {
    AppletTransactionResponseBody::Rejected {
        rejections: transaction
            .events
            .iter()
            .map(|event| {
                AppletEventRejection::for_event(
                    event.event_id.clone(),
                    arkret_wire::ReasonCode::from_wire(arkret_wire::ReasonCode::QUEUE_FULL),
                    Some(QUEUE_FULL_RETRY_AFTER_MS),
                )
            })
            .chain(transaction.signals.iter().map(|signal| {
                let digest = signal.envelope_digest().unwrap_or_else(|_| {
                    arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64)))
                        .expect("zero sha256 hash")
                });
                AppletEventRejection::for_signal(
                    digest,
                    arkret_wire::ReasonCode::from_wire(arkret_wire::ReasonCode::QUEUE_FULL),
                    Some(QUEUE_FULL_RETRY_AFTER_MS),
                )
            }))
            .collect(),
        retry_after_ms: Some(QUEUE_FULL_RETRY_AFTER_MS),
    }
}

fn rejected_event(event_id: &str, reason_code: impl AsRef<str>) -> AppletEventRejection {
    AppletEventRejection {
        event_id: EventId::new(event_id.to_owned()).ok(),
        envelope_digest: None,
        reason_code: arkret_wire::ReasonCode::from_wire(reason_code.as_ref()),
        retry_after_ms: None,
    }
}

fn rejected_event_with_detail(
    event_id: &str,
    reason_code: impl AsRef<str>,
    detail: impl Into<String>,
) -> AppletEventRejection {
    let _detail = detail.into();
    rejected_event(event_id, reason_code)
}

#[cfg(test)]
mod backpressure_tests {
    use super::*;

    fn transaction_state(capacity: usize) -> AppState {
        let mut config = crate::config::AppConfig::test_default();
        config.applet_transaction_inflight_capacity = capacity;
        AppState::new(config, None)
    }

    #[test]
    fn a_saturated_station_sheds_the_delivery_without_taking_a_slot_it_cannot_release() {
        let state = transaction_state(1);
        let first = state
            .try_claim_applet_transaction_slot()
            .expect("the first delivery is admitted");
        assert!(
            state.try_claim_applet_transaction_slot().is_none(),
            "a full inbound queue must refuse the next delivery"
        );
        drop(first);
        assert!(
            state.try_claim_applet_transaction_slot().is_some(),
            "the slot must return when the delivery finishes"
        );
    }

    #[test]
    fn the_shed_outcome_rejects_every_event_with_queue_full_and_a_retry_window() {
        let event_ids = [
            "ak:event:AfJRB2whShXS-ghpXQhgN5u_MsXwor5nNWDxQ6YCfvcf",
            "ak:event:AfJRB2whShXS-ghpXQhgN5u_MsXwor5nNWDxQ6YCfvcg",
        ];
        let transaction = AppletEventTransactionRequestBody {
            applet_id: arkret_identifiers::AppletId::new(
                "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa",
            )
            .unwrap(),
            source_id: arkret_wire::DidCoreId::new("ak:did_core:web:applet.example").unwrap(),
            events: event_ids
                .iter()
                .map(|event_id| {
                    let mut event = crate::test_event::raw_event(
                        arkret_wire::EventKind::MessageCreate.as_str(),
                        arkret_wire::ScopeRef::Realm {
                            realm_id: arkret_wire::RealmId::new(
                                "ak:realm:AQpwDm7ZXVTjUWCnaqcmxxZ49Y8CpzFJ-vLzmvCjBXfw",
                            )
                            .unwrap(),
                        },
                        arkret_wire::DidCoreId::new("ak:did_core:web:applet.example").unwrap(),
                        1,
                        arkret_wire::Hlc::new("01970e589d21-0001-a13f9c2e").unwrap(),
                        serde_json::json!({
                            "strand_id": "ak:strand:AQ9vwMrZNs64XfX4CVfhG2FPvja_JU2XLAIWCbvWK5kG",
                            "content": {"kind": "ak.content.text", "body": "hello"}
                        }),
                    )
                    .expect("test Event envelope");
                    event.event_id = EventId::new((*event_id).to_owned()).unwrap();
                    event
                })
                .collect(),

            signals: Vec::new(),
        };

        let outcome = queue_full_outcome(&transaction);
        assert_eq!(outcome.status(), AppletTransactionStatus::Rejected);
        assert!(outcome.committed_event_refs().is_empty());
        assert!(
            serde_json::to_value(&outcome)
                .unwrap()
                .get("committed_event_refs")
                .is_none()
        );
        assert_eq!(outcome.retry_after_ms(), Some(QUEUE_FULL_RETRY_AFTER_MS));
        assert_eq!(outcome.rejections().len(), event_ids.len());
        for (rejection, event_id) in outcome.rejections().iter().zip(event_ids) {
            assert_eq!(
                rejection.event_id.as_ref().map(EventId::as_str),
                Some(event_id)
            );
            assert_eq!(
                rejection.reason_code.as_str(),
                arkret_wire::ReasonCode::QUEUE_FULL
            );
            assert_eq!(rejection.retry_after_ms, Some(QUEUE_FULL_RETRY_AFTER_MS));
        }
    }
}

//! Actor-private Event admission (actor-private-effects.md).
//!
//! An actor-private Event is admitted by its owner's Station into the
//! account-private store only: the producer is verified against the local PCR,
//! the exact signed bytes enter the actor-private ledger, and the effect is
//! written in one private transaction. No StreamCommit covers it, no Realm
//! reducer sees it and it never enters federation. Sibling devices observe the
//! accepted value as an actor-private DeviceMessage update.

use arkret_models_collaboration::events_payloads::account_data::AccountDataSetPayload;
use arkret_wire::{ActorPrivateEventSubmitResponseBody, Event};
use coland_http::error::AppError;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{
    AccountDataCasCommit, AccountDataRecord, ActorPrivateAccountDataAdmission,
    ActorPrivateAccountDataOutcome,
};

use super::AppState;
use crate::routing::identity::device_messages::{
    ActorPrivateAccountDataOperation, ActorPrivateAccountDataUpdate, ActorPrivateDeviceUpdate,
    DeviceMessageSender, fanout_actor_private_update,
};

/// SHA-256 of the complete canonical Event bytes: with the Event id, the
/// exact-retry identity of every actor-private branch.
pub(crate) fn canonical_event_digest(event: &Event) -> ServiceResult<Vec<u8>> {
    Ok(arkret_canonical::sha256_bytes(
        &arkret_canonical::canonical_json_bytes(event)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
    )
    .to_vec())
}

/// Admit one holder-signed `ak.account_data.set` (section 3.1): the whole value
/// replaces the register when `expected_server_revision` equals the stored
/// revision, the stored revision becomes that value plus one, and `updated_at`
/// is the signed payload value or else the envelope `created_at`.
pub(crate) async fn admit_account_data_set(
    state: &AppState,
    session: &SessionIdentityState,
    event: &Event,
    payload: &AccountDataSetPayload,
    value: serde_json::Value,
    revision: u64,
) -> ServiceResult<ActorPrivateEventSubmitResponseBody> {
    let producer_guard =
        super::authority_producer_validation::verify_self_event_producer(state, session, event)
            .await?;
    let admission = ActorPrivateAccountDataAdmission {
        canonical_event_digest: canonical_event_digest(event)?,
        cas: AccountDataCasCommit {
            record: AccountDataRecord {
                actor: event.actor_id.to_string(),
                account_data_key: payload.key.as_str().to_owned(),
                revision,
                payload: value,
                tombstone: payload.tombstone,
                updated_at: event.created_at,
            },
            expected_revision: payload.expected_server_revision,
            conflict_code: "cas_conflict".to_owned(),
        },
        event: event.clone(),
        producer_guard: Some(producer_guard),
        accepted_at: arkret_canonical::Timestamp::now(),
    };
    let outcome = state
        .actor_control()
        .admit_actor_private_account_data(&admission)
        .await?;
    if outcome == ActorPrivateAccountDataOutcome::Applied {
        fanout_account_data(state, session, &admission.cas.record).await;
        crate::routing::append_audit_log(
            state,
            Some(&session.actor),
            if payload.tombstone {
                "account_data.delete"
            } else {
                "account_data.set"
            },
            serde_json::json!({"account_data_key": payload.key.as_str()}),
            "accepted",
        )
        .await;
    }
    // Account Data acknowledgement fields are fixed by the signed Event that
    // the ledger preserves. A replay never consults the current register.
    Ok(ActorPrivateEventSubmitResponseBody::AccountDataSet {
        accepted_event_id: event.event_id.clone(),
        revision,
        updated_at: admission.cas.record.updated_at,
    })
}

/// Sibling devices of the holder observe the accepted value; the authoring
/// device is never echoed.
async fn fanout_account_data(
    state: &AppState,
    session: &SessionIdentityState,
    record: &AccountDataRecord,
) {
    let (Ok(sender_account_id), Ok(sender_device_id)) = (
        crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(state, session)
            .await,
        arkret_wire::DeviceId::new(session.require_human_device_id().clone()),
    ) else {
        tracing::warn!("accepted account data has no human-device sender to fan out from");
        return;
    };
    let content = ActorPrivateAccountDataUpdate {
        operation: if record.tombstone {
            ActorPrivateAccountDataOperation::Delete
        } else {
            ActorPrivateAccountDataOperation::Put
        },
        account_data_key: record.account_data_key.clone(),
        revision: record.revision,
        content: (!record.tombstone).then(|| record.payload.clone()),
        updated_at: record.updated_at,
    };
    let sender = DeviceMessageSender::Account {
        sender_account_id: sender_account_id.clone(),
        sender_device_id,
    };
    let update = ActorPrivateDeviceUpdate {
        sender,
        content,
        created_at: record.updated_at,
    };
    fanout_actor_private_update(state, sender_account_id.principal_id.as_str(), update).await;
}

/// Producer and storage refusals of an actor-private admission keep their
/// registered device, signature, schema, duplicate and availability codes;
/// any other producer binding refusal is `capability_denied`.
pub(crate) fn actor_private_refusal(error: ServiceError) -> AppError {
    use coland_storage::ConflictCode;
    match &error {
        ServiceError::SchemaViolation(detail) => AppError::schema_violation(detail.clone()),
        ServiceError::Conflict(detail) => match error.conflict_code() {
            Some(ConflictCode::AccountDataKeyNotBackedUp) => crate::app_error!(
                FailedPrecondition,
                "account data core key lacks mandatory recovery coverage"
            )
            .with_reason_code(arkret_wire::ReasonCode::ACCOUNT_DATA_KEY_NOT_BACKED_UP),
            Some(
                code @ (ConflictCode::DuplicateConflict
                | ConflictCode::AccountDeactivated
                | ConflictCode::AccountErased
                | ConflictCode::DeviceRevoked
                | ConflictCode::DeviceRevocationPending
                | ConflictCode::DeviceGenerationFenced
                | ConflictCode::DeviceUnauthorized
                | ConflictCode::SignatureInvalid
                | ConflictCode::SchemaViolation
                | ConflictCode::FailedPrecondition
                | ConflictCode::TemporarilyUnavailable),
            ) => coland_http::error::ErrorCode::from_wire(code.as_str()).map_or_else(
                || AppError::internal(format!("unregistered refusal code {code}")),
                |wire| {
                    let error = AppError::from_rejection(wire, detail.clone());
                    if matches!(
                        code,
                        ConflictCode::AccountDeactivated | ConflictCode::AccountErased
                    ) {
                        error
                            .with_status_context(arkret_wire::ErrorStatusContext::ProtectedResource)
                    } else {
                        error
                    }
                },
            ),
            _ => AppError::capability_denied(detail.clone()),
        },
        ServiceError::MlsApprovalShortfall(problem) => {
            AppError::from_frozen_problem((**problem).clone())
        }
        ServiceError::NotFound(detail) => AppError::capability_denied(detail.clone()),
        ServiceError::UnsupportedEventKind(detail) => {
            crate::app_error!(UnsupportedEventKind, "{detail}")
        }
        ServiceError::Database(_) | ServiceError::Internal(_) => {
            AppError::internal(error.to_string())
        }
    }
}

#[cfg(test)]
mod owner_refusal_tests {
    use super::*;

    #[test]
    fn actor_private_terminal_owner_refusals_keep_the_registered_protected_resource_status() {
        for code in [
            coland_storage::ConflictCode::AccountDeactivated,
            coland_storage::ConflictCode::AccountErased,
        ] {
            let error = actor_private_refusal(ServiceError::Conflict(format!(
                "{}: exact owner terminal",
                code.as_str()
            )));
            assert_eq!(error.wire_code(), code.as_str());
            assert_eq!(error.http_status().as_u16(), 401);
        }
        let database =
            actor_private_refusal(ServiceError::Database("actual database failure".into()));
        assert_eq!(database.http_status().as_u16(), 500);
        assert_ne!(
            database.wire_code(),
            coland_storage::ConflictCode::AccountErased.as_str()
        );
    }
}

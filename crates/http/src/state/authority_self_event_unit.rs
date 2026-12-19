//! The guarded producer-signed Event unit of work.
//!
//! One producer-signed Event is admitted by the current governing Station in
//! a single PostgreSQL transaction: the queued Event, its Station-signed
//! `StreamCommit` at the exact per-stream head, the kind's registered typed
//! current result, the source outbox (empty for the supported local-only
//! Realm kinds), the projection event and any kind-specific effect such as the
//! committed event effects. A same-Station producer guard is rechecked
//! against the local PCR, and a cross-Station producer's verified
//! `producer_device_evidence` is retained, inside that transaction together
//! with the stream head, so a failure leaves zero writes.
//!
//! Only kinds with a registered atomic domain admission enter this unit. The
//! generic `/_arkret/self/events` route and `authority_forward` on
//! `/_arkret/peer/events` share it; every other kind stays closed at its caller.

use arkret_wire::{
    AuthorityCommitStatus, AuthoritySubmitResponseBody, Event, EventAdmissionSubmission,
};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::SelfProducerCommitGuard;

use super::AppState;

/// Refresh the already registered remote claim's durable consume receipt
/// before evaluating a Direct Conversation completion cut. The peer read and
/// signature checks happen before the accepting database transaction.
pub(crate) async fn refresh_direct_conversation_peer_claim(
    state: &AppState,
    realm_id: &arkret_wire::RealmId,
) -> ServiceResult<()> {
    let Some(pending) = state
        .authority_commits()
        .direct_conversation_pending_peer_claim_query(realm_id)
        .await?
    else {
        return Ok(());
    };
    let query = serde_json::json!({
        "claim_request_id": pending.claim_request_id,
        "request_digest": pending.request_digest,
    });
    let body = arkret_canonical::canonical_json_bytes(&query)
        .map_err(|error| ServiceError::internal(error.to_string()))?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        &pending.peer_id,
        "/_arkret/peer/keys/keypackage-claims/resolve",
        &body,
        64 * 1024,
    )
    .await
    .map_err(|_| {
        ServiceError::Conflict("temporarily_unavailable: peer claim read unavailable".into())
    })?;
    if response.status != 200 {
        return Err(ServiceError::Conflict(
            "temporarily_unavailable: peer claim read was refused".into(),
        ));
    }
    let outcome: arkret_models_crypto::PeerKeyPackagesClaimQueryResponseBody =
        serde_json::from_slice(&response.body)
            .map_err(|_| ServiceError::internal("peer claim query response is invalid"))?;
    outcome
        .validate_shape()
        .map_err(|_| ServiceError::internal("peer claim query shape is invalid"))?;
    crate::routing::mls::capture_relayed_keypackage_claim_query(
        state,
        &pending.peer_id,
        &pending.original_request_body,
        &outcome,
    )
    .await
    .map_err(|_| {
        ServiceError::Conflict("temporarily_unavailable: peer claim receipt unavailable".into())
    })?;
    Ok(())
}

/// How the Event's real Account Device, Service or Agent producer was resolved
/// (device-lifecycle §8.2.2): locally at this Station's PCR, or from the
/// evidence an `authority_forward` carried from the producer's Station.
pub(super) enum AdmittedProducer {
    /// Same-Station producer; the guard is rechecked in the unit.
    Local(Box<SelfProducerCommitGuard>),
    Applet(coland_storage::AppletEventProducerGuard),
    /// Cross-Station human device; the verified evidence is retained with
    /// the Event's first Commit.
    Forwarded(Box<coland_storage::ForwardedProducerDeviceEvidence>),
    ForwardedAgent(Box<arkret_identity::agent_authority_evidence::VerifiedAgentProducer>),
}

impl AdmittedProducer {
    pub(super) fn is_managed_device(&self) -> bool {
        match self {
            Self::Local(guard) => matches!(
                guard.as_ref(),
                SelfProducerCommitGuard::AppletManagedDevice(_)
            ),
            _ => false,
        }
    }
}

/// Kind-specific durable effects committed atomically with the Event.
#[derive(Default)]
pub(super) struct SelfEventUnitEffects {
    pub(super) mimi_mapping: Option<coland_storage::MimiMappingCommit>,
    pub(super) owner_transfer_successor: Option<coland_storage::OwnerTransferSuccessorSource>,
    /// The verified public MLS transition and Welcomes of an `ak.mls.genesis`
    /// or `ak.mls.commit` (`authority_mls_unit`).
    pub(super) mls: Option<super::authority_mls_unit::MlsUnitInstallation>,
    pub(super) content_backup_source: Option<coland_storage::BoundContentBackupSource>,
}

/// Kinds whose authorization and domain pre-state are decided only at the
/// accepting transaction's cut, by native domain gates and any typed current
/// writers. History controls are durable facts with no current writer. The
/// in-process projection is not consulted for admission.
fn decided_at_commit_cut(kind: &arkret_wire::EventKind) -> bool {
    matches!(
        kind,
        arkret_wire::EventKind::MlsHistoryRequest
            | arkret_wire::EventKind::MlsHistoryGrant
            | arkret_wire::EventKind::MlsHistoryRecovery
            | arkret_wire::EventKind::RealmActorStatusSet
            | arkret_wire::EventKind::RealmActorRecoverySet
            | arkret_wire::EventKind::RealmGhostProfileUpdate
            | arkret_wire::EventKind::RealmGhostStatusSet
            | arkret_wire::EventKind::RealmGhostCreate
            | arkret_wire::EventKind::PollClose
            | arkret_wire::EventKind::ProfileCreate
            | arkret_wire::EventKind::ProfileUpdate
            | arkret_wire::EventKind::ProfileRealmOverride
            | arkret_wire::EventKind::SidecarSoloBegin
            | arkret_wire::EventKind::SidecarAudienceConfirm
            | arkret_wire::EventKind::SidecarPermissionSet
            | arkret_wire::EventKind::SidecarEndpointConfirm
            | arkret_wire::EventKind::SidecarContextAttach
            | arkret_wire::EventKind::SidecarExchangeControl
            | arkret_wire::EventKind::RealmOrganization
            | arkret_wire::EventKind::RealmLink
            | arkret_wire::EventKind::RealmSetDefaultStrand
            | arkret_wire::EventKind::RealmJoinRule
            | arkret_wire::EventKind::RealmHistoryAccess
            | arkret_wire::EventKind::RealmDiscovery
            | arkret_wire::EventKind::RealmAlias
            | arkret_wire::EventKind::RealmSchema
            | arkret_wire::EventKind::RealmSearchPolicy
            | arkret_wire::EventKind::ModerationDecision
            | arkret_wire::EventKind::ModerationDecisionLift
            | arkret_wire::EventKind::Redaction
            | arkret_wire::EventKind::SpaceCreate
            | arkret_wire::EventKind::SpaceUpdate
            | arkret_wire::EventKind::SpaceParent
            | arkret_wire::EventKind::SpaceTombstone
            | arkret_wire::EventKind::SchemaDefine
            | arkret_wire::EventKind::RealmPolicyBundle
            | arkret_wire::EventKind::PolicySet
            | arkret_wire::EventKind::PolicyAction
            | arkret_wire::EventKind::AgentActionApprove
            | arkret_wire::EventKind::StrandCreate
            | arkret_wire::EventKind::RealmProfile
            | arkret_wire::EventKind::ScopeReadReceiptPolicy
            | arkret_wire::EventKind::RealmPlaintextVisibleServices
            | arkret_wire::EventKind::RealmPreviewPolicy
            | arkret_wire::EventKind::RealmAssetPrivacyPolicy
            | arkret_wire::EventKind::RealmTombstone
            | arkret_wire::EventKind::RealmArchive
            | arkret_wire::EventKind::RealmRestore
            | arkret_wire::EventKind::RealmFreeze
            | arkret_wire::EventKind::RealmUnfreeze
            | arkret_wire::EventKind::StrandUpdate
            | arkret_wire::EventKind::StrandTracksUpdate
            | arkret_wire::EventKind::RsvpSet
            | arkret_wire::EventKind::StrandArchive
            | arkret_wire::EventKind::StrandRestore
            | arkret_wire::EventKind::StrandStageSet
            | arkret_wire::EventKind::StrandMove
            | arkret_wire::EventKind::StrandReorder
            | arkret_wire::EventKind::SpaceRebalanceRanks
            | arkret_wire::EventKind::StrandWatchSet
            | arkret_wire::EventKind::AgentInteractionSet
            | arkret_wire::EventKind::RealmInviteLinkCreate
            | arkret_wire::EventKind::RealmInviteLinkRevoke
            | arkret_wire::EventKind::RealmInviteLinkAccept
            | arkret_wire::EventKind::InviteCreate
            | arkret_wire::EventKind::InviteRevoke
            | arkret_wire::EventKind::InviteCancel
            | arkret_wire::EventKind::InviteAccept
            | arkret_wire::EventKind::MemberState
            | arkret_wire::EventKind::CapabilityGrant
            | arkret_wire::EventKind::CapabilityRevoke
            | arkret_wire::EventKind::CapabilityRelinquish
            | arkret_wire::EventKind::MessageRevise
            | arkret_wire::EventKind::MemberIdentityUpdate
            | arkret_wire::EventKind::CallCreate
            | arkret_wire::EventKind::CallState
            | arkret_wire::EventKind::CallRecordingStart
            | arkret_wire::EventKind::RealmMediaService
            | arkret_wire::EventKind::MessageCreate
            | arkret_wire::EventKind::MessageRedact
            | arkret_wire::EventKind::MlsGenesis
            | arkret_wire::EventKind::MlsCommit
            | arkret_wire::EventKind::RelationCreate
            | arkret_wire::EventKind::RelationReplace
            | arkret_wire::EventKind::RelationUpdate
            | arkret_wire::EventKind::RelationTombstone
            | arkret_wire::EventKind::SpaceArchive
            | arkret_wire::EventKind::SpaceRestore
            | arkret_wire::EventKind::ReactionAdd
            | arkret_wire::EventKind::PinAdd
            | arkret_wire::EventKind::PinRemove
            | arkret_wire::EventKind::PinReorder
            | arkret_wire::EventKind::ReactionRemove
            | arkret_wire::EventKind::MimiRoomBinding
            | arkret_wire::EventKind::AppletBridgeError
    )
}

/// Keep private exchange fields in their registered carriers. The SDK validates
/// the signed scope and the closed binding or control object. Other payloads
/// can contain extensible application fields, including ordinary text.
fn validate_exchange_fields(event: &Event) -> ServiceResult<()> {
    use arkret_wire::{EventKind, SchemaId, ScopeRef};
    use serde_json::Value;
    fn misplaced(value: &Value) -> bool {
        match value {
            Value::Object(fields) => fields.iter().any(|(name, child)| {
                matches!(name.as_str(), "sidecar_exchange_binding" | "exchange_id")
                    || (name == "schema"
                        && matches!(
                            child.as_str(),
                            Some(
                                SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1
                                    | SchemaId::SIDECAR_EXCHANGE_CONTROL_V1
                            )
                        ))
                    || misplaced(child)
            }),
            Value::Array(values) => values.iter().any(misplaced),
            _ => false,
        }
    }
    let private = matches!(event.scope_ref, ScopeRef::Realm { .. });
    for (name, value) in &event.payload {
        if private
            && matches!(
                event.kind,
                EventKind::MessageCreate | EventKind::MessageRevise
            )
            && name == "metadata"
            && let Some(fields) = value.as_object()
            && fields.contains_key("sidecar_exchange_binding")
        {
            arkret_event_draft::validate_event_payload(
                &event.kind,
                &serde_json::json!(event.payload),
            )
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            if fields.iter().all(|(field, child)| {
                field == "sidecar_exchange_binding" || (field != "exchange_id" && !misplaced(child))
            }) {
                continue;
            }
        }
        if private && event.kind == EventKind::SidecarExchangeControl && name == "plaintext_control"
        {
            arkret_event_draft::validate_event_payload(
                &event.kind,
                &serde_json::json!(event.payload),
            )
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            continue;
        }
        if matches!(name.as_str(), "exchange_id" | "sidecar_exchange_binding") || misplaced(value) {
            return Err(ServiceError::SchemaViolation(
                "private exchange material requires its registered Sidecar carrier".into(),
            ));
        }
    }
    Ok(())
}

/// Content identity and the immutable Genesis timestamp contract are checked
/// before any Event-ID lookup, without refreshing the historical producer's
/// current authority or device state.
pub(super) fn validate_replay_event_identity(event: &Event) -> ServiceResult<()> {
    validate_exchange_fields(event)?;
    let derived = event
        .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if derived != event.event_id {
        return Err(ServiceError::Conflict(
            coland_storage::ConflictCode::EventIdDigestMismatch.to_string(),
        ));
    }
    if event.kind == arkret_wire::EventKind::MlsGenesis {
        let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(
                serde_json::to_value(&event.payload)
                    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
            )
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        payload
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    }
    Ok(())
}

/// An immutable inception restriction is not waived by an accepted receipt.
/// Keep this gate separate from today's producer, ACL and lifecycle checks.
pub(super) async fn require_governance_change_eligibility(
    state: &AppState,
    event: &Event,
) -> ServiceResult<()> {
    if event.kind == arkret_wire::EventKind::RealmGovernanceStationChange
        && let coland_storage::DirectConversationAdmissionCut::Refused(code) = state
            .authority_commits()
            .direct_conversation_admission(event)
            .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: governance change is refused by immutable Realm inception",
            code.as_str()
        )));
    }
    Ok(())
}

/// The original outcome of an exact duplicate Event, before any producer,
/// evidence freshness or admission check runs again.
pub(super) async fn exact_replay(
    state: &AppState,
    event: &Event,
) -> ServiceResult<Option<AuthoritySubmitResponseBody>> {
    validate_replay_event_identity(event)?;
    let Some(existing) = state
        .authority_commits()
        .queued_event(&event.event_id)
        .await?
    else {
        return Ok(None);
    };
    if existing.event != *event {
        return Err(ServiceError::Conflict(
            "duplicate_conflict: event_id is already committed with different canonical content"
                .to_owned(),
        ));
    }
    if let Some(commit) = existing.committed {
        require_governance_change_eligibility(state, event).await?;
        return Ok(Some(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Duplicate,
            commit,
        }));
    }
    if event.kind == arkret_wire::EventKind::MlsCommit
        && existing.status == coland_storage::QueuedEventStatus::Rejected
    {
        return Ok(Some(AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code: existing.rejection_reason.ok_or_else(|| {
                ServiceError::Internal("durable MLS refusal has no reason".into())
            })?,
        }));
    }
    Ok(None)
}

/// Admit one producer-verified Event through the guarded unit.
///
/// `submission` is the exact admission submission; a committed Event is
/// replicated to every remote Station hosting a joined member from it, with
/// the fanout planned in the same transaction.
pub(super) fn commit_event_unit<'a>(
    state: &'a AppState,
    submission: &'a EventAdmissionSubmission,
    producer: AdmittedProducer,
    effects: SelfEventUnitEffects,
) -> impl std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a {
    commit_event_unit_with_idempotency(state, submission, producer, effects, None)
}

pub(super) fn commit_event_unit_with_idempotency<'a>(
    state: &'a AppState,
    submission: &'a EventAdmissionSubmission,
    producer: AdmittedProducer,
    effects: SelfEventUnitEffects,
    idempotency: Option<coland_services::events::IdempotentResponse>,
) -> impl std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a {
    Box::pin(async move {
        let result = commit_event_unit_with_idempotency_impl(
            state,
            submission,
            producer,
            effects,
            idempotency,
        )
        .await;
        if let Err(error) = &result
            && error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable)
        {
            tracing::warn!(event_id = %submission.event.event_id, %error,
            "accepting cut temporarily unavailable for exact Event");
        }
        result
    })
}

struct PreparedSelfEventProjection {
    transaction: coland_storage::AuthorityCommitTransaction,
    operation: arkret_event_draft::ProjectedEventOperation,
    private_governance: bool,
    decided_at_cut: bool,
    poll_at_cut: bool,
}

struct PreparedSelfEventUnit {
    mimi_mapping: Option<coland_storage::MimiMappingCommit>,
    mls_attempt: Option<coland_storage::MlsApprovalAttempt>,
    command: Box<coland_services::events::CommitAcceptedEventCommand>,
    realm_organization_proof: Option<coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<coland_storage::EventApprovalCommit>,
    projection: Box<PreparedSelfEventProjection>,
}

enum SelfEventPreparation {
    Outcome(Box<AuthoritySubmitResponseBody>),
    Prepared(Box<PreparedSelfEventUnit>),
}

fn commit_event_unit_with_idempotency_impl<'a>(
    state: &'a AppState,
    submission: &'a EventAdmissionSubmission,
    producer: AdmittedProducer,
    effects: SelfEventUnitEffects,
    idempotency: Option<coland_services::events::IdempotentResponse>,
) -> impl std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a {
    Box::pin(async move {
        match crate::boxed_future(|| {
            prepare_self_event_unit(state, submission, producer, effects, idempotency)
        })
        .await?
        {
            SelfEventPreparation::Outcome(outcome) => Ok(*outcome),
            SelfEventPreparation::Prepared(prepared) => {
                commit_prepared_self_event_unit(state, submission, prepared).await
            }
        }
    })
}

async fn verify_join_admission(
    state: &AppState,
    submission: &EventAdmissionSubmission,
    producer: &AdmittedProducer,
) -> ServiceResult<()> {
    let Some(receipt) = &submission.mls_join_admission_receipt else {
        return Ok(());
    };
    let reservation = &receipt.reservation;
    submission
        .validate()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    let history = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &reservation.issuer_station_id,
        None,
    )
    .await
    .map_err(|e| ServiceError::Conflict(format!("revision_unavailable: {e:?}")))?;
    arkret_identity::keypackage_claim_receipt::verify_mls_join_receipt_signature(receipt, &history)
        .map_err(|e| {
            ServiceError::protocol(arkret_wire::ErrorCode::SignatureInvalid, e.to_string())
        })?;
    let Some(delegation) = &submission.membership_compensation_delegation else {
        return Ok(());
    };
    let method = &delegation.proof.verification_method;
    let key = match producer {
        AdmittedProducer::Forwarded(source) => arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(
                source
                    .producer_signer_fact
                    .key
                    .public_key_base64url
                    .as_str(),
            )
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
        },
        AdmittedProducer::Local(_) => {
            let account = submission.event.actor_id.as_account_id().ok_or_else(|| {
                ServiceError::SchemaViolation(
                    "conditional delegation needs its original Account author".into(),
                )
            })?;
            super::authority_producer_validation::account_device_producer_key(
                state, account, method,
            )
            .await?
            .0
        }
        _ => {
            return Err(ServiceError::SchemaViolation(
                "conditional delegation requires the original Human Device".into(),
            ));
        }
    };
    let bytes = delegation
        .signing_bytes()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    arkret_signatures::Ed25519DetachedJwsVerifier::new()
        .verify_detached_jws(&delegation.proof.jws, &bytes, &key)
        .map_err(|e| {
            ServiceError::protocol(arkret_wire::ErrorCode::SignatureInvalid, e.to_string())
        })
}

async fn prepare_self_event_unit(
    state: &AppState,
    submission: &EventAdmissionSubmission,
    producer: AdmittedProducer,
    effects: SelfEventUnitEffects,
    idempotency: Option<coland_services::events::IdempotentResponse>,
) -> ServiceResult<SelfEventPreparation> {
    if submission.event.kind == arkret_wire::EventKind::MlsHistoryRecovery
        && (!matches!(&producer, AdmittedProducer::Local(_)) || producer.is_managed_device())
    {
        return Err(ServiceError::Conflict(
            "a recovery checkpoint requires the native holder at its own Station".into(),
        ));
    }
    crate::boxed_future(|| verify_join_admission(state, submission, &producer)).await?;
    let event = &submission.event;
    let private_governance = matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. });
    let ghost_creation = event.kind == arkret_wire::EventKind::RealmGhostCreate
        && matches!(&producer, AdmittedProducer::Applet(_));
    if private_governance
        && !ghost_creation
        && (!matches!(
            event.kind,
            arkret_wire::EventKind::RealmActorStatusSet
                | arkret_wire::EventKind::RealmActorRecoverySet
                | arkret_wire::EventKind::RealmGhostProfileUpdate
                | arkret_wire::EventKind::RealmGhostStatusSet
        ) || event.actor_id.as_account_id().is_none()
            || event.executed_by.is_some())
    {
        return Err(ServiceError::SchemaViolation(
            "private governance requires a direct Account Device".into(),
        ));
    }

    if let Some(outcome) = crate::boxed_future(|| exact_replay(state, event)).await? {
        return Ok(SelfEventPreparation::Outcome(Box::new(outcome)));
    }
    if matches!(&producer, AdmittedProducer::Local(_)) {
        crate::routing::call_admission::check_answer_at_origin(state, event).await?;
    }
    let envelope = serde_json::to_value(event)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let operation_id =
        crate::routing::events::event_log::event_operation_id(&envelope, event.event_id.as_str())
            .ok_or_else(|| {
            ServiceError::SchemaViolation("self Event projection id is invalid".to_owned())
        })?;
    let operation = arkret_event_draft::ProjectedEventOperation::from_accepted_event(
        operation_id,
        arkret_wire::OperationKind::Create,
        None,
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let native_call_deadline = event.kind == arkret_wire::EventKind::CallState
        && matches!(&producer, AdmittedProducer::Local(guard)
            if guard.call_station_signer().is_some());
    // An immutable-Genesis decision and a native Call deadline do not consume
    // MLS claims. In particular, neither depends on an answering device or
    // the peer's Contact or MLS state.
    if event.kind != arkret_wire::EventKind::RealmGovernanceStationChange && !native_call_deadline {
        let event_realm = event
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
        crate::boxed_future(|| refresh_direct_conversation_peer_claim(state, &event_realm)).await?;
    }
    // contact-and-direct-conversation.md section 8.4: a Direct Conversation
    // Realm's profile table precedes every other authority, so its Events
    // skip the reducer preflight; the accepting transaction evaluates the
    // table again at its own cut.
    let direct_conversation = if native_call_deadline {
        // The internal guard is not a Direct participant credential. Station
        // signature, tenure and the exact due basis remain transactional.
        false
    } else {
        match state
            .authority_commits()
            .direct_conversation_admission(event)
            .await?
        {
            coland_storage::DirectConversationAdmissionCut::Refused(code) => {
                return super::authority_direct_conversation::direct_conversation_refusal(code)
                    .map(|outcome| SelfEventPreparation::Outcome(Box::new(outcome)));
            }
            coland_storage::DirectConversationAdmissionCut::Passed => true,
            coland_storage::DirectConversationAdmissionCut::NotDirectConversation => false,
        }
    };
    if !private_governance
        && !direct_conversation
        && event.kind != arkret_wire::EventKind::CallState
    {
        crate::routing::events::operations::validate_operation_semantics(
            state,
            std::slice::from_ref(&operation),
        )
        .map_err(|reason| ServiceError::SchemaViolation(reason.to_owned()))?;
    }
    let poll_at_cut = event.kind == arkret_wire::EventKind::MessageCreate
        && matches!(
            operation
                .payload
                .get("content")
                .and_then(|content| content.get("kind"))
                .and_then(serde_json::Value::as_str),
            Some("ak.content.poll" | "ak.content.poll.response")
        );
    let non_applet_media_call_state = event.kind == arkret_wire::EventKind::CallState
        && event.applet_id.is_none()
        && matches!(event.actual_signer(), arkret_wire::ActorId::Service { .. });
    let decided_at_cut = direct_conversation
        || decided_at_commit_cut(&event.kind)
        || native_call_deadline
        || non_applet_media_call_state
        || poll_at_cut
        || (event.kind == arkret_wire::EventKind::MessageCreate && producer.is_managed_device());
    if !decided_at_cut {
        crate::boxed_future(|| {
            crate::routing::events::operations::validate_operation_policy(
                state,
                std::slice::from_ref(&operation),
            )
        })
        .await
        .map_err(|reason| ServiceError::Conflict(reason.to_owned()))?;
        if event.kind == arkret_wire::EventKind::MessageCreate {
            crate::boxed_future(|| {
                crate::routing::message_authoring::message_create_send_gate(state, event)
            })
            .await?;
        }
        // Owner transfer checks the signed root digest against the locked authority
        // root together with both native Device sources. A cached projection can
        // otherwise refuse a valid CAS or turn the writer's refusal into a generic conflict.
        if event.kind != arkret_wire::EventKind::RealmOwnerTransfer
            && let Some(reason) = state
                .projections()
                .preflight_projected_batch_rejection(std::iter::once(&operation))
        {
            return Err(ServiceError::Conflict(reason));
        }
    }
    let origin_source = super::authority_forward::prepare_control_source(state, event).await?;
    let SelfEventUnitEffects {
        mimi_mapping,
        mls,
        content_backup_source,
        owner_transfer_successor,
    } = effects;
    let owner_transfer_successor = match (&event.kind, owner_transfer_successor) {
        (arkret_wire::EventKind::RealmOwnerTransfer, Some(source)) => {
            Some(super::authority_forward::owner_transfer::received(
                event,
                source.evidence().clone(),
                arkret_canonical::Timestamp::now(),
            )?)
        }
        (arkret_wire::EventKind::RealmOwnerTransfer, None) => {
            Some(super::authority_forward::owner_transfer::acquire(state, event).await?)
        }
        (_, Some(_)) => {
            return Err(ServiceError::SchemaViolation(
                "successor evidence is confined to owner transfer".into(),
            ));
        }
        (_, None) => None,
    };
    let committed_at = arkret_canonical::Timestamp::now();
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    let is_mls = matches!(
        event.kind,
        arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
    );
    let candidate = match &producer {
        AdmittedProducer::Forwarded(retained) => Some(retained.producer_signer_fact.clone().into()),
        AdmittedProducer::ForwardedAgent(producer)
            if mls
                .as_ref()
                .is_some_and(|mls| mls.state.recovery_source.is_some()) =>
        {
            use arkret_models_kernel::authority_commit::{
                AgentRuntimeHistoricalSignerFact, AgentRuntimeHistoricalSignerFactKind,
                HistoricalProducerSignerFact,
            };
            let evidence = producer.evidence();
            let original = evidence
                .agent_authority_state_evidence
                .state
                .as_ref()
                .ok_or_else(|| {
                    ServiceError::SchemaViolation("missing verified Agent authority state".into())
                })?;
            let entry = producer.endpoint_authority().ok_or_else(|| {
                ServiceError::SchemaViolation("missing verified Agent certificate".into())
            })?;
            let key = producer
                .key()
                .ed25519_bytes()
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            Some(HistoricalProducerSignerFact::AgentRuntime(
                AgentRuntimeHistoricalSignerFact {
                    kind: AgentRuntimeHistoricalSignerFactKind::AgentRuntime,
                    event_ref: event.event_id.clone(),
                    actor_id: arkret_wire::ActorId::account(producer.account().clone()),
                    verification_method: original.authorization.verification_method.clone(),
                    public_key_base64url: arkret_canonical::base64url_encode(key),
                    authorization_event_ref: original.key_authorization_event.event_id.clone(),
                    accepted_at: arkret_canonical::normalize_timestamp_canonical(committed_at),
                    endpoint_auth_bundle_id: entry.endpoint_auth_bundle_id.clone(),
                },
            ))
        }
        AdmittedProducer::Applet(guard) => Some(
            state
                .authority_commits()
                .prepare_service_signer_fact(event, guard, committed_at)
                .await?,
        ),
        AdmittedProducer::Local(guard) if guard.call_station_signer().is_some() => Some(
            guard
                .call_signer_fact(event, committed_at)
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        ),
        AdmittedProducer::Local(guard)
            if matches!(
                guard.as_ref(),
                SelfProducerCommitGuard::AppletManagedDevice(_)
            ) =>
        {
            Some(
                arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::RealmDevice(
                    state
                        .authority_commits()
                        .prepare_realm_device_signer_fact(event, committed_at)
                        .await?,
                ),
            )
        }
        _ => None,
    };
    let native_mls_request = mls
        .as_ref()
        .and_then(|installation| installation.native_request.clone());
    let mut transaction = match mls {
        Some(mls) if is_mls => {
            state
                .authority_commits()
                .prepare_self_mls_transaction_with_signer_fact(
                    event,
                    mls.state,
                    mls.welcomes,
                    &state.service_core_id(),
                    method,
                    state.station_signing_key().as_ref(),
                    committed_at,
                    candidate.as_ref(),
                )
                .await?
        }
        None if !is_mls => {
            state
                .authority_commits()
                .prepare_self_event_transaction_with_signer_fact(
                    event,
                    &state.service_core_id(),
                    method,
                    state.station_signing_key().as_ref(),
                    committed_at,
                    candidate.as_ref(),
                )
                .await?
        }
        _ => {
            return Err(ServiceError::Internal(
                "an MLS Event commits only through the MLS unit".to_owned(),
            ));
        }
    };
    transaction.content_backup_source = content_backup_source;
    crate::boxed_future(|| {
        super::authority_forward::stage_control_source(state, &transaction, origin_source)
    })
    .await?;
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
        realm_id: Some(
            event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                .to_string(),
        ),
        kind: event.kind.as_str().to_owned(),
        schema_id: arkret_wire::SchemaId::EVENT_V1.to_owned(),
        digest_suite: arkret_canonical::DigestSuite::Sha256,
        canonical_digest,
        canonical_bytes,
        envelope,
        received_at: committed_at,
    };
    let (
        self_producer_guard,
        forwarded_producer_evidence,
        forwarded_agent_producer,
        applet_producer_guard,
    ) = match producer {
        AdmittedProducer::Local(guard) => (Some(*guard), None, None, None),
        AdmittedProducer::Forwarded(evidence) => (None, Some(*evidence), None, None),
        AdmittedProducer::ForwardedAgent(evidence) => (None, None, Some(*evidence), None),
        AdmittedProducer::Applet(guard) => (None, None, None, Some(guard)),
    };
    let agent_grant_scope_evidence = crate::boxed_future(|| {
        super::authority_agent_grant::prepare_agent_grant_scope(
            state,
            event,
            transaction.commit.committed_at,
        )
    })
    .await?;
    let idempotency = match &native_mls_request {
        Some(context) => Some(context.accepted_response(&transaction.commit)?),
        None => idempotency,
    };
    let command = coland_services::events::CommitAcceptedEventCommand {
        owner_transfer_successor,
        verified_media_participant:
            crate::routing::interop::webrtc::prepare_verified_roster_participant(state, event)
                .await?,
        verified_livekit_stop: crate::routing::interop::webrtc::prepare_verified_livekit_stop(
            state, event,
        )
        .await?,
        authority_commit: transaction.clone(),
        self_producer_guard,
        applet_producer_guard,
        widget_token_gate: None,
        agent_grant_scope_evidence,
        forwarded_producer_evidence,
        forwarded_agent_producer,
        agent_deployment_ceiling: state.config().agent_participation_ceiling,
        event: record,
        verified_join_proofs: crate::join_gate_proofs::verify(state, event).await?,
        parent_membership_admission: None,
        contact_projection: None,

        device_revocation_transition: None,
        device_revocation_gate: None,
        projections: if private_governance {
            Vec::new()
        } else {
            vec![coland_services::events::ProjectedEvent {
                event_id: event.event_id.to_string(),
                realm_id: event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                    .to_string(),
                event_kind: event.kind.clone(),
                operation_kind: "create".to_owned(),
                operation_id: Some(operation.operation_id.to_string()),
                sender: Some(event.actor_id.to_string()),
                payload: serde_json::to_value(&event.payload)
                    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?,
                created_at: event.created_at,
                received_at: committed_at,
            }]
        },
        idempotency,
        deliveries: Vec::new(),
        realm_fanout_source: (!private_governance).then(|| submission.clone()),
    };
    let realm_organization_proof = crate::boxed_future(|| {
        crate::routing::organizations::prepare_realm_organization_proof(state, event)
    })
    .await
    .map_err(|reason| ServiceError::Conflict(reason.to_owned()))?;
    let event_approvals = crate::boxed_future(|| {
        crate::approval_admission::prepare_event_approvals(
            state,
            submission,
            transaction.commit.committed_at,
        )
    })
    .await?;
    Ok(SelfEventPreparation::Prepared(Box::new(
        PreparedSelfEventUnit {
            mimi_mapping,
            mls_attempt: native_mls_request
                .as_ref()
                .and_then(|r| r.approval_attempt()),
            command: Box::new(command),
            realm_organization_proof,
            event_approvals,
            projection: Box::new(PreparedSelfEventProjection {
                transaction,
                operation,
                private_governance,
                decided_at_cut,
                poll_at_cut,
            }),
        },
    )))
}

fn commit_prepared_self_event_unit<'a>(
    state: &'a AppState,
    submission: &'a EventAdmissionSubmission,
    prepared: Box<PreparedSelfEventUnit>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = ServiceResult<AuthoritySubmitResponseBody>> + Send + 'a>,
> {
    let PreparedSelfEventUnit {
        mimi_mapping,
        mls_attempt,
        command,
        realm_organization_proof,
        event_approvals,
        projection,
    } = *prepared;
    if mls_attempt.is_some() || !command.authority_commit.welcomes.is_empty() {
        return Box::pin(async move {
            let result = state
                .persistence()
                .commit_mls_submission(
                    *command,
                    realm_organization_proof,
                    event_approvals,
                    mls_attempt,
                    state.station_signing_key(),
                )
                .await;
            let mut projection = projection;
            match result {
                Ok(coland_storage::MlsSubmissionOutcome::Accepted(commit)) => {
                    projection.transaction.commit = *commit
                }
                Ok(coland_storage::MlsSubmissionOutcome::MissingApprovals(problem)) => {
                    return Err(ServiceError::MlsApprovalShortfall(problem));
                }
                Err(error) => {
                    if let Some(original) =
                        crate::boxed_future(|| exact_replay(state, &submission.event)).await?
                    {
                        return Ok(original);
                    }
                    return super::authority_direct_conversation::relay_direct_conversation_refusal(
                        error,
                    );
                }
            }
            Box::pin(finish_self_event_unit(state, submission, projection)).await
        });
    }
    let committed: std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = ServiceResult<coland_services::events::CommitAcceptedEventResult>,
                > + Send
                + 'a,
        >,
    > = if mimi_mapping.is_some() || realm_organization_proof.is_some() || event_approvals.is_some()
    {
        Box::pin(state.events().commit_accepted_event_batch(
            coland_services::events::CommitAcceptedEventBatchCommand {
                events: vec![*command],
                realm_organization_proof,
                event_approvals,
                mimi_mapping,
                applet_authoring_preview: None,
                agent_membership_cascade: None,
            },
        ))
    } else {
        Box::pin(state.events().commit_accepted_event(*command))
    };
    Box::pin(async move {
        let event = &submission.event;
        let committed = committed.await;
        if let Err(error) = committed {
            // A concurrent exact replay may have won the same Event identity; it
            // answers with the stored outcome instead of the losing rollback.
            if let Some(outcome) = crate::boxed_future(|| exact_replay(state, event)).await? {
                return Ok(outcome);
            }
            return super::authority_direct_conversation::relay_direct_conversation_refusal(error);
        }
        Box::pin(finish_self_event_unit(state, submission, projection)).await
    })
}

async fn finish_self_event_unit(
    state: &AppState,
    submission: &EventAdmissionSubmission,
    projection: Box<PreparedSelfEventProjection>,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    let event = &submission.event;
    let PreparedSelfEventProjection {
        transaction,
        mut operation,
        private_governance,
        decided_at_cut,
        poll_at_cut,
    } = *projection;
    if private_governance {
        return Ok(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: transaction.commit,
        });
    }
    // The Commit is durable. This Station's recipients' ordinary notification
    // rows are a derived projection; their failure never changes the outcome.
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(phase = "unit_committed", kind = %event.kind.as_str(), "self Event execution boundary");
    crate::boxed_future(|| {
        crate::routing::events::notify::dispatch_committed_event_notifications(state, event)
    })
    .await;
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(phase = "notifications_dispatched", kind = %event.kind.as_str(), "self Event execution boundary");
    if decided_at_cut && !poll_at_cut && event.kind != arkret_wire::EventKind::StrandCreate {
        return Ok(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: transaction.commit,
        });
    }
    operation = operation
        .with_committed_ref(arkret_wire::CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: transaction.commit.commit_id.clone(),
            stream_ref: transaction.commit.stream_ref.clone(),
            stream_position: transaction.commit.stream_position,
        })
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(phase = "projection_installing", kind = %event.kind.as_str(), "self Event execution boundary");
    let effect = state.projections().apply_projected(&operation, state.hlc());
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(phase = "projection_installed", kind = %event.kind.as_str(), "self Event execution boundary");
    let needs_repair = matches!(
        effect,
        coland_services::projection::ProjectionEffectView::Rejected { .. }
    ) || (!poll_at_cut
        && matches!(
            effect,
            coland_services::projection::ProjectionEffectView::Ignored
        ));
    if needs_repair {
        let repair_state = state.clone();
        tokio::spawn(async move {
            let mut delay = std::time::Duration::from_secs(1);
            loop {
                if repair_state.hydrate().await.is_ok() {
                    break;
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(30));
            }
        });
    }
    Ok(AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: transaction.commit,
    })
}

/// Admit an Applet producer using its independently checked current Service key.
pub(crate) async fn submit_applet_event(
    state: &AppState,
    event: Event,
    service_did_document: arkret_identity::W3cDidDocument,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    if event.kind == arkret_wire::EventKind::KeyBackupActiveSeries {
        let producer = coland_storage::AppletEventProducerGuard {
            capture_host: None,
            service_did_document,
        };
        let committed_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let fact = state
            .authority_commits()
            .prepare_service_signer_fact(&event, &producer, committed_at)
            .await?;
        let method = arkret_wire::DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                state.service_did().as_str(),
            ),
        )
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
        let transaction = state
            .authority_commits()
            .prepare_self_event_transaction_with_signer_fact(
                &event,
                &state.service_core_id(),
                method,
                state.station_signing_key().as_ref(),
                committed_at,
                Some(&fact),
            )
            .await?;
        let outcome = state
            .persistence()
            .commit_native_backup_series(
                coland_storage::KeyBackupActiveSeriesCommitWrite {
                    commit: transaction,
                    queued_at: committed_at,
                },
                &producer,
            )
            .await?;
        return Ok(match outcome {
            coland_storage::KeyBackupActiveSeriesCommitOutcome::Committed(commit) => {
                AuthoritySubmitResponseBody::Accepted {
                    status: AuthorityCommitStatus::Committed,
                    commit,
                }
            }
            coland_storage::KeyBackupActiveSeriesCommitOutcome::Duplicate(commit) => {
                AuthoritySubmitResponseBody::Accepted {
                    status: AuthorityCommitStatus::Duplicate,
                    commit,
                }
            }
        });
    }
    let submission = EventAdmissionSubmission {
        recovery_policy_approval: None,
        mls_group_state_material: None,
        mls_join_admission_receipt: None,
        membership_compensation_delegation: None,
        event,
        approval_signatures: None,
        agent_runtime_key_claim: None,
    };
    submission
        .validate()
        .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    if !matches!(
        submission.event.kind,
        arkret_wire::EventKind::MessageCreate
            | arkret_wire::EventKind::MemberState
            | arkret_wire::EventKind::InviteAccept
            | arkret_wire::EventKind::CapabilityRelinquish
            | arkret_wire::EventKind::AppletBridgeError
            | arkret_wire::EventKind::RealmGhostCreate
            | arkret_wire::EventKind::CapabilityGrant
            | arkret_wire::EventKind::CapabilityRevoke
    ) {
        return Err(ServiceError::SchemaViolation(
            "Applet Event kind has no accepting domain unit".into(),
        ));
    }
    commit_event_unit(
        state,
        &submission,
        AdmittedProducer::Applet(coland_storage::AppletEventProducerGuard {
            capture_host: None,
            service_did_document,
        }),
        SelfEventUnitEffects::default(),
    )
    .await
}

/// The approving human relays the Service original without becoming its producer.
pub(crate) async fn submit_applet_ghost_creation(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    submission: &EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    use arkret_wire::{ActorId, ApprovalContext, ManagementOperation};
    use coland_storage::management_review::{ManagementReviewStatus, ManagementReviewTarget};
    let denied = || {
        ServiceError::protocol(
            arkret_wire::ErrorCode::CapabilityDenied,
            "Ghost creation requires its approving human and exact Service original".to_owned(),
        )
    };
    let caller = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(|_| denied())?;
    if session.agent_session().is_some() || !matches!(caller, ActorId::Account { .. }) {
        return Err(denied());
    }
    let event = &submission.event;
    let signatures = submission
        .approval_signatures
        .as_deref()
        .unwrap_or_default();
    let request_id = signatures
        .iter()
        .find_map(|vote| {
            let ApprovalContext::Management {
                management_operation: ManagementOperation::MapGhost,
                request_id,
                ..
            } = &vote.input.approval_context
            else {
                return None;
            };
            (arkret_wire::project_did_to_core_id(&vote.input.approver_did)
                .ok()
                .as_ref()
                == caller.signing_principal_id()
                && caller.signing_principal_id().is_some())
            .then_some(request_id)
        })
        .ok_or_else(denied)?;
    let material = state
        .persistence()
        .management_review_material(&caller, request_id, &[])
        .await?;
    let ManagementReviewTarget::Event { event: original } = &material.request.target;
    if !matches!(
        material.outcome.status,
        ManagementReviewStatus::Approved | ManagementReviewStatus::Consumed
    ) || material.request.management_operation != ManagementOperation::MapGhost
        || original.as_ref() != event
        || !material
            .outcome
            .approval_signatures
            .iter()
            .eq(signatures.iter().filter(|vote| {
                matches!(
                    vote.input.approval_context,
                    ApprovalContext::Management { .. }
                )
            }))
    {
        return Err(denied());
    }
    if let Some(outcome) = exact_replay(state, event).await? {
        return Ok(outcome);
    }
    let current = crate::routing::extensions::applet_bridge::prepare_event_current(
        state,
        &material.request.target,
    )
    .await?
    .ok_or_else(denied)?;
    let service_did_document = current.service_did_document;
    commit_event_unit(
        state,
        submission,
        AdmittedProducer::Applet(coland_storage::AppletEventProducerGuard {
            capture_host: None,
            service_did_document,
        }),
        SelfEventUnitEffects::default(),
    )
    .await
}

/// MIMI room binding: HTTP provider authentication and the independent native
/// Account/device producer proof authorize separate identities.
pub(crate) async fn submit_mimi_binding_event(
    state: &AppState,
    submission: &EventAdmissionSubmission,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    if submission.event.kind != arkret_wire::EventKind::MimiRoomBinding {
        return Err(ServiceError::SchemaViolation(
            "MIMI binding ingress only accepts room bindings".into(),
        ));
    }
    let guard = super::verify_mimi_binding_producer(state, &submission.event).await?;
    commit_event_unit(
        state,
        submission,
        AdmittedProducer::Local(Box::new(guard)),
        SelfEventUnitEffects::default(),
    )
    .await
}

#[cfg(test)]
mod claim_privacy_tests {
    use super::*;

    #[test]
    fn native_plaintext_request_response_and_control_use_their_declared_carriers() {
        use arkret_wire::{DidCoreId, EventId, ScopeRef};
        use serde_json::json;
        let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
        let strand = arkret_wire::StrandId::from_event_id(&id(3));
        let scope = ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&id(1)),
        };
        let owner = DidCoreId::new("ak:did_core:web:owner.example").unwrap();
        let agent = DidCoreId::new("ak:did_core:web:runtime.example").unwrap();
        let exchange = "exchange-fixture-0000001";
        let event = |kind: &str, subject: &DidCoreId, payload| {
            let event = arkret_wire::test_support::raw_event(
                kind,
                scope.clone(),
                subject.clone(),
                DidCoreId::new("ak:did_core:web:home.example").unwrap(),
                payload,
            )
            .unwrap();
            let wire: Event = serde_json::from_value(json!(event)).unwrap();
            validate_replay_event_identity(&wire).unwrap();
            wire.event_id
        };
        let content = json!({"kind":"ak.content.text","format":"plain","body":"ak.schema.sidecar_exchange_control.v1"});
        let request = event(
            "ak.message.create",
            &owner,
            json!({"content":content,"metadata":{"sidecar_exchange_binding":{
            "schema":"ak.schema.sidecar_event_exchange_binding.v1","exchange_id":exchange,"role":"request",
            "request_context":{"source_track_ref":{"realm_id":arkret_wire::RealmId::from_event_id(&id(4)),"strand_id":strand,"track_name":"discussion"},
            "source_hlc":"0198ff000000-0001-0a0b0c0d","client_order_key":"order-1","addressed_agent_ids":[agent]}}}}),
        );
        let reply = event(
            "ak.message.create",
            &agent,
            json!({"content":content,"metadata":{"sidecar_exchange_binding":{
            "schema":"ak.schema.sidecar_event_exchange_binding.v1","exchange_id":exchange,"role":"user_facing_response","request_event_id":request}}}),
        );
        let mut basis = [request.clone(), reply.clone()];
        basis.sort();
        event(
            "ak.sidecar.exchange.control",
            &owner,
            json!({"source_context_ref":{"kind":"strand","strand_id":strand},"plaintext_control":{
            "schema":"ak.schema.sidecar_exchange_control.v1","exchange_id":exchange,"request_event_id":request,"basis_event_ids":basis,"response_event_ids":[reply],"action":"close"}}),
        );
    }

    #[test]
    fn relationship_and_scope_policy_admission_use_the_durable_current_cut() {
        for kind in [
            arkret_wire::EventKind::MlsHistoryRequest,
            arkret_wire::EventKind::MlsHistoryGrant,
            arkret_wire::EventKind::CallRecordingStart,
            arkret_wire::EventKind::RealmLink,
            arkret_wire::EventKind::RealmJoinRule,
            arkret_wire::EventKind::RealmHistoryAccess,
        ] {
            assert!(decided_at_commit_cut(&kind));
        }
    }

    #[test]
    fn genesis_creation_timestamp_rejects_drift_and_mirrors_before_lookup() {
        use arkret_models_kernel::events_payloads::mls::{
            MlsGenesisCreatorLeafAuthority, MlsGenesisPayload,
        };
        use arkret_wire::{Base64UrlString, BlobRef, DeviceId, EventId, NonEmptyString};

        let realm = arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [31; 32],
        ));
        let at = "2026-10-10T00:00:00.123Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let payload = MlsGenesisPayload {
            cipher_suite: NonEmptyString::new("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
                .unwrap(),
            group_info_ref: BlobRef::new(format!("ak:blob:sha256:{}", "1".repeat(64))).unwrap(),
            ratchet_tree_ref: BlobRef::new(format!("ak:blob:sha256:{}", "2".repeat(64))).unwrap(),
            creator_leaf_authority: MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: Base64UrlString::new(
                    arkret_canonical::base64url_encode([7; 32]),
                )
                .unwrap(),
                endpoint: arkret_wire::EndpointId::Device {
                    device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000086")
                        .unwrap(),
                },
                authorization_event_ref: EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [32; 32],
                ),
            },
            governance_binding: arkret_models_crypto::MlsGovernanceBindingPayload::realm(
                realm.clone(),
                None,
                0,
                0,
                0,
            )
            .unwrap(),
        };
        payload.validate().unwrap();
        // The original Event alone carries created_at. A second copy is
        // forbidden even when the two timestamps happen to agree.
        for inner_delta in [None, Some(-1), Some(0), Some(1)] {
            let mut candidate = serde_json::to_value(&payload).unwrap();
            if let Some(delta) = inner_delta {
                candidate["created_at"] =
                    serde_json::Value::String(arkret_canonical::format_timestamp_canonical(
                        at + jiff::SignedDuration::from_millis(delta),
                    ));
            }
            let event = arkret_wire::test_support::raw_event_for_actor_at(
                arkret_wire::EventKind::MlsGenesis.as_str(),
                arkret_wire::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                    arkret_wire::DidCoreId::new("ak:did_core:web:genesis-creator.example").unwrap(),
                    arkret_wire::DidCoreId::new("ak:did_core:web:genesis-station.example").unwrap(),
                )),
                candidate,
                at,
            )
            .unwrap();
            let result = validate_replay_event_identity(&event);
            if inner_delta.is_some() {
                assert!(matches!(
                    result,
                    Err(coland_services::ServiceError::SchemaViolation(_))
                ));
            } else {
                result.unwrap();
                for delta in [-1, 1] {
                    let mut changed = event.clone();
                    changed.created_at += jiff::SignedDuration::from_millis(delta);
                    assert_eq!(
                        validate_replay_event_identity(&changed)
                            .unwrap_err()
                            .conflict_code(),
                        Some(coland_storage::ConflictCode::EventIdDigestMismatch),
                    );
                }
            }
        }
    }

    #[test]
    fn replay_identity_accepts_exact_content_and_rejects_drift_before_lookup() {
        let mut event = arkret_wire::test_support::raw_event(
            "ak.message.create",
            arkret_wire::ScopeRef::Realm {
                realm_id: arkret_wire::RealmId::new(
                    "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
                )
                .unwrap(),
            },
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixtureps").unwrap(),
            serde_json::json!({"body": "original"}),
        )
        .unwrap();
        validate_replay_event_identity(&event).unwrap();
        let original_id = event.event_id.clone();
        event
            .payload
            .insert("body".into(), serde_json::json!("drift"));
        let error = validate_replay_event_identity(&event).unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(coland_storage::ConflictCode::EventIdDigestMismatch)
        );
        assert_eq!(event.event_id, original_id);
        event.event_id = event
            .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        validate_replay_event_identity(&event).unwrap();
    }
}

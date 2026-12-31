use arkret_models_collaboration::contact_operations::{
    ContactCurrentProof, ContactLineage, NormalResponseAcceptanceReceipt, RejectAcceptanceReceipt,
};
use arkret_wire::ServiceOperationId;
mod completion_plan;

use arkret_models_collaboration::contact_operations::RequestAcceptanceReceipt;
use arkret_wire::ActorId;
use coland_domain::identity::ContactRecord;

use super::{PersistenceResult, Value, async_trait};

/// Principal-private, non-canonical mirror of one fully verified inbound
/// `ak.contact.requested` carrier. It never participates in Realm reduction,
/// authority signing or current materialization.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ContactVerifiedMirrorRecord {
    pub target_holder_principal_id: String,
    pub request_event_id: String,
    pub request_digest: String,
    pub canonical_event_bytes: Vec<u8>,
    pub source_receipt: RequestAcceptanceReceipt,
    pub issuer_id: String,
    pub verified_at: arkret_canonical::Timestamp,
}

#[async_trait]
pub trait ContactVerifiedMirrorStore: Send + Sync {
    async fn get(
        &self,
        target_holder_principal_id: &str,
        request_event_id: &str,
    ) -> PersistenceResult<Option<ContactVerifiedMirrorRecord>>;
    /// CAS-insert one verified mirror. An exact replay is success; the same
    /// holder/Event key with different bytes, digest, receipt, or issuer is a
    /// conflict and MUST NOT overwrite the original evidence.
    async fn put_verified(&self, record: &ContactVerifiedMirrorRecord) -> PersistenceResult<()>;
}

/// Non-authorizing business inputs retained before the source producer has
/// been authenticated. Values already in the Event payload are not mirrored.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCompletionDraft {
    pub event: arkret_wire::Event,
    pub operation: arkret_wire::ServiceOperationId,
    pub holder: arkret_models_collaboration::contact_operations::ContactPeer,
    pub action: ContactCompletionAction,
    pub response_binding: ContactCompletionBinding,
    pub target: ContactDeliveryTarget,
    pub local_mirror_target: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContactCompletionAction {
    Request {
        version: u64,
        predecessor_event_ref: Option<arkret_wire::EventId>,
    },
    Response {
        request_receipt: Box<RequestAcceptanceReceipt>,
    },
    Reject {
        request_receipt: Box<RequestAcceptanceReceipt>,
    },
    ScopeUpdate,
    Tombstone,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCompletionIntent {
    pub plan: ContactCompletionDraft,
    /// Transaction input only. The durable draft retains the mirror decision,
    /// never a quota to charge again during completion or replay.
    #[serde(skip)]
    pub local_request_quota: Option<arkret_wire::receive_policy::EffectiveNewSourceQuota>,
    pub producer_signer: arkret_models_collaboration::contact_operations::ContactProducerSigner,
    pub confirmation: ContactCompletionConfirmation,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContactCompletionConfirmation {
    Pending,
    Committed {
        accepted_at: arkret_canonical::Timestamp,
    },
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCompletionBinding {
    pub authenticated_actor: ActorId,
    pub idempotency_key: String,
    pub request_hash: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactDeliveryTarget {
    pub contact_address: arkret_models_collaboration::governance::peer_contact::PeerContactAddress,
    pub introduction_evidence:
        Option<arkret_models_collaboration::governance::peer_contact::ContactIntroductionEvidence>,
    pub idempotency_key: arkret_wire::IdempotencyKey,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContactCompletionResult {
    Accepted {
        outcome: Box<ContactCompletionEvidence>,
    },
    Rejected {
        problem: arkret_wire::problem_details::Problem,
    },
}
#[derive(Clone, Debug)]
pub struct ContactCompletionState {
    pub event: arkret_wire::Event,
    pub result: Option<ContactCompletionResult>,
}

impl ContactCompletionDraft {
    pub fn bind_producer(
        self,
        producer_signer: arkret_models_collaboration::contact_operations::ContactProducerSigner,
    ) -> PersistenceResult<ContactCompletionIntent> {
        let intent = ContactCompletionIntent {
            plan: self,
            local_request_quota: None,
            producer_signer,
            confirmation: ContactCompletionConfirmation::Pending,
        };
        intent.validate_event_binding()?;
        Ok(intent)
    }
}
impl ContactCompletionIntent {
    pub fn requires_delivery(&self) -> bool {
        self.plan.target.contact_address.delivery_station_id()
            != self.plan.holder.delivery_station_id()
    }
    pub fn accepted_at(&self) -> PersistenceResult<arkret_canonical::Timestamp> {
        match self.confirmation {
            ContactCompletionConfirmation::Committed { accepted_at } => Ok(accepted_at),
            ContactCompletionConfirmation::Pending => {
                Err(crate::PersistenceError::SchemaViolation(
                    "Contact completion is not confirmed".into(),
                ))
            }
        }
    }
    pub fn validate_event_binding(&self) -> PersistenceResult<()> {
        use arkret_wire::EventKind;
        let invalid = |message: &str| crate::PersistenceError::SchemaViolation(message.into());
        self.producer_signer
            .validate_for_event(&self.plan.event, &self.plan.holder)
            .map_err(|error| invalid(&error.to_string()))?;
        let Some(proof) = self.plan.event.producer_proof.as_ref() else {
            return Err(invalid("Contact requires one authenticated producer proof"));
        };
        if &proof.verification_method != self.producer_signer.verification_method()
            || self.plan.holder.contact_actor_id() != self.plan.event.actor_id
        {
            return Err(invalid(
                "Contact completion producer/holder differs from its exact Event",
            ));
        }
        let kind = match self.plan.action {
            ContactCompletionAction::Request { .. } => EventKind::ContactRequested,
            ContactCompletionAction::Response { .. } => EventKind::ContactAccepted,
            ContactCompletionAction::Reject { .. } => EventKind::ContactRejected,
            ContactCompletionAction::ScopeUpdate => EventKind::ContactScopeUpdate,
            ContactCompletionAction::Tombstone => EventKind::ContactTombstone,
        };
        if self.plan.event.kind != kind
            || (kind == EventKind::ContactRequested)
                != self.plan.target.introduction_evidence.is_some()
        {
            return Err(invalid(
                "Contact completion action differs from its Event or introduction",
            ));
        }
        let peer: arkret_models_collaboration::contact_operations::ContactPeer =
            serde_json::from_value(
                self.plan
                    .event
                    .payload
                    .get("peer")
                    .cloned()
                    .ok_or_else(|| invalid("Contact peer is missing"))?,
            )
            .map_err(|error| invalid(&error.to_string()))?;
        if self.plan.target.contact_address.recipient != peer
            || peer.contact_actor_id() == self.plan.event.actor_id
        {
            return Err(invalid(
                "Contact completion destination differs from its Event",
            ));
        }
        if let ContactCompletionAction::Response {
            request_receipt, ..
        }
        | ContactCompletionAction::Reject { request_receipt } = &self.plan.action
        {
            let request_ref = self
                .plan
                .event
                .payload
                .get("request_event_id")
                .and_then(Value::as_str);
            let request_digest = self
                .plan
                .event
                .payload
                .get("request_acceptance_receipt_digest")
                .and_then(Value::as_str);
            let expected_digest = request_receipt
                .computed_receipt_digest()
                .map_err(|error| invalid(&error.to_string()))?;
            if request_receipt.core.holder != peer
                || request_receipt.core.peer != self.plan.holder
                || request_ref != Some(request_receipt.core.request_event_ref.as_str())
                || request_digest != Some(expected_digest.as_str())
            {
                return Err(invalid(
                    "Contact response plan rebinds its authenticated request receipt",
                ));
            }
        }
        Ok(())
    }
    pub fn freeze_acceptance_time(
        &mut self,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        if !matches!(self.confirmation, ContactCompletionConfirmation::Pending) {
            return Err(crate::PersistenceError::SchemaViolation(
                "Contact confirmation time is already fixed".into(),
            ));
        }
        // Freeze the same instant in the durable plan and signed transcript;
        // canonical wire timestamps cannot preserve sub-millisecond precision.
        let at = arkret_canonical::normalize_timestamp_canonical(at);
        self.confirmation = ContactCompletionConfirmation::Committed { accepted_at: at };
        Ok(())
    }
}

/// Exact durable finality plus its fixed, authenticated producer and business plan.
#[derive(Clone, Debug)]
pub struct CommittedContactCompletionIntent {
    pub event_digest: arkret_wire::Hash,
    pub committed_ref: arkret_wire::CommittedEventRef,
    pub intent: ContactCompletionIntent,
}

/// An authenticated Contact delivery at the exact local projection cut.
/// Missing expected revision means insert only. A result is committed with
/// the same projection and the verified remote Station's history.
pub struct ContactPeerObservation<'a> {
    pub local: &'a arkret_models_collaboration::contact_operations::ContactPeer,
    pub remote: &'a arkret_models_collaboration::contact_operations::ContactPeer,
    pub expected: Option<arkret_canonical::Timestamp>,
    pub record: &'a ContactRecord,
    pub result: Option<&'a crate::IdempotencyRecord>,
}

/// Trait for contact storage operations.
#[async_trait]
pub trait ContactStore: Send + Sync {
    async fn put_peer_observation(
        &self,
        observation: ContactPeerObservation<'_>,
    ) -> PersistenceResult<bool>;
    async fn scope_intervals(
        &self,
        domain: &arkret_wire::TrustDomainId,
        holder: &arkret_models_collaboration::contact_operations::ContactPeer,
        peer: &arkret_models_collaboration::contact_operations::ContactPeer,
        grants: &[arkret_wire::EventId],
    ) -> PersistenceResult<
        Vec<arkret_models_collaboration::contact_operations::ContactHistoricalScopeInterval>,
    >;
    async fn known_round_closure(
        &self,
        domain: &arkret_wire::TrustDomainId,
        holder: &arkret_models_collaboration::contact_operations::ContactPeer,
        peer: &arkret_models_collaboration::contact_operations::ContactPeer,
        round: &arkret_wire::Hash,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::contact_operations::ContactRoundClosure>,
    >;
    async fn record_contact_failure(
        &self,
        binding: &ContactCompletionBinding,
        peer: &arkret_wire::ActorId,
        expected: arkret_canonical::Timestamp,
        reason: arkret_models_collaboration::contact_operations::ContactOperationRejectReason,
    ) -> PersistenceResult<()>;

    async fn completion_for_request(
        &self,
        actor: &ActorId,
        key: &str,
        request_hash: &str,
    ) -> PersistenceResult<Option<ContactCompletionState>>;

    /// Only exact committed commands are eligible. Pending/rejected commands
    /// never enter the HTTP outbox. Concurrent readers are safe: finalization
    /// rechecks the durable decision and fixes one immutable payload atomically.
    async fn committed_completion_intents(
        &self,
        limit: u16,
        after: Option<&arkret_wire::Hash>,
    ) -> PersistenceResult<Vec<CommittedContactCompletionIntent>>;
    /// The caller must have constructed the complete protocol confirmation
    /// before invoking this storage boundary. This method supplies no proof and
    /// never treats the local decision as a transferable authorization.
    /// Atomically freeze HTTP results, source evidence, optional outbox and intent.
    ///
    /// `counterpart_proof` is the other local direction's current proof for
    /// normal acceptance or a terminal fence when this Station hosts both members.
    async fn finalize_completion_intent(
        &self,
        ready: &CommittedContactCompletionIntent,
        result: &ContactCompletionResult,
        delivery: Option<&crate::FederationOutboxRecord>,
        counterpart_proof: Option<
            &arkret_models_collaboration::contact_operations::ContactCurrentProof,
        >,
    ) -> PersistenceResult<bool>;

    async fn get(
        &self,
        requester_id: &ActorId,
        target_id: &ActorId,
    ) -> PersistenceResult<Option<ContactRecord>>;
    async fn put(&self, record: &ContactRecord) -> PersistenceResult<()>;
    /// Replace one existing Contact row only when its durable revision still
    /// matches the revision the caller read. Callers must advance
    /// `record.updated_at`; `false` is a lost-race signal, never permission to
    /// overwrite newer receipt/evidence state.
    async fn put_if_updated_at(
        &self,
        expected_updated_at: arkret_canonical::Timestamp,
        record: &ContactRecord,
    ) -> PersistenceResult<bool>;
    /// Freeze a Contact current projection and its exact control response atomically.
    async fn put_if_updated_at_with_result(
        &self,
        expected_updated_at: arkret_canonical::Timestamp,
        record: &ContactRecord,
        result: &crate::IdempotencyRecord,
    ) -> PersistenceResult<bool>;
    async fn list_for_actor(&self, actor_id: &ActorId) -> PersistenceResult<Vec<ContactRecord>>;
    async fn delete(&self, requester_id: &ActorId, target_id: &ActorId) -> PersistenceResult<()>;
}
/// Durable backing for per-account private `invite_receive_policy` overrides
/// (spec `sync/invite-addressing.md` §5). The in-memory
/// `AppState::invite_receive_policies` map remains the working projection; this
/// store hydrates it on boot and is written through on policy changes
/// (`ak.self.invite_receive_policy.resource.replace.v1`,
/// `ak.self.contact.command.tombstone.v1(block_peer)`).
#[async_trait]
pub trait InviteReceivePolicyStore: Send + Sync {
    async fn get(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy>,
    >;
    async fn put(
        &self,
        account_id: &arkret_wire::AccountId,
        policy: &arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
    ) -> PersistenceResult<()>;
    async fn snapshot_all(
        &self,
    ) -> PersistenceResult<
        Vec<(
            arkret_wire::AccountId,
            arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
        )>,
    >;
}

/// Bind a policy to the complete authenticated storage owner, including its
/// Station coordinate. A caller cannot write another Account's policy payload.
pub fn validate_invite_policy_account(
    account_id: &arkret_wire::AccountId,
    policy: &arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
) -> PersistenceResult<()> {
    if &policy.account_id != account_id {
        return Err(super::PersistenceError::SchemaViolation(
            "invite receive policy does not match its Account owner".to_owned(),
        ));
    }
    account_id
        .validate()
        .map_err(|error| super::PersistenceError::SchemaViolation(error.to_string()))
}
/// Service-local correlation retained by the MIMI consent facade.
///
/// This is deliberately not a consent cell or a protocol Event. It only binds
/// the opaque `consent_id` returned by `request_consent` to the authenticated
/// requester_id, target, scope, transport source, and optional expiry so a later
/// caller-authored Event can be checked without disclosing holder-private
/// state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MimiConsentCorrelationRecord {
    pub consent_id: String,
    /// Canonical JSON of the complete requester `ActorId`, exactly as signed.
    pub requester_actor_id: String,
    /// Canonical JSON of the complete holder `AccountId`, exactly as signed.
    pub holder_account_id: String,
    pub purpose: String,
    pub strand_id: Option<String>,
    pub source_id: Option<String>,
    pub source_class: MimiConsentSourceClass,
    pub created_at: arkret_canonical::Timestamp,
    pub expires_at: Option<arkret_canonical::Timestamp>,
}

/// Authentication entrance retained by a private MIMI correlation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MimiConsentSourceClass {
    Service,
    Session,
}

impl MimiConsentSourceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Session => "session",
        }
    }

    pub fn from_storage(value: &str) -> Option<Self> {
        match value {
            "service" => Some(Self::Service),
            "session" => Some(Self::Session),
            _ => None,
        }
    }
}

#[async_trait]
pub trait MimiConsentCorrelationStore: Send + Sync {
    async fn get(
        &self,
        consent_id: &str,
    ) -> PersistenceResult<Option<MimiConsentCorrelationRecord>>;
    async fn put(&self, record: &MimiConsentCorrelationRecord) -> PersistenceResult<()>;
    /// Freeze the exact decision and original submission before forwarding.
    async fn bind_decision(
        &self,
        consent_id: &str,
        decision: &str,
        submission: &arkret_wire::EventAdmissionSubmission,
        allow_new: bool,
    ) -> PersistenceResult<bool>;
}
#[doc(hidden)]
pub type ContactKey = (ActorId, ActorId);

/// Internal source evidence retained for durable delivery, never a self-operation response.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "operation_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContactCompletionEvidence {
    Request {
        #[serde(rename = "contact_operation")]
        operation: ServiceOperationId,
        request_acceptance_receipt: RequestAcceptanceReceipt,
    },
    Response {
        #[serde(rename = "contact_operation")]
        operation: ServiceOperationId,
        normal_response_acceptance_receipt: Box<NormalResponseAcceptanceReceipt>,
        lineage: ContactLineage,
        current_proof: ContactCurrentProof,
    },
    Reject {
        #[serde(rename = "contact_operation")]
        operation: ServiceOperationId,
        reject_acceptance_receipt: RejectAcceptanceReceipt,
    },
    ScopeUpdate {
        #[serde(rename = "contact_operation")]
        operation: ServiceOperationId,
        lineage: ContactLineage,
        current_proof: ContactCurrentProof,
    },
    Tombstone {
        #[serde(rename = "contact_operation")]
        operation: ServiceOperationId,
        lineage: ContactLineage,
        current_proof: ContactCurrentProof,
    },
}

impl ContactCompletionEvidence {
    pub fn response(
        &self,
    ) -> PersistenceResult<arkret_models_collaboration::contact_operations::ContactAcceptedProjection>
    {
        use arkret_models_collaboration::contact_operations::ContactAcceptedProjection as Answer;
        fn digest(value: &impl serde::Serialize) -> PersistenceResult<arkret_wire::Hash> {
            arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(value)
                    .map_err(crate::PersistenceError::database)?,
            )
            .map_err(|e| crate::PersistenceError::SchemaViolation(e.to_string()))
        }
        Ok(match self {
            Self::Request {
                request_acceptance_receipt,
                ..
            } => Answer::Request {
                acceptance_receipt_digest: digest(request_acceptance_receipt)?,
            },
            Self::Response {
                normal_response_acceptance_receipt,
                current_proof,
                ..
            } => Answer::Response {
                acceptance_receipt_digest: digest(normal_response_acceptance_receipt)?,
                head_event_id: current_proof.head_event_ref.clone(),
                revision: current_proof.revision,
            },
            Self::Reject {
                reject_acceptance_receipt,
                ..
            } => Answer::Reject {
                acceptance_receipt_digest: digest(reject_acceptance_receipt)?,
            },
            Self::ScopeUpdate { current_proof, .. } => Answer::ScopeUpdate {
                head_event_id: current_proof.head_event_ref.clone(),
                revision: current_proof.revision,
            },
            Self::Tombstone { current_proof, .. } => Answer::Tombstone {
                head_event_id: current_proof.head_event_ref.clone(),
                revision: current_proof.revision,
            },
        })
    }
}

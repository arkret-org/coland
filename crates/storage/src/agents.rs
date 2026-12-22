use super::{AgentPrincipalRecord, PersistenceResult, Value, async_trait};
/// Accepted provision and genesis sources for the authorized Agent.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentScopeAcceptedBinding {
    pub controller_account: arkret_wire::AccountId,
    pub initial_resolution: arkret_models_identity::ResolutionCommitment,
    pub binding_resolution: arkret_models_identity::ResolutionCommitment,
    pub provision_ref: arkret_wire::CommittedEventRef,
    pub pcr_genesis_ref: arkret_wire::CommittedEventRef,
    pub requested_scope_digest: arkret_wire::Hash,
    pub verified_at: arkret_canonical::Timestamp,
}

/// Trusted process-only output of the verifier-private custody port. It cannot
/// be deserialized from a request or serialized into a public response.
#[derive(Clone)]
pub struct VerifiedAgentScopeEvidence {
    agent_id: arkret_wire::DidCoreId,
    authorization: arkret_wire::Event,
    accepted_binding: AgentScopeAcceptedBinding,
    accepted_authorization_ref: arkret_wire::CommittedEventRef,
}

impl std::fmt::Debug for VerifiedAgentScopeEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedAgentScopeEvidence([REDACTED])")
    }
}
impl VerifiedAgentScopeEvidence {
    /// This is the current direct authorization source, verified together with
    /// the independently accepted birth facts by the owning Station. The
    /// receiving transaction re-reads the original and its current endpoint.
    pub fn from_direct_authorization(
        agent_id: arkret_wire::DidCoreId,
        authorization: arkret_wire::Event,
        accepted_binding: AgentScopeAcceptedBinding,
        accepted_authorization_ref: arkret_wire::CommittedEventRef,
    ) -> Self {
        Self {
            agent_id,
            authorization,
            accepted_binding,
            accepted_authorization_ref,
        }
    }

    pub fn agent_id(&self) -> &arkret_wire::DidCoreId {
        &self.agent_id
    }

    pub fn authorization_event(&self) -> &arkret_wire::Event {
        &self.authorization
    }

    pub fn accepted_authorization_ref(&self) -> &arkret_wire::CommittedEventRef {
        &self.accepted_authorization_ref
    }
    pub fn accepted_binding(&self) -> &AgentScopeAcceptedBinding {
        &self.accepted_binding
    }
}

/// agent participation policy persistence. Controller
/// selections (`ak.agent.participation.v1`) and the governance ceiling
/// projection are stored as JSON records. A selection record contains only
/// its agent/scope identity, CAS version and five independent selection bits;
/// governance policy is evaluated separately at action time.
#[async_trait]
pub trait AgentParticipationStore: Send + Sync {
    /// Atomically replace a controller selection when the stored version
    /// equals `expected_version`. Returns false without writing on mismatch.
    async fn compare_and_swap_selection(
        &self,
        record: Value,
        expected_version: u64,
    ) -> PersistenceResult<bool>;
    /// All selections for one agent.
    async fn list_selections(&self, agent_id: &str) -> PersistenceResult<Vec<Value>>;
    /// Ceiling rows whose scope_key is in `scope_keys`.
    async fn ceilings_for_scope_keys(&self, scope_keys: &[String])
    -> PersistenceResult<Vec<Value>>;
}
/// Exact active-runtime snapshot that a durable Agent inbox write is allowed
/// to target.  `updated_at` is part of the guard so a pause, re-key, or
/// endpoint replacement that races delivery cannot receive the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRuntimeSnapshotGuard {
    pub agent_id: String,
    pub verification_method: String,
    pub authorized_event_ref: String,
    pub updated_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EnqueueAgentRuntimeMessage {
    pub request_key: String,
    pub request_digest: String,
    pub snapshot: AgentRuntimeSnapshotGuard,
    /// The exact repair/runtime envelope delivered to the Agent.  Storage
    /// compares this value on replay; a request digest alone is insufficient.
    pub content: serde_json::Value,
    pub enqueued_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentRuntimeMessageRecord {
    pub message_id: uuid::Uuid,
    pub request_key: String,
    pub request_digest: String,
    pub agent_id: String,
    pub verification_method: String,
    pub authorized_event_ref: String,
    pub content: serde_json::Value,
    pub enqueued_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AgentRuntimeEnqueueOutcome {
    Stored(AgentRuntimeMessageRecord),
    Duplicate(AgentRuntimeMessageRecord),
    RequestConflict,
    SnapshotConflict,
}
/// Process-only authenticated AA observations, never a caller wire proof or TTL.
#[derive(Clone)]
pub struct ManagementReviewCurrent {
    pub station_id: arkret_wire::DidCoreId,
    pub observations: Vec<crate::AccountStatusCurrentObservation>,
    pub applet_candidate: Option<Box<crate::AppletAuthoringCandidate>>,
    pub applet_event: Option<Box<AppletEventReviewCurrent>>,
}

/// Receiver-derived Service resolver material and Realm lock plan, never permission.
#[derive(Clone)]
pub struct AppletEventReviewCurrent {
    pub realm_id: arkret_wire::RealmId,
    pub service_did_document: arkret_identity::W3cDidDocument,
}

impl std::fmt::Debug for ManagementReviewCurrent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagementReviewCurrent([REDACTED])")
    }
}

#[async_trait]
pub trait AgentStore: Send + Sync {
    /// Resolve participants for the submitted candidate before current-account checks.
    async fn management_approval_accounts(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
    ) -> PersistenceResult<Vec<arkret_wire::AccountId>>;
    /// Match the authenticated actor and exact votes against a committed candidate.
    async fn accepted_management_votes(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool>;
    async fn put(&self, record: AgentPrincipalRecord) -> PersistenceResult<()>;
    /// Bind the accepted Agent projection and its first provision
    /// outcome in the same transaction, before either becomes observable.
    async fn put_agent_provision(
        &self,
        record: AgentPrincipalRecord,
        primary: &crate::IdempotencyRecord,
    ) -> PersistenceResult<crate::IdempotencyRecord>;
    async fn put_accepted_projection(&self, record: AgentPrincipalRecord) -> PersistenceResult<()>;
    /// Complete controller identity from the original accepted provision.
    /// This public-source read does not grant current private-write permission.
    async fn controller_account(
        &self,
        agent_id: &str,
    ) -> PersistenceResult<Option<arkret_wire::AccountId>>;
    async fn get(&self, agent_id: &str) -> PersistenceResult<Option<AgentPrincipalRecord>>;
    async fn page_for_controller(
        &self,
        controller_principal_id: &str,
        created_through: arkret_canonical::Timestamp,
        after: Option<(arkret_canonical::Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>>;
    async fn list_for_controller(
        &self,
        controller_principal_id: &str,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>>;
    async fn set_state(
        &self,
        agent_id: &str,
        state: arkret_models_collaboration::agent_operations::AgentLifecycleState,
        changed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool>;
    /// Check exact replay first, then atomically validate the unique current
    /// active runtime snapshot and append one inbox message.
    async fn enqueue_runtime_message_if_current(
        &self,
        command: &EnqueueAgentRuntimeMessage,
    ) -> PersistenceResult<AgentRuntimeEnqueueOutcome>;
}

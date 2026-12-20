use super::*;

#[async_trait]
pub trait FoundingPort: Send + Sync {
    /// Read an exact durable outcome before resolving live producer or approval
    /// history again. Reuse of either unit identity with other bytes conflicts.
    async fn ordinary_realm_bootstrap_replay(
        &self,
        submission: &arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: &[u8],
    ) -> PersistenceResult<Option<Vec<arkret_wire::StreamCommit>>>;

    /// Install the entire registered ordinary Realm bootstrap in one DB
    /// transaction, including genesis authority, every Event/Commit and all
    /// current projections. Failed units leave no queued or committed Event.
    async fn admit_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        queued_at: Timestamp,
    ) -> PersistenceResult<OrdinaryRealmBootstrapCommitOutcome>;

    /// Self bootstrap admission rechecks every exact producer binding in the
    /// same transaction as the Realm authority, Events and Commits.
    async fn admit_self_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        producer_guards: &[SelfProducerCommitGuard],
        queued_at: Timestamp,
    ) -> PersistenceResult<OrdinaryRealmBootstrapCommitOutcome>;

    /// Admit the caller-authored Direct Conversation founding unit in one
    /// transaction (contact-and-direct-conversation.md sections 5.5 and 6.1):
    /// an exact retry of the same idempotency key and unit returns the stored
    /// Commits first; otherwise the pair's unique slot is claimed, the
    /// founding authority is read from this Station's current state, and the
    /// four Events, their consecutive Commits and current results are written.
    /// Every refusal writes nothing.
    async fn admit_self_direct_conversation_founding_unit(
        &self,
        unit: &DirectConversationFoundingCommitUnit,
        producer_guards: &[SelfProducerCommitGuard; 4],
        queued_at: Timestamp,
    ) -> PersistenceResult<DirectConversationFoundingCommitOutcome>;

    /// Look up or freeze the outbound canonical forward. Never refresh a proof on retry.
    async fn direct_forward_intent(
        &self,
        intent: &DirectForwardKey,
        candidate: Option<&[u8]>,
    ) -> PersistenceResult<Option<Vec<u8>>>;

    async fn direct_forward_replay(
        &self,
        origin: &DirectForwardKey,
    ) -> PersistenceResult<Option<[arkret_wire::StreamCommit; 4]>>;

    async fn admit_forwarded_direct_founding(
        &self,
        unit: &DirectConversationFoundingCommitUnit,
        admission: &DirectForwardAdmission,
        queued_at: Timestamp,
    ) -> PersistenceResult<DirectConversationFoundingCommitOutcome>;

    /// Materialize a verified, source-committed founding unit atomically on
    /// the peer Station, without another admission or Commit signature.
    async fn materialize_peer_direct_conversation_founding_unit(
        &self,
        unit: &DirectConversationFoundingCommitUnit,
        evidence: &arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
        local_station: &arkret_wire::DidCoreId,
        received_at: Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::AggregateAcceptanceStatus>;

    /// Evaluate the Direct Conversation admission table
    /// (contact-and-direct-conversation.md section 8.4) for `event` at one
    /// read-only cut of its Realm. The accepting transaction evaluates the
    /// same table again at its own cut; this read lets a caller refuse an
    /// Event it has no admission unit for, and skip reducer preflight for a
    /// Direct Conversation Realm, whose table precedes every other authority.
    async fn direct_conversation_admission(
        &self,
        event: &Event,
    ) -> PersistenceResult<DirectConversationAdmissionCut>;

    /// Find the first exact-pair Add's pending remote claim, if its durable
    /// consume receipt has not yet been observed on the governing Station.
    async fn direct_conversation_pending_peer_claim_query(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<DirectConversationPendingPeerClaimQuery>>;

    /// Install the complete PCR genesis, founding device current, and exact
    /// idempotency receipt in one durable transaction.
    async fn admit_pcr_genesis_unit(
        &self,
        unit: &PcrGenesisCommitUnit,
        queued_at: Timestamp,
    ) -> PersistenceResult<PcrGenesisCommitOutcome>;

    /// Admit one `accepted_device` `ak.device.authorize` relayed by the
    /// Account Authority (device-lifecycle.md §5.4, §5.5.2). At the locked PCR
    /// cut the approving device must be active in the current generation, the
    /// payload must name that generation, the target device must have no
    /// authorization history, and the target possession signature and the
    /// approver's producer proof must verify. The Event, Commit, typed device
    /// authorization and device mirror are written in one transaction; any
    /// refusal writes nothing.
    async fn admit_accepted_device_authorization(
        &self,
        transaction: &AuthorityCommitTransaction,
        queued_at: Timestamp,
    ) -> PersistenceResult<AcceptedDeviceAuthorizationOutcome>;

    /// Read the first durable PCR genesis receipt before freshness checks on an
    /// exact retry. Reusing either the Realm or idempotency key with different
    /// request bytes is a conflict, never a duplicate acceptance.
    async fn pcr_genesis_replay(
        &self,
        submission: &arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput,
        exact_request_body: &[u8],
    ) -> PersistenceResult<
        Option<arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody>,
    >;
}

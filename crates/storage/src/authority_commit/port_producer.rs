use super::*;

#[async_trait]
pub trait ProducerPort: Send + Sync {
    /// Local H owner lookup for an already accepted immutable Org source.
    async fn require_accepted_organization_hosting_account(
        &self,
        _account: &arkret_wire::AccountId,
        _hosting: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::RealmId>;

    /// Existing H-local current Device preparation, before real peer evidence.
    async fn prepare_organization_hosting_device(
        &self,
        _original: &arkret_wire::EventAdmissionSubmission,
        _hosting: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<crate::PreparedAccountDeviceForwardSource>>;

    /// Assemble the complete registered Agent sibling from immutable accepted
    /// producer records and one current Origin cut. This is an internal port,
    /// not a new disclosure surface. ASRE alone is never a successful result.
    /// Original accepted producer material is staged before the admission unit.
    /// Only the exact signed candidate can consume it in the Commit transaction.
    async fn stage_agent_control_source(
        &self,
        _full: &arkret_wire::CommittedEventFullView,
        _dependency: &arkret_models_identity::AgentSignerDependency,
        _history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> PersistenceResult<()>;

    async fn prepare_agent_origin_state(
        &self,
        event: &Event,
        at: Timestamp,
    ) -> PersistenceResult<arkret_models_identity::AgentAuthorityState>;

    async fn agent_origin_controller_gate_request(
        &self,
        event: &Event,
        evidence: &arkret_models_identity::AgentAuthorityState,
    ) -> PersistenceResult<arkret_wire::RequestId>;

    /// Under the original PCR/controller locks, reassemble and compare the
    /// complete typed source, check current key/lifecycle/gate, and persist the
    /// full carrier/ref before queueing the forwarding Event. A stale cut must
    /// refuse; it must not refresh or rewrite the supplied historical records.
    async fn retain_agent_forward_evidence_at_same_cut(
        &self,
        event: &Event,
        evidence: &arkret_models_identity::AgentProducerEvidence,
        at: Timestamp,
    ) -> PersistenceResult<()>;

    /// Exact retained source; never read current authority to fill a missing historical row.
    async fn account_device_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    >;

    /// Read an immutable source-only candidate. Admission repeats this at the locked cut.
    async fn prepare_realm_device_signer_fact(
        &self,
        _event: &arkret_wire::Event,
        _at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact>;

    async fn prepare_account_device_signer_fact(
        &self,
        event: &Event,
        admitted_at: Timestamp,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    >;

    async fn producer_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    >;

    async fn realm_actor_control_replay(
        &self,
        event: &Event,
        carrier: &AppletControlCarrier,
        request_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<Option<StreamCommit>>;

    async fn read_realm_actor_material(
        &self,
        request: &arkret_models_applet::RealmActorMaterialRequestBody,
        caller: &RealmActorMaterialCaller,
        governor: &arkret_wire::DidCoreId,
        sign: RealmActorMaterialSigner<'_>,
    ) -> PersistenceResult<arkret_models_applet::RealmActorMaterialResponseBody>;

    async fn resolve_applet_ghost(
        &self,
        query: &arkret_models_applet::AppletGhostLookupQuery,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        method: &arkret_wire::DidUrl,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_applet::AppletGhostLookupResponseBody>;

    async fn read_realm_ghost_material(
        &self,
        request: &arkret_models_applet::RealmGhostMaterialRequestBody,
        account: &arkret_wire::AccountId,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
        sign: RealmGhostMaterialSigner<'_>,
    ) -> PersistenceResult<arkret_models_applet::RealmGhostMaterialResponseBody>;

    async fn prepare_applet_authoring_completion(
        &self,
        completion: &crate::AppletAuthoringCompletion,
        governor: &arkret_wire::DidCoreId,
        delivery_key_digest: &arkret_wire::Hash,
        sign: RealmActorMaterialSigner<'_>,
    ) -> PersistenceResult<crate::AppletAuthoringCompletion>;

    async fn applet_registration_for_event(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<arkret_models_applet::AppletRegistrationPayload>;

    async fn applet_registration(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_applet::AppletRegistrationPayload>;

    async fn realm_actor_control_carrier(
        &self,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<AppletControlCarrier>;

    async fn recheck_realm_actor_control(
        &self,
        expected: &AppletControlCarrier,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        signature_expires_at: Timestamp,
    ) -> PersistenceResult<()>;

    async fn prepare_realm_actor_control_signer_fact(
        &self,
        event: &Event,
        at: Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>;

    /// Validate every authenticated delivery item at one read-only source cut.
    /// Accepted originals use their retained signer; fresh items use current
    /// producer authority. Actual UOWs independently recheck all mutable gates.
    async fn preflight_applet_transaction(
        &self,
        events: &[Event],
        replay: &crate::AppletTransactionReplayRecord,
        guard: &crate::AppletEventProducerGuard,
    ) -> PersistenceResult<()>;

    async fn prepare_service_signer_fact(
        &self,
        event: &Event,
        guard: &crate::AppletEventProducerGuard,
        at: Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>;

    /// Return only the producer key frozen at this exact accepted Event.
    /// Current key state must never substitute for a missing admission record.
    async fn historical_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
    ) -> PersistenceResult<Option<arkret_models_identity::SignerKeyResolution>>;

    /// Return a key-only immutable original self-admission fact to its actual Human producer.
    /// Missing provenance never authorizes a PCR history read or current-key fallback.
    async fn historical_self_pcr_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
        recipient: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<arkret_models_identity::SignerKeyResolution>>;
}

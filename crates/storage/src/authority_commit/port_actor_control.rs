use super::*;

#[async_trait]
pub trait ActorControlPort: Send + Sync {
    /// One ordinary managed PCR successor, relayed by its exact Service.
    /// Rechecks accepted provenance, resolution, generation, scope installs,
    /// possession and producer proof under the PCR and installation locks.
    /// Accepted joined membership originals for the Applet's current Service,
    /// observed together with manager bindings at one durable Realm cut.
    async fn applet_managed_membership_events(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>>;

    async fn applet_realm_actor_creations(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>>;

    async fn realm_actor_creation_replay(
        &self,
        event: &arkret_wire::Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>>;

    async fn admit_realm_actor_creation(
        &self,
        transaction: &AuthorityCommitTransaction,
        producer: &crate::AppletEventProducerGuard,
        prepared: Option<&crate::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    async fn realm_actor_recovery_replay(
        &self,
        event: &arkret_wire::Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>>;

    async fn admit_realm_actor_recovery(
        &self,
        transaction: &AuthorityCommitTransaction,
        producer: &crate::AppletEventProducerGuard,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    async fn admit_realm_actor_owner_control(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &AppletControlCarrier,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        manager: Option<&crate::AppletEventProducerGuard>,
        prepared: Option<&crate::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    async fn sweep_realm_actor_device_revocations(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<usize>;

    async fn finish_realm_actor_device_revocation(
        &self,
        actor: &arkret_wire::ActorId,
        authority: &CurrentRealmAuthority,
        terminal: &arkret_models_applet::RealmActorRequestStatus,
    ) -> PersistenceResult<()>;

    async fn admit_realm_actor_profile(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &AppletControlCarrier,
        prepared: Option<&crate::EventApprovalCommit>,
        request_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    async fn admit_applet_managed_device_authorization(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &AppletControlCarrier,
        request_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<AcceptedDeviceAuthorizationOutcome>;

    /// Resolve an agreed owner Direct binding independently of group mode.
    async fn agent_owner_direct_scope(
        &self,
        _realm: &arkret_wire::RealmId,
        _agent: &arkret_wire::AccountId,
        _controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<bool>;

    /// Read one accepted Agent typed current row at its durable revision.
    /// Only the closed AgentKey, AgentStatus and AgentInteraction selectors are admitted.
    async fn current_agent_result(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_wire::CurrentSelector,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>>;
}

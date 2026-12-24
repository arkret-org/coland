use super::*;

#[async_trait]
pub trait ActorControlPort: Send + Sync {
    /// One ordinary managed PCR successor, relayed by its exact Service.
    /// Rechecks accepted provenance, resolution, generation, scope installs,
    /// possession and producer proof under the PCR and installation locks.
    /// Accepted joined membership originals for the Applet's current Service,
    /// observed together with manager bindings at one durable Realm cut.
    async fn applet_revoke_inventory(
        &self,
        selector: &crate::AppletWidgetInstallSelector,
        service: &arkret_wire::DidCoreId,
        mode: arkret_wire::AppletRevokeMode,
    ) -> PersistenceResult<crate::AppletRevokeInventory>;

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
        successor: Option<&arkret_identity::W3cDidDocument>,
        prepared: Option<&crate::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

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

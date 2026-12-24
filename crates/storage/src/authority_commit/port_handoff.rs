use super::*;

#[async_trait]
pub trait HandoffPort: Send + Sync {
    /// Exact accepted finite Org original. Transport/source authentication is
    /// independently completed before entering this private store port.
    async fn organization_pcr_governance_change_original(
        &self,
        _request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
        _source: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>>;

    async fn admit_organization_pcr_governance_change(
        &self,
        _write: &OrganizationPcrGovernanceChangeAdmissionWrite,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    /// Native PCR planned change: original device/root verification and freeze
    /// preparation belong to one authority transaction, without ordinary facts.
    async fn admit_pcr_governance_change(
        &self,
        _transaction: &AuthorityCommitTransaction,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome>;

    async fn install_handoff_with_private_state(
        &self,
        handoff: &RealmAuthorityHandoff,
        final_stream_heads: &[CommitStreamHead],
        snapshot: &arkret_wire::SnapshotManifest,
        management: &arkret_models_kernel::authority_commit::PrivateHandoffManifest,
    ) -> PersistenceResult<()>;

    async fn install_handoff(
        &self,
        handoff: &RealmAuthorityHandoff,
        final_stream_heads: &[CommitStreamHead],
        snapshot: &RealmStateSnapshot,
    ) -> PersistenceResult<()>;

    /// Full originals at the outgoing frozen cut, including private streams.
    /// This is an internal migration verification read, never a member scan.
    async fn handoff_originals(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>>;

    /// Returns the consecutive, durable handoff chain used to verify the
    /// current Station from the Realm's genesis authority.
    async fn authority_handoffs(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<RealmAuthorityHandoff>>;
}

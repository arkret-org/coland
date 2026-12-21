use super::*;

#[async_trait]
pub trait MlsPort: Send + Sync {
    async fn accept_join_escrow(
        &self,
        submission: &arkret_wire::EventAdmissionSubmission,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        local: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::StreamCommit>;
    /// Bind the member's accepted target to immutable Genesis provenance at
    /// one current/target authorized cut, without disclosing a prejoin Event.
    async fn mls_member_roster_selector(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<MlsMemberRosterSelectorRead>;

    /// Compute authoritative MLS leaf indices requiring removal at the exact
    /// winning tree baseline for an authorized caller endpoint (0332).
    async fn read_mls_removal_targets(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<MlsRemovalTargetsRead>;

    async fn mls_roster_authority_preflight(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<MlsRosterAuthorityPreflight>;

    /// Recheck current and target-cut disclosure, history, membership and
    /// peer replication right in one read transaction, then return only a
    /// complete, internally consistent historical roster.
    async fn mls_roster_authority_read(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<MlsRosterAuthorityRead>;

    /// Rebuild the original sources from this Station's authenticated public
    /// transitions. Caller authorization is repeated by the enclosing read.
    async fn mls_roster_projection(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        records: &[arkret_models_kernel::mls_roster_authority::MlsRosterRecord],
    ) -> PersistenceResult<Option<MlsRosterProjection>>;

    /// Read the exact issuer-held allocation relation for an independently
    /// authenticated signed claim. It never grants caller visibility itself.
    async fn mls_roster_retained_allocation(
        &self,
        claim: &arkret_wire::KeyPackageClaimAttestation,
    ) -> PersistenceResult<Option<MlsRosterAllocationOrigin>>;

    async fn mls_roster_frozen_manifest(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issue: Option<&arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityManifest>,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityManifest>,
    >;

    /// Evaluate current and target-cut membership, history and policy in one
    /// repeatable-read transaction. `source_peer` additionally requires the
    /// peer's replication right at that cut. Caller-bearing requests must
    /// never be authorized from independent point reads.
    async fn mls_member_group_state_material_read(
        &self,
        request: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<MlsMemberGroupStateMaterialRead>;

    /// Recover the original per-key lack-of-quorum decision, even if another
    /// key has since won. A mismatched complete original is a conflict.
    async fn mls_approval_shortfall(
        &self,
        event: &Event,
        attempt: &crate::MlsApprovalAttempt,
    ) -> PersistenceResult<Option<arkret_wire::problem_details::Problem>>;

    /// Freeze an ordinary MLS Event-level refusal under the same authority
    /// lock as acceptance. Existing acceptance always wins; request failures
    /// must never call this method.
    async fn finalize_mls_rejection(
        &self,
        event: &Event,
        authority: &CurrentRealmAuthority,
        reason_code: &str,
        native: Option<ManagedMlsRefusalSource<'_>>,
        retry_record: Option<&crate::IdempotencyRecord>,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;
}

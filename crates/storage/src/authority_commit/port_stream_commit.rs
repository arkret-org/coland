use super::*;

#[async_trait]
pub trait StreamCommitPort: Send + Sync {
    /// Test fixture: atomically queue a producer Event and install its
    /// authority Commit with no domain admission. Production admits every
    /// Event through its registered unit, never through this kind-agnostic
    /// path; the Account Authority private route accepts only the
    /// `accepted_device` unit.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    async fn admit_event_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
        queued_at: Timestamp,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome>;

    /// Test fixture: [`Self::admit_event_transaction`] that also rechecks the
    /// producer's current authorization in the same database transaction.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    async fn admit_self_event_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
        guard: &SelfProducerCommitGuard,
        queued_at: Timestamp,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome>;

    /// Atomically checks current authority, appends the per-stream commit,
    /// changes the Event from queued to committed, and enqueues every Welcome.
    async fn commit_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome>;

    async fn stream_head(
        &self,
        stream_ref: &StreamRef,
    ) -> PersistenceResult<Option<CommitStreamHead>>;

    async fn stream_head_with_committed_at(
        &self,
        stream_ref: &StreamRef,
    ) -> PersistenceResult<Option<(CommitStreamHead, Timestamp)>>;

    /// Resolve the unique successful StreamCommit for one Event id.
    ///
    /// A missing row returns `None`; storage uniqueness guarantees that this
    /// method never chooses between two successful commits for the same Event.
    async fn committed_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<CommittedEventRecord>>;

    async fn due_join_timeouts(
        &self,
        local: &arkret_wire::DidCoreId,
        after: &str,
    ) -> PersistenceResult<
        Vec<(
            arkret_wire::ActorId,
            arkret_wire::RealmId,
            arkret_wire::MlsJoinTimeoutCompensation,
        )>,
    >;

    async fn resolve_join_finality(
        &self,
        request: &arkret_wire::MlsJoinFinalityRequestBody,
        local: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        sign: &(dyn for<'bytes> Fn(&'bytes [u8]) -> PersistenceResult<String> + Sync),
    ) -> PersistenceResult<arkret_wire::MlsJoinFinalityResponseBody>;

    async fn compensation_activation(
        &self,
        realm: &arkret_wire::RealmId,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<MembershipCompensationActivation>>;

    async fn accepted_compensation(
        &self,
        unit: &arkret_models_kernel::authority_commit::MembershipCompensationUnitSubmission,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>>;

    async fn commit_compensation(
        &self,
        unit: &arkret_models_kernel::authority_commit::MembershipCompensationUnitSubmission,
        source: &MembershipCompensationExecutorSource,
        local: &arkret_wire::DidCoreId,
        signer: MembershipCompensationSigner<'_>,
        operation: &arkret_wire::LocalOperationId,
    ) -> PersistenceResult<
        arkret_models_kernel::authority_commit::MembershipCompensationAcceptanceOutcome,
    >;

    async fn committed_event_by_commit_id(
        &self,
        commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<CommittedEventRecord>>;

    async fn mimi_mapping_receipt(
        &self,
        id: &arkret_wire::EventId,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt>,
    >;

    async fn current_mimi_room_binding(
        &self,
        room_uri: &arkret_wire::MimiRoomUri,
    ) -> PersistenceResult<Option<MimiRoomBindingCurrentRecord>>;
}

use super::*;

#[async_trait]
pub trait ForwardPort: Send + Sync {
    async fn queue_event(&self, event: &Event, queued_at: Timestamp) -> PersistenceResult<()>;

    /// Native same-cut root custody and original retention before Service signing.
    async fn prepare_content_backup_source(
        &self,
        event: &Event,
        issuer: &arkret_wire::DidCoreId,
        destination: &arkret_wire::DidCoreId,
        verification_method: &arkret_wire::DidUrl,
        public_evidence: Option<&ContentBackupSourcePublicEvidence>,
    ) -> PersistenceResult<arkret_models_crypto::ContentBackupSourceDraft>;

    /// Freeze the complete original Event or MLS submission without admitting it.
    async fn retain_forwarded_submission(
        &self,
        event: &Event,
        submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        at: Timestamp,
    ) -> PersistenceResult<()>;

    /// Freeze one complete peer body; concurrent or uncertain retries keep the original.
    async fn freeze_forwarded_peer_request(
        &self,
        event: &Event,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        agent_session: Option<&arkret_models_identity::SessionGrantMetadata>,
        at: Timestamp,
    ) -> PersistenceResult<
        Box<arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody>,
    >;

    /// CAS-retain a verified governing outcome against the queued original.
    /// It is not chain continuity, disclosure, or an installed StreamCommit.
    async fn retain_forwarded_outcome(
        &self,
        event: &Event,
        outcome: &arkret_wire::AuthoritySubmitResponseBody,
        at: Timestamp,
    ) -> PersistenceResult<()>;

    async fn record_forward_attempt(
        &self,
        event_id: &arkret_wire::EventId,
        status: ForwardAttemptStatus,
        reason_code: Option<&str>,
        attempted_at: Timestamp,
    ) -> PersistenceResult<()>;

    async fn queued_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<QueuedEventRecord>>;

    async fn forwarded_mls_approval_shortfall(
        &self,
        event: &Event,
        key: &arkret_wire::UuidV7,
    ) -> PersistenceResult<Option<ForwardMlsApprovalShortfall>>;

    /// Rotate the active origin journal only from a privately verified governing
    /// refusal. Preserve its old key for exact replay.
    async fn advance_forwarded_mls_supplement(
        &self,
        predecessor: &arkret_wire::UuidV7,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        at: Timestamp,
    ) -> PersistenceResult<()>;

    async fn retain_forwarded_mls_approval_shortfall(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        problem: &arkret_wire::problem_details::Problem,
    ) -> PersistenceResult<()>;
}

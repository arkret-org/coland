use super::*;

impl AuthorityCommitApplication {
    pub async fn queue_event(&self, event: &Event, queued_at: Timestamp) -> ServiceResult<()> {
        event.validate_for_submit_structural().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        self.store().queue_event(event, queued_at).await?;
        Ok(())
    }

    pub async fn prepare_content_backup_source(
        &self,
        event: &Event,
        issuer: &DidCoreId,
        destination: &DidCoreId,
        verification_method: &DidUrl,
        public_evidence: Option<&coland_storage::ContentBackupSourcePublicEvidence>,
    ) -> ServiceResult<arkret_models_crypto::ContentBackupSourceDraft> {
        Ok(self
            .store()
            .prepare_content_backup_source(
                event,
                issuer,
                destination,
                verification_method,
                public_evidence,
            )
            .await?)
    }

    pub async fn retain_forwarded_submission(
        &self,
        event: &Event,
        submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .retain_forwarded_submission(event, submission, at)
            .await?;
        Ok(())
    }

    pub async fn forwarded_mls_approval_shortfall(
        &self,
        event: &Event,
        key: &arkret_wire::UuidV7,
    ) -> ServiceResult<Option<coland_storage::ForwardMlsApprovalShortfall>> {
        Ok(self
            .store()
            .forwarded_mls_approval_shortfall(event, key)
            .await?)
    }

    pub async fn advance_forwarded_mls_supplement(
        &self,
        predecessor: &arkret_wire::UuidV7,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .advance_forwarded_mls_supplement(predecessor, request, at)
            .await?)
    }

    pub async fn retain_forwarded_mls_approval_shortfall(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        problem: &arkret_wire::problem_details::Problem,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .retain_forwarded_mls_approval_shortfall(request, problem)
            .await?)
    }

    pub async fn retain_forwarded_outcome(
        &self,
        event: &Event,
        outcome: &arkret_wire::AuthoritySubmitResponseBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .retain_forwarded_outcome(event, outcome, at)
            .await?;
        Ok(())
    }

    pub async fn freeze_forwarded_peer_request(
        &self,
        event: &Event,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        agent_session: Option<&arkret_models_identity::SessionGrantMetadata>,
        at: Timestamp,
    ) -> ServiceResult<
        Box<arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody>,
    > {
        Ok(self
            .store()
            .freeze_forwarded_peer_request(event, request, agent_session, at)
            .await?)
    }

    pub async fn record_forward_attempt(
        &self,
        event_id: &arkret_wire::EventId,
        status: ForwardAttemptStatus,
        reason_code: Option<&str>,
        attempted_at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .record_forward_attempt(event_id, status, reason_code, attempted_at)
            .await?;
        Ok(())
    }

    pub async fn queued_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> ServiceResult<Option<QueuedEventRecord>> {
        Ok(self.store().queued_event(event_id).await?)
    }
}

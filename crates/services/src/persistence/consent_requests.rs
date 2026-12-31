use super::*;

pub struct ConsentRequests<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl ConsentRequests<'_> {
    pub async fn bind_mimi_consent_decision(
        &self,
        id: &str,
        decision: &str,
        submission: &arkret_wire::EventAdmissionSubmission,
        allow_new: bool,
    ) -> PersistenceResult<bool> {
        self.persistence
            .mimi_consent_correlations()
            .bind_decision(id, decision, submission, allow_new)
            .await
    }

    pub async fn drain_native_consent_effects(
        &self,
        holder: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<coland_storage::AccountDataRecord>> {
        self.persistence
            .consent_current()
            .drain_native_effects(holder, issuer)
            .await
    }

    pub async fn pending_consent_effect_holders(
        &self,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<arkret_wire::AccountId>> {
        self.persistence
            .consent_current()
            .pending_effect_holders(issuer)
            .await
    }

    pub async fn prepare_consent_effect_publication(
        &self,
        holder: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        nonce: String,
    ) -> PersistenceResult<Option<coland_storage::PrivateEffectsPublication>> {
        self.persistence
            .consent_current()
            .prepare_effect_publication(holder, issuer, nonce)
            .await
    }

    pub async fn acknowledge_consent_effect_publication(
        &self,
        holder: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        sequence: u64,
    ) -> PersistenceResult<()> {
        self.persistence
            .consent_current()
            .acknowledge_effect_publication(holder, issuer, sequence)
            .await
    }

    pub async fn project_consent_effect_publication(
        &self,
        request: &arkret_models_collaboration::consent_private::ConsentPrivateEffectsPublishRequestBody,
        source: &arkret_wire::DidCoreId,
        receiver: &arkret_wire::DidCoreId,
        authority: &coland_storage::CurrentRealmAuthority,
        known_head: &arkret_wire::CommitStreamHead,
    ) -> PersistenceResult<coland_storage::PrivateEffectsProjection> {
        self.project_verified_consent_effects(
            request, source, receiver, authority, known_head, None,
        )
        .await
    }

    /// Only an independently authenticated, nonce-bound proxy read has a local request start.
    pub async fn project_verified_consent_effects(
        &self,
        request: &arkret_models_collaboration::consent_private::ConsentPrivateEffectsPublishRequestBody,
        source: &arkret_wire::DidCoreId,
        receiver: &arkret_wire::DidCoreId,
        authority: &coland_storage::CurrentRealmAuthority,
        known_head: &arkret_wire::CommitStreamHead,
        read_started: Option<std::time::Instant>,
    ) -> PersistenceResult<coland_storage::PrivateEffectsProjection> {
        self.persistence
            .consent_current()
            .project_effect_publication(
                request,
                source,
                receiver,
                authority,
                known_head,
                read_started,
            )
            .await
    }

    pub async fn observe_consent_private_cut(
        &self,
        request: &arkret_models_collaboration::consent_private::ConsentPrivateProxyRequestBody,
        outcome: &arkret_models_collaboration::consent_private::ConsentPrivateProxyResponseBody,
    ) -> PersistenceResult<()> {
        self.persistence
            .consent_current()
            .observe_private_cut(request, outcome)
            .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "The consent transaction needs the signed context, quota, invite delivery and retry records together."
    )]
    pub async fn consent_native_command(
        &self,
        holder: &arkret_wire::AccountId,
        context: &arkret_models_collaboration::consent_private::ConsentPrivateContext,
        command: &arkret_models_collaboration::consent_private::ConsentPrivateCommand,
        acceptor: &arkret_wire::DidCoreId,
        quota: &arkret_wire::NewSourceQuotaConstraints,
        prepared: Option<&coland_storage::PreparedPrivateInviteDelivery>,
        retry: Option<(
            &coland_storage::IdempotencyRecord,
            &coland_storage::IdempotencyRecord,
        )>,
    ) -> PersistenceResult<
        arkret_models_collaboration::consent_private::ConsentPrivateCommandResponseBody,
    > {
        self.persistence
            .consent_current()
            .native_command_with_retry(holder, context, command, acceptor, quota, prepared, retry)
            .await
    }

    pub async fn consent_private_command_prepared(
        &self,
        request: &arkret_models_collaboration::consent_private::ConsentPrivateProxyRequestBody,
        source: &arkret_wire::DidCoreId,
        acceptor: &arkret_wire::DidCoreId,
        quota: &arkret_wire::NewSourceQuotaConstraints,
        prepared: Option<&coland_storage::PreparedPrivateInviteDelivery>,
    ) -> PersistenceResult<
        arkret_models_collaboration::consent_private::ConsentPrivateProxyResponseBody,
    > {
        self.persistence
            .consent_current()
            .private_command_prepared(request, source, acceptor, quota, prepared)
            .await
    }

    pub async fn admit_consent(
        &self,
        write: coland_storage::ConsentAdmissionWrite<'_>,
    ) -> PersistenceResult<coland_storage::ConsentAdmissionOutcome> {
        self.persistence.consent_current().admit(write).await
    }

    pub async fn consent_current(
        &self,
        holder: &arkret_wire::AccountId,
    ) -> PersistenceResult<Vec<coland_storage::ConsentCurrentRecord>> {
        self.persistence.consent_current().list(holder).await
    }

    pub async fn consent_current_cut(
        &self,
        holder: &arkret_wire::AccountId,
        peer: &arkret_models_kernel::events_payloads::consent::ConsentPeer,
        device: Option<&arkret_wire::DeviceId>,
    ) -> PersistenceResult<coland_storage::ConsentCurrentCut> {
        self.persistence
            .consent_current()
            .read_cut(holder, peer, device)
            .await
    }

    pub async fn record_contact_failure(
        &self,
        binding: &coland_storage::ContactCompletionBinding,
        peer: &arkret_wire::ActorId,
        expected: arkret_canonical::Timestamp,
        reason: arkret_models_collaboration::contact_operations::ContactOperationRejectReason,
    ) -> crate::ServiceResult<()> {
        Ok(self
            .persistence
            .contacts()
            .record_contact_failure(binding, peer, expected, reason)
            .await?)
    }

    pub async fn contact_completion_for_request(
        &self,
        actor: &arkret_wire::ActorId,
        key: &str,
        request_hash: &str,
    ) -> crate::ServiceResult<Option<coland_storage::ContactCompletionState>> {
        Ok(self
            .persistence
            .contacts()
            .completion_for_request(actor, key, request_hash)
            .await?)
    }

    pub async fn committed_contact_completion_intents(
        &self,
        limit: u16,
        after: Option<&arkret_wire::Hash>,
    ) -> crate::ServiceResult<Vec<coland_storage::CommittedContactCompletionIntent>> {
        Ok(self
            .persistence
            .contacts()
            .committed_completion_intents(limit, after)
            .await?)
    }

    pub async fn finalize_contact_completion_intent(
        &self,
        ready: &coland_storage::CommittedContactCompletionIntent,
        result: &coland_storage::ContactCompletionResult,
        delivery: Option<&coland_storage::FederationOutboxRecord>,
        counterpart_proof: Option<
            &arkret_models_collaboration::contact_operations::ContactCurrentProof,
        >,
    ) -> crate::ServiceResult<bool> {
        Ok(self
            .persistence
            .contacts()
            .finalize_completion_intent(ready, result, delivery, counterpart_proof)
            .await?)
    }
}

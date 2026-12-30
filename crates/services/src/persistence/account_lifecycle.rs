use super::*;

pub struct AccountLifecycle<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl AccountLifecycle<'_> {
    pub async fn append_account_status_record(
        &self,
        record: &arkret_models_kernel::account_status::AccountStatusRecord,
        receipt: &arkret_models_kernel::account_status::AccountStatusReceipt,
        sign_admission: Option<coland_storage::AdmissionErasureSigner<'_>>,
    ) -> crate::ServiceResult<coland_storage::AccountStatusReplicaAppend> {
        Ok(self
            .persistence
            .account_status_replicas()
            .append_with_clearance(record, receipt, sign_admission)
            .await?)
    }

    pub async fn peer_status_page(
        &self,
        request: &arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody,
        caller: &str,
        authority_refreshed: bool,
    ) -> crate::ServiceResult<coland_storage::PeerAccountStatusPage> {
        Ok(self
            .persistence
            .account_status_replicas()
            .peer_status_page(request, caller, authority_refreshed)
            .await?)
    }

    pub async fn resolve_account_status_records(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        from_status_sequence: u64,
        limit: u16,
    ) -> crate::ServiceResult<Vec<arkret_models_kernel::account_status::AccountStatusRecord>> {
        Ok(self
            .persistence
            .account_status_replicas()
            .resolve(
                account_authority_id,
                account_id,
                from_status_sequence,
                limit,
            )
            .await?)
    }

    pub async fn current_account_status_record(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
    ) -> crate::ServiceResult<Option<arkret_models_kernel::account_status::AccountStatusRecord>>
    {
        Ok(self
            .persistence
            .account_status_replicas()
            .current(account_authority_id, account_id)
            .await?)
    }

    pub async fn register_erasure_peer(
        &self,
        accounts: &[arkret_wire::AccountId],
        peer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()> {
        self.persistence
            .account_status_replicas()
            .register_erasure_peer(accounts, peer)
            .await
    }

    pub async fn erasure_evidence(
        &self,
        record: &arkret_models_kernel::account_status::AccountStatusRecord,
    ) -> PersistenceResult<Vec<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>>
    {
        self.persistence
            .account_status_replicas()
            .erasure_evidence(record)
            .await
    }

    pub async fn erasure_home_seal(
        &self,
        record: &arkret_models_kernel::account_status::AccountStatusRecord,
    ) -> PersistenceResult<Option<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal>>
    {
        self.persistence
            .account_status_replicas()
            .erasure_home_seal(record)
            .await
    }

    pub async fn seal_erasure_history(
        &self,
        record: &arkret_models_kernel::account_status::AccountStatusRecord,
        receipt: &arkret_models_kernel::account_status::AccountStatusReceipt,
        retention: Option<arkret_canonical::Timestamp>,
        propagation_deadline: arkret_canonical::Timestamp,
        sign: coland_storage::ErasureSealSigner<'_>,
    ) -> PersistenceResult<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal> {
        self.persistence
            .account_status_replicas()
            .seal_erasure_history(record, receipt, retention, propagation_deadline, sign)
            .await
    }

    pub async fn erasure_account_record(
        &self,
        id: &arkret_wire::AccountStatusRecordId,
    ) -> PersistenceResult<Option<arkret_models_kernel::account_status::AccountStatusRecord>> {
        self.persistence
            .account_status_replicas()
            .erasure_account_record(id)
            .await
    }

    pub async fn erasure_pending_account_status_records(
        &self,
        limit: u16,
    ) -> crate::ServiceResult<Vec<arkret_models_kernel::account_status::AccountStatusRecord>> {
        Ok(self
            .persistence
            .account_status_replicas()
            .erasure_pending(limit)
            .await?)
    }

    pub async fn complete_account_erasure(
        &self,
        pending: &coland_storage::AccountErasureExecution,
        sign: coland_storage::AccountErasureCompletionSigner<'_>,
    ) -> crate::ServiceResult<coland_storage::AccountErasureExecution> {
        Ok(self
            .persistence
            .account_status_replicas()
            .complete_erasure(pending, sign)
            .await?)
    }

    pub async fn account_status_receipt(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        status_sequence: u64,
    ) -> crate::ServiceResult<Option<arkret_models_kernel::account_status::AccountStatusReceipt>>
    {
        Ok(self
            .persistence
            .account_status_replicas()
            .receipt(account_authority_id, account_id, status_sequence)
            .await?)
    }

    pub async fn merge_account_status_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        observations: &[coland_storage::AccountStatusAffectedServiceObservation],
    ) -> crate::ServiceResult<Vec<arkret_wire::DidCoreId>> {
        Ok(self
            .persistence
            .account_status_replicas()
            .merge_affected_services(account_id, observations)
            .await?)
    }

    pub async fn discover_account_status_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        holder_service_id: &arkret_wire::DidCoreId,
        observed_at: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<Vec<coland_storage::AccountStatusAffectedServiceObservation>> {
        Ok(self
            .persistence
            .account_status_replicas()
            .discover_affected_services(account_id, holder_service_id, observed_at)
            .await?)
    }

    pub async fn account_status_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        limit: usize,
    ) -> crate::ServiceResult<Vec<arkret_wire::DidCoreId>> {
        Ok(self
            .persistence
            .account_status_replicas()
            .affected_services(account_id, limit)
            .await?)
    }

    pub async fn begin_account_status_propagation(
        &self,
        record: &arkret_models_kernel::account_status::AccountStatusRecord,
        destinations: &[arkret_wire::DidCoreId],
        deadline_at: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<coland_storage::AccountStatusPropagationProjection> {
        Ok(self
            .persistence
            .account_status_replicas()
            .begin_propagation(record, destinations, deadline_at, now)
            .await?)
    }

    pub async fn acknowledge_account_status_propagation_destination(
        &self,
        receipt: &arkret_models_kernel::account_status::AccountStatusReceipt,
        acknowledged_at: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<Option<coland_storage::AccountStatusPropagationProjectionTransition>>
    {
        Ok(self
            .persistence
            .account_status_replicas()
            .acknowledge_propagation_destination(receipt, acknowledged_at)
            .await?)
    }

    pub async fn current_account_status_propagation_projection(
        &self,
        account_id: &arkret_wire::AccountId,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<Option<coland_storage::AccountStatusPropagationProjectionTransition>>
    {
        Ok(self
            .persistence
            .account_status_replicas()
            .current_propagation_projection(account_id, now)
            .await?)
    }

    pub async fn agent_cleanup_intent(
        &self,
        cleanup_intent_digest: &arkret_wire::Hash,
    ) -> crate::ServiceResult<Option<coland_storage::AgentCleanupRecord>> {
        Ok(self
            .persistence
            .agent_membership_cascades()
            .agent_cleanup_intent(cleanup_intent_digest)
            .await?)
    }

    pub async fn agent_cleanup_intent_for_terminal_event(
        &self,
        controller_terminal_event_id: &arkret_wire::EventId,
    ) -> crate::ServiceResult<Option<coland_storage::AgentCleanupRecord>> {
        Ok(self
            .persistence
            .agent_membership_cascades()
            .agent_cleanup_intent_for_terminal_event(controller_terminal_event_id)
            .await?)
    }

    pub async fn incomplete_agent_cleanup_intents(
        &self,
        now: arkret_canonical::Timestamp,
        limit: usize,
    ) -> crate::ServiceResult<Vec<coland_storage::AgentCleanupRecord>> {
        Ok(self
            .persistence
            .agent_membership_cascades()
            .incomplete_agent_cleanup_intents(now, limit)
            .await?)
    }
}

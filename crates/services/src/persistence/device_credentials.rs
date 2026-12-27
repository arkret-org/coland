use super::*;

pub struct DeviceCredentials<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl DeviceCredentials<'_> {
    pub async fn prepare_non_managed_forward_current_signer_evidence(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        self.persistence
            .account_device_signer_evidence()
            .prepare_non_managed_forward_current(event, destination, body_digest)
            .await
    }

    pub async fn freeze_human_recovery_forward(
        &self,
        submission: &arkret_wire::MlsCommitSubmission,
        public: &arkret_models_kernel::authority_commit::MlsGroupStateMaterial,
        candidate: &arkret_models_kernel::content_history::ContentRecoverySource,
    ) -> PersistenceResult<arkret_models_kernel::content_history::ContentRecoverySource> {
        self.persistence
            .account_device_signer_evidence()
            .freeze_human_recovery_forward(submission, public, candidate)
            .await
    }

    pub async fn retain_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
    ) -> PersistenceResult<arkret_wire::SignerEvidenceRef> {
        self.persistence
            .account_device_signer_evidence()
            .retain_forward_request(request)
            .await
    }

    pub async fn retain_forward_current_signer_evidence(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
        evidence: &arkret_models_identity::ForwardAccountDeviceSignerEvidence,
        producer_service_resolution: &Option<
            arkret_models_identity::AuthenticatedServiceResolution,
        >,
    ) -> PersistenceResult<arkret_wire::SignerEvidenceRef> {
        self.persistence
            .account_device_signer_evidence()
            .retain_forward_current(
                event,
                destination,
                body_digest,
                evidence,
                producer_service_resolution,
            )
            .await
    }

    pub async fn forwarded_bound_account_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        governance: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    > {
        self.persistence
            .account_device_signer_evidence()
            .forwarded_bound_account_device_signer_fact(event, commit, governance)
            .await
    }

    pub async fn retain_current_account_device_signer_evidence(
        &self,
        evidence: &arkret_models_identity::AccountDeviceSignerEvidence,
        authorization_ref: &arkret_wire::CommittedEventRef,
    ) -> PersistenceResult<arkret_wire::SignerEvidenceRef> {
        self.persistence
            .account_device_signer_evidence()
            .retain_current(evidence, authorization_ref)
            .await
    }

    pub async fn prepare_owner_transfer_current(
        &self,
        component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<
        Option<(
            coland_storage::PreparedEndpointLivenessAttestation,
            arkret_wire::CommittedEventRef,
        )>,
    > {
        self.persistence
            .account_device_signer_evidence()
            .prepare_owner_transfer_current(component)
            .await
    }

    pub async fn retain_owner_transfer_current(
        &self,
        evidence: &arkret_models_identity::AccountDeviceSignerEvidence,
        authorization_ref: &arkret_wire::CommittedEventRef,
        component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<arkret_wire::SignerEvidenceRef> {
        self.persistence
            .account_device_signer_evidence()
            .retain_owner_transfer_current(evidence, authorization_ref, component)
            .await
    }

    pub async fn account_device_signer_evidence(
        &self,
        account: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
        reference: &arkret_wire::SignerEvidenceRef,
    ) -> PersistenceResult<Option<arkret_models_identity::AccountDeviceSignerEvidence>> {
        self.persistence
            .account_device_signer_evidence()
            .get(account, device, reference)
            .await
    }

    pub async fn device_revocation_gate_status(
        &self,
        selector: &coland_storage::DeviceRevocationGateSelector,
    ) -> crate::ServiceResult<coland_storage::DeviceRevocationGateStatus> {
        Ok(self
            .persistence
            .device_revocations()
            .gate_status(selector)
            .await?)
    }

    pub async fn applet_managed_device_authority(
        &self,
        account: &arkret_wire::ActorId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<Option<coland_storage::AppletManagedDeviceAuthority>> {
        Ok(self
            .persistence
            .device_revocations()
            .applet_managed_device_authority(account, device_id, now)
            .await?)
    }

    pub async fn applet_managed_actor_active(
        &self,
        actor: &arkret_wire::ActorId,
        applet_id: &arkret_wire::AppletId,
        source_service_id: &arkret_wire::DidCoreId,
    ) -> crate::ServiceResult<bool> {
        Ok(self
            .persistence
            .device_revocations()
            .applet_managed_actor_active(actor, applet_id, source_service_id)
            .await?)
    }

    pub async fn applet_managed_event_producer(
        &self,
        event: &arkret_wire::Event,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<coland_storage::AppletManagedDeviceAuthority>> {
        self.persistence
            .device_revocations()
            .applet_managed_event_producer(event, now)
            .await
    }

    pub async fn recheck_applet_managed_device(
        &self,
        expected: &coland_storage::AppletManagedDeviceAuthority,
        metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        signature_expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AppletManagedDeviceAuthority> {
        self.persistence
            .device_revocations()
            .recheck_applet_managed_device(expected, metadata, signature_expires_at)
            .await
    }

    pub async fn pcr_device_generation(
        &self,
        account: &arkret_wire::AccountId,
    ) -> crate::ServiceResult<Option<coland_storage::PcrDeviceGeneration>> {
        Ok(self
            .persistence
            .device_revocations()
            .pcr_device_generation(account)
            .await?)
    }

    pub async fn pcr_device_admission(
        &self,
        account: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<arkret_wire::AccountDeviceRevocationAdmissionDecision> {
        Ok(self
            .persistence
            .device_revocations()
            .pcr_device_admission(account, device_id, now)
            .await?)
    }

    pub async fn pcr_device_authorization_key(
        &self,
        account: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
    ) -> crate::ServiceResult<Option<arkret_wire::DidKey>> {
        Ok(self
            .persistence
            .device_revocations()
            .pcr_device_authorization_key(account, device_id)
            .await?)
    }

    pub async fn device_revocation_targets(
        &self,
        selector: &coland_storage::DeviceRevocationGateSelector,
    ) -> crate::ServiceResult<Vec<coland_storage::DeviceRevocationTargetRecord>> {
        Ok(self
            .persistence
            .device_revocations()
            .list_targets(selector)
            .await?)
    }

    pub async fn linearize_device_revocation_gate(
        &self,
        request: coland_storage::DeviceRevocationGateLinearizationRequest,
    ) -> crate::ServiceResult<coland_storage::DeviceRevocationGateLinearization> {
        Ok(self
            .persistence
            .device_revocations()
            .linearize_gate(request)
            .await?)
    }
}

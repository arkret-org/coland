use super::*;

pub struct EndpointAuthority<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl EndpointAuthority<'_> {
    pub async fn register_endpoint_reconfirmation(
        &self,
        issuer_device_id: &arkret_wire::DeviceId,
        candidate: &arkret_wire::EndpointCapabilityCandidatePopInput,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::EndpointReconfirmation> {
        self.persistence
            .register_endpoint_reconfirmation(issuer_device_id, candidate, at)
            .await
    }

    pub async fn endpoint_reconfirmation(
        &self,
        request: &arkret_wire::EndpointReconfirmationExchangeRequestBody,
        key: &str,
    ) -> PersistenceResult<coland_storage::EndpointReconfirmation> {
        self.persistence.endpoint_reconfirmation(request, key).await
    }

    pub async fn recovery_policy_evidence(
        &self,
        policy: &arkret_models_crypto::RecoveryPolicy,
        accepted_at: arkret_canonical::Timestamp,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<(
        arkret_wire::EndpointAuthBundle,
        Vec<arkret_wire::EndpointCapabilityCert>,
    )> {
        self.persistence
            .recovery_policy_evidence(policy, accepted_at, at)
            .await
    }
    pub async fn current_endpoint_auth_bundle(
        &self,
        account: &arkret_wire::AccountId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_wire::EndpointAuthBundle> {
        self.persistence
            .current_endpoint_auth_bundle(account, at)
            .await
    }

    pub async fn endpoint_auth_bundle(
        &self,
        account: &arkret_wire::AccountId,
        authorization: &arkret_wire::EventId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_wire::EndpointAuthBundleEntry> {
        self.persistence
            .endpoint_auth_bundle(account, authorization, at)
            .await
    }

    pub async fn endpoint_auth_bundle_by_id(
        &self,
        id: &arkret_wire::EndpointBundleRef,
    ) -> PersistenceResult<arkret_wire::EndpointAuthBundleEntry> {
        self.persistence.endpoint_auth_bundle_by_id(id).await
    }

    pub async fn cached_endpoint_bundle_refs_for_account(
        &self,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<Vec<arkret_wire::EndpointBundleRef>> {
        self.persistence
            .cached_endpoint_bundle_refs_for_account(account)
            .await
    }

    pub async fn verify_and_store_remote_endpoint_bundle(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        account: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
        authorization: &arkret_wire::EventId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        self.persistence
            .verify_and_store_remote_endpoint_bundle(entry, account, device, authorization, at)
            .await
    }
}

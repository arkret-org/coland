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
        account: &arkret_wire::AccountId,
        subject: &arkret_wire::EndpointSubject,
        candidate_digest: Option<&arkret_wire::Hash>,
        candidate_pop_signature: Option<&arkret_wire::Base64UrlString>,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::EndpointReconfirmation> {
        self.persistence
            .endpoint_reconfirmation(
                account,
                subject,
                candidate_digest,
                candidate_pop_signature,
                at,
            )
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
        id: &arkret_wire::EndpointAuthBundleId,
    ) -> PersistenceResult<arkret_wire::EndpointAuthBundleEntry> {
        self.persistence.endpoint_auth_bundle_by_id(id).await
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

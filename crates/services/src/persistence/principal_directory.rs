use super::*;

pub struct PrincipalDirectory<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl PrincipalDirectory<'_> {
    pub async fn registered_principal_genesis(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> crate::ServiceResult<Option<arkret_wire::Event>> {
        Ok(self
            .persistence
            .principal_resolutions()
            .registered_genesis(account_id)
            .await?)
    }

    pub async fn principal_resolution_by_account_id(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> crate::ServiceResult<Option<coland_storage::PrincipalResolutionRecord>> {
        Ok(self
            .persistence
            .principal_resolutions()
            .by_account_id(account_id)
            .await?)
    }

    pub async fn admit_principal_resolution_update(
        &self,
        write: coland_storage::PrincipalResolutionUpdateWrite,
    ) -> crate::ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        Ok(self
            .persistence
            .principal_resolutions()
            .admit_update(write)
            .await?)
    }

    pub async fn current_principal(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> crate::ServiceResult<coland_storage::CurrentPrincipalRead> {
        Ok(self
            .persistence
            .principal_resolutions()
            .current_principal(account_id)
            .await?)
    }

    pub async fn principal_resolution_for_realm(
        &self,
        pcr_realm_id: &arkret_wire::RealmId,
    ) -> crate::ServiceResult<Option<coland_storage::PrincipalResolutionRecord>> {
        Ok(self
            .persistence
            .principal_resolutions()
            .for_realm(pcr_realm_id)
            .await?)
    }

    pub async fn principal_resolution_history(
        &self,
        account_id: &arkret_wire::AccountId,
        after_event_ref: Option<&str>,
        limit: usize,
    ) -> crate::ServiceResult<Vec<arkret_wire::Event>> {
        Ok(self
            .persistence
            .principal_resolutions()
            .history_newest_first(account_id, after_event_ref, limit)
            .await?)
    }
}

use super::*;

impl AuthorityCommitApplication {
    pub async fn accept_join_escrow(
        &self,
        submission: &arkret_wire::EventAdmissionSubmission,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        local: &DidCoreId,
    ) -> ServiceResult<arkret_wire::StreamCommit> {
        Ok(self
            .store()
            .accept_join_escrow(submission, history, local)
            .await?)
    }
    pub async fn read_mls_removal_targets(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadRequestBody,
        issuer: &DidCoreId,
        source_peer: Option<&DidCoreId>,
    ) -> ServiceResult<coland_storage::MlsRemovalTargetsRead> {
        Ok(self
            .store()
            .read_mls_removal_targets(request, issuer, source_peer)
            .await?)
    }

    pub async fn mls_approval_shortfall(
        &self,
        event: &Event,
        attempt: &coland_storage::MlsApprovalAttempt,
    ) -> ServiceResult<Option<arkret_wire::problem_details::Problem>> {
        Ok(self.store().mls_approval_shortfall(event, attempt).await?)
    }

    pub async fn finalize_mls_rejection(
        &self,
        event: &Event,
        authority: &CurrentRealmAuthority,
        reason_code: &str,
        native: Option<coland_storage::ManagedMlsRefusalSource<'_>>,
        retry_record: Option<&coland_storage::IdempotencyRecord>,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        Ok(self
            .store()
            .finalize_mls_rejection(event, authority, reason_code, native, retry_record)
            .await?)
    }

    /// One repeatable-read authorization cut for a member's exact MLS
    /// Genesis material request. The caller's session Actor binding is
    /// checked by the self route before this storage read.
    pub async fn mls_member_group_state_material_read(
        &self,
        request: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
        issuer: &DidCoreId,
        source_peer: Option<&DidCoreId>,
    ) -> ServiceResult<coland_storage::MlsMemberGroupStateMaterialRead> {
        Ok(self
            .store()
            .mls_member_group_state_material_read(request, issuer, source_peer)
            .await?)
    }
}

use super::*;

pub struct MlsAdmission<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl MlsAdmission<'_> {
    pub async fn commit_mls_submission(
        &self,
        command: crate::events::CommitAcceptedEventCommand,
        organization: Option<coland_storage::RealmOrganizationProofCommit>,
        approvals: Option<coland_storage::EventApprovalCommit>,
        attempt: Option<coland_storage::MlsApprovalAttempt>,
        key: std::sync::Arc<ed25519_dalek::SigningKey>,
    ) -> crate::ServiceResult<coland_storage::MlsSubmissionOutcome> {
        let sign = |tx: &coland_storage::AuthorityCommitTransaction, at| {
            crate::authority_commit::sign_mls_admission_commit(tx, at, &key)
                .map_err(|e| coland_storage::PersistenceError::Conflict(e.to_string()))
        };
        Ok(self
            .persistence
            .commit_mls_submission(
                coland_storage::EventBatchCommitRequest {
                    events: vec![crate::persistence_events::persistence_event_commit_request(
                        command,
                    )],
                    realm_organization_proof: organization,
                    event_approvals: approvals,
                    mimi_mapping: None,
                    applet_authoring_preview: None,
                    agent_membership_cascade: None,
                },
                attempt,
                &sign,
            )
            .await?)
    }

    pub async fn advance_mls_admission_clocks(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()> {
        self.persistence
            .mls_key_packages()
            .advance_mls_admission_clocks(governor)
            .await
    }

    pub async fn keypackage_disposal(
        &self,
        request: coland_storage::KeyPackageDisposalRead<'_>,
    ) -> PersistenceResult<arkret_wire::KeyPackageDisposalResponseBody> {
        self.persistence
            .mls_key_packages()
            .keypackage_disposal(request)
            .await
    }

    pub async fn resumable_claim_batches(
        &self,
        after: (&str, &str),
    ) -> PersistenceResult<
        Vec<(
            arkret_models_crypto::KeyPackagesClaimResponseBody,
            Vec<arkret_wire::KeypackageClaimId>,
        )>,
    > {
        self.persistence
            .mls_key_packages()
            .resumable_claim_batches(after)
            .await
    }

    pub async fn retain_claim_finality(
        &self,
        proof: &arkret_wire::MlsClaimFinalityProof,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        authority: &serde_json::Value,
    ) -> PersistenceResult<()> {
        self.persistence
            .mls_key_packages()
            .retain_claim_finality(proof, history, authority)
            .await
    }

    pub async fn claim_finality(
        &self,
        original: &arkret_wire::KeyPackageClaimAttestation,
        governor: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        sign: &coland_storage::ClaimSigner,
    ) -> coland_storage::PersistenceResult<arkret_wire::MlsClaimFinalityResponseBody> {
        self.persistence
            .mls_key_packages()
            .claim_finality(original, governor, method, sign)
            .await
    }

    pub async fn freeze_claim_closure(
        &self,
        source: &str,
        request: &str,
        digest: &str,
        issuer: &arkret_wire::DidCoreId,
        sign: &coland_storage::ClaimClosureSigner<'_>,
    ) -> coland_storage::PersistenceResult<()> {
        self.persistence
            .mls_key_packages()
            .freeze_claim_closure(source, request, digest, issuer, sign)
            .await
    }

    pub async fn join_receipt_stage(
        &self,
        command: &arkret_wire::MlsJoinReceiptIssueRequestBody,
        verified: Option<coland_storage::VerifiedJoinReceiptStage<'_>>,
    ) -> PersistenceResult<Option<arkret_wire::MlsJoinReceiptIssueResponseBody>> {
        self.persistence
            .mls_key_packages()
            .join_receipt_stage(command, verified)
            .await
    }

    pub async fn check_join_device(
        &self,
        signer: &arkret_wire::MlsJoinSigner,
        issued_at: arkret_canonical::Timestamp,
        expiry: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_canonical::Timestamp> {
        self.persistence
            .mls_key_packages()
            .check_join_device(signer, issued_at, expiry)
            .await
    }

    pub async fn claim_source_for_add(
        &self,
        claim: &arkret_wire::KeypackageClaimId,
    ) -> PersistenceResult<Option<arkret_models_kernel::authority_commit::MlsAddClaimSource>> {
        self.persistence
            .mls_key_packages()
            .claim_source_for_add(claim)
            .await
    }

    pub async fn retain_outbound_claim_history(
        &self,
        outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> PersistenceResult<()> {
        self.persistence
            .mls_key_packages()
            .retain_outbound_claim_history(outcome, history)
            .await
    }
}

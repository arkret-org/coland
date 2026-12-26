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
                    applet_revoke: None,
                    applet_authoring_preview: None,
                    agent_membership_cascade: None,
                },
                attempt,
                &sign,
            )
            .await?)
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

    pub async fn join_grant(
        &self,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::MlsJoinKeypackageGrant>> {
        self.persistence.mls_key_packages().join_grant(join).await
    }

    pub async fn pending_submitted_join_grant(
        &self,
        realm_id: &arkret_wire::RealmId,
        target_account_id: &arkret_wire::AccountId,
        target_device_id: &arkret_wire::DeviceId,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::MlsJoinKeypackageGrant>> {
        self.persistence
            .mls_key_packages()
            .pending_submitted_join_grant(realm_id, target_account_id, target_device_id, join)
            .await
    }

    pub async fn ordinary_human_join_replication_state(
        &self,
        realm_id: &arkret_wire::RealmId,
        target_actor: &arkret_wire::ActorId,
        join: &arkret_wire::StreamCommitId,
        station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::OrdinaryHumanJoinReplicationState> {
        self.persistence
            .mls_key_packages()
            .ordinary_human_join_replication_state(realm_id, target_actor, join, station)
            .await
    }

    pub async fn claim_source_for_add(
        &self,
        claim: &arkret_wire::KeypackageClaimId,
        requester: &arkret_wire::ActorId,
        request_digest: Option<&arkret_wire::Hash>,
    ) -> PersistenceResult<Option<arkret_models_kernel::authority_commit::MlsAddClaimSource>> {
        self.persistence
            .mls_key_packages()
            .claim_source_for_add(claim, requester, request_digest)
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

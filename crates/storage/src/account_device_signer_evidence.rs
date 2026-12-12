use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_wire::{AccountId, CommittedEventRef, DeviceId, SignerEvidenceRef};
use async_trait::async_trait;

use crate::{PersistenceError, PersistenceResult};

/// Prepared ordinary Account Device source at the locked origin cut.
#[derive(Clone, Debug)]
pub struct PreparedAccountDeviceForwardSource {
    pub device: arkret_models_crypto::ForwardDeviceProjectionAttestationCore,
}

/// The complete `producer_device_evidence` a governance Station verified for
/// a cross-Station human-device producer, with its content address.
///
/// It is retained in the same transaction that writes the Event's first
/// `StreamCommit`, for audit only: nothing reads it back as device authority,
/// and historical replay relies on the Commit and the authority chain.
#[derive(Clone, Debug, PartialEq)]
pub struct ForwardedProducerDeviceEvidence {
    pub evidence: arkret_models_identity::ForwardAccountDeviceSignerEvidence,
    pub producer_signer_fact:
        arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact,
    pub evidence_ref: SignerEvidenceRef,
}

impl ForwardedProducerDeviceEvidence {
    /// Address the complete object exactly as the evidence ref rule requires.
    pub fn new(
        evidence: arkret_models_identity::ForwardAccountDeviceSignerEvidence,
        producer_signer_fact: arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact,
    ) -> PersistenceResult<Self> {
        let evidence_ref = forwarded_producer_device_evidence_ref(&evidence)?;
        Ok(Self {
            evidence,
            evidence_ref,
            producer_signer_fact,
        })
    }
}

/// Internal immutable archive address of the complete forward sibling, including
/// its proof and Service history. This is not a directory evidence projection
/// or a signature-verification operation.
pub fn forwarded_producer_device_evidence_ref(
    evidence: &arkret_models_identity::ForwardAccountDeviceSignerEvidence,
) -> PersistenceResult<SignerEvidenceRef> {
    let bytes = arkret_canonical::canonical::canonical_json_bytes(evidence)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    SignerEvidenceRef::new(format!(
        "ak:signer_evidence:sha256:{}",
        arkret_canonical::canonical::sha256_hex(bytes),
    ))
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))
}

/// Durable origin roots. A current issuer must use the checked same-cut write;
/// historical reads require the caller to authorize disclosure separately.
#[async_trait]
pub trait AccountDeviceSignerEvidenceStore: Send + Sync {
    /// Finite successor consent uses the native Human Device source, never a
    /// fabricated Event or a broad directory projection. Prepare has no writes.
    async fn prepare_owner_transfer_current(
        &self,
        _component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<
        Option<(
            arkret_models_crypto::DeviceProjectionAttestationCore,
            CommittedEventRef,
        )>,
    > {
        Err(PersistenceError::Conflict(
            "temporarily_unavailable: owner-transfer native source is unavailable".into(),
        ))
    }

    /// Re-prove the finite purpose and exact current source at the final locked
    /// writer before retaining the complete signed historical root.
    async fn retain_owner_transfer_current(
        &self,
        _evidence: &AccountDeviceSignerEvidence,
        _authorization_ref: &CommittedEventRef,
        _component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<SignerEvidenceRef> {
        Err(PersistenceError::Conflict(
            "temporarily_unavailable: owner-transfer native source is unavailable".into(),
        ))
    }

    async fn prepare_non_managed_forward_current(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<Option<arkret_models_crypto::ForwardDeviceProjectionAttestationCore>>;

    async fn freeze_human_recovery_forward(
        &self,
        _submission: &arkret_wire::MlsCommitSubmission,
        _public: &arkret_models_collaboration::authority_commit::MlsGroupStateMaterial,
        _candidate: &arkret_models_collaboration::content_history::ContentRecoverySource,
    ) -> PersistenceResult<arkret_models_collaboration::content_history::ContentRecoverySource>
    {
        Err(PersistenceError::Conflict(
            "failed_precondition: native recovery origin unavailable".into(),
        ))
    }
    async fn prepare_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        destination: &arkret_wire::DidCoreId,
        grant_scope: Option<&crate::VerifiedAgentScopeEvidence>,
    ) -> PersistenceResult<Option<PreparedAccountDeviceForwardSource>>;

    /// Publish the signed source together with its exact queued original under
    /// the producer lock. A missing transport wrapper remains a pending intent,
    /// never an absence proof for content recovery or an accepted target Event.
    async fn retain_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
    ) -> PersistenceResult<SignerEvidenceRef>;

    /// Resolve only an immutable origin source already bound by this Commit.
    /// This neither authorizes current admission nor installs a stream replica.
    async fn forwarded_bound_account_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        governance: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact>,
    >;

    async fn get_forward(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<arkret_models_identity::ForwardAccountDeviceSignerEvidence>>;
    /// Retain the source and exact original in the same producer-cut transaction.
    async fn retain_forward_current(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::ForwardAccountDeviceSignerEvidence,
    ) -> PersistenceResult<SignerEvidenceRef>;

    async fn retain_current(
        &self,
        evidence: &AccountDeviceSignerEvidence,
        authorization_ref: &CommittedEventRef,
    ) -> PersistenceResult<SignerEvidenceRef>;

    async fn get(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<AccountDeviceSignerEvidence>>;
}

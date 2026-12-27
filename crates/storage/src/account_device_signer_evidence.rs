use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_wire::{AccountId, CommittedEventRef, DeviceId, SignerEvidenceRef};
use async_trait::async_trait;

use crate::{PersistenceError, PersistenceResult};

/// Prepared origin-Station 6+1 endpoint liveness inputs at a locked cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedEndpointLivenessAttestation {
    pub endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    pub endpoint_bundle_ref: arkret_wire::EndpointBundleRef,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub device_authorize_event_id: arkret_wire::EventId,
    pub attested_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
    pub min_chain_cert_expires_at: Option<arkret_canonical::Timestamp>,
    pub owner_transfer_acceptance_intent_digest: Option<arkret_wire::Hash>,
}

/// Prepared ordinary Account Device source at the locked origin cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAccountDeviceForwardSource {
    pub endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    pub endpoint_bundle_ref: arkret_wire::EndpointBundleRef,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub device_authorize_event_id: arkret_wire::EventId,
    pub attested_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
    pub min_chain_cert_expires_at: Option<arkret_canonical::Timestamp>,
    pub event_authorization: arkret_models_identity::AccountDeviceEventAuthorization,
}

/// The complete `producer_device_evidence` a governance Station verified for
/// a cross-Station human-device producer, with its content address.
///
/// It is retained in the same transaction that writes the Event's first
/// `StreamCommit`, for audit only: nothing reads it back as device authority,
/// and historical replay relies on the Commit and the authority chain.
#[derive(Clone, Debug, PartialEq)]
pub struct ForwardedProducerDeviceEvidence {
    pub endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    pub evidence: arkret_models_identity::ForwardAccountDeviceSignerEvidence,
    pub producer_service_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
    pub producer_signer_fact:
        arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    pub evidence_ref: SignerEvidenceRef,
}

impl ForwardedProducerDeviceEvidence {
    /// Address the complete object exactly as the evidence ref rule requires.
    pub fn new(
        evidence: arkret_models_identity::ForwardAccountDeviceSignerEvidence,
        producer_service_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
        producer_signer_fact: arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    ) -> PersistenceResult<Self> {
        let evidence_ref =
            forwarded_producer_device_evidence_ref(&evidence, &producer_service_resolution)?;
        Ok(Self {
            endpoint_auth_bundle: None,
            evidence,
            producer_service_resolution,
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
    producer_service_resolution: &Option<arkret_models_identity::AuthenticatedServiceResolution>,
) -> PersistenceResult<SignerEvidenceRef> {
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&ForwardEvidenceArchive {
        evidence: evidence.clone(),
        producer_service_resolution: producer_service_resolution.clone(),
    })
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut token = [0_u8; 33];
    token[0] = 1;
    token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&bytes));
    SignerEvidenceRef::new(arkret_identifiers::encode_digest_token(
        "ak:signer_evidence:",
        token,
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
    ) -> PersistenceResult<Option<(PreparedEndpointLivenessAttestation, CommittedEventRef)>>;

    /// Re-prove the finite purpose and exact current source at the final locked
    /// writer before retaining the complete signed historical root.
    async fn retain_owner_transfer_current(
        &self,
        _evidence: &AccountDeviceSignerEvidence,
        _authorization_ref: &CommittedEventRef,
        _component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
    ) -> PersistenceResult<SignerEvidenceRef>;

    async fn prepare_non_managed_forward_current(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<Option<PreparedAccountDeviceForwardSource>>;

    async fn freeze_human_recovery_forward(
        &self,
        _submission: &arkret_wire::MlsCommitSubmission,
        _public: &arkret_models_kernel::authority_commit::MlsGroupStateMaterial,
        _candidate: &arkret_models_kernel::content_history::ContentRecoverySource,
    ) -> PersistenceResult<arkret_models_kernel::content_history::ContentRecoverySource>;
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
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    >;

    async fn get_forward(
        &self,
        account: &AccountId,
        device: &DeviceId,
        reference: &SignerEvidenceRef,
    ) -> PersistenceResult<Option<arkret_models_identity::ForwardAccountDeviceSignerEvidence>>;
    /// Retain the source and exact original in the same producer-cut transaction.
    /// Use the independently selected destination and business-body digest,
    /// never the values claimed inside the evidence being checked.
    async fn retain_forward_current(
        &self,
        event: &arkret_wire::Event,
        destination: &arkret_wire::DidCoreId,
        body_digest: &arkret_wire::Hash,
        evidence: &arkret_models_identity::ForwardAccountDeviceSignerEvidence,
        producer_service_resolution: &Option<
            arkret_models_identity::AuthenticatedServiceResolution,
        >,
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

/// Private archive retaining the exact dictionary referenced by a signed forward.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardEvidenceArchive {
    pub evidence: arkret_models_identity::ForwardAccountDeviceSignerEvidence,
    pub producer_service_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
}

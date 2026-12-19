//! Current governance-Station application boundary.

mod mls_roster;
use arkret_canonical::Timestamp;
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
};
use arkret_models_collaboration::authority_commit::{
    DirectConversationFoundingFederationSubmission, PeerAuthoritySubmitRequestBody,
    PeerAuthoritySubmitResponseBody, PeerRegisteredAtomicUnit,
    PeerRegisteredAtomicUnitResponseBody, RegisteredAtomicUnitAdmissionOutcome,
};
use arkret_models_kernel::authority_commit::{
    AccountDeviceHistoricalSignerFact, AuthorityForwardBranch,
    AuthorityRealmAuthorityHandoffRequestBody, DirectConversationFoundingAcceptanceOutcome,
    DirectConversationFoundingUnitSubmission, HistoricalProducerSignerFact,
    MembershipCompensationAcceptanceOutcome, MembershipCompensationFederationSubmission,
    MembershipCompensationUnitSubmission, OrdinaryRealmBootstrapAcceptanceOutcome,
    OrdinaryRealmBootstrapUnitSubmission, PeerAuthorityForwardEventRequestBody,
    PeerAuthorityForwardMlsRequestBody, PeerAuthorityForwardResponseBody,
    PeerCommittedReplicationRequestBody, PeerCommittedReplicationResponseBody,
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput;
use arkret_wire::{
    AuthoritySubmitResponseBody, CommitStreamHead, DetachedSignatureContext, DidCoreId, DidUrl,
    Event, EventAdmissionSubmission, MlsCommitSubmission, RealmAuthorityBundle,
    RealmAuthorityBundleRequestBody, RealmAuthorityCurrentAssertion, RealmAuthorityHandoff,
    RealmAuthorityTransition, RealmStateSnapshot, StreamCommit, StreamCommitId, StreamRef,
    StreamScanDirection, StreamScanRequestBody, StreamScanResponseBody,
};
use async_trait::async_trait;
use coland_storage::{
    AuthorityCommitStore, AuthorityCommitTransaction, AuthorityCommitWriteOutcome,
    CurrentRealmAuthority, ForwardAttemptStatus, OrdinaryRealmBootstrapCommitOutcome,
    OrdinaryRealmBootstrapCommitUnit, PcrGenesisCommitOutcome, PcrGenesisCommitUnit,
    QueuedEventRecord, SelfProducerCommitGuard, WatchCellKey, WatchCellRead,
};
use ed25519_dalek::SigningKey;
pub use mls_roster::{MlsRosterAuthorityApplicationRead, MlsRosterAuthorityPreflight};

use crate::persistence::PersistenceHandle;
use crate::{ServiceError, ServiceResult};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityEventAdmissionOutcome {
    Committed(StreamCommit),
    Duplicate(StreamCommit),
    NotCurrentAuthority,
}

// An in-memory slot required to construct the SDK DTO. Both preimages exclude
// this slot; every returned object replaces it with the real final signature.
fn unsigned_proof_slot(
    _context: DetachedSignatureContext,
    verification_method: DidUrl,
    created_at: Timestamp,
) -> arkret_wire::DetachedObjectSignature {
    arkret_wire::DetachedObjectSignature {
        verification_method,
        created_at,
        signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .expect("fixed encoding"),
    }
}

pub fn build_signed_realm_state_snapshot(
    material: &coland_storage::RealmStateSnapshotMaterial,
    verification_method: DidUrl,
    signing_key: &SigningKey,
    created_at: Timestamp,
) -> ServiceResult<RealmStateSnapshot> {
    if material.visible_stream_heads.is_empty()
        || !material
            .visible_stream_heads
            .windows(2)
            .all(|pair| pair[0].stream_ref < pair[1].stream_ref)
    {
        return Err(ServiceError::SchemaViolation(
            "Realm snapshot requires sorted, unique visible stream heads".to_owned(),
        ));
    }
    let created_at = arkret_canonical::normalize_timestamp_canonical(created_at);
    let mut snapshot = RealmStateSnapshot {
        snapshot_id: arkret_wire::RealmSnapshotId::from_digest([0; 32]),
        realm_id: material
            .visible_stream_heads
            .first()
            .and_then(|head| head.stream_ref.realm_id().cloned())
            .ok_or_else(|| {
                ServiceError::SchemaViolation("Realm snapshot requires its Realm ID".to_owned())
            })?,
        governance_generation: material.governance_generation,
        purpose: material.purpose,
        history_basis: material.history_basis.clone(),
        visible_stream_heads: material.visible_stream_heads.clone(),
        current_state_entries: material.current_state_entries.clone(),
        retention_and_history_floor: material.retention_and_history_floor.clone(),
        created_at,
        signature: unsigned_proof_slot(
            DetachedSignatureContext::RealmSnapshot,
            verification_method.clone(),
            created_at,
        ),
    };
    let identity = arkret_canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"])
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
    snapshot.snapshot_id =
        arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity)
                .map_err(|error| ServiceError::Internal(error.to_string()))?,
        ));
    snapshot.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::unsigned_value(&snapshot, &["signature"])
            .map_err(|error| ServiceError::Internal(error.to_string()))?,
        DetachedSignatureContext::RealmSnapshot,
        verification_method,
        created_at,
        signing_key,
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    snapshot
        .validate_purpose()
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
    Ok(snapshot)
}

/// Verify both genesis Event signatures against keys pinned by the exact
/// registration anchor and founding device descriptor, never current DID
/// resolution. The short-lived control-proof time window is checked by the
/// authenticated peer ingress before a fresh admission.
fn validate_pcr_genesis_producer_proofs(
    submission: &PcrGenesisAdmissionInput,
) -> ServiceResult<()> {
    use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;

    let invalid = |detail: String| ServiceError::SchemaViolation(detail);
    let anchor = arkret_identity::validate_principal_registration_anchor(
        &submission.principal_registration_anchor,
    )
    .map_err(|error| invalid(format!("PCR registration anchor is invalid: {error}")))?;
    match (
        &submission.identity_creation_control_proof,
        &submission.account_registration_control_proof,
    ) {
        (Some(proof), None) => {
            arkret_signatures::webvh::verify_identity_creation_control_proof(&anchor, proof)
        }
        (None, Some(proof)) => {
            arkret_signatures::webvh::verify_account_registration_control_proof(&anchor, proof)
        }
        _ => return Err(invalid("PCR requires one registration proof".into())),
    }
    .map_err(|error| invalid(format!("PCR registration proof is invalid: {error}")))?;
    arkret_signatures::webvh::verify_registration_did_evidence_draft(
        &anchor,
        &submission.registration_did_evidence.draft(),
    )
    .map_err(|error| {
        invalid(format!(
            "PCR frozen registration evidence is invalid: {error}"
        ))
    })?;

    let create = submission.genesis_unit.create();
    let authorize = submission.genesis_unit.founding_authorize();
    let device: DeviceAuthorizePayload = serde_json::from_value(serde_json::Value::Object(
        authorize.payload.clone().into_iter().collect(),
    ))
    .map_err(|error| invalid(format!("PCR founding device payload is invalid: {error}")))?;
    arkret_signatures::verify_device_authorize_possession(
        &device,
        &arkret_wire::AccountId::new(
            submission.principal_id.clone(),
            submission.account_authority_id.clone(),
        ),
    )
    .map_err(|error| {
        invalid(format!(
            "PCR founding device possession is invalid: {error}"
        ))
    })?;

    let root_key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: anchor.root_public_key_multibase.clone(),
    };
    let device_multibase = device
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| invalid("PCR founding device key is not did:key".to_owned()))?;
    let device_key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: device_multibase.to_owned(),
    };
    let root_method = format!(
        "did:key:{}#{}",
        anchor.root_public_key_multibase, anchor.root_public_key_multibase
    );
    let device_method = format!("{}#{}", submission.did, device.device_id);
    for (event, expected_method, key) in [
        (create, root_method.as_str(), &root_key),
        (authorize, device_method.as_str(), &device_key),
    ] {
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| invalid("PCR genesis Event lacks its producer proof".to_owned()))?;
        if proof.verification_method.as_str() != expected_method {
            return Err(invalid(
                "PCR genesis producer method differs from its pinned key".to_owned(),
            ));
        }
        let bytes = arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(|error| invalid(format!("PCR Event canonicalization failed: {error}")))?;
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            proof,
            &bytes,
            &event.actor_id,
            key,
            arkret_canonical::DigestSuite::Sha256,
        )
        .map_err(|error| invalid(format!("PCR Event producer signature is invalid: {error}")))?;
    }
    Ok(())
}

/// Judge Event-carried validity windows against the signed `committed_at`
/// of the Commit that would cover the Event.
///
/// `constraint-schema.md` §9.2.6: an `ak.agent.action_approve` confirmation
/// is admissible only while its covering `committed_at <= expires_at`,
/// inclusive with zero tolerance. Envelope `created_at` and the Station's
/// current time never participate, and a refusal happens before any write,
/// so no nonce is allocated. Exact retries return their stored Commit before
/// reaching this point and are never re-judged.
fn requires_commit_time_expiry_window(descriptor: &arkret_wire::EventKindDescriptor) -> bool {
    descriptor.admission == Some("agent_controller_self_authored_proof")
        && descriptor
            .effect
            .is_some_and(|effect| effect.state_families.contains(&"agent_action_approval"))
}

fn ensure_commit_time_admits_event(event: &Event, committed_at: Timestamp) -> ServiceResult<()> {
    let Some(descriptor) = event.kind.descriptor() else {
        return Ok(());
    };
    if !requires_commit_time_expiry_window(&descriptor) {
        return Ok(());
    }
    let expires_at_raw = event
        .payload
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            ServiceError::SchemaViolation(format!(
                "{} payload is missing canonical expires_at",
                event.kind.as_str()
            ))
        })?;
    let expires_at =
        arkret_canonical::parse_timestamp_canonical(expires_at_raw).map_err(|error| {
            ServiceError::SchemaViolation(format!(
                "{} payload has invalid expires_at: {error}",
                event.kind.as_str()
            ))
        })?;
    if committed_at > expires_at {
        return Err(ServiceError::Conflict(format!(
            "{}: {} covering committed_at is after expires_at",
            coland_storage::ConflictCode::FailedPrecondition.as_str(),
            event.kind.as_str()
        )));
    }
    Ok(())
}

pub(crate) fn sign_mls_admission_commit(
    tx: &AuthorityCommitTransaction,
    at: Timestamp,
    key: &SigningKey,
) -> ServiceResult<StreamCommit> {
    let candidate = &tx.commit;
    let head = CommitStreamHead {
        stream_ref: candidate.stream_ref.clone(),
        stream_position: candidate.stream_position.checked_sub(1).ok_or_else(|| {
            ServiceError::Internal("MLS Add requires an accepted predecessor".into())
        })?,
        commit_id: candidate
            .previous_commit_ref
            .clone()
            .ok_or_else(|| ServiceError::Internal("MLS Add lacks its predecessor".into()))?,
    };
    build_signed_event_commit(
        &tx.event,
        &tx.expected_authority,
        Some(&head),
        candidate.signature.verification_method.clone(),
        key,
        at,
        tx.producer_signer_fact.as_ref(),
    )
}

fn build_signed_event_commit(
    event: &Event,
    authority: &CurrentRealmAuthority,
    head: Option<&CommitStreamHead>,
    verification_method: DidUrl,
    signing_key: &SigningKey,
    committed_at: Timestamp,
    producer_signer_fact: Option<&HistoricalProducerSignerFact>,
) -> ServiceResult<StreamCommit> {
    sign_stream_position(
        event,
        authority.generation,
        &authority.authority_ref,
        head,
        verification_method,
        signing_key,
        committed_at,
        producer_signer_fact,
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_stream_position(
    event: &Event,
    generation: u64,
    authority_ref: &arkret_wire::StreamCommitAuthorityRef,
    head: Option<&CommitStreamHead>,
    verification_method: DidUrl,
    signing_key: &SigningKey,
    committed_at: Timestamp,
    producer_signer_fact: Option<&HistoricalProducerSignerFact>,
) -> ServiceResult<StreamCommit> {
    let stream_ref = event
        .stream_ref()
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if head.is_some_and(|value| value.stream_ref != stream_ref) {
        return Err(ServiceError::Internal(
            "authority store returned a head for the wrong stream".to_owned(),
        ));
    }
    const MAX_JSON_SAFE_STREAM_POSITION: u64 = 9_007_199_254_740_991;
    let (stream_position, previous_commit_ref) = match head {
        Some(head) => {
            if head.stream_position >= MAX_JSON_SAFE_STREAM_POSITION {
                return Err(ServiceError::protocol(
                    arkret_wire::ErrorCode::FailedPrecondition,
                    "authority stream position exhausted JSON safe integer range",
                ));
            }
            (head.stream_position + 1, Some(head.commit_id.clone()))
        }
        None => (0, None),
    };
    let committed_at = arkret_canonical::normalize_timestamp_canonical(committed_at);
    ensure_commit_time_admits_event(event, committed_at)?;
    let producer_signer_fact_digest = producer_signer_fact
        .map(|fact| {
            fact.validate_event_binding(event, event.event_id.digest_suite_code().digest_suite())
                .and_then(|_| fact.digest())
        })
        .transpose()
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let mut commit = StreamCommit {
        commit_id: StreamCommitId::from_digest([0; 32]),

        stream_ref,
        stream_position,
        previous_commit_ref,
        event_ref: event.event_id.clone(),
        governance_generation: generation,
        authority_ref: authority_ref.clone(),
        committed_at,
        producer_signer_fact_digest,
        signature: unsigned_proof_slot(
            DetachedSignatureContext::StreamCommit,
            verification_method.clone(),
            committed_at,
        ),
    };
    // The SDK owns field presence and scalar encodings in both preimages.
    commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        commit
            .canonical_id_bytes()
            .map_err(|error| ServiceError::Internal(error.to_string()))?,
    ));
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::unsigned_value(&commit, &["signature"])
            .map_err(|error| ServiceError::Internal(error.to_string()))?,
        DetachedSignatureContext::StreamCommit,
        verification_method,
        committed_at,
        signing_key,
    )
    .map_err(|error| ServiceError::Internal(error.to_string()))?;
    commit
        .validate_content_address()
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
    Ok(commit)
}

/// Sign the covering Commit for a native Consent Event at the store's locked cut.
pub fn sign_native_consent_commit(
    event: &Event,
    authority: &CurrentRealmAuthority,
    head: &CommitStreamHead,
    verification_method: DidUrl,
    signing_key: &SigningKey,
    committed_at: Timestamp,
) -> coland_storage::PersistenceResult<StreamCommit> {
    build_signed_event_commit(
        event,
        authority,
        Some(head),
        verification_method,
        signing_key,
        committed_at,
        None,
    )
    .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
}

/// Durable queued-to-committed lifecycle used by the governance Station.
///
/// Signature verification, policy evaluation, MLS installation, and commit
/// signing happen before durable admission. The store then performs one
/// atomic authority-generation check, stream append, Event state transition,
/// and Welcome enqueue.
#[derive(Clone)]
pub struct AuthorityCommitApplication {
    persistence: PersistenceHandle,
    recipient_queue_capacity: usize,
    roster_read_cache: std::sync::Arc<mls_roster::RosterReadCache>,
}

impl AuthorityCommitApplication {
    pub async fn require_accepted_organization_hosting_account(
        &self,
        account: &arkret_wire::AccountId,
        hosting: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_wire::RealmId> {
        Ok(self
            .store()
            .require_accepted_organization_hosting_account(account, hosting)
            .await?)
    }

    pub async fn prepare_organization_hosting_device(
        &self,
        original: &EventAdmissionSubmission,
        hosting: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        Ok(self
            .store()
            .prepare_organization_hosting_device(original, hosting)
            .await?)
    }

    pub async fn check_call_media_release(
        &self,
        request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .check_call_media_release(request, issuer)
            .await?)
    }
    pub async fn live_call_leases(
        &self,
        issuer: &str,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        expires: arkret_canonical::Timestamp,
        scope: Option<(&[String], &arkret_models_identity::SessionGrantScope)>,
    ) -> ServiceResult<Vec<arkret_models_collaboration::SignalStreamFrame>> {
        Ok(self
            .store()
            .live_call_leases(issuer, actor, endpoint, expires, scope)
            .await?)
    }
    pub async fn record_call_lease(
        &self,
        frame: &arkret_models_collaboration::SignalStreamFrame,
    ) -> ServiceResult<bool> {
        Ok(self.store().record_call_lease(frame).await?)
    }
    pub async fn call_current_cut(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<coland_storage::CallCurrentCut>> {
        Ok(self.store().call_current_cut(realm, call, actor).await?)
    }
    pub async fn check_livekit_admission(
        &self,
        room: &str,
        identity: &str,
        media: &arkret_models_collaboration::call_invitation::CallInvitationMedia,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<Vec<String>>> {
        Ok(self
            .store()
            .check_livekit_admission(room, identity, media, issuer)
            .await?)
    }
    pub async fn claim_livekit_stops(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<coland_storage::VerifiedLiveKitStop>> {
        Ok(self.store().claim_livekit_stops(governor).await?)
    }
    pub async fn due_call_deadlines(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: Timestamp,
    ) -> ServiceResult<Vec<coland_storage::CallDeadline>> {
        Ok(self.store().due_call_deadlines(issuer, now).await?)
    }
    pub async fn due_capture_closures(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: Timestamp,
    ) -> ServiceResult<Vec<coland_storage::CaptureClosure>> {
        Ok(self.store().due_capture_closures(issuer, now).await?)
    }
    pub async fn confirm_livekit_stop(
        &self,
        governor: &arkret_wire::DidCoreId,
        event: &arkret_wire::EventId,
    ) -> ServiceResult<()> {
        Ok(self.store().confirm_livekit_stop(governor, event).await?)
    }
    pub async fn realm_media_service_current(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>>
    {
        Ok(self.store().realm_media_service_current(realm).await?)
    }
    /// Read only the durable asset policy admitted by the authority log.
    pub async fn realm_asset_privacy_policy_current(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<arkret_wire::CurrentState>> {
        Ok(self
            .store()
            .realm_asset_privacy_policy_current(realm)
            .await?)
    }

    pub async fn store_blob_presign_grant(
        &self,
        digest: &[u8; 32],
        grant: &coland_storage::BlobPresignGrant,
        purge_after: arkret_canonical::Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .store_blob_presign_grant(digest, grant, purge_after)
            .await?)
    }

    pub async fn blob_presign_grant(
        &self,
        digest: &[u8; 32],
    ) -> ServiceResult<Option<coland_storage::BlobPresignGrant>> {
        Ok(self.store().blob_presign_grant(digest).await?)
    }

    pub async fn check_blob_presign(
        &self,
        station: &DidCoreId,
        reference: &arkret_wire::BlobRef,
        blob: &coland_storage::BlobRecord,
        nonce: Option<&str>,
    ) -> ServiceResult<Option<coland_storage::BlobPresignDenial>> {
        Ok(self
            .store()
            .check_blob_presign(station, reference, blob, nonce)
            .await?)
    }

    /// Native provider asset read without an Account credential or projection.
    pub async fn acquire_mimi_public_blob_delivery(
        &self,
        station: &arkret_wire::DidCoreId,
        provider: &arkret_wire::DidCoreId,
        room: &arkret_wire::MimiRoomUri,
        strand: &arkret_wire::StrandId,
        reference: &arkret_wire::BlobRef,
    ) -> ServiceResult<(
        coland_storage::BlobRecord,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        Ok(self
            .store()
            .acquire_mimi_public_blob_delivery(station, provider, room, strand, reference)
            .await?)
    }

    pub async fn acquire_committed_content_delivery(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        Ok(self
            .store()
            .acquire_committed_content_delivery(account, station, input)
            .await?)
    }

    pub async fn acquire_realm_actor_content_delivery(
        &self,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        Ok(self
            .store()
            .acquire_realm_actor_content_delivery(actor, station, input)
            .await?)
    }
    /// Native fixed reply preparation, separate from the final Event UOW.
    pub async fn acquire_native_message_reply_preparation(
        &self,
        request: coland_storage::NativeMessageReplyPreparation<'_>,
    ) -> ServiceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        Ok(self
            .store()
            .acquire_native_message_reply_preparation(request)
            .await?)
    }

    /// Sign the exact Event at a cut locked by a specialized admission unit.
    /// The unit must install this Commit with its domain facts atomically.
    #[expect(
        clippy::too_many_arguments,
        reason = "Signing binds the Event and all verified authority and producer facts at one cut."
    )]
    pub fn sign_event_commit_at_authority_cut(
        &self,
        event: &Event,
        authority: &CurrentRealmAuthority,
        head: Option<&CommitStreamHead>,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        producer_signer_fact: Option<&HistoricalProducerSignerFact>,
    ) -> ServiceResult<StreamCommit> {
        build_signed_event_commit(
            event,
            authority,
            head,
            verification_method,
            signing_key,
            committed_at,
            producer_signer_fact,
        )
    }

    pub fn new(persistence: PersistenceHandle, recipient_queue_capacity: usize) -> Self {
        Self {
            persistence,
            recipient_queue_capacity,
            roster_read_cache: std::sync::Arc::new(Default::default()),
        }
    }

    pub async fn account_device_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> ServiceResult<Option<AccountDeviceHistoricalSignerFact>> {
        Ok(self
            .store()
            .account_device_signer_fact(event, commit)
            .await?)
    }

    pub async fn prepare_realm_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact>
    {
        Ok(self
            .store()
            .prepare_realm_device_signer_fact(event, at)
            .await?)
    }

    pub async fn prepare_account_device_signer_fact(
        &self,
        event: &Event,
        admitted_at: Timestamp,
    ) -> ServiceResult<Option<AccountDeviceHistoricalSignerFact>> {
        Ok(self
            .store()
            .prepare_account_device_signer_fact(event, admitted_at)
            .await?)
    }

    pub async fn compensation_activation(
        &self,
        realm: &arkret_wire::RealmId,
        join: &arkret_wire::StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::MembershipCompensationActivation>> {
        Ok(self.store().compensation_activation(realm, join).await?)
    }

    pub async fn accepted_compensation(
        &self,
        unit: &MembershipCompensationUnitSubmission,
    ) -> ServiceResult<Option<StreamCommit>> {
        Ok(self.store().accepted_compensation(unit).await?)
    }

    pub async fn commit_compensation(
        &self,
        unit: &MembershipCompensationUnitSubmission,
        source: &coland_storage::MembershipCompensationExecutorSource,
        local: &DidCoreId,
        method: DidUrl,
        key: &SigningKey,
        operation: &arkret_wire::OperationId,
    ) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
        let sign = |authority: &CurrentRealmAuthority,
                    head: Option<&CommitStreamHead>,
                    fact: &HistoricalProducerSignerFact,
                    at| {
            build_signed_event_commit(
                &unit.event_submission.event,
                authority,
                head,
                method.clone(),
                key,
                at,
                Some(fact),
            )
            .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
        };
        Ok(self
            .store()
            .commit_compensation(unit, source, local, &sign, operation)
            .await?)
    }

    pub async fn producer_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> ServiceResult<Option<HistoricalProducerSignerFact>> {
        Ok(self.store().producer_signer_fact(event, commit).await?)
    }
    pub async fn preflight_applet_transaction(
        &self,
        events: &[Event],
        replay: &coland_storage::AppletTransactionReplayRecord,
        guard: &coland_storage::AppletEventProducerGuard,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .preflight_applet_transaction(events, replay, guard)
            .await?)
    }

    pub async fn prepare_service_signer_fact(
        &self,
        event: &Event,
        guard: &coland_storage::AppletEventProducerGuard,
        at: Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact> {
        Ok(self
            .store()
            .prepare_service_signer_fact(event, guard, at)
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

    fn store(&self) -> &dyn AuthorityCommitStore {
        self.persistence.authority_commit_store()
    }

    pub async fn install_genesis_authority(
        &self,
        authority: &CurrentRealmAuthority,
    ) -> ServiceResult<()> {
        self.store().install_genesis_authority(authority).await?;
        Ok(())
    }

    /// Optional authoring preparation may read current membership only while
    /// this service is the verified governing Station. This read grants no
    /// Event authority; admission still checks the current commit cut.
    pub async fn local_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
        service_id: &DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .local_current_member_joined(realm_id, member, service_id)
            .await?)
    }

    /// Current joined membership in this service's accepted state, governed
    /// here or held as a verified committed replica. Grants no Event
    /// authority by itself.
    pub async fn accepted_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_current_member_joined(realm_id, member)
            .await?)
    }

    pub async fn accepted_ordinary_realm(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<bool> {
        Ok(self.store().accepted_ordinary_realm(realm_id).await?)
    }

    /// The accepted Realm root controller and current joined members held
    /// here, governed or replicated.
    pub async fn accepted_realm_roster(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::AcceptedRealmRoster>> {
        Ok(self.store().accepted_realm_roster(realm_id).await?)
    }

    /// Current accepted shared membership and requester visibility in one cut.
    /// Device authorization and key disclosure remain independent gates.
    pub async fn device_directory_shared_realm(
        &self,
        requester: &arkret_wire::ActorId,
        target: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::RealmId>> {
        Ok(self
            .store()
            .device_directory_shared_realm(requester, target)
            .await?)
    }

    /// The accepted Agent join and its controller's exact current generation.
    pub async fn accepted_effective_agent_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        agent: &arkret_wire::ActorId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_effective_agent_member_joined(realm_id, agent, controller)
            .await?)
    }

    /// Whether `actor` reads `realm_id` here: a current joined member in this
    /// service's accepted state, or the owner of its principal-control Realm.
    /// Grants no Event authority by itself.
    pub async fn accepted_realm_reader(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<bool> {
        Ok(self.store().accepted_realm_reader(realm_id, actor).await?)
    }

    /// The Realm's current plaintext-visible service declaration in this
    /// service's accepted state.
    pub async fn accepted_plaintext_visible_services(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<
        Option<
            arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleServicesPayload,
        >,
    > {
        Ok(self
            .store()
            .accepted_plaintext_visible_services(realm_id)
            .await?)
    }

    pub async fn queue_event(&self, event: &Event, queued_at: Timestamp) -> ServiceResult<()> {
        event.validate_for_submit_structural().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        self.store().queue_event(event, queued_at).await?;
        Ok(())
    }

    pub async fn prepare_content_backup_source(
        &self,
        event: &Event,
        issuer: &DidCoreId,
        destination: &DidCoreId,
        verification_method: &DidUrl,
        public_evidence: Option<&coland_storage::ContentBackupSourcePublicEvidence>,
    ) -> ServiceResult<arkret_models_crypto::ContentBackupSourceDraft> {
        Ok(self
            .store()
            .prepare_content_backup_source(
                event,
                issuer,
                destination,
                verification_method,
                public_evidence,
            )
            .await?)
    }

    pub async fn retain_forwarded_submission(
        &self,
        event: &Event,
        submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .retain_forwarded_submission(event, submission, at)
            .await?;
        Ok(())
    }

    pub async fn forwarded_mls_approval_shortfall(
        &self,
        event: &Event,
        key: &arkret_wire::UuidV7,
    ) -> ServiceResult<Option<coland_storage::ForwardMlsApprovalShortfall>> {
        Ok(self
            .store()
            .forwarded_mls_approval_shortfall(event, key)
            .await?)
    }

    pub async fn advance_forwarded_mls_supplement(
        &self,
        predecessor: &arkret_wire::UuidV7,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .advance_forwarded_mls_supplement(predecessor, request, at)
            .await?)
    }

    pub async fn retain_forwarded_mls_approval_shortfall(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        problem: &arkret_wire::problem_details::Problem,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .retain_forwarded_mls_approval_shortfall(request, problem)
            .await?)
    }

    pub async fn mls_approval_shortfall(
        &self,
        event: &Event,
        attempt: &coland_storage::MlsApprovalAttempt,
    ) -> ServiceResult<Option<arkret_wire::problem_details::Problem>> {
        Ok(self.store().mls_approval_shortfall(event, attempt).await?)
    }

    pub async fn retain_forwarded_outcome(
        &self,
        event: &Event,
        outcome: &arkret_wire::AuthoritySubmitResponseBody,
        at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .retain_forwarded_outcome(event, outcome, at)
            .await?;
        Ok(())
    }

    pub async fn freeze_forwarded_peer_request(
        &self,
        event: &Event,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        agent_session: Option<&arkret_models_identity::SessionGrantMetadata>,
        at: Timestamp,
    ) -> ServiceResult<
        Box<arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody>,
    > {
        Ok(self
            .store()
            .freeze_forwarded_peer_request(event, request, agent_session, at)
            .await?)
    }

    pub async fn record_forward_attempt(
        &self,
        event_id: &arkret_wire::EventId,
        status: ForwardAttemptStatus,
        reason_code: Option<&str>,
        attempted_at: Timestamp,
    ) -> ServiceResult<()> {
        self.store()
            .record_forward_attempt(event_id, status, reason_code, attempted_at)
            .await?;
        Ok(())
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

    pub async fn queued_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> ServiceResult<Option<QueuedEventRecord>> {
        Ok(self.store().queued_event(event_id).await?)
    }

    pub async fn ordinary_realm_bootstrap_replay(
        &self,
        submission: &OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: &[u8],
    ) -> ServiceResult<Option<Vec<arkret_wire::StreamCommit>>> {
        Ok(self
            .store()
            .ordinary_realm_bootstrap_replay(submission, exact_request_body)
            .await?)
    }

    /// Install an ordinary Realm genesis unit through one durable authority
    /// transaction. The caller must first perform session, producer-proof,
    /// policy and MLS validation and construct every signed Commit; the store
    /// enforces the ordered unit and exact-byte replay under one DB lock.
    pub async fn admit_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        queued_at: Timestamp,
    ) -> ServiceResult<OrdinaryRealmBootstrapCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid ordinary Realm bootstrap unit: {error}"))
        })?;
        Ok(self
            .store()
            .admit_ordinary_realm_bootstrap_unit(unit, queued_at)
            .await?)
    }

    /// Commit a self bootstrap only while every signed Event still has its
    /// preflight producer authorization at the durable admission cut.
    pub async fn admit_self_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        producer_guards: &[SelfProducerCommitGuard],
        queued_at: Timestamp,
    ) -> ServiceResult<OrdinaryRealmBootstrapCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid ordinary Realm bootstrap unit: {error}"))
        })?;
        if producer_guards.len() != unit.transactions.len() {
            return Err(ServiceError::SchemaViolation(
                "ordinary Realm bootstrap requires one producer guard per Event".to_owned(),
            ));
        }
        Ok(self
            .store()
            .admit_self_ordinary_realm_bootstrap_unit(unit, producer_guards, queued_at)
            .await?)
    }

    /// Sign the four consecutive genesis-stream Commits of a caller-authored
    /// Direct Conversation founding unit without publishing them. The caller
    /// has authenticated the founder's session and verified every producer.
    pub async fn prepare_direct_conversation_founding_unit(
        &self,
        submission: DirectConversationFoundingUnitSubmission,
        authority: &CurrentRealmAuthority,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        forwarded: Option<&coland_storage::DirectForwardAdmission>,
    ) -> ServiceResult<coland_storage::DirectConversationFoundingCommitUnit> {
        let mut previous_head: Option<CommitStreamHead> = None;
        let mut transactions = Vec::with_capacity(4);
        for (index, submitted) in submission.events.iter().enumerate() {
            let producer_signer_fact = match forwarded.map(|admission| &admission.producers[index])
            {
                Some(coland_storage::DirectForwardProducer::Device(source)) => {
                    Some(source.producer_signer_fact.clone().into())
                }
                Some(coland_storage::DirectForwardProducer::Agent(_)) => None,
                None => self
                    .store()
                    .prepare_account_device_signer_fact(&submitted.event, committed_at)
                    .await?
                    .map(Into::into),
            };
            let commit = build_signed_event_commit(
                &submitted.event,
                authority,
                previous_head.as_ref(),
                verification_method.clone(),
                signing_key,
                committed_at,
                producer_signer_fact.as_ref(),
            )?;
            previous_head = Some(CommitStreamHead {
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
            });
            transactions.push(AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: submitted.event.clone(),
                commit,
                producer_signer_fact,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
            });
        }
        let transactions: [AuthorityCommitTransaction; 4] = transactions
            .try_into()
            .map_err(|_| ServiceError::Internal("four founding Commits expected".to_owned()))?;
        Ok(coland_storage::DirectConversationFoundingCommitUnit {
            submission,
            transactions,
        })
    }

    pub async fn direct_forward_device_bundle_id(
        &self,
        event: &arkret_wire::Event,
        at: Timestamp,
    ) -> ServiceResult<arkret_wire::EndpointAuthBundleId> {
        self.store()
            .prepare_account_device_signer_fact(event, at)
            .await?
            .map(|fact| fact.endpoint_auth_bundle_id)
            .ok_or_else(|| {
                ServiceError::protocol(
                    arkret_wire::ErrorCode::DependencyMissing,
                    "missing founding device authority",
                )
            })
    }

    pub async fn direct_forward_intent(
        &self,
        intent: &coland_storage::DirectForwardKey,
        candidate: Option<&[u8]>,
    ) -> ServiceResult<Option<Vec<u8>>> {
        Ok(self
            .store()
            .direct_forward_intent(intent, candidate)
            .await?)
    }
    pub async fn direct_forward_replay(
        &self,
        origin: &coland_storage::DirectForwardKey,
    ) -> ServiceResult<Option<[arkret_wire::StreamCommit; 4]>> {
        Ok(self.store().direct_forward_replay(origin).await?)
    }
    pub async fn admit_forwarded_direct_founding(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        admission: &coland_storage::DirectForwardAdmission,
        queued_at: Timestamp,
    ) -> ServiceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        Ok(self
            .store()
            .admit_forwarded_direct_founding(unit, admission, queued_at)
            .await?)
    }

    /// Admit a prepared Direct Conversation founding unit in one transaction.
    pub async fn admit_self_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        producer_guards: &[SelfProducerCommitGuard; 4],
        queued_at: Timestamp,
    ) -> ServiceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        Ok(self
            .store()
            .admit_self_direct_conversation_founding_unit(unit, producer_guards, queued_at)
            .await?)
    }

    pub async fn materialize_peer_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        evidence: &arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
        local_station: &arkret_wire::DidCoreId,
        received_at: Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::AggregateAcceptanceStatus> {
        Ok(self
            .store()
            .materialize_peer_direct_conversation_founding_unit(
                unit,
                evidence,
                bundles,
                local_station,
                received_at,
            )
            .await?)
    }

    /// The Direct Conversation admission table's verdict for `event` at one
    /// read-only cut of its Realm.
    pub async fn direct_conversation_admission(
        &self,
        event: &Event,
    ) -> ServiceResult<coland_storage::DirectConversationAdmissionCut> {
        Ok(self.store().direct_conversation_admission(event).await?)
    }

    pub async fn direct_conversation_pending_peer_claim_query(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::DirectConversationPendingPeerClaimQuery>> {
        Ok(self
            .store()
            .direct_conversation_pending_peer_claim_query(realm_id)
            .await?)
    }

    /// Atomically publish both PCR genesis Events and Commits, the identity
    /// resolution current result and the founding device current result.
    pub async fn admit_pcr_genesis_unit(
        &self,
        unit: &PcrGenesisCommitUnit,
        queued_at: Timestamp,
    ) -> ServiceResult<PcrGenesisCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid PCR genesis unit: {error}"))
        })?;
        Ok(self.store().admit_pcr_genesis_unit(unit, queued_at).await?)
    }

    /// Resolve an exact durable retry before checking a now-expired producer
    /// proof. This grants no fresh admission: altered bytes or a reused key
    /// fail as a duplicate conflict in the same receipt ledger as the writer.
    pub async fn pcr_genesis_replay(
        &self,
        submission: &PcrGenesisAdmissionInput,
        exact_request_body: &[u8],
    ) -> ServiceResult<
        Option<arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody>,
    > {
        submission
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        if serde_json::from_slice::<PcrGenesisAdmissionInput>(exact_request_body)
            .ok()
            .as_ref()
            != Some(submission)
        {
            return Err(ServiceError::SchemaViolation(
                "PCR genesis exact request bytes differ from parsed submission".to_owned(),
            ));
        }
        Ok(self
            .store()
            .pcr_genesis_replay(submission, exact_request_body)
            .await?)
    }

    /// Prepare the two signed Station Commits before entering the durable unit.
    /// The caller authenticates the Account Authority relay and validates both
    /// producer proofs before invoking the matching admission method.
    pub fn prepare_pcr_genesis_unit(
        &self,
        submission: PcrGenesisAdmissionInput,
        exact_request_body: Vec<u8>,
        authority: &CurrentRealmAuthority,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<PcrGenesisCommitUnit> {
        submission
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        validate_pcr_genesis_producer_proofs(&submission)?;
        let events = [
            submission.genesis_unit.create(),
            submission.genesis_unit.founding_authorize(),
        ];
        let first = build_signed_event_commit(
            events[0],
            authority,
            None,
            verification_method.clone(),
            signing_key,
            committed_at,
            None,
        )?;
        let first_head = CommitStreamHead {
            stream_ref: first.stream_ref.clone(),
            stream_position: first.stream_position,
            commit_id: first.commit_id.clone(),
        };
        let second = build_signed_event_commit(
            events[1],
            authority,
            Some(&first_head),
            verification_method,
            signing_key,
            committed_at,
            None,
        )?;
        let transactions = [(events[0], first), (events[1], second)].map(|(event, commit)| {
            AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: event.clone(),
                commit,
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
            }
        });
        let unit = PcrGenesisCommitUnit {
            submission,
            exact_request_body,
            transactions,
        };
        unit.validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        Ok(unit)
    }

    /// Prepare the complete ordered ordinary Realm bootstrap without writing
    /// anything. The HTTP authority adapter must first verify every producer
    /// proof and authorization at one authority cut, then pass this exact unit
    /// to `admit_ordinary_realm_bootstrap_unit` for atomic persistence.
    pub async fn prepare_ordinary_realm_bootstrap_unit(
        &self,
        submission: OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: Vec<u8>,
        authority: &CurrentRealmAuthority,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<OrdinaryRealmBootstrapCommitUnit> {
        submission
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let genesis = &submission.events[0].event;
        if Some(&authority.realm_id) != genesis.realm_id().as_ref()
            || authority.generation != 0
            || authority.authority_ref
                != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    genesis.event_id.clone(),
                )
        {
            return Err(ServiceError::SchemaViolation(
                "ordinary Realm bootstrap authority must be the genesis Event at generation zero"
                    .to_owned(),
            ));
        }
        let mut previous_head: Option<CommitStreamHead> = None;
        let mut transactions = Vec::with_capacity(submission.events.len());
        for (position, submitted) in submission.events.iter().enumerate() {
            let event = &submitted.event;
            let expected_scope = if position == 0 {
                arkret_wire::ScopeRef::RealmGenesis
            } else {
                arkret_wire::ScopeRef::Realm {
                    realm_id: authority.realm_id.clone(),
                }
            };
            if event.scope_ref != expected_scope {
                return Err(ServiceError::SchemaViolation(
                    "ordinary Realm bootstrap Event must use the Realm stream".to_owned(),
                ));
            }
            let producer_signer_fact = self
                .store()
                .prepare_account_device_signer_fact(event, committed_at)
                .await?
                .map(Into::into);
            let commit = build_signed_event_commit(
                event,
                authority,
                previous_head.as_ref(),
                verification_method.clone(),
                signing_key,
                committed_at,
                producer_signer_fact.as_ref(),
            )?;
            previous_head = Some(CommitStreamHead {
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
            });
            transactions.push(AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: event.clone(),
                commit,
                producer_signer_fact,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
            });
        }
        let unit = OrdinaryRealmBootstrapCommitUnit {
            event_approvals: Vec::new(),
            submission,
            exact_request_body,
            transactions,
        };
        unit.validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        Ok(unit)
    }

    /// Sign the two PCR recovery Commits without publishing them. The caller
    /// passes this closed pair to `SecurityTransactionStore::commit_recovery_unit`;
    /// that one storage transaction rechecks the predecessor and installs both.
    pub fn prepare_recovery_unit_commits(
        &self,
        events: &[arkret_wire::EventAdmissionSubmission; 2],
        authority: &CurrentRealmAuthority,
        predecessor: &CommitStreamHead,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<[AuthorityCommitTransaction; 2]> {
        for submission in events {
            submission
                .validate()
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        }
        let expected_stream = StreamRef::Realm {
            realm_id: authority.realm_id.clone(),
        };
        if predecessor.stream_ref != expected_stream
            || events[0].event.kind != arkret_wire::EventKind::DeviceReanchor
            || events[1].event.kind != arkret_wire::EventKind::DeviceAuthorize
            || events.iter().any(|submission| {
                submission.event.scope_ref.realm_id() != Some(&authority.realm_id)
            })
        {
            return Err(ServiceError::SchemaViolation(
                "recovery Commit pair is not the exact PCR Realm Event unit".to_owned(),
            ));
        }
        let first = build_signed_event_commit(
            &events[0].event,
            authority,
            Some(predecessor),
            verification_method.clone(),
            signing_key,
            committed_at,
            None,
        )?;
        let first_head = CommitStreamHead {
            stream_ref: expected_stream,
            stream_position: first.stream_position,
            commit_id: first.commit_id.clone(),
        };
        let second = build_signed_event_commit(
            &events[1].event,
            authority,
            Some(&first_head),
            verification_method,
            signing_key,
            committed_at,
            None,
        )?;
        Ok([
            AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: events[0].event.clone(),
                commit: first,
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
            },
            AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: events[1].event.clone(),
                commit: second,
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
            },
        ])
    }

    /// Test fixture: commit one producer Event at its stream head through the
    /// kind-agnostic storage admission, with no domain admission unit. An
    /// exact retry of a committed Event returns its stored Commit.
    ///
    /// Production never admits an Event this way; it exists so tests can
    /// stand up committed state for kinds whose admission unit is not wired.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn admit_event_for_test(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityEventAdmissionOutcome> {
        if let Some(record) = self.store().committed_event(&event.event_id).await? {
            if record.event != *event {
                return Err(ServiceError::Conflict(
                    "event_id is already committed with different canonical content".to_owned(),
                ));
            }
            return Ok(AuthorityEventAdmissionOutcome::Duplicate(record.commit));
        }
        let transaction = self
            .prepare_self_event_transaction(
                event,
                local_service_id,
                verification_method,
                signing_key,
                committed_at,
            )
            .await?;
        match self
            .store()
            .admit_event_transaction(&transaction, committed_at)
            .await?
        {
            AuthorityCommitWriteOutcome::Committed => Ok(
                AuthorityEventAdmissionOutcome::Committed(transaction.commit),
            ),
            AuthorityCommitWriteOutcome::Duplicate => Err(ServiceError::Conflict(
                "a racing admission committed the same Event".to_owned(),
            )),
            AuthorityCommitWriteOutcome::StaleAuthority(_) => {
                Ok(AuthorityEventAdmissionOutcome::NotCurrentAuthority)
            }
        }
    }

    /// Prepare a single Event/StreamCommit for a larger atomic result unit.
    /// The caller must use the Event UoW, which rechecks the authority head and
    /// producer guard while installing current results and source effects.
    pub async fn prepare_self_event_transaction(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        self.prepare_self_event_transaction_with_signer_fact(
            event,
            local_service_id,
            verification_method,
            signing_key,
            committed_at,
            None,
        )
        .await
    }

    pub async fn prepare_self_event_transaction_with_signer_fact(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        candidate: Option<&HistoricalProducerSignerFact>,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        event.validate_for_submit_structural().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        let authority = self
            .store()
            .current_authority(
                &event
                    .require_realm_id()
                    .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
            .ok_or_else(|| ServiceError::Conflict("Realm authority is unavailable".to_owned()))?;
        if &authority.service_id != local_service_id {
            return Err(ServiceError::Conflict(
                "this Station is not the current Realm authority".to_owned(),
            ));
        }
        let stream_ref = event
            .stream_ref()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let head_with_time = self
            .store()
            .stream_head_with_committed_at(&stream_ref)
            .await?;
        let committed_at = coland_storage::clamp_monotonic_committed_at(
            committed_at,
            head_with_time.as_ref().map(|(_, at)| *at),
        )?;
        let head = head_with_time.map(|(head, _)| head);
        let producer_signer_fact = match candidate {
            Some(fact) => Some(fact.clone()),
            None => self
                .store()
                .prepare_account_device_signer_fact(event, committed_at)
                .await?
                .map(Into::into),
        };
        let commit = build_signed_event_commit(
            event,
            &authority,
            head.as_ref(),
            verification_method,
            signing_key,
            committed_at,
            producer_signer_fact.as_ref(),
        )?;
        let transaction = AuthorityCommitTransaction {
            expected_authority: authority,
            event: event.clone(),
            commit,
            producer_signer_fact,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: self.recipient_queue_capacity,
        };
        transaction.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid authority transaction: {error}"))
        })?;
        Ok(transaction)
    }

    pub async fn prepare_registered_event_transactions(
        &self,
        events: &[arkret_wire::Event],
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        facts: &[Option<HistoricalProducerSignerFact>],
    ) -> ServiceResult<Vec<AuthorityCommitTransaction>> {
        if events.is_empty() || events.len() != facts.len() {
            return Err(ServiceError::SchemaViolation(
                "registered unit has inconsistent slots".to_owned(),
            ));
        }
        let mut transactions: Vec<AuthorityCommitTransaction> = Vec::with_capacity(events.len());
        for (event, fact) in events.iter().zip(facts) {
            let mut transaction = self
                .prepare_self_event_transaction_with_signer_fact(
                    event,
                    local_service_id,
                    verification_method.clone(),
                    signing_key,
                    committed_at,
                    fact.as_ref(),
                )
                .await?;
            if let Some(previous) = transactions.last() {
                if transaction.expected_authority != previous.expected_authority
                    || transaction.commit.stream_ref != previous.commit.stream_ref
                {
                    return Err(ServiceError::Conflict(
                        "stale_authority: registered unit crossed a governing cut".to_owned(),
                    ));
                }
                let committed_at = coland_storage::clamp_monotonic_committed_at(
                    committed_at,
                    Some(previous.commit.committed_at),
                )?;
                transaction.commit = build_signed_event_commit(
                    event,
                    &transaction.expected_authority,
                    Some(&arkret_wire::CommitStreamHead {
                        stream_ref: previous.commit.stream_ref.clone(),
                        stream_position: previous.commit.stream_position,
                        commit_id: previous.commit.commit_id.clone(),
                    }),
                    verification_method.clone(),
                    signing_key,
                    committed_at,
                    transaction.producer_signer_fact.as_ref(),
                )?;
                transaction
                    .validate()
                    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
            }
            transactions.push(transaction);
        }
        Ok(transactions)
    }

    /// Prepare the position-zero Commit of a Realm this Station would create
    /// by admitting `event`, its genesis. Only a unit that installs the new
    /// Realm authority in the same transaction may use it.
    pub fn prepare_genesis_transaction(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        self.prepare_genesis_transaction_with_signer_fact(
            event,
            local_service_id,
            verification_method,
            signing_key,
            committed_at,
            None,
        )
    }

    pub fn prepare_genesis_transaction_with_signer_fact(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        candidate: Option<&HistoricalProducerSignerFact>,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        event.validate_for_submit_structural().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        if event.scope_ref != arkret_wire::ScopeRef::RealmGenesis {
            return Err(ServiceError::SchemaViolation(
                "a Realm genesis must use the genesis scope".to_owned(),
            ));
        }
        let authority = CurrentRealmAuthority {
            realm_id: event
                .require_realm_id()
                .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?,
            generation: 0,
            service_id: local_service_id.clone(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                event.event_id.clone(),
            ),
            last_handoff_ref: None,
        };
        let commit = build_signed_event_commit(
            event,
            &authority,
            None,
            verification_method,
            signing_key,
            committed_at,
            candidate,
        )?;
        let transaction = AuthorityCommitTransaction {
            expected_authority: authority,
            event: event.clone(),
            commit,
            producer_signer_fact: candidate.cloned(),
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: self.recipient_queue_capacity,
        };
        transaction.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid authority transaction: {error}"))
        })?;
        Ok(transaction)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Atomic MLS preparation binds state installation and authenticated signer facts to the Event."
    )]
    pub async fn prepare_self_mls_transaction_with_signer_fact(
        &self,
        event: &Event,
        mls_state: coland_storage::MlsStateInstallation,
        welcomes: Vec<coland_storage::VerifiedMlsWelcome>,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
        candidate: Option<&HistoricalProducerSignerFact>,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        event.validate_for_submit_structural().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        let authority = self
            .store()
            .current_authority(
                &event
                    .require_realm_id()
                    .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
            .ok_or_else(|| ServiceError::Conflict("Realm authority is unavailable".to_owned()))?;
        if &authority.service_id != local_service_id {
            return Err(ServiceError::Conflict(
                "this Station is not the current Realm authority".to_owned(),
            ));
        }
        let stream_ref = event
            .stream_ref()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let head_with_time = self
            .store()
            .stream_head_with_committed_at(&stream_ref)
            .await?;
        // The minimal runtime fact and its covering Commit use exactly the same wire timestamp.
        let committed_at = coland_storage::clamp_monotonic_committed_at(
            committed_at,
            head_with_time.as_ref().map(|(_, at)| *at),
        )?;
        let head = head_with_time.map(|(head, _)| head);
        let producer_signer_fact = match candidate {
            Some(HistoricalProducerSignerFact::AgentRuntime(fact)) => {
                let mut fact = fact.clone();
                fact.accepted_at = committed_at;
                let fact = HistoricalProducerSignerFact::AgentRuntime(fact);
                if let Some(source) = &mls_state.recovery_source {
                    source
                        .validate_original_binding(event, committed_at, &fact)
                        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
                }
                Some(fact)
            }
            Some(fact) => Some(fact.clone()),
            None if let Some(source) = &mls_state.recovery_source
                && let arkret_wire::EndpointId::AgentRuntime {
                    verification_method,
                } = &source.attestation.replacement.endpoint =>
            {
                use arkret_models_kernel::authority_commit::{
                    AgentRuntimeHistoricalSignerFact, AgentRuntimeHistoricalSignerFactKind,
                };
                let endpoint = &source.attestation.replacement;
                let original = self
                    .persistence
                    .committed_event(&endpoint.authorization_event_ref)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::SchemaViolation(
                            "missing accepted runtime authorization".into(),
                        )
                    })?;
                let controller = original
                    .event
                    .executed_by
                    .as_ref()
                    .and_then(arkret_wire::ActorId::as_account_id)
                    .ok_or_else(|| {
                        ServiceError::SchemaViolation("missing Agent controller".into())
                    })?;
                let entry = self
                    .persistence
                    .endpoint_auth_bundle(
                        controller,
                        &endpoint.authorization_event_ref,
                        committed_at,
                    )
                    .await?;
                let Some(arkret_wire::EndpointSubject::OwnedAgentRuntime {
                    agent_id,
                    verification_method: method,
                    signing_key,
                    ..
                }) = entry
                    .bundle
                    .capability_certificates
                    .last()
                    .map(|c| &c.endpoint_subject)
                else {
                    return Err(ServiceError::SchemaViolation(
                        "expected Agent endpoint".into(),
                    ));
                };
                if !endpoint.actor_id.as_account_id().is_some_and(|a| {
                    &a.principal_id == agent_id && a.station_id == controller.station_id
                }) || method != verification_method
                    || signing_key.as_str() != endpoint.signature_key_base64url
                {
                    return Err(ServiceError::SchemaViolation(
                        "runtime recovery endpoint differs".into(),
                    ));
                }
                let fact =
                    HistoricalProducerSignerFact::AgentRuntime(AgentRuntimeHistoricalSignerFact {
                        endpoint_auth_bundle_id: entry.endpoint_auth_bundle_id,
                        kind: AgentRuntimeHistoricalSignerFactKind::AgentRuntime,
                        event_ref: event.event_id.clone(),
                        actor_id: endpoint.actor_id.clone(),
                        verification_method: verification_method.clone(),
                        public_key_base64url: endpoint.signature_key_base64url.clone(),
                        authorization_event_ref: endpoint.authorization_event_ref.clone(),
                        accepted_at: committed_at,
                    });
                source
                    .validate_original_binding(event, committed_at, &fact)
                    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
                Some(fact)
            }
            None => self
                .store()
                .prepare_account_device_signer_fact(event, committed_at)
                .await?
                .map(Into::into),
        };
        let commit = build_signed_event_commit(
            event,
            &authority,
            head.as_ref(),
            verification_method,
            signing_key,
            committed_at,
            producer_signer_fact.as_ref(),
        )?;
        let transaction = AuthorityCommitTransaction {
            expected_authority: authority,
            event: event.clone(),
            commit,
            producer_signer_fact,
            content_backup_source: None,
            mls_state: Some(mls_state),
            welcomes,
            recipient_queue_capacity: self.recipient_queue_capacity,
        };
        transaction.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid MLS authority transaction: {error}"))
        })?;
        Ok(transaction)
    }

    /// Admit one `accepted_device` authorization relayed by this Station's
    /// Account Authority through the registered accepted-device unit.
    ///
    /// An exact retry of an accepted Event returns its stored Commit before
    /// any authority read; the unit itself rechecks the approving device,
    /// generation, target history and every signature at the locked PCR cut.
    pub async fn realm_actor_control_replay(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<Option<StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_control_replay(event, carrier, request_digest)
            .await?)
    }

    pub async fn read_realm_actor_material(
        &self,
        request: &arkret_models_applet::RealmActorMaterialRequestBody,
        caller: &coland_storage::RealmActorMaterialCaller,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<arkret_models_applet::RealmActorMaterialResponseBody> {
        let sign = |body: &arkret_models_applet::RealmActorMaterialSignatureInput| {
            let signature = arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))?;
            Ok(body.clone().into_signed(signature))
        };
        Ok(self
            .store()
            .read_realm_actor_material(request, caller, governor, &sign)
            .await?)
    }

    pub async fn resolve_applet_ghost(
        &self,
        query: &arkret_models_applet::AppletGhostLookupQuery,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        method: &arkret_wire::DidUrl,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_models_applet::AppletGhostLookupResponseBody> {
        Ok(self
            .store()
            .resolve_applet_ghost(query, service, document, method, expires_at, governor)
            .await?)
    }

    pub async fn read_realm_ghost_material(
        &self,
        request: &arkret_models_applet::RealmGhostMaterialRequestBody,
        account: &arkret_wire::AccountId,
        expires_at: arkret_canonical::Timestamp,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<arkret_models_applet::RealmGhostMaterialResponseBody> {
        let sign = |body: &arkret_models_applet::RealmGhostMaterialSignatureInput| {
            arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .read_realm_ghost_material(request, account, expires_at, governor, &sign)
            .await?)
    }

    pub async fn prepare_applet_authoring_completion(
        &self,
        completion: &coland_storage::AppletAuthoringCompletion,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<coland_storage::AppletAuthoringCompletion> {
        let sign = |body: &arkret_models_applet::RealmActorMaterialSignatureInput| {
            let signature = arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))?;
            Ok(body.clone().into_signed(signature))
        };
        let delivery_key_digest = arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&serde_json::json!({
            "verification_method":verification_method,
            "public_key":arkret_canonical::base64url_encode(signing_key.verifying_key().as_bytes()),
        })).map_err(|error| ServiceError::Internal(error.to_string()))?)
            .map_err(|error| ServiceError::Internal(error.to_string()))?;
        Ok(self
            .store()
            .prepare_applet_authoring_completion(completion, governor, &delivery_key_digest, &sign)
            .await?)
    }

    pub async fn applet_registration_for_event(
        &self,
        event: &arkret_wire::Event,
    ) -> ServiceResult<arkret_models_applet::AppletRegistrationPayload> {
        Ok(self.store().applet_registration_for_event(event).await?)
    }

    pub async fn applet_registration(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_models_applet::AppletRegistrationPayload> {
        Ok(self
            .store()
            .applet_registration(realm, applet, service)
            .await?)
    }

    pub async fn realm_actor_control_carrier(
        &self,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        governor: &DidCoreId,
    ) -> ServiceResult<coland_storage::AppletControlCarrier> {
        Ok(self
            .store()
            .realm_actor_control_carrier(metadata, governor)
            .await?)
    }

    pub async fn recheck_realm_actor_control(
        &self,
        expected: &coland_storage::AppletControlCarrier,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        signature_expires_at: Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .recheck_realm_actor_control(expected, metadata, signature_expires_at)
            .await?)
    }

    pub async fn applet_managed_membership_events(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .applet_managed_membership_events(realm, applet, service)
            .await?)
    }

    pub async fn applet_realm_actor_creations(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: Option<&arkret_wire::DidCoreId>,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .applet_realm_actor_creations(realm, applet, service)
            .await?)
    }
    pub async fn realm_actor_creation_replay(
        &self,
        event: &Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_creation_replay(event, digest, governor)
            .await?)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_creation(
        &self,
        event: &Event,
        producer: &coland_storage::AppletEventProducerGuard,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_creation_replay(event, digest, local_service_id)
            .await?
        {
            return Ok(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_service_signer_fact(event, producer, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_creation(&transaction, producer, prepared, digest)
            .await?)
    }

    pub async fn realm_actor_recovery_replay(
        &self,
        event: &Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_recovery_replay(event, digest, governor)
            .await?)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_recovery(
        &self,
        event: &Event,
        producer: &coland_storage::AppletEventProducerGuard,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_recovery_replay(event, digest, local_service_id)
            .await?
        {
            return Ok(AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_service_signer_fact(event, producer, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_recovery(&transaction, producer, publication, digest)
            .await?)
    }

    pub async fn sweep_realm_actor_device_revocations(
        &self,
        governor: &DidCoreId,
    ) -> ServiceResult<usize> {
        Ok(self
            .store()
            .sweep_realm_actor_device_revocations(governor)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_owner_control(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        manager: Option<&coland_storage::AppletEventProducerGuard>,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_control_replay(event, carrier, digest)
            .await?
        {
            return Ok(AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_owner_control(
                &transaction,
                carrier,
                publication,
                manager,
                prepared,
                digest,
            )
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_profile(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_profile(&transaction, carrier, prepared, request_digest)
            .await?)
    }

    pub async fn admit_applet_managed_device_authorization(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthorityEventAdmissionOutcome> {
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(
            match self
                .store()
                .admit_applet_managed_device_authorization(&transaction, carrier, request_digest)
                .await?
            {
                coland_storage::AcceptedDeviceAuthorizationOutcome::Committed(commit) => {
                    AuthorityEventAdmissionOutcome::Committed(commit)
                }
                coland_storage::AcceptedDeviceAuthorizationOutcome::Duplicate(commit) => {
                    AuthorityEventAdmissionOutcome::Duplicate(commit)
                }
            },
        )
    }

    pub async fn admit_accepted_device_authorization(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityEventAdmissionOutcome> {
        event.validate_for_submit_structural().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        if let Some(record) = self.store().committed_event(&event.event_id).await? {
            if record.event != *event {
                return Err(ServiceError::Conflict(format!(
                    "{}: event_id is already committed with different canonical content",
                    coland_storage::ConflictCode::DuplicateConflict
                )));
            }
            return Ok(AuthorityEventAdmissionOutcome::Duplicate(record.commit));
        }
        let Some(authority) = self
            .store()
            .current_authority(
                &event
                    .require_realm_id()
                    .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
        else {
            return Ok(AuthorityEventAdmissionOutcome::NotCurrentAuthority);
        };
        if &authority.service_id != local_service_id {
            return Ok(AuthorityEventAdmissionOutcome::NotCurrentAuthority);
        }
        let transaction = self
            .prepare_self_event_transaction(
                event,
                local_service_id,
                verification_method,
                signing_key,
                committed_at,
            )
            .await?;
        Ok(
            match self
                .store()
                .admit_accepted_device_authorization(&transaction, committed_at)
                .await?
            {
                coland_storage::AcceptedDeviceAuthorizationOutcome::Committed(commit) => {
                    AuthorityEventAdmissionOutcome::Committed(commit)
                }
                coland_storage::AcceptedDeviceAuthorizationOutcome::Duplicate(commit) => {
                    AuthorityEventAdmissionOutcome::Duplicate(commit)
                }
            },
        )
    }

    pub async fn current_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<CurrentRealmAuthority>> {
        Ok(self.store().current_authority(realm_id).await?)
    }

    pub async fn commit_sidecar_control(
        &self,
        event: &Event,
        invitation: Option<arkret_models_collaboration::call_invitation::CallInvitationEnvelope>,
        mls_state: Option<coland_storage::MlsStateInstallation>,
        welcomes: Vec<coland_storage::VerifiedMlsWelcome>,
        original: Option<
            &(
                 dyn Fn(
                &arkret_wire::StreamCommit,
            ) -> ServiceResult<coland_storage::IdempotencyRecord>
                     + Sync
             ),
        >,
        guard: coland_storage::SelfProducerCommitGuard,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        let stream = event
            .stream_ref()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let previous = self
            .store()
            .held_stream_head_commit(&stream)
            .await?
            .ok_or_else(|| ServiceError::Conflict("private stream unavailable".into()))?;
        let committed_at = coland_storage::clamp_monotonic_committed_at(
            committed_at,
            Some(previous.committed_at),
        )?;
        let head = CommitStreamHead {
            stream_ref: stream,
            stream_position: previous.stream_position,
            commit_id: previous.commit_id,
        };
        let station_fact = guard
            .call_station_signer()
            .map(|_| guard.call_signer_fact(event, committed_at))
            .transpose()?;
        let fact = if station_fact.is_some()
            || matches!(
                &guard,
                coland_storage::SelfProducerCommitGuard::Agent { .. }
            ) {
            None
        } else {
            Some(
                self.store()
                    .prepare_account_device_signer_fact(event, committed_at)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::Conflict(
                            "Sidecar owner device authorization unavailable".into(),
                        )
                    })?,
            )
        };
        let commit = sign_stream_position(
            event,
            0,
            &previous.authority_ref,
            Some(&head),
            verification_method,
            signing_key,
            committed_at,
            station_fact
                .or_else(|| fact.clone().map(Into::into))
                .as_ref(),
        )?;
        Ok(self
            .store()
            .commit_sidecar_control(
                event,
                &coland_storage::PrivatePosition {
                    invitation,
                    original: original.map(|f| f(&commit)).transpose()?,
                    mls_state,
                    welcomes,
                    recipient_queue_capacity: self.recipient_queue_capacity,
                    commit,
                    guard,
                    fact,
                },
            )
            .await?)
    }

    pub async fn commit_sidecar_ensure(
        &self,
        request: &arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
        guards: [coland_storage::SelfProducerCommitGuard; 2],
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<
        Option<arkret_models_collaboration::sidecar_operations::SidecarEnsureResponseBody>,
    > {
        let [create_guard, attach_guard] = guards;
        let authority = arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            request.create_event.event_id.clone(),
        );
        let prepare = async |event: &Event, guard, previous: Option<&CommitStreamHead>| {
            let fact = self
                .store()
                .prepare_account_device_signer_fact(event, committed_at)
                .await?
                .ok_or_else(|| {
                    ServiceError::Conflict("Sidecar owner device authorization unavailable".into())
                })?;
            let commit = sign_stream_position(
                event,
                0,
                &authority,
                previous,
                verification_method.clone(),
                signing_key,
                committed_at,
                Some(&fact.clone().into()),
            )?;
            Ok::<_, ServiceError>(coland_storage::PrivatePosition {
                invitation: None,
                original: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
                commit,
                guard,
                fact: Some(fact),
            })
        };
        let create = prepare(&request.create_event, create_guard, None).await?;
        let head = CommitStreamHead {
            stream_ref: create.commit.stream_ref.clone(),
            stream_position: create.commit.stream_position,
            commit_id: create.commit.commit_id.clone(),
        };
        let attach = prepare(&request.main_strand_event, attach_guard, Some(&head)).await?;
        Ok(self
            .store()
            .commit_sidecar_ensure(request, &[create, attach])
            .await?)
    }

    pub async fn personal_keypackage_claim_allowed(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .personal_keypackage_claim_allowed(request)
            .await?)
    }

    pub async fn sidecar_participant_authority_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        sidecar_id: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut>>
    {
        Ok(self
            .store()
            .sidecar_participant_authority_cut(realm_id, sidecar_id, controller)
            .await?)
    }

    pub async fn sidecar_mls_authoring_is_current(
        &self,
        event: &arkret_wire::Event,
        actors: &std::collections::BTreeSet<arkret_wire::ActorId>,
        endpoints: &[(
            arkret_wire::AccountId,
            arkret_wire::EndpointId,
            arkret_wire::EventId,
        )],
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .sidecar_mls_authoring_is_current(event, actors, endpoints)
            .await?)
    }

    /// Record a verified remote current authority of a Realm this Station
    pub async fn sidecar_views_for_controller(
        &self,
        controller: &arkret_wire::AccountId,
        realm: Option<&arkret_wire::RealmId>,
        device: &arkret_wire::DeviceId,
        sign: coland_storage::SidecarAudienceSigner<'_>,
    ) -> ServiceResult<Vec<arkret_models_collaboration::agent_operations::SidecarView>> {
        Ok(self
            .store()
            .sidecar_views_for_controller(controller, realm, device, sign)
            .await?)
    }

    pub async fn sidecar_access_cut(
        &self,
        realm: &arkret_wire::RealmId,
        sidecar: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
            Vec<arkret_wire::DidCoreId>,
            Option<arkret_wire::MlsGroupValue>,
            bool,
        )>,
    > {
        Ok(self
            .store()
            .sidecar_access_cut(realm, sidecar, controller, device)
            .await?)
    }

    /// Record a verified remote current authority of a Realm this Station
    /// does not govern.
    pub async fn record_remote_authority(
        &self,
        authority: &CurrentRealmAuthority,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .record_remote_authority(authority, local_service_id)
            .await?)
    }

    /// Whether a frozen Realm fanout intent is still owed at the current cut.
    pub async fn realm_fanout_still_owed(
        &self,
        event: &Event,
        local_service_id: &arkret_wire::DidCoreId,
        peer: &arkret_wire::DidCoreId,
        witnesses: &[coland_storage::RealmFanoutAuthorityWitness],
        at: Timestamp,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .realm_fanout_still_owed(event, local_service_id, peer, witnesses, at)
            .await?)
    }

    /// Store one verified committed replica (`federation.md` §4.1.1).
    pub async fn install_committed_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self.store().install_committed_replica(replica).await?)
    }

    pub async fn install_committed_peer_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
        receipt: Option<&coland_storage::IdempotencyRecord>,
    ) -> ServiceResult<(coland_storage::CommittedReplicaOutcome, bool)> {
        Ok(self
            .store()
            .install_committed_peer_replica(replica, receipt)
            .await?)
    }

    pub async fn is_stream_quarantined(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<bool> {
        Ok(self.store().is_stream_quarantined(stream).await?)
    }

    pub async fn equivocating_commit_at_coordinate(
        &self,
        stream: &arkret_wire::StreamRef,
        governance_generation: u64,
        stream_position: u64,
        candidate_commit_id: &arkret_wire::StreamCommitId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .equivocating_commit_at_coordinate(
                stream,
                governance_generation,
                stream_position,
                candidate_commit_id,
            )
            .await?)
    }

    pub async fn record_stream_equivocation_quarantine(
        &self,
        first: &arkret_wire::StreamCommit,
        conflicting: &arkret_wire::StreamCommit,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .record_stream_equivocation_quarantine(first, conflicting)
            .await?)
    }

    /// Queue the re-verified Welcomes of an exactly held replica Commit.
    pub async fn queue_replicated_welcomes(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        genesis_event_ref: Option<&arkret_wire::EventId>,
        welcomes: &[coland_storage::VerifiedMlsWelcome],
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self
            .store()
            .queue_replicated_welcomes(event, commit, genesis_event_ref, welcomes, at)
            .await?)
    }

    /// Store one verified withheld Commit as a continuity-only chain node.
    pub async fn install_committed_chain_node(
        &self,
        node: &coland_storage::CommittedChainNode,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self.store().install_committed_chain_node(node).await?)
    }

    pub async fn replica_stream_anchor(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        Ok(self.store().replica_stream_anchor(realm_id).await?)
    }

    pub async fn replica_stream_has_hosted_member(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .replica_stream_has_hosted_member(stream, local_service_id)
            .await?)
    }

    pub async fn require_held_replica_write_lifecycle(
        &self,
        event: &arkret_wire::Event,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .require_held_replica_write_lifecycle(event)
            .await?)
    }

    pub async fn replica_anchor_for_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        Ok(self.store().replica_anchor_for_stream(stream).await?)
    }

    pub async fn can_confirm_own_membership_submission(
        &self,
        commit: &arkret_wire::StreamCommit,
        actor: &arkret_wire::ActorId,
        is_leave: bool,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .can_confirm_own_membership_submission(commit, actor, is_leave)
            .await?)
    }

    pub async fn accepted_own_leave_bound_result(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        account: &arkret_wire::AccountId,
        local_service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_own_leave_bound_result(event, commit, account, local_service)
            .await?)
    }

    pub async fn replica_authorization_head(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<Option<arkret_wire::CommitStreamHead>> {
        Ok(self.store().replica_authorization_head(stream).await?)
    }

    pub async fn replica_bootstrap_readers(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<(arkret_wire::AccountId, arkret_wire::StreamCommit)>> {
        Ok(self
            .store()
            .replica_bootstrap_readers(stream, local_service)
            .await?)
    }

    pub async fn pending_replica_streams(&self) -> ServiceResult<Vec<arkret_wire::StreamRef>> {
        Ok(self.store().pending_replica_streams().await?)
    }

    pub async fn pending_replica_stream_anchors(&self) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().pending_replica_stream_anchors().await?)
    }

    /// Install a verified bootstrap snapshot as a pending replica stream's
    /// typed current (`federation.md` §4.1.1).
    pub async fn install_replica_anchor(
        &self,
        install: &coland_storage::ReplicaAnchorInstall,
    ) -> ServiceResult<()> {
        Ok(self.store().install_replica_anchor(install).await?)
    }

    pub async fn install_replica_bootstrap(
        &self,
        install: &coland_storage::ReplicaBootstrapInstall,
    ) -> ServiceResult<()> {
        Ok(self.store().install_replica_bootstrap(install).await?)
    }

    pub async fn held_stream_head_commit(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self.store().held_stream_head_commit(stream_ref).await?)
    }

    pub async fn member_station_bootstrap_material(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self
            .store()
            .member_station_bootstrap_material(realm_id, account, membership_commit_id)
            .await?)
    }

    pub async fn member_station_bootstrap_floor(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<u64>> {
        Ok(self
            .store()
            .member_station_bootstrap_floor(realm_id, account, membership_commit_id)
            .await?)
    }

    pub async fn stream_head(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<CommitStreamHead>> {
        Ok(self.store().stream_head(stream_ref).await?)
    }

    pub async fn stream_head_with_committed_at(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<(CommitStreamHead, Timestamp)>> {
        Ok(self
            .store()
            .stream_head_with_committed_at(stream_ref)
            .await?)
    }

    pub async fn realm_stream_heads(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::RealmStreamCut>> {
        Ok(self.store().realm_stream_heads(realm_id).await?)
    }

    pub async fn committed_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> ServiceResult<Option<coland_storage::CommittedEventRecord>> {
        Ok(self.store().committed_event(event_id).await?)
    }

    pub async fn has_accepted_call_creation(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
    ) -> ServiceResult<bool> {
        Ok(self.store().has_accepted_call_creation(realm, call).await?)
    }

    pub async fn historical_self_pcr_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
        recipient: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        Ok(self
            .store()
            .historical_self_pcr_producer_signer_key(realm_id, selector, recipient)
            .await?)
    }

    pub async fn historical_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
    ) -> crate::ServiceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        Ok(self
            .store()
            .historical_producer_signer_key(realm_id, selector)
            .await?)
    }

    pub async fn signal_recipient_sidecars(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().signal_recipient_sidecars(actor).await?)
    }

    pub async fn sidecar_private_realm_id(
        &self,
        scope: &arkret_wire::ScopeRef,
    ) -> ServiceResult<Option<arkret_wire::RealmId>> {
        Ok(self.store().sidecar_private_realm_id(scope).await?)
    }

    pub async fn signal_recipient_realms(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().signal_recipient_realms(actor).await?)
    }

    pub async fn signal_scope_authority(
        &self,
        query: coland_storage::SignalScopeAuthorityQuery<'_>,
    ) -> ServiceResult<Option<coland_storage::SignalScopeAuthority>> {
        Ok(self.store().signal_scope_authority(query).await?)
    }

    pub async fn committed_event_by_commit_id(
        &self,
        commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::CommittedEventRecord>> {
        Ok(self.store().committed_event_by_commit_id(commit_id).await?)
    }

    pub async fn mimi_mapping_receipt(
        &self,
        id: &arkret_wire::EventId,
    ) -> ServiceResult<
        Option<arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt>,
    > {
        Ok(self.store().mimi_mapping_receipt(id).await?)
    }

    pub async fn current_mimi_room_binding(
        &self,
        room_uri: &arkret_wire::MimiRoomUri,
    ) -> ServiceResult<Option<coland_storage::MimiRoomBindingCurrentRecord>> {
        Ok(self.store().current_mimi_room_binding(room_uri).await?)
    }

    pub async fn agent_owner_direct_scope(
        &self,
        realm: &arkret_wire::RealmId,
        agent: &arkret_wire::AccountId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .agent_owner_direct_scope(realm, agent, controller)
            .await?)
    }

    pub async fn current_agent_result(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_wire::CurrentSelector,
    ) -> ServiceResult<Option<arkret_wire::CurrentState>> {
        Ok(self
            .store()
            .current_agent_result(realm_id, selector)
            .await?)
    }

    pub async fn realm_state_snapshot_material(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self.store().realm_state_snapshot_material(realm_id).await?)
    }

    pub async fn realm_state_snapshot_material_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self
            .store()
            .realm_state_snapshot_material_for_account(realm_id, account)
            .await?)
    }

    pub async fn account_continuation_heads_covered(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        minimum_heads: &[arkret_wire::CommitStreamHead],
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .account_continuation_heads_covered(realm_id, account, minimum_heads)
            .await?)
    }

    pub async fn direct_conversation_replica_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        pair_key: &arkret_wire::Hash,
        participants: &[arkret_wire::ActorId; 2],
    ) -> ServiceResult<Option<coland_storage::DirectConversationReplicaCut>> {
        Ok(self
            .store()
            .direct_conversation_replica_cut(realm_id, account, pair_key, participants)
            .await?)
    }

    pub async fn object_projection_lists_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
        )>,
    > {
        Ok(self
            .store()
            .object_projection_lists_for_actor(realm_id, actor, include_terminal)
            .await?)
    }

    pub async fn object_projection_delivery_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
            arkret_models_collaboration::sync_frames::current_states::AccountStateView,
        )>,
    > {
        Ok(self
            .store()
            .object_projection_delivery_for_actor(realm_id, actor, include_terminal)
            .await?)
    }

    /// The effective scope of a Strand `actor` currently reads from durable
    /// current, governed here or held as a verified replica.
    pub async fn visible_strand_scope_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        strand_id: &arkret_wire::StrandId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::ScopeRef>> {
        Ok(self
            .store()
            .visible_strand_scope_for_actor(realm_id, strand_id, actor)
            .await?)
    }

    /// Materialize, tenure-check, sign, capacity-check and issue one complete
    /// Snapshot to `account` in a single durable cut held by the store. The
    /// signature is made with the Station's current service method only while
    /// that cut proves `issuer` holds the Realm's governing term.
    pub async fn issued_snapshot_stream(
        &self,
        actor: &arkret_wire::ActorId,
        id: &arkret_wire::RealmSnapshotId,
    ) -> ServiceResult<Option<arkret_wire::StreamRef>> {
        Ok(self.store().issued_snapshot_stream(actor, id).await?)
    }
    pub async fn issue_realm_state_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .issue_realm_state_snapshot_for_account(realm_id, account, issuer, &sign)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn issue_stream_history_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        stream: &StreamRef,
        expected_membership: Option<&arkret_wire::StreamCommitId>,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
        };
        Ok(self
            .store()
            .issue_stream_history_snapshot_for_account(
                realm_id,
                account,
                issuer,
                stream,
                expected_membership,
                &sign,
            )
            .await?)
    }

    /// Sign only the complete exact-scope material proved for this Device by
    /// the owning store's current PCR/business transaction.
    pub async fn issue_realm_state_snapshot_for_applet_device(
        &self,
        endpoint: &coland_storage::AppletManagedDeviceScopeGuard,
        issuer: &DidCoreId,
        credential_expires_at: Timestamp,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .issue_realm_state_snapshot_for_applet_device(
                endpoint,
                issuer,
                credential_expires_at,
                &sign,
            )
            .await?)
    }

    /// Archive the original governing object after peer authority and
    /// cryptographic verification, without granting local signing authority.
    /// Return the retained original selected by the store's same-cut policy.
    pub async fn install_verified_account_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
    ) -> ServiceResult<RealmStateSnapshot> {
        coland_storage::enforce_inline_realm_state_snapshot_capacity(snapshot)?;
        Ok(self
            .store()
            .install_verified_account_snapshot(account, issuer, snapshot, minimum)
            .await?)
    }

    pub async fn install_verified_account_bootstrap_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
        genesis_original: &(
            arkret_wire::CommittedEventFullView,
            Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
        ),
    ) -> ServiceResult<RealmStateSnapshot> {
        coland_storage::enforce_inline_realm_state_snapshot_capacity(snapshot)?;
        Ok(self
            .store()
            .install_verified_account_bootstrap_snapshot(
                account,
                issuer,
                snapshot,
                minimum,
                genesis_original,
            )
            .await?)
    }

    /// Return the exact original object issued to `account`, after the store
    /// re-proves its disclosure at the read cut. A current head is never a
    /// substitute for a missing or no-longer-disclosable reference.
    pub async fn issued_realm_state_snapshot_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self
            .store()
            .issued_realm_state_snapshot_for_actor(realm_id, actor, snapshot_id, issuer)
            .await?)
    }

    pub async fn retained_project_history_candidate(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> ServiceResult<Option<arkret_wire::RealmStateSnapshot>> {
        Ok(self
            .store()
            .retained_project_history_candidate(realm_id, account, snapshot_id)
            .await?)
    }

    pub async fn issued_realm_state_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self
            .store()
            .issued_realm_state_snapshot(realm_id, account, snapshot_id, issuer)
            .await?)
    }

    /// Freeze one Account Realm-stream window at a single proved cut; see
    /// [`coland_storage::AuthorityCommitStore::freeze_account_realm_window`].
    /// The frozen head is issued to the Account with the Station's current
    /// service method, exactly like `/head`.
    pub async fn freeze_account_realm_window(
        &self,
        request: &coland_storage::AccountRealmWindowRequest,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<coland_storage::AccountRealmWindow>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .freeze_account_realm_window(request, &sign)
            .await?)
    }
    pub async fn freeze_owner_sidecar_window(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        request: &coland_storage::AccountRealmWindowRequest,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<coland_storage::AccountRealmWindow>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .freeze_owner_sidecar_window(reader, request, &sign)
            .await?)
    }

    pub async fn guard_owner_sidecar_frame(
        &self,
        publication: &coland_storage::OwnerSidecarWindowPublication,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ) -> ServiceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        Ok(self
            .store()
            .guard_owner_sidecar_frame(publication, reader, realm, issuer, entry)
            .await?)
    }
    pub async fn owner_sidecar_audience(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>> {
        Ok(self
            .store()
            .owner_sidecar_audience(reader, stream, issuer)
            .await?)
    }

    pub async fn owner_sidecar_visible_heads(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        minimum: &[arkret_wire::CommitStreamHead],
    ) -> ServiceResult<Vec<arkret_wire::CommitStreamHead>> {
        Ok(self
            .store()
            .owner_sidecar_visible_heads(reader, realm, issuer, minimum)
            .await?)
    }

    pub async fn owner_sidecar_history_material(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::RealmStateSnapshotMaterial> {
        Ok(self
            .store()
            .owner_sidecar_history_material(reader, stream, issuer)
            .await?)
    }

    pub async fn protected_blob_access(
        &self,
        scope: &arkret_wire::ScopeRef,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        reference: Option<&arkret_wire::BlobRef>,
        upload_encrypted: Option<bool>,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .protected_blob_access(scope, actor, endpoint, reference, upload_encrypted)
            .await?)
    }

    pub async fn sidecar_admissions(
        &self,
        account: &arkret_wire::AccountId,
        known: &std::collections::BTreeMap<String, u64>,
    ) -> ServiceResult<
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::SidecarAdmission>,
    > {
        Ok(self.store().sidecar_admissions(account, known).await?)
    }

    pub async fn private_sidecar_stream_listing(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::PrivateSidecarStreamListing> {
        Ok(self
            .store()
            .private_sidecar_stream_listing(reader, realm, issuer)
            .await?)
    }

    pub async fn private_sidecar_originals(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        events: &[arkret_wire::EventId],
        selectors: &[arkret_models_identity::SignerKeyQuerySelector],
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<coland_storage::PrivateSidecarOriginalDelivery> {
        Ok(self
            .store()
            .private_sidecar_originals(reader, realm, events, selectors, issuer)
            .await?)
    }
    pub async fn is_private_snapshot_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<bool> {
        Ok(self.store().is_private_snapshot_stream(stream).await?)
    }

    pub async fn owner_sidecar_history_head(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .owner_sidecar_history_head(reader, realm, stream, &reader.account().station_id, &sign)
            .await?)
    }

    pub async fn owner_sidecar_history_by_ref(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        Ok(self
            .store()
            .owner_sidecar_history_by_ref(reader, realm, stream, id, issuer)
            .await?)
    }

    /// The reserved basis of a frozen window, or `None` once the by-ref
    /// guarantee is lost and the stream must be re-emitted as preview only.
    pub async fn account_window_basis(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        window_cursor: &str,
        stream_ref: &arkret_wire::StreamRef,
        issuer: &DidCoreId,
        now_ms: i64,
    ) -> ServiceResult<
        Option<arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis>,
    > {
        Ok(self
            .store()
            .account_window_basis(realm_id, account, window_cursor, stream_ref, issuer, now_ms)
            .await?)
    }

    /// Keyset page over one independent commit stream.
    ///
    /// Paging uses a `stream_position` keyset inside one [`StreamRef`].
    /// The direction selects either the forward or backward side of a position;
    /// `truncated` indicates whether another page exists in that direction.
    pub async fn scan_stream(
        &self,
        request: &StreamScanRequestBody,
    ) -> ServiceResult<StreamScanResponseBody> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let outcome = self.store().scan_stream(request).await?;
        outcome.validate_for_request(request).map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan outcome: {error}"))
        })?;
        Ok(outcome)
    }

    /// `ak.self.committed_event.read.scan.v1`: authorization, readable
    /// interval, and page at one governing read cut. See
    /// [`coland_storage::AuthorityCommitStore::scan_stream_for_account`].
    pub async fn scan_stream_for_actor(
        &self,
        request: &StreamScanRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_actor(request, actor, issuer)
            .await?;
        if let coland_storage::AccountStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    pub async fn scan_stream_for_account(
        &self,
        request: &StreamScanRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_account(request, account, issuer)
            .await?;
        if let coland_storage::AccountStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    /// Own-PCR history uses current Human-device authority rather than an MLS join.
    pub async fn read_human_pcr_history_page(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        request: &StreamScanRequestBody,
        station: &DidCoreId,
    ) -> ServiceResult<coland_storage::HumanPcrHistoryRead<StreamScanResponseBody>> {
        request
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let result = self
            .store()
            .read_human_pcr_history_page(reader, request, station)
            .await?;
        if let coland_storage::HumanPcrHistoryRead::Ready { value, .. } = &result {
            value
                .validate_for_request(request)
                .map_err(|error| ServiceError::Internal(error.to_string()))?;
        }
        Ok(result)
    }

    pub async fn read_human_pcr_history_event(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        event_id: &arkret_wire::EventId,
        station: &DidCoreId,
    ) -> ServiceResult<coland_storage::HumanPcrHistoryRead<arkret_wire::CommittedEventView>> {
        let result = self
            .store()
            .read_human_pcr_history_event(reader, event_id, station)
            .await?;
        if let coland_storage::HumanPcrHistoryRead::Ready { value, .. } = &result {
            value
                .validate_shape()
                .map_err(|error| ServiceError::Internal(error.to_string()))?;
            if value.commit().event_ref != *event_id {
                return Err(ServiceError::Internal(
                    "PCR original differs from the requested Event".into(),
                ));
            }
        }
        Ok(result)
    }

    pub async fn agent_history_blob(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        realm: Option<&arkret_wire::RealmId>,
        reference: &arkret_wire::BlobRef,
    ) -> ServiceResult<coland_storage::HumanPcrHistoryRead<()>> {
        Ok(self
            .store()
            .agent_history_blob(reader, realm, reference)
            .await?)
    }

    /// `ak.peer.committed_event.read.scan.v1`: the authenticated peer's
    /// replication right, interval, and page at one governing read cut. See
    /// [`coland_storage::AuthorityCommitStore::scan_stream_for_peer`].
    /// The committed Event `event_id` when `peer` holds the replication right
    /// on it at this governing cut (`federation.md` §4.1.1).
    pub async fn committed_event_for_peer(
        &self,
        event_id: &arkret_wire::EventId,
        peer: &DidCoreId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .committed_event_for_peer(event_id, peer, issuer)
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

    /// `ak.self.committed_event.resource.get.v1` on an ordinary Realm's Realm
    /// stream. See
    /// [`coland_storage::AuthorityCommitStore::committed_event_for_member`].
    pub async fn committed_event_for_member(
        &self,
        event_id: &arkret_wire::EventId,
        caller: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::MemberCommittedEventRead> {
        Ok(self
            .store()
            .committed_event_for_member(event_id, caller, issuer)
            .await?)
    }

    pub async fn prepare_hosted_agent_history(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        scan: &arkret_wire::StreamScanRequestBody,
        session: &arkret_wire::SessionGrantId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<(
        arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        Box<dyn coland_storage::HostedAgentHistoryRead>,
    )> {
        Ok(self
            .store()
            .prepare_hosted_agent_history(account, station, scan, session, input)
            .await?)
    }

    pub async fn project_head_destination(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::DidCoreId>> {
        Ok(self.store().project_head_destination(realm, actor).await?)
    }

    pub async fn observe_project_heads(
        &self,
        governor: &arkret_wire::DidCoreId,
        response: &arkret_models_kernel::authority_commit::ProjectHeadFreshness,
        deadline: std::time::Instant,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .observe_project_heads(governor, response, deadline)
            .await?)
    }

    pub async fn project_heads(
        &self,
        realms: &[arkret_wire::RealmId],
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<Option<(u64, arkret_wire::CommitStreamHead)>>> {
        Ok(self.store().project_heads(realms, peer, issuer).await?)
    }

    pub async fn scan_for_remote_owned_agent(
        &self,
        request: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        peer: &DidCoreId,
        governor: &DidCoreId,
    ) -> ServiceResult<(
        arkret_wire::StreamScanResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        request
            .validate_binding()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        Ok(self
            .store()
            .scan_for_remote_owned_agent(request, peer, governor)
            .await?)
    }

    pub async fn scan_stream_for_peer(
        &self,
        request: &StreamScanRequestBody,
        peer: &DidCoreId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::PeerStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_peer(request, peer, issuer)
            .await?;
        if let coland_storage::PeerStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    /// `ak.self.realm_stream.read.list.v1`: stream set, heads and floors at one
    /// governing read cut. See
    /// [`coland_storage::AuthorityCommitStore::list_realm_streams_for_account`].
    pub async fn list_realm_streams_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountRealmStreamList> {
        let listing = self
            .store()
            .list_realm_streams_for_account(realm_id, account, issuer)
            .await?;
        if let coland_storage::AccountRealmStreamList::Listed(streams) = &listing {
            arkret_wire::RealmStreamPage::validate_rows(realm_id, streams).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid realm stream list: {error}"))
            })?;
        }
        Ok(listing)
    }

    pub async fn realm_stream_subscription_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountRealmStreamAuthorizationCut> {
        let cut = self
            .store()
            .realm_stream_subscription_cut(realm_id, account, issuer)
            .await?;
        if let coland_storage::AccountRealmStreamList::Listed(streams) = &cut.listing {
            arkret_wire::RealmStreamPage::validate_rows(realm_id, streams)
                .map_err(|e| crate::ServiceError::Internal(e.to_string()))?;
            if cut
                .history_digest
                .as_ref()
                .is_none_or(|digest| digest.is_empty())
            {
                return Err(crate::ServiceError::Internal(
                    "subscription cut omits history binding".to_owned(),
                ));
            }
        }
        Ok(cut)
    }

    /// `ak.self.current_state.read.exact.v1` at one governing read cut. The
    /// answer is checked against the exact request and the cut's generation
    /// before it can leave the Station.
    pub async fn exact_current_state_for_actor(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<ExactCurrentStateReadResponseBody>>
    {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid exact current-state request: {error}"
            ))
        })?;
        let read = self
            .store()
            .exact_current_state_for_actor(request, actor, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            let generation = match outcome {
                ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::Present {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation,
                    ..
                } => *governance_generation,
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| {
                    crate::ServiceError::Internal(format!(
                        "invalid exact current-state outcome: {error}"
                    ))
                })?;
        }
        Ok(read)
    }

    pub async fn exact_current_state_for_account(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<ExactCurrentStateReadResponseBody>>
    {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid exact current-state request: {error}"
            ))
        })?;
        let read = self
            .store()
            .exact_current_state_for_account(request, account, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            let generation = match outcome {
                ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::Present {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation,
                    ..
                } => *governance_generation,
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| {
                    crate::ServiceError::Internal(format!(
                        "invalid exact current-state outcome: {error}"
                    ))
                })?;
        }
        Ok(read)
    }

    /// `ak.self.strand.watch.read.current.v1` at one governing read cut.
    pub async fn strand_watch_current_for_account(
        &self,
        request: &WatchCellKey,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<WatchCellRead>> {
        let read = self
            .store()
            .strand_watch_current_for_account(request, account, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid watch-current outcome: {error}"))
            })?;
        }
        Ok(read)
    }

    /// Visibility and accepted media service anchor behind
    /// `ak.self.media_service_binding.read.resolve.v1`.
    pub async fn media_service_anchor_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::MediaServiceAnchorRead> {
        Ok(self
            .store()
            .media_service_anchor_for_account(realm_id, account, issuer)
            .await?)
    }

    pub async fn stage_agent_control_source(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        dependency: &arkret_models_identity::AgentSignerDependency,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> ServiceResult<()> {
        self.store()
            .stage_agent_control_source(full, dependency, history)
            .await
            .map_err(Into::into)
    }

    pub async fn prepare_agent_origin_state(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<arkret_models_identity::AgentAuthorityState> {
        Ok(self.store().prepare_agent_origin_state(event, at).await?)
    }

    pub async fn agent_origin_controller_gate_request(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::AgentAuthorityState,
    ) -> ServiceResult<arkret_wire::RequestId> {
        Ok(self
            .store()
            .agent_origin_controller_gate_request(event, evidence)
            .await?)
    }

    pub async fn retain_agent_forward_evidence_at_same_cut(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::AgentProducerEvidence,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .retain_agent_forward_evidence_at_same_cut(event, evidence, at)
            .await?)
    }

    pub async fn handoff_originals(
        &self,
        realm_id: &arkret_wire::RealmId,
        through_generation: u64,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        // A retry still verifies the outgoing frozen cut even when the new
        // Station has already appended its own accepted Events.
        let mut originals = self.store().handoff_originals(realm_id).await?;
        originals.retain(|full| full.commit.governance_generation <= through_generation);
        Ok(originals)
    }

    pub async fn organization_pcr_governance_change_original(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
        source: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        Ok(self
            .store()
            .organization_pcr_governance_change_original(request, source)
            .await?)
    }

    pub async fn admit_organization_pcr_governance_change(
        &self,
        write: &coland_storage::OrganizationPcrGovernanceChangeAdmissionWrite,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        Ok(self
            .store()
            .admit_organization_pcr_governance_change(write)
            .await?)
    }

    /// Prepare only the signed native candidate. The dedicated PG unit must
    /// recheck Org authority, real external producer, root/head and current
    /// source before installing it. No ordinary local Device fact is inferred.
    pub async fn prepare_organization_pcr_governance_change_transaction(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityCommitTransaction> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?;
        event
            .validate_for_submit_structural()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        if event.kind != arkret_wire::EventKind::RealmGovernanceStationChange
            || event.scope_ref
                != (arkret_wire::ScopeRef::Realm {
                    realm_id: event_realm_id.clone(),
                })
        {
            return Err(ServiceError::SchemaViolation(
                "native change preparation requires its one Realm Event".into(),
            ));
        }
        let authority = self
            .store()
            .current_authority(&event_realm_id)
            .await?
            .ok_or_else(|| ServiceError::Conflict("Realm authority is unavailable".into()))?;
        if &authority.service_id != local_service_id {
            return Err(ServiceError::Conflict(
                "this Station is not the current Realm authority".into(),
            ));
        }
        let stream = StreamRef::Realm {
            realm_id: event_realm_id.clone(),
        };
        let (head, head_committed_at) = self
            .store()
            .stream_head_with_committed_at(&stream)
            .await?
            .ok_or_else(|| ServiceError::Conflict("native PCR head is unavailable".into()))?;
        let committed_at =
            coland_storage::clamp_monotonic_committed_at(committed_at, Some(head_committed_at))?;
        let commit = build_signed_event_commit(
            event,
            &authority,
            Some(&head),
            verification_method,
            signing_key,
            committed_at,
            None,
        )?;
        let transaction = AuthorityCommitTransaction {
            expected_authority: authority,
            event: event.clone(),
            commit,
            producer_signer_fact: None,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: self.recipient_queue_capacity,
        };
        transaction
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        Ok(transaction)
    }

    pub async fn admit_pcr_governance_change(
        &self,
        transaction: &AuthorityCommitTransaction,
    ) -> ServiceResult<AuthorityCommitWriteOutcome> {
        Ok(self
            .store()
            .admit_pcr_governance_change(transaction)
            .await?)
    }

    pub async fn install_handoff(
        &self,
        request: &AuthorityRealmAuthorityHandoffRequestBody,
    ) -> ServiceResult<()> {
        request.validate_shape().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid authority handoff: {error}"))
        })?;
        let held = self
            .store()
            .authority_handoffs(&request.handoff.realm_id)
            .await?;
        let prior = request
            .authority_bundle
            .authority_transitions
            .iter()
            .take(
                request
                    .authority_bundle
                    .authority_transitions
                    .len()
                    .saturating_sub(1),
            )
            .map(|transition| transition.handoff.clone())
            .collect::<Vec<_>>();
        if held != prior
            && held
                != request
                    .authority_bundle
                    .authority_transitions
                    .iter()
                    .map(|transition| transition.handoff.clone())
                    .collect::<Vec<_>>()
        {
            return Err(crate::ServiceError::SchemaViolation(
                "handoff requires the complete exact installed authority history".into(),
            ));
        }
        let source = &request.private_state;
        let management = arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest {
            realm_id: source.realm_id.clone(),
            governance_generation: source.governance_generation,
            final_stream_heads_digest: source.final_stream_heads_digest.clone(),
            nonce: source.nonce.clone(),
            state_digest: source.state_digest.clone(),
        };
        self.store()
            .install_handoff_with_private_state(
                &request.handoff,
                &request.final_stream_heads,
                &request.snapshot,
                &management,
            )
            .await?;
        Ok(())
    }

    pub async fn latest_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self.store().latest_snapshot(realm_id).await?)
    }

    /// Build the bundle at one consistent authority cut. A concurrent Commit
    /// that moves the Realm stream head, or a handoff, while the bundle is
    /// assembled only means that cut is gone: the bundle is rebuilt at the
    /// newer cut. Persistent churn is a retryable `temporarily_unavailable`,
    /// never a conflict the caller could not resolve.
    pub async fn authority_bundle(
        &self,
        request: &RealmAuthorityBundleRequestBody,
        local_service_id: &DidCoreId,
        current_route_record: arkret_wire::AuthenticatedServiceResolution,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        issued_at: Timestamp,
    ) -> ServiceResult<RealmAuthorityBundle> {
        request
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        for _ in 0..AUTHORITY_BUNDLE_CUT_ATTEMPTS {
            if let Some(bundle) = self
                .authority_bundle_at_current_cut(
                    request,
                    local_service_id,
                    current_route_record.clone(),
                    verification_method.clone(),
                    signing_key,
                    issued_at,
                )
                .await?
            {
                return Ok(bundle);
            }
        }
        Err(ServiceError::Conflict(format!(
            "{}: Realm authority kept changing while building the bundle",
            coland_storage::ConflictCode::TemporarilyUnavailable
        )))
    }

    /// One bundle attempt; `None` when the authority cut moved underneath it.
    async fn authority_bundle_at_current_cut(
        &self,
        request: &RealmAuthorityBundleRequestBody,
        local_service_id: &DidCoreId,
        current_route_record: arkret_wire::AuthenticatedServiceResolution,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        issued_at: Timestamp,
    ) -> ServiceResult<Option<RealmAuthorityBundle>> {
        let authority = self
            .store()
            .current_authority(&request.realm_id)
            .await?
            .ok_or_else(|| ServiceError::NotFound("Realm authority is unavailable".to_owned()))?;
        if &authority.service_id != local_service_id {
            return Err(ServiceError::NotFound(
                "no current authority bundle is available for this Realm here".to_owned(),
            ));
        }
        let stream_ref = StreamRef::Realm {
            realm_id: request.realm_id.clone(),
        };
        let scan = self
            .scan_stream(&StreamScanRequestBody {
                stream_ref: stream_ref.clone(),
                direction: StreamScanDirection::After(None),
                limit: 1,
            })
            .await?;
        let first = scan.committed_events.first().ok_or_else(|| {
            ServiceError::NotFound("Realm genesis Commit is unavailable".to_owned())
        })?;
        let genesis_commit = first.commit().clone();
        let genesis_event = self
            .store()
            .committed_event(&genesis_commit.event_ref)
            .await?
            .ok_or_else(|| ServiceError::Internal("Realm genesis Event is missing".to_owned()))?
            .event;
        // Candidate selection chooses the verifier, never Organization authority.
        // Its unique reader rechecks the immutable accepted whole native source.
        let producer_signer_fact = if matches!(
            arkret_wire::GenesisGovernance::from_genesis(&genesis_event)
                .map_err(|error| ServiceError::Internal(error.to_string()))?,
            arkret_wire::GenesisGovernance::Organization
        ) {
            let source = self
                .store()
                .producer_signer_fact(&genesis_event, &genesis_commit)
                .await?
                .ok_or_else(|| {
                    ServiceError::Conflict(
                        "temporarily_unavailable: original Org Genesis source is missing".into(),
                    )
                })?;
            let HistoricalProducerSignerFact::OrganizationGenesis(source) = source else {
                return Err(ServiceError::Internal(
                    "Org Genesis has another producer source class".into(),
                ));
            };
            Some(source)
        } else {
            None
        };
        let handoffs = self.store().authority_handoffs(&request.realm_id).await?;
        let mut authority_transitions = Vec::with_capacity(handoffs.len());
        for handoff in handoffs {
            let pair = self
                .store()
                .committed_event(&handoff.change_event_ref)
                .await?
                .ok_or_else(|| {
                    ServiceError::Internal("authority change Event is missing".to_owned())
                })?;
            if pair.commit.commit_id != handoff.change_commit_id {
                return Err(ServiceError::Internal(
                    "authority change Commit does not match handoff".to_owned(),
                ));
            }
            authority_transitions.push(RealmAuthorityTransition {
                change_event: pair.event,
                change_commit: pair.commit,
                handoff,
            });
        }
        let realm_stream_head = self
            .store()
            .stream_head(&stream_ref)
            .await?
            .ok_or_else(|| ServiceError::Internal("Realm stream head is missing".to_owned()))?;
        let issued_at = arkret_canonical::normalize_timestamp_canonical(issued_at);
        let expires_at = issued_at + jiff::SignedDuration::from_secs(60);
        let mut current_assertion = RealmAuthorityCurrentAssertion {
            realm_id: request.realm_id.clone(),
            current_generation: authority.generation,
            current_service_id: authority.service_id.clone(),
            last_handoff_ref: authority.last_handoff_ref.clone(),
            realm_stream_head: realm_stream_head.clone(),
            nonce: request.nonce.clone(),
            expires_at,
            signature: unsigned_proof_slot(
                DetachedSignatureContext::RealmAuthorityCurrentAssertion,
                verification_method.clone(),
                issued_at,
            ),
        };
        current_assertion.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::unsigned_value(&current_assertion, &["signature"])
                .map_err(|error| ServiceError::Internal(error.to_string()))?,
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            verification_method,
            issued_at,
            signing_key,
        )
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
        let bundle = RealmAuthorityBundle {
            realm_id: request.realm_id.clone(),
            genesis_event,
            genesis_commit,
            producer_signer_fact,
            authority_transitions,
            current_route_record,
            current_assertion,
        };
        bundle
            .validate_for_request(request, issued_at)
            .map_err(|error| ServiceError::Internal(error.to_string()))?;
        if self.store().current_authority(&request.realm_id).await? != Some(authority)
            || self.store().stream_head(&stream_ref).await?
                != Some(bundle.current_assertion.realm_stream_head.clone())
        {
            return Ok(None);
        }
        Ok(Some(bundle))
    }
}

/// Bundle builds attempted before a moving authority cut is reported as
/// `temporarily_unavailable`.
const AUTHORITY_BUNDLE_CUT_ATTEMPTS: usize = 4;

/// Wrap one `authority_forward` admission result in its closed branch.
fn authority_forward_outcome(
    outcome: AuthoritySubmitResponseBody,
) -> ServiceResult<PeerAuthoritySubmitResponseBody> {
    let outcome =
        PeerAuthoritySubmitResponseBody::AuthorityForward(PeerAuthorityForwardResponseBody {
            branch: AuthorityForwardBranch::AuthorityForward,
            response_body:
                arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::Ordinary(
                    outcome,
                ),
        });
    outcome.validate().map_err(|error| {
        ServiceError::Internal(format!(
            "authority_forward produced an invalid outcome: {error}"
        ))
    })?;
    Ok(outcome)
}

/// HTTP-facing protocol port.
///
/// The concrete Station implementation performs authorization and signing.
/// Self submissions carry the authenticated session through the service
/// boundary so authorization cannot be inferred from the Event body alone.
/// HTTP validates/deserializes current SDK DTOs before delegating.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthenticatedPeerContext {
    /// Identity obtained from the verified peer HTTP Message Signature and
    /// its bound source-service-id header, never from the submission body.
    pub source_service_id: DidCoreId,
    /// Authenticated HTTP request metadata, never supplied by the peer body.
    pub replay_receipt: Option<coland_storage::IdempotencyRecord>,
}

#[async_trait]
pub trait AuthorityProtocolPort: Send + Sync {
    /// The caller supplies the mounted native transport identity, never a Session.
    /// Each implemented domain still owns its source, current and atomic gates.
    async fn submit_managed_device(
        &self,
        _metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        _authority: &coland_storage::AppletManagedDeviceAuthority,
        _request: SelfAuthoritySubmitRequestBody,
    ) -> ServiceResult<SelfAuthoritySubmitResponseBody> {
        Err(ServiceError::UnsupportedEventKind(
            "managed Device submission has no accepting domain unit".into(),
        ))
    }

    async fn submit_self_event(
        &self,
        session: &crate::identity::SessionIdentityState,
        request: EventAdmissionSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody>;

    /// An accepted MLS result is forbidden until the MLS state, every Welcome,
    /// and its authority Commit are visible through one transaction.
    async fn submit_self_mls(
        &self,
        session: &crate::identity::SessionIdentityState,
        request: MlsCommitSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody>;

    async fn submit_self_direct_conversation_founding(
        &self,
        _session: &crate::identity::SessionIdentityState,
        _request: DirectConversationFoundingUnitSubmission,
    ) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
        Err(crate::ServiceError::internal(
            "Direct Conversation founding is not connected to the authority transaction path",
        ))
    }

    async fn submit_self_ordinary_realm_bootstrap(
        &self,
        _session: &crate::identity::SessionIdentityState,
        _request: OrdinaryRealmBootstrapUnitSubmission,
        _exact_request_body: &[u8],
    ) -> ServiceResult<OrdinaryRealmBootstrapAcceptanceOutcome> {
        Err(crate::ServiceError::internal(
            "ordinary Realm bootstrap is not connected to the authority transaction path",
        ))
    }

    async fn submit_self_membership_compensation(
        &self,
        _session: &crate::identity::SessionIdentityState,
        _request: MembershipCompensationUnitSubmission,
    ) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
        Err(crate::ServiceError::internal(
            "membership compensation is not connected to the authority transaction path",
        ))
    }

    /// Closed self-endpoint dispatcher. It validates both sides at the service
    /// boundary so a handler cannot return the response branch for a different
    /// request or degrade an aggregate into a partial ordinary outcome.
    async fn submit_self(
        &self,
        session: &crate::identity::SessionIdentityState,
        request: SelfAuthoritySubmitRequestBody,
        exact_request_body: &[u8],
    ) -> ServiceResult<SelfAuthoritySubmitResponseBody> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid self authority submission: {error}"
            ))
        })?;
        let outcome = match request.clone() {
            SelfAuthoritySubmitRequestBody::Event(value) => {
                SelfAuthoritySubmitResponseBody::Ordinary(
                    self.submit_self_event(session, value).await?,
                )
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => {
                SelfAuthoritySubmitResponseBody::Ordinary(
                    self.submit_self_mls(session, value).await?,
                )
            }
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(value) => {
                SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                    self.submit_self_ordinary_realm_bootstrap(session, value, exact_request_body)
                        .await?,
                )
            }
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(value) => {
                SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                    self.submit_self_direct_conversation_founding(session, value)
                        .await?,
                )
            }

            SelfAuthoritySubmitRequestBody::MembershipCompensation(value) => {
                SelfAuthoritySubmitResponseBody::MembershipCompensation(
                    self.submit_self_membership_compensation(session, value)
                        .await?,
                )
            }
        };
        outcome.validate_for_request(&request).map_err(|error| {
            crate::ServiceError::Internal(format!(
                "self authority dispatcher produced an invalid outcome: {error}"
            ))
        })?;
        Ok(outcome)
    }

    /// `authority_forward` of one ordinary Event to this governance Station.
    ///
    /// The implementation owns the whole branch order: an exact duplicate
    /// Event returns its original outcome first, then the Event-decided
    /// `producer_device_evidence` rule is enforced, then a cross-Station
    /// human-device producer is verified from that evidence before admission.
    async fn submit_peer_authority_forward_event(
        &self,
        _peer: &AuthenticatedPeerContext,
        _request: PeerAuthorityForwardEventRequestBody,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        Err(crate::ServiceError::internal(
            "authority_forward admission is not connected to this Station",
        ))
    }

    /// `authority_forward` of one MLS Commit submission; the Commit Event's
    /// producer decides the evidence rule exactly as for an ordinary Event.
    async fn submit_peer_authority_forward_mls(
        &self,
        _peer: &AuthenticatedPeerContext,
        _request: PeerAuthorityForwardMlsRequestBody,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        Err(crate::ServiceError::internal(
            "authority_forward MLS admission is not connected to this Station",
        ))
    }

    async fn submit_peer_committed_replication(
        &self,
        _peer: &AuthenticatedPeerContext,
        _request: PeerCommittedReplicationRequestBody,
    ) -> ServiceResult<PeerCommittedReplicationResponseBody> {
        Err(crate::ServiceError::internal(
            "committed replication is not connected to durable replica persistence",
        ))
    }

    async fn submit_peer_direct_conversation_founding(
        &self,
        _peer: &AuthenticatedPeerContext,
        _request: DirectConversationFoundingFederationSubmission,
        _bundles: &[arkret_wire::EndpointAuthBundleEntry],
    ) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
        Err(crate::ServiceError::internal(
            "peer Direct Conversation founding is not connected to atomic materialization",
        ))
    }

    async fn submit_peer_forward_direct(
        &self,
        peer: &AuthenticatedPeerContext,
        request:Box<arkret_models_collaboration::authority_commit::PeerAuthorityForwardDirectConversationRequestBody>,
    ) -> ServiceResult<
        arkret_models_kernel::authority_commit::DirectConversationFoundingAcceptanceOutcome,
    >;

    async fn submit_peer_forward_compensation(
        &self,
        peer: &AuthenticatedPeerContext,
        request: arkret_models_kernel::authority_commit::PeerAuthorityForwardCompensationRequestBody,
    ) -> ServiceResult<MembershipCompensationAcceptanceOutcome>;

    async fn submit_peer_membership_compensation(
        &self,
        _peer: &AuthenticatedPeerContext,
        _request: MembershipCompensationFederationSubmission,
        _bundles: &[arkret_wire::EndpointAuthBundleEntry],
    ) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
        Err(crate::ServiceError::internal(
            "peer membership compensation is not connected to atomic materialization",
        ))
    }

    /// Dispatch the closed peer carrier.
    ///
    /// `authority_forward` validates inside its branch, because an exact
    /// duplicate Event answers with its original outcome before the evidence
    /// rule and freshness are judged (device-lifecycle §8.2.2). Its outcome is
    /// therefore checked for shape and branch only. The other branches are
    /// validated as a whole before any work.
    async fn submit_peer(
        &self,
        peer: &AuthenticatedPeerContext,
        request: PeerAuthoritySubmitRequestBody,
    ) -> ServiceResult<PeerAuthoritySubmitResponseBody> {
        match request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(value) => {
                let outcome = self
                    .submit_peer_authority_forward_event(peer, value)
                    .await?;
                return authority_forward_outcome(outcome);
            }

            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(value) => {
                let outcome = self.submit_peer_authority_forward_mls(peer, value).await?;
                return authority_forward_outcome(outcome);
            }
            _ => {}
        }
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid peer authority submission: {error}"
            ))
        })?;
        let outcome = match request.clone() {
            PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(_)
            | PeerAuthoritySubmitRequestBody::AuthorityForwardMls(_) => {
                return Err(crate::ServiceError::internal(
                    "authority_forward is dispatched before whole-request validation",
                ));
            }
            PeerAuthoritySubmitRequestBody::AuthorityForwardDirectConversation(value) => {
                let outcome = self.submit_peer_forward_direct(peer, value).await?;
                PeerAuthoritySubmitResponseBody::AuthorityForward(PeerAuthorityForwardResponseBody {
                    branch: AuthorityForwardBranch::AuthorityForward,
                    response_body: arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::DirectConversationFounding(Box::new(outcome)),
                })
            }
            PeerAuthoritySubmitRequestBody::AuthorityForwardCompensation(value) => {
                let outcome = self.submit_peer_forward_compensation(peer, value).await?;
                PeerAuthoritySubmitResponseBody::AuthorityForward(PeerAuthorityForwardResponseBody {
                    branch: AuthorityForwardBranch::AuthorityForward,
                    response_body: arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::MembershipCompensation(outcome),
                })
            }
            PeerAuthoritySubmitRequestBody::CommittedReplication(value) => {
                PeerAuthoritySubmitResponseBody::CommittedReplication(
                    self.submit_peer_committed_replication(peer, value).await?,
                )
            }
            PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(value) => {
                let branch = value.branch;
                let unit = match value.unit {
                    PeerRegisteredAtomicUnit::DirectConversationFounding(unit) => {
                        RegisteredAtomicUnitAdmissionOutcome::DirectConversationFounding(
                            self.submit_peer_direct_conversation_founding(
                                peer,
                                unit,
                                &value.endpoint_auth_bundles,
                            )
                            .await?,
                        )
                    }

                    PeerRegisteredAtomicUnit::MembershipCompensation(unit) => {
                        RegisteredAtomicUnitAdmissionOutcome::MembershipCompensation(
                            self.submit_peer_membership_compensation(
                                peer,
                                unit,
                                &value.endpoint_auth_bundles,
                            )
                            .await?,
                        )
                    }
                };
                PeerAuthoritySubmitResponseBody::RegisteredAtomicUnit(
                    PeerRegisteredAtomicUnitResponseBody {
                        branch,
                        outcome: unit,
                    },
                )
            }
        };
        outcome.validate_for_request(&request).map_err(|error| {
            crate::ServiceError::Internal(format!(
                "peer authority dispatcher produced an invalid outcome: {error}"
            ))
        })?;
        Ok(outcome)
    }

    /// `ak.self.committed_event.read.scan.v1` for the authenticated Account.
    async fn scan_stream_for_account(
        &self,
        account: &arkret_wire::AccountId,
        request: StreamScanRequestBody,
    ) -> ServiceResult<coland_storage::AccountStreamScan>;

    /// `ak.peer.committed_event.read.scan.v1` for the authenticated peer
    /// Station; its identity comes only from the verified transport.
    async fn scan_stream_for_peer(
        &self,
        peer: &AuthenticatedPeerContext,
        request: StreamScanRequestBody,
    ) -> ServiceResult<coland_storage::PeerStreamScan>;

    async fn authority_bundle(
        &self,
        request: RealmAuthorityBundleRequestBody,
    ) -> ServiceResult<RealmAuthorityBundle>;

    async fn install_authority_handoff(
        &self,
        peer: &AuthenticatedPeerContext,
        request: AuthorityRealmAuthorityHandoffRequestBody,
    ) -> ServiceResult<RealmAuthorityHandoff>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_commit_identity_and_signature_cover_the_closed_body() {
        let genesis_event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x11; 32]);
        let realm_id = arkret_wire::RealmId::from_event_id(&genesis_event);
        let service_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();
        let event = arkret_wire::test_support::raw_event_at(
            arkret_wire::EventKind::MessageCreate.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            service_id.clone(),
            serde_json::json!({"body": "atomic admission"}),
            "2026-09-20T08:00:00.123Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
        )
        .unwrap();
        let authority = CurrentRealmAuthority {
            realm_id,
            generation: 3,
            service_id,
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                genesis_event,
            ),
            last_handoff_ref: None,
        };
        let signing_key = SigningKey::from_bytes(&[0x44; 32]);
        let committed_at = "2026-09-20T08:00:01.456789Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let commit = build_signed_event_commit(
            &event,
            &authority,
            None,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            committed_at,
            None,
        )
        .unwrap();

        commit.validate_content_address().unwrap();
        assert_eq!(
            serde_json::to_value(&commit).unwrap()["governance_generation"],
            "3"
        );
        assert_eq!(commit.stream_position, 0);
        assert!(commit.previous_commit_ref.is_none());
        assert_eq!(commit.committed_at.subsec_nanosecond() / 1000, 456_000);
        let verifying_material = arkret_signatures::proof::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        };
        let unsigned = arkret_canonical::unsigned_value(&commit, &["signature"]).unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &unsigned,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &verifying_material,
        )
        .expect("the signature must seal the exact wire Commit minus signature");
        let replay = build_signed_event_commit(
            &event,
            &authority,
            None,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            committed_at,
            None,
        )
        .unwrap();
        assert_eq!(commit, replay, "same closed input must produce one Commit");

        let whole_second = "2026-09-20T08:00:02Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let commit = build_signed_event_commit(
            &event,
            &authority,
            None,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            whole_second,
            None,
        )
        .unwrap();
        let unsigned = arkret_canonical::unsigned_value(&commit, &["signature"]).unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &unsigned,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &verifying_material,
        )
        .expect("whole-second Commit must seal the exact wire body");

        let near_ceiling = CommitStreamHead {
            stream_ref: commit.stream_ref.clone(),
            stream_position: 9_007_199_254_740_990,
            commit_id: commit.commit_id.clone(),
        };
        let ceiling_commit = build_signed_event_commit(
            &event,
            &authority,
            Some(&near_ceiling),
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            committed_at,
            None,
        )
        .unwrap();
        assert_eq!(ceiling_commit.stream_position, 9_007_199_254_740_991);

        let at_ceiling = CommitStreamHead {
            stream_ref: commit.stream_ref.clone(),
            stream_position: 9_007_199_254_740_991,
            commit_id: ceiling_commit.commit_id.clone(),
        };
        let err = build_signed_event_commit(
            &event,
            &authority,
            Some(&at_ceiling),
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            committed_at,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ServiceError::Conflict(ref msg) if msg.starts_with("failed_precondition:")),
            "expected failed_precondition conflict at JSON safe stream position ceiling, got {err:?}"
        );
    }

    #[test]
    fn signed_snapshot_identity_and_signature_cover_the_closed_body() {
        let genesis_event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x21; 32]);
        let realm_id = arkret_wire::RealmId::from_event_id(&genesis_event);
        let stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let material = coland_storage::RealmStateSnapshotMaterial {
            purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
            history_basis: None,
            realm_id: realm_id.clone(),
            governance_generation: 4,
            visible_stream_heads: vec![arkret_wire::CommitStreamHead {
                stream_ref: stream_ref.clone(),
                stream_position: 7,
                commit_id: arkret_wire::StreamCommitId::from_digest([0x22; 32]),
            }],
            current_state_entries: vec![arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmPolicyBundle,
                revision: arkret_wire::CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([0x22; 32]),
                    stream_position: 7,
                },
                value: serde_json::json!({"policy": "closed"}),
            }],
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: arkret_wire::HistoryAccess::AllHistoryForCurrentMembers,
                stream_floors: vec![arkret_wire::StreamHistoryFloor {
                    stream_ref,
                    oldest_position: 2,
                }],
            },
        };
        let signing_key = SigningKey::from_bytes(&[0x45; 32]);
        let created_at = "2026-09-22T08:00:01.456789Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let snapshot = build_signed_realm_state_snapshot(
            &material,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            created_at,
        )
        .unwrap();

        assert_eq!(snapshot.created_at.subsec_nanosecond() / 1000, 456_000);
        let identity =
            arkret_canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"]).unwrap();
        assert_eq!(identity["governance_generation"], "4");
        let expected_id =
            arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&identity).unwrap(),
            ));
        assert_eq!(snapshot.snapshot_id, expected_id);
        let verifying_material = arkret_signatures::proof::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        };
        let unsigned = arkret_canonical::unsigned_value(&snapshot, &["signature"]).unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &unsigned,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &verifying_material,
        )
        .expect("the signature must seal the exact wire Snapshot minus signature");

        let whole_second = "2026-09-22T08:00:02Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let snapshot = build_signed_realm_state_snapshot(
            &material,
            DidUrl::new("did:web:station.example#station-signing").unwrap(),
            &signing_key,
            whole_second,
        )
        .unwrap();
        let unsigned = arkret_canonical::unsigned_value(&snapshot, &["signature"]).unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &unsigned,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &verifying_material,
        )
        .expect("whole-second Snapshot must seal the exact wire body");
    }
}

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
use coland_storage::authority_ports::*;
use coland_storage::{
    AuthorityCommitTransaction, AuthorityCommitWriteOutcome, CurrentRealmAuthority,
    ForwardAttemptStatus, OrdinaryRealmBootstrapCommitOutcome, OrdinaryRealmBootstrapCommitUnit,
    PcrGenesisCommitOutcome, PcrGenesisCommitUnit, QueuedEventRecord, SelfProducerCommitGuard,
    WatchCellKey, WatchCellRead,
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

/// Verify all three genesis Event signatures against keys pinned by the exact
/// registration anchor and founding device descriptor, never current DID
/// resolution. The Account Authority freezes the lease before the handoff.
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
        (
            submission.genesis_unit.initial_policy(),
            device_method.as_str(),
            &device_key,
        ),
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
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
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

mod port_actor_control;
mod port_forward;
mod port_founding;
mod port_handoff;
mod port_history;
mod port_media;
mod port_membership;
mod port_mls;
mod port_producer;
mod port_replica;
mod port_sidecar;
mod port_snapshot;
mod port_stream_commit;

impl AuthorityCommitApplication {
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

    fn store(&self) -> &dyn AuthorityCommitStore {
        self.persistence.authority_commit_store()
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
        submission.validate().map_err(|error| {
            ServiceError::protocol(arkret_wire::ErrorCode::SchemaViolation, error.to_string())
        })?;
        let mut device_authorization: Option<AccountDeviceHistoricalSignerFact> = None;
        let mut previous_head: Option<CommitStreamHead> = None;
        let mut transactions = Vec::with_capacity(4);
        for (index, submitted) in submission.events.iter().enumerate() {
            let fact = match forwarded.map(|admission| &admission.producers[index]) {
                Some(coland_storage::DirectForwardProducer::Device(source)) => {
                    Some(source.producer_signer_fact.clone())
                }
                Some(coland_storage::DirectForwardProducer::Agent(_)) => None,
                None => {
                    self.store()
                        .prepare_account_device_signer_fact(&submitted.event, committed_at)
                        .await?
                }
            };
            if let Some(current) = &fact {
                if device_authorization.is_none() && index == 0 {
                    device_authorization = Some(current.clone());
                }
                if !device_authorization.as_ref().is_some_and(|first| {
                    arkret_models_collaboration::authority_commit::same_founding_device_authority(
                        first, current,
                    ) && current.event_id == submitted.event.event_id
                }) {
                    return Err(ServiceError::protocol(
                        arkret_wire::ErrorCode::FailedPrecondition,
                        "mixed Direct founding authorizations",
                    ));
                }
            } else if device_authorization.is_some() {
                return Err(ServiceError::protocol(
                    arkret_wire::ErrorCode::FailedPrecondition,
                    "mixed Direct founding producers",
                ));
            }
            let producer_signer_fact = fact.map(Into::into);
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

    /// Read all four origin facts at the same admission time. A single
    /// attestation can only stand for one Device and one PCR version.
    pub async fn direct_forward_device_fact(
        &self,
        unit: &DirectConversationFoundingUnitSubmission,
        at: Timestamp,
    ) -> ServiceResult<AccountDeviceHistoricalSignerFact> {
        let mut first: Option<AccountDeviceHistoricalSignerFact> = None;
        for item in &unit.events {
            let fact = self
                .store()
                .prepare_account_device_signer_fact(&item.event, at)
                .await?
                .ok_or_else(|| {
                    ServiceError::protocol(
                        arkret_wire::ErrorCode::DependencyMissing,
                        "missing founding device authority",
                    )
                })?;
            if let Some(origin) = &first {
                if !arkret_models_collaboration::authority_commit::same_founding_device_authority(
                    origin, &fact,
                ) {
                    return Err(ServiceError::SchemaViolation(
                        "mixed founding Device authority".into(),
                    ));
                }
            } else {
                first = Some(fact);
            }
        }
        first.ok_or_else(|| ServiceError::SchemaViolation("empty founding unit".into()))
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
            submission.genesis_unit.initial_policy(),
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
            verification_method.clone(),
            signing_key,
            committed_at,
            None,
        )?;
        let second_head = CommitStreamHead {
            stream_ref: second.stream_ref.clone(),
            stream_position: second.stream_position,
            commit_id: second.commit_id.clone(),
        };
        let third = build_signed_event_commit(
            events[2],
            authority,
            Some(&second_head),
            verification_method,
            signing_key,
            committed_at,
            None,
        )?;
        let transactions =
            [(events[0], first), (events[1], second), (events[2], third)].map(|(event, commit)| {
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
        mut genesis_state: Option<coland_storage::MlsStateInstallation>,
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
                mls_state: if event.kind == arkret_wire::EventKind::MlsGenesis {
                    genesis_state.take()
                } else {
                    None
                },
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
            verification_method.clone(),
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
        staged_join: Option<&arkret_wire::StreamCommit>,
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
        let head_with_time = if let Some(join) = staged_join {
            if event.kind != arkret_wire::EventKind::MlsGenesis
                || !matches!(event.scope_ref, arkret_wire::ScopeRef::Call { .. })
                || join.stream_ref != stream_ref
            {
                return Err(ServiceError::SchemaViolation(
                    "invalid staged Call predecessor".into(),
                ));
            }
            Some((
                CommitStreamHead {
                    stream_ref: stream_ref.clone(),
                    stream_position: join.stream_position,
                    commit_id: join.commit_id.clone(),
                },
                join.committed_at,
            ))
        } else {
            self.store()
                .stream_head_with_committed_at(&stream_ref)
                .await?
        };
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
                    .content_authority()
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
                    .endpoint_authority()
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
                        endpoint_bundle_id: entry.endpoint_bundle_id,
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
        let expires_at = issued_at
            + jiff::SignedDuration::from_millis(
                arkret_wire::ProtocolTimeToleranceScenario::RealmCurrentAssertion
                    .rule()
                    .max_lifetime_ms
                    .expect("registered assertion lifetime"),
            );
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

    async fn submit_call_founder(
        &self,
        session: &crate::identity::SessionIdentityState,
        unit: arkret_models_kernel::authority_commit::CallFounderSubmission,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::CallFounderOutcome>;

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
            SelfAuthoritySubmitRequestBody::CallFounder(unit) => {
                SelfAuthoritySubmitResponseBody::CallFounder(
                    self.submit_call_founder(session, unit).await?,
                )
            }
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

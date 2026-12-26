//! Durable authority-commit persistence boundary.
//!
//! Producer Events are queued without ordering metadata. Only the current
//! governance Station may atomically append a [`StreamCommit`], mark the Event
//! committed, and enqueue any MLS Welcome deliveries. Each Realm and
//! Sidecar stream advances independently.

use arkret_canonical::Timestamp;
use arkret_wire::{
    CommitStreamHead, Event, EventId, MlsWelcomeDelivery, RealmAuthorityHandoff,
    RealmStateSnapshot, StreamCommit, StreamCommitId, StreamRef,
};
use async_trait::async_trait;

use crate::{PersistenceError, PersistenceResult};

/// Maximum tolerated clock rollback against a stream predecessor before failing
/// closed rather than silently clamping `committed_at`.
pub const MAX_COMMIT_CLOCK_ROLLBACK_SECONDS: i64 = 300;

/// Enforce the `StreamCommit.committed_at` non-decreasing invariant per stream
/// when signing a successor commit, rejecting severe clock rollbacks.
pub fn clamp_monotonic_committed_at(
    requested_at: Timestamp,
    previous_committed_at: Option<Timestamp>,
) -> PersistenceResult<Timestamp> {
    let requested_at = arkret_canonical::normalize_timestamp_canonical(requested_at);
    if let Some(previous_at) = previous_committed_at {
        let previous_at = arkret_canonical::normalize_timestamp_canonical(previous_at);
        let rollback = previous_at.duration_since(requested_at);
        if rollback > jiff::SignedDuration::from_secs(MAX_COMMIT_CLOCK_ROLLBACK_SECONDS) {
            return Err(PersistenceError::Conflict(format!(
                "{}: station clock rolled back by {}s beyond monotonic commit tolerance ({}s)",
                crate::ConflictCode::TemporarilyUnavailable.as_str(),
                rollback.as_secs(),
                MAX_COMMIT_CLOCK_ROLLBACK_SECONDS,
            )));
        }
        return Ok(requested_at.max(previous_at));
    }
    Ok(requested_at)
}

/// Result of a caller-scoped stream scan at one governing read cut. The
/// caller is an authenticated Account (`self`) or peer Station (`peer`).
#[derive(Clone, Debug, PartialEq)]
pub enum AccountStreamScan {
    /// A page inside the caller's proved readable interval.
    Page(arkret_wire::StreamScanResponseBody),
    /// The Realm is not governed here, or the caller is not (and hosts no)
    /// currently joined member: it has no readable interval on this stream.
    NotAuthorized,
    /// The caller may be authorized, but this Station cannot prove its exact
    /// readable interval and disclosure at this cut.
    Unproved(&'static str),
}

/// Peer-only Full disclosure and its original immutable Human sources.
#[derive(Clone, Debug, PartialEq)]
pub enum PeerStreamScan {
    Page(arkret_models_kernel::authority_commit::PeerStreamScanResponseBody),
    NotAuthorized,
    Unproved(&'static str),
}

/// Result of `ak.self.realm_stream.read.list.v1` for one authenticated Account
/// at one governing read cut.
#[derive(Clone, Debug, PartialEq)]
pub enum AccountRealmStreamList {
    /// Every row the caller may know exists, in JCS(stream_ref) order.
    Listed(Vec<arkret_wire::RealmStreamView>),
    /// Unknown Realm or a caller that is not a currently joined member: the
    /// universal non-enumerating `not_found`.
    NotVisible,
    /// The caller is a member, but the stream set it may know about or a
    /// row's readable floor cannot be proved at this cut.
    Unproved(&'static str),
}

/// Internal subscription admission cut; no parallel protocol result carrier.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountRealmStreamAuthorizationCut {
    pub listing: AccountRealmStreamList,
    pub history_digest: Option<String>,
}

/// Result of `ak.self.committed_event.resource.get.v1` for one caller on an
/// ordinary Realm's Realm stream, decided from typed current at one read cut.
#[derive(Clone, Debug, PartialEq)]
pub enum MemberCommittedEventRead {
    /// The Commit lies in the caller's readable interval; the Event is
    /// disclosed in full or as the withheld branch.
    Read(Box<arkret_wire::CommittedEventView>),
    /// Unknown, or outside the caller's readable interval: indistinguishable.
    NotVisible,
    /// The held Realm stream is pending its bootstrap anchor
    /// (`federation.md` §4.1.1): no local read is served.
    PendingAnchor,
    /// The Commit is not on the Realm stream of an ordinary Realm, whose
    /// visibility this typed current decides (a principal-control Realm, or a
    /// Sidecar stream).
    OutsideOrdinaryRealmStream,
}

/// Result of an exact, non-enumerating self current read at one governing
/// read cut (`ak.self.current_state.read.exact.v1`,
/// `ak.self.strand.watch.read.current.v1`).
#[derive(Clone, Debug)]
pub enum SelfExactCurrentRead<T> {
    /// A selector-identical answer bound to the cut's generation and head.
    Answer(T),
    /// Unknown, foreign, invisible or unauthorized selector.
    NotFound,
    /// The current governing basis for the selector cannot be confirmed at
    /// this cut; absence is never inferred from it.
    Unresolved(&'static str),
}

/// Anchor state behind `ak.self.media_service_binding.read.resolve.v1` for one
/// authenticated Account at one governing read cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaServiceAnchorRead {
    /// Invisible Realm, non-member caller, or no accepted media service
    /// assignment in the Realm.
    NotFound,
    /// A media service assignment was accepted in the visible Realm.
    Anchored {
        value: arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue,
        revision: arkret_wire::CurrentRevision,
        generation: u64,
        realm_head: Box<arkret_wire::CommitStreamHead>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuedEventStatus {
    Queued,
    Committed,
    Rejected,
}

/// Last local attempt to forward an already queued Event. This status is
/// not an authority decision: a local refusal may be superseded by retry.
/// A separately retained terminal outcome remains exact and immutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAttemptStatus {
    Forwarding,
    Rejected,
    TemporarilyUnavailable,
}

impl ForwardAttemptStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forwarding => "forwarding",
            Self::Rejected => "rejected",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// The origin's exact frozen transport and the verified governing Problem.
#[derive(Clone, Debug)]
pub struct ForwardMlsApprovalShortfall {
    pub original: arkret_wire::MlsCommitSubmission,
    pub forward: arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
    pub problem: arkret_wire::problem_details::Problem,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ForwardAttemptRecord {
    /// Exact original submission; this is transport intent, never current state.
    pub original_submission:
        Option<arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody>,
    /// Frozen signed source siblings and complete peer unit, only for exact transport retry.
    pub peer_request:
        Option<Box<arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody>>,
    /// Verified governing result, never an installed replica or a current-state grant.
    pub terminal_outcome: Option<arkret_wire::AuthoritySubmitResponseBody>,
    pub status: ForwardAttemptStatus,
    pub reason_code: Option<String>,
    pub attempted_at: Timestamp,
}

impl ForwardAttemptRecord {
    pub fn accepted_commit(&self) -> Option<&StreamCommit> {
        match self.terminal_outcome.as_ref() {
            Some(arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. }) => Some(commit),
            _ => None,
        }
    }
}

/// Per-request verified identity for the native MLS refusal transaction; never wire or current
/// state.
#[derive(Clone, Copy)]
pub enum ManagedMlsRefusalSource<'a> {
    Local(&'a crate::AppletManagedDeviceScopeGuard),
}

#[derive(Clone, Debug, PartialEq)]
pub struct QueuedEventRecord {
    pub event: Event,
    pub status: QueuedEventStatus,
    pub queued_at: Timestamp,
    pub committed: Option<StreamCommit>,
    pub rejection_reason: Option<String>,
    pub forward_attempt: Option<ForwardAttemptRecord>,
}

/// Exact durable pair used to materialize a caller-scoped committed-event
/// read view. This is an internal persistence carrier, not a third protocol
/// object and has no identity or signature of its own.
#[derive(Clone, Debug, PartialEq)]
pub struct CommittedEventRecord {
    pub commit: StreamCommit,
    pub event: Event,
}

/// Durable MIMI room binding winner at one accepted StreamCommit revision.
#[derive(Clone, Debug)]
pub struct MimiRoomBindingCurrentRecord {
    pub current: arkret_models_collaboration::events_payloads::mimi::CurrentMimiRoomBinding,
    pub source_event_id: arkret_wire::EventId,
    pub realm_id: arkret_wire::RealmId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentRealmAuthority {
    pub realm_id: arkret_wire::RealmId,
    pub generation: u64,
    pub service_id: arkret_wire::DidCoreId,
    pub authority_ref: arkret_wire::StreamCommitAuthorityRef,
    pub last_handoff_ref: Option<arkret_wire::RealmAuthorityHandoffId>,
}

/// The accepted lifecycle roster of one Realm held by this Station
/// (`realm-read-operations.schema.json#/$defs/realm_lifecycle_view`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedRealmRoster {
    pub controller_actor_id: arkret_wire::ActorId,
    pub joined_members: Vec<arkret_wire::ActorId>,
}

/// One durable-cut maximal Realm snapshot projection before identity and
/// Station signature are attached by the serving layer.
#[derive(Clone, Debug, PartialEq)]
pub struct RealmStateSnapshotMaterial {
    pub realm_id: arkret_wire::RealmId,
    pub governance_generation: u64,
    pub visible_stream_heads: Vec<arkret_wire::CommitStreamHead>,
    pub current_state_entries: Vec<arkret_wire::CurrentState>,
    pub retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor,
}

/// Bounded native evidence for a member Station's Direct resolver. Values
/// remain SDK typed current; this carrier is never serialized or signed.
#[derive(Clone, Debug, PartialEq)]
pub struct DirectConversationReplicaCut {
    pub authority: CurrentRealmAuthority,
    pub head: CommitStreamHead,
    pub current_state_entries: Vec<arkret_wire::CurrentState>,
}

impl DirectConversationReplicaCut {
    /// Unrelated accepted Events may advance the head while the exact
    /// binding, MLS and membership revisions remain unchanged.
    pub fn retains_resolver_facts(&self, previous: &Self) -> bool {
        self.authority == previous.authority
            && self.current_state_entries == previous.current_state_entries
            && self.head.stream_ref == previous.head.stream_ref
            && (self.head.stream_position > previous.head.stream_position
                || self.head == previous.head)
    }
}

pub type RealmStateSnapshotSigner<'a> = &'a (
        dyn Fn(&RealmStateSnapshotMaterial) -> PersistenceResult<RealmStateSnapshot> + Send + Sync
    );

/// Freeze of one Account's Realm-stream delivery window
/// (`client-sync.md` 5.2).
///
/// `window_cursor` is the frozen window identity the frame repeats as
/// `window_snapshot_cursor`; `expires_at_ms` is the window's consumable
/// deadline, which also bounds the Account cursor that carries it.
#[derive(Clone, Debug)]
pub struct AccountRealmWindowRequest {
    pub realm_id: arkret_wire::RealmId,
    pub account: arkret_wire::AccountId,
    pub issuer: arkret_wire::DidCoreId,
    pub max_window_event_count: u32,
    pub window_cursor: String,
    pub expires_at_ms: i64,
    pub now_ms: i64,
    /// Canonical bytes available for all windows, committed rows, typed current
    /// and coverage heads. The caller reserves the remaining frame envelope.
    /// A payload that does not fit fails the entire freeze without truncation.
    pub byte_budget: usize,
    /// The Realm-stream head the Account cursor last delivered. When it is
    /// still an accepted ancestor of the head within `max_window_event_count`, the
    /// window is the live delta after it instead of the last `max_window_event_count`
    /// Commits.
    pub delivered_heads: Vec<arkret_wire::CommitStreamHead>,
    /// `None` uses the bounded default visible set. An explicit selection
    /// carries the caller's exact per-stream filter for this Realm.
    pub selected_stream_refs: Option<Vec<arkret_wire::StreamRef>>,
}

/// Process-local publication coordinates recorded by the owner window producer.
#[derive(Clone, Debug)]
pub struct OwnerSidecarWindowPublication {
    pub account: arkret_wire::AccountId,
    pub realm: arkret_wire::RealmId,
    pub cursor: String,
    pub expires_at_ms: i64,
    /// Canonically ordered native windows and their exact first delivered positions.
    /// An empty delivered interval begins at its exclusive end.
    pub streams: Vec<(
        arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
        u64,
    )>,
}

/// Bounded history and independently complete current state at one verified cut.
#[derive(Clone, Debug)]
pub struct AccountRealmWindow {
    pub owner_publication: Option<OwnerSidecarWindowPublication>,
    pub governance_generation: u64,
    /// The first selected stream's window. Kept separate from siblings so
    /// single-stream consumers can inspect its exact interval.
    pub window: arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    pub additional_windows:
        Vec<arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow>,
    pub streams_limited: bool,
    pub committed_events: Vec<arkret_wire::CommittedEventView>,
    /// Every stream visible to this Account at the same cut as the window.
    /// The window itself still carries only one stream's committed tail.
    pub current_stream_heads: Vec<arkret_wire::CommitStreamHead>,
    /// Typed current results of the same proved cut, i.e. at the window
    /// cut; the Account current carrier of the window's Realm detail.
    pub current_state_entries: Vec<arkret_wire::CurrentState>,
}

/// Current snapshot cache retention, independently of history pagination.
pub const ISSUED_SNAPSHOT_RETENTION_MS: i64 = 3_660_000;
/// Maximum lifetime of the Account cursor carrying a frozen window.
pub const MAX_ACCOUNT_WINDOW_TTL_MS: i64 = 3_600_000;
/// Cache bound for one Account and disclosure scope.
pub const MAX_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE: i64 = 8;

/// Maximum canonical manifest bytes. Transport must also bound the full response.
pub const MAX_INLINE_REALM_STATE_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

/// Reject the whole signed object when its canonical body exceeds the limit.
pub fn enforce_inline_realm_state_snapshot_capacity(
    snapshot: &RealmStateSnapshot,
) -> PersistenceResult<()> {
    let bytes = arkret_canonical::canonical_json_bytes(snapshot)
        .map_err(crate::PersistenceError::database)?;
    if bytes.len() > MAX_INLINE_REALM_STATE_SNAPSHOT_BYTES {
        return Err(crate::PersistenceError::Conflict(
            "snapshot_capacity_exceeded: complete signed Realm snapshot exceeds 8 MiB".to_owned(),
        ));
    }
    Ok(())
}

/// The signer may attach only identity, time, and signature; every disclosed
/// member must be exactly the proved material.
pub fn signed_snapshot_matches_material(
    snapshot: &RealmStateSnapshot,
    material: &RealmStateSnapshotMaterial,
) -> bool {
    Some(&snapshot.realm_id)
        == material
            .visible_stream_heads
            .first()
            .and_then(|head| head.stream_ref.realm_id())
        && snapshot.realm_id == material.realm_id
        && snapshot.governance_generation == material.governance_generation
        && snapshot.visible_stream_heads == material.visible_stream_heads
        && snapshot.current_state_entries == material.current_state_entries
        && snapshot.retention_and_history_floor == material.retention_and_history_floor
}

/// One transaction installed after all Event, authority and MLS checks pass.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthorityCommitTransaction {
    pub expected_authority: CurrentRealmAuthority,
    pub event: Event,
    pub commit: StreamCommit,
    pub producer_signer_fact:
        Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    pub mls_state: Option<MlsStateInstallation>,
    pub welcomes: Vec<VerifiedMlsWelcome>,
    /// Service-configured maximum outstanding deliveries for each exact
    /// recipient endpoint. A transaction carrying Welcome must provide a
    /// positive bound; zero is permitted only when no Welcome is present.
    pub recipient_queue_capacity: usize,
}

/// Actual current subject-control method authenticated at the HTTP boundary.
/// Event signatures and command permissions remain independently verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppletControlCarrier {
    pub actor_id: arkret_wire::ActorId,
    pub control_ref: arkret_wire::CommittedEventRef,
    pub verification_method: arkret_wire::DidUrl,
    pub public_key: [u8; 32],
    pub governance_service_id: arkret_wire::DidCoreId,
    pub governance_generation: u64,
}

/// Authenticated transport material; the private reader repeats current checks.
#[derive(Clone)]
pub enum RealmActorMaterialCaller {
    /// An original creation task retained by the accepting transaction. The
    /// reader must prove that task and the current exact manager before supply.
    CreationCompletion {
        applet_id: arkret_wire::AppletId,
        request_digest: arkret_wire::Hash,
        creation_ref: arkret_wire::CommittedEventRef,
        service_id: arkret_wire::DidCoreId,
    },
    Account {
        account_id: arkret_wire::AccountId,
        expires_at: Timestamp,
    },
    Service {
        service_id: arkret_wire::DidCoreId,
        verification_method: arkret_wire::DidUrl,
        public_key: [u8; 32],
        authenticated_document: arkret_identity::W3cDidDocument,
        expires_at: Timestamp,
    },
    Device {
        guard: Box<crate::AppletManagedDeviceScopeGuard>,
        expires_at: Timestamp,
    },
}

pub type RealmGhostMaterialSigner<'a> = &'a (
        dyn Fn(
    &arkret_models_applet::RealmGhostMaterialSignatureInput,
) -> PersistenceResult<arkret_wire::DetachedObjectSignature>
            + Send
            + Sync
    );

pub type RealmActorMaterialSigner<'a> = &'a (
        dyn Fn(
    &arkret_models_applet::RealmActorMaterialSignatureInput,
) -> PersistenceResult<arkret_models_applet::RealmActorMaterialResponseBody>
            + Send
            + Sync
    );

/// Verified transport binding for a native Event admitted through the MIMI facade.
#[derive(Clone)]
pub struct MimiMappingCommit {
    pub room_uri: arkret_wire::MimiRoomUri,
    pub strand_id: arkret_wire::StrandId,
    pub binding_event_id: arkret_wire::EventId,
    pub service_id: arkret_wire::DidCoreId,
    pub request_hash: arkret_wire::Hash,
    pub governance_binding: Option<arkret_models_crypto::MlsGovernanceBindingPayload>,
    pub epoch: Option<u64>,
    pub source_format: String,
    pub receipt_signer: std::sync::Arc<arkret_signatures::Ed25519PayloadSigner>,
}

impl std::fmt::Debug for MimiMappingCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MimiMappingCommit")
            .field("room_uri", &self.room_uri)
            .field("request_hash", &self.request_hash)
            .finish_non_exhaustive()
    }
}

/// Current producer authorization pinned by the self submit preflight and
/// rechecked inside the same transaction that commits the Event. This is an
/// internal persistence guard, never a caller-supplied protocol claim.
#[derive(Clone, Debug, PartialEq)]
pub enum SelfProducerCommitGuard {
    /// Native Station lifecycle timer, confined to the accepted deadline basis.
    CallDeadline(Box<CallDeadlineProducer>),
    CaptureClosure(Box<CaptureClosureProducer>),
    /// Native managed Device identity and exact signed business scope. Current
    /// permission and source provenance are rechecked in the accepting unit.
    AppletManagedDevice(Box<AppletManagedDeviceScopeGuard>),
    HumanDevice(crate::DeviceRevocationGateSelector),
    /// Original native regular root frozen with the accepting Event Commit.
    HumanDeviceEvidence {
        selector: crate::DeviceRevocationGateSelector,
        evidence: Box<arkret_models_identity::AccountDeviceSignerEvidence>,
    },
    Agent {
        pcr_realm_id: arkret_wire::RealmId,
        agent_id: arkret_wire::DidCoreId,
        authorization_ref: arkret_wire::CommittedEventRef,
        verification_method: arkret_wire::DidUrl,
    },
}

/// A local scheduling candidate. Admission rebuilds the same axes under lock.
#[derive(Clone, Debug)]
pub struct CaptureClosure {
    pub stream_ref: arkret_wire::StreamRef,
    pub generation: u64,
    pub body: arkret_models_collaboration::events_payloads::call::CallStatePayload,
}

impl PartialEq for CaptureClosure {
    fn eq(&self, other: &Self) -> bool {
        self.stream_ref == other.stream_ref
            && self.generation == other.generation
            && matches!((serde_json::to_value(&self.body),serde_json::to_value(&other.body)),(Ok(a),Ok(b)) if a==b)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallDeparture {
    pub basis: CallDeadline,
    pub actor: arkret_wire::ActorId,
    pub endpoint: arkret_wire::EndpointId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallDeadline {
    pub stream_ref: arkret_wire::StreamRef,
    pub call_id: arkret_wire::CallId,
    pub source_commit: arkret_wire::StreamCommitId,
    pub roster_commit: Option<arkret_wire::StreamCommitId>,
    pub generation: u64,
    pub from: arkret_models_collaboration::events_payloads::call::CallLifecycleState,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallDeadlineProducer {
    pub basis: CallDeadline,
    pub issuer_id: arkret_wire::DidCoreId,
    pub method: arkret_wire::DidUrl,
    pub public_key: [u8; 32],
}

/// Process-local evidence prepared from authenticated transport and a fresh
/// Service resolver. This is never a wire credential or an allow verdict.
#[derive(Clone, Debug, PartialEq)]
pub struct AppletManagedDeviceScopeGuard {
    pub authority: crate::AppletManagedDeviceAuthority,
    pub effective_scope: arkret_wire::ScopeRef,
    pub service_did_document: arkret_identity::W3cDidDocument,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptureClosureProducer {
    pub basis: CaptureClosure,
    pub issuer_id: arkret_wire::DidCoreId,
    pub method: arkret_wire::DidUrl,
    pub public_key: [u8; 32],
}

impl CaptureClosureProducer {
    pub fn signer_fact(
        &self,
        event: &arkret_wire::Event,
        committed_at: Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>
    {
        SelfProducerCommitGuard::CaptureClosure(Box::new(self.clone()))
            .call_signer_fact(event, committed_at)
    }
}

impl SelfProducerCommitGuard {
    pub fn call_signer_fact(
        &self,
        event: &arkret_wire::Event,
        committed_at: Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>
    {
        use arkret_models_kernel::authority_commit::{
            CallServiceHistoricalSignerFact, CallServiceHistoricalSignerFactKind,
            HistoricalProducerSignerFact,
        };
        let invalid =
            || crate::PersistenceError::Conflict("governing Call service identity differs".into());
        let (issuer, method, key, generation) = self.call_station_signer().ok_or_else(invalid)?;
        if event.kind != arkret_wire::EventKind::CallState
            || event.actor_id
                != (arkret_wire::ActorId::Service {
                    service_id: issuer.clone(),
                })
            || event.actual_signer() != &event.actor_id
            || event
                .producer_proof
                .as_ref()
                .map(|p| &p.verification_method)
                != Some(method)
        {
            return Err(invalid());
        }
        Ok(HistoricalProducerSignerFact::CallService(
            CallServiceHistoricalSignerFact {
                kind: CallServiceHistoricalSignerFactKind::CallService,
                event_id: event.event_id.clone(),
                actor: event.actual_signer().clone(),
                verification_method: method.clone(),
                key: arkret_models_identity::CallServiceHistoricalSigningKey {
                    public_key_base64url: arkret_wire::Base64UrlString::new(
                        arkret_canonical::base64url_encode(key),
                    )
                    .map_err(crate::PersistenceError::database)?,
                    governance_generation: generation,
                    media_assignment_ref: None,
                },
                accepted_at: arkret_canonical::normalize_timestamp_canonical(committed_at),
            },
        ))
    }
    pub fn call_station_signer(
        &self,
    ) -> Option<(&arkret_wire::DidCoreId, &arkret_wire::DidUrl, [u8; 32], u64)> {
        match self {
            Self::CallDeadline(s) => {
                Some((&s.issuer_id, &s.method, s.public_key, s.basis.generation))
            }
            Self::CaptureClosure(s) => {
                Some((&s.issuer_id, &s.method, s.public_key, s.basis.generation))
            }
            _ => None,
        }
    }

    pub fn human_device_selector(&self) -> Option<&crate::DeviceRevocationGateSelector> {
        match self {
            Self::HumanDevice(selector) | Self::HumanDeviceEvidence { selector, .. } => {
                Some(selector)
            }
            _ => None,
        }
    }
}

/// A complete ordinary Realm bootstrap, including the exact HTTP request
/// bytes used for durable idempotency comparison. Every proposed Commit is
/// prepared and verified by the service before this storage boundary.
#[derive(Clone, Debug)]
pub struct OrdinaryRealmBootstrapCommitUnit {
    pub submission: arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission,
    pub exact_request_body: Vec<u8>,
    pub transactions: Vec<AuthorityCommitTransaction>,
    /// Signing-time authority prepared by ingress, in the submitted slot order.
    /// Empty only when no slot carries detached approval evidence.
    pub event_approvals: Vec<Option<crate::EventApprovalCommit>>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum OrdinaryRealmBootstrapCommitOutcome {
    Committed(Vec<StreamCommit>),
    Duplicate(Vec<StreamCommit>),
}

/// The peer and HTTP key form the replay namespace. The digest commits to
/// the complete canonical request, including its founding evidence.
pub struct DirectForwardKey {
    pub peer: arkret_wire::DidCoreId,
    pub key: arkret_wire::UuidV7,
    pub digest: arkret_wire::Hash,
}

/// Opaque verified producers retained atomically with their exact Commit.
pub enum DirectForwardProducer {
    Device(Box<crate::ForwardedProducerDeviceEvidence>),
    Agent(Box<arkret_identity::agent_authority_evidence::VerifiedAgentProducer>),
}

pub struct DirectForwardAdmission {
    pub origin: DirectForwardKey,
    pub authority: arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
    pub producers: [DirectForwardProducer; 5],
}

/// The caller-authored five-Event Direct Conversation founding unit with the
/// five consecutive Commits the founder's current Station prepared for it
/// (contact-and-direct-conversation.md sections 5.5 and 6.1). Every
/// coordinate is recomputed from the Event bytes by [`Self::facts`]; nothing
/// the request asserts beside the Events is trusted.
#[derive(Clone, Debug, PartialEq)]
pub struct DirectConversationFoundingCommitUnit {
    pub submission:
        arkret_models_kernel::authority_commit::DirectConversationFoundingUnitSubmission,
    pub transactions: [AuthorityCommitTransaction; 5],
}

/// Coordinates derived from the exact unit bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectConversationFoundingFacts {
    pub founder_id: arkret_wire::ActorId,
    pub peer_id: arkret_wire::ActorId,
    pub trust_domain_id: arkret_wire::TrustDomainId,
    /// Immutable governance Station from the initial Contact anchor or
    /// the controller's own Station in the controller-Agent branch.
    pub governance_station_id: arkret_wire::DidCoreId,
    pub pair_key: arkret_wire::Hash,
    pub realm_id: arkret_wire::RealmId,
    pub main_strand_id: arkret_wire::StrandId,
    pub founding_unit_digest: arkret_wire::Hash,
    /// The branch-selecting critical ref of the genesis Event.
    pub authority_ref: DirectConversationFoundingAuthorityRef,
}

/// The exact-XOR critical ref role that selects the genesis admission variant
/// (contact-and-direct-conversation.md section 5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectConversationFoundingAuthorityRef {
    /// `direct_conversation_contact_round`: the pair's current Contact round.
    ContactRound(arkret_wire::Hash),
    /// `direct_conversation_agent_provision`: the accepted provision Event.
    AgentProvision(arkret_wire::EventId),
}

/// The Direct Conversation admission table's verdict at one cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectConversationAdmissionCut {
    /// The Event's Realm is not a Direct Conversation.
    NotDirectConversation,
    /// No stage of the table refuses the Event.
    Passed,
    /// The first matching stage in registered precedence.
    Refused(crate::ConflictCode),
}

#[derive(Clone, Debug, PartialEq)]
pub enum DirectConversationFoundingCommitOutcome {
    Committed([StreamCommit; 5]),
    Duplicate([StreamCommit; 5]),
}

fn founding_unit_invalid(detail: impl std::fmt::Display) -> arkret_wire::WireError {
    arkret_wire::WireError::Protocol(detail.to_string())
}

fn validate_founding_device(
    first: &AuthorityCommitTransaction,
    transaction: &AuthorityCommitTransaction,
) -> arkret_wire::Result<()> {
    let founder = first
        .producer_signer_fact
        .as_ref()
        .and_then(|f| f.as_account_device());
    let signer = transaction
        .producer_signer_fact
        .as_ref()
        .and_then(|f| f.as_account_device());
    match (founder, signer) {
        (Some(a), Some(b))
            if arkret_models_collaboration::authority_commit::same_founding_device_authority(
                a, b,
            ) => {}
        (None, None) if transaction.mls_state.is_none() => {}
        _ => {
            return Err(founding_unit_invalid(
                "mixed or missing founding Device authority",
            ));
        }
    }
    if transaction.event.kind == arkret_wire::EventKind::MlsGenesis {
        let fact = signer.ok_or_else(|| founding_unit_invalid("missing creator authority"))?;
        let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::Value::Object(
                transaction.event.payload.clone().into_iter().collect(),
            ))
            .map_err(|_| founding_unit_invalid("invalid Genesis payload"))?;
        payload.validate()?;
        if payload.creator_leaf_authority.endpoint
            != (arkret_wire::EndpointId::Device {
                device_id: fact.device_id.clone(),
            })
            || payload.creator_leaf_authority.authorization_event_ref
                != fact.key.authorization_ref.event_id
            || payload.effective_scope() != &transaction.event.scope_ref
        {
            return Err(founding_unit_invalid(
                "Genesis does not bind the founding Device",
            ));
        }
    }
    Ok(())
}

impl DirectConversationFoundingCommitUnit {
    /// Recompute every founding coordinate from the five Events and refuse any
    /// unit that is not the closed caller-authored shape of section 6.1 and
    /// the fixed section 6.2 baseline. An error here is always
    /// `direct_conversation_founding_unit_invalid`.
    pub fn facts(&self) -> arkret_wire::Result<DirectConversationFoundingFacts> {
        Self::submission_facts(&self.submission)
    }

    /// Validate all caller-derived coordinates before deciding whether the
    /// authenticated home Station can accept the unit or must forward it.
    pub fn submission_facts(
        submission: &arkret_models_kernel::authority_commit::DirectConversationFoundingUnitSubmission,
    ) -> arkret_wire::Result<DirectConversationFoundingFacts> {
        submission.validate().map_err(founding_unit_invalid)?;
        Self::verified_event_facts(submission)
    }

    /// After source replication has stripped the inline MLS material, derive
    /// routing from original Events before resolving the public blobs.
    pub fn verified_event_facts(
        submission: &arkret_models_kernel::authority_commit::DirectConversationFoundingUnitSubmission,
    ) -> arkret_wire::Result<DirectConversationFoundingFacts> {
        use arkret_models_collaboration::objects::direct_conversation::{
            DirectConversationPairKeyParticipant, direct_conversation_pair_key,
        };
        use arkret_models_kernel::governance::membership_invite::MembershipPayload;

        arkret_models_kernel::authority_commit::validate_direct_conversation_event_order(
            &submission.events,
        )
        .map_err(founding_unit_invalid)?;
        let events = submission.events.each_ref().map(|item| &item.event);
        let plan =
            arkret_models_collaboration::direct_conversation::DirectConversationFoundingPlan::from_events(
                events,
            )
            .map_err(founding_unit_invalid)?;
        let realm_scope = arkret_wire::ScopeRef::Realm {
            realm_id: plan.realm_id.clone(),
        };
        if events[0].scope_ref != arkret_wire::ScopeRef::RealmGenesis
            || events[1..]
                .iter()
                .any(|event| event.scope_ref != realm_scope)
        {
            return Err(founding_unit_invalid(
                "the genesis opens the Realm and the other four Events target its stream",
            ));
        }
        if submission.events.iter().any(|item| {
            item.approval_signatures.is_some()
                || item.event.executed_by.is_some()
                || (item.event.kind != arkret_wire::EventKind::MlsGenesis
                    && item.event.authorization_ref.is_some())
                || item.event.applet_id.is_some()
        }) {
            return Err(founding_unit_invalid(
                "the founder authors every founding Event directly",
            ));
        }
        let unit_event_ids = events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if events[1..4].iter().any(|event| {
            event.semantic_refs.iter().any(|reference| {
                unit_event_ids.contains(reference.id.as_str())
                    || matches!(
                        reference.role.as_str(),
                        "direct_conversation_contact_round" | "direct_conversation_agent_provision"
                    )
            })
        }) {
            return Err(founding_unit_invalid(
                "founding joins and Strand cannot refer to a sibling or the founding authority",
            ));
        }
        let genesis = arkret_event_draft::EventPayloadExt::as_realm_create(events[0])
            .map_err(founding_unit_invalid)?
            .object;
        if genesis.initial_join_rule != arkret_wire::JoinRule::Closed
            || genesis.initial_history_access != arkret_wire::HistoryAccess::SinceJoin
            || genesis.initial_discoverability != arkret_wire::Discoverability::InviteOnly
        {
            return Err(founding_unit_invalid(
                "the genesis must pin the closed, invite_only, since_join baseline",
            ));
        }
        let membership = |event: &Event| {
            serde_json::to_value(&event.payload)
                .and_then(serde_json::from_value::<MembershipPayload>)
                .map_err(founding_unit_invalid)
        };
        let founder = membership(events[1])?;
        let peer = membership(events[2])?;
        if [&founder, &peer].into_iter().any(|join| {
            join.strand_id.is_some()
                || !join.gate_proofs.is_empty()
                || join.invite_ref.is_some()
                || join.membership_cause.is_some()
        }) || founder.agent_controller_binding.is_some()
        {
            return Err(founding_unit_invalid(
                "the founding joins are neither invites nor gated entries",
            ));
        }
        let strand = arkret_event_draft::EventPayloadExt::as_strand_create(events[3])
            .map_err(founding_unit_invalid)?
            .object;
        let discussion = strand
            .tracks
            .get(arkret_models_collaboration::objects::profiles::STRAND_TRACK_NAME_DISCUSSION);
        if strand.realm_id != plan.realm_id
            || discussion
                .is_none_or(|track| track.is_primary != Some(true) || track.enabled == Some(false))
        {
            return Err(founding_unit_invalid(
                "the main Strand is Realm-default with a primary discussion track",
            ));
        }
        let trust_domain_id = genesis.trust_domain.clone();
        let pair_key = direct_conversation_pair_key(
            trust_domain_id.clone(),
            DirectConversationPairKeyParticipant::unmapped(founder.member_id.clone()),
            DirectConversationPairKeyParticipant::unmapped(peer.member_id.clone()),
        )
        .map_err(founding_unit_invalid)?;
        let mut roles = events[0].semantic_refs.iter().filter(|reference| {
            matches!(
                reference.role.as_str(),
                "direct_conversation_contact_round" | "direct_conversation_agent_provision"
            )
        });
        let authority_ref = match (roles.next(), roles.next()) {
            (Some(reference), None) if reference.critical => match reference.role.as_str() {
                "direct_conversation_contact_round" => {
                    DirectConversationFoundingAuthorityRef::ContactRound(
                        arkret_wire::Hash::new(reference.id.clone())
                            .map_err(founding_unit_invalid)?,
                    )
                }
                _ => DirectConversationFoundingAuthorityRef::AgentProvision(
                    arkret_wire::EventId::new(reference.id.clone())
                        .map_err(founding_unit_invalid)?,
                ),
            },
            _ => {
                return Err(founding_unit_invalid(
                    "the genesis must carry exactly one critical founding authority ref",
                ));
            }
        };
        if matches!(
            authority_ref,
            DirectConversationFoundingAuthorityRef::ContactRound(_)
        ) && peer.agent_controller_binding.is_some()
        {
            return Err(founding_unit_invalid(
                "a Contact-round founding carries no Agent controller binding",
            ));
        }
        Ok(DirectConversationFoundingFacts {
            founder_id: founder.member_id,
            peer_id: peer.member_id,
            trust_domain_id,
            governance_station_id: genesis.governance_station_id,
            pair_key,
            realm_id: plan.realm_id,
            main_strand_id: plan.main_strand_id,
            founding_unit_digest: plan.founding_unit_digest,
            authority_ref,
        })
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        let facts = self.facts()?;
        let first = &self.transactions[0];
        let authority = &first.expected_authority;
        if authority.realm_id != facts.realm_id
            || authority.generation != 0
            || authority.last_handoff_ref.is_some()
            || authority.authority_ref
                != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    first.event.event_id.clone(),
                )
        {
            return Err(founding_unit_invalid(
                "the founding unit must install its exact genesis authority",
            ));
        }
        for (submitted, transaction) in self.submission.events.iter().zip(&self.transactions) {
            transaction.validate()?;
            if transaction.event.kind == arkret_wire::EventKind::MlsGenesis
                && first.producer_signer_fact.is_none()
                && transaction.producer_signer_fact.is_none()
            {
                // An Agent is authenticated through its runtime evidence, never
                // a fabricated Account Device fact.
                let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                    serde_json::from_value(serde_json::json!(transaction.event.payload))
                        .map_err(|_| founding_unit_invalid("invalid Agent Genesis"))?;
                if !matches!(&payload.creator_leaf_authority.endpoint,
                    arkret_wire::EndpointId::AgentRuntime { verification_method }
                    if transaction.event.producer_proof.as_ref().is_some_and(|proof| &proof.verification_method == verification_method))
                {
                    return Err(founding_unit_invalid(
                        "Genesis does not bind the founding Agent",
                    ));
                }
            } else {
                validate_founding_device(first, transaction)?;
            }
            if submitted.event != transaction.event
                || transaction.expected_authority != *authority
                || transaction.mls_state.is_some()
                    != (transaction.event.kind == arkret_wire::EventKind::MlsGenesis)
                || !transaction.welcomes.is_empty()
            {
                return Err(founding_unit_invalid(
                    "a founding transaction diverges from its submitted Event or authority",
                ));
            }
        }
        arkret_models_kernel::authority_commit::DirectConversationFoundingAcceptanceOutcome {
            unit_kind: self.submission.unit_kind,
            status: arkret_models_kernel::authority_commit::AggregateAcceptanceStatus::Committed,
            commits: self.commits(),
        }
        .validate()?;
        if self.transactions[0].commit.stream_position != 0
            || self.transactions[0].commit.previous_commit_ref.is_some()
            || self
                .transactions
                .iter()
                .any(|transaction| transaction.commit.committed_at != first.commit.committed_at)
        {
            return Err(founding_unit_invalid(
                "the five founding Commits must open the Realm stream at one instant",
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn commits(&self) -> [StreamCommit; 5] {
        self.transactions
            .each_ref()
            .map(|transaction| transaction.commit.clone())
    }
}

/// Complete PCR genesis admission prepared by the governance Station after
/// authenticating the Account Authority relay and the three original producer proofs.
#[derive(Clone, Debug, PartialEq)]
pub struct PcrGenesisCommitUnit {
    pub submission: arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput,
    pub exact_request_body: Vec<u8>,
    pub transactions: [AuthorityCommitTransaction; 3],
}

#[derive(Clone, Debug, PartialEq)]
pub enum PcrGenesisCommitOutcome {
    Committed(arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody),
    Duplicate(arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody),
}

impl PcrGenesisCommitUnit {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.submission.validate()?;
        if self.exact_request_body.is_empty()
            || serde_json::from_slice::<
                arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput,
            >(&self.exact_request_body)
            .ok()
            .as_ref()
                != Some(&self.submission)
        {
            return Err(arkret_wire::WireError::Protocol(
                "PCR genesis exact request bytes differ from the admitted input".to_owned(),
            ));
        }
        let first = &self.transactions[0];
        let second = &self.transactions[1];
        let third = &self.transactions[2];
        let authority = &first.expected_authority;
        let expected_stream = StreamRef::Realm {
            realm_id: self.submission.pcr_realm_id.clone(),
        };
        if authority.realm_id != self.submission.pcr_realm_id
            || authority.service_id != self.submission.account_authority_id
            || authority.generation != 0
            || authority.last_handoff_ref.is_some()
            || authority.authority_ref
                != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    self.submission.genesis_unit.create().event_id.clone(),
                )
            || second.expected_authority != *authority
            || first.event != *self.submission.genesis_unit.create()
            || second.event != *self.submission.genesis_unit.founding_authorize()
            || third.event != *self.submission.genesis_unit.initial_policy()
            || third.expected_authority != *authority
            || third.commit.stream_ref != expected_stream
            || third.commit.stream_position != 2
            || third.commit.previous_commit_ref.as_ref() != Some(&second.commit.commit_id)
            || first.commit.stream_ref != expected_stream
            || second.commit.stream_ref != expected_stream
            || first.commit.stream_position != 0
            || first.commit.previous_commit_ref.is_some()
            || second.commit.stream_position != 1
            || second.commit.previous_commit_ref.as_ref() != Some(&first.commit.commit_id)
            || self.transactions.iter().any(|transaction| {
                transaction.mls_state.is_some() || !transaction.welcomes.is_empty()
            })
        {
            return Err(arkret_wire::WireError::Protocol(
                "PCR genesis transaction does not bind its ordered Events and Commits".to_owned(),
            ));
        }
        first.validate()?;
        second.validate()?;
        third.validate()?;
        Ok(())
    }
}

impl OrdinaryRealmBootstrapCommitUnit {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.submission.validate()?;
        if self.exact_request_body.is_empty()
            || self.transactions.len() != self.submission.events.len()
        {
            return Err(arkret_wire::WireError::Protocol(
                "ordinary Realm bootstrap body/transaction cardinality is invalid".to_owned(),
            ));
        }
        match serde_json::from_slice::<
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody,
        >(&self.exact_request_body)
        {
            Ok(arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody::OrdinaryRealmBootstrap(parsed))
                if *parsed == self.submission.http_body() => {}
            _ => return Err(arkret_wire::WireError::Protocol(
                "ordinary Realm bootstrap exact body does not match the submitted unit".to_owned(),
            )),
        }
        let first = &self.transactions[0];
        if !self.event_approvals.is_empty() && self.event_approvals.len() != self.transactions.len()
        {
            return Err(arkret_wire::WireError::Protocol(
                "ordinary Realm bootstrap approval history is incomplete".to_owned(),
            ));
        }
        for (index, (submitted, transaction)) in self
            .submission
            .events
            .iter()
            .zip(&self.transactions)
            .enumerate()
        {
            if let Some(prepared) = self.event_approvals.get(index) {
                let signatures = prepared.as_ref().map(|evidence| {
                    evidence
                        .methods
                        .iter()
                        .map(|method| method.signature.clone())
                        .collect::<Vec<_>>()
                });
                if signatures != submitted.approval_signatures {
                    return Err(arkret_wire::WireError::Protocol(
                        "ordinary Realm bootstrap approval history differs from its submitted evidence".to_owned(),
                    ));
                }
            }
            transaction.validate()?;
            validate_founding_device(first, transaction)?;
            if submitted.event != transaction.event
                || transaction.expected_authority != first.expected_authority
                || transaction.mls_state.is_some()
                    != (transaction.event.kind == arkret_wire::EventKind::MlsGenesis)
                || !transaction.welcomes.is_empty()
            {
                return Err(arkret_wire::WireError::Protocol(
                    "ordinary Realm bootstrap transaction diverges from its submitted Event or authority"
                        .to_owned(),
                ));
            }
        }
        arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapAcceptanceOutcome {
            unit_kind: self.submission.unit_kind,
            status: arkret_models_kernel::authority_commit::AggregateAcceptanceStatus::Committed,
            commits: self
                .transactions
                .iter()
                .map(|transaction| transaction.commit.clone())
                .collect(),
        }
        .validate()?;
        Ok(())
    }
}

/// The public MLS transition an accepted `ak.mls.genesis` or `ak.mls.commit`
/// installs (encryption-and-audit.md §2.2, §5.1).
///
/// The serving layer verified the RFC 9420 public transition from the exact
/// Event bytes against `base`; the accepting transaction installs it only
/// while `base` is still the scope's current group, so a concurrent winner
/// turns this attempt into a zero-write refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsStateInstallation {
    /// Native signed source for a recovery by the replacement Device or Agent Runtime.
    pub recovery_source: Option<arkret_models_kernel::content_history::ContentRecoverySource>,
    pub effective_scope: arkret_wire::ScopeRef,
    /// `None` for Genesis; otherwise the exact current group the Commit was
    /// verified against.
    pub base: Option<MlsInstalledBase>,
    /// The epoch the transition reaches.
    pub epoch: u64,
    /// Station-private public RFC 9420 tracker state at `epoch`. It holds no
    /// member secret and is never a wire value.
    pub public_state: Vec<u8>,
    /// The distinct principals of every leaf of the public state at `epoch`,
    /// read from the verified tracker. A Direct Conversation Realm decides its
    /// exact-pair group state from them (contact-and-direct-conversation.md
    /// §7.2, §8.3).
    pub member_principals: std::collections::BTreeSet<arkret_wire::ActorId>,
    /// Every inline Proposal actually consumed by a verified Commit, in its
    /// signed PublicMessage wire order. Empty for Genesis or self-update.
    /// The accepting PG transaction freezes these with the winning Commit.
    pub consumed_proposals: Vec<MlsConsumedProposalInstallation>,
    /// Verified GroupInfo and ratchet tree bytes, published in the winning transaction.
    pub public_blobs: Vec<MlsPublicBlob>,
}

/// Station-private historical leaf coordinates derived only from verified RFC
/// public state. Leaf indices never enter the roster read wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsProposalLeafProvenance {
    pub leaf_index: u32,
    pub actor_id: arkret_wire::ActorId,
    pub signature_key: arkret_wire::Base64UrlString,
}

/// Exact accepted Commit Proposal provenance carried from the SDK public
/// tracker into one PG acceptance transaction. It is not a protocol DTO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsConsumedProposalInstallation {
    pub ordinal: u64,
    pub proposal_ref: Vec<u8>,
    pub proposal_type: u16,
    pub proposal_wire: Vec<u8>,
    pub sender_leaf: MlsProposalLeafProvenance,
    pub target_before: Option<MlsProposalLeafProvenance>,
    pub target_after: Option<MlsProposalLeafProvenance>,
}

/// Verified bytes which become durable only in the winning MLS transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsPublicBlob {
    pub blob_ref: arkret_wire::BlobRef,
    pub bytes: Vec<u8>,
}

pub const MLS_PUBLIC_STORAGE_BACKEND: &str = "mls_public";
pub const MLS_PUBLIC_STORAGE_PREFIX: &str = "mls-public/";

impl MlsPublicBlob {
    pub fn storage_key(&self) -> String {
        format!("{MLS_PUBLIC_STORAGE_PREFIX}{}", self.blob_ref)
    }
}

/// The current group coordinates a Commit transition was verified against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsInstalledBase {
    pub current_mls_commit_event_ref: arkret_wire::EventId,
    pub epoch: u64,
}

/// One producer-signed Welcome the serving layer verified.
///
/// A recipient this Station hosts carries the exact KeyPackage claim ledger
/// entry its Welcome was verified against (device-lifecycle.md, claim ledger
/// rules) and is queued here. A recipient another Station hosts carries no
/// local claim: its Welcome rides the Commit's committed-replication intent
/// to that Station, which re-verifies the claim (encryption-and-audit.md
/// §2.2).
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedMlsWelcome {
    /// Original for a forwarded remote Add, verified and archived at acceptance.
    pub claim_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    pub delivery: MlsWelcomeDelivery,
    pub claim_source: Option<arkret_models_kernel::authority_commit::MlsAddClaimSource>,
    pub claim: Option<MlsWelcomeClaimLedgerKey>,
    /// Required for a locally hosted native package; storage checks the original
    /// package and current PCR/scope facts inside the accepting transaction.
    pub applet_device_scope_guard: Option<crate::AppletManagedDeviceScopeGuard>,
}

/// Historical facts selected and cross-checked at one governing read cut.
/// The Station service signs a manifest over these complete ordered records;
/// leaf indices and the claim batch never enter this result.
#[derive(Clone, Debug)]
pub struct MlsRosterAuthorityFacts {
    pub service_resolutions:
        std::collections::BTreeMap<String, arkret_models_identity::AuthenticatedServiceResolution>,
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    pub group_info_ref: arkret_wire::BlobRef,
    pub ratchet_tree_ref: arkret_wire::BlobRef,
    pub authority_head_commit_event_ref: EventId,
    pub records: Vec<arkret_models_kernel::mls_roster_authority::MlsRosterRecord>,
}

#[derive(Clone, Debug)]
pub enum MlsMemberRosterSelectorRead {
    NotFound,
    RevisionUnavailable,
    Authorized {
        request: Box<arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody>,
        governance_station_id: arkret_wire::DidCoreId,
    },
}

/// A current authorization decision and the selected governor head, without
/// loading historical Add originals. A subsequent signed read rechecks the
/// authorization and independently verifies the full frozen source.
#[derive(Clone, Debug)]
pub enum MlsRosterAuthorityPreflight {
    NotFound,
    RevisionUnavailable,
    ForwardRequired,
    Authorized {
        authority_head_commit_event_ref: EventId,
    },
}

#[derive(Clone, Debug)]
pub enum MlsRosterAuthorityRead {
    NotFound,
    RevisionUnavailable,
    /// `None` means the caller's Account Station proved its local cut but
    /// must forward to governance for the complete historical facts.
    Authorized {
        facts: Option<MlsRosterAuthorityFacts>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsRemovalTargetsProjection {
    pub public_tree_ref: arkret_wire::BlobRef,
    pub epoch: u64,
    pub current_key_access_revision: u64,
    pub covered_key_access_revision: u64,
    pub removal_leaf_indices: Vec<u32>,
    pub governance_station_id: arkret_wire::DidCoreId,
    pub governance_generation: u64,
}

#[derive(Clone, Debug)]
pub enum MlsRemovalTargetsRead {
    NotFound,
    RevisionUnavailable,
    ForwardRequired {
        governance_station_id: arkret_wire::DidCoreId,
    },
    Authorized(Box<MlsRemovalTargetsProjection>),
}

/// The durable claim ledger row `keypackage_claim_ref` resolved to, with the
/// exact request digest the verification read; the accepting transaction
/// requires the row to still hold that request and a live claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsWelcomeClaimLedgerKey {
    pub source_id: String,
    pub claim_request_token: String,
    pub request_digest: String,
}

/// Why the current MLS send gate refuses one application body
/// (encryption-and-audit.md §2.5.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlsSendGateRefusal {
    /// Plaintext into a scope with an accepted `ak.mls.genesis`.
    ActivationRequired,
    /// Ciphertext into a scope with no accepted MLS Genesis/current group.
    NotActivated,
    /// The scope's key-access revision still awaits a covering winning
    /// Commit: the sender pauses instead of re-encrypting.
    EpochUpdateRequired,
    /// The frozen epoch or `group_state_ref` differs from the ready current
    /// group: the sender refreshes the group and re-encrypts a new request.
    EpochMismatch,
}

impl MlsSendGateRefusal {
    /// The registered identity the refusal carries.
    #[must_use]
    pub const fn conflict_code(self) -> crate::ConflictCode {
        match self {
            Self::ActivationRequired => crate::ConflictCode::MlsActivationRequired,
            Self::NotActivated => crate::ConflictCode::FailedPrecondition,
            Self::EpochUpdateRequired => crate::ConflictCode::EpochUpdateRequired,
            Self::EpochMismatch => crate::ConflictCode::EpochMismatch,
        }
    }

    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::ActivationRequired => "plaintext is not allowed after MLS activation",
            Self::NotActivated => "scope has no accepted MLS group",
            Self::EpochUpdateRequired => {
                "the scope key-access revision is not yet covered by an accepted MLS Commit"
            }
            Self::EpochMismatch => "frozen message encryption context is no longer applicable",
        }
    }

    /// The refusal as the persistence conflict its registered code parses
    /// back from.
    #[must_use]
    pub fn into_conflict(self) -> crate::PersistenceError {
        crate::PersistenceError::Conflict(format!("{}: {}", self.conflict_code(), self.detail()))
    }
}

/// The encrypted envelopes one `ak.message.create` payload carries, content
/// first: `None` for a plaintext body.
pub fn message_create_envelopes(
    payload: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<Option<Vec<arkret_models_crypto::EncryptedEnvelope>>, String> {
    let envelope = |field: &str| {
        payload
            .get(field)
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()
            .map_err(|error| format!("message {field}: {error}"))
    };
    match (
        envelope("encrypted_content")?,
        envelope("encrypted_metadata")?,
    ) {
        (Some(content), metadata) => Ok(Some(std::iter::once(content).chain(metadata).collect())),
        (None, None) => Ok(None),
        (None, Some(_)) => Err("message encrypted_metadata requires encrypted_content".to_owned()),
    }
}

/// encryption-and-audit.md §2.5.2: decide the current MLS send gate of one
/// application body against the scope's `current` group. `envelopes` is
/// `None` for plaintext and otherwise every encrypted envelope of the body.
/// An uncovered key-access revision wins over a stale frozen epoch; the
/// sending endpoint's own authorization is decided by the caller first, at
/// the same cut.
pub fn decide_mls_send_gate(
    current: Option<&arkret_wire::MlsGroupValue>,
    scope: &arkret_wire::ScopeRef,
    envelopes: Option<&[&arkret_models_crypto::EncryptedEnvelope]>,
) -> Result<(), MlsSendGateRefusal> {
    let Some(envelopes) = envelopes else {
        return match current {
            Some(_) => Err(MlsSendGateRefusal::ActivationRequired),
            None => Ok(()),
        };
    };
    let current = current.ok_or(MlsSendGateRefusal::NotActivated)?;
    if current.covered_key_access_revision < current.current_key_access_revision {
        return Err(MlsSendGateRefusal::EpochUpdateRequired);
    }
    if current.effective_scope != *scope
        || envelopes.iter().any(|envelope| {
            envelope.encryption_context.epoch() != current.epoch
                || envelope.encryption_context.group_state_ref()
                    != &current.current_mls_commit_event_ref
        })
    {
        return Err(MlsSendGateRefusal::EpochMismatch);
    }
    Ok(())
}

impl AuthorityCommitTransaction {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if !self.welcomes.is_empty() && self.recipient_queue_capacity == 0 {
            return Err(arkret_wire::WireError::Protocol(
                "MLS Welcome transaction omitted its recipient queue capacity".to_owned(),
            ));
        }
        self.event.validate_for_submit_structural()?;
        self.commit.validate_shape()?;
        let expected_stream = self.event.stream_ref()?;
        if self.expected_authority.realm_id != self.event.require_realm_id()?
            || self.commit.event_ref != self.event.event_id
            || self.commit.stream_ref != expected_stream
            || self.commit.governance_generation != self.expected_authority.generation
            || self.commit.authority_ref != self.expected_authority.authority_ref
        {
            return Err(arkret_wire::WireError::Protocol(
                "authority commit transaction bindings disagree".to_owned(),
            ));
        }
        let is_mls = matches!(
            self.event.kind,
            arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
        );
        match &self.mls_state {
            Some(state) if is_mls => validate_mls_installation(&self.event, state)?,
            None if !is_mls => {}
            _ => {
                return Err(arkret_wire::WireError::Protocol(
                    "MLS Genesis or Commit acceptance requires exactly one installed group state"
                        .to_owned(),
                ));
            }
        }
        if !self.welcomes.is_empty() && self.event.kind != arkret_wire::EventKind::MlsCommit {
            return Err(arkret_wire::WireError::Protocol(
                "MLS Welcome delivery requires an MLS Commit Event".to_owned(),
            ));
        }
        for welcome in &self.welcomes {
            let delivery = &welcome.delivery;
            delivery.validate_shape()?;
            if delivery.effective_scope != self.event.scope_ref
                || delivery.commit_event_ref != self.event.event_id
            {
                return Err(arkret_wire::WireError::Protocol(
                    "MLS Welcome does not bind the committed Event and stream".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_mls_installation(
    event: &Event,
    state: &MlsStateInstallation,
) -> arkret_wire::Result<()> {
    let payload = serde_json::to_value(&event.payload).map_err(|error| {
        arkret_wire::WireError::Protocol(format!("MLS Event payload cannot be encoded: {error}"))
    })?;
    let mismatch = || {
        arkret_wire::WireError::Protocol(
            "installed MLS state differs from the signed governance binding".to_owned(),
        )
    };
    if state.public_state.is_empty() || state.effective_scope != event.scope_ref {
        return Err(mismatch());
    }
    match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(payload).map_err(|error| {
                    arkret_wire::WireError::Protocol(format!(
                        "MLS Genesis Event has no valid payload: {error}"
                    ))
                })?;
            payload.validate()?;
            if payload.effective_scope() != &event.scope_ref
                || state.base.is_some()
                || state.epoch != 0
                || !state.consumed_proposals.is_empty()
            {
                return Err(mismatch());
            }
            let carried = state
                .public_blobs
                .iter()
                .map(|blob| &blob.blob_ref)
                .collect::<Vec<_>>();
            if carried != [&payload.group_info_ref, &payload.ratchet_tree_ref] {
                return Err(arkret_wire::WireError::Protocol(
                    "an accepted Genesis stores exactly its GroupInfo and ratchet tree Blobs"
                        .to_owned(),
                ));
            }
        }
        _ => {
            let payload: arkret_models_crypto::MlsCommitPayload = serde_json::from_value(payload)
                .map_err(|error| {
                arkret_wire::WireError::Protocol(format!(
                    "MLS Commit Event has no valid governance binding: {error}"
                ))
            })?;
            let binding = payload.governance_binding();
            let Some(base) = &state.base else {
                return Err(mismatch());
            };
            let published = state
                .public_blobs
                .iter()
                .map(|blob| &blob.blob_ref)
                .collect::<Vec<_>>();
            if published != [payload.group_info_ref(), payload.ratchet_tree_ref()] {
                return Err(mismatch());
            }
            for (ordinal, proposal) in state.consumed_proposals.iter().enumerate() {
                if proposal.ordinal != ordinal as u64
                    || proposal.proposal_ref.is_empty()
                    || proposal.proposal_wire.is_empty()
                    || proposal.sender_leaf.actor_id != event.actor_id
                    || !matches!(
                        (
                            proposal.proposal_type,
                            &proposal.target_before,
                            &proposal.target_after
                        ),
                        (1, None, Some(_))
                            | (2, Some(_), Some(_))
                            | (3, Some(_), None)
                            | (4, None, None)
                            | (7, None, None)
                    )
                {
                    return Err(mismatch());
                }
            }
            if binding.effective_scope() != &event.scope_ref
                || base.current_mls_commit_event_ref != *payload.base_group_state_ref()
                || base.epoch != payload.base_epoch()
                || state.epoch != payload.next_epoch()
            {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityCommitWriteOutcome {
    Committed,
    Duplicate,
    StaleAuthority(CurrentRealmAuthority),
}

/// Outcome of the registered `accepted_device` authorization unit.
#[derive(Clone, Debug, PartialEq)]
pub enum AcceptedDeviceAuthorizationOutcome {
    /// This call committed the Event, its StreamCommit and the device current.
    Committed(arkret_wire::StreamCommit),
    /// The exact Event was already accepted; this is its stored Commit.
    Duplicate(arkret_wire::StreamCommit),
}

/// How a member Station holds one verified committed replica on a Realm
/// stream it does not govern (`federation.md` §4.1.1).
#[derive(Clone, Debug, PartialEq)]
pub enum CommittedReplicaRole {
    /// Verified ordinary Human leave received on the authenticated peer rail.
    OwnLeave,
    /// Authenticated governor delivery for a locally hosted member.
    GovernanceTermination {
        target: arkret_wire::AccountId,
        seal_only: bool,
    },
    /// A hosted member's own verified join (its `ak.member.state{join}` or
    /// its directed `ak.invite.accept`). While no hosted member is joined it
    /// opens the held stream -- or re-opens the stream this Station still
    /// holds, restarting continuity at the join -- which stays
    /// pending anchor until the governing Station's bootstrap snapshot is
    /// installed; otherwise it is an ordinary held-stream successor.
    OpeningJoin {
        member_account_id: arkret_wire::AccountId,
    },
    /// A direct successor of the held head of an anchored stream. At or
    /// below the installed bootstrap snapshot head it is held for continuity
    /// and as canonical bytes only, its effect already being in the installed
    /// typed current; after it, the hosted-member basis and the Event's
    /// visibility are re-verified against local typed current, which the
    /// Event then advances.
    HeldStream,
}

/// One committed Event a non-governance member Station stores as an exact
/// source replica (`federation.md` §3, §4.1.1).
///
/// The serving layer has already verified the producer proof, the source
/// StreamCommit under `authority` and the Event/Commit binding. The store
/// re-proves continuity, the anchor state and, for a successor, the
/// hosted-member basis and visibility under its own locks.
#[derive(Clone, Debug, PartialEq)]
pub struct CommittedReplica {
    /// Exact, peer-validated projection for withheld scan predecessors only.
    pub scan_redaction: Option<Box<arkret_wire::CurrentState>>,
    pub endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    pub join_grant: Option<Box<arkret_wire::MlsJoinKeypackageGrant>>,
    /// This Station's own service id; a replica never names it as governance.
    pub local_service_id: arkret_wire::DidCoreId,
    /// The verified remote current authority the source Commit verified under.
    pub authority: CurrentRealmAuthority,
    /// Required for a verified older-tenure Full received under a newer cut.
    pub historical_commit: Option<arkret_identity::VerifiedHistoricalStreamCommit>,
    pub event: arkret_wire::Event,
    pub commit: arkret_wire::StreamCommit,
    pub producer_signer_fact:
        Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    /// The immutable Genesis selector carried by an authenticated
    /// committed-replication item. A verified scan has no such carrier.
    pub genesis_event_ref: Option<EventId>,
    pub role: CommittedReplicaRole,
    pub received_at: arkret_canonical::Timestamp,
    /// The Welcomes the item carried for recipients this Station hosts whose
    /// claims the serving layer re-verified against this Station's ledger
    /// (encryption-and-audit.md §2.2 cross-station recipient); queued in the same
    /// transaction as the replica, each on its own.
    pub welcomes: Vec<VerifiedMlsWelcome>,
}

/// One verified StreamCommit whose Event the peer scan withheld, kept by a
/// member Station as a continuity-only chain node (`federation.md` §4.1.1).
/// It never enters the canonical Event store, a reducer, dedupe or digest.
#[derive(Clone, Debug, PartialEq)]
pub struct CommittedChainNode {
    pub local_service_id: arkret_wire::DidCoreId,
    pub authority: CurrentRealmAuthority,
    /// The same proof is required for continuity-only older-tenure nodes.
    pub historical_commit: Option<arkret_identity::VerifiedHistoricalStreamCommit>,
    pub commit: arkret_wire::StreamCommit,
}

/// A verified member-scan item staged for a single transaction. Withheld
/// evidence stays a chain node and never enters the Event reducer.
pub enum ScannedReplica {
    Full(Box<CommittedReplica>),
    Withheld(Box<CommittedChainNode>),
}

impl ScannedReplica {
    pub fn commit(&self) -> &arkret_wire::StreamCommit {
        match self {
            Self::Full(row) => &row.commit,
            Self::Withheld(row) => &row.commit,
        }
    }
    pub fn authority(&self) -> &CurrentRealmAuthority {
        match self {
            Self::Full(row) => &row.authority,
            Self::Withheld(row) => &row.authority,
        }
    }
}

/// Result of storing one committed replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommittedReplicaOutcome {
    Stored,
    Duplicate,
}

/// The Realm stream a member Station holds as a replica, opened by a hosted
/// member's own join (`federation.md` §4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaStreamAnchor {
    pub realm_id: arkret_wire::RealmId,
    pub join_commit: arkret_wire::StreamCommit,
    pub member_account_id: arkret_wire::AccountId,
    /// The installed bootstrap snapshot head; `None` while pending anchor.
    pub anchored_head: Option<CommitStreamHead>,
}

/// The original Genesis and its exact admission evidence. A referenced
/// bundle, whether received or read from the declared cache, is mandatory.
pub type BootstrapGenesisOriginal = (
    arkret_wire::CommittedEventFullView,
    Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    Option<arkret_wire::EndpointAuthBundleEntry>,
);

/// A verified bootstrap snapshot a member Station installs as the typed
/// current of its pending replica stream (`federation.md` §4.1.1).
#[derive(Clone, Debug, PartialEq)]
pub struct ReplicaAnchorInstall {
    pub realm_id: arkret_wire::RealmId,
    /// Exact independently verified founding original, retained without replay.
    pub genesis_original: BootstrapGenesisOriginal,
    /// Exact current bootstrap reader join. A pending anchor requires its
    /// original opening; refresh may use another proved hosted current join.
    pub join_commit_id: arkret_wire::StreamCommitId,
    /// Generation authenticated by the signed bootstrap snapshot.
    pub governance_generation: u64,
    /// The snapshot's head on the Realm stream, at or after the join.
    pub snapshot_head: CommitStreamHead,
    pub visible_stream_heads: Vec<CommitStreamHead>,
    pub current_state_entries: Vec<arkret_wire::CurrentState>,
    /// Exact signed bootstrap verified by the caller, archived with its rows.
    pub verified_snapshot: arkret_wire::RealmStateSnapshot,
}

/// Independently verified founding original retained atomically with a
/// member bootstrap. It never changes the ordinary replay head or floor.
#[derive(Clone, Debug, PartialEq)]
pub struct ReplicaBootstrapInstall {
    pub anchor: ReplicaAnchorInstall,
    pub genesis: arkret_wire::CommittedEventFullView,
    pub producer_signer_fact:
        Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
}

/// Inputs for the same read-only Signal eligibility cut used by every layer.
#[derive(Clone, Copy, Debug)]
pub struct SignalScopeAuthorityQuery<'a> {
    pub sender_endpoint: Option<(&'a arkret_wire::EndpointId, arkret_canonical::Timestamp)>,
    pub recipient: Option<(&'a arkret_wire::ActorId, &'a arkret_wire::EndpointId)>,
    pub scope: &'a arkret_wire::ScopeRef,
    pub authority_commit_id: &'a StreamCommitId,
    pub sender: &'a arkret_wire::ActorId,
    pub signal_class: arkret_wire::SignalClass,
    pub sent_at: Timestamp,
    pub at: Timestamp,
    pub include_product_authority: bool,
    pub product_agent: Option<(
        &'a arkret_wire::AccountId,
        &'a arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    )>,
}

/// A rejected admission is a per-envelope result, independent of storage errors.
pub type SignalScopeDecision = Result<
    SignalScopeAuthority,
    arkret_models_collaboration::signal_operations::SignalRejectionReason,
>;

/// Internal read-only eligibility at the Signal's signed and current cuts.
#[derive(Clone, Debug)]
pub struct SignalScopeAuthority {
    pub recipient_actors: Vec<arkret_wire::ActorId>,
    pub historical_mls_event_ref: arkret_wire::EventId,
    pub current_mls: arkret_wire::MlsGroupValue,
    pub cipher_suite: String,
    pub current_realm_head: arkret_wire::CommitStreamHead,
    pub current_scope_head: arkret_wire::CommitStreamHead,
    pub product_authority: Option<Box<arkret_models_collaboration::SignalProductAuthority>>,
}

/// Accepted Call state and complete-ActorId roster at one held stream head.
#[derive(Clone, Debug)]
pub struct CallCurrentCut {
    pub scope_ref: arkret_wire::ScopeRef,
    pub head: arkret_wire::CommitStreamHead,
    pub generation: u64,
    pub lifecycle: arkret_models_collaboration::events_payloads::call::CallLifecycleState,
    pub focus: Option<arkret_models_collaboration::events_payloads::call::CallFocus>,
    pub participants: Vec<(
        arkret_models_collaboration::events_payloads::call::CallParticipant,
        arkret_wire::StreamCommit,
    )>,
    pub roster_revision: Option<arkret_wire::CurrentRevision>,
    pub moderation_revision: Option<arkret_wire::CurrentRevision>,
    pub moderation_current:
        Option<arkret_models_collaboration::events_payloads::call::CallModerationCurrentValue>,
    pub moderation: Vec<arkret_models_collaboration::events_payloads::call::CallParticipantRemoval>,
}

/// The opaque room name shared by the LiveKit token issuer and admission gate.
pub fn livekit_room_name(realm: &str, call: &str, focus: &str) -> String {
    let digest = arkret_canonical::canonical::sha256_hex_from_slices(&[
        realm.as_bytes(),
        b"\0",
        call.as_bytes(),
        b"\0",
        focus.as_bytes(),
    ]);
    format!("ak_call_{}", &digest[..16])
}

/// One atomic read cut for a member's MLS Genesis material request. A member
/// Station may authorize from its verified replica without holding Genesis
/// FullView; the governing Station must return the exact accepted Genesis.
#[derive(Clone, Debug)]
pub enum MlsMemberGroupStateMaterialRead {
    NotFound,
    RevisionUnavailable,
    Authorized {
        group_state_event: Option<Box<arkret_wire::CommittedEventFullView>>,
    },
}

/// One request-local observation of the configured Account Authority's complete
/// authenticated resolve answer. It is never serialized or persisted, and does
/// not turn record signing or receipt acceptance time into a freshness TTL.
#[derive(Clone, Debug)]
pub struct AccountStatusCurrentObservation {
    record: arkret_models_kernel::account_status::AccountStatusRecord,
    completed_at: std::time::Instant,
}

impl AccountStatusCurrentObservation {
    /// Called only after the original signed resolve reaches its final page
    /// and every returned original record is verified and monotonically stored.
    pub fn after_authenticated_resolve(
        record: arkret_models_kernel::account_status::AccountStatusRecord,
    ) -> Self {
        Self {
            record,
            completed_at: std::time::Instant::now(),
        }
    }

    pub fn record(&self) -> &arkret_models_kernel::account_status::AccountStatusRecord {
        &self.record
    }

    pub fn is_completed(&self) -> bool {
        self.completed_at <= std::time::Instant::now()
    }
}

/// Process-local authenticated Human endpoint for its own PCR archive.
/// No MLS leaf or ordinary membership is an authorization input.
#[derive(Clone, Debug)]
pub struct HumanPcrHistoryReader {
    pub account_id: arkret_wire::AccountId,
    pub device_id: arkret_wire::DeviceId,
    pub credential_device_binding:
        Option<arkret_models_identity::session_credential::SessionGrantDeviceBinding>,
    pub credential_expires_at: Timestamp,
    pub account_status_observation: Option<AccountStatusCurrentObservation>,
}

/// Authenticated first-party inputs for the home Station's personal Sidecar history.
#[derive(Clone, Debug)]
pub struct OwnerSidecarHistoryReader {
    pub holder: SidecarHistoryHolder,
    pub station_history: arkret_models_identity::AuthenticatedServiceResolution,
}

#[derive(Clone, Debug)]
pub enum SidecarHistoryHolder {
    Controller(Box<HumanPcrHistoryReader>),
    Agent {
        account: arkret_wire::AccountId,
        controller: arkret_wire::AccountId,
        credentials: Box<AccountContentDeliveryInput>,
    },
}

impl OwnerSidecarHistoryReader {
    pub fn account(&self) -> &arkret_wire::AccountId {
        match &self.holder {
            SidecarHistoryHolder::Controller(device) => &device.account_id,
            SidecarHistoryHolder::Agent { account, .. } => account,
        }
    }
    pub fn controller(&self) -> &arkret_wire::AccountId {
        match &self.holder {
            SidecarHistoryHolder::Controller(device) => &device.account_id,
            SidecarHistoryHolder::Agent { controller, .. } => controller,
        }
    }
    pub fn agent_credentials(&self) -> Option<&AccountContentDeliveryInput> {
        match &self.holder {
            SidecarHistoryHolder::Controller(_) => None,
            SidecarHistoryHolder::Agent { credentials, .. } => Some(credentials),
        }
    }
}

/// Exact Full original with the signer resolution retained at its admission.
pub type PrivateSidecarOriginal = (
    arkret_wire::CommittedEventFullView,
    arkret_models_identity::SignerKeyResolution,
);
pub type PrivateSidecarOriginalDelivery = Option<(
    Vec<PrivateSidecarOriginal>,
    Box<dyn AccountContentDeliveryGuard>,
)>;
pub type PrivateSidecarStreamListing = Option<(
    Vec<arkret_wire::RealmStreamView>,
    Box<dyn AccountContentDeliveryGuard>,
)>;

/// A missing issuance can be reported only after native owner and device qualification.
pub type OwnerSidecarSnapshotDelivery =
    Option<(RealmStateSnapshot, Box<dyn AccountContentDeliveryGuard>)>;

/// A request-local read result, never serialized or used as an authority token.
pub enum HumanPcrHistoryRead<T> {
    NotApplicable,
    /// The caller fetches the registered authenticated Account-status resolve,
    /// then retries; this branch grants no access and retains no lease.
    CurrentStatusRequired,
    Ready {
        value: T,
        guard: Box<dyn AccountContentDeliveryGuard>,
    },
}

/// Process-local publication inputs using the original SDK content models.
/// This is not a wire object or a reusable authorization assertion.
#[derive(Clone, Debug, Default)]
pub struct AccountContentDeliveryInput {
    /// Exact minimal membership rows for an Agent account-stream handoff.
    pub agent_membership_list:
        Option<Vec<arkret_models_collaboration::sync_frames::demand_sync::AccountRealmView>>,
    /// New Blob bytes at an exact Realm upload boundary; never a read grant.
    pub native_blob_upload: Option<arkret_wire::RealmId>,
    pub realms: Vec<arkret_wire::RealmId>,
    pub committed_events: Vec<arkret_wire::CommittedEventView>,
    /// Exact original selected by the authenticated self committed Event GET.
    pub exact_event_read: Option<arkret_wire::EventId>,
    /// Exact immutable claim response and the real native endpoints whose
    /// current material permission must remain held through this handoff.
    pub keypackage_claims: Vec<crate::MlsKeyPackageClaimDelivery>,
    /// Exact member selectors for public MLS material at the native handoff cut.
    pub mls_group_material_reads: Vec<
        arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
    >,
    pub mls_roster_reads:
        Vec<arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody>,
    /// Exact prepared scan and original SDK response, re-read on the held cut.
    pub stream_scans: Vec<(
        arkret_wire::StreamScanRequestBody,
        arkret_wire::StreamScanResponseBody,
    )>,
    pub current_views:
        Vec<arkret_models_collaboration::sync_frames::current_states::AccountStateView>,
    pub projection_lists: Vec<(
        arkret_wire::RealmId,
        bool,
        arkret_models_collaboration::objects::query_projection::SpacePage,
        arkret_models_collaboration::objects::query_projection::StrandPage,
    )>,
    pub account_status_observations: Vec<AccountStatusCurrentObservation>,
    /// Exact originals for a single frozen navigation page, including an empty terminal page.
    pub frozen_link_commits: Option<Vec<StreamCommitId>>,
    pub realm_link_reads: Vec<(
        arkret_models_kernel::governance::realm_governance::RealmLinkList,
        Option<Vec<String>>,
    )>,
    pub snapshots: Vec<arkret_wire::RealmStateSnapshot>,
    /// Set only for an Agent recipient queue page consisting entirely of MLS Welcomes.
    pub agent_welcome_queue_page: bool,
    pub future_materials: Vec<arkret_wire::MlsWelcomeDelivery>,
    pub notifications:
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::NotificationDelta>,
    pub exact_reads: Vec<(
        arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    )>,
    /// One fresh authenticated governor answer, bound to this local response.
    pub governed_exact_read: Option<(
        arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
        CurrentRealmAuthority,
    )>,
    pub watch_reads: Vec<(crate::WatchCellKey, crate::WatchCellRead)>,
    /// Trusted in-process witness from a fresh authenticated governing peer.
    /// It is only consumed by this one response's local delivery guard.
    pub remote_watch_read: Option<(
        crate::WatchCellKey,
        crate::WatchCellRead,
        CurrentRealmAuthority,
    )>,

    pub watch_delivery_device: Option<crate::DeviceRevocationGateSelector>,
    /// Authenticated exact private material, verified before entering delivery.
    pub realm_actor_material: Option<
        Box<(
            arkret_models_applet::AccountRealmMaterialRequest,
            arkret_models_applet::AccountRealmMaterialResponseBody,
            CurrentRealmAuthority,
        )>,
    >,
    /// Local bearer sessions retain their exact stored Account through handoff.
    /// Request-scoped signed grants are freshly introspected at the HTTP cut.
    pub watch_local_session: Option<(String, crate::AccountPk)>,
    pub blobs: Vec<(
        arkret_wire::BlobRef,
        crate::BlobRecord,
        arkret_wire::CapabilityActionId,
    )>,
    pub credential_expires_at: Option<arkret_canonical::Timestamp>,
    pub agent_session_scope: Option<(Vec<String>, arkret_models_identity::SessionGrantScope)>,
    pub agent_endpoint: Option<crate::AgentEndpointGuard>,
    pub applet_endpoint: Option<AppletManagedDeviceScopeGuard>,
    pub qualified_agent_scope_evidence: Option<crate::VerifiedAgentScopeEvidence>,
    pub unresolved_content_realms: Vec<arkret_wire::RealmId>,
}

impl AccountContentDeliveryInput {
    pub fn committed(rows: &[arkret_wire::CommittedEventView]) -> Self {
        Self {
            realms: rows
                .iter()
                .filter_map(|row| row.commit().realm_id().cloned())
                .collect(),
            committed_events: rows.to_vec(),
            ..Self::default()
        }
    }

    pub fn snapshot(snapshot: &arkret_wire::RealmStateSnapshot) -> Self {
        Self {
            realms: std::iter::once(snapshot.realm_id.clone()).collect(),
            snapshots: vec![snapshot.clone()],
            ..Self::default()
        }
    }

    pub fn account_frame(
        frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    ) -> PersistenceResult<Self> {
        let mut input = Self::default();
        if let Some(realms) = &frame.realms_page {
            for (id, detail) in &realms.entries {
                if detail.unavailable.is_some() {
                    continue;
                }
                let realm = arkret_wire::RealmId::new(id)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                input.realms.push(realm.clone());
                input
                    .committed_events
                    .extend(detail.committed_events.iter().flatten().cloned());
                input.current_views.extend(detail.current.iter().cloned());
                if detail.state_at_window_start.is_some()
                    || (detail.member_roster.is_some()
                        && detail.member_roster != disclosed_member_roster(detail))
                {
                    input.unresolved_content_realms.push(realm);
                }
            }
        }
        for entry in frame.sidecar_windows.iter().flatten() {
            entry
                .validate()
                .map_err(PersistenceError::wire_validation)?;
            input
                .committed_events
                .extend(entry.committed_events.iter().cloned());
        }
        if let Some(deliveries) = &frame.to_device {
            for delivery in &deliveries.deliveries {
                if let arkret_models_kernel::device_messages::RecipientDelivery::MlsWelcome {
                    mls_welcome,
                } = delivery
                {
                    input
                        .realms
                        .extend(mls_welcome.effective_scope.realm_id().cloned());
                    input.future_materials.push(mls_welcome.clone());
                }
            }
        }
        if let Some(notifications) = &frame.notifications {
            for delta in &notifications.items {
                delta
                    .validate_shape()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                if let Some(content) = delta.ordinary_projection() {
                    input.realms.extend(content.scope_ref.realm_id().cloned());
                    input.notifications.push(delta.clone());
                }
            }
        }
        Ok(input)
    }
}

/// Process-local lock lease through the actual response handoff. It is never
/// serialized, signed, cached or accepted as a reusable authorization token.
#[async_trait]
pub trait AccountContentDeliveryGuard: Send {
    /// Available only while handing off a verified original Sidecar deposit.
    fn deposit_signer_key(&self) -> Option<&arkret_models_applet::DepositSignerKey> {
        None
    }

    /// Publish native Blob metadata in the same transaction as its held
    /// authorization cut. Ordinary read guards cannot perform this write.
    async fn commit_native_blob_upload(
        self: Box<Self>,
        _reference: &arkret_wire::BlobRef,
        _record: &crate::BlobRecord,
        _max_actor_bytes: u64,
        _max_realm_bytes: u64,
        _creation: Option<(&str, &str)>,
    ) -> PersistenceResult<crate::BlobRecord> {
        Err(crate::PersistenceError::Conflict(
            "native Blob upload admission is unavailable".into(),
        ))
    }
    /// Recheck clock-dependent facts from the held cut immediately before the
    /// transport accepts bytes. Locks cannot prevent an expiry or time window.
    fn permits_handoff(&self) -> bool {
        false
    }
    /// Finish any asynchronous validation at the physical frame boundary.
    /// The implementation retains its original cut and rechecks its clock.
    async fn prepare_handoff(&mut self) -> bool {
        self.permits_handoff()
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()>;
}

/// A refusal produced by the Station's current Blob authorization read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobPresignDenial {
    Unconfirmed,
    Redacted,
    ReadBanned,
    LegalHold,
    Erased,
    NonceRevoked,
    RoutingUnlinkability,
    DirectDownloadDisallowed,
}

/// Home-side checks for one live delivery. The caller verifies the original
/// governing signature and authority bundle before presenting the narrow snapshot.
#[async_trait]
pub trait HostedAgentHistoryRead: AccountContentDeliveryGuard {
    async fn qualify_archived_history(
        &mut self,
        snapshot: &arkret_wire::RealmStateSnapshot,
    ) -> PersistenceResult<()>;
    async fn permits_request(&mut self) -> bool;
    async fn discard(self: Box<Self>) -> PersistenceResult<()>;
    async fn accept_history(
        &mut self,
        snapshot: &arkret_wire::RealmStateSnapshot,
    ) -> PersistenceResult<()>;
    async fn accept_page(
        &mut self,
        page: &arkret_wire::StreamScanResponseBody,
    ) -> PersistenceResult<()>;
}

/// Exact principals, accepted source and current cut used to prepare a native reply.
pub struct NativeMessageReplyPreparation<'a> {
    pub agent: &'a arkret_wire::AccountId,
    pub controller: &'a arkret_wire::AccountId,
    pub caller: &'a arkret_wire::AccountId,
    pub station: &'a arkret_wire::DidCoreId,
    pub source: &'a arkret_wire::CommittedEventFullView,
    pub strand: &'a arkret_wire::StrandId,
    pub input: &'a AccountContentDeliveryInput,
    pub deployment: arkret_models_kernel::governance::agent_participation::ParticipationBits,
}

/// Admission material for one signed position in a private stream.
/// The owner authorization and its signer fact are re-read under the write lock.
pub struct PrivatePosition {
    /// Holder station's validated targeted invitation for an answering leg.
    pub invitation: Option<arkret_models_collaboration::call_invitation::CallInvitationEnvelope>,
    pub mls_state: Option<MlsStateInstallation>,
    pub welcomes: Vec<VerifiedMlsWelcome>,
    pub recipient_queue_capacity: usize,
    pub original: Option<crate::IdempotencyRecord>,
    pub commit: arkret_wire::StreamCommit,
    pub guard: SelfProducerCommitGuard,
    pub fact: Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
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
pub use port_actor_control::ActorControlPort;
pub use port_forward::ForwardPort;
pub use port_founding::FoundingPort;
pub use port_handoff::HandoffPort;
pub use port_history::HistoryPort;
pub use port_media::MediaPort;
pub use port_membership::MembershipPort;
pub use port_mls::MlsPort;
pub use port_producer::ProducerPort;
pub use port_replica::ReplicaPort;
pub use port_sidecar::SidecarPort;

#[derive(Debug, Clone)]
pub enum SidecarEnsureReceipt {
    Committed {
        committed_event_refs: Vec<arkret_wire::CommittedEventRef>,
    },
    Duplicate {
        committed_event_refs: Vec<arkret_wire::CommittedEventRef>,
    },
}
pub use port_snapshot::SnapshotPort;
pub use port_stream_commit::StreamCommitPort;

/// A complete authority adapter. Transaction boundaries are declared by
/// each port and cannot be composed from independent checkouts.
pub trait AuthorityCommitStore:
    MediaPort
    + ProducerPort
    + MlsPort
    + ReplicaPort
    + MembershipPort
    + ForwardPort
    + FoundingPort
    + ActorControlPort
    + StreamCommitPort
    + SidecarPort
    + SnapshotPort
    + HistoryPort
    + HandoffPort
{
}

#[cfg(test)]
mod mls_installation_tests {
    use arkret_models_crypto::{MlsCommitEnvelope, MlsCommitPayload, MlsGovernanceBindingPayload};
    use arkret_wire::{EventId, Hash, RealmId, ScopeRef};

    use super::{MlsInstalledBase, MlsPublicBlob, MlsStateInstallation, validate_mls_installation};

    fn commit_event(scope: &ScopeRef, payload: &MlsCommitPayload) -> arkret_wire::Event {
        arkret_wire::test_support::raw_event_for_actor_at(
            "ak.mls.commit",
            scope.clone(),
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:mls-committer.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:mls-station.example").unwrap(),
            )),
            serde_json::to_value(payload).unwrap(),
            arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn installed_state_must_match_signed_mls_binding() {
        let realm_id =
            RealmId::new("ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-").unwrap();
        let base =
            EventId::from_event_digest(&Hash::new(arkret_canonical::sha256_digest([1])).unwrap())
                .unwrap();
        let binding =
            MlsGovernanceBindingPayload::realm(realm_id.clone(), Some(base.clone()), 0, 1, 7)
                .unwrap();
        let commit_bytes = b"canonical-commit";
        let envelope = MlsCommitEnvelope {
            group_id: binding.mls_group_id().unwrap(),
            epoch: 1,
            commit: arkret_wire::base64url::base64url_encode(commit_bytes),
            commit_digest: Hash::new(arkret_canonical::sha256_digest(commit_bytes)).unwrap(),
            ratchet_tree: None,
        };
        let public_blob = |bytes: &[u8]| MlsPublicBlob {
            blob_ref: arkret_wire::BlobRef::from_bytes(bytes),
            bytes: bytes.to_vec(),
        };
        let info = public_blob(b"info");
        let tree = public_blob(b"tree");
        let payload = MlsCommitPayload::new(
            base.clone(),
            7,
            &envelope,
            binding,
            info.blob_ref.clone(),
            tree.blob_ref.clone(),
        )
        .unwrap();
        let scope = ScopeRef::Realm { realm_id };
        let event = commit_event(&scope, &payload);
        let installed = MlsStateInstallation {
            recovery_source: None,
            effective_scope: scope.clone(),
            base: Some(MlsInstalledBase {
                current_mls_commit_event_ref: base,
                epoch: 0,
            }),
            epoch: 1,
            public_state: vec![1],
            member_principals: Default::default(),
            consumed_proposals: Vec::new(),
            public_blobs: vec![info, tree],
        };
        assert!(validate_mls_installation(&event, &installed).is_ok());

        let mut missing_info = installed.clone();
        missing_info.public_blobs.remove(0);
        assert!(validate_mls_installation(&event, &missing_info).is_err());
        let mut swapped_refs = installed.clone();
        swapped_refs.public_blobs.swap(0, 1);
        assert!(validate_mls_installation(&event, &swapped_refs).is_err());
        let mut wrong_info = installed.clone();
        wrong_info.public_blobs[0] = public_blob(b"6");
        assert!(validate_mls_installation(&event, &wrong_info).is_err());

        let mut no_tree = installed.clone();
        no_tree.public_blobs.clear();
        assert!(validate_mls_installation(&event, &no_tree).is_err());
        let mut extra_tree = installed.clone();
        extra_tree
            .public_blobs
            .push(installed.public_blobs[0].clone());
        assert!(validate_mls_installation(&event, &extra_tree).is_err());

        let mut wrong_base = installed.clone();
        wrong_base
            .base
            .as_mut()
            .unwrap()
            .current_mls_commit_event_ref =
            EventId::from_event_digest(&Hash::new(arkret_canonical::sha256_digest([2])).unwrap())
                .unwrap();
        assert!(validate_mls_installation(&event, &wrong_base).is_err());

        let mut wrong_epoch = installed.clone();
        wrong_epoch.epoch = 2;
        assert!(validate_mls_installation(&event, &wrong_epoch).is_err());

        let mut genesis_shaped = installed.clone();
        genesis_shaped.base = None;
        assert!(validate_mls_installation(&event, &genesis_shaped).is_err());

        let mut missing_state = installed;
        missing_state.public_state.clear();
        assert!(validate_mls_installation(&event, &missing_state).is_err());
    }
}

/// Process-local inputs, not a new wire protocol carrier or accepted marker.
#[derive(Clone, Debug)]
pub struct OrganizationPcrGovernanceChangeAdmissionWrite {
    pub transaction: AuthorityCommitTransaction,
    pub request: arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
    pub source_service_id: arkret_wire::DidCoreId,
    pub organization_log_entries: Vec<serde_json::Value>,
    pub organization_witness_records: Vec<serde_json::Value>,
    pub producer_service_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
}

/// A Station-private record retrieved by a SHA-256 digest of the random bearer.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPresignGrant {
    pub blob_ref: arkret_wire::BlobRef,
    pub scope_ref: Option<arkret_wire::ScopeRef>,
    pub issuer_id: arkret_wire::DidCoreId,
    pub issued_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
    pub purpose: String,
    pub nonce: String,
    pub access_scope: BlobPresignAccess,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPresignAccess {
    pub method: Vec<String>,
    pub byte_range: Option<[u64; 2]>,
}

/// A convenience roster may repeat only facts already disclosed in this
/// window. Never fetch older Events or infer an Account from an opaque actor.
pub fn disclosed_member_roster(
    detail: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> Option<arkret_models_collaboration::account_subscribe_projections::MemberRoster> {
    use arkret_models_collaboration::account_subscribe_projections::{
        MemberRoster, MemberRosterEntry, MemberRosterMembership,
    };
    use arkret_wire::{CurrentSelector, CurrentState, MembershipState};
    let current = detail.current.as_ref()?;
    let mut members = std::collections::BTreeMap::new();
    let mut identities = std::collections::BTreeMap::new();
    for CurrentState::Value {
        selector,
        revision,
        value,
    } in &current.entries
    {
        match selector {
            CurrentSelector::MemberState { actor_id } => {
                let state: arkret_wire::MemberStateValue =
                    serde_json::from_value(value.clone()).ok()?;
                let membership = match state.membership {
                    MembershipState::Join => MemberRosterMembership::Join,
                    MembershipState::Knock => MemberRosterMembership::Knock,
                    MembershipState::Leave | MembershipState::Ban => continue,
                };
                if members.insert(actor_id, membership).is_some()
                    || members.len() > MemberRoster::MAX_ENTRIES
                {
                    return None;
                }
            }
            CurrentSelector::MemberIdentityUpdates { member_id, .. } => {
                if identities.insert(member_id, revision).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if identities.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for (actor, membership) in members {
        let mut entry = MemberRosterEntry {
            actor_id: actor.clone(),
            membership,
            subject_account_id: None,
            identity_event_ids: Default::default(),
            member_display_state_digest: None,
            identity_events: None,
            handle_claim_digests: None,
            handle_claims: None,
            handle_claims_limited: None,
        };
        if let (Some(subject), Some(revision)) = (actor.as_account_id(), identities.get(actor)) {
            let row = detail.committed_events.as_ref()?.iter().find(|e| {
                e.commit().commit_id == revision.commit_id
                    && e.commit().stream_position == revision.stream_position
            })?;
            let event = row.reducer_input()?;
            if event.kind.as_str() != "ak.member.identity.update"
                || &event.actor_id != actor
                || event.realm_id().as_ref() != Some(&current.realm_id)
                || event.event_id != row.commit().event_ref
            {
                return None;
            }
            let digest =
                arkret_models_identity::member_display_state_digest(Some(&event.event_id), &[])
                    .ok()?;
            entry.subject_account_id = Some(subject.clone());
            entry.member_display_state_digest = Some(arkret_wire::Hash::new(digest).ok()?);
            entry.identity_events = Some(vec![event.clone()]);
        }
        entries.push(entry);
    }
    if !entries.iter().any(|entry| entry.identity_events.is_some()) {
        return None;
    }
    let roster = MemberRoster {
        entries,
        next_cursor: None,
        limited: false,
    };
    roster.validate().ok()?;
    Some(roster)
}

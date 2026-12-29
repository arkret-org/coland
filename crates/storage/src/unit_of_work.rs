use arkret_canonical::Timestamp;
use async_trait::async_trait;

use crate::{
    AccountDataRecord, CanonicalEventRecord, ContactRecord, ContactVerifiedMirrorRecord,
    DeviceRevocationGateSelector, DeviceRevocationTransition, FederationOutboxRecord,
    IdempotencyRecord, PersistenceError, PersistenceResult, ProjectionEventRecord,
};

/// Project an already-admitted Agent cascade Event onto the frozen Agent ActorId
/// set. This is not admission authority: the full signed actor (including its
/// hosting Station) must remain identical in the canonical record and payload.
/// An adapter must never guess an Agent's Station from its controller.
pub fn admitted_cascade_agent_id(
    record: &CanonicalEventRecord,
) -> PersistenceResult<arkret_wire::ActorId> {
    let event: arkret_wire::Event =
        serde_json::from_value(record.envelope.clone()).map_err(|error| {
            PersistenceError::SchemaViolation(format!("invalid Agent cascade Event: {error}"))
        })?;
    let arkret_wire::ActorId::Account { .. } = &event.actor_id else {
        return Err(PersistenceError::Conflict(
            "Agent cascade requires an account actor".to_owned(),
        ));
    };
    if record.actor_id != event.actor_id.to_string()
        || event.kind != arkret_wire::EventKind::MemberState
        || event
            .payload
            .get("member_actor_id")
            .and_then(|member| serde_json::from_value::<arkret_wire::ActorId>(member.clone()).ok())
            .as_ref()
            != Some(&event.actor_id)
    {
        return Err(PersistenceError::Conflict(
            "Agent cascade canonical actor does not bind the full Event member".to_owned(),
        ));
    }
    Ok(event.actor_id)
}

/// Contact projection mutation installed with its authority commit.
#[derive(Clone, Debug)]
pub struct ContactProjectionCommit {
    pub completion_intent: Option<crate::ContactCompletionIntent>,
    pub record: Box<ContactRecord>,
    pub expected_updated_at: Option<arkret_canonical::Timestamp>,
    pub conflict_code: String,
    pub verified_mirror: Option<ContactVerifiedMirrorRecord>,
    /// Optional holder-private policy mutation committed in the same unit as
    /// the Contact Event and lineage projection.
    pub invite_policy: Option<(
        arkret_wire::AccountId,
        arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
    )>,
}

/// All durable writes produced by accepting one canonical event.
///
/// Adapters must make the complete request visible atomically. Returning an
/// error must leave the event log, projection log, idempotency table, and
/// federation outbox unchanged.
/// One account-data register replaced by revision CAS inside an Event commit.
#[derive(Clone, Debug)]
pub struct AccountDataCasCommit {
    pub record: AccountDataRecord,
    pub expected_revision: u64,
    pub conflict_code: String,
}

/// Fresh Service document for one Applet Event, re-bound to the accepted epoch
/// and verified inside its accepting domain transaction. This is not a verdict.
#[derive(Clone, Debug)]
pub struct AppletEventProducerGuard {
    pub replay: Option<crate::AppletReplayCursor>,
    pub capture_host: Option<CaptureHostCheck>,
    pub service_did_document: arkret_identity::W3cDidDocument,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct VerifiedLiveKitStop {
    pub event_id: arkret_wire::EventId,
    pub realm_id: arkret_wire::RealmId,
    pub focus_handle: String,
    pub connect_url: String,
    pub room: String,
    pub participant_id: String,
    pub participant_sid: String,
    pub join_commit_id: arkret_wire::StreamCommitId,
    pub track_sid: String,
    pub capture_ids: Vec<String>,
    pub media: arkret_models_collaboration::events_payloads::call::CallModeratedTrackMedia,
}

#[derive(Clone, Debug)]
pub struct EventCommitRequest {
    pub verified_media_participant: Option<arkret_signatures::media::VerifiedCallParticipant>,
    pub verified_livekit_stop: Option<VerifiedLiveKitStop>,
    /// Current-authority transaction that orders the producer Event on its
    /// Realm, or Sidecar stream.
    pub authority_commit: crate::AuthorityCommitTransaction,
    /// Current producer authorization rechecked under this same Event/Commit,
    /// projection and CAS transaction for self submissions.
    pub self_producer_guard: Option<crate::SelfProducerCommitGuard>,
    pub applet_producer_guard: Option<AppletEventProducerGuard>,
    pub widget_token_gate: Option<crate::AppletWidgetTokenGateSelector>,
    /// Verifier-private subject evidence, rechecked inside the grant transaction.
    pub agent_grant_scope_evidence: Option<crate::VerifiedAgentScopeEvidence>,
    /// Cross-Station human-device producer evidence verified from an
    /// `authority_forward`; retained only with the Event's first Commit.
    pub forwarded_producer_evidence: Option<crate::ForwardedProducerDeviceEvidence>,
    /// Exact successor source candidate for an owner transfer. Construction
    /// only checks shape/bindings; the PG accepting cut independently checks
    /// original signatures, both validity instants and current authority.
    pub owner_transfer_successor: Option<crate::OwnerTransferSuccessorSource>,
    pub forwarded_agent_producer:
        Option<arkret_identity::agent_authority_evidence::VerifiedAgentProducer>,
    pub agent_deployment_ceiling:
        arkret_models_kernel::governance::agent_participation::ParticipationBits,
    pub event: CanonicalEventRecord,
    /// Internal result of projection-owned join-gate validation.  It is not
    /// authority: PostgreSQL must lock the exact policy named by the digest
    /// and re-evaluate all `parent_membership` dependencies before writing.
    pub parent_membership_admission: Option<ParentMembershipAdmissionCheck>,
    pub verified_join_proofs: Option<VerifiedJoinProofs>,
    pub contact_projection: Option<ContactProjectionCommit>,
    /// Reducer-derived target for an accepted `ak.device.revoke`.
    pub device_revocation_transition: Option<DeviceRevocationTransition>,
    /// Exact author-device generation rechecked inside the Event transaction.
    pub device_revocation_gate: Option<DeviceRevocationGateSelector>,
    pub projections: Vec<ProjectionEventRecord>,
    pub idempotency: Option<IdempotencyRecord>,
    pub outbox: Vec<FederationOutboxRecord>,
    /// The exact admission submission a Realm-stream Event was committed
    /// from. The transaction plans its committed-replication fanout
    /// (`federation.md` §4.1.1) from the same accepted cut it writes; an
    /// Event whose Realm has a remote joined member cannot commit without it.
    pub realm_fanout_source: Option<arkret_wire::EventAdmissionSubmission>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParentMembershipAdmissionCheck {
    pub expected_join_policy_digest: arkret_wire::Hash,
    /// `true` when the join-policy combinator can pass only if at least one
    /// source member row is currently `join`; `false` means another `any`
    /// branch already passed, while the durable dependency cut still needs
    /// revalidation.
    pub require_joined_source: bool,
}

/// Process-local signature verdicts bound to the exact membership original and policy.
/// The transaction independently reads its current policy and parent/hard gate state.
#[derive(Clone, Debug)]
pub struct VerifiedJoinProofs {
    pub event_digest: String,
    pub policy_digest: String,
    pub satisfied_gates: std::collections::BTreeSet<String>,
}

/// Applet projection mutation committed with a closed Event aggregate.
#[derive(Clone, Debug)]
pub struct AppletRecordCommit {
    pub applet_id: arkret_wire::AppletId,
    /// The accepted managed-actor identity winner used by this installation.
    /// `expected_record=None` is an insert-only first install; `Some` requires
    /// the already accepted winner to remain byte-for-byte unchanged.
    pub identity: AppletIdentityCommit,
    /// Exact durable record observed while validating the aggregate. `None`
    /// means the Applet must not exist and this mutation is an insert.
    pub expected_record: Option<serde_json::Value>,
    pub record: serde_json::Value,
}

#[derive(Clone, Debug)]
pub struct AppletIdentityCommit {
    pub target_station_id: arkret_wire::DidCoreId,
    pub expected_record: Option<serde_json::Value>,
    pub record: serde_json::Value,
}

/// Stable storage coordinate for one effective Applet installation. The
/// canonical scope JSON, rather than an ad-hoc realm concatenation,
/// keeps installs in different scopes disjoint and gives every backend the same
/// composite-key derivation.
pub fn applet_effective_scope_key(scope: &arkret_wire::ScopeRef) -> PersistenceResult<String> {
    arkret_canonical::canonical_sha256(scope).map_err(|error| {
        PersistenceError::Conflict(format!(
            "schema_violation: Applet effective_scope is not canonical: {error}"
        ))
    })
}

pub fn applet_effective_scope_key_from_record(
    record: &serde_json::Value,
) -> PersistenceResult<String> {
    let scope = record.get("effective_scope").cloned().ok_or_else(|| {
        PersistenceError::Conflict(
            "schema_violation: durable Applet installation omits effective_scope".to_owned(),
        )
    })?;
    let scope: arkret_wire::ScopeRef = serde_json::from_value(scope).map_err(|error| {
        PersistenceError::Conflict(format!(
            "schema_violation: durable Applet effective_scope is invalid: {error}"
        ))
    })?;
    applet_effective_scope_key(&scope)
}

pub fn applet_id_from_record(record: &serde_json::Value) -> PersistenceResult<&str> {
    record
        .get("applet_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "schema_violation: Applet installation record is missing applet_id".to_owned(),
            )
        })
}

/// Installation records are exact per-scope state only. Reject identity
/// anchors here as well as in the typed HTTP codec and PostgreSQL CHECK so the
/// memory and PostgreSQL adapters cannot drift into copying the accepted
/// identity winner back into every installation.
pub fn validate_applet_installation_record(record: &serde_json::Value) -> PersistenceResult<()> {
    const IDENTITY_FIELDS: &[&str] = &[
        "identity",
        "registry_id",
        "bot_actor_id",
        "bot_actor_station_id",
        "bot_actor_provision_ref",
        "bot_principal_control_realm_id",
        "initial_package",
        "initial_owner_actor_id",
        "initial_effective_scope",
        "initial_registration_event",
        "initial_capability_grant_refs",
        "bot_actor_provision_event",
        "bot_pcr_genesis_event",
        "bot_accountability_grant_event",
        "bot_profile_event",
        "globally_fenced_at",
    ];
    let object = record.as_object().ok_or_else(|| {
        PersistenceError::Conflict(
            "schema_violation: durable Applet installation is not an object".to_owned(),
        )
    })?;
    if let Some(field) = IDENTITY_FIELDS
        .iter()
        .find(|field| object.contains_key(**field))
    {
        return Err(PersistenceError::Conflict(format!(
            "schema_violation: Applet installation contains managed identity field {field}"
        )));
    }
    Ok(())
}

/// Decode the canonical namespace source from a strict durable Applet record.
///
/// The namespace claim table is a transaction-local conflict index, not a
/// second protocol carrier. Every adapter derives it from
/// `record.package.namespaces`; callers cannot supply an independently
/// drifting mirror.
pub fn applet_namespaces_from_record(
    record: &serde_json::Value,
) -> PersistenceResult<arkret_models_applet::AppletWireNamespaces> {
    let namespaces = record
        .pointer("/package/namespaces")
        .cloned()
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "schema_violation: durable Applet record omits package.namespaces".to_owned(),
            )
        })?;
    serde_json::from_value(namespaces).map_err(|error| {
        PersistenceError::Conflict(format!(
            "schema_violation: durable Applet package.namespaces are invalid: {error}"
        ))
    })
}

/// All durable writes produced by accepting a closed multi-Event aggregate.
#[derive(Clone, Debug)]
pub struct RealmOrganizationProofCommit {
    pub event_id: arkret_wire::EventId,
    pub verification_method: arkret_wire::DidUrl,
    pub signed_at: Timestamp,
    pub public_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct AppletRevokeInventory {
    pub revisions: Vec<(arkret_wire::GrantId, arkret_wire::StreamCommitId)>,
    pub members: Vec<arkret_wire::CommittedEventFullView>,
    pub widget_tokens: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AppletRevokeCommit {
    pub plan: arkret_models_applet::AppletRevokePlan,
    pub expected: serde_json::Value,
    pub head: arkret_wire::CommitStreamHead,
    pub idempotency: crate::IdempotencyRecord,
    pub approvals: Vec<Option<crate::EventApprovalCommit>>,
    pub budgets: Vec<crate::session_budget::SessionBudgetAdmission>,
}

#[derive(Clone, Debug)]
pub struct EventBatchCommitRequest {
    pub applet_revoke: Option<Box<AppletRevokeCommit>>,
    pub events: Vec<EventCommitRequest>,
    pub realm_organization_proof: Option<RealmOrganizationProofCommit>,
    pub event_approvals: Option<crate::EventApprovalCommit>,
    pub mimi_mapping: Option<crate::MimiMappingCommit>,
    pub applet_authoring_preview: Option<AppletAuthoringPreviewCommit>,
    pub agent_membership_cascade: Option<crate::AgentMembershipCascadeCommit>,
}

#[derive(Clone, Debug)]
pub struct AppletAuthoringPreviewCommit {
    pub subject_key: String,
    pub request_digest: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventCommitOutcome {
    pub event_inserted: bool,
    pub projections_inserted: usize,
    pub outbox_inserted: usize,
}

/// Private retry identity on the governing station. Only the comparison hash
/// omits approvals and the attempt key. Both hashes bind any static peer source.
#[derive(Clone, Debug)]
pub struct MlsApprovalAttempt {
    pub operation: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub comparison_hash: String,
    pub carries_approvals: bool,
}

#[derive(Debug)]
pub enum MlsSubmissionOutcome {
    Accepted(Box<arkret_wire::StreamCommit>),
    MissingApprovals(Box<arkret_wire::problem_details::Problem>),
}

pub type MlsAdmissionCommitSigner<'a> = dyn Fn(
        &crate::AuthorityCommitTransaction,
        arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_wire::StreamCommit>
    + Send
    + Sync
    + 'a;

#[async_trait]
pub trait EventCommitUnitOfWork: Send + Sync {
    async fn commit_mls_submission(
        &self,
        request: EventBatchCommitRequest,
        attempt: Option<MlsApprovalAttempt>,
        sign: &crate::MlsAdmissionCommitSigner<'_>,
    ) -> PersistenceResult<MlsSubmissionOutcome>;

    async fn commit_event(
        &self,
        request: EventCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome>;

    async fn commit_event_batch(
        &self,
        request: EventBatchCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome>;
}

// Deployment-local authorization, never accepted from the peer body. Each
// Station owns its policy independently, outside the producer's writable area.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureHosting {
    pub host: arkret_wire::DidCoreId,
    pub governor: arkret_wire::DidCoreId,
    pub producer: arkret_wire::DidCoreId,
    pub realm: arkret_wire::RealmId,
    pub expires_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug)]
pub struct CaptureHostCheck {
    pub path: std::path::PathBuf,
    pub host: arkret_wire::DidCoreId,
    pub governor: arkret_wire::DidCoreId,
}

impl CaptureHosting {
    pub fn read(path: &std::path::Path) -> Option<Self> {
        use std::io::Read;
        if !path.is_absolute() || !path.symlink_metadata().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(8193)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > 8192 {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }
}
impl CaptureHostCheck {
    pub fn allows(&self, event: &arkret_wire::Event) -> bool {
        let Some(policy) = CaptureHosting::read(&self.path) else {
            return false;
        };
        policy.host == self.host
            && policy.governor == self.governor
            && self.host != self.governor
            && policy.producer != self.host
            && policy.producer != self.governor
            && event.actor_id == arkret_wire::ActorId::service(policy.producer)
            && event.executed_by.is_none()
            && event.applet_id.is_none()
            && event.kind == arkret_wire::EventKind::CallState
            && event.scope_ref == arkret_wire::ScopeRef::realm(policy.realm)
            && arkret_canonical::Timestamp::now() < policy.expires_at
    }
}

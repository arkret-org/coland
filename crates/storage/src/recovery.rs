use super::{
    AuthorityCommitTransaction, PersistenceError, PersistenceResult, RecoveryPolicyRecord,
    RecoverySessionRecord, SecurityTransactionRecord, async_trait,
};

/// The complete terminal recovery unit admitted under one PCR stream-head and
/// generation CAS. Both signed Commits, both producer Events, the consumed
/// session and the terminal ledger must become visible in one durable write.
#[derive(Clone, Debug)]
pub struct RecoveryUnitCommitWrite {
    pub transaction: SecurityTransactionRecord,
    /// Independently verified Session snapshot; storage re-reads and compares
    /// it under the policy/PCR/session locks before the first write.
    pub verified_session: RecoverySessionRecord,
    pub predecessor: arkret_wire::CommitStreamHead,
    pub commits: [AuthorityCommitTransaction; 2],
    pub queued_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug)]
pub struct SeriesEraseWrite {
    pub account: arkret_wire::AccountId,
    pub device: arkret_wire::DeviceId,
    pub series: arkret_wire::BackupSeriesId,
    pub request: arkret_wire::RequestId,
    pub digest: String,
}

/// AA signature verified at authenticated self ingress. The PCR writer
/// rechecks the bound device generation, target, event and time under lock.
#[derive(Clone, Debug)]
pub struct DeviceRevokeWrite {
    pub approval: arkret_wire::DeviceRevokeApproval,
    pub commit: AuthorityCommitTransaction,
    pub queued_at: arkret_canonical::Timestamp,
}

impl RecoveryUnitCommitWrite {
    pub fn validate(&self) -> PersistenceResult<()> {
        let completion = self.transaction.recovery()?;
        completion
            .validate_structural()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let request: arkret_models_crypto::SecurityTransactionCreateRequestBody =
            serde_json::from_slice(&self.transaction.canonical_request).map_err(|e| {
                PersistenceError::SchemaViolation(format!("invalid single Recovery request: {e}"))
            })?;
        let arkret_models_crypto::SecurityTransactionCreateRequestBody::Recovery(request) =
            &request;
        completion
            .validate_for_request(request)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let canonical = arkret_canonical::canonical_json_bytes(
            &arkret_models_crypto::SecurityTransactionCreateRequestBody::Recovery(request.clone()),
        )
        .map_err(PersistenceError::database)?;
        let receipt = &completion.recovery_receipt;
        let session = &self.verified_session;
        if session.state != super::RecoverySessionLifecycle::Verified
            || session.transaction_id.is_some()
            || session.principal_id != receipt.account_id.principal_id
            || session.station_id != receipt.account_id.station_id
            || session.recovery_session_id != receipt.recovery_session_id.as_str()
            || session.session_grant_ref != receipt.session_grant_ref
            || session.session_grant_cnf_jkt != receipt.session_grant_cnf_jkt.as_str()
            || session.requesting_device_id != receipt.new_device_id.as_str()
            || session.policy_id != receipt.policy_id.as_str()
            || u64::from(session.policy_version) != receipt.policy_revision
            || session.trust_domain != receipt.trust_domain.as_str()
            || session.current_device_generation != receipt.previous_device_generation
            || session.identity_model != receipt.identity_model
            || session.accepted_stream_head != self.predecessor
            || receipt.expires_at > session.expires_at
            || receipt.expires_at <= self.queued_at
        {
            return Err(PersistenceError::SchemaViolation(
                "Recovery receipt changed its independently verified Session basis".into(),
            ));
        }
        let expected_stream = arkret_wire::StreamRef::Realm {
            realm_id: receipt.recovery_unit.events[0]
                .event
                .require_realm_id()
                .map_err(crate::PersistenceError::wire_validation)?,
        };
        let committed_ref = |item: &AuthorityCommitTransaction| arkret_wire::CommittedEventRef {
            event_id: item.event.event_id.clone(),
            commit_id: item.commit.commit_id.clone(),
            stream_ref: item.commit.stream_ref.clone(),
            stream_position: item.commit.stream_position,
        };
        if canonical != self.transaction.canonical_request
            || self.predecessor.stream_ref != expected_stream
            || self.predecessor.commit_id != receipt.recovery_unit.predecessor_ref
            || self.commits[0].event != receipt.recovery_unit.events[0].event
            || self.commits[1].event != receipt.recovery_unit.events[1].event
            || self.commits[0].commit.previous_commit_ref.as_ref()
                != Some(&self.predecessor.commit_id)
            || self.commits[0].commit.stream_position != self.predecessor.stream_position + 1
            || self.commits[1].commit.previous_commit_ref.as_ref()
                != Some(&self.commits[0].commit.commit_id)
            || self.commits[1].commit.stream_position != self.commits[0].commit.stream_position + 1
            || self
                .commits
                .iter()
                .any(|item| item.commit.stream_ref != expected_stream)
            || self.commits[0].expected_authority != self.commits[1].expected_authority
            || completion.completion_attestation.reanchor_event_ref
                != committed_ref(&self.commits[0])
            || completion
                .completion_attestation
                .device_authorization_event_ref
                != committed_ref(&self.commits[1])
            || self.queued_at != completion.created_at
        {
            return Err(PersistenceError::SchemaViolation("Recovery unit changed its full signed R, accepted predecessor or actual consecutive Commit pair".into()));
        }
        // These native candidate-produced Events have no threshold approval
        // carrier. Keep the full signed submissions in R and reject inapplicable
        // material explicitly instead of silently throwing it away.
        for slot in &receipt.recovery_unit.events {
            slot.validate()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            if slot.approval_signatures.is_some() {
                return Err(PersistenceError::SchemaViolation(
                    "native Recovery Event does not admit approval_signatures".into(),
                ));
            }
        }
        let candidate = session
            .requesting_device_public_key_did
            .strip_prefix("did:key:")
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("verified candidate is not did:key".into())
            })?;
        arkret_signatures::recovery::verify_recovery_receipt(
            receipt,
            &receipt.signature_proof.verification_method,
            &arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
                value: candidate.to_owned(),
            },
        )
        .map_err(|e| {
            PersistenceError::SchemaViolation(format!(
                "invalid Recovery original signature or possession: {e}"
            ))
        })?;
        for commit in &self.commits {
            commit
                .validate()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        }
        Ok(())
    }
}
/// Durable recovery policy store. Implementations enforce policy_id
/// uniqueness, `(account_id, version)` uniqueness, and the per-account
/// supersedes/version monotonicity check before accepting a new snapshot.
#[async_trait]
pub trait RecoveryPolicyStore: Send + Sync {
    async fn get_by_policy_id(
        &self,
        policy_id: &str,
    ) -> PersistenceResult<Option<RecoveryPolicyRecord>>;
    async fn get_active_for_account(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<RecoveryPolicyRecord>>;
    /// All policies for a principal, newest version first (REC-1 read API /
    /// UI audit history).
    async fn list_for_account(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Vec<RecoveryPolicyRecord>>;
    /// Admit one device-signed `ak.policy.set` recovery policy publication
    /// (key-management.md §8, §8.1). The Event, its StreamCommit and the
    /// accepted policy row are written in one transaction; any refusal writes
    /// nothing.
    async fn commit_publication(
        &self,
        write: RecoveryPolicyPublicationWrite,
    ) -> PersistenceResult<RecoveryPolicyPublicationOutcome>;
}

/// One `ak.policy.set` recovery policy Event and the Station-signed PCR Commit
/// prepared at the head it was read against.
#[derive(Clone, Debug)]
pub struct RecoveryPolicyPublicationWrite {
    pub commit: AuthorityCommitTransaction,
    pub queued_at: arkret_canonical::Timestamp,
    /// Self ingress supplies verified Authority evidence. Internal policy
    /// unit fixtures can exercise PCR validation independently.
    pub approval: Option<VerifiedRecoveryPolicyApproval>,
}

#[derive(Clone, Debug)]
pub struct VerifiedRecoveryPolicyApproval {
    pub approval: arkret_wire::recovery_policy_approval::RecoveryPolicyApproval,
    pub verification_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub enum RecoveryPolicyPublicationOutcome {
    /// This call accepted the policy together with its Event and Commit.
    Committed(RecoveryPolicyRecord),
    /// The exact Event was already accepted; this is the policy it produced.
    Duplicate(RecoveryPolicyRecord),
}

/// Minimum time retained for the replacement transaction after backup delivery.
pub const RECOVERY_COMPLETION_RESERVE_MS: i64 = 60_000;

/// Session creation and first publication share the same strict window.
/// An accepted Event replay is resolved before applying this time-dependent gate.
pub fn recovery_window_fits(cooldown_ms: Option<u64>, available: jiff::SignedDuration) -> bool {
    i64::try_from(cooldown_ms.unwrap_or_default()).is_ok_and(|cooldown| {
        available.as_millis() > i128::from(cooldown.saturating_add(RECOVERY_COMPLETION_RESERVE_MS))
    })
}

/// Durable recovery session lifecycle store.
///
/// A verified session is consumed only by atomically binding it to a recovery
/// security transaction. Completion is represented by the transaction's
/// accepted terminal result, never by a parallel session-complete command.
#[async_trait]
pub trait RecoverySessionStore: Send + Sync {
    async fn get(
        &self,
        recovery_session_id: &str,
    ) -> PersistenceResult<Option<RecoverySessionRecord>>;
    async fn get_by_grant_id(
        &self,
        session_grant_ref: &arkret_wire::SessionGrantRef,
    ) -> PersistenceResult<Option<RecoverySessionRecord>>;
    async fn get_by_grant_request(
        &self,
        session_grant_ref: &arkret_wire::SessionGrantRef,
        request_id: &str,
    ) -> PersistenceResult<Option<RecoverySessionRecord>>;
    async fn insert(&self, record: RecoverySessionRecord) -> PersistenceResult<()>;
    async fn save_verified_with_unlock_manifest(
        &self,
        record: RecoverySessionRecord,
        manifest: serde_json::Value,
    ) -> PersistenceResult<()>;
    async fn update(&self, record: RecoverySessionRecord) -> PersistenceResult<()>;
}

/// The credential and native evidence already bound by the HTTP session.
pub enum RecoveryScopeCleanupReader<'a> {
    Human(&'a crate::HumanPcrHistoryReader),
    Agent(&'a crate::AccountContentDeliveryInput),
}

/// Private origin-side state. These fields may be used to construct the
/// one-entry Station attestation only after the intent transaction commits.
#[derive(Debug)]
pub struct RecoveryScopeCleanupReservation {
    pub previously_accepted: bool,
    pub staged_prefix: Option<(u64, usize)>,
    pub replacement: arkret_models_crypto::ContentEndpoint,
    pub inventory_entry: arkret_models_crypto::ContentRecoveryInventoryEntry,
    pub predecessor_authorization_event_refs: Vec<arkret_wire::EventId>,
    pub superseded_endpoints: Vec<arkret_models_crypto::ContentSupersededEndpoint>,
    pub request_digest: arkret_wire::Hash,
}

pub type RecoveryScopeCleanupSource =
    arkret_models_kernel::content_history::ContentRecoveryScopeCleanupInline;

/// Called under the origin intent lock only when no source was issued for
/// this challenge. All key history and routing inputs must already be local.
pub type RecoveryScopeCleanupIssuer<'a> = dyn Fn(&RecoveryScopeCleanupReservation) -> PersistenceResult<RecoveryScopeCleanupSource>
    + Send
    + Sync
    + 'a;

/// Current governor signing material stays inside the receiving Station.
pub struct RecoveryScopeCleanupGovernor<'a> {
    pub service: &'a arkret_wire::DidCoreId,
    pub generation: u64,
    pub method: &'a arkret_wire::DidUrl,
    pub resolution: &'a arkret_models_identity::AuthenticatedServiceResolution,
    pub assertion_expires_at: arkret_canonical::Timestamp,
    pub sign: &'a (dyn Fn(&[u8]) -> [u8; 64] + Send + Sync),
}

pub struct RecoveryScopeCleanupDelivery<'a> {
    /// Local delivery checkpoint only. Not a signed business observation.
    pub staged_prefix: Option<(u64, usize)>,
    pub source: &'a RecoveryScopeCleanupSource,
    pub response: Option<&'a arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody>,
    /// Absent only for private streams governed at their fixed home.
    pub realm: Option<(
        &'a arkret_identity::VerifiedRealmAuthority,
        &'a arkret_wire::RealmAuthorityBundle,
        &'a arkret_identity::RealmAuthorityKeyMap,
    )>,
    pub original_resolution: Option<&'a arkret_models_identity::AuthenticatedServiceResolution>,
    pub delivery_resolution: Option<&'a arkret_models_identity::AuthenticatedServiceResolution>,
}

pub enum RecoveryScopeCleanupAdmission {
    NotFound,
    CurrentStatusRequired,
    Reserved(Box<RecoveryScopeCleanupReservation>),
    Issued(Box<RecoveryScopeCleanupSource>),
    Accepted(Box<arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody>),
    FailedPrecondition,
}

#[async_trait]
pub trait SecurityTransactionStore: Send + Sync {
    async fn reconcile_peer_recovery_scope(
        &self,
        source: &arkret_models_kernel::content_history::ContentRecoveryScopeCleanupSource,
        caller: &arkret_wire::DidCoreId,
        governor: &crate::RecoveryScopeCleanupGovernor<'_>,
    ) -> PersistenceResult<arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody>;

    async fn accept_recovery_scope_cleanup(
        &self,
        reader: crate::RecoveryScopeCleanupReader<'_>,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
        delivery: &crate::RecoveryScopeCleanupDelivery<'_>,
    ) -> PersistenceResult<crate::RecoveryScopeCleanupAdmission>;

    async fn reserve_recovery_scope_cleanup(
        &self,
        reader: RecoveryScopeCleanupReader<'_>,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
        issuer: Option<&crate::RecoveryScopeCleanupIssuer<'_>>,
    ) -> PersistenceResult<RecoveryScopeCleanupAdmission>;

    async fn prepare_content_recoveries(
        &self,
        _service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<usize>;

    async fn read_content_inventory(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _authorization: &arkret_wire::EventId,
        _reference: &arkret_wire::BlobRef,
    ) -> PersistenceResult<crate::HumanPcrHistoryRead<Vec<u8>>>;

    /// Observe an existing, current-holder-bound native episode. This read
    /// never creates an episode or accepts caller-provided inventory material.
    async fn agent_cleanup_handoff(
        &self,
        input: &crate::AccountContentDeliveryInput,
        authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        crate::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    >;

    async fn agent_content_recovery_preparation(
        &self,
        _input: &crate::AccountContentDeliveryInput,
        _authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        crate::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    >;

    async fn agent_content_recovery_inventory(
        &self,
        _input: &crate::AccountContentDeliveryInput,
        _authorization: &arkret_wire::EventId,
        _reference: &arkret_wire::BlobRef,
        _head: bool,
    ) -> PersistenceResult<crate::HumanPcrHistoryRead<Vec<u8>>>;

    async fn human_content_recovery_preparation(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        crate::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    >;
    /// Reconstruct the original completed Human recovery unit for the exact
    /// current credential-bound replacement. This is a planning read, not an
    /// MLS admission token: a later write must repeat qualification under its
    /// own locks and verify inventory, leaf possession and exact scope/base.
    /// Completed identity evidence outlives the factor/session validity window.
    async fn human_content_recovery_source(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
    ) -> PersistenceResult<arkret_wire::RecoveryCompletionAttestation>;
    async fn erase_superseded_series(&self, write: SeriesEraseWrite) -> PersistenceResult<()>;
    async fn commit_device_revoke(
        &self,
        write: DeviceRevokeWrite,
    ) -> PersistenceResult<arkret_wire::StreamCommit>;
    /// Atomically queues and commits the ordered PCR recovery Event pair and
    /// installs the immutable completed Recovery resource. An error leaves zero accepted Event,
    /// Commit, session consumption or terminal ledger writes visible.
    async fn commit_recovery_unit(
        &self,
        write: RecoveryUnitCommitWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    async fn get(
        &self,
        transaction_id: &str,
    ) -> PersistenceResult<Option<SecurityTransactionRecord>>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SecurityTransactionFirstWriteDecision {
    Insert,
    ExactRetry,
}

/// Classifies the immutable canonical bytes fixed by the first writer for a
/// transaction, step, outcome, or transaction-bound erase operation.
#[doc(hidden)]
pub fn classify_security_transaction_first_write(
    existing: Option<&[u8]>,
    proposed: &[u8],
) -> PersistenceResult<SecurityTransactionFirstWriteDecision> {
    match existing {
        None => Ok(SecurityTransactionFirstWriteDecision::Insert),
        Some(existing) if existing == proposed => {
            Ok(SecurityTransactionFirstWriteDecision::ExactRetry)
        }
        Some(_) => Err(PersistenceError::Conflict(
            "duplicate_conflict: security transaction first canonical request bytes changed"
                .to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_transaction_first_writer_distinguishes_insert_retry_and_conflict() {
        assert_eq!(
            classify_security_transaction_first_write(None, b"request").unwrap(),
            SecurityTransactionFirstWriteDecision::Insert
        );
        assert_eq!(
            classify_security_transaction_first_write(Some(b"request"), b"request").unwrap(),
            SecurityTransactionFirstWriteDecision::ExactRetry
        );
        assert_eq!(
            classify_security_transaction_first_write(Some(b"request"), b"changed")
                .unwrap_err()
                .conflict_code(),
            Some(super::super::ConflictCode::DuplicateConflict)
        );
    }
}

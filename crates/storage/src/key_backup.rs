/// Storage key for an ordered backup metadata page; never exposed in cursor wire bytes.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupListPosition {
    pub backup_kind: String,
    pub series_id: String,
    pub series_sequence: i64,
    pub backup_id: String,
}

#[derive(Clone, Debug)]
pub struct KeyBackupListQuery {
    pub actor_id: String,
    pub backup_kind: Option<String>,
    pub series_id: Option<String>,
    pub after: Option<KeyBackupListPosition>,
    pub limit: u32,
}

#[derive(Clone, Debug)]
pub struct KeyBackupListPage {
    pub revision: i64,
    pub byte_limited: bool,
    pub payloads: Vec<serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct ConfirmedKeyBackupListPage {
    pub active_series: arkret_models_crypto::BackupActiveSeriesState,
    pub page: KeyBackupListPage,
}

#[derive(Clone, Copy)]
pub enum AgentBackupListReader<'a> {
    Custodian(&'a crate::HumanPcrHistoryReader),
    Runtime(&'a crate::AccountContentDeliveryInput),
}

pub struct AgentKeyBackupListPage {
    pub provision: arkret_wire::EventId,
    pub confirmed: ConfirmedKeyBackupListPage,
    pub guard: Box<dyn crate::AccountContentDeliveryGuard>,
}

/// One self-authored `ak.key_backup.active_series` Event together with the
/// StreamCommit the governance Station signed for it on the PCR stream. The
/// storage unit rechecks the signing device, generation, source checkpoint,
/// record signature and pointer CAS at the locked PCR cut before any write.
#[derive(Clone, Debug)]
pub struct KeyBackupActiveSeriesCommitWrite {
    pub commit: crate::AuthorityCommitTransaction,
    pub queued_at: arkret_canonical::Timestamp,
}

/// Process-local inputs independently established for this native PUT. The
/// transaction rechecks the Device, governance, scope and current resources;
/// none of these values is a wire credential or an Account/PCR substitute.
#[derive(Clone)]
pub struct RealmActorBackupPutContext {
    pub endpoint: crate::AppletManagedDeviceScopeGuard,
    pub credential_expires_at: arkret_canonical::Timestamp,
    pub authority: arkret_identity::VerifiedRealmAuthority,
    pub authority_keys: arkret_identity::RealmAuthorityKeyMap,
    pub origin_resolution: arkret_models_identity::AuthenticatedServiceResolution,
    pub governance_history: arkret_models_applet::RealmActorBackupGovernanceHistory,
    pub max_actor_bytes: u64,
    pub max_realm_bytes: u64,
    pub idempotency_key: String,
}

/// A fresh, registered Service transport still needs exact current-manager
/// qualification at the private namespace's locked read cut.
#[derive(Clone)]
pub struct RealmActorBackupManagerReader {
    pub actor: arkret_wire::RealmActorId,
    pub service_id: arkret_wire::DidCoreId,
    pub verification_method: arkret_wire::DidUrl,
    pub service_did_document: arkret_identity::W3cDidDocument,
    pub transport_expires_at: arkret_canonical::Timestamp,
    pub authority: arkret_identity::VerifiedRealmAuthority,
    pub authority_keys: arkret_identity::RealmAuthorityKeyMap,
    /// Native histories of the governors independently authenticated by the
    /// nonce-bound authority bundle, never archive-provided resolution hints.
    pub authority_service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
}

/// Process-local role established by the corresponding transport verifier.
#[derive(Clone)]
pub enum RealmActorBackupReader {
    Device(Box<RealmActorBackupPutContext>),
    Manager(Box<RealmActorBackupManagerReader>),
}

pub type RealmActorBackupAdmissionSigner<'a> = &'a (
        dyn Fn(
    arkret_models_crypto::RealmActorContentBackupAdmissionSignatureInput,
) -> PersistenceResult<arkret_models_crypto::RealmActorContentBackupAdmission>
            + Send
            + Sync
    );

#[derive(Clone, Debug, PartialEq)]
pub enum KeyBackupActiveSeriesCommitOutcome {
    Committed(arkret_wire::StreamCommit),
    /// The exact same Event and Commit were already accepted by this unit.
    Duplicate(arkret_wire::StreamCommit),
}

use super::{PersistenceResult, Value, async_trait};

/// A server-issued key-backup delete challenge
/// (`key-management.md` §7.8.1,
/// `keys-operations.schema.json#/$defs/keys_backups_delete_challenge`).
///
/// `challenge` holds the whole serialized challenge so the wire shape keeps one
/// definition (the SDK type) instead of a column per member; the columns beside
/// it are exactly the ones the two lookups need — by `challenge_id` to verify a
/// DELETE, and by `(account_id, backup_id, request_id)` to re-issue the same
/// challenge while it is still valid.
///
/// `consumed_at` is what makes the challenge single-use. It is set in the same
/// transaction as the delete it authorizes, so a replay finds it consumed.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyBackupDeleteChallengeRecord {
    pub challenge_id: String,
    pub account_id: arkret_wire::AccountId,
    pub backup_id: String,
    pub request_id: String,
    pub challenge: Value,
    pub issued_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
    pub consumed_at: Option<arkret_canonical::Timestamp>,
}

/// The confirmed `secret_storage` pointer a current-device unlock or a delete
/// was authorized against (key-management.md §7.6). The consuming
/// transaction rereads the pointer and every named device at its own PCR cut:
/// a changed pointer or a device that is no longer active refuses, while a
/// later unrelated PCR Commit does not by itself stale the request.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyBackupPointerBasis {
    pub account_id: arkret_wire::AccountId,
    pub secret_storage: arkret_models_crypto::BackupActiveSeriesPointer,
}

/// Internal same-cut authority basis for a confirmed active-series read.
/// `state` is the public projection while `committed_ref` is the exact PCR
/// head Event/Commit/stream tuple against which a destructive manifest was
/// frozen.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfirmedKeyBackupAuthorityBasis {
    pub state: arkret_models_crypto::BackupActiveSeriesState,
    pub committed_ref: arkret_wire::CommittedEventRef,
}

/// The authority a backup unlock consumes, rechecked in the consuming
/// transaction.
#[derive(Clone, Debug)]
pub enum KeyBackupUnlockBasis {
    /// An ordinary unlock by the requesting device: the pointer must be
    /// unchanged, the device active, and the envelope in the active series
    /// under the current generation.
    CurrentDevice {
        basis: KeyBackupPointerBasis,
        device_id: arkret_wire::DeviceId,
    },
    /// History-only root delivery. The consuming transaction independently
    /// checks the original PCR, current authenticated Device and exact PoP.
    CurrentHumanPcrHistory {
        reader: Box<crate::HumanPcrHistoryReader>,
        proof: Box<arkret_models_crypto::AccountKeyBackupUnlockProof>,
    },
    /// A verified recovery session: the manifest frozen at verification is
    /// the basis, and the session and its policy are rechecked.
    RecoverySession,
}

/// Frozen unlock inputs consumed together under the original transaction guards.
#[derive(Debug)]
pub struct KeyBackupUnlockCommand<'a> {
    pub basis: &'a KeyBackupUnlockBasis,
    pub authority_id: &'a str,
    pub backup: Value,
    pub request_digest: &'a str,
    pub holder: &'a str,
    pub ip: &'a str,
    pub now: arkret_canonical::Timestamp,
    pub daily_limit: u32,
}

/// Frozen authorization inputs rechecked inside the destructive transaction.
#[derive(Clone, Debug)]
pub struct KeyBackupDeleteGate {
    pub basis: KeyBackupPointerBasis,
    pub quorum_devices: Vec<arkret_wire::DeviceId>,
    pub expected_policy: Option<Value>,
    pub replay: crate::IdempotencyRecord,
}

/// Encrypted key-backup envelopes (one row per `backup_id`), plus the durable
/// delete-challenge ledger the high-risk DELETE path consumes.
pub enum AgentRootBackupWriter<'a> {
    Runtime(&'a crate::AccountContentDeliveryInput),
}

#[async_trait]
pub trait KeyBackupStore: Send + Sync {
    async fn agent_list_page(
        &self,
        _reader: crate::AgentBackupListReader<'_>,
        _agent: &arkret_wire::AccountId,
        _query: &KeyBackupListQuery,
    ) -> PersistenceResult<AgentKeyBackupListPage> {
        Err(crate::PersistenceError::Conflict(
            "Agent history custody unavailable".into(),
        ))
    }
    async fn prepare_sidecar_backup(
        &self,
        _input: &crate::AccountContentDeliveryInput,
        _sidecar: &arkret_wire::RealmId,
    ) -> PersistenceResult<(
        arkret_models_crypto::SidecarBackupSeriesContextResponseBody,
        Box<dyn crate::AccountContentDeliveryGuard>,
    )> {
        Err(crate::PersistenceError::Conflict(
            "capability_denied: private root preparation unavailable".into(),
        ))
    }

    async fn prepare_sidecar_capture(
        &self,
        _input: &crate::AccountContentDeliveryInput,
        _query: &arkret_models_crypto::realm_actor_content_backup::SidecarCapturePrepareQuery,
    ) -> PersistenceResult<(
        arkret_models_crypto::realm_actor_content_backup::SidecarCaptureSeriesContextResponseBody,
        Box<dyn crate::AccountContentDeliveryGuard>,
    )> {
        Err(crate::PersistenceError::Conflict(
            "capability_denied: capture preparation unavailable".into(),
        ))
    }

    async fn put_agent_root_backup(
        &self,
        _writer: AgentRootBackupWriter<'_>,
        _backup: &arkret_models_crypto::KeyBackup,
        _idempotency_key: &str,
    ) -> PersistenceResult<arkret_models_crypto::KeysBackupsReplaceResponseBody> {
        Err(crate::PersistenceError::Conflict(
            "capability_denied: private root admission unavailable".into(),
        ))
    }

    async fn issue_native_unlock(
        &self,
        _reader: &RealmActorBackupReader,
        _backup_id: &arkret_wire::BackupId,
        _request: &arkret_models_crypto::RealmActorBackupIssueUnlockChallengeRequestBody,
        _audience: &str,
        _service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupUnlockChallenge> {
        Err(crate::PersistenceError::SchemaViolation(
            "native unlock challenge is unavailable".into(),
        ))
    }
    async fn consume_native_unlock(
        &self,
        _reader: &RealmActorBackupReader,
        _proof: &arkret_models_crypto::KeyBackupUnlockProof,
    ) -> PersistenceResult<(
        arkret_models_applet::KeysBackupsUnlockResponseBody,
        Box<dyn crate::AccountContentDeliveryGuard>,
    )> {
        Err(crate::PersistenceError::SchemaViolation(
            "native unlock is unavailable".into(),
        ))
    }
    async fn native_head(
        &self,
        _context: &RealmActorBackupPutContext,
    ) -> PersistenceResult<(
        arkret_models_crypto::RealmActorBackupSeriesHeadResponseBody,
        Box<dyn crate::AccountContentDeliveryGuard>,
    )> {
        Err(crate::PersistenceError::SchemaViolation(
            "native predecessor read is unavailable".into(),
        ))
    }

    /// Resolve only the accepted originals needed for historical-key material.
    /// This is an internal locator preflight, never a verified inventory or a
    /// response body; callers still require the full native_inventory gate.
    async fn native_inventory_commits(
        &self,
        _reader: &RealmActorBackupManagerReader,
    ) -> PersistenceResult<Vec<arkret_wire::StreamCommit>> {
        Err(crate::PersistenceError::Conflict(format!(
            "{}: native archive historical-key preflight is unavailable",
            crate::ConflictCode::TemporarilyUnavailable.as_str(),
        )))
    }
    async fn native_inventory(
        &self,
        _reader: &RealmActorBackupManagerReader,
    ) -> PersistenceResult<arkret_models_applet::RealmActorArchiveInventoryManifest> {
        Err(crate::PersistenceError::SchemaViolation(
            "native archive inventory is unavailable".into(),
        ))
    }
    async fn native_inventory_delivery(
        &self,
        _reader: &RealmActorBackupManagerReader,
        _manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    ) -> PersistenceResult<Box<dyn crate::AccountContentDeliveryGuard>> {
        Err(crate::PersistenceError::SchemaViolation(
            "native archive delivery is unavailable".into(),
        ))
    }
    async fn put_native(
        &self,
        _backup: &arkret_models_crypto::KeyBackup,
        _context: &RealmActorBackupPutContext,
        _sign: RealmActorBackupAdmissionSigner<'_>,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupPutResponseBody> {
        Err(crate::PersistenceError::SchemaViolation(
            "native root publication is unavailable".into(),
        ))
    }
    async fn commit_native_active_series_pointer(
        &self,
        _write: KeyBackupActiveSeriesCommitWrite,
        _producer: &crate::AppletEventProducerGuard,
    ) -> PersistenceResult<KeyBackupActiveSeriesCommitOutcome> {
        Err(crate::PersistenceError::SchemaViolation(
            "native manager series admission is unavailable".into(),
        ))
    }
    /// Recover a fixed native PUT before resolving installation, epoch or a new
    /// recipient. This authenticates only the still-valid original Device and
    /// its exact metadata scope; `None` grants no first-PUT authority.
    async fn recover_native_put(
        &self,
        _backup: &arkret_models_crypto::KeyBackup,
        _credential: &crate::AppletManagedDeviceAuthority,
        _effective_scope: &arkret_wire::ScopeRef,
        _credential_expires_at: arkret_canonical::Timestamp,
        _idempotency_key: &str,
    ) -> PersistenceResult<Option<arkret_models_crypto::RealmActorBackupPutResponseBody>> {
        Err(crate::PersistenceError::SchemaViolation(
            "native PUT fixed-outcome recovery is unavailable".into(),
        ))
    }
    /// Resolve the PCR Realm head and the secret-storage pointer from one
    /// confirmed database cut. `None` means the PCR/current authority could
    /// not be established; it must never be mapped to `Absent` by a caller.
    async fn confirmed_active_series(
        &self,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<arkret_models_crypto::BackupActiveSeriesState>>;
    async fn confirmed_active_series_basis(
        &self,
        _account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<ConfirmedKeyBackupAuthorityBasis>> {
        Err(crate::PersistenceError::SchemaViolation(
            "same-cut KeyBackup authority provenance is unavailable".to_owned(),
        ))
    }
    /// Resolve the human device lifecycle and pointer from one PCR snapshot.
    async fn confirmed_active_series_for_device(
        &self,
        _account_id: &arkret_wire::AccountId,
        _device_id: &arkret_wire::DeviceId,
        _now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_models_crypto::BackupActiveSeriesState>> {
        Err(crate::PersistenceError::SchemaViolation(
            "same-cut KeyBackup device authority is unavailable".to_owned(),
        ))
    }
    /// A verified recovery's immutable membership, with the current active pointers.
    async fn recovery_list_page(
        &self,
        _account_id: &arkret_wire::AccountId,
        _session_id: &str,
        _query: &KeyBackupListQuery,
    ) -> PersistenceResult<ConfirmedKeyBackupListPage> {
        Err(crate::PersistenceError::SchemaViolation(
            "recovery backup snapshot unavailable".to_owned(),
        ))
    }
    /// Current account metadata for internal reads only.
    async fn confirmed_list_page_for_account(
        &self,
        _account_id: &arkret_wire::AccountId,
        _query: &KeyBackupListQuery,
    ) -> PersistenceResult<ConfirmedKeyBackupListPage> {
        Err(crate::PersistenceError::SchemaViolation(
            "same-cut KeyBackup account listing is unavailable".to_owned(),
        ))
    }
    async fn confirmed_list_page_for_device(
        &self,
        _account_id: &arkret_wire::AccountId,
        _device_id: &arkret_wire::DeviceId,
        _now: arkret_canonical::Timestamp,
        _query: &KeyBackupListQuery,
    ) -> PersistenceResult<ConfirmedKeyBackupListPage> {
        Err(crate::PersistenceError::SchemaViolation(
            "same-cut KeyBackup listing is unavailable".to_owned(),
        ))
    }
    /// Accept one active-series pointer Event, its PCR StreamCommit and the
    /// typed current pointer atomically.
    async fn commit_active_series_pointer(
        &self,
        _write: KeyBackupActiveSeriesCommitWrite,
    ) -> PersistenceResult<KeyBackupActiveSeriesCommitOutcome> {
        Err(crate::PersistenceError::Conflict(
            "key_backup_active_series_current_device_authority_unavailable".to_owned(),
        ))
    }
    async fn issue_unlock_challenge(
        &self,
        challenge: Value,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Value>;
    async fn issue_human_pcr_history_unlock_challenge(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _challenge: &arkret_models_crypto::KeysBackupsUnlockChallenge,
    ) -> PersistenceResult<arkret_models_crypto::KeysBackupsUnlockChallenge> {
        Err(crate::PersistenceError::Conflict(
            "PCR history unlock unavailable".into(),
        ))
    }
    async fn human_pcr_history_unlock_delivery(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _proof: &arkret_models_crypto::AccountKeyBackupUnlockProof,
        _holder: &str,
    ) -> PersistenceResult<(
        arkret_models_crypto::KeyBackup,
        Box<dyn crate::AccountContentDeliveryGuard>,
    )> {
        Err(crate::PersistenceError::Conflict(
            "PCR history unlock unavailable".into(),
        ))
    }
    async fn reserve_recovery_unlock_attempt(
        &self,
        authority_id: &str,
        holder: &str,
        request_digest: &str,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool>;
    async fn unlock_challenge(&self, authority_id: &str) -> PersistenceResult<Option<Value>>;
    async fn consume_unlock(&self, command: KeyBackupUnlockCommand<'_>)
    -> PersistenceResult<Value>;
    async fn put(&self, backup_id: String, payload: Value) -> PersistenceResult<()>;
    async fn get(&self, backup_id: &str) -> PersistenceResult<Option<Value>>;
    async fn delete(&self, backup_id: &str) -> PersistenceResult<bool>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<Value>>;
    async fn list_for_actor(&self, actor_id: &str) -> PersistenceResult<Vec<Value>>;
    async fn list_page(&self, query: &KeyBackupListQuery) -> PersistenceResult<KeyBackupListPage>;

    /// Issue `record`, or return the still-valid challenge already issued for
    /// the same `(account_id, backup_id, request_id)`.
    ///
    /// §7.8.1 requires re-issuing the *same* challenge while it is valid, so a
    /// client retrying the issue call does not invalidate the challenge it is
    /// already signing. "Still valid" is unconsumed and unexpired; a consumed or
    /// expired row permanently closes that request ID.
    async fn issue_delete_challenge(
        &self,
        record: KeyBackupDeleteChallengeRecord,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<KeyBackupDeleteChallengeRecord>;

    /// Read a challenge by id, consumed or not. The caller distinguishes
    /// "expired", "already consumed" and "belongs to another principal or
    /// backup" so each is reported as its own failure.
    async fn delete_challenge(
        &self,
        challenge_id: &str,
    ) -> PersistenceResult<Option<KeyBackupDeleteChallengeRecord>>;

    /// Recheck current authority, delete the exact backup snapshot and consume
    /// its challenge in one transaction. Returns `false` for an unavailable
    /// challenge; a changed backup rolls back without consuming authorization.
    async fn consume_delete_challenge(
        &self,
        gate: &KeyBackupDeleteGate,
        challenge_id: &str,
        backup: Value,
        recovery_session_id: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool>;

    /// Prune expired challenge bodies while preserving their issuance identities.
    async fn prune_expired_delete_challenges(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize>;
}

use super::{
    AuthorityCommitTransaction, BackupSeriesEraseProgressRecord, PersistenceError,
    PersistenceResult, RecoveryPolicyRecord, RecoverySessionRecord, SecurityTransactionRecord,
    SecurityTransactionStepAttemptRecord, SecurityTransactionStepOutcomeRecord, async_trait,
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
    pub queued_at: chrono::DateTime<chrono::Utc>,
}

/// One accepted SecurityRotation revoke proposal. The command result belongs
/// to a later worker decision; this write may only publish a pending proposal.
#[derive(Clone, Debug)]
pub struct RevokeProposalCommitWrite {
    pub transaction: SecurityTransactionRecord,
    pub commit: AuthorityCommitTransaction,
    pub queued_at: chrono::DateTime<chrono::Utc>,
}

/// One immutable worker decision for the exact accepted revoke proposal.
/// Accepted carries the first durable step outcome; rejected terminates the
/// transaction without any accepted step.
#[derive(Clone, Debug)]
pub struct RevokeCommandTerminalWrite {
    pub transaction: SecurityTransactionRecord,
    pub step_outcome: Option<SecurityTransactionStepOutcomeRecord>,
}

impl RevokeCommandTerminalWrite {
    pub fn validate(&self) -> PersistenceResult<()> {
        use arkret_models_crypto::{
            SecurityRotationRevokeCommandDecision, SecurityTransactionStep,
            SecurityTransactionTerminalOutcome,
        };

        let resource = self.transaction.rotation()?;
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let outcome = resource.revoke_command_outcome.as_ref().ok_or_else(|| {
            PersistenceError::SchemaViolation("revoke command outcome is missing".to_owned())
        })?;
        match outcome.outcome {
            SecurityRotationRevokeCommandDecision::Accepted => {
                let step = self.step_outcome.as_ref().ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "accepted revoke requires its durable step outcome".to_owned(),
                    )
                })?;
                if step.transaction_id != resource.transaction_id.as_str()
                    || step.step != SecurityTransactionStep::Revoke
                    || step.response
                        != serde_json::to_value(resource)
                            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                    || resource.accepted_steps.is_empty()
                {
                    return Err(PersistenceError::SchemaViolation(
                        "accepted revoke step differs from prepared unit or terminal resource"
                            .to_owned(),
                    ));
                }
            }
            SecurityRotationRevokeCommandDecision::Rejected => {
                if self.step_outcome.is_some()
                    || !resource.accepted_steps.is_empty()
                    || !matches!(
                        resource.terminal_outcome,
                        Some(
                            SecurityTransactionTerminalOutcome::Aborted { .. }
                                | SecurityTransactionTerminalOutcome::Expired { .. }
                        )
                    )
                {
                    return Err(PersistenceError::SchemaViolation(
                        "rejected revoke must atomically abort or expire without accepted step"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl RevokeProposalCommitWrite {
    pub fn validate(&self) -> PersistenceResult<()> {
        let resource = self.transaction.rotation()?;
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let plan = &resource.prepared_plan;
        let proposal = resource.revoke_proposal.as_ref().ok_or_else(|| {
            PersistenceError::SchemaViolation("revoke proposal binding is missing".to_owned())
        })?;
        if resource.revoke_command_outcome.is_some()
            || resource.terminal_outcome.is_some()
            || !resource.accepted_steps.is_empty()
            || !matches!(plan.revoke_unit.request.events.as_slice(), [slot] if slot.event == self.commit.event)
            || proposal.proposal_event_id != self.commit.event.event_id
            || proposal.covering_commit_id != self.commit.commit.commit_id
            || self.commit.event.actor_id
                != arkret_wire::ActorId::account(resource.account_id.clone())
            || self.commit.event.kind != arkret_wire::EventKind::DeviceRevoke
        {
            return Err(PersistenceError::SchemaViolation(
                "revoke proposal unit differs from its prepared Event or covering Commit"
                    .to_owned(),
            ));
        }
        let suite = arkret_canonical::canonical::digest_suite(
            self.commit.event.event_id.digest_suite_code().as_str(),
        )
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        self.commit
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        self.commit
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))
    }
}

/// SecurityRotation `upload_new_material`: every planned replacement envelope
/// of the prepared `new_backup_envelopes` and `accepted_steps[1]` become
/// visible in one durable write. The unit re-derives the envelopes from the
/// frozen plan; the caller supplies no bytes of its own.
#[derive(Clone, Debug)]
pub struct RotationUploadCommitWrite {
    pub transaction: SecurityTransactionRecord,
    pub step_outcome: SecurityTransactionStepOutcomeRecord,
}

/// SecurityRotation `switch_authoritative_pointer`: the prepared
/// `ak.key_backup.active_series` Event, the Station-signed covering Commit,
/// the typed pointer and `accepted_steps[2]` become visible in one durable
/// write through the registered same-cut pointer unit.
#[derive(Clone, Debug)]
pub struct RotationPointerSwitchWrite {
    pub transaction: SecurityTransactionRecord,
    pub step_outcome: SecurityTransactionStepOutcomeRecord,
    pub commit: AuthorityCommitTransaction,
    pub queued_at: chrono::DateTime<chrono::Utc>,
}

/// SecurityRotation `local_commit`: the client-attested terminal step. The
/// attesting device's `client_attestation` is re-verified inside the unit
/// against that device's current accepted PCR authorization key at the locked
/// PCR cut (never a device mirror), and `accepted_steps[4]` commits together
/// with the `completed` terminal outcome and the first response.
#[derive(Clone, Debug)]
pub struct RotationLocalCommitWrite {
    pub transaction: SecurityTransactionRecord,
    pub step_outcome: SecurityTransactionStepOutcomeRecord,
    pub attestation: arkret_models_crypto::ClientStepAttestation,
}

fn single_backup_rotation(
    plan: &arkret_models_crypto::SecurityRotationPlan,
) -> PersistenceResult<&arkret_models_crypto::BackupRotationPlan> {
    match plan.backup_rotations.as_slice() {
        [rotation] => Ok(rotation),
        _ => Err(PersistenceError::SchemaViolation(
            "security rotation plan must carry exactly one secret_storage rotation".to_owned(),
        )),
    }
}

/// Shared shape of a worker step outcome: it appends exactly `step` at
/// `index`, is acceptored by the Station and is stored
/// with the resulting resource as its first response.
fn validate_worker_step_outcome(
    transaction: &SecurityTransactionRecord,
    step_outcome: &SecurityTransactionStepOutcomeRecord,
    step: arkret_models_crypto::SecurityTransactionStep,
    index: usize,
) -> PersistenceResult<()> {
    let resource = transaction.rotation()?;
    let accepted = resource.accepted_steps.get(index);
    if resource.accepted_steps.len() != index + 1
        || resource.terminal_outcome.is_some()
        || resource
            .step_order()
            .ok()
            .and_then(|order| order.get(index).copied())
            != Some(step)
        || step_outcome.step != step
        || step_outcome.transaction_id != resource.transaction_id.as_str()
        || step_outcome.canonical_request != transaction.canonical_request
        || step_outcome.participant_outcome.is_some()
        || step_outcome.response
            != serde_json::to_value(resource)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
        || accepted.is_none_or(|accepted| {
            !matches!(
                accepted.acceptor,
                arkret_models_crypto::SecurityTransactionAcceptor::Principal { ref principal_id }
                    if *principal_id == resource.account_id.station_id
            )
        })
    {
        return Err(PersistenceError::SchemaViolation(format!(
            "rotation {step:?} outcome differs from its durable result or resource"
        )));
    }
    Ok(())
}

impl RotationUploadCommitWrite {
    pub fn validate(&self) -> PersistenceResult<()> {
        let resource = self.transaction.rotation()?;
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        validate_worker_step_outcome(
            &self.transaction,
            &self.step_outcome,
            arkret_models_crypto::SecurityTransactionStep::UploadNewMaterial,
            1,
        )
    }
}

impl RotationLocalCommitWrite {
    /// Structural binding of the attestation to the frozen plan and to the
    /// appended step. Signature and device status are durable-state checks
    /// and belong to the unit.
    pub fn validate(&self) -> PersistenceResult<()> {
        use arkret_models_crypto::{SecurityTransactionStep, SecurityTransactionTerminalOutcome};
        let invalid = |reason: &str| PersistenceError::SchemaViolation(reason.to_owned());
        let resource = self.transaction.rotation()?;
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let plan = &resource.prepared_plan;
        self.attestation
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let artifact = &self.attestation.artifact;
        let accepted = resource.accepted_steps.get(4);
        if resource.accepted_steps.len() != 5
            || resource.step_order().ok().and_then(|order| order.get(4).copied())
                != Some(SecurityTransactionStep::LocalCommit)
            || !matches!(
                resource.terminal_outcome,
                Some(SecurityTransactionTerminalOutcome::Completed {
                    receipt_id: None,
                    completion_attestation: None,
                    ..
                })
            )
            || self.attestation.step != SecurityTransactionStep::LocalCommit
            || self.attestation.output_ref != plan.local_commit_digest.as_str()
            || self.attestation.transaction_id != resource.transaction_id
            || self.attestation.transaction_request_digest != resource.request_digest
            || self.attestation.prepared_plan_digest != resource.prepared_plan_digest
            || artifact.transaction_id != resource.transaction_id
            || artifact.transaction_request_digest != resource.request_digest
            || artifact.prepared_plan_digest != resource.prepared_plan_digest
            || artifact.local_commit_digest != plan.local_commit_digest
            || self.step_outcome.step != SecurityTransactionStep::LocalCommit
            || self.step_outcome.transaction_id != resource.transaction_id.as_str()
            || self.step_outcome.participant_outcome
                != Some(
                    serde_json::to_value(artifact)
                        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?,
                )
            || self.step_outcome.response
                != serde_json::to_value(resource)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
            || accepted.is_none_or(|accepted| {
                !matches!(
                        accepted.acceptor,
                        arkret_models_crypto::SecurityTransactionAcceptor::Principal { ref principal_id }
                            if *principal_id == resource.account_id.station_id
                    )
            })
        {
            return Err(invalid(
                "rotation local commit differs from its frozen plan, attestation or resource",
            ));
        }
        Ok(())
    }
}

impl RotationPointerSwitchWrite {
    pub fn validate(&self) -> PersistenceResult<()> {
        let resource = self.transaction.rotation()?;
        resource
            .validate_structural()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let plan = &resource.prepared_plan;
        let rotation = single_backup_rotation(plan)?;
        if !matches!(rotation.active_series_unit.request.events.as_slice(), [slot] if slot.event == self.commit.event)
            || self.commit.event.event_id != rotation.binding.active_series_event_id
            || self.commit.event.kind != arkret_wire::EventKind::KeyBackupActiveSeries
            || self.commit.event.actor_id
                != arkret_wire::ActorId::account(resource.account_id.clone())
        {
            return Err(PersistenceError::SchemaViolation(
                "rotation switch differs from its prepared active-series Event".to_owned(),
            ));
        }
        self.commit
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        validate_worker_step_outcome(
            &self.transaction,
            &self.step_outcome,
            arkret_models_crypto::SecurityTransactionStep::SwitchAuthoritativePointer,
            2,
        )
    }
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
            &request
        else {
            return Err(PersistenceError::SchemaViolation(
                "Recovery unit contains another request branch".into(),
            ));
        };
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
            || session.current_device_generation_ref != receipt.previous_model_generation_ref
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
    pub queued_at: chrono::DateTime<chrono::Utc>,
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

/// Read immutable public MLS publication bytes from the Station object store.
#[async_trait]
pub trait RecoveryInventoryPublicMaterial: Send + Sync {
    /// Verify the registered governor's nonce-bound current assertion before
    /// entering the database transaction that freezes the inventory.
    async fn governor_head(
        &self,
        realm: &arkret_wire::RealmId,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::RealmAuthorityCurrentAssertion>;

    /// Fetch the exact governor publication under the Station's replication right.
    async fn remote_publication(
        &self,
        governor: &arkret_wire::DidCoreId,
        request: &arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialRequestBody,
    ) -> PersistenceResult<Option<arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialResponseBody>>;

    async fn publication(&self, blob: &crate::BlobRecord) -> PersistenceResult<Option<Vec<u8>>>;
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
    pub replacement: arkret_models_crypto::ContentEndpoint,
    pub inventory_entry: arkret_models_crypto::ContentRecoveryInventoryEntry,
    pub predecessor_authorization_event_refs: Vec<arkret_wire::EventId>,
    pub request_digest: arkret_wire::Hash,
}

pub type RecoveryScopeCleanupSource =
    arkret_models_collaboration::content_history::ContentRecoveryScopeCleanupSource;

/// Called under the origin intent lock only when no source was issued for
/// this challenge. All key history and routing inputs must already be local.
pub type RecoveryScopeCleanupIssuer<'a> = dyn Fn(&RecoveryScopeCleanupReservation) -> PersistenceResult<RecoveryScopeCleanupSource>
    + Send
    + Sync
    + 'a;

/// Current governor signing material stays inside the receiving Station.
pub struct RecoveryScopeCleanupGovernor<'a> {
    pub material: Option<&'a dyn RecoveryInventoryPublicMaterial>,
    pub service: &'a arkret_wire::DidCoreId,
    pub generation: u64,
    pub method: &'a arkret_wire::DidUrl,
    pub resolution: &'a arkret_models_identity::AuthenticatedServiceResolution,
    pub assertion_expires_at: chrono::DateTime<chrono::Utc>,
    pub sign: &'a (dyn Fn(&[u8]) -> [u8; 64] + Send + Sync),
}

pub struct RecoveryScopeCleanupDelivery<'a> {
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
        source: &crate::RecoveryScopeCleanupSource,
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
        _materials: Option<&dyn crate::RecoveryInventoryPublicMaterial>,
    ) -> PersistenceResult<usize> {
        Err(PersistenceError::Conflict(
            "revision_unavailable: native recovery inventory unavailable".into(),
        ))
    }

    async fn read_content_inventory(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _authorization: &arkret_wire::EventId,
        _reference: &arkret_wire::BlobRef,
    ) -> PersistenceResult<crate::HumanPcrHistoryRead<Vec<u8>>> {
        Err(PersistenceError::Conflict(
            "revision_unavailable: native recovery inventory unavailable".into(),
        ))
    }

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
    > {
        Err(crate::PersistenceError::Conflict(
            "revision_unavailable: native Agent recovery observation unavailable".into(),
        ))
    }

    async fn agent_content_recovery_inventory(
        &self,
        _input: &crate::AccountContentDeliveryInput,
        _authorization: &arkret_wire::EventId,
        _reference: &arkret_wire::BlobRef,
        _head: bool,
    ) -> PersistenceResult<crate::HumanPcrHistoryRead<Vec<u8>>> {
        Err(crate::PersistenceError::Conflict(
            "revision_unavailable: native Agent recovery observation unavailable".into(),
        ))
    }

    /// Stage private ciphertext for the original controller's prepared replacement.
    async fn stage_agent_recovery_manifest(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _authorization: &arkret_wire::EventId,
        _sealed_bytes: &[u8],
    ) -> PersistenceResult<Option<arkret_wire::BlobRef>> {
        Err(PersistenceError::Conflict(
            "revision_unavailable: private Agent recovery staging unavailable".into(),
        ))
    }

    async fn human_content_recovery_preparation(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
        _authorization: &arkret_wire::EventId,
    ) -> PersistenceResult<
        crate::HumanPcrHistoryRead<arkret_models_crypto::ContentRecoveryPreparation>,
    > {
        Err(PersistenceError::Conflict(
            "revision_unavailable: native recovery preparation unavailable".into(),
        ))
    }
    /// Reconstruct the original completed Human recovery unit for the exact
    /// current credential-bound replacement. This is a planning read, not an
    /// MLS admission token: a later write must repeat qualification under its
    /// own locks and verify inventory, leaf possession and exact scope/base.
    /// Completed identity evidence outlives the factor/session validity window.
    async fn human_content_recovery_source(
        &self,
        _reader: &crate::HumanPcrHistoryReader,
    ) -> PersistenceResult<arkret_wire::RecoveryCompletionAttestation> {
        Err(PersistenceError::Conflict(
            "failed_precondition: native content recovery source unavailable".to_owned(),
        ))
    }
    async fn commit_revoke_command_terminal(
        &self,
        write: RevokeCommandTerminalWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    /// Commits the exact prepared revoke Event/StreamCommit, immutable proposal
    /// dot and transaction binding in one PCR authority transaction.
    async fn commit_revoke_proposal(
        &self,
        write: RevokeProposalCommitWrite,
    ) -> PersistenceResult<arkret_wire::StreamCommit>;
    /// Atomically queues and commits the ordered PCR recovery Event pair and
    /// installs the immutable completed Recovery resource. An error leaves zero accepted Event,
    /// Commit, session consumption or terminal ledger writes visible.
    async fn commit_recovery_unit(
        &self,
        write: RecoveryUnitCommitWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    /// Persists the canonical request and initial resource atomically.
    ///
    /// Rotation-only preparation. Recovery must use the indivisible unit.
    async fn create(
        &self,
        record: SecurityTransactionRecord,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    async fn get(
        &self,
        transaction_id: &str,
    ) -> PersistenceResult<Option<SecurityTransactionRecord>>;
    async fn update(&self, record: SecurityTransactionRecord) -> PersistenceResult<()>;
    /// Live SecurityRotation transactions whose next step is one the durable
    /// rotation worker owns (`revoke`, `upload_new_material`,
    /// `switch_authoritative_pointer`, `erase_old_material`), oldest first. The list carries no
    /// authority; every transition rechecks its own preconditions.
    async fn rotations_awaiting_worker(&self, limit: u32) -> PersistenceResult<Vec<String>>;
    /// Stores the planned replacement envelopes, re-verified against the
    /// authorizing device at the confirmed PCR cut, and accepts
    /// `upload_new_material` in one PostgreSQL transaction.
    async fn commit_rotation_upload(
        &self,
        write: RotationUploadCommitWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    /// Admits the prepared active-series Event through the same-cut pointer
    /// unit and accepts `switch_authoritative_pointer` in one PostgreSQL
    /// transaction.
    async fn commit_rotation_pointer_switch(
        &self,
        write: RotationPointerSwitchWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    /// Re-verifies the client attestation against the attesting device's
    /// current accepted PCR authorization key at the locked PCR cut and
    /// accepts `local_commit` with the `completed` terminal outcome in one
    /// PostgreSQL transaction.
    async fn commit_rotation_local_commit(
        &self,
        write: RotationLocalCommitWrite,
    ) -> PersistenceResult<SecurityTransactionRecord>;
    async fn step_outcome(
        &self,
        transaction_id: &str,
        step: arkret_models_crypto::SecurityTransactionStep,
    ) -> PersistenceResult<Option<SecurityTransactionStepOutcomeRecord>>;
    async fn step_attempt(
        &self,
        transaction_id: &str,
        step: arkret_models_crypto::SecurityTransactionStep,
    ) -> PersistenceResult<Option<SecurityTransactionStepAttemptRecord>>;
    /// Durably fixes the first canonical request bytes before a participant
    /// side effect. Identical retries return the first attempt; different
    /// bytes conflict.
    async fn begin_step(
        &self,
        attempt: SecurityTransactionStepAttemptRecord,
    ) -> PersistenceResult<SecurityTransactionStepAttemptRecord>;
    /// Atomically appends exactly one accepted step, persists its first
    /// response, and advances the authoritative resource. A byte-identical
    /// replay returns the stored outcome; different bytes conflict.
    async fn accept_step(
        &self,
        record: SecurityTransactionRecord,
        outcome: SecurityTransactionStepOutcomeRecord,
    ) -> PersistenceResult<SecurityTransactionStepOutcomeRecord>;
    async fn backup_erase_progress(
        &self,
        transaction_id: &str,
    ) -> PersistenceResult<Option<BackupSeriesEraseProgressRecord>>;
    /// Fixes the first complete erase request and its initial all-remaining
    /// progress before the first object deletion.
    async fn begin_backup_erase(
        &self,
        progress: BackupSeriesEraseProgressRecord,
    ) -> PersistenceResult<BackupSeriesEraseProgressRecord>;
    /// Persists a monotonic progress snapshot. Implementations must serialize
    /// concurrent updates for the same transaction.
    async fn update_backup_erase(
        &self,
        progress: BackupSeriesEraseProgressRecord,
    ) -> PersistenceResult<BackupSeriesEraseProgressRecord>;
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
            "security transaction first canonical request bytes changed".to_owned(),
        )),
    }
}

#[doc(hidden)]
pub fn validate_backup_erase_progress_initial(
    progress: &BackupSeriesEraseProgressRecord,
) -> PersistenceResult<()> {
    if progress.transaction_id.is_empty() || progress.canonical_request.is_empty() {
        return Err(PersistenceError::SchemaViolation(
            "backup erase progress requires a transaction and request".to_owned(),
        ));
    }
    let request: crate::BackupSeriesEraseWorkerRequest =
        serde_json::from_slice(&progress.canonical_request)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let canonical_request = arkret_canonical::canonical_json_bytes(&request)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if progress.canonical_request != canonical_request {
        return Err(PersistenceError::SchemaViolation(
            "backup erase progress request must use canonical JSON".to_owned(),
        ));
    }
    if progress.transaction_id != request.transaction_id.as_str() {
        return Err(PersistenceError::SchemaViolation(
            "backup erase progress transaction differs from its canonical request".to_owned(),
        ));
    }
    progress.outcome.validate_for_request(&request)?;
    Ok(())
}

#[doc(hidden)]
pub fn validate_backup_erase_progress_update(
    existing: &BackupSeriesEraseProgressRecord,
    proposed: &BackupSeriesEraseProgressRecord,
) -> PersistenceResult<()> {
    if existing.transaction_id != proposed.transaction_id
        || existing.canonical_request != proposed.canonical_request
    {
        return Err(PersistenceError::Conflict(
            "backup erase progress changed its immutable request".to_owned(),
        ));
    }
    validate_backup_erase_progress_initial(proposed)?;
    validate_backup_erase_progress_initial(existing)?;
    let previous = &existing.outcome.series_records[0];
    let next = &proposed.outcome.series_records[0];
    if existing.outcome.status == crate::BackupSeriesEraseStatus::Complete
        && proposed.outcome != existing.outcome
    {
        return Err(PersistenceError::Conflict(
            "completed backup erase progress cannot change".to_owned(),
        ));
    }
    if !previous
        .erased_backups
        .iter()
        .all(|object| next.erased_backups.contains(object))
        || !next
            .remaining_backups
            .iter()
            .all(|object| previous.remaining_backups.contains(object))
    {
        return Err(PersistenceError::Conflict(
            "backup erase progress cannot restore erased material".to_owned(),
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_security_transaction_update(
    existing: &SecurityTransactionRecord,
    proposed: &SecurityTransactionRecord,
) -> PersistenceResult<()> {
    let current = existing.rotation()?;
    let next = proposed.rotation()?;
    if existing.canonical_request != proposed.canonical_request
        || current.transaction_id != next.transaction_id
        || current.kind != next.kind
        || current.account_id != next.account_id
        || current.authorizing_device_id != next.authorizing_device_id
        || current.expires_at != next.expires_at
        || current.created_at != next.created_at
        || current.request_digest != next.request_digest
        || current.prepared_plan != next.prepared_plan
        || current.prepared_plan_digest != next.prepared_plan_digest
    {
        return Err(PersistenceError::Conflict(
            "security transaction immutable request, identity, or plan changed".to_owned(),
        ));
    }
    if current == next {
        return Ok(());
    }
    if current.terminal_outcome.is_some() {
        return Err(PersistenceError::Conflict(
            "terminal security transaction cannot change".to_owned(),
        ));
    }
    if current.revoke_proposal != next.revoke_proposal
        || (current.revoke_command_outcome.is_some()
            && current.revoke_command_outcome != next.revoke_command_outcome)
    {
        return Err(PersistenceError::Conflict(
            "security rotation revoke proposal requires its Event/Commit unit and command result is immutable".to_owned(),
        ));
    }
    if next.accepted_steps.len() < current.accepted_steps.len()
        || next.accepted_steps.len() > current.accepted_steps.len() + 1
        || !next
            .accepted_steps
            .starts_with(current.accepted_steps.as_slice())
    {
        return Err(PersistenceError::Conflict(
            "security transaction accepted steps must advance by at most one immutable step"
                .to_owned(),
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_security_transaction_step_accept(
    existing: &SecurityTransactionRecord,
    proposed: &SecurityTransactionRecord,
    attempt: &SecurityTransactionStepAttemptRecord,
    outcome: &SecurityTransactionStepOutcomeRecord,
) -> PersistenceResult<()> {
    proposed
        .resource
        .validate_structural()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let transaction_id = proposed.resource.transaction_id().as_str();
    if attempt.transaction_id != transaction_id
        || outcome.transaction_id != transaction_id
        || attempt.step != outcome.step
    {
        return Err(PersistenceError::SchemaViolation(
            "security transaction step records belong to different transactions or steps"
                .to_owned(),
        ));
    }
    if attempt.canonical_request != outcome.canonical_request {
        return Err(PersistenceError::Conflict(format!(
            "security transaction step {:?} outcome changed the durable request bytes",
            outcome.step
        )));
    }
    validate_security_transaction_update(existing, proposed)?;
    if proposed.rotation()?.accepted_steps.len() != existing.rotation()?.accepted_steps.len() + 1
        || existing
            .rotation()?
            .next_required_step()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
            != Some(outcome.step)
    {
        return Err(PersistenceError::SchemaViolation(
            "accepted step outcome must match the single appended transaction step".to_owned(),
        ));
    }
    Ok(())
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
        assert!(classify_security_transaction_first_write(Some(b"request"), b"changed").is_err());
    }
}

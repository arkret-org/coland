use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use arkret_models_kernel::objects::account_status::AccountStatus;

use crate::{PersistenceResult, async_trait};

/// Durable evidence classes that can prove another Station already holds, or
/// is about to hold, state for one exact AccountId. The set is closed by
/// account-lifecycle.md §3.1; callers must not invent a generic peer source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountStatusAffectedServiceSource {
    Session,
    Device,
    KeyPackage,
    ToDevice,
    PushRoute,
    PrincipalLocator,
    RealmMembership,
}

impl AccountStatusAffectedServiceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Device => "device",
            Self::KeyPackage => "key_package",
            Self::ToDevice => "to_device",
            Self::PushRoute => "push_route",
            Self::PrincipalLocator => "principal_locator",
            Self::RealmMembership => "realm_membership",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountStatusAffectedServiceObservation {
    pub service_id: arkret_wire::DidCoreId,
    pub source: AccountStatusAffectedServiceSource,
    pub observed_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountStatusPropagationProjectionState {
    Scheduled,
    Complete,
    Incomplete,
}

impl AccountStatusPropagationProjectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountStatusPropagationProjection {
    pub account_authority_id: arkret_wire::DidCoreId,
    pub account_id: arkret_wire::AccountId,
    pub account_status_record_id: arkret_wire::AccountStatusRecordId,
    pub status_sequence: u64,
    pub state: AccountStatusPropagationProjectionState,
    pub pending_destination_count: u64,
    pub deadline_at: arkret_canonical::Timestamp,
    pub updated_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountStatusPropagationProjectionTransition {
    pub projection: AccountStatusPropagationProjection,
    pub became_incomplete: bool,
    pub became_complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountStatusReplicaConflictKind {
    Fork,
    BindingRollback,
    TransitionInvalid,
    ErasurePendingTerminal,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AccountStatusReplicaAppend {
    Accepted(AccountStatusReceipt),
    Duplicate(AccountStatusReceipt),
    DependencyMissing {
        current_material: Option<AccountStatusRecord>,
        required_status_sequence: u64,
    },
    Stale {
        current_material: AccountStatusRecord,
    },
    Conflict {
        current_material: Option<AccountStatusRecord>,
        kind: AccountStatusReplicaConflictKind,
    },
}

/// Process-local execution phases for the one accepted Account erasure intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountErasureExecutionState {
    Pending,
    Completed,
    FanoutEnqueued,
}

/// Durable worker custody, not a client credential or an erasure command.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountErasureExecution {
    pub receiver_id: arkret_wire::DidCoreId,
    pub account_authority_id: arkret_wire::DidCoreId,
    pub account_id: arkret_wire::AccountId,
    pub principal_id: arkret_wire::DidCoreId,
    pub triggering_status_record_id: arkret_wire::AccountStatusRecordId,
    pub storage_boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
    pub state: AccountErasureExecutionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>,
}

impl AccountErasureExecution {
    pub fn key(&self, state: AccountErasureExecutionState) -> String {
        Self::boundary_key(
            &self.triggering_status_record_id,
            self.storage_boundary,
            state,
        )
    }

    pub fn key_for(
        record_id: &arkret_wire::AccountStatusRecordId,
        state: AccountErasureExecutionState,
    ) -> String {
        Self::boundary_key(
            record_id,
            arkret_models_kernel::governance::erasure::ErasureStorageBoundary::AccountPrivateStore,
            state,
        )
    }

    fn boundary_key(
        record_id: &arkret_wire::AccountStatusRecordId,
        boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
        state: AccountErasureExecutionState,
    ) -> String {
        let phase = match state {
            AccountErasureExecutionState::Pending => "intent",
            AccountErasureExecutionState::Completed => "completed",
            AccountErasureExecutionState::FanoutEnqueued => "fanout_enqueued",
        };
        format!("{record_id}:{}:{phase}", boundary.as_str())
    }

    pub fn request_hash(&self) -> PersistenceResult<String> {
        #[derive(serde::Serialize)]
        struct Coordinates<'a> {
            receiver_id: &'a arkret_wire::DidCoreId,
            account_authority_id: &'a arkret_wire::DidCoreId,
            account_id: &'a arkret_wire::AccountId,
            principal_id: &'a arkret_wire::DidCoreId,
            triggering_status_record_id: &'a arkret_wire::AccountStatusRecordId,
            storage_boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
        }
        arkret_canonical::canonical_sha256(&Coordinates {
            receiver_id: &self.receiver_id,
            account_authority_id: &self.account_authority_id,
            account_id: &self.account_id,
            principal_id: &self.principal_id,
            triggering_status_record_id: &self.triggering_status_record_id,
            storage_boundary: self.storage_boundary,
        })
        .map_err(crate::PersistenceError::database)
    }
}

/// Called only after the scoped physical deletes, before the same transaction
/// persists its immutable completion. A signing/storage error rolls back both.
pub type AccountErasureCompletionSigner<'a> = &'a (
        dyn Fn(
    arkret_canonical::Timestamp,
) -> PersistenceResult<
    arkret_models_kernel::governance::erasure::ErasureReceiptPackage,
> + Send
            + Sync
    );

/// The erasure authorization cut is checked before any public ledger read.
pub enum PeerAccountStatusPage {
    /// The caller has an active relationship. Resolve the authority head,
    /// then recheck the relationship and erasure cut before reading records.
    RequiresRefresh,
    Hidden,
    Records(Vec<AccountStatusRecord>),
}

pub type ErasureSealSigner<'a> = &'a (
        dyn Fn(
    Vec<arkret_models_kernel::governance::erasure::AccountErasureAffectedPeerEntry>,
) -> PersistenceResult<
    arkret_models_kernel::governance::erasure::AccountErasureHomeSeal,
> + Send
            + Sync
    );

/// Storage fixes the scope and the local evidence reference under the
/// terminal barrier. The signing callback cannot authorize a release.
#[derive(Clone, Debug)]
pub struct AccountErasureBlock {
    pub boundaries: Vec<arkret_models_kernel::governance::erasure::ErasureStorageBoundary>,
    pub boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
    pub legal_hold_ref: String,
}

/// None is reserved for verified foreign zero-obligation clearance.
pub type AdmissionErasureSigner<'a> = &'a (
        dyn Fn(
    arkret_canonical::Timestamp,
    Option<AccountErasureBlock>,
) -> PersistenceResult<crate::IdempotencyRecord>
            + Send
            + Sync
    );

#[async_trait]
pub trait AccountStatusReplicaStore: Send + Sync {
    async fn append(
        &self,
        record: &AccountStatusRecord,
        receipt: &AccountStatusReceipt,
    ) -> PersistenceResult<AccountStatusReplicaAppend> {
        self.append_with_clearance(record, receipt, None).await
    }

    async fn append_with_clearance(
        &self,
        record: &AccountStatusRecord,
        receipt: &AccountStatusReceipt,
        sign_admission: Option<AdmissionErasureSigner<'_>>,
    ) -> PersistenceResult<AccountStatusReplicaAppend>;

    async fn current(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<AccountStatusRecord>>;

    async fn resolve(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        from_status_sequence: u64,
        limit: u16,
    ) -> PersistenceResult<Vec<AccountStatusRecord>>;

    async fn peer_status_page(
        &self,
        request: &arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody,
        caller: &str,
        authority_refreshed: bool,
    ) -> PersistenceResult<PeerAccountStatusPage>;

    async fn register_erasure_peer(
        &self,
        accounts: &[arkret_wire::AccountId],
        peer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()>;

    async fn erasure_evidence(
        &self,
        record: &AccountStatusRecord,
    ) -> PersistenceResult<Vec<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>>;

    async fn erasure_home_seal(
        &self,
        record: &AccountStatusRecord,
    ) -> PersistenceResult<Option<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal>>;

    async fn seal_erasure_history(
        &self,
        record: &AccountStatusRecord,
        receipt: &AccountStatusReceipt,
        retention: Option<arkret_canonical::Timestamp>,
        propagation_deadline: arkret_canonical::Timestamp,
        sign: ErasureSealSigner<'_>,
    ) -> PersistenceResult<arkret_models_kernel::governance::erasure::AccountErasureHomeSeal>;

    async fn erasure_account_record(
        &self,
        id: &arkret_wire::AccountStatusRecordId,
    ) -> PersistenceResult<Option<AccountStatusRecord>>;

    async fn erasure_pending(&self, limit: u16) -> PersistenceResult<Vec<AccountStatusRecord>>;

    /// Complete only this already accepted terminal intent. Physical private
    /// state and the first signed completion commit or roll back together.
    async fn complete_erasure(
        &self,
        pending: &AccountErasureExecution,
        sign: AccountErasureCompletionSigner<'_>,
    ) -> PersistenceResult<AccountErasureExecution>;

    async fn receipt(
        &self,
        account_authority_id: &str,
        account_id: &arkret_wire::AccountId,
        status_sequence: u64,
    ) -> PersistenceResult<Option<AccountStatusReceipt>>;

    /// Merge newly observed holders into the durable affected-service index
    /// and return the complete distinct target set under the account lock.
    /// Only active outbox leases count towards the dispatch window.
    async fn merge_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        observations: &[AccountStatusAffectedServiceObservation],
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>>;

    /// Rebuild observations from the closed set of locally persisted state
    /// families. Implementations must match the complete AccountId and may
    /// only derive peer services from typed service/Actor identities already
    /// carried by those rows.
    async fn discover_affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        holder_service_id: &arkret_wire::DidCoreId,
        observed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<AccountStatusAffectedServiceObservation>>;

    async fn affected_services(
        &self,
        account_id: &arkret_wire::AccountId,
        limit: usize,
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>>;

    /// Freeze the destination ack-window for one immutable record. Exact
    /// replay returns the same projection; a different target/deadline set for
    /// the same record is a conflict.
    async fn begin_propagation(
        &self,
        record: &AccountStatusRecord,
        destinations: &[arkret_wire::DidCoreId],
        deadline_at: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<AccountStatusPropagationProjection>;

    /// Apply one receiver `accepted | duplicate` ack and recompute the
    /// aggregate. A late final ack clears an already-incomplete projection.
    async fn acknowledge_propagation_destination(
        &self,
        receipt: &AccountStatusReceipt,
        acknowledged_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<AccountStatusPropagationProjectionTransition>>;

    /// Read the latest record projection for this exact account while
    /// atomically promoting an overdue scheduled row to incomplete.
    async fn current_propagation_projection(
        &self,
        account_id: &arkret_wire::AccountId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<AccountStatusPropagationProjectionTransition>>;
}

/// Classifies an already transport- and proof-verified submission against the
/// durable replica head, which the account-status replica decision table
/// declares to be the only comparison baseline. Rows are evaluated top to
/// bottom and the first match wins. `None` means the submission is admitted and
/// the caller must perform the advancing write; every other outcome classifies
/// the submission with zero replica, receipt and outbox writes.
pub fn classify_account_status_replica_append(
    record: &AccountStatusRecord,
    head: Option<&(AccountStatusRecord, AccountStatusReceipt)>,
) -> Option<AccountStatusReplicaAppend> {
    let Some((head_record, head_receipt)) = head else {
        // genesis_gap: an absent head requires the genesis record first.
        if record.status_sequence > 1 {
            return Some(AccountStatusReplicaAppend::DependencyMissing {
                current_material: None,
                required_status_sequence: 1,
            });
        }
        // genesis_admission.
        return None;
    };
    // binding_version_rollback is evaluated before every sequence row so a
    // rolled-back binding can never be written by the advance branch.
    if record.status_sequence >= head_record.status_sequence
        && record.binding_revision < head_record.binding_revision
    {
        return Some(conflict(
            head_record,
            AccountStatusReplicaConflictKind::BindingRollback,
        ));
    }
    if record.status_sequence == head_record.status_sequence + 1 {
        // fork_predecessor_mismatch, otherwise advance.
        if record.previous_account_status_record_id.as_ref()
            != Some(&head_record.account_status_record_id)
        {
            return Some(conflict(
                head_record,
                AccountStatusReplicaConflictKind::Fork,
            ));
        }
        return admission_conflict(record, head_record).map(|kind| conflict(head_record, kind));
    }
    if record.status_sequence == head_record.status_sequence {
        // duplicate is the terminal ack only when the head already is the
        // submitted record; a different record at the head sequence forks.
        return Some(
            if record.account_status_record_id == head_record.account_status_record_id {
                AccountStatusReplicaAppend::Duplicate(head_receipt.clone())
            } else {
                conflict(head_record, AccountStatusReplicaConflictKind::Fork)
            },
        );
    }
    if record.status_sequence < head_record.status_sequence {
        // stale is unconditional. How much history this receiver still retains
        // for the submitted sequence is a local retention decision and must not
        // turn a below-head submission into a duplicate.
        return Some(AccountStatusReplicaAppend::Stale {
            current_material: head_record.clone(),
        });
    }
    // sequence_gap.
    Some(AccountStatusReplicaAppend::DependencyMissing {
        current_material: Some(head_record.clone()),
        required_status_sequence: head_record.status_sequence + 1,
    })
}

fn conflict(
    head: &AccountStatusRecord,
    kind: AccountStatusReplicaConflictKind,
) -> AccountStatusReplicaAppend {
    AccountStatusReplicaAppend::Conflict {
        current_material: Some(head.clone()),
        kind,
    }
}

/// Admission guards that refine the `advance` row: the submission is the exact
/// successor of the head, and these checks reject a successor whose binding or
/// status transition the receiver must not durably record.
fn admission_conflict(
    record: &AccountStatusRecord,
    head: &AccountStatusRecord,
) -> Option<AccountStatusReplicaConflictKind> {
    if record.binding_revision == head.binding_revision
        && (record.account_id != head.account_id
            || record.principal_control_realm_id != head.principal_control_realm_id)
    {
        return Some(AccountStatusReplicaConflictKind::Fork);
    }
    if head.status == AccountStatus::ErasurePending {
        return Some(AccountStatusReplicaConflictKind::ErasurePendingTerminal);
    }
    (!head.status.can_transition_to(record.status))
        .then_some(AccountStatusReplicaConflictKind::TransitionInvalid)
}

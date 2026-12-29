//! One durable boundary for an accepted Event batch.
//!
//! Admission decides; this module installs. Every write an accepted Event
//! produces — the queued producer Event, its authority-signed `StreamCommit`,
//! the installed MLS successor and its recipient Welcome deliveries, the
//! business projections, the federation outbox rows, the idempotency
//! reservation, and the Applet / Agent / moderation batch effects — lands in a
//! single PostgreSQL transaction. A caller therefore observes either the
//! complete accepted operation or none of it, and a rolled-back commit leaves
//! no projection a reader could mistake for accepted state.

use coland_storage::{
    AuthorityCommitWriteOutcome, EventBatchCommitRequest, EventCommitOutcome, EventCommitRequest,
    EventCommitUnitOfWork, PersistenceError, PersistenceResult, ids,
};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Binary, Bool, Jsonb, Nullable, Text, Timestamptz};
use diesel_async::{AsyncConnection, AsyncPgConnection};
use horme::{OptionalExtension, RunQueryDsl};

use crate::authority_commit::{
    queue_event_in_connection, realm_state_snapshot_material_in_connection,
};
use crate::capability_grant_current_states::commit_realm_authority_root_current_state_in_connection;
use crate::device_revocations::{
    commit_revocation_in_connection, ensure_gate_allowed_in_transaction,
};
use crate::federation::enqueue_federation_outbox_in_connection;
use crate::idempotency::record_idempotency_in_connection;
use crate::projection::append_projection_batch_in_connection;
use crate::{PgPool, PgTransactionError, pg_conn};

#[derive(Clone)]
pub struct PgEventCommitUnitOfWork {
    pool: PgPool,
}

impl PgEventCommitUnitOfWork {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(diesel::QueryableByName)]
struct AcceptedFlagRow {
    #[diesel(sql_type = Bool)]
    accepted: bool,
}

#[derive(diesel::QueryableByName)]
struct ContactMirrorCommitRow {
    #[diesel(sql_type = Text)]
    target_holder_principal_id: String,
}

#[derive(Default)]
struct CapacityChange {
    joins: std::collections::BTreeSet<String>,
    moderated: std::collections::BTreeSet<String>,
    ordinary_growth: bool,
    before: u64,
}

impl CapacityChange {
    fn observe(&mut self, event: &arkret_wire::Event) {
        use arkret_wire::EventKind as K;
        let text = |key: &str| event.payload.get(key).and_then(|v| v.as_str());
        self.ordinary_growth |= !matches!(
            event.kind,
            K::RealmLifecycleSet
                | K::Redaction
                | K::MessageRedact
                | K::RelationTombstone
                | K::ContactTombstone
                | K::RealmTombstone
                | K::CapabilityRevoke
                | K::DeviceRevoke
                | K::AgentKeyRevoke
                | K::InviteRevoke
                | K::RealmInviteLinkRevoke
                | K::SpaceArchive
                | K::SpaceTombstone
                | K::StrandArchive
        ) && !(event.kind == K::MemberState
            && matches!(text("membership"), Some("leave" | "ban")));
        if event.kind != K::CallState {
            return;
        }
        let Some(id) = text("call_id") else { return };
        if event
            .payload
            .get("roster_delta")
            .is_some_and(|v| v["operation"] == "join")
        {
            self.joins.insert(id.to_owned());
        }
        if event
            .payload
            .get("moderation_delta")
            .is_some_and(|v| v["operation"] == "stop_track" || v["removal"]["action"] == "ban")
        {
            self.moderated.insert(id.to_owned());
        }
    }
}

fn check_entry_count(value: &serde_json::Value, field: &str) -> PersistenceResult<()> {
    let entries = value[field].as_array().ok_or_else(|| {
        PersistenceError::Database(format!("invalid current state collection {field}"))
    })?;
    if entries.len() > 4096 {
        return Err(conflict("state_entry_limit_exceeded"));
    }
    Ok(())
}

fn measured_weight(
    realm: &arkret_wire::RealmId,
    rows: &[arkret_wire::CurrentState],
    private: bool,
    change: &CapacityChange,
) -> PersistenceResult<u64> {
    use arkret_wire::CurrentSelector as S;
    use arkret_wire::CurrentState::Value;
    let live = rows
        .iter()
        .filter_map(
            |Value {
                 selector, value, ..
             }| match selector {
                S::CallState { call_id }
                    if !matches!(
                        value["to"].as_str(),
                        Some("ended" | "missed" | "cancelled" | "failed")
                    ) =>
                {
                    Some(call_id.as_str())
                }
                _ => None,
            },
        )
        .collect::<std::collections::BTreeSet<_>>();
    let mut ordinary = 0u64;
    for row in rows {
        let Value {
            selector, value, ..
        } = row;
        match selector {
            S::Pin { .. } | S::MessageReactions { .. } => check_entry_count(value, "entries")?,
            _ => {}
        }
        let compact = row
            .compact_for_realm(realm)
            .map_err(PersistenceError::database)?;
        let size = arkret_canonical::canonical_json_bytes(&compact)
            .map_err(PersistenceError::database)?
            .len();
        let limit = match selector {
            S::CallRoster { call_id } if change.joins.contains(call_id.as_str()) => {
                if value["entries"].as_array().is_none_or(|v| v.len() > 1000) {
                    return Err(conflict("state_entry_limit_exceeded"));
                }
                4_100_000
            }
            S::CallModeration { call_id }
                if change.joins.contains(call_id.as_str())
                    || change.moderated.contains(call_id.as_str()) =>
            {
                350_000
            }
            S::CallRoster { .. } | S::CallModeration { .. } => 4_190_000,
            _ => 1_048_576,
        };
        if size > limit {
            return Err(conflict("state_entry_limit_exceeded"));
        }
        match selector {
            S::RealmLifecycle | S::RealmTombstone if !private => continue,
            S::CallState { call_id }
            | S::CallModeration { call_id }
            | S::CallRoster { call_id }
                if live.contains(call_id.as_str()) =>
            {
                continue;
            }
            _ => ordinary += size as u64 + 1,
        }
    }
    arkret_wire::snapshot_weight(
        ordinary,
        u8::try_from(live.len()).unwrap_or(u8::MAX),
        private,
    )
    .map_err(|_| conflict("snapshot_capacity_exceeded"))
}

fn check_growth(change: &CapacityChange, after: u64) -> PersistenceResult<()> {
    if change.ordinary_growth && after > change.before && after > arkret_wire::NORMAL_STATE_WEIGHT {
        return Err(conflict("snapshot_capacity_exceeded"));
    }
    Ok(())
}

async fn enforce_realm_snapshot_capacity_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    change: &CapacityChange,
) -> PersistenceResult<()> {
    let material = realm_state_snapshot_material_in_connection(conn, realm_id)
        .await?
        .ok_or_else(|| {
            PersistenceError::Internal(
                "accepted Realm has no durable authority snapshot material".to_owned(),
            )
        })?;
    let private = crate::sidecar_authority_cut::private_id(
        conn,
        &arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
    )
    .await?
    .is_some();
    check_growth(
        change,
        measured_weight(realm_id, &material.current_state_entries, private, change)?,
    )
}

#[cfg(test)]
mod snapshot_capacity_tests {

    use super::*;

    fn snapshot(payload_bytes: usize) -> arkret_wire::RealmStateSnapshot {
        let realm_id = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [1; 32],
        ));
        let stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let created_at = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
        arkret_wire::RealmStateSnapshot {
            snapshot_id: arkret_wire::RealmSnapshotId::from_digest([2; 32]),
            realm_id,
            governance_generation: 0,
            visible_stream_heads: vec![arkret_wire::CommitStreamHead {
                stream_ref: stream_ref.clone(),
                stream_position: 0,
                commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
            }],
            current_state_entries: vec![arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmProfile,
                revision: arkret_wire::CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
                    stream_position: 0,
                },
                value: serde_json::json!({"schema":"ak.schema.realm_profile.v1","title":"capacity","summary": "x".repeat(payload_bytes)}),
            }],
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: arkret_wire::HistoryAccess::AllHistoryForCurrentMembers,
                stream_floors: vec![arkret_wire::StreamHistoryFloor {
                    stream_ref,
                    oldest_position: 0,
                }],
            },
            created_at,
            signature: arkret_wire::DetachedObjectSignature {
                verification_method: arkret_wire::DidUrl::new(
                    "did:web:station.example#station-signing".to_owned(),
                )
                .unwrap(),
                created_at,
                signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
            },
        }
    }

    #[test]
    fn exact_snapshot_capacity_is_accepted_and_one_byte_more_is_rejected() {
        let s = snapshot(0);
        let base = arkret_canonical::canonical_json_bytes(
            &s.current_state_entries[0]
                .compact_for_realm(&s.realm_id)
                .unwrap(),
        )
        .unwrap()
        .len();
        let measure = |len| {
            measured_weight(
                &s.realm_id,
                &snapshot(len).current_state_entries,
                false,
                &CapacityChange::default(),
            )
        };
        assert_eq!(measure(1_048_576 - base).unwrap(), 4 * 1_048_577);
        assert_eq!(
            measure(1_048_577 - base).unwrap_err().conflict_code(),
            Some(coland_storage::ConflictCode::StateEntryLimitExceeded)
        );
    }

    #[test]
    fn collection_limit_is_independent_of_bytes() {
        for field in ["entries", "assertions"] {
            let mut value = serde_json::json!({(field): vec![0; 4096]});
            check_entry_count(&value, field).unwrap();
            value[field].as_array_mut().unwrap().push(0.into());
            assert_eq!(
                check_entry_count(&value, field)
                    .unwrap_err()
                    .conflict_code(),
                Some(coland_storage::ConflictCode::StateEntryLimitExceeded)
            );
        }
    }

    #[test]
    fn growth_is_relative_to_locked_cut() {
        let ceiling = 1984 * 4_194_303u64;
        let mut change = CapacityChange {
            ordinary_growth: true,
            ..Default::default()
        };
        check_growth(&change, ceiling).unwrap();
        assert!(check_growth(&change, ceiling + 1).is_err());
        change.before = ceiling + 2;
        check_growth(&change, ceiling + 1).unwrap();
        change.ordinary_growth = false;
        check_growth(&change, arkret_wire::MAX_STATE_WEIGHT).unwrap();
    }
}

#[derive(diesel::QueryableByName)]
struct AppletNamespaceClaimRow {
    #[diesel(sql_type = Text)]
    domain: String,
    #[diesel(sql_type = Text)]
    pattern: String,
    #[diesel(sql_type = Bool)]
    exclusive: bool,
}

#[derive(diesel::QueryableByName)]
struct RelationCurrentStateRow {
    #[diesel(sql_type = Text)]
    relation_id: String,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(diesel::QueryableByName)]
struct ParentMembershipAuthorityRow {
    #[diesel(sql_type = BigInt)]
    generation: i64,
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(diesel::QueryableByName)]
struct ParentMembershipPolicyRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(diesel::QueryableByName)]
struct ParentMembershipLinkRow {
    #[diesel(sql_type = Text)]
    status: String,
}

#[derive(diesel::QueryableByName)]
struct ParentMembershipMemberRow {
    #[diesel(sql_type = Text)]
    membership: String,
}

enum RelationCurrentStateMutation {
    Create(arkret_models_collaboration::events_payloads::RelationCreatePayload),
    Update(arkret_models_collaboration::events_payloads::RelationUpdatePayload),
    Tombstone(arkret_models_collaboration::events_payloads::RelationTombstonePayload),
}

fn conflict(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::Conflict(detail.into())
}

fn gate_check_failed() -> PersistenceError {
    conflict("gate_check_failed")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentMembershipCombinator {
    All,
    Any,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParentMembershipDependencies {
    combinator: ParentMembershipCombinator,
    source_groups: Vec<Vec<arkret_wire::RealmId>>,
    sources: Vec<arkret_wire::RealmId>,
}

#[cfg(test)]
mod parent_membership_tests {
    use std::collections::BTreeSet;

    use super::membership::{parent_membership_dependencies, parent_membership_gate_satisfied};

    const SOURCE_A: &str = "ak:realm:AehJkZSB3P7C-ch-biRjD2flKZh73AhHpbhFnxWBhjo1";
    const SOURCE_B: &str = "ak:realm:AYCKiTPA1bjQa3rIKg4O1PGpeq_EXPw1fnNCfHYhPsdG";

    fn policy(combinator: &str) -> serde_json::Value {
        serde_json::json!({
            "combinator": combinator,
            "gates": [
                {
                    "kind": "parent_membership",
                    "membership_source_realm_ids": [SOURCE_A]
                },
                {
                    "kind": "parent_membership",
                    "membership_source_realm_ids": [SOURCE_B]
                }
            ]
        })
    }

    #[test]
    fn all_parent_gates_require_a_join_in_every_source_group() {
        let dependencies = parent_membership_dependencies(&policy("all"))
            .unwrap()
            .unwrap();
        let only_a = BTreeSet::from([arkret_wire::RealmId::new(SOURCE_A.to_owned()).unwrap()]);
        assert!(!parent_membership_gate_satisfied(&dependencies, &only_a));
        let both = BTreeSet::from([
            arkret_wire::RealmId::new(SOURCE_A.to_owned()).unwrap(),
            arkret_wire::RealmId::new(SOURCE_B.to_owned()).unwrap(),
        ]);
        assert!(parent_membership_gate_satisfied(&dependencies, &both));
    }

    #[test]
    fn any_parent_gate_accepts_one_joined_source_group() {
        let dependencies = parent_membership_dependencies(&policy("any"))
            .unwrap()
            .unwrap();
        let only_a = BTreeSet::from([arkret_wire::RealmId::new(SOURCE_A.to_owned()).unwrap()]);
        assert!(parent_membership_gate_satisfied(&dependencies, &only_a));
    }
}

pub(crate) async fn advisory_lock(
    conn: &mut AsyncPgConnection,
    key: String,
) -> PersistenceResult<()> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(key)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

mod relation_replacement;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountDataCommitOutcome {
    Applied,
    ExactReplay,
}

#[derive(diesel::QueryableByName)]
struct PrincipalControlRealmRow {
    #[diesel(sql_type = Text)]
    pcr_realm_id: String,
}

#[derive(diesel::QueryableByName)]
struct ActorPrivateLedgerRow {
    #[diesel(sql_type = Binary)]
    canonical_event_digest: Vec<u8>,
}

#[derive(Default)]
struct MlsCommitChecks {
    claim_deadlines: Vec<arkret_canonical::Timestamp>,
    missing_approval: Option<PersistenceError>,
}

/// The existing source-bound owner decides the complete retry identity.
/// A committed PG unit also preserves its original response bytes, while
/// rejection finalization remains free to recover a prior terminal outcome.
async fn require_committed_mls_result(
    conn: &mut AsyncPgConnection,
    record: &coland_storage::IdempotencyRecord,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    let stored =
        crate::idempotency::require_mls_idempotency_in_connection(conn, record, event).await?;
    if stored.response_status != record.response_status
        || stored.response_body != record.response_body
    {
        return Err(conflict(
            "duplicate_conflict: MLS retry outcome differs from the original Commit",
        ));
    }
    Ok(())
}

fn managed_device_source(
    request: &EventCommitRequest,
) -> Option<crate::managed_forward_admission::Source<'_>> {
    match request.self_producer_guard.as_ref() {
        Some(coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard)) => {
            Some(crate::managed_forward_admission::Source::Local(guard))
        }
        _ => None,
    }
}

struct PreparedEventSources<'a> {
    realm_organization_proof: Option<&'a coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,
    prepared_human:
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    prepared_service: Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    service_approvals: Vec<crate::approval_admission::QualifiedApproval>,
}

// This phase stays inside the caller's transaction and preserves writer order.

pub(crate) async fn commit_batch_in_connection(
    conn: &mut AsyncPgConnection,
    request: EventBatchCommitRequest,
) -> Result<EventCommitOutcome, PgTransactionError> {
    if request.events.is_empty() && request.applet_revoke.is_none() {
        return Err(PersistenceError::SchemaViolation("empty event batch".to_owned()).into());
    }

    let mut snapshot_contexts = std::collections::BTreeMap::new();
    for request in &request.events {
        let event = &request.authority_commit.event;
        snapshot_contexts
            .entry(
                event
                    .require_realm_id()
                    .map_err(PersistenceError::wire_validation)?,
            )
            .or_insert_with(CapacityChange::default)
            .observe(event);
    }
    // One Realm-wide lock makes capacity measurement part of the same
    // serialization boundary even when concurrent commits target different
    // Sidecar streams.
    for (realm_id, change) in &mut snapshot_contexts {
        advisory_lock(conn, format!("realm-snapshot-capacity:{realm_id}")).await?;
        if let Some(old) = realm_state_snapshot_material_in_connection(conn, realm_id).await? {
            let private = crate::sidecar_authority_cut::private_id(
                conn,
                &arkret_wire::ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
            )
            .await?
            .is_some();
            change.before = measured_weight(
                realm_id,
                &old.current_state_entries,
                private,
                &CapacityChange::default(),
            )?;
        }
    }
    if let Some(unit) = request.applet_revoke.as_deref() {
        Box::pin(applets::prepare_revoke(conn, unit, &request.events)).await?;
    }
    if let Some(mapping) = &request.mimi_mapping {
        let [slot] = request.events.as_slice() else {
            return Err(PersistenceError::SchemaViolation("MIMI requires one Event".into()).into());
        };
        crate::mimi_admission::admit_mapping(conn, &slot.authority_commit, mapping).await?;
    }
    stage_agent_membership_cascade(
        conn,
        request.agent_membership_cascade.as_ref(),
        &request.events,
    )
    .await?;

    let mut outcome = EventCommitOutcome::default();
    let mut mls_checks = MlsCommitChecks::default();
    let mut fresh_owner_sources = Vec::new();

    for (index, event) in request.events.into_iter().enumerate() {
        let slot_approvals = match request.applet_revoke.as_ref() {
            Some(unit) => unit.approvals[index].as_ref(),
            None => request.event_approvals.as_ref(),
        };
        let owner_candidate = (event.authority_commit.event.kind
            == arkret_wire::EventKind::RealmOwnerTransfer)
            .then(|| {
                (
                    event.authority_commit.clone(),
                    event.owner_transfer_successor.clone(),
                    event.forwarded_producer_evidence.clone(),
                )
            });
        let mut owner_outcome = EventCommitOutcome::default();
        let slot_outcome = if owner_candidate.is_some() {
            &mut owner_outcome
        } else {
            &mut outcome
        };
        // Keep the per-Event admission state out of the enclosing batch future.
        let commit = Box::pin(commit_one_in_connection(
            conn,
            event,
            request.realm_organization_proof.as_ref(),
            slot_approvals,
            slot_outcome,
            &mut mls_checks,
        ));
        if let Some(unit) = request.applet_revoke.as_ref() {
            unit.budgets[index].clone().scope(commit).await?;
        } else {
            commit.await?;
        }
        if let Some((transaction, source, forwarded)) = owner_candidate {
            if owner_outcome.event_inserted {
                fresh_owner_sources.push((
                    transaction,
                    source.ok_or_else(|| {
                        conflict(
                            "temporarily_unavailable: new owner transfer has no successor source",
                        )
                    })?,
                    forwarded,
                ));
            }
            outcome.event_inserted |= owner_outcome.event_inserted;
            outcome.projections_inserted += owner_outcome.projections_inserted;
            outcome.outbox_inserted += owner_outcome.outbox_inserted;
        }
    }

    if let Some(unit) = request.applet_revoke.as_deref() {
        Box::pin(applets::finish_revoke(conn, unit)).await?;
    }
    if request.mimi_mapping.is_some() && !outcome.event_inserted {
        return Err(conflict("duplicate_conflict").into());
    }
    if let Some(preview) = request.applet_authoring_preview.as_ref() {
        let updated = sql_query(
            "UPDATE applet_authoring_previews SET status = 'committed', committed_at = NOW() \
             WHERE subject_key = $1 AND request_digest = $2 AND status = 'current'",
        )
        .bind::<Text, _>(&preview.subject_key)
        .bind::<Text, _>(&preview.request_digest)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if updated != 1 {
            return Err(conflict("duplicate_conflict").into());
        }
    }
    for (realm_id, change) in snapshot_contexts {
        enforce_realm_snapshot_capacity_in_connection(conn, &realm_id, &change).await?;
    }

    crate::mls_group_current_states::require_live_claim_deadlines(
        conn,
        &mls_checks.claim_deadlines,
    )
    .await?;
    let mut owner_author_windows = Vec::with_capacity(fresh_owner_sources.len());
    for (transaction, source, forwarded) in &fresh_owner_sources {
        crate::capability_grant_current_states::require_owner_transfer_source(
            conn,
            transaction,
            source,
        )
        .await?;
        owner_author_windows.push(
            crate::capability_grant_current_states::require_owner_transfer_author_current(
                conn,
                transaction,
                forwarded.as_ref(),
            )
            .await?,
        );
    }
    let final_now = arkret_canonical::Timestamp::now();
    for (_, source, _) in &fresh_owner_sources {
        crate::capability_grant_current_states::require_owner_transfer_deadline(source, final_now)?;
    }
    if owner_author_windows
        .into_iter()
        .any(|(not_before, expires_at)| {
            final_now < not_before || expires_at.is_some_and(|expiry| final_now >= expiry)
        })
    {
        return Err(conflict(
            "temporarily_unavailable: root controller source expired after the last accepting wait",
        )
        .into());
    }
    if let Some(shortfall) = mls_checks.missing_approval {
        return Err(PgTransactionError::MlsApprovalShortfall(shortfall));
    }
    Ok(outcome)
}

#[async_trait::async_trait]
impl EventCommitUnitOfWork for PgEventCommitUnitOfWork {
    async fn commit_mls_submission(
        &self,
        mut request: EventBatchCommitRequest,
        attempt: Option<coland_storage::MlsApprovalAttempt>,
        sign: &coland_storage::MlsAdmissionCommitSigner<'_>,
    ) -> PersistenceResult<coland_storage::MlsSubmissionOutcome> {
        use coland_storage::MlsSubmissionOutcome;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let [write] = request.events.as_mut_slice() else {
                return Err(PersistenceError::SchemaViolation(
                    "MLS admission requires one Commit".into(),
                )
                .into());
            };
            let candidate = &mut write.authority_commit;
            let event = candidate.event.clone();
            if event.kind != arkret_wire::EventKind::MlsCommit
                || (candidate.welcomes.is_empty() && attempt.is_none())
            {
                return Err(PersistenceError::SchemaViolation(
                    "invalid MLS submission unit".into(),
                )
                .into());
            }
            advisory_lock(conn, format!("realm-snapshot-capacity:{}",event.require_realm_id().map_err(PersistenceError::wire_validation)?)).await?;
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?)
                .await?;
            if let Some(identity) = &attempt {
                let record = write.idempotency.as_ref().ok_or_else(|| {
                    PersistenceError::Internal(
                        "MLS approval attempt lacks its complete source identity".into(),
                    )
                })?;
                if record.idempotency_key != identity.idempotency_key
                    || record.request_hash != identity.request_hash
                    || record.operation != identity.operation
                    || &record.authenticated_actor != event.actual_signer()
                {
                    return Err(PersistenceError::Internal(
                        "MLS approval attempt differs from its source".into(),
                    )
                    .into());
                }
                if let Some(problem) =
                    crate::mls_approval_shortfalls::prepare(conn, &event, identity).await?
                {
                    return Ok(MlsSubmissionOutcome::MissingApprovals(Box::new(problem)));
                }
            }
            let original = candidate.commit.clone();
            let commit = if candidate.welcomes.is_empty() {
                original
            } else {
                let time =
                    crate::mls_claim_finality::admission_time(conn, &candidate.expected_authority)
                        .await?;
                let time = crate::authority_commit::clamp_stream_committed_at_in_connection(
                    conn,
                    &candidate.commit.stream_ref,
                    time,
                )
                .await?;
                let mut signer_digest = original.producer_signer_fact_digest.clone();
                if let Some(arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::RealmDevice(prepared)) =
                    &mut candidate.producer_signer_fact
                {
                    if signer_digest != Some(prepared.digest().map_err(PersistenceError::database)?) {
                        return Err(PersistenceError::Internal("prepared MLS signer fact digest differs".into()).into());
                    }
                    // A Realm Device fact binds the actual covering Commit time.
                    // Re-read the same authorization and key under G's admission lock.
                    let locked = crate::realm_actor_device_authority::signer_fact(conn, &event, time).await?;
                    let mut expected = prepared.clone();
                    expected.accepted_at = time;
                    if locked != expected {
                        return Err(PersistenceError::Conflict(
                            "Realm Device signer source changed before acceptance".into(),
                        ).into());
                    }
                    signer_digest = Some(locked.digest().map_err(PersistenceError::database)?);
                    *prepared = locked;
                }
                let commit = sign(candidate, time)?;
                if commit.committed_at != time
                    || commit.event_ref != original.event_ref
                    || commit.stream_ref != original.stream_ref
                    || commit.previous_commit_ref != original.previous_commit_ref
                    || commit.stream_position != original.stream_position
                    || commit.governance_generation != original.governance_generation
                    || commit.authority_ref != original.authority_ref
                    || commit.producer_signer_fact_digest != signer_digest
                {
                    return Err(PersistenceError::Internal(
                        "MLS signer changed the admitted Event cut".into(),
                    )
                    .into());
                }
                if let Some(record) = &mut write.idempotency {
                    let previous =
                        serde_json::to_value(&original).map_err(PersistenceError::database)?;
                    if record.response_body.get("commit") != Some(&previous) {
                        return Err(PersistenceError::Internal(
                            "MLS response lacks the prepared winning Commit".into(),
                        )
                        .into());
                    }
                    record.response_body["commit"] =
                        serde_json::to_value(&commit).map_err(PersistenceError::database)?;
                }
                if let Some(votes) = request.event_approvals.as_mut() {
                    if votes.committed_at != original.committed_at
                        || votes.event_id != event.event_id
                        || votes.management_current.is_some()
                    {
                        return Err(PersistenceError::SchemaViolation(
                            "MLS votes must originate from the exact prepared Event".into(),
                        )
                        .into());
                    }
                    // Historical keys still attest to each approver's signing
                    // time. Quorum, age, grant and nonce checks run at the
                    // actual, locked Commit time in the business savepoint.
                    votes.committed_at = commit.committed_at;
                }
                write.authority_commit.commit = commit.clone();
                commit
            };

            // The inner savepoint rolls back the entire Event transaction.
            // Keep the Realm and attempt locks while retaining a verified shortfall.
            let result = conn
                .transaction::<_, PgTransactionError, _>(async move |conn| {
                    Box::pin(commit_batch_in_connection(conn, request)).await
                })
                .await;
            match (result, attempt) {
                (Ok(_), _) => Ok(MlsSubmissionOutcome::Accepted(Box::new(commit))),
                (Err(PgTransactionError::MlsApprovalShortfall(error)), Some(identity)) => {
                    let problem =
                        crate::mls_approval_shortfalls::retain(conn, &event, &identity, error)
                            .await?;
                    Ok(MlsSubmissionOutcome::MissingApprovals(Box::new(problem)))
                }
                (Err(error), _) => Err(error),
            }
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn commit_event(
        &self,
        request: EventCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome> {
        self.commit_event_batch(EventBatchCommitRequest {
            events: vec![request],
            realm_organization_proof: None,
            event_approvals: None,
            mimi_mapping: None,
            applet_revoke: None,
            applet_authoring_preview: None,
            agent_membership_cascade: None,
        })
        .await
    }

    async fn commit_event_batch(
        &self,
        request: EventBatchCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome> {
        let mut conn = pg_conn(&self.pool).await?;
        let started = std::time::Instant::now();
        let result = conn
            .transaction::<_, PgTransactionError, _>(async move |conn| {
                Box::pin(commit_batch_in_connection(conn, request)).await
            })
            .await;
        metrics::histogram!("coland_event_batch_transaction_seconds",
            "result" => if result.is_ok() { "ok" } else { "error" })
        .record(started.elapsed());
        result.map_err(PgTransactionError::into_persistence)
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "The transaction preserves the original commit and all independently prepared authority proofs."
)]
fn commit_one_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    request: EventCommitRequest,
    realm_organization_proof: Option<&'a coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,
    outcome: &'a mut EventCommitOutcome,

    mls_checks: &'a mut MlsCommitChecks,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    // Construct this state machine outside the batch caller's poll frame.
    Box::pin(commit_one_inner(
        conn,
        request,
        realm_organization_proof,
        event_approvals,
        outcome,
        mls_checks,
    ))
}

#[allow(
    clippy::too_many_arguments,
    reason = "The transaction preserves the original commit and all independently prepared authority proofs."
)]
async fn commit_one_inner(
    conn: &mut AsyncPgConnection,
    request: EventCommitRequest,
    realm_organization_proof: Option<&coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,
    outcome: &mut EventCommitOutcome,

    mls_checks: &mut MlsCommitChecks,
) -> Result<(), PgTransactionError> {
    if request.event.event_id != request.authority_commit.event.event_id.as_str() {
        return Err(PersistenceError::SchemaViolation(
            "canonical Event record does not match the authority transaction".to_owned(),
        )
        .into());
    }
    let event = &request.authority_commit.event;
    if event.kind != arkret_wire::EventKind::RealmOwnerTransfer
        && request.owner_transfer_successor.is_some()
    {
        return Err(PersistenceError::SchemaViolation(
            "successor Device source is confined to owner transfer".into(),
        )
        .into());
    }
    if matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. })
        && (!(crate::realm_actor_governance::is_command(event)
            || (event.kind == arkret_wire::EventKind::RealmGhostCreate
                && request.applet_producer_guard.is_some()))
            || !request.projections.is_empty()
            || !request.outbox.is_empty()
            || request.realm_fanout_source.is_some())
    {
        return Err(PersistenceError::Conflict(
            "private Realm control cannot enter member replication".into(),
        )
        .into());
    }
    let producer_guards = usize::from(request.self_producer_guard.is_some())
        + usize::from(request.forwarded_producer_evidence.is_some())
        + usize::from(request.forwarded_agent_producer.is_some())
        + usize::from(request.applet_producer_guard.is_some());
    if producer_guards > 1 {
        return Err(PersistenceError::SchemaViolation(
            "an Event producer is either local or forwarded, never both".to_owned(),
        )
        .into());
    }

    crate::agent_management_review::lock_candidate_current_realms_in_connection(
        conn,
        event,
        event_approvals,
        request.self_producer_guard.as_ref(),
        &request.authority_commit.welcomes,
    )
    .await?;

    if matches!(
        event.scope_ref,
        arkret_wire::ScopeRef::Realm { .. } | arkret_wire::ScopeRef::RealmControl { .. }
    ) {
        // Shared writes acquire the Realm cut before controller or Agent producer current.
        crate::realm_authorization_cut::lock_realm_authorization_cut(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    }

    // Only the full original accepted Event and Commit witness permits replay.
    // Return its existing outcome before current producer or policy gates;
    // do not replay projections, quotas, outbox or replace the original fact.
    // The caller's outer transaction obligations and verified transport remain.
    if crate::authority_commit::is_exact_accepted_event_replay(
        conn,
        event,
        &request.authority_commit.commit,
    )
    .await?
    {
        if event.kind == arkret_wire::EventKind::MlsCommit
            && let Some(record) = request.idempotency.as_ref()
        {
            require_committed_mls_result(conn, record, event).await?;
        }
        return Ok(());
    }

    let prepared_human = if let Some(retained) = &request.forwarded_producer_evidence {
        let attestation = &retained.evidence.endpoint_liveness_attestation;
        let source = &retained.evidence.event_authorization;
        if crate::authority_commit::is_exact_accepted_event_replay(
            conn,
            event,
            &request.authority_commit.commit,
        )
        .await?
        {
            None
        } else {
            if crate::producer_signer_keys::native_control_target_in_connection(
                conn,
                &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            )
            .await?
            {
                return Err(PersistenceError::Conflict(
                    "ordinary Human source is forbidden for native control Realm".into(),
                )
                .into());
            }
            let entry = match retained.endpoint_auth_bundle.as_ref() {
                Some(entry) => entry.clone(),
                None => {
                    crate::endpoint_authority::by_id_in_connection(
                        conn,
                        &attestation.endpoint_bundle_ref,
                    )
                    .await?
                }
            };
            let producer = event
                .account_device_producer()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "forwarded producer evidence requires an Account Device producer".into(),
                    )
                })?;
            let verified = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
                (&retained.evidence, &retained.producer_service_resolution, std::slice::from_ref(&entry)),
                event,
                &producer.account_id.station_id,
                &request.authority_commit.expected_authority.service_id,
                &source.forward_body_digest,
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .digest_suite_code()
                    .digest_suite(),
                request.authority_commit.commit.committed_at,
            )
            .map_err(|e| {
                PersistenceError::Conflict(format!("forward original source failed acceptance: {e}"))
            })?;
            let fact = verified.into_fact();
            if request
                .authority_commit
                .producer_signer_fact
                .as_ref()
                .and_then(|fact| fact.as_account_device())
                != Some(&fact)
                || retained.producer_signer_fact != fact
            {
                return Err(PersistenceError::Conflict(
                    "forward source differs from signed candidate".into(),
                )
                .into());
            }
            crate::producer_signer_keys::validate_account_device_fact_binding(
                event,
                &request.authority_commit.commit,
                Some(&fact),
            )?;
            Some(fact)
        }
    } else if let Some((_, method, public_key, generation)) = request
        .self_producer_guard
        .as_ref()
        .and_then(|guard| guard.call_station_signer())
    {
        // A Station's native deadline is not an Account Device operation.
        // Bind the immutable fact to that precise internal guard before checking
        // the signature and then revalidating tenure and the due cut.
        let commit = &request.authority_commit.commit;
        let fact = request.authority_commit.producer_signer_fact.as_ref();
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
        let public_key = arkret_canonical::base64url_encode(public_key);
        if request.forwarded_agent_producer.is_some()
            || request.applet_producer_guard.is_some()
            || !matches!(fact, Some(HistoricalProducerSignerFact::CallService(fact))
                if fact.actor == event.actor_id
                    && fact.verification_method == *method
                    && fact.key.public_key_base64url.as_str() == public_key
                    && fact.key.governance_generation == generation
                    && fact.key.media_assignment_ref.is_none()
                    && fact.accepted_at == commit.committed_at)
        {
            return Err(PersistenceError::Conflict(
                "Call deadline historical origin differs from its guarded Station producer".into(),
            )
            .into());
        }
        crate::producer_signer_keys::validate_producer_fact_binding(event, commit, fact)?;
        None
    } else if let Some(host) = request
        .applet_producer_guard
        .as_ref()
        .and_then(|g| g.capture_host.as_ref())
    {
        // Hosted Call Service originals have a separate digest and no Human
        // signer. Rebuild the full assignment fact under the locks below.
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
        let fact = request.authority_commit.producer_signer_fact.as_ref();
        if !host.allows(event)
            || request.self_producer_guard.is_some()
            || request.forwarded_agent_producer.is_some()
            || !matches!(fact, Some(HistoricalProducerSignerFact::CallService(source))
                if source.actor == event.actor_id && source.key.media_assignment_ref.is_some())
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: invalid hosted capture producer".into(),
            )
            .into());
        }
        crate::producer_signer_keys::validate_producer_fact_binding(
            event,
            &request.authority_commit.commit,
            fact,
        )?;
        None
    } else {
        Box::pin(
            crate::producer_signer_keys::validate_prepared_local_account_device_in_connection(
                conn,
                &request.authority_commit,
            ),
        )
        .await?
    };

    if let Some(guard) = request.self_producer_guard.as_ref() {
        Box::pin(
            crate::authority_commit::check_self_producer_guard_in_connection(
                conn,
                event,
                guard,
                request.authority_commit.commit.committed_at,
            ),
        )
        .await?;
    }

    if let Some(producer) = request.forwarded_agent_producer.as_ref() {
        let verified = arkret_identity::agent_authority_evidence::verify_forwarded_agent_producer(
            event,
            producer.evidence(),
            &producer.account().station_id,
            request.authority_commit.commit.committed_at,
        )
        .map_err(|error| {
            PersistenceError::Conflict(format!(
                "{}: {error}",
                error
                    .error_code()
                    .unwrap_or(arkret_wire::ErrorCode::SignatureInvalid)
            ))
        })?;
        if let Some(
            arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::AgentRuntime(
                fact,
            ),
        ) = request.authority_commit.producer_signer_fact.as_ref()
        {
            let authority = &verified.evidence().agent_authority_state_evidence.state;
            let key = verified
                .key()
                .ed25519_bytes()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if fact.authorization_event_ref != authority.key_authorization_event.event_id
                || fact.verification_method
                    != authority.authorization.public_key.verification_method
                || fact.public_key_base64url != arkret_canonical::base64url_encode(key)
                || fact.actor_id.as_account_id() != Some(verified.account())
            {
                return Err(PersistenceError::Conflict(
                    "Agent recovery differs from its verified original signer".into(),
                )
                .into());
            }
        }
    }

    let mut sessionless_business = None;
    let mut prepared_service = None;
    let mut service_approvals = Vec::new();
    if let Some(guard) = request.applet_producer_guard.as_ref() {
        if request.self_producer_guard.is_some() || request.forwarded_producer_evidence.is_some() {
            return Err(PersistenceError::SchemaViolation(
                "Applet Service and Human producer guards are exclusive".to_owned(),
            )
            .into());
        }
        let (fact, approvals) =
            crate::managed_message_actor::require_applet_producer_in_connection(
                conn,
                event,
                guard,
                &request.authority_commit.commit,
                event_approvals,
            )
            .await?;
        service_approvals = approvals;
        if request.authority_commit.producer_signer_fact.as_ref() != Some(&fact.clone()) {
            return Err(PersistenceError::Conflict(
                "Service signer source changed before acceptance".into(),
            )
            .into());
        }
        crate::producer_signer_keys::validate_producer_fact_binding(
            event,
            &request.authority_commit.commit,
            request.authority_commit.producer_signer_fact.as_ref(),
        )?;
        if let Some(cursor) = &guard.replay {
            crate::applets::checkpoint(
                conn,
                cursor,
                &coland_storage::AppletReplayDecision::Accepted,
                false,
            )
            .await?;
        }
        prepared_service = Some(fact);
    } else if let Some(source) = managed_device_source(&request) {
        if event.ghost_gateway().is_some()
            || matches!(
                event.kind,
                arkret_wire::EventKind::MessageCreate
                    | arkret_wire::EventKind::MessageRedact
                    | arkret_wire::EventKind::StrandCreate
                    | arkret_wire::EventKind::MlsGenesis
                    | arkret_wire::EventKind::MlsCommit
            )
        {
            service_approvals = crate::boxed_future(|| {
                crate::applet_device_admission::require_business_source(
                    conn,
                    event,
                    source,
                    &request.authority_commit.commit,
                    event_approvals,
                )
            })
            .await?;
            sessionless_business = Some(
                crate::managed_forward_admission::VerifiedSessionlessBusiness::for_source(
                    source, event,
                )?,
            );
        } else {
            crate::applet_device_admission::require_installation_source(
                conn,
                event,
                source,
                request.authority_commit.commit.committed_at,
            )
            .await?;
        }
    } else if event.applet_id.is_some()
        && !(crate::realm_actor_governance::targets_applet(event)
            && (request.self_producer_guard.is_some()
                || request.forwarded_producer_evidence.is_some()))
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: Applet Event requires its exact accepted producer guard"
                .to_owned(),
        )
        .into());
    }

    if let Some(gate) = request.widget_token_gate.as_ref() {
        if request.self_producer_guard.is_none()
            && request.applet_producer_guard.is_none()
            && request.forwarded_producer_evidence.is_none()
            && request.forwarded_agent_producer.is_none()
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: widget token cannot replace the original producer guard".into(),
            )
            .into());
        }
        crate::applet_widget_tokens::check_event(
            conn,
            event,
            gate,
            request.authority_commit.commit.committed_at,
        )
        .await?;
    }

    let write = Box::pin(commit_prepared_event(
        conn,
        request,
        realm_organization_proof,
        event_approvals,
        outcome,
        prepared_human,
        prepared_service,
        service_approvals,
        mls_checks,
    ));
    match sessionless_business {
        Some(business) => business.scope(write).await,
        None => write.await,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Commit preparation retains distinct typed optional proofs within the same transaction."
)]
fn commit_prepared_event<'a>(
    conn: &'a mut AsyncPgConnection,
    request: EventCommitRequest,
    realm_organization_proof: Option<&'a coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,
    outcome: &'a mut EventCommitOutcome,
    prepared_human: Option<
        arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    >,
    prepared_service: Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    service_approvals: Vec<crate::approval_admission::QualifiedApproval>,

    mls_checks: &'a mut MlsCommitChecks,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    Box::pin(commit_prepared_event_inner(
        conn,
        Box::new(request),
        realm_organization_proof,
        event_approvals,
        outcome,
        prepared_human,
        prepared_service,
        service_approvals,
        mls_checks,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Atomic Event commit retains distinct typed optional proofs and mutable outcome."
)]
async fn commit_prepared_event_inner(
    conn: &mut AsyncPgConnection,
    mut request: Box<EventCommitRequest>,
    realm_organization_proof: Option<&coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,
    outcome: &mut EventCommitOutcome,
    prepared_human: Option<
        arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    >,
    prepared_service: Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    service_approvals: Vec<crate::approval_admission::QualifiedApproval>,

    mls_checks: &mut MlsCommitChecks,
) -> Result<(), PgTransactionError> {
    // Keep the request and its publication custody alive through both phases.
    // Each phase uses the caller's unchanged transaction and held native cuts.
    let sources = Box::new(PreparedEventSources {
        realm_organization_proof,
        event_approvals,
        prepared_human,
        prepared_service,
        service_approvals,
    });
    let authority_write =
        crate::boxed_future(|| commit_prepared_event_authority(conn, &request, outcome, &sources))
            .await?;
    crate::boxed_future(|| {
        commit_prepared_event_effects(
            conn,
            &mut request,
            outcome,
            &sources,
            authority_write,
            mls_checks,
        )
    })
    .await
}

mod membership;
pub(crate) use membership::commit_parent_membership_current_states;
use membership::prepare_parent_membership_transaction;
mod relations;

pub(crate) async fn redact_relation(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    target: &str,
) -> PersistenceResult<()> {
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let missing = || PersistenceError::NotFound("relation creation unavailable".into());
    let source = arkret_wire::EventId::new(target.replacen("ak:relation:", "ak:event:", 1))
        .map_err(|_| missing())?;
    if arkret_wire::RelationId::from_event_id(&source).as_str() != target {
        return Err(missing());
    }
    let row=sql_query("SELECT CASE WHEN e.kind='ak.relation.create' THEN e.envelope#>'{payload,primary_conflict_domain}'
         ELSE e.envelope#>'{payload,new_primary_conflict_domain}' END AS payload
         FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
         WHERE e.realm_id=$1 AND e.id=$2 AND e.state='committed' AND e.kind IN ('ak.relation.create','ak.relation.replace')
         AND c.stream_ref=$3 AND c.stream_position<$4")
         .bind::<Text,_>(realm.as_str()).bind::<diesel::sql_types::Binary,_>(crate::ids::parse_event_id(source.as_str()).ok_or_else(missing)?.to_vec())
         .bind::<Jsonb,_>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
         .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(PersistenceError::database)?)
         .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(missing)?;
    let key = arkret_canonical::canonical_json_string(&row.payload)
        .map_err(PersistenceError::database)?;
    let old = lock_relation_domain(conn, &realm, &key)
        .await?
        .ok_or_else(missing)?;
    if old.relation_id != target || old.state != "active" {
        return Ok(());
    }
    let mut value: arkret_wire::relation::Relation =
        serde_json::from_value(old.value).map_err(PersistenceError::database)?;
    if value.id.as_ref().map(|id| id.as_str()) != Some(target) {
        return Err(missing());
    }
    value.state = Some(arkret_wire::RelationState::Tombstoned);
    value.state_changed_at = Some(commit.committed_at);
    value.updated_at = Some(commit.committed_at);
    value.updated_by = Some(event.actor_id.clone());
    store_relation_current(
        conn,
        &realm,
        &key,
        &row.payload,
        &value,
        commit,
        commit.committed_at,
    )
    .await
}

pub(crate) use relations::commit_relation_current_state_in_connection;
use relations::{
    lock_relation_domain, relation_current_value_for_create, relation_revision_matches,
    store_relation_current,
};
mod applets;
pub(crate) use applets::commit_applet_record;
use applets::ensure_applet_admission_in_transaction;
mod contacts;

pub(crate) use contacts::commit_contact_projection;
mod account_data;

pub(crate) use account_data::admit_actor_private_account_data_in_connection;

mod cascade;

use cascade::stage_agent_membership_cascade;
mod admission;
use admission::commit_prepared_event_authority;
mod effects;
use effects::commit_prepared_event_effects;

mod schema;
pub(crate) use schema::commit_schema_definition_in_connection;

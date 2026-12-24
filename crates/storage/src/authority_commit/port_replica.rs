use super::*;

#[async_trait]
pub trait ReplicaPort: Send + Sync {
    /// An absent predecessor requires an authenticated exact read before scan installation.
    async fn has_redaction_predecessor(
        &self,
        _realm: &arkret_wire::RealmId,
        _target: &str,
    ) -> PersistenceResult<bool> {
        Ok(false)
    }

    async fn install_genesis_authority(
        &self,
        authority: &CurrentRealmAuthority,
    ) -> PersistenceResult<()>;

    /// Record a verified remote current authority of a Realm this Station
    /// does not govern, so it can forward to and verify under it. A lower
    /// generation never replaces a higher one, a same-generation different
    /// authority is refused, and a Realm this Station governs is never
    /// rewritten.
    async fn record_remote_authority(
        &self,
        authority: &CurrentRealmAuthority,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()>;

    /// Whether the frozen Realm fanout intent of `event` to `peer` is still
    /// owed at the current accepted cut: one frozen basis must still hold as
    /// a whole (`federation.md` §4.1.1).
    async fn realm_fanout_still_owed(
        &self,
        event: &arkret_wire::Event,
        local_service_id: &arkret_wire::DidCoreId,
        peer: &arkret_wire::DidCoreId,
        witnesses: &[crate::RealmFanoutAuthorityWitness],
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool>;

    /// Apply an authenticated scan page or authorized forward prefix atomically.
    /// A forwarded terminal receipt (if requested) belongs to its final Full.
    async fn install_scan_page(
        &self,
        page: &[ScannedReplica],
        retain_forward: bool,
    ) -> PersistenceResult<Vec<CommittedReplicaOutcome>>;

    async fn install_committed_replica(
        &self,
        replica: &CommittedReplica,
    ) -> PersistenceResult<CommittedReplicaOutcome>;

    /// Retain the first peer item outcome in the replica's accepting transaction.
    /// Current recipient authorization is checked again before any receipt read.
    async fn install_committed_peer_replica(
        &self,
        replica: &CommittedReplica,
        receipt: Option<&crate::IdempotencyRecord>,
    ) -> PersistenceResult<(CommittedReplicaOutcome, bool)>;

    async fn is_stream_quarantined(&self, _stream: &StreamRef) -> PersistenceResult<bool>;

    async fn equivocating_commit_at_coordinate(
        &self,
        _stream: &StreamRef,
        _governance_generation: u64,
        _stream_position: u64,
        _candidate_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>>;

    async fn record_stream_equivocation_quarantine(
        &self,
        _first: &arkret_wire::StreamCommit,
        _conflicting: &arkret_wire::StreamCommit,
    ) -> PersistenceResult<()>;

    /// Queue, in one transaction, the re-verified Welcomes of a Commit this
    /// Station already holds as the exact replica (a replay after scan
    /// stored it). The held Commit and Event must equal the item.
    async fn queue_replicated_welcomes(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        genesis_event_ref: Option<&EventId>,
        welcomes: &[VerifiedMlsWelcome],
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<CommittedReplicaOutcome>;

    /// Store one verified withheld StreamCommit as a continuity-only chain node
    /// that directly follows the anchored held head.
    async fn install_committed_chain_node(
        &self,
        node: &CommittedChainNode,
    ) -> PersistenceResult<CommittedReplicaOutcome>;

    /// The replica anchor of `realm_id`'s Realm stream on this member Station.
    async fn replica_stream_anchor(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<ReplicaStreamAnchor>>;

    async fn replica_anchor_for_stream(
        &self,
        stream: &StreamRef,
    ) -> PersistenceResult<Option<ReplicaStreamAnchor>>;

    /// Check held coordinates and whether an own leave still requires replica installation.
    async fn can_confirm_own_membership_submission(
        &self,
        _commit: &arkret_wire::StreamCommit,
        _actor: &arkret_wire::ActorId,
        _is_leave: bool,
    ) -> PersistenceResult<bool>;

    /// Private write-recovery eligibility for an original accepted Human own
    /// leave. This grants no ordinary scan/get/historical-key read permission.
    /// Caller already verifies the original Gov/producer/Fact and held prefix;

    /// this read checks the same stored bound intent, effective terminal cut
    /// and the hosted member's original opening anchor in one read cut.
    async fn accepted_own_leave_bound_result(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        account: &arkret_wire::AccountId,
        local_service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool>;

    async fn replica_authorization_head(
        &self,
        stream: &StreamRef,
    ) -> PersistenceResult<Option<CommitStreamHead>>;

    /// Current hosted opening joins eligible to request an independently
    /// verified bootstrap refresh. The original durable prefix stays intact.
    async fn replica_bootstrap_readers(
        &self,
        stream: &StreamRef,
        local_service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<(arkret_wire::AccountId, arkret_wire::StreamCommit)>>;

    async fn pending_replica_streams(&self) -> PersistenceResult<Vec<StreamRef>>;

    /// Every Realm whose replica stream is still pending anchor.
    async fn pending_replica_stream_anchors(&self) -> PersistenceResult<Vec<arkret_wire::RealmId>>;

    /// Atomically install a verified bootstrap snapshot as replica current.
    /// Refreshing via another current hosted join retains the original prefix.
    async fn install_replica_anchor(&self, install: &ReplicaAnchorInstall)
    -> PersistenceResult<()>;

    async fn install_replica_bootstrap(
        &self,
        install: &ReplicaBootstrapInstall,
    ) -> PersistenceResult<()>;

    /// The Commit this Station holds at the head of `stream_ref`, whether a
    /// full replica or a chain node.
    async fn held_stream_head_commit(
        &self,
        stream_ref: &StreamRef,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>>;

    async fn current_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<CurrentRealmAuthority>>;

    /// The held stream's current hosted-member basis, read in one durable cut.
    /// None means this Station has no replica anchor for this stream; a
    /// retained anchor alone never restores live authority after departure.
    async fn replica_stream_has_hosted_member(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<bool>>;

    /// Refuse fresh forwarding through a held Realm's verified lifecycle cut.
    /// Exact accepted replay is resolved before this gate. Missing replicas
    /// still use the ordinary governing admission and join/bootstrap contract.
    async fn require_held_replica_write_lifecycle(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<()>;
}

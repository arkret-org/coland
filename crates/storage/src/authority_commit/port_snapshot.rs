use super::*;

#[async_trait]
pub trait SnapshotPort: Send + Sync {
    /// Restore the default pointer from its accepted Commit or verified
    /// replica cut, without reading unrelated current families.
    async fn realm_default_strand_current(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>>;

    /// Governance generation and current heads for every independent Realm and
    /// Sidecar stream at one durable cut, sorted by `stream_ref`.
    async fn realm_stream_heads(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<crate::RealmStreamCut>>;

    async fn realm_state_snapshot_material(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<RealmStateSnapshotMaterial>>;

    /// Return snapshot material only when this exact Account's complete
    /// disclosure can be proved at one durable cut. Unsupported Realm shapes
    /// remain unavailable to the public snapshot endpoint.
    async fn realm_state_snapshot_material_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<RealmStateSnapshotMaterial>>;

    /// Check an already validated Account cursor's selected minimum heads
    /// against current disclosure and held identities in one read-only cut.
    /// False is unavailable evidence, not proof of recoverable lag. Changed
    /// disclosure and retained-floor recovery remain the ordinary read's job.
    async fn account_continuation_heads_covered(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _account: &arkret_wire::AccountId,
        _minimum_heads: &[CommitStreamHead],
    ) -> PersistenceResult<bool>;

    /// Read only the exact binding, Realm MLS group, two participant rows
    /// and at most one additional joined member from a verified held cut.
    /// The Account's existing readable interval must be proved at that cut.
    async fn direct_conversation_replica_cut(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _account: &arkret_wire::AccountId,
        _pair_key: &arkret_wire::Hash,
        _participants: &[arkret_wire::ActorId; 2],
    ) -> PersistenceResult<Option<DirectConversationReplicaCut>>;

    /// Canonical object list DTOs derived from durable current at one caller
    /// membership/scope cut. This is an internal read API, not new wire state.
    async fn object_projection_lists_for_actor(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _actor: &arkret_wire::ActorId,
        _include_terminal: bool,
    ) -> PersistenceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
        )>,
    >;

    /// Original SDK projection lists and their exact accepted-current
    /// structural dependencies, read together at one held database cut.
    /// Missing provenance fails closed; this is not an independent wire DTO.
    async fn object_projection_delivery_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> PersistenceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
            arkret_models_collaboration::sync_frames::current_states::AccountStateView,
        )>,
    >;

    /// A complete caller-visible export and its original accepted sources at
    /// one durable cut. Stored operation handles are metadata, not authority.
    /// The effective scope of a non-terminal Strand `actor` currently reads
    /// from durable current rows (governed here or held as a verified
    /// replica); `None` for every hidden, missing or terminal target.
    async fn visible_strand_scope_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        strand_id: &arkret_wire::StrandId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::ScopeRef>>;

    /// The bootstrap snapshot material a member Station anchors on
    /// (`federation.md` §4.1.1): `account`'s complete disclosure with the
    /// Realm stream floor at its join `membership_commit_id`, except an exact
    /// registered founding unit retains position zero, or `None`
    /// unless that Commit is still its current joined membership.
    async fn member_station_bootstrap_material(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<RealmStateSnapshotMaterial>>;

    /// Prove the bootstrap floor of this exact current opening join from held
    /// registered atomic-unit originals. Missing store support is unavailable,
    /// never permission to accept a smaller floor.
    async fn member_station_bootstrap_floor(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<u64>>;

    /// Issue one complete signed Snapshot to `account` from a single durable
    /// cut: the governing tenure of `issuer` is locked and checked, the
    /// complete Account disclosure is proved, `sign` signs exactly that
    /// material, the canonical signed body is held to the 8 MiB inline limit,
    /// and the original object plus its Account issuance are persisted before
    /// the cut commits. Any failure leaves no issued object.
    async fn issue_realm_state_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    /// Issue one independent history original at the source's accepted cut.
    async fn issue_stream_history_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        stream: &arkret_wire::StreamRef,
        expected_membership: Option<&arkret_wire::StreamCommitId>,
        sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    async fn issued_snapshot_stream(
        &self,
        _actor: &arkret_wire::ActorId,
        _snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> PersistenceResult<Option<arkret_wire::StreamRef>>;

    async fn is_private_snapshot_stream(
        &self,
        _stream: &arkret_wire::StreamRef,
    ) -> PersistenceResult<bool>;

    /// Issue the complete material visible in one accepted native Device
    /// scope, proving its current read ceiling before signing or storing it.
    async fn issue_realm_state_snapshot_for_applet_device(
        &self,
        endpoint: &crate::AppletManagedDeviceScopeGuard,
        issuer: &arkret_wire::DidCoreId,
        credential_expires_at: arkret_canonical::Timestamp,
        sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    /// Archive an original governing Snapshot whose authority and signature
    /// the receiving layer verified. The store independently proves its exact
    /// Account disclosure against the member Station's durable replica cut.
    /// Return the actual archived original, including same-cut reuse, so the
    /// receiving layer can verify and emit only a retained exact reference.
    async fn install_verified_account_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &RealmStateSnapshotMaterial,
    ) -> PersistenceResult<RealmStateSnapshot>;

    /// Archive a member-bootstrap Snapshot and its independently verified
    /// founding original in the same transaction, without replaying Genesis.
    async fn install_verified_account_bootstrap_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &RealmStateSnapshotMaterial,
        genesis_original: &(
            arkret_wire::CommittedEventFullView,
            Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
        ),
    ) -> PersistenceResult<RealmStateSnapshot>;

    /// Read the original signed Snapshot previously issued to this exact
    /// Account and recheck, at one read cut, that every disclosed row, head,
    /// and floor is still disclosable to it. `None` means the exact object
    /// was never issued to this Account for this Realm.
    async fn issued_realm_state_snapshot_for_actor(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _actor: &arkret_wire::ActorId,
        _snapshot_id: &arkret_wire::RealmSnapshotId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    /// Load an account-bound foreign history candidate solely for a live G/H
    /// disclosure check. Its presence does not authorize delivery.
    async fn retained_project_history_candidate(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    async fn issued_realm_state_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;

    /// Freeze one Account window over the Realm stream at a single durable
    /// cut that share-locks the governing tenure of `issuer` and re-proves the
    /// Account's complete disclosure. A limited window carries a
    /// `window_start_basis` only when an exact snapshot issued to the Account
    /// matches its anchor and can be reserved for the window's consumable
    /// period; otherwise the stream is `preview_only`. The frozen head is
    /// issued to the Account in the same cut, signed by `sign`, so the next
    /// live delta after it names that exact snapshot as its basis. `None`
    /// means the Realm has no governed material.
    async fn freeze_account_realm_window(
        &self,
        request: &AccountRealmWindowRequest,
        sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<AccountRealmWindow>>;

    /// Re-read a frozen window's reserved basis. `None` means the guarantee
    /// is lost (never reserved, expired, reclaimed, or no longer disclosable)
    /// and any re-emission of that stream window must be `preview_only`.
    async fn account_window_basis(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        window_cursor: &str,
        stream_ref: &StreamRef,
        issuer: &arkret_wire::DidCoreId,
        now_ms: i64,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis>,
    >;

    /// Latest handoff-installed snapshot. Account-issued `/head` objects are
    /// caller-scoped disclosures and never serve as this Realm-wide anchor.
    async fn latest_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<RealmStateSnapshot>>;
}

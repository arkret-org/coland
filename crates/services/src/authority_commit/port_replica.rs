use super::*;

impl AuthorityCommitApplication {
    pub async fn install_genesis_authority(
        &self,
        authority: &CurrentRealmAuthority,
    ) -> ServiceResult<()> {
        self.store().install_genesis_authority(authority).await?;
        Ok(())
    }

    pub async fn current_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<CurrentRealmAuthority>> {
        Ok(self.store().current_authority(realm_id).await?)
    }

    /// Record a verified remote current authority of a Realm this Station
    /// does not govern.
    pub async fn record_remote_authority(
        &self,
        authority: &CurrentRealmAuthority,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .record_remote_authority(authority, local_service_id)
            .await?)
    }

    /// Whether a frozen Realm fanout intent is still owed at the current cut.
    pub async fn realm_fanout_still_owed(
        &self,
        event: &Event,
        local_service_id: &arkret_wire::DidCoreId,
        peer: &arkret_wire::DidCoreId,
        witnesses: &[coland_storage::RealmFanoutAuthorityWitness],
        at: Timestamp,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .realm_fanout_still_owed(event, local_service_id, peer, witnesses, at)
            .await?)
    }

    pub async fn has_redaction_predecessor(
        &self,
        realm: &arkret_wire::RealmId,
        target: &str,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .has_redaction_predecessor(realm, target)
            .await?)
    }

    pub async fn install_scan_page(
        &self,
        page: &[coland_storage::ScannedReplica],
        retain_forward: bool,
    ) -> ServiceResult<Vec<coland_storage::CommittedReplicaOutcome>> {
        Ok(self.store().install_scan_page(page, retain_forward).await?)
    }

    /// Store one verified committed replica (`federation.md` §4.1.1).
    pub async fn install_committed_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self.store().install_committed_replica(replica).await?)
    }

    pub async fn install_committed_peer_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
        receipt: Option<&coland_storage::IdempotencyRecord>,
    ) -> ServiceResult<(coland_storage::CommittedReplicaOutcome, bool)> {
        Ok(self
            .store()
            .install_committed_peer_replica(replica, receipt)
            .await?)
    }

    pub async fn is_stream_quarantined(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<bool> {
        Ok(self.store().is_stream_quarantined(stream).await?)
    }

    pub async fn equivocating_commit_at_coordinate(
        &self,
        stream: &arkret_wire::StreamRef,
        governance_generation: u64,
        stream_position: u64,
        candidate_commit_id: &arkret_wire::StreamCommitId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .equivocating_commit_at_coordinate(
                stream,
                governance_generation,
                stream_position,
                candidate_commit_id,
            )
            .await?)
    }

    pub async fn record_stream_equivocation_quarantine(
        &self,
        first: &arkret_wire::StreamCommit,
        conflicting: &arkret_wire::StreamCommit,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .record_stream_equivocation_quarantine(first, conflicting)
            .await?)
    }

    /// Queue the re-verified Welcomes of an exactly held replica Commit.
    pub async fn queue_replicated_welcomes(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        genesis_event_ref: Option<&arkret_wire::EventId>,
        welcomes: &[coland_storage::VerifiedMlsWelcome],
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self
            .store()
            .queue_replicated_welcomes(event, commit, genesis_event_ref, welcomes, at)
            .await?)
    }

    /// Store one verified withheld Commit as a continuity-only chain node.
    pub async fn install_committed_chain_node(
        &self,
        node: &coland_storage::CommittedChainNode,
    ) -> ServiceResult<coland_storage::CommittedReplicaOutcome> {
        Ok(self.store().install_committed_chain_node(node).await?)
    }

    pub async fn replica_stream_anchor(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        Ok(self.store().replica_stream_anchor(realm_id).await?)
    }

    pub async fn replica_stream_has_hosted_member(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .replica_stream_has_hosted_member(stream, local_service_id)
            .await?)
    }

    pub async fn require_held_replica_write_lifecycle(
        &self,
        event: &arkret_wire::Event,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .require_held_replica_write_lifecycle(event)
            .await?)
    }

    pub async fn replica_anchor_for_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        Ok(self.store().replica_anchor_for_stream(stream).await?)
    }

    pub async fn can_confirm_own_membership_submission(
        &self,
        commit: &arkret_wire::StreamCommit,
        actor: &arkret_wire::ActorId,
        is_leave: bool,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .can_confirm_own_membership_submission(commit, actor, is_leave)
            .await?)
    }

    pub async fn accepted_own_leave_bound_result(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        account: &arkret_wire::AccountId,
        local_service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_own_leave_bound_result(event, commit, account, local_service)
            .await?)
    }

    pub async fn replica_authorization_head(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<Option<arkret_wire::CommitStreamHead>> {
        Ok(self.store().replica_authorization_head(stream).await?)
    }

    pub async fn replica_bootstrap_readers(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<(arkret_wire::AccountId, arkret_wire::StreamCommit)>> {
        Ok(self
            .store()
            .replica_bootstrap_readers(stream, local_service)
            .await?)
    }

    pub async fn pending_replica_streams(&self) -> ServiceResult<Vec<arkret_wire::StreamRef>> {
        Ok(self.store().pending_replica_streams().await?)
    }

    pub async fn pending_replica_stream_anchors(&self) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().pending_replica_stream_anchors().await?)
    }

    /// Install a verified bootstrap snapshot as a pending replica stream's
    /// typed current (`federation.md` §4.1.1).
    pub async fn install_replica_anchor(
        &self,
        install: &coland_storage::ReplicaAnchorInstall,
    ) -> ServiceResult<()> {
        Ok(self.store().install_replica_anchor(install).await?)
    }

    pub async fn install_replica_bootstrap(
        &self,
        install: &coland_storage::ReplicaBootstrapInstall,
    ) -> ServiceResult<()> {
        Ok(self.store().install_replica_bootstrap(install).await?)
    }

    pub async fn held_stream_head_commit(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self.store().held_stream_head_commit(stream_ref).await?)
    }
}

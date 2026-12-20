use super::*;

impl AuthorityCommitApplication {
    pub async fn member_station_bootstrap_material(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self
            .store()
            .member_station_bootstrap_material(realm_id, account, membership_commit_id)
            .await?)
    }

    pub async fn member_station_bootstrap_floor(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<u64>> {
        Ok(self
            .store()
            .member_station_bootstrap_floor(realm_id, account, membership_commit_id)
            .await?)
    }

    pub async fn realm_stream_heads(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::RealmStreamCut>> {
        Ok(self.store().realm_stream_heads(realm_id).await?)
    }

    pub async fn realm_state_snapshot_material(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self.store().realm_state_snapshot_material(realm_id).await?)
    }

    pub async fn realm_state_snapshot_material_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        Ok(self
            .store()
            .realm_state_snapshot_material_for_account(realm_id, account)
            .await?)
    }

    pub async fn account_continuation_heads_covered(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        minimum_heads: &[arkret_wire::CommitStreamHead],
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .account_continuation_heads_covered(realm_id, account, minimum_heads)
            .await?)
    }

    pub async fn direct_conversation_replica_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        pair_key: &arkret_wire::Hash,
        participants: &[arkret_wire::ActorId; 2],
    ) -> ServiceResult<Option<coland_storage::DirectConversationReplicaCut>> {
        Ok(self
            .store()
            .direct_conversation_replica_cut(realm_id, account, pair_key, participants)
            .await?)
    }

    pub async fn object_projection_lists_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
        )>,
    > {
        Ok(self
            .store()
            .object_projection_lists_for_actor(realm_id, actor, include_terminal)
            .await?)
    }

    pub async fn object_projection_delivery_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
            arkret_models_collaboration::sync_frames::current_states::AccountStateView,
        )>,
    > {
        Ok(self
            .store()
            .object_projection_delivery_for_actor(realm_id, actor, include_terminal)
            .await?)
    }

    /// The effective scope of a Strand `actor` currently reads from durable
    /// current, governed here or held as a verified replica.
    pub async fn visible_strand_scope_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        strand_id: &arkret_wire::StrandId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::ScopeRef>> {
        Ok(self
            .store()
            .visible_strand_scope_for_actor(realm_id, strand_id, actor)
            .await?)
    }

    /// Materialize, tenure-check, sign, capacity-check and issue one complete
    /// Snapshot to `account` in a single durable cut held by the store. The
    /// signature is made with the Station's current service method only while
    /// that cut proves `issuer` holds the Realm's governing term.
    pub async fn issued_snapshot_stream(
        &self,
        actor: &arkret_wire::ActorId,
        id: &arkret_wire::RealmSnapshotId,
    ) -> ServiceResult<Option<arkret_wire::StreamRef>> {
        Ok(self.store().issued_snapshot_stream(actor, id).await?)
    }

    pub async fn issue_realm_state_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .issue_realm_state_snapshot_for_account(realm_id, account, issuer, &sign)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn issue_stream_history_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        stream: &StreamRef,
        expected_membership: Option<&arkret_wire::StreamCommitId>,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
        };
        Ok(self
            .store()
            .issue_stream_history_snapshot_for_account(
                realm_id,
                account,
                issuer,
                stream,
                expected_membership,
                &sign,
            )
            .await?)
    }

    /// Sign only the complete exact-scope material proved for this Device by
    /// the owning store's current PCR/business transaction.
    pub async fn issue_realm_state_snapshot_for_applet_device(
        &self,
        endpoint: &coland_storage::AppletManagedDeviceScopeGuard,
        issuer: &DidCoreId,
        credential_expires_at: Timestamp,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .issue_realm_state_snapshot_for_applet_device(
                endpoint,
                issuer,
                credential_expires_at,
                &sign,
            )
            .await?)
    }

    /// Archive the original governing object after peer authority and
    /// cryptographic verification, without granting local signing authority.
    /// Return the retained original selected by the store's same-cut policy.
    pub async fn install_verified_account_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
    ) -> ServiceResult<RealmStateSnapshot> {
        coland_storage::enforce_inline_realm_state_snapshot_capacity(snapshot)?;
        Ok(self
            .store()
            .install_verified_account_snapshot(account, issuer, snapshot, minimum)
            .await?)
    }

    pub async fn install_verified_account_bootstrap_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
        snapshot: &RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
        genesis_original: &(
            arkret_wire::CommittedEventFullView,
            Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
        ),
    ) -> ServiceResult<RealmStateSnapshot> {
        coland_storage::enforce_inline_realm_state_snapshot_capacity(snapshot)?;
        Ok(self
            .store()
            .install_verified_account_bootstrap_snapshot(
                account,
                issuer,
                snapshot,
                minimum,
                genesis_original,
            )
            .await?)
    }

    /// Return the exact original object issued to `account`, after the store
    /// re-proves its disclosure at the read cut. A current head is never a
    /// substitute for a missing or no-longer-disclosable reference.
    pub async fn issued_realm_state_snapshot_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self
            .store()
            .issued_realm_state_snapshot_for_actor(realm_id, actor, snapshot_id, issuer)
            .await?)
    }

    pub async fn retained_project_history_candidate(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> ServiceResult<Option<arkret_wire::RealmStateSnapshot>> {
        Ok(self
            .store()
            .retained_project_history_candidate(realm_id, account, snapshot_id)
            .await?)
    }

    pub async fn issued_realm_state_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self
            .store()
            .issued_realm_state_snapshot(realm_id, account, snapshot_id, issuer)
            .await?)
    }

    /// Freeze one Account Realm-stream window at a single proved cut; see
    /// [`coland_storage::SnapshotPort::freeze_account_realm_window`].
    /// The frozen head is issued to the Account with the Station's current
    /// service method, exactly like `/head`.
    pub async fn freeze_account_realm_window(
        &self,
        request: &coland_storage::AccountRealmWindowRequest,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<coland_storage::AccountRealmWindow>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .freeze_account_realm_window(request, &sign)
            .await?)
    }

    pub async fn is_private_snapshot_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> ServiceResult<bool> {
        Ok(self.store().is_private_snapshot_stream(stream).await?)
    }

    /// The reserved basis of a frozen window, or `None` once the by-ref
    /// guarantee is lost and the stream must be re-emitted as preview only.
    pub async fn account_window_basis(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        window_cursor: &str,
        stream_ref: &arkret_wire::StreamRef,
        issuer: &DidCoreId,
        now_ms: i64,
    ) -> ServiceResult<
        Option<arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis>,
    > {
        Ok(self
            .store()
            .account_window_basis(realm_id, account, window_cursor, stream_ref, issuer, now_ms)
            .await?)
    }

    /// Keyset page over one independent commit stream.
    ///
    /// Paging uses a `stream_position` keyset inside one [`StreamRef`].
    /// The direction selects either the forward or backward side of a position;

    pub async fn latest_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<RealmStateSnapshot>> {
        Ok(self.store().latest_snapshot(realm_id).await?)
    }
}

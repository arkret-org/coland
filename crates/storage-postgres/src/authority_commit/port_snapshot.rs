use super::*;

#[async_trait]
impl SnapshotPort for PgAuthorityCommitStore {
    async fn realm_default_strand_current(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
        crate::realm_default_strand_current_states::read_current(&self.pool, realm_id).await
    }

    async fn realm_stream_heads(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<coland_storage::RealmStreamCut>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            let Some(generation) =
                sql_query("SELECT generation FROM realm_authorities WHERE realm_id=$1")
                    .bind::<Text, _>(realm_id.as_str())
                    .get_result::<RealmGenerationRow>(&mut *conn)
                    .await
                    .optional()?
            else {
                return Ok(None);
            };
            let rows = sql_query(REALM_STREAM_HEADS_SQL)
                .bind::<Text, _>(realm_id.as_str())
                .load::<HeadRow>(&mut *conn)
                .await?;
            let mut stream_heads = rows
                .into_iter()
                .map(|row| {
                    Ok(arkret_wire::CommitStreamHead {
                        stream_ref: decode_json(row.stream_ref, "commit stream ref")?,
                        stream_position: to_u64(row.stream_position, "stream position")?,
                        commit_id: decode_text(row.commit_id, "StreamCommit id")?,
                    })
                })
                .collect::<PersistenceResult<Vec<_>>>()?;
            stream_heads.sort_by(|left, right| left.stream_ref.cmp(&right.stream_ref));
            Ok(Some(coland_storage::RealmStreamCut {
                governance_generation: to_u64(generation.generation, "governance generation")?,
                stream_heads,
            }))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn realm_state_snapshot_material(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            realm_state_snapshot_material_in_connection(conn, realm_id)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn realm_state_snapshot_material_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        crate::snapshot_disclosure_gate::account_snapshot_material(&self.pool, realm_id, account)
            .await
    }

    async fn account_continuation_heads_covered(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        minimum_heads: &[arkret_wire::CommitStreamHead],
    ) -> PersistenceResult<bool> {
        crate::snapshot_disclosure_gate::account_continuation_heads_covered(
            &self.pool,
            realm_id,
            account,
            minimum_heads,
        )
        .await
    }

    async fn direct_conversation_replica_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        pair_key: &arkret_wire::Hash,
        participants: &[arkret_wire::ActorId; 2],
    ) -> PersistenceResult<Option<coland_storage::DirectConversationReplicaCut>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            let caller = arkret_wire::ActorId::account(account.clone());
            if participants[0] == participants[1]
                || !participants.contains(&caller)
                || crate::account_stream_scan::snapshot_realm_floor_in_connection(
                    conn, realm_id, &caller,
                )
                .await?
                .is_none()
            {
                return Ok(None);
            }
            let Some(authority) = sql_query(
                "SELECT realm_id, generation, service_id, authority_ref, last_handoff_ref \
                 FROM realm_authorities WHERE realm_id=$1",
            )
            .bind::<Text, _>(realm_id.as_str())
            .get_result::<AuthorityRow>(&mut *conn)
            .await
            .optional()?
            .map(authority_from_row)
            .transpose()?
            else {
                return Ok(None);
            };
            let Some((head, entries)) = crate::replica_authorization::direct_current_evidence(
                conn,
                realm_id,
                pair_key,
                participants,
            )
            .await?
            else {
                return Ok(None);
            };
            Ok(Some(coland_storage::DirectConversationReplicaCut {
                authority,
                head,
                current_state_entries: entries,
            }))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn object_projection_lists_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        include_terminal: bool,
    ) -> PersistenceResult<
        Option<(
            arkret_models_collaboration::objects::query_projection::SpacePage,
            arkret_models_collaboration::objects::query_projection::StrandPage,
        )>,
    > {
        crate::object_projection_reads::lists_for_actor(
            &self.pool,
            realm_id,
            actor,
            include_terminal,
        )
        .await
    }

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
    > {
        crate::object_projection_reads::delivery_for_actor(
            &self.pool,
            realm_id,
            actor,
            include_terminal,
        )
        .await
    }

    async fn visible_strand_scope_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        strand_id: &arkret_wire::StrandId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::ScopeRef>> {
        crate::object_projection_reads::visible_strand_scope_for_actor(
            &self.pool, realm_id, strand_id, actor,
        )
        .await
    }

    async fn member_station_bootstrap_material(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
        crate::snapshot_disclosure_gate::member_station_bootstrap_material(
            &self.pool,
            realm_id,
            account,
            membership_commit_id,
        )
        .await
    }

    async fn member_station_bootstrap_floor(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        membership_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<u64>> {
        crate::snapshot_disclosure_gate::member_station_bootstrap_floor(
            &self.pool,
            realm_id,
            account,
            membership_commit_id,
        )
        .await
    }

    async fn issue_realm_state_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::snapshot_disclosure_gate::issue_account_snapshot(
            &self.pool, realm_id, account, issuer, sign,
        )
        .await
    }

    async fn issue_stream_history_snapshot_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        stream: &arkret_wire::StreamRef,
        expected_membership: Option<&arkret_wire::StreamCommitId>,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::issued_realm_snapshots::issue_stream_history_snapshot(
            &self.pool,
            realm_id,
            account,
            issuer,
            stream,
            expected_membership,
            sign,
        )
        .await
    }

    async fn issue_realm_state_snapshot_for_applet_device(
        &self,
        endpoint: &coland_storage::AppletManagedDeviceScopeGuard,
        issuer: &arkret_wire::DidCoreId,
        credential_expires_at: arkret_canonical::Timestamp,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::snapshot_disclosure_gate::issue_native_snapshot(
            &self.pool,
            endpoint,
            issuer,
            credential_expires_at,
            sign,
        )
        .await
    }

    async fn install_verified_account_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        snapshot: &arkret_wire::RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
    ) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
        crate::issued_realm_snapshots::install_verified_account_snapshot(
            &self.pool, account, issuer, snapshot, minimum, None,
        )
        .await
    }

    async fn install_verified_account_bootstrap_snapshot(
        &self,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
        snapshot: &arkret_wire::RealmStateSnapshot,
        minimum: &coland_storage::RealmStateSnapshotMaterial,
        genesis_original: &(
            arkret_wire::CommittedEventFullView,
            Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
        ),
    ) -> PersistenceResult<arkret_wire::RealmStateSnapshot> {
        crate::issued_realm_snapshots::install_verified_account_snapshot(
            &self.pool,
            account,
            issuer,
            snapshot,
            minimum,
            Some(genesis_original),
        )
        .await
    }

    async fn issued_realm_state_snapshot_for_actor(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::issued_realm_snapshots::PgIssuedRealmSnapshotArchive::new(self.pool.clone())
            .by_actor_ref(actor, realm_id, snapshot_id, issuer)
            .await
    }

    async fn retained_project_history_candidate(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::issued_realm_snapshots::retained_project_history_candidate(
            &self.pool,
            realm_id,
            account,
            snapshot_id,
        )
        .await
    }

    async fn issued_realm_state_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        crate::issued_realm_snapshots::PgIssuedRealmSnapshotArchive::new(self.pool.clone())
            .by_ref(account, realm_id, snapshot_id, issuer)
            .await
    }

    async fn issued_snapshot_stream(
        &self,
        actor: &arkret_wire::ActorId,
        snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> PersistenceResult<Option<arkret_wire::StreamRef>> {
        crate::issued_realm_snapshots::issued_snapshot_stream(&self.pool, actor, snapshot_id).await
    }

    async fn is_private_snapshot_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        Ok(
            crate::sidecar_authority_cut::private_id(&mut conn, &stream.scope_ref())
                .await?
                .is_some(),
        )
    }

    async fn freeze_account_realm_window(
        &self,
        request: &coland_storage::AccountRealmWindowRequest,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<coland_storage::AccountRealmWindow>> {
        crate::issued_realm_snapshots::freeze_account_realm_window(&self.pool, request, sign).await
    }

    async fn account_window_basis(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        window_cursor: &str,
        stream_ref: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
        now_ms: i64,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis>,
    > {
        crate::issued_realm_snapshots::account_window_basis(
            &self.pool,
            realm_id,
            account,
            window_cursor,
            stream_ref,
            issuer,
            now_ms,
        )
        .await
    }

    async fn latest_snapshot(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
        let mut conn = crate::pg_conn(&self.pool).await?;
        let row = sql_query(
            "SELECT snapshot_json FROM realm_state_snapshots snapshot WHERE realm_id = $1 \
             AND NOT EXISTS (SELECT 1 FROM realm_state_snapshot_issuances issued \
                             WHERE issued.snapshot_id = snapshot.snapshot_id) \
             ORDER BY governance_generation DESC, created_at DESC LIMIT 1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<SnapshotRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        match row {
            Some(row) => crate::issued_realm_snapshots::load_pages(&mut conn, row.snapshot_json)
                .await
                .map(Some),
            None => Ok(None),
        }
    }
}

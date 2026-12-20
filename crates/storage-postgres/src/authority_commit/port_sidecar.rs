use super::*;

#[async_trait]
impl SidecarPort for PgAuthorityCommitStore {
    async fn personal_keypackage_claim_allowed(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> PersistenceResult<Option<bool>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(crate::mls_keypackage_claim_admission::personal_claim(conn, request).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn sidecar_participant_authority_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        sidecar_id: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut>,
    > {
        crate::sidecar_authority_cut::read(&self.pool, realm_id, sidecar_id, controller).await
    }

    async fn sidecar_mls_authoring_is_current(
        &self,
        event: &arkret_wire::Event,
        actors: &std::collections::BTreeSet<arkret_wire::ActorId>,
        endpoints: &[(
            arkret_wire::AccountId,
            arkret_wire::EndpointId,
            arkret_wire::EventId,
        )],
    ) -> PersistenceResult<bool> {
        crate::sidecar_authority_cut::mls_authoring_is_current(&self.pool, event, actors, endpoints)
            .await
    }

    async fn commit_sidecar_control(
        &self,
        event: &arkret_wire::Event,
        position: &coland_storage::PrivatePosition,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::sidecar_current_states::control(conn, event, position).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn commit_sidecar_ensure(
        &self,
        request: &arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
        positions: &[coland_storage::PrivatePosition; 2],
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sidecar_operations::SidecarEnsureResponseBody>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::sidecar_current_states::ensure(conn, request, positions).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn sidecar_views_for_controller(
        &self,
        controller: &arkret_wire::AccountId,
        realm: Option<&arkret_wire::RealmId>,
        device: &arkret_wire::DeviceId,
        sign: coland_storage::SidecarAudienceSigner<'_>,
    ) -> PersistenceResult<Vec<arkret_models_collaboration::agent_operations::SidecarView>> {
        crate::sidecar_authority_cut::list_views(&self.pool, controller, realm, device, sign).await
    }

    async fn sidecar_access_cut(
        &self,
        realm: &arkret_wire::RealmId,
        sidecar: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
    ) -> PersistenceResult<
        Option<(
            arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
            Vec<arkret_wire::DidCoreId>,
            Option<arkret_wire::MlsGroupValue>,
            bool,
        )>,
    > {
        crate::sidecar_authority_cut::read_access(&self.pool, realm, sidecar, controller, device)
            .await
    }

    async fn guard_owner_sidecar_frame(
        &self,
        publication: &coland_storage::OwnerSidecarWindowPublication,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        crate::issued_realm_snapshots::owner::guard_frame(
            &self.pool,
            publication,
            reader,
            realm,
            issuer,
            entry,
        )
        .await
    }

    async fn owner_sidecar_visible_heads(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        minimum: &[arkret_wire::CommitStreamHead],
    ) -> PersistenceResult<Vec<arkret_wire::CommitStreamHead>> {
        crate::issued_realm_snapshots::owner::visible_heads(
            &self.pool, reader, realm, issuer, minimum,
        )
        .await
    }

    async fn owner_sidecar_audience(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>>
    {
        crate::issued_realm_snapshots::owner::audience(&self.pool, reader, stream, issuer).await
    }

    async fn owner_sidecar_history_material(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
        crate::issued_realm_snapshots::owner::current(&self.pool, reader, stream, issuer).await
    }

    async fn freeze_owner_sidecar_window(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        request: &coland_storage::AccountRealmWindowRequest,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<coland_storage::AccountRealmWindow>> {
        crate::issued_realm_snapshots::freeze_window(&self.pool, request, sign, Some(reader)).await
    }

    async fn sidecar_admissions(
        &self,
        account: &arkret_wire::AccountId,
        known: &std::collections::BTreeMap<String, u64>,
    ) -> PersistenceResult<
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::SidecarAdmission>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        crate::sidecar_access::admissions(&mut conn, account, known).await
    }

    async fn private_sidecar_stream_listing(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::PrivateSidecarStreamListing> {
        crate::issued_realm_snapshots::owner::stream_listing(&self.pool, reader, realm, issuer)
            .await
    }

    async fn private_sidecar_originals(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        events: &[arkret_wire::EventId],
        selectors: &[arkret_models_identity::SignerKeyQuerySelector],
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::PrivateSidecarOriginalDelivery> {
        crate::issued_realm_snapshots::owner::originals(
            &self.pool, reader, realm, events, selectors, issuer,
        )
        .await
    }

    async fn owner_sidecar_history_head(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
        sign: coland_storage::RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        crate::issued_realm_snapshots::owner::head(&self.pool, reader, realm, stream, issuer, sign)
            .await
    }

    async fn owner_sidecar_history_by_ref(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        id: &arkret_wire::RealmSnapshotId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        crate::issued_realm_snapshots::owner::by_ref(&self.pool, reader, realm, stream, id, issuer)
            .await
    }
}

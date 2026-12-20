use super::*;

#[async_trait]
pub trait SidecarPort: Send + Sync {
    async fn commit_sidecar_control(
        &self,
        event: &Event,
        position: &PrivatePosition,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody>;

    /// Persist both original private Events and the retry receipt together.
    /// None means another create already owns the same controller/project pair.
    async fn commit_sidecar_ensure(
        &self,
        request: &arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
        positions: &[PrivatePosition; 2],
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sidecar_operations::SidecarEnsureResponseBody>,
    >;

    /// A Human PCR permits MLS claims only for its owner's exact personal group.
    /// None denotes an ordinary Realm whose own membership policy applies.
    async fn personal_keypackage_claim_allowed(
        &self,
        _request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> PersistenceResult<Option<bool>>;

    /// Derive native Sidecar participants from one accepted durable cut.
    async fn sidecar_participant_authority_cut(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _sidecar_id: &arkret_wire::RealmId,
        _controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut>,
    >;

    /// H's exact-original native authoring decision for this private group.
    async fn sidecar_mls_authoring_is_current(
        &self,
        _event: &arkret_wire::Event,
        _actors: &std::collections::BTreeSet<arkret_wire::ActorId>,
        _endpoints: &[(
            arkret_wire::AccountId,
            arkret_wire::EndpointId,
            arkret_wire::EventId,
        )],
    ) -> PersistenceResult<bool>;

    /// Read the maximal-disclosure snapshot material from one consistent
    async fn sidecar_views_for_controller(
        &self,
        _controller: &arkret_wire::AccountId,
        _realm: Option<&arkret_wire::RealmId>,
        _device: &arkret_wire::DeviceId,
        _sign: SidecarAudienceSigner<'_>,
    ) -> PersistenceResult<Vec<arkret_models_collaboration::agent_operations::SidecarView>>;

    async fn sidecar_access_cut(
        &self,
        _realm: &arkret_wire::RealmId,
        _sidecar: &arkret_wire::RealmId,
        _controller: &arkret_wire::AccountId,
        _device: &arkret_wire::DeviceId,
    ) -> PersistenceResult<
        Option<(
            arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
            Vec<arkret_wire::DidCoreId>,
            Option<arkret_wire::MlsGroupValue>,
            bool,
        )>,
    >;

    async fn guard_owner_sidecar_frame(
        &self,
        _publication: &OwnerSidecarWindowPublication,
        _reader: &OwnerSidecarHistoryReader,
        _realm: &arkret_wire::RealmId,
        _issuer: &arkret_wire::DidCoreId,
        _entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ) -> PersistenceResult<Box<dyn AccountContentDeliveryGuard>>;

    /// Discover personal stream heads after qualifying the native reader and verifying any resumed
    /// prefix.
    async fn owner_sidecar_visible_heads(
        &self,
        reader: &OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        minimum: &[arkret_wire::CommitStreamHead],
    ) -> PersistenceResult<Vec<arkret_wire::CommitStreamHead>>;

    async fn owner_sidecar_audience(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _stream: &arkret_wire::StreamRef,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>>;

    async fn owner_sidecar_history_material(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _stream: &arkret_wire::StreamRef,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<RealmStateSnapshotMaterial>;

    async fn freeze_owner_sidecar_window(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _request: &AccountRealmWindowRequest,
        _sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<Option<AccountRealmWindow>>;

    async fn sidecar_admissions(
        &self,
        _account: &arkret_wire::AccountId,
        _known: &std::collections::BTreeMap<String, u64>,
    ) -> PersistenceResult<
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::SidecarAdmission>,
    >;

    async fn private_sidecar_stream_listing(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _realm: &arkret_wire::RealmId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<PrivateSidecarStreamListing>;

    async fn private_sidecar_originals(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _realm: &arkret_wire::RealmId,
        _events: &[arkret_wire::EventId],
        _selectors: &[arkret_models_identity::SignerKeyQuerySelector],
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<PrivateSidecarOriginalDelivery>;

    async fn owner_sidecar_history_head(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _realm: &arkret_wire::RealmId,
        _stream: &arkret_wire::StreamRef,
        _issuer: &arkret_wire::DidCoreId,
        _sign: RealmStateSnapshotSigner<'_>,
    ) -> PersistenceResult<OwnerSidecarSnapshotDelivery>;

    async fn owner_sidecar_history_by_ref(
        &self,
        _reader: &OwnerSidecarHistoryReader,
        _realm: &arkret_wire::RealmId,
        _stream: &arkret_wire::StreamRef,
        _id: &arkret_wire::RealmSnapshotId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<OwnerSidecarSnapshotDelivery>;
}

use super::*;

#[async_trait]
pub trait MediaPort: Send + Sync {
    async fn live_call_leases(
        &self,
        issuer: &str,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        expires: arkret_canonical::Timestamp,
        scope: Option<(&[String], &arkret_models_identity::SessionGrantScope)>,
    ) -> PersistenceResult<Vec<arkret_models_collaboration::SignalStreamFrame>>;

    async fn record_call_lease(
        &self,
        _frame: &arkret_models_collaboration::SignalStreamFrame,
    ) -> PersistenceResult<bool>;

    async fn call_current_cut(
        &self,
        _realm: &arkret_wire::RealmId,
        _call: &arkret_wire::CallId,
        _actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<CallCurrentCut>>;

    async fn check_call_media_release(
        &self,
        _request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool>;

    async fn check_livekit_admission(
        &self,
        cluster: Option<(&str, &str)>,
        _room: &str,
        _identity: &str,
        _media: &arkret_models_collaboration::call_invitation::CallInvitationMedia,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<Vec<String>>>;

    async fn claim_livekit_stops(
        &self,
        _governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<crate::VerifiedLiveKitStop>>;

    async fn confirm_livekit_stop(
        &self,
        _governor: &arkret_wire::DidCoreId,
        _event: &arkret_wire::EventId,
    ) -> PersistenceResult<()>;

    async fn realm_media_service_current(
        &self,
        _realm: &arkret_wire::RealmId,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>,
    >;

    async fn store_blob_presign_grant(
        &self,
        _digest: &[u8; 32],
        _grant: &BlobPresignGrant,
        _purge_after: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()>;

    async fn blob_presign_grant(
        &self,
        _digest: &[u8; 32],
    ) -> PersistenceResult<Option<BlobPresignGrant>>;

    /// Revalidate complete bytes at this Station's current governing cut and
    /// retain all revocable dependency locks through network handoff. A replica
    /// without a registered authenticated governing barrier must fail closed.
    /// Check the currently authoritative state before issuing or disclosing a
    /// Blob presign. A read supplies the nonce from its verified envelope.
    async fn check_blob_presign(
        &self,
        _station: &arkret_wire::DidCoreId,
        _reference: &arkret_wire::BlobRef,
        _blob: &crate::BlobRecord,
        _nonce: Option<&str>,
    ) -> PersistenceResult<Option<BlobPresignDenial>>;

    /// Hold the native accepted Room, Strand, provider, asset and privacy cut
    /// for an explicitly deployment-public Blob. This grants no Account read.
    async fn acquire_mimi_public_blob_delivery(
        &self,
        _station: &arkret_wire::DidCoreId,
        _provider: &arkret_wire::DidCoreId,
        _room: &arkret_wire::MimiRoomUri,
        _strand: &arkret_wire::StrandId,
        _reference: &arkret_wire::BlobRef,
    ) -> PersistenceResult<(crate::BlobRecord, Box<dyn AccountContentDeliveryGuard>)>;

    async fn acquire_committed_content_delivery(
        &self,
        _account: &arkret_wire::AccountId,
        _station: &arkret_wire::DidCoreId,
        _input: &AccountContentDeliveryInput,
    ) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>>;

    async fn acquire_realm_actor_content_delivery(
        &self,
        _actor: &arkret_wire::ActorId,
        _station: &arkret_wire::DidCoreId,
        _input: &AccountContentDeliveryInput,
    ) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>>;

    /// Hold a governing cut for fixed native MessageCreate reply preparation.
    /// Only trusted in-process callers supply original session/custody evidence.
    /// This creates neither a signed Event nor a quota operation identity.
    async fn acquire_native_message_reply_preparation(
        &self,
        _request: NativeMessageReplyPreparation<'_>,
    ) -> PersistenceResult<Box<dyn AccountContentDeliveryGuard>>;

    async fn due_call_departures(
        &self,
        _issuer: &arkret_wire::DidCoreId,
        _now: Timestamp,
    ) -> PersistenceResult<Vec<CallDeparture>>;

    async fn due_call_deadlines(
        &self,
        _issuer: &arkret_wire::DidCoreId,
        _now: Timestamp,
    ) -> PersistenceResult<Vec<CallDeadline>>;

    async fn due_capture_closures(
        &self,
        _issuer: &arkret_wire::DidCoreId,
        _now: Timestamp,
    ) -> PersistenceResult<Vec<CaptureClosure>>;

    /// True only for the held accepted CallCreate in this ordinary Realm stream.
    async fn has_accepted_call_creation(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
    ) -> PersistenceResult<bool>;

    /// Read the accepted asset policy cut; mutable Realm metadata grants no access.
    async fn realm_asset_privacy_policy_current(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>>;

    async fn protected_blob_access(
        &self,
        _scope: &arkret_wire::ScopeRef,
        _actor: &arkret_wire::ActorId,
        _endpoint: &arkret_wire::EndpointId,
        _reference: Option<&arkret_wire::BlobRef>,
        _upload_encrypted: Option<bool>,
    ) -> PersistenceResult<Option<bool>>;

    /// Membership visibility and the accepted media service anchor of one
    /// Realm for `ak.self.media_service_binding.read.resolve.v1`.
    async fn media_service_anchor_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<MediaServiceAnchorRead>;
}

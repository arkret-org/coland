use super::*;

impl AuthorityCommitApplication {
    pub async fn check_call_media_release(
        &self,
        request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .check_call_media_release(request, issuer)
            .await?)
    }

    pub async fn live_call_leases(
        &self,
        issuer: &str,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        expires: arkret_canonical::Timestamp,
        scope: Option<(&[String], &arkret_models_identity::SessionGrantScope)>,
    ) -> ServiceResult<Vec<arkret_models_collaboration::SignalStreamFrame>> {
        Ok(self
            .store()
            .live_call_leases(issuer, actor, endpoint, expires, scope)
            .await?)
    }

    pub async fn record_call_lease(
        &self,
        frame: &arkret_models_collaboration::SignalStreamFrame,
    ) -> ServiceResult<bool> {
        Ok(self.store().record_call_lease(frame).await?)
    }

    pub async fn call_current_cut(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<coland_storage::CallCurrentCut>> {
        Ok(self.store().call_current_cut(realm, call, actor).await?)
    }

    pub async fn check_livekit_admission(
        &self,
        cluster: Option<(&str, &str)>,
        room: &str,
        identity: &str,
        media: &arkret_models_collaboration::call_invitation::CallInvitationMedia,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<Vec<String>>> {
        Ok(self
            .store()
            .check_livekit_admission(cluster, room, identity, media, issuer)
            .await?)
    }

    pub async fn claim_livekit_stops(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<coland_storage::VerifiedLiveKitStop>> {
        Ok(self.store().claim_livekit_stops(governor).await?)
    }

    pub async fn due_call_departures(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: Timestamp,
    ) -> ServiceResult<Vec<coland_storage::CallDeparture>> {
        Ok(self.store().due_call_departures(issuer, now).await?)
    }

    pub async fn due_call_deadlines(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: Timestamp,
    ) -> ServiceResult<Vec<coland_storage::CallDeadline>> {
        Ok(self.store().due_call_deadlines(issuer, now).await?)
    }

    pub async fn due_capture_closures(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: Timestamp,
    ) -> ServiceResult<Vec<coland_storage::CaptureClosure>> {
        Ok(self.store().due_capture_closures(issuer, now).await?)
    }

    pub async fn confirm_livekit_stop(
        &self,
        governor: &arkret_wire::DidCoreId,
        event: &arkret_wire::EventId,
    ) -> ServiceResult<()> {
        Ok(self.store().confirm_livekit_stop(governor, event).await?)
    }

    pub async fn realm_media_service_current(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>>
    {
        Ok(self.store().realm_media_service_current(realm).await?)
    }

    /// Read only the durable asset policy admitted by the authority log.
    pub async fn realm_asset_privacy_policy_current(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<arkret_wire::CurrentState>> {
        Ok(self
            .store()
            .realm_asset_privacy_policy_current(realm)
            .await?)
    }

    pub async fn store_blob_presign_grant(
        &self,
        digest: &[u8; 32],
        grant: &coland_storage::BlobPresignGrant,
        purge_after: arkret_canonical::Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .store_blob_presign_grant(digest, grant, purge_after)
            .await?)
    }

    pub async fn blob_presign_grant(
        &self,
        digest: &[u8; 32],
    ) -> ServiceResult<Option<coland_storage::BlobPresignGrant>> {
        Ok(self.store().blob_presign_grant(digest).await?)
    }

    pub async fn check_blob_presign(
        &self,
        station: &DidCoreId,
        reference: &arkret_wire::BlobRef,
        blob: &coland_storage::BlobRecord,
        nonce: Option<&str>,
    ) -> ServiceResult<Option<coland_storage::BlobPresignDenial>> {
        Ok(self
            .store()
            .check_blob_presign(station, reference, blob, nonce)
            .await?)
    }

    /// Native provider asset read without an Account credential or projection.
    pub async fn acquire_mimi_public_blob_delivery(
        &self,
        station: &arkret_wire::DidCoreId,
        provider: &arkret_wire::DidCoreId,
        room: &arkret_wire::MimiRoomUri,
        strand: &arkret_wire::StrandId,
        reference: &arkret_wire::BlobRef,
    ) -> ServiceResult<(
        coland_storage::BlobRecord,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        Ok(self
            .store()
            .acquire_mimi_public_blob_delivery(station, provider, room, strand, reference)
            .await?)
    }

    pub async fn acquire_committed_content_delivery(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        Ok(self
            .store()
            .acquire_committed_content_delivery(account, station, input)
            .await?)
    }

    pub async fn acquire_realm_actor_content_delivery(
        &self,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        Ok(self
            .store()
            .acquire_realm_actor_content_delivery(actor, station, input)
            .await?)
    }

    /// Native fixed reply preparation, separate from the final Event UOW.
    pub async fn acquire_native_message_reply_preparation(
        &self,
        request: coland_storage::NativeMessageReplyPreparation<'_>,
    ) -> ServiceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        Ok(self
            .store()
            .acquire_native_message_reply_preparation(request)
            .await?)
    }

    pub async fn has_accepted_call_creation(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
    ) -> ServiceResult<bool> {
        Ok(self.store().has_accepted_call_creation(realm, call).await?)
    }

    pub async fn protected_blob_access(
        &self,
        scope: &arkret_wire::ScopeRef,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        reference: Option<&arkret_wire::BlobRef>,
        upload_encrypted: Option<bool>,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .protected_blob_access(scope, actor, endpoint, reference, upload_encrypted)
            .await?)
    }

    /// Visibility and accepted media service anchor behind
    /// `ak.self.media_service_binding.read.resolve.v1`.
    pub async fn media_service_anchor_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::MediaServiceAnchorRead> {
        Ok(self
            .store()
            .media_service_anchor_for_account(realm_id, account, issuer)
            .await?)
    }
}

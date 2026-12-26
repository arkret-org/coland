use super::*;

pub struct ContentAuthority<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl ContentAuthority<'_> {
    pub async fn require_private_account_owner(
        &self,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<()> {
        self.persistence
            .accounts()
            .require_private_owner(account)
            .await
    }

    pub async fn historical_content_holders(
        &self,
        realm_ids: &[arkret_wire::RealmId],
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>> {
        self.persistence
            .federation_outbox()
            .historical_content_holders(realm_ids)
            .await
    }

    pub async fn historical_content_holders_for_actor(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<arkret_wire::DidCoreId>> {
        self.persistence
            .federation_outbox()
            .historical_content_holders_for_actor(actor)
            .await
    }

    pub async fn seal_event_erasure(
        &self,
        realm: &arkret_wire::RealmId,
        lookup: &coland_storage::IdempotencyRecord,
    ) -> PersistenceResult<()> {
        self.persistence
            .federation_outbox()
            .seal_event_erasure(realm, lookup)
            .await
    }

    pub async fn due_origin_feedback(
        &self,
        local: &arkret_wire::DidCoreId,
        limit: u16,
    ) -> PersistenceResult<Vec<(arkret_wire::RealmId, String)>> {
        self.persistence
            .federation_outbox()
            .due_origin_feedback(local, limit)
            .await
    }

    pub async fn settle_origin_feedback(
        &self,
        local: &arkret_wire::DidCoreId,
        receipt_id: &str,
        current: &coland_storage::CurrentRealmAuthority,
    ) -> PersistenceResult<()> {
        self.persistence
            .federation_outbox()
            .settle_origin_feedback(local, receipt_id, current)
            .await
    }

    pub async fn rebase_erasure_feedback(
        &self,
        id: &str,
        lease: &str,
        local: &arkret_wire::DidCoreId,
        current: &coland_storage::CurrentRealmAuthority,
    ) -> PersistenceResult<()> {
        self.persistence
            .federation_outbox()
            .rebase_erasure_feedback(id, lease, local, current)
            .await
    }

    pub async fn erasure_feedback_target(
        &self,
        local: &arkret_wire::DidCoreId,
        receipt: &arkret_models_kernel::governance::erasure::ErasureReceipt,
    ) -> PersistenceResult<bool> {
        self.persistence
            .federation_outbox()
            .erasure_feedback_target(local, receipt)
            .await
    }

    pub async fn erasure_receipt_deliveries(
        &self,
        issuer_id: &arkret_wire::DidCoreId,
        receipt_id: &str,
    ) -> PersistenceResult<Vec<coland_storage::FederationOutboxRecord>> {
        self.persistence
            .federation_outbox()
            .erasure_receipt_deliveries(issuer_id, receipt_id)
            .await
    }

    pub async fn erasure_receipt_feedback(
        &self,
        receipt: &arkret_models_kernel::governance::erasure::ErasureReceipt,
    ) -> PersistenceResult<
        Vec<(
            arkret_models_kernel::governance::erasure::ErasureReceiptPackage,
            arkret_canonical::Timestamp,
        )>,
    > {
        self.persistence
            .federation_outbox()
            .erasure_receipt_feedback(receipt)
            .await
    }

    pub async fn applet_authority_material(
        &self,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        station: &arkret_wire::DidCoreId,
        request: &arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody,
    ) -> PersistenceResult<
        arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialResponseBody,
    > {
        self.persistence
            .applets()
            .authority_material(applet, service, document, station, request)
            .await
    }

    pub async fn accepted_realm_link_snapshot(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        direction: arkret_models_kernel::governance::realm_governance::RealmLinkDirection,
        allow: Option<&[String]>,
        frozen: Option<&[arkret_wire::StreamCommitId]>,
    ) -> PersistenceResult<
        Option<(
            arkret_models_kernel::governance::realm_governance::RealmLinkList,
            Vec<arkret_wire::StreamCommitId>,
        )>,
    > {
        self.persistence
            .authority_commits()
            .accepted_realm_link_snapshot(realm, actor, station, direction, allow, frozen)
            .await
    }

    pub async fn accepted_realm_links(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        direction: arkret_models_kernel::governance::realm_governance::RealmLinkDirection,
        allow: Option<&[String]>,
    ) -> PersistenceResult<Option<arkret_models_kernel::governance::realm_governance::RealmLinkList>>
    {
        self.persistence
            .authority_commits()
            .accepted_realm_links(realm, actor, station, direction, allow)
            .await
    }

    /// Full-Actor current membership and the disclosed organization rows share a cut.
    pub async fn accepted_realm_organization_read(
        &self,
        realm: &arkret_wire::RealmId,
        caller: &arkret_wire::ActorId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Option<
            arkret_models_kernel::governance::realm_governance::RealmOrganizationRelationshipList,
        >,
    > {
        self.persistence
            .authority_commits()
            .accepted_realm_organization_read(realm, caller, at)
            .await
    }

    /// Execute an authorized plaintext-scope read-only search over one Realm.
    pub async fn authorized_plaintext_search(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station_service_id: &arkret_wire::DidCoreId,
        request: &arkret_models_collaboration::objects::queries::SearchRequestBody,
        evaluation_time: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_models_collaboration::objects::queries::SearchResponseBody>>
    {
        self.persistence
            .authority_commits()
            .authorized_plaintext_search(realm, actor, station_service_id, request, evaluation_time)
            .await
    }

    pub async fn require_organization_moderation_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        self.persistence
            .realm_organization_statements()
            .require_moderation_authority(realm_id, at)
            .await
    }

    pub async fn prepare_forward_request(
        &self,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        destination: &arkret_wire::DidCoreId,
        grant_scope: Option<&coland_storage::VerifiedAgentScopeEvidence>,
    ) -> PersistenceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        self.persistence
            .account_device_signer_evidence()
            .prepare_forward_request(request, destination, grant_scope)
            .await
    }

    pub async fn committed_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<coland_storage::CommittedEventRecord>> {
        self.persistence
            .authority_commits()
            .committed_event(event_id)
            .await
    }

    /// Read the authoritative Relation current-state rows used by exact CAS.
    ///
    /// The returned records include both the complete materialized Relation
    /// and its accepting StreamCommit revision.  Keeping this behind the
    /// opaque application handle lets private read adapters observe the same
    /// durable truth as admission without exposing the storage registry.
    pub async fn relation_current_states(
        &self,
    ) -> PersistenceResult<Vec<coland_storage::RelationCurrentStateRecord>> {
        self.persistence
            .relation_current_states()
            .snapshot_all()
            .await
    }

    /// Read one Realm's authoritative Capability Grant current-state rows in
    /// a single storage snapshot. The HTTP effective-grants read derives both
    /// each canonical grant and its exact CAS revision from these same rows.
    pub async fn capability_grant_current_states(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<coland_storage::CapabilityGrantCurrentStateRecord>> {
        self.persistence
            .capability_grant_current_states()
            .snapshot_for_realm(realm_id)
            .await
    }

    /// Every current Capability Grant of every Realm.
    pub async fn all_capability_grant_current_states(
        &self,
    ) -> PersistenceResult<Vec<coland_storage::CapabilityGrantCurrentStateRecord>> {
        self.persistence
            .capability_grant_current_states()
            .snapshot_all()
            .await
    }

    /// Every `active` current Capability Grant naming exactly `subject`.
    pub async fn active_capability_grants_for_subject(
        &self,
        subject: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<coland_storage::CapabilityGrantCurrentStateRecord>> {
        self.persistence
            .capability_grant_current_states()
            .active_for_subject(subject)
            .await
    }

    pub async fn join_policy(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<serde_json::Value>> {
        self.persistence
            .invite_current_states()
            .join_policy(realm)
            .await
    }

    pub async fn home_content_queries(
        &self,
        request: &coland_storage::AgentSessionAuthorityRequest,
    ) -> PersistenceResult<Option<coland_storage::HomeContentQueries>> {
        self.persistence
            .capability_grant_current_states()
            .home_content_queries(request)
            .await
    }

    pub async fn governed_agent_content_intent(
        &self,
        request: &arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinBootstrapRequestBody,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        arkret_models_kernel::governance::realm_join_intake::OwnedAgentContentResponseBody,
    > {
        self.persistence
            .capability_grant_current_states()
            .governed_agent_content_intent(request, governor)
            .await
    }

    /// Deployment-private Agent content ceilings from one current snapshot.
    pub async fn agent_session_authority(
        &self,
        request: &coland_storage::AgentSessionAuthorityRequest,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AgentSessionAuthorityView> {
        self.persistence
            .capability_grant_current_states()
            .agent_session_authority(request, at)
            .await
    }

    /// The authorization inputs of `actor` in `realm_id`, read at one cut.
    pub async fn actor_realm_authorization(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::ActorRealmAuthorization> {
        self.persistence
            .capability_grant_current_states()
            .actor_authorization(realm_id, actor, at)
            .await
    }
}

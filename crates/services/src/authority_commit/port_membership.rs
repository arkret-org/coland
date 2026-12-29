use super::*;

impl AuthorityCommitApplication {
    pub async fn accepted_join_generation(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::EventId>> {
        Ok(self
            .store()
            .accepted_join_generation(realm_id, actor)
            .await?)
    }

    /// Optional authoring preparation may read current membership only while
    /// this service is the verified governing Station. This read grants no
    /// Event authority; admission still checks the current commit cut.
    pub async fn local_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
        service_id: &DidCoreId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .local_current_member_joined(realm_id, member, service_id)
            .await?)
    }

    /// Current joined membership in this service's accepted state, governed
    /// here or held as a verified committed replica. Grants no Event
    /// authority by itself.
    pub async fn accepted_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_current_member_joined(realm_id, member)
            .await?)
    }

    pub async fn accepted_ordinary_realm(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<bool> {
        Ok(self.store().accepted_ordinary_realm(realm_id).await?)
    }

    /// The accepted Realm root controller and current joined members held
    /// here, governed or replicated.
    pub async fn accepted_realm_roster(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::AcceptedRealmRoster>> {
        Ok(self.store().accepted_realm_roster(realm_id).await?)
    }

    /// Current accepted shared membership and requester visibility in one cut.
    /// Device authorization and key disclosure remain independent gates.
    pub async fn device_directory_shared_realm(
        &self,
        requester: &arkret_wire::ActorId,
        target: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::RealmId>> {
        Ok(self
            .store()
            .device_directory_shared_realm(requester, target)
            .await?)
    }

    /// The accepted Agent join and its controller's exact current generation.
    pub async fn accepted_effective_agent_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        agent: &arkret_wire::ActorId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .accepted_effective_agent_member_joined(realm_id, agent, controller)
            .await?)
    }

    /// Whether `actor` reads `realm_id` here: a current joined member in this
    /// service's accepted state, or the owner of its principal-control Realm.
    /// Grants no Event authority by itself.
    pub async fn accepted_realm_reader(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<bool> {
        Ok(self.store().accepted_realm_reader(realm_id, actor).await?)
    }

    /// The Realm's current plaintext-visible service declaration in this
    /// service's accepted state.
    pub async fn accepted_plaintext_visible_services(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<
        Option<
            Vec<arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleService>,
        >,
    > {
        Ok(self
            .store()
            .accepted_plaintext_visible_services(realm_id)
            .await?)
    }

    pub async fn signal_recipient_sidecars(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().signal_recipient_sidecars(actor).await?)
    }

    pub async fn sidecar_private_realm_id(
        &self,
        scope: &arkret_wire::ScopeRef,
    ) -> ServiceResult<Option<arkret_wire::RealmId>> {
        Ok(self.store().sidecar_private_realm_id(scope).await?)
    }

    pub async fn signal_recipient_realms(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Vec<arkret_wire::RealmId>> {
        Ok(self.store().signal_recipient_realms(actor).await?)
    }

    pub async fn signal_scope_authority(
        &self,
        query: coland_storage::SignalScopeAuthorityQuery<'_>,
    ) -> ServiceResult<coland_storage::SignalScopeDecision> {
        Ok(self.store().signal_scope_admission(query).await?)
    }
}

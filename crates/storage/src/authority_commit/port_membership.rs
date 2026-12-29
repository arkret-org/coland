use super::*;

#[async_trait]
pub trait MembershipPort: Send + Sync {
    async fn accepted_join_generation(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::EventId>>;

    async fn signal_recipient_sidecars(
        &self,
        _actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<arkret_wire::RealmId>>;

    async fn sidecar_private_realm_id(
        &self,
        _scope: &arkret_wire::ScopeRef,
    ) -> PersistenceResult<Option<arkret_wire::RealmId>>;

    async fn signal_recipient_realms(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<arkret_wire::RealmId>>;

    async fn signal_scope_authority(
        &self,
        query: SignalScopeAuthorityQuery<'_>,
    ) -> PersistenceResult<Option<SignalScopeAuthority>> {
        Ok(self.signal_scope_admission(query).await?.ok())
    }

    async fn signal_scope_admission(
        &self,
        query: SignalScopeAuthorityQuery<'_>,
    ) -> PersistenceResult<SignalScopeDecision>;

    /// Read one accepted current membership only when this service is the
    /// Realm's current governing Station. Missing, remote, or inconsistent
    /// authority/member rows fail closed for optional authoring preparation.
    async fn local_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
        service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool>;

    /// Whether `member` is a current joined member of `realm_id` in this
    /// service's accepted state: the typed `member_state` current row, backed
    /// by the Realm-stream StreamCommit that installed it, whether this service
    /// governs the Realm or holds its verified committed replica -- or, on a
    /// member Station, by the verified bootstrap snapshot its replica is
    /// anchored on.
    async fn accepted_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool>;

    /// A collaboration or Direct Realm genesis backed by a held Commit or a
    /// verified replica bootstrap anchor, including below the since_join floor.
    async fn accepted_ordinary_realm(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<bool>;

    /// The accepted lifecycle roster of `realm_id` held here: the current
    /// `realm_authority_root` controller and every member that
    /// [`Self::accepted_current_member_joined`] would report joined. `None`
    /// when this Station holds no accepted root for the Realm.
    async fn accepted_realm_roster(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<AcceptedRealmRoster>>;

    /// A currently readable shared Realm for an exact device-directory pair.
    /// Both joined memberships and the requester's read constraints are proved
    /// from accepted sources in one durable cut, never a process projection.
    /// This basis grants no content or history-key disclosure authority.
    async fn device_directory_shared_realm(
        &self,
        requester: &arkret_wire::ActorId,
        target: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::RealmId>>;

    /// The Agent's joined member row and its controller's exact active join
    /// generation, both from accepted durable current state. A stale binding
    /// never becomes effective after the controller rejoins.
    async fn accepted_effective_agent_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        agent: &arkret_wire::ActorId,
        controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<bool>;

    /// Whether `actor` reads `realm_id` on this Station: a current joined
    /// member by [`Self::accepted_current_member_joined`], or the Account
    /// that owns it as its principal-control Realm.
    async fn accepted_realm_reader(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool>;

    /// The Realm's current `realm_settings` declaration in
    /// this Station's accepted state, backed like
    /// [`Self::accepted_current_member_joined`]: by its held Realm-stream
    /// Commit, or on a member Station by the anchored bootstrap snapshot.
    async fn accepted_plaintext_visible_services(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<
        Option<
            Vec<arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleService>,
        >,
    >;

    async fn accepted_realm_links(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        direction: arkret_models_kernel::governance::realm_governance::RealmLinkDirection,
        allow: Option<&[String]>,
    ) -> PersistenceResult<Option<arkret_models_kernel::governance::realm_governance::RealmLinkList>>
    {
        Ok(self
            .accepted_realm_link_snapshot(realm, actor, station, direction, allow, None)
            .await?
            .map(|(list, _)| list))
    }

    async fn accepted_realm_link_snapshot(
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
    >;

    async fn accepted_realm_organization_read(
        &self,
        realm: &arkret_wire::RealmId,
        caller: &arkret_wire::ActorId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Option<
            arkret_models_kernel::governance::realm_governance::RealmOrganizationRelationshipList,
        >,
    >;

    /// Execute an authorized plaintext-scope read-only search over one Realm.
    ///
    /// Returns `Ok(None)` when the caller is not a current authorized reader
    /// (to avoid disclosing Realm existence). Returns a `Conflict` prefixed
    /// with `encrypted_scope_server_search_forbidden` when the Realm lacks
    /// active `ak.profile.search.authorized_plaintext.v1` / `full_text_index`
    /// authorization for `station_service_id`.
    async fn authorized_plaintext_search(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station_service_id: &arkret_wire::DidCoreId,
        request: &arkret_models_collaboration::objects::queries::SearchRequestBody,
        evaluation_time: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_models_collaboration::objects::queries::SearchResponseBody>>;
}

use super::*;

#[async_trait]
impl ActorControlPort for PgAuthorityCommitStore {
    async fn applet_managed_membership_events(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::joined_memberships(conn, realm, applet, service).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn applet_realm_actor_creations(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::inventory(conn, realm, applet, service).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn realm_actor_creation_replay(
        &self,
        event: &arkret_wire::Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::replay(conn, event, digest, governor).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_realm_actor_creation(
        &self,
        transaction: &AuthorityCommitTransaction,
        producer: &coland_storage::AppletEventProducerGuard,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::admit(conn, transaction, producer, prepared, digest).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)?
        // Commit the terminal configuration before reporting expiry to direct callers.
        .ok_or_else(|| {
            PersistenceError::Conflict("failed_precondition: Realm actor candidate expired".into())
        })
    }

    async fn realm_actor_recovery_replay(
        &self,
        event: &arkret_wire::Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_recovery::replay(conn, event, digest, governor).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_realm_actor_recovery(
        &self,
        transaction: &AuthorityCommitTransaction,
        producer: &coland_storage::AppletEventProducerGuard,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_recovery::admit(conn, transaction, producer, publication, digest)
                .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_realm_actor_owner_control(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &coland_storage::AppletControlCarrier,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        manager: Option<&coland_storage::AppletEventProducerGuard>,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_owner_control::admit(
                conn,
                transaction,
                carrier,
                publication,
                manager,
                prepared,
                digest,
            )
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn sweep_realm_actor_device_revocations(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<usize> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_device_revoke::sweep(conn, governor).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn finish_realm_actor_device_revocation(
        &self,
        actor: &arkret_wire::ActorId,
        authority: &CurrentRealmAuthority,
        terminal: &arkret_models_applet::RealmActorRequestStatus,
    ) -> PersistenceResult<()> {
        let subject = actor
            .as_realm_actor_id()
            .ok_or_else(|| invalid("Realm actor required"))?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &subject.realm_id)
                .await?;
            crate::realm_actor_device_revoke::finish(conn, actor, authority, terminal).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_realm_actor_profile(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &coland_storage::AppletControlCarrier,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        request_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let outcome =
                crate::applet_scope_profiles::admit_control(conn, transaction, carrier, prepared)
                    .await?;
            let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = &outcome else {
                return Err(invalid("Profile admission has no accepted Commit").into());
            };
            let stored = arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: commit.clone(),
            };
            crate::realm_actor_material::retain_outcome(
                conn,
                &transaction.event,
                &transaction.event.actor_id,
                request_digest,
                &stored,
                commit.committed_at,
            )
            .await?;
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_applet_managed_device_authorization(
        &self,
        transaction: &AuthorityCommitTransaction,
        carrier: &coland_storage::AppletControlCarrier,
        request_digest: &arkret_wire::Hash,
    ) -> PersistenceResult<AcceptedDeviceAuthorizationOutcome> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let outcome =
                crate::realm_actor_device_control::admit(conn, transaction, carrier).await?;
            let (AcceptedDeviceAuthorizationOutcome::Committed(commit)
            | AcceptedDeviceAuthorizationOutcome::Duplicate(commit)) = &outcome;
            let stored = arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: commit.clone(),
            };
            crate::realm_actor_material::retain_outcome(
                conn,
                &transaction.event,
                &transaction.event.actor_id,
                request_digest,
                &stored,
                commit.committed_at,
            )
            .await?;
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn agent_owner_direct_scope(
        &self,
        realm: &arkret_wire::RealmId,
        agent: &arkret_wire::AccountId,
        controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::agent_interaction_current_states::owner_direct_in_connection(
            &mut conn, realm, agent, controller,
        )
        .await
    }

    async fn current_agent_result(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_wire::CurrentSelector,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
        crate::agent_current_states::read_agent_current_state(&self.pool, realm_id, selector).await
    }
}

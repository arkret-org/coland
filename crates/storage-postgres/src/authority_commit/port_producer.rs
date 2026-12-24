use super::*;

#[async_trait]
impl ProducerPort for PgAuthorityCommitStore {
    async fn require_accepted_organization_hosting_account(
        &self,
        account: &arkret_wire::AccountId,
        hosting: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::RealmId> {
        PgAuthorityCommitStore::require_accepted_organization_hosting_account(
            self, account, hosting,
        )
        .await
    }

    async fn prepare_organization_hosting_device(
        &self,
        original: &arkret_wire::EventAdmissionSubmission,
        hosting: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        PgAuthorityCommitStore::prepare_organization_hosting_device(self, original, hosting).await
    }

    async fn stage_agent_control_source(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        dependency: &arkret_models_identity::AgentSignerDependency,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::agent_origin::stage_control_source_in_connection(conn, full, dependency, history)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_agent_origin_state(
        &self,
        event: &arkret_wire::Event,
        _at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_models_identity::AgentAuthorityState> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::agent_origin::assemble_state_in_connection(conn, event)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn agent_origin_controller_gate_request(
        &self,
        event: &arkret_wire::Event,
        state: &arkret_models_identity::AgentAuthorityState,
    ) -> PersistenceResult<arkret_wire::RequestId> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::agent_origin::gate_request_in_connection(conn, event, state)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn retain_agent_forward_evidence_at_same_cut(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::AgentProducerEvidence,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::agent_origin::retain_in_connection(conn, event, evidence, at)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn account_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        crate::producer_signer_keys::account_device_source_for_commit_in_connection(
            &mut conn, event, commit,
        )
        .await
    }

    async fn producer_signer_fact(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        crate::producer_signer_keys::producer_source_for_commit_in_connection(
            &mut conn, event, commit,
        )
        .await
    }

    async fn read_realm_actor_material(
        &self,
        request: &arkret_models_applet::RealmActorMaterialRequestBody,
        caller: &coland_storage::RealmActorMaterialCaller,
        governor: &arkret_wire::DidCoreId,
        sign: coland_storage::RealmActorMaterialSigner<'_>,
    ) -> PersistenceResult<arkret_models_applet::RealmActorMaterialResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_material::read(conn, request, caller, governor, sign)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn resolve_applet_ghost(
        &self,
        query: &arkret_models_applet::AppletGhostLookupQuery,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        method: &arkret_wire::DidUrl,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_applet::AppletGhostLookupResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            diesel::sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            crate::realm_ghost::resolve(
                conn, query, service, document, method, expires_at, governor,
            )
            .await
            .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn read_realm_ghost_material(
        &self,
        request: &arkret_models_applet::RealmGhostMaterialRequestBody,
        account: &arkret_wire::AccountId,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
        sign: coland_storage::RealmGhostMaterialSigner<'_>,
    ) -> PersistenceResult<arkret_models_applet::RealmGhostMaterialResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_ghost::read(conn, request, account, expires_at, governor, sign)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_applet_authoring_completion(
        &self,
        completion: &coland_storage::AppletAuthoringCompletion,
        governor: &arkret_wire::DidCoreId,
        delivery_key_digest: &arkret_wire::Hash,
        sign: coland_storage::RealmActorMaterialSigner<'_>,
    ) -> PersistenceResult<coland_storage::AppletAuthoringCompletion> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(crate::applet_completion::prepare(
                conn,
                completion,
                governor,
                delivery_key_digest,
                sign,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn applet_registration_for_event(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<arkret_models_applet::AppletRegistrationPayload> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::managed_message_actor::registration(&mut conn, event).await
    }

    async fn applet_registration(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_applet::AppletRegistrationPayload> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::managed_message_actor::registration_for_scope(&mut conn, realm, applet, service)
            .await
    }

    async fn preflight_applet_transaction(
        &self,
        events: &[arkret_wire::Event],
        replay: &coland_storage::AppletTransactionReplayRecord,
        guard: &coland_storage::AppletEventProducerGuard,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            crate::managed_message_actor::preflight_transaction(conn, events, replay, guard)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_service_signer_fact(
        &self,
        event: &arkret_wire::Event,
        guard: &coland_storage::AppletEventProducerGuard,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>
    {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            crate::managed_message_actor::prepare_applet_producer_in_connection(
                conn, event, guard, at,
            )
            .await
            .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_realm_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact>
    {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_device_authority::signer_fact(conn, event, at).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_account_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        admitted_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::producer_signer_keys::prepare_local_account_device_source_in_connection(
                conn,
                event,
                admitted_at,
            )
            .await
            .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn historical_self_pcr_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
        recipient: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        crate::producer_signer_keys::read_self_pcr(&self.pool, realm_id, selector, recipient).await
    }

    async fn historical_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
    ) -> PersistenceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        crate::producer_signer_keys::read(&self.pool, realm_id, selector).await
    }
}

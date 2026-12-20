use super::*;

#[async_trait]
impl HistoryPort for PgAuthorityCommitStore {
    async fn scan_stream(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
    ) -> PersistenceResult<arkret_wire::StreamScanResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        stream_page_in_connection(&mut conn, request).await
    }

    async fn scan_stream_for_actor(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::AccountStreamScan> {
        crate::account_stream_scan::scan_stream_for_actor(&self.pool, request, actor, issuer).await
    }

    async fn scan_stream_for_account(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::AccountStreamScan> {
        crate::account_stream_scan::scan_stream_for_account(&self.pool, request, account, issuer)
            .await
    }

    async fn read_human_pcr_history_page(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        request: &arkret_wire::StreamScanRequestBody,
        station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::HumanPcrHistoryRead<arkret_wire::StreamScanResponseBody>>
    {
        crate::pcr_history_read::page(&self.pool, reader, request, station).await
    }

    async fn read_human_pcr_history_event(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        event_id: &arkret_wire::EventId,
        station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::HumanPcrHistoryRead<arkret_wire::CommittedEventView>>
    {
        crate::pcr_history_read::event(&self.pool, reader, event_id, station).await
    }

    async fn committed_event_for_peer(
        &self,
        event_id: &arkret_wire::EventId,
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::CommittedEventFullView>> {
        crate::account_stream_scan::committed_event_for_peer(&self.pool, event_id, peer, issuer)
            .await
    }

    async fn committed_event_for_member(
        &self,
        event_id: &arkret_wire::EventId,
        caller: &arkret_wire::ActorId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::MemberCommittedEventRead> {
        crate::account_stream_scan::committed_event_for_member(&self.pool, event_id, caller, issuer)
            .await
    }

    async fn prepare_hosted_agent_history(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        scan: &arkret_wire::StreamScanRequestBody,
        session: &arkret_wire::SessionGrantId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> PersistenceResult<(
        arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        Box<dyn coland_storage::HostedAgentHistoryRead>,
    )> {
        crate::account_content_delivery::hosted_project::prepare(
            &self.pool, account, station, scan, session, input,
        )
        .await
    }

    async fn project_head_destination(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::DidCoreId>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::project_head::destination(&mut conn, realm, actor).await
    }

    async fn observe_project_heads(
        &self,
        governor: &arkret_wire::DidCoreId,
        response: &arkret_models_kernel::authority_commit::ProjectHeadFreshness,
        deadline: std::time::Instant,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::project_head::observe(conn, governor, response, deadline).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn project_heads(
        &self,
        realms: &[arkret_wire::RealmId],
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<Option<(u64, arkret_wire::CommitStreamHead)>>> {
        crate::account_stream_scan::project_heads(&self.pool, realms, peer, issuer).await
    }

    async fn scan_for_remote_owned_agent(
        &self,
        request: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        peer: &arkret_wire::DidCoreId,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<(
        arkret_wire::StreamScanResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        crate::account_stream_scan::owned_agent::acquire(&self.pool, request, peer, governor).await
    }

    async fn scan_stream_for_peer(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::PeerStreamScan> {
        crate::account_stream_scan::scan_stream_for_peer(&self.pool, request, peer, issuer).await
    }

    async fn list_realm_streams_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::AccountRealmStreamList> {
        crate::self_current_reads::list_realm_streams_for_account(
            &self.pool, realm_id, account, issuer,
        )
        .await
    }

    async fn realm_stream_subscription_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::AccountRealmStreamAuthorizationCut> {
        crate::self_current_reads::realm_stream_subscription_cut(
            &self.pool, realm_id, account, issuer,
        )
        .await
    }

    async fn exact_current_state_for_actor(
        &self,
        request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        coland_storage::SelfExactCurrentRead<
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
        >,
    > {
        crate::self_current_reads::exact_current_state_for_actor(&self.pool, request, actor, issuer)
            .await
    }

    async fn exact_current_state_for_account(
        &self,
        request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        coland_storage::SelfExactCurrentRead<
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
        >,
    > {
        crate::self_current_reads::exact_current_state_for_account(
            &self.pool, request, account, issuer,
        )
        .await
    }

    async fn strand_watch_current_for_account(
        &self,
        request: &coland_storage::WatchCellKey,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::SelfExactCurrentRead<coland_storage::WatchCellRead>>
    {
        crate::self_current_reads::strand_watch_current_for_account(
            &self.pool, request, account, issuer,
        )
        .await
    }
}

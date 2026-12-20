use super::*;

#[async_trait]
pub trait HistoryPort: Send + Sync {
    /// Keyset page over one independent commit stream.
    ///
    /// The only paging key is `stream_commits.stream_position` inside the
    /// single `StreamRef` named by the request: rows start at genesis
    /// position 0 when `after_position` is `None` and otherwise at
    /// `after_position + 1`, run consecutively, and stop after `limit` rows.
    /// No opaque page token, no reverse direction, and no separate
    /// `has_more`: `StreamScanResponseBody::truncated` carries that alone.
    async fn scan_stream(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
    ) -> PersistenceResult<arkret_wire::StreamScanResponseBody>;

    /// `ak.self.committed_event.read.scan.v1` for one authenticated Account.
    ///
    /// Authorization, the readable interval, and the returned page come from
    /// one read cut at which `issuer` holds the Realm's governing tenure.
    /// Only intervals this Station can prove are served; every other shape
    /// fails closed as [`AccountStreamScan::Unproved`], never as a physical
    /// page that could disclose rows outside the caller's permission.
    async fn scan_stream_for_actor(
        &self,
        _request: &arkret_wire::StreamScanRequestBody,
        _actor: &arkret_wire::ActorId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<AccountStreamScan>;

    async fn scan_stream_for_account(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<AccountStreamScan>;

    /// Exact originals on the authenticated Human's immutable inception PCR.
    /// Every successful result owns a current-device authorization read cut.
    async fn read_human_pcr_history_page(
        &self,
        _reader: &HumanPcrHistoryReader,
        _request: &arkret_wire::StreamScanRequestBody,
        _station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<HumanPcrHistoryRead<arkret_wire::StreamScanResponseBody>>;

    async fn read_human_pcr_history_event(
        &self,
        _reader: &HumanPcrHistoryReader,
        _event_id: &arkret_wire::EventId,
        _station: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<HumanPcrHistoryRead<arkret_wire::CommittedEventView>>;

    async fn prepare_hosted_agent_history(
        &self,
        _account: &arkret_wire::AccountId,
        _station: &arkret_wire::DidCoreId,
        _scan: &arkret_wire::StreamScanRequestBody,
        _session: &arkret_wire::SessionGrantId,
        _input: &AccountContentDeliveryInput,
    ) -> PersistenceResult<(
        arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        Box<dyn HostedAgentHistoryRead>,
    )>;

    async fn project_head_destination(
        &self,
        _realm: &arkret_wire::RealmId,
        _actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::DidCoreId>>;

    async fn observe_project_heads(
        &self,
        _governor: &arkret_wire::DidCoreId,
        _response: &arkret_models_kernel::authority_commit::ProjectHeadFreshness,
        _deadline: std::time::Instant,
    ) -> PersistenceResult<()>;

    /// One position or a restricted item per ordinary project at a single cut.
    async fn project_heads(
        &self,
        _realms: &[arkret_wire::RealmId],
        _peer: &arkret_wire::DidCoreId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<Option<(u64, arkret_wire::CommitStreamHead)>>>;

    /// A live account delivery initiated by the authenticated owning Station.
    async fn scan_for_remote_owned_agent(
        &self,
        _request: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        _peer: &arkret_wire::DidCoreId,
        _governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<(
        arkret_wire::StreamScanResponseBody,
        Box<dyn AccountContentDeliveryGuard>,
    )>;

    /// `ak.peer.committed_event.read.scan.v1` for one authenticated peer
    /// Station (`service-http-binding.md` §3.1.3: the calling Station must
    /// hold the replication right for the exact stream).
    ///
    /// A peer with no currently joined member routed to it has no right on
    /// any stream of the Realm. Every other shape is decided at the same
    /// governing read cut and fails closed as [`AccountStreamScan::Unproved`]
    /// until this Station can prove the peer's exact interval and disclosure.
    async fn scan_stream_for_peer(
        &self,
        request: &arkret_wire::StreamScanRequestBody,
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<PeerStreamScan>;

    /// The committed Event `event_id` with its StreamCommit when `peer` may
    /// read it at one governing read cut of `issuer`: its Realm-stream
    /// position lies in one of the peer's replication intervals and the peer
    /// may hold its complete canonical bytes -- the rule a peer stream scan
    /// applies (`federation.md` §4.1.1). `None` for every other case.
    async fn committed_event_for_peer(
        &self,
        event_id: &arkret_wire::EventId,
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::CommittedEventFullView>>;

    /// `ak.self.committed_event.resource.get.v1` for `caller` on an ordinary
    /// Realm's Realm stream, at one read cut of this Station -- governing, or
    /// holding the stream as an anchored replica. The caller's own Event is
    /// read in full; another actor's Event only by a current joined member
    /// whose readable floor (`history-visibility.md` §3.1) covers its
    /// position, and the genesis by every current member. Each is disclosed
    /// by the member committed-event decision; a held chain node is the
    /// withheld branch.
    async fn committed_event_for_member(
        &self,
        event_id: &arkret_wire::EventId,
        caller: &arkret_wire::ActorId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<MemberCommittedEventRead>;

    /// `ak.self.realm_stream.read.list.v1` for one authenticated Account. The
    /// stream set, each head and each readable floor come from one read cut at
    /// which `issuer` holds the Realm's governing tenure; a set or floor this
    /// Station cannot prove fails closed instead of omitting a stream.
    async fn list_realm_streams_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<AccountRealmStreamList>;

    async fn realm_stream_subscription_cut(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _account: &arkret_wire::AccountId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<AccountRealmStreamAuthorizationCut>;

    /// `ak.self.current_state.read.exact.v1` for one authenticated Account:
    /// membership, governance generation, effective stream head and the
    /// selector's durable current row from one read cut.
    async fn exact_current_state_for_actor(
        &self,
        _request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        _actor: &arkret_wire::ActorId,
        _issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        SelfExactCurrentRead<
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
        >,
    >;

    async fn exact_current_state_for_account(
        &self,
        request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<
        SelfExactCurrentRead<
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
        >,
    >;

    /// `ak.self.strand.watch.read.current.v1` for the authenticated Account,
    /// which is also the request's watcher.
    async fn strand_watch_current_for_account(
        &self,
        request: &crate::WatchCellKey,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<SelfExactCurrentRead<crate::WatchCellRead>>;
}

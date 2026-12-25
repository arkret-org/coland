use super::*;

impl AuthorityCommitApplication {
    /// `truncated` indicates whether another page exists in that direction.
    pub async fn scan_stream(
        &self,
        request: &StreamScanRequestBody,
    ) -> ServiceResult<StreamScanResponseBody> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let outcome = self.store().scan_stream(request).await?;
        outcome.validate_for_request(request).map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan outcome: {error}"))
        })?;
        Ok(outcome)
    }

    /// `ak.self.committed_event.read.scan.v1`: authorization, readable
    /// interval, and page at one governing read cut. See
    /// [`coland_storage::HistoryPort::scan_stream_for_account`].
    pub async fn scan_stream_for_actor(
        &self,
        request: &StreamScanRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_actor(request, actor, issuer)
            .await?;
        if let coland_storage::AccountStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    pub async fn scan_stream_for_account(
        &self,
        request: &StreamScanRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_account(request, account, issuer)
            .await?;
        if let coland_storage::AccountStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    /// Own-PCR history uses current Human-device authority rather than an MLS join.
    pub async fn read_human_pcr_history_page(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        request: &StreamScanRequestBody,
        station: &DidCoreId,
    ) -> ServiceResult<coland_storage::HumanPcrHistoryRead<StreamScanResponseBody>> {
        request
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let result = self
            .store()
            .read_human_pcr_history_page(reader, request, station)
            .await?;
        if let coland_storage::HumanPcrHistoryRead::Ready { value, .. } = &result {
            value
                .validate_for_request(request)
                .map_err(|error| ServiceError::Internal(error.to_string()))?;
        }
        Ok(result)
    }

    pub async fn read_human_pcr_history_event(
        &self,
        reader: &coland_storage::HumanPcrHistoryReader,
        event_id: &arkret_wire::EventId,
        station: &DidCoreId,
    ) -> ServiceResult<coland_storage::HumanPcrHistoryRead<arkret_wire::CommittedEventView>> {
        let result = self
            .store()
            .read_human_pcr_history_event(reader, event_id, station)
            .await?;
        if let coland_storage::HumanPcrHistoryRead::Ready { value, .. } = &result {
            value
                .validate_shape()
                .map_err(|error| ServiceError::Internal(error.to_string()))?;
            if value.commit().event_ref != *event_id {
                return Err(ServiceError::Internal(
                    "PCR original differs from the requested Event".into(),
                ));
            }
        }
        Ok(result)
    }

    /// `ak.peer.committed_event.read.scan.v1`: the authenticated peer's
    /// replication right, interval, and page at one governing read cut. See
    /// [`coland_storage::HistoryPort::scan_stream_for_peer`].
    /// The committed Event `event_id` when `peer` holds the replication right
    /// on it at this governing cut (`federation.md` §4.1.1).
    pub async fn committed_event_for_peer(
        &self,
        event_id: &arkret_wire::EventId,
        peer: &DidCoreId,
        issuer: &DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .committed_event_for_peer(event_id, peer, issuer)
            .await?)
    }

    /// `ak.self.committed_event.resource.get.v1` on an ordinary Realm's Realm
    /// stream. See
    /// [`coland_storage::HistoryPort::committed_event_for_member`].
    pub async fn committed_event_for_member(
        &self,
        event_id: &arkret_wire::EventId,
        caller: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::MemberCommittedEventRead> {
        Ok(self
            .store()
            .committed_event_for_member(event_id, caller, issuer)
            .await?)
    }

    pub async fn prepare_hosted_agent_history(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        scan: &arkret_wire::StreamScanRequestBody,
        session: &arkret_wire::SessionGrantId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> ServiceResult<(
        arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        Box<dyn coland_storage::HostedAgentHistoryRead>,
    )> {
        Ok(self
            .store()
            .prepare_hosted_agent_history(account, station, scan, session, input)
            .await?)
    }

    pub async fn project_head_destination(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> ServiceResult<Option<arkret_wire::DidCoreId>> {
        Ok(self.store().project_head_destination(realm, actor).await?)
    }

    pub async fn observe_project_heads(
        &self,
        governor: &arkret_wire::DidCoreId,
        response: &arkret_models_kernel::authority_commit::ProjectHeadFreshness,
        deadline: std::time::Instant,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .observe_project_heads(governor, response, deadline)
            .await?)
    }

    pub async fn project_heads(
        &self,
        realms: &[arkret_wire::RealmId],
        peer: &arkret_wire::DidCoreId,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<Option<(u64, arkret_wire::CommitStreamHead)>>> {
        Ok(self.store().project_heads(realms, peer, issuer).await?)
    }

    pub async fn scan_for_remote_owned_agent(
        &self,
        request: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
        peer: &DidCoreId,
        governor: &DidCoreId,
    ) -> ServiceResult<(
        arkret_wire::StreamScanResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        request
            .validate_binding()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        Ok(self
            .store()
            .scan_for_remote_owned_agent(request, peer, governor)
            .await?)
    }

    pub async fn scan_stream_for_peer(
        &self,
        request: &StreamScanRequestBody,
        peer: &DidCoreId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::PeerStreamScan> {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid stream scan request: {error}"))
        })?;
        let scan = self
            .store()
            .scan_stream_for_peer(request, peer, issuer)
            .await?;
        if let coland_storage::PeerStreamScan::Page(outcome) = &scan {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid stream scan outcome: {error}"))
            })?;
        }
        Ok(scan)
    }

    /// `ak.self.realm_stream.read.list.v1`: stream set, heads and floors at one
    /// governing read cut. See
    /// [`coland_storage::HistoryPort::list_realm_streams_for_account`].
    pub async fn list_realm_streams_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountRealmStreamList> {
        let listing = self
            .store()
            .list_realm_streams_for_account(realm_id, account, issuer)
            .await?;
        if let coland_storage::AccountRealmStreamList::Listed(streams) = &listing {
            arkret_wire::RealmStreamPage::validate_rows(realm_id, streams).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid realm stream list: {error}"))
            })?;
        }
        Ok(listing)
    }

    pub async fn realm_stream_subscription_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::AccountRealmStreamAuthorizationCut> {
        let cut = self
            .store()
            .realm_stream_subscription_cut(realm_id, account, issuer)
            .await?;
        if let coland_storage::AccountRealmStreamList::Listed(streams) = &cut.listing {
            arkret_wire::RealmStreamPage::validate_rows(realm_id, streams)
                .map_err(|e| crate::ServiceError::Internal(e.to_string()))?;
            if cut
                .history_digest
                .as_ref()
                .is_none_or(|digest| digest.is_empty())
            {
                return Err(crate::ServiceError::Internal(
                    "subscription cut omits history binding".to_owned(),
                ));
            }
        }
        Ok(cut)
    }

    /// `ak.self.current_state.read.exact.v1` at one governing read cut. The
    /// answer is checked against the exact request and the cut's generation
    /// before it can leave the Station.
    pub async fn exact_current_state_for_actor(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        actor: &arkret_wire::ActorId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<ExactCurrentStateReadResponseBody>>
    {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid exact current-state request: {error}"
            ))
        })?;
        let read = self
            .store()
            .exact_current_state_for_actor(request, actor, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            let generation = match outcome {
                ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::AppletPublicBotSurface {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::Present {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation,
                    ..
                } => *governance_generation,
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| {
                    crate::ServiceError::Internal(format!(
                        "invalid exact current-state outcome: {error}"
                    ))
                })?;
        }
        Ok(read)
    }

    pub async fn exact_current_state_for_account(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<ExactCurrentStateReadResponseBody>>
    {
        request.validate().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!(
                "invalid exact current-state request: {error}"
            ))
        })?;
        let read = self
            .store()
            .exact_current_state_for_account(request, account, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            let generation = match outcome {
                ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::AppletPublicBotSurface {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::Present {
                    governance_generation,
                    ..
                }
                | ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation,
                    ..
                } => *governance_generation,
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| {
                    crate::ServiceError::Internal(format!(
                        "invalid exact current-state outcome: {error}"
                    ))
                })?;
        }
        Ok(read)
    }

    /// `ak.self.strand.watch.read.current.v1` at one governing read cut.
    pub async fn strand_watch_current_for_account(
        &self,
        request: &WatchCellKey,
        account: &arkret_wire::AccountId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::SelfExactCurrentRead<WatchCellRead>> {
        let read = self
            .store()
            .strand_watch_current_for_account(request, account, issuer)
            .await?;
        if let coland_storage::SelfExactCurrentRead::Answer(outcome) = &read {
            outcome.validate_for_request(request).map_err(|error| {
                crate::ServiceError::Internal(format!("invalid watch-current outcome: {error}"))
            })?;
        }
        Ok(read)
    }
}

use super::*;

impl AuthorityCommitApplication {
    pub async fn due_join_timeouts(
        &self,
        local: &arkret_wire::DidCoreId,
        after: &str,
    ) -> ServiceResult<
        Vec<(
            arkret_wire::ActorId,
            arkret_wire::RealmId,
            arkret_wire::MlsJoinTimeoutCompensation,
        )>,
    > {
        Ok(self.store().due_join_timeouts(local, after).await?)
    }

    pub async fn resolve_join_finality(
        &self,
        request: &arkret_wire::MlsJoinFinalityRequestBody,
        local: &DidCoreId,
        method: &DidUrl,
        key: &SigningKey,
    ) -> ServiceResult<arkret_wire::MlsJoinFinalityResponseBody> {
        use ed25519_dalek::Signer as _;
        Ok(self
            .store()
            .resolve_join_finality(request, local, method, &|bytes| {
                Ok(arkret_canonical::base64url_encode(
                    key.sign(bytes).to_bytes(),
                ))
            })
            .await?)
    }

    pub async fn compensation_activation(
        &self,
        realm: &arkret_wire::RealmId,
        join: &arkret_wire::StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::MembershipCompensationActivation>> {
        Ok(self.store().compensation_activation(realm, join).await?)
    }

    pub async fn accepted_compensation(
        &self,
        unit: &MembershipCompensationUnitSubmission,
    ) -> ServiceResult<Option<StreamCommit>> {
        Ok(self.store().accepted_compensation(unit).await?)
    }

    pub async fn commit_compensation(
        &self,
        unit: &MembershipCompensationUnitSubmission,
        source: &coland_storage::MembershipCompensationExecutorSource,
        local: &DidCoreId,
        method: DidUrl,
        key: &SigningKey,
        operation: &arkret_wire::LocalOperationId,
    ) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
        let sign = |authority: &CurrentRealmAuthority,
                    head: Option<&CommitStreamHead>,
                    fact: &HistoricalProducerSignerFact,
                    at| {
            build_signed_event_commit(
                &unit.event_submission.event,
                authority,
                head,
                method.clone(),
                key,
                at,
                Some(fact),
            )
            .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
        };
        Ok(self
            .store()
            .commit_compensation(unit, source, local, &sign, operation)
            .await?)
    }

    pub async fn stream_head(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<CommitStreamHead>> {
        Ok(self.store().stream_head(stream_ref).await?)
    }

    pub async fn stream_head_with_committed_at(
        &self,
        stream_ref: &StreamRef,
    ) -> ServiceResult<Option<(CommitStreamHead, Timestamp)>> {
        Ok(self
            .store()
            .stream_head_with_committed_at(stream_ref)
            .await?)
    }

    pub async fn committed_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> ServiceResult<Option<coland_storage::CommittedEventRecord>> {
        Ok(self.store().committed_event(event_id).await?)
    }

    pub async fn committed_event_by_commit_id(
        &self,
        commit_id: &StreamCommitId,
    ) -> ServiceResult<Option<coland_storage::CommittedEventRecord>> {
        Ok(self.store().committed_event_by_commit_id(commit_id).await?)
    }

    pub async fn mimi_mapping_receipt(
        &self,
        id: &arkret_wire::EventId,
    ) -> ServiceResult<
        Option<arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt>,
    > {
        Ok(self.store().mimi_mapping_receipt(id).await?)
    }

    pub async fn current_mimi_room_binding(
        &self,
        room_uri: &arkret_wire::MimiRoomUri,
    ) -> ServiceResult<Option<coland_storage::MimiRoomBindingCurrentRecord>> {
        Ok(self.store().current_mimi_room_binding(room_uri).await?)
    }
}

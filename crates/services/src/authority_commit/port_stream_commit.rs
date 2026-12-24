use super::*;

impl AuthorityCommitApplication {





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

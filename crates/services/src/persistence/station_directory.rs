use super::*;

pub struct StationDirectory<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl StationDirectory<'_> {
    pub async fn stored_service_route_keys(
        &self,
        after: Option<&coland_storage::ServiceRouteStoredKey>,
        limit: usize,
    ) -> crate::ServiceResult<Vec<coland_storage::ServiceRouteStoredKey>> {
        Ok(self
            .persistence
            .service_routes()
            .list_stored_route_keys(after, limit)
            .await?)
    }

    pub async fn stored_service_route_quarantine(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
        limit: usize,
    ) -> crate::ServiceResult<Vec<coland_storage::ServiceResolutionForkEvidence>> {
        Ok(self
            .persistence
            .service_routes()
            .quarantine_evidence(service_id, service_kind, limit)
            .await?)
    }

    pub async fn service_route_cache(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> crate::ServiceResult<Option<arkret_models_identity::VerifiedServiceRoute>> {
        Ok(self
            .persistence
            .service_routes()
            .route_cache(service_id, service_kind)
            .await?)
    }

    pub async fn service_route_method_state(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> crate::ServiceResult<Option<arkret_models_identity::ServiceMethodState>> {
        Ok(self
            .persistence
            .service_routes()
            .method_state(service_id, service_kind)
            .await?)
    }

    pub async fn stored_service_identity(
        &self,
    ) -> crate::ServiceResult<Option<arkret_identity::service_identity::StoredDidCoreIdentity>>
    {
        Ok(self.persistence.service_identity().get().await?)
    }

    pub async fn store_service_identity(
        &self,
        identity: arkret_identity::service_identity::StoredDidCoreIdentity,
    ) -> crate::ServiceResult<()> {
        self.persistence.service_identity().put(identity).await?;
        Ok(())
    }

    pub async fn service_registration(
        &self,
        key: &arkret_models_identity::service_identity::ServiceRegistrationKey,
    ) -> crate::ServiceResult<
        Option<arkret_models_identity::service_identity::ServiceRegistrationResponseBody>,
    > {
        Ok(self
            .persistence
            .webvh()
            .get_service_registration(key)
            .await?)
    }

    pub async fn service_registration_receipts(
        &self,
        service_id: &arkret_wire::DidCoreId,
    ) -> crate::ServiceResult<
        Vec<arkret_models_identity::service_identity::ServiceRegistrationReceipt>,
    > {
        Ok(self
            .persistence
            .webvh()
            .service_registration_receipts(service_id)
            .await?)
    }

    pub async fn retain_service_registration_receipts(
        &self,
        receipts: Vec<arkret_models_identity::service_identity::ServiceRegistrationReceipt>,
    ) -> crate::ServiceResult<()> {
        Ok(self
            .persistence
            .webvh()
            .retain_service_registration_receipts(receipts)
            .await?)
    }

    pub async fn webvh_history(&self, did: &str) -> crate::ServiceResult<Vec<DidLogEvent>> {
        Ok(self
            .persistence
            .webvh()
            .list_log_events(did)
            .await?
            .into_iter()
            .map(|record| DidLogEvent {
                event_digest: record.event_digest,
                did: record.did,
                sequence: record.sequence,
                operation: record.operation,
                created_at: record.created_at,
            })
            .collect())
    }

    /// Append one successor entry to a DID this deployment hosts, comparing the
    /// current head so a concurrent writer cannot be overwritten.
    ///
    /// `commit_service_registration` is inception-only. Everything after it -
    /// authorizing a delegated assertion key, retiring one, moving an endpoint -
    /// arrives here.
    pub async fn commit_webvh_log_operation(
        &self,
        expected_current_head: Option<String>,
        document: DidDocumentState,
        event: DidLogEvent,
        service_identity: Option<coland_storage::ServiceIdentitySuccessor>,
    ) -> crate::ServiceResult<coland_storage::WebvhLogCommitOutcome> {
        let document = coland_storage::WebvhDocumentRecord {
            did: document.did,
            did_document: document.did_document,
            key_log_head: document.key_log_head,
            sequence: document.sequence,
            method_evidence: document.method_evidence,
            fetched_at: document.fetched_at,
            expires_at: document.expires_at,
            updated_at: document.updated_at,
        };
        let event = coland_storage::WebvhLogRecord {
            event_digest: event.event_digest,
            did: event.did,
            sequence: event.sequence,
            operation: event.operation,
            created_at: event.created_at,
        };
        Ok(self
            .persistence
            .webvh()
            .commit_log_operation(expected_current_head, document, event, service_identity)
            .await?)
    }

    pub async fn commit_service_registration(
        &self,
        key: arkret_models_identity::service_identity::ServiceRegistrationKey,
        outcome: arkret_models_identity::service_identity::ServiceRegistrationResponseBody,
        document: DidDocumentState,
        event: DidLogEvent,
    ) -> crate::ServiceResult<ServiceRegistrationCommitResult> {
        let document = coland_storage::WebvhDocumentRecord {
            did: document.did,
            did_document: document.did_document,
            key_log_head: document.key_log_head,
            sequence: document.sequence,
            method_evidence: document.method_evidence,
            fetched_at: document.fetched_at,
            expires_at: document.expires_at,
            updated_at: document.updated_at,
        };
        let event = coland_storage::WebvhLogRecord {
            event_digest: event.event_digest,
            did: event.did,
            sequence: event.sequence,
            operation: event.operation,
            created_at: event.created_at,
        };
        Ok(
            match self
                .persistence
                .webvh()
                .commit_service_registration(key, outcome, document, event)
                .await?
            {
                coland_storage::ServiceRegistrationCommitOutcome::Created(outcome) => {
                    ServiceRegistrationCommitResult::Created(outcome)
                }
                coland_storage::ServiceRegistrationCommitOutcome::Existing(outcome) => {
                    ServiceRegistrationCommitResult::Existing(outcome)
                }
                coland_storage::ServiceRegistrationCommitOutcome::Conflict => {
                    ServiceRegistrationCommitResult::Conflict
                }
            },
        )
    }
}

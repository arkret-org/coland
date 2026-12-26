use super::*;

pub struct RequestReceipts<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl RequestReceipts<'_> {
    pub async fn record_private_preparation(
        &self,
        primary: &coland_storage::IdempotencyRecord,
        context: Option<&coland_storage::IdempotencyRecord>,
    ) -> PersistenceResult<coland_storage::IdempotencyRecord> {
        self.persistence
            .idempotency_keys()
            .record_preparation(primary, context)
            .await
    }

    pub async fn record_erasure_submission(
        &self,
        response: &coland_storage::IdempotencyRecord,
        lookup: Option<&coland_storage::IdempotencyRecord>,
        tenure: Option<&coland_storage::ErasureReceiptTenure>,
    ) -> PersistenceResult<coland_storage::IdempotencyRecord> {
        self.persistence
            .idempotency_keys()
            .record_erasure_submission_at_cut(response, lookup, tenure)
            .await
    }

    pub async fn idempotency_record(
        &self,
        principal_id: &arkret_identifiers::DidCoreId,
        idempotency_key: &str,
    ) -> crate::ServiceResult<Option<coland_storage::IdempotencyRecord>> {
        Ok(self
            .persistence
            .idempotency_keys()
            .get(
                &arkret_wire::ActorId::service(principal_id.clone()),
                crate::jobs::INTERNAL_IDEMPOTENCY_OPERATION,
                idempotency_key,
            )
            .await?)
    }

    pub async fn scoped_idempotency_record(
        &self,
        authenticated_actor: &arkret_wire::ActorId,
        operation: &str,
        idempotency_key: &str,
    ) -> crate::ServiceResult<Option<coland_storage::IdempotencyRecord>> {
        Ok(self
            .persistence
            .idempotency_keys()
            .get(authenticated_actor, operation, idempotency_key)
            .await?)
    }

    pub async fn record_idempotency(
        &self,
        record: &coland_storage::IdempotencyRecord,
    ) -> crate::ServiceResult<()> {
        self.persistence.idempotency_keys().record(record).await?;
        Ok(())
    }

    pub async fn complete_idempotency_reservation(
        &self,
        expected: &coland_storage::IdempotencyRecord,
        completed: &coland_storage::IdempotencyRecord,
    ) -> crate::ServiceResult<bool> {
        Ok(self
            .persistence
            .idempotency_keys()
            .complete_reservation(expected, completed)
            .await?)
    }
}

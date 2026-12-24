use super::*;

pub struct PrivateBackup<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl PrivateBackup<'_> {
    pub async fn prepare_sidecar_backup(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        sidecar: &arkret_wire::RealmId,
    ) -> PersistenceResult<(
        arkret_models_crypto::SidecarBackupSeriesContextResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        self.persistence
            .key_backups()
            .prepare_sidecar_backup(input, sidecar)
            .await
    }

    pub async fn prepare_sidecar_capture(
        &self,
        input: &coland_storage::AccountContentDeliveryInput,
        query: &arkret_models_crypto::account_content_backup::SidecarCapturePrepareQuery,
    ) -> PersistenceResult<(
        arkret_models_crypto::account_content_backup::SidecarCaptureSeriesContextResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        self.persistence
            .key_backups()
            .prepare_sidecar_capture(input, query)
            .await
    }

    pub async fn put_agent_root_backup(
        &self,
        writer: coland_storage::AgentRootBackupWriter<'_>,
        backup: &arkret_models_crypto::KeyBackup,
        idempotency_key: &str,
    ) -> PersistenceResult<arkret_models_crypto::KeysBackupsReplaceResponseBody> {
        self.persistence
            .key_backups()
            .put_agent_root_backup(writer, backup, idempotency_key)
            .await
    }

}

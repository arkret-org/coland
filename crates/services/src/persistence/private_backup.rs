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
        query: &arkret_models_crypto::realm_actor_content_backup::SidecarCapturePrepareQuery,
    ) -> PersistenceResult<(
        arkret_models_crypto::realm_actor_content_backup::SidecarCaptureSeriesContextResponseBody,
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

    pub async fn recover_native_backup_put(
        &self,
        backup: &arkret_models_crypto::KeyBackup,
        credential: &coland_storage::AppletManagedDeviceAuthority,
        effective_scope: &arkret_wire::ScopeRef,
        credential_expires_at: arkret_canonical::Timestamp,
        idempotency_key: &str,
    ) -> PersistenceResult<Option<arkret_models_crypto::RealmActorBackupPutResponseBody>> {
        self.persistence
            .key_backups()
            .recover_native_put(
                backup,
                credential,
                effective_scope,
                credential_expires_at,
                idempotency_key,
            )
            .await
    }

    pub async fn native_backup_head(
        &self,
        context: &coland_storage::RealmActorBackupPutContext,
    ) -> PersistenceResult<(
        arkret_models_crypto::RealmActorBackupSeriesHeadResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        self.persistence.key_backups().native_head(context).await
    }

    pub async fn native_backup_inventory_commits(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
    ) -> PersistenceResult<Vec<arkret_wire::StreamCommit>> {
        self.persistence
            .key_backups()
            .native_inventory_commits(reader)
            .await
    }

    pub async fn native_backup_inventory(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
    ) -> PersistenceResult<arkret_models_applet::RealmActorArchiveInventoryManifest> {
        self.persistence
            .key_backups()
            .native_inventory(reader)
            .await
    }

    pub async fn native_backup_inventory_delivery(
        &self,
        reader: &coland_storage::RealmActorBackupManagerReader,
        manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    ) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        self.persistence
            .key_backups()
            .native_inventory_delivery(reader, manifest)
            .await
    }

    pub async fn commit_native_backup_series(
        &self,
        write: coland_storage::KeyBackupActiveSeriesCommitWrite,
        producer: &coland_storage::AppletEventProducerGuard,
    ) -> PersistenceResult<coland_storage::KeyBackupActiveSeriesCommitOutcome> {
        self.persistence
            .key_backups()
            .commit_native_active_series_pointer(write, producer)
            .await
    }

    pub async fn put_native_backup(
        &self,
        backup: &arkret_models_crypto::KeyBackup,
        context: &coland_storage::RealmActorBackupPutContext,
        sign: coland_storage::RealmActorBackupAdmissionSigner<'_>,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupPutResponseBody> {
        self.persistence
            .key_backups()
            .put_native(backup, context, sign)
            .await
    }

    pub async fn issue_native_backup_unlock(
        &self,
        reader: &coland_storage::RealmActorBackupReader,
        id: &arkret_wire::BackupId,
        request: &arkret_models_crypto::RealmActorBackupIssueUnlockChallengeRequestBody,
        audience: &str,
        service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_models_crypto::RealmActorBackupUnlockChallenge> {
        self.persistence
            .key_backups()
            .issue_native_unlock(reader, id, request, audience, service_id)
            .await
    }

    pub async fn consume_native_backup_unlock(
        &self,
        reader: &coland_storage::RealmActorBackupReader,
        proof: &arkret_models_crypto::KeyBackupUnlockProof,
    ) -> PersistenceResult<(
        arkret_models_applet::KeysBackupsUnlockResponseBody,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        self.persistence
            .key_backups()
            .consume_native_unlock(reader, proof)
            .await
    }
}

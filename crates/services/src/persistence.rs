use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arkret_identifiers::RealmId;
use coland_storage::{PersistenceResult, PersistenceStore};

use crate::delivery::{DeliveryService, ObjectStoragePort};
use crate::events::{RealmDirectoryEntry, RealmDirectoryIndex};
use crate::governance::RuntimeSettingsPort;
use crate::hydration::{
    HydrationProjectionAdapter, hydrate_realm_from_canonical_events,
    hydrate_realms_from_canonical_events,
};
use crate::identity::{DidDocumentState, DidLogEvent, DidResolverPort};
use crate::jobs::RuntimeHealthPort;
use crate::persistence_delivery::build_persistence_delivery_service;
use crate::persistence_events::{PersistenceEventServices, build_persistence_event_services};
use crate::persistence_identity::{
    PersistenceIdentityServices, build_persistence_identity_services,
};
use crate::persistence_operations::{
    PersistenceOperationalServices, build_persistence_operational_services,
};
use crate::projection::ProjectionService;

/// Opaque application-owned handle used by the composition root to install a
/// concrete persistence adapter without exposing the storage registry to HTTP
/// or runtime state.
#[derive(Clone)]
pub struct PersistenceHandle {
    persistence: Arc<dyn PersistenceStore>,
}

mod invite_requests;
pub use invite_requests::InviteRequests;
mod endpoint_authority;
pub use endpoint_authority::EndpointAuthority;
mod consent_requests;
pub use consent_requests::ConsentRequests;
mod mls_admission;
pub use mls_admission::MlsAdmission;
mod private_backup;
pub use private_backup::PrivateBackup;
mod push_handoffs;
pub use push_handoffs::PushHandoffs;
mod request_receipts;
pub use request_receipts::RequestReceipts;
mod device_credentials;
pub use device_credentials::DeviceCredentials;
mod account_lifecycle;
pub use account_lifecycle::AccountLifecycle;
mod principal_directory;
pub use principal_directory::PrincipalDirectory;
mod station_directory;
pub use station_directory::StationDirectory;
mod actor_control;
pub use actor_control::ActorControl;
mod content_authority;
pub use content_authority::ContentAuthority;

impl PersistenceHandle {
    pub fn invite_requests(&self) -> InviteRequests<'_> {
        InviteRequests {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn endpoint_authority(&self) -> EndpointAuthority<'_> {
        EndpointAuthority {
            persistence: self.persistence.as_ref(),
        }
    }
    /// Resolve participants for the submitted candidate before current-account checks.
    pub async fn management_approval_accounts(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
    ) -> coland_storage::PersistenceResult<Vec<arkret_wire::AccountId>> {
        self.persistence
            .agents()
            .management_approval_accounts(event, signatures)
            .await
    }
    /// Match the authenticated actor and exact votes against a committed candidate.
    pub async fn accepted_management_votes(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
        actor: &arkret_wire::ActorId,
    ) -> coland_storage::PersistenceResult<bool> {
        self.persistence
            .agents()
            .accepted_management_votes(event, signatures, actor)
            .await
    }

    pub fn consent_requests(&self) -> ConsentRequests<'_> {
        ConsentRequests {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn mls_admission(&self) -> MlsAdmission<'_> {
        MlsAdmission {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn private_backup(&self) -> PrivateBackup<'_> {
        PrivateBackup {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn push_handoffs(&self) -> PushHandoffs<'_> {
        PushHandoffs {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn request_receipts(&self) -> RequestReceipts<'_> {
        RequestReceipts {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn device_credentials(&self) -> DeviceCredentials<'_> {
        DeviceCredentials {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn account_lifecycle(&self) -> AccountLifecycle<'_> {
        AccountLifecycle {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn principal_directory(&self) -> PrincipalDirectory<'_> {
        PrincipalDirectory {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn station_directory(&self) -> StationDirectory<'_> {
        StationDirectory {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn actor_control(&self) -> ActorControl<'_> {
        ActorControl {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn content_authority(&self) -> ContentAuthority<'_> {
        ContentAuthority {
            persistence: self.persistence.as_ref(),
        }
    }
    pub fn capture_uploads(&self) -> &dyn coland_storage::BlobStore {
        self.persistence.blobs()
    }

    pub(crate) fn authority_commit_store(&self) -> &dyn coland_storage::AuthorityCommitStore {
        self.persistence.authority_commits()
    }

    pub async fn seed_demo_identity(&self) -> crate::ServiceResult<()> {
        let now = arkret_canonical::Timestamp::now();
        let account = coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: arkret_wire::DidCoreId::new("ak:did_core:web:alice.example".to_owned())
                .expect("demo principal id is canonical"),
            station_id: arkret_wire::DidCoreId::new("ak:did_core:web:server.example".to_owned())
                .expect("demo Station id is canonical"),
            localpart: "alice".to_owned(),
            display_name: Some("Alice Example".to_owned()),
            biography: None,
            avatar_blob_ref: None,
            created_at: now,
        };
        self.persistence.accounts().put(&account).await?;
        self.persistence
            .realm_meta()
            .put(
                "ak:realm:AezgkQb6OtCT0VrUyihcuY6ih8wmyafofZG6EmHBpM7e",
                &coland_storage::RealmMetaRecord {
                    owner: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                        account.principal_id,
                        account.station_id,
                    ))
                    .to_string(),
                    deleted: false,
                    discoverability: "public".to_owned(),
                    history_access: "all_history_for_current_members".to_owned(),
                    preview_policy: None,
                    preview_policy_digest: None,
                    asset_privacy_policy: None,
                    asset_privacy_policy_digest: None,
                    encryption_profile: None,
                    plaintext_visible_services: BTreeSet::new(),
                    plaintext_visible_service_classes: BTreeMap::new(),
                    plaintext_visible_service_grants: Vec::new(),
                    created_at: now,
                    updated_at: now,
                },
            )
            .await?;
        Ok(())
    }

    pub fn new<P>(persistence: Arc<P>) -> Self
    where
        P: PersistenceStore + 'static,
    {
        Self { persistence }
    }

    #[doc(hidden)]
    pub fn from_shared(persistence: Arc<dyn PersistenceStore>) -> Self {
        Self { persistence }
    }

    /// Read the immutable device instance captured when a local session was created.
    pub async fn session_device_authorization(
        &self,
        token: &str,
    ) -> PersistenceResult<Option<coland_storage::DeviceRevocationGateSelector>> {
        self.persistence
            .sessions()
            .device_authorization(token)
            .await
    }

    /// Recheck the proof timestamp and atomically reserve its replay key through at least
    /// `expires_at`.
    pub async fn record_dpop_jti_replay(
        &self,
        replay_key: &str,
        proof_iat: arkret_canonical::Timestamp,
        expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .sessions()
            .record_dpop_jti_replay(replay_key, proof_iat, expires_at)
            .await
    }

    /// Atomically claim a federation HTTP signature nonce until `expires_at`.
    pub async fn record_federation_signature_nonce(
        &self,
        source_service_id: &str,
        key_id: &str,
        nonce: &str,
        expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .federation_operations()
            .record_signature_nonce(source_service_id, key_id, nonce, expires_at)
            .await
    }

    pub async fn revoke_local_devices(
        &self,
        account: &arkret_wire::AccountId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize> {
        self.persistence.devices().revoke_account(account, at).await
    }

    /// Server-internal seen-source ledger behind the per-holder new-source
    /// quota (`identity/consent-model.md` section 6.1.1.4). One ledger serves
    /// all three converging surfaces -- private invite delivery,
    /// `ak.self.consent.command.request.v1` and a stranger's first Contact
    /// request -- so a rotated pairwise DID cannot buy a fresh budget on
    /// whichever surface is cheapest. It is reachable only from the admission
    /// chokepoint and from account erasure; no operation projects it onto the
    /// wire.
    pub fn invite_new_source_ledger_store(
        &self,
    ) -> &dyn coland_storage::InviteNewSourceLedgerStore {
        self.persistence.invite_new_source_ledger()
    }

    pub fn event_services(&self) -> PersistenceEventServices {
        build_persistence_event_services(self.persistence.clone())
    }

    pub fn delivery_service(
        &self,
        object_storage: Arc<dyn ObjectStoragePort>,
        push_target_hmac_key: [u8; 32],
    ) -> DeliveryService {
        build_persistence_delivery_service(
            self.persistence.clone(),
            object_storage,
            push_target_hmac_key,
        )
    }

    pub fn identity_services(
        &self,
        did_resolver: Arc<dyn DidResolverPort>,
    ) -> PersistenceIdentityServices {
        build_persistence_identity_services(self.persistence.clone(), did_resolver)
    }

    pub fn operational_services(
        &self,
        runtime_settings: Arc<dyn RuntimeSettingsPort>,
        runtime_health: Arc<dyn RuntimeHealthPort>,
    ) -> PersistenceOperationalServices {
        build_persistence_operational_services(
            self.persistence.clone(),
            runtime_settings,
            runtime_health,
        )
    }

    #[tracing::instrument(skip_all)]
    pub async fn station_counts(&self) -> PersistenceResult<coland_storage::StationCounts> {
        self.persistence.accounts().station_counts().await
    }

    #[tracing::instrument(skip_all)]
    pub async fn media_usage(
        &self,
        station: &arkret_wire::DidCoreId,
        actors_only: bool,
    ) -> PersistenceResult<coland_storage::MediaUsage> {
        self.persistence
            .blobs()
            .media_usage(station, actors_only)
            .await
    }

    #[tracing::instrument(skip_all)]
    pub async fn checkpoint_applet_item(
        &self,
        cursor: &coland_storage::AppletReplayCursor,
        decision: &coland_storage::AppletReplayDecision,
    ) -> PersistenceResult<()> {
        self.persistence
            .applets()
            .checkpoint_transaction_replay(cursor, decision)
            .await
    }

    pub async fn append_applet_signal(
        &self,
        record: coland_storage::SignalRelayRecord,
        cursor: &coland_storage::AppletReplayCursor,
    ) -> PersistenceResult<bool> {
        self.persistence
            .signal_relay()
            .append_with_progress(record, Some(cursor))
            .await
    }

    #[tracing::instrument(skip_all)]
    pub async fn prune_replay_ledgers(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize> {
        self.persistence
            .idempotency_keys()
            .prune_replay_ledgers(now)
            .await
    }

    pub async fn hydrate_realm_directory(&self) -> PersistenceResult<RealmDirectoryIndex> {
        let mut realms = RealmDirectoryIndex::new();
        hydrate_realms_from_canonical_events(self.persistence.as_ref(), &mut realms).await?;
        Ok(realms)
    }

    pub async fn hydrate_realm_directory_entry(
        &self,
        realm_id: &RealmId,
    ) -> PersistenceResult<Option<RealmDirectoryEntry>> {
        let mut realms = RealmDirectoryIndex::new();
        hydrate_realm_from_canonical_events(self.persistence.as_ref(), &mut realms, realm_id)
            .await?;
        Ok(realms.get(realm_id).cloned())
    }

    pub async fn hydrate_projection(
        &self,
        projection: &ProjectionService,
        projection_adapter: &dyn HydrationProjectionAdapter,
    ) -> PersistenceResult<RealmDirectoryIndex> {
        let mut directory = RealmDirectoryIndex::new();
        projection
            .rebuild(
                self.persistence.as_ref(),
                projection_adapter,
                Some(&mut directory),
            )
            .await?;
        Ok(directory)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn shared_for_tests(&self) -> Arc<dyn PersistenceStore> {
        self.persistence.clone()
    }
}

#[async_trait::async_trait]
impl coland_storage::DeviceRevocationStore for PersistenceHandle {
    async fn applet_managed_event_producer(
        &self,
        event: &arkret_wire::Event,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<coland_storage::AppletManagedDeviceAuthority>> {
        self.persistence
            .device_revocations()
            .applet_managed_event_producer(event, now)
            .await
    }

    async fn recheck_applet_managed_device(
        &self,
        expected: &coland_storage::AppletManagedDeviceAuthority,
        metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        signature_expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AppletManagedDeviceAuthority> {
        self.persistence
            .device_revocations()
            .recheck_applet_managed_device(expected, metadata, signature_expires_at)
            .await
    }

    async fn applet_managed_device_authority(
        &self,
        account: &arkret_wire::ActorId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<coland_storage::AppletManagedDeviceAuthority>> {
        self.persistence
            .device_revocations()
            .applet_managed_device_authority(account, device_id, now)
            .await
    }

    async fn applet_managed_actor_active(
        &self,
        actor: &arkret_wire::ActorId,
        applet_id: &arkret_wire::AppletId,
        source_service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool> {
        self.persistence
            .device_revocations()
            .applet_managed_actor_active(actor, applet_id, source_service_id)
            .await
    }

    async fn pcr_device_generation(
        &self,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<coland_storage::PcrDeviceGeneration>> {
        self.persistence
            .device_revocations()
            .pcr_device_generation(account)
            .await
    }
    async fn pcr_device_admission(
        &self,
        account: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_wire::AccountDeviceRevocationAdmissionDecision> {
        self.persistence
            .device_revocations()
            .pcr_device_admission(account, device_id, now)
            .await
    }
    async fn pcr_device_authorization_key(
        &self,
        account: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
    ) -> PersistenceResult<Option<arkret_wire::DidKey>> {
        self.persistence
            .device_revocations()
            .pcr_device_authorization_key(account, device_id)
            .await
    }
    async fn gate_status(
        &self,
        selector: &coland_storage::DeviceRevocationGateSelector,
    ) -> PersistenceResult<coland_storage::DeviceRevocationGateStatus> {
        self.persistence
            .device_revocations()
            .gate_status(selector)
            .await
    }

    async fn list_targets(
        &self,
        selector: &coland_storage::DeviceRevocationGateSelector,
    ) -> PersistenceResult<Vec<coland_storage::DeviceRevocationTargetRecord>> {
        self.persistence
            .device_revocations()
            .list_targets(selector)
            .await
    }

    async fn target_for_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<coland_storage::DeviceRevocationTargetRecord>> {
        self.persistence
            .device_revocations()
            .target_for_event(event_id)
            .await
    }

    async fn linearize_gate(
        &self,
        request: coland_storage::DeviceRevocationGateLinearizationRequest,
    ) -> PersistenceResult<coland_storage::DeviceRevocationGateLinearization> {
        self.persistence
            .device_revocations()
            .linearize_gate(request)
            .await
    }

    async fn commit_revocation(
        &self,
        transition: &coland_storage::DeviceRevocationTransition,
    ) -> PersistenceResult<coland_storage::DeviceRevocationTransitionDecision> {
        self.persistence
            .device_revocations()
            .commit_revocation(transition)
            .await
    }

    async fn pending_cleanup_intents(
        &self,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::DeviceRevocationCleanupIntent>> {
        self.persistence
            .device_revocations()
            .pending_cleanup_intents(limit)
            .await
    }

    async fn complete_material_cleanup(
        &self,
        event_id: &arkret_wire::EventId,
        completed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .device_revocations()
            .complete_material_cleanup(event_id, completed_at)
            .await
    }

    async fn complete_mls_obligation(
        &self,
        event_id: &arkret_wire::EventId,
        completed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .device_revocations()
            .complete_mls_obligation(event_id, completed_at)
            .await
    }
}

/// Let the composition root install the route resolver over the exact same
/// persistence registry as the rest of the application. No route-safety
/// state is copied into an HTTP-local adapter.
#[async_trait::async_trait]
impl coland_storage::ServiceRouteStore for PersistenceHandle {
    async fn list_stored_route_keys(
        &self,
        after: Option<&coland_storage::ServiceRouteStoredKey>,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::ServiceRouteStoredKey>> {
        self.persistence
            .service_routes()
            .list_stored_route_keys(after, limit)
            .await
    }

    async fn quarantine_evidence(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
        limit: usize,
    ) -> PersistenceResult<Vec<coland_storage::ServiceResolutionForkEvidence>> {
        self.persistence
            .service_routes()
            .quarantine_evidence(service_id, service_kind, limit)
            .await
    }

    async fn method_state(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> PersistenceResult<Option<arkret_models_identity::ServiceMethodState>> {
        self.persistence
            .service_routes()
            .method_state(service_id, service_kind)
            .await
    }

    async fn publish_route_cache(
        &self,
        evidence: arkret_models_identity::AuthenticatedServiceResolution,
        route: arkret_models_identity::VerifiedServiceRoute,
    ) -> PersistenceResult<coland_storage::MonotonicRouteWrite> {
        self.persistence
            .service_routes()
            .publish_route_cache(evidence, route)
            .await
    }

    async fn quarantine_fork(
        &self,
        evidence: coland_storage::ServiceResolutionForkEvidence,
    ) -> PersistenceResult<()> {
        self.persistence
            .service_routes()
            .quarantine_fork(evidence)
            .await
    }

    async fn is_quarantined(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> PersistenceResult<bool> {
        self.persistence
            .service_routes()
            .is_quarantined(service_id, service_kind)
            .await
    }

    async fn route_cache(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> PersistenceResult<Option<arkret_models_identity::VerifiedServiceRoute>> {
        self.persistence
            .service_routes()
            .route_cache(service_id, service_kind)
            .await
    }

    async fn evict_route_cache(
        &self,
        service_id: &arkret_wire::DidCoreId,
        service_kind: &str,
    ) -> PersistenceResult<()> {
        self.persistence
            .service_routes()
            .evict_route_cache(service_id, service_kind)
            .await
    }
}

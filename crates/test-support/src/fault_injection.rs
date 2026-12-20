//! Durable-boundary fault injection for fixtures.
//!
//! A crash-consistency fixture needs to interrupt a durable commit at an exact
//! boundary and then prove the retry converges. Coland has one storage
//! implementation, so the interruption is a decorator around the store rather
//! than a second adapter that grows its own injection points.
//!
//! Every point is at a method's entry or exit, which is what makes the
//! decorator equivalent to the adapter-internal checks it replaces. Against a
//! real database the two timings also mean something sharper than they did in
//! memory: `Before` is a crash with the transaction unopened, so nothing may be
//! visible, and `After` is a crash once it has committed, so the retry must be
//! an idempotent replay.

use std::sync::Arc;

use async_trait::async_trait;
use coland_storage::{
    AgentPairingCommitIntent, AgentPrincipalRecord, AgentRuntimeActivation,
    AgentRuntimeApprovalWrite, AgentRuntimeEnqueueOutcome, AgentStore, EnqueueAgentRuntimeMessage,
    EventBatchCommitRequest, EventCommitOutcome, EventCommitRequest, EventCommitUnitOfWork,
    PersistenceError, PersistenceResult, PersistenceStore, ServiceRegistrationCommitOutcome,
    WebvhDocumentRecord, WebvhLogCommitOutcome, WebvhLogRecord, WebvhStore,
};
use parking_lot::Mutex;

/// The durable boundaries a fixture may interrupt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultPoint {
    EventCommit,
    WebvhLogCommit,
    AgentPut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultTiming {
    /// Before the inner call: the commit never reached the database.
    Before,
    /// After the inner call returned: the commit landed and the caller died.
    After,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultPlan {
    pub point: FaultPoint,
    pub timing: FaultTiming,
    pub occurrence: usize,
}

impl FaultPlan {
    #[must_use]
    pub fn new(point: FaultPoint, timing: FaultTiming, occurrence: usize) -> Self {
        assert!(occurrence > 0, "fault occurrence must be positive");
        Self {
            point,
            timing,
            occurrence,
        }
    }
}

#[derive(Debug)]
struct ArmedFault {
    plan: FaultPlan,
    observed: usize,
}

#[derive(Debug, Default)]
pub struct FaultInjector {
    armed: Mutex<Option<ArmedFault>>,
}

impl FaultInjector {
    pub fn arm(&self, plan: FaultPlan) {
        *self.armed.lock() = Some(ArmedFault { plan, observed: 0 });
    }

    pub fn clear(&self) {
        self.armed.lock().take();
    }

    fn check(&self, point: FaultPoint, timing: FaultTiming) -> PersistenceResult<()> {
        let mut armed = self.armed.lock();
        let Some(fault) = armed.as_mut() else {
            return Ok(());
        };
        if fault.plan.point != point || fault.plan.timing != timing {
            return Ok(());
        }
        fault.observed += 1;
        if fault.observed != fault.plan.occurrence {
            return Ok(());
        }
        armed.take();
        Err(PersistenceError::Database(format!(
            "injected {timing:?} failure at {point:?}"
        )))
    }
}

/// A `PersistenceStore` that can fail at named durable boundaries.
pub struct FaultInjectingStore {
    inner: Arc<dyn PersistenceStore>,
    injector: Arc<FaultInjector>,
    webvh: FaultWebvhStore,
    agents: FaultAgentStore,
}

impl FaultInjectingStore {
    #[must_use]
    pub fn new(inner: Arc<dyn PersistenceStore>) -> Self {
        let injector = Arc::new(FaultInjector::default());
        Self {
            webvh: FaultWebvhStore {
                inner: inner.clone(),
                injector: injector.clone(),
            },
            agents: FaultAgentStore {
                inner: inner.clone(),
                injector: injector.clone(),
            },
            inner,
            injector,
        }
    }
}

impl PersistenceStore for FaultInjectingStore {
    fn verify_and_store_remote_endpoint_bundle<'a>(
        &'a self,
        entry: &'a arkret_wire::EndpointAuthBundleEntry,
        account: &'a arkret_wire::AccountId,
        device: &'a arkret_wire::DeviceId,
        authorization: &'a arkret_wire::EventId,
        at: arkret_canonical::Timestamp,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = coland_storage::PersistenceResult<()>> + Send + 'a>,
    > {
        self.inner.verify_and_store_remote_endpoint_bundle(
            entry,
            account,
            device,
            authorization,
            at,
        )
    }
    fn endpoint_auth_bundle_by_id<'a>(
        &'a self,
        id: &'a arkret_wire::EndpointAuthBundleId,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = coland_storage::PersistenceResult<
                        arkret_wire::EndpointAuthBundleEntry,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.inner.endpoint_auth_bundle_by_id(id)
    }
    fn register_endpoint_reconfirmation<'a>(
        &'a self,
        candidate: &'a arkret_wire::EndpointCapabilityProposal,
        at: arkret_canonical::Timestamp,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = coland_storage::PersistenceResult<
                        coland_storage::EndpointReconfirmation,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.inner.register_endpoint_reconfirmation(candidate, at)
    }
    fn endpoint_reconfirmation<'a>(
        &'a self,
        account: &'a arkret_wire::AccountId,
        subject: &'a arkret_wire::EndpointSubject,
        candidate_digest: Option<&'a arkret_wire::Hash>,
        candidate_pop_signature: Option<&'a arkret_wire::Base64UrlString>,
        at: arkret_canonical::Timestamp,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = coland_storage::PersistenceResult<
                        coland_storage::EndpointReconfirmation,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.inner.endpoint_reconfirmation(
            account,
            subject,
            candidate_digest,
            candidate_pop_signature,
            at,
        )
    }
    fn current_endpoint_auth_bundle<'a>(
        &'a self,
        account: &'a arkret_wire::AccountId,
        at: arkret_canonical::Timestamp,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = coland_storage::PersistenceResult<arkret_wire::EndpointAuthBundle>,
                > + Send
                + 'a,
        >,
    > {
        self.inner.current_endpoint_auth_bundle(account, at)
    }
    fn endpoint_auth_bundle<'a>(
        &'a self,
        account: &'a arkret_wire::AccountId,
        authorization: &'a arkret_wire::EventId,
        at: arkret_canonical::Timestamp,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = coland_storage::PersistenceResult<
                        arkret_wire::EndpointAuthBundleEntry,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.inner.endpoint_auth_bundle(account, authorization, at)
    }

    fn authority_commits(&self) -> &dyn coland_storage::AuthorityCommitStore {
        self.inner.authority_commits()
    }

    fn account_device_signer_evidence(
        &self,
    ) -> &dyn coland_storage::AccountDeviceSignerEvidenceStore {
        self.inner.account_device_signer_evidence()
    }

    fn read_cursors(&self) -> &dyn coland_storage::ReadCursorStore {
        self.inner.read_cursors()
    }

    fn actor_private_events(&self) -> &dyn coland_storage::ActorPrivateEventStore {
        self.inner.actor_private_events()
    }
}

#[async_trait]
impl EventCommitUnitOfWork for FaultInjectingStore {
    async fn commit_mls_submission(
        &self,
        request: EventBatchCommitRequest,
        attempt: Option<coland_storage::MlsApprovalAttempt>,
        sign: &coland_storage::MlsAdmissionCommitSigner<'_>,
    ) -> PersistenceResult<coland_storage::MlsSubmissionOutcome> {
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::Before)?;
        let commit = self
            .inner
            .commit_mls_submission(request, attempt, sign)
            .await?;
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::After)?;
        Ok(commit)
    }

    async fn commit_event(
        &self,
        request: EventCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome> {
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::Before)?;
        let outcome = self.inner.commit_event(request).await?;
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::After)?;
        Ok(outcome)
    }

    async fn commit_event_batch(
        &self,
        request: EventBatchCommitRequest,
    ) -> PersistenceResult<EventCommitOutcome> {
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::Before)?;
        let outcome = self.inner.commit_event_batch(request).await?;
        self.injector
            .check(FaultPoint::EventCommit, FaultTiming::After)?;
        Ok(outcome)
    }
}

struct FaultWebvhStore {
    inner: Arc<dyn PersistenceStore>,
    injector: Arc<FaultInjector>,
}

#[async_trait]
impl WebvhStore for FaultWebvhStore {
    async fn get_witness_bytes(&self, did: &str) -> PersistenceResult<Option<Vec<u8>>> {
        self.inner.webvh().get_witness_bytes(did).await
    }
    async fn service_registration_receipts(
        &self,
        service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<arkret_models_identity::service_identity::ServiceRegistrationReceipt>>
    {
        self.inner
            .webvh()
            .service_registration_receipts(service_id)
            .await
    }
    async fn retain_service_registration_receipts(
        &self,
        receipts: Vec<arkret_models_identity::service_identity::ServiceRegistrationReceipt>,
    ) -> PersistenceResult<()> {
        self.inner
            .webvh()
            .retain_service_registration_receipts(receipts)
            .await
    }

    async fn get_document(&self, did: &str) -> PersistenceResult<Option<WebvhDocumentRecord>> {
        self.inner.webvh().get_document(did).await
    }
    async fn get_embedded_webvh_document_by_local_id(
        &self,
        local_id: &str,
        expected_log_url: &str,
    ) -> PersistenceResult<Option<WebvhDocumentRecord>> {
        self.inner
            .webvh()
            .get_embedded_webvh_document_by_local_id(local_id, expected_log_url)
            .await
    }
    async fn put_document(&self, record: WebvhDocumentRecord) -> PersistenceResult<()> {
        self.inner.webvh().put_document(record).await
    }
    async fn append_log_event(&self, event: WebvhLogRecord) -> PersistenceResult<()> {
        self.inner.webvh().append_log_event(event).await
    }
    async fn list_log_events(&self, did: &str) -> PersistenceResult<Vec<WebvhLogRecord>> {
        self.inner.webvh().list_log_events(did).await
    }

    async fn page_log_events(
        &self,
        did: &str,
        after: Option<(u64, &str)>,
        through: Option<u64>,
        limit: u16,
    ) -> PersistenceResult<(u64, Vec<WebvhLogRecord>)> {
        self.inner
            .webvh()
            .page_log_events(did, after, through, limit)
            .await
    }
    async fn ingest_verified_history(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
    ) -> PersistenceResult<WebvhLogCommitOutcome> {
        self.injector
            .check(FaultPoint::WebvhLogCommit, FaultTiming::Before)?;
        let result = self
            .inner
            .webvh()
            .ingest_verified_history(expected_current_head, document)
            .await?;
        self.injector
            .check(FaultPoint::WebvhLogCommit, FaultTiming::After)?;
        Ok(result)
    }

    async fn commit_log_operation(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
        event: WebvhLogRecord,
        service_identity: Option<coland_storage::ServiceIdentitySuccessor>,
    ) -> PersistenceResult<WebvhLogCommitOutcome> {
        self.injector
            .check(FaultPoint::WebvhLogCommit, FaultTiming::Before)?;
        let outcome = self
            .inner
            .webvh()
            .commit_log_operation(expected_current_head, document, event, service_identity)
            .await?;
        self.injector
            .check(FaultPoint::WebvhLogCommit, FaultTiming::After)?;
        Ok(outcome)
    }
    async fn get_service_registration(
        &self,
        key: &arkret_models_identity::service_identity::ServiceRegistrationKey,
    ) -> PersistenceResult<
        Option<arkret_models_identity::service_identity::ServiceRegistrationResponseBody>,
    > {
        self.inner.webvh().get_service_registration(key).await
    }
    async fn commit_service_registration(
        &self,
        key: arkret_models_identity::service_identity::ServiceRegistrationKey,
        outcome: arkret_models_identity::service_identity::ServiceRegistrationResponseBody,
        document: WebvhDocumentRecord,
        event: WebvhLogRecord,
    ) -> PersistenceResult<ServiceRegistrationCommitOutcome> {
        self.inner
            .webvh()
            .commit_service_registration(key, outcome, document, event)
            .await
    }
}

struct FaultAgentStore {
    inner: Arc<dyn PersistenceStore>,
    injector: Arc<FaultInjector>,
}

#[async_trait]
impl AgentStore for FaultAgentStore {
    async fn management_review_event_material(
        &self,
        event: &arkret_wire::Event,
        caller: Option<&arkret_wire::ActorId>,
        signatures: &[arkret_wire::ApprovalSignature],
    ) -> PersistenceResult<coland_storage::ManagementReviewMaterial> {
        self.inner
            .agents()
            .management_review_event_material(event, caller, signatures)
            .await
    }
    async fn management_review_material(
        &self,
        caller: &arkret_wire::ActorId,
        request_id: &str,
        new_signatures: &[arkret_wire::ApprovalSignature],
    ) -> PersistenceResult<coland_storage::ManagementReviewMaterial> {
        self.inner
            .agents()
            .management_review_material(caller, request_id, new_signatures)
            .await
    }
    async fn management_review_request(
        &self,
        caller: &arkret_wire::ActorId,
        request: &coland_storage::management_review::ManagementReviewRequestBody,
        producer: Option<&coland_storage::SelfProducerCommitGuard>,
        current: &coland_storage::ManagementReviewCurrent,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::management_review::ManagementReviewResponseBody> {
        self.inner
            .agents()
            .management_review_request(caller, request, producer, current, at)
            .await
    }
    async fn management_review_status(
        &self,
        caller: &arkret_wire::ActorId,
        request: &coland_storage::management_review::ManagementReviewLookupRequestBody,
        current: &coland_storage::ManagementReviewCurrent,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::management_review::ManagementReviewResponseBody> {
        self.inner
            .agents()
            .management_review_status(caller, request, current, at)
            .await
    }
    async fn management_review_decide(
        &self,
        caller: &arkret_wire::ActorId,
        request: &coland_storage::management_review::ManagementReviewDecisionRequestBody,
        methods: &[coland_storage::ApprovalHistoricalMethod],
        current: &coland_storage::ManagementReviewCurrent,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::management_review::ManagementReviewResponseBody> {
        self.inner
            .agents()
            .management_review_decide(caller, request, methods, current, at)
            .await
    }
    async fn pairing_receipt(
        &self,
        event_id: &str,
    ) -> PersistenceResult<Option<coland_storage::AgentPairingReceipt>> {
        self.inner.agents().pairing_receipt(event_id).await
    }
    async fn qualified_scope_receipt_for_pairing(
        &self,
        agent_id: &str,
        pairing_request_id: &str,
    ) -> PersistenceResult<Option<coland_storage::AgentPairingReceipt>> {
        self.inner
            .agents()
            .qualified_scope_receipt_for_pairing(agent_id, pairing_request_id)
            .await
    }
    async fn pending_pairings_after(
        &self,
        after_id: &str,
        limit: usize,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .pending_pairings_after(after_id, limit)
            .await
    }

    async fn put(&self, record: AgentPrincipalRecord) -> PersistenceResult<()> {
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::Before)?;
        let outcome = self.inner.agents().put(record).await?;
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::After)?;
        Ok(outcome)
    }
    async fn put_pairing_preparation(
        &self,
        record: AgentPrincipalRecord,
        primary: &coland_storage::IdempotencyRecord,
    ) -> PersistenceResult<coland_storage::IdempotencyRecord> {
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::Before)?;
        let result = self
            .inner
            .agents()
            .put_pairing_preparation(record, primary)
            .await?;
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::After)?;
        Ok(result)
    }
    async fn put_accepted_projection(&self, record: AgentPrincipalRecord) -> PersistenceResult<()> {
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::Before)?;
        self.inner.agents().put_accepted_projection(record).await?;
        self.injector
            .check(FaultPoint::AgentPut, FaultTiming::After)?;
        Ok(())
    }
    async fn controller_account(
        &self,
        agent_id: &str,
    ) -> PersistenceResult<Option<arkret_wire::AccountId>> {
        self.inner.agents().controller_account(agent_id).await
    }
    async fn get(&self, agent_id: &str) -> PersistenceResult<Option<AgentPrincipalRecord>> {
        self.inner.agents().get(agent_id).await
    }
    async fn get_by_pairing_request_id(
        &self,
        pairing_request_id: &str,
    ) -> PersistenceResult<Option<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .get_by_pairing_request_id(pairing_request_id)
            .await
    }
    async fn page_for_controller(
        &self,
        controller_principal_id: &str,
        created_through: arkret_canonical::Timestamp,
        after: Option<(arkret_canonical::Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .page_for_controller(controller_principal_id, created_through, after, limit)
            .await
    }

    async fn list_for_controller(
        &self,
        controller_principal_id: &str,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .list_for_controller(controller_principal_id)
            .await
    }
    async fn set_state(
        &self,
        agent_id: &str,
        state: arkret_models_collaboration::agent_operations::AgentLifecycleState,
        changed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.inner
            .agents()
            .set_state(agent_id, state, changed_at)
            .await
    }
    async fn activate_runtime_if_current(
        &self,
        activation: &AgentRuntimeActivation,
    ) -> PersistenceResult<bool> {
        self.inner
            .agents()
            .activate_runtime_if_current(activation)
            .await
    }
    async fn put_pairing_commit_intent_if_compatible(
        &self,
        intent: &AgentPairingCommitIntent,
    ) -> PersistenceResult<Option<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .put_pairing_commit_intent_if_compatible(intent)
            .await
    }
    async fn clear_runtime_approval_notification_if_current(
        &self,
        agent_id: &str,
        approval_request_id: &str,
    ) -> PersistenceResult<bool> {
        self.inner
            .agents()
            .clear_runtime_approval_notification_if_current(agent_id, approval_request_id)
            .await
    }
    async fn put_runtime_approval_if_compatible(
        &self,
        write: &AgentRuntimeApprovalWrite,
    ) -> PersistenceResult<Option<AgentPrincipalRecord>> {
        self.inner
            .agents()
            .put_runtime_approval_if_compatible(write)
            .await
    }
    async fn enqueue_runtime_message_if_current(
        &self,
        command: &EnqueueAgentRuntimeMessage,
    ) -> PersistenceResult<AgentRuntimeEnqueueOutcome> {
        self.inner
            .agents()
            .enqueue_runtime_message_if_current(command)
            .await
    }
}

impl coland_storage::IdentityStoreRegistry for FaultInjectingStore {
    fn accounts(&self) -> &dyn coland_storage::AccountStore {
        self.inner.accounts()
    }
    fn account_localparts(&self) -> &dyn coland_storage::AccountLocalpartStore {
        self.inner.account_localparts()
    }
    fn account_lifecycle(&self) -> &dyn coland_storage::AccountLifecycleStore {
        self.inner.account_lifecycle()
    }
    fn sessions(&self) -> &dyn coland_storage::SessionStore {
        self.inner.sessions()
    }
    fn account_data(&self) -> &dyn coland_storage::AccountDataStore {
        self.inner.account_data()
    }
    fn contacts(&self) -> &dyn coland_storage::ContactStore {
        self.inner.contacts()
    }
    fn contact_verified_mirrors(&self) -> &dyn coland_storage::ContactVerifiedMirrorStore {
        self.inner.contact_verified_mirrors()
    }
    fn invite_receive_policies(&self) -> &dyn coland_storage::InviteReceivePolicyStore {
        self.inner.invite_receive_policies()
    }
    fn invite_locators(&self) -> &dyn coland_storage::InviteLocatorStore {
        self.inner.invite_locators()
    }
    fn invite_new_source_ledger(&self) -> &dyn coland_storage::InviteNewSourceLedgerStore {
        self.inner.invite_new_source_ledger()
    }
    fn consent_request_quarantine(&self) -> &dyn coland_storage::ConsentRequestQuarantineStore {
        self.inner.consent_request_quarantine()
    }

    fn consent_current(&self) -> &dyn coland_storage::ConsentCurrentStore {
        self.inner.consent_current()
    }
    fn mimi_consent_correlations(&self) -> &dyn coland_storage::MimiConsentCorrelationStore {
        self.inner.mimi_consent_correlations()
    }
    fn realm_meta(&self) -> &dyn coland_storage::RealmMetaStore {
        self.inner.realm_meta()
    }
    fn messages(&self) -> &dyn coland_storage::MessageStore {
        self.inner.messages()
    }
    fn member_identity(&self) -> &dyn coland_storage::MemberIdentityStore {
        self.inner.member_identity()
    }
    fn blobs(&self) -> &dyn coland_storage::BlobStore {
        self.inner.blobs()
    }
    fn devices(&self) -> &dyn coland_storage::DeviceInventoryStore {
        self.inner.devices()
    }
    fn device_revocations(&self) -> &dyn coland_storage::DeviceRevocationStore {
        self.inner.device_revocations()
    }
}

impl coland_storage::FederationGovernanceStoreRegistry for FaultInjectingStore {
    fn federation_outbox(&self) -> &dyn coland_storage::FederationOutboxStore {
        self.inner.federation_outbox()
    }
    fn handle_releases(&self) -> &dyn coland_storage::HandleReleaseStore {
        self.inner.handle_releases()
    }
    fn retention_policies(&self) -> &dyn coland_storage::RetentionPolicyStore {
        self.inner.retention_policies()
    }
    fn retention_tombstones(&self) -> &dyn coland_storage::RetentionTombstoneStore {
        self.inner.retention_tombstones()
    }
    fn organizations(&self) -> &dyn coland_storage::OrganizationStore {
        self.inner.organizations()
    }
    fn organization_registrations(&self) -> &dyn coland_storage::OrganizationRegistrationStore {
        self.inner.organization_registrations()
    }
    fn realm_organizations(&self) -> &dyn coland_storage::RealmOrganizationStore {
        self.inner.realm_organizations()
    }
    fn realm_organization_statements(
        &self,
    ) -> &dyn coland_storage::RealmOrganizationStatementStore {
        self.inner.realm_organization_statements()
    }
    fn audit(&self) -> &dyn coland_storage::AuditStore {
        self.inner.audit()
    }
}

impl coland_storage::DeliveryPolicyStoreRegistry for FaultInjectingStore {
    fn federation_operations(&self) -> &dyn coland_storage::FederationOperationsStore {
        self.inner.federation_operations()
    }
    fn push_devices(&self) -> &dyn coland_storage::PushDeviceStore {
        self.inner.push_devices()
    }
    fn push_registration_handoffs(&self) -> &dyn coland_storage::PushRegistrationHandoffStore {
        self.inner.push_registration_handoffs()
    }
    fn signal_relay(&self) -> &dyn coland_storage::SignalRelayStore {
        self.inner.signal_relay()
    }
    fn policy_documents(&self) -> &dyn coland_storage::PolicyDocumentStore {
        self.inner.policy_documents()
    }
    fn recovery_policies(&self) -> &dyn coland_storage::RecoveryPolicyStore {
        self.inner.recovery_policies()
    }
    fn actor_profiles(&self) -> &dyn coland_storage::ActorProfileStore {
        self.inner.actor_profiles()
    }
    fn recovery_sessions(&self) -> &dyn coland_storage::RecoverySessionStore {
        self.inner.recovery_sessions()
    }
    fn security_transactions(&self) -> &dyn coland_storage::SecurityTransactionStore {
        self.inner.security_transactions()
    }
    fn webvh(&self) -> &dyn coland_storage::WebvhStore {
        &self.webvh
    }
    fn service_identity(&self) -> &dyn coland_storage::ServiceIdentityStore {
        self.inner.service_identity()
    }
}

impl coland_storage::EventProjectionStoreRegistry for FaultInjectingStore {
    fn events(&self) -> &dyn coland_storage::EventStore {
        self.inner.events()
    }
    fn projection_events(&self) -> &dyn coland_storage::ProjectionEventStore {
        self.inner.projection_events()
    }
    fn applets(&self) -> &dyn coland_storage::AppletStore {
        self.inner.applets()
    }
    fn device_messages(&self) -> &dyn coland_storage::DeviceMessageStore {
        self.inner.device_messages()
    }
    fn key_backups(&self) -> &dyn coland_storage::KeyBackupStore {
        self.inner.key_backups()
    }
    fn object_current_snapshot(&self) -> &dyn coland_storage::ObjectCurrentSnapshotStore {
        self.inner.object_current_snapshot()
    }
    fn relation_current_states(&self) -> &dyn coland_storage::RelationCurrentStateStore {
        self.inner.relation_current_states()
    }
    fn capability_grant_current_states(
        &self,
    ) -> &dyn coland_storage::CapabilityGrantCurrentStateStore {
        self.inner.capability_grant_current_states()
    }

    fn invite_current_states(&self) -> &dyn coland_storage::InviteCurrentStateStore {
        self.inner.invite_current_states()
    }
    fn publication_evidence(&self) -> &dyn coland_storage::PublicationEvidenceStore {
        self.inner.publication_evidence()
    }
}

impl coland_storage::MlsAgentStoreRegistry for FaultInjectingStore {
    fn mls_key_packages(&self) -> &dyn coland_storage::MlsKeyPackageStore {
        self.inner.mls_key_packages()
    }
    fn mls_groups(&self) -> &dyn coland_storage::MlsGroupCurrentStore {
        self.inner.mls_groups()
    }
    fn agent_participation(&self) -> &dyn coland_storage::AgentParticipationStore {
        self.inner.agent_participation()
    }
    fn agents(&self) -> &dyn coland_storage::AgentStore {
        &self.agents
    }
    fn agent_membership_cascades(&self) -> &dyn coland_storage::AgentMembershipCascadeStore {
        self.inner.agent_membership_cascades()
    }

    fn sidecars(&self) -> &dyn coland_storage::SidecarStore {
        self.inner.sidecars()
    }
    fn notifications(&self) -> &dyn coland_storage::NotificationStore {
        self.inner.notifications()
    }
}

impl coland_storage::SyncStoreRegistry for FaultInjectingStore {
    fn sync_cursors(&self) -> &dyn coland_storage::SyncCursorStore {
        self.inner.sync_cursors()
    }
    fn idempotency_keys(&self) -> &dyn coland_storage::IdempotencyStore {
        self.inner.idempotency_keys()
    }
    fn websocket_auth(&self) -> &dyn coland_storage::WebsocketAuthStore {
        self.inner.websocket_auth()
    }
    fn account_status_replicas(&self) -> &dyn coland_storage::AccountStatusReplicaStore {
        self.inner.account_status_replicas()
    }
}

impl coland_storage::ResolutionStoreRegistry for FaultInjectingStore {
    fn principal_resolutions(&self) -> &dyn coland_storage::PrincipalResolutionStore {
        self.inner.principal_resolutions()
    }
    fn service_routes(&self) -> &dyn coland_storage::ServiceRouteStore {
        self.inner.service_routes()
    }
}

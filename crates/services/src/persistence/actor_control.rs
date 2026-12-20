use super::*;

pub struct ActorControl<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl ActorControl<'_> {
    /// Classify one producer-verified read cursor advance and store its
    /// account-private winner (`ak.private.read_cursor.v1`).
    pub async fn advance_read_cursor(
        &self,
        advance: &coland_storage::ReadCursorAdvance,
    ) -> PersistenceResult<coland_storage::ReadCursorAdvanceOutcome> {
        self.persistence.read_cursors().advance(advance).await
    }

    /// Admit one producer-verified actor-private account-data Event and its
    /// holder CAS in one private transaction.
    pub async fn admit_actor_private_account_data(
        &self,
        admission: &coland_storage::ActorPrivateAccountDataAdmission,
    ) -> PersistenceResult<coland_storage::ActorPrivateAccountDataOutcome> {
        self.persistence
            .account_data()
            .admit_actor_private_event(admission)
            .await
    }

    /// Admit one producer-verified Event of the generic actor-private submit
    /// operation into its owner's private store with the exact-retry ledger.
    pub async fn submit_actor_private_event(
        &self,
        submission: &coland_storage::ActorPrivateEventSubmission,
    ) -> PersistenceResult<coland_storage::ActorPrivateEventSubmitResult> {
        let store = self.persistence.actor_private_events();
        if matches!(
            submission.effect,
            coland_storage::ActorPrivateEventEffect::DevicePushRoute(_)
        ) {
            store.replay(submission).await
        } else {
            store.submit(submission).await
        }
    }

    /// The owner's durable read cursor winners.
    pub async fn read_cursor_winners(
        &self,
        owner: &arkret_wire::AccountId,
        realm_id: Option<&RealmId>,
    ) -> PersistenceResult<Vec<arkret_models_collaboration::objects::read_receipts::ReadCursorMarker>>
    {
        self.persistence.read_cursors().list(owner, realm_id).await
    }

    /// Admit one holder-signed Actor Profile Event through its PCR unit.
    pub async fn admit_actor_profile(
        &self,
        write: coland_storage::ActorProfileAdmissionWrite,
    ) -> PersistenceResult<coland_storage::ActorProfileAdmissionOutcome> {
        self.persistence.actor_profiles().admit_profile(write).await
    }

    pub async fn admit_owned_agent_provision(
        &self,
        write: coland_storage::OwnedAgentProvisionAdmissionWrite,
    ) -> PersistenceResult<coland_storage::IdempotencyRecord> {
        self.persistence
            .actor_profiles()
            .admit_owned_agent_provision(write)
            .await
    }

    /// Admit one controller-signed `ak.agent.provision` through its
    /// controller-PCR unit.
    pub async fn admit_agent_provision(
        &self,
        write: coland_storage::AgentProvisionAdmissionWrite,
    ) -> PersistenceResult<coland_storage::AgentProvisionAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_agent_provision(write)
            .await
    }

    pub async fn organization_pcr_genesis_original(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
        source: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        self.persistence
            .actor_profiles()
            .organization_pcr_genesis_original(request, source)
            .await
    }

    /// Admit one independently authorized Organization PCR create through its native unit.
    pub async fn admit_organization_pcr_genesis(
        &self,
        write: coland_storage::OrganizationPcrGenesisAdmissionWrite,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        self.persistence
            .actor_profiles()
            .admit_organization_pcr_genesis(write)
            .await
    }

    /// Admit one controller-executed Agent PCR genesis through its unit.
    pub async fn admit_agent_pcr_genesis(
        &self,
        write: coland_storage::AgentPcrGenesisAdmissionWrite,
    ) -> PersistenceResult<coland_storage::AgentPcrGenesisAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_agent_pcr_genesis(write)
            .await
    }

    /// Admit one controller-executed Agent PCR control Event through its unit.
    pub async fn admit_agent_control_event(
        &self,
        write: coland_storage::AgentControlAdmissionWrite,
    ) -> PersistenceResult<coland_storage::AgentControlAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_agent_control_event(write)
            .await
    }

    /// Admit a same-key replacement without bypassing fresh-key pairing.
    pub async fn admit_agent_same_key_renewal(
        &self,
        write: coland_storage::AgentControlAdmissionWrite,
        origin: Option<coland_storage::AgentControlOriginSource>,
    ) -> PersistenceResult<coland_storage::AgentControlAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_agent_same_key_renewal(write, origin)
            .await
    }

    /// Retain a prepared origin only with the accepted Agent control Event.
    pub async fn admit_agent_control_event_with_origin(
        &self,
        write: coland_storage::AgentControlAdmissionWrite,
        origin: Option<coland_storage::AgentControlOriginSource>,
    ) -> PersistenceResult<coland_storage::AgentControlAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_agent_control_event_with_origin(write, origin)
            .await
    }

    /// Return the current derived control Commit id of an Agent PCR.
    pub async fn agent_control_commit_id(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommitId>> {
        self.persistence
            .actor_profiles()
            .agent_control_commit_id(realm_id)
            .await
    }

    /// Admit one issuer-signed accountability grant through its PCR unit.
    pub async fn admit_accountability_grant(
        &self,
        write: coland_storage::AccountabilityGrantAdmissionWrite,
    ) -> PersistenceResult<coland_storage::AccountabilityGrantAdmissionOutcome> {
        self.persistence
            .actor_profiles()
            .admit_accountability_grant(write)
            .await
    }

    /// The account's current PCR Actor Profile with its exact Event and Commit.
    pub async fn current_actor_profile(
        &self,
        account: &arkret_wire::AccountId,
    ) -> PersistenceResult<Option<coland_storage::ActorProfileResultRecord>> {
        self.persistence
            .actor_profiles()
            .current_profile(account)
            .await
    }

    /// Whether a committed `identity_accountability` record verifies the
    /// `(issuer, subject)` endorsement at `at`.
    pub async fn accountability_verified_at(
        &self,
        issuer_id: &arkret_wire::DidCoreId,
        subject_id: &arkret_wire::DidCoreId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .actor_profiles()
            .accountability_verified_at(issuer_id, subject_id, at)
            .await
    }
}

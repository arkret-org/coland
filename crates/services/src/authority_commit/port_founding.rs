use super::*;

impl AuthorityCommitApplication {
    pub async fn ordinary_realm_bootstrap_replay(
        &self,
        submission: &OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: &[u8],
    ) -> ServiceResult<Option<Vec<arkret_wire::StreamCommit>>> {
        Ok(self
            .store()
            .ordinary_realm_bootstrap_replay(submission, exact_request_body)
            .await?)
    }

    /// Install an ordinary Realm genesis unit through one durable authority
    /// transaction. The caller must first perform session, producer-proof,
    /// policy and MLS validation and construct every signed Commit; the store
    /// enforces the ordered unit and exact-byte replay under one DB lock.
    pub async fn admit_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        queued_at: Timestamp,
    ) -> ServiceResult<OrdinaryRealmBootstrapCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid ordinary Realm bootstrap unit: {error}"))
        })?;
        Ok(self
            .store()
            .admit_ordinary_realm_bootstrap_unit(unit, queued_at)
            .await?)
    }

    /// Commit a self bootstrap only while every signed Event still has its
    /// preflight producer authorization at the durable admission cut.
    pub async fn admit_self_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        producer_guards: &[SelfProducerCommitGuard],
        queued_at: Timestamp,
    ) -> ServiceResult<OrdinaryRealmBootstrapCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid ordinary Realm bootstrap unit: {error}"))
        })?;
        if producer_guards.len() != unit.transactions.len() {
            return Err(ServiceError::SchemaViolation(
                "ordinary Realm bootstrap requires one producer guard per Event".to_owned(),
            ));
        }
        Ok(self
            .store()
            .admit_self_ordinary_realm_bootstrap_unit(unit, producer_guards, queued_at)
            .await?)
    }

    pub async fn direct_forward_intent(
        &self,
        intent: &coland_storage::DirectForwardKey,
        candidate: Option<&[u8]>,
    ) -> ServiceResult<Option<Vec<u8>>> {
        Ok(self
            .store()
            .direct_forward_intent(intent, candidate)
            .await?)
    }

    pub async fn direct_forward_replay(
        &self,
        origin: &coland_storage::DirectForwardKey,
    ) -> ServiceResult<Option<[arkret_wire::StreamCommit; 4]>> {
        Ok(self.store().direct_forward_replay(origin).await?)
    }

    pub async fn admit_forwarded_direct_founding(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        admission: &coland_storage::DirectForwardAdmission,
        queued_at: Timestamp,
    ) -> ServiceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        Ok(self
            .store()
            .admit_forwarded_direct_founding(unit, admission, queued_at)
            .await?)
    }

    /// Admit a prepared Direct Conversation founding unit in one transaction.
    pub async fn admit_self_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        producer_guards: &[SelfProducerCommitGuard; 4],
        queued_at: Timestamp,
    ) -> ServiceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        Ok(self
            .store()
            .admit_self_direct_conversation_founding_unit(unit, producer_guards, queued_at)
            .await?)
    }

    pub async fn materialize_peer_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        evidence: &arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
        local_station: &arkret_wire::DidCoreId,
        received_at: Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::AggregateAcceptanceStatus> {
        Ok(self
            .store()
            .materialize_peer_direct_conversation_founding_unit(
                unit,
                evidence,
                bundles,
                local_station,
                received_at,
            )
            .await?)
    }

    /// The Direct Conversation admission table's verdict for `event` at one
    /// read-only cut of its Realm.
    pub async fn direct_conversation_admission(
        &self,
        event: &Event,
    ) -> ServiceResult<coland_storage::DirectConversationAdmissionCut> {
        Ok(self.store().direct_conversation_admission(event).await?)
    }

    pub async fn direct_conversation_pending_peer_claim_query(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> ServiceResult<Option<coland_storage::DirectConversationPendingPeerClaimQuery>> {
        Ok(self
            .store()
            .direct_conversation_pending_peer_claim_query(realm_id)
            .await?)
    }

    /// Atomically publish both PCR genesis Events and Commits, the identity
    /// resolution current result and the founding device current result.
    pub async fn admit_pcr_genesis_unit(
        &self,
        unit: &PcrGenesisCommitUnit,
        queued_at: Timestamp,
    ) -> ServiceResult<PcrGenesisCommitOutcome> {
        unit.validate().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid PCR genesis unit: {error}"))
        })?;
        Ok(self.store().admit_pcr_genesis_unit(unit, queued_at).await?)
    }

    /// Resolve an exact durable retry even after lease expiry. A reused key
    /// with different bytes conflicts independently of account uniqueness.
    pub async fn pcr_genesis_replay(
        &self,
        submission: &PcrGenesisAdmissionInput,
        exact_request_body: &[u8],
    ) -> ServiceResult<
        Option<arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody>,
    > {
        submission
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        if serde_json::from_slice::<PcrGenesisAdmissionInput>(exact_request_body)
            .ok()
            .as_ref()
            != Some(submission)
        {
            return Err(ServiceError::SchemaViolation(
                "PCR genesis exact request bytes differ from parsed submission".to_owned(),
            ));
        }
        Ok(self
            .store()
            .pcr_genesis_replay(submission, exact_request_body)
            .await?)
    }

    pub async fn admit_accepted_device_authorization(
        &self,
        event: &Event,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<AuthorityEventAdmissionOutcome> {
        event.validate_for_submit_structural().map_err(|error| {
            ServiceError::SchemaViolation(format!("invalid producer Event: {error}"))
        })?;
        if let Some(record) = self.store().committed_event(&event.event_id).await? {
            if record.event != *event {
                return Err(ServiceError::Conflict(format!(
                    "{}: event_id is already committed with different canonical content",
                    coland_storage::ConflictCode::DuplicateConflict
                )));
            }
            return Ok(AuthorityEventAdmissionOutcome::Duplicate(record.commit));
        }
        let Some(authority) = self
            .store()
            .current_authority(
                &event
                    .require_realm_id()
                    .map_err(|e| crate::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
        else {
            return Ok(AuthorityEventAdmissionOutcome::NotCurrentAuthority);
        };
        if &authority.service_id != local_service_id {
            return Ok(AuthorityEventAdmissionOutcome::NotCurrentAuthority);
        }
        let transaction = self
            .prepare_self_event_transaction(
                event,
                local_service_id,
                verification_method,
                signing_key,
                committed_at,
            )
            .await?;
        Ok(
            match self
                .store()
                .admit_accepted_device_authorization(&transaction, committed_at)
                .await?
            {
                coland_storage::AcceptedDeviceAuthorizationOutcome::Committed(commit) => {
                    AuthorityEventAdmissionOutcome::Committed(commit)
                }
                coland_storage::AcceptedDeviceAuthorizationOutcome::Duplicate(commit) => {
                    AuthorityEventAdmissionOutcome::Duplicate(commit)
                }
            },
        )
    }
}

use super::*;

impl AuthorityCommitApplication {
    pub async fn applet_managed_membership_events(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .applet_managed_membership_events(realm, applet, service)
            .await?)
    }

    pub async fn applet_realm_actor_creations(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: Option<&arkret_wire::DidCoreId>,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        Ok(self
            .store()
            .applet_realm_actor_creations(realm, applet, service)
            .await?)
    }

    pub async fn realm_actor_creation_replay(
        &self,
        event: &Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_creation_replay(event, digest, governor)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_creation(
        &self,
        event: &Event,
        producer: &coland_storage::AppletEventProducerGuard,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_creation_replay(event, digest, local_service_id)
            .await?
        {
            return Ok(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_service_signer_fact(event, producer, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_creation(&transaction, producer, prepared, digest)
            .await?)
    }

    pub async fn realm_actor_recovery_replay(
        &self,
        event: &Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_recovery_replay(event, digest, governor)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_recovery(
        &self,
        event: &Event,
        producer: &coland_storage::AppletEventProducerGuard,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_recovery_replay(event, digest, local_service_id)
            .await?
        {
            return Ok(AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_service_signer_fact(event, producer, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_recovery(&transaction, producer, publication, digest)
            .await?)
    }

    pub async fn sweep_realm_actor_device_revocations(
        &self,
        governor: &DidCoreId,
    ) -> ServiceResult<usize> {
        Ok(self
            .store()
            .sweep_realm_actor_device_revocations(governor)
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_owner_control(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        publication: Option<&arkret_models_identity::ResolutionCommitment>,
        manager: Option<&coland_storage::AppletEventProducerGuard>,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        event
            .validate_for_submit_structural()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        if let Some(commit) = self
            .store()
            .realm_actor_control_replay(event, carrier, digest)
            .await?
        {
            return Ok(AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                commit,
            });
        }
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_owner_control(
                &transaction,
                carrier,
                publication,
                manager,
                prepared,
                digest,
            )
            .await?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission binds the complete original producer, request and current authority cut."
    )]
    pub async fn admit_realm_actor_profile(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        at: Timestamp,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(self
            .store()
            .admit_realm_actor_profile(&transaction, carrier, prepared, request_digest)
            .await?)
    }

    pub async fn admit_applet_managed_device_authorization(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        local_service_id: &DidCoreId,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<AuthorityEventAdmissionOutcome> {
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let fact = self
            .store()
            .prepare_realm_actor_control_signer_fact(event, at)
            .await?;
        let transaction = self
            .prepare_self_event_transaction_with_signer_fact(
                event,
                local_service_id,
                verification_method,
                signing_key,
                at,
                Some(&fact),
            )
            .await?;
        Ok(
            match self
                .store()
                .admit_applet_managed_device_authorization(&transaction, carrier, request_digest)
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

    pub async fn agent_owner_direct_scope(
        &self,
        realm: &arkret_wire::RealmId,
        agent: &arkret_wire::AccountId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .agent_owner_direct_scope(realm, agent, controller)
            .await?)
    }

    pub async fn current_agent_result(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_wire::CurrentSelector,
    ) -> ServiceResult<Option<arkret_wire::CurrentState>> {
        Ok(self
            .store()
            .current_agent_result(realm_id, selector)
            .await?)
    }
}

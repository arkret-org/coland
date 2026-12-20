use super::*;

impl AuthorityCommitApplication {
    pub async fn require_accepted_organization_hosting_account(
        &self,
        account: &arkret_wire::AccountId,
        hosting: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_wire::RealmId> {
        Ok(self
            .store()
            .require_accepted_organization_hosting_account(account, hosting)
            .await?)
    }

    pub async fn prepare_organization_hosting_device(
        &self,
        original: &EventAdmissionSubmission,
        hosting: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<coland_storage::PreparedAccountDeviceForwardSource>> {
        Ok(self
            .store()
            .prepare_organization_hosting_device(original, hosting)
            .await?)
    }

    pub async fn account_device_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> ServiceResult<Option<AccountDeviceHistoricalSignerFact>> {
        Ok(self
            .store()
            .account_device_signer_fact(event, commit)
            .await?)
    }

    pub async fn prepare_realm_device_signer_fact(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact>
    {
        Ok(self
            .store()
            .prepare_realm_device_signer_fact(event, at)
            .await?)
    }

    pub async fn prepare_account_device_signer_fact(
        &self,
        event: &Event,
        admitted_at: Timestamp,
    ) -> ServiceResult<Option<AccountDeviceHistoricalSignerFact>> {
        Ok(self
            .store()
            .prepare_account_device_signer_fact(event, admitted_at)
            .await?)
    }

    pub async fn producer_signer_fact(
        &self,
        event: &Event,
        commit: &StreamCommit,
    ) -> ServiceResult<Option<HistoricalProducerSignerFact>> {
        Ok(self.store().producer_signer_fact(event, commit).await?)
    }

    pub async fn preflight_applet_transaction(
        &self,
        events: &[Event],
        replay: &coland_storage::AppletTransactionReplayRecord,
        guard: &coland_storage::AppletEventProducerGuard,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .preflight_applet_transaction(events, replay, guard)
            .await?)
    }

    pub async fn prepare_service_signer_fact(
        &self,
        event: &Event,
        guard: &coland_storage::AppletEventProducerGuard,
        at: Timestamp,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact> {
        Ok(self
            .store()
            .prepare_service_signer_fact(event, guard, at)
            .await?)
    }

    /// Admit one `accepted_device` authorization relayed by this Station's
    /// Account Authority through the registered accepted-device unit.
    ///
    /// An exact retry of an accepted Event returns its stored Commit before
    /// any authority read; the unit itself rechecks the approving device,
    /// generation, target history and every signature at the locked PCR cut.
    pub async fn realm_actor_control_replay(
        &self,
        event: &Event,
        carrier: &coland_storage::AppletControlCarrier,
        request_digest: &arkret_wire::Hash,
    ) -> ServiceResult<Option<StreamCommit>> {
        Ok(self
            .store()
            .realm_actor_control_replay(event, carrier, request_digest)
            .await?)
    }

    pub async fn read_realm_actor_material(
        &self,
        request: &arkret_models_applet::RealmActorMaterialRequestBody,
        caller: &coland_storage::RealmActorMaterialCaller,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<arkret_models_applet::RealmActorMaterialResponseBody> {
        let sign = |body: &arkret_models_applet::RealmActorMaterialSignatureInput| {
            let signature = arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))?;
            Ok(body.clone().into_signed(signature))
        };
        Ok(self
            .store()
            .read_realm_actor_material(request, caller, governor, &sign)
            .await?)
    }

    pub async fn resolve_applet_ghost(
        &self,
        query: &arkret_models_applet::AppletGhostLookupQuery,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        method: &arkret_wire::DidUrl,
        expires_at: arkret_canonical::Timestamp,
        governor: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_models_applet::AppletGhostLookupResponseBody> {
        Ok(self
            .store()
            .resolve_applet_ghost(query, service, document, method, expires_at, governor)
            .await?)
    }

    pub async fn read_realm_ghost_material(
        &self,
        request: &arkret_models_applet::RealmGhostMaterialRequestBody,
        account: &arkret_wire::AccountId,
        expires_at: arkret_canonical::Timestamp,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<arkret_models_applet::RealmGhostMaterialResponseBody> {
        let sign = |body: &arkret_models_applet::RealmGhostMaterialSignatureInput| {
            arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .read_realm_ghost_material(request, account, expires_at, governor, &sign)
            .await?)
    }

    pub async fn prepare_applet_authoring_completion(
        &self,
        completion: &coland_storage::AppletAuthoringCompletion,
        governor: &DidCoreId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
    ) -> ServiceResult<coland_storage::AppletAuthoringCompletion> {
        let sign = |body: &arkret_models_applet::RealmActorMaterialSignatureInput| {
            let signature = arkret_signatures::detached_object::sign_detached_object(
                body,
                DetachedSignatureContext::RealmActorMaterial,
                verification_method.clone(),
                body.issued_at,
                signing_key,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))?;
            Ok(body.clone().into_signed(signature))
        };
        let delivery_key_digest = arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&serde_json::json!({
            "verification_method":verification_method,
            "public_key":arkret_canonical::base64url_encode(signing_key.verifying_key().as_bytes()),
        })).map_err(|error| ServiceError::Internal(error.to_string()))?)
            .map_err(|error| ServiceError::Internal(error.to_string()))?;
        Ok(self
            .store()
            .prepare_applet_authoring_completion(completion, governor, &delivery_key_digest, &sign)
            .await?)
    }

    pub async fn applet_registration_for_event(
        &self,
        event: &arkret_wire::Event,
    ) -> ServiceResult<arkret_models_applet::AppletRegistrationPayload> {
        Ok(self.store().applet_registration_for_event(event).await?)
    }

    pub async fn applet_registration(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> ServiceResult<arkret_models_applet::AppletRegistrationPayload> {
        Ok(self
            .store()
            .applet_registration(realm, applet, service)
            .await?)
    }

    pub async fn realm_actor_control_carrier(
        &self,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        governor: &DidCoreId,
    ) -> ServiceResult<coland_storage::AppletControlCarrier> {
        Ok(self
            .store()
            .realm_actor_control_carrier(metadata, governor)
            .await?)
    }

    pub async fn recheck_realm_actor_control(
        &self,
        expected: &coland_storage::AppletControlCarrier,
        metadata: &arkret_models_applet::RealmActorControlHttpMetadata,
        signature_expires_at: Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .recheck_realm_actor_control(expected, metadata, signature_expires_at)
            .await?)
    }

    pub async fn historical_self_pcr_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
        recipient: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        Ok(self
            .store()
            .historical_self_pcr_producer_signer_key(realm_id, selector, recipient)
            .await?)
    }

    pub async fn historical_producer_signer_key(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_models_identity::SignerKeyQuerySelector,
    ) -> crate::ServiceResult<Option<arkret_models_identity::SignerKeyResolution>> {
        Ok(self
            .store()
            .historical_producer_signer_key(realm_id, selector)
            .await?)
    }

    pub async fn stage_agent_control_source(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        dependency: &arkret_models_identity::AgentSignerDependency,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> ServiceResult<()> {
        self.store()
            .stage_agent_control_source(full, dependency, history)
            .await
            .map_err(Into::into)
    }

    pub async fn prepare_agent_origin_state(
        &self,
        event: &arkret_wire::Event,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<arkret_models_identity::AgentAuthorityState> {
        Ok(self.store().prepare_agent_origin_state(event, at).await?)
    }

    pub async fn agent_origin_controller_gate_request(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::AgentAuthorityState,
    ) -> ServiceResult<arkret_wire::RequestId> {
        Ok(self
            .store()
            .agent_origin_controller_gate_request(event, evidence)
            .await?)
    }

    pub async fn retain_agent_forward_evidence_at_same_cut(
        &self,
        event: &arkret_wire::Event,
        evidence: &arkret_models_identity::AgentProducerEvidence,
        at: arkret_canonical::Timestamp,
    ) -> ServiceResult<()> {
        Ok(self
            .store()
            .retain_agent_forward_evidence_at_same_cut(event, evidence, at)
            .await?)
    }
}

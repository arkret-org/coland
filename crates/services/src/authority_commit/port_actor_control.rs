use super::*;

impl AuthorityCommitApplication {
    pub async fn applet_revoke_inventory(
        &self,
        selector: &coland_storage::AppletWidgetInstallSelector,
        service: &arkret_wire::DidCoreId,
        mode: arkret_wire::AppletRevokeMode,
    ) -> ServiceResult<coland_storage::AppletRevokeInventory> {
        Ok(self
            .store()
            .applet_revoke_inventory(selector, service, mode)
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
    ) -> ServiceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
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
        successor: Option<&arkret_identity::W3cDidDocument>,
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
        if let Some(outcome) = self
            .store()
            .realm_actor_creation_replay(event, digest, local_service_id)
            .await?
        {
            return Ok(outcome);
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
            .admit_realm_actor_creation(&transaction, producer, successor, prepared, digest)
            .await?)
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

use super::*;

impl AuthorityCommitApplication {
    pub async fn handoff_originals(
        &self,
        realm_id: &arkret_wire::RealmId,
        through_generation: u64,
    ) -> ServiceResult<Vec<arkret_wire::CommittedEventFullView>> {
        // A retry still verifies the outgoing frozen cut even when the new
        // Station has already appended its own accepted Events.
        let mut originals = self.store().handoff_originals(realm_id).await?;
        originals.retain(|full| full.commit.governance_generation <= through_generation);
        Ok(originals)
    }

    pub async fn organization_pcr_governance_change_original(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
        source: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        Ok(self
            .store()
            .organization_pcr_governance_change_original(request, source)
            .await?)
    }

    pub async fn admit_organization_pcr_governance_change(
        &self,
        write: &coland_storage::OrganizationPcrGovernanceChangeAdmissionWrite,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        Ok(self
            .store()
            .admit_organization_pcr_governance_change(write)
            .await?)
    }

    pub async fn admit_pcr_governance_change(
        &self,
        transaction: &AuthorityCommitTransaction,
    ) -> ServiceResult<AuthorityCommitWriteOutcome> {
        Ok(self
            .store()
            .admit_pcr_governance_change(transaction)
            .await?)
    }

    pub async fn install_handoff(
        &self,
        request: &AuthorityRealmAuthorityHandoffRequestBody,
    ) -> ServiceResult<()> {
        request.validate_shape().map_err(|error| {
            crate::ServiceError::SchemaViolation(format!("invalid authority handoff: {error}"))
        })?;
        let held = self
            .store()
            .authority_handoffs(&request.handoff.realm_id)
            .await?;
        let prior = request
            .authority_bundle
            .authority_transitions
            .iter()
            .take(
                request
                    .authority_bundle
                    .authority_transitions
                    .len()
                    .saturating_sub(1),
            )
            .map(|transition| transition.handoff.clone())
            .collect::<Vec<_>>();
        if held != prior
            && held
                != request
                    .authority_bundle
                    .authority_transitions
                    .iter()
                    .map(|transition| transition.handoff.clone())
                    .collect::<Vec<_>>()
        {
            return Err(crate::ServiceError::SchemaViolation(
                "handoff requires the complete exact installed authority history".into(),
            ));
        }
        let source = &request.private_state;
        let management = arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest {
            realm_id: source.realm_id.clone(),
            governance_generation: source.governance_generation,
            final_stream_heads_digest: source.final_stream_heads_digest.clone(),
            nonce: source.nonce.clone(),
            state_digest: source.state_digest.clone(),
        };
        self.store()
            .install_handoff_with_private_state(
                &request.handoff,
                &request.final_stream_heads,
                &request.snapshot,
                &management,
            )
            .await?;
        Ok(())
    }
}

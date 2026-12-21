use super::*;

#[async_trait]
impl MlsPort for PgAuthorityCommitStore {
    async fn accept_join_escrow(
        &self,
        submission: &arkret_wire::EventAdmissionSubmission,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        local: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::StreamCommit> {
        let claim = submission
            .post_join_claim_attestation
            .as_deref()
            .ok_or_else(|| {
                PersistenceError::wire_validation(arkret_wire::WireError::Protocol(
                    "missing signed post-join claim".into(),
                ))
            })?;
        self.escrow_join_compensation(submission, claim, history, local)
            .await
    }
    async fn mls_member_roster_selector(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::MlsMemberRosterSelectorRead> {
        crate::mls_roster_authority_read::member_selector(&self.pool, request, issuer).await
    }

    async fn read_mls_removal_targets(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<coland_storage::MlsRemovalTargetsRead> {
        crate::mls_removal_targets_read::read(&self.pool, request, issuer, source_peer).await
    }

    async fn mls_roster_authority_preflight(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<coland_storage::MlsRosterAuthorityPreflight> {
        crate::mls_roster_authority_read::preflight(&self.pool, request, issuer, source_peer).await
    }

    async fn mls_roster_authority_read(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<coland_storage::MlsRosterAuthorityRead> {
        crate::mls_roster_authority_read::read(&self.pool, request, issuer, source_peer).await
    }

    async fn mls_roster_projection(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        records: &[arkret_models_kernel::mls_roster_authority::MlsRosterRecord],
    ) -> PersistenceResult<Option<coland_storage::MlsRosterProjection>> {
        crate::mls_roster_authority_read::installation::projection(&self.pool, request, records)
            .await
    }

    async fn mls_roster_retained_allocation(
        &self,
        claim: &arkret_wire::KeyPackageClaimAttestation,
    ) -> PersistenceResult<Option<coland_storage::MlsRosterAllocationOrigin>> {
        crate::mls_roster_authority_read::installation::retained_allocation(&self.pool, claim).await
    }

    async fn mls_roster_frozen_manifest(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityReadRequestBody,
        issue: Option<&arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityManifest>,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::mls_roster_authority::MlsRosterAuthorityManifest>,
    > {
        crate::mls_roster_authority_read::installation::frozen(&self.pool, request, issue).await
    }

    async fn mls_member_group_state_material_read(
        &self,
        request: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
        issuer: &arkret_wire::DidCoreId,
        source_peer: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<coland_storage::MlsMemberGroupStateMaterialRead> {
        crate::mls_group_state_material_read::read(&self.pool, request, issuer, source_peer).await
    }

    async fn mls_approval_shortfall(
        &self,
        event: &arkret_wire::Event,
        attempt: &coland_storage::MlsApprovalAttempt,
    ) -> PersistenceResult<Option<arkret_wire::problem_details::Problem>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::mls_approval_shortfalls::original(&mut conn, event, attempt).await
    }

    async fn finalize_mls_rejection(
        &self,
        event: &arkret_wire::Event,
        authority: &CurrentRealmAuthority,
        reason_code: &str,
        native: Option<coland_storage::ManagedMlsRefusalSource<'_>>,
        retry_record: Option<&coland_storage::IdempotencyRecord>,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if event.kind != arkret_wire::EventKind::MlsCommit || event_realm_id != authority.realm_id {
            return Err(invalid(
                "only an exact ordinary MLS Commit can receive this refusal fence",
            ));
        }
        if event.applet_id.is_some()
            && event.actor_id.as_account_id().is_some()
            && event.executed_by.is_none()
            && native.is_none()
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: native MLS refusal requires its original permission guard"
                    .into(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let producer = native.map(|source| match source {
                coland_storage::ManagedMlsRefusalSource::Local(guard) => SelfProducerCommitGuard::AppletManagedDevice(Box::new(guard.clone())),
            });
            crate::agent_management_review::lock_candidate_current_realms_in_connection(conn, event, None, producer.as_ref(), &[]).await?;
            let current = locked_authority(conn, &event_realm_id).await?
                .ok_or_else(|| invalid("MLS refusal has no governance authority"))?;
            queue_event_in_connection(conn, event, arkret_canonical::Timestamp::now()).await?;
            let token = ids::parse_event_id(event.event_id.as_str()).ok_or_else(|| invalid("invalid MLS Event ID"))?;
            let existing = sql_query("SELECT c.commit_json FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.id=$1")
                .bind::<Binary,_>(token.to_vec()).get_result::<CommitRow>(&mut *conn).await.optional()?;
            if let Some(existing) = existing {
                let original: arkret_wire::StreamCommit = decode_json(existing.commit_json, "original MLS Commit")?;
                if let Some(expected) = retry_record {
                    let stored = crate::idempotency::require_mls_idempotency_in_connection(conn, expected, event).await?;
                    let stored: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
                        serde_json::from_value(stored.response_body).map_err(PersistenceError::database)?;
                    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(outcome) = stored else {
                        return Err(invalid("MLS retry stored an aggregate outcome").into());
                    };
                    if !matches!(&outcome, arkret_wire::AuthoritySubmitResponseBody::Accepted {commit, ..} if commit == &original) {
                        return Err(invalid("MLS retry outcome differs from the original Commit").into());
                    }
                    return Ok(outcome);
                }
                return Ok(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Duplicate,
                    commit: original,
                });
            }
            if !same_authority(&current, authority) {
                return Err(PersistenceError::Conflict("temporarily_unavailable: MLS refusal authority changed".into()).into());
            }
            if let Some(source) = native {
                crate::boxed_future(|| crate::applet_device_admission::require_mls_permission_source(conn, event, source.into(), arkret_canonical::Timestamp::now(), true)).await?;
                // A formerly stale key-access coordinate may have caught up
                // while this refusal waited for the exclusive authority cut.
                // Such a request must retry, never acquire a false finality fence.
                let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
                let group = crate::mls_group_current_states::locked_group(conn, &key).await?
                    .ok_or_else(|| PersistenceError::Conflict("failed_precondition: native MLS refusal has no current group".into()))?;
                let payload: arkret_models_crypto::MlsCommitPayload = serde_json::from_value(serde_json::to_value(&event.payload).map_err(PersistenceError::database)?).map_err(PersistenceError::database)?;
                let binding = payload.governance_binding();
                if payload.base_group_state_ref() == &group.value.current_mls_commit_event_ref
                    && payload.base_epoch() == group.value.epoch
                    && Some(payload.next_epoch()) == group.value.epoch.checked_add(1)
                    && binding.key_access_revision() == group.value.current_key_access_revision
                    && payload.covers_key_access_revision() == group.value.current_key_access_revision
                {
                    return Err(PersistenceError::Conflict("temporarily_unavailable: native MLS refusal coordinate changed".into()).into());
                }
            }
            #[derive(QueryableByName)]
            struct RefusalRow {
                #[diesel(sql_type = Text)]
                rejection_reason: String,
            }
            let newly_rejected = sql_query("UPDATE canonical_events SET state='rejected',rejection_reason=$2 WHERE id=$1 AND state='queued'")
                .bind::<Binary,_>(token.to_vec()).bind::<Text,_>(reason_code)
                .execute(&mut *conn).await?;
            let refused = sql_query("SELECT rejection_reason FROM canonical_events WHERE id=$1 AND state='rejected'")
                .bind::<Binary,_>(token.to_vec()).get_result::<RefusalRow>(&mut *conn).await?;
            let outcome = arkret_wire::AuthoritySubmitResponseBody::Rejected {
                status: arkret_wire::AuthorityRejectionStatus::Rejected,
                reason_code: refused.rejection_reason,
            };
            if let Some(record) = retry_record {
                let mut record = record.clone();
                record.response_body = serde_json::to_value(arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(outcome.clone())).map_err(PersistenceError::database)?;
                if newly_rejected == 0 {
                    // Terminal Event identity includes its original complete retry key.
                    let stored = crate::idempotency::require_mls_idempotency_in_connection(conn, &record, event).await?;
                    if stored.response_status != record.response_status || stored.response_body != record.response_body {
                        return Err(PersistenceError::Conflict("duplicate_conflict: MLS retry outcome differs from the original refusal".into()).into());
                    }
                } else {
                    crate::idempotency::record_native_mls_idempotency_in_connection(conn, &record, event).await?;
                }
            }
            if let Some(source) = native {
                crate::boxed_future(|| crate::applet_device_admission::require_mls_permission_source(conn, event, source.into(), arkret_canonical::Timestamp::now(), false)).await?;
            }
            Ok(outcome)
        }).await.map_err(PgTransactionError::into_persistence)
    }
}

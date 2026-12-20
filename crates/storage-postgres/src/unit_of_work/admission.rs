use super::*;

pub(super) async fn commit_prepared_event_authority(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
    outcome: &mut EventCommitOutcome,
    sources: &PreparedEventSources<'_>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    let event_approvals = sources.event_approvals;
    let prepared_human = &sources.prepared_human;
    let prepared_service = &sources.prepared_service;
    let service_approvals = &sources.service_approvals;
    let event = &request.authority_commit.event;

    let scope_profile = if crate::applet_scope_profiles::is_profile(event) {
        let Some(source) = managed_device_source(request) else {
            return Err(PersistenceError::Conflict(
                "actor_profile_or_accountability_unit_required".into(),
            )
            .into());
        };
        Some(
            crate::boxed_future(|| {
                crate::applet_scope_profiles::prepare_source(
                    conn,
                    event,
                    source,
                    request.authority_commit.commit.committed_at,
                )
            })
            .await?,
        )
    } else {
        None
    };

    let management_review = crate::boxed_future(|| {
        crate::agent_management_review::prepare_admission_in_connection(
            conn,
            event,
            event_approvals,
            request.authority_commit.commit.committed_at,
            request.self_producer_guard.as_ref(),
        )
    })
    .await?;

    crate::realm_actor_control::admit_creation(conn, event, &request.authority_commit.commit)
        .await?;

    if event.kind == arkret_wire::EventKind::AgentInteractionSet {
        if !matches!(
            request.self_producer_guard,
            Some(
                coland_storage::SelfProducerCommitGuard::HumanDevice(_)
                    | coland_storage::SelfProducerCommitGuard::HumanDeviceEvidence { .. }
            )
        ) && request.forwarded_producer_evidence.is_none()
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: Agent mode requires the original controller device producer"
                    .into(),
            )
            .into());
        }
        crate::boxed_future(|| {
            crate::agent_interaction_current_states::admit_in_connection(
                conn,
                event,
                &request.authority_commit.commit,
                request
                    .forwarded_producer_evidence
                    .as_ref()
                    .map(|verified| {
                        &verified
                            .evidence
                            .device_projection_attestation
                            .attestation
                            .account_id
                    }),
                management_review.as_ref(),
            )
        })
        .await?;
    }

    crate::boxed_future(|| {
        crate::agent_participation_admission::require_current(
            conn,
            event,
            &request.authority_commit.commit,
            &request.authority_commit.expected_authority.service_id,
            request.agent_deployment_ceiling,
            request.forwarded_agent_producer.as_ref(),
        )
    })
    .await?;

    crate::boxed_future(|| {
        crate::agent_interaction_current_states::require_shared_producer_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
            request.forwarded_agent_producer.as_ref(),
        )
    })
    .await?;

    // A native deadline is the guarded current Station, not a Direct
    // participant. The original signer was proved before this writer and
    // the Call writer now rechecks the exact due cut and current generation.
    if !(event.kind == arkret_wire::EventKind::CallState
        && matches!(
            request.self_producer_guard.as_ref(),
            Some(
                coland_storage::SelfProducerCommitGuard::CallDeadline(_)
                    | coland_storage::SelfProducerCommitGuard::CaptureClosure(_)
            )
        ))
    {
        crate::boxed_future(|| {
            crate::direct_conversation_admission::admit_direct_conversation_event_in_connection(
                conn, event,
            )
        })
        .await?;
    }
    crate::boxed_future(|| {
        crate::organization_moderation_gate::require_organization_join_gate_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
        )
    })
    .await?;

    crate::boxed_future(|| prepare_parent_membership_transaction(conn, request)).await?;
    crate::boxed_future(|| {
        crate::sidecar_current_states::admit_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
        )
    })
    .await?;

    if let Some(selector) = request.device_revocation_gate.as_ref() {
        crate::boxed_future(|| ensure_gate_allowed_in_transaction(conn, selector)).await?;
    }
    crate::boxed_future(|| ensure_applet_admission_in_transaction(conn, event)).await?;

    let policy_approvals = if let Some(target) = crate::boxed_future(|| {
        crate::policy_current_states::admit_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
        )
    })
    .await?
    {
        crate::boxed_future(|| async {
            crate::realm_authorization_cut::lock_realm_authorization_cut(
                conn,
                &event
                    .require_realm_id()
                    .map_err(PersistenceError::wire_validation)?,
            )
            .await
        })
        .await?;
        let cut = crate::boxed_future(|| {
            crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event)
        })
        .await?;
        crate::boxed_future(|| {
            crate::agent_management_admission::require_policy_write_with_approvals(
                &cut,
                conn,
                event,
                &request.authority_commit.commit,
                event_approvals,
                &target,
            )
        })
        .await?
    } else {
        Vec::new()
    };

    let ordinary_approvals = if matches!(
        event.kind,
        arkret_wire::EventKind::RealmLink
            | arkret_wire::EventKind::RealmSetDefaultStrand
            | arkret_wire::EventKind::RealmOwnerTransfer
            | arkret_wire::EventKind::RealmGovernanceStationChange
            | arkret_wire::EventKind::RealmAuthorityReset
    ) {
        let cut = crate::boxed_future(|| {
            crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event)
        })
        .await?;
        crate::boxed_future(|| {
            cut.require_event_with_approvals(
                conn,
                event,
                &request.authority_commit.commit,
                event_approvals,
            )
        })
        .await?
    } else {
        Vec::new()
    };

    let self_pcr_outcome = crate::boxed_future(|| {
        crate::producer_signer_keys::prepare_self_pcr_outcome_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
            request.self_producer_guard.as_ref(),
        )
    })
    .await?;
    queue_event_in_connection(conn, event, request.event.received_at).await?;

    if let Some(profile) = scope_profile.as_ref()
        && profile.is_public()
    {
        let cut =
            crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event)
                .await?;
        cut.require_managed_self_action_in_connection(
            conn,
            event,
            &request.authority_commit.commit,
            event_approvals,
        )
        .await?;
    }
    let authority_write = if let Some(profile) = scope_profile.as_ref() {
        crate::authority_commit::commit_managed_scope_profile_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
            profile,
        )
        .await?
    } else if crate::realm_actor_governance::is_command(event) {
        crate::authority_commit::commit_realm_actor_governance_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
        )
        .await?
    } else if event.kind == arkret_wire::EventKind::RealmActorCreate {
        crate::authority_commit::commit_realm_actor_creation_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
        )
        .await?
    } else if event.kind == arkret_wire::EventKind::RealmGhostCreate {
        crate::authority_commit::commit_realm_ghost_creation_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
        )
        .await?
    } else if matches!(
        event.kind,
        arkret_wire::EventKind::MlsHistoryRequest
            | arkret_wire::EventKind::MlsHistoryGrant
            | arkret_wire::EventKind::MlsHistoryRecovery
    ) {
        crate::authority_commit::commit_content_history_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
        )
        .await?
    } else if event.kind == arkret_wire::EventKind::RealmOwnerTransfer {
        crate::authority_commit::commit_owner_transfer_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
            request.owner_transfer_successor.as_ref().ok_or_else(|| {
                conflict("temporarily_unavailable: owner transfer successor source is absent")
            })?,
        )
        .await?
    } else {
        crate::authority_commit::commit_transaction_with_approvals_in_connection(
            conn,
            &request.authority_commit,
            event_approvals,
        )
        .await?
    };
    match authority_write {
        AuthorityCommitWriteOutcome::Committed => outcome.event_inserted = true,
        AuthorityCommitWriteOutcome::Duplicate => {}
        AuthorityCommitWriteOutcome::StaleAuthority(current) => {
            return Err(conflict(format!(
                "stale_authority: generation {} is current",
                current.generation
            ))
            .into());
        }
    }

    let commit = &request.authority_commit.commit;
    crate::approval_admission::validate_candidate(event, commit, event_approvals)?;
    if matches!(authority_write, AuthorityCommitWriteOutcome::Committed) {
        crate::boxed_future(|| {
            crate::agent_confirmation_admission::admit_confirmation(
                conn,
                event,
                &request.authority_commit.commit,
                event_approvals,
            )
        })
        .await?;
        if !arkret_models_kernel::authority_commit::uses_compensation_delegation(event) {
            crate::boxed_future(|| {
                crate::member_state_admission::admit_member_state_in_connection(
                    conn,
                    event,
                    &request.authority_commit.commit,
                    request
                        .forwarded_producer_evidence
                        .as_ref()
                        .map(|verified| {
                            &verified
                                .evidence
                                .device_projection_attestation
                                .attestation
                                .account_id
                        }),
                    management_review.as_ref(),
                    event_approvals,
                )
            })
            .await?;
        }
        if let Some(review) = management_review.as_ref() {
            crate::agent_management_review::consume_in_connection(
                conn,
                event,
                commit,
                review.methods(),
            )
            .await?;
        }
        crate::agent_confirmation_admission::require_publication(conn, event, commit).await?;
        let service_basis = serde_json::json!({"applet_producer_admission":true});
        crate::boxed_future(|| {
            crate::approval_admission::consume_and_audit(
                conn,
                event,
                commit,
                service_approvals,
                &service_basis,
            )
        })
        .await?;
        if let Some(prepared) = self_pcr_outcome {
            crate::producer_signer_keys::retain_self_outcome_in_connection(
                conn, event, commit, prepared,
            )
            .await?;
        }
        if let Some(fact @ arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::CallService(_)) = prepared_service.as_ref() {
            crate::producer_signer_keys::retain_prepared_producer_in_connection(
                conn, event, commit, fact,
            )
            .await?;
        } else if let Some(fact) = prepared_service.as_ref() {
            crate::producer_signer_keys::retain_prepared_applet_in_connection(
                conn, event, commit, fact,
            )
            .await?;
        } else if let Some(fact) = prepared_human.as_ref() {
            crate::producer_signer_keys::retain_prepared_account_device_in_connection(
                conn, event, commit, fact,
            )
            .await?;
            crate::account_device_committed_evidence::retain_from_guard(
                conn,
                event,
                commit,
                fact,
                request.self_producer_guard.as_ref(),
            )
            .await?;
        } else if let Some(fact @ (arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::CallService(_) | arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::RealmDevice(_) | arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::MembershipCompensation(_))) = request.authority_commit.producer_signer_fact.as_ref() {
            crate::producer_signer_keys::retain_prepared_producer_in_connection(conn, event, commit, fact).await?;
        } else {
            crate::producer_signer_keys::retain_in_connection(
                conn,
                event,
                commit,
                request.self_producer_guard.as_ref(),
            )
            .await?;
        }

        if let Some(fact @ arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::AgentRuntime(_)) = request.authority_commit.producer_signer_fact.as_ref() {
            crate::producer_signer_keys::retain_prepared_producer_in_connection(conn, event, commit, fact).await?;
        }
        crate::policy_current_states::commit_in_connection(conn, event, commit).await?;
        crate::agent_confirmation_admission::commit_confirmation(conn, event, commit).await?;
        crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &policy_approvals,
            &serde_json::json!({"policy_admission":true}),
        )
        .await?;
        let ordinary_basis = serde_json::json!({"ordinary_governance_admission":true});
        crate::boxed_future(|| {
            crate::approval_admission::consume_and_audit(
                conn,
                event,
                commit,
                &ordinary_approvals,
                &ordinary_basis,
            )
        })
        .await?;
        if let Some(retained) = request.forwarded_producer_evidence.as_ref() {
            crate::account_device_signer_evidence::retain_forwarded_producer_evidence_in_connection(
                conn, event, commit, retained,
            )
            .await?;
        }
        if let Some(producer) = request.forwarded_agent_producer.as_ref() {
            crate::agent_producer_evidence::retain_in_connection(conn, event, commit, producer)
                .await?;
        }
    }
    Ok(authority_write)
}

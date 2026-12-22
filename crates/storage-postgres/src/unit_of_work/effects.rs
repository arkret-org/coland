use super::*;

pub(super) async fn commit_prepared_event_effects(
    conn: &mut AsyncPgConnection,
    request: &mut EventCommitRequest,
    outcome: &mut EventCommitOutcome,
    sources: &PreparedEventSources<'_>,
    authority_write: AuthorityCommitWriteOutcome,
    mls_checks: &mut MlsCommitChecks,
) -> Result<(), PgTransactionError> {
    let event = &request.authority_commit.event;
    let commit = &request.authority_commit.commit;
    let realm_organization_proof = sources.realm_organization_proof;
    let event_approvals = sources.event_approvals;

    if matches!(authority_write, AuthorityCommitWriteOutcome::Committed) {
        crate::boxed_future(|| {
            commit_event_current_states_in_connection(
                conn,
                request,
                realm_organization_proof,
                event_approvals,
                mls_checks,
            )
        })
        .await?;

        if !matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. }) {
            let fanout_welcomes = request
                .authority_commit
                .welcomes
                .iter()
                .filter(|welcome| welcome.claim.is_none())
                .map(|welcome| &welcome.delivery)
                .collect::<Vec<_>>();
            outcome.outbox_inserted += crate::boxed_future(|| {
                crate::realm_fanout::plan_realm_fanout_in_connection(
                    conn,
                    event,
                    commit,
                    &request.authority_commit.expected_authority.service_id,
                    request.realm_fanout_source.as_ref(),
                    &fanout_welcomes,
                    commit.committed_at.as_second(),
                )
            })
            .await?;
        }
    }

    let committed_ref = arkret_wire::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };

    if let Some(transition) = request.device_revocation_transition.as_ref() {
        commit_revocation_in_connection(conn, transition).await?;
    }
    // An exact replay of the accepting Commit found the Contact effect
    // already installed by the first transaction.
    if let Some(commit) = request.contact_projection.take()
        && matches!(authority_write, AuthorityCommitWriteOutcome::Committed)
    {
        Box::pin(commit_contact_projection(
            conn,
            Some(&committed_ref),
            commit,
        ))
        .await?;
    }

    // Like the outbox count below, this reports rows this attempt wrote: an
    // exact replay finds every projection row already present.
    if !request.projections.is_empty() {
        outcome.projections_inserted +=
            append_projection_batch_in_connection(conn, std::mem::take(&mut request.projections))
                .await?
                .into_iter()
                .filter(|appended| {
                    *appended == coland_storage::ProjectionEventAppendOutcome::Inserted
                })
                .count();
    }
    for record in &request.outbox {
        if enqueue_federation_outbox_in_connection(conn, record).await? {
            outcome.outbox_inserted += 1;
        }
    }
    if let Some(record) = request.idempotency.as_ref() {
        if event.kind == arkret_wire::EventKind::MlsCommit {
            if matches!(authority_write, AuthorityCommitWriteOutcome::Duplicate) {
                // An already accepted Event cannot acquire a second retry identity.
                // The exact StreamCommit comparison above binds this full response.
                require_committed_mls_result(conn, record, event).await?;
            } else {
                crate::idempotency::record_native_mls_idempotency_in_connection(
                    conn, record, event,
                )
                .await?;
            }
        } else {
            record_idempotency_in_connection(conn, record).await?;
        }
    }
    if matches!(authority_write, AuthorityCommitWriteOutcome::Committed) {
        if matches!(
            event.kind,
            arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
        ) && let Some(coland_storage::SelfProducerCommitGuard::AppletManagedDevice(guard)) =
            request.self_producer_guard.as_ref()
        {
            crate::boxed_future(|| {
                crate::applet_device_admission::require_mls_permission_in_connection(
                    conn,
                    event,
                    guard,
                    arkret_canonical::Timestamp::now(),
                    false,
                )
            })
            .await?;
        }
        // A queue or later writer can wait beyond a native Welcome's claim or
        // consent window. Keep the original held cuts and recheck physical
        // time after all per-Event durable writes, before accepting the unit.
        for welcome in &request.authority_commit.welcomes {
            if welcome.applet_device_scope_guard.is_some() {
                crate::boxed_future(|| {
                    crate::mls_group_current_states::require_native_welcome_target(conn, welcome)
                })
                .await?;
            }
        }
        mls_checks.claim_deadlines.extend(
            crate::boxed_future(|| {
                crate::mls_group_current_states::fresh_claim_deadlines_in_connection(
                    conn,
                    &request.authority_commit,
                    crate::mls_group_current_states::FirstAddPhase::Verify,
                )
            })
            .await?,
        );
    }

    Ok(())
}

fn commit_object_current_states<'a>(
    conn: &'a mut AsyncPgConnection,
    request: &'a EventCommitRequest,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,
    mls_checks: &'a mut MlsCommitChecks,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    Box::pin(commit_object_current_states_inner(
        conn,
        request,
        event_approvals,
        mls_checks,
    ))
}

async fn commit_object_current_states_inner(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,
    mls_checks: &mut MlsCommitChecks,
) -> Result<(), PgTransactionError> {
    let event = &request.authority_commit.event;
    let commit = &request.authority_commit.commit;
    crate::realm_actor_governance::commit(conn, event, commit, event_approvals).await?;
    // Read the previous membership before replacing it in this same transaction.
    Box::pin(
        crate::mls_group_current_states::advance_key_access_revision_in_connection(
            conn, event, commit,
        ),
    )
    .await?;
    Box::pin(commit_parent_membership_current_states(conn, event, commit)).await?;
    Box::pin(commit_schema_definition_in_connection(
        conn,
        event,
        commit,
        true,
        event_approvals,
    ))
    .await?;
    crate::mls_group_current_states::commit_mls_group_current_state_in_connection(
        conn,
        &request.authority_commit,
        event_approvals,
        &mut mls_checks.missing_approval,
    )
    .await?;
    Box::pin(
        crate::direct_conversation_admission::commit_binding_current_state_in_connection(
            conn, event, commit,
        ),
    )
    .await?;
    Box::pin(
        crate::authority_commit::commit_mimi_room_binding_current_state_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::strand_current_states::commit_strand_create_current_state_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::strand_current_states::commit_strand_update_authority_current_state_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(crate::strand_current_states::commit_strand_tracks_update_authority_current_state_in_connection(
        conn, event, commit,
     event_approvals)).await?;
    Box::pin(
        crate::strand_current_states::commit_strand_transition_in_connection(
            conn,
            event,
            commit,
            true,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::strand_position_current_states::commit_authority_position_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::space_current_states::commit_space_create_current_states_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::space_current_states::commit_space_transition_in_connection(
            conn,
            event,
            commit,
            true,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::space_current_states::commit_space_update_in_connection(
            conn,
            event,
            commit,
            true,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::space_current_states::commit_space_parent_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(
        crate::rsvp_current_states::commit_rsvp_current_state_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(crate::realm_default_strand_current_states::commit_realm_default_strand_current_state_in_connection(
        conn, event, commit,
    )).await?;
    Ok(())
}

fn commit_content_current_states<'a>(
    conn: &'a mut AsyncPgConnection,
    request: &'a EventCommitRequest,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    Box::pin(commit_content_current_states_inner(
        conn,
        request,
        event_approvals,
    ))
}

async fn commit_content_current_states_inner(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,
) -> Result<(), PgTransactionError> {
    let event = &request.authority_commit.event;
    let commit = &request.authority_commit.commit;
    Box::pin(crate::mls_group_current_states::require_mls_send_gate_in_connection(conn, event))
        .await?;
    Box::pin(crate::poll_state::admit_control_in_connection(
        conn,
        event,
        commit,
        event_approvals,
    ))
    .await?;
    Box::pin(crate::member_identity_current_states::commit_in_connection(
        conn, event, commit,
    ))
    .await?;
    crate::message_revision_current_states::commit_message_create_current_state_in_connection(
        conn,
        event,
        commit,
        event_approvals,
        request.forwarded_agent_producer.as_ref(),
    )
    .await?;
    crate::message_revision_current_states::commit_message_revise_current_state_in_connection(
        conn,
        event,
        commit,
        event_approvals,
    )
    .await?;
    crate::object_redaction_current_states::commit_message_redact_current_state_in_connection(
        conn,
        event,
        commit,
        event_approvals,
    )
    .await?;
    Box::pin(
        crate::object_redaction_current_states::apply_cross_object_redaction(
            conn,
            event,
            commit,
            event_approvals,
            true,
        ),
    )
    .await?;
    Box::pin(
        crate::message_reactions_current_states::commit_reaction_current_state_in_connection(
            conn,
            event,
            commit,
            true,
            event_approvals,
        ),
    )
    .await?;
    Box::pin(crate::pin_current_states::commit_pin_in_connection(
        conn,
        event,
        commit,
        event_approvals,
    ))
    .await?;
    Box::pin(
        crate::moderation_state_current_states::commit_moderation_state_current_state_in_connection(
            conn,
            event,
            commit,
            event_approvals,
        ),
    )
    .await?;
    if crate::account_summary::changes_account_summary_inputs(&event.kind) {
        Box::pin(
            crate::account_summary::publish_realm_account_summary_in_connection(
                conn,
                &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            ),
        )
        .await?;
    }
    Ok(())
}

fn commit_event_current_states_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    request: &'a EventCommitRequest,
    realm_organization_proof: Option<&'a coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&'a coland_storage::EventApprovalCommit>,

    mls_checks: &'a mut MlsCommitChecks,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    Box::pin(commit_event_current_states_inner(
        conn,
        request,
        realm_organization_proof,
        event_approvals,
        mls_checks,
    ))
}

async fn commit_event_current_states_inner(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
    realm_organization_proof: Option<&coland_storage::RealmOrganizationProofCommit>,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,

    mls_checks: &mut MlsCommitChecks,
) -> Result<(), PgTransactionError> {
    Box::pin(commit_scope_current_states(
        conn,
        request,
        realm_organization_proof,
        event_approvals,
    ))
    .await?;

    Box::pin(commit_object_current_states(
        conn,
        request,
        event_approvals,
        mls_checks,
    ))
    .await?;

    Box::pin(commit_content_current_states(
        conn,
        request,
        event_approvals,
    ))
    .await?;
    Ok(())
}

fn commit_scope_current_states<'a>(
    conn: &'a mut AsyncPgConnection,
    request: &'a EventCommitRequest,
    realm_organization_proof: Option<&'a coland_storage::RealmOrganizationProofCommit>,

    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    Box::pin(commit_scope_current_states_inner(
        conn,
        request,
        realm_organization_proof,
        prepared,
    ))
}

async fn commit_scope_current_states_inner(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
    realm_organization_proof: Option<&coland_storage::RealmOrganizationProofCommit>,

    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<(), PgTransactionError> {
    let event = &request.authority_commit.event;
    let commit = &request.authority_commit.commit;

    Box::pin(commit_realm_authority_root_current_state_in_connection(
        conn, event, commit,
    ))
    .await?;

    Box::pin(crate::realm_bootstrap_current_states::commit_realm_join_rule_authority_current_state_in_connection(conn, event, commit, prepared)).await?;

    Box::pin(crate::realm_bootstrap_current_states::commit_realm_history_access_authority_current_state_in_connection(conn, event, commit, prepared)).await?;
    Box::pin(crate::realm_bootstrap_current_states::commit_plaintext_services_authority_current_state_in_connection(conn, event, commit, prepared)).await?;

    Box::pin(crate::realm_bootstrap_current_states::commit_realm_profile_authority_current_state_in_connection(
        conn, event, commit,
     prepared)).await?;
    Box::pin(crate::realm_bootstrap_current_states::commit_realm_discovery_authority_current_state_in_connection(
        conn, event, commit, prepared,
    )).await?;
    Box::pin(crate::realm_bootstrap_current_states::commit_realm_alias_authority_current_state_in_connection(
        conn, event, commit, prepared,
    )).await?;
    Box::pin(crate::realm_metadata_current_states::commit_realm_schema_authority_current_state_in_connection(
        conn, event, commit, prepared,
    )).await?;
    Box::pin(crate::realm_metadata_current_states::commit_realm_search_policy_authority_current_state_in_connection(
        conn, event, commit, prepared,
    )).await?;
    Box::pin(crate::realm_metadata_current_states::commit_profile_realm_override_authority_current_state_in_connection(
        conn, event, commit,
    )).await?;

    Box::pin(crate::scope_read_receipt_policy_current_states::commit_read_receipt_policy_authority_current_state_in_connection(conn, event, commit, prepared)).await?;
    Box::pin(crate::realm_bootstrap_current_states::commit_preview_policy_authority_current_state_in_connection(conn, event, commit, prepared)).await?;
    Box::pin(crate::realm_bootstrap_current_states::commit_asset_privacy_policy_authority_current_state_in_connection(conn, event, commit, prepared)).await?;

    Box::pin(
        crate::organization_moderation_gate::commit_realm_organization_current_state_in_connection(
            conn,
            event,
            commit,
            realm_organization_proof,
            prepared,
        ),
    )
    .await?;

    crate::call_state_current_states::commit_in_connection(
        conn,
        event,
        commit,
        prepared,
        request.verified_media_participant.as_ref(),
        request.verified_livekit_stop.as_ref(),
        request.self_producer_guard.as_ref(),
    )
    .await?;

    Box::pin(crate::strand_watch_current_states::commit_in_connection(
        conn, event, commit, prepared,
    ))
    .await?;

    Box::pin(crate::agent_interaction_current_states::project_in_connection(conn, event, commit))
        .await?;

    Box::pin(crate::sidecar_current_states::commit_in_connection(
        conn, event, commit,
    ))
    .await?;

    Box::pin(crate::sidecar_exchange_controls::commit_in_connection(
        conn, event, commit, true,
    ))
    .await?;

    Box::pin(commit_relation_current_state_in_connection(
        conn, event, commit, true, prepared,
    ))
    .await?;

    Box::pin(crate::capability_grant_current_states::commit_qualified_capability_grant_current_state_in_connection(
        conn, event, commit, request.agent_grant_scope_evidence.as_ref(),
     prepared))
    .await?;
    // An accepted Invite decides its accepting actor's `leave -> join`
    // edge against the member row before that row is written.

    Box::pin(crate::realm_invite_links::commit_in_connection(
        conn, event, commit, prepared,
    ))
    .await?;

    Box::pin(
        crate::invite_current_states::commit_invite_current_states_in_connection(
            conn, event, commit, prepared,
        ),
    )
    .await?;
    if event.kind == arkret_wire::EventKind::RealmPolicyBundle {
        Box::pin(
            crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
                conn, event, commit, prepared,
            ),
        )
        .await?;
    }
    Ok(())
}

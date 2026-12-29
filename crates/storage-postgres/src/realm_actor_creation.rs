//! Private Service-authored creation, without member replication or Account projections.
use arkret_wire::{AuthorityCommitStatus, AuthoritySubmitResponseBody, Event};
use coland_storage::{
    AppletEventProducerGuard, AuthorityCommitTransaction, EventApprovalCommit, PersistenceError,
};
use diesel_async::AsyncPgConnection;
use serde_json::json;

use crate::PgTransactionError;

fn invalid(detail: impl std::fmt::Display) -> PgTransactionError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}")).into()
}

/// The caller has independently authenticated the exact Service on this request.
/// Historical replay does not require today's business permission to remain active.
pub(crate) async fn replay(
    conn: &mut AsyncPgConnection,
    event: &Event,
    digest: &arkret_wire::Hash,
    governor: &arkret_wire::DidCoreId,
) -> Result<Option<AuthoritySubmitResponseBody>, PgTransactionError> {
    event.validate_for_submit_structural().map_err(invalid)?;
    let candidate = crate::realm_actor_control::creation(event)?;
    let actor = match &candidate {
        Some(candidate) => candidate.actor_id.clone(),
        None => service_subject(event)?,
    };
    crate::realm_actor_control::require_current_governor(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        governor,
    )
    .await?;
    let Some(original) =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &event.event_id)
            .await?
    else {
        if let Some(candidate) = candidate.as_ref() {
            crate::realm_actor_control::require_free_creation_key(conn, event, candidate).await?;
        }
        return Ok(None);
    };
    if original.event != *event {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: creation original differs".to_owned(),
        )
        .into());
    }
    if crate::producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        event,
        &original.commit,
    )
    .await?
    .is_none()
    {
        return Err(invalid("creation signing original is unavailable"));
    }
    // Only the first transaction records a digest. A bare Service confirmation
    // may recover the Commit but can never claim a new request_status entry.
    let exact =
        crate::realm_actor_material::has_creation_receipt(conn, event, &actor, digest).await?;
    if !exact {
        let bare = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event.clone()),
        );
        if arkret_canonical::canonical_sha256(&bare).map_err(invalid)? != digest.as_str() {
            return Err(PersistenceError::Conflict(
                "signature_invalid: submission differs from the accepted approval envelope".into(),
            )
            .into());
        }
    }
    Ok(Some(AuthoritySubmitResponseBody::Accepted {
        status: if exact {
            AuthorityCommitStatus::Committed
        } else {
            AuthorityCommitStatus::Duplicate
        },
        commit: original.commit,
    }))
}

pub(crate) async fn admit(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    producer: &AppletEventProducerGuard,
    successor: Option<&arkret_identity::W3cDidDocument>,
    prepared: Option<&EventApprovalCommit>,
    digest: &arkret_wire::Hash,
) -> Result<Option<AuthoritySubmitResponseBody>, PgTransactionError> {
    let event = &transaction.event;
    let commit = &transaction.commit;

    crate::agent_management_review::lock_candidate_current_realms_in_connection(
        conn,
        event,
        prepared,
        None,
        &[],
    )
    .await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    if let Some(outcome) = replay(
        conn,
        event,
        digest,
        &transaction.expected_authority.service_id,
    )
    .await?
    {
        return Ok(Some(outcome));
    }
    let Some(candidate) = crate::realm_actor_control::creation(event)? else {
        return admit_service_update(conn, transaction, producer, successor, prepared, digest)
            .await
            .map(Some);
    };
    if commit.committed_at >= candidate.expires_at
        || arkret_canonical::Timestamp::now() >= candidate.expires_at
    {
        crate::applet_configuration::deny_expired(conn, event).await?;
        return Ok(None);
    }
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;
    cut.require_open_lifecycle(event)?;
    crate::applet_configuration::require_candidate(conn, event, prepared).await?;
    let (fact, approvals) = crate::managed_message_actor::require_applet_producer_in_connection(
        conn, event, producer, commit, prepared,
    )
    .await?;
    crate::producer_signer_keys::validate_producer_fact_binding(event, commit, Some(&fact))?;
    let review = crate::agent_management_review::prepare_admission_in_connection(
        conn,
        event,
        prepared,
        commit.committed_at,
        None,
    )
    .await?;
    crate::realm_actor_control::admit_creation(conn, event, commit).await?;
    crate::approval_admission::validate_candidate(event, commit, prepared)?;
    crate::authority_commit::queue_event_in_connection(conn, event, commit.committed_at).await?;
    let result = crate::authority_commit::commit_realm_actor_creation_in_connection(
        conn,
        transaction,
        prepared,
    )
    .await?;
    if !matches!(
        result,
        coland_storage::AuthorityCommitWriteOutcome::Committed
    ) {
        return Err(invalid("creation control head or governance changed"));
    }
    crate::producer_signer_keys::retain_prepared_applet_in_connection(conn, event, commit, &fact)
        .await?;
    if let Some(review) = review {
        crate::agent_management_review::consume_in_connection(
            conn,
            event,
            commit,
            review.methods(),
        )
        .await?;
    }
    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        &approvals,
        &json!({"realm_actor_creation":candidate.actor_id}),
    )
    .await?;
    let outcome = AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: commit.clone(),
    };
    crate::realm_actor_material::retain_outcome(
        conn,
        event,
        &candidate.actor_id,
        digest,
        &outcome,
        commit.committed_at,
    )
    .await?;
    crate::applet_configuration::accepted(conn, event).await?;
    crate::applet_completion::retain(
        conn,
        event,
        commit,
        digest,
        &transaction.expected_authority.service_id,
    )
    .await?;
    Ok(Some(outcome))
}

/// Resolve the installation's accepted sources under one authority cut.
pub(crate) async fn revoke_inventory(
    conn: &mut AsyncPgConnection,
    selector: &coland_storage::AppletWidgetInstallSelector,
    service: &arkret_wire::DidCoreId,
    mode: arkret_wire::AppletRevokeMode,
) -> Result<coland_storage::AppletRevokeInventory, PgTransactionError> {
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
    use diesel::sql_query;
    use diesel::sql_types::Text;
    let realm = selector
        .effective_scope
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let applet = &selector.applet_id;
    crate::authority_commit::locked_authority(conn, realm)
        .await?
        .ok_or_else(|| invalid("missing Applet authority"))?;
    let (_, record) = crate::applet_current_states::lock_existing_installation(
        conn,
        applet,
        service,
        &selector.effective_scope,
    )
    .await?;
    if record["install_response"]["registration_event_id"] != json!(selector.registration_event_ref)
        || record["package"]["registration_epoch"] != json!(selector.registration_epoch)
        || !matches!(record["status"].as_str(), Some("installed" | "revoked"))
    {
        return Err(invalid("Applet installation changed"));
    }
    let mut result = coland_storage::AppletRevokeInventory {
        revisions: Vec::new(),
        members: Vec::new(),
        widget_tokens: Vec::new(),
    };
    let at = arkret_canonical::Timestamp::now();
    if mode != arkret_wire::AppletRevokeMode::RevokeRuntimeOnly {
        result.widget_tokens = crate::applet_widget_tokens::inventory(conn, selector, at)
            .await?
            .into_iter()
            .map(|token| token.token_ref)
            .collect();
    }
    if mode == arkret_wire::AppletRevokeMode::RevokeWidgetOnly || record["status"] == "revoked" {
        return Ok(result);
    }
    #[derive(diesel::QueryableByName)]
    struct Source {
        #[diesel(sql_type=Text)]
        grant_id: String,
        #[diesel(sql_type=Text)]
        current_commit_id: String,
        #[diesel(sql_type=Text)]
        status: String,
    }
    let sources = sql_query("SELECT s.grant_id,g.current_commit_id,g.status FROM applet_grant_registration_sources s
        JOIN capability_grant_current_states g USING (realm_id,grant_id)
        WHERE s.realm_id=$1 AND s.applet_id=$2 AND s.service_id=$3 AND s.install_handle=$4 ORDER BY s.grant_id COLLATE \"C\"")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(applet.as_str()).bind::<Text,_>(service.as_str())
        .bind::<Text,_>(record["install_handle"].as_str().ok_or_else(||invalid("missing installation ID"))?)
        .load::<Source>(&mut *conn).await?;
    let grants = crate::managed_message_actor::load_current_grants(conn, realm, true).await?;
    let mut parents = std::collections::BTreeSet::new();
    for row in sources {
        let id = row
            .grant_id
            .parse::<arkret_wire::GrantId>()
            .map_err(invalid)?;
        if row.status == "active"
            && coland_storage::capability_grant_expires_at(
                grants
                    .get(&id)
                    .ok_or_else(|| invalid("active Applet grant missing"))?,
            )
            .is_none_or(|expires| expires > at)
        {
            result
                .revisions
                .push((id.clone(), row.current_commit_id.parse().map_err(invalid)?));
        }
        parents.insert(id);
    }
    for pair in joined_memberships(conn, realm, applet, service).await? {
        if pair.event.applet_id.as_ref() != Some(applet)
            || pair.event.scope_ref != selector.effective_scope
        {
            continue;
        }
        // Independent native admissions and grants belonging to earlier
        // installations cannot be removed using this installation's plan.
        let Some(source) = &pair.event.authorization_ref else {
            continue;
        };
        let id = source
            .as_str()
            .parse::<arkret_wire::GrantId>()
            .map_err(invalid)?;
        if parents.contains(&id) || grants.get(&id).is_some_and(|child| {
            child.issuer_id == arkret_wire::ActorId::service(service.clone()) &&
            child.issuer_authority_refs.iter().any(|issuer|matches!(issuer, IssuerAuthorityRef::Grant {grant_id} if parents.contains(grant_id)))
        }) {result.members.push(pair);}
    }
    Ok(result)
}

/// Retain the same authority lock across current managers and membership originals.
pub(crate) async fn joined_memberships(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    applet: &arkret_wire::AppletId,
    service: &arkret_wire::DidCoreId,
) -> Result<Vec<arkret_wire::CommittedEventFullView>, PgTransactionError> {
    use diesel::sql_types::{Jsonb, Text};
    use diesel::{QueryableByName, sql_query};
    use horme::{OptionalExtension, RunQueryDsl};
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    let actors = inventory(conn, realm, applet, Some(service)).await?;
    let mut result = Vec::new();
    for original in actors {
        let candidate = crate::realm_actor_control::creation(&original.event)?
            .ok_or_else(|| invalid("managed membership inventory has no creation"))?;
        let row = sql_query("SELECT jsonb_build_object('event',e.envelope,'commit',c.commit_json) AS value FROM member_state_current_states m LEFT JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position AND c.stream_ref->>'kind'='realm' AND c.stream_ref->>'realm_id'=m.realm_id LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join'")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(candidate.actor_id.to_string())
            .get_result::<Row>(&mut *conn).await.optional()?;
        let Some(row) = row else { continue };
        let full: arkret_wire::CommittedEventFullView =
            serde_json::from_value(row.value).map_err(invalid)?;
        full.validate_shape().map_err(invalid)?;
        let member_matches = match full.event.kind {
            arkret_wire::EventKind::MemberState => {
                full.event.payload.get("member_actor_id") == Some(&json!(candidate.actor_id))
                    && full
                        .event
                        .payload
                        .get("membership")
                        .and_then(serde_json::Value::as_str)
                        == Some("join")
            }
            arkret_wire::EventKind::InviteAccept => full.event.actor_id == candidate.actor_id,
            _ => false,
        };
        if !member_matches
            || full
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != *realm
        {
            return Err(invalid(
                "managed membership current differs from its accepted original",
            ));
        }
        result.push(full);
    }
    Ok(result)
}

/// Reconstruct accepted originals, optionally restricted to their current managing Service.
pub(crate) async fn inventory(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    applet: &arkret_wire::AppletId,
    service: Option<&arkret_wire::DidCoreId>,
) -> Result<Vec<arkret_wire::CommittedEventFullView>, PgTransactionError> {
    use diesel::sql_types::{Jsonb, Text};
    use diesel::{QueryableByName, sql_query};
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    // Inventory shares a stable authority cut with other reads. Governance and
    // control writers still take the exclusive lock before changing this cut.
    sql_query("SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR SHARE")
        .bind::<Text, _>(realm.as_str())
        .get_result::<Row>(&mut *conn)
        .await?;
    let rows = sql_query("SELECT jsonb_build_object('event',e.envelope,'commit',c.commit_json) AS value FROM realm_actor_creations r JOIN stream_commits c ON c.commit_id=r.commit_id AND c.realm_id=r.realm_id JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE r.realm_id=$1 AND r.applet_id=$2 ORDER BY c.stream_position")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(applet.as_str()).load::<Row>(&mut *conn).await?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let full: arkret_wire::CommittedEventFullView =
            serde_json::from_value(row.value).map_err(invalid)?;
        full.validate_shape().map_err(invalid)?;
        let candidate = crate::realm_actor_control::creation(&full.event)?
            .ok_or_else(|| invalid("inventory writer is not creation"))?;
        if &full
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != realm
            || &candidate.applet_id != applet
            || crate::producer_signer_keys::producer_source_for_commit_in_connection(
                conn,
                &full.event,
                &full.commit,
            )
            .await?
            .is_none()
        {
            return Err(invalid(
                "creation inventory is not backed by its original authority",
            ));
        }
        if let Some(service) = service {
            let (manager, _) = crate::realm_actor_control::current_source(
                conn,
                &candidate.actor_id,
                serde_json::json!({"kind":"realm_actor_state", "actor_id":candidate.actor_id}),
            )
            .await?;
            if manager
                .get("service_id")
                .and_then(serde_json::Value::as_str)
                != Some(service.as_str())
            {
                continue;
            }
        }
        result.push(full);
    }
    Ok(result)
}
use horme::RunQueryDsl;

pub(crate) fn service_subject(event: &Event) -> Result<arkret_wire::ActorId, PgTransactionError> {
    use arkret_wire::{ActorId, EventKind, RealmActorId};
    match event.kind {
        EventKind::RealmActorUpdate => {
            let bot =
                serde_json::from_value(event.payload.get("bot_id").cloned().unwrap_or_default())
                    .map_err(invalid)?;
            Ok(ActorId::realm(
                RealmActorId::new(event.require_realm_id().map_err(invalid)?, bot)
                    .map_err(invalid)?,
            ))
        }
        EventKind::RealmActorStatusSet => serde_json::from_value(
            event
                .payload
                .get("target_actor_id")
                .cloned()
                .unwrap_or_default(),
        )
        .map_err(invalid),
        _ => Err(invalid("unsupported Bot service event")),
    }
}

async fn admit_service_update(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    producer: &AppletEventProducerGuard,
    successor: Option<&arkret_identity::W3cDidDocument>,
    prepared: Option<&EventApprovalCommit>,
    digest: &arkret_wire::Hash,
) -> Result<AuthoritySubmitResponseBody, PgTransactionError> {
    use arkret_models_applet::{
        RealmActorStateValue, RealmActorStatusSetPayload, RealmActorStatusSetPayloadGate,
        RealmActorStatusSetPayloadState as Status, RealmActorUpdatePayload,
    };
    use diesel::sql_query;
    use diesel::sql_types::Text;
    use horme::RunQueryDsl;

    use crate::realm_authorization_cut::RealmAuthorizationCut;
    let event = &transaction.event;
    let commit = &transaction.commit;
    let actor = service_subject(event)?;
    let realm = event.require_realm_id().map_err(invalid)?;
    let subject = actor
        .as_realm_actor_id()
        .ok_or_else(|| invalid("expected Bot"))?;
    if subject.realm_id != realm
        || event.executed_by.is_some()
        || !matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. })
    {
        return Err(invalid("Bot scope differs"));
    }
    let selector = json!({"kind":"realm_actor_state","actor_id":actor});
    let (value, source) =
        crate::realm_actor_control::current_source(conn, &actor, selector.clone()).await?;
    let mut state: RealmActorStateValue = serde_json::from_value(value).map_err(invalid)?;
    if event.actor_id != arkret_wire::ActorId::service(state.service_id.clone())
        || event.applet_id.as_ref() != Some(&state.applet_id)
        || state.owner_status == Status::Retired
        || state.governance_status == Status::Retired
    {
        return Err(invalid("Bot Service differs or already retired"));
    }
    let cut = RealmAuthorizationCut::read(conn, &realm, &event.actor_id).await?;
    cut.require_open_lifecycle(event)?;
    let (fact, approvals) = crate::managed_message_actor::require_applet_producer_in_connection(
        conn, event, producer, commit, prepared,
    )
    .await?;
    crate::producer_signer_keys::validate_producer_fact_binding(event, commit, Some(&fact))?;
    crate::approval_admission::validate_candidate(event, commit, prepared)?;
    if event.kind == arkret_wire::EventKind::RealmActorStatusSet {
        let status: RealmActorStatusSetPayload =
            serde_json::from_value(json!(event.payload)).map_err(invalid)?;
        if status.gate != RealmActorStatusSetPayloadGate::Owner
            || status.state == state.owner_status
        {
            return Err(invalid("Bot owner status predecessor differs"));
        }
        if status.expected_commit_id != source.commit_id {
            return Err(PersistenceError::Conflict(
                "commit_revision_mismatch: Bot owner predecessor differs".into(),
            )
            .into());
        }
        state.owner_status = status.state;
    } else {
        let update: RealmActorUpdatePayload =
            serde_json::from_value(json!(event.payload)).map_err(invalid)?;
        match &update {
            RealmActorUpdatePayload::Local {
                expected_commit_id,
                profile,
                active_endpoint_keys,
                ..
            } => {
                if expected_commit_id != &source.commit_id {
                    return Err(PersistenceError::Conflict(
                        "commit_revision_mismatch: Bot predecessor differs".into(),
                    )
                    .into());
                }
                arkret_identity::verify_realm_actor_update_keys(&event.scope_ref, &update)
                    .map_err(invalid)?;
                if let Some(profile) = profile {
                    profile.validate_for_realm(&realm).map_err(invalid)?;
                    let was_public =
                        state
                            .profile
                            .applet_interaction
                            .as_ref()
                            .is_some_and(|intent| {
                                intent.mode == arkret_models_identity::AppletInteractionMode::Public
                            });
                    let now_public = profile.applet_interaction.as_ref().is_some_and(|intent| {
                        intent.mode == arkret_models_identity::AppletInteractionMode::Public
                    });
                    if !was_public && now_public {
                        crate::applet_public_bot_surface::require_public_bot_publish_policy(
                            conn,
                            &realm,
                            &state.applet_id,
                            &state.service_id,
                            &actor,
                            commit.committed_at,
                            false,
                        )
                        .await?;
                    }
                    state.profile = profile.clone();
                }
                if let Some(keys) = active_endpoint_keys {
                    state.active_endpoint_keys = keys.clone();
                }
            }
            RealmActorUpdatePayload::Transfer {
                new_service_id,
                new_registration_event_id,
                next_control_generation,
                active_endpoint_keys,
                new_service_acceptance_signature,
                ..
            } => {
                if !arkret_wire::ProtocolTimeToleranceScenario::ActorNewService.accepts_at(
                    new_service_acceptance_signature.created_at,
                    commit.committed_at,
                ) {
                    return Err(invalid(
                        "successor Service accepted after the permitted clock window",
                    ));
                }
                let doc = successor.ok_or_else(|| invalid("missing successor Service document"))?;
                let reg = crate::managed_message_actor::registration_for_scope(
                    conn,
                    &realm,
                    &state.applet_id,
                    new_service_id,
                )
                .await?;
                reg.manifest
                    .registration_epoch_evidence
                    .validate_against_did_document(doc)
                    .map_err(invalid)?;
                arkret_identity::verify_realm_actor_manager_successor(
                    subject,
                    &state,
                    &source.commit_id,
                    &update,
                    doc,
                )
                .map_err(invalid)?;
                RealmAuthorizationCut::require_realm_actor_transfer(
                    conn,
                    event,
                    commit,
                    prepared,
                    &state.applet_id,
                    &update,
                )
                .await?;
                state.service_id = new_service_id.clone();
                state.registration_ref = new_registration_event_id.clone();
                state.control_generation = *next_control_generation;
                state.active_endpoint_keys = active_endpoint_keys.clone();
            }
        }
    }
    #[derive(diesel::QueryableByName)]
    struct Registered {
        #[diesel(sql_type=diesel::sql_types::Bool)]
        present: bool,
    }
    let registered=sql_query("SELECT EXISTS (SELECT 1 FROM applet_registration_current_states r JOIN applet_registration_instances a ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref JOIN applet_installations i ON i.applet_id=r.applet_id AND i.service_id=r.service_id AND i.record#>>'{registration_event,event_id}'=a.registration_event_ref WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND a.registration_event_ref=$4) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(state.applet_id.as_str()).bind::<Text,_>(state.service_id.as_str()).bind::<Text,_>(state.registration_ref.as_str())
        .get_result::<Registered>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !registered.present {
        return Err(invalid("Bot registration absent or replaced"));
    }
    crate::authority_commit::queue_event_in_connection(conn, event, commit.committed_at).await?;
    let result = crate::authority_commit::commit_verified_realm_owner_in_connection(
        conn,
        transaction,
        prepared,
    )
    .await?;
    if !matches!(
        result,
        coland_storage::AuthorityCommitWriteOutcome::Committed
    ) {
        return Err(invalid("Bot control head changed"));
    }
    crate::realm_actor_control::write_current(conn, &actor, selector, json!(state), commit).await?;
    crate::producer_signer_keys::retain_prepared_applet_in_connection(conn, event, commit, &fact)
        .await?;
    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        &approvals,
        &json!({"bot":actor}),
    )
    .await?;
    let outcome = AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: commit.clone(),
    };
    crate::realm_actor_material::retain_outcome(
        conn,
        event,
        &actor,
        digest,
        &outcome,
        commit.committed_at,
    )
    .await?;
    Ok(outcome)
}

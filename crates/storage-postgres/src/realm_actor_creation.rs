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
    let candidate = crate::realm_actor_control::creation(event)?
        .ok_or_else(|| invalid("Service creation replay requires its original candidate"))?;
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
        crate::realm_actor_control::require_free_creation_key(conn, event, &candidate).await?;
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
        crate::realm_actor_material::has_creation_receipt(conn, event, &candidate.actor_id, digest)
            .await?;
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
    prepared: Option<&EventApprovalCommit>,
    digest: &arkret_wire::Hash,
) -> Result<Option<AuthoritySubmitResponseBody>, PgTransactionError> {
    let event = &transaction.event;
    let commit = &transaction.commit;
    let candidate = crate::realm_actor_control::creation(event)?
        .ok_or_else(|| invalid("creation unit requires its exact Event kind"))?;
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
    crate::realm_actor_content_backup::retain_current_recipient(conn, &candidate.actor_id).await?;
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
                serde_json::json!({"kind":"realm_actor_manager", "actor_id":candidate.actor_id}),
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

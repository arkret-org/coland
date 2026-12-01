//! Verify an Agent PCR enrollment Welcome against its committed Add and the
//! exact current runtime authorization before disclosing its original bytes.
use arkret_wire::{EventKind, MlsWelcomeDelivery, MlsWelcomeRecipientEndpoint, ScopeRef};
use diesel::sql_types::{Bool, Jsonb, Nullable};

use super::*;

pub(super) async fn eligible(
    conn: &mut AsyncPgConnection,
    welcome: &MlsWelcomeDelivery,
    handoff: Option<&coland_storage::AgentEndpointGuard>,
) -> PersistenceResult<bool> {
    let MlsWelcomeRecipientEndpoint::AgentRuntime {
        verification_method,
    } = &welcome.recipient_endpoint
    else {
        return Ok(false);
    };
    let Some(agent) = welcome.recipient_actor_id.as_account_id() else {
        return Ok(false);
    };
    let realm = &welcome.realm_id;
    if !matches!(&welcome.effective_scope, ScopeRef::Realm {realm_id} if realm_id == realm)
        || handoff.is_some_and(|e| {
            &e.agent_id != &agent.principal_id
                || &e.pcr_realm_id != realm
                || &e.verification_method != verification_method
        })
    {
        return Ok(false);
    }
    let bound = sql_query("SELECT EXISTS(SELECT 1 FROM agent_principals a
        JOIN realm_authorities g ON g.realm_id=a.principal_control_realm_id
        JOIN mls_welcome_deliveries w ON w.realm_id=g.realm_id AND w.recipient=a.id
            AND w.recipient_verification_method=a.authorized_verification_method
            AND w.recipient_authorization_event_ref=a.authorized_event_ref
        JOIN realm_commits c ON c.event_pk=w.commit_event_pk AND c.realm_id=w.realm_id
        WHERE a.id=$1 AND a.principal_control_realm_id=$2 AND a.state='active'
          AND g.service_id=$3 AND w.welcome_id=$4 AND w.delivery_json=$5
          AND w.recipient_endpoint_kind='agent_runtime' AND w.recipient_verification_method=$6
          AND ($7::text IS NULL OR w.recipient_authorization_event_ref=$7)
          AND c.commit_json->>'event_ref'=$8 AND (w.state='queued' OR (NOT $9 AND w.state='deferred'))) AS present")
        .bind::<Text,_>(agent.principal_id.as_str()).bind::<Text,_>(realm.as_str())
        .bind::<Text,_>(agent.station_id.as_str()).bind::<Text,_>(welcome.welcome_id.as_str())
        .bind::<Jsonb,_>(serde_json::json!(welcome)).bind::<Text,_>(verification_method.as_str())
        .bind::<Nullable<Text>,_>(handoff.map(|e| e.authorization_ref.event_id.as_str()))
        .bind::<Text,_>(welcome.commit_event_ref.as_str()).bind::<Bool,_>(handoff.is_some())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if !bound {
        return Ok(false);
    }
    let Some(full) = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &welcome.commit_event_ref,
    )
    .await?
    else {
        return Ok(false);
    };
    if full.event.scope_ref != welcome.effective_scope
        || full.event.actor_id != welcome.recipient_actor_id
    {
        return Ok(false);
    }
    current_enrollment(conn, &full.event, handoff.is_some()).await
}

/// The accepted controller-signed Add and native lifecycle are checked on
/// the caller's transaction snapshot. Public material reads are read-only.
pub(crate) async fn current_enrollment(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    lock: bool,
) -> PersistenceResult<bool> {
    let Some(agent) = event.actor_id.as_account_id() else {
        return Ok(false);
    };
    let realm = &event.realm_id;
    if event.kind != EventKind::MlsCommit
        || event.executed_by.is_none()
        || !matches!(&event.scope_ref, ScopeRef::Realm {realm_id} if realm_id == realm)
    {
        return Ok(false);
    }
    let Some((_, provision, _)) =
        crate::agent_provisioning::declared_agent_provision_snapshot_in_connection(conn, realm)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
    else {
        return Ok(false);
    };
    let Some(controller) = provision.history_custody.custodian_actor_id.as_account_id() else {
        return Ok(false);
    };
    if event.executed_by.as_ref() != Some(&provision.history_custody.custodian_actor_id)
        || event.authorization_ref.as_ref().map(|id| id.as_str())
            != Some(provision.controller_authorization_ref.as_str())
        || agent == controller
        || agent.station_id != controller.station_id
        || provision.agent_id != agent.principal_id
        || provision.controller_principal_id != controller.principal_id
        || &provision.principal_control_realm_id != realm
    {
        return Ok(false);
    }
    Ok(
        crate::agent_interaction_current_states::owned_provenance_in_connection(
            conn,
            agent,
            controller,
            chrono::Utc::now(),
            lock,
        )
        .await?
        .is_some(),
    )
}

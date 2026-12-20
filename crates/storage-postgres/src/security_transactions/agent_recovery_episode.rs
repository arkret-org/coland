//! An Agent recovery cut belongs to its original accepted key replacement.
use std::collections::BTreeMap;

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentEndpoint;
use arkret_wire::{CommittedEventRef, EndpointId, Event, EventId, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use horme::RunQueryDsl as _;
use serde_json::json;

use crate::{AsyncPgConnection, JsonPayloadRow};

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: Agent recovery {detail}"))
}

pub(super) fn endpoint(event: &Event) -> PersistenceResult<(ContentEndpoint, String)> {
    let payload = event.as_agent_key_authorize().map_err(unavailable)?;
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("has no Account"))?;
    let controller = event
        .executed_by
        .as_ref()
        .and_then(|actor| actor.as_account_id())
        .ok_or_else(|| unavailable("has no original controller"))?;
    if account.principal_id != payload.agent_id
        || controller.principal_id != payload.accountable_principal_id
        || account.station_id != controller.station_id
        || account == controller
    {
        return Err(unavailable(
            "original controller or runtime subject differs",
        ));
    }
    let key = arkret_signatures::agent::validate_agent_runtime_public_key(
        &payload.public_key,
        &payload.verification_method,
    )
    .map_err(unavailable)?;
    let replacement = ContentEndpoint {
        actor_id: event.actor_id.clone(),
        endpoint: EndpointId::AgentRuntime {
            verification_method: payload.verification_method,
        },
        authorization_event_ref: event.event_id.clone(),
        signature_key_base64url: arkret_canonical::base64url_encode(key.raw_public_key),
    };
    replacement.validate().map_err(unavailable)?;
    Ok((replacement, key.public_key_digest.to_string()))
}

/// The accepted original and its native controller admission witness prove
/// activation without requiring an independent pairing receipt. Expiry of a
/// historical authorization does not invalidate its accepted original.
pub(super) async fn accepted_authorization(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> PersistenceResult<()> {
    let (replacement, _) = endpoint(event)?;
    let realm = event.require_realm_id().map_err(unavailable)?;
    let controller = event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or_else(|| unavailable("missing native controller"))?;
    let (original, commit) =
        super::content_recovery_source::original(conn, &event.event_id, &realm).await?;
    if original != *event || commit.governance_generation != 0 {
        return Err(unavailable("native authorization original differs"));
    }
    let (owner_pcr, provision, reference) =
        crate::agent_provisioning::declared_agent_provision_snapshot_in_connection(conn, &realm)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
            .ok_or_else(|| unavailable("native authorization has no accepted provision"))?;
    if replacement
        .actor_id
        .as_account_id()
        .is_none_or(|agent| provision.agent_id != agent.principal_id)
        || provision.controller_principal_id != controller.principal_id
    {
        return Err(unavailable("native authorization provision differs"));
    }
    crate::agent_interaction_current_states::require_owned_controller_source(
        conn,
        &original,
        &commit,
        controller,
        &owner_pcr,
        "agent_pcr_controller",
        Some(&reference),
    )
    .await?;
    Ok(())
}

/// Called within the accepted native authorize transaction, after the key
/// Claim was independently verified and its original signer witness retained.
/// Only a new raw key replacing an actual active authorization creates an
/// episode. A first authorization and same-key renewal do not create one.
pub(crate) async fn retain_replacement(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let payload = event.as_agent_key_authorize().map_err(unavailable)?;
    if payload.supersedes.is_empty() {
        return Ok(());
    }
    let (replacement, _) = endpoint(event)?;
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("has no Account"))?;
    let rows = sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=$1 AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$1::text) AND c.stream_position<$2 AND e.state='committed' AND e.kind='ak.agent.key.authorize' AND e.envelope->'actor_id'=$3 ORDER BY c.stream_position")
        .bind::<Text,_>(event.require_realm_id().map_err(unavailable)?.as_str())
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(commit.stream_position).map_err(unavailable)?)
        .bind::<Jsonb,_>(json!(event.actor_id)).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut old = BTreeMap::new();
    for row in rows {
        let original: Event = serde_json::from_value(row.payload).map_err(unavailable)?;
        let (prior, _) = endpoint(&original)?;
        accepted_authorization(conn, &original).await?;
        if prior.signature_key_base64url == replacement.signature_key_base64url {
            return Err(PersistenceError::Conflict(
                "failed_precondition: reused Agent recovery key".into(),
            ));
        }
        old.insert(prior.authorization_event_ref, prior.endpoint);
    }
    if payload
        .supersedes
        .iter()
        .any(|prior| !old.contains_key(&prior.authorized_event_ref))
    {
        return Err(unavailable("superseded authorization original is absent"));
    }
    super::replacement_freshness::check_mls_history(
        conn,
        account,
        &old,
        &replacement.signature_key_base64url,
    )
    .await?;
    super::content_recovery_preparation::retain_endpoint(conn, replacement, commit, None).await
}

/// Must hold the Agent producer lock for the cut through publication or delivery.
async fn live(conn: &mut AsyncPgConnection, event: &Event) -> PersistenceResult<bool> {
    let key = event.as_agent_key_authorize().map_err(unavailable)?;
    if key
        .expires_at
        .is_some_and(|time| time <= arkret_canonical::Timestamp::now())
    {
        return Ok(false);
    }
    let exists=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM agent_status_current_states s JOIN agent_key_current_states k USING(realm_id,agent_id) CROSS JOIN LATERAL jsonb_array_elements(k.value->'authorizations') entry WHERE s.realm_id=$1 AND s.agent_id=$2 AND s.value=to_jsonb('active'::text) AND entry->>'tag_id'=($3 || ':1'))) AS payload")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(key.agent_id.as_str()).bind::<Text,_>(event.event_id.as_str())
        .get_result::<JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    serde_json::from_value(exists.payload).map_err(unavailable)
}

pub(super) async fn current(
    conn: &mut AsyncPgConnection,
    authorization: &EventId,
    cut: &CommittedEventRef,
    expected: &ContentEndpoint,
) -> PersistenceResult<Option<Option<arkret_canonical::Timestamp>>> {
    let (event, committed) = super::content_recovery_source::original(
        conn,
        authorization,
        cut.stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let (replacement, _) = endpoint(&event)?;
    if &replacement != expected
        || cut.commit_id != committed.commit_id
        || cut.event_id != event.event_id
        || cut.stream_position != committed.stream_position
        || cut.stream_ref != committed.stream_ref
    {
        return Err(unavailable(
            "original authorization differs from retained cut",
        ));
    }
    let payload = event.as_agent_key_authorize().map_err(unavailable)?;
    accepted_authorization(conn, &event).await?;
    if !live(conn, &event).await? {
        return Ok(None);
    }
    crate::authority_commit::check_agent_endpoint_current_in_connection(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &payload.agent_id,
        cut,
        &payload.verification_method,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    Ok(Some(payload.expires_at))
}

mod custody;
mod reader;
pub(super) use custody::custodian;
pub(super) use reader::{inventory, preparation, preparation_for_operation, qualify};

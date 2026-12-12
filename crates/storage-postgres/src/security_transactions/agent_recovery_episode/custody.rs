//! Private Agent preparation for the device named by the original custody policy.
use arkret_models_crypto::ContentEndpoint;
use arkret_wire::{CommittedEventRef, EventId, RealmId};
use coland_storage::{
    AccountContentDeliveryGuard as _, HumanPcrHistoryReader, PersistenceError, PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use super::super::content_recovery_preparation::{EpisodeRead, read_bound};
use super::{endpoint, receipt, unavailable};
use crate::account_content_delivery::DeliveryGuard;

pub(in super::super) async fn custodian(
    mut held: Box<DeliveryGuard>,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
    owner_pcr: &RealmId,
) -> PersistenceResult<EpisodeRead> {
    let owner = &reader.account_id;
    let conn = held.connection();
    // Route only a known pairing of this controller. Its receipt only selects
    // the candidate. Original ownership, custody and the holder are checked below.
    let row=sql_query("SELECT jsonb_build_array(e.replacement,e.pcr_cut) AS payload FROM content_recovery_episodes e JOIN agent_pairing_receipts r ON r.authorize_event_ref=e.agent_pairing_ref WHERE e.authorization_event_ref=$1 AND r.controller_principal_id=$2 AND r.activation_state='active' AND NOT EXISTS (SELECT 1 FROM content_recovery_episodes n WHERE n.actor_id=e.actor_id AND (n.pcr_cut->>'stream_position')::bigint>(e.pcr_cut->>'stream_position')::bigint) FOR SHARE OF r")
        .bind::<Text,_>(authorization.as_str()).bind::<Text,_>(owner.principal_id.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    };
    let (replacement, cut): (ContentEndpoint, CommittedEventRef) =
        serde_json::from_value(row.payload).map_err(unavailable)?;
    let agent = replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing Agent subject"))?;
    let realm = cut
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(custody) = crate::pcr_history_read::custody::resolve(conn, owner, realm).await? else {
        return Err(unavailable("missing original Agent provision"));
    };
    if &custody.agent != agent || &custody.owner_pcr != owner_pcr {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    }
    // Recheck the latest pairing after the provenance reader holds the
    // Agent writer lock; another replacement may have completed since routing.
    let next=sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE actor_id=$1 ORDER BY (pcr_cut->>'stream_position')::bigint DESC LIMIT 1 FOR SHARE")
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(replacement.actor_id))
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if next.payload.as_str() != Some(authorization.as_str()) {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    }
    let (original, commit) =
        super::super::content_recovery_source::original(conn, authorization, realm).await?;
    if endpoint(&original)?.0 != replacement
        || receipt(conn, &original).await?.as_deref() != Some("active")
        || cut.event_id != original.event_id
        || cut.commit_id != commit.commit_id
        || cut.stream_position != commit.stream_position
        || cut.stream_ref != commit.stream_ref
    {
        return Err(unavailable("custody original or pairing cut differs"));
    }
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(EpisodeRead::CurrentStatusRequired);
    }
    let expires = crate::pcr_history_read::qualify(conn, reader, owner_pcr, &owner.station_id)
        .await?
        .min(custody.expires);
    read_bound(held, expires, authorization, &replacement, &cut, false).await
}

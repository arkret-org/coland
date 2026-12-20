//! Narrow preparation access for the current Human Device controlling an Agent.
use arkret_models_crypto::ContentEndpoint;
use arkret_wire::{CommittedEventRef, EventId, RealmId};
use coland_storage::{
    AccountContentDeliveryGuard as _, HumanPcrHistoryReader, PersistenceError, PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use super::super::content_recovery_preparation::{EpisodeRead, read_bound};
use super::{current, unavailable};
use crate::account_content_delivery::DeliveryGuard;

pub(in super::super) async fn custodian(
    mut held: Box<DeliveryGuard>,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
    owner_pcr: &RealmId,
) -> PersistenceResult<EpisodeRead> {
    let owner = &reader.account_id;
    let conn = held.connection();
    // The declaration is a routing candidate. Actual accepted ownership and
    // the controller's current device are rechecked before disclosure.
    let row=sql_query("SELECT jsonb_build_array(e.replacement,e.pcr_cut) AS payload FROM content_recovery_episodes e JOIN agent_pcr_genesis_declaration_current_states d ON d.principal_control_realm_id=e.pcr_cut->'stream_ref'->>'realm_id' JOIN principal_resolutions p ON p.pcr_realm_id=d.realm_id WHERE e.authorization_event_ref=$1 AND e.transaction_id IS NULL AND p.principal_id=$2 AND p.station_id=$3 AND p.pcr_realm_id=$4")
        .bind::<Text,_>(authorization.as_str()).bind::<Text,_>(owner.principal_id.as_str())
        .bind::<Text,_>(owner.station_id.as_str()).bind::<Text,_>(owner_pcr.as_str())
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
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(EpisodeRead::CurrentStatusRequired);
    }
    let expires =
        crate::pcr_history_read::qualify(conn, reader, owner_pcr, &owner.station_id).await?;
    crate::pcr_history_read::agent_control::qualify(conn, owner, owner_pcr, realm, agent).await?;
    // Recheck the latest episode under the controller and Agent writer locks.
    let next=sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE actor_id=$1 ORDER BY (pcr_cut->>'stream_position')::bigint DESC LIMIT 1 FOR SHARE")
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(replacement.actor_id))
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if next.payload.as_str() != Some(authorization.as_str()) {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    }
    let Some(key_expiry) = current(conn, authorization, &cut, &replacement).await? else {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    };
    let expires = key_expiry.map_or(expires, |deadline| expires.min(deadline));
    read_bound(held, expires, authorization, &replacement, &cut, false).await
}

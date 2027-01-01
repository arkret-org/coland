//! A parent Realm membership is necessary, but cannot admit a Call Signal.
use arkret_models_crypto::ContentEndpoint;
use arkret_wire::MlsGroupValue;

use super::*;
use crate::mls_group_current_states::{call as legs, scope_key};

pub(super) async fn restrict_recipients(
    conn: &mut AsyncPgConnection,
    query: &SignalScopeAuthorityQuery<'_>,
    group: &MlsGroupValue,
    position: u64,
    recipients: &mut Vec<ActorId>,
) -> PersistenceResult<bool> {
    let Some((sender_endpoint, _)) = query.sender_endpoint else {
        return Ok(false);
    };
    // This also verifies the original CallCreate, its parent, and a live Call.
    let Some(roster) = legs::roster(conn, query.scope).await? else {
        return Ok(false);
    };
    let rows = diesel::sql_query(
        "SELECT b.binding AS payload FROM mls_endpoint_current_bindings b
         WHERE b.scope_key=$1 AND b.current_event_ref=$2 AND b.epoch=$3
           AND b.actor_id=b.binding->'actor_id'
           AND NOT EXISTS (SELECT 1 FROM call_mls_leg_revocations r
             WHERE r.scope_key=b.scope_key AND r.actor_id=b.actor_id
               AND r.origin_event_ref=b.origin_event_ref)",
    )
    .bind::<Text, _>(scope_key(query.scope)?)
    .bind::<Text, _>(group.current_mls_commit_event_ref.as_str())
    .bind::<diesel::sql_types::BigInt, _>(i64::try_from(group.epoch).map_err(unavailable)?)
    .load::<crate::query_rows::JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut leaves = Vec::new();
    for row in rows {
        let leaf: ContentEndpoint = serde_json::from_value(row.payload).map_err(unavailable)?;
        if roster.joined_at(&leaf.actor_id, &leaf.endpoint, position) {
            leaves.push(leaf);
        }
    }
    recipients.retain(|actor| leaves.iter().any(|leaf| &leaf.actor_id == actor));
    // Recheck the actual sending and delivering devices independently. An
    // actor's other leg must never confer eligibility on this endpoint.
    for (actor, endpoint) in std::iter::once((query.sender, sender_endpoint)).chain(query.recipient)
    {
        let mut matching = leaves
            .iter()
            .filter(|leaf| &leaf.actor_id == actor && &leaf.endpoint == endpoint);
        let Some(leaf) = matching.next() else {
            return Ok(false);
        };
        if matching.next().is_some()
            || !recipients.contains(actor)
            || !Box::pin(legs::leg_current(
                conn,
                query.scope,
                actor,
                endpoint,
                &leaf.authorization_event_ref,
            ))
            .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

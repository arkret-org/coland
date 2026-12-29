//! Realm visibility and membership checks used by the protocol routes.

use arkret_canonical::Timestamp;
use arkret_identifiers::RealmId;
#[cfg(test)]
use arkret_wire::PlaintextDataClassKind;
use coland_services::identity::SessionIdentityState as SessionRecord;
use serde_json::Value;

use crate::state::AppState;
#[cfg(test)]
use crate::wire::now;

pub fn realm_scope_to_realm_id(scope_id: &str) -> Option<String> {
    RealmId::new(scope_id.to_owned())
        .ok()
        .map(|realm_id| realm_id.as_str().to_owned())
}

pub async fn is_realm_deleted(state: &AppState, realm_or_internal_id: &str) -> bool {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_meta_deleted(state, &realm_id).await,
        None => false,
    }
}

pub async fn realm_discoverability(state: &AppState, realm_or_internal_id: &str) -> String {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_discoverability_for_id(state, &realm_id).await,
        None => "invite_only".to_owned(),
    }
}

pub async fn realm_has_member(state: &AppState, realm_or_internal_id: &str, actor: &str) -> bool {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_has_member_by_id(state, &realm_id, actor).await,
        None => false,
    }
}

pub async fn realm_id_accessible(
    state: &AppState,
    realm_or_internal_id: &str,
    session: Option<&SessionRecord>,
) -> bool {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_id_accessible_for_id(state, &realm_id, session).await,
        None => false,
    }
}

pub async fn realm_history_access(state: &AppState, realm_or_internal_id: &str) -> String {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_history_access_for_id(state, &realm_id).await,
        None => "since_join".to_owned(),
    }
}

pub async fn realm_member_joined_at(
    state: &AppState,
    realm_or_internal_id: &str,
    actor: &str,
) -> Option<Timestamp> {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => realm_member_joined_at_for_id(state, &realm_id, actor).await,
        None => None,
    }
}

pub async fn realm_event_visible_to_session(
    state: &AppState,
    realm_or_internal_id: &str,
    event_created_at: Timestamp,
    _sender: Option<&str>,
    session: Option<&SessionRecord>,
) -> bool {
    let Some(session) = session else {
        return false;
    };
    let Ok(actor) =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)
    else {
        return false;
    };
    let actor_key = actor.to_string();
    if !realm_has_member(state, realm_or_internal_id, &actor_key).await {
        return false;
    }
    match realm_history_access(state, realm_or_internal_id)
        .await
        .as_str()
    {
        "all_history_for_current_members" => true,
        "since_join" => realm_member_joined_at(state, realm_or_internal_id, &actor_key)
            .await
            .is_some_and(|joined_at| event_created_at >= joined_at),
        _ => false,
    }
}

#[cfg(test)]
pub async fn realm_allows_plaintext_service_for_data_class(
    state: &AppState,
    realm_or_internal_id: &str,
    data_class: PlaintextDataClassKind,
) -> bool {
    match realm_scope_to_realm_id(realm_or_internal_id) {
        Some(realm_id) => {
            realm_allows_plaintext_service_for_data_class_id(state, &realm_id, data_class).await
        }
        None => false,
    }
}

pub async fn realm_meta_deleted(state: &AppState, realm_id: &str) -> bool {
    state
        .realms()
        .realm_metadata(realm_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|record| record.deleted)
}

pub async fn realm_discoverability_for_id(state: &AppState, realm_id: &str) -> String {
    // The accepted control projection is authoritative. Live semantic apply
    // stores Realm create entries as `{object: Realm}`, while canonical Commit
    // replay stores the ordered-log value as `{value: Realm + entry_id}`.
    // Resolve both before consulting the service-local metadata mirror, which
    // may legitimately lag a freshly materialized Commit.
    let projected = state.projections().read(|projection| {
        projection
            .realm_facet_value(realm_id, coland_domain::reducer::facet::REALM_DISCOVERY)
            .and_then(|value| {
                value
                    .get("value")
                    .and_then(Value::as_str)
                    .or_else(|| value.as_str())
            })
            .map(ToOwned::to_owned)
    });
    if let Some(discoverability) = projected {
        return discoverability;
    }
    state
        .realms()
        .realm_metadata(realm_id)
        .await
        .ok()
        .flatten()
        .map(|record| record.discoverability)
        .unwrap_or_else(|| {
            if directory_realm_is_public(state, realm_id) {
                "public".to_owned()
            } else {
                "invite_only".to_owned()
            }
        })
}

pub async fn realm_has_member_by_id(state: &AppState, realm_id: &str, actor: &str) -> bool {
    if realm_meta_deleted(state, realm_id).await {
        tracing::warn!(%realm_id, %actor, "realm_has_member_by_id: realm marked deleted");
        return false;
    }
    let Ok(realm_id_typed) = RealmId::new(realm_id.to_owned()) else {
        tracing::warn!(%realm_id, %actor, "realm_has_member_by_id: invalid realm_id shape");
        return false;
    };
    let Ok(actor_typed) = serde_json::from_str::<arkret_wire::ActorId>(actor) else {
        tracing::warn!(%realm_id, %actor, "realm_has_member_by_id: invalid ActorId shape");
        return false;
    };
    // A process-local join can outlive a leave committed by another Station worker.
    if !state
        .authority_commits()
        .accepted_realm_reader(&realm_id_typed, &actor_typed)
        .await
        .unwrap_or(false)
    {
        return false;
    }
    if matches!(&actor_typed, arkret_wire::ActorId::Account { account_id: arkret_wire::AccountId { station_id, .. } } if *station_id == state.service_core_id())
        && let Some(principal) = actor_typed.signing_principal_id()
    {
        match state.agent_principals().agent(principal.as_str()).await {
            Err(_) => return false,
            Ok(Some(agent)) => return crate::routing::identity::agent_pcr::validate_effective_agent_realm_membership(
                state, &agent, realm_id, Timestamp::now(),
            ).await.is_ok(),
            Ok(None) => {}
        }
    }
    true
}

/// Check if a Realm is accessible for backfill/subscribe.
///
/// Data-plane backfill and subscription require the session's actor to read
/// the Realm in this Station's accepted typed current -- a current joined
/// member, governed here or held as a verified replica, or the owner of its
/// principal-control Realm. Discoverability and the history range ratchet
/// never grant timeline access.
pub async fn realm_id_accessible_for_id(
    state: &AppState,
    realm_id: &str,
    session: Option<&SessionRecord>,
) -> bool {
    let Some(session) = session else {
        return false;
    };
    let Ok(actor) =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)
    else {
        return false;
    };
    let Ok(realm_id) = RealmId::new(realm_id.to_owned()) else {
        return false;
    };
    state
        .authority_commits()
        .accepted_realm_reader(&realm_id, &actor)
        .await
        .unwrap_or(false)
}

/// Look up the current one-way `history_access` ratchet value. Missing or
/// unrecognized state fails closed to `since_join`.
pub async fn realm_history_access_for_id(state: &AppState, realm_id: &str) -> String {
    if let Some(value) = state
        .projections()
        .read(|projection| projection.realm_history_access(realm_id))
    {
        return value;
    }
    state
        .realms()
        .realm_metadata(realm_id)
        .await
        .ok()
        .flatten()
        .map(|record| record.history_access.clone())
        .filter(|value| {
            matches!(
                value.as_str(),
                "since_join" | "all_history_for_current_members"
            )
        })
        .unwrap_or_else(|| "since_join".to_owned())
}

fn directory_realm_is_public(state: &AppState, realm_id: &str) -> bool {
    let Ok(realm_id) = RealmId::new(realm_id.to_owned()) else {
        return false;
    };
    state
        .realm_directory()
        .entry(&realm_id)
        .is_some_and(|entry| entry.public)
}

/// A cached join timestamp is usable only for the same persisted generation.
/// An ordinary Realm owner can also leave and rejoin.
pub async fn realm_member_joined_at_for_id(
    state: &AppState,
    realm_id: &str,
    actor: &str,
) -> Option<Timestamp> {
    let realm = RealmId::new(realm_id.to_owned()).ok()?;
    let member = serde_json::from_str::<arkret_wire::ActorId>(actor).ok()?;
    if let Some(generation) = state
        .authority_commits()
        .accepted_join_generation(&realm, &member)
        .await
        .ok()?
    {
        if let Some(joined) = state.projections().read(|projection| {
            projection
                .member(realm_id, actor)
                .filter(|m| {
                    m.state == "join"
                        && m.membership_event_ref.as_deref() == Some(generation.as_str())
                })
                .map(|m| m.joined_at)
        }) {
            return Some(joined);
        }
        let record = state
            .content_authority()
            .committed_event(&generation)
            .await
            .ok()??;
        return (record.event.event_id == generation).then_some(record.event.created_at);
    }
    if state
        .authority_commits()
        .accepted_ordinary_realm(&realm)
        .await
        .ok()?
    {
        return None;
    }
    let meta = state.realms().realm_metadata(realm_id).await.ok().flatten();
    if meta.as_ref().is_some_and(|record| record.owner == actor) {
        return meta.map(|record| record.created_at);
    }
    None
}

#[cfg(test)]
/// Whether the Realm's current `plaintext_visible_services` declaration in
/// this Station's accepted typed current -- governing or held as an anchored
/// replica -- lists this Station for `data_class`, unexpired. The
/// machine-checkable `data_classes[]` alone authorizes plaintext.
pub async fn realm_allows_plaintext_service_for_data_class_id(
    state: &AppState,
    realm_id: &str,
    data_class: PlaintextDataClassKind,
) -> bool {
    let Ok(realm_id) = RealmId::new(realm_id.to_owned()) else {
        return false;
    };
    let Ok(Some(declared)) = state
        .authority_commits()
        .accepted_plaintext_visible_services(&realm_id)
        .await
    else {
        return false;
    };
    let now = now();
    let station = state.service_core_id();
    declared.iter().any(|service| {
        service.service_id == station
            && service.data_classes.contains(&data_class)
            && service.expires_at.is_none_or(|expires_at| expires_at > now)
    })
}

//! A channel narrows what one gateway may do. It cannot partition the
//! installation into several gateways in the same effective scope.
use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_applet::{AppletRegistrationPayload, RealmActorDeviceAuthorizationValue};
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, CapabilitySubject, GrantConstraintEffect, GrantConstraintKind,
    GrantConstraintSubkind,
};
use arkret_wire::{ActorId, AppletId, DidCoreId, Event, EventId, GrantId, RealmId, ScopeRef};
use coland_storage::{AppletManagedDeviceAuthority, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;
use serde_json::json;

use super::denied;
use crate::applet_current_states::{
    finite_source_for_event, original_body_matches, original_grant,
};
use crate::capability_grant_current_states::{
    RealmAuthorityRootCurrent, accepted_grant_is_current,
};

/// The caller independently checks the exact channel, action and all parent
/// constraints. Count distinct subjects, never the number of matching grants.
pub(crate) async fn require_unique_gateway(
    conn: &mut AsyncPgConnection,
    event: &Event,
    registration: &AppletRegistrationPayload,
    parent_grant_id: &GrantId,
    grants: &BTreeMap<GrantId, CapabilityGrant>,
    root: &RealmAuthorityRootCurrent,
    at: Timestamp,
) -> PersistenceResult<()> {
    let gateway = event
        .ghost_gateway()
        .ok_or_else(|| denied("Missing Ghost gateway"))?;
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let selected: GrantId = event
        .authorization_ref
        .as_ref()
        .ok_or_else(|| denied("Missing gateway authorization"))?
        .as_str()
        .parse()
        .map_err(|_| denied("Invalid gateway authorization"))?;
    let service = ActorId::service(registration.service_id.clone());
    let instance = current_instance(
        conn,
        &realm,
        &registration.applet_id,
        &registration.service_id,
        parent_grant_id,
    )
    .await?;
    let mut candidates = Vec::new();
    for child in grants.values() {
        let Some(actor) = gateway_subject(
            child,
            &service,
            &registration.applet_id,
            &registration.registration_epoch,
        ) else {
            continue;
        };
        if (actor == gateway && child.id != selected)
            || !accepted_grant_is_current(&child.id, grants, root, &realm, at)?
        {
            continue;
        }
        let (original, body) = original_grant(conn, &child.id, &realm).await?;
        original_body_matches(child, body, &realm)?;
        if original.event.actor_id != service
            || original.event.applet_id.as_ref() != Some(&registration.applet_id)
        {
            return Err(denied(
                "Gateway authorization differs from its Service original",
            ));
        }
        let frozen = finite_source_for_event(conn, &original.event, grants)
            .await?
            .ok_or_else(|| denied("Gateway lacks an accepted installation source"))?;
        if &frozen.parent_grant_id != parent_grant_id
            || frozen.registration_instance_event_ref != instance
            || frozen.scope != event.scope_ref
            || frozen.registration_epoch != registration.registration_epoch
        {
            continue;
        }
        candidates.push(actor);
    }
    require_selected_gateway(gateway, &candidates)
}

// Eligibility spans every channel on this installation. The authorizing
// grant and its Service parent must still match the *signed* channel.
fn gateway_subject<'a>(
    child: &'a CapabilityGrant,
    service: &ActorId,
    applet: &AppletId,
    epoch: &arkret_wire::Hash,
) -> Option<&'a ActorId> {
    let CapabilitySubject::Actor(actor) = &child.subject else {
        return None;
    };
    if &child.issuer_id != service || actor.as_realm_actor_id().is_none() {
        return None;
    }
    child
        .constraints
        .iter()
        .any(|rule| {
            rule.constraint_kind == GrantConstraintKind::AuthorityControl
                && rule.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
                && rule.effect == GrantConstraintEffect::Allow
                && rule.applet_id.as_ref() == Some(applet)
                && rule.registration_epoch.as_ref() == Some(epoch)
                && rule.executed_by.as_ref() == Some(actor)
                && rule
                    .allowed_channel_bindings
                    .as_ref()
                    .is_some_and(|items| !items.is_empty())
        })
        .then_some(actor)
}

fn require_selected_gateway(gateway: &ActorId, candidates: &[&ActorId]) -> PersistenceResult<()> {
    if !candidates.contains(&gateway) {
        return Err(denied("Gateway is not bound to this installation instance"));
    }
    if candidates.iter().any(|candidate| *candidate != gateway) {
        return Err(denied(
            "Multiple authorized gateways for one installation and scope",
        ));
    }
    Ok(())
}

// The public installation key is (registration instance, parent Grant).
// Reassertions retain the instance. Replacing a registration then restoring
// its epoch must never reactivate a parent from the closed instance.
async fn current_instance(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    applet: &AppletId,
    service: &DidCoreId,
    parent: &GrantId,
) -> PersistenceResult<EventId> {
    use horme::OptionalExtension as _;
    #[derive(diesel::QueryableByName)]
    struct Instance {
        #[diesel(sql_type = Text)]
        instance_event_ref: String,
    }
    let row = sql_query(
        "SELECT r.instance_event_ref
         FROM applet_grant_registration_sources s
         JOIN applet_registration_instances i USING (realm_id, applet_id, registration_event_ref)
         JOIN applet_registration_current_states r
           ON r.realm_id=s.realm_id AND r.applet_id=s.applet_id AND r.service_id=s.service_id
          AND r.instance_event_ref=i.instance_event_ref
         WHERE s.realm_id=$1 AND s.applet_id=$2 AND s.service_id=$3 AND s.grant_id=$4
         FOR SHARE OF r",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(applet.as_str())
    .bind::<Text, _>(service.as_str())
    .bind::<Text, _>(parent.as_str())
    .get_result::<Instance>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| denied("Gateway parent is not bound to the current registration instance"))?;
    row.instance_event_ref
        .parse()
        .map_err(PersistenceError::database)
}

/// A second live Device can be authorized before it has a leaf. Inspect the
/// locked private Device cut independently of the winning MLS roster.
pub(super) async fn require_unique_device(
    conn: &mut AsyncPgConnection,
    authority: &AppletManagedDeviceAuthority,
    scope: &ScopeRef,
    at: Timestamp,
) -> PersistenceResult<()> {
    #[derive(diesel::QueryableByName)]
    struct DeviceRow {
        #[diesel(sql_type = Jsonb)]
        selector: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let rows = sql_query(
        "SELECT a.selector, a.value
         FROM realm_actor_current_states a
         WHERE a.realm_id=$1 AND a.actor_id=$2
           AND a.selector->>'kind'='realm_actor_device_authorization'
           AND NOT EXISTS (
                SELECT 1 FROM realm_actor_device_revoke_results r
                JOIN stream_commits c ON c.commit_id=r.proposal_commit_id
                JOIN canonical_events e ON e.pk=c.event_pk
                WHERE r.realm_id=a.realm_id AND r.actor_id=a.actor_id
                  AND r.command_result='accepted' AND e.state='committed'
                  AND e.kind='ak.device.revoke' AND e.envelope->'actor_id'=a.actor_id
                  AND e.envelope#>>'{payload,device_id}'=a.selector->>'device_id'
           ) FOR SHARE OF a",
    )
    .bind::<Text, _>(authority.realm_id.as_str())
    .bind::<Jsonb, _>(json!(authority.actor_id))
    .load::<DeviceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut bound = false;
    for row in rows {
        let grant: RealmActorDeviceAuthorizationValue =
            serde_json::from_value(row.value).map_err(PersistenceError::database)?;
        if grant.authorized_device_generation != authority.current_device_generation
            || at < grant.not_before
            || at >= grant.expires_at
            || !grant.scopes.contains_scope(scope)
        {
            continue;
        }
        if bound
            || grant.device_authorize_event_id != authority.authorization_ref.event_id
            || row.selector
                != json!(
                    arkret_wire::CurrentSelector::RealmActorDeviceAuthorization {
                        actor_id: authority.actor_id.clone(),
                        device_id: authority.device_id.clone(),
                    }
                )
            || grant.applet_id != authority.applet_id
        {
            return Err(denied("Ambiguous gateway Device for this scope"));
        }
        bound = true;
    }
    if !bound {
        return Err(denied("No current gateway Device for this scope"));
    }
    Ok(())
}

/// The accepted MLS state determines the active leaf set. The endpoint
/// binding supplies the independently checked Device and authorization ID.
pub(super) fn require_unique_leaf(
    current: &crate::content_dependencies::NativeContentGroup,
    endpoint: &arkret_models_crypto::ContentEndpoint,
    scope: &ScopeRef,
) -> PersistenceResult<()> {
    if &current.group.effective_scope != scope {
        return Err(denied("Gateway MLS group differs from its target scope"));
    }
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        scope
            .canonical_mls_group_id()
            .map_err(PersistenceError::database)?
            .as_str(),
        current.group.epoch,
    )
    .map_err(PersistenceError::database)?;
    let leaves = tracker.leaves().map_err(PersistenceError::database)?;
    require_matching_leaf(&leaves, endpoint)
}

fn require_matching_leaf(
    leaves: &[arkret_mls::MlsPublicEndpointLeaf],
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> PersistenceResult<()> {
    let mut matches = leaves
        .iter()
        .filter(|leaf| leaf.actor_id == endpoint.actor_id);
    if matches
        .next()
        .is_none_or(|leaf| leaf.signature_key.as_str() != endpoint.signature_key_base64url.as_str())
        || matches.next().is_some()
    {
        return Err(denied(
            "Gateway must have exactly one matching active MLS leaf",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

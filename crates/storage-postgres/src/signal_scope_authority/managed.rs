//! Managed Signal admission and projection share the same repeatable-read cut.
use arkret_models_collaboration::{
    RealmSignalProductAuthority, SignalAppletProductAuthority, SignalProductAuthority,
};
use arkret_models_kernel::governance::grant_constraint::GrantConstraintSubkind;
use arkret_models_kernel::governance::operation_wire::Policy;
use arkret_wire::{CapabilityActionId, PolicyKind};

use super::*;

fn policies(cut: &Cut) -> Vec<Policy> {
    cut.policies
        .values()
        .filter(|p| p.policy_kind == PolicyKind::Applet)
        .cloned()
        .collect()
}

fn grants(
    cut: &Cut,
    device: &coland_storage::AppletManagedDeviceAuthority,
    registration: &arkret_models_applet::AppletRegistrationPayload,
    at: Timestamp,
) -> Option<Vec<CapabilityGrant>> {
    let service = ActorId::service(device.source_service_id.clone());
    let bound = |g: &CapabilityGrant, actor: &ActorId| {
        matches!(&g.subject, CapabilitySubject::Actor(subject) if subject == actor)
            && g.constraints.iter().any(|c| {
                c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
                    && c.applet_id.as_ref() == Some(&device.applet_id)
                    && c.registration_epoch.as_ref() == Some(&registration.registration_epoch)
                    && c.executed_by.as_ref() == Some(actor)
            })
    };
    let mut selected = BTreeMap::new();
    for child in cut.grants.values().filter(|g| {
        g.issuer_id == service
            && bound(g, &device.actor_id)
            && qualified_chain(cut, &g.id, &device.realm_id, at, None)
    }) {
        for reference in &child.issuer_authority_refs {
            let IssuerAuthorityRef::Grant { grant_id } = reference else {
                return None;
            };
            let parent = cut.grants.get(grant_id)?;
            if !bound(parent, &service)
                || !qualified_chain(cut, grant_id, &device.realm_id, at, None)
            {
                return None;
            }
            selected.insert(grant_id.clone(), parent.clone());
        }
        selected.insert(child.id.clone(), child.clone());
    }
    (selected.len() >= 2).then(|| selected.into_values().collect())
}

pub(super) async fn authorize(
    conn: &mut AsyncPgConnection,
    query: &SignalScopeAuthorityQuery<'_>,
    historical: &Cut,
    current: &Cut,
    head: &arkret_wire::CommitStreamHead,
    group: &arkret_wire::MlsGroupValue,
) -> PersistenceResult<Result<Option<Box<SignalProductAuthority>>, SignalRejectionReason>> {
    let denied = Err(SignalRejectionReason::SignalClassDenied);
    let Some((endpoint, _)) = query.sender_endpoint else {
        return Ok(denied);
    };
    let Some(id) = endpoint.device_id() else {
        return Ok(denied);
    };
    let Some(device) = crate::realm_actor_device_authority::current_in_connection(
        conn,
        query.sender,
        id,
        query.at,
    )
    .await
    .map_err(PgTransactionError::into_persistence)?
    else {
        return Ok(denied);
    };
    if historical.direct
        || current.direct
        || query.scope.as_realm_scope() != Some(&device.realm_id)
        || query.sent_at < device.not_before
        || query.sent_at >= device.expires_at
    {
        return Ok(denied);
    }
    let registration = crate::managed_message_actor::registration_for_scope_read(
        conn,
        &device.realm_id,
        &device.applet_id,
        &device.source_service_id,
        false,
    )
    .await?;
    crate::applet_device_admission::active_installation(conn, &registration, query.scope, false)
        .await?;
    let binding = crate::content_endpoint_bindings::exact_endpoint_in_snapshot(
        conn,
        group,
        query.sender.clone(),
        endpoint.clone(),
        device.authorization_ref.event_id.clone(),
        false,
    )
    .await;
    if !binding.is_ok_and(|leaf| {
        leaf.signature_key_base64url == arkret_canonical::base64url_encode(device.public_key)
    }) {
        return Ok(Err(SignalRejectionReason::MlsGovernanceBindingStale));
    }
    let (Some(original), Some(live)) = (
        grants(historical, &device, &registration, query.sent_at),
        grants(current, &device, &registration, query.at),
    ) else {
        return Ok(denied);
    };
    let material = RealmSignalProductAuthority {
        current_realm_head: head.clone(),
        current_matches_historical: None,
        grants: original,
        current_grants: Some(live),
        historical_product_policies: product_policies(historical),
        current_product_policies: Some(product_policies(current)),
        owner_actions: vec![],
        profile_actions: vec![],
        agent: None,
        applet: Some(SignalAppletProductAuthority {
            applet_id: device.applet_id,
            service_id: device.source_service_id,
            registration_epoch: registration.registration_epoch,
            historical_management_policies: policies(historical),
            current_management_policies: Some(policies(current)),
        }),
    };
    // Only the class is visible. Never infer a plaintext kind from the ciphertext.
    let candidates: &[&str] = match query.signal_class {
        SignalClass::Setup => &[CapabilityActionId::CALL_SIGNAL_SEND],
        SignalClass::Moderation => &[CapabilityActionId::CALL_MODERATE],
        SignalClass::Session => &[
            CapabilityActionId::TYPING_BROADCAST,
            CapabilityActionId::MESSAGE_STREAM_SEND,
            CapabilityActionId::CALL_SIGNAL_SEND,
            CapabilityActionId::RECEIPT_BROADCAST,
        ],
    };
    use arkret_policy::signal_authorization::{
        SignalPolicyTimes, managed_signal_class_action_allowed,
    };
    let times = SignalPolicyTimes {
        sent_at: query.sent_at,
        now: query.at,
    };
    let eligible = candidates
        .iter()
        .filter_map(|action| CapabilityActionId::from_wire(action))
        .any(|action| {
            device.scopes.permits(query.scope, &[action])
                && managed_signal_class_action_allowed(
                    &material,
                    query.sender,
                    query.scope,
                    times,
                    action,
                )
        });
    if !eligible {
        return Ok(denied);
    }
    Ok(Ok(if query.include_product_authority {
        bounded_material(material)?
    } else {
        None
    }))
}

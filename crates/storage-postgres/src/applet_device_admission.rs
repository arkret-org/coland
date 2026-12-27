//! Native managed Device business gates at the accepting, locked Realm cut.
use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind,
};
use arkret_models_kernel::governance::membership_invite::{
    MembershipPayload, MembershipPayloadState,
};
use arkret_models_kernel::governance::operation_wire::AppletPolicyOperation;
use arkret_wire::{ActorId, CapabilityActionId, Event, EventKind, GrantId, PolicyEffect, ScopeRef};
use coland_storage::{AppletManagedDeviceScopeGuard, PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

use crate::capability_grant_current_states::{CapabilityGrantCurrentStateReadRow, decode_row};
use crate::managed_forward_admission::Source;

mod gateway;
pub(crate) use gateway::require_unique_gateway;

fn denied(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}
#[derive(QueryableByName)]
struct InstallationRow {
    #[diesel(sql_type=Jsonb)]
    value: Value,
    #[diesel(sql_type=diesel::sql_types::Bool)]
    globally_fenced: bool,
}

/// The actual domain action, never a union of alternative membership actions.
pub(crate) fn action(event: &Event) -> PersistenceResult<CapabilityActionId> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.ghost_gateway().is_some() {
        return match event.kind {
            EventKind::MessageCreate => Ok(CapabilityActionId::MessageCreate),
            EventKind::MessageRedact => Ok(CapabilityActionId::MessageRedact),
            EventKind::MessageRevise => Ok(CapabilityActionId::MessageRevise),
            EventKind::ReactionAdd => Ok(CapabilityActionId::ReactionAdd),
            EventKind::ReactionRemove if event.payload.contains_key("reaction_actor_id") => {
                Ok(CapabilityActionId::ReactionRemoveOthers)
            }
            EventKind::ReactionRemove => Ok(CapabilityActionId::ReactionRemove),
            _ => Err(denied("unsupported Ghost operation")),
        };
    }
    if event.executed_by.is_none() {
        match event.kind {
            EventKind::MlsGenesis => return Ok(CapabilityActionId::MlsGenesis),
            EventKind::MlsCommit => return Ok(CapabilityActionId::MlsCommit),
            EventKind::StrandCreate => return Ok(CapabilityActionId::StrandCreate),
            EventKind::MessageRedact => return Ok(CapabilityActionId::MessageRedact),
            _ => {}
        }
    }
    if event.executed_by.is_none() && event.kind == EventKind::MessageCreate {
        return Ok(CapabilityActionId::MessageCreate);
    }
    if event.executed_by.is_none()
        && matches!(
            event.kind,
            EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
        )
    {
        return Ok(CapabilityActionId::AppletPublish);
    }
    if event.kind != EventKind::MemberState || event.executed_by.is_some() {
        return Err(denied("native Event has no implemented business consumer"));
    }
    let payload: MembershipPayload = serde_json::from_value(json!(&event.payload))
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    if payload.member_id != event.actor_id
        || payload.membership != MembershipPayloadState::Join
        || payload.agent_controller_binding.is_some()
        || payload.membership_cause.is_some()
        || payload.invite_ref.is_some()
        || payload.strand_id.is_some()
        || payload
            .realm_id
            .as_ref()
            .is_some_and(|realm| realm != &event_realm_id)
        || !matches!(&event.scope_ref, ScopeRef::Realm {realm_id} if realm_id == &event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?)
    {
        return Err(denied(
            "Applet join must retain its own Account and actual Realm",
        ));
    }
    Ok(CapabilityActionId::AppletJoin)
}

pub(crate) fn device_actions(event: &Event) -> PersistenceResult<Vec<CapabilityActionId>> {
    Ok(vec![action(event)?])
}

pub(crate) async fn installation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    guard: &AppletManagedDeviceScopeGuard,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    let authority = &guard.authority;
    if event.actual_signer() != &authority.actor_id
        || event.applet_id.as_ref() != Some(&authority.applet_id)
        || event.scope_ref != guard.effective_scope
    {
        return Err(denied("native Event differs from its authenticated scope"));
    }
    let actions = device_actions(event)?;
    let installed = installation_for_device(
        conn,
        authority,
        &guard.effective_scope,
        &guard.service_did_document,
        &actions,
        at,
        true,
    )
    .await?;
    let gateway = event.ghost_gateway().is_some();
    // A retained MLS current is sufficient even below the genesis disclosure
    // floor. Conversely, missing group state cannot turn a known group public.
    let encrypted = if gateway || event.kind == EventKind::MemberState {
        #[derive(QueryableByName)]
        struct Encryption {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            enabled: bool,
        }
        sql_query(
            "SELECT (EXISTS(SELECT 1 FROM mls_group_current_states WHERE scope_key=$1)
                OR EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                  WHERE e.state='committed' AND e.kind='ak.mls.genesis'
                    AND c.realm_id=$2 AND e.envelope->'scope_ref'=$3)) AS enabled",
        )
        .bind::<Text, _>(crate::mls_group_current_states::scope_key(
            &event.scope_ref,
        )?)
        .bind::<Text, _>(authority.realm_id.as_str())
        .bind::<Jsonb, _>(json!(event.scope_ref))
        .get_result::<Encryption>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .enabled
    } else {
        false
    };
    if encrypted || matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
        crate::boxed_future(|| {
            crate::applet_e2ee::require_current_consent(
                conn,
                &installed.0,
                &installed.1,
                &guard.effective_scope,
                at,
            )
        })
        .await?;
    }
    if gateway {
        gateway::require_unique_device(conn, authority, &event.scope_ref, at).await?;
    }
    if gateway && encrypted {
        // Redactions carry no ciphertext, so they also need an explicit
        // winning-roster check for the real gateway Device.
        let current = crate::content_dependencies::current_group_in_connection(conn, event)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
        let endpoint = crate::content_endpoint_bindings::current_endpoint_in_connection(
            conn,
            event,
            &current.group,
            authority.actor_id.clone(),
            arkret_wire::EndpointId::Device {
                device_id: authority.device_id.clone(),
            },
            authority.authorization_ref.event_id.clone(),
        )
        .await?;
        gateway::require_unique_leaf(&current, &endpoint, &event.scope_ref)?;
    }
    Ok(installed)
}

/// Current exact installation and accepted native identity, independent of an
/// Event carrier. Read callers must derive `scope` from the real target bytes.
pub(crate) async fn installation_for_device(
    conn: &mut AsyncPgConnection,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    scope: &ScopeRef,
    service_did_document: &arkret_identity::W3cDidDocument,
    actions: &[CapabilityActionId],
    at: arkret_canonical::Timestamp,
    writer: bool,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    if !matches!(scope, ScopeRef::Realm { .. }) || !authority.scopes.permits(scope, actions) {
        return Err(denied("native resource exceeds its original Device pair"));
    }
    crate::boxed_future(|| {
        installation_at_scope(conn, authority, scope, service_did_document, at, writer)
    })
    .await
}

/// The registered KeyPackage control rule requires an exact original scope,
/// without pretending that an empty business-action set authorizes anything.
pub(crate) async fn installation_for_keypackage_publication(
    conn: &mut AsyncPgConnection,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    scope: &ScopeRef,
    service_did_document: &arkret_identity::W3cDidDocument,
    at: arkret_canonical::Timestamp,
    writer: bool,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    if !matches!(scope, ScopeRef::Realm { .. }) || !authority.scopes.contains_scope(scope) {
        return Err(denied(
            "native KeyPackage exceeds its original Device scope",
        ));
    }
    crate::boxed_future(|| {
        installation_at_scope(conn, authority, scope, service_did_document, at, writer)
    })
    .await
}

async fn installation_at_scope(
    conn: &mut AsyncPgConnection,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    scope: &ScopeRef,
    service_did_document: &arkret_identity::W3cDidDocument,
    at: arkret_canonical::Timestamp,
    writer: bool,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    installation_identity(
        conn,
        &authority.actor_id,
        &authority.applet_id,
        &authority.source_service_id,
        scope,
        service_did_document,
        at,
        writer,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "The same installation cut accepts a local PCR or one verified remote identity, without synthesizing Device scopes."
)]
pub(crate) async fn installation_identity(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    applet: &arkret_wire::AppletId,
    service: &arkret_wire::DidCoreId,
    scope: &ScopeRef,
    service_did_document: &arkret_identity::W3cDidDocument,
    at: arkret_canonical::Timestamp,
    writer: bool,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    let registration = crate::managed_message_actor::registration_for_scope(
        conn,
        scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        applet,
        service,
    )
    .await?;
    if &registration.service_id != service {
        return Err(denied(
            "native provision Service differs from current registration",
        ));
    }
    registration
        .manifest
        .registration_epoch_evidence
        .validate_against_did_document(service_did_document)
        .map_err(|_| {
            denied("current Service document does not bind the accepted registration epoch")
        })?;
    if writer {
        crate::applet_current_states::lock_existing_installation(conn, applet, service, scope)
            .await?;
    }
    let installation = active_installation(conn, &registration, scope, !writer).await?;
    crate::managed_message_actor::require_managed_identity_in_connection(
        conn,
        actor,
        applet,
        &registration,
        at,
    )
    .await?;

    Ok((registration, installation))
}

/// Signal reads already hold a repeatable-read, read-only snapshot. Writers
/// retain the existing installation lock or acquire a shared row lock.
pub(crate) async fn active_installation(
    conn: &mut AsyncPgConnection,
    registration: &arkret_models_applet::AppletRegistrationPayload,
    scope: &ScopeRef,
    lock_rows: bool,
) -> PersistenceResult<Value> {
    let applet = &registration.applet_id;
    let service = &registration.service_id;
    let key = coland_storage::applet_effective_scope_key(scope)?;
    let locking = if !lock_rows {
        ""
    } else {
        "FOR SHARE OF i,m NOWAIT"
    };
    let query = format!(
        "SELECT i.record AS value,(m.record->>'globally_fenced_at' IS NOT NULL) AS globally_fenced FROM applet_installations i JOIN applet_registration_current_states r ON r.realm_id=$3 AND r.applet_id=i.applet_id AND r.service_id=i.service_id JOIN applet_registration_instances a ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref AND a.registration_event_ref=i.record#>>'{{registration_event,event_id}}' JOIN applet_managed_identities m ON m.applet_id=i.applet_id AND m.target_station_id=i.record->>'target_station_id' WHERE i.applet_id=$1 AND i.effective_scope_key=$2 AND i.service_id=$4 {locking}"
    );
    let row = sql_query(query)
        .bind::<Text, _>(applet.as_str())
        .bind::<Text, _>(key)
        .bind::<Text, _>(
            scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .bind::<Text, _>(service.as_str())
        .get_result::<InstallationRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| denied("native Applet exact installation is absent or fenced"))?;
    if row.globally_fenced
        || row.value.get("revoked_at").is_some_and(|v| !v.is_null())
        || row.value["status"] == "revoked"
    {
        return Err(PersistenceError::Conflict(
            "applet_revoked: native exact installation is fenced".into(),
        ));
    }
    if row.value["effective_scope"] != json!(scope)
        || row.value["package"]["registration_epoch"] != json!(registration.registration_epoch)
        || row.value.get("revoked_at").is_some_and(|v| !v.is_null())
        || !matches!(row.value["status"].as_str(), Some("installed"))
    {
        return Err(denied("native Applet exact installation is inactive"));
    }

    Ok(row.value)
}

pub(crate) async fn installation_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    source: Source<'_>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<(arkret_models_applet::AppletRegistrationPayload, Value)> {
    source.ensure_event(event, at)?;
    installation(conn, event, source.guard(), at).await
}

/// Subject-only metadata binds an active accepted installation grant. It never
/// spends a fabricated join capability or lets a Service sign the consent.
pub(crate) async fn require_installation_binding(
    conn: &mut AsyncPgConnection,
    event: &Event,
    guard: &AppletManagedDeviceScopeGuard,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    require_installation_source(conn, event, Source::Local(guard), at).await
}

pub(crate) async fn require_installation_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    source: Source<'_>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let (registration, installation) = installation_source(conn, event, source, at).await?;
    let service = ActorId::service(registration.service_id.clone());
    let id: GrantId = event
        .authorization_ref
        .as_ref()
        .ok_or_else(|| denied("subject-only Applet action has no installation grant"))?
        .as_str()
        .parse()
        .map_err(|_| denied("Applet installation grant selector is invalid"))?;
    let installed = installation
        .get("capability_grant_events")
        .and_then(Value::as_array)
        .ok_or_else(|| denied("exact installation grant originals are absent"))?;
    let source = installed
        .iter()
        .find(|source| {
            source
                .get("event_id")
                .and_then(Value::as_str)
                .and_then(|id| id.parse::<arkret_wire::EventId>().ok())
                .map(|id| GrantId::from_event_id(&id))
                .as_ref()
                == Some(&id)
        })
        .ok_or_else(|| denied("subject-only action reference is outside its exact installation"))?;
    let rows=sql_query("SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id FOR SHARE")
        .bind::<Text,_>(event_realm_id.as_str()).load::<CapabilityGrantCurrentStateReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut grants = std::collections::BTreeMap::new();
    for row in rows {
        if row.retired() {
            continue;
        }
        let row = decode_row(row)?;
        grants.insert(row.grant_id, row.value);
    }
    let grant = grants.get(&id).ok_or_else(|| {
        PersistenceError::Conflict(
            "revision_unavailable: accepted installation grant current is unavailable".into(),
        )
    })?;
    if !matches!(&grant.subject,CapabilitySubject::Actor(actor) if actor==&service)
        || !crate::capability_grant_current_states::grant_is_active_at(grant, at)
        || source["actor_id"] != json!(grant.issuer_id)
    {
        return Err(denied(
            "subject-only action installation grant is not active for its exact Service",
        ));
    }
    let bindings = grant
        .constraints
        .iter()
        .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
        .collect::<Vec<_>>();
    let [binding] = bindings.as_slice() else {
        return Err(denied("installation Applet binding is not unique"));
    };
    if binding.constraint_kind != GrantConstraintKind::AuthorityControl
        || binding.effect != GrantConstraintEffect::Allow
        || binding.applet_id.as_ref() != Some(&registration.applet_id)
        || binding.registration_epoch.as_ref() != Some(&registration.registration_epoch)
        || binding.executed_by.as_ref() != Some(&service)
    {
        return Err(denied("subject-only action installation authority differs"));
    }
    let root=sql_query("SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1")
        .bind::<Text,_>(event_realm_id.as_str()).get_result::<crate::capability_grant_current_states::RealmAuthorityRootReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    crate::capability_grant_current_states::require_current_grant_lineage(
        &id,
        &grants,
        &crate::capability_grant_current_states::decode_authority_root(root)?,
        &event_realm_id,
        at,
    )?;
    Ok(())
}

pub(crate) async fn select_management(
    conn: &mut AsyncPgConnection,
    event: &Event,
    registration: &arkret_models_applet::AppletRegistrationPayload,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<(
    Vec<arkret_models_kernel::governance::operation_wire::Policy>,
    arkret_policy::applet_management::AppletManagementDecision,
    Vec<(
        arkret_wire::PolicyId,
        arkret_models_kernel::governance::operation_wire::ManagementReviewRequirement,
    )>,
)> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let operation = match event.kind {
        _ if event.ghost_gateway().is_some() => AppletPolicyOperation::Execute,
        EventKind::MemberState => AppletPolicyOperation::Join,
        EventKind::MessageCreate
        | EventKind::MessageRedact
        | EventKind::StrandCreate
        | EventKind::MlsGenesis
        | EventKind::MlsCommit => AppletPolicyOperation::Execute,
        _ => AppletPolicyOperation::Publish,
    };
    let service = ActorId::service(registration.service_id.clone());
    // A complete authoritative read is mandatory even when no Policy exists.
    let policies =
        crate::policy_current_states::read_scoped_applet_management_policies_in_connection(
            conn,
            &event_realm_id,
        )
        .await?;
    let resources = crate::agent_management_admission::event_content_resources(event)?;
    let content_action = if operation == AppletPolicyOperation::Execute {
        Some(business_action(event)?)
    } else {
        None
    };
    let context = arkret_policy::applet_management::AppletManagementContext {
        device_control: None,
        realm_id: &event_realm_id,
        requester_actor_id: &service,
        applet_id: &registration.applet_id,
        service_id: &registration.service_id,
        effective_scope: &event.scope_ref,
        managed_actor_id: Some(event.ghost_gateway().unwrap_or(&event.actor_id)),
        operation,
        content_action,
        resources: Some(&resources),
        at,
    };
    let decision =
        arkret_policy::applet_management::select_applet_management(Some(&policies), &context)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    if matches!(
        decision.effect,
        PolicyEffect::Deny | PolicyEffect::Quarantine
    ) {
        return Err(denied(
            "current Applet management Policy rejects the native action",
        ));
    }
    let requirements =
        crate::agent_management_review::applet::pair_policy_requirements(&policies, &context)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    Ok((policies, decision, requirements))
}

pub(crate) fn business_action(event: &Event) -> PersistenceResult<CapabilityActionId> {
    match action(event)? {
        CapabilityActionId::AppletJoin | CapabilityActionId::AppletPublish => Err(denied(
            "subject-only Applet operation is not a business action",
        )),
        action => Ok(action),
    }
}

struct BusinessBasis {
    service: ActorId,
    action: CapabilityActionId,
    target: arkret_wire::WireResourceSelector,
    facts: coland_storage::OperationFacts,
    grants: std::collections::BTreeMap<
        GrantId,
        arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
    >,
    root: crate::capability_grant_current_states::RealmAuthorityRootCurrent,
    sources: Vec<arkret_models_kernel::governance::grant_constraint::CapabilityGrant>,
}

pub(crate) fn gateway_authority<'a>(
    grant: &'a arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
    actor: &ActorId,
    registration: &arkret_models_applet::AppletRegistrationPayload,
    action: CapabilityActionId,
    binding: &arkret_models_kernel::governance::grant_constraint::GhostChannelBinding,
) -> PersistenceResult<&'a arkret_models_kernel::governance::grant_constraint::GrantConstraint> {
    if !matches!(&grant.subject, CapabilitySubject::Actor(subject) if subject == actor)
        || !grant.actions.iter().any(|a| a == action.as_str())
    {
        return Err(denied("Gateway grant subject or action differs"));
    }
    gateway_rule(
        &grant.constraints,
        actor,
        &registration.applet_id,
        &registration.registration_epoch,
        Some(action),
        Some(binding),
    )
}

pub(crate) fn gateway_rule<'a>(
    constraints: &'a [arkret_models_kernel::governance::grant_constraint::GrantConstraint],
    actor: &ActorId,
    applet: &arkret_wire::AppletId,
    epoch: &arkret_wire::Hash,
    action: Option<CapabilityActionId>,
    binding: Option<&arkret_models_kernel::governance::grant_constraint::GhostChannelBinding>,
) -> PersistenceResult<&'a arkret_models_kernel::governance::grant_constraint::GrantConstraint> {
    let mut authorities = constraints
        .iter()
        .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority));
    let rule = authorities
        .next()
        .ok_or_else(|| denied("Gateway grant has no Applet authority"))?;
    if authorities.next().is_some()
        || rule.constraint_kind != GrantConstraintKind::AuthorityControl
        || rule.effect != GrantConstraintEffect::Allow
        || rule.applet_id.as_ref() != Some(applet)
        || rule.registration_epoch.as_ref() != Some(epoch)
        || rule.executed_by.as_ref() != Some(actor)
        || action.is_some_and(|action| {
            !rule.applies_to_actions.is_empty()
                && !rule.applies_to_actions.iter().any(|a| a == action.as_str())
        })
        || binding.is_some_and(|binding| {
            !rule
                .allowed_channel_bindings
                .as_ref()
                .is_some_and(|channels| channels.contains(binding))
        })
    {
        return Err(denied(
            "Gateway grant does not authorize this exact channel",
        ));
    }
    Ok(rule)
}

async fn business_basis_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    source: Source<'_>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<BusinessBasis> {
    let resolved_event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody;
    use arkret_models_kernel::governance::grant_constraint::{
        IssuerAuthorityRef, ManagedActorRole,
    };
    let action = business_action(event)?;
    let (registration, installation) = installation_source(conn, event, source, at).await?;
    let service = ActorId::service(registration.service_id.clone());
    let cut = crate::boxed_future(|| {
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event)
    })
    .await?;
    cut.require_open_lifecycle(event)?;
    cut.require_governed_member(&event.kind)?;
    let (target, mut facts) = cut.event_operation(event);
    cut.complete_event_facts_in_connection(conn, event, &mut facts, at)
        .await?;
    source.ensure_event(event, at)?;
    facts.sessionless_operation = Some((source.actor().clone(), action, target.clone()));
    facts.applet_id = Some(registration.applet_id.to_string());
    facts.registration_epoch = Some(registration.registration_epoch.to_string());
    let id: GrantId = event
        .authorization_ref
        .as_ref()
        .ok_or_else(|| denied("native business has no terminal grant"))?
        .as_str()
        .parse()
        .map_err(PersistenceError::database)?;
    let rows=sql_query("SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id FOR SHARE")
        .bind::<Text,_>(event_realm_id.as_str()).load::<CapabilityGrantCurrentStateReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut grants = std::collections::BTreeMap::new();
    for row in rows {
        if row.retired() {
            continue;
        }
        let row = decode_row(row)?;
        grants.insert(row.grant_id, row.value);
    }
    let child = grants
        .get(&id)
        .ok_or_else(|| denied("native terminal grant has no current"))?;
    if child.issuer_id != service
        || !matches!(&child.subject,CapabilitySubject::Actor(actor) if actor==source.actor())
        || child.status
            != arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active
    {
        return Err(denied(
            "native terminal grant differs from its real subject or Service source",
        ));
    }
    let parents = child
        .issuer_authority_refs
        .iter()
        .map(|source| match source {
            IssuerAuthorityRef::Grant { grant_id } => grants
                .get(grant_id)
                .ok_or_else(|| denied("native Service source has no current")),
            _ => Err(denied(
                "native terminal child must name actual Service grants",
            )),
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    if let Some(binding) = &facts.ghost_channel {
        let child_constraint =
            gateway_authority(child, source.actor(), &registration, action, binding)?;
        let installed = installation
            .get("capability_grant_events")
            .and_then(Value::as_array)
            .ok_or_else(|| denied("Gateway installation has no accepted Service grants"))?;
        if parents.is_empty() {
            return Err(denied("Gateway has no Service parent"));
        }
        for parent in &parents {
            let parent_constraint =
                gateway_authority(parent, &service, &registration, action, binding)?;
            if !parent_constraint.permits_gateway_child(child_constraint)
                || !installed.iter().any(|original| {
                    original
                        .get("event_id")
                        .and_then(Value::as_str)
                        .and_then(|id| id.parse::<arkret_wire::EventId>().ok())
                        .is_some_and(|id| GrantId::from_event_id(&id) == parent.id)
                })
            {
                return Err(denied(
                    "Gateway channel exceeds its installed Service parent",
                ));
            }
        }
    }
    let provision = crate::realm_actor_control::creation_source(conn, source.actor()).await?;
    if &provision.actor_id != source.actor() || provision.applet_id != registration.applet_id {
        return Err(denied("native business role source differs"));
    }
    let role = match provision.actor_role {
        arkret_models_applet::RealmActorCreatePayloadActorRole::Bot => ManagedActorRole::Bot,
    };
    let definition = CapabilityGrantCreateBody {
        schema: child.schema.clone(),
        realm_id: child.realm_id.clone(),
        issuer_id: child.issuer_id.clone(),
        subject: child.subject.clone(),
        actions: child.actions.clone(),
        resources: child.resources.clone(),
        constraints: child.constraints.clone().into(),
        issuer_authority_refs: child.issuer_authority_refs.clone(),
        issued_at: child.issued_at,
    };
    crate::capability_grant_current_states::validate_managed_sources(&parents, &definition, role)?;
    let root=sql_query("SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1")
        .bind::<Text,_>(event_realm_id.as_str()).get_result::<crate::capability_grant_current_states::RealmAuthorityRootReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let root = crate::capability_grant_current_states::decode_authority_root(root)?;
    if event.ghost_gateway().is_some() {
        let [parent] = parents.as_slice() else {
            return Err(denied(
                "Gateway requires exactly one public installation parent",
            ));
        };
        crate::boxed_future(|| {
            require_unique_gateway(conn, event, &registration, &parent.id, &grants, &root, at)
        })
        .await?;
    }
    // A selected positive child cannot erase an unproved independent Account
    // lineage from the global refusal set. Only known closed sources may drop.
    arkret_policy::grant_authority::current_subject_grants(
        source.actor(), action.as_str(), &target, &grants, at,
        |source| matches!(source, IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
            if realm_id==&resolved_event_realm_id && authority_event_ref==&root.authority_event_ref
                && authority_generation==&root.authority_generation),
    ).map_err(|error| PersistenceError::Conflict(error.to_string()))?;
    let sources = arkret_policy::grant_authority::current_sources(
        child, action.as_str(), &target, &grants, at,
        |source| matches!(source, IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
            if realm_id==&resolved_event_realm_id && authority_event_ref==&root.authority_event_ref
                && authority_generation==&root.authority_generation),
    ).map_err(|error| PersistenceError::Conflict(error.to_string()))?;
    let sources = sources.into_iter().cloned().collect();
    Ok(BusinessBasis {
        service,
        action,
        target,
        facts,
        grants,
        root,
        sources,
    })
}

/// Spend the original Service ancestor paths alongside the ordinary domain unit.
pub(crate) async fn require_business_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    source: Source<'_>,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
    let at = commit.committed_at;
    let BusinessBasis {
        service,
        action,
        target,
        facts,
        grants,
        root,
        sources,
    } = business_basis_source(conn, event, source, at).await?;
    let actions = [action.as_str()];

    let mut accepted = Vec::new();
    let mut reservations = Vec::new();
    let mut actors = std::collections::BTreeSet::from([service.clone()]);
    for source in &sources {
        if let CapabilitySubject::Actor(actor) = &source.subject {
            actors.insert(actor.clone());
        }
    }
    for actor in actors {
        let matching=arkret_policy::grant_authority::current_subject_grants(
            &actor,actions[0],&target,&grants,at,
            |source|matches!(source,IssuerAuthorityRef::RealmRoot{realm_id,authority_event_ref,authority_generation}
                if realm_id==&event_realm_id && authority_event_ref==&root.authority_event_ref
                    && authority_generation==&root.authority_generation),
        ).map_err(|error|PersistenceError::Conflict(error.to_string()))?;
        let mut source_facts = facts.clone();
        source_facts.executed_by = Some(actor.clone());
        accepted.extend(
            crate::boxed_future(|| {
                crate::managed_message_actor::require_source_global_refusals(
                    conn,
                    event,
                    commit,
                    prepared,
                    &matching,
                    &actor,
                    &actions,
                    &target,
                    &source_facts,
                )
            })
            .await?,
        );
    }
    for source in sources {
        let CapabilitySubject::Actor(actor) = &source.subject else {
            return Err(denied(
                "native ancestor source has no complete Actor subject",
            ));
        };
        let mut source_facts = facts.clone();
        source_facts.executed_by = Some(actor.clone());
        let (approvals, quota) = crate::boxed_future(|| {
            crate::managed_message_actor::evaluate_producer_grant(
                conn,
                event,
                commit,
                prepared,
                &source,
                actor,
                &actions,
                &target,
                &source_facts,
                true,
            )
        })
        .await?;
        accepted.extend(approvals);
        reservations.extend(quota);
    }
    if !crate::capability_quota::try_reserve_in_connection(
        conn,
        &reservations,
        event.event_id.as_str(),
    )
    .await?
    {
        return Err(PersistenceError::Conflict(
            "rate_limited: Applet ancestor quota is exhausted".into(),
        ));
    }
    Ok(accepted)
}

/// Recheck physical permission without charging a second logical operation.
/// Refusal qualification may probe quota in a rolled-back savepoint; neither
/// the refusal nor this final physical check consumes a business quota.
pub(crate) async fn require_mls_permission_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    guard: &AppletManagedDeviceScopeGuard,
    at: arkret_canonical::Timestamp,
    probe_quota: bool,
) -> PersistenceResult<()> {
    require_mls_permission_source(conn, event, Source::Local(guard), at, probe_quota).await
}

pub(crate) async fn require_mls_permission_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    source: Source<'_>,
    at: arkret_canonical::Timestamp,
    probe_quota: bool,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
    if !matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
        return Err(denied("native MLS permission requires an actual MLS Event"));
    }
    if !crate::scope_access::scope_member_in_connection(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.scope_ref,
        &event.actor_id,
    )
    .await?
    {
        return Err(denied(
            "native MLS author is not a current member of its exact scope",
        ));
    }
    source.ensure_event(event, at)?;
    {
        let Source::Local(guard) = source;
        let producer =
            coland_storage::SelfProducerCommitGuard::AppletManagedDevice(Box::new(guard.clone()));
        crate::authority_commit::check_self_producer_guard_in_connection(
            conn, event, &producer, at,
        )
        .await?;
    }
    let (registration, _) = installation_source(conn, event, source, at).await?;
    let (_, decision, _) = select_management(conn, event, &registration, at).await?;
    if !decision.review_requirements.is_empty() {
        return Err(PersistenceError::Conflict(
            "approval_required: native MLS management review is unavailable".into(),
        ));
    }
    let BusinessBasis {
        service,
        action,
        target,
        facts,
        grants,
        root,
        sources,
    } = business_basis_source(conn, event, source, at).await?;
    let cut = crate::boxed_future(|| {
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event)
    })
    .await?;
    let mut reservations = cut.native_mls_reservations(event, action, &target, &facts, at)?;
    if crate::policy_action_admission::current_quorum(conn, event, action, &target, &facts, at)
        .await?
        .is_some_and(|quorum| quorum > 0)
    {
        return Err(PersistenceError::Conflict(
            "approval_required: native MLS has no governance approval carrier".into(),
        ));
    }
    let actions = [action.as_str()];
    let mut actors = std::collections::BTreeSet::from([service]);
    for source in &sources {
        if let CapabilitySubject::Actor(actor) = &source.subject {
            actors.insert(actor.clone());
        }
    }
    for actor in actors {
        let matching = arkret_policy::grant_authority::current_subject_grants(
            &actor, actions[0], &target, &grants, at,
            |source| matches!(source, IssuerAuthorityRef::RealmRoot { realm_id, authority_event_ref, authority_generation }
                if realm_id == &event_realm_id && authority_event_ref == &root.authority_event_ref
                    && authority_generation == &root.authority_generation),
        ).map_err(|error| PersistenceError::Conflict(error.to_string()))?;
        let mut source_facts = facts.clone();
        source_facts.executed_by = Some(actor.clone());
        let evaluation = coland_storage::evaluate_authority_sources_with_verified_approvals(
            &coland_storage::AuthorizationOperation {
                actor: &actor,
                actions: &actions,
                target: &target,
                at,
                facts: &source_facts,
            },
            matching.iter().copied(),
            &[],
        );
        if matches!(
            evaluation,
            coland_storage::GrantEvaluation::Denied
                | coland_storage::GrantEvaluation::Quarantined
                | coland_storage::GrantEvaluation::RequiresReview
        ) {
            return Err(denied("native MLS source has a current global refusal"));
        }
    }
    for source in sources {
        let CapabilitySubject::Actor(ref actor) = source.subject else {
            return Err(denied("native MLS source has no Actor"));
        };
        let mut source_facts = facts.clone();
        source_facts.executed_by = Some(actor.clone());
        match coland_storage::evaluate_authority_sources_with_verified_approvals(
            &coland_storage::AuthorizationOperation {
                actor,
                actions: &actions,
                target: &target,
                at,
                facts: &source_facts,
            },
            std::iter::once(&source),
            &[],
        ) {
            coland_storage::GrantEvaluation::Allowed(paths) => {
                let path = paths
                    .into_iter()
                    .next()
                    .ok_or_else(|| denied("native MLS source has no satisfied path"))?;
                reservations.extend(path.reservations);
            }
            _ => return Err(denied("native MLS source constraints refuse the operation")),
        }
    }
    if probe_quota {
        sql_query("SAVEPOINT native_mls_refusal_quota")
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        let permitted = crate::capability_quota::try_reserve_in_connection(
            conn,
            &reservations,
            event.event_id.as_str(),
        )
        .await?;
        sql_query("ROLLBACK TO SAVEPOINT native_mls_refusal_quota")
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        sql_query("RELEASE SAVEPOINT native_mls_refusal_quota")
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        if !permitted {
            return Err(PersistenceError::Conflict(
                "rate_limited: native MLS source quota is exhausted".into(),
            ));
        }
    }
    Ok(())
}

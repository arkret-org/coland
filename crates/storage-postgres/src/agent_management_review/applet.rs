//! Native Device Event and creation facts at business admission.
use arkret_models_applet::RealmActorCreatePayload;
use coland_storage::ManagementReviewCurrent;
use diesel::sql_types::Timestamptz;

use super::*;
use crate::capability_grant_current_states::CapabilityGrantCurrentStateReadRow;

pub(crate) fn pair_policy_requirements(
    policies: &[Policy],
    context: &arkret_policy::applet_management::AppletManagementContext<'_>,
) -> Result<Vec<PolicyRequirement>, arkret_policy::applet_management::AppletManagementError> {
    let aggregate =
        arkret_policy::applet_management::select_applet_management(Some(policies), context)?;
    if aggregate.effect != PolicyEffect::RequireReview {
        return Ok(Vec::new());
    }
    let mut paired = Vec::new();
    for policy in policies {
        let per_policy = arkret_policy::applet_management::select_applet_management(
            Some(std::slice::from_ref(policy)),
            context,
        )?;
        if per_policy.effect == PolicyEffect::RequireReview {
            for requirement in per_policy.review_requirements {
                paired.push((policy.id.clone(), requirement));
            }
        }
    }
    Ok(paired)
}

pub(super) fn native_event(request: &ManagementCandidate<'_>) -> bool {
    request.event.applet_id.is_some()
}

pub(super) fn event_target<'a>(request: &ManagementCandidate<'a>) -> PersistenceResult<&'a Event> {
    request.validate().map_err(invalid)?;
    if request.management_operation == ManagementOperation::MapGhost {
        let event = request.event;
        crate::realm_ghost::creation(event)?.ok_or_else(hidden)?;
        return Ok(event);
    }
    if creation(request) {
        return creation_target(request).map(|(event, _)| event);
    }
    let event = request.event;
    if crate::applet_scope_profiles::is_profile(event) {
        if request.management_operation != ManagementOperation::Publish
            || request
                .effective_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || !matches!(request.requester_actor_id, ActorId::Service { .. })
        {
            return Err(hidden());
        }
        return Ok(event);
    }
    let event = request.event;
    if !native_event(request)
        || !matches!(
            (
                request.management_operation,
                crate::applet_device_admission::action(event)?
            ),
            (
                ManagementOperation::Join,
                arkret_wire::CapabilityActionId::AppletJoin
            ) | (
                ManagementOperation::Publish,
                arkret_wire::CapabilityActionId::AppletPublish
            )
        )
        || event.scope_ref != request.effective_scope
        || !matches!(request.requester_actor_id, ActorId::Service { .. })
    {
        return Err(hidden());
    }
    crate::applet_device_admission::action(event)?;
    Ok(event)
}

pub(super) async fn event_pins(
    conn: &mut AsyncPgConnection,
    request: &ManagementCandidate<'_>,
    at: Timestamp,
    current: &ManagementReviewCurrent,
) -> PersistenceResult<(Value, Vec<PolicyRequirement>)> {
    let event = event_target(request)?;
    if crate::applet_scope_profiles::is_profile(event) {
        crate::realm_authorization_cut::lock_realm_authorization_cut(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
        let admission = crate::applet_scope_profiles::prepare_control(conn, event, at).await?;
        if admission.publish_scope.as_ref() != Some(&request.effective_scope) {
            return Err(hidden());
        }
        let (pins, _, requirements) =
            crate::applet_scope_profiles::publish_basis(conn, event, &admission, at).await?;
        if pins["requester"] != json!(request.requester_actor_id) {
            return Err(hidden());
        }
        let authority = sql_query(
            "SELECT to_jsonb(service_id) AS value FROM realm_authorities WHERE realm_id=$1",
        )
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .get_result::<JsonRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if authority.value != json!(current.station_id) {
            return Err(hidden());
        }
        return Ok((pins, requirements));
    }
    let material = current.applet_event.as_ref().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "native management resolver material is unavailable",
        )
    })?;
    let authority = crate::realm_actor_device_authority::for_event_in_connection(conn, event, at)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(hidden)?;
    if material.realm_id != authority.realm_id
        || current.station_id != authority.governance_service_id
        || request.requester_actor_id != ActorId::service(authority.source_service_id.clone())
    {
        return Err(refused(
            "capability_denied",
            "native management source or Service requester differs",
        ));
    }
    let guard = coland_storage::AppletManagedDeviceScopeGuard {
        authority: authority.clone(),
        effective_scope: event.scope_ref.clone(),
        service_did_document: material.service_did_document.clone(),
    };
    crate::applet_device_admission::require_installation_binding(conn, event, &guard, at).await?;
    let (registration, installation) =
        crate::applet_device_admission::installation(conn, event, &guard, at).await?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;
    cut.require_open_lifecycle(event)?;
    let source = crate::realm_actor_device_authority::signer_fact(conn, event, at)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    let mut source = json!(source);
    source
        .as_object_mut()
        .ok_or_else(hidden)?
        .remove("accepted_at");
    let scope_profile = if crate::applet_scope_profiles::is_profile(event) {
        let profile =
            crate::boxed_future(|| crate::applet_scope_profiles::prepare(conn, event, &guard, at))
                .await?;
        if !profile.is_public() {
            return Err(hidden());
        }
        Some(profile.pins())
    } else {
        None
    };
    let (policies, _, requirements) =
        crate::applet_device_admission::select_management(conn, event, &registration, at).await?;
    let revisions = evidence::policy_revisions(conn, &policies).await?;
    let membership = evidence::membership(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;

    let grants = grant_chain(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        event
            .authorization_ref
            .as_ref()
            .ok_or_else(hidden)?
            .to_string(),
    )
    .await?;
    let root = evidence::authority_root(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        true,
    )
    .await?;
    let identity = crate::realm_actor_control_source::current(conn, &authority.actor_id).await?;
    let profile = crate::realm_actor_control::optional_current_source(
        conn,
        &authority.actor_id,
        json!({"kind":"realm_actor_profile","actor_id":authority.actor_id}),
    )
    .await?;
    Ok((
        json!({"producer":source,"original_proof":event.producer_proof,"scope":event.scope_ref,
        "device_scopes":authority.scopes,"device_expires_at":authority.expires_at,"device_generation":authority.current_device_generation,
        "registration":registration,"installation_status":installation["status"],"package":installation["package"],"registration_event":installation["registration_event"],
        "scope_profile":scope_profile,"resolution":identity.value.resolution,"resolution_source":identity.current_event,"profile":profile,"membership":membership,
        "grant_revisions":grants,"authority_root":root,"policies":policies,"policy_revisions":revisions }),
        requirements,
    ))
}

pub(super) fn creation(request: &ManagementCandidate<'_>) -> bool {
    matches!(
        request.event.kind,
        EventKind::RealmActorCreate | EventKind::RealmGhostCreate
    )
}

fn creation_target<'a>(
    request: &ManagementCandidate<'a>,
) -> PersistenceResult<(&'a Event, RealmActorCreatePayload)> {
    request.validate().map_err(invalid)?;
    let event = request.event;
    let candidate = crate::realm_actor_control::creation(event)?.ok_or_else(hidden)?;
    if request.requester_actor_id != event.actor_id
        || request.effective_scope != candidate.creation_scope
    {
        return Err(hidden());
    }
    Ok((event, candidate))
}

pub(super) fn beneficiary(request: &ManagementCandidate<'_>) -> PersistenceResult<ActorId> {
    if request.management_operation == ManagementOperation::MapGhost {
        // A lightweight Ghost has no Account. Only the requester is excluded.
        return Ok(event_target(request)?.actor_id.clone());
    }
    Ok(creation_target(request)?.1.actor_id)
}

/// The Realm lock serializes first acceptance of the creation request.
pub(super) async fn require_creation_original(
    conn: &mut AsyncPgConnection,
    event: &Event,
    candidate: &RealmActorCreatePayload,
) -> PersistenceResult<()> {
    let conflict = sql_query(
        "SELECT to_jsonb(EXISTS(
           SELECT 1 FROM realm_actor_creations WHERE realm_id=$1 AND applet_id=$2
             AND request_id=$3 AND event_id<>$4
         )) AS value",
    )
    .bind::<Text, _>(
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(candidate.applet_id.as_str())
    .bind::<Text, _>(candidate.request_id.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .get_result::<JsonRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if conflict.value == true {
        return Err(refused(
            "duplicate_conflict",
            "creation request is already bound to another signed Event",
        ));
    }
    Ok(())
}

pub(crate) async fn require_creation_preview(
    conn: &mut AsyncPgConnection,
    candidate: &RealmActorCreatePayload,
    at: Timestamp,
) -> PersistenceResult<()> {
    let invalid_preview = || {
        refused(
            "failed_precondition",
            "creation requires an unexpired candidate and matching issued preview",
        )
    };
    let basis = json!({
        "purpose": "provision_bot",
        "request_id": candidate.request_id,
        "applet_id": candidate.applet_id,
        "effective_scope": candidate.creation_scope,
        "registration_event_id": candidate.registration_ref,
        "authorization_ref": candidate.creation_authorization_ref,
        "service_id": candidate.service_id,
    });
    // The signed ledger moves with the Realm at handoff. Match the governor's
    // original issuance at control-signing time, including a since superseded row.
    let row = sql_query(
        "SELECT signed_request AS value FROM applet_authoring_previews
         WHERE issued_at <= $1 AND expires_at > $2
           AND (superseded_at IS NULL OR superseded_at > $1)
           AND signed_request->'basis' @> $3
         ORDER BY issued_at DESC LIMIT 1 FOR SHARE",
    )
    .bind::<Timestamptz, _>(candidate.control_signature.created_at)
    .bind::<Timestamptz, _>(at)
    .bind::<Jsonb, _>(basis)
    .get_result::<JsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(invalid_preview)?;
    let preview: arkret_models_applet::AppletManagedActorAuthoringRequest =
        serde_json::from_value(row.value).map_err(invalid)?;
    preview.validate_bindings().map_err(invalid)?;
    Ok(())
}

pub(super) async fn pins(
    conn: &mut AsyncPgConnection,
    request: &ManagementCandidate<'_>,
    at: Timestamp,
    current: &ManagementReviewCurrent,
) -> PersistenceResult<(Value, Vec<PolicyRequirement>)> {
    let event = event_target(request)?;
    let applet = event.applet_id.as_ref().ok_or_else(hidden)?;
    let ActorId::Service { service_id } = &event.actor_id else {
        return Err(hidden());
    };
    let material = current.applet_event.as_ref().ok_or_else(|| {
        refused(
            "revision_unavailable",
            "creation Service resolver material is unavailable",
        )
    })?;
    if material.realm_id
        != event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
    {
        return Err(hidden());
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;
    cut.require_open_lifecycle(event)?;
    if let Some(candidate) = crate::realm_actor_control::creation(event)? {
        arkret_identity::verify_realm_actor_initial_resolution(&candidate, at).map_err(invalid)?;
    }
    let signer = crate::managed_message_actor::prepare_applet_producer_in_connection(
        conn,
        event,
        &coland_storage::AppletEventProducerGuard {
            capture_host: None,
            service_did_document: material.service_did_document.clone(),
        },
        at,
    )
    .await?;
    let authority =
        sql_query("SELECT to_jsonb(service_id) AS value FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
            )
            .get_result::<JsonRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    if authority.value != json!(current.station_id) {
        return Err(refused(
            "revision_unavailable",
            "creation reviewer is not the current governor",
        ));
    }
    let scope_key = coland_storage::applet_effective_scope_key(&request.effective_scope)?;
    let installation = sql_query("SELECT record AS value FROM applet_installations WHERE applet_id=$1 AND effective_scope_key=$2 AND service_id=$3 FOR UPDATE")
        .bind::<Text,_>(applet.as_str()).bind::<Text,_>(scope_key).bind::<Text,_>(service_id.as_str())
        .get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let (policies, _, requirements) = select_current_creation(conn, event, at).await?;
    let revisions = evidence::policy_revisions(conn, &policies).await?;
    let grants = grant_chain(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        event
            .authorization_ref
            .as_ref()
            .ok_or_else(hidden)?
            .to_string(),
    )
    .await?;
    let root = evidence::authority_root(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        true,
    )
    .await?;
    // Signing time is not a mutable security pin. Keep the verified original
    // producer key and its exact registration/grant source coordinates instead.
    let mut signer = json!(signer);
    signer
        .as_object_mut()
        .ok_or_else(hidden)?
        .remove("accepted_at");
    Ok((
        json!({"candidate":event.payload,"producer":signer,
        "original_target_digest":arkret_canonical::canonical_sha256(request.event).map_err(invalid)?,
        "registration":installation.value["registration_event"],"package":installation.value["package"],
        "installation_status":installation.value["status"],"grant_revisions":grants,
        "authority_root":root,"policies":policies,
        "policy_revisions":revisions}),
        requirements,
    ))
}

pub(super) async fn select_current_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: Timestamp,
) -> PersistenceResult<(
    Vec<Policy>,
    arkret_policy::applet_management::AppletManagementDecision,
    Vec<PolicyRequirement>,
)> {
    use arkret_models_kernel::governance::operation_wire::{
        AppletPolicyOperation, PolicyResourceKind, PolicyResourceSelector,
    };
    let candidate = crate::realm_actor_control::creation(event)?;
    let scope = crate::realm_actor_control::effective_scope(event)?;
    let applet_id = event.applet_id.as_ref().ok_or_else(hidden)?;
    let ActorId::Service { service_id } = &event.actor_id else {
        return Err(hidden());
    };
    let operation = if candidate.is_some() {
        AppletPolicyOperation::CreateBot
    } else if crate::realm_ghost::creation(event)?.is_some() {
        AppletPolicyOperation::MapGhost
    } else {
        return Err(hidden());
    };

    let policies =
        crate::policy_current_states::read_scoped_applet_management_policies_in_connection(
            conn,
            scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    let resources = vec![PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: scope.realm_id().cloned(),
        resource_ref: scope.realm_id().map(ToString::to_string),
    }];
    let realm_id = scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let context = arkret_policy::applet_management::AppletManagementContext {
        device_control: None,
        realm_id,
        requester_actor_id: &event.actor_id,
        applet_id,
        service_id,
        effective_scope: &scope,
        managed_actor_id: candidate.as_ref().map(|candidate| &candidate.actor_id),
        operation,
        content_action: None,
        resources: Some(&resources),
        at,
    };
    let decision =
        arkret_policy::applet_management::select_applet_management(Some(&policies), &context)
            .map_err(invalid)?;
    if matches!(
        decision.effect,
        PolicyEffect::Deny | PolicyEffect::Quarantine
    ) {
        return Err(refused(
            "capability_denied",
            "Applet management Policy rejects creation",
        ));
    }
    let requirements = pair_policy_requirements(&policies, &context).map_err(invalid)?;
    Ok((policies, decision, requirements))
}

async fn grant_chain(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    first: String,
) -> PersistenceResult<std::collections::BTreeMap<String, CapabilityGrantCurrentStateReadRow>> {
    let mut pending = std::collections::BTreeSet::from([first]);
    let mut grants = std::collections::BTreeMap::new();
    while let Some(id) = pending.pop_first() {
        if grants.contains_key(&id) {
            continue;
        }
        let row = sql_query("SELECT realm_id, grant_id, status, current_event_id, current_commit_id, current_stream_ref, current_stream_position, value FROM capability_grant_current_states WHERE realm_id=$1 AND grant_id=$2 FOR SHARE")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(&id).get_result::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
            .await.optional().map_err(PersistenceError::database)?.ok_or_else(hidden)?;
        let grant: arkret_models_kernel::governance::grant_constraint::CapabilityGrant =
            serde_json::from_value(row.value.clone()).map_err(invalid)?;
        for source in grant.issuer_authority_refs {
            if let arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::Grant {
                grant_id,
            } = source
            {
                pending.insert(grant_id.to_string());
            }
        }
        grants.insert(id, row);
    }
    Ok(grants)
}

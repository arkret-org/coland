//! Native Device Event and creation facts for the shared private management ledger.
use arkret_models_integration::RealmActorCreatePayload;
use coland_storage::ManagementReviewCurrent;

use super::*;
use crate::capability_grant_current_states::CapabilityGrantCurrentStateReadRow;

pub(super) fn native_event(request: &ManagementReviewRequestBody) -> bool {
    matches!(&request.target, ManagementReviewTarget::Event {event} if event.applet_id.is_some())
}

pub(super) fn event_target(request: &ManagementReviewRequestBody) -> PersistenceResult<&Event> {
    request.validate().map_err(invalid)?;
    if request.management_operation == ManagementOperation::MapGhost {
        let ManagementReviewTarget::Event { event } = &request.target;
        crate::realm_ghost::creation(event)?.ok_or_else(hidden)?;
        return Ok(event);
    }
    if creation(request) {
        return creation_target(request).map(|(event, _)| event);
    }
    let ManagementReviewTarget::Event { event } = &request.target;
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
    let ManagementReviewTarget::Event { event } = &request.target;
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
    request: &ManagementReviewRequestBody,
    at: DateTime<Utc>,
    current: &ManagementReviewCurrent,
) -> PersistenceResult<(Value, Vec<ManagementReviewRequirement>)> {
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
        let (pins, decision) =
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
        return Ok((pins, decision.review_requirements));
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
    let (policies, decision) =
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
        "device_scopes":authority.scopes,"device_expires_at":authority.expires_at,"device_generation":authority.current_device_generation_ref,
        "registration":registration,"installation_status":installation["status"],"package":installation["package"],"registration_event":installation["registration_event"],
        "scope_profile":scope_profile,"resolution":identity.value.resolution,"resolution_source":identity.current_event,"profile":profile,"membership":membership,
        "grant_revisions":grants,"authority_root":root,"policies":policies,"policy_revisions":revisions }),
        decision.review_requirements,
    ))
}

pub(super) fn creation(request: &ManagementReviewRequestBody) -> bool {
    matches!(&request.target, ManagementReviewTarget::Event { event } if matches!(event.kind, EventKind::RealmActorCreate | EventKind::RealmGhostCreate))
}

fn creation_target(
    request: &ManagementReviewRequestBody,
) -> PersistenceResult<(&Event, RealmActorCreatePayload)> {
    request.validate().map_err(invalid)?;
    let ManagementReviewTarget::Event { event } = &request.target;
    let candidate = crate::realm_actor_control::creation(event)?.ok_or_else(hidden)?;
    if request.requester_actor_id != event.actor_id
        || request.effective_scope != candidate.creation_scope
    {
        return Err(hidden());
    }
    Ok((event, candidate))
}

pub(super) fn beneficiary(request: &ManagementReviewRequestBody) -> PersistenceResult<ActorId> {
    if request.management_operation == ManagementOperation::MapGhost {
        // A lightweight Ghost has no Account. Only the requester is excluded.
        return Ok(event_target(request)?.actor_id.clone());
    }
    Ok(creation_target(request)?.1.actor_id)
}

/// The Realm lock serializes the private review ledger with first acceptance.
pub(super) async fn require_creation_original(
    conn: &mut AsyncPgConnection,
    event: &Event,
    candidate: &RealmActorCreatePayload,
) -> PersistenceResult<()> {
    let conflict = sql_query(
        "SELECT to_jsonb(EXISTS(
           SELECT 1 FROM realm_actor_creations WHERE realm_id=$1 AND applet_id=$2
             AND request_id=$3 AND event_id<>$4
           UNION ALL
           SELECT 1 FROM management_review_requests WHERE realm_id=$1
             AND management_operation IN ('create_bot','map_ghost')
             AND request_body#>>'{target,event,payload,applet_id}'=$2
             AND request_body#>>'{target,event,payload,request_id}'=$3 AND target_digest<>$5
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
    .bind::<Text, _>(arkret_canonical::canonical_sha256(event).map_err(invalid)?)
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
    at: DateTime<Utc>,
) -> PersistenceResult<()> {
    let invalid_preview = || {
        refused(
            "failed_precondition",
            "creation requires an unexpired candidate and matching issued preview",
        )
    };
    let mut basis = if let Some(external) = &candidate.external_ref {
        json!({"purpose":"provision_ghost", "external_ref":external})
    } else {
        json!({"purpose":"provision_bot", "request_id":candidate.request_id})
    };
    basis["applet_id"] = json!(candidate.applet_id);
    basis["effective_scope"] = json!(candidate.creation_scope);
    basis["registration_event_ref"] = json!(candidate.registration_ref);
    basis["authorization_ref"] = json!(candidate.creation_authorization_ref);
    basis["service_id"] = json!(candidate.service_id);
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
    let preview: arkret_models_integration::AppletManagedActorAuthoringRequest =
        serde_json::from_value(row.value).map_err(invalid)?;
    preview.validate_bindings().map_err(invalid)?;
    if preview
        .basis
        .ghost()
        .is_some_and(|b| b.existing_managed_actor.is_some())
    {
        return Err(invalid_preview());
    }
    Ok(())
}

pub(super) async fn require_fresh_creation_preview(
    conn: &mut AsyncPgConnection,
    request: &ManagementReviewRequestBody,
    at: DateTime<Utc>,
) -> PersistenceResult<()> {
    let (event, candidate) = creation_target(request)?;
    require_creation_original(conn, event, &candidate).await?;
    if at >= candidate.expires_at {
        return Err(refused(
            "failed_precondition",
            "creation candidate expired before review registration",
        ));
    }
    require_creation_preview(conn, &candidate, at).await
}

pub(super) async fn lock(
    conn: &mut AsyncPgConnection,
    request: &ManagementReviewRequestBody,
    _station: &arkret_wire::DidCoreId,
) -> PersistenceResult<()> {
    if creation(request) {
        let event = event_target(request)?;
        crate::realm_authorization_cut::lock_realm_authorization_cut(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn pins(
    conn: &mut AsyncPgConnection,
    request: &ManagementReviewRequestBody,
    at: DateTime<Utc>,
    current: &ManagementReviewCurrent,
) -> PersistenceResult<(Value, Vec<ManagementReviewRequirement>)> {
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
        arkret_identity::verify_realm_actor_creation_identity(&candidate, at).map_err(invalid)?;
    }
    let signer = crate::managed_message_actor::prepare_applet_producer_in_connection(
        conn,
        event,
        &coland_storage::AppletEventProducerGuard {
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
    let (policies, decision) = select_current_creation(conn, event, at).await?;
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
        "original_target_digest":request.target.canonical_target_digest().map_err(invalid)?,
        "registration":installation.value["registration_event"],"package":installation.value["package"],
        "installation_status":installation.value["status"],"grant_revisions":grants,
        "authority_root":root,"policies":policies,
        "policy_revisions":revisions}),
        decision.review_requirements,
    ))
}

pub(super) async fn select_current_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: DateTime<Utc>,
) -> PersistenceResult<(
    Vec<Policy>,
    arkret_policy::applet_management::AppletManagementDecision,
)> {
    use arkret_models_collaboration::governance::operation_wire::{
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
    let decision = arkret_policy::applet_management::select_applet_management(
        Some(&policies),
        &arkret_policy::applet_management::AppletManagementContext {
            device_control: None,
            realm_id: scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            requester_actor_id: &event.actor_id,
            applet_id,
            service_id,
            effective_scope: &scope,
            managed_actor_id: candidate.as_ref().map(|candidate| &candidate.actor_id),
            operation,
            content_action: None,
            resources: Some(&resources),
            at,
        },
    )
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
    Ok((policies, decision))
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
        let grant: arkret_models_collaboration::governance::grant_constraint::CapabilityGrant =
            serde_json::from_value(row.value.clone()).map_err(invalid)?;
        for source in grant.issuer_authority_refs {
            if let arkret_models_collaboration::governance::grant_constraint::IssuerAuthorityRef::Grant { grant_id } = source {
                pending.insert(grant_id.to_string());
            }
        }
        grants.insert(id, row);
    }
    Ok(grants)
}

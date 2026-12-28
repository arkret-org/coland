//! Native claim inputs stay bound to the original SDK command and one real cut.
use arkret_models_crypto::{PeerKeyPackageClaimPurpose, PeerKeyPackageRequesterAuthorization};
use arkret_wire::{ActorId, ScopeRef};

use super::*;

mod ordinary_endpoints;
pub(crate) mod sidecar;

/// The room join is the allocation authority, not the parent Realm join.
/// Both source policy and the allocating transaction query the live roster.
async fn call_claim(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) -> PersistenceResult<bool> {
    use arkret_wire::EndpointId;
    let ScopeRef::Call { .. } = &request.intended_scope else {
        return Ok(false);
    };
    if request.claim_purpose != PeerKeyPackageClaimPurpose::CallParticipation
        || request
            .intended_scope
            .canonical_mls_group_id()
            .map_err(denied)?
            != request.mls_group_id
        || request.leaf_allocation.is_some()
        || request.last_resort_allowed == Some(true)
    {
        return Ok(false);
    }
    let Some(join) = &request.target_membership_commit_id else {
        return Ok(false);
    };

    let (requester, target) = claim_participants(request)?;
    let sender = match &request.requester_authorization {
        PeerKeyPackageRequesterAuthorization::Agent {
            verification_method,
            ..
        } => EndpointId::AgentRuntime {
            verification_method: verification_method.clone(),
        },
        PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id,
            ..
        }
        | PeerKeyPackageRequesterAuthorization::RealmDevice {
            requester_device_id,
            ..
        } => EndpointId::Device {
            device_id: requester_device_id.clone(),
        },
    };
    let recipient = match (
        request.target_device_ids.as_slice(),
        &request.target_agent_verification_method,
    ) {
        ([device_id], None) => EndpointId::Device {
            device_id: device_id.clone(),
        },
        ([], Some(verification_method)) => EndpointId::AgentRuntime {
            verification_method: verification_method.clone(),
        },
        _ => return Ok(false),
    };
    let Some(cut) =
        crate::mls_group_current_states::call::roster(conn, &request.intended_scope).await?
    else {
        return Ok(false);
    };
    Ok(cut.joined(&requester, &sender).is_some() && cut.joined(&target, &recipient) == Some(join))
}

pub(crate) async fn personal_claim(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) -> PersistenceResult<Option<bool>> {
    if request.claim_purpose == PeerKeyPackageClaimPurpose::CallParticipation
        || matches!(request.intended_scope, ScopeRef::Call { .. })
    {
        return Ok(Some(Box::pin(call_claim(conn, request)).await?));
    }
    let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &request.intended_scope).await?
    else {
        return Ok(request.sidecar_device_allocation.is_some().then_some(false));
    };
    let realm = &crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    if request
        .intended_scope
        .canonical_mls_group_id()
        .map_err(denied)?
        != request.mls_group_id
    {
        return Ok(Some(false));
    }
    let Some(owner) = &request.requester_account_id else {
        return Ok(Some(false));
    };
    if request.claim_purpose != PeerKeyPackageClaimPurpose::RealmMembership
        || !matches!(
            request.requester_authorization,
            PeerKeyPackageRequesterAuthorization::Device { .. }
        )
        || request.service_binding.source_id != owner.station_id
        || request.service_binding.destination_id != owner.station_id
    {
        return Ok(Some(false));
    }
    let row = sql_query("SELECT g.value->'effective_scope' AS payload FROM mls_group_current_states g
        JOIN sidecar_current_states s ON s.sidecar_id=g.value#>>'{effective_scope,realm_id}'
        JOIN pcr_genesis_units p ON p.principal_id=s.controller_account_id->>'principal_id' AND p.station_id=s.controller_account_id->>'station_id'
        WHERE s.source_realm_id=$1 AND g.realm_id=s.sidecar_id AND g.mls_group_id=$2 AND g.value#>>'{effective_scope,kind}'='realm'
        AND p.principal_id=$3 AND p.station_id=$4 AND p.station_id=current_device_inventory_station()")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(request.mls_group_id.as_str())
        .bind::<Text,_>(owner.principal_id.as_str()).bind::<Text,_>(owner.station_id.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(Some(false));
    };
    let scope: ScopeRef =
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    if scope != request.intended_scope {
        return Ok(Some(false));
    }
    let cut =
        crate::sidecar_authority_cut::locked_in_connection(conn, realm, sidecar_id, owner).await?;
    let Some(cut) = cut else {
        return Ok(Some(false));
    };
    let key = crate::mls_group_current_states::scope_key(&request.intended_scope)?;
    let Some(group) = crate::mls_group_current_states::locked_group(conn, &key).await? else {
        return Ok(Some(false));
    };
    if group.value.current_key_access_revision != group.value.covered_key_access_revision {
        return Ok(Some(false));
    }
    Ok(Some({
        match (&request.target_account_id, &request.target_agent_account_id) {
            (Some(account), None) if account == owner => {
                match Box::pin(sidecar::require_current(conn, request, &cut, &group)).await {
                    Ok(()) => sidecar::slot_is_free(conn, request).await?,
                    Err(PersistenceError::Conflict(reason)) => {
                        tracing::debug!(%reason, "Sidecar device allocation refused");
                        false
                    }
                    Err(error) => return Err(error),
                }
            }
            (None, Some(agent)) => {
                if !cut.desired_agents.iter().any(|a| {
                    &a.agent_account_id == agent
                        && a.agent_account_id.station_id == owner.station_id
                }) {
                    return Ok(Some(false));
                }
                let (Some(method), Some(authorization)) = (
                    &request.target_agent_verification_method,
                    &request.target_agent_key_authorize_event_id,
                ) else {
                    return Ok(Some(false));
                };
                let endpoint = crate::mls_keypackage_claim_endpoints::agent(
                    conn,
                    &agent.principal_id,
                    method,
                    authorization,
                )
                .await?;
                Box::pin(endpoint.require_current(conn)).await?;
                true
            }
            _ => false,
        }
    }))
}

fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}

pub(crate) async fn lock_cuts(
    conn: &mut AsyncPgConnection,
    endpoints: &[&AppletManagedDeviceScopeGuard],
    counterparts: &[crate::mls_keypackage_claim_endpoints::ClaimEndpoint],
) -> PersistenceResult<()> {
    let mut realms = Vec::new();
    for endpoint in endpoints {
        realms.push((
            endpoint.authority.realm_id.clone(),
            endpoint.authority.governance_service_id.clone(),
        ));
        realms.push((
            endpoint
                .effective_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .clone(),
            endpoint.authority.governance_service_id.clone(),
        ));
    }
    let station = &endpoints[0].authority.governance_service_id;
    realms.extend(
        counterparts
            .iter()
            .map(|endpoint| (endpoint.realm().clone(), station.clone())),
    );
    realms.sort();
    realms.dedup();
    for (realm, station) in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
        crate::realm_management_archive::require_unfrozen(conn, &realm).await?;
        let owner = sql_query(
            "SELECT to_jsonb(service_id) AS payload FROM realm_authorities WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if owner.payload.as_str() != Some(station.as_str()) {
            return Err(PersistenceError::Conflict(
                "temporarily_unavailable: native claim has no local current scope barrier".into(),
            ));
        }
    }
    Ok(())
}

fn matches_scope(
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    scope: &ScopeRef,
) -> PersistenceResult<()> {
    if request.intended_scope != *scope
        || *request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || request.mls_group_id != scope.canonical_mls_group_id().map_err(denied)?
    {
        return Err(denied(
            "claim differs from its actual original scope and group",
        ));
    }
    Ok(())
}

fn claim_participants(
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) -> PersistenceResult<(ActorId, ActorId)> {
    let requester = match (
        &request.requester_account_id,
        &request.requester_authorization,
    ) {
        (Some(account), PeerKeyPackageRequesterAuthorization::Device { .. }) => {
            ActorId::account(account.clone())
        }
        (Some(account), PeerKeyPackageRequesterAuthorization::Agent { .. })
            if account.station_id == request.service_binding.source_id =>
        {
            ActorId::account(account.clone())
        }
        (None, PeerKeyPackageRequesterAuthorization::RealmDevice { .. }) => request
            .requester_actor_id
            .clone()
            .ok_or_else(|| denied("Realm requester is absent"))?,
        _ => return Err(denied("claim requester routing branch is incomplete")),
    };
    let target = match (
        &request.target_account_id,
        &request.target_agent_account_id,
        &request.target_actor_id,
    ) {
        (Some(account), None, None) => ActorId::account(account.clone()),
        (None, Some(agent), None) => ActorId::account(agent.clone()),
        (None, None, Some(actor)) => actor.clone(),
        _ => return Err(denied("claim target routing branch is incomplete")),
    };
    Ok((requester, target))
}

/// Follow the native sorted endpoint lock order, including the room Realm.
/// Preparing all endpoints before locking avoids room/PCR lock inversion.
pub(crate) async fn lock_mimi_cut(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    room: &arkret_wire::MimiRoomUri,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
) -> PersistenceResult<()> {
    let counterparts = crate::boxed_future(|| {
        crate::mls_keypackage_claim_endpoints::prepare(
            conn,
            outcome,
            Some(request),
            &request.service_binding.destination_id,
            &[],
        )
    })
    .await?;
    let mut realms = counterparts
        .iter()
        .map(|endpoint| endpoint.realm().clone())
        .collect::<Vec<_>>();
    realms.push(
        request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .clone(),
    );
    realms.sort();
    realms.dedup();
    for realm in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
        crate::realm_management_archive::require_unfrozen(conn, &realm).await?;
    }
    require_mimi_room(conn, request, room).await?;
    for endpoint in &counterparts {
        crate::boxed_future(|| endpoint.require_current(conn)).await?;
    }
    if request.service_binding.source_id == request.service_binding.destination_id {
        crate::boxed_future(|| {
            crate::mls_keypackage_claim_endpoints::require_local_requester_signature(conn, request)
        })
        .await?;
    }
    Ok(())
}

/// Resolve the signed room locator at the same current cut as native claim CAS.
/// It is an additional selector constraint, never a second claim identity.
pub(crate) async fn require_mimi_room(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    room: &arkret_wire::MimiRoomUri,
) -> PersistenceResult<ScopeRef> {
    use arkret_models_collaboration::events_payloads::mimi::{
        MimiRoomBindingPayload, MimiRoomBindingStatus,
    };
    request.validate_shape().map_err(denied)?;
    if request.last_resort_allowed == Some(true)
        || !request
            .required_capabilities
            .iter()
            .any(|capability| capability.as_str() == "mimi.content.v1")
    {
        return Err(denied("MIMI requires ordinary single-use content packages"));
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    crate::realm_management_archive::require_unfrozen(
        conn,
        request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let row = sql_query("SELECT value AS payload FROM mimi_room_binding_current_states WHERE mimi_room_uri=$1 AND realm_id=$2 FOR SHARE")
        .bind::<Text,_>(room.as_str()).bind::<Text,_>(request.intended_scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| denied("current MIMI room is unavailable"))?;
    let binding: MimiRoomBindingPayload = serde_json::from_value(row.payload).map_err(denied)?;
    binding.validate_shape().map_err(denied)?;
    if binding.mimi_room_uri != *room
        || binding.binding_scope.realm_id
            != *request
                .intended_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || binding.status != MimiRoomBindingStatus::Accepted
        || binding.mls_group_id.as_ref() != Some(&request.mls_group_id)
        || request
            .strand_id
            .as_ref()
            .is_some_and(|strand| strand != &binding.binding_scope.strand_id)
    {
        return Err(denied("MIMI room differs from the native claim target"));
    }
    let scope = crate::strand_current_states::locked_active_strand_scope(
        conn,
        request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &binding.binding_scope.strand_id,
    )
    .await?;
    matches_scope(request, &scope)?;
    crate::mls_keypackage_publication::require_existing_group(conn, &scope).await?;
    if arkret_canonical::Timestamp::now() >= request.expires_at {
        return Err(denied("fresh MIMI claim expired"));
    }
    if request.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership {
        let (requester, target) = claim_participants(request)?;
        member(conn, &scope, &requester).await?;
        member(conn, &scope, &target).await?;
    }
    Ok(scope)
}

async fn member(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    actor: &ActorId,
) -> PersistenceResult<()> {
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        actor,
    )
    .await?;
    cut.require_open_content_read()?;
    if !cut.actor_is_joined() {
        return Err(denied("claim endpoint is not a current Realm member"));
    }

    Ok(())
}

/// Persist only the original command, not an invented remote result. The
/// caller can query or retry these exact bytes after a lost response.
pub(crate) async fn prepare_source(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    source: &AppletManagedDeviceScopeGuard,
    deadline: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    request.validate_shape().map_err(denied)?;
    matches_scope(request, &source.effective_scope)?;
    lock_cuts(conn, &[source], &[]).await?;
    let PeerKeyPackageRequesterAuthorization::RealmDevice {
        verification_method,
        requester_device_id,
        device_authorize_event_id,
        signed_at,
        signature,
    } = &request.requester_authorization
    else {
        return Err(denied(
            "outbound Realm claim needs its native Device signature",
        ));
    };
    if request.requester_actor_id.as_ref() != Some(&source.authority.actor_id)
        || requester_device_id != &source.authority.device_id
        || device_authorize_event_id != &source.authority.authorization_ref.event_id
        || verification_method.as_str()
            != format!(
                "{}#{}",
                source.authority.native_did, source.authority.device_id
            )
    {
        return Err(denied(
            "outbound claim differs from its current native Device",
        ));
    }
    let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )
    .map_err(denied)?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &source.authority.public_key,
        verification_method.as_str(),
        &input,
        signature,
    )
    .map_err(denied)?;
    crate::boxed_future(|| {
        crate::applet_content_delivery::require_mls_scope_read(
            conn,
            source,
            deadline,
            request.strand_id.as_ref(),
        )
    })
    .await?;
    crate::mls_keypackage_publication::require_existing_group(conn, &source.effective_scope)
        .await?;
    member(conn, &source.effective_scope, &source.authority.actor_id).await?;
    let target = match (
        &request.target_actor_id,
        &request.target_account_id,
        &request.target_agent_account_id,
    ) {
        (Some(actor), None, None) => actor.clone(),
        (None, Some(account), None) => ActorId::account(account.clone()),
        (None, None, Some(agent)) => ActorId::account(agent.clone()),
        _ => return Err(denied("outbound claim target is incomplete")),
    };
    member(conn, &source.effective_scope, &target).await?;
    let source_id = request.service_binding.source_id.as_str();
    let digest = arkret_canonical::canonical_sha256(request).map_err(denied)?;
    crate::realm_claim_history::lock_source_token(
        conn,
        source_id,
        request.claim_request_token.as_str(),
        &digest,
    )
    .await?;
    let body = serde_json::to_value(request).map_err(denied)?;
    let prior = sql_query("SELECT jsonb_build_object('digest',request_digest,'body',request_body,'realm',governing_realm_id) AS payload FROM realm_keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2")
        .bind::<Text,_>(source_id).bind::<Text,_>(request.claim_request_token.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(prior) = prior {
        if prior.payload["digest"].as_str() != Some(&digest)
            || prior.payload["body"] != body
            || prior.payload["realm"].as_str() != Some(source.authority.realm_id.as_str())
        {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: outbound claim original differs".into(),
            ));
        }
        crate::realm_management_history::require_issuer(
            conn,
            &source.authority.realm_id,
            &request.service_binding.source_id,
            None,
            *signed_at,
        )
        .await?;
        if arkret_canonical::Timestamp::now() >= deadline {
            return Err(denied("outbound recovery credential expired"));
        }
        return Ok(false);
    }
    let at = arkret_canonical::Timestamp::now();
    if request.service_binding.source_id != source.authority.governance_service_id
        || at >= deadline
        || !arkret_wire::ProtocolTimeToleranceScenario::ClaimRequest.accepts_window(
            *signed_at,
            request.expires_at,
            at,
        )
    {
        return Err(denied(
            "fresh outbound claim has no current issuing tenure and time window",
        ));
    }
    sql_query("INSERT INTO realm_keypackage_claim_sources(source_id,claim_request_token,request_digest,request_body,governing_realm_id) VALUES($1,$2,$3,$4,$5)")
        .bind::<Text,_>(source_id).bind::<Text,_>(request.claim_request_token.as_str())
        .bind::<Text,_>(digest).bind::<Jsonb,_>(body)
        .bind::<Text,_>(source.authority.realm_id.as_str())
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(true)
}

/// Checks local native requester facts, while remote participant key facts
/// remain the authenticated origin Station's responsibility under section9.2.
/// A carried join is a causal reference. An issuer holding an anchored replica must
/// identify the same active join in that replica at the allocation cut.
async fn require_held_join(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) -> PersistenceResult<()> {
    if request.claim_purpose == PeerKeyPackageClaimPurpose::CallParticipation {
        return if Box::pin(call_claim(conn, request)).await? {
            Ok(())
        } else {
            Err(denied("call roster or target join changed"))
        };
    }
    let Some(join) = &request.target_membership_commit_id else {
        return Ok(());
    };
    let realm = request
        .intended_scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let actor = request
        .target_actor_id
        .clone()
        .or_else(|| request.target_account_id.clone().map(ActorId::account))
        .or_else(|| {
            request
                .target_agent_account_id
                .clone()
                .map(ActorId::account)
        })
        .ok_or_else(|| denied("missing target for held membership"))?;
    require_current_generation(
        conn,
        realm,
        &actor,
        join,
        &request.service_binding.destination_id,
        request.target_membership_commit_id.is_some(),
    )
    .await
}

pub(crate) async fn ordinary_human_join_replication_state_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
    join: &arkret_wire::StreamCommitId,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<coland_storage::OrdinaryHumanJoinReplicationState> {
    use coland_storage::OrdinaryHumanJoinReplicationState as State;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let local = sql_query(
        "SELECT EXISTS (SELECT 1 FROM realm_authorities WHERE realm_id=$1 AND service_id=$2) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(station.as_str())
    .get_result::<ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if local {
        return Ok(State::LocalGovernor);
    }
    let stream_key = crate::authority_commit::stream_key(&stream)?;
    let anchored = sql_query(
        "SELECT EXISTS (SELECT 1 FROM replica_stream_anchors WHERE stream_key=$1 AND anchor_commit_id IS NOT NULL) AS present",
    )
    .bind::<Text, _>(&stream_key)
    .get_result::<ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if !anchored {
        return Ok(State::AwaitingReplication);
    }
    let selector = arkret_wire::CurrentSelector::MemberState {
        actor_id: actor.clone(),
    };
    let Some((head, rows)) =
        crate::replica_authorization::exact_current_evidence(conn, &stream, &[selector]).await?
    else {
        return Ok(State::AwaitingReplication);
    };
    let [row] = rows.as_slice() else {
        return Ok(State::AwaitingReplication);
    };
    if row
        .active_realm_member_revision(realm, actor)
        .is_some_and(|revision| revision.commit_id == *join)
    {
        return Ok(State::CoveredActiveJoin);
    }
    let covers_join = sql_query(
        "SELECT EXISTS(SELECT 1 FROM stream_commits \
         WHERE stream_key=$1 AND commit_id=$2 AND stream_position<=$3) AS present",
    )
    .bind::<Text, _>(&stream_key)
    .bind::<Text, _>(join.as_str())
    .bind::<BigInt, _>(i64::try_from(head.stream_position).map_err(PersistenceError::database)?)
    .get_result::<ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if !covers_join {
        return Ok(State::AwaitingReplication);
    }
    Ok(State::CoveredSupersededOrDeparted)
}

pub(super) async fn require_current_generation(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
    join: &arkret_wire::StreamCommitId,
    station: &arkret_wire::DidCoreId,
    needs_anchor: bool,
) -> PersistenceResult<()> {
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let local = sql_query("SELECT EXISTS (SELECT 1 FROM realm_authorities WHERE realm_id=$1 AND service_id=$2) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(station.as_str())
        .get_result::<ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if local {
        let matches = sql_query("SELECT EXISTS (SELECT 1 FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND c.stream_key=$3 AND c.stream_position=m.current_stream_position AND c.commit_id=$4) AS present")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(actor.to_string())
            .bind::<Text,_>(crate::authority_commit::stream_key(&stream)?).bind::<Text,_>(join.as_str())
            .get_result::<ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        if !matches {
            return Err(denied("claim names another governing join"));
        }
    } else {
        let anchored = sql_query("SELECT EXISTS (SELECT 1 FROM replica_stream_anchors WHERE stream_key=$1 AND anchor_commit_id IS NOT NULL) AS present")
            .bind::<Text,_>(crate::authority_commit::stream_key(&stream)?)
            .get_result::<ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        if !anchored && needs_anchor {
            if actor.as_account_id().is_some() {
                return Err(PersistenceError::Conflict(
                    "temporarily_unavailable: post-join allocation awaits anchored member replica"
                        .into(),
                ));
            }
            return Err(denied(
                "post-join allocation requires an anchored member replica",
            ));
        }
        if anchored {
            let unavailable = || {
                PersistenceError::Conflict(
                    "temporarily_unavailable: the verified membership cut has not caught up".into(),
                )
            };
            let selector = arkret_wire::CurrentSelector::MemberState {
                actor_id: actor.clone(),
            };
            let (head, rows) =
                crate::replica_authorization::exact_current_evidence(conn, &stream, &[selector])
                    .await?
                    .ok_or_else(unavailable)?;
            let [row] = rows.as_slice() else {
                return Err(unavailable());
            };
            if row
                .active_realm_member_revision(realm, actor)
                .is_some_and(|revision| revision.commit_id == *join)
            {
                return Ok(());
            }
            // A different revision is conclusive only after this cut covers the original J.
            let covers_join = sql_query(
                "SELECT EXISTS(SELECT 1 FROM stream_commits
                WHERE stream_key=$1 AND commit_id=$2 AND stream_position<=$3) AS present",
            )
            .bind::<Text, _>(crate::authority_commit::stream_key(&stream)?)
            .bind::<Text, _>(join.as_str())
            .bind::<BigInt, _>(
                i64::try_from(head.stream_position).map_err(PersistenceError::database)?,
            )
            .get_result::<ExistsRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?
            .present;
            if !covers_join {
                return Err(unavailable());
            }
            let arkret_wire::CurrentState::Value { value, .. } = row;
            let _: arkret_wire::MemberStateValue =
                serde_json::from_value(value.clone()).map_err(|_| unavailable())?;
            return Err(denied(
                "the verified membership cut no longer has the claimed join",
            ));
        }
    }
    Ok(())
}

/// Receipt recovery happens before this gate. Only a new allocation uses these deadlines.
fn require_grant_window(
    admission: &coland_storage::MlsKeyPackageClaimAdmission,
) -> PersistenceResult<()> {
    let request = &admission.request;
    let at = arkret_canonical::Timestamp::now();
    match (
        admission.post_join.is_some(),
        admission
            .post_join
            .as_ref()
            .and_then(|allocation| allocation.grant.as_ref()),
        request.leaf_allocation.as_ref(),
    ) {
        (false, None, None) => Ok(()),
        (true, Some(grant), None) if grant.validate_live_at(at).is_ok() => Ok(()),
        (true, None, Some(grant)) if grant.is_live_at(at) => Ok(()),
        _ => Err(denied(
            "allocation requires a current verified authorization",
        )),
    }
}

async fn freeze_leaf_allocation(
    conn: &mut AsyncPgConnection,
    attempt: &PeerKeyPackageClaimAttempt<'_>,
    grant: &arkret_wire::MlsLeafAllocation,
) -> PersistenceResult<()> {
    let current = crate::mls_group_current_states::held_current_value_in_connection(
        conn,
        &grant.effective_scope,
        None,
    )
    .await?
    .ok_or_else(|| {
        PersistenceError::Conflict(
            "temporarily_unavailable: leaf allocation awaits anchored MLS history".into(),
        )
    })?;
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        attempt
            .ledger
            .outcome
            .clone()
            .ok_or_else(|| denied("missing signed allocation"))?,
    )
    .map_err(denied)?;
    let [record] = outcome.claims.as_slice() else {
        return Err(denied("expected one package"));
    };
    let package = arkret_canonical::base64url_decode(&record.keypackage).map_err(denied)?;
    if current.genesis_event_ref != grant.genesis_event_ref
        || arkret_mls::keypackage_ciphersuite_canonical_id(&package).map_err(denied)?
            != current.cipher_suite.as_str()
    {
        return Err(denied(
            "leaf allocation differs from the accepted Genesis or suite",
        ));
    }
    let realm = grant
        .effective_scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let actor = serde_json::to_value(&grant.target.actor_id).map_err(denied)?;
    let endpoint = serde_json::to_value(&grant.target.endpoint).map_err(denied)?;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let anchored = sql_query("SELECT jsonb_build_object('event',e.envelope,'genesis_at',genesis.stream_position,'join_at',j.stream_position) AS payload
        FROM stream_commits genesis JOIN canonical_events e ON e.pk=genesis.event_pk
        JOIN stream_commits j ON j.stream_key=genesis.stream_key JOIN canonical_events member ON member.pk=j.event_pk
        WHERE genesis.stream_key=$1 AND genesis.commit_json->>'event_id'=$2
          AND e.kind='ak.mls.genesis' AND e.state='committed' AND j.commit_id=$3 AND member.state='committed'")
        .bind::<Text,_>(crate::authority_commit::stream_key(&stream)?)
        .bind::<Text,_>(grant.genesis_event_ref.as_str()).bind::<Text,_>(grant.target_membership_commit_id.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::Conflict("temporarily_unavailable: ordered member and Genesis history unavailable".into()))?.payload;
    let founder = &anchored["event"];
    let authority = &founder["payload"]["creator_leaf_authority"];
    let join_at = anchored["join_at"]
        .as_u64()
        .ok_or_else(|| denied("invalid member stream position"))?;
    let genesis_at = anchored["genesis_at"]
        .as_u64()
        .ok_or_else(|| denied("invalid Genesis stream position"))?;
    let mut latest = (genesis_at >= join_at
        && founder["actor_id"] == actor
        && authority["endpoint"] == endpoint
        && authority["authorization_event_id"].as_str()
            == Some(grant.target.authorization_event_ref.as_str()))
    .then(|| arkret_wire::MlsReplacedLeaf {
        commit_event_ref: grant.genesis_event_ref.clone(),
        consumed_proposal_ordinal: None,
    });
    if current.epoch > 0 {
        let complete = attempt
            .admission
            .as_ref()
            .and_then(|a| a.post_join.as_ref())
            .and_then(|a| a.leaf_history.as_ref())
            .filter(|history| history.cut == current)
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "temporarily_unavailable: complete leaf history changed".into(),
                )
            })?;
        for (_, creation) in complete
            .creations
            .iter()
            .filter(|(position, _)| *position >= join_at)
        {
            latest = Some(creation.clone());
        }
    }
    if latest != grant.replaced_leaf {
        return Err(denied(
            "grant does not match the current generation's prior leaf creation",
        ));
    }
    if grant.replaced_leaf.is_none() {
        let previous = sql_query(
            "SELECT join_grant AS payload FROM mls_join_winning_grants
            WHERE realm_id=$1 AND join_commit_id=$2 FOR SHARE",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(grant.target_membership_commit_id.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if let Some(row) = previous {
            let original: arkret_wire::MlsJoinKeypackageGrant =
                serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
            if original.target.actor_id == grant.target.actor_id
                && original.target.authorization_event_ref == grant.target.authorization_event_ref
                && original.expires_at > arkret_canonical::Timestamp::now()
            {
                return Err(denied("original first-leaf grant is still live"));
            }
        }
    }
    let reference = grant
        .replaced_leaf
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(denied)?
        .unwrap_or_else(|| serde_json::json!({}));
    let inserted = sql_query(
        "INSERT INTO mls_leaf_allocations
        (realm_id,join_commit_id,target_actor_id,endpoint,authorization_event_ref,predecessor,
         source_id,claim_request_token,claim_id,allocation_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(grant.target_membership_commit_id.as_str())
    .bind::<Jsonb, _>(actor)
    .bind::<Jsonb, _>(endpoint)
    .bind::<Text, _>(grant.target.authorization_event_ref.as_str())
    .bind::<Jsonb, _>(reference)
    .bind::<Text, _>(&attempt.ledger.source_id)
    .bind::<Text, _>(&attempt.ledger.claim_request_token)
    .bind::<Text, _>(&record.claim_id)
    .bind::<Text, _>(arkret_canonical::canonical_sha256(grant).map_err(denied)?)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(denied(
            "the original allocation already occupies this leaf slot",
        ));
    }
    require_grant_window(
        attempt
            .admission
            .as_ref()
            .ok_or_else(|| denied("missing allocation"))?,
    )
}

pub(crate) async fn freeze_post_join_allocation(
    conn: &mut AsyncPgConnection,
    attempt: &PeerKeyPackageClaimAttempt<'_>,
) -> PersistenceResult<()> {
    let Some(admission) = &attempt.admission else {
        return Ok(());
    };
    if let Some(grant) = &admission.request.leaf_allocation {
        return freeze_leaf_allocation(conn, attempt, grant).await;
    }
    let Some(r) = admission.post_join.as_ref().and_then(|a| a.grant.as_ref()) else {
        return Ok(());
    };
    let digest = arkret_canonical::canonical_sha256(r).map_err(denied)?;
    let join = admission
        .request
        .target_membership_commit_id
        .as_ref()
        .ok_or_else(|| denied("missing accepted join"))?;
    let inserted = sql_query("INSERT INTO mls_post_join_allocations
        (realm_id,join_commit_id,target_actor_id,endpoint,authorization_event_ref,source_id,claim_request_token,grant_digest,keypackage_id)
        SELECT realm_id,join_commit_id,$4,$5,$6,$7,$8,grant_digest,$10 FROM mls_join_winning_grants
        WHERE realm_id=$1 AND join_commit_id=$2 AND grant_digest=$3 AND recipient_station_id=$9
        ON CONFLICT DO NOTHING")
        .bind::<Text,_>(r.realm_id.as_str()).bind::<Text,_>(join.as_str()).bind::<Text,_>(digest.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(&r.target.actor_id).map_err(denied)?)
        .bind::<Jsonb,_>(serde_json::to_value(&r.target.endpoint).map_err(denied)?)
        .bind::<Text,_>(r.target.authorization_event_ref.as_str()).bind::<Text,_>(&attempt.ledger.source_id)
        .bind::<Text,_>(&attempt.ledger.claim_request_token)
        .bind::<Text,_>(admission.request.service_binding.destination_id.as_str())
        .bind::<Text,_>(attempt.keypackage_id)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(denied(
            "post-join allocation requires the unique unused winning grant",
        ));
    }
    // Both entry points reserve the same first-leaf slot. The immutable
    // post-join row separately fences reuse of the initial single-use grant.
    let occupied = sql_query("INSERT INTO mls_leaf_allocations
        (realm_id,join_commit_id,target_actor_id,endpoint,authorization_event_ref,predecessor,
         source_id,claim_request_token,claim_id,allocation_digest)
        SELECT a.realm_id,a.join_commit_id,a.target_actor_id,a.endpoint,a.authorization_event_ref,
               '{}'::jsonb,a.source_id,a.claim_request_token,p.outcome#>>'{claims,0,claim_id}',a.grant_digest
        FROM mls_post_join_allocations a JOIN peer_keypackage_claims p USING(source_id,claim_request_token)
        WHERE a.source_id=$1 AND a.claim_request_token=$2
        ON CONFLICT DO NOTHING")
        .bind::<Text,_>(&attempt.ledger.source_id)
        .bind::<Text,_>(&attempt.ledger.claim_request_token)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if occupied != 1 {
        return Err(denied("first-leaf allocation slot is already occupied"));
    }
    require_grant_window(admission)
}

pub(crate) async fn require_admission(
    conn: &mut AsyncPgConnection,
    attempt: &PeerKeyPackageClaimAttempt<'_>,
) -> PersistenceResult<()> {
    let Some(admission) = &attempt.admission else {
        return Err(denied("new claim needs its original signed command"));
    };
    let request = &admission.request;
    request.validate_shape().map_err(denied)?;
    if request.claim_request_token.as_str() != attempt.ledger.claim_request_token
        || request.service_binding.source_id.as_str() != attempt.ledger.source_id
        || request.mls_group_id.as_str() != attempt.mls_group_id
        || request
            .leaf_allocation
            .as_ref()
            .map_or_else(
                || {
                    admission
                        .post_join
                        .as_ref()
                        .and_then(|a| a.grant.as_ref())
                        .map_or(request.expires_at, |g| g.expires_at.min(request.expires_at))
                },
                |g| g.expires_at.min(request.expires_at),
            )
            .as_millisecond()
            != attempt.claim_expires_at_unix_ms
        || arkret_canonical::canonical_sha256(request).map_err(denied)?
            != attempt.ledger.request_digest
    {
        return Err(denied(
            "claim admission differs from the exact signed command",
        ));
    }
    require_grant_window(admission)?;
    require_held_join(conn, request).await?;
    if let Some(room) = &admission.mimi_room_uri {
        let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
            attempt
                .ledger
                .outcome
                .clone()
                .ok_or_else(|| denied("claim outcome missing"))?,
        )
        .map_err(denied)?;
        crate::boxed_future(|| lock_mimi_cut(conn, request, room, &outcome)).await?;
    }
    let mut endpoints = Vec::new();
    if let Some((source, _)) = &admission.requester {
        endpoints.push(source);
    }
    if let Some(target) = &attempt.applet_device_scope_guard {
        endpoints.push(target);
    }
    if endpoints.is_empty() {
        return crate::boxed_future(|| ordinary_endpoints::require_current(conn, attempt)).await;
    }
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        attempt
            .ledger
            .outcome
            .clone()
            .ok_or_else(|| denied("claim outcome missing"))?,
    )
    .map_err(denied)?;
    let counterparts = crate::boxed_future(|| {
        crate::mls_keypackage_claim_endpoints::prepare(
            conn,
            &outcome,
            Some(request),
            &endpoints[0].authority.governance_service_id,
            &[],
        )
    })
    .await?;
    lock_cuts(conn, &endpoints, &counterparts).await?;
    for endpoint in &counterparts {
        crate::boxed_future(|| endpoint.require_current(conn)).await?;
    }

    for endpoint in &endpoints {
        matches_scope(request, &endpoint.effective_scope)?;
    }
    let scope = &endpoints[0].effective_scope;
    crate::mls_keypackage_publication::require_existing_group(conn, scope).await?;
    let at = arkret_canonical::Timestamp::now();
    if at >= request.expires_at {
        return Err(denied("new claim command expired"));
    }
    if let Some((source, deadline)) = &admission.requester {
        let PeerKeyPackageRequesterAuthorization::RealmDevice {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            signed_at,
            signature,
        } = &request.requester_authorization
        else {
            return Err(denied("native requester must use its true Device branch"));
        };
        if request.requester_actor_id.as_ref() != Some(&source.authority.actor_id)
            || request.service_binding.source_id != source.authority.governance_service_id
            || requester_device_id != &source.authority.device_id
            || device_authorize_event_id != &source.authority.authorization_ref.event_id
            || verification_method.as_str()
                != format!(
                    "{}#{}",
                    source.authority.native_did, source.authority.device_id
                )
            || signature.kid.as_str() != verification_method.as_str()
            || !arkret_wire::ProtocolTimeToleranceScenario::ClaimRequest.accepts_window(
                *signed_at,
                request.expires_at,
                at,
            )
            || at >= *deadline
        {
            return Err(denied(
                "native requester differs from its original current Device intent",
            ));
        }
        let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
            &request.unsigned_request(),
            &request.service_binding,
            &request.requester_authorization,
        )
        .map_err(denied)?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &source.authority.public_key,
            verification_method.as_str(),
            &input,
            signature,
        )
        .map_err(denied)?;
        crate::boxed_future(|| {
            crate::applet_content_delivery::require_mls_scope_read(
                conn,
                source,
                (*deadline).min(request.expires_at),
                request.strand_id.as_ref(),
            )
        })
        .await?;
    }
    if let Some(target) = &attempt.applet_device_scope_guard {
        if request.target_actor_id.as_ref() != Some(&target.authority.actor_id)
            || request.service_binding.destination_id != target.authority.governance_service_id
            || (!request.target_device_ids.is_empty()
                && !request
                    .target_device_ids
                    .contains(&target.authority.device_id))
        {
            return Err(denied(
                "native target differs from signed Account and Device selectors",
            ));
        }
        crate::boxed_future(|| {
            crate::applet_content_delivery::require_mls_scope_read(
                conn,
                target,
                request.expires_at,
                request.strand_id.as_ref(),
            )
        })
        .await?;
    }
    let (requester, target) = claim_participants(request)?;
    // Managed Device scopes are actual existing Realm scopes. Direct
    // founding without their current installation never becomes a shortcut.
    if request.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership || !endpoints.is_empty()
    {
        member(conn, scope, &requester).await?;
        member(conn, scope, &target).await?;
    }
    let final_at = arkret_canonical::Timestamp::now();
    require_grant_window(admission)?;
    if final_at >= request.expires_at
        || admission
            .requester
            .as_ref()
            .is_some_and(|(_, deadline)| final_at >= *deadline)
        || counterparts
            .iter()
            .any(|endpoint| !endpoint.window().permits_at(final_at))
    {
        return Err(denied("claim authority expired before finalization"));
    }

    Ok(())
}

fn package_window_contains(
    not_before: i64,
    not_after: i64,
    cut: arkret_canonical::Timestamp,
) -> bool {
    let Some(start) = arkret_canonical::Timestamp::from_parts(not_before, 0) else {
        return false;
    };
    let Some(end) = arkret_canonical::Timestamp::from_parts(not_after, 0) else {
        return false;
    };
    arkret_wire::ProtocolTimeToleranceScenario::MlsKeyPackage.accepts_window(start, end, cut)
}

#[test]
fn rfc_package_window_does_not_borrow_claim_skew() {
    let stamp = |ms| arkret_canonical::Timestamp::from_millisecond(ms).unwrap();
    assert!(!package_window_contains(1, 2, stamp(999)));
    assert!(package_window_contains(1, 2, stamp(1000)));
    assert!(package_window_contains(1, 2, stamp(1999)));
    assert!(!package_window_contains(1, 2, stamp(2000)));
    assert!(!package_window_contains(i64::MIN, 2, stamp(1000)));
}

/// Existing native publication is eligible for new material only at its real
/// read/deliver cut. Upload's Execute/control exception is not claim permission.
pub(crate) async fn require_target(
    conn: &mut AsyncPgConnection,
    row: &MlsKeyPackageRow,
    guard: &AppletManagedDeviceScopeGuard,
    deadline: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if row.effective_scope.as_ref() != Some(&guard.effective_scope)
        || row.owner_actor_id != guard.authority.actor_id
        || row.actor_id != crate::mls::actor_index(&guard.authority.actor_id)?
        || row.device_id.as_deref() != Some(guard.authority.device_id.as_str())
        || row.device_authorize_event_id.as_deref()
            != Some(guard.authority.authorization_ref.event_id.as_str())
        || row.agent_key_authorize_event_id.is_some()
        || row.endpoint_verification_method.is_some()
    {
        return Err(denied(
            "claim package differs from its endorsed Realm Device",
        ));
    }
    lock_cuts(conn, &[guard], &[]).await?;
    crate::boxed_future(|| {
        crate::applet_content_delivery::require_mls_scope_read(conn, guard, deadline, None)
    })
    .await?;
    crate::mls_keypackage_publication::require_existing_group(conn, &guard.effective_scope).await?;
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(&row.key_package_bytes, 0)
        .map_err(denied)?;
    let actor = row.owner_actor_id.clone();
    let credential = arkret_models_crypto::mls_basic_credential_identity(&actor).map_err(denied)?;
    if !matches!(leaf.credential,arkret_mls::AuthorLeafCredential::Basic{identity} if identity==credential)
        || leaf.signature_key.as_slice() != guard.authority.public_key.as_slice()
        || arkret_canonical::sha256_digest(&row.key_package_bytes) != row.keypackage_digest
        || row.keypackage_ref != row.keypackage_digest
        || arkret_canonical::canonical_sha256(&row.capabilities).map_err(denied)?
            != row.capabilities_digest
    {
        return Err(denied(
            "native claim leaf differs from original key and credential",
        ));
    }
    arkret_mls::validate_keypackage_capability_binding(&row.key_package_bytes, &row.capabilities)
        .map_err(denied)?;
    let at = arkret_canonical::Timestamp::now();
    if at >= deadline
        || at >= guard.authority.expires_at
        || !package_window_contains(row.lifetime_not_before, row.lifetime_not_after, at)
    {
        return Err(denied("native claim window expired"));
    }
    Ok(())
}

fn outcome_matches_row(
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    row: &MlsKeyPackageRow,
) -> PersistenceResult<()> {
    outcome.validate_shape().map_err(denied)?;
    let [claim] = outcome.claims.as_slice() else {
        return Err(denied("one candidate must bind one exact outcome"));
    };
    // Agent publications retain their accountable controller as the private
    // storage owner; their MLS recipient remains the Agent's complete Account.
    let recipient = if row.agent_key_authorize_event_id.is_some() {
        let controller = row
            .owner_actor_id
            .as_account_id()
            .ok_or_else(|| denied("Agent publication has no full controller Account"))?;
        ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(row.actor_id.clone()).map_err(denied)?,
            controller.station_id.clone(),
        ))
    } else {
        row.owner_actor_id.clone()
    };
    if claim.keypackage_ref != row.keypackage_ref
        || claim
            .actor_id
            .signing_principal_id()
            .is_some_and(|id| id.as_str() != row.actor_id)
        || claim.actor_id != recipient
        || claim.endpoint.device_id().map(|id| id.as_str()) != row.device_id.as_deref()
        || claim
            .endpoint
            .device_id()
            .map(|_| claim.authorization_event_id.as_str())
            != row.device_authorize_event_id.as_deref()
        || claim
            .endpoint
            .agent_verification_method()
            .map(|_| claim.authorization_event_id.as_str())
            != row.agent_key_authorize_event_id.as_deref()
        || claim
            .endpoint
            .agent_verification_method()
            .map(|m| m.as_str())
            != row.endpoint_verification_method.as_deref()
        || claim.keypackage != arkret_canonical::base64url_encode(&row.key_package_bytes)
        || claim.capabilities != row.capabilities
        || claim.last_resort.unwrap_or(false) != row.last_resort
        || claim.expires_at.as_millisecond()
            != if row.last_resort {
                row.lifetime_not_after * 1000
            } else {
                outcome.claim_receipt.expires_at.as_millisecond()
            }
    {
        return Err(denied(
            "claim response differs from its actual durable publication",
        ));
    }
    if row.device_id.is_some() && claim.actor_id != row.owner_actor_id {
        return Err(denied("claim response has another full owner Account"));
    }
    Ok(())
}

/// Complete both original signatures only after the final candidate CAS and locks.
pub(crate) fn finalize_claim_ledger(
    attempt: &PeerKeyPackageClaimAttempt<'_>,
    row: &MlsKeyPackageRow,
    claimed_at_ms: i64,
) -> PersistenceResult<PeerKeyPackageClaimLedgerRecord> {
    let mut ledger = attempt.ledger.clone();
    let Some(admission) = &attempt.admission else {
        return Ok(ledger);
    };
    let mut outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        ledger
            .outcome
            .take()
            .ok_or_else(|| denied("claim draft missing"))?,
    )
    .map_err(denied)?;
    let [record] = outcome.claims.as_mut_slice() else {
        return Err(denied("one selected package required"));
    };
    let now = arkret_canonical::Timestamp::from_millisecond(claimed_at_ms)
        .ok()
        .ok_or_else(|| denied("invalid claim issuance time"))?;
    let deadline = record
        .expires_at
        .min(outcome.claim_receipt.expires_at)
        .min(admission.request.expires_at);
    if now >= deadline
        || !package_window_contains(row.lifetime_not_before, row.lifetime_not_after, now)
    {
        return Err(denied("claim expired before allocation"));
    }
    if let Some(allocation) = &admission.post_join {
        let target = allocation
            .grant
            .as_ref()
            .map(|r| &r.target)
            .or_else(|| {
                admission
                    .request
                    .leaf_allocation
                    .as_ref()
                    .map(|g| &g.target)
            })
            .ok_or_else(|| denied("missing private allocation"))?;
        let leaf = arkret_mls::author_leaf_from_key_package_bytes(&row.key_package_bytes, 0)
            .map_err(denied)?;
        if row.last_resort
            || leaf.signature_key.as_slice() != allocation.target_key
            || target.actor_id != record.actor_id
            || target.endpoint != record.claim_attestation.endpoint
            || record.authorization_event_id != target.authorization_event_ref
            || record
                .claim_attestation
                .leaf_signature_key_base64url
                .as_str()
                != arkret_canonical::base64url_encode(allocation.target_key)
        {
            return Err(denied(
                "selected package differs from the authorized first join endpoint",
            ));
        }
        require_grant_window(admission)?;
    }
    let proof = &mut record.claim_attestation;
    if arkret_canonical::sha256_digest(&row.key_package_bytes) != proof.keypackage_ref.as_str() {
        return Err(denied(
            "claim reference differs from the selected KeyPackage bytes",
        ));
    }
    proof.claimed_at = now;
    proof.expires_at = deadline;
    let signature = |bytes: &[u8]| {
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode((admission
            .sign_claim)(
            bytes
        )))
        .map_err(denied)
    };
    proof.signature.signature = signature(&proof.signing_bytes().map_err(denied)?)?;
    let receipt = &mut outcome.claim_receipt;
    receipt.claimed_at = now;
    receipt.claims_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&outcome.claims).map_err(denied)?,
    )
    .map_err(denied)?;
    receipt.signature.signature = signature(
        &arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(receipt)
            .map_err(denied)?,
    )?;
    outcome_matches_row(&outcome, row)?;
    ledger.outcome = Some(serde_json::to_value(outcome).map_err(denied)?);
    Ok(ledger)
}

pub(crate) fn require_outcome(
    attempt: &PeerKeyPackageClaimAttempt<'_>,
    row: &MlsKeyPackageRow,
) -> PersistenceResult<()> {
    let Some(admission) = &attempt.admission else {
        return Ok(());
    };
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        attempt
            .ledger
            .outcome
            .clone()
            .ok_or_else(|| denied("claim outcome missing"))?,
    )
    .map_err(denied)?;
    outcome_matches_row(&outcome, row)?;
    if outcome.claim_receipt.request_digest.as_str() != attempt.ledger.request_digest
        || outcome.claim_receipt.claim_request_token != admission.request.claim_request_token
        || outcome.claim_receipt.source_id != admission.request.service_binding.source_id
        || outcome.claim_receipt.destination_id != admission.request.service_binding.destination_id
        || outcome.validate_for_request(&admission.request).is_err()
    {
        return Err(denied("claim receipt differs from original exact command"));
    }
    Ok(())
}

/// Immutable original outcome is re-read under the delivery transaction. Its
/// lifecycle may advance; current native material permission is independent.
pub(crate) async fn require_stored_outcome(
    conn: &mut AsyncPgConnection,
    operation: arkret_wire::ServiceOperationId,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    endpoints: &[AppletManagedDeviceScopeGuard],
    remote_devices: &[coland_storage::MlsClaimRemoteDeviceEvidence],
) -> PersistenceResult<arkret_canonical::Timestamp> {
    use arkret_wire::ServiceOperationId;
    // Peer command/query recover the original signed result and its closed
    // ledger state after the original intent expires (section 9.2.3). Self
    // consumers deliver current material; neither mode changes the outcome.
    let material_read = match operation {
        ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1
        | ServiceOperationId::SelfKeysKeypackagesCommandClaimV1 => true,
        ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1
        | ServiceOperationId::PeerKeysKeypackagesCommandClaimV1 => false,
        _ => return Err(denied("claim delivery has no mounted consumer")),
    };
    outcome.validate_shape().map_err(denied)?;
    #[derive(QueryableByName)]
    struct DeliveryLedger {
        #[diesel(sql_type=Jsonb)]
        payload: Value,
        #[diesel(sql_type=Text)]
        state: String,
        #[diesel(sql_type=BigInt)]
        expires_at: i64,
        #[diesel(sql_type=Nullable<BigInt>)]
        claim_expires_at_unix_ms: Option<i64>,
    }
    let request = crate::realm_claim_history::verified_command(conn, outcome).await?;
    let source = (operation == ServiceOperationId::SelfKeysKeypackagesCommandClaimV1)
        .then(|| {
            endpoints.iter().find(|endpoint| {
                request.requester_actor_id.as_ref() == Some(&endpoint.authority.actor_id)
            })
        })
        .flatten();
    let ledger = if let Some(source) = source {
        use arkret_models_crypto::PeerKeyPackagesClaimQueryState;
        let locked = sql_query("SELECT request_body AS payload FROM realm_keypackage_claim_sources WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3 FOR SHARE NOWAIT")
            .bind::<Text,_>(outcome.claim_receipt.source_id.as_str())
            .bind::<Text,_>(outcome.claim_receipt.claim_request_token.as_str())
            .bind::<Text,_>(outcome.claim_receipt.request_digest.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let stored = crate::realm_claim_source::read(
            conn,
            outcome.claim_receipt.source_id.as_str(),
            outcome.claim_receipt.claim_request_token.as_str(),
        )
        .await?
        .ok_or_else(|| denied("Realm source ledger absent"))?;
        if arkret_canonical::canonical_json_bytes(&stored.request).map_err(denied)?
            != arkret_canonical::canonical_json_bytes(&locked.payload).map_err(denied)?
        {
            return Err(denied("Realm source ledger changed"));
        }
        let query = stored
            .result
            .ok_or_else(|| denied("Realm source has no original result"))?;
        let state = match query.state {
            PeerKeyPackagesClaimQueryState::Claimed => "claimed",
            PeerKeyPackagesClaimQueryState::Consumed => "consumed",
            _ => return Err(denied("Realm source material is terminally unavailable")),
        };
        let original = query
            .claim_outcome
            .ok_or_else(|| denied("Realm source claim absent"))?;
        member(conn, &source.effective_scope, &source.authority.actor_id).await?;
        for claim in &outcome.claims {
            member(conn, &source.effective_scope, &claim.actor_id).await?;
        }
        DeliveryLedger {
            payload: serde_json::to_value(&original).map_err(denied)?,
            state: state.into(),
            expires_at: (stored.request.expires_at + jiff::SignedDuration::from_mins(10))
                .as_second(),
            claim_expires_at_unix_ms: Some(original.claim_receipt.expires_at.as_millisecond()),
        }
    } else {
        sql_query("SELECT outcome AS payload,state,expires_at,claim_expires_at_unix_ms FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3 FOR SHARE NOWAIT")
        .bind::<Text,_>(outcome.claim_receipt.source_id.as_str())
        .bind::<Text,_>(outcome.claim_receipt.claim_request_token.as_str())
        .bind::<Text,_>(outcome.claim_receipt.request_digest.as_str())
        .get_result::<DeliveryLedger>(&mut *conn).await.map_err(PersistenceError::database)?
    };
    if arkret_canonical::canonical_json_bytes(&ledger.payload).map_err(denied)?
        != arkret_canonical::canonical_json_bytes(outcome).map_err(denied)?
    {
        return Err(denied("claim delivery differs from immutable ledger"));
    }
    let mut deadline = arkret_canonical::Timestamp::from_parts(ledger.expires_at, 0)
        .ok_or_else(|| denied("claim retention window is invalid"))?;
    if material_read {
        match ledger.state.as_str() {
            "claimed" | "last_resort_claimed" => {
                let claim_deadline = ledger
                    .claim_expires_at_unix_ms
                    .and_then(|millis| arkret_canonical::Timestamp::from_millisecond(millis).ok())
                    .ok_or_else(|| denied("claim material window is unavailable"))?;
                deadline = deadline.min(claim_deadline);
            }
            "consumed" => {}
            _ => {
                return Err(denied(
                    "claim is terminally unavailable for material delivery",
                ));
            }
        }
    }
    for claim in &outcome.claims {
        if source.is_some_and(|source| {
            claim
                .actor_id
                .fixed_route_service_id()
                .is_some_and(|station| station != &source.authority.governance_service_id)
        }) {
            crate::mls_keypackage_claim_endpoints::remote_device_window(claim, remote_devices)?;
            continue;
        }
        let row = crate::mls::key_package_for_delivery(conn, &claim.keypackage_ref)
            .await?
            .ok_or_else(|| denied("original claim package is unavailable"))?;
        if let Some(scope) = &row.effective_scope {
            if material_read {
                let lifecycle = row.lifecycle().map_err(denied)?;
                if matches!(
                    lifecycle.claim_state,
                    coland_storage::PersistedKeyPackageClaimState::Revoked
                        | coland_storage::PersistedKeyPackageClaimState::Retired
                ) || (matches!(
                    lifecycle.claim_state,
                    coland_storage::PersistedKeyPackageClaimState::Available
                ) && !row.last_resort)
                    || !package_window_contains(
                        row.lifetime_not_before,
                        row.lifetime_not_after,
                        arkret_canonical::Timestamp::now(),
                    )
                {
                    return Err(denied(
                        "original native package is not available for delivery",
                    ));
                }
                deadline = deadline.min(
                    arkret_canonical::Timestamp::from_parts(row.lifetime_not_after, 0)
                        .ok_or_else(|| denied("original package window is invalid"))?,
                );
            }
            let guard = endpoints
                .iter()
                .find(|endpoint| {
                    claim.actor_id == endpoint.authority.actor_id
                        && claim.endpoint.device_id() == Some(&endpoint.authority.device_id)
                })
                .ok_or_else(|| denied("claim omits its true native target proof"))?;
            if &guard.effective_scope != scope
                || claim.authorization_event_id != guard.authority.authorization_ref.event_id
            {
                return Err(denied(
                    "claim target authorization instance or scope changed",
                ));
            }
        }
    }
    for endpoint in endpoints {
        let actor = endpoint.authority.actor_id.clone();
        if request.requester_actor_id.as_ref() != Some(&endpoint.authority.actor_id)
            && !outcome.claims.iter().any(|claim| {
                claim.actor_id == actor
                    && claim.endpoint.device_id() == Some(&endpoint.authority.device_id)
            })
        {
            return Err(denied(
                "claim delivery endpoint is unrelated to original request",
            ));
        }
    }
    if arkret_canonical::Timestamp::now() >= deadline {
        return Err(denied("original claim material window ended"));
    }
    Ok(deadline)
}

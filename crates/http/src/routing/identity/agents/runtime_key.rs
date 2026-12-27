//! Bind issuer reads to the accepted authorization instance, including a retired key.
use arkret_canonical::Timestamp;
use arkret_deployment_contracts::agent_runtime_key::{
    AgentBirthAnchors, AgentRuntimeKeyRequest, AgentRuntimeKeySnapshot,
    RuntimeKeyEvaluation as Evaluation, RuntimeKeyStatus as Status,
};
use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;

use super::*;

pub(super) fn unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "Agent authorization revision unavailable"
    )
    .with_reason_code("revision_unavailable")
}

fn classify(revoked: bool, fenced: bool, replaced: bool, expired: bool) -> Status {
    if revoked {
        Status::Revoked
    } else if fenced {
        Status::GenerationFenced
    } else if replaced {
        Status::Superseded
    } else if expired {
        Status::Expired
    } else {
        Status::Current
    }
}

async fn evaluate(
    state: &AppState,
    view: &AgentRuntimeKeySnapshot,
    id: &EventId,
    now: Timestamp,
) -> Result<Evaluation, AppError> {
    evaluate_authorization(
        state,
        &view.agent_account_id,
        &view.controller_account_id,
        &view.principal_control_realm_id,
        id,
        now,
    )
    .await
}

/// Use the same original, generation, selector and delegation deadlines for
/// issuer reads and already authenticated self operations.
pub(in crate::routing) async fn evaluate_authorization(
    state: &AppState,
    agent: &arkret_wire::AccountId,
    controller: &arkret_wire::AccountId,
    realm: &arkret_wire::RealmId,
    id: &EventId,
    now: Timestamp,
) -> Result<Evaluation, AppError> {
    let unknown = || Evaluation {
        authorization_event_id: id.clone(),
        status: Status::Unknown,
        verification_method: None,
        public_key: None,
        accepted_at: None,
        effective_expires_at: None,
    };
    let Some(original) = state
        .authority_commits()
        .committed_event(id)
        .await
        .map_err(|_| unavailable())?
    else {
        return Ok(unknown());
    };
    let event = &original.event;
    if event.kind != arkret_wire::EventKind::AgentKeyAuthorize
        || event.realm_id().as_ref() != Some(realm)
        || event.actor_id.as_account_id() != Some(agent)
        || event
            .executed_by
            .as_ref()
            .and_then(arkret_wire::ActorId::as_account_id)
            != Some(controller)
    {
        return Ok(unknown());
    }
    let payload = AgentKeyAuthorizePayload::try_from(event).map_err(|_| unavailable())?;
    let accepted = original.commit.committed_at;
    let leaf = payload
        .endpoint_capability_certificate
        .as_ref()
        .ok_or_else(unavailable)?;
    if event.event_id != *id
        || original.commit.event_ref != *id
        || original.commit.stream_ref.realm_id() != Some(realm)
        || accepted > now
        || payload.agent_id != agent.principal_id
        || payload.accountable_principal_id != controller.principal_id
        || leaf.account_id != *controller
        || !matches!(&leaf.endpoint_subject, arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id, key_id, verification_method, signing_key, ..
        } if agent_id == &payload.agent_id && key_id == &payload.key_id
            && verification_method == &payload.public_key.verification_method
            && signing_key == &payload.public_key.key)
    {
        return Err(unavailable());
    }

    // The historical cut authenticates the original key even when it can no
    // longer be used for a new grant. Never substitute a newer certificate.
    let entry = state
        .endpoint_authority()
        .endpoint_auth_bundle(controller, id, accepted)
        .await
        .map_err(|_| unavailable())?;
    let path = &entry.bundle.capability_certificates;
    if path.last() != Some(leaf) {
        return Err(unavailable());
    }
    let expires = path
        .iter()
        .map(|cert| cert.expires_at)
        .chain(payload.expires_at)
        .min()
        .ok_or_else(unavailable)?;
    if expires <= accepted {
        return Err(unavailable());
    }
    let generation = crate::routing::identity::device_generation::current_device_generation(
        state,
        controller.principal_id.as_str(),
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(unavailable)?
    .current_ref;
    if generation < leaf.device_generation {
        return Err(unavailable());
    }

    let selector = arkret_wire::CurrentSelector::AgentKey {
        agent_id: payload.agent_id.clone(),
        agent_key_id: payload.key_id.clone(),
    };
    let arkret_wire::CurrentState::Value {
        value,
        revision,
        selector: actual,
    } = state
        .authority_commits()
        .current_agent_result(realm, &selector)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    if actual != selector {
        return Err(unavailable());
    }
    // Rotation writes an empty witness to the old key selector, covered by
    // the successor's Commit. Absence alone never proves supersession.
    let source = state
        .authority_commits()
        .committed_event_by_commit_id(&revision.commit_id)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    if source.commit.commit_id != revision.commit_id
        || source.commit.stream_position != revision.stream_position
        || source.commit.stream_ref != original.commit.stream_ref
        || source.commit.event_ref != source.event.event_id
        || source.event.realm_id() != event.realm_id()
        || source.event.actor_id != event.actor_id
        || source.event.executed_by != event.executed_by
        || source.commit.stream_position < original.commit.stream_position
        || source.commit.committed_at > now
    {
        return Err(unavailable());
    }
    let same = source.event.event_id == *id;
    if same != (source.commit.commit_id == original.commit.commit_id)
        || (!same && source.commit.stream_position <= original.commit.stream_position)
    {
        return Err(unavailable());
    }
    let witnesses = arkret_models_identity::agent_key_witnesses(&value).ok_or_else(unavailable)?;
    if let [witness] = witnesses {
        if witness["tag_id"]
            .as_str()
            .and_then(|tag| tag.strip_suffix(":1"))
            != Some(source.event.event_id.as_str())
            || witness["value"]
                != serde_json::to_value(&source.event.payload).map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
    }
    let revoked = source.event.kind == arkret_wire::EventKind::AgentKeyRevoke;
    if revoked {
        let revoke: arkret_models_collaboration::events_payloads::agent::AgentKeyRevokePayload =
            serde_json::from_value(
                serde_json::to_value(&source.event.payload).map_err(|_| unavailable())?,
            )
            .map_err(|_| unavailable())?;
        if witnesses.is_empty()
            || revoke.revoked_by != controller.principal_id
            || revoke.agent_id != payload.agent_id
            || revoke.key_id != payload.key_id
        {
            return Err(unavailable());
        }
    } else {
        let successor =
            AgentKeyAuthorizePayload::try_from(&source.event).map_err(|_| unavailable())?;
        if successor.agent_id != payload.agent_id
            || successor.accountable_principal_id != controller.principal_id
            || witnesses.is_empty() != (successor.key_id != payload.key_id)
        {
            return Err(unavailable());
        }
    }
    let status = classify(
        revoked,
        generation > leaf.device_generation,
        !same,
        now >= expires,
    );
    if status == Status::Current {
        let active = state
            .endpoint_authority()
            .endpoint_auth_bundle(controller, id, now)
            .await
            .map_err(|_| unavailable())?;
        if active.bundle.capability_certificates != *path {
            return Err(unavailable());
        }
    }
    Ok(Evaluation {
        authorization_event_id: id.clone(),
        status,
        verification_method: Some(payload.public_key.verification_method.clone()),
        public_key: Some(payload.public_key),
        accepted_at: Some(accepted),
        effective_expires_at: Some(expires),
    })
}

pub(super) async fn project(
    state: &AppState,
    mut view: AgentRuntimeKeySnapshot,
    requested: Option<&EventId>,
) -> Result<AgentRuntimeKeySnapshot, AppError> {
    let now = Timestamp::now();
    if let Some(id) = requested {
        view.evaluated_authorization = Some(evaluate(state, &view, id, now).await?);
    }
    if let Some(source) = view.current_key_authorization.as_deref() {
        let arkret_wire::CommittedEventView::Full(full) = source else {
            return Err(unavailable());
        };
        let id = &full.event.event_id;
        let row = match &view.evaluated_authorization {
            Some(row) if &row.authorization_event_id == id => row.clone(),
            _ => evaluate(state, &view, id, now).await?,
        };
        if row.status == Status::Current {
            view.current_effective_expires_at = row.effective_expires_at;
        } else if row.status == Status::Unknown {
            return Err(unavailable());
        } else {
            view.current_key_authorization = None;
            view.current_signer_evidence = None;
        }
    }
    let head = state
        .actor_control()
        .agent_control_commit_id(&view.principal_control_realm_id)
        .await
        .map_err(|_| unavailable())?;
    if head.is_some_and(|head| head != view.control_commit_id) {
        return Err(unavailable());
    }
    view.validate_for_request(requested)
        .map_err(|_| unavailable())?;
    Ok(view)
}

/// Check both durable Account anchors even on the deployment-private channel.
async fn verify_issuer_binding(
    state: &AppState,
    source: DidCoreId,
    principal: &AgentPrincipalRecord,
    view: &AgentRuntimeKeySnapshot,
) -> Result<(), AppError> {
    let hidden = || AppError::not_found("agent not found");
    let local = state.service_core_id();
    if view.agent_account_id.station_id != local
        || view.controller_account_id.station_id != local
        || view.controller_account_id == view.agent_account_id
    {
        return Err(hidden());
    }
    let provision = state
        .authority_commits()
        .committed_event(&view.verified_birth.provision_event_ref)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(hidden)?;
    if provision.commit.event_ref != view.verified_birth.provision_event_ref
        || provision.commit.governance_generation != 0
        || provision.event.actor_id.as_account_id() != Some(&view.controller_account_id)
    {
        return Err(hidden());
    }
    let provision_binding = principal
        .provision_event_refs
        .as_ref()
        .and_then(|refs| refs.get("issuer_binding"));
    if let Some(binding) = provision_binding
        && binding
            != &json!({
                "account_authority_id": source,
                "agent_account_id": view.agent_account_id,
                "controller_account_id": view.controller_account_id,
                "genesis_event_id": view.verified_birth.genesis_event_ref,
                "provision_event_id": view.verified_birth.provision_event_ref,
            })
    {
        return Err(hidden());
    }
    let controller_realm = provision.commit.require_realm_id().map_err(|_| hidden())?;
    for (account, realm) in [
        (&view.agent_account_id, &view.principal_control_realm_id),
        (&view.controller_account_id, controller_realm),
    ] {
        let resolution = state
            .principal_directory()
            .principal_resolution_by_account_id(account)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(hidden)?;
        coland_storage::validate_principal_resolution_record(&resolution)
            .map_err(|_| unavailable())?;
        let genesis = &resolution.genesis_event.event_id;
        if &resolution.account_id != account
            || &resolution.pcr_realm_id != realm
            || (account == &view.agent_account_id
                && genesis != &view.verified_birth.genesis_event_ref)
        {
            return Err(hidden());
        }
        let authority = state
            .authority_commits()
            .current_authority(realm)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if authority.generation != 0
            || authority.service_id != local
            || &authority.realm_id != realm
        {
            return Err(hidden());
        }
        let slot = state
            .event_queries()
            .identity_anchor_account_slot(account)
            .await
            .map_err(|_| unavailable())?;
        if let Some(anchor) = slot.as_ref()
            && (&anchor.account_id != account
                || anchor.account_authority_id != source.as_str()
                || anchor.realm_id != realm.as_str()
                || anchor.create_event_id != genesis.as_str())
        {
            return Err(hidden());
        }
        let record = state
            .account_lifecycle()
            .current_account_status_record(source.as_str(), account)
            .await
            .map_err(|_| unavailable())?;
        if let Some(record) = record {
            record.validate_shape().map_err(|_| unavailable())?;
            if &record.account_id != account || record.account_authority_id != source {
                return Err(hidden());
            }
        } else if slot.is_none()
            && !(account == &view.agent_account_id && provision_binding.is_some())
        {
            return Err(unavailable());
        }
    }
    Ok(())
}

#[handler]
pub(in crate::routing) async fn read_runtime_key(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentRuntimeKeySnapshot> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    crate::routing::events::peer::authenticate_account_authority_private_request(state, req)?;
    let request = req
        .parse_json::<AgentRuntimeKeyRequest>()
        .await
        .map_err(|_| AppError::json_invalid("invalid private runtime key request"))?;
    let hidden = || AppError::not_found("agent not found");
    if request.account_authority_id
        != crate::routing::events::peer::trusted_account_authority_id(state).await?
        || request.agent_account_id.station_id != state.service_core_id()
    {
        return Err(hidden());
    }
    let agent_account_id = request.agent_account_id;
    let record = state
        .agent_principals()
        .agent(agent_account_id.principal_id.as_str())
        .await
        .map_err(|_| unavailable())?
        .filter(agent_record_is_materialized)
        .ok_or_else(hidden)?;
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &record,
        Timestamp::now(),
    )
    .await?;
    let (view, lifecycle) = agent_controller_view_from_record(state, &record).await?;
    let provision_event_ref_str = record
        .provision_event_refs
        .as_ref()
        .and_then(|refs| refs.get("provision_event_id"))
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::internal("Agent provision_event_id is unavailable"))?;
    let provision_event_ref = EventId::new(provision_event_ref_str)
        .map_err(|error| AppError::internal(format!("invalid provision_event_id: {error}")))?;
    let resolution = state
        .principal_directory()
        .principal_resolution_by_account_id(&agent_account_id)
        .await
        .map_err(|error| AppError::internal(format!("Agent PCR lookup failed: {error}")))?
        .ok_or_else(|| AppError::internal("Agent PCR genesis resolution is unavailable"))?;
    let requested_scope_digest =
        crate::routing::identity::agent_pcr::requested_scope_digest_for_record(&record)?;
    let evidence = AgentRuntimeKeySnapshot {
        agent_account_id,
        controller_account_id: view.key_state.controller_account_id,
        principal_control_realm_id: view.key_state.principal_control_realm_id,
        control_commit_id: view.key_state.control_commit_id,
        lifecycle,
        current_key_authorization: view.key_state.current_key_authorization,
        current_signer_evidence: view.key_state.current_signer_evidence,
        current_effective_expires_at: None,
        evaluated_authorization: None,
        verified_birth: AgentBirthAnchors {
            provision_event_ref,
            genesis_event_ref: resolution.genesis_event.event_id,
            requested_scope_digest,
        },
    };

    verify_issuer_binding(state, request.account_authority_id, &record, &evidence).await?;
    json_ok(project(state, evidence, request.authorization_event_id.as_ref()).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_fencing_and_replacement_take_precedence_over_expiry() {
        assert_eq!(classify(true, true, true, true), Status::Revoked);
        assert_eq!(classify(false, true, true, true), Status::GenerationFenced);
        assert_eq!(classify(false, false, true, true), Status::Superseded);
        assert_eq!(classify(false, false, false, true), Status::Expired);
        assert_eq!(classify(false, false, false, false), Status::Current);
    }
}

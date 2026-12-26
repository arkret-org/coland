//! Bind issuer reads to the accepted authorization instance, including a retired key.
use arkret_canonical::Timestamp;
use arkret_models_collaboration::agent_operations::{
    AgentIssuerAuthorizationStatus as Status, AgentIssuerEvaluatedAuthorization as Evaluation,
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

pub(super) fn selector(query: Option<&str>, issuer: bool) -> Result<Option<EventId>, AppError> {
    let mut selected = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if name != "authorization_event_id" || !issuer || selected.is_some() {
            return Err(AppError::param_invalid(
                "invalid issuer authorization selector",
            ));
        }
        selected = Some(
            EventId::new(value.into_owned())
                .map_err(|_| AppError::param_invalid("invalid authorization_event_id"))?,
        );
    }
    Ok(selected)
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
    view: &AgentIssuerView,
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
        || event.realm_id().as_ref() != Some(&view.principal_control_realm_id)
        || event.actor_id.as_account_id() != Some(&view.agent_account_id)
        || event
            .executed_by
            .as_ref()
            .and_then(arkret_wire::ActorId::as_account_id)
            != Some(&view.controller_account_id)
    {
        return Ok(unknown());
    }
    let payload = AgentKeyAuthorizePayload::try_from(event).map_err(|_| unavailable())?;
    let accepted = original.commit.committed_at;
    let controller = &view.controller_account_id;
    let leaf = payload
        .endpoint_capability_certificate
        .as_ref()
        .ok_or_else(unavailable)?;
    if event.event_id != *id
        || original.commit.event_ref != *id
        || original.commit.stream_ref.realm_id() != Some(&view.principal_control_realm_id)
        || accepted > now
        || payload.agent_id != view.agent_account_id.principal_id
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

    let snapshot = state
        .authority_commits()
        .realm_state_snapshot_material(&view.principal_control_realm_id)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    let mut revoked = false;
    let mut live = false;
    let mut replaced = false;
    for current in &snapshot.current_state_entries {
        let arkret_wire::CurrentState::Value {
            selector, value, ..
        } = current;
        let arkret_wire::CurrentSelector::AgentKey {
            agent_id,
            agent_key_id,
        } = selector
        else {
            continue;
        };
        if *agent_id != payload.agent_id || agent_key_id.as_str() != payload.key_id.as_str() {
            continue;
        }
        for witness in arkret_models_identity::agent_key_witnesses(value).ok_or_else(unavailable)? {
            if witness["value"].get("revoked_by").is_some() {
                revoked = true;
            } else {
                let tag = witness["tag_id"]
                    .as_str()
                    .and_then(|tag| tag.strip_suffix(":1"))
                    .ok_or_else(unavailable)?;
                if tag == id.as_str() {
                    live = true;
                } else {
                    replaced = true;
                }
            }
        }
    }
    if !revoked && !live && !replaced {
        return Err(unavailable());
    }
    let status = classify(
        revoked,
        generation > leaf.device_generation,
        !live && replaced,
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
    mut view: AgentIssuerView,
    requested: Option<&EventId>,
) -> Result<AgentIssuerView, AppError> {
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

/// The transport gate proves possession of the registered AA signing key.
/// Neither that fact nor a shared Station ID is an Account binding.
pub(super) async fn verify_issuer_binding(
    state: &AppState,
    req: &mut Request,
    principal: &AgentPrincipalRecord,
    view: &AgentIssuerView,
) -> Result<(), AppError> {
    let hidden = || AppError::not_found("agent not found");
    let source = req
        .extensions()
        .get::<VerifiedAgentServiceOperation>()
        .filter(|verified| verified.0 == GET_AGENT_SERVICE_OPERATION)
        .map(|verified| verified.1.clone())
        .ok_or_else(hidden)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_selector_requires_service_and_a_single_canonical_event() {
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [5; 32]);
        let query = format!("authorization_event_id={event}");
        assert_eq!(selector(Some(&query), true).unwrap(), Some(event));
        assert!(selector(Some(&query), false).is_err());
        assert!(selector(Some(&format!("{query}&{query}")), true).is_err());
        assert!(selector(Some("authorization_event_id="), true).is_err());
        assert!(selector(None, true).unwrap().is_none());
    }

    #[test]
    fn revocation_fencing_and_replacement_take_precedence_over_expiry() {
        assert_eq!(classify(true, true, true, true), Status::Revoked);
        assert_eq!(classify(false, true, true, true), Status::GenerationFenced);
        assert_eq!(classify(false, false, true, true), Status::Superseded);
        assert_eq!(classify(false, false, false, true), Status::Expired);
        assert_eq!(classify(false, false, false, false), Status::Current);
    }
}

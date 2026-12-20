//! Authenticated signer-key self query over committed authority state.

use arkret_canonical::base64url::base64url_decode;
use arkret_models_collaboration::agent_operations::AgentLifecycleState;
use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
use arkret_models_identity::{
    CurrentDeviceSigningKey, CurrentSignerKeyQuerySender, ResolvedSignerKey,
    SignerKeyQueryResponseBody, SignerKeyQuerySelector, SignerKeyResolution,
    SignerKeysQueryRequestBody,
};
use arkret_wire::{
    CommittedEventRef, CurrentSelector, CurrentState, EventId, RealmId, StationSigningKey,
};
use coland_http::error::AppError;
use coland_http::result::{GuardedJsonResult, guarded_json_ok};
use salvo::extract::JsonBody;
use salvo::prelude::*;

use super::AuthArgs;
use crate::state::AppState;

fn signer_query_diagnostic(stage: &'static str, branch: &'static str) {
    #[cfg(feature = "conformance-harness")]
    tracing::warn!(target: "conformance_harness", stage, diag_branch = branch,
        "historical signer query fixed diagnostic");
    #[cfg(not(feature = "conformance-harness"))]
    let _ = (stage, branch);
}

fn observed_signer_lookup<T, E>(result: Result<T, E>, stage: &'static str) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(_) => {
            signer_query_diagnostic(stage, "lookup_failed");
            None
        }
    }
}

pub(crate) fn self_router() -> Router {
    Router::with_path("signer-keys/resolve").post(self_query)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.signer_keys.read.resolve", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn self_query(
    aa: AuthArgs,
    body: JsonBody<SignerKeysQueryRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<SignerKeyQueryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let mut body = body.into_inner();
    if let Ok(device) =
        depot.get_typed::<super::applet_managed_device::VerifiedAppletManagedDevice>()
    {
        body.recipient_actor_id = Some(device.authority.actor_id.clone());
        return native_self_query(state, device, &body).await;
    }
    let session = aa.authenticated_session(state, req).await?;
    let actor = super::session_actor::validated_session_actor(state, &session).await?;
    body.recipient_account_id = actor.as_account_id().cloned();
    body.validate().map_err(self_request_error)?;
    if body
        .recipient_account_id
        .as_ref()
        .is_none_or(|account| account.station_id != state.service_core_id())
    {
        return Err(AppError::not_found("signer key unavailable"));
    }
    crate::routing::events::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
    )?;
    if state
        .authority_commits()
        .sidecar_private_realm_id(&body.stream_ref.scope_ref())
        .await
        .map_err(|error| AppError::internal(format!("sidecar resolution failed: {error}")))?
        .is_some()
    {
        let hidden = || AppError::not_found("signer key unavailable");
        let account = body.recipient_account_id.as_ref().ok_or_else(hidden)?;
        let (reader, home) =
            crate::routing::events::pcr_history::private_reader(state, &session, account)
                .await?
                .ok_or_else(hidden)?;
        let selectors: Vec<_> = body
            .queries
            .iter()
            .filter(|q| q.committed_event_ref().is_some())
            .cloned()
            .collect();
        let events: Vec<_> = selectors
            .iter()
            .filter_map(|q| q.committed_event_ref())
            .filter(|r| r.stream_position == 0)
            .map(|r| r.event_id.clone())
            .collect();
        let (originals, guard) = state
            .authority_commits()
            .private_sidecar_originals(
                &reader,
                &home,
                &events,
                &selectors,
                &state.service_core_id(),
            )
            .await
            .map_err(|_| hidden())?
            .ok_or_else(hidden)?;
        let mut outcome = SignerKeyQueryResponseBody {
            endpoint_auth_bundles: Vec::new(),
            request_id: body.request_id.clone(),
            stream_ref: body.stream_ref.clone(),
            recipient_account_id: body.recipient_account_id.clone(),
            recipient_actor_id: body.recipient_actor_id.clone(),
            resolutions: body
                .queries
                .iter()
                .map(|q| {
                    originals
                        .iter()
                        .find(|(_, key)| key.selector() == q)
                        .map(|(_, key)| key.clone())
                        .unwrap_or_else(|| SignerKeyResolution::Unavailable {
                            selector: q.clone(),
                        })
                })
                .collect(),
        };
        deliver_bundles(state, &body, &mut outcome).await?;
        outcome
            .validate_for_request(&body)
            .map_err(self_result_error)?;
        return guarded_json_ok(outcome, Some(guard));
    }
    guarded_json_ok(
        resolve_self_signer_keys(state, &session, &body).await?,
        None,
    )
}

/// Historical dependencies disclose only a fact for an exact Full Event the
/// real recipient may currently receive. No PCR/control fallback is available.
async fn native_self_query(
    state: &AppState,
    device: &super::applet_managed_device::VerifiedAppletManagedDevice,
    body: &SignerKeysQueryRequestBody,
) -> GuardedJsonResult<SignerKeyQueryResponseBody> {
    body.validate().map_err(self_request_error)?;
    if device.operation != arkret_wire::ServiceOperationId::SelfSignerKeysReadResolveV1
        || body.recipient_actor_id.as_ref() != Some(&device.authority.actor_id)
        || device.authority.governance_service_id != state.service_core_id()
        || body.stream_ref.scope_ref() != device.metadata.effective_scope
    {
        return Err(AppError::not_found("signer key unavailable"));
    }
    let actor = device.authority.actor_id.clone();
    let mut results = Vec::with_capacity(body.queries.len());
    let mut views = Vec::new();
    for selector in &body.queries {
        let mut resolved = None;
        if let Some(reference) = selector.committed_event_ref()
            && let Ok(coland_storage::MemberCommittedEventRead::Read(view)) = state
                .authority_commits()
                .committed_event_for_member(&reference.event_id, &actor, &state.service_core_id())
                .await
        {
            let Some(view) = (*view)
                .into_effective_scope(&device.metadata.effective_scope)
                .map_err(|_| AppError::not_found("signer key unavailable"))?
            else {
                return Err(AppError::not_found("signer key unavailable"));
            };
            let commit = view.commit();
            if let arkret_wire::CommittedEventView::Full(_) = &view
                && commit.stream_ref == body.stream_ref
                && commit.event_ref == reference.event_id
                && commit.commit_id == reference.commit_id
                && commit.stream_position == reference.stream_position
            {
                // Signed metadata cannot substitute for the original
                // resource's authoritative scope, including mixed batches.
                if view
                    .disclosure_scope()
                    .map_err(|_| AppError::not_found("signer key unavailable"))?
                    != device.metadata.effective_scope
                {
                    return Err(AppError::not_found("signer key unavailable"));
                }
                resolved = state
                    .authority_commits()
                    .historical_producer_signer_key(
                        body.stream_ref
                            .require_realm_id()
                            .map_err(self_request_error)?,
                        selector,
                    )
                    .await
                    .ok()
                    .flatten();
                if resolved.is_some()
                    && !views
                        .iter()
                        .any(|v: &arkret_wire::CommittedEventView| v.commit() == commit)
                {
                    views.push(view);
                }
            }
        }
        // A current selector alone has no authoritative target scope. It cannot
        // mint a disclosure path from the caller's metadata or PCR identity.
        results.push(
            resolved.unwrap_or_else(|| SignerKeyResolution::Unavailable {
                selector: selector.clone(),
            }),
        );
    }
    let guard = if views.is_empty() {
        None
    } else {
        Some(
            super::applet_managed_device::content_delivery_guard(state, device, &views)
                .await
                .map_err(|_| AppError::not_found("signer key unavailable"))?,
        )
    };
    let mut outcome = SignerKeyQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        request_id: body.request_id.clone(),
        stream_ref: body.stream_ref.clone(),
        recipient_account_id: body.recipient_account_id.clone(),
        recipient_actor_id: body.recipient_actor_id.clone(),
        resolutions: results,
    };
    deliver_bundles(state, body, &mut outcome).await?;
    outcome
        .validate_for_request(body)
        .map_err(self_result_error)?;
    guarded_json_ok(outcome, guard)
}

pub(crate) fn self_request_error(error: arkret_wire::WireError) -> AppError {
    AppError::from_rejection(
        match error.error_code() {
            Some(arkret_wire::ErrorCode::PayloadTooLarge) => {
                arkret_wire::ErrorCode::PayloadTooLarge
            }
            _ => arkret_wire::ErrorCode::SchemaViolation,
        },
        error.to_string(),
    )
}

pub(crate) fn self_result_error(error: arkret_wire::WireError) -> AppError {
    AppError::from_rejection(
        match error.error_code() {
            Some(arkret_wire::ErrorCode::LimitExceeded) => arkret_wire::ErrorCode::LimitExceeded,
            _ => arkret_wire::ErrorCode::SchemaViolation,
        },
        error.to_string(),
    )
}

pub(crate) async fn resolve_self_signer_keys(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    body: &SignerKeysQueryRequestBody,
) -> Result<SignerKeyQueryResponseBody, AppError> {
    body.validate().map_err(self_request_error)?;
    let recipient = body
        .recipient_account_id
        .as_ref()
        .ok_or_else(|| AppError::not_found("signer key unavailable"))?;
    let realm = body
        .stream_ref
        .require_realm_id()
        .map_err(self_request_error)?;
    let requester = arkret_wire::ActorId::account(recipient.clone());
    // Read the accepted typed state, including verified replica anchors below
    // the reader's since_join floor; legacy projection caches are not authority.
    let requester_is_member = observed_signer_lookup(
        state
            .authority_commits()
            .accepted_current_member_joined(realm, &requester)
            .await,
        "member_classification",
    )
    .unwrap_or(false);
    let ordinary = observed_signer_lookup(
        state
            .authority_commits()
            .accepted_ordinary_realm(realm)
            .await,
        "realm_classification",
    )
    .unwrap_or(false);
    let self_recipient = super::session_actor::validated_session_actor(state, session)
        .await
        .ok()
        .is_some_and(|actor| actor.as_account_id() == Some(recipient))
        && recipient.station_id == state.service_core_id();
    if !ordinary
        && body.queries.iter().any(|selector| {
            matches!(
                selector,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::Agent { .. }
                }
            ) && selector.actor() == &requester
        })
    {
        return Err(AppError::capability_denied(
            "runtime self-check requires the holder-bound Agent view",
        ));
    }
    let mut results = Vec::with_capacity(body.queries.len());
    for selector in &body.queries {
        let category = match selector {
            SignerKeyQuerySelector::HistoricalEvent {
                sender:
                    arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                        actor, ..
                    },
            } if actor.fixed_route_service_id() == Some(&state.service_core_id()) => "local_human",
            SignerKeyQuerySelector::HistoricalEvent {
                sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice { .. },
            } => "foreign_human",
            SignerKeyQuerySelector::HistoricalEvent {
                sender: arkret_models_identity::HistoricalSignerKeyQuerySender::Agent { .. },
            } => "agent",
            SignerKeyQuerySelector::HistoricalEvent {
                sender: arkret_models_identity::HistoricalSignerKeyQuerySender::Service { .. },
            } => "service",
            SignerKeyQuerySelector::CurrentRealmDevice { .. } => "current_realm_device",
            SignerKeyQuerySelector::HistoricalRealmDevice { .. } => "historical_realm_device",
            SignerKeyQuerySelector::CurrentAdmission { .. } => "current_selector",
        };
        signer_query_diagnostic("selector_classification", category);
        let visible = ordinary
            && if let Some(reference) = selector.committed_event_ref() {
                exact_visible_committed_event(
                    state,
                    session,
                    realm,
                    &reference.with_stream(body.stream_ref.clone()),
                )
                .await
            } else {
                requester_is_member
                    && state
                        .authority_commits()
                        .accepted_current_member_joined(realm, selector.actor())
                        .await
                        .ok()
                        .unwrap_or(false)
            };
        let selector_is_sidecar = if selector.committed_event_ref().is_some() {
            state
                .authority_commits()
                .sidecar_private_realm_id(&body.stream_ref.scope_ref())
                .await
                .ok()
                .flatten()
                .is_some()
        } else {
            false
        };
        let resolved = if visible {
            match selector {
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::AccountDevice { .. },
                } => current_device_key(state, body, selector).await,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::Agent { .. },
                } => current_agent_key(state, realm, selector).await,
                SignerKeyQuerySelector::CurrentRealmDevice { .. } => {
                    current_realm_device_key(state, selector).await
                }
                SignerKeyQuerySelector::HistoricalRealmDevice { .. } => state
                    .authority_commits()
                    .historical_producer_signer_key(realm, selector)
                    .await
                    .ok()
                    .flatten(),
                SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        arkret_models_identity::HistoricalSignerKeyQuerySender::Agent { .. }
                        | arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice { .. }
                        | arkret_models_identity::HistoricalSignerKeyQuerySender::Service { .. },
                } => {
                    let found = observed_signer_lookup(
                        state
                            .authority_commits()
                            .historical_producer_signer_key(realm, selector)
                            .await,
                        "ordinary_historical",
                    );
                    if matches!(found, Some(None)) {
                        signer_query_diagnostic("ordinary_historical", "immutable_fact_not_found");
                    }
                    found.flatten()
                }
            }
        } else if !ordinary
            && self_recipient
            && selector.actor().as_account_id() == Some(recipient)
            && !selector_is_sidecar
        {
            let found = observed_signer_lookup(
                state
                    .authority_commits()
                    .historical_self_pcr_producer_signer_key(realm, selector, recipient)
                    .await,
                "restricted_self_pcr_historical",
            );
            if matches!(found, Some(None)) {
                signer_query_diagnostic(
                    "restricted_self_pcr_historical",
                    "immutable_fact_not_found",
                );
            }
            found.flatten()
        } else {
            signer_query_diagnostic(
                "selection",
                if ordinary {
                    "ordinary_visibility_not_held"
                } else {
                    "domain_or_self_recipient_not_held"
                },
            );
            None
        };
        if resolved.is_none() {
            signer_query_diagnostic("result", "unavailable");
        }
        results.push(
            resolved.unwrap_or_else(|| SignerKeyResolution::Unavailable {
                selector: selector.clone(),
            }),
        );
    }
    let mut outcome = SignerKeyQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        request_id: body.request_id.clone(),
        stream_ref: body.stream_ref.clone(),
        recipient_account_id: body.recipient_account_id.clone(),
        recipient_actor_id: body.recipient_actor_id.clone(),
        resolutions: results,
    };
    deliver_bundles(state, body, &mut outcome).await?;
    outcome
        .validate_for_request(body)
        .map_err(self_result_error)?;
    Ok(outcome)
}

/// Authorization and selector visibility are resolved before any dictionary
/// access. A cache hint exempts delivery only, never validation or visibility.
async fn deliver_bundles(
    state: &AppState,
    request: &SignerKeysQueryRequestBody,
    output: &mut SignerKeyQueryResponseBody,
) -> Result<(), AppError> {
    output.endpoint_auth_bundles = validated_dictionary(
        &mut output.resolutions,
        &request.known_endpoint_bundle_ids,
        |id| async move {
            state
                .endpoint_authority()
                .endpoint_auth_bundle_by_id(&id)
                .await
                .ok()
        },
    )
    .await;
    Ok(())
}

/// Keep this cache local to the frozen, authenticated request. A hint only
/// affects transmission. It carries no authority to install or disclose a row.
async fn validated_dictionary<
    F: std::future::Future<Output = Option<arkret_wire::EndpointAuthBundleEntry>> + Send,
>(
    rows: &mut [SignerKeyResolution],
    known: &[arkret_wire::EndpointAuthBundleId],
    mut load: impl FnMut(arkret_wire::EndpointAuthBundleId) -> F + Send,
) -> Vec<arkret_wire::EndpointAuthBundleEntry> {
    use std::collections::btree_map::Entry;
    use std::collections::{BTreeMap, BTreeSet};

    let mut cache = BTreeMap::new();
    let mut deliver = BTreeSet::new();
    for row in rows {
        let Some(id) = row.endpoint_bundle_id().cloned() else {
            continue;
        };
        let bundle = match cache.entry(id.clone()) {
            Entry::Occupied(hit) => Some(hit.into_mut()),
            Entry::Vacant(slot) => load(id.clone())
                .await
                .filter(|entry| {
                    entry.endpoint_bundle_id == id && entry.validate_content_address().is_ok()
                })
                .map(|entry| slot.insert(entry)),
        };
        if bundle.is_some_and(|entry| matches_signer_endpoint(row, entry)) {
            if !known.contains(&id) {
                deliver.insert(id);
            }
        } else {
            *row = SignerKeyResolution::Unavailable {
                selector: row.selector().clone(),
            };
        }
    }
    cache
        .into_iter()
        .filter_map(|(id, entry)| deliver.contains(&id).then_some(entry))
        .collect()
}

fn matches_signer_endpoint(
    row: &SignerKeyResolution,
    entry: &arkret_wire::EndpointAuthBundleEntry,
) -> bool {
    let selector = row.selector();
    let Some(actor) = selector.actor().as_account_id() else {
        return false;
    };
    let raw = match row {
        SignerKeyResolution::CurrentDeviceResolved { key, .. } => &key.public_key_base64url,
        SignerKeyResolution::CurrentResolved { key, .. }
        | SignerKeyResolution::HistoricalResolved { key, .. }
        | SignerKeyResolution::CompensationDeviceResolved { key, .. } => &key.public_key_base64url,
        _ => return false,
    };
    if let Some(device) = selector.device_id() {
        let Some((did, fragment)) = selector.verification_method().as_str().split_once('#') else {
            return false;
        };
        if fragment != device.as_str()
            || arkret_wire::Did::new(did)
                .ok()
                .and_then(|did| arkret_wire::project_did_to_core_id(&did).ok())
                .as_ref()
                != Some(&actor.principal_id)
        {
            return false;
        }
    }
    let bundle = &entry.bundle;
    match bundle
        .capability_certificates
        .last()
        .map(|leaf| &leaf.endpoint_subject)
    {
        Some(arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id,
            verification_method,
            signing_key,
            ..
        }) => {
            selector.device_id().is_none()
                && agent_id == &actor.principal_id
                && actor.station_id == bundle.account_id.station_id
                && verification_method == selector.verification_method()
                && signing_key == raw
        }
        Some(arkret_wire::EndpointSubject::HumanDevice {
            device_id,
            signing_key,
            ..
        }) => {
            actor == &bundle.account_id
                && selector.device_id() == Some(device_id)
                && signing_key == raw
        }
        None => {
            actor == &bundle.account_id
                && bundle.generation_entries.last().is_some_and(|last| {
                    selector.device_id() == Some(&last.certificate.anchor_device_id)
                        && raw == &last.certificate.anchor_signing_key
                })
        }
        _ => false,
    }
}

async fn current_device_key(
    state: &AppState,
    body: &SignerKeysQueryRequestBody,
    selector: &SignerKeyQuerySelector,
) -> Option<SignerKeyResolution> {
    let account = selector.actor().as_account_id()?;
    let device = selector.device_id()?;
    let projection = super::keys::current_device_projection_for_signer(
        state,
        body.recipient_account_id.as_ref()?,
        body.stream_ref.realm_id()?,
        account,
        device,
    )
    .await?;
    // The selector's method names the principal's exact device, not the
    // did:key used as the projection's raw key material.
    let (did, fragment) = selector.verification_method().as_str().split_once('#')?;
    if fragment != device.as_str()
        || arkret_wire::project_did_to_core_id(&arkret_wire::Did::new(did).ok()?).ok()?
            != account.principal_id
    {
        return None;
    }
    let document = state
        .dids()
        .resolve_did(&arkret_wire::Did::new(did).ok()?)
        .await
        .ok()?;
    if document.id.as_str() != did {
        return None;
    }
    let multibase = projection
        .device_projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")?;
    let raw = arkret_canonical::decode_ed25519_multibase(multibase).ok()?;
    let key = CurrentDeviceSigningKey {
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(raw),
        )
        .ok()?,
    };
    key.validate().ok()?;
    Some(SignerKeyResolution::CurrentDeviceResolved {
        endpoint_bundle_id: projection.endpoint_bundle_id,
        selector: selector.clone(),
        key,
    })
}

async fn exact_visible_committed_event(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    realm_id: &RealmId,
    reference: &CommittedEventRef,
) -> bool {
    let record = match state
        .authority_commits()
        .committed_event(&reference.event_id)
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => {
            signer_query_diagnostic("exact_visibility", "target_missing");
            return false;
        }
        Err(_) => {
            signer_query_diagnostic("exact_visibility", "target_lookup_failed");
            return false;
        }
    };
    if record.event.event_id != reference.event_id
        || record.event.realm_id().as_ref() != Some(realm_id)
        || record.commit.event_ref != reference.event_id
        || record.commit.commit_id != reference.commit_id
        || record.commit.stream_ref != reference.stream_ref
        || record.commit.stream_position != reference.stream_position
    {
        signer_query_diagnostic("exact_visibility", "coordinate_mismatch");
        return false;
    }
    if (record.event.kind == arkret_wire::EventKind::RealmCreate
        || record.event.scope_ref == arkret_wire::ScopeRef::RealmGenesis)
        && (record.event.event_id != realm_id.event_id()
            || record.event.kind != arkret_wire::EventKind::RealmCreate
            || record.event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
            || record.commit.stream_ref
                != (arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                })
            || record.commit.stream_position != 0
            || record.commit.previous_commit_ref.is_some()
            || record.commit.governance_generation != 0
            || !matches!(
                arkret_wire::GenesisGovernance::from_genesis(&record.event),
                Ok(arkret_wire::GenesisGovernance::Collaboration
                    | arkret_wire::GenesisGovernance::DirectConversation(_))
            ))
    {
        return false;
    }
    if record.event.kind == arkret_wire::EventKind::RealmCreate
        || arkret_models_kernel::authority_commit::uses_compensation_delegation(&record.event)
    {
        let Ok(actor) = super::session_actor::validated_session_actor(state, session).await else {
            return false;
        };
        // Both historical sources require the recipient's exact current Full view.
        return matches!(state.authority_commits().committed_event_for_member(
            &reference.event_id, &actor, &state.service_core_id()).await,
            Ok(coland_storage::MemberCommittedEventRead::Read(view))
                if matches!(*view, arkret_wire::CommittedEventView::Full(ref full)
                    if full.event == record.event && full.commit == record.commit));
    }
    let event_material = match state
        .event_queries()
        .canonical_event(reference.event_id.as_str())
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => {
            signer_query_diagnostic("exact_visibility", "canonical_original_missing");
            return false;
        }
        Err(_) => {
            signer_query_diagnostic("exact_visibility", "canonical_lookup_failed");
            return false;
        }
    };
    let visible = event_material.realm_id.as_deref() == Some(realm_id.as_str())
        && crate::routing::events::event_log::event_visible_to_session(
            state,
            &event_material,
            session,
        )
        .await;
    if !visible {
        signer_query_diagnostic("exact_visibility", "event_visibility_not_held");
    }
    visible
}

async fn current_agent_key(
    state: &AppState,
    realm_id: &RealmId,
    selector: &SignerKeyQuerySelector,
) -> Option<SignerKeyResolution> {
    let agent_id = &selector.actor().as_account_id()?.principal_id;
    let agent = state
        .agent_pairings()
        .agent(agent_id.as_str())
        .await
        .ok()??;
    if agent.id != agent_id.as_str() {
        return None;
    }
    let pcr_realm_id = RealmId::new(agent.principal_control_realm_id).ok()?;
    let material = state
        .authority_commits()
        .realm_state_snapshot_material(&pcr_realm_id)
        .await
        .ok()??;
    let mut status = None;
    let mut active = Vec::new();
    for entry in &material.current_state_entries {
        let CurrentState::Value {
            selector: current,
            value,
            revision,
            ..
        } = entry;
        match current {
            CurrentSelector::AgentStatus { agent_id: subject } if subject == agent_id => {
                if status
                    .replace(serde_json::from_value::<AgentLifecycleState>(value.clone()).ok()?)
                    .is_some()
                {
                    return None;
                }
            }
            CurrentSelector::AgentKey {
                agent_id: subject,
                agent_key_id,
            } if subject == agent_id => {
                for authorization in value.get("authorizations")?.as_array()? {
                    let entry_value = authorization.get("value")?;
                    // Keyed-set revoke markers share this family but have no
                    // verification_method; they are not active authorizations.
                    if entry_value.get("verification_method").is_none() {
                        continue;
                    }
                    let payload: AgentKeyAuthorizePayload =
                        serde_json::from_value(entry_value.clone()).ok()?;
                    if payload.agent_id != *agent_id
                        || payload.key_id.as_str() != agent_key_id.as_str()
                    {
                        return None;
                    }
                    if payload
                        .expires_at
                        .is_some_and(|expiry| expiry <= arkret_canonical::Timestamp::now())
                    {
                        continue;
                    }
                    let event_id =
                        EventId::new(authorization.get("tag_id")?.as_str()?.strip_suffix(":1")?)
                            .ok()?;
                    active.push((payload, event_id, revision.clone()));
                }
            }
            _ => {}
        }
    }
    if status != Some(AgentLifecycleState::Active) || active.len() != 1 {
        return None;
    }
    let (payload, event_id, revision) = active.pop()?;
    if payload.verification_method != *selector.verification_method() {
        return None;
    }
    let raw_key = arkret_signatures::agent::validate_agent_runtime_public_key(
        &payload.public_key,
        &payload.verification_method,
    )
    .ok()?
    .raw_public_key;
    let record = state
        .authority_commits()
        .committed_event(&event_id)
        .await
        .ok()??;
    let revision_record = state
        .authority_commits()
        .committed_event_by_commit_id(&revision.commit_id)
        .await
        .ok()??;
    let accepted_payload = AgentKeyAuthorizePayload::try_from(&record.event).ok()?;
    let accepted_key = arkret_signatures::agent::validate_agent_runtime_public_key(
        &accepted_payload.public_key,
        &accepted_payload.verification_method,
    )
    .ok()?;
    if record.event.event_id != event_id
        || record.event.require_realm_id().ok()? != pcr_realm_id
        || record.commit.event_ref != event_id
        || accepted_payload.agent_id != *agent_id
        || accepted_payload.key_id != payload.key_id
        || accepted_payload.verification_method != payload.verification_method
        || accepted_key.raw_public_key != raw_key
        || serde_json::to_value(&accepted_payload).ok()? != serde_json::to_value(&payload).ok()?
        || revision_record.commit.commit_id != revision.commit_id
        || revision_record.commit.stream_ref != record.commit.stream_ref
        || revision_record.commit.stream_position != revision.stream_position
        || record.commit.stream_position > revision.stream_position
        || !material.visible_stream_heads.iter().any(|head| {
            head.stream_ref == record.commit.stream_ref
                && head.stream_position >= revision.stream_position
        })
    {
        return None;
    }
    let authorization_ref = CommittedEventRef {
        event_id,
        commit_id: record.commit.commit_id,
        stream_ref: record.commit.stream_ref,
        stream_position: record.commit.stream_position,
    };
    let key = StationSigningKey {
        actor: selector.actor().clone(),
        verification_method: selector.verification_method().clone(),
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(raw_key),
        )
        .ok()?,
        authorization_ref: authorization_ref.event_id.clone(),
    };
    let key = ResolvedSignerKey::from_station_key(
        key,
        authorization_ref,
        revision,
        material.governance_generation,
        selector,
        realm_id,
    )
    .ok()?;
    let owner = &payload.endpoint_capability_certificate.as_ref()?.account_id;
    if owner.principal_id != payload.accountable_principal_id
        || owner.station_id != selector.actor().as_account_id()?.station_id
    {
        return None;
    }
    let entry = state
        .endpoint_authority()
        .endpoint_auth_bundle(
            owner,
            &key.authorization_ref.event_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .ok()?;
    let result = SignerKeyResolution::CurrentResolved {
        endpoint_bundle_id: entry.endpoint_bundle_id.clone(),
        selector: selector.clone(),
        key,
    };
    matches_signer_endpoint(&result, &entry).then_some(result)
}

/// Resolve the active Agent producer key for an Event being admitted now.
///
/// This checks the durable Agent status/key projection and the exact accepted
/// authorization Commit at one PCR snapshot cut. Callers still verify the
/// Event producer proof and enforce the Agent's action scope separately. This
/// must never be used for a historical Event whose key may since have rotated.
pub(crate) async fn current_agent_producer_binding(
    state: &AppState,
    event: &arkret_wire::Event,
) -> Result<([u8; 32], CommittedEventRef), String> {
    let producer = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| "Agent Event has no producer proof".to_owned())?;
    let actor = event.executed_by.as_ref().unwrap_or(&event.actor_id);
    current_agent_endpoint_key(state, actor, &producer.verification_method).await
}

/// The Agent endpoint's current accepted signing key for exactly
/// `verification_method`, with the committed authorization that installed it.
pub(crate) async fn current_agent_endpoint_key(
    state: &AppState,
    actor: &arkret_wire::ActorId,
    verification_method: &arkret_wire::DidUrl,
) -> Result<([u8; 32], CommittedEventRef), String> {
    let agent_id = &actor
        .as_account_id()
        .ok_or_else(|| "Agent producer is not an account ActorId".to_owned())?
        .principal_id;
    let agent = state
        .agent_pairings()
        .agent(agent_id.as_str())
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Agent producer record unavailable".to_owned())?;
    let realm_id =
        RealmId::new(agent.principal_control_realm_id).map_err(|error| error.to_string())?;
    let selector = SignerKeyQuerySelector::CurrentAdmission {
        sender: CurrentSignerKeyQuerySender::Agent {
            actor: actor.clone(),
            verification_method: verification_method.clone(),
        },
    };
    let Some(SignerKeyResolution::CurrentResolved { key, .. }) =
        current_agent_key(state, &realm_id, &selector).await
    else {
        return Err("Agent producer has no current accepted signing key".to_owned());
    };
    let raw_key = base64url_decode(key.public_key_base64url.as_str())
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "Agent producer key must be 32 bytes".to_owned())?;
    Ok((raw_key, key.authorization_ref))
}

pub(super) async fn current_device_projection_document(
    state: &AppState,
    attestation: &arkret_models_crypto::EndpointLivenessAttestation,
    expected_station_id: &arkret_wire::DidCoreId,
) -> Result<arkret_identity::W3cDidDocument, AppError> {
    let unavailable = || AppError::not_found("current signer evidence is unavailable");
    let did = arkret_identity::verification_method_did(attestation.verification_method.as_str())
        .map_err(|_| unavailable())?;
    if &arkret_wire::project_did_to_core_id(&did).map_err(|_| unavailable())? != expected_station_id
    {
        return Err(unavailable());
    }
    let current = state
        .dids()
        .resolve_current_service_did(&did)
        .await
        .map_err(|_| unavailable())?;
    Ok(current.document)
}

pub(super) fn verify_current_device_projection(
    attestation: &arkret_models_crypto::EndpointLivenessAttestation,
    expected_station_id: &arkret_wire::DidCoreId,
    min_chain_cert_expires_at: Option<arkret_canonical::Timestamp>,
    document: &arkret_identity::W3cDidDocument,
    now: arkret_canonical::Timestamp,
) -> Result<(), String> {
    let method = &attestation.verification_method;
    let did = arkret_identity::verification_method_did(method.as_str())
        .map_err(|error| error.to_string())?;
    if document.id != did
        || &arkret_wire::project_did_to_core_id(&did).map_err(|error| error.to_string())?
            != expected_station_id
    {
        return Err("device projection issuer mismatch".to_owned());
    }
    arkret_identity::validate_verification_method_relationship(
        document,
        method,
        &did,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| error.to_string())?;
    let key = arkret_identity::jws::resolve_ed25519_pubkey_from_document(document, method.as_str())
        .map_err(|error| error.to_string())?;
    arkret_signatures::device_projection::verify_endpoint_liveness_attestation(
        attestation,
        expected_station_id,
        min_chain_cert_expires_at,
        &key,
        now,
    )
    .map_err(|error| error.to_string())
}

async fn current_realm_device_key(
    state: &AppState,
    selector: &SignerKeyQuerySelector,
) -> Option<SignerKeyResolution> {
    let SignerKeyQuerySelector::CurrentRealmDevice {
        actor_id,
        device_id,
        verification_method,
        ..
    } = selector
    else {
        return None;
    };
    let authority = state
        .device_credentials()
        .applet_managed_device_authority(actor_id, device_id, arkret_canonical::Timestamp::now())
        .await
        .ok()??;
    if authority.governance_service_id != state.service_core_id()
        || verification_method.as_str() != format!("{}#{}", authority.native_did, device_id)
    {
        return None;
    }
    Some(SignerKeyResolution::CurrentRealmDeviceResolved {
        selector: selector.clone(),
        key: CurrentDeviceSigningKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(authority.public_key),
            )
            .ok()?,
        },
    })
}

#[cfg(test)]
mod dictionary_tests {
    use super::*;

    #[tokio::test]
    async fn one_load_per_valid_package_does_not_authorize_another_slot_or_request() {
        use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};

        let fixture = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
            station_id: &"ak:did_core:web:station.example".parse().unwrap(),
            endpoint: &"https://principal.example/".parse().unwrap(),
            root_seed: [1; 32],
            next_root_seed: [2; 32],
            device_seed: [4; 32],
            device_hpke_private_key: [8; 32],
            device_id: "ak:device:0196419b-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            genesis_salt: arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode(
                [3; 32],
            ))
            .unwrap(),
            created_at: "2026-01-01T00:00:00Z".parse().unwrap(),
        })
        .unwrap();
        let package = fixture.endpoint_auth_bundle;
        let id = package.endpoint_bundle_id.clone();
        let selector = SignerKeyQuerySelector::CurrentAdmission {
            sender: CurrentSignerKeyQuerySender::AccountDevice {
                actor: arkret_wire::ActorId::account(fixture.account),
                device_id: fixture.device_id,
                verification_method: fixture.device_verification_method,
            },
        };
        let ok = SignerKeyResolution::CurrentDeviceResolved {
            endpoint_bundle_id: id.clone(),
            selector: selector.clone(),
            key: CurrentDeviceSigningKey {
                public_key_base64url: arkret_wire::Base64UrlString::new(
                    arkret_canonical::base64url_encode(
                        fixture.device_signing_key.verifying_key().as_bytes(),
                    ),
                )
                .unwrap(),
            },
        };
        let unavailable = SignerKeyResolution::Unavailable { selector };
        let mut wrong = ok.clone();
        let SignerKeyResolution::CurrentDeviceResolved { key, .. } = &mut wrong else {
            unreachable!()
        };
        key.public_key_base64url =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([9; 32])).unwrap();
        for known in [vec![], vec![id.clone()]] {
            let mut rows = vec![ok.clone(), wrong.clone(), unavailable.clone(), ok.clone()];
            let mut reads = 0;
            let dictionary = validated_dictionary(&mut rows, &known, |requested| {
                assert_eq!(requested, id);
                reads += 1;
                std::future::ready(Some(package.clone()))
            })
            .await;
            assert_eq!(reads, 1);
            assert_eq!(
                rows,
                [
                    ok.clone(),
                    unavailable.clone(),
                    unavailable.clone(),
                    ok.clone()
                ]
            );
            assert_eq!(
                dictionary,
                if known.is_empty() {
                    vec![package.clone()]
                } else {
                    vec![]
                }
            );
        }
        let mut rows = [ok.clone(), ok.clone()];
        let mut reads = 0;
        let dictionary = validated_dictionary(&mut rows, &[], |_| {
            reads += 1;
            std::future::ready((reads > 1).then(|| package.clone()))
        })
        .await;
        assert_eq!(reads, 2);
        assert_eq!(rows, [unavailable, ok]);
        assert_eq!(dictionary, [package]);
    }
}

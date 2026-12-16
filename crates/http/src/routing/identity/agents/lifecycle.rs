use super::*;

const PROVISION_OPERATION: &str = "ak.self.agent.command.provision";
fn agent_provision_request_hash(body: &AgentProvisionRequestBody) -> Result<String, AppError> {
    arkret_canonical::canonical_sha256(&serde_json::to_value(body).map_err(|error| {
        AppError::param_invalid(format!("Agent provision request invalid: {error}"))
    })?)
    .map(|digest| digest.to_string())
    .map_err(|error| AppError::internal(format!("Agent provision request digest failed: {error}")))
}

async fn original_provision(
    state: &AppState,
    controller: &arkret_wire::AccountId,
    key: &str,
    hash: &str,
) -> Result<Option<AgentProvisionResponseBody>, AppError> {
    let original = state
        .jobs()
        .scoped_idempotency_record(
            &arkret_wire::ActorId::account(controller.clone()),
            PROVISION_OPERATION,
            key,
        )
        .await
        .map_err(|err| {
            AppError::internal(format!("Agent provision replay lookup failed: {err}"))
        })?;
    let Some(record) = original else {
        return Ok(None);
    };
    if record.request_hash != hash {
        return Err(AppError::conflict(
            "Agent provision idempotency key was reused with different inputs",
        ));
    }
    if record.response_status != i32::from(StatusCode::OK.as_u16()) {
        return Err(AppError::internal(
            "stored Agent provision status is inconsistent",
        ));
    }
    serde_json::from_value(record.response_body)
        .map(Some)
        .map_err(|err| AppError::internal(format!("stored Agent provision outcome invalid: {err}")))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.agent.command.provision",
        summary = "Provision an agent",
        tags("agents")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.agent.command.provision.v1"))]
pub(super) async fn provision_agent(
    aa: AuthArgs,
    body: JsonBody<AgentProvisionRequestBody>,
    depot: &mut Depot,
    res: &mut Response,
    req: &mut Request,
) -> JsonResult<AgentProvisionResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let controller_principal_id = session.actor.clone();
    let body = body.into_inner();

    let idempotency_key = crate::routing::authority_commit::single_idempotency_key::<
        arkret_wire::IdempotencyKey,
    >(req)
    .map_err(AppError::schema_violation)?
    .ok_or_else(|| AppError::schema_violation("Agent provision requires Idempotency-Key"))?;
    let controller_authority = arkret_wire::AccountId::new(
        DidCoreId::new(controller_principal_id.clone())
            .map_err(|e| AppError::internal(e.to_string()))?,
        state.service_core_id(),
    );
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    if actor != arkret_wire::ActorId::account(controller_authority.clone())
        || session.human_device_id().is_none()
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "Agent provisioning requires the controller's authenticated human device"
        ));
    }
    let request_hash = agent_provision_request_hash(&body)?;
    if let Some(original) = original_provision(
        state,
        &controller_authority,
        idempotency_key.as_str(),
        &request_hash,
    )
    .await?
    {
        res.status_code(StatusCode::OK);
        return json_ok(original);
    }
    body.validate()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    arkret_signatures::agent::verify_agent_provision(&body)
        .map_err(|e| crate::app_error!(SignatureInvalid, e.to_string()))?;
    let AgentProvisionRequestBody {
        agent_id,
        did,
        principal_control_realm_id,
        slug,
        requested_scope,
        provision_event,
        genesis_event,
    } = body.clone();
    let did = arkret_wire::Did::new(did.as_str().to_owned())
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    validate_agent_runtime_provision_scope(&requested_scope)?;
    let now_utc = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        chrono::Utc::now().timestamp_millis(),
    )
    .ok_or_else(|| AppError::internal("current agent provision timestamp is out of range"))?;
    let prepared_slug = arkret_wire::string_profiles::prepare_agent_slug(&slug)
        .map_err(|error| AppError::param_invalid(format!("slug is invalid: {error}")))?;
    if prepared_slug != slug {
        return Err(AppError::param_invalid(
            "slug must already use the canonical agent-slug profile",
        ));
    }
    validate_agent_slug(&slug)
        .map_err(|error| AppError::param_invalid(format!("slug is invalid: {error}")))?;
    let active_recovery_policy = state
        .recovery_policies()
        .active_policy(&controller_authority)
        .await
        .map_err(|error| {
            AppError::internal(format!("controller recovery policy lookup failed: {error}"))
        })?;
    if active_recovery_policy.is_none() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "controller must accept a recovery policy before provisioning an Agent",
        )
        .with_internal_reason("recovery_policy_required"));
    }

    let controller_realm_now =
        require_controller_principal_control_realm(state, &session, &controller_authority).await?;
    let initial_resolution =
        crate::routing::identity::agent_pcr::accepted_agent_initial_resolution(
            state,
            &did,
            &controller_authority.principal_id,
        )
        .await?;
    let requested_scope_digest = arkret_signatures::agent::agent_requested_scope_digest(
        &agent_id,
        &controller_authority.principal_id,
        &requested_scope,
    )
    .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let provision_event_id = provision_event.event.event_id.to_string();
    let provision = prepare_provision_event(
        state,
        &session,
        &controller_realm_now,
        &agent_id,
        &principal_control_realm_id,
        &slug,
        &requested_scope_digest,
        &provision_event,
    )
    .await?;
    let (genesis, origin) = state
        .prepare_owned_agent_genesis(
            &session,
            &genesis_event,
            &initial_resolution,
            &requested_scope_digest,
        )
        .await
        .map_err(crate::state::actor_private_refusal)?;
    let requested_scope_value = serde_json::to_value(&requested_scope)
        .map_err(|error| AppError::param_invalid(format!("requested_scope is invalid: {error}")))?;
    let mut principal = AgentPrincipalRecord::new(
        agent_id.to_string(),
        controller_principal_id.clone(),
        principal_control_realm_id.as_str().to_owned(),
        AgentLifecycleState::Active,
        now_utc,
    );
    principal.agent_slug = Some(slug.clone());
    principal.requested_scope = Some(requested_scope_value);
    let controller_account = state
        .identities()
        .find_account_by_actor(coland_services::identity::FindAccountByActorQuery {
            account_id: controller_authority.clone(),
        })
        .await
        .map_err(|error| AppError::internal(format!("controller account lookup failed: {error}")))?
        .ok_or_else(|| AppError::internal("controller account is missing"))?;
    principal.controller_account_pk = Some(controller_account.account_pk);
    principal.recipient_id = Some(state.service_id().clone());
    principal.provision_event_refs = Some(json!({
        "provision_event_id": provision_event_id,
        "operation_id": PROVISION_OPERATION,
        "idempotency_key": idempotency_key,

        "commit_request_hash": request_hash,
        "did": did,
        "initial_resolution": initial_resolution,
        "controller_authority": controller_authority,
        "pcr_genesis_accepted": true,
        "did_binding_accepted": true,
    }));
    let outcome = AgentProvisionResponseBody {
        status: AgentProvisionCompleteStatus::Complete,
        agent_id: agent_id.clone(),
        did: body.did.clone(),
        initial_resolution: initial_resolution.clone(),
        principal_control_realm_id: principal_control_realm_id.clone(),
        agent_account_id: arkret_wire::AccountId::new(
            agent_id.clone(),
            controller_authority.station_id.clone(),
        ),
        controller_account_id: controller_authority.clone(),
        station_base_url: state.config().public_base_url.clone(),
        auth_base_url: state
            .config()
            .account_authority_url
            .clone()
            .unwrap_or_else(|| state.config().public_base_url.clone()),
    };

    let first_outcome = coland_services::jobs::IdempotencyState {
        authenticated_actor: arkret_wire::ActorId::account(controller_authority.clone()),
        operation_id: PROVISION_OPERATION.to_owned(),
        idempotency_key: idempotency_key.as_str().to_owned(),
        request_hash: request_hash.clone(),
        response_status: i32::from(StatusCode::OK.as_u16()),
        response_body: serde_json::to_value(outcome)
            .map_err(|e| AppError::internal(e.to_string()))?,
        created_at: now_utc,
        expires_at: now_utc + chrono::Duration::hours(24),
    };
    let result = state
        .persistence()
        .admit_owned_agent_provision(coland_storage::OwnedAgentProvisionAdmissionWrite {
            request: body,
            provision,
            genesis,
            origin,
            principal,
            outcome: first_outcome,
        })
        .await;
    let original = match result {
        Ok(record) => record,
        Err(error) => {
            // A concurrent winner can commit after the initial lookup but before a
            // serialization or PCR-head conflict. Resolve only the same request key.
            if let Some(original) = original_provision(
                state,
                &controller_authority,
                idempotency_key.as_str(),
                &request_hash,
            )
            .await?
            {
                res.status_code(StatusCode::OK);
                return json_ok(original);
            }
            let code = error.conflict_code();
            return Err(match error {
                coland_storage::PersistenceError::SchemaViolation(message) => {
                    AppError::schema_violation(message)
                }
                coland_storage::PersistenceError::Conflict(detail) => {
                    agent_provision_admission_error(code, &detail)
                }
                other => AppError::internal(other.to_string()),
            });
        }
    };
    let outcome: AgentProvisionResponseBody = serde_json::from_value(original.response_body)
        .map_err(|error| AppError::internal(error.to_string()))?;
    append_audit_log(
        state,
        Some(&session.actor),
        arkret_wire::ServiceOperationId::SELF_AGENT_COMMAND_PROVISION_V1,
        json!({
            "agent_id": agent_id,
            "controller_principal_id": controller_principal_id,
            "slug": slug,
            "principal_control_realm_id": principal_control_realm_id,
            "requested_scope_digest": requested_scope_digest,
            "provision_event_id": provision_event_id,
        }),
        "accepted",
    )
    .await;
    res.status_code(StatusCode::OK);
    json_ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.agent.read.list",
        summary = "List agents",
        tags("agents")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.agent.read.list.v1"))]
pub(super) async fn list_agents(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentPage> {
    use crate::routing::collection_cursor;
    #[derive(serde::Serialize, serde::Deserialize)]
    struct AgentPosition {
        created_at: chrono::DateTime<chrono::Utc>,
        agent_id: String,
        created_through: chrono::DateTime<chrono::Utc>,
    }
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let account = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let device = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Agent listing requires its controller Device")
    })?;
    let filter = arkret_server::cursor_filter_digest(&"ak.self.agent.read.list.v1")
        .map_err(collection_cursor::cursor_error)?;
    let context =
        arkret_server::CursorBindingContext::for_account(&account, device.clone(), filter)
            .map_err(collection_cursor::cursor_error)?;
    let prior = collection_cursor::position::<AgentPosition>(state, req, &context).await?;
    let created_through = prior
        .as_ref()
        .map_or_else(chrono::Utc::now, |(position, _)| position.created_through);
    let after = prior
        .as_ref()
        .map(|(position, _)| (position.created_at, position.agent_id.as_str()));
    let limit = collection_cursor::limit(req)?;
    let mut records = state
        .agent_pairings()
        .controller_agent_page(
            account.principal_id.as_str(),
            created_through,
            after,
            limit + 1,
        )
        .await
        .map_err(|error| AppError::internal(format!("agent list failed: {error}")))?;
    let has_more = records.len() > usize::from(limit);
    records.truncate(usize::from(limit));
    let next_position = records
        .last()
        .filter(|_| has_more)
        .map(|last| AgentPosition {
            created_at: last.created_at,
            agent_id: last.id.clone(),
            created_through,
        });
    // Lazily expire any agent past its pairing window before projecting, so
    // the derived runtime_state reflects `pairing_expired` without changing the
    // lifecycle intent or Realm grants.
    let mut agents = Vec::with_capacity(records.len());
    for record in records {
        if !agent_record_is_materialized(&record) {
            continue;
        }
        let record = reconcile_accepted_agent_authorization(state, record).await?;
        let mut record = lazily_expire_pairing(state, record).await?;
        let (keys, _, lifecycle) =
            accepted_agent_key_authorization_snapshot(state, &record).await?;
        record.state = projected_agent_lifecycle(record.state, lifecycle)?;
        let runtime_state = AgentRuntimeState::derive(!keys.is_empty());
        agents.push(accepted_agent_projection(state, &record, runtime_state).await?);
    }
    let next_cursor = match next_position {
        Some(position) => Some(
            collection_cursor::issue(
                state,
                context,
                position,
                prior.map(|(_, expiry)| expiry),
                Some(session.token_hash.clone()),
            )
            .await?,
        ),
        None => None,
    };
    json_ok(AgentPage {
        agents,
        next_cursor,
        has_more,
    })
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.agent.resource.get",
        summary = "Get one agent",
        tags("agents")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.agent.resource.get.v1"))]
pub(super) async fn get_agent(
    aa: AuthArgs,
    agent_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AgentGetResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let service_authorized =
        agent_projection_service_authorized(state, req, GET_AGENT_SERVICE_OPERATION, false).await?;
    let session = if service_authorized {
        None
    } else {
        Some(aa.authenticated_session(state, req).await?)
    };
    let agent_id = agent_id.into_inner();
    validate_agent_id(&agent_id)?;
    let record = state
        .agent_pairings()
        .agent(&agent_id)
        .await
        .map_err(|err| AppError::internal(format!("agent get failed: {err}")))?
        .ok_or_else(|| AppError::not_found("agent not found"))?;
    if !agent_record_is_materialized(&record) {
        return Err(AppError::not_found("agent not found"));
    }

    if let Some(session) = session.as_ref() {
        if session.agent_session().is_some() {
            // Runtime-self branch: non-enumerable boundary for cross-subject queries.
            if session.actor != agent_id {
                return Err(AppError::not_found("agent not found"));
            }
        } else if record.controller_principal_id != session.actor {
            // Controller-self only: hide others' agents behind 404 to avoid enumeration.
            return Err(AppError::not_found("agent not found"));
        }
    }

    let record = reconcile_accepted_agent_authorization(state, record).await?;
    let record = lazily_expire_pairing(state, record).await?;
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &record,
        chrono::Utc::now(),
    )
    .await?;

    let (mut view, lifecycle) = agent_controller_view_from_record(state, &record).await?;
    let agent_core_id = arkret_wire::DidCoreId::new(agent_id.clone())
        .map_err(|error| AppError::internal(format!("invalid agent id: {error}")))?;
    let agent_account_id =
        arkret_wire::AccountId::new(agent_core_id, state.service_core_id().clone());

    if service_authorized {
        let current_key_authorization =
            view.key_state.current_key_authorization.ok_or_else(|| {
                crate::app_error!(
                    FailedPrecondition,
                    "Agent has no active key authorization for issuer projection"
                )
            })?;
        let current_signer_evidence = view.key_state.current_signer_evidence.ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                "Agent has no current signer evidence for issuer projection"
            )
        })?;
        let provision_event_ref_str = record
            .provision_event_refs
            .as_ref()
            .and_then(|refs| refs.get("provision_event_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::internal("Agent provision_event_id is unavailable"))?;
        let provision_event_ref = EventId::new(provision_event_ref_str)
            .map_err(|error| AppError::internal(format!("invalid provision_event_id: {error}")))?;
        let resolution = state
            .persistence()
            .principal_resolution_by_account_id(&agent_account_id)
            .await
            .map_err(|error| AppError::internal(format!("Agent PCR lookup failed: {error}")))?
            .ok_or_else(|| AppError::internal("Agent PCR genesis resolution is unavailable"))?;
        let requested_scope_digest =
            crate::routing::identity::agent_pcr::requested_scope_digest_for_record(&record)?;
        return json_ok(AgentGetResponseBody::Issuer(Box::new(AgentIssuerView {
            projection_kind: AgentIssuerProjectionKind::Issuer,
            agent_account_id,
            controller_account_id: view.key_state.controller_account_id,
            principal_control_realm_id: view.key_state.principal_control_realm_id,
            control_commit_id: view.key_state.control_commit_id,
            lifecycle,
            current_key_authorization,
            current_signer_evidence,
            verified_birth: AgentVerifiedBirth {
                provision_event_ref,
                genesis_event_ref: resolution.genesis_event.event_id,
                requested_scope_digest,
            },
        })));
    }

    if let Some(agent_session) = session.as_ref().and_then(|s| s.agent_session()) {
        let arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
            agent_id: session_agent_id,
            agent_key_authorization_ref,
            verification_method,
        } = &agent_session.metadata.holder_binding
        else {
            return Err(AppError::capability_denied(
                "Agent runtime_self projection requires an Agent runtime session",
            ));
        };
        if agent_session.metadata.account_id != agent_account_id
            || session_agent_id.as_str() != agent_id
            || !view.key_state.active_authorizations.iter().any(|auth| {
                &auth.authorized_event_ref == agent_key_authorization_ref
                    && &auth.verification_method == verification_method
            })
        {
            return Err(AppError::capability_denied(
                "Agent session does not match current key authorization",
            ));
        }
        let current_signer_evidence = view.key_state.current_signer_evidence.ok_or_else(|| {
            crate::app_error!(
                TemporarilyUnavailable,
                "Agent current signer evidence is unavailable"
            )
        })?;
        let current_key_authorization =
            view.key_state.current_key_authorization.ok_or_else(|| {
                crate::app_error!(
                    TemporarilyUnavailable,
                    "missing current Agent authorization original"
                )
            })?;
        let arkret_wire::CommittedEventView::Full(full) = current_key_authorization.as_ref() else {
            return Err(crate::app_error!(
                TemporarilyUnavailable,
                "Agent authorization withheld"
            ));
        };
        if full.event.event_id != *agent_key_authorization_ref
            || full.commit.event_ref != full.event.event_id
            || full.event.kind != arkret_wire::EventKind::AgentKeyAuthorize
            || full.event.actor_id.as_account_id() != Some(&agent_account_id)
            || full
                .event
                .executed_by
                .as_ref()
                .and_then(arkret_wire::ActorId::as_account_id)
                != Some(&view.key_state.controller_account_id)
        {
            return Err(AppError::capability_denied(
                "Agent holder authorization differs from its source",
            ));
        }
        let entry = state
            .persistence()
            .endpoint_auth_bundle(
                &view.key_state.controller_account_id,
                agent_key_authorization_ref,
                chrono::Utc::now(),
            )
            .await
            .map_err(|_| {
                crate::app_error!(TemporarilyUnavailable, "Agent endpoint proof unavailable")
            })?;
        let payload=arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(&full.event).map_err(|e| AppError::schema_violation(e.to_string()))?;
        let leaf = entry
            .bundle
            .capability_certificates
            .last()
            .ok_or_else(|| AppError::capability_denied("missing runtime capability"))?;
        if payload.endpoint_capability_cert.as_ref() != Some(leaf)
            || &payload.verification_method != verification_method
            || !matches!(&leaf.endpoint_subject,arkret_wire::EndpointSubject::OwnedAgentRuntime{agent_id,verification_method:method,signing_key,..} if agent_id==session_agent_id&&method==verification_method&&signing_key==&payload.public_key.key)
        {
            return Err(AppError::capability_denied(
                "Agent capability differs from active authorization",
            ));
        }
        return json_ok(AgentGetResponseBody::RuntimeSelf(Box::new(
            AgentRuntimeSelfView {
                current_key_authorization,
                endpoint_auth_bundle_id: entry.endpoint_auth_bundle_id.clone(),
                endpoint_auth_bundles: [entry],
                projection_kind: AgentRuntimeSelfProjectionKind::RuntimeSelf,
                agent_account_id,
                principal_control_realm_id: view.key_state.principal_control_realm_id,
                verification_method: verification_method.clone(),
                authorized_event_ref: agent_key_authorization_ref.clone(),
                current_signer_evidence,
            },
        )));
    }

    // Surface every durable `active` grant so terminal deactivation can
    // author complete revocation coverage. Lifecycle alone decides the row:
    // a grant whose window has not opened or has elapsed is still active and
    // must not disappear from the controller's revocation surface.
    let agent_actor = arkret_wire::ActorId::account(agent_account_id);
    view.grants = state
        .persistence()
        .active_capability_grants_for_subject(&agent_actor)
        .await
        .map_err(|error| AppError::internal(format!("agent grant read failed: {error}")))?
        .into_iter()
        .map(|record| AgentGrantView {
            expires_at: coland_storage::capability_grant_expires_at(&record.value),
            grant_id: record.grant_id,
            realm_id: record.realm_id,
            grant_digest: None,
        })
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            AppError::internal(format!(
                "agent grant snapshot serialization failed: {error}"
            ))
        })?;
    json_ok(AgentGetResponseBody::Controller(Box::new(view)))
}

/// Lazily clean up an agent whose open pairing window has elapsed. Pairing is
/// independent from the lifecycle intent and from Realm grants, so expiry never
/// changes the lifecycle, creates, revokes, or rewrites a grant; the derived
/// runtime_state simply falls to `pairing_expired` (never-keyed) or `ready`
/// (keyed) once the handle lapses (key-management.md §3.6.1).
pub(super) async fn lazily_expire_pairing(
    state: &AppState,
    mut record: AgentPrincipalRecord,
) -> Result<AgentPrincipalRecord, AppError> {
    if !agent_pairing_handle_is_open(&record) {
        return Ok(record);
    }
    let expired = record
        .pairing_expires_at
        .map(|expires| chrono::Utc::now() > expires)
        .unwrap_or(false);
    if !expired {
        return Ok(record);
    }
    let now = chrono::Utc::now();
    // Pairing expiry is not a lifecycle transition (key-management.md §3.6.1):
    // the lifecycle intent is untouched, and the derived runtime_state falls to
    // pairing_expired (never-keyed) or ready (keyed) once the handle lapses.
    // Only the dead pending runtime-key request is cleaned up here.
    record.pending_pairing_commit_intent = None;
    record.approval_request_id = None;
    record.runtime_key_request = None;
    record.approval_requested_at = None;
    record.runtime_key_binding_digest = None;
    record.runtime_public_key_digest = None;
    record.runtime_attestation_digest = None;
    record.runtime_proof_verified_at = None;
    record.approval_notification_id = None;
    record.updated_at = now;
    state
        .agent_pairings()
        .save_accepted_agent_projection(record.clone())
        .await
        .map_err(|error| {
            AppError::internal(format!("failed to persist expired Agent pairing: {error}"))
        })?;
    Ok(record)
}

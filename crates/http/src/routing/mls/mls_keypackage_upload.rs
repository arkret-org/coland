//! One publication source, without manufacturing a Session for native Devices.
use super::*;

pub(super) struct UploadAuthority {
    pub owner_actor_id: arkret_wire::ActorId,
    pub device_id: Option<String>,
    pub trust_binding: Option<KeyPackageTrustBinding>,
    pub publish_trust_anchor: coland_domain::reducer::mls::MlsKeyPackagePublishTrustAnchor,
    pub native: Option<(
        coland_storage::AppletManagedDeviceScopeGuard,
        arkret_canonical::Timestamp,
    )>,
}

pub(super) fn authenticated_agent_endpoint(
    session: &SessionRecord,
    endpoint: &arkret_wire::EndpointId,
    authorization: Option<&arkret_wire::EventId>,
) -> Result<arkret_wire::DidCoreId, AppError> {
    let Some(arkret_models_identity::session_credential::SessionGrantHolderBinding::AgentRuntime {
        agent_id,
        agent_key_authorization_ref,
        verification_method,
    }) = session
        .session_grant
        .as_ref()
        .map(|grant| &grant.holder_binding)
    else {
        return Err(AppError::capability_denied(
            "Agent KeyPackage requires a runtime grant",
        ));
    };
    if !session
        .agent_session()
        .is_some_and(|agent| agent.freshness_state == arkret_wire::FreshnessState::Fresh)
        || agent_id.as_str() != session.actor
        || Some(agent_key_authorization_ref) != authorization
        || Some(verification_method) != endpoint.agent_verification_method()
    {
        return Err(AppError::capability_denied(
            "Agent KeyPackage differs from the authenticated endpoint",
        ));
    }
    Ok(agent_id.clone())
}

pub(super) async fn resolve(
    state: &AppState,
    aa: &AuthArgs,
    req: &Request,
    body: &KeyPackagesUploadRequestBody,
    native: Option<&crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>,
) -> Result<UploadAuthority, AppError> {
    body.validate_shape().map_err(AppError::param_invalid)?;
    if let Some(native) = native {
        let authority = &native.authority;
        if body.actor_id != authority.actor_id
            || body.endpoint.device_id() != Some(&authority.device_id)
            || body.agent_key_authorize_event_id.is_some()
        {
            return Err(AppError::capability_denied(
                "KeyPackage owner must be the authenticated Account Device",
            ));
        }
        if !body.endpoint_auth_bundles.is_empty() {
            return Err(AppError::param_invalid(
                "managed endpoints cannot supply user authorization",
            ));
        }
        for entry in &body.keypackages {
            let bytes = arkret_canonical::base64url_decode(entry.keypackage.as_bytes())
                .map_err(|e| AppError::param_invalid(e.to_string()))?;
            if arkret_mls::endpoint_bundle_ref_from_key_package_bytes(&bytes)
                .map_err(|_| AppError::param_invalid("key_package_invalid"))?
                .is_some()
            {
                return Err(AppError::param_invalid(
                    "managed KeyPackage carries an unrelated user bundle",
                ));
            }
        }
        let guard =
            crate::routing::identity::applet_managed_device::scope_guard(state, native).await?;
        let original = authority.authorization_ref.event_id.to_string();
        return Ok(UploadAuthority {
            owner_actor_id: authority.actor_id.clone(),
            device_id: Some(authority.device_id.to_string()),
            trust_binding: Some(KeyPackageTrustBinding::device_authorize(original.clone())),
            publish_trust_anchor:
                coland_domain::reducer::mls::MlsKeyPackagePublishTrustAnchor::DeviceAuthorize(
                    original,
                ),
            native: Some((guard, native.transport_expires_at)),
        });
    }
    let session = aa.authenticated_session(state, req).await?;
    if session.account_pk.is_none() && session.agent_session().is_none() {
        return Err(AppError::capability_denied(
            "KeyPackage upload requires an account- or Agent-bound session",
        ));
    }
    // Resolve the actual full Account (or the accepted Agent controller),
    // never a credential issuer's local SQL identity.
    let owner_account_id = local_keypackage_owner_account_id(state, &session).await?;

    if session.agent_session().is_some()
        != (body.endpoint.agent_verification_method().is_some()
            && body.agent_key_authorize_event_id.is_some())
    {
        return Err(AppError::capability_denied(
            "KeyPackage signer branch must match the calling session",
        ));
    }
    let principal_id = body.actor_id.require_signing_principal_id()?.clone();
    let actor_id = principal_id.to_string();
    let expected_actor = arkret_wire::ActorId::account(arkret_wire::AccountId {
        principal_id: principal_id.clone(),
        station_id: state.service_core_id().clone(),
    });
    if actor_id != session.actor || body.actor_id != expected_actor {
        return Err(AppError::capability_denied(
            "actor_id must match the calling session",
        ));
    }
    if body.keypackages.is_empty() {
        return Err(AppError::param_missing("keypackages is required"));
    }
    let (device_id, trust_binding, publish_trust_anchor) =
        if let Some(device_id) = body.endpoint.device_id() {
            if device_id.as_str() != session.require_human_device_id() {
                return Err(AppError::capability_denied(
                    "device_id must match the calling session",
                ));
            }
            let binding =
                current_keypackage_trust_binding(state, &principal_id, device_id.as_str()).await?;
            let anchor = match (
                binding.device_authorize_event_id.as_ref(),
                binding.agent_key_authorize_event_id.as_ref(),
            ) {
                (Some(event_id), None) => {
                    coland_domain::reducer::mls::MlsKeyPackagePublishTrustAnchor::DeviceAuthorize(
                        event_id.clone(),
                    )
                }
                _ => {
                    return Err(AppError::param_invalid(
                        "device upload has no active device authorization",
                    ));
                }
            };
            (Some(device_id.as_str().to_owned()), Some(binding), anchor)
        } else if let (Some(method), Some(event_id)) = (
            body.endpoint.agent_verification_method(),
            &body.agent_key_authorize_event_id,
        ) {
            authenticated_agent_endpoint(&session, &body.endpoint, Some(event_id))?;
            if !current_agent_key_authorization_matches_method(
                state,
                &principal_id,
                event_id.as_str(),
                method.as_str(),
            )
            .await
            {
                return Err(AppError::capability_denied(
                    "Agent KeyPackage method or authorization is not current",
                ));
            }
            (
                None,
                Some(KeyPackageTrustBinding::agent_key_authorize(
                    event_id.as_str().to_owned(),
                )),
                coland_domain::reducer::mls::MlsKeyPackagePublishTrustAnchor::AgentKeyAuthorize {
                    event_id: event_id.as_str().to_owned(),
                    verification_method: method.as_str().to_owned(),
                },
            )
        } else {
            return Err(AppError::param_invalid(
                "KeyPackage upload has no valid endpoint",
            ));
        };
    let event_id = trust_binding
        .as_ref()
        .and_then(|binding| {
            binding
                .device_authorize_event_id
                .as_ref()
                .or(binding.agent_key_authorize_event_id.as_ref())
        })
        .ok_or_else(|| AppError::capability_denied("missing current KeyPackage authorization"))?;
    let authorization = arkret_wire::EventId::new(event_id.clone())
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    // The persistence lookup returns the independently verified account chain
    // at this authority cut. A client-supplied dictionary cannot replace it.
    let current = state
        .endpoint_authority()
        .endpoint_auth_bundle(
            &owner_account_id,
            &authorization,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(|_| AppError::capability_denied("KeyPackage endpoint authority unavailable"))?;
    current
        .validate_content_address()
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    if !body.endpoint_auth_bundles.is_empty()
        && body.endpoint_auth_bundles.as_slice() != std::slice::from_ref(&current)
    {
        return Err(AppError::capability_denied(
            "KeyPackage endpoint authority differs from active authorization",
        ));
    }
    for entry in &body.keypackages {
        let bytes = arkret_canonical::base64url_decode(entry.keypackage.as_bytes())
            .map_err(|e| AppError::param_invalid(e.to_string()))?;
        let endpoint = arkret_mls::endpoint_bundle_ref_from_key_package_bytes(&bytes)
            .map_err(|_| AppError::param_invalid("key_package_invalid"))?;
        if entry.last_resort == Some(true) {
            let ceiling = current
                .bundle
                .capability_certificates
                .iter()
                .map(|cert| cert.expires_at)
                .min();
            arkret_mls::validate_keypackage_reuse(&bytes, true, ceiling)
                .map_err(|e| AppError::schema_violation(e.to_string()))?;
        }
        if endpoint.as_ref() != Some(&current.endpoint_bundle_ref) {
            return Err(AppError::capability_denied(
                "KeyPackage LeafNode is not bound to the current endpoint authorization",
            ));
        }
    }
    Ok(UploadAuthority {
        owner_actor_id: arkret_wire::ActorId::account(owner_account_id),
        device_id,
        trust_binding,
        publish_trust_anchor,
        native: None,
    })
}

pub(super) fn service_error(error: coland_services::ServiceError) -> AppError {
    match error {
        coland_services::ServiceError::Conflict(detail) => {
            let reason = coland_storage::ConflictCode::from_detail(&detail);
            if let Some(
                code @ (coland_storage::ConflictCode::DeviceUnauthorized
                | coland_storage::ConflictCode::AgentKeyAuthorizationExpired),
            ) = reason
            {
                return AppError::capability_denied("KeyPackage endpoint authorization ended")
                    .with_rejection_code(code.as_str());
            }
            let code = reason
                .and_then(|code| arkret_wire::ErrorCode::from_wire(code.as_str()))
                .unwrap_or(arkret_wire::ErrorCode::FailedPrecondition);
            AppError::from_rejection(
                code,
                "KeyPackage operation refused by its current authority",
            )
        }
        coland_services::ServiceError::NotFound(_) => {
            AppError::not_found("KeyPackage source unavailable")
        }
        coland_services::ServiceError::SchemaViolation(_) => {
            crate::app_error!(SchemaViolation, "KeyPackage source is invalid")
        }
        _ => crate::app_error!(TemporarilyUnavailable, "KeyPackage storage is unavailable"),
    }
}

//! Personal Sidecar admission and controller-only discovery.
use arkret_identifiers::RealmId;
use arkret_models_collaboration::agent_operations::{SidecarPage, SidecarView};
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureHttpBody, SidecarEnsureResponseBody,
};
use arkret_wire::NonEmptyString;
use salvo::extract::QueryParam;

use super::*;

pub(crate) fn sign_audience(
    state: &AppState,
) -> impl Fn(
    arkret_models_collaboration::sidecar::SidecarAudienceUnsigned,
) -> coland_storage::PersistenceResult<
    arkret_models_collaboration::sidecar::SidecarAudienceState,
> + '_ {
    move |unsigned| {
        unsigned
            .into_authenticated_view(&state.service_core_id())
            .map_err(coland_storage::PersistenceError::wire_validation)
    }
}

fn sidecar_create_denied() -> AppError {
    AppError::capability_denied("Sidecar creation denied")
        .with_reason_code(arkret_wire::ReasonCode::SIDECAR_CREATE_DENIED)
}

fn ensure_error(error: coland_services::ServiceError) -> AppError {
    use coland_services::ServiceError;
    use coland_storage::ConflictCode;
    match error {
        ServiceError::SchemaViolation(detail) => AppError::schema_violation(detail),
        ServiceError::Conflict(_) => match error.conflict_code() {
            Some(ConflictCode::DuplicateConflict) => {
                crate::app_error!(DuplicateConflict, "Sidecar idempotency key already used")
            }
            Some(ConflictCode::CasConflict) => {
                crate::app_error!(CasConflict, "Sidecar context changed")
            }
            Some(ConflictCode::TemporarilyUnavailable) => {
                crate::app_error!(TemporarilyUnavailable, "Sidecar source is unavailable")
            }
            Some(ConflictCode::FailedPrecondition) => {
                crate::app_error!(FailedPrecondition, "Sidecar precondition is not satisfied")
            }
            _ => sidecar_create_denied(),
        },
        _ => AppError::internal(error.to_string()),
    }
}

fn controller_device(session: &SessionRecord) -> Result<arkret_wire::DeviceId, AppError> {
    let id = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Sidecar discovery requires the controller Device")
    })?;
    arkret_wire::DeviceId::new(id.to_string()).map_err(|e| AppError::param_invalid(e.to_string()))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.sidecar.command.ensure", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.sidecar.command.ensure.v1"))]
pub(super) async fn ensure_sidecar(
    aa: AuthArgs,
    body: JsonBody<SidecarEnsureHttpBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SidecarEnsureResponseBody> {
    use arkret_event_draft::EventPayloadExt as _;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let owner = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let device = controller_device(&session)?;
    let key = crate::routing::authority_commit::single_idempotency_key(req)
        .map_err(AppError::param_invalid)?;
    let body = body
        .into_inner()
        .into_submission(key)
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    if owner.station_id != state.service_core_id() {
        return Err(sidecar_create_denied());
    }
    for claim in body.body.confirmed_agent_claim_requests.iter().flatten() {
        if claim.requester_account_id.as_ref() != Some(&owner)
            || claim.service_binding.source_id != owner.station_id
            || claim.service_binding.destination_id != owner.station_id
            || !matches!(&claim.requester_authorization,arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device{requester_device_id,..} if requester_device_id==&device)
        {
            return Err(sidecar_create_denied());
        }
    }
    let events = body.events();
    for event in &events {
        if event.actor_id.as_account_id() != Some(&owner) {
            return Err(sidecar_create_denied());
        }
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|e| AppError::schema_violation(e.to_string()))?;
    }
    let source = if let Some(create) = &body.body.create_event {
        Some(
            create
                .as_realm_create()
                .map_err(|e| AppError::schema_violation(e.to_string()))?
                .object
                .source_realm_id
                .ok_or_else(|| AppError::schema_violation("missing source Realm"))?,
        )
    } else {
        None
    };
    let target = body
        .target()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let receipt = if events.is_empty() {
        None
    } else {
        Box::pin(crate::state::commit_sidecar_ensure_unit(
            state, &session, &body,
        ))
        .await
        .map_err(ensure_error)?
    };
    let sidecar_view = Box::new(
        state
            .authority_commits()
            .sidecar_views_for_controller(&owner, source.as_ref(), &device, &sign_audience(state))
            .await
            .map_err(ensure_error)?
            .into_iter()
            .find(|view| {
                source.as_ref().map_or(view.sidecar.id == target, |id| {
                    view.sidecar.source_realm_id == *id
                })
            })
            .ok_or_else(|| AppError::not_found("Sidecar not found"))?,
    );
    let mut claimed_agent_keypackages = Vec::new();
    for claim in body.body.confirmed_agent_claim_requests.iter().flatten() {
        if sidecar_view.sidecar.id != target
            || sidecar_view.audience_state.confirmation_pending
            || sidecar_view
                .mls_context
                .as_ref()
                .is_none_or(|ctx| ctx.mls_group_id != claim.mls_group_id)
            || claim.service_binding.destination_id.as_str() != state.service_id()
            || !sidecar_view
                .participant_authority
                .agents()
                .iter()
                .any(|agent| {
                    agent.agent_account_id.station_id == owner.station_id
                        && Some(&agent.agent_account_id.principal_id)
                            == claim.target_agent_id.as_ref()
                })
        {
            return Err(sidecar_create_denied());
        }
        // Even an exact claim-ledger replay must still name a currently
        // confirmed reader and its live Agent key on this private stream.
        if state
            .authority_commits()
            .personal_keypackage_claim_allowed(claim)
            .await
            .map_err(ensure_error)?
            != Some(true)
        {
            return Err(sidecar_create_denied());
        }
        let outcome = Box::pin(crate::routing::mls::claim_keypackage_session(
            state,
            session.clone(),
            claim.clone(),
        ))
        .await?;
        claimed_agent_keypackages.push(outcome.0);
    }
    use coland_storage::SidecarEnsureReceipt;
    json_ok(match receipt {
        Some(SidecarEnsureReceipt::Committed {
            committed_event_refs,
        }) => SidecarEnsureResponseBody::Committed {
            committed_event_refs,
            sidecar_view,
            claimed_agent_keypackages,
        },
        Some(SidecarEnsureReceipt::Duplicate {
            committed_event_refs,
        }) => SidecarEnsureResponseBody::Duplicate {
            committed_event_refs,
            sidecar_view,
            claimed_agent_keypackages,
        },
        None => SidecarEnsureResponseBody::Existing {
            sidecar_view,
            claimed_agent_keypackages,
        },
    })
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(tags("identity")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn get_sidecar(
    aa: AuthArgs,
    sidecar_id: PathParam<RealmId>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SidecarView> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let owner = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    let device = controller_device(&session)?;
    let view = state
        .authority_commits()
        .sidecar_views_for_controller(&owner, None, &device, &sign_audience(state))
        .await
        .map_err(ensure_error)?
        .into_iter()
        .find(|view| view.sidecar.id.as_str() == sidecar_id.as_str())
        .ok_or_else(|| AppError::not_found("Sidecar not found"))?;
    json_ok(view)
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(tags("identity")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn list_sidecars(
    aa: AuthArgs,
    source_realm_id: QueryParam<RealmId, false>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SidecarPage> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let controller_account_id =
        crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
            state, &session,
        )
        .await?;
    session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("Sidecar listing requires its controller Device")
    })?;
    let page = crate::routing::frozen_self_list::page(
        state,
        req,
        &session,
        &controller_account_id,
        "ak.self.sidecar.read.list.v1",
        &source_realm_id.as_ref().map(RealmId::as_str),
        50,
        100,
        &["source_realm_id"],
        || async {
            let device = arkret_wire::DeviceId::new(session.require_human_device_id().clone())
                .map_err(|error| AppError::param_invalid(error.to_string()))?;
            state
                .authority_commits()
                .sidecar_views_for_controller(
                    &controller_account_id,
                    source_realm_id.as_ref(),
                    &device,
                    &sign_audience(state),
                )
                .await
                .map_err(|error| AppError::internal(error.to_string()))
        },
        |sidecars, next_cursor, has_more| SidecarPage {
            sidecars,
            next_cursor: next_cursor
                .map(|token| NonEmptyString::new(token).expect("minted cursor is nonempty")),
            has_more,
        },
    )
    .await?;
    // Frozen values never gain a newer row or readiness state. Recheck only the
    // original controller's current disclosure before returning this page.
    let device = arkret_wire::DeviceId::new(session.require_human_device_id().clone())
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let current = state
        .authority_commits()
        .sidecar_views_for_controller(
            &controller_account_id,
            source_realm_id.as_ref(),
            &device,
            &sign_audience(state),
        )
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    if page
        .sidecars
        .iter()
        .any(|view| !current.iter().any(|now| now.sidecar.id == view.sidecar.id))
    {
        return Err(AppError::not_found("Sidecar list is no longer disclosed"));
    }
    page.validate()
        .map_err(|error| AppError::internal(error.to_string()))?;
    json_ok(page)
}

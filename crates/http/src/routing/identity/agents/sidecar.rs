//! Personal Sidecar admission and controller-only discovery.
use arkret_identifiers::RealmId;
use arkret_models_collaboration::agent_operations::{SidecarPage, SidecarView};
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureRequestBody, SidecarEnsureResponseBody,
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
        use ed25519_dalek::Signer as _;
        if unsigned.governance_station_id != state.service_core_id() {
            return Err(coland_storage::PersistenceError::Conflict(
                "foreign Sidecar governance".into(),
            ));
        }
        let method = crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        );
        let bytes = unsigned
            .signing_bytes()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
            &method,
            &state.station_signing_key().sign(&bytes).to_bytes(),
        )
        .map_err(coland_storage::PersistenceError::database)?;
        Ok(unsigned.signed(signature))
    }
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
            _ => AppError::capability_denied(
                "Sidecar ensure requires current owner and source authority",
            ),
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
    body: JsonBody<SidecarEnsureRequestBody>,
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
    let body = body.into_inner();
    let create = &body.create_event;
    let attach = &body.main_strand_event;
    if create.actor_id.as_account_id() != Some(&owner)
        || attach.actor_id != create.actor_id
        || owner.station_id != state.service_core_id()
    {
        return Err(AppError::capability_denied(
            "Sidecar ensure requires the local controller account",
        ));
    }
    body.validate_shape()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    for event in [create, attach] {
        arkret_schema::validate_event_for_submit(event)
            .map_err(|error| AppError::schema_violation(error.to_string()))?;
    }
    let source = create
        .as_realm_create()
        .map_err(|error| AppError::schema_violation(error.to_string()))?
        .object
        .source_realm_id
        .ok_or_else(|| AppError::schema_violation("missing source Realm"))?;
    if let Some(receipt) = crate::state::commit_sidecar_ensure_unit(state, &session, &body)
        .await
        .map_err(ensure_error)?
    {
        return json_ok(receipt);
    }
    let existing = state
        .authority_commits()
        .sidecar_views_for_controller(&owner, Some(&source), &device, &sign_audience(state))
        .await
        .map_err(ensure_error)?
        .into_iter()
        .find(|view| view.sidecar.source_realm_id == source)
        .ok_or_else(|| {
            crate::app_error!(TemporarilyUnavailable, "Sidecar current is unavailable")
        })?;
    json_ok(SidecarEnsureResponseBody::Existing {
        existing: Box::new(existing),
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

use arkret_models_collaboration::event_query::EventDeliveryStatusResponseBody;
use coland_storage::MemberCommittedEventRead;

use super::*;

pub(in crate::routing::events) fn router() -> Router {
    Router::new()
        .push(
            Router::with_path("committed-events/{event_id}/delivery-status")
                .get(event_delivery_status),
        )
        .push(
            Router::with_path("committed-events/subscribe")
                .post(super::super::sync::events_subscribe),
        )
        .push(Router::with_path("events").post(crate::routing::authority_commit::submit_self))
        .push(Router::with_path("committed-events/{event_id}").get(get_committed_event))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.committed_event.resource.get", tags("events"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.committed_event.resource.get.v1"))]
async fn get_committed_event(
    aa: AuthArgs,
    event_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> coland_http::result::GuardedJsonResult<CommittedEventView> {
    crate::routing::authority_commit::no_store(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    let event_id = EventId::new(event_id.into_inner())
        .map_err(|_| AppError::not_found("committed event not found"))?;
    if let Ok(device) = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>(
    ) {
        return native_committed_event(state, device, &event_id).await;
    }
    let session = aa.authenticated_session(state, req).await?;
    let caller =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)
            .map_err(|_| AppError::not_found("committed event not found"))?;
    if let Some(outcome) = super::super::pcr_history::event(state, &session, &event_id).await {
        return outcome;
    }
    if session.agent_session().is_some()
        && let Some(raw) = state
            .content_authority()
            .committed_event(&event_id)
            .await
            .map_err(|e| AppError::internal(e.to_string()))?
        && (raw.event.is_sidecar_genesis()
            || (raw.event.kind == arkret_wire::EventKind::MlsCommit
                && state
                    .authority_commits()
                    .sidecar_private_realm_id(&raw.event.scope_ref)
                    .await
                    .map_err(|_| AppError::not_found("committed event not found"))?
                    .is_some()))
        && explicit_full_request(req)
        && let Some((reader, home)) = super::super::pcr_history::private_reader(
            state,
            &session,
            caller
                .as_account_id()
                .ok_or_else(|| AppError::not_found("committed event not found"))?,
        )
        .await?
    {
        super::super::require_agent_session_scope(
            &session,
            arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        )?;
        let hidden = || AppError::not_found("committed event not found");
        if let Some((mut originals, guard)) = state
            .authority_commits()
            .private_sidecar_originals(
                &reader,
                &home,
                std::slice::from_ref(&event_id),
                &[],
                &state.service_core_id(),
            )
            .await
            .map_err(|_| hidden())?
        {
            return coland_http::result::guarded_json_ok(
                CommittedEventView::Full(originals.pop().ok_or_else(hidden)?.0),
                Some(guard),
            );
        }
        if raw.event.is_sidecar_genesis() {
            return Err(hidden());
        }
        // An effective endpoint can also read subsequent commits via its
        // ordinary content floor and the final endpoint-bound delivery guard.
    }
    // An ordinary Realm's Realm stream is read from this Station's typed
    // current, governing or held as an anchored replica (`federation.md`
    // §4.1.1, `history-visibility.md` §3.1).
    let commits = state.authority_commits();
    let station = state.service_core_id();
    let read = commits
        .committed_event_for_member(&event_id, &caller, &station)
        .await;
    let read = match read {
        Err(error)
            if error.conflict_code()
                == Some(coland_storage::ConflictCode::TemporarilyUnavailable)
                && session.agent_session().is_none() =>
        {
            let Some(account) = caller.as_account_id() else {
                return Err(committed_event_read_error(error));
            };
            let Some(raw) = state
                .content_authority()
                .committed_event(&event_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?
            else {
                return Err(committed_event_read_error(error));
            };
            if raw.commit.event_ref != event_id
                || !matches!(raw.commit.stream_ref, arkret_wire::StreamRef::Realm { .. })
                || crate::boxed_future(|| {
                    crate::state::recover_member_read_cut(state, &raw.commit, account)
                })
                .await
                .is_err()
            {
                return Err(committed_event_read_error(error));
            }
            commits
                .committed_event_for_member(&event_id, &caller, &station)
                .await
        }
        other => other,
    };
    let view = match read.map_err(committed_event_read_error)? {
        MemberCommittedEventRead::Read(view) => *view,
        MemberCommittedEventRead::NotVisible => {
            return Err(AppError::not_found("committed event not found"));
        }
        MemberCommittedEventRead::PendingAnchor => {
            return Err(crate::app_error!(
                TemporarilyUnavailable,
                "the held Realm stream is pending its bootstrap anchor",
            ));
        }
        MemberCommittedEventRead::OutsideOrdinaryRealmStream => {
            principal_control_or_scoped_event(state, &session, &event_id).await?
        }
    };
    view.validate_shape().map_err(|error| {
        AppError::internal(format!("durable committed Event view is invalid: {error}"))
    })?;
    let mut input =
        coland_storage::AccountContentDeliveryInput::committed(std::slice::from_ref(&view));
    input.exact_event_read = Some(event_id.clone());
    let guard = super::super::sync::content_delivery_guard(state, &session, &input).await?;
    coland_http::result::guarded_json_ok(view, guard)
}

fn committed_event_read_error(error: coland_services::ServiceError) -> AppError {
    match error.conflict_code() {
        Some(coland_storage::ConflictCode::CapabilityDenied) => {
            AppError::capability_denied("current content read is unavailable")
        }
        Some(coland_storage::ConflictCode::TemporarilyUnavailable) => crate::app_error!(
            TemporarilyUnavailable,
            "the accepted content authorization cut is temporarily unavailable",
        ),
        _ => AppError::internal(format!("committed Event read failed: {error}")),
    }
}

/// The actual authenticated Account reads through the ordinary history and
/// disclosure reducer; its final native guard independently holds all current
/// Device, installation, role, source and resource bounds through handoff.
async fn native_committed_event(
    state: &AppState,
    device: &crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    event_id: &EventId,
) -> coland_http::result::GuardedJsonResult<CommittedEventView> {
    if device.operation != arkret_wire::ServiceOperationId::SelfCommittedEventResourceGetV1 {
        return Err(AppError::unauthenticated(
            "native operation differs from actual route",
        ));
    }
    let caller = device.authority.actor_id.clone();
    let view = match state
        .authority_commits()
        .committed_event_for_member(event_id, &caller, &state.service_core_id())
        .await
        .map_err(|_| AppError::not_found("committed event not found"))?
    {
        MemberCommittedEventRead::Read(view) => *view,
        MemberCommittedEventRead::PendingAnchor => {
            return Err(crate::app_error!(
                TemporarilyUnavailable,
                "the held Realm stream is pending its bootstrap anchor"
            ));
        }
        _ => return Err(AppError::not_found("committed event not found")),
    };
    let view = view
        .into_effective_scope(&device.metadata.effective_scope)
        .map_err(|_| AppError::not_found("committed event not found"))?
        .ok_or_else(|| AppError::not_found("committed event not found"))?;
    view.validate_shape()
        .map_err(|_| AppError::not_found("committed event not found"))?;
    let guard = crate::routing::identity::applet_managed_device::content_delivery_guard(
        state,
        device,
        std::slice::from_ref(&view),
    )
    .await
    .map_err(|_| AppError::not_found("committed event not found"))?;
    coland_http::result::guarded_json_ok(view, Some(guard))
}

/// A committed Event outside an ordinary Realm's Realm stream -- in a
/// principal-control Realm, or on a Sidecar stream -- read in full
/// when visible to the session.
async fn principal_control_or_scoped_event(
    state: &AppState,
    session: &SessionRecord,
    event_id: &EventId,
) -> Result<CommittedEventView, AppError> {
    let Some(record) = state
        .event_queries()
        .canonical_event(event_id.as_str())
        .await
        .ok()
        .flatten()
    else {
        return Err(AppError::not_found("committed event not found"));
    };
    if !event_visible_to_session(state, &record, session).await {
        return Err(AppError::not_found("committed event not found"));
    }
    let committed = state
        .content_authority()
        .committed_event(event_id)
        .await
        .map_err(|error| AppError::internal(format!("committed Event lookup failed: {error}")))?
        .ok_or_else(|| AppError::not_found("committed event not found"))?;
    Ok(CommittedEventView::Full(CommittedEventFullView {
        commit: committed.commit,
        event: committed.event,
    }))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.committed_event.delivery_status.resource.get",
        tags("events")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.committed_event.delivery_status.resource.get.v1")
)]
async fn event_delivery_status(
    aa: AuthArgs,
    event_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<EventDeliveryStatusResponseBody> {
    crate::routing::authority_commit::no_store(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    super::super::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_DELIVERY_STATUS_RESOURCE_GET_V1,
    )?;
    let event_id =
        EventId::new(event_id.into_inner()).map_err(|_| AppError::not_found("event not found"))?;
    let record = state
        .event_queries()
        .canonical_event(event_id.as_str())
        .await
        .ok()
        .flatten()
        .ok_or_else(|| AppError::not_found("event not found"))?;
    if !event_visible_to_session(state, &record, &session).await {
        return Err(AppError::not_found("event not found"));
    }
    let deliveries = state
        .federation()
        .deliveries_for_event(event_id.as_str())
        .await
        .map_err(|error| {
            AppError::internal(format!("Event delivery status unavailable: {error}"))
        })?;
    let mut targets = BTreeMap::new();
    for delivery in deliveries {
        let Some(mut target) =
            coland_services::federation::event_delivery_target_status(&delivery, event_id.as_str())
                .map_err(|error| AppError::internal(error.to_string()))?
        else {
            continue;
        };
        let binding =
            delivery.delivery.realm_fanout.as_ref().ok_or_else(|| {
                AppError::internal("projected Realm fanout target lost its binding")
            })?;
        let can_read_service_id = caller_can_read_delivery_target_service(
            state,
            &session,
            binding,
            delivery.delivery.peer_id.as_str(),
        )
        .await;
        if can_read_service_id {
            target.service_id = Some(delivery.delivery.peer_id.clone());
        }
        if targets
            .insert(target.delivery_target_key.clone(), target)
            .is_some()
        {
            return Err(AppError::internal(
                "duplicate durable Realm fanout target for one Event",
            ));
        }
    }
    let targets = targets.into_values().collect::<Vec<_>>();
    let outcome = EventDeliveryStatusResponseBody { targets };
    outcome
        .validate()
        .map_err(|error| AppError::internal(format!("invalid Event delivery status: {error}")))?;
    json_ok(outcome)
}

async fn caller_can_read_delivery_target_service(
    state: &AppState,
    session: &SessionRecord,
    binding: &coland_services::federation::RealmFanoutBinding,
    recipient_id: &str,
) -> bool {
    for witness in &binding.authority_witnesses {
        let member_key = witness.member_id.to_string();
        let witness_is_current = state.projections().read(|projection| {
            projection
                .member(&binding.realm_id, &member_key)
                .is_some_and(|member| {
                    member.state == "join"
                        && witness
                            .member_id
                            .as_account_id()
                            .is_some_and(|account| account.station_id.as_str() == recipient_id)
                        && member.membership_event_ref.as_deref()
                            == Some(witness.membership_event_ref.as_str())
                })
        });
        if !witness_is_current {
            continue;
        }
        let Ok(Some(membership_event)) = state
            .event_queries()
            .canonical_event(&witness.membership_event_ref)
            .await
        else {
            continue;
        };
        if !event_visible_to_session(state, &membership_event, session).await {
            continue;
        }
        return true;
    }
    false
}

fn explicit_full_request(req: &Request) -> bool {
    ["include_payload", "include_authority_signatures"]
        .iter()
        .all(|name| {
            let mut flags =
                url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
                    .filter(|(key, _)| key.as_ref() == *name);
            flags
                .next()
                .is_some_and(|(_, value)| value.as_ref() == "true")
                && flags.next().is_none()
        })
}

#[cfg(test)]
mod committed_read_error_tests {
    use super::*;

    #[test]
    fn unavailable_cut_is_retryable_without_disclosing_private_basis() {
        let error = committed_event_read_error(coland_services::ServiceError::Conflict(
            "temporarily_unavailable: private replica authorization evidence".into(),
        ));
        assert_eq!(error.code, ErrorCode::TemporarilyUnavailable);
        assert_eq!(
            error_http_status(error.code),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn disclosure_refusal_and_storage_failure_remain_distinct() {
        let denied = committed_event_read_error(coland_services::ServiceError::Conflict(
            "capability_denied: private controller basis".into(),
        ));
        assert_eq!(denied.code, ErrorCode::CapabilityDenied);
        let broken = committed_event_read_error(coland_services::ServiceError::Internal(
            "temporarily_unavailable in unrelated diagnostics".into(),
        ));
        assert_eq!(broken.code, ErrorCode::InternalError);
    }
}

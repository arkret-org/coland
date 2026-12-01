use super::*;

fn session_actor(state: &AppState, session: &SessionIdentityState) -> Option<arkret_wire::ActorId> {
    crate::routing::identity::session_actor::session_actor_from_credential(state, session).ok()
}

/// Build one snapshot of the account-aggregate sync response for the next
/// `ak.self.account.stream.subscribe.v1` delta frame.
pub(crate) async fn build_sync_snapshot(
    state: &AppState,
    session: Option<&SessionIdentityState>,
    body: &AccountSubscribeParameters,
    after_cursor: &SyncCursor,
) -> Result<
    arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    Box<arkret_wire::Problem>,
> {
    if let Some(session) = session.filter(|s| s.agent_session().is_some()) {
        crate::routing::events::require_agent_session_scope(
            session,
            arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
        )
        .map_err(|_| {
            Box::new(arkret_wire::Problem::from_code(
                "capability_denied",
                "Agent account subscription is unavailable",
            ))
        })?;
        let (position, page) = recipient_page(state, session, after_cursor).await?;
        if !page.deliveries.is_empty() {
            return queue_only_frame(state, session, body, after_cursor, position, page).await;
        }
        let delta = match demand_list::read(state, session, body, after_cursor).await {
            Ok(delta) => delta,
            Err(global_channels::GlobalReadError::Cursor(error)) => {
                return Err(cursor::issuance_problem(error));
            }
            Err(global_channels::GlobalReadError::ResyncRequired) => {
                return Ok(serde_json::from_value(json!({"kind":"resync_required"}))
                    .expect("resync frame"));
            }
            Err(global_channels::GlobalReadError::Unavailable(_)) => {
                return Err(account_unavailable());
            }
        };
        let filter = sync_filter_value(body.filter.as_ref());
        let token = cursor::sync_token_for_account_positions(
            state,
            Some(session),
            filter.as_ref(),
            BTreeMap::new(),
            BTreeMap::new(),
            after_cursor.to_device_position,
            after_cursor.to_device_ack_token.as_deref(),
            delta.position,
            0,
            Some(json!({"agent_memberships":delta.agent_disclosures})),
            BTreeMap::new(),
            false,
            None,
            &after_cursor.input_authorities,
        )
        .await
        .map_err(cursor::issuance_problem)?;
        let mut frame = account_checkpoint_frame(Some(token));
        frame.kind = arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind::Delta;
        frame.realm_list = delta.page;
        frame.realm_list_changes = delta.changes;
        return Ok(frame);
    }
    if let Some(frame) = current_details::frame(state, session, body, after_cursor).await? {
        return Ok(frame);
    }
    build_global_sync_snapshot(state, session, body, after_cursor).await
}

async fn queue_only_frame(
    state: &AppState,
    session: &SessionIdentityState,
    body: &AccountSubscribeParameters,
    after_cursor: &SyncCursor,
    position: i64,
    page: arkret_models_collaboration::sync_frames::account_subscribe::RecipientDeliveryContainer,
) -> Result<
    arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    Box<arkret_wire::Problem>,
> {
    let filter = sync_filter_value(body.filter.as_ref());
    let token = cursor::sync_token_for_account_positions(
        state,
        Some(session),
        filter.as_ref(),
        after_cursor.positions.clone(),
        after_cursor.account_positions.clone(),
        position,
        page.acknowledgement_token.as_deref(),
        after_cursor.account_summary_position,
        after_cursor.account_data_change_position,
        after_cursor.global_baseline.clone(),
        after_cursor.detail_positions.clone(),
        after_cursor.detail_turn,
        after_cursor.detail_next_realm.clone(),
        &after_cursor.input_authorities,
    )
    .await
    .map_err(cursor::issuance_problem)?;
    let mut frame = account_checkpoint_frame(Some(token));
    frame.kind = arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind::Delta;
    frame.to_device = Some(page);
    Ok(frame)
}

async fn build_global_sync_snapshot(
    state: &AppState,
    session: Option<&SessionIdentityState>,
    body: &AccountSubscribeParameters,
    after_cursor: &SyncCursor,
) -> Result<
    arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    Box<arkret_wire::Problem>,
> {
    let filter_value = sync_filter_value(body.filter.as_ref());
    // Capture the Station-CAS retention coordinate before reading the
    // account-global projection. A later CAS may therefore cause a harmless
    // conservative resync, but this cursor can never claim coverage for a
    // change that was not yet eligible for this snapshot.
    let account_data_change_position = if let Some(session) = session {
        let Some(actor) = session_actor(state, session) else {
            return Ok(
                serde_json::from_value(json!({"kind":"unauthorized"})).expect("unauthorized frame")
            );
        };
        match state
            .account_data()
            .latest_change_position(&actor.to_string())
            .await
        {
            Ok(position) => match i64::try_from(position) {
                Ok(position) => position,
                Err(_) => {
                    tracing::error!(%actor, position, "account-data change position exceeds cursor range");
                    return Err(account_unavailable());
                }
            },
            Err(error) => {
                tracing::error!(%actor, %error, "account-data replay frontier unavailable");
                return Err(account_unavailable());
            }
        }
    } else {
        after_cursor.account_data_change_position
    };
    let summary_delta = if let Some(session) = session {
        match demand_list::read(state, session, body, after_cursor).await {
            Ok(delta) => Some(delta),
            Err(global_channels::GlobalReadError::Cursor(error)) => {
                return Err(cursor::issuance_problem(error));
            }
            Err(global_channels::GlobalReadError::ResyncRequired) => {
                return Ok(serde_json::from_value(json!({"kind":"resync_required"}))
                    .expect("resync frame"));
            }
            Err(global_channels::GlobalReadError::Unavailable(error)) => {
                tracing::warn!(%error, "account summary snapshot unavailable");
                return Err(account_unavailable());
            }
        }
    } else {
        None
    };

    let timeline_positions = after_cursor.positions.clone();
    let account_positions = after_cursor.account_positions.clone();
    let global = if let Some(session) = session {
        match global_channels::read(
            state,
            session,
            after_cursor,
            summary_delta
                .as_ref()
                .and_then(|delta| delta.initial_global_snapshot),
        )
        .await
        {
            Ok(delta) => delta,
            Err(global_channels::GlobalReadError::Cursor(error)) => {
                return Err(cursor::issuance_problem(error));
            }
            Err(global_channels::GlobalReadError::ResyncRequired) => {
                return Ok(serde_json::from_value(json!({"kind":"resync_required"}))
                    .expect("resync frame"));
            }
            Err(global_channels::GlobalReadError::Unavailable(error)) => {
                tracing::error!(%error, "account global slice unavailable");
                return Err(account_unavailable());
            }
        }
    } else {
        return Ok(
            serde_json::from_value(json!({"kind":"unauthorized"})).expect("unauthorized frame")
        );
    };
    let sync_realms = BTreeMap::new();
    let (to_device_position, to_device) = recipient_page(
        state,
        session.ok_or_else(account_unavailable)?,
        after_cursor,
    )
    .await?;
    if to_device.deliveries.iter().any(|item| {
        matches!(
            item,
            arkret_models_collaboration::device_messages::RecipientDelivery::MlsWelcome { .. }
        )
    }) {
        return queue_only_frame(
            state,
            session.ok_or_else(account_unavailable)?,
            body,
            after_cursor,
            to_device_position,
            to_device,
        )
        .await;
    }
    let cursor = cursor::sync_token_for_account_positions(
        state,
        session,
        filter_value.as_ref(),
        timeline_positions,
        account_positions,
        to_device_position,
        to_device
            .acknowledgement_token
            .as_deref()
            .or(after_cursor.to_device_ack_token.as_deref()),
        summary_delta
            .as_ref()
            .map_or(after_cursor.account_summary_position, |delta| {
                delta.position
            }),
        account_data_change_position,
        Some(global.context),
        after_cursor.detail_positions.clone(),
        true,
        after_cursor.detail_next_realm.clone(),
        &after_cursor.input_authorities,
    )
    .await;
    let cursor = match cursor {
        Ok(cursor) => cursor,
        Err(error) => {
            tracing::error!(?error, "account continuation unavailable");
            return Err(cursor::issuance_problem(error));
        }
    };
    let response = arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame {
        realm_list: summary_delta.as_ref().and_then(|delta| delta.page.clone()),
        realm_list_changes: summary_delta.as_ref().and_then(|delta| delta.changes.clone()),
        realm_invalidations: summary_delta.and_then(|delta| delta.invalidations),
        baseline: global.baseline,
        kind: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind::Delta,
        cursor: Some(cursor),
        realms: Some(arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeRealms {
            entries: sync_realms,
        }),
        to_device: Some(to_device),
        device_lists: Some(global.device_lists),
        account_data: Some(global.account_data),
        agent_draft_pending_intents: global.agent_draft_pending_intents,
        notifications: Some(global.notifications),
        partial: None,
        priority: None,
        reconnect_after_ms: None,
    };
    // An empty global delta is not sent: the long poll keeps waiting and the
    // caller keeps its cursor. There is no cursor-only "frontier" frame kind.
    Ok(response)
}

async fn recipient_page(
    state: &AppState,
    session: &SessionIdentityState,
    after_cursor: &cursor::SyncCursor,
) -> Result<
    (
        i64,
        arkret_models_collaboration::sync_frames::account_subscribe::RecipientDeliveryContainer,
    ),
    Box<arkret_wire::Problem>,
> {
    use arkret_models_collaboration::sync_frames::account_subscribe::RecipientDeliveryContainer;
    let selector = crate::routing::identity::device_messages::recipient_queue_selector(session)
        .map_err(|_| account_unavailable())?;
    let queued = match state
        .deliveries()
        .recipient_deliveries_after(&selector, after_cursor.to_device_position, 101)
        .await
    {
        Ok(queued) => queued,
        Err(error) => {
            tracing::error!(%error, "recipient delivery queue unavailable during account delta");
            return Err(account_unavailable());
        }
    };
    let queued_count = queued.len();
    let page_limit =
        crate::routing::identity::device_messages::compatible_queue_prefix(&selector, &queued)
            .min(100);
    let mut page = Vec::new();
    let mut page_bytes = 0usize;
    for message in queued.into_iter().take(page_limit) {
        let bytes = arkret_canonical::canonical_json_bytes(&message.delivery)
            .map_or(usize::MAX, |value| value.len());
        if page_bytes.saturating_add(bytes) > 512 * 1024 {
            break;
        }
        page_bytes += bytes;
        page.push(message);
    }
    if page.is_empty() && queued_count > 0 {
        tracing::warn!(
            "recipient delivery exceeds account delta frame budget; use the queue pull operation"
        );
        return Err(account_unavailable());
    }

    let limited = page.len() < queued_count;
    let position = page
        .last()
        .map_or(after_cursor.to_device_position, |row| row.position);
    let deliveries: Vec<_> = page.iter().map(|row| row.delivery.clone()).collect();
    let token = if page.is_empty() {
        None
    } else {
        let welcomes: Vec<_> = deliveries
            .iter()
            .filter_map(|d| match d {
                arkret_models_collaboration::device_messages::RecipientDelivery::MlsWelcome {
                    mls_welcome,
                } => Some(mls_welcome.clone()),
                _ => None,
            })
            .collect();
        let input = coland_storage::AccountContentDeliveryInput {
            realms: welcomes.iter().map(|w| w.realm_id.clone()).collect(),
            future_materials: welcomes,
            ..Default::default()
        };
        let held = if input.future_materials.is_empty() {
            None
        } else {
            super::content_delivery_guard(state, session, &input)
                .await
                .map_err(|_| account_unavailable())?
        };
        let ids: Vec<_> = page.iter().map(|row| row.original_position).collect();
        let issued = state
            .deliveries()
            .issue_recipient_ack_token(&selector, &ids, after_cursor.to_device_ack_token.as_deref())
            .await
            .map_err(|_| account_unavailable())?
            .ok_or_else(account_unavailable)?;
        if let Some(held) = held {
            if !held.permits_handoff() {
                return Err(account_unavailable());
            }
            held.finish().await.map_err(|_| account_unavailable())?;
        }
        Some(issued)
    };
    let next_cursor = if limited {
        Some(
            cursor::device_messages_cursor(state, session, position, token.as_deref())
                .await
                .map_err(cursor::issuance_problem)?,
        )
    } else {
        None
    };
    Ok((
        position,
        RecipientDeliveryContainer {
            deliveries,
            acknowledgement_token: token,
            lost: Some(false),
            limited: limited.then_some(true),
            next_cursor,
        },
    ))
}

fn account_unavailable() -> Box<arkret_wire::Problem> {
    Box::new(arkret_wire::Problem::from_code(
        "temporarily_unavailable",
        "Account global cut could not be proved",
    ))
}

#[cfg(test)]
pub(crate) async fn projection_record_visible_to_session(
    state: &AppState,
    event: &ProjectedEvent,
    session: Option<&SessionIdentityState>,
) -> bool {
    if !realm_event_visible_to_session(
        state,
        &event.realm_id,
        event.received_at,
        event.sender.as_deref(),
        session,
    )
    .await
    {
        return false;
    }
    let projection = state.projections().snapshot();
    let sidecar_id = match &event.event_kind {
        arkret_wire::EventKind::SidecarCreate => event
            .event_id
            .strip_prefix("ak:event:")
            .map(|event_token| format!("ak:sidecar:{event_token}")),
        arkret_wire::EventKind::SidecarContextAttach
        | arkret_wire::EventKind::AgentSidecarExchangeControl => event
            .payload
            .get("sidecar_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        // Remaining sidecar-bearing kinds are the MLS events, whose payloads
        // name the binding `governance_binding` (`mls_governance_binding` is a
        // profile / reason-code prefix, never a payload field).
        _ => crate::routing::mls::payload_fields::governance_binding(&event.payload)
            .and_then(|binding| binding.get("sidecar_id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    };
    if let Some(sidecar_id) = sidecar_id {
        return session.is_some_and(|session| {
            projection.sidecars.get(&sidecar_id).is_some_and(|sidecar| {
                session_actor(state, session).is_some_and(|actor| {
                    actor.as_account_id() == Some(&sidecar.controller_account_id)
                })
            })
        });
    }
    true
}

#[cfg(test)]
mod account_notification_tests {
    use super::*;

    #[test]
    fn typed_agent_approval_uses_discriminator_free_notification_delta() {
        let delta =
            arkret_models_collaboration::sync_frames::account_subscribe::NotificationDelta::try_new(
                arkret_models_collaboration::objects::read_receipts::NotificationIdentity::AgentApproval(
                    arkret_wire::NotificationId::new(
                        "ak:notification:019fa1ef-00ee-77e0-9f06-2f2d36bf2475".to_owned(),
                    )
                    .expect("test notification id"),
                ),
                arkret_models_collaboration::sync_frames::account_subscribe::NotificationDeltaAction::Upsert,
                Some(
                    arkret_models_collaboration::sync_frames::account_subscribe::NotificationData::AgentRuntimeApproval(
                        arkret_models_collaboration::account_subscribe_projections::AgentRuntimeApprovalNotificationData {
                            approval_request_id: arkret_models_collaboration::account_subscribe_projections::AgentRuntimeApprovalRequestId::new(
                                "agent_runtime_approval:019fa1ef-00ee-77e0-9f06-2f1d9ed5e3fa",
                            )
                            .unwrap(),
                            agent_id: arkret_wire::DidCoreId::new(
                                "ak:did_core:web:agent.example".to_owned(),
                            )
                            .expect("test Agent core id"),
                            requested_at: "2026-07-27T04:57:02.959Z"
                                .parse()
                                .expect("test requested_at"),
                            expires_at: "2026-07-27T05:07:02.959Z"
                                .parse()
                                .expect("test expires_at"),
                        },
                    ),
                ),
            )
            .expect("typed Agent approval must be valid");
        let wire = serde_json::to_value(delta).expect("NotificationDelta must serialize");

        assert!(wire.get("notification_kind").is_none());
        assert!(wire["data"].get("kind").is_none());
        assert_eq!(wire.get("action").and_then(Value::as_str), Some("upsert"));
    }
}

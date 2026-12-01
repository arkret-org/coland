//! A current paired replacement reads its frozen personal originals and its
//! own addressed grant under the native credential and handoff guard.
use arkret_event_draft::EventPayloadExt as _;
use arkret_wire::{
    CommittedEventView, EventKind, ScopeRef, StreamScanDirection, StreamScanRequestBody,
    StreamScanResponseBody,
};

use super::*;

async fn prepared(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    operation: &'static str,
) -> PersistenceResult<Option<(Box<episodes::QualifiedEpisode>, Scope)>> {
    let Some(endpoint) = &input.agent_endpoint else {
        return Ok(None);
    };
    let Some((episodes::EpisodeRead::Qualified(mut episode), scope)) =
        qualify(pool, input, &endpoint.authorization_ref.event_id, operation).await?
    else {
        return Ok(None);
    };
    if episode.value.state != arkret_models_crypto::ContentRecoveryPreparationState::Prepared
        || episode.value.pcr_cut.stream_ref.realm_id() != &endpoint.pcr_realm_id
        || recovery_inventory::verified_episode_inventory(
            &mut episode,
            &endpoint.authorization_ref.event_id,
        )
        .await?
        .is_none()
    {
        episode.held.finish().await?;
        return Ok(None);
    }
    Ok(Some((episode, scope)))
}

pub(in super::super::super) async fn history_page(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    request: &StreamScanRequestBody,
) -> PersistenceResult<HumanPcrHistoryRead<StreamScanResponseBody>> {
    let Some(endpoint) = &input.agent_endpoint else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if request.realm_id != endpoint.pcr_realm_id
        || request.stream_ref.scope_ref() != ScopeRef::realm(request.realm_id.clone())
        || !matches!(
            request.stream_ref,
            arkret_wire::CommitStreamRef::Realm { .. }
        )
    {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    let Some((mut episode, scope)) =
        prepared(pool, input, ServiceOperationId::SELF_REALM_READ_STREAMS_V1).await?
    else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let cut = &episode.value.pcr_cut;
    let mut bounded = request.clone();
    if let StreamScanDirection::Before(cursor) = request.direction {
        let end = cut
            .stream_position
            .checked_add(1)
            .ok_or_else(|| unavailable("invalid PCR cut"))?;
        bounded.direction = StreamScanDirection::Before(Some(cursor.map_or(end, |p| p.min(end))));
    }
    let mut page =
        crate::authority_commit::stream_page_in_connection(episode.held.connection(), &bounded)
            .await?;
    if matches!(bounded.direction, StreamScanDirection::After(_)) {
        page.committed_events
            .retain(|v| v.commit().stream_position <= cut.stream_position);
        if page
            .committed_events
            .last()
            .is_none_or(|v| v.commit().stream_position == cut.stream_position)
        {
            page.truncated = false;
        }
    }
    if page
        .readable_floor
        .as_ref()
        .is_none_or(|f| f.oldest_position != 0)
        || page.committed_events.iter().any(|v| {
            !matches!(v, CommittedEventView::Full(_))
                || v.commit().stream_ref != cut.stream_ref
                || (v.commit().stream_position == cut.stream_position
                    && v.commit().commit_id != cut.commit_id)
        })
    {
        return Err(unavailable("Agent PCR original prefix is unavailable"));
    }
    page.validate_for_request(request).map_err(unavailable)?;
    episode.held.probe().await?;
    Ok(scope.guard(crate::pcr_history_read::guarded(
        episode.held,
        episode.expires_at,
        page,
    )))
}

pub(in super::super::super) async fn history_event(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    reference: &EventId,
) -> PersistenceResult<HumanPcrHistoryRead<CommittedEventView>> {
    let Some((mut episode, scope)) = prepared(
        pool,
        input,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    )
    .await?
    else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let conn = episode.held.connection();
    let cut = &episode.value.pcr_cut;
    let Some(original) =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, reference).await?
    else {
        episode.held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if original.commit.stream_ref != cut.stream_ref {
        episode.held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    if original.event.realm_id != *cut.stream_ref.realm_id()
        || original.commit.realm_id != original.event.realm_id
        || original.event.event_id != *reference
        || original.commit.event_ref != *reference
    {
        return Err(unavailable("Agent PCR original coordinates differ"));
    }
    if original.commit.stream_position > cut.stream_position {
        let recipient = &episode.value.replacement;
        if original.event.kind != EventKind::MlsHistoryGrant {
            // Only the replacement's own accepted recovery receipts are
            // readable beyond the frozen prefix through this private lane.
            let own = match original.event.kind {
                EventKind::MlsHistoryRequest => {
                    original
                        .event
                        .as_mls_history_request()
                        .map_err(unavailable)?
                        .recipient
                        == *recipient
                }
                EventKind::MlsHistoryRecovery => {
                    original
                        .event
                        .as_mls_history_recovery()
                        .map_err(unavailable)?
                        .replacement
                        == *recipient
                }
                EventKind::MlsCommit => original
                    .event
                    .as_mls_commit()
                    .map_err(unavailable)?
                    .recovery_binding()
                    .is_some_and(|b| b.replacement == *recipient),
                _ => false,
            };
            if !own
                || original.event.actor_id != recipient.actor_id
                || original.event.executed_by.is_some()
                || original.event.authorization_ref.is_some()
            {
                episode.held.finish().await?;
                return Ok(HumanPcrHistoryRead::NotApplicable);
            }
            crate::security_transactions::recovery_checkpoint::verify_replacement_signature(
                &original.event,
                recipient,
            )?;
        } else {
            let grant = original.event.as_mls_history_grant().map_err(unavailable)?;
            let owner = original
                .event
                .executed_by
                .as_ref()
                .and_then(|a| a.as_account_id())
                .ok_or_else(|| unavailable("missing Agent grant custodian"))?;
            if &grant.recipient != recipient || original.event.actor_id != recipient.actor_id {
                return Err(unavailable(
                    "Agent grant is not addressed to this current runtime",
                ));
            }
            let custody =
                crate::pcr_history_read::custody::resolve(conn, owner, &original.event.realm_id)
                    .await?
                    .ok_or_else(|| unavailable("Agent grant has no current custodian"))?;
            let group = crate::mls_group_current_states::locked_group(
                conn,
                &crate::mls_group_current_states::scope_key(&original.event.scope_ref)?,
            )
            .await?
            .ok_or_else(|| unavailable("Agent grant group is unavailable"))?;
            let request = crate::committed_disclosure::accepted_full_event_in_connection(
                conn,
                &grant.recipient_key_event_ref,
            )
            .await?
            .ok_or_else(|| unavailable("Agent grant request is unavailable"))?;
            let body = request
                .event
                .as_mls_history_request()
                .map_err(unavailable)?;
            grant
                .validate_for_request(&request.event.event_id, &body)
                .map_err(unavailable)?;
            body.validate_at(request.event.created_at, Utc::now())
                .map_err(unavailable)?;
            if request.event.scope_ref != original.event.scope_ref
                || !crate::content_history_admission::own_agent_recipient(
                    conn,
                    &request.event,
                    recipient,
                    &group.value,
                    &custody.agent.station_id,
                )
                .await?
            {
                return Err(unavailable("Agent grant is no longer readable at this cut"));
            }
            episode.expires_at = episode.expires_at.min(custody.expires).min(body.expires_at);
        }
    }
    episode.held.probe().await?;
    Ok(scope.guard(crate::pcr_history_read::guarded(
        episode.held,
        episode.expires_at,
        CommittedEventView::Full(original),
    )))
}

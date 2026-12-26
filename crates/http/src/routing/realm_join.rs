//! Realm join preparation and post-admission bootstrap on the current v1 carriers.

use arkret_models_kernel::governance::membership_invite::{
    MembershipPayload, MembershipPayloadState,
};
use arkret_models_kernel::governance::realm_join_intake::{
    PeerRealmJoinBootstrapOutcome, PeerRealmJoinBootstrapRequestBody,
    PeerRealmJoinBootstrapResponseBody, SelfRealmJoinPrepareRequestBody,
    SelfRealmJoinPrepareResponseBody,
};
use arkret_wire::{
    ActorId, Base64UrlString, EventKind, RealmAuthorityBundleRequestBody, StreamRef,
};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::prelude::*;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
mod authority;
mod preview;

pub(crate) use authority::{
    LocatedRealmAuthority, insert_historical_method_key, resolve_verified_authority,
    resolve_verified_authority_of_service, verified_keys as verified_bundle_keys,
    verify_served_bundle,
};

pub(super) fn self_router() -> Router {
    Router::new()
        .push(Router::with_path("realm-joins/preview").post(preview::self_preview))
        .push(Router::with_path("realm-joins/prepare").post(prepare))
}

pub(super) fn peer_router() -> Router {
    Router::new()
        .push(Router::with_path("realm-joins/preview").post(preview::peer_preview))
        .push(Router::with_path("realm-joins/bootstrap").post(peer_bootstrap))
}

fn invalid_request(error: impl std::fmt::Display) -> AppError {
    AppError::param_invalid(error.to_string())
}

fn unavailable(error: impl std::fmt::Display) -> AppError {
    AppError::internal(format!("Realm authority evidence unavailable: {error}"))
}

pub(crate) fn nonce_for_request(
    request_id: &arkret_wire::RequestId,
) -> Result<Base64UrlString, AppError> {
    // Both Stations bind the fixed-width challenge to the complete unique
    // request. UUID text is not a 32-octet authority nonce.
    Base64UrlString::new(arkret_canonical::base64url_encode(
        arkret_canonical::sha256_bytes(request_id.as_str().as_bytes()),
    ))
    .map_err(invalid_request)
}

#[cfg(test)]
mod request_nonce_tests {
    use super::*;

    #[test]
    fn authority_nonce_binds_the_complete_request_at_the_registered_width() {
        let first: arkret_wire::RequestId = "ak:request:01904100-0000-7000-8000-000000000001"
            .parse()
            .unwrap();
        let second: arkret_wire::RequestId = "ak:request:01904100-0000-7000-8000-000000000002"
            .parse()
            .unwrap();
        let nonce = nonce_for_request(&first).unwrap();
        assert_eq!(nonce.as_str().len(), 43);
        assert_eq!(
            arkret_canonical::base64url_decode(nonce.as_str())
                .unwrap()
                .len(),
            32
        );
        assert_eq!(nonce, nonce_for_request(&first).unwrap());
        assert_ne!(nonce, nonce_for_request(&second).unwrap());
        arkret_wire::RealmAuthorityBundleRequestBody {
            realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [1; 32],
            )),
            nonce,
        }
        .validate()
        .unwrap();
    }
}

/// This Station's own nonce-bound bundle for a Realm it currently governs.
/// A Realm governed elsewhere fails here, so the result is never a claim of
/// authority this Station does not hold.
pub(crate) async fn local_authority_bundle(
    state: &AppState,
    realm_id: &arkret_wire::RealmId,
    nonce: &Base64UrlString,
) -> Result<arkret_wire::RealmAuthorityBundle, AppError> {
    if let Some(current) = state
        .authority_commits()
        .current_authority(realm_id)
        .await
        .map_err(unavailable)?
        && current.service_id != state.service_core_id()
    {
        // A known former governor remains a locator after a planned handoff.
        // Relay the new governor's nonce-bound original; never sign a cached
        // assertion or treat the old Station's route as current authority.
        let bundle = authority::fetch_authority_bundle_of_service(
            state,
            realm_id,
            &current.service_id,
            nonce,
        )
        .await?;
        let located = authority::verify_served_bundle(state, bundle, nonce).await?;
        let verified = located.current_authority();
        if verified.realm_id != *realm_id
            || verified.generation < current.generation
            || (verified.generation == current.generation && verified != current)
        {
            return Err(unavailable(
                "relayed authority conflicts with the observed governing cut",
            ));
        }
        return Ok(located.bundle);
    }
    let route =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?;
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(unavailable)?;
    state
        .authority_commits()
        .authority_bundle(
            &RealmAuthorityBundleRequestBody {
                realm_id: realm_id.clone(),
                nonce: nonce.clone(),
            },
            &state.service_core_id(),
            route,
            verification_method,
            state.station_signing_key().as_ref(),
            crate::wire::now(),
        )
        .await
        .map_err(|error| match error {
            coland_services::ServiceError::NotFound(_) => {
                AppError::not_found("Realm authority not found")
            }
            other => unavailable(other),
        })
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "ak.self.realm_join.command.prepare.v1"))]
async fn prepare(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SelfRealmJoinPrepareResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = AuthArgs.authenticated_session(state, req).await?;
    let account_id = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if account_id.station_id != state.service_core_id() {
        return Err(AppError::not_found("Realm join preparation not found"));
    }
    let body = req
        .parse_json::<SelfRealmJoinPrepareRequestBody>()
        .await
        .map_err(invalid_request)?;
    body.validate().map_err(invalid_request)?;
    let started = tokio::time::Instant::now();
    let outcome = prepare_at_governor(state, account_id, body).await;
    tokio::time::sleep_until(started + preview::PEER_PREVIEW_TIMING_FLOOR).await;
    outcome
}

async fn prepare_at_governor(
    state: &AppState,
    account_id: arkret_wire::AccountId,
    body: SelfRealmJoinPrepareRequestBody,
) -> JsonResult<SelfRealmJoinPrepareResponseBody> {
    let revision = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "Realm governance revision unavailable"
        )
        .with_rejection_code("revision_unavailable")
    };
    let located = authority::resolve_join_target_authority(state, &body.target, &body.request_id)
        .await
        .map_err(|e| {
            if e.code == crate::error::ErrorCode::NotFound {
                preview::preview_not_found()
            } else {
                revision()
            }
        })?;
    let request =
        arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinPreviewRequestBody {
            request_id: body.request_id.clone(),
            realm_id: body.target.realm_id,
            requester_account_id: account_id,
            invite_id: body.target.invite_id,
            realm_invite_link_id: body.target.realm_invite_link_id,
            link_proof: body.link_proof,
            intent: Some(body.intent),
        };
    let governor = located.authority.current_service_id();
    let result = if *governor == state.service_core_id() {
        preview::governance_preview(state, &request).await
    } else {
        preview::request_peer_preview(state, governor, &request)
            .await
            .map(|answer| answer.preview)
    };
    let disclosed = result.map_err(|e| match e.code {
        crate::error::ErrorCode::NotFound | crate::error::ErrorCode::FailedPrecondition => e,
        _ => revision(),
    })?;
    if disclosed.governance_generation != located.current_authority().generation {
        return Err(revision());
    }
    // The verified current authority is the join intake state this Station
    // keeps: the applicant's exact signed Event is then forwarded to that
    // Station and nowhere else (join-policy.md §6).
    if located.authority.current_service_id() != &state.service_core_id() {
        state
            .authority_commits()
            .record_remote_authority(&located.current_authority(), &state.service_core_id())
            .await
            .map_err(unavailable)?;
    }
    let bundle = located.bundle;
    let outcome = SelfRealmJoinPrepareResponseBody {
        request_id: body.request_id,
        authority_bundle: bundle,
        mls_activated: disclosed.mls_activated,
    };
    json_ok(outcome)
}

#[handler]
#[tracing::instrument(skip_all, fields(op = "ak.peer.realm_join.read.bootstrap.v1"))]
async fn peer_bootstrap(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PeerRealmJoinBootstrapOutcome> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    crate::routing::events::peer::validate_peer_request(state, req, true).await?;
    let source_id = crate::routing::events::peer::source_id_from_request(req)?;
    let body = req
        .parse_json::<PeerRealmJoinBootstrapRequestBody>()
        .await
        .map_err(invalid_request)?;
    body.validate_selectors().map_err(invalid_request)?;
    if body.member_account_id.station_id.as_str() != source_id {
        return Err(AppError::not_found("Realm join bootstrap not found"));
    }
    if body.content_intent.is_some() {
        let outcome = state
            .content_authority()
            .governed_agent_content_intent(&body, &state.service_core_id())
            .await
            .map_err(|error| {
                if error.conflict_code().is_some() {
                    AppError::capability_denied("governed Agent content intent refused")
                } else {
                    unavailable(error)
                }
            })?;
        outcome.validate_binding(&body).map_err(unavailable)?;
        return json_ok(PeerRealmJoinBootstrapOutcome::Content(Box::new(outcome)));
    }
    let accepted = state
        .authority_commits()
        .committed_event_by_commit_id(&body.membership_commit_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| AppError::not_found("Realm join bootstrap not found"))?;
    let event = &accepted.event;
    let expected_stream = StreamRef::from_scope(&event.scope_ref, None).map_err(invalid_request)?;
    if event
        .require_realm_id()
        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
        != body.realm_id
        || accepted.commit.stream_ref != expected_stream
    {
        return Err(AppError::not_found("Realm join bootstrap not found"));
    }
    let member = ActorId::account(body.member_account_id.clone());
    // The membership Commit is the member's own join: its `ak.member.state{join}`
    // or, for a directed Invite, its `ak.invite.accept`.
    let joins_member = match event.kind {
        EventKind::MemberState => serde_json::to_value(&event.payload)
            .ok()
            .and_then(|payload| serde_json::from_value::<MembershipPayload>(payload).ok())
            .is_some_and(|payload| {
                payload.member_id == member && payload.membership == MembershipPayloadState::Join
            }),
        EventKind::InviteAccept | EventKind::RealmInviteLinkAccept => event.actor_id == member,
        _ => false,
    };
    if !joins_member {
        return Err(AppError::not_found("Realm join bootstrap not found"));
    }
    use arkret_models_kernel::governance::realm_join_intake::{
        PeerBootstrapFirst, PeerBootstrapPage,
    };

    use crate::routing::collection_cursor;
    let binding = serde_json::json!([
        "peer_bootstrap",
        body.request_id,
        body.realm_id,
        body.member_account_id,
        body.membership_commit_id,
    ]);
    let context = arkret_server::CursorBindingContext::new(
        source_id.to_string(),
        None,
        state.service_core_id(),
        arkret_server::cursor_filter_digest(&binding).map_err(collection_cursor::cursor_error)?,
    );
    let next = collection_cursor::resolve::<(arkret_wire::RealmSnapshotId, u64, String, usize)>(
        state,
        body.cursor.as_deref(),
        &context,
    )
    .await?;
    let invalid = || crate::app_error!(InvalidRequest, "bootstrap cut changed");
    let (created_at, marker) = if let Some(((id, generation, at, index), expiry)) = next {
        if body.snapshot_id.as_ref() != Some(&id) || body.governance_generation != Some(generation)
        {
            return Err(invalid());
        }
        (
            at.parse().map_err(|_| invalid())?,
            Some((id, generation, index, expiry)),
        )
    } else {
        (crate::wire::now(), None)
    };
    let snapshot = {
        // The member Station anchors its held stream on this snapshot: the
        // member's complete disclosure with the Realm stream floor at its own
        // join, which must still be its current membership (`federation.md`
        // §4.1.1, member Station bootstrap).
        let material = state
            .authority_commits()
            .member_station_bootstrap_material(
                &body.realm_id,
                &body.member_account_id,
                &body.membership_commit_id,
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| AppError::not_found("Realm join bootstrap not found"))?;
        if material.visible_stream_heads.is_empty() {
            return Err(unavailable("Realm stream head is unavailable"));
        }
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            &material,
            state
                .service_verification_method("station-signing")
                .map_err(unavailable)?,
            state.station_signing_key().as_ref(),
            created_at,
        )
        .map_err(unavailable)?
    };
    let id = snapshot.snapshot_id.clone();
    let generation = snapshot.governance_generation;
    if let Some((expected, g, index, expiry)) = marker {
        if id != expected || generation != g {
            return Err(invalid());
        }
        let pages = snapshot.compact_pages().map_err(unavailable)?;
        let next_cursor = if index + 1 < pages.len() {
            Some(
                collection_cursor::issue(
                    state,
                    context,
                    (&id, g, snapshot.created_at.to_string(), index + 1),
                    Some(expiry),
                    None,
                )
                .await?,
            )
        } else {
            None
        };
        let snapshot_page = arkret_wire::SnapshotPage {
            snapshot_id: id,
            page_index: index as u16,
            entries: pages.into_iter().nth(index).ok_or_else(invalid)?,
            next_cursor,
        };
        return json_ok(PeerRealmJoinBootstrapOutcome::Page(Box::new(
            PeerBootstrapPage {
                request_id: body.request_id,
                snapshot_page,
            },
        )));
    }
    let bundle =
        local_authority_bundle(state, &body.realm_id, &nonce_for_request(&body.request_id)?)
            .await?;
    let outcome = bootstrap_response(
        state,
        body.request_id,
        bundle,
        snapshot,
        &body.known_endpoint_bundle_refs,
    )
    .await?;
    let manifest =
        serde_json::from_value(serde_json::to_value(&outcome.snapshot).map_err(unavailable)?)
            .map_err(unavailable)?;
    let token = collection_cursor::issue(
        state,
        context,
        (
            &id,
            generation,
            outcome.snapshot.created_at.to_string(),
            0usize,
        ),
        None,
        None,
    )
    .await?;
    let first = PeerBootstrapFirst {
        request_id: outcome.request_id,
        authority_bundle: outcome.authority_bundle,
        producer_signer_fact: outcome.producer_signer_fact,
        endpoint_auth_bundles: outcome.endpoint_auth_bundles,
        snapshot: arkret_wire::SnapshotFirst {
            manifest,
            page: None,
            next_cursor: Some(token),
        },
    };
    if serde_json::to_vec(&first).map_err(unavailable)?.len() > 8 * 1024 * 1024 {
        return Err(unavailable("bootstrap evidence exceeds budget"));
    }
    json_ok(PeerRealmJoinBootstrapOutcome::Snapshot(Box::new(first)))
}

async fn bootstrap_response(
    state: &AppState,
    request_id: arkret_wire::RequestId,
    bundle: arkret_wire::RealmAuthorityBundle,
    snapshot: arkret_wire::RealmStateSnapshot,
    known: &[arkret_wire::EndpointBundleRef],
) -> Result<PeerRealmJoinBootstrapResponseBody, AppError> {
    let revision = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "Realm Genesis admission evidence unavailable"
        )
        .with_rejection_code("revision_unavailable")
    };
    let producer_signer_fact = state
        .authority_commits()
        .producer_signer_fact(&bundle.genesis_event, &bundle.genesis_commit)
        .await
        .map_err(|_| revision())?;
    let mut endpoint_auth_bundles = Vec::new();
    if let Some(id) = producer_signer_fact
        .as_ref()
        .and_then(|f| f.user_bundle_ref())
    {
        // A cache claim only suppresses disclosure, never the governor's
        // obligation to retain and authenticate the original admission bytes.
        let entry = state
            .persistence()
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(id)
            .await
            .map_err(|_| revision())?;
        entry.validate_content_address().map_err(|_| revision())?;
        if &entry.endpoint_bundle_ref != id {
            return Err(revision());
        }
        if !known.contains(id) {
            endpoint_auth_bundles.push(entry);
        }
    }
    let outcome = PeerRealmJoinBootstrapResponseBody {
        request_id,
        authority_bundle: bundle,
        producer_signer_fact,
        endpoint_auth_bundles,
        snapshot,
    };
    outcome.genesis_original().map_err(|_| revision())?;
    outcome
        .validate_genesis_endpoint_evidence(known)
        .map_err(|_| revision())?;
    Ok(outcome)
}

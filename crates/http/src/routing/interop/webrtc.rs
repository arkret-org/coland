//! RTC media handlers.
//!
//! Surfaces:
//! - `POST /_arkret/self/calls/ice-configurations/resolve` (TURN / STUN list)
//! - `POST /_arkret/self/calls/media-tokens/issue` (media token exchange)
//!
//! - `POST /_arkret/peer/calls/media-tokens/issue` (home Station exchange at the assigned issuer)
//!
//! All three are stateless with
//! respect to any ephemeral signaling session: the media token issuer reads the
//! independent durable focus and moderation cells; ICE
//! config is a transport-layer
//! discovery surface bound to the authenticated `(actor, device)`. STUN/TURN
//! URLs, credential TTLs, and the optional TURN shared secret are
//! operator-configurable via `AppConfig::ice`.

#[cfg(feature = "conformance-harness")]
mod release_probe;

use arkret_canonical::Timestamp;
use arkret_identifiers::{CallId, DeviceId, RealmId};
use arkret_models_collaboration::objects::media::{
    ArkretNativeMediaBackendToken, ArkretNativeMediaPermissions, ArkretNativeMediaTokenPayload,
    ConsentAdmissionCut, MediaBackendToken, MediaIceConfigurationRequestBody,
    MediaIceConfigurationResponseBody, MediaIceCredentialType, MediaIceMode, MediaIceServer,
};
#[cfg(test)]
use arkret_models_kernel::events_payloads::realm::RealmMediaServicePayload;
use arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue;
use arkret_models_kernel::objects::media_types::MediaBackendKind;
use arkret_wire::{CapabilityActionId, DidUrl, XExtensionMap};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::identity::SessionIdentityState as SessionRecord;
use ed25519_dalek::Signer as _;
use jiff::SignedDuration;
use salvo::extract::JsonBody;
use salvo::http::HeaderValue;
use salvo::prelude::*;
use serde_json::{Value, json};

use super::{hmac_sha256, now, validate_device_id};
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::{
    CallMediaParticipantBinding, CallMediaTokenExchangeRequestBody,
    CallMediaTokenExchangeResponseBody,
};

/// Spec-canonical RTC media surface. Mounted under the `self` trust segment by
/// `interop::router()` so the only spec-registered media paths resolve at
/// `/_arkret/self/calls/ice-configurations/resolve` and `/_arkret/self/calls/media-tokens/issue`
/// (see `contract-registry.json` / the OpenAPI binding). Call signalling travels
/// encrypted inside the Signal Extension; the durable call model is the
/// composite call-cell state model. Token/ICE authz and focus/ban read the
/// independent durable cells directly.
pub(super) fn protocol_router() -> Router {
    Router::new()
        // Home Station ICE config (`/_arkret/self/calls/ice-configurations/resolve`).
        .push(Router::with_path("calls/ice-configurations/resolve").post(arkret_ice_config))
        // media token exchange (`/_arkret/self/calls/media-tokens/issue`).
        .push(Router::with_path("calls/media-tokens/issue").post(arkret_rtc_token))
}

pub(crate) const LIVEKIT_ADMISSION_PATH: &str = "/_coland/media/livekit/admission";

pub(super) fn livekit_admission_router() -> Router {
    Router::with_path(LIVEKIT_ADMISSION_PATH.trim_start_matches("/_coland/"))
        .post(livekit_admission)
}

pub(crate) fn authenticated_livekit_admission(req: &Request, state: &AppState) -> bool {
    authenticated_cluster(req, state).is_some()
}

struct ExecutionScope<'a>(Option<(&'a str, &'a str)>);

fn authenticated_cluster<'a>(req: &Request, state: &'a AppState) -> Option<ExecutionScope<'a>> {
    use subtle::ConstantTimeEq as _;
    let token = req
        .headers()
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    let matches = |expected: &str| bool::from(token.as_bytes().ct_eq(expected.as_bytes()));
    let config = state.config();
    if config.livekit_foci.is_empty() {
        return matches(config.livekit.admission_token.as_deref()?).then_some(ExecutionScope(None));
    }
    config.livekit_foci.iter().find_map(|(focus, entry)| {
        let expected = entry.admission_token.as_deref()?;
        matches(expected).then_some(ExecutionScope(Some((
            focus.as_str(),
            entry.execution_connect_url.as_deref()?,
        ))))
    })
}

fn livekit_execution_url(connect_url: &str) -> Option<url::Url> {
    let mut url = url::Url::parse(connect_url).ok()?;
    let scheme = match (url.scheme(), url.host()) {
        ("wss", _) => "https",
        ("ws", Some(url::Host::Ipv4(address))) if address.is_loopback() => "http",
        ("ws", Some(url::Host::Ipv6(address))) if address.is_loopback() => "http",
        _ => return None,
    };
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    url.set_scheme(scheme).ok()?;
    url.set_path("/_arkret_media/exact_track");
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

async fn livekit_transport(
    url: url::Url,
    development: bool,
) -> Result<(url::Url, reqwest::Client), String> {
    if !development && url.scheme() != "https" {
        return Err("LiveKit execution requires TLS".into());
    }
    tokio::task::spawn_blocking(move || {
        crate::security::validate_http_url_for_egress_with_pinned_client(
            url.as_str(),
            "livekit_media_control",
            development,
            std::time::Duration::from_secs(2),
        )
    })
    .await
    .map_err(|_| "LiveKit resolution interrupted".to_owned())?
}

pub(crate) async fn prepare_verified_livekit_stop(
    state: &AppState,
    event: &arkret_wire::Event,
) -> coland_services::ServiceResult<Option<coland_storage::VerifiedLiveKitStop>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    use arkret_models_collaboration::events_payloads::call::{
        CallModerationDelta, CallStatePayload,
    };
    use coland_services::ServiceError;
    if event.kind != arkret_wire::EventKind::CallState {
        return Ok(None);
    }
    let payload: CallStatePayload = serde_json::from_value(serde_json::json!(&event.payload))
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let Some(CallModerationDelta::StopTrack {
        actor_id,
        endpoint,
        track_id,
        media,
    }) = payload.moderation_delta
    else {
        return Ok(None);
    };
    let Some(cut) = state
        .authority_commits()
        .call_current_cut(&event_realm_id, &payload.call_id, &event.actor_id)
        .await?
    else {
        return Ok(None);
    };
    let Some(focus) = cut.focus.and_then(|focus| focus.session_focus) else {
        return Ok(None);
    };
    let Some(livekit) = state.config().livekit_for(focus.as_str()) else {
        return Ok(None);
    };
    let (Some(connect), Some(secret)) = (&livekit.execution_connect_url, &livekit.admission_token)
    else {
        return Ok(None);
    };
    let Some(url) = livekit_execution_url(connect) else {
        return Ok(None);
    };
    let configured = state
        .authority_commits()
        .realm_media_service_current(&event_realm_id)
        .await?;
    if !configured.is_some_and(|value| {
        value.foci.iter().any(|entry| {
            entry.focus_id.as_str() == focus.as_str()
                && entry.focus_kind == MediaBackendKind::Livekit
                && entry.connect_url.as_str() == connect
        })
    }) {
        return Ok(None);
    }
    let Some((participant, joined)) = cut.participants.iter().find(|(participant, _)| {
        participant.actor_id == actor_id
            && participant.endpoint == endpoint
            && participant.focus_id.as_deref() == Some(focus.as_str())
    }) else {
        return Err(ServiceError::Conflict(
            "capability_denied: LiveKit control target is not admitted".to_owned(),
        ));
    };
    let Some(identity) = participant.participant_id.as_ref() else {
        return Ok(None);
    };
    let room = coland_storage::livekit_room_name(
        event_realm_id.as_str(),
        payload.call_id.as_str(),
        focus.as_str(),
    );
    let (url, client) = livekit_transport(url, state.config().development_mode)
        .await
        .map_err(|_| {
            ServiceError::Conflict(
                "temporarily_unavailable: LiveKit control unavailable".to_owned(),
            )
        })?;
    let mut response = client
        .post(url)
        .header("X-Arkret-Execution-Token", secret)
        .json(
            &json!({"room":room,"identity":identity,"participant_sid":"",
            "track_sid":track_id,"source":media,"operation":"verify"}),
        )
        .send()
        .await
        .map_err(|_| {
            ServiceError::Conflict(
                "temporarily_unavailable: LiveKit control unavailable".to_owned(),
            )
        })?;
    if !response.status().is_success() {
        return Ok(None);
    }
    #[derive(serde::Deserialize)]
    struct VerifiedPublication {
        participant_sid: String,
        capture_ids: Vec<String>,
    }
    let mut payload = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        ServiceError::Conflict("temporarily_unavailable: LiveKit proof interrupted".into())
    })? {
        if payload.len() + chunk.len() > 32768 {
            return Ok(None);
        }
        payload.extend_from_slice(&chunk);
    }
    let proof = serde_json::from_slice::<VerifiedPublication>(&payload).map_err(|_| {
        ServiceError::Conflict(
            "temporarily_unavailable: LiveKit control proof unavailable".to_owned(),
        )
    })?;
    if !proof.participant_sid.starts_with("PA_")
        || proof.participant_sid.len() > 128
        || proof.capture_ids.is_empty()
        || proof.capture_ids.len() > 16
        || proof
            .capture_ids
            .iter()
            .any(|cid| cid.is_empty() || cid.len() > 256)
    {
        return Ok(None);
    }
    Ok(Some(coland_storage::VerifiedLiveKitStop {
        event_id: event.event_id.clone(),
        realm_id: event_realm_id.clone(),
        focus_id: focus.to_string(),
        connect_url: connect.clone(),
        room,
        participant_id: identity.clone(),
        participant_sid: proof.participant_sid,
        join_commit_id: joined.commit_id.clone(),
        track_sid: track_id,
        capture_ids: proof.capture_ids,
        media,
    }))
}

pub fn spawn_livekit_control_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if state.config().livekit_foci.is_empty()
            && state.config().livekit.admission_token.is_none()
        {
            return;
        }
        let governor = state.service_core_id();
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(500));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if state.is_draining() {
                return;
            }
            let Ok(intents) = state
                .authority_commits()
                .claim_livekit_stops(&governor)
                .await
            else {
                continue;
            };
            for intent in intents {
                if state.is_draining() {
                    return;
                }
                let Some(settings) = state.config().livekit_for(&intent.focus_id) else {
                    continue;
                };
                let (Some(connect), Some(secret)) =
                    (&settings.execution_connect_url, &settings.admission_token)
                else {
                    continue;
                };
                let Some(url) = livekit_execution_url(connect) else {
                    continue;
                };
                if intent.connect_url != *connect {
                    continue;
                }
                let Ok(Some(authority)) = state
                    .authority_commits()
                    .current_authority(&intent.realm_id)
                    .await
                else {
                    continue;
                };
                if authority.service_id != governor {
                    continue;
                }
                let Ok((target, client)) =
                    livekit_transport(url.clone(), state.config().development_mode).await
                else {
                    continue;
                };
                let response = client.post(target).header("X-Arkret-Execution-Token", secret)
                    .json(&json!({"room":intent.room,"identity":intent.participant_id,"participant_sid":intent.participant_sid,
                        "track_sid":intent.track_sid,"source":intent.media,"operation":"stop"}))
                    .send().await;
                if response
                    .is_ok_and(|response| response.status() == reqwest::StatusCode::NO_CONTENT)
                {
                    let _ = state
                        .authority_commits()
                        .confirm_livekit_stop(&governor, &intent.event_id)
                        .await;
                }
            }
        }
    })
}

// Private LiveKit node callback. Its keys are defined by arkretPublishMedia
// in deploy/livekit, independently of the invitation wire contract.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveKitPublishMedia {
    audio: bool,
    screen: bool,
    video: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveKitAdmissionRequest {
    room: String,
    identity: String,
    media: LiveKitPublishMedia,
    #[serde(rename = "operation")]
    _operation: LiveKitAdmissionOperation,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum LiveKitAdmissionOperation {
    Join,
    Resume,
    Active,
}

#[handler]
async fn livekit_admission(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    use salvo::http::StatusCode;

    let state = depot.get_typed::<AppState>().expect("state injected");
    if state.config().livekit_foci.is_empty() && state.config().livekit.admission_token.is_none() {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    }
    let Some(cluster) = authenticated_cluster(req, state) else {
        res.status_code(StatusCode::UNAUTHORIZED);
        return;
    };
    let Ok(body) = req.parse_json::<LiveKitAdmissionRequest>().await else {
        res.status_code(StatusCode::BAD_REQUEST);
        return;
    };
    if body.identity.len() > 64 || body.room.len() != 24 || !body.room.starts_with("ak_call_") {
        res.status_code(StatusCode::BAD_REQUEST);
        return;
    }
    let result = state
        .authority_commits()
        .check_livekit_admission(
            cluster.0,
            &body.room,
            &body.identity,
            &arkret_models_collaboration::call_invitation::CallInvitationMedia {
                audio: body.media.audio,
                screen: body.media.screen,
                video: body.media.video,
            },
            &state.service_core_id(),
        )
        .await;
    match result {
        Ok(Some(retired_cids)) => {
            res.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            res.render(salvo::writing::Json(
                json!({ "retired_cids": retired_cids }),
            ));
        }
        Ok(None) => {
            res.status_code(StatusCode::FORBIDDEN);
        }
        Err(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
}

#[derive(Clone, Debug)]
struct IceConfigRequestContext {
    pub scope_ref: arkret_wire::ScopeRef,
    pub call_id: CallId,
    pub actor_id: arkret_wire::ActorId,
    pub endpoint: arkret_wire::EndpointId,
    pub turn_required: bool,
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.call.ice_configuration.read.resolve",
        summary = "Get media ICE configuration",
        tags("media")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.call.ice_configuration.read.resolve.v1")
)]
async fn arkret_ice_config(
    aa: AuthArgs,
    body: JsonBody<MediaIceConfigurationRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<MediaIceConfigurationResponseBody> {
    set_ice_config_cache_headers(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let body = body.into_inner();
    issue_ice_config(
        state,
        &session,
        IceConfigRequestContext {
            scope_ref: body.scope_ref,
            call_id: body.call_id,
            actor_id: body.actor_id,
            endpoint: body.endpoint,
            turn_required: matches!(body.mode, MediaIceMode::Turn),
        },
    )
    .await
}

async fn issue_ice_config(
    state: &AppState,
    session: &SessionRecord,
    body: IceConfigRequestContext,
) -> JsonResult<MediaIceConfigurationResponseBody> {
    let realm = body
        .scope_ref
        .require_realm_id()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let call_id = body.call_id.as_str();
    if call_id.is_empty() {
        return Err(AppError::param_missing("call_id is required"));
    }
    let device = media_device(&body.endpoint)?;
    let device_id = device.as_str();

    if !is_valid_webrtc_session_id(call_id) {
        return Err(AppError::param_invalid("invalid call_id"));
    }
    if body.actor_id
        != crate::routing::identity::session_actor::session_actor_from_credential(state, session)?
    {
        return Err(AppError::param_invalid(
            "actor_id must match the authenticated actor",
        ));
    }
    if validate_device_id(device_id).is_err() || device_id != session.require_human_device_id() {
        return Err(AppError::param_invalid(
            "device_id must match the authenticated device",
        ));
    }
    // `webrtc-signaling.md` §4 — ICE config is a transport-layer discovery
    // surface bound to the authenticated `(actor, device)`. It precedes the
    // `ak.call.state` roster (a caller fetches TURN/STUN before it has
    // committed its participant row, and the callee fetches it while the call
    // is still ringing), so call existence MUST NOT be enforced here. The only
    // authorization gate is realm membership; the per-call ban gate lives on
    // the media token issuer, not on ICE discovery.
    if !state
        .authority_commits()
        .accepted_current_member_joined(realm, &body.actor_id)
        .await
        .map_err(|error| {
            crate::app_error!(
                TemporarilyUnavailable,
                format!("membership cut unavailable: {error}")
            )
        })?
    {
        return Err(AppError::capability_denied(
            "actor is not a joined member of the realm",
        ));
    }

    home_media_device_key(state, &body.actor_id, media_device(&body.endpoint)?).await?;
    let issued_at = now();
    let ttl_seconds: u32 = state.config().ice.ttl_seconds;
    let ice = &state.config().ice;
    let refresh_lead_seconds = ice.refresh_lead_seconds;
    let turn_required = body.turn_required || ice.relay_only;
    let mut ice_servers = Vec::new();
    if !turn_required && !ice.stun_urls.is_empty() {
        ice_servers.push(MediaIceServer {
            urls: ice.stun_urls.clone(),
            username: None,
            credential: None,
            credential_type: None,
        });
    }
    if !ice.turn_urls.is_empty() {
        let credential_expires_at = issued_at
            .checked_add(SignedDuration::from_secs(i64::from(ttl_seconds)))
            .ok_or_else(|| AppError::internal("ICE credential expiry overflow"))?;
        // `webrtc-signaling.md` §4.1 — the TURN pseudonym binds the fixed v1
        // `ice_bucket(issued_at)`. The bucket is derived from the signed issuance
        // time and is never repeated on wire.
        let ice_bucket = ice_bucket(issued_at);
        // `webrtc-signaling.md` §4.1 — REST-style (draft-uberti) TURN credential.
        // Each issuance has fresh private random input, including concurrent
        // refreshes within the same signed time bucket.
        let pseudonym = pairwise_turn_username(
            state,
            &body.scope_ref,
            call_id,
            &body.actor_id,
            &body.endpoint,
            ice_bucket,
        )?;
        let turn_username = format!("{}:{}", credential_expires_at.as_second(), pseudonym);
        // credential = base64( HMAC-SHA256(turn_shared_secret, username) ) — the
        // HMAC is taken over the full REST-style username (SHA256, never SHA1).
        let turn_credential = turn_rest_credential(state, &turn_username)?;
        let turn_server = MediaIceServer {
            urls: state.config().ice.turn_urls.clone(),
            username: Some(turn_username),
            credential: Some(turn_credential),
            credential_type: Some(MediaIceCredentialType::Password),
        };
        ice_servers.push(turn_server);
    }
    if ice_servers.is_empty() {
        return Err(crate::app_error!(
            TemporarilyUnavailable,
            "no ICE servers configured for the requested transport"
        ));
    }
    let response = MediaIceConfigurationResponseBody {
        scope_ref: body.scope_ref,
        call_id: body.call_id,
        actor_id: body.actor_id,
        endpoint: body.endpoint,
        ice_servers,
        ttl_ms: u64::from(ttl_seconds) * 1000,
        refresh_lead_ms: u64::from(refresh_lead_seconds) * 1000,
        issued_at,
        turn_required: Some(turn_required),
        constraints: None,
        next_retry_at: None,
        extensions: XExtensionMap::default(),
    };
    json_ok(response)
}

fn set_ice_config_cache_headers(res: &mut Response) {
    res.headers_mut().insert(
        "cache-control",
        HeaderValue::from_static("private, no-store"),
    );
    res.headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
}

/// `webrtc-signaling.md` §4.1 — v1 fixes the TURN pseudonym bucket at 300s.
const ICE_PSEUDONYM_BUCKET_SECONDS: u32 = 300;

/// Fixed v1 `ice_bucket(t) = floor(unix_seconds(t) / 300) * 300`.
fn ice_bucket(timestamp: Timestamp) -> Timestamp {
    let bucket = i64::from(ICE_PSEUDONYM_BUCKET_SECONDS);
    let floored = timestamp.as_second().div_euclid(bucket) * bucket;
    arkret_canonical::Timestamp::from_parts(floored, 0).unwrap_or(timestamp)
}

/// Issuer-private pairwise tag with a fresh 256-bit CSPRNG nonce per issuance.
/// The full Actor includes its Station; neither the nonce nor input is exposed.
fn pairwise_turn_username(
    state: &AppState,
    scope_ref: &arkret_wire::ScopeRef,
    call_id: &str,
    actor_id: &arkret_wire::ActorId,
    endpoint: &arkret_wire::EndpointId,
    ice_bucket: Timestamp,
) -> Result<String, AppError> {
    let secret = state.turn_pseudonym_key();
    let nonce = rand::random::<[u8; 32]>();
    let input = json!({
        "scope_ref": scope_ref,
        "call_id": call_id,
        "actor_id": actor_id,
        "endpoint": endpoint,
        "ice_bucket": ice_bucket,
        "media_service_id": state.service_id(),
        "nonce": URL_SAFE_NO_PAD.encode(nonce),
    });
    let canonical = arkret_canonical::canonical_json_bytes(&input)
        .map_err(|error| AppError::internal(format!("TURN pseudonym canonicalization: {error}")))?;
    let tag = hmac_sha256(secret.as_slice(), &canonical);
    Ok(format!(
        "ak_pseudonym_call_{}",
        URL_SAFE_NO_PAD.encode(&tag[..16])
    ))
}

/// `webrtc-signaling.md` §4.1 — REST-style (draft-uberti) TURN credential:
/// `credential = base64( HMAC-SHA256(turn_shared_secret, username) )`. The
/// HMAC is over the full `<expiry-unix>:<pseudonym>` username and uses SHA256
/// The credential is standard base64 (with padding),
/// matching what an external coturn expects.
///
/// `turn_shared_secret` comes from `state.config().ice.turn_shared_secret`
/// (`COLAND_TURN_SHARED_SECRET`). Outside development mode, a missing shared
/// secret fails closed; in development mode, a dedicated per-process ephemeral
/// secret (never the Station signing seed) is used.
fn turn_rest_credential(state: &AppState, username: &str) -> Result<String, AppError> {
    let secret: &[u8] = match state.config().ice.turn_shared_secret.as_deref() {
        Some(secret) => secret.as_bytes(),
        None if state.config().development_mode => state.dev_turn_shared_secret(),
        None => {
            return Err(crate::app_error!(
                TemporarilyUnavailable,
                "TURN shared secret is not configured",
            ));
        }
    };
    Ok(base64::engine::general_purpose::STANDARD.encode(hmac_sha256(secret, username.as_bytes())))
}

// ── media
// token exchange. Issues a backend_token + ParticipantBinding for a
// caller that already has a committed `ak.component.call.focus.v1` value.
//
// Wire-level checks implemented here:
//   - `focus_id` must equal the call's committed session_focus → `focus_mismatch` (MEDIA-2,
//     REDU-3).
//   - Focus selection is oldest-membership-wins; until the session_focus cell is wired through the
//     reducer, the handler derives the focus from the call participants and their latest
//     `foci_preferred[]` signal.
//   - Token TTL ≤ `MEDIA_TOKEN_TTL_MAX_SECS` (600s); default `MEDIA_TOKEN_TTL_SHOULD_SECS` (300s)
//     (MEDIA-1).
//   - `participant_binding.issuer_kid` resolves to the current `ak.realm.media_service.service_id`
//     epoch → `token_issuer_unauthorised` (MEDIA-1).

/// The `foci[].focus_kind` values this deployment can actually issue a token for.
///
/// `media-service-binding.md` §4 gives v1 a normative binding for `livekit` and
/// `arkret_native` only; `mediasoup`, `janus` and `moq_relay` are reserved
/// placeholders, and an unsupported type MUST fail closed with
/// `unknown_focus_type` rather than be handed to an invented envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MediaProviderKind {
    ArkretNative,
    LiveKit,
}

impl MediaProviderKind {
    fn parse(value: &str) -> Result<Self, AppError> {
        match value.trim() {
            "arkret_native" => Ok(Self::ArkretNative),
            "livekit" => Ok(Self::LiveKit),
            _ => Err(crate::app_error!(
                ParamInvalid,
                format!("media focus provider `{value}` has no normative v1 binding"),
            )
            .with_reason_code(arkret_wire::ReasonCode::UNKNOWN_FOCUS_TYPE)),
        }
    }

    fn backend_kind(self) -> MediaBackendKind {
        match self {
            Self::ArkretNative => MediaBackendKind::ArkretNative,
            Self::LiveKit => MediaBackendKind::Livekit,
        }
    }
}

impl TryFrom<MediaBackendKind> for MediaProviderKind {
    type Error = AppError;

    fn try_from(value: MediaBackendKind) -> Result<Self, Self::Error> {
        match value {
            MediaBackendKind::ArkretNative => Ok(Self::ArkretNative),
            MediaBackendKind::Livekit => Ok(Self::LiveKit),
            MediaBackendKind::Mediasoup => Self::parse("mediasoup"),
            MediaBackendKind::Janus => Self::parse("janus"),
            MediaBackendKind::MoqRelay => Self::parse("moq_relay"),
        }
    }
}

#[derive(Clone, Debug)]
struct MediaProviderConfig {
    provider: MediaProviderKind,
    focus_id: String,
    token_endpoint: String,
    connect_url: String,
}

#[derive(Clone, Debug)]
pub(crate) struct MediaServiceEpoch {
    pub(crate) service_id: String,
    foci: Vec<MediaProviderConfig>,
}

impl MediaServiceEpoch {
    fn focus(&self, focus_id: &str) -> Option<&MediaProviderConfig> {
        self.foci.iter().find(|focus| focus.focus_id == focus_id)
    }
}

struct MediaTokenIssueRequestBody<'a> {
    focus: &'a MediaProviderConfig,
    /// Deployment-configured signing key DID URL of this media service. It is
    /// not a cell field: `media-service-binding.md` §3 anchors it by requiring
    /// its bare controller to equal a current-epoch `service_id`, which is
    /// checked before issuance.
    issuer_kid: &'a str,
    realm_id: &'a str,
    call_id: &'a str,
    // The backend token deliberately carries no long-term actor identity:
    // `media-service-binding.md` §3 keeps the SFU's view to
    // `participant_id`, a per-exchange pseudonym. The `(actor, device)`
    // pair is bound by the signed `participant_binding` the Arkret side
    // verifies, not by anything the backend receives.
    participant_id: &'a str,
    /// Publish intent derived from the request `desired_media` (LiveKit
    /// `video.canPublishSources`). `(audio, video, screen)`.
    desired_media: (bool, bool, bool),
    /// Whether the caller carries `ak.call.screen_share` (gates the
    /// `screen_share` publish source per `bindings/livekit.md` §5).
    allow_screen_share: bool,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

struct IssuedMediaToken {
    backend_token: MediaBackendToken,
    connect_url: String,
}

/// Per-provider signing material handed to a [`MediaTokenIssuer`]. The
/// ed25519 Station signing key signs the `arkret_native` / `mediasoup` envelopes;
/// LiveKit needs the deployment's API Key/Secret to emit a real LiveKit
/// JWT (`bindings/livekit.md` §2).
struct MediaTokenSigningContext<'a> {
    station_signing_key: &'a ed25519_dalek::SigningKey,
    livekit: Option<&'a crate::config::LiveKitConfig>,
}

trait MediaTokenIssuer {
    fn issue(
        &self,
        request: &MediaTokenIssueRequestBody<'_>,
        ctx: &MediaTokenSigningContext<'_>,
    ) -> Result<IssuedMediaToken, AppError>;
}

struct ArkretNativeMediaIssuer;
struct LiveKitMediaIssuer;

impl MediaTokenIssuer for ArkretNativeMediaIssuer {
    fn issue(
        &self,
        request: &MediaTokenIssueRequestBody<'_>,
        ctx: &MediaTokenSigningContext<'_>,
    ) -> Result<IssuedMediaToken, AppError> {
        issue_arkret_native_backend_token(request, ctx.station_signing_key)
    }
}

impl MediaTokenIssuer for LiveKitMediaIssuer {
    fn issue(
        &self,
        request: &MediaTokenIssueRequestBody<'_>,
        ctx: &MediaTokenSigningContext<'_>,
    ) -> Result<IssuedMediaToken, AppError> {
        let config = ctx
            .livekit
            .ok_or_else(|| focus_unavailable_error("no LiveKit credentials for selected focus"))?;
        if config.admission_token.is_none()
            || config.execution_connect_url.as_deref() != Some(request.focus.connect_url.as_str())
        {
            return Err(focus_unavailable_error(
                "LiveKit execution is unavailable for the selected focus",
            ));
        }
        issue_livekit_backend_token(request, config)
    }
}

async fn handle_rtc_token_with_original(
    state: &AppState,
    device_signing_key: &arkret_models_collaboration::objects::media::MediaEndpointSigner,
    body: CallMediaTokenExchangeRequestBody,
    original: Option<Value>,
    peer_cut: Option<ConsentAdmissionCut>,
) -> JsonResult<CallMediaTokenExchangeResponseBody> {
    let body_realm_id = body
        .scope_ref
        .require_realm_id()
        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
        .clone();
    body.validate()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    if !is_valid_webrtc_session_id(body.call_id.as_str()) {
        return Err(AppError::param_invalid("invalid call_id"));
    }
    let call_id = body.call_id.clone();
    let actor_id = body.actor_id.clone();

    // Authz (`media-service-binding.md` §6 commit ordering) — the token issuer does NOT
    // depend on any ephemeral signaling session. Per `media-service-binding.md`
    // the client redeems the media token BEFORE it joins the durable
    // `ak.component.call.roster.v1` OR-Set. A token still requires accepted CallCreate;
    // neither a roster nor a transient session can replace that valid source. Authorization is the
    // conjunction of: (1) realm membership, (2) the `ak.call.join` capability, (3) not under
    // an actor-wide ban in the durable call moderation OR-Set.
    //
    // Membership and permission resources come from the accepted exact Call
    // scope. The final release rechecks this durable cut in its transaction.
    let call_cells = CallMediaCells::load(
        state,
        body_realm_id.as_str(),
        body.call_id.as_str(),
        &body.actor_id,
    )
    .await?;

    call_cells.accepted.as_ref().ok_or_else(|| {
        crate::app_error!(TemporarilyUnavailable, "accepted Call scope is unavailable")
    })?;
    let resource = body_realm_id.as_str();
    if !crate::authz::authorize(
        state,
        body_realm_id.as_str(),
        &body.actor_id,
        &[CapabilityActionId::CALL_JOIN],
        resource,
        now(),
    )
    .await?
    .allowed()
    {
        return Err(AppError::capability_denied(
            "actor lacks current Call join capability in the accepted scope",
        ));
    }
    // (3) `webrtc-signaling.md` §3a — a banned actor MUST NOT re-issue a join
    // token for this call's lifetime. The ban set is the durable
    // call moderation effective OR-Set; an absent cell carries
    // no bans (everyone passes).
    if call_cells.actor_is_banned(&body.actor_id) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "actor was removed from the call (ban) and cannot re-issue a join token",
        )
        .with_reason_code(arkret_wire::ReasonCode::CALL_PARTICIPANT_REMOVED));
    }
    let media_epoch = media_service_epoch_for_realm(state, body_realm_id.as_str()).await?;

    // MEDIA-2 — focus selection. A committed
    // `ak.component.call.focus.v1` value wins when present and `focus_id`
    // MUST match it (`focus_mismatch`). Absent a committed focus, the issuer
    // admits the requested `focus_id` as long as it is a legal focus within the
    // realm media_service epoch (oldest-membership-wins reduces to "any epoch
    // focus" once the ephemeral foci_preferred[] session is gone; the durable
    // committed focus remains the binding decision).
    let session_focus = session_focus_for_call(&call_cells, &media_epoch, body.focus_id.as_str())?;
    if body.focus_id != session_focus {
        return Err(crate::app_error!(
            FailedPrecondition,
            format!(
                "focus_id `{}` does not match committed session_focus `{}`",
                body.focus_id, session_focus
            ),
        )
        .with_reason_code(arkret_wire::ReasonCode::FOCUS_MISMATCH));
    }
    let focus = media_epoch.focus(&session_focus).ok_or_else(|| {
        focus_unavailable_error("selected focus is not present in media_service epoch")
    })?;
    // `media-service-binding.md` §3 — this deployment may only mint a token for
    // a focus whose declared `token_endpoint` is this service. The endpoint is
    // the §2.1 trust root a client anchors on, so issuing for a focus that
    // names somebody else would hand out a binding no client should accept.
    let issuer_kid = configured_media_issuer_kid(state);
    if !issuer_kid_belongs_to_service(&issuer_kid, &media_epoch.service_id) {
        return Err(token_issuer_unauthorised(format!(
            "configured media issuer_kid `{issuer_kid}` is not a key of media_service service_id `{}`",
            media_epoch.service_id
        )));
    }
    if !token_endpoint_is_local(&focus.token_endpoint, state) {
        return Err(token_issuer_unauthorised(format!(
            "focus `{}` declares token_endpoint `{}`, which is not this service",
            focus.focus_id, focus.token_endpoint
        )));
    }
    // MEDIA-1 — token TTL comes from deployment configuration, defaults to
    // 300s and is capped at the spec ceiling.
    let ttl_secs = state
        .config()
        .media
        .token_ttl_seconds
        .clamp(1, arkret_wire::MEDIA_TOKEN_TTL_MAX_SECS);
    let issued_at = now();
    let expires_at = issued_at + SignedDuration::from_secs(ttl_secs as i64);

    // `media-service-binding.md` §3 — participant_id is an SFU-local
    // handle that MUST NOT be a deterministic function of the public principal
    // tuple. Mint a fresh random `ak:rtc_participant:<uuidv7>` per token
    // exchange so the SFU cannot be linked back to (realm, call, actor, device)
    // by recomputing the id, and the wire form matches the schema pattern
    // `^ak:rtc_participant:<uuidv7>$`.
    let refresh = validate_token_join_context(
        state,
        device_signing_key,
        &body,
        &call_cells,
        original.as_ref(),
    )
    .await?;
    let participant_id =
        refresh.unwrap_or_else(|| arkret_identifiers::new_prefixed_uuid7("ak:rtc_participant:"));
    let signing_key = state.station_signing_key();
    // `bindings/livekit.md` §2/§5 — publish grants are derived from the
    // caller's `desired_media`. Absent the field we default to audio+video
    // (no screen): screen capture is an opt-in source gated by
    // `ak.call.screen_share`. Moderator force mute is unavailable in v1.
    let desired_media = body
        .desired_media
        .as_ref()
        .map(|media| {
            (
                media.audio.unwrap_or(true),
                media.video.unwrap_or(true),
                media.screen.unwrap_or(false),
            )
        })
        .unwrap_or((true, true, false));
    // `bindings/livekit.md` §5 — the `screen_share` publish source is gated by
    // a real `ak.call.screen_share` capability, not merely the presence of any
    // `capability_refs`. Resolve it against the projected grants so an actor
    // without the capability never receives a screen-share publish grant.
    let allow_screen_share = crate::authz::authorize(
        state,
        body_realm_id.as_str(),
        &body.actor_id,
        &[CapabilityActionId::CALL_SCREEN_SHARE],
        resource,
        now(),
    )
    .await?
    .allowed();
    if desired_media.2 && !allow_screen_share {
        return Err(crate::app_error!(
            MediaPermissionDenied,
            "screen publish requires its current capability",
        ));
    }
    let issue_request = MediaTokenIssueRequestBody {
        focus,
        issuer_kid: &issuer_kid,
        realm_id: body_realm_id.as_str(),
        call_id: body.call_id.as_str(),
        participant_id: &participant_id,
        desired_media,
        allow_screen_share,
        issued_at,
        expires_at,
    };
    let signing_ctx = MediaTokenSigningContext {
        station_signing_key: &signing_key,
        livekit: state.config().livekit_for(&focus.focus_id),
    };
    let issued_token =
        media_token_issuer_for(focus.provider).issue(&issue_request, &signing_ctx)?;

    let issuer_kid = DidUrl::new(issuer_kid).map_err(|error| {
        token_issuer_unauthorised(format!(
            "configured media issuer_kid is not a verification-method DID URL: {error}"
        ))
    })?;
    let mut outcome = CallMediaTokenExchangeResponseBody {
        focus_id: body.focus_id.clone(),
        backend_kind: focus.provider.backend_kind(),
        connect_url: issued_token.connect_url,
        backend_token: issued_token.backend_token,
        participant_id: participant_id.clone(),
        participant_binding: CallMediaParticipantBinding {
            expires_at,
            issuer_kid,
            signature: "A".repeat(86),
        },
        expires_at,
        scope_ref: body.scope_ref.clone(),
        call_id,
        actor_id: actor_id.clone(),
        endpoint: body.endpoint.clone(),
        media: arkret_models_collaboration::call_invitation::CallInvitationMedia {
            audio: desired_media.0,
            video: desired_media.1,
            screen: desired_media.2,
        },
    };
    outcome
        .validate()
        .map_err(|error| AppError::internal(error.to_string()))?;
    let signing_input = arkret_signatures::media::participant_binding_signing_input(
        &arkret_signatures::media::ParticipantBindingContext::from_outcome(&outcome),
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    outcome.participant_binding.signature =
        URL_SAFE_NO_PAD.encode(signing_key.sign(&signing_input).to_bytes());
    // The token is prepared privately. This is its final, outstanding release cut.
    #[cfg(feature = "conformance-harness")]
    release_probe::pause(state, &body).await?;
    let consent_cut = if peer_cut.is_some() {
        peer_cut
    } else {
        crate::routing::call_admission::media_admission(state, &body, &state.service_core_id())
            .await?
    };
    let release_allowed = state
        .authority_commits()
        .check_call_media_release(&body, &state.service_core_id())
        .await
        .map_err(|error| {
            let message = error.to_string();
            if message.starts_with(arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE) {
                crate::app_error!(FailedPrecondition, message)
                    .with_reason_code(arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE)
            } else if message
                .starts_with(arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED)
            {
                crate::app_error!(FailedPrecondition, message).with_reason_code(
                    arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED,
                )
            } else {
                crate::app_error!(TemporarilyUnavailable, message)
            }
        })?;
    if !release_allowed {
        return Err(crate::app_error!(
            FailedPrecondition,
            "media permission or accepted leg changed before token release"
        ));
    }
    validate_media_cut(&body, consent_cut.as_ref())?;
    let release = now();
    if !arkret_wire::ProtocolTimeToleranceScenario::MediaToken
        .accepts_window(issued_at, expires_at, release)
        || matches!(&body.join_context,arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent)
            if !arkret_wire::ProtocolTimeToleranceScenario::CallVoluntary.accepts_window(intent.created_at,intent.expires_at,release))
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "media token or intent expired before release"
        ));
    }
    json_ok(outcome)
}

async fn validate_token_join_context(
    state: &AppState,
    device_signing_key: &arkret_models_collaboration::objects::media::MediaEndpointSigner,
    body: &CallMediaTokenExchangeRequestBody,
    cells: &CallMediaCells,
    original: Option<&Value>,
) -> Result<Option<String>, AppError> {
    use arkret_models_collaboration::call_invitation::*;
    let invalid = |message: &str| crate::app_error!(FailedPrecondition, message.to_owned());
    let current = cells
        .accepted
        .as_ref()
        .ok_or_else(|| invalid("accepted Call cut is unavailable"))?;
    let media = body
        .desired_media
        .as_ref()
        .map(|m| CallInvitationMedia {
            audio: m.audio.unwrap_or(true),
            video: m.video.unwrap_or(true),
            screen: m.screen.unwrap_or(false),
        })
        .unwrap_or(CallInvitationMedia {
            audio: true,
            video: true,
            screen: false,
        });
    match &body.join_context {
        CallMediaJoinContext::Invitation(context) => {
            context
                .invitation
                .validate_for_envelope(&context.envelope)
                .map_err(|e| AppError::param_invalid(e.to_string()))?;
            if context.invitation.holder_account_id
                != *body
                    .actor_id
                    .as_account_id()
                    .ok_or_else(|| invalid("invited subject is not an Account"))?
                || context.invitation.call_id != body.call_id
                || context.invitation.scope_ref != current.scope_ref
            {
                return Err(invalid(
                    "invitation is not this exact first-contact request",
                ));
            }
            if context.invitation.expires_at <= arkret_canonical::Timestamp::now() {
                return Err(crate::app_error!(
                    CallExpired,
                    "matching invitation has expired"
                ));
            }
            if !media.is_subset_of(&context.invitation.media) {
                return Err(crate::app_error!(
                    MediaPermissionDenied,
                    "requested media exceeds the invitation"
                ));
            }
            Ok(None)
        }
        CallMediaJoinContext::Voluntary(intent) => {
            let now = arkret_canonical::Timestamp::now();
            if !arkret_wire::ProtocolTimeToleranceScenario::CallVoluntary.accepts_window(
                intent.created_at,
                intent.expires_at,
                now,
            ) || !valid_nonce(&intent.nonce)
            {
                return Err(invalid("voluntary join intent is stale"));
            }
            let requires_proof = body.requires_voluntary_proof(
                &state.service_core_id(),
                current
                    .participants
                    .iter()
                    .map(|(participant, _)| participant),
                now,
            );
            let Some(proof) = intent.proof.as_ref() else {
                return if requires_proof {
                    Err(invalid(
                        "cross-service voluntary intent requires an independent proof",
                    ))
                } else {
                    Ok(None)
                };
            };
            if !requires_proof {
                return Err(invalid(
                    "voluntary intent proof must be omitted for an authenticated home issuer or unchanged active leg",
                ));
            }
            let method = proof.verification_method.clone();
            let did = arkret_identity::verification_method_did(method.as_str())
                .map_err(|e| AppError::param_invalid(e.to_string()))?;
            if arkret_wire::project_did_to_core_id(&did).ok().as_ref()
                != Some(body.actor_id.require_signing_principal_id()?)
                || method
                    .as_str()
                    .rsplit_once('#')
                    .map(|(_, fragment)| fragment)
                    != Some(media_device(&body.endpoint)?.as_str())
            {
                return Err(invalid("voluntary signer is not exact request device"));
            }
            let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: arkret_canonical::base64url_decode(&device_signing_key.public_key_base64url)
                    .map_err(|_| invalid("invalid endpoint signing key"))?,
            };
            let value = original.cloned().unwrap_or(
                serde_json::to_value(body).map_err(|e| AppError::internal(e.to_string()))?,
            );
            let bytes = voluntary_join_signing_input_from_value(&value)
                .map_err(|e| AppError::param_invalid(e.to_string()))?;
            if !arkret_signatures::verify_detached_ed25519_signature(&key, &bytes, &proof.signature)
            {
                return Err(invalid("voluntary intent signature is invalid"));
            }
            Ok(None)
        }
        CallMediaJoinContext::Refresh(context) => {
            let (participant, commit) = current
                .participants
                .iter()
                .find(|(p, _)| {
                    p.actor_id == body.actor_id
                        && p.endpoint == body.endpoint
                        && p.participant_id.as_deref() == Some(context.participant_id.as_str())
                        && p.focus_id.as_deref() == Some(body.focus_id.as_str())
                })
                .ok_or_else(|| {
                    invalid(
                        "refresh has no active accepted participant for this exact actor/device",
                    )
                })?;
            let binding = participant
                .participant_binding
                .as_ref()
                .ok_or_else(|| invalid("accepted leg has no participant binding"))?;
            if !media.is_subset_of(
                &participant
                    .signed_media()
                    .map_err(|e| AppError::param_invalid(e.to_string()))?,
            ) {
                return Err(invalid("refresh exceeds the accepted signed media range"));
            }
            let did = arkret_identity::verification_method_did(binding.issuer_kid.as_str())
                .map_err(|e| AppError::param_invalid(e.to_string()))?;
            let key = if did.method() == "key" {
                let doc = state
                    .dids()
                    .resolve_did(&did)
                    .await
                    .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?;
                let value = doc
                    .verification_methods
                    .get(binding.issuer_kid.as_str())
                    .ok_or_else(|| invalid("historical issuer method is unavailable"))?;
                arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
                    value: value.clone(),
                }
            } else {
                let point = state
                    .dids()
                    .resolve_webvh_state_at(&did, commit.committed_at)
                    .await
                    .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?;
                let doc: arkret_models_identity::service_identity::ServiceDidDocument =
                    serde_json::from_value(point.document)
                        .map_err(|e| AppError::internal(e.to_string()))?;
                let method = doc
                    .verification_method
                    .iter()
                    .find(|m| {
                        m.id == binding.issuer_kid.as_str()
                            && m.controller == did
                            && doc.assertion_method.contains(&m.id)
                    })
                    .ok_or_else(|| {
                        invalid("issuer was not an assertion method at accepted join")
                    })?;
                arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
                    value: method.public_key_multibase.clone(),
                }
            };
            let public = arkret_signatures::media::ParticipantBindingContext {
                actor_id: &participant.actor_id,
                call_id: &body.call_id,
                endpoint: &body.endpoint,
                expires_at: binding.expires_at,
                focus_id: &body.focus_id,
                participant_id: &context.participant_id,
                scope_ref: &body.scope_ref,
                issuer_kid: binding.issuer_kid.as_str(),
                media: participant
                    .signed_media()
                    .map_err(|e| AppError::param_invalid(e.to_string()))?,
            };
            if !arkret_signatures::proof::verify_detached_ed25519_signature(
                &key,
                &arkret_signatures::media::participant_binding_signing_input(&public)
                    .map_err(|e| AppError::internal(e.to_string()))?,
                &binding.signature,
            ) {
                return Err(invalid("accepted participant binding is invalid"));
            }
            Ok(Some(context.participant_id.clone()))
        }
    }
}

fn validate_media_cut(
    body: &CallMediaTokenExchangeRequestBody,
    cut: Option<&ConsentAdmissionCut>,
) -> Result<(), AppError> {
    use arkret_models_collaboration::call_invitation::CallMediaJoinContext;
    match (&body.join_context, cut) {
        (CallMediaJoinContext::Invitation(context), Some(cut)) => cut
            .validate(
                arkret_canonical::Timestamp::now(),
                context.invitation.expires_at,
            )
            .map_err(|e| AppError::capability_denied(e.to_string())),
        (CallMediaJoinContext::Invitation(_), None) | (_, Some(_)) => Err(
            AppError::capability_denied("media invitation and consent cut must occur together"),
        ),
        (_, None) => Ok(()),
    }
}

/// MEDIA-2 focus selection against `ak.component.call.focus.v1`.
///
/// - A committed `session_focus` is the binding decision: it is returned verbatim provided it is
///   still a legal focus within the current realm media_service epoch (the caller compares it
///   against the request `focus_id` and surfaces `focus_mismatch` on a disagreement).
/// - Absent a committed focus (a brand-new call whose focus cell is still bottom), the issuer
///   admits the `requested_focus_id` as long as it names a legal focus in the epoch. This replaces
///   the old ephemeral oldest-membership-wins derivation that read `foci_preferred[]` off a
///   signaling session: the durable committed focus is the source of truth, and until it is
///   committed any epoch-legal focus the caller asks for is acceptable (the first committer's focus
///   then pins it for everyone via the cell's write-once `session_focus`).
fn session_focus_for_call(
    call_cells: &CallMediaCells,
    media_epoch: &MediaServiceEpoch,
    requested_focus_id: &str,
) -> Result<String, AppError> {
    if let Some(focus) = call_cells.session_focus() {
        if media_epoch.focus(focus).is_some() {
            return Ok(focus.to_owned());
        }
        return Err(focus_unavailable_error(
            "committed session_focus is not present in current media_service epoch",
        ));
    }

    let requested = requested_focus_id;
    if !requested.is_empty() && media_epoch.focus(requested).is_some() {
        return Ok(requested.to_owned());
    }
    Err(crate::app_error!(
        SfuNotAllowed,
        "requested focus is outside the accepted Realm media service binding",
    ))
}

/// Read-only view of the committed focus and moderation facets consumed by
/// the media token issuer.
struct CallMediaCells {
    focus: Option<Value>,
    moderation: Option<Value>,
    accepted: Option<coland_storage::CallCurrentCut>,
}

impl CallMediaCells {
    async fn load(
        state: &AppState,
        realm_id: &str,
        call_id: &str,
        actor: &arkret_wire::ActorId,
    ) -> Result<Self, AppError> {
        let accepted = state
            .authority_commits()
            .call_current_cut(
                &RealmId::new(realm_id.to_owned())
                    .map_err(|e| AppError::param_invalid(e.to_string()))?,
                &CallId::new(call_id.to_owned())
                    .map_err(|e| AppError::param_invalid(e.to_string()))?,
                actor,
            )
            .await
            .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?
            .ok_or_else(|| {
                crate::app_error!(CallNotFound, "Call has no visible accepted source")
            })?;
        if matches!(
            accepted.lifecycle,
            arkret_models_collaboration::events_payloads::call::CallLifecycleState::Ended
                | arkret_models_collaboration::events_payloads::call::CallLifecycleState::Failed
                | arkret_models_collaboration::events_payloads::call::CallLifecycleState::Missed
                | arkret_models_collaboration::events_payloads::call::CallLifecycleState::Cancelled
        ) {
            return Err(crate::app_error!(FailedPrecondition, "Call is terminal")
                .with_reason_code(arkret_wire::ReasonCode::CALL_STATE_TERMINAL));
        }
        Ok(Self {
            focus: accepted
                .focus
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| AppError::internal(e.to_string()))?,
            moderation: Some(Value::Array(
                accepted
                    .moderation
                    .iter()
                    .map(|value| json!({"value":value}))
                    .collect(),
            )),
            accepted: Some(accepted),
        })
    }

    /// The committed `ak.component.call.focus.v1` value, if any.
    fn session_focus(&self) -> Option<&str> {
        self.focus
            .as_ref()?
            .get("session_focus")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|focus| !focus.is_empty())
    }

    /// Whether `actor_id` is under an actor-wide ban in the moderation
    /// effective OR-Set. A ban value omits `device_id`.
    /// An absent cell carries no bans.
    fn actor_is_banned(&self, actor_id: &arkret_wire::ActorId) -> bool {
        let Some(rows) = self.moderation.as_ref().and_then(Value::as_array) else {
            return false;
        };
        rows.iter().any(|entry| {
            if entry.get("removed").and_then(Value::as_bool) == Some(true) {
                return false;
            }
            let row = entry.get("value").unwrap_or(&Value::Null);
            row.get("action").and_then(Value::as_str) == Some("ban")
                && row
                    .get("actor_id")
                    .and_then(|value| {
                        serde_json::from_value::<arkret_wire::ActorId>(value.clone()).ok()
                    })
                    .as_ref()
                    == Some(actor_id)
        })
    }
}

pub(crate) async fn media_service_epoch_for_realm(
    state: &AppState,
    realm_id: &str,
) -> Result<MediaServiceEpoch, AppError> {
    let descriptor = state
        .authority_commits()
        .realm_media_service_current(
            &RealmId::new(realm_id.to_owned())
                .map_err(|e| AppError::param_invalid(e.to_string()))?,
        )
        .await
        .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?
        .ok_or_else(|| {
            token_issuer_unauthorised(format!(
                "realm `{realm_id}` has no projected ak.realm.media_service epoch"
            ))
        })?;
    media_service_epoch_from_descriptor(descriptor)
}

pub(crate) async fn prepare_verified_roster_participant(
    state: &AppState,
    event: &arkret_wire::Event,
) -> coland_services::ServiceResult<Option<arkret_signatures::media::VerifiedCallParticipant>> {
    if event.kind != arkret_wire::EventKind::CallState {
        return Ok(None);
    }
    let payload: arkret_models_collaboration::events_payloads::call::CallStatePayload =
        serde_json::from_value(
            serde_json::to_value(&event.payload)
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    let Some(arkret_models_collaboration::events_payloads::call::CallRosterDelta::Join {
        participant,
    }) = payload.roster_delta
    else {
        return Ok(None);
    };
    let Some(binding) = participant.participant_binding else {
        return Ok(None);
    };
    let descriptor = state
        .authority_commits()
        .realm_media_service_current(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| {
            coland_services::ServiceError::Conflict(
                "media service current is unavailable".to_owned(),
            )
        })?;
    let issuer = crate::routing::media_service_binding::resolve_issuer(state, &descriptor).await?;
    let key = issuer
        .keys
        .iter()
        .find(|key| key.verification_method == binding.issuer_kid)
        .ok_or_else(|| {
            coland_services::ServiceError::Conflict(
                "current anchored media issuer key is unavailable".to_owned(),
            )
        })?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(&key.public_key_base64url)
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
    };
    arkret_signatures::media::VerifiedCallParticipant::verify(event, &descriptor.service_id, &key)
        .map(|verified| verified.map(|verified| verified.with_issuer_history(issuer.evidence)))
        .map_err(|e| coland_services::ServiceError::Conflict(e.to_string()))
}

#[cfg(test)]
fn decode_media_service_descriptor(value: Value) -> Result<RealmMediaServiceValue, AppError> {
    let payload = serde_json::from_value::<RealmMediaServicePayload>(value).map_err(|error| {
        focus_unavailable_error(format!(
            "projected realm media_service epoch is malformed: {error}"
        ))
    })?;
    let descriptor = payload.value;
    descriptor.validate().map_err(|error| {
        focus_unavailable_error(format!(
            "projected realm media_service epoch is malformed: {error}"
        ))
    })?;
    Ok(descriptor)
}

fn media_service_epoch_from_descriptor(
    descriptor: RealmMediaServiceValue,
) -> Result<MediaServiceEpoch, AppError> {
    let RealmMediaServiceValue {
        service_id,
        foci: focus_descriptors,
        ..
    } = descriptor;

    let mut foci = Vec::with_capacity(focus_descriptors.len());
    for focus in focus_descriptors {
        let provider = MediaProviderKind::try_from(focus.focus_kind)?;
        foci.push(MediaProviderConfig {
            provider,
            focus_id: focus.focus_id.into_string(),
            token_endpoint: focus.token_endpoint,
            connect_url: focus.connect_url,
        });
    }
    Ok(MediaServiceEpoch {
        service_id: service_id.to_string(),
        foci,
    })
}

/// Whether a focus `token_endpoint` addresses this deployment.
///
/// Compared on origin, not on the full path: the path is fixed by the spec
/// binding while the origin is what identifies the issuing service.
/// This deployment's media signing key DID URL.
///
/// Falls back to `<service DID>#media-1` so a single-key deployment needs no
/// extra environment variable; the anchoring check against the current-epoch
/// `service_id` runs either way, so a misconfigured value fails closed rather
/// than minting a token nobody will accept.
fn configured_media_issuer_kid(state: &AppState) -> String {
    let configured = state.config().media.issuer_kid.trim();
    if !configured.is_empty() {
        return configured.to_owned();
    }
    format!("{}#station-signing", state.service_did())
}

fn token_endpoint_is_local(token_endpoint: &str, state: &AppState) -> bool {
    fn origin(url: &str) -> Option<String> {
        let (scheme, rest) = url.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        (!authority.is_empty()).then(|| format!("{}://{authority}", scheme.to_ascii_lowercase()))
    }
    match (
        origin(token_endpoint),
        origin(state.config().public_base_url.as_str()),
    ) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(&right),
        _ => false,
    }
}

fn media_token_issuer_for(provider: MediaProviderKind) -> Box<dyn MediaTokenIssuer> {
    match provider {
        MediaProviderKind::ArkretNative => Box::new(ArkretNativeMediaIssuer),
        MediaProviderKind::LiveKit => Box::new(LiveKitMediaIssuer),
    }
}

/// Arkret-native `backend_token` (`bindings/arkret-native.md` §2).
///
/// The wire form contains verification_method, payload and signature, with the payload carrying
/// exactly `call_id`, `focus_id`, `participant_id`, `issued_at`, `expires_at` and `media`.
/// It is not a private envelope: an arkret-native SFU validates this token
/// before each SDP negotiation, so a locally invented shape would only be
/// readable by this deployment's own SFU.
fn issue_arkret_native_backend_token(
    request: &MediaTokenIssueRequestBody<'_>,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<IssuedMediaToken, AppError> {
    arkret_wire::validate_bounded_non_typed_identifier(&request.focus.focus_id, 64)
        .map_err(focus_unavailable_error)?;
    let (audio, video, screen) = token_media_permissions(request);
    let payload = ArkretNativeMediaTokenPayload {
        call_id: CallId::new(request.call_id.to_owned()).map_err(|error| {
            AppError::internal(format!("validated media call_id became invalid: {error}"))
        })?,
        focus_id: request.focus.focus_id.clone(),
        participant_id: request.participant_id.to_owned(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        media: ArkretNativeMediaPermissions {
            audio,
            video,
            screen,
        },
    };
    let payload_bytes = arkret_canonical::canonical_json_bytes(&payload).map_err(|error| {
        AppError::internal(format!(
            "arkret-native backend token canonicalization: {error}"
        ))
    })?;
    let signature = signing_key.sign(&payload_bytes);
    let token = ArkretNativeMediaBackendToken {
        kid: DidUrl::new(request.issuer_kid.to_owned()).map_err(|error| {
            AppError::internal(format!(
                "validated media issuer_kid became invalid: {error}"
            ))
        })?,
        payload,
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    Ok(IssuedMediaToken {
        backend_token: MediaBackendToken::ArkretNative(token),
        connect_url: request.focus.connect_url.clone(),
    })
}

fn token_media_permissions(request: &MediaTokenIssueRequestBody<'_>) -> (bool, bool, bool) {
    let (audio, video, screen) = request.desired_media;
    (audio, video, screen && request.allow_screen_share)
}

/// LiveKit backend token (`bindings/livekit.md` §2). Emits a **standard
/// LiveKit JWT** — `base64url(header).base64url(payload).base64url(signature)`
/// with header `{"alg":"HS256","typ":"JWT"}` and signature
/// `HMAC-SHA256(API Secret, header.payload)` — so a real LiveKit
/// deployment validates it.
///
/// The deployment LiveKit API Key/Secret come from
/// [`crate::config::LiveKitConfig`]. The API Key is the JWT `iss` (§2 mapping)
/// and is deployment configuration, never a Realm cell field: the media
/// descriptor is signed Realm policy, and a backend API credential has no
/// business living there. v1 carries a single API Key/Secret pair.
fn issue_livekit_backend_token(
    request: &MediaTokenIssueRequestBody<'_>,
    livekit: &crate::config::LiveKitConfig,
) -> Result<IssuedMediaToken, AppError> {
    arkret_wire::validate_bounded_non_typed_identifier(&request.focus.focus_id, 64)
        .map_err(focus_unavailable_error)?;
    let api_key = livekit.api_key.as_deref().filter(|key| !key.is_empty());
    let api_secret = livekit
        .api_secret
        .as_deref()
        .filter(|secret| !secret.is_empty());
    let (Some(api_key), Some(api_secret)) = (api_key, api_secret) else {
        return Err(focus_unavailable_error(
            "livekit focus selected but COLAND_LIVEKIT_API_KEY / COLAND_LIVEKIT_API_SECRET are not configured",
        ));
    };
    let (audio, video, screen) = token_media_permissions(request);
    let mut can_publish_sources = Vec::new();
    if audio {
        can_publish_sources.push("microphone");
    }
    if video {
        can_publish_sources.push("camera");
    }
    if screen {
        can_publish_sources.push("screen_share");
    }
    let can_publish = !can_publish_sources.is_empty();
    // LiveKit room name MUST NOT leak the raw Realm/call id into LiveKit logs.
    // Derive a stable opaque backend room handle from the full media tuple.
    let room = coland_storage::livekit_room_name(
        request.realm_id,
        request.call_id,
        &request.focus.focus_id,
    );
    // LiveKit JWT registered claims (`iat`/`nbf`/`exp`) are NumericDate —
    // seconds since the Unix epoch — not RFC3339 strings.
    let iat = request.issued_at.as_second();
    let nbf = iat;
    let exp = request.expires_at.as_second();
    let token_payload = json!({
        "iss": api_key,
        "sub": request.participant_id,
        // §2: `name` MUST NOT carry actor identity; participant_id is
        // already a pairwise pseudonym, so reuse it as the display label.
        "name": request.participant_id,
        "nbf": nbf,
        "iat": iat,
        "exp": exp,
        "video": {
            "room": room,
            "roomJoin": true,
            "canPublish": can_publish,
            "canPublishSources": can_publish_sources,
            "canSubscribe": true,
            "hidden": false,
            "recorder": false,
        },
    });

    let header = json!({"alg": "HS256", "typ": "JWT"});
    let header_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).unwrap_or_else(|_| header.to_string().into_bytes()));
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&token_payload)
            .unwrap_or_else(|_| token_payload.to_string().into_bytes()),
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature_b64 =
        URL_SAFE_NO_PAD.encode(hmac_sha256(api_secret.as_bytes(), signing_input.as_bytes()));
    Ok(IssuedMediaToken {
        backend_token: MediaBackendToken::Opaque(format!("{signing_input}.{signature_b64}")),
        connect_url: request.focus.connect_url.clone(),
    })
}

/// Whether `issuer_kid` names a key of `service_id`.
///
/// `media-service-binding.md` §3: strip the verification-method fragment, then
/// project the DID through the registered adapter and require the result to
/// equal the current-epoch `service_id`. The cell carries a `did_core_id` while
/// the kid is a DID URL, so a textual prefix comparison would never match — and
/// a comparison that silently never matches is a gate that never fires.
fn issuer_kid_belongs_to_service(issuer_kid: &str, service_id: &str) -> bool {
    let Some((bare, fragment)) = issuer_kid.split_once('#') else {
        return false;
    };
    if fragment.is_empty() {
        return false;
    }
    arkret_wire::Did::new(bare.to_owned())
        .and_then(|did| arkret_wire::project_did_to_core_id(&did))
        .is_ok_and(|core| core.as_str() == service_id)
}

fn token_issuer_unauthorised(message: impl Into<String>) -> AppError {
    crate::app_error!(FailedPrecondition, message)
        .with_reason_code(arkret_wire::ReasonCode::TOKEN_ISSUER_UNAUTHORISED)
}

fn focus_unavailable_error(message: impl Into<String>) -> AppError {
    crate::app_error!(FailedPrecondition, message)
        .with_reason_code(arkret_wire::ReasonCode::FOCUS_UNAVAILABLE_FOR_CLIENT)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.call.media_token.exchange.issue",
        summary = "Exchange a call media token",
        tags("media")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.call.media_token.exchange.issue.v1"))]
async fn arkret_rtc_token(
    aa: AuthArgs,
    body: JsonBody<CallMediaTokenExchangeRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<CallMediaTokenExchangeResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let original: Value = serde_json::from_slice(
        req.payload()
            .await
            .map_err(|e| AppError::json_invalid(e.to_string()))?,
    )
    .map_err(|e| AppError::json_invalid(e.to_string()))?;
    set_ice_config_cache_headers(res);
    let body = body.into_inner();
    let subject =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    if body.actor_id != subject
        || session.human_device_id().map(String::as_str)
            != Some(media_device(&body.endpoint)?.as_str())
    {
        return Err(AppError::capability_denied(
            "media request differs from authenticated device",
        ));
    }
    let device_signing_key =
        home_media_device_key(state, &body.actor_id, media_device(&body.endpoint)?).await?;
    let descriptor = state
        .authority_commits()
        .realm_media_service_current(
            body.scope_ref
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        )
        .await
        .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?
        .ok_or_else(|| token_issuer_unauthorised("media service is not assigned"))?;
    let outcome = if descriptor.service_id == state.service_core_id() {
        handle_rtc_token_with_original(
            state,
            &device_signing_key,
            body.clone(),
            Some(original),
            None,
        )
        .await?
        .0
    } else {
        use arkret_models_collaboration::objects::media::PeerCallMediaTokenRequestBody;
        if !descriptor
            .foci
            .iter()
            .any(|focus| focus.focus_id.as_str() == body.focus_id)
        {
            return Err(token_issuer_unauthorised(
                "requested focus is not assigned to this issuer",
            ));
        }
        let issuer = crate::routing::media_service_binding::resolve_issuer(state, &descriptor)
            .await
            .map_err(|_| token_issuer_unauthorised("unable to verify the assigned issuer route"))?;
        let account = body.actor_id.as_account_id().ok_or_else(|| {
            AppError::capability_denied("peer media exchange requires a human account")
        })?;
        crate::routing::call_admission::require_human_home(state, account).await?;
        let relay = PeerCallMediaTokenRequestBody {
            nonce: crate::routing::call_admission::nonce(),
            endpoint_signer: device_signing_key.clone(),
            request: body.clone(),
            consent_admission_cut: crate::routing::call_admission::media_admission(
                state,
                &body,
                &descriptor.service_id,
            )
            .await?,
        };
        let target = issuer
            .peer
            .ok_or_else(|| token_issuer_unauthorised("remote media issuer route is unavailable"))?;
        let bytes = arkret_canonical::canonical_json_bytes(&relay)
            .map_err(|error| AppError::json_invalid(error.to_string()))?;
        let response = crate::routing::federation::outbox::signed_peer_request_to_target(
            state,
            descriptor.service_id.as_str(),
            &target,
            arkret_wire::ServiceOperationId::PeerCallMediaTokenExchangeIssueV1
                .descriptor()
                .http_path,
            &bytes,
            None,
            1024 * 1024,
        )
        .await
        .map_err(|error| crate::app_error!(TemporarilyUnavailable, error))?;
        crate::routing::call_admission::read_peer_response(response)?
    };
    if home_media_device_key(state, &body.actor_id, media_device(&body.endpoint)?).await?
        != device_signing_key
    {
        return Err(AppError::capability_denied(
            "device authorization changed before credential delivery",
        ));
    }
    arkret_signatures::media::validate_token_ttl(now(), outcome.expires_at)
        .map_err(|error| crate::app_error!(FailedPrecondition, error.to_string()))?;
    json_ok(outcome)
}

fn media_device(endpoint: &arkret_wire::EndpointId) -> Result<&DeviceId, AppError> {
    match endpoint {
        arkret_wire::EndpointId::Device { device_id } => Ok(device_id),
        _ => Err(AppError::capability_denied(
            "media request requires a device session",
        )),
    }
}

async fn home_media_device_key(
    state: &AppState,
    actor: &arkret_wire::ActorId,
    device: &DeviceId,
) -> Result<arkret_models_collaboration::objects::media::MediaEndpointSigner, AppError> {
    let facet =
        crate::routing::identity::device_signing::try_resolve_device_signing_directory_facet(
            state,
            actor.require_signing_principal_id()?.as_str(),
            device.as_str(),
        )
        .await
        .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?;
    crate::routing::identity::device_signing::current_device_authorization(
        state, actor, device, &facet,
    )
    .await
    .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?
    .ok_or_else(|| {
        crate::app_error!(
            FailedPrecondition,
            "device authority changed before token release"
        )
    })?;
    let did = facet
        .signing_key_did
        .ok_or_else(|| AppError::capability_denied("authorized device key unavailable"))?;
    let value = did
        .strip_prefix("did:key:")
        .ok_or_else(|| AppError::capability_denied("invalid device key"))?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: value.to_owned(),
    };
    let raw = key
        .ed25519_bytes()
        .map_err(|e| AppError::capability_denied(e.to_string()))?;
    Ok(
        arkret_models_collaboration::objects::media::MediaEndpointSigner {
            verification_method: DidUrl::new(format!("{did}#{value}"))
                .map_err(|e| AppError::capability_denied(e.to_string()))?,
            public_key_base64url: arkret_canonical::base64url_encode(raw),
        },
    )
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.call.media_token.exchange.issue")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn peer_rtc_token(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonResult<CallMediaTokenExchangeResponseBody> {
    use arkret_models_collaboration::objects::media::PeerCallMediaTokenRequestBody;
    set_ice_config_cache_headers(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let original: Value = req
        .parse_json()
        .await
        .map_err(|e| AppError::json_invalid(e.to_string()))?;
    let relay: PeerCallMediaTokenRequestBody = serde_json::from_value(original.clone())
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    if !arkret_models_collaboration::call_invitation::valid_nonce(&relay.nonce)
        || relay
            .request
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.station_id != peer.source_service_id)
    {
        return Err(AppError::capability_denied(
            "invalid media exchange source or nonce",
        ));
    }
    validate_media_cut(&relay.request, relay.consent_admission_cut.as_ref())?;
    let operation = arkret_wire::ServiceOperationId::PeerCallMediaTokenExchangeIssueV1.as_str();
    let received = arkret_canonical::Timestamp::now();
    let receipt = coland_storage::IdempotencyRecord {
        authenticated_actor: arkret_wire::ActorId::service(peer.source_service_id),
        operation_id: operation.to_owned(),
        idempotency_key: relay.nonce,
        request_hash: arkret_canonical::sha256_digest(
            &arkret_canonical::canonical_json_bytes(&original)
                .map_err(|e| AppError::param_invalid(e.to_string()))?,
        )
        .to_string(),
        response_status: 200,
        response_body: serde_json::json!({"receipt":crate::routing::call_admission::nonce()}),
        created_at: received,
        expires_at: received + SignedDuration::from_hours(24),
    };
    state
        .request_receipts()
        .record_idempotency(&receipt)
        .await
        .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?;
    let winner = state
        .request_receipts()
        .scoped_idempotency_record(
            &receipt.authenticated_actor,
            operation,
            &receipt.idempotency_key,
        )
        .await
        .map_err(|e| crate::app_error!(TemporarilyUnavailable, e.to_string()))?;
    if winner.is_none_or(|row| row.response_body != receipt.response_body) {
        return Err(AppError::conflict("media exchange nonce was consumed"));
    }
    handle_rtc_token_with_original(
        state,
        &relay.endpoint_signer,
        relay.request,
        original.get("request").cloned(),
        relay.consent_admission_cut,
    )
    .await
}

#[cfg(test)]
#[expect(
    clippy::items_after_test_module,
    reason = "media-token tests stay adjacent to the private token helpers"
)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the configured real LiveKit server and Python RTC SDK"]
    fn real_livekit_media_token_cannot_mute_another_publishers_track() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let lease = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = lease.local_addr().unwrap().port();
        drop(lease);
        let focus = MediaProviderConfig {
            provider: MediaProviderKind::LiveKit,
            focus_id: "livekit_test".to_owned(),
            token_endpoint: "https://station.example/_arkret/self/calls/media-tokens/issue"
                .to_owned(),
            connect_url: format!("ws://127.0.0.1:{port}"),
        };
        let config = crate::config::LiveKitConfig {
            api_key: Some("2136-test-key".to_owned()),
            api_secret: Some("2136-owned-test-secret-at-least-32-bytes".to_owned()),
            ..Default::default()
        };
        let issued_at = now();
        let mut tokens = Vec::new();
        for _ in 0..2 {
            let participant = format!("ak:rtc_participant:{}", uuid::Uuid::now_v7());
            let request = MediaTokenIssueRequestBody {
                focus: &focus,
                issuer_kid: "did:web:station.example#station-signing",
                realm_id: "ak:realm:AW2XhEBfjbMHqDBzRGwBXCaBZtSGUQTBe5CkC4pjU8O2",
                call_id: "ak:call:AbhvODyrIRCskAIoS9IXLjMfD-Zsr8lwDpiCU_zLR4it",
                participant_id: &participant,
                desired_media: (true, false, false),
                allow_screen_share: false,
                issued_at,
                expires_at: issued_at + SignedDuration::from_secs(300),
            };
            let issued = issue_livekit_backend_token(&request, &config).unwrap();
            let MediaBackendToken::Opaque(token) = issued.backend_token else {
                panic!("LiveKit issuer returned another backend branch");
            };
            tokens.push(token);
        }
        let moderator = arkret_models_collaboration::call_signal::CallMuteStateSignalData {
            audio_muted: true,
            video_muted: false,
            changed_by: arkret_models_collaboration::call_signal::MuteChangedBy::Moderator,
            target_actor_id: None,
            target_endpoint: None,
        };
        assert!(
            moderator
                .validate()
                .unwrap_err()
                .to_string()
                .contains("unsupported_feature")
        );
        let mut child =
            Command::new(std::env::var("COLAND_TEST_SFU_PYTHON").expect("real Python RTC SDK"))
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/support/livekit_mute_probe.py"
                ))
                .env("LIVEKIT_LOG_LEVEL", "error")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
        serde_json::to_writer(
            child.stdin.as_mut().unwrap(),
            &json!({
                "tokens":tokens,"port":port,"api_key":config.api_key,"api_secret":config.api_secret,
            }),
        )
        .unwrap();
        child.stdin.take().unwrap().flush().unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "real SFU probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        println!("{}", String::from_utf8_lossy(&output.stdout));
    }

    fn actor(principal: &str) -> arkret_wire::ActorId {
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(principal).unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ))
    }

    #[test]
    fn removed_moderation_dot_does_not_remain_an_effective_ban() {
        let cell = CallMediaCells {
            accepted: None,
            focus: None,
            moderation: Some(json!([
                {
                    "tag": "ak:event:AcGlxGJUvk7f1IQL9A3Jlg9JcPIuUVquBS_eLDo7S71q",
                    "value": {
                        "actor_id": actor("ak:did_core:web:bob.example"),
                        "action": "ban"
                    },
                    "removed": true
                },
                {
                    "tag": "ak:event:AS4AFkLeK4cxIX2CmEC7OAwstCL0qkWN6ZHZB1fMNUMx",
                    "value": {
                        "actor_id": actor("ak:did_core:web:carol.example"),
                        "action": "ban"
                    }
                }
            ])),
        };

        assert!(!cell.actor_is_banned(&actor("ak:did_core:web:bob.example")));
        assert!(cell.actor_is_banned(&actor("ak:did_core:web:carol.example")));
        let other_station = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:carol.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ));
        assert!(!cell.actor_is_banned(&other_station));
    }

    #[test]
    fn token_media_permissions_gate_screen_share() {
        let focus = MediaProviderConfig {
            provider: MediaProviderKind::ArkretNative,
            focus_id: "arkret_native_test".to_owned(),
            token_endpoint: "https://media.example/_arkret/self/calls/media-tokens/issue"
                .to_owned(),
            connect_url: "https://media.example".to_owned(),
        };
        let issued_at = arkret_canonical::Timestamp::now();
        let request = MediaTokenIssueRequestBody {
            focus: &focus,
            issuer_kid: "did:webvh:z6mkfixture:media.example#media-1",
            realm_id: "ak:realm:ASReu6ls3Ao5vTK0TGXBCAvLLQChFejCEmN9KaSceZOt",
            call_id: "ak:call:AXN8h1ovgRUvcxrjsoB4ffwwej16MPpikhZbvZ6pt_Hj",
            participant_id: "ak:rtc_participant:01904100-0000-7000-8000-000000000009",
            desired_media: (false, true, true),
            allow_screen_share: false,
            issued_at,
            expires_at: issued_at + SignedDuration::from_secs(300),
        };

        assert_eq!(token_media_permissions(&request), (false, true, false));
    }

    #[test]
    fn media_provider_kind_accepts_registered_arkret_native_backend() {
        assert_eq!(
            MediaProviderKind::parse("arkret_native").unwrap(),
            MediaProviderKind::ArkretNative
        );
    }

    #[test]
    fn webrtc_session_id_accepts_sdk_call_id() {
        assert!(is_valid_webrtc_session_id(
            "ak:call:AWRz9zKjOlGmvDeLp4ws-Eb6jsg4I5jJdj5J8o3cGYz0"
        ));
    }

    #[test]
    fn webrtc_session_id_rejects_non_call_and_malformed_ids() {
        for invalid in [
            "ak:event:AWRz9zKjOlGmvDeLp4ws-Eb6jsg4I5jJdj5J8o3cGYz0",
            "ak:call:AWRz9zKjOlGmvDeLp4ws-Eb6jsg4I5jJdj5J8o3cGYz!",
        ] {
            assert!(!is_valid_webrtc_session_id(invalid), "accepted {invalid}");
        }
    }

    #[test]
    fn media_epoch_accepts_spec_focus_id_without_private_prefix() {
        let descriptor = decode_media_service_descriptor(json!({
            "value": {
                "service_id": "ak:did_core:webvh:z6mkfixturemedia",
                "foci": [{
                    "focus_id": "fra-1",
                    "focus_kind": "livekit",
                    "token_endpoint": "https://media.example/_arkret/self/calls/media-tokens/issue",
                    "connect_url": "wss://media.example"
                }]
            }
        }))
        .expect("valid projected media descriptor");
        let epoch = media_service_epoch_from_descriptor(descriptor)
            .expect("spec focus ids are not required to use a private prefix");

        assert_eq!(epoch.foci[0].focus_id, "fra-1");
    }

    #[test]
    fn focus_selection_preserves_the_exact_configured_handle() {
        let requested = " fra-1 ";
        let epoch = MediaServiceEpoch {
            service_id: "ak:did_core:web:media.example".to_owned(),
            foci: ["default", requested]
                .into_iter()
                .map(|focus_id| MediaProviderConfig {
                    provider: MediaProviderKind::ArkretNative,
                    focus_id: focus_id.to_owned(),
                    token_endpoint: "https://media.example/_arkret/self/calls/media-tokens/issue"
                        .to_owned(),
                    connect_url: "https://media.example".to_owned(),
                })
                .collect(),
        };
        let cells = CallMediaCells {
            accepted: None,
            focus: None,
            moderation: None,
        };
        assert_eq!(
            session_focus_for_call(&cells, &epoch, requested).unwrap(),
            requested
        );
    }

    #[test]
    fn media_token_issuer_enforces_the_narrow_focus_carrier_before_signing() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let issued_at = arkret_canonical::Timestamp::now();
        for length in [64, 65] {
            let focus = MediaProviderConfig {
                provider: MediaProviderKind::ArkretNative,
                focus_id: "界".repeat(length),
                token_endpoint: "https://media.example/_arkret/self/calls/media-tokens/issue"
                    .to_owned(),
                connect_url: "https://media.example".to_owned(),
            };
            let request = MediaTokenIssueRequestBody {
                focus: &focus,
                issuer_kid: "did:web:media.example#media-1",
                realm_id: "ak:realm:ASReu6ls3Ao5vTK0TGXBCAvLLQChFejCEmN9KaSceZOt",
                call_id: "ak:call:AXN8h1ovgRUvcxrjsoB4ffwwej16MPpikhZbvZ6pt_Hj",
                participant_id: "ak:rtc_participant:01904100-0000-7000-8000-000000000009",
                desired_media: (true, true, false),
                allow_screen_share: false,
                issued_at,
                expires_at: issued_at + SignedDuration::from_secs(300),
            };
            assert_eq!(
                issue_arkret_native_backend_token(&request, &signing_key).is_ok(),
                length == 64,
                "{length} Unicode code points"
            );
        }
    }

    /// `media-service-binding.md` §2: `token_endpoint` and `connect_url` are
    /// normative required fields. A descriptor carrying provider issuance
    /// configuration instead is not a usable focus and must fail decode rather
    /// than be silently read as an empty one.
    #[test]
    fn a_focus_without_the_normative_endpoints_fails_closed() {
        let descriptor = decode_media_service_descriptor(json!({
            "value": {
                "service_id": "ak:did_core:webvh:z6mkfixturemedia",
                "foci": [{
                    "focus_id": "fra-1",
                    "focus_kind": "livekit",
                    "issuer_kid": "did:webvh:z6mkfixture:media.example#key-1",
                    "audience": "livekit-demo",
                    "ttl_seconds": 300
                }]
            }
        }));
        assert!(descriptor.is_err());
    }

    /// v1 has a normative backend binding for `livekit` and `arkret_native`
    /// only; the reserved placeholders must fail closed with
    /// `unknown_focus_type` instead of receiving an invented token envelope.
    #[test]
    fn reserved_focus_types_have_no_v1_binding() {
        assert!(MediaProviderKind::parse("livekit").is_ok());
        for reserved in ["mediasoup", "janus", "moq_relay"] {
            assert!(MediaProviderKind::parse(reserved).is_err(), "{reserved}");
        }
    }

    /// The kid is a DID URL and the cell carries a `did_core_id`, so the
    /// anchoring check must project rather than compare prefixes — a prefix
    /// comparison here would simply never fire.
    #[test]
    fn issuer_kid_is_anchored_by_projection_not_by_prefix() {
        assert!(issuer_kid_belongs_to_service(
            "did:webvh:z6mkfixturemedia:media.example#media-1",
            "ak:did_core:webvh:z6mkfixturemedia"
        ));
        assert!(!issuer_kid_belongs_to_service(
            "did:webvh:z6mkattacker:attacker.example#media-1",
            "ak:did_core:webvh:z6mkfixturemedia"
        ));
        assert!(!issuer_kid_belongs_to_service(
            "did:webvh:z6mkfixturemedia:media.example",
            "ak:did_core:webvh:z6mkfixturemedia"
        ));
    }
}

// `webrtc-signaling.md` §3 — canonical capability actions. The registry is
// the truth source; the spec body and this server MUST use the `ak.`-prefixed
// forms and MUST NOT accept the bare `call.*` names.

fn is_valid_webrtc_session_id(value: &str) -> bool {
    // Call IDs are derived from Event identity and share the SDK's canonical
    // 44-character event token. Keep this boundary on the authoritative typed
    // parser so future identifier migrations cannot drift into a private RTC
    // regex or the old producer-allocated UUID form.
    CallId::new(value.to_owned()).is_ok()
}

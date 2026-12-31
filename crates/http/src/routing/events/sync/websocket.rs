//! Socket delivery over the canonical authenticated subscription readers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeFrame, AccountSubscribeFrameKind,
};
use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
    CommittedEventStreamTrace, CommittedEventSubscribeFrame, CommittedEventSubscribeFrameKind,
};
use arkret_models_collaboration::sync_frames::websocket::*;
use arkret_signatures::websocket_auth::{
    VerifiedWebSocketAuth, WebSocketAuthVerificationRequest, verify_websocket_auth_proof,
    websocket_holder_thumbprint,
};
use arkret_wire::websocket_binding::{
    WEBSOCKET_SUBPROTOCOL, WebSocketChallengeRecord, WebSocketChannelErrorCode as ChannelCode,
    WebSocketCloseCode, WebSocketOperationId, canonical_http_origin,
};
use arkret_wire::{ErrorCode, WebSocketTransportError};
use futures_util::{SinkExt, StreamExt};
use salvo::websocket::{Message, WebSocket, WebSocketUpgrade};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

use super::*;

#[cfg(feature = "conformance-harness")]
mod cursor_emission_probe;

pub(crate) const MAX_FRAME: u32 = 262_144;
pub(crate) const MAX_CHANNELS: u32 = 16;
const QUEUE_FRAMES: u32 = 8;
const HEARTBEAT_MS: u32 = 15_000;
const MAX_USED_CHANNEL_IDS: usize = 4096;

fn limits() -> WebSocketConnectionLimits {
    WebSocketConnectionLimits {
        max_frame_bytes: MAX_FRAME,
        max_channel_count: MAX_CHANNELS,
        max_connection_pending_bytes: u64::from(MAX_FRAME)
            * u64::from(QUEUE_FRAMES)
            * u64::from(MAX_CHANNELS),
        max_channel_pending_bytes: u64::from(MAX_FRAME) * u64::from(QUEUE_FRAMES),
        max_connection_pending_frame_count: QUEUE_FRAMES * MAX_CHANNELS,
        max_channel_pending_frame_count: QUEUE_FRAMES,
        heartbeat_interval_ms: HEARTBEAT_MS,
    }
}

#[derive(Clone)]
struct Credential {
    session: SessionIdentityState,
    grant: Arc<zeroize::Zeroizing<String>>,
}

fn opaque() -> String {
    arkret_canonical::base64url_encode(rand::random::<[u8; 32]>())
}

struct PendingChallenge {
    record: WebSocketChallengeRecord,
    started: std::time::Instant,
}
impl std::ops::Deref for PendingChallenge {
    type Target = WebSocketChallengeRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}
impl PendingChallenge {
    fn elapsed(&self) -> std::time::Duration {
        std::time::Instant::now()
            .checked_duration_since(self.started)
            .unwrap_or(std::time::Duration::MAX)
    }
}

async fn prepare_challenge(
    state: &AppState,
    connection_nonce: &str,
    origin: &str,
    base_url: &str,
) -> Result<PendingChallenge, WebSocketCloseCode> {
    let started = std::time::Instant::now();
    let issued_at = arkret_canonical::Timestamp::now();
    let record = WebSocketChallengeRecord {
        connection_nonce: connection_nonce.to_owned(),
        nonce: opaque(),
        canonical_origin: arkret_wire::WebOrigin::new(origin)
            .map_err(|_| WebSocketCloseCode::PolicyViolation)?,
        canonical_base_url: base_url.to_owned(),
        issued_at,
        expires_at: issued_at
            + jiff::SignedDuration::from_millis(
                arkret_wire::websocket_binding::WEBSOCKET_AUTHENTICATION_DEADLINE_MS as i64,
            ),
        consumed: false,
    };
    record
        .validate()
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    state
        .sync()
        .websocket_auth()
        .prepare_challenge(&coland_services::sync::WebsocketChallengeState {
            connection_nonce: record.connection_nonce.clone(),
            nonce: record.nonce.clone(),
            canonical_origin: record.canonical_origin.clone(),
            canonical_base_url: record.canonical_base_url.clone(),
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            consumed: false,
            retain_until: record.expires_at
                + jiff::SignedDuration::from_secs(
                    arkret_wire::websocket_binding::WEBSOCKET_REPLAY_LEDGER_RETENTION_SECONDS
                        as i64,
                ),
        })
        .await
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    Ok(PendingChallenge { record, started })
}

// Enforce the production holder-key admission before any session or replay
// state lookup. Coauth issues grants; the Station owns this socket.
fn verify_formal_socket_proof(
    request: &WebSocketAuthVerificationRequest<'_>,
) -> Result<VerifiedWebSocketAuth, WebSocketCloseCode> {
    use arkret_identity::test_material::{
        PublicKeyFingerprintInput, enforce_formal_test_material_policy,
    };
    let verified =
        verify_websocket_auth_proof(request).map_err(|_| WebSocketCloseCode::PolicyViolation)?;
    let key = arkret_canonical::base64url_decode(&verified.proof.protected.jwk.x)
        .map_err(|_| WebSocketCloseCode::PolicyViolation)?;
    enforce_formal_test_material_policy(
        Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&key)),
        None,
        None,
        None,
    )
    .map_err(|_| WebSocketCloseCode::PolicyViolation)?;
    Ok(verified)
}

async fn authenticate(
    state: &AppState,
    origin: &str,
    challenge: &PendingChallenge,
    frame: &WebSocketClientFrame,
) -> Result<Credential, WebSocketCloseCode> {
    let WebSocketClientFrame::Authenticate {
        connection_nonce,
        session_grant,
        dpop_proof,
    } = frame
    else {
        return Err(WebSocketCloseCode::ProtocolError);
    };
    if connection_nonce != &challenge.connection_nonce
        || !challenge.is_open_after(challenge.elapsed())
    {
        return Err(WebSocketCloseCode::PolicyViolation);
    }
    let protected = dpop_proof
        .split('.')
        .next()
        .and_then(|part| arkret_canonical::base64url_decode(part).ok())
        .and_then(|bytes| {
            serde_json::from_slice::<arkret_wire::websocket_binding::WebSocketDpopProtectedHeader>(
                &bytes,
            )
            .ok()
        })
        .ok_or(WebSocketCloseCode::PolicyViolation)?;
    let claimed_jkt = websocket_holder_thumbprint(&protected.jwk)
        .map_err(|_| WebSocketCloseCode::PolicyViolation)?;
    // Verify the signature and socket context before any grant or durable
    // challenge lookup. The second verification pins the introspected holder.
    verify_formal_socket_proof(&WebSocketAuthVerificationRequest {
        compact_jws: dpop_proof,
        connection_nonce,
        session_grant,
        socket_origin: origin,
        challenge,
        challenge_elapsed: challenge.elapsed(),
        grant_cnf_jkt: &claimed_jkt,
        replay_ledger_hit: false,
        now: arkret_canonical::Timestamp::now(),
    })?;
    let stored = state
        .sync()
        .websocket_auth()
        .challenge(connection_nonce, &challenge.nonce)
        .await
        .map_err(|_| WebSocketCloseCode::InternalError)?
        .ok_or(WebSocketCloseCode::PolicyViolation)?;
    if stored.consumed
        || stored.issued_at != challenge.issued_at
        || stored.expires_at != challenge.expires_at
        || stored.canonical_origin != challenge.canonical_origin
        || stored.canonical_base_url != challenge.canonical_base_url
    {
        return Err(WebSocketCloseCode::PolicyViolation);
    }
    let session = crate::routing::identity::auth::websocket_session(state, session_grant)
        .await
        .map_err(|_| WebSocketCloseCode::PolicyViolation)?;
    let jkt = session
        .session_grant
        .as_ref()
        .map(|grant| grant.cnf_jkt.as_str())
        .ok_or(WebSocketCloseCode::PolicyViolation)?;
    let verified = verify_formal_socket_proof(&WebSocketAuthVerificationRequest {
        compact_jws: dpop_proof,
        connection_nonce,
        session_grant,
        socket_origin: origin,
        challenge,
        challenge_elapsed: challenge.elapsed(),
        grant_cnf_jkt: jkt,
        replay_ledger_hit: false,
        now: arkret_canonical::Timestamp::now(),
    })?;
    let key = verified.replay_ledger_key;
    let consumed = state
        .sync()
        .websocket_auth()
        .consume_challenge(
            connection_nonce,
            &challenge.nonce,
            &coland_services::sync::WebsocketReplayState {
                challenge_started: challenge.started,
                proof_iat: verified.proof.claims.iat,
                cnf_jkt: key.cnf_jkt,
                jti: key.jti,
                consumed_at: arkret_canonical::Timestamp::now(),
                retain_until: arkret_canonical::Timestamp::now()
                    + jiff::SignedDuration::from_secs(
                        arkret_wire::websocket_binding::WEBSOCKET_REPLAY_LEDGER_RETENTION_SECONDS
                            as i64,
                    ),
            },
        )
        .await
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    if !consumed {
        return Err(WebSocketCloseCode::PolicyViolation);
    }
    Ok(Credential {
        session,
        grant: Arc::new(zeroize::Zeroizing::new(session_grant.clone())),
    })
}

fn same_holder(old: &Credential, new: &Credential) -> bool {
    old.session.actor == new.session.actor
        && old.session.endpoint == new.session.endpoint
        && old.session.account_pk == new.session.account_pk
        && old.session.audience == new.session.audience
        && old
            .session
            .session_grant
            .as_ref()
            .map(|g| (&g.account_id, &g.holder_binding))
            == new
                .session
                .session_grant
                .as_ref()
                .map(|g| (&g.account_id, &g.holder_binding))
}

struct TrafficBudget {
    started: tokio::time::Instant,
    frames: usize,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}
impl TrafficBudget {
    fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            started: tokio::time::Instant::now(),
            frames: 0,
            bytes: 0,
            max_frames,
            max_bytes,
        }
    }
    fn take(&mut self, bytes: usize) -> bool {
        if self.started.elapsed() >= Duration::from_secs(1) {
            self.started = tokio::time::Instant::now();
            self.frames = 0;
            self.bytes = 0;
        }
        if self.frames >= self.max_frames || self.bytes.saturating_add(bytes) > self.max_bytes {
            return false;
        }
        self.frames += 1;
        self.bytes += bytes;
        true
    }
    fn add_bytes(&mut self, bytes: usize) -> bool {
        if self.bytes.saturating_add(bytes) > self.max_bytes {
            return false;
        }
        self.bytes += bytes;
        true
    }
    async fn wait(&mut self, bytes: usize) -> Result<(), WebSocketCloseCode> {
        if bytes > self.max_bytes {
            return Err(WebSocketCloseCode::MessageTooBig);
        }
        while !self.take(bytes) {
            tokio::time::sleep_until(self.started + Duration::from_secs(1)).await;
        }
        Ok(())
    }
}

async fn send(
    socket: &mut WebSocket,
    budget: &mut TrafficBudget,
    frame: &WebSocketServerFrame,
) -> Result<(), WebSocketCloseCode> {
    let bytes = arkret_canonical::canonical_json_bytes(frame)
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    budget.wait(bytes.len()).await?;
    send_unmetered(socket, frame).await
}

async fn send_unmetered(
    socket: &mut WebSocket,
    frame: &WebSocketServerFrame,
) -> Result<(), WebSocketCloseCode> {
    frame
        .validate()
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    let bytes = arkret_canonical::canonical_json_bytes(frame)
        .map_err(|_| WebSocketCloseCode::InternalError)?;
    send_encoded(socket, bytes).await
}

fn delivery_bytes(
    frame: &WebSocketServerFrame,
    parameters: &WebSocketOpenParameters,
) -> Result<Vec<u8>, WebSocketCloseCode> {
    match (frame, parameters) {
        (
            WebSocketServerFrame::Data {
                payload: WebSocketDataPayload::Events(events),
                channel_key,
            },
            WebSocketOpenParameters::Events(params),
        ) if !params.include_authority_signatures.unwrap_or(false) => {
            let mut projected = events.clone();
            projected.project_ordinary_event();
            let delivered = events_frame(channel_key, *projected);
            delivered
                .validate()
                .map_err(|_| WebSocketCloseCode::InternalError)?;
            arkret_canonical::canonical_json_bytes(&delivered)
        }
        (
            WebSocketServerFrame::Data {
                payload: WebSocketDataPayload::Account(delta),
                ..
            },
            WebSocketOpenParameters::Account(params),
        ) if !params.include_authority_signatures.unwrap_or(false) => {
            let mut value =
                serde_json::to_value(frame).map_err(|_| WebSocketCloseCode::InternalError)?;
            value["payload"] =
                arkret_models_collaboration::sync_frames::committed_event_subscribe::project_delta(
                    delta,
                )
                .map_err(|_| WebSocketCloseCode::InternalError)?;
            arkret_canonical::canonical_json_bytes(&value)
        }
        _ => arkret_canonical::canonical_json_bytes(frame),
    }
    .map_err(|_| WebSocketCloseCode::InternalError)
}

async fn send_encoded(socket: &mut WebSocket, bytes: Vec<u8>) -> Result<(), WebSocketCloseCode> {
    if bytes.len() > MAX_FRAME as usize {
        return Err(WebSocketCloseCode::MessageTooBig);
    }
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.send(Message::text(
            String::from_utf8(bytes).map_err(|_| WebSocketCloseCode::InternalError)?,
        )),
    )
    .await
    .map_err(|_| WebSocketCloseCode::InternalError)?
    .map_err(|_| WebSocketCloseCode::InternalError)
}

fn channel_error(id: &str, code: impl Into<ChannelCode>) -> WebSocketServerFrame {
    WebSocketServerFrame::ChannelError {
        channel_key: id.to_owned(),
        error: WebSocketTransportError::new(
            code.into(),
            "channel cannot continue under its requested authorization",
        ),
    }
}

fn account_frame(id: &str, frame: AccountSubscribeFrame) -> WebSocketServerFrame {
    if frame.kind == AccountSubscribeFrameKind::Delta {
        WebSocketServerFrame::Data {
            channel_key: id.to_owned(),
            payload: WebSocketDataPayload::Account(Box::new(frame)),
        }
    } else {
        WebSocketServerFrame::ChannelControl {
            channel_key: id.to_owned(),
            payload: WebSocketChannelControlPayload::Account(Box::new(frame)),
        }
    }
}
fn events_frame(id: &str, frame: CommittedEventSubscribeFrame) -> WebSocketServerFrame {
    if frame.kind == CommittedEventSubscribeFrameKind::CommittedEvent {
        WebSocketServerFrame::Data {
            channel_key: id.to_owned(),
            payload: WebSocketDataPayload::Events(Box::new(frame)),
        }
    } else {
        WebSocketServerFrame::ChannelControl {
            channel_key: id.to_owned(),
            payload: WebSocketChannelControlPayload::Events(Box::new(frame)),
        }
    }
}
fn signal_frame(id: &str, frame: SignalStreamFrame) -> WebSocketServerFrame {
    if matches!(frame, SignalStreamFrame::Signal { .. }) {
        WebSocketServerFrame::Data {
            channel_key: id.to_owned(),
            payload: WebSocketDataPayload::Signal(Box::new(frame)),
        }
    } else {
        WebSocketServerFrame::ChannelControl {
            channel_key: id.to_owned(),
            payload: WebSocketChannelControlPayload::Signal(Box::new(frame)),
        }
    }
}

fn terminal(frame: &WebSocketServerFrame) -> bool {
    matches!(frame, WebSocketServerFrame::ChannelError { .. })
        || matches!(frame,WebSocketServerFrame::ChannelControl {payload,..} if payload.is_terminal())
}

/// Revalidate the exact read inputs without building a snapshot or issuing
/// another handle. Queue progress is not authority to replace these inputs.
async fn check_read_inputs(
    state: &AppState,
    credential: &Credential,
    parameters: &WebSocketOpenParameters,
) -> Result<(), super::cursor::SyncCursorError> {
    match parameters {
        WebSocketOpenParameters::Account(p) => {
            let body = AccountSubscribeParameters {
                include_authority_signatures: Some(true),
                after: p.after.clone(),
                catchup: p.catchup,
                filter: p.filter.clone(),
                realm_list_parameters: p.realm_list_parameters.clone(),
                replace_filter: p.replace_filter,
            };
            super::subscribe::account_read_inputs_current(
                state,
                &credential.session,
                &body,
                p.wait_for.as_deref(),
            )
            .await
        }
        WebSocketOpenParameters::Events(p) => {
            if let Some(after) = p.after.as_deref() {
                let streams = p.stream_refs.as_deref().unwrap_or_default();
                let actors = p
                    .actor_ids
                    .iter()
                    .flatten()
                    .map(ToString::to_string)
                    .collect::<BTreeSet<_>>();
                let digest = super::events_query::events_subscribe_filter_digest(streams, &actors);
                super::cursor::parse_committed_stream_cursor(
                    state,
                    &credential.session,
                    &digest,
                    after,
                )
                .await
                .map(|_| ())
            } else {
                Ok(())
            }
        }
        WebSocketOpenParameters::Signal(_) => Ok(()),
    }
}

async fn current_read_inputs(
    state: &AppState,
    credential: &Credential,
    parameters: &WebSocketOpenParameters,
) -> Result<(), ErrorCode> {
    check_read_inputs(state, credential, parameters)
        .await
        .map_err(cursor_channel_error_code)
}

/// Check every token's syntax, purpose and lifetime before any handle lookup.
/// Recheck binding at delivery too, since access can change while queued.
async fn check_open_cursors(
    state: &AppState,
    credential: &Credential,
    parameters: &WebSocketOpenParameters,
) -> Result<(), ChannelCode> {
    use arkret_server::cursor::{Cursor, CursorPurpose};

    use super::cursor::SyncCursorError;

    let (after, page, wait) = match parameters {
        WebSocketOpenParameters::Account(p) => (
            p.after.as_deref(),
            p.realm_list_parameters
                .as_ref()
                .and_then(|p| p.after.as_ref())
                .map(|s| s.as_str()),
            p.wait_for.as_deref(),
        ),
        WebSocketOpenParameters::Events(p) => (p.after.as_deref(), None, None),
        WebSocketOpenParameters::Signal(_) => return Ok(()),
    };
    let now = arkret_canonical::Timestamp::now().as_millisecond();
    let mut expired = false;
    for (token, purpose) in [
        (after, CursorPurpose::Stream),
        (page, CursorPurpose::Stream),
        (wait, CursorPurpose::Barrier),
    ] {
        if let Some(token) = token
            && let Err(error) = Cursor::decode_for_purpose_at(token, now, &purpose)
        {
            if error.error_code() != Some(ErrorCode::StreamResyncRequired) {
                return Err(ChannelCode::CursorInvalid);
            }
            expired = true;
        }
    }
    if expired {
        return Err(ChannelCode::CursorExpired);
    }
    check_read_inputs(state, credential, parameters)
        .await
        .map_err(|error| match error {
            SyncCursorError::Invalid(_) => ChannelCode::CursorInvalid,
            SyncCursorError::Expired | SyncCursorError::Revoked => ChannelCode::CursorExpired,
            SyncCursorError::Mismatch(_) | SyncCursorError::Integrity(_) => {
                ChannelCode::CursorIntegrityInvalid
            }
            SyncCursorError::Unavailable(_) => ErrorCode::TemporarilyUnavailable.into(),
        })
}

/// Queuing is not delivery authorization. A revoke after enqueue must still
/// suppress the payload at the physical send boundary.
enum Delivery {
    Admit(Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>),
    DiscardSignal,
}

fn delivery_failure_code(error: crate::error::AppError) -> ErrorCode {
    if error.http_status().is_server_error() {
        ErrorCode::TemporarilyUnavailable
    } else {
        ErrorCode::CapabilityDenied
    }
}

async fn current_delivery(
    state: &AppState,
    credential: &Credential,
    pending: &mut PendingFrame,
    parameters: &WebSocketOpenParameters,
) -> Result<Delivery, ErrorCode> {
    if let PendingFrame::Signal {
        channel_key,
        envelope,
    } = pending
    {
        if !super::subscribe::stream_session_current(
            state,
            &credential.session,
            Some(credential.grant.as_str()),
        )
        .await
        {
            return Err(ErrorCode::Unauthenticated);
        }
        crate::routing::identity::session_actor::validated_session_actor(
            state,
            &credential.session,
        )
        .await
        .map_err(|_| ErrorCode::Unauthenticated)?;
        crate::routing::events::require_agent_session_scope(
            &credential.session,
            WebSocketOperationId::SignalStreamSubscribe.as_str(),
        )
        .map_err(|_| ErrorCode::CapabilityDenied)?;
        let Ok(admitted) = super::signal::admitted_signal_frame(
            state,
            &credential.session,
            envelope.as_ref().clone(),
        )
        .await
        else {
            // One expired or revoked envelope cannot retire this Account's
            // live rail for other scopes. Global credential checks stay above.
            return Ok(Delivery::DiscardSignal);
        };
        *pending = PendingFrame::Ready(signal_frame(channel_key, admitted));
        return Ok(Delivery::Admit(None));
    }
    let PendingFrame::Ready(frame) = pending else {
        unreachable!()
    };
    if !super::subscribe::stream_session_current(
        state,
        &credential.session,
        Some(credential.grant.as_str()),
    )
    .await
    {
        return Err(ErrorCode::Unauthenticated);
    }
    let actor = crate::routing::identity::session_actor::validated_session_actor(
        state,
        &credential.session,
    )
    .await
    .map_err(|_| ErrorCode::Unauthenticated)?;
    let operation = match frame {
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Account(_),
            ..
        } => Some(WebSocketOperationId::AccountStreamSubscribe),
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Events(_),
            ..
        } => Some(WebSocketOperationId::CommittedEventStreamSubscribe),
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Signal(_),
            ..
        }
        | WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Signal(_),
            ..
        } => Some(WebSocketOperationId::SignalStreamSubscribe),
        _ => None,
    };
    if operation.is_some_and(|op| {
        crate::routing::events::require_agent_session_scope(&credential.session, op.as_str())
            .is_err()
    }) {
        return Err(ErrorCode::CapabilityDenied);
    }
    match frame {
        WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Signal(control),
            ..
        } => {
            if !Box::pin(super::signal::handoff_control(
                state,
                &credential.session,
                control.as_mut(),
            ))
            .await
            {
                return Ok(Delivery::DiscardSignal);
            }
        }
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Signal(signal),
            ..
        } => {
            let SignalStreamFrame::Signal { envelope, .. } = signal.as_ref() else {
                return Err(ErrorCode::SchemaViolation);
            };
            let Ok(admitted) =
                super::signal::admitted_signal_frame(state, &credential.session, envelope.clone())
                    .await
            else {
                return Ok(Delivery::DiscardSignal);
            };
            **signal = admitted;
        }
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Events(events),
            ..
        } => {
            let account = actor.as_account_id().ok_or(ErrorCode::CapabilityDenied)?;
            let commit = events
                .committed_event()
                .ok_or(ErrorCode::SchemaViolation)?
                .commit();
            let row = match commit.stream_ref.realm_id() {
                None => super::committed_subscription::private_stream(
                    state,
                    &credential.session,
                    account,
                    &commit.stream_ref,
                )
                .await
                .map_err(|_| ErrorCode::CapabilityDenied)?,
                Some(realm) => {
                    let coland_storage::AccountRealmStreamList::Listed(rows) = state
                        .authority_commits()
                        .list_realm_streams_for_account(realm, account, &state.service_core_id())
                        .await
                        .map_err(|_| ErrorCode::TemporarilyUnavailable)?
                    else {
                        return Err(ErrorCode::CapabilityDenied);
                    };
                    rows.into_iter()
                        .find(|r| r.stream_ref(realm) == commit.stream_ref)
                        .ok_or(ErrorCode::CapabilityDenied)?
                }
            };
            if row
                .readable_floor
                .as_ref()
                .is_some_and(|floor| commit.stream_position < floor.oldest_position)
            {
                return Err(ErrorCode::StreamResyncRequired);
            }
        }
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Account(account_frame),
            ..
        } => {
            let account = actor.as_account_id().ok_or(ErrorCode::CapabilityDenied)?;
            let private_detail = account_frame.sidecar_windows.as_deref();
            let positions =
                if credential.session.agent_session().is_some() || private_detail.is_some() {
                    let WebSocketOpenParameters::Account(p) = parameters else {
                        return Err(ErrorCode::SchemaViolation);
                    };
                    let cursor = account_frame
                        .cursor
                        .as_deref()
                        .ok_or(ErrorCode::SchemaViolation)?;
                    let filter = super::subscribe::sync_filter_value(p.filter.as_ref());
                    Some(
                        super::cursor::parse_account_cursor(
                            cursor,
                            state,
                            Some(&credential.session),
                            filter.as_ref(),
                            arkret_canonical::Timestamp::now().as_millisecond(),
                            false,
                        )
                        .await
                        .map_err(cursor_channel_error_code)?,
                    )
                } else {
                    None
                };
            if let (Some([entry]), Some(positions)) = (private_detail, positions) {
                let WebSocketOpenParameters::Account(p) = parameters else {
                    return Err(ErrorCode::SchemaViolation);
                };
                let window = &entry.window;
                let Some(sidecar_id) = window.stream_ref.realm_id() else {
                    return Err(ErrorCode::SchemaViolation);
                };
                if !p
                    .filter
                    .as_ref()
                    .and_then(|f| f.stream_refs.as_ref())
                    .is_some_and(|refs| refs.contains(&window.stream_ref))
                {
                    return Err(ErrorCode::CapabilityDenied);
                }
                let pos = positions
                    .detail_positions
                    .get(sidecar_id.as_str())
                    .ok_or(ErrorCode::StreamResyncRequired)?;
                if !pos.stream_heads.iter().any(|h| {
                    h.stream_ref == window.stream_ref
                        && h.commit_id == window.head_commit_ref
                        && h.stream_position.checked_add(1) == Some(window.next_position)
                }) {
                    return Err(ErrorCode::StreamResyncRequired);
                }
                let Some((_reader, realm)) = crate::routing::events::pcr_history::private_reader(
                    state,
                    &credential.session,
                    account,
                )
                .await
                .map_err(delivery_failure_code)?
                else {
                    return Err(ErrorCode::CapabilityDenied);
                };
                let start = window
                    .next_position
                    .checked_sub(entry.committed_events.len() as u64)
                    .ok_or(ErrorCode::SchemaViolation)?;
                let publication = coland_storage::OwnerSidecarWindowPublication {
                    account: account.clone(),
                    realm,
                    cursor: pos.window_cursor.as_str().to_owned(),
                    expires_at_ms: pos.expires_at_ms,
                    streams: vec![(window.clone(), start)],
                };
                current_read_inputs(state, credential, parameters).await?;
                return Box::pin(super::account_frame_delivery_guard(
                    state,
                    &credential.session,
                    account_frame,
                    Some(&publication),
                ))
                .await
                .map(Delivery::Admit)
                .map_err(delivery_failure_code);
            }
            if let Some(realms) = &account_frame.realms_page {
                for (id, detail) in &realms.entries {
                    if detail.unavailable.is_some() {
                        continue;
                    }
                    let realm =
                        arkret_wire::RealmId::new(id).map_err(|_| ErrorCode::SchemaViolation)?;
                    let rows = state
                        .authority_commits()
                        .list_realm_streams_for_account(&realm, account, &state.service_core_id())
                        .await
                        .map_err(|_| ErrorCode::TemporarilyUnavailable)?;
                    let coland_storage::AccountRealmStreamList::Listed(rows) = rows else {
                        return Err(ErrorCode::CapabilityDenied);
                    };
                    for window in detail.streams.as_deref().unwrap_or_default() {
                        if !rows
                            .iter()
                            .any(|r| r.stream_ref(&realm) == window.stream_ref)
                        {
                            return Err(ErrorCode::StreamResyncRequired);
                        }
                    }
                    for view in detail.committed_events.as_deref().unwrap_or_default() {
                        let commit = view.commit();
                        if !rows.iter().any(|row| {
                            row.stream_ref(&realm) == commit.stream_ref
                                && row.readable_floor.as_ref().is_none_or(|floor| {
                                    commit.stream_position >= floor.oldest_position
                                })
                        }) {
                            return Err(ErrorCode::StreamResyncRequired);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    current_read_inputs(state, credential, parameters).await?;
    let input = match frame {
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Events(events),
            ..
        } => {
            let row = events.committed_event().ok_or(ErrorCode::SchemaViolation)?;
            Some(coland_storage::AccountContentDeliveryInput::committed(
                std::slice::from_ref(row),
            ))
        }
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Account(frame),
            ..
        } => Some(
            super::account_frame_input(&credential.session, frame)
                .map_err(|_| ErrorCode::SchemaViolation)?,
        ),
        _ => None,
    };
    if let Some(input) = input {
        // The governing cut can require a large provenance future. Poll it in
        // its own task instead of on top of the socket pump's async frames.
        // Cancellation must still drop an in-flight acquisition, and the
        // returned original guard remains held by the physical send below.
        struct CancelDeliveryAcquisition(tokio::task::AbortHandle);
        impl Drop for CancelDeliveryAcquisition {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let state = state.clone();
        let session = credential.session.clone();
        let task = tokio::spawn(Box::pin(async move {
            Box::pin(super::content_delivery_guard(&state, &session, &input))
                .await
                .map_err(delivery_failure_code)
        }));
        let _cancel = CancelDeliveryAcquisition(task.abort_handle());
        task.await
            .map_err(|_| ErrorCode::TemporarilyUnavailable)?
            .map(Delivery::Admit)
    } else {
        Ok(Delivery::Admit(None))
    }
}

struct Channel {
    operation: WebSocketOperationId,
    queue: mpsc::Receiver<QueuedFrame>,
    pending: Option<QueuedFrame>,
    worker: tokio::task::JoinHandle<()>,
}
struct QueuedFrame {
    frame: PendingFrame,
    read_inputs: WebSocketOpenParameters,
    _permit: OwnedSemaphorePermit,
}

/// A Signal remains an internal envelope until its physical delivery gate.
/// In particular, a queued candidate never contains a cached authorization.
enum PendingFrame {
    Ready(WebSocketServerFrame),
    Signal {
        channel_key: String,
        envelope: Box<arkret_wire::SignalEnvelope>,
    },
}

impl PendingFrame {
    fn length(&self) -> Result<usize, ErrorCode> {
        let bytes = match self {
            Self::Ready(frame) => arkret_canonical::canonical_json_bytes(frame),
            Self::Signal { envelope, .. } => arkret_canonical::canonical_json_bytes(envelope),
        }
        .map_err(|_| ErrorCode::InternalError)?;
        Ok(bytes.len())
    }

    fn terminal(&self) -> bool {
        matches!(self, Self::Ready(frame) if terminal(frame))
    }
}

enum ChannelInput {
    Bytes(bytes::Bytes),
    Signal(Box<super::signal::SignalCandidate>),
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn response_for(
    opening: bool,
    state: &AppState,
    credential: &Credential,
    parameters: &WebSocketOpenParameters,
) -> Response {
    let mut response = Response::new();
    match parameters {
        WebSocketOpenParameters::Account(p) => {
            let mut depot = Depot::new();
            if opening {
                depot.insert_typed(super::subscribe::NewAccountChannel);
            }
            if let Some(wait_for) = p.wait_for.as_ref() {
                depot.insert_typed(coland_http::route_dispatch::WaitForSyncToken(
                    wait_for.clone(),
                ));
            }
            let request = Request::new();
            let body = AccountSubscribeParameters {
                include_authority_signatures: Some(true),
                after: p.after.clone(),
                catchup: p.catchup,
                filter: p.filter.clone(),
                realm_list_parameters: p.realm_list_parameters.clone(),
                replace_filter: p.replace_filter,
            };
            super::subscribe::account_response(
                &mut depot,
                &request,
                &mut response,
                state.clone(),
                credential.session.clone(),
                body,
                Some(credential.grant.as_str().to_owned()),
            )
            .await;
        }
        WebSocketOpenParameters::Events(p) => {
            super::committed_subscription::websocket_response(
                state.clone(),
                credential.session.clone(),
                credential.grant.as_str().to_owned(),
                p.clone(),
                &mut response,
            )
            .await
        }
        // The worker reads internal live candidates directly. Constructing an
        // HTTP response here would admit every Signal before queueing as well.
        WebSocketOpenParameters::Signal(_) => {}
    }
    response
}

fn select_open(
    open: WebSocketOpenEnvelope,
    used: &mut BTreeSet<String>,
    drain: Option<u32>,
    at_capacity: impl FnOnce(WebSocketOperationId) -> bool,
) -> Result<(WebSocketOperationId, WebSocketOpenParameters), WebSocketServerFrame> {
    let key = open.channel_key.clone();
    open.admit(used, drain.is_some(), |_| true, at_capacity)
        .map_err(|code| match (code, drain) {
            (ChannelCode::Base(ErrorCode::TemporarilyUnavailable), Some(delay)) => {
                WebSocketServerFrame::ChannelError {
                    channel_key: key,
                    error: WebSocketTransportError::new(code, "connection is draining")
                        .with_retry_after_ms(delay),
                }
            }
            _ => channel_error(&key, code),
        })
}

fn open_problem_code(response: &Response) -> ChannelCode {
    if let salvo::http::ResBody::Once(bytes) = &response.body
        && let Ok(problem) = serde_json::from_slice::<arkret_wire::Problem>(bytes)
    {
        match problem
            .extensions
            .get("reason_code")
            .and_then(serde_json::Value::as_str)
        {
            Some("param_invalid") => return ChannelCode::ParamInvalid,
            Some("cursor_invalid") => return ChannelCode::CursorInvalid,
            Some("cursor_expired") => return ChannelCode::CursorExpired,
            Some("cursor_integrity_invalid") => return ChannelCode::CursorIntegrityInvalid,
            _ => {}
        }
    }
    problem_code(response).into()
}

fn cursor_channel_error_code(error: super::cursor::SyncCursorError) -> ErrorCode {
    let error = super::cursor::cursor_revoke_error(error);
    ErrorCode::from_wire(error.wire_code()).unwrap_or(ErrorCode::TemporarilyUnavailable)
}

fn problem_code(response: &Response) -> ErrorCode {
    if let salvo::http::ResBody::Once(bytes) = &response.body
        && let Ok(problem) = serde_json::from_slice::<arkret_wire::Problem>(bytes)
        && let Some(code) = ErrorCode::from_wire(problem.code())
    {
        return code;
    }
    match response
        .status_code
        .map(|code| code.as_u16())
        .unwrap_or(200)
    {
        401 => ErrorCode::Unauthenticated,
        403 => ErrorCode::CapabilityDenied,
        429 => ErrorCode::RateLimited,
        400 => ErrorCode::InvalidRequest,
        409 => ErrorCode::StreamResyncRequired,
        _ => ErrorCode::TemporarilyUnavailable,
    }
}

fn start_channel(
    state: AppState,
    id: String,
    operation: WebSocketOperationId,
    mut parameters: WebSocketOpenParameters,
    mut credentials: watch::Receiver<Credential>,
    ready: Arc<Notify>,
    failure: mpsc::Sender<(String, ErrorCode)>,
    initial_response: Response,
) -> Channel {
    let (tx, queue) = mpsc::channel(QUEUE_FRAMES as usize);
    let pending = Arc::new(Semaphore::new(QUEUE_FRAMES as usize));
    let worker = tokio::spawn(async move {
        let mut prepared = Some(initial_response);
        loop {
            let credential = credentials.borrow_and_update().clone();
            if !super::subscribe::stream_session_current(
                &state,
                &credential.session,
                Some(credential.grant.as_str()),
            )
            .await
            {
                let _ = failure.send((id.clone(), ErrorCode::Unauthenticated)).await;
                ready.notify_one();
                return;
            }
            if let Err(error) = crate::routing::events::require_agent_session_scope(
                &credential.session,
                operation.as_str(),
            ) {
                let _ = failure
                    .send((
                        id.clone(),
                        arkret_wire::ErrorCode::from_wire(error.wire_code())
                            .unwrap_or(ErrorCode::CapabilityDenied),
                    ))
                    .await;
                ready.notify_one();
                return;
            }
            let read_inputs = parameters.clone();
            let mut response = match prepared.take() {
                Some(response) => response,
                None => {
                    crate::routing::session_budget::reader(&credential.session)
                        .scope(response_for(false, &state, &credential, &parameters))
                        .await
                }
            };
            if response.status_code.is_some_and(|s| !s.is_success()) {
                let _ = failure.send((id.clone(), problem_code(&response))).await;
                ready.notify_one();
                return;
            }
            let mut body: futures_util::stream::BoxStream<'static, Result<ChannelInput, ()>> =
                if matches!(parameters, WebSocketOpenParameters::Signal(_)) {
                    super::signal::signal_candidates(
                        state.clone(),
                        credential.session.clone(),
                        Some(credential.grant.as_str().to_owned()),
                        None,
                        HEARTBEAT_MS as u64,
                    )
                    .map(|candidate| Ok(ChannelInput::Signal(Box::new(candidate))))
                    .boxed()
                } else {
                    response
                        .take_body()
                        .filter_map(|chunk| async move {
                            match chunk {
                                Ok(chunk) => chunk
                                    .into_data()
                                    .ok()
                                    .map(|bytes| Ok(ChannelInput::Bytes(bytes))),
                                Err(_) => Some(Err(())),
                            }
                        })
                        .boxed()
                };
            let mut event_trace = match &parameters {
                WebSocketOpenParameters::Events(p) => {
                    Some(CommittedEventStreamTrace::for_selection(
                        p.catchup.unwrap_or(false),
                        p.after.clone(),
                        p.stream_refs.clone().unwrap_or_default(),
                    ))
                }
                _ => None,
            };
            loop {
                let permit = match tokio::time::timeout(
                    Duration::from_secs(3),
                    pending.clone().acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    _ => {
                        metrics::counter!("coland_websocket_channel_failures_total", "stage" => "permit").increment(1);
                        let _ = failure.send((id.clone(), ErrorCode::RateLimited)).await;
                        ready.notify_one();
                        return;
                    }
                };
                let chunk = tokio::select! {
                    chunk=crate::routing::session_budget::reader(&credential.session).scope(body.next())=>chunk,
                    changed=credentials.changed()=>{if changed.is_err(){return;} break;}
                };
                let Some(chunk) = chunk else {
                    break;
                };
                let Ok(chunk) = chunk else {
                    let code = current_read_inputs(&state, &credential, &read_inputs)
                        .await
                        .err()
                        .unwrap_or(ErrorCode::TemporarilyUnavailable);
                    let _ = failure.send((id.clone(), code)).await;
                    ready.notify_one();
                    return;
                };
                let converted = match chunk {
                    ChannelInput::Signal(candidate) => match *candidate {
                        super::signal::SignalCandidate::Envelope(envelope) => {
                            Ok(PendingFrame::Signal {
                                channel_key: id.clone(),
                                envelope: Box::new(envelope),
                            })
                        }
                        super::signal::SignalCandidate::Control(frame) => {
                            Ok(PendingFrame::Ready(signal_frame(&id, frame)))
                        }
                    },
                    ChannelInput::Bytes(bytes) => match &mut parameters {
                        WebSocketOpenParameters::Account(p) => {
                            serde_json::from_slice::<AccountSubscribeFrame>(&bytes).map(|frame| {
                                if let Some(cursor) = frame.cursor.as_ref() {
                                    p.after = Some(cursor.clone());
                                }
                                account_frame(&id, frame)
                            })
                        }
                        WebSocketOpenParameters::Events(p) => serde_json::from_slice::<
                            CommittedEventSubscribeFrame,
                        >(&bytes)
                        .and_then(|frame| {
                            // Reject on the originating channel before publishing a cursor or
                            // queueing bytes.
                            // The delivery guard needs the original below. Validate
                            // coverage on the same projection the socket will send.
                            let mut delivered = frame.clone();
                            if !p.include_authority_signatures.unwrap_or(false) {
                                delivered.project_ordinary_event();
                            }
                            event_trace
                                .as_mut()
                                .expect("events channel")
                                .push(&delivered)
                                .map_err(|_| {
                                    <serde_json::Error as serde::de::Error>::custom(
                                        "events channel trace rejected",
                                    )
                                })?;
                            if let Some(cursor) = frame.cursor.as_ref() {
                                p.after = Some(cursor.clone());
                            }
                            Ok(events_frame(&id, frame))
                        }),
                        WebSocketOpenParameters::Signal(_) => unreachable!(),
                    }
                    .map(PendingFrame::Ready),
                };
                let Ok(frame) = converted else {
                    let _ = failure.send((id.clone(), ErrorCode::InternalError)).await;
                    ready.notify_one();
                    return;
                };
                let ending = frame.terminal();
                let bounded = match &frame {
                    PendingFrame::Ready(frame) => frame.validate().is_ok(),
                    PendingFrame::Signal { envelope, .. } => envelope.validate_structural().is_ok(),
                } && frame
                    .length()
                    .is_ok_and(|length| length <= MAX_FRAME as usize);
                let queued = QueuedFrame {
                    frame,
                    read_inputs: read_inputs.clone(),
                    _permit: permit,
                };
                let delivered = if !bounded {
                    false
                } else if operation == WebSocketOperationId::SignalStreamSubscribe {
                    tx.try_send(queued).is_ok()
                } else {
                    matches!(
                        tokio::time::timeout(Duration::from_secs(3), tx.send(queued)).await,
                        Ok(Ok(()))
                    )
                };
                if !delivered {
                    metrics::counter!("coland_websocket_channel_failures_total", "stage" => if bounded { "queue" } else { "frame" }).increment(1);
                    let _ = failure.send((id.clone(), ErrorCode::RateLimited)).await;
                    ready.notify_one();
                    return;
                }
                ready.notify_one();
                if ending {
                    return;
                }
            }
            if let WebSocketOpenParameters::Account(p) = &mut parameters {
                p.catchup = Some(false);
                p.wait_for = None;
                p.replace_filter = None;
            }
            if let WebSocketOpenParameters::Events(p) = &mut parameters {
                p.catchup = Some(false);
            }
        }
    });
    Channel {
        operation,
        queue,
        pending: None,
        worker,
    }
}

/// The application pump is kept unmounted until transport conformance and
/// all three authenticated readers have been verified together.
async fn connection(
    socket: &mut WebSocket,
    state: AppState,
    origin: String,
    base_url: String,
) -> WebSocketCloseCode {
    struct ActiveConnection;
    impl Drop for ActiveConnection {
        fn drop(&mut self) {
            metrics::gauge!("coland_websocket_active").decrement(1.0);
        }
    }
    metrics::gauge!("coland_websocket_active").increment(1.0);
    let _active = ActiveConnection;
    let id = opaque();
    let result = connection_inner(socket, state.clone(), origin, base_url, id.clone()).await;
    if state
        .sync()
        .websocket_auth()
        .release_connection(&id)
        .await
        .is_err()
    {
        metrics::counter!("coland_websocket_release_failures_total").increment(1);
        return WebSocketCloseCode::InternalError;
    }
    metrics::counter!("coland_websocket_closed_total", "code" => format!("{result:?}"))
        .increment(1);
    result
}

fn connection_lease(
    id: &str,
    state: &AppState,
    credential: &Credential,
) -> Result<coland_services::sync::WebsocketConnectionLease, WebSocketCloseCode> {
    let grant = credential
        .session
        .session_grant
        .as_ref()
        .ok_or(WebSocketCloseCode::PolicyViolation)?;
    let digest = |value: serde_json::Value| -> Result<String, WebSocketCloseCode> {
        let bytes = arkret_canonical::canonical_json_bytes(&value)
            .map_err(|_| WebSocketCloseCode::InternalError)?;
        Ok(arkret_canonical::base64url_encode(
            arkret_canonical::sha256_bytes(&bytes),
        ))
    };
    Ok(coland_services::sync::WebsocketConnectionLease {
        connection_nonce: id.to_owned(),
        session_binding: digest(serde_json::json!([
            state.service_id(),
            credential.session.token_hash
        ]))?,
        device_binding: digest(serde_json::json!([
            state.service_id(),
            credential.session.actor,
            grant.account_id,
            grant.holder_binding
        ]))?,
        expires_at: arkret_canonical::normalize_timestamp_canonical(
            (arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30))
                .min(credential.session.expires_at),
        ),
    })
}

fn next_lease_renewal() -> tokio::time::Instant {
    // Spread reconnect bursts well inside the 30-second connection lease.
    tokio::time::Instant::now() + Duration::from_millis(rand::random_range(8_000..=12_000))
}

async fn connection_inner(
    socket: &mut WebSocket,
    state: AppState,
    origin: String,
    base_url: String,
    id: String,
) -> WebSocketCloseCode {
    let mut outgoing = TrafficBudget::new(64, 4 * 1024 * 1024);
    let mut incoming_budget = TrafficBudget::new(64, 2 * 1024 * 1024);
    let mut signal_budget = TrafficBudget::new(16, 1024 * 1024);
    let mut renew_at = next_lease_renewal();
    let mut retry_pending_at: Option<tokio::time::Instant> = None;
    let mut challenge = match prepare_challenge(&state, &id, &origin, &base_url).await {
        Ok(c) => Some(c),
        Err(code) => return code,
    };
    let c = challenge.as_ref().unwrap();
    if let Err(code) = send(
        socket,
        &mut outgoing,
        &WebSocketServerFrame::Challenge {
            connection_nonce: id.clone(),
            nonce: c.nonce.clone(),
            expires_at: c.expires_at,
        },
    )
    .await
    {
        return code;
    }
    let ingress = WebSocketFrameIngress::new(MAX_FRAME, Some(MAX_FRAME));
    let mut credential: Option<Credential> = None;
    let mut credential_updates = None;
    let mut channels = BTreeMap::<String, Channel>::new();
    let mut used = BTreeSet::new();
    let mut schedule = VecDeque::<String>::new();
    let ready = Arc::new(Notify::new());
    let (failures, mut failure_rx) = mpsc::channel::<(String, ErrorCode)>(MAX_CHANNELS as usize);
    let started = tokio::time::Instant::now();
    let mut heartbeat = tokio::time::interval(Duration::from_millis(u64::from(HEARTBEAT_MS)));
    heartbeat.tick().await;
    let lifetime = Duration::from_secs(state.config().websocket_max_lifetime_seconds);
    let mut outstanding_ping: Option<String> = None;
    let mut drain_retry = None;
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut drain = state.subscribe_connection_drain();
    let mut service_drain_sent = false;
    loop {
        if !service_drain_sent && let Some(notice) = state.connection_drain() {
            service_drain_sent = true;
            drain_retry = Some(notice.reconnect_after_ms);
            let frame = WebSocketServerFrame::ConnectionControl {
                payload: WebSocketConnectionDrainPayload {
                    kind: WebSocketDrainMarker::Drain,
                    reconnect_after_ms: notice.reconnect_after_ms,
                    close_at: notice.deadline,
                    reason: Some("shutting_down".to_owned()),
                },
            };
            if let Err(code) = send(socket, &mut outgoing, &frame).await {
                return code;
            }
            let remaining =
                std::time::Duration::try_from(notice.deadline - arkret_canonical::Timestamp::now())
                    .unwrap_or(Duration::ZERO);
            let target = tokio::time::Instant::now() + remaining;
            drain_deadline = Some(drain_deadline.map_or(target, |existing| existing.min(target)));
        }
        let now = tokio::time::Instant::now();
        let mut maintenance = if drain_deadline.is_some() {
            Duration::MAX
        } else {
            lifetime.saturating_sub(started.elapsed())
        };
        if let Some(deadline) = retry_pending_at {
            maintenance = maintenance.min(deadline.saturating_duration_since(now));
        }
        if let Some(c) = challenge.as_ref() {
            let window = Duration::try_from(c.expires_at - c.issued_at).unwrap_or_default();
            maintenance = maintenance.min(window.saturating_sub(c.elapsed()));
        }
        if let Some(current) = credential.as_ref() {
            let left =
                Duration::try_from(current.session.expires_at - arkret_canonical::Timestamp::now())
                    .unwrap_or_default();
            let expiry = if challenge.is_none() {
                left.saturating_sub(Duration::from_secs(5))
            } else {
                left
            };
            maintenance = maintenance
                .min(renew_at.saturating_duration_since(now))
                .min(expiry);
        }
        tokio::select! {
            changed = drain.changed(), if !service_drain_sent => {
                if changed.is_err() {
                    return WebSocketCloseCode::GoingAway;
                }
            }
            _ = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                return WebSocketCloseCode::GoingAway;
            }
            _=tokio::time::sleep(maintenance)=>{
                if retry_pending_at.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                    retry_pending_at = None;
                    ready.notify_one();
                }
                if challenge.as_ref().is_some_and(|c|!c.is_open_after(c.elapsed())) {return WebSocketCloseCode::PolicyViolation;}
                if credential.as_ref().is_some_and(|c|arkret_canonical::Timestamp::now()>=c.session.expires_at) {return WebSocketCloseCode::PolicyViolation;}
                if let Some(current)=credential.as_ref() {
                    if tokio::time::Instant::now()>=renew_at {
                        if crate::routing::identity::auth::websocket_session(&state,current.grant.as_str()).await.is_err() {
                            return WebSocketCloseCode::PolicyViolation;
                        }
                        if !super::subscribe::stream_session_current(&state,&current.session,Some(current.grant.as_str())).await {return WebSocketCloseCode::PolicyViolation;}
                        let lease=match connection_lease(&id,&state,current){Ok(lease)=>lease,Err(code)=>return code};
                        match state.sync().websocket_auth().reserve_connection(&lease).await {Ok(true)=>{},_=>return WebSocketCloseCode::InternalError}
                        renew_at=next_lease_renewal();
                    }
                    if challenge.is_none() && current.session.expires_at-arkret_canonical::Timestamp::now()<=jiff::SignedDuration::from_secs(5) {
                        let c=match prepare_challenge(&state,&id,&origin,&base_url).await {Ok(c)=>c,Err(code)=>return code};
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::ReauthRequired {nonce:c.nonce.clone(),expires_at:c.expires_at}).await {return code;}
                        challenge=Some(c);
                    }
                }
                if drain_deadline.is_some_and(|deadline|tokio::time::Instant::now()>=deadline) {
                    return WebSocketCloseCode::GoingAway;
                }
                if drain_deadline.is_none() && started.elapsed().as_secs()>=state.config().websocket_max_lifetime_seconds {
                    let frame=WebSocketServerFrame::ConnectionControl {payload:WebSocketConnectionDrainPayload {kind:WebSocketDrainMarker::Drain,reconnect_after_ms:250,close_at:arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_secs(1),reason:None}};
                    if let Err(code)=send(socket,&mut outgoing,&frame).await {return code;}
                    drain_retry=Some(250);
                    drain_deadline=Some(tokio::time::Instant::now()+Duration::from_secs(1));
                }
            }
            _=heartbeat.tick(),if credential.is_some()=>{
                if outstanding_ping.is_some(){return WebSocketCloseCode::PolicyViolation;}
                let ping=opaque();
                if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Ping {ping_nonce:ping.clone(),sent_at:arkret_canonical::Timestamp::now()}).await{return code;}
                outstanding_ping=Some(ping);
            }
            Some((channel_key,code))=failure_rx.recv()=>{
                if !channels.contains_key(&channel_key){continue;}
                channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,code)).await{return code;}
                if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason:WebSocketClosedReason::Error}).await{return code;}
            }
            _=ready.notified(),if credential.is_some()=>{
                let count=schedule.len();
                for _ in 0..count {
                    let Some(channel_key)=schedule.pop_front() else{break;};
                    schedule.push_back(channel_key.clone());
                    let Some(channel)=channels.get_mut(&channel_key) else{continue;};
                    let operation=channel.operation;
                    let Some(queued)=channel.pending.take().or_else(||channel.queue.try_recv().ok()) else{continue;};
                    let length=match queued.frame.length(){Ok(length)=>length,Err(_)=>return WebSocketCloseCode::InternalError};
                    if channel.operation==WebSocketOperationId::SignalStreamSubscribe && !signal_budget.take(length) {
                        retry_pending_at = Some(signal_budget.started + Duration::from_secs(1));
                        channel.pending=Some(queued);continue;
                    }
                    if let Err(code)=outgoing.wait(length).await{return code;}
                    let QueuedFrame {mut frame,read_inputs,_permit}=queued;
                    let current=credential.as_ref().unwrap();
                    #[cfg(feature = "conformance-harness")]
                    if let PendingFrame::Ready(ready_frame)=&frame && let Err(error)=cursor_emission_probe::pause(&state,&read_inputs,ready_frame).await {
                        channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                        if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,error)).await{return code;}
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason:WebSocketClosedReason::Error}).await{return code;}
                        continue;
                    }
                    let delivery=match crate::routing::session_budget::reader(&current.session).scope(current_delivery(&state,current,&mut frame,&read_inputs)).await {
                        Ok(Delivery::Admit(guard))=>guard,
                        Ok(Delivery::DiscardSignal)=>{ready.notify_one();continue;},
                        Err(error)=>{
                            if error==ErrorCode::Unauthenticated{return WebSocketCloseCode::PolicyViolation;}
                            channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                            let reason = if error == ErrorCode::TemporarilyUnavailable {
                                WebSocketClosedReason::Error
                            } else {
                                WebSocketClosedReason::Unauthorized
                            };
                            if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,error)).await{return code;}
                            if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason}).await{return code;}
                            ready.notify_one();continue;
                        }
                    };
                    let PendingFrame::Ready(ready_frame)=&frame else{return WebSocketCloseCode::InternalError;};
                    let wire=match delivery_bytes(ready_frame,&read_inputs){Ok(bytes)=>bytes,Err(code)=>return code};
                    let actual_length=wire.len();
                    if actual_length>MAX_FRAME as usize || ready_frame.validate().is_err() {
                        channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                        if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,ErrorCode::RateLimited)).await{return code;}
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason:WebSocketClosedReason::Error}).await{return code;}
                        ready.notify_one();continue;
                    }
                    if actual_length>length && (!outgoing.add_bytes(actual_length-length)
                        || (operation==WebSocketOperationId::SignalStreamSubscribe && !signal_budget.add_bytes(actual_length-length))) {
                        // No producer will wake this frame after its budget resets.
                        let reset = if operation == WebSocketOperationId::SignalStreamSubscribe {
                            outgoing.started.max(signal_budget.started)
                        } else {
                            outgoing.started
                        } + Duration::from_secs(1);
                        retry_pending_at = Some(retry_pending_at.map_or(reset, |next| next.min(reset)));
                        if let Some(channel)=channels.get_mut(&channel_key){channel.pending=Some(QueuedFrame {frame,read_inputs,_permit});}
                        continue;
                    }
                    let ending=terminal(ready_frame);
                    if delivery.as_ref().is_some_and(|guard| !guard.permits_handoff()) {
                        return WebSocketCloseCode::PolicyViolation;
                    }
                    if let Err(code)=send_encoded(socket,wire).await{return code;}
                    if let Some(guard) = delivery && guard.finish().await.is_err() {return WebSocketCloseCode::InternalError;}
                    if ending {
                        channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason:WebSocketClosedReason::Completed}).await{return code;}
                    }
                    ready.notify_one();
                    break;
                }
            }
            message=socket.recv()=>{
                let message=match message {
                    Some(Ok(message))=>message,
                    Some(Err(salvo::Error::Other(error)))=>return match error.downcast_ref::<tokio_tungstenite::tungstenite::Error>() {
                        Some(tokio_tungstenite::tungstenite::Error::Capacity(_))=>WebSocketCloseCode::MessageTooBig,
                        Some(tokio_tungstenite::tungstenite::Error::Utf8(_)|tokio_tungstenite::tungstenite::Error::Protocol(_))=>WebSocketCloseCode::ProtocolError,
                        _=>WebSocketCloseCode::Normal,
                    },
                    _=>return WebSocketCloseCode::Normal,
                };
                if message.is_close(){return WebSocketCloseCode::Normal;}
                if !incoming_budget.take(message.as_bytes().len()) {
                    let frame=WebSocketServerFrame::ConnectionError {error:WebSocketTransportError::new(ErrorCode::RateLimited,"connection traffic quota exceeded")};
                    let _=send(socket,&mut outgoing,&frame).await;
                    return WebSocketCloseCode::Normal;
                }
                if message.is_ping()||message.is_pong(){continue;}
                if !message.is_text(){return WebSocketCloseCode::ProtocolError;}
                let incoming=match ingress.decode_server_ingress(message.as_bytes()){Ok(frame)=>frame,Err(error)=>return error.close_code.unwrap_or(WebSocketCloseCode::ProtocolError)};
                match incoming {
                    WebSocketClientIngress::Frame(WebSocketClientFrame::Authenticate {connection_nonce,session_grant,dpop_proof})=>{
                        let Some(c)=challenge.as_ref() else{return WebSocketCloseCode::ProtocolError;};
                        let frame=WebSocketClientFrame::Authenticate {connection_nonce,session_grant,dpop_proof};
                        let next=match authenticate(&state,&origin,c,&frame).await{Ok(c)=>c,Err(code)=>return code};
                        if credential.as_ref().is_some_and(|old|!same_holder(old,&next)){return WebSocketCloseCode::PolicyViolation;}
                        let lease=match connection_lease(&id,&state,&next){Ok(lease)=>lease,Err(code)=>return code};
                        match state.sync().websocket_auth().reserve_connection(&lease).await {
                            Ok(true)=>{},Ok(false)=>{
                                let frame=WebSocketServerFrame::ConnectionError {error:WebSocketTransportError::new(ErrorCode::RateLimited,"session or device connection quota exceeded")};
                                let _=send(socket,&mut outgoing,&frame).await;return WebSocketCloseCode::Normal;
                            },Err(_)=>return WebSocketCloseCode::InternalError,
                        }
                        renew_at=next_lease_renewal();
                        if let Some(tx)=credential_updates.as_ref(){watch::Sender::<Credential>::send_replace(tx,next.clone());}
                        else {let (tx,_)=watch::channel(next.clone());credential_updates=Some(tx);}
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Welcome {limits:limits(),authentication_expires_at:next.session.expires_at}).await{return code;}
                        credential=Some(next);challenge=None;
                    }
                    WebSocketClientIngress::Frame(WebSocketClientFrame::Open {..})=>return WebSocketCloseCode::ProtocolError,
                    WebSocketClientIngress::Open(open)=>{
                        let Some(current)=credential.as_ref() else{return WebSocketCloseCode::ProtocolError;};
                        if challenge.is_some(){return WebSocketCloseCode::ProtocolError;}
                        let channel_key=open.channel_key.clone();
                        if used.len()>=MAX_USED_CHANNEL_IDS && !used.contains(&channel_key) {return WebSocketCloseCode::PolicyViolation;}
                        let (operation,parameters)=match select_open(open,&mut used,drain_retry,|operation|{
                            channels.len()>=MAX_CHANNELS as usize ||
                                (operation!=WebSocketOperationId::CommittedEventStreamSubscribe && channels.values().any(|channel|channel.operation==operation))
                        }) {
                            Ok(selected)=>selected,
                            Err(frame)=>{
                                if let Err(code)=send(socket,&mut outgoing,&frame).await{return code;}
                                continue;
                            }
                        };
                        if let Err(error)=check_open_cursors(&state,current,&parameters).await {
                            if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,error)).await{return code;}
                            continue;
                        }
                        let refusal=if !super::subscribe::stream_session_current(&state,&current.session,Some(current.grant.as_str())).await {
                            Some(ErrorCode::Unauthenticated)
                        } else if crate::routing::events::require_agent_session_scope(&current.session,operation.as_str()).is_err(){
                            Some(ErrorCode::CapabilityDenied)
                        } else { None };
                        if let Some(error)=refusal {
                            if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,error)).await{return code;}
                            continue;
                        }
                        let response=crate::routing::session_budget::reader(&current.session).scope(response_for(true,&state,current,&parameters)).await;
                        if response.status_code.is_some_and(|s|!s.is_success()) {
                            if let Err(code)=send(socket,&mut outgoing,&channel_error(&channel_key,open_problem_code(&response))).await{return code;}
                            continue;
                        }
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Opened {channel_key:channel_key.clone()}).await{return code;}
                        let channel=start_channel(state.clone(),channel_key.clone(),operation,parameters,credential_updates.as_ref().unwrap().subscribe(),ready.clone(),failures.clone(),response);
                        channels.insert(channel_key.clone(),channel);schedule.push_back(channel_key);
                    }
                    WebSocketClientIngress::Frame(WebSocketClientFrame::Close {channel_key,..})=>{
                        if !used.contains(&channel_key){return WebSocketCloseCode::ProtocolError;}
                        channels.remove(&channel_key);schedule.retain(|id|id!=&channel_key);
                        if let Err(code)=send(socket,&mut outgoing,&WebSocketServerFrame::Closed {channel_key,reason:WebSocketClosedReason::ClientRequest}).await{return code;}
                    }
                    WebSocketClientIngress::Frame(WebSocketClientFrame::Pong {ping_nonce})=>{
                        if outstanding_ping.as_deref()!=Some(&ping_nonce){return WebSocketCloseCode::ProtocolError;}
                        outstanding_ping=None;
                    }
                }
            }
        }
    }
}

fn secure_transport(req: &Request, trusted_proxies: &[IpAddr]) -> bool {
    if req.scheme().as_str() == "https" {
        return true;
    }
    let peer = req
        .remote_addr()
        .as_ipv4()
        .map(|addr| IpAddr::V4(*addr.ip()))
        .or_else(|| {
            req.remote_addr()
                .as_ipv6()
                .map(|addr| IpAddr::V6(*addr.ip()))
        });
    if !peer.is_some_and(|peer| trusted_proxies.contains(&peer)) {
        return false;
    }
    let mut values = req.headers().get_all("x-forwarded-proto").iter();
    values.next().and_then(|value| value.to_str().ok()) == Some("https") && values.next().is_none()
}

#[handler]
pub(crate) async fn upgrade(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot
        .get_typed::<AppState>()
        .expect("state injected")
        .clone();
    if state.is_draining() {
        render_error(
            res,
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "service is draining",
        );
        return;
    }
    let reject = |res: &mut Response| {
        render_error(
            res,
            StatusCode::FORBIDDEN,
            "capability_denied",
            "WebSocket upgrade is not allowed",
        )
    };
    let Ok(public) = url::Url::parse(&state.config().public_base_url) else {
        reject(res);
        return;
    };
    if public.scheme() != "https"
        || !secure_transport(req, &state.config().tls_termination_proxy_ips)
        || req.uri().query().is_some()
    {
        reject(res);
        return;
    }
    let mut hosts = req.headers().get_all("host").iter();
    let expected = public[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    if hosts.next().and_then(|h| h.to_str().ok()) != Some(expected.as_str())
        || hosts.next().is_some()
    {
        reject(res);
        return;
    }
    let mut origins = req.headers().get_all("origin").iter();
    let Some(origin) = origins.next().and_then(|h| h.to_str().ok()) else {
        reject(res);
        return;
    };
    if origins.next().is_some() {
        reject(res);
        return;
    }
    let Ok(origin) = canonical_http_origin(origin) else {
        reject(res);
        return;
    };
    let same_origin = canonical_http_origin(&public.origin().ascii_serialization())
        .is_ok_and(|configured| configured == origin);
    let allowed = same_origin
        || state
            .config()
            .cors_allow_origin
            .as_deref()
            .is_some_and(|raw| {
                raw.split(',').any(|configured| {
                    canonical_http_origin(configured.trim())
                        .is_ok_and(|configured| configured == origin)
                })
            });
    if !allowed {
        reject(res);
        return;
    }
    let protocols = req
        .headers()
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .collect::<Vec<_>>();
    if !protocols.contains(&WEBSOCKET_SUBPROTOCOL) {
        reject(res);
        return;
    }
    let base_url = format!(
        "wss{}{}_arkret/ws",
        public
            .as_str()
            .strip_prefix("https")
            .unwrap()
            .trim_end_matches('/'),
        "/"
    );
    if arkret_wire::websocket_binding::validate_websocket_base_url(&base_url).is_err() {
        reject(res);
        return;
    }
    let origin = origin.to_string();
    if WebSocketUpgrade::new()
        .protocols(&[WEBSOCKET_SUBPROTOCOL])
        // Reassemble at most the profile hard ceiling, then enforce the
        // advertised lower limit in ingress. This consumes a bounded frame
        // before sending 1009 instead of dropping its unread TLS payload.
        .max_message_size(arkret_wire::websocket_binding::WEBSOCKET_HARD_MAX_FRAME_BYTES)
        .max_frame_size(arkret_wire::websocket_binding::WEBSOCKET_HARD_MAX_FRAME_BYTES)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_FRAME as usize)
        .upgrade(req, res, move |mut socket| async move {
            // The peer receives only a bounded non-secret close reason.
            let code = connection(&mut socket, state, origin, base_url).await;
            let sent = tokio::time::timeout(
                Duration::from_secs(5),
                socket.send(Message::close_with(code.as_u16(), "connection_closed")),
            )
            .await;
            if matches!(sent, Ok(Ok(()))) {
                // Keep the transport alive until the peer acknowledges Close.
                // Dropping unread TLS data can reset TCP and discard the code.
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while let Some(Ok(message)) = socket.recv().await {
                        if message.is_close() {
                            break;
                        }
                    }
                })
                .await;
            }
            // Receiving the peer's Close already queues tungstenite's reply.
            // An explicit send may then fail in Closing state; closing the
            // Sink still flushes that queued reply before dropping the stream.
            let _ = tokio::time::timeout(Duration::from_secs(5), SinkExt::close(&mut socket)).await;
        })
        .await
        .is_err()
    {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "WebSocket upgrade failed",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_window_storage_failures_interrupt_without_reclassifying_denials() {
        use coland_services::ServiceError;
        for error in [
            ServiceError::Database("lock timeout".into()),
            ServiceError::Conflict("temporarily_unavailable: authority busy".into()),
        ] {
            let failure = super::super::private_window_failure(error);
            assert_eq!(failure.wire_code(), "temporarily_unavailable");
            assert_eq!(
                delivery_failure_code(failure),
                ErrorCode::TemporarilyUnavailable
            );
        }
        for error in [
            ServiceError::NotFound("missing qualified reader".into()),
            ServiceError::Conflict("capability_denied: removed".into()),
            ServiceError::SchemaViolation("inconsistent frozen window".into()),
        ] {
            let failure = super::super::private_window_failure(error);
            assert_eq!(failure.wire_code(), "capability_denied");
            assert_eq!(delivery_failure_code(failure), ErrorCode::CapabilityDenied);
        }
    }

    #[test]
    fn published_confirmation_material_is_refused_after_proof_verification() {
        use arkret_signatures::websocket_auth::{
            WebSocketAuthProofRequest, build_websocket_auth_proof,
        };
        let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
        let fixture: serde_json::Value = serde_json::from_slice(
            &std::fs::read(artifacts.join("fixtures/websocket-binding-fixture.json")).unwrap(),
        )
        .unwrap();
        let kat = &fixture["dpop_kat"];
        let stored = &kat["challenge_state"];
        let issued_at = serde_json::from_value(stored["issued_at"].clone()).unwrap();
        let challenge = WebSocketChallengeRecord {
            connection_nonce: kat["connection_nonce"].as_str().unwrap().to_owned(),
            nonce: kat["nonce"].as_str().unwrap().to_owned(),
            canonical_origin: arkret_wire::WebOrigin::new(
                stored["canonical_origin"].as_str().unwrap(),
            )
            .unwrap(),
            canonical_base_url: stored["canonical_base_url"].as_str().unwrap().to_owned(),
            issued_at,
            expires_at: serde_json::from_value(stored["expires_at"].clone()).unwrap(),
            consumed: false,
        };
        let request = |proof: &str, jkt: &str| {
            verify_formal_socket_proof(&WebSocketAuthVerificationRequest {
                compact_jws: proof,
                connection_nonce: &challenge.connection_nonce,
                session_grant: kat["session_grant"].as_str().unwrap(),
                socket_origin: kat["origin"].as_str().unwrap(),
                challenge: &challenge,
                challenge_elapsed: std::time::Duration::ZERO,
                grant_cnf_jkt: jkt,
                replay_ledger_hit: false,
                now: issued_at,
            })
        };
        let published = kat["compact_jws"].as_str().unwrap();
        let jkt = kat["cnf_jkt"].as_str().unwrap();
        assert!(
            verify_websocket_auth_proof(&WebSocketAuthVerificationRequest {
                compact_jws: published,
                connection_nonce: &challenge.connection_nonce,
                session_grant: kat["session_grant"].as_str().unwrap(),
                socket_origin: kat["origin"].as_str().unwrap(),
                challenge: &challenge,
                challenge_elapsed: std::time::Duration::ZERO,
                grant_cnf_jkt: jkt,
                replay_ledger_hit: false,
                now: issued_at,
            })
            .is_ok()
        );
        assert!(matches!(
            request(published, jkt),
            Err(WebSocketCloseCode::PolicyViolation)
        ));
        let ordinary = build_websocket_auth_proof(
            &WebSocketAuthProofRequest {
                base_url: &challenge.canonical_base_url,
                session_grant: kat["session_grant"].as_str().unwrap(),
                nonce: &challenge.nonce,
                issued_at,
                jti: "d3MtYXV0aC1qdGktMDAwMg",
            },
            &ed25519_dalek::SigningKey::from_bytes(&[91; 32]),
        )
        .unwrap();
        assert!(request(&ordinary.compact_jws, &ordinary.jkt).is_ok());
    }

    #[test]
    fn invalid_cursor_channel_failure_keeps_its_structured_code() {
        assert_eq!(
            cursor_channel_error_code(super::super::cursor::SyncCursorError::Invalid("bad cursor")),
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn open_refusals_preserve_keys_and_obey_admission_order() {
        let ingress = WebSocketFrameIngress::new(MAX_FRAME, None);
        let mut used = BTreeSet::new();
        let mut attempt = |key: &str, selector: &str, drain, full| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "kind":"open","channel_key":key,"operation":selector,"parameters":{}
            }))
            .unwrap();
            let WebSocketClientIngress::Open(open) = ingress.decode_server_ingress(&bytes).unwrap()
            else {
                panic!("expected open")
            };
            match select_open(open, &mut used, drain, |_| full) {
                Ok(_) => None,
                Err(WebSocketServerFrame::ChannelError { channel_key, error }) => {
                    assert_eq!(channel_key, key);
                    Some((error.code, error.retry_after_ms))
                }
                _ => panic!("expected only a channel error"),
            }
        };
        let signal = WebSocketOperationId::SignalStreamSubscribe.as_str();
        let events = WebSocketOperationId::CommittedEventStreamSubscribe.as_str();
        assert_eq!(attempt("active", signal, None, false), None);
        assert_eq!(
            attempt("active", "unknown", Some(12), true),
            Some((ChannelCode::ChannelKeyReused, None))
        );
        assert_eq!(
            attempt("drained", "unknown", Some(12), true),
            Some((ErrorCode::TemporarilyUnavailable.into(), Some(12)))
        );
        assert_eq!(
            attempt("unsupported", "unknown", None, true),
            Some((ChannelCode::UnsupportedOperationVersion, None))
        );
        assert_eq!(
            attempt("full", events, None, true),
            Some((ErrorCode::RateLimited.into(), None))
        );
        assert_eq!(
            attempt("invalid", events, None, false),
            Some((ChannelCode::ParamInvalid, None))
        );
        for key in ["drained", "unsupported", "full", "invalid"] {
            assert_eq!(
                attempt(key, signal, None, false),
                Some((ChannelCode::ChannelKeyReused, None))
            );
        }
        assert_eq!(attempt("sibling", signal, None, false), None);
    }

    #[test]
    fn tls_termination_requires_the_exact_peer_and_one_https_attestation() {
        let trusted = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let mut request = Request::new();
        *request.scheme_mut() = "https".parse().unwrap();
        assert!(secure_transport(&request, &[]));
        *request.scheme_mut() = "http".parse().unwrap();
        assert!(!secure_transport(&request, &trusted));
        for peer in ["127.0.0.1:8698", "[::1]:8698"] {
            *request.remote_addr_mut() = peer.parse::<std::net::SocketAddr>().unwrap().into();
            assert!(!secure_transport(&request, &trusted));
            request
                .headers_mut()
                .insert("x-forwarded-proto", "https".parse().unwrap());
            assert!(secure_transport(&request, &trusted));
            assert!(!secure_transport(&request, &[]));
            for value in ["http", "https,http", "https, https", "HTTPS"] {
                request
                    .headers_mut()
                    .insert("x-forwarded-proto", value.parse().unwrap());
                assert!(!secure_transport(&request, &trusted));
            }
            request
                .headers_mut()
                .insert("x-forwarded-proto", "https".parse().unwrap());
            request
                .headers_mut()
                .append("x-forwarded-proto", "https".parse().unwrap());
            assert!(!secure_transport(&request, &trusted));
            request.headers_mut().remove("x-forwarded-proto");
        }
        *request.remote_addr_mut() = "192.0.2.1:8698"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        request
            .headers_mut()
            .insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!secure_transport(&request, &trusted));
    }

    #[tokio::test]
    async fn traffic_quota_bounds_both_bytes_and_frames_before_a_fresh_delivery_gate() {
        let mut budget = TrafficBudget::new(2, 100);
        assert!(budget.take(60));
        assert!(!budget.take(41));
        assert!(budget.take(40));
        assert!(!budget.take(1));
        let started = tokio::time::Instant::now();
        budget.wait(50).await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert!(budget.take(50));
        assert!(!budget.add_bytes(1));
        assert!(budget.wait(101).await.is_err());
    }
}

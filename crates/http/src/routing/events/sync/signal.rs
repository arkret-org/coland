//! Signal Extension rail (`zh/sync/signal.md`).
//!
//! Two local client surfaces:
//! - `POST /_arkret/self/signals`           — `ak.self.signal.command.send.v1`
//! - `GET  /_arkret/self/signals/subscribe` — `ak.self.signal.stream.subscribe.v1`
//!
//! Cross-service recipients are reached through the separate authenticated
//! single-hop `POST /_arkret/peer/signals/relay` federation binding.
//!
//! A Signal is not a durable Event: admitting one mints no Event id, advances
//! no authority Commit, enters no durable Event stream and produces no current state. The
//! only server-visible product classification is `signal_class`; the payload
//! type, the Strand / Message / Call / receipt target and the sender sequence
//! all live inside the ciphertext and are never reconstructible here.
//!
//! There is no plaintext branch (§3).

use std::collections::{BTreeMap, BTreeSet};

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::signal_operations::{
    SignalBatchItemOutcome, SignalBatchSubmitRequestBody, SignalBatchSubmitResponseBody,
    SignalRejectionReason, SignalSubmitResponseBody,
};
use arkret_wire::{SignalEnvelope, SignalRelayRequestBody};
use coland_http::error::AppError;
use coland_services::identity::SessionIdentityState;
use futures_util::stream::StreamExt;
use salvo::prelude::*;

use super::events_query::ndjson_line;
use super::subscribe::account_subscribe_session_or_render;
use crate::state::{AppState, EventNotification};

#[cfg(feature = "conformance-harness")]
mod emission_probe;

/// Default lifetime of one cursorless Signal connection. Reconnection may lose frames;
/// the relay never promises catch-up or delivery.
const SIGNAL_SUBSCRIBE_DEFAULT_WAIT_MS: u64 = 30_000;
/// Idle keepalive so an intermediary does not reap a quiet connection.
const SIGNAL_SUBSCRIBE_DEFAULT_HEARTBEAT_MS: u64 = 15_000;
/// A cursorless Signal rail cannot catch up across a reconnect gap. Keep the
/// normal bounded-response rollover below the product's five-second live
/// presence recovery target instead of inheriting the durable subscribe
/// surfaces' ten-second cooldown.
const SIGNAL_SUBSCRIBE_RECONNECT_AFTER_MS: u64 = 250;
/// How often the stream re-polls the relay. Signals are short-lived and are
/// not carried on the durable event broadcast, so the live rail polls.
const SIGNAL_SUBSCRIBE_POLL_MS: u64 = 250;

const MAX_SIGNAL_BATCH_ITEMS: usize = 64;
const MAX_SIGNAL_BATCH_BYTES: usize = 1024 * 1024;
const MAX_SIGNAL_ENVELOPE_BYTES: usize = 64 * 1024;

fn parse_signal_batch(bytes: &[u8]) -> Result<SignalBatchSubmitRequestBody, AppError> {
    let raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| AppError::json_invalid(error.to_string()))?;
    let size = |value: &serde_json::Value| {
        arkret_canonical::canonical_json_bytes(value)
            .map(|v| v.len())
            .map_err(|e| AppError::schema_violation(e.to_string()))
    };
    if size(&raw)? > MAX_SIGNAL_BATCH_BYTES {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "Signal batch exceeds 1 MiB"
        ));
    }
    if let Some(items) = raw.get("signals").and_then(serde_json::Value::as_array) {
        for item in items {
            if size(item)? > MAX_SIGNAL_ENVELOPE_BYTES {
                return Err(crate::app_error!(PayloadTooLarge, "Signal exceeds 64 KiB"));
            }
        }
    }
    let batch: SignalBatchSubmitRequestBody = serde_json::from_value(raw)
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    if !(1..=MAX_SIGNAL_BATCH_ITEMS).contains(&batch.signals.len()) {
        return Err(AppError::schema_violation("expected 1..64 signals"));
    }
    for envelope in &batch.signals {
        envelope
            .validate_wire_shape()
            .map_err(|error| AppError::schema_violation(error.to_string()))?;
    }
    Ok(batch)
}

/// `ak.self.signal.command.send.v1`.
///
/// The body is a batch of `1..=64` `ak.schema.signal_envelope.v1` [`SignalEnvelope`] items.
#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.signal.command.send")
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.signal.command.send.v1"))]
pub(super) async fn submit_signal(
    aa: crate::routing::system::extract::AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::JsonResult<SignalBatchSubmitResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    super::super::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
    )?;

    let body_bytes = req
        .payload_with_max_size(MAX_SIGNAL_BATCH_BYTES)
        .await
        .map_err(|error| crate::app_error!(PayloadTooLarge, error.to_string()))?;
    let batch = parse_signal_batch(body_bytes)?;

    let sender_actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    crate::routing::identity::auth::revalidate_agent_operation(state, &session).await?;
    let received_at = arkret_canonical::Timestamp::now();
    let mut outcomes = Vec::with_capacity(batch.signals.len());
    for envelope in &batch.signals {
        let digest = envelope
            .envelope_digest()
            .map_err(|error| signal_invalid(format!("signal envelope digest: {error}")))?;
        let item_result = async {
            let scope_authority =
                admit_session_signal(state, &session, envelope, &sender_actor, received_at).await?;
            publish_admitted_signal(state, envelope, &scope_authority, None).await
        }
        .await;
        match item_result {
            Ok(accepted) => outcomes.push(SignalBatchItemOutcome::Accepted {
                accepted: accepted.accepted,
                scope_ref: accepted.scope_ref,
                envelope_digest: accepted.envelope_digest,
            }),
            Err(err) => outcomes.push(SignalBatchItemOutcome::rejected(
                envelope.scope_ref.clone(),
                digest,
                signal_rejection(&err),
            )),
        }
    }

    coland_http::result::json_ok(SignalBatchSubmitResponseBody {
        outcomes,
        server_received_at: received_at,
    })
}

pub(crate) fn applet_signal_rejection_reason(error: &AppError) -> arkret_wire::ReasonCode {
    signal_rejection(error).reason_code()
}

/// Only the closed Signal item dictionary may leave the admission boundary.
fn signal_rejection(error: &AppError) -> SignalRejectionReason {
    use SignalRejectionReason as Reason;
    use arkret_wire::{ErrorCode, ReasonCode};

    match error.reason_code.as_deref() {
        Some(ReasonCode::PROOF_INVALID) => Reason::ProofInvalid,
        Some(ReasonCode::SIGNAL_TTL_OUT_OF_RANGE) => Reason::SignalTtlOutOfRange,
        Some(ReasonCode::SIGNAL_PLAINTEXT_FORBIDDEN) => Reason::SignalPlaintextForbidden,
        Some(ReasonCode::MLS_GOVERNANCE_BINDING_STALE) => Reason::MlsGovernanceBindingStale,
        _ => match error.code {
            ErrorCode::RateLimited => Reason::SignalScopeRateLimited,
            ErrorCode::TemporarilyUnavailable | ErrorCode::InternalError => {
                Reason::SignalDeliveryUnavailable
            }
            ErrorCode::InvalidRequest => Reason::ParamInvalid,
            ErrorCode::SignatureInvalid => Reason::ProofInvalid,
            _ => Reason::SignalClassDenied,
        },
    }
}

/// Applet transport is not a bearer identity or a peer Station. The independent
/// producer still proves its own current device/key and accepted scope basis.
async fn managed_signal_key(
    state: &AppState,
    envelope: &SignalEnvelope,
    installation: Option<(&arkret_wire::AppletId, &arkret_wire::DidCoreId)>,
    source: Option<&str>,
) -> Result<arkret_wire::StationSigningKey, AppError> {
    let invalid = || signal_proof_invalid("Signal does not bind a current managed Realm device");
    let actor = &envelope.sender_actor_id;
    let realm_actor = actor.as_realm_actor_id().ok_or_else(invalid)?;
    let device = envelope.sender_endpoint.device_id().ok_or_else(invalid)?;
    let current = state
        .device_credentials()
        .applet_managed_device_authority(actor, device, arkret_canonical::Timestamp::now())
        .await
        .map_err(|_| signal_rail_unavailable("resolve current managed Signal authority"))?
        .ok_or_else(invalid)?;
    if current.actor_id != *actor
        || current.device_id != *device
        || current.realm_id != realm_actor.realm_id
        || !current.scopes.contains_scope(&envelope.scope_ref)
        || envelope.sent_at < current.not_before
        || envelope.sent_at >= current.expires_at
        || source.is_some_and(|id| current.governance_service_id.as_str() != id)
        || installation.is_some_and(|(applet, service)| {
            &current.applet_id != applet || &current.source_service_id != service
        })
        || envelope.proof.verification_method.as_str()
            != format!("{}#{}", current.native_did, device)
    {
        return Err(invalid());
    }
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: current.public_key.to_vec(),
    };
    arkret_signatures::verify_ed25519_signal_proof(envelope, &public).map_err(|_| invalid())?;
    Ok(arkret_wire::StationSigningKey {
        actor: actor.clone(),
        verification_method: envelope.proof.verification_method.clone(),
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(current.public_key),
        )
        .map_err(|_| invalid())?,
        authorization_ref: current.authorization_ref.event_id,
    })
}

pub(crate) async fn submit_applet_signal(
    state: &AppState,
    cursor: &coland_storage::AppletReplayCursor,
    envelope: &SignalEnvelope,
    applet: &arkret_wire::AppletId,
    source: &arkret_wire::DidCoreId,
) -> Result<(), AppError> {
    envelope
        .validate_wire_shape()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    // Step 1: Managed actor ownership and active lifecycle in realm_control.
    let active = state
        .device_credentials()
        .applet_managed_actor_active(&envelope.sender_actor_id, applet, source)
        .await
        .map_err(|_| signal_rail_unavailable("resolve managed Signal actor state"))?;
    if !active {
        return Err(AppError::capability_denied(
            "Signal sender is not an active managed Realm actor of this Applet installation",
        ));
    }
    // Step 2: Current control_generation active device key and ak.signal_proof.v1 signature.
    managed_signal_key(
        state,
        envelope,
        Some((applet, source)),
        Some(state.service_id()),
    )
    .await?;
    // Step 3: Class outer TTL span ceiling.
    envelope.validate_structural().map_err(structural_error)?;
    // Step 4: Send clock skew and receipt expiry window.
    if !envelope.is_fresh_at(arkret_canonical::Timestamp::now()) {
        return Err(signal_invalid("signal envelope is already expired"));
    }
    // Steps 5-7: Membership, installation epoch parent/child Grants + Policies,
    // MLS genesis, authority_commit_id cut, winning MLS state + active leaf quadruple.
    let authority =
        verify_signal_scope_authority(state, envelope, &envelope.sender_actor_id).await?;
    // Step 8: Local live relay append and single-attempt remote fanout.
    publish_admitted_signal(state, envelope, &authority, Some(cursor)).await?;
    Ok(())
}

async fn publish_admitted_signal(
    state: &AppState,
    envelope: &SignalEnvelope,
    scope_authority: &coland_storage::SignalScopeAuthority,
    cursor: Option<&coland_storage::AppletReplayCursor>,
) -> Result<SignalSubmitResponseBody, AppError> {
    let sender_actor = &envelope.sender_actor_id;
    let envelope_digest = envelope
        .envelope_digest()
        .map_err(|error| signal_invalid(format!("signal envelope digest: {error}")))?
        .as_str()
        .to_owned();
    let relay_key = envelope
        .scope_ref
        .require_realm_id()
        .map_err(structural_error)?
        .as_str();

    // §2 — the server does short-term replay suppression on the complete
    // envelope digest only. A repeat inside the retention window is answered
    // as accepted without a second relay append: a Signal has no durable
    // receipt to reissue, so the only observable difference must be that it is
    // not delivered twice.
    let record = coland_storage::SignalRelayRecord {
        realm_id: relay_key.to_owned(),
        scope_ref: envelope.scope_ref.clone(),
        sender_actor_id: sender_actor.to_string(),
        sender_device_id: envelope
            .sender_endpoint
            .device_id()
            .map(ToString::to_string),
        signal_class: envelope.signal_class,
        envelope_digest: envelope_digest.clone(),
        sent_at: envelope.sent_at,
        expires_at: envelope.expires_at,
        envelope: envelope.clone(),
        position: 0,
    };
    let appended = match cursor {
        Some(cursor) => state
            .persistence()
            .append_applet_signal(record, cursor)
            .await
            .map_err(coland_services::ServiceError::from),
        None => state.deliveries().append_signal(record).await,
    }
    .map_err(|error| {
        tracing::error!(%error, "failed to append signal to the live relay");
        signal_rail_unavailable("append the signal to the live relay")
    })?;
    if appended {
        let _ = state.publish_event_notification(EventNotification::signal(
            relay_key.to_owned(),
            envelope.signal_class,
        ));
        if sender_actor.as_realm_actor_id().is_some()
            || sender_actor
                .as_account_id()
                .is_some_and(|account| account.station_id == state.service_core_id())
        {
            relay_signal_to_remote_services(state, envelope, &scope_authority.recipient_actors)
                .await;
        }
    }

    Ok(SignalSubmitResponseBody {
        accepted: true,
        scope_ref: envelope.scope_ref.clone(),
        envelope_digest: arkret_wire::Hash::new(envelope_digest)
            .map_err(|error| signal_invalid(format!("signal envelope digest: {error}")))?,
        server_received_at: Some(arkret_canonical::Timestamp::now()),
    })
}

/// Fan one admitted local Signal out to each eligible remote recipient service.
///
/// The protocol deliberately gives this path no durable outbox, retry, or
/// acknowledgement semantics. Each destination is attempted once in a
/// detached task; failure is diagnostic-only and never changes the sender's
/// opaque accepted outcome.
async fn relay_signal_to_remote_services(
    state: &AppState,
    envelope: &SignalEnvelope,
    recipients: &[arkret_wire::ActorId],
) {
    let Some(realm_id) = envelope.scope_ref.realm_id() else {
        return;
    };
    let Ok(destinations) = remote_recipient_services(state, recipients).await else {
        return;
    };
    for destination_id in destinations {
        let state = state.clone();
        let request = SignalRelayRequestBody {
            realm_id: realm_id.clone(),
            signals: vec![envelope.clone()],
        };
        tokio::spawn(async move {
            if let Err(error) = crate::routing::federation::outbox::relay_signal_once(
                &state,
                &destination_id,
                &request,
            )
            .await
            {
                tracing::debug!(
                    %error,
                    %destination_id,
                    realm = %request.realm_id,
                    "single-attempt Signal peer relay failed"
                );
            }
        });
    }
}

async fn remote_recipient_services(
    state: &AppState,
    recipients: &[arkret_wire::ActorId],
) -> Result<BTreeSet<String>, AppError> {
    let mut destinations = BTreeSet::new();
    for actor in recipients {
        let station = crate::routing::actor_delivery_station(state, actor).await?;
        if station != state.service_core_id() {
            destinations.insert(station.to_string());
        }
    }
    Ok(destinations)
}

pub(crate) async fn admit_signal(
    state: &AppState,
    session: &SessionIdentityState,
    envelope: &SignalEnvelope,
) -> Result<(), AppError> {
    let received_at = arkret_canonical::Timestamp::now();
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    admit_session_signal(state, session, envelope, &actor, received_at)
        .await
        .map(|_| ())
}

async fn admit_session_signal(
    state: &AppState,
    session: &SessionIdentityState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
    received_at: arkret_canonical::Timestamp,
) -> Result<coland_storage::SignalScopeAuthority, AppError> {
    if &envelope.sender_actor_id != actor || actor.as_account_id().is_none() {
        return Err(AppError::capability_denied(
            "signal sender_actor_id must match the bearer session actor",
        ));
    }

    match (&envelope.sender_endpoint, session.agent_session()) {
        (arkret_wire::EndpointId::Device { device_id }, None)
            if device_id.as_str() == session.require_human_device_id() =>
        {
            verify_signal_device_proof(state, envelope, actor).await
        }
        (arkret_wire::EndpointId::AgentRuntime { .. }, Some(_)) => {
            verify_signal_agent_proof(state, session, envelope, actor, received_at).await
        }
        _ => Err(AppError::capability_denied(
            "signal sender endpoint must match the bearer session",
        )),
    }?;
    if !envelope.is_fresh_at(received_at) {
        return Err(signal_invalid("Signal is outside its receipt window"));
    }
    if let Some(realm) = envelope.scope_ref.realm_id() {
        require_signal_content_mapping(state, session, realm).await?;
    }
    verify_signal_scope_authority(state, envelope, actor).await
}

/// Resolve both declared and current accepted governance cuts in one read transaction.
pub(crate) async fn verify_signal_scope_authority(
    state: &AppState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
) -> Result<coland_storage::SignalScopeAuthority, AppError> {
    verify_signal_scope_authority_with_product(state, envelope, actor, false, None, None).await
}

async fn verify_signal_scope_authority_with_product(
    state: &AppState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
    include_product_authority: bool,
    recipient: Option<(&arkret_wire::ActorId, &arkret_wire::EndpointId)>,
    product_agent: Option<(
        &arkret_wire::AccountId,
        &arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    )>,
) -> Result<coland_storage::SignalScopeAuthority, AppError> {
    let authority = state
        .authority_commits()
        .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
            sender_endpoint: Some((&envelope.sender_endpoint, envelope.expires_at)),
            recipient,
            include_product_authority,
            product_agent,

            scope: &envelope.scope_ref,
            authority_commit_id: &envelope.authority_commit_id,
            sender: actor,
            signal_class: envelope.signal_class,
            sent_at: envelope.sent_at,
            at: arkret_canonical::Timestamp::now(),
        })
        .await
        .map_err(|error| {
            tracing::warn!(%error,"verified Signal governance is unavailable");
            signal_rail_unavailable("resolve historical and current Signal scope authority")
        })?
        .map_err(|reason| {
            AppError::from_rejection(reason.error_code(), "Signal is not eligible in this scope")
                .with_reason_code(reason.reason_code().as_str())
        })?;
    if !mls_ciphersuite_is_active(&envelope.encrypted_payload.aead_profile)
        || authority.current_mls.epoch != envelope.encrypted_payload.epoch
        || authority.current_mls.current_mls_commit_event_ref.as_str()
            != envelope.encrypted_payload.key_ref.group_state_ref
        || authority.historical_mls_event_ref.as_str()
            != envelope.encrypted_payload.key_ref.group_state_ref
        || authority.cipher_suite != envelope.encrypted_payload.aead_profile
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "Signal MLS basis does not match the accepted cuts",
        )
        .with_reason_code(arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE));
    }
    Ok(authority)
}

async fn verify_signal_device_proof(
    state: &AppState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
) -> Result<(), AppError> {
    resolve_local_signal_device_key(state, envelope, actor)
        .await
        .map(|_| ())
}

/// Resolve a delivery key only after the full current local device and producer gate.
async fn resolve_local_signal_device_key(
    state: &AppState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
) -> Result<arkret_wire::StationSigningKey, AppError> {
    let sender_device_id = envelope
        .sender_endpoint
        .device_id()
        .ok_or_else(|| signal_proof_invalid("ordinary Signal sender requires a device endpoint"))?;
    // This identity adapter owns only this Station's account device directory.
    // A peer's account must not borrow a local same-principal device record.
    require_local_signal_device_account(actor, state.service_id())?;
    // Account shape alone does not distinguish an Agent. Accepted local
    // provisioning must never be downgraded into an ordinary device lookup.
    if envelope.scope_ref.realm_id().is_some_and(|realm| {
        state.projections().read(|projection| {
            projection
                .agent_membership_binding(realm.as_str(), &actor.to_string())
                .is_some()
        })
    }) || crate::routing::identity::agent_pcr::agent_record_for_actor(state, actor)
        .await
        .map_err(|_| signal_rail_unavailable("resolve the Signal sender provisioning"))?
        .is_some()
    {
        return Err(signal_proof_invalid(
            "Signal has no registered Agent sender carrier",
        ));
    }
    let facet =
        crate::routing::identity::device_signing::try_resolve_device_signing_directory_facet(
            state,
            envelope
                .sender_actor_id
                .require_signing_principal_id()?
                .as_str(),
            sender_device_id.as_str(),
        )
        .await
        .map_err(|error| {
            tracing::error!(
                %error,
                actor = %envelope.sender_actor_id,
                device = %sender_device_id,
                "failed to resolve the signal sender device signing key"
            );
            signal_rail_unavailable("resolve the device signing directory")
        })?;
    if !matches!(
        facet.status,
        crate::routing::identity::device_signing::DeviceStatus::Active
    ) || facet.device_authorize_event_id.is_none()
        || !facet
            .authorized_device_generation
            .is_some_and(|generation| generation >= 1)
    {
        return Err(signal_proof_invalid(
            "signal sender device is not active and authorized",
        ));
    }
    // Current authorization includes the exact accepted Event/generation,
    // revocation, and the original authorization's time window.
    if crate::routing::identity::device_signing::current_device_authorization(
        state,
        actor,
        sender_device_id,
        &facet,
    )
    .await
    .map_err(|_| signal_rail_unavailable("resolve current device authorization"))?
    .is_none()
    {
        return Err(signal_proof_invalid(
            "signal device authorization is not currently effective",
        ));
    }
    // §1 — `verification_method` is the directory lookup key and the SDK's
    // shared structural contract already binds its principal and device.
    // That structural binding is never
    // the authorization: the key material verified against comes from the
    // accepted device directory row (`signing_key_did`), not from anything the
    // envelope carries.
    let multibase = facet
        .signing_key_did
        .as_deref()
        .and_then(|value| value.strip_prefix("did:key:"))
        .ok_or_else(|| signal_proof_invalid("signal sender device signing key is unavailable"))?;
    let public_key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: multibase.to_owned(),
    };
    // `signal.md` §3 — the Signal transcript is the SDK's, not this crate's: it
    // commits to `envelope_digest` (the envelope with `proof` removed) and names
    // the sending device, so a signature can never be replayed across the Event
    // rail. The state-dependent admission checks §3 also requires — that the
    // method resolves to this device's active signing key, and that the device
    // may send into this scope — ran above.
    arkret_signatures::verify_ed25519_signal_signature(envelope, &public_key).map_err(|error| {
        tracing::warn!(
            %error,
            actor = %envelope.sender_actor_id,
            device = %sender_device_id,
            "signal device proof verification failed"
        );
        signal_proof_invalid("signal device proof verification failed")
    })?;
    envelope
        .aead_binding()
        .validate()
        .map_err(structural_error)?;
    let raw_key = public_key
        .ed25519_bytes()
        .map_err(|_| signal_proof_invalid("Signal device key encoding is invalid"))?;
    Ok(arkret_wire::StationSigningKey {
        actor: actor.clone(),
        verification_method: envelope.proof.verification_method.clone(),
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(raw_key),
        )
        .map_err(|_| signal_proof_invalid("Signal device key encoding is invalid"))?,
        authorization_ref: facet
            .device_authorize_event_id
            .ok_or_else(|| signal_proof_invalid("Signal device authorization is missing"))?,
    })
}

/// Recipient admission resolves remote exact-account authority through the
/// registered peer keys surface, with the same verified attestation gate as
/// self signer lookup. Peer relay itself never enters this device gate.
pub(crate) async fn resolve_signal_delivery_device_key(
    state: &AppState,
    recipient: &arkret_wire::AccountId,
    envelope: &SignalEnvelope,
) -> Result<arkret_wire::StationSigningKey, AppError> {
    let actor = &envelope.sender_actor_id;
    if actor.as_realm_actor_id().is_some() {
        return managed_signal_key(state, envelope, None, None).await;
    }
    let account = actor
        .as_account_id()
        .ok_or_else(|| signal_proof_invalid("ordinary sender requires an account"))?;
    if account.station_id == state.service_core_id() {
        return resolve_local_signal_device_key(state, envelope, actor).await;
    }
    let device = envelope
        .sender_endpoint
        .device_id()
        .ok_or_else(|| signal_proof_invalid("ordinary sender requires a device"))?;
    let record = crate::routing::identity::keys::current_device_projection_for_signer(
        state,
        recipient,
        envelope
            .scope_ref
            .require_realm_id()
            .map_err(structural_error)?,
        account,
        device,
    )
    .await
    .ok_or_else(|| {
        signal_rail_unavailable("verify current remote exact-account device authority")
    })?;
    let projection = record.device_projection;
    let multibase = projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| signal_proof_invalid("remote device key is unavailable"))?;
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: multibase.to_owned(),
    };
    arkret_signatures::verify_ed25519_signal_proof(envelope, &public)
        .map_err(|_| signal_proof_invalid("remote Signal producer proof is invalid"))?;
    let raw = public
        .ed25519_bytes()
        .map_err(|_| signal_proof_invalid("remote device key encoding is invalid"))?;
    Ok(arkret_wire::StationSigningKey {
        actor: actor.clone(),
        verification_method: envelope.proof.verification_method.clone(),
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(raw),
        )
        .map_err(|_| signal_proof_invalid("remote device key encoding is invalid"))?,
        authorization_ref: projection.device_authorize_event_id,
    })
}

async fn verify_signal_agent_proof(
    state: &AppState,
    session: &SessionIdentityState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
    received_at: arkret_canonical::Timestamp,
) -> Result<(), AppError> {
    let agent_session = session
        .agent_session()
        .filter(|agent| agent.freshness_state == arkret_wire::FreshnessState::Fresh)
        .ok_or_else(|| signal_proof_invalid("Agent Signal requires a fresh Agent session"))?;
    let _ = agent_session;
    let grant = session.session_grant.as_ref().ok_or_else(|| {
        signal_proof_invalid("Agent Signal requires a typed session-grant authority binding")
    })?;
    let arkret_models_identity::session_credential::SessionGrantHolderBinding::AgentRuntime {
        agent_id,
        agent_key_authorization_ref,
        verification_method,
    } = &grant.holder_binding
    else {
        return Err(signal_proof_invalid(
            "Agent Signal cannot use a human-device session grant",
        ));
    };
    if agent_id != actor.require_signing_principal_id()?
        || !matches!(&envelope.sender_endpoint, arkret_wire::EndpointId::AgentRuntime { verification_method: method } if method == verification_method)
    {
        return Err(AppError::capability_denied(
            "Agent Signal does not match its typed session-grant key binding",
        ));
    }

    verify_signal_agent_current_authority(
        state,
        envelope,
        actor,
        Some((
            agent_key_authorization_ref,
            verification_method,
            received_at,
        )),
    )
    .await
}

pub(crate) async fn invitation_agent_key(
    state: &AppState,
    envelope: &SignalEnvelope,
) -> Result<arkret_signatures::PublicKeyMaterial, AppError> {
    verify_signal_agent_current_authority(state, envelope, &envelope.sender_actor_id, None).await?;
    let record = crate::routing::identity::agent_pcr::agent_record_for_actor(
        state,
        &envelope.sender_actor_id,
    )
    .await
    .map_err(|_| signal_rail_unavailable("resolve accepted Agent invitation key"))?
    .ok_or_else(|| signal_proof_invalid("Agent is unavailable"))?;
    let runtime = record
        .runtime_bindings()
        .map_err(|_| signal_proof_invalid("Agent runtime binding is inconsistent"))?
        .active_binding
        .ok_or_else(|| signal_proof_invalid("Agent runtime binding is absent"))?;
    let key = arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
        &runtime.key_authorization_event,
    )
    .map_err(|_| signal_proof_invalid("Agent invitation key is invalid"))?;
    agent_runtime_signal_public_key(&key.public_key, &runtime.public_key_digest)
}

async fn verify_signal_agent_current_authority(
    state: &AppState,
    envelope: &SignalEnvelope,
    actor: &arkret_wire::ActorId,
    session_binding: Option<(
        &arkret_wire::EventId,
        &arkret_wire::DidUrl,
        arkret_canonical::Timestamp,
    )>,
) -> Result<(), AppError> {
    let agent_id = actor.require_signing_principal_id()?;
    let agent_record = crate::routing::identity::agent_pcr::agent_record_for_actor(state, actor)
        .await
        .map_err(|_| signal_rail_unavailable("resolve the Signal Agent provisioning"))?
        .ok_or_else(|| signal_proof_invalid("Signal sender is not an accepted Agent"))?;
    if agent_record.state
        != arkret_models_collaboration::agent_operations::AgentLifecycleState::Active
    {
        return Err(signal_proof_invalid("Signal Agent is not active"));
    }
    let runtime = agent_record
        .runtime_bindings()
        .map_err(|_| signal_proof_invalid("Signal Agent runtime binding is inconsistent"))?
        .active_binding
        .ok_or_else(|| signal_proof_invalid("Signal Agent has no active runtime binding"))?;
    if runtime.verification_method != envelope.proof.verification_method {
        return Err(signal_proof_invalid(
            "Signal Agent proof method differs from the active runtime binding",
        ));
    }
    if let Some((agent_key_authorization_ref, verification_method, _)) = &session_binding
        && (runtime.authorized_event_ref != **agent_key_authorization_ref
            || runtime.verification_method != **verification_method)
    {
        return Err(signal_proof_invalid(
            "Signal Agent session names a stale runtime authorization",
        ));
    }

    let active_authorizations =
        crate::routing::identity::agents::accepted_active_agent_key_authorizations(
            state,
            &agent_record,
        )
        .await
        .map_err(|_| signal_rail_unavailable("resolve accepted Agent key state"))?;
    if active_authorizations.is_empty() {
        return Err(signal_proof_invalid(
            "Signal Agent has no current accepted key authorization",
        ));
    }
    for (key_id, authorization_ref) in active_authorizations {
        let authorization = state
            .event_queries()
            .canonical_event(&authorization_ref)
            .await
            .map_err(|_| signal_rail_unavailable("resolve Agent key authorization"))?
            .ok_or_else(|| signal_proof_invalid("Agent key authorization is unavailable"))?;
        let event: arkret_wire::Event = serde_json::from_value(authorization.envelope)
            .map_err(|_| signal_proof_invalid("Agent authorization Event is invalid"))?;
        let key =
            arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
                &event,
            )
            .map_err(|_| signal_proof_invalid("Agent authorization key is invalid"))?;
        if key.agent_id != *agent_id
            || key.agent_key_id.as_str() != key_id
            || key.verification_method != runtime.verification_method
            || key.public_key_digest != runtime.public_key_digest
        {
            return Err(signal_proof_invalid(
                "Agent has conflicting current runtime key authorizations",
            ));
        }
    }

    // The authenticated grant binds the runtime authorization, while its
    // session public key authenticates HTTP DPoP only. Signal producers sign
    // with the independently accepted Agent runtime key (signal.md section 1).
    let authorized_key =
        arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
            &runtime.key_authorization_event,
        )
        .map_err(|_| signal_proof_invalid("Agent authorization Event key is invalid"))?;
    let public_key =
        agent_runtime_signal_public_key(&authorized_key.public_key, &runtime.public_key_digest)?;
    arkret_signatures::verify_ed25519_signal_signature(envelope, &public_key).map_err(|error| {
        tracing::warn!(
            %error,
            actor = %envelope.sender_actor_id,
            "signal Agent proof verification failed"
        );
        signal_proof_invalid("signal Agent proof verification failed")
    })?;
    envelope
        .aead_binding()
        .validate()
        .map_err(structural_error)?;
    if let Some((_, _, received_at)) = session_binding
        && !envelope.is_fresh_at(received_at)
    {
        return Err(signal_invalid("Signal is outside its receipt window"));
    }
    crate::routing::identity::agent_pcr::validate_agent_controller_binding(
        state,
        &agent_record,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    let controller_account =
        crate::routing::identity::agent_pcr::agent_controller_account(state, &agent_record).await?;
    if let Some(realm) = envelope.scope_ref.realm_id() {
        let owner_direct = if let Some(account) = actor.as_account_id() {
            state
                .authority_commits()
                .agent_owner_direct_scope(realm, account, &controller_account)
                .await
                .map_err(|_| signal_rail_unavailable("resolve Signal private scope"))?
        } else {
            false
        };
        if !owner_direct {
            let account = actor
                .as_account_id()
                .ok_or_else(|| AppError::capability_denied("Signal authority is unavailable"))?;
            let mode = state
                .authority_commits()
                .current_agent_result(
                    realm,
                    &arkret_wire::CurrentSelector::AgentInteraction {
                        agent_account_id: account.clone(),
                    },
                )
                .await
                .map_err(|_| signal_rail_unavailable("resolve Signal authority"))?;
            if !matches!(mode, Some(arkret_wire::CurrentState::Value { value, .. }) if serde_json::from_value::<arkret_models_collaboration::agent_interaction::AgentInteractionCurrentValue>(value.clone()).is_ok_and(|v| v.controller_account_id == controller_account && v.interaction_mode == arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public))
            {
                return Err(AppError::capability_denied(
                    "Signal authority is unavailable",
                ));
            }
        }
        let controller_actor = arkret_wire::ActorId::account(controller_account);
        let controller_realms = state
            .authority_commits()
            .signal_recipient_realms(&controller_actor)
            .await
            .map_err(|_| {
                signal_rail_unavailable("resolve the Signal Agent controller membership")
            })?;
        if !controller_realms.contains(realm) {
            return Err(AppError::capability_denied(
                "Signal Agent controller is not a current Realm member",
            ));
        }
    }
    Ok(())
}

fn agent_runtime_signal_public_key(
    key: &arkret_models_identity::agent_signer_evidence::AgentSigningPublicKey,
    expected_digest: &arkret_wire::Hash,
) -> Result<arkret_signatures::PublicKeyMaterial, AppError> {
    let public_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(key.key.as_str())
            .map_err(|_| signal_proof_invalid("Agent runtime public key is invalid"))?,
    };
    if public_key
        .raw_ed25519_digest()
        .map_err(|_| signal_proof_invalid("Agent runtime public key is invalid"))?
        != *expected_digest
    {
        return Err(signal_proof_invalid(
            "Agent runtime public key differs from its accepted binding",
        ));
    }
    Ok(public_key)
}

fn require_local_signal_device_account(
    actor: &arkret_wire::ActorId,
    station_id: &str,
) -> Result<(), AppError> {
    if actor
        .as_account_id()
        .is_some_and(|account| account.station_id.as_str() == station_id)
    {
        Ok(())
    } else {
        Err(signal_proof_invalid(
            "the exact Signal account has no accepted device directory here",
        ))
    }
}

/// Admit one item from an authenticated single-hop peer relay.
///
/// Every item-level failure is returned only to the caller for audit logging;
/// the HTTP handler deliberately converts it to the same opaque accepted
/// outcome. Request authentication and request-shape failures are handled
/// before this function is entered.
pub(crate) async fn accept_peer_signal(
    state: &AppState,
    source_id: &str,
    envelope: &SignalEnvelope,
) -> Result<(), AppError> {
    let authority = signal_outer_authority(state, source_id, envelope).await?;
    // The authenticated source Station owns current ordinary-device admission.
    // Destination transport admission cannot authenticate a foreign producer
    // using a local same-principal directory or an MLS public-tree lookup.
    // Recipients still authenticate the original proof before consuming it.
    let sender_actor = &envelope.sender_actor_id;
    let has_local_recipient = authority.recipient_actors.iter().any(|actor| {
        actor != sender_actor
            && actor
                .as_account_id()
                .is_some_and(|account| account.station_id.as_str() == state.service_id().as_str())
    });
    if !has_local_recipient {
        return Ok(());
    }

    let envelope_digest = envelope
        .envelope_digest()
        .map_err(|error| signal_invalid(format!("signal envelope digest: {error}")))?
        .as_str()
        .to_owned();
    let appended = state
        .deliveries()
        .append_signal(coland_storage::SignalRelayRecord {
            realm_id: envelope
                .scope_ref
                .require_realm_id()
                .map_err(structural_error)?
                .as_str()
                .to_owned(),
            scope_ref: envelope.scope_ref.clone(),
            sender_actor_id: sender_actor.to_string(),
            sender_device_id: envelope
                .sender_endpoint
                .device_id()
                .map(ToString::to_string),
            signal_class: envelope.signal_class,
            envelope_digest,
            sent_at: envelope.sent_at,
            expires_at: envelope.expires_at,
            envelope: envelope.clone(),
            position: 0,
        })
        .await
        .map_err(|_| signal_rail_unavailable("append peer signal to the live relay"))?;
    if appended {
        let _ = state.publish_event_notification(EventNotification::signal(
            envelope
                .scope_ref
                .require_realm_id()
                .map_err(structural_error)?
                .as_str()
                .to_owned(),
            envelope.signal_class,
        ));
    }
    Ok(())
}

/// Revalidate current source authority immediately before signing a peer request.
pub(crate) async fn admit_outbound_signal(
    state: &AppState,
    destination_id: &str,
    envelope: &SignalEnvelope,
) -> Result<(), AppError> {
    let actor = &envelope.sender_actor_id;
    let authority = signal_outer_authority(state, state.service_id(), envelope).await?;
    if !remote_recipient_services(state, &authority.recipient_actors)
        .await?
        .contains(destination_id)
    {
        return Err(signal_invalid(
            "Signal destination has no current eligible member",
        ));
    }
    match &envelope.sender_endpoint {
        arkret_wire::EndpointId::Device { .. } if actor.as_realm_actor_id().is_some() => Ok(()),
        arkret_wire::EndpointId::Device { .. } => {
            verify_signal_device_proof(state, envelope, actor).await
        }
        arkret_wire::EndpointId::AgentRuntime { .. } => {
            verify_signal_agent_current_authority(state, envelope, actor, None).await
        }
    }
}

#[cfg(feature = "test-support")]
impl AppState {}

/// Server-visible checks shared by source dispatch and destination admission.
pub(crate) async fn admit_signal_outer(
    state: &AppState,
    source_id: &str,
    envelope: &SignalEnvelope,
) -> Result<(), AppError> {
    signal_outer_authority(state, source_id, envelope)
        .await
        .map(|_| ())
}

async fn signal_outer_authority(
    state: &AppState,
    source_id: &str,
    envelope: &SignalEnvelope,
) -> Result<coland_storage::SignalScopeAuthority, AppError> {
    let sender = validate_signal_outer(source_id, envelope)?;
    let authority = verify_signal_scope_authority(state, envelope, sender).await?;
    if sender.as_realm_actor_id().is_some() {
        managed_signal_key(state, envelope, None, Some(source_id)).await?;
    }
    Ok(authority)
}

fn validate_signal_outer<'a>(
    source_id: &str,
    envelope: &'a SignalEnvelope,
) -> Result<&'a arkret_wire::ActorId, AppError> {
    envelope.validate_structural().map_err(structural_error)?;
    if !envelope
        .proof
        .signature
        .as_deref()
        .is_some_and(arkret_wire::is_raw_ed25519_signature)
    {
        return Err(signal_proof_invalid("invalid Ed25519 signature encoding"));
    }
    if !envelope.is_fresh_at(arkret_canonical::Timestamp::now()) {
        return Err(signal_invalid("signal envelope is already expired"));
    }
    let sender_actor = &envelope.sender_actor_id;
    if sender_actor
        .as_account_id()
        .is_some_and(|account| account.station_id.as_str() != source_id)
    {
        return Err(signal_invalid(
            "Signal sender route does not match the authenticated source Station",
        ));
    }
    Ok(sender_actor)
}

fn mls_ciphersuite_is_active(canonical_id: &str) -> bool {
    arkret_wire::MLS_CIPHERSUITES
        .iter()
        .any(|suite| suite.canonical_id == canonical_id && suite.status == "active")
}

/// Map the SDK's structural rejection onto the registered wire code. The TTL
/// and byte ceilings retain their registered codes; other violations are
/// malformed envelopes.
fn structural_error(error: arkret_wire::WireError) -> AppError {
    let error_code = error.error_code();
    let message = error.to_string();
    if error_code == Some(arkret_wire::ErrorCode::InvalidRequest) {
        let invalid = crate::app_error!(InvalidRequest, message);
        return match error.reason_code() {
            Some(arkret_wire::ReasonCode::SignalTtlOutOfRange) => {
                invalid.with_reason_code(arkret_wire::ReasonCode::SIGNAL_TTL_OUT_OF_RANGE)
            }
            _ => invalid,
        };
    }
    if error_code == Some(arkret_wire::ErrorCode::PayloadTooLarge) {
        return crate::app_error!(PayloadTooLarge, message);
    }
    signal_invalid(message)
}

fn signal_invalid(message: impl Into<String>) -> AppError {
    crate::app_error!(InvalidRequest, message)
}

fn signal_proof_invalid(message: impl Into<String>) -> AppError {
    crate::app_error!(SignatureInvalid, message)
        .with_reason_code(arkret_wire::ReasonCode::PROOF_INVALID)
}

fn signal_rail_unavailable(what: &str) -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        format!("the signal rail could not {what}"),
    )
}

/// `ak.self.signal.stream.subscribe.v1` at `GET /_arkret/self/signals/subscribe`.
///
/// NDJSON of the verbatim admitted [`SignalEnvelope`], so a receiver verifies
/// `proof` over the exact canonical bytes the sender signed. §4 forbids a new
/// stream frame kind or server-visible selector per payload type, and the
/// binding table gives this operation no request body and no durable cursor:
/// the stream therefore takes no scope selector and no `after` token. It emits
/// envelope lines plus bounded transport control frames only.
#[handler]
#[tracing::instrument(skip_all, fields(op = "ak.self.signal.stream.subscribe.v1"))]
pub(super) async fn signal_subscribe(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot
        .get_typed::<AppState>()
        .expect("state injected")
        .clone();
    let session = match account_subscribe_session_or_render(&state, req, res).await {
        Some(session) => session,
        None => return,
    };
    let grant = super::subscribe::stream_grant(req);
    if let Err(error) = super::super::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_SIGNAL_STREAM_SUBSCRIBE_V1,
    ) {
        coland_http::error::render_error(
            res,
            error.http_status(),
            error.wire_code(),
            &error.message,
        );
        return;
    }

    let max_duration_ms = super::query_param(req, "max_duration_ms")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(SIGNAL_SUBSCRIBE_DEFAULT_WAIT_MS)
        .min(600_000);
    let heartbeat_ms = super::query_param(req, "heartbeat_ms")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(SIGNAL_SUBSCRIBE_DEFAULT_HEARTBEAT_MS)
        .max(100);

    signal_response(
        state,
        session,
        grant,
        res,
        Some(max_duration_ms),
        heartbeat_ms,
    );
}

pub(super) fn signal_response(
    state: AppState,
    session: SessionIdentityState,
    grant: Option<String>,
    res: &mut Response,
    max_duration_ms: Option<u64>,
    heartbeat_ms: u64,
) {
    let reader = crate::routing::session_budget::reader(&session);
    let body_stream = signal_candidates(state.clone(), session.clone(), grant.clone(), max_duration_ms, heartbeat_ms)
        .filter_map(move |candidate| {
            let state = state.clone();
            let session = session.clone();
            let grant = grant.clone();
            async move {
                let frame = match candidate {
                    SignalCandidate::Control(mut frame) => {
                        if matches!(&frame, SignalStreamFrame::CallMediaLease { .. })
                            && (!super::subscribe::stream_session_current(&state, &session, grant.as_deref()).await
                                || !Box::pin(handoff_control(&state, &session, &mut frame)).await)
                        {
                            return None;
                        }
                        frame
                    }
                    SignalCandidate::Envelope(envelope) => {
                        match admitted_signal_frame(&state, &session, envelope).await {
                            Ok(frame) => frame,
                            Err(error) => {
                                #[cfg(feature = "conformance-harness")]
                                tracing::warn!(code=error.wire_code(), %error, "conformance Signal frame refused by the production emission gate");
                                #[cfg(not(feature = "conformance-harness"))]
                                let _ = error;
                                return None;
                            }
                        }
                    }
                };
                Some(Ok::<bytes::Bytes, std::io::Error>(ndjson_line(&frame)))
            }
        });
    let _ = res.add_header("content-type", "application/x-ndjson", true);
    res.stream(crate::routing::session_budget::delivery(
        reader,
        body_stream.boxed(),
    ));
}

/// Internal live candidates carry no delivery authority. Each transport admits
/// them once at its own physical output boundary, after any bounded queue.
pub(super) enum SignalCandidate {
    Control(SignalStreamFrame),
    Envelope(SignalEnvelope),
}

/// A subscription can be backpressured between two legs from one poll.
/// Only the original leg can be renewed, with its current media and deadline.
pub(super) async fn handoff_control(
    state: &AppState,
    session: &SessionIdentityState,
    frame: &mut SignalStreamFrame,
) -> bool {
    let SignalStreamFrame::CallMediaLease {
        scope_ref,
        call_id,
        actor_id,
        endpoint,
        roster_join_commit_id,
        authorization_event_ref,
        ..
    } = &*frame
    else {
        return true;
    };
    let current = live_call_leases(state, session).await;
    let Some(fresh) = current.into_iter().find(|candidate| {
        matches!(candidate, SignalStreamFrame::CallMediaLease {
            scope_ref: scope, call_id: call, actor_id: actor, endpoint: recipient,
            roster_join_commit_id: join, authorization_event_ref: authorization, ..
        } if scope == scope_ref && call == call_id && actor == actor_id && recipient == endpoint
            && join == roster_join_commit_id && authorization == authorization_event_ref)
    }) else {
        return false;
    };
    if !state
        .authority_commits()
        .record_call_lease(&fresh)
        .await
        .unwrap_or(false)
    {
        return false;
    }
    *frame = fresh;
    true
}

async fn live_call_leases(
    state: &AppState,
    session: &SessionIdentityState,
) -> Vec<SignalStreamFrame> {
    let Ok(actor) =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await
    else {
        return vec![];
    };
    let Ok(endpoint) = signal_recipient_endpoint(session) else {
        return vec![];
    };
    let scope = if let Some(agent) = session.agent_session() {
        if agent.freshness_state != arkret_wire::FreshnessState::Fresh {
            return vec![];
        }
        let (Some(grant), Some(details)) = (&session.session_grant, &agent.metadata.scope_details)
        else {
            return vec![];
        };
        Some((grant.scopes.as_slice(), details))
    } else {
        None
    };
    state
        .authority_commits()
        .live_call_leases(
            state.service_id(),
            &actor,
            &endpoint,
            session.expires_at,
            scope,
        )
        .await
        .unwrap_or_default()
}

fn lease_wakeup(notification: &EventNotification, realms: &BTreeMap<String, u64>) -> bool {
    matches!(
        notification.kind,
        crate::state::EventNotificationKind::CallLeaseRefresh
    ) && realms.contains_key(&notification.realm_id)
}

pub(super) fn signal_candidates(
    state: AppState,
    session: SessionIdentityState,
    grant: Option<String>,
    max_duration_ms: Option<u64>,
    heartbeat_ms: u64,
) -> impl futures_util::Stream<Item = SignalCandidate> + Send + 'static {
    let body_stream = async_stream::stream! {
        let mut drain = state.subscribe_connection_drain();
        let mut lease_events = state.subscribe_event_notifications();
        let mut listening = true;
        if let Some(notice) = state.connection_drain() {
            let frame = SignalStreamFrame::Drain {
                reconnect_after_ms: Some(u64::from(notice.reconnect_after_ms)),
                reason: Some("shutting_down".to_owned()),
            };
            yield SignalCandidate::Control(frame);
            return;
        }
        let Ok(mut live_starts) = signal_subscription_start(&state, &session).await else {
            yield SignalCandidate::Control(SignalStreamFrame::Unauthorized { reason:None });
            return;
        };
        yield SignalCandidate::Control(SignalStreamFrame::HEARTBEAT);
        let deadline = max_duration_ms.map(|ms|tokio::time::Instant::now()+std::time::Duration::from_millis(ms));
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_millis(heartbeat_ms));
        heartbeat.tick().await;
        let mut lease_refresh=tokio::time::interval(std::time::Duration::from_secs(25));
        lease_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut poll = tokio::time::interval(std::time::Duration::from_millis(
            SIGNAL_SUBSCRIBE_POLL_MS,
        ));
        loop {
            tokio::select! {
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        let reconnect_after_ms = drain
                            .borrow()
                            .map(|notice| u64::from(notice.reconnect_after_ms))
                            .unwrap_or(SIGNAL_SUBSCRIBE_RECONNECT_AFTER_MS);
                        let frame = SignalStreamFrame::Drain {
                            reconnect_after_ms: Some(reconnect_after_ms),
                            reason: Some("shutting_down".to_owned()),
                        };
                        yield SignalCandidate::Control(frame);
                        break;
                    }
                }
                _ = async { match deadline { Some(deadline)=>tokio::time::sleep_until(deadline).await,None=>std::future::pending().await } } => {
                    let frame = SignalStreamFrame::Drain {
                        reconnect_after_ms: Some(SIGNAL_SUBSCRIBE_RECONNECT_AFTER_MS),
                        reason: None,
                    };
                    yield SignalCandidate::Control(frame);
                    break;
                }
                _ = lease_refresh.tick() => {
                    if !super::subscribe::stream_session_current(&state, &session, grant.as_deref()).await {
                        yield SignalCandidate::Control(SignalStreamFrame::Unauthorized {reason:None});
                        break;
                    }
                    for frame in Box::pin(live_call_leases(&state,&session)).await {
                        if matches!(&frame,SignalStreamFrame::CallMediaLease{authority_valid_until,..} if *authority_valid_until>arkret_canonical::Timestamp::now()){
                            yield SignalCandidate::Control(frame);
                        }
                    }
                }
                notice = lease_events.recv(), if listening => {
                    // A new endpoint may just have missed a periodic tick.
                    // Coalesce hints into the same session-checked renewal
                    // path and keep the ordinary timer when the relay stops.
                    match notice {
                        Ok(notification) if lease_wakeup(&notification, &live_starts) => {
                            lease_refresh.reset_immediately();
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => listening = false,
                        _ => {}
                    }
                }
                _ = poll.tick() => {
                    if !super::subscribe::stream_session_current(&state, &session, grant.as_deref()).await {
                        yield SignalCandidate::Control(SignalStreamFrame::Unauthorized { reason:None });
                        break;
                    }
                    for envelope in pending_signals_for_subscriber(&state, &session, &mut live_starts).await {
                        yield SignalCandidate::Envelope(envelope);
                    }
                }
                _ = heartbeat.tick() => {
                    yield SignalCandidate::Control(SignalStreamFrame::HEARTBEAT);
                }
            }
        }
    };

    body_stream
}

/// Fresh current admission belongs to the recipient authenticated self boundary,
/// separately from peer relay. Never return a frame if current authority is unknown.
pub(crate) async fn admitted_signal_frame(
    state: &AppState,
    session: &SessionIdentityState,
    envelope: SignalEnvelope,
) -> Result<SignalStreamFrame, AppError> {
    #[cfg(feature = "conformance-harness")]
    let admission_started = std::time::Instant::now();
    use arkret_models_identity::{
        CurrentSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
        SignerKeysQueryRequestBody,
    };
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    let recipient = actor
        .as_account_id()
        .cloned()
        .ok_or_else(|| signal_invalid("recipient is not an account"))?;
    let source = match &envelope.sender_actor_id {
        arkret_wire::ActorId::Account { account_id } => account_id.station_id.clone(),
        arkret_wire::ActorId::Realm { realm_actor_id } => {
            state
                .authority_commits()
                .current_authority(&realm_actor_id.realm_id)
                .await
                .map_err(|_| signal_rail_unavailable("resolve Realm Signal source"))?
                .ok_or_else(|| signal_invalid("missing Realm Signal authority"))?
                .service_id
        }
        _ => return Err(signal_invalid("invalid Signal sender")),
    };
    let source_id = source.as_str();
    // Agent and ordinary devices retain their distinct current authority gates.
    let agent_key = if matches!(
        envelope.sender_endpoint,
        arkret_wire::EndpointId::AgentRuntime { .. }
    ) {
        admit_signal_outer(state, source_id, &envelope).await?;
        let selector = SignerKeyQuerySelector::CurrentAdmission {
            sender: CurrentSignerKeyQuerySender::Agent {
                actor: envelope.sender_actor_id.clone(),
                verification_method: envelope.proof.verification_method.clone(),
            },
        };
        let request = SignerKeysQueryRequestBody {
            known_endpoint_bundle_refs: Vec::new(),
            request_id: arkret_wire::RequestId::new_v7_at(
                arkret_canonical::Timestamp::now().as_millisecond() as u64,
            ),
            stream_ref: arkret_wire::StreamRef::from_scope(&envelope.scope_ref, None)
                .map_err(structural_error)?,
            recipient_account_id: Some(recipient.clone()),
            recipient_actor_id: None,
            queries: vec![selector],
        };
        let outcome = crate::routing::identity::current_signer_evidence::resolve_self_signer_keys(
            state, session, &request,
        )
        .await?;
        outcome
            .validate_for_request(&request)
            .map_err(structural_error)?;
        let Some(SignerKeyResolution::CurrentResolved { selector, key, .. }) =
            outcome.resolutions.into_iter().next()
        else {
            return Err(signal_rail_unavailable("verify current sender authority"));
        };
        Some(arkret_wire::StationSigningKey {
            actor: selector.actor().clone(),
            verification_method: selector.verification_method().clone(),
            public_key_base64url: key.public_key_base64url,
            authorization_ref: key.authorization_ref.event_id,
        })
    } else {
        None
    };
    // Only the Agent branch has crossed a signer lookup since checking the
    // session. In either branch, use one verified governance cut for the
    // initial recipient check before entering the device directory. The fresh
    // physical emission gates below still re-read authority after any wait.
    if agent_key.is_some() {
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    }
    let scope_authority = signal_outer_authority(state, source_id, &envelope).await?;
    let recipient_actor = arkret_wire::ActorId::account(recipient.clone());
    if !scope_authority.recipient_actors.contains(&recipient_actor) {
        return Err(signal_rail_unavailable("verify current recipient scope"));
    }
    if let Some(key) = &agent_key {
        verify_signal_agent_current_authority(
            state,
            &envelope,
            &envelope.sender_actor_id,
            Some((
                &key.authorization_ref,
                &key.verification_method,
                arkret_canonical::Timestamp::now(),
            )),
        )
        .await?;
    }
    // Resolve ordinary devices at the final gate. A preliminary lookup
    // would repeat the same signed remote directory read before this fence.
    #[cfg(feature = "conformance-harness")]
    let probe = emission_probe::pause(state, &envelope, &recipient).await?;
    if let Some(realm) = envelope.scope_ref.realm_id() {
        require_signal_content_mapping(state, session, realm).await?;
    }
    let decision = async {
        let current_actor =
            crate::routing::identity::session_actor::validated_session_actor(state, session)
                .await?;
        let sender_actor = validate_signal_outer(source_id, &envelope)?;
        if current_actor.as_account_id() != Some(&recipient) {
            return Err(crate::app_error!(
                CapabilityDenied,
                "Signal recipient is no longer eligible"
            ));
        }
        let key = if let Some(key) = agent_key {
            verify_signal_agent_current_authority(
                state,
                &envelope,
                &envelope.sender_actor_id,
                Some((
                    &key.authorization_ref,
                    &key.verification_method,
                    arkret_canonical::Timestamp::now(),
                )),
            )
            .await?;
            Ok(key)
        } else {
            // A remote lookup may issue durable signer evidence. Require a
            // fresh eligible cut before requesting it after the emission wait.
            let current = verify_signal_scope_authority(state, &envelope, sender_actor).await?;
            if !current.recipient_actors.contains(&current_actor) {
                return Err(crate::app_error!(
                    CapabilityDenied,
                    "Signal recipient is no longer eligible"
                ));
            }
            resolve_signal_delivery_device_key(state, &recipient, &envelope).await
        };
        let product_agent = match &key {
            Ok(key) => signal_product_agent(state, &envelope, key).await?,
            Err(_) => None,
        };
        // The final product read already validates both governance cuts. Keep
        // it after the signer lookup. A revoked recipient can also lose
        // directory access, so qualify the scope before returning a key error.
        let endpoint = signal_recipient_endpoint(session)?;
        let current = verify_signal_scope_authority_with_product(
            state,
            &envelope,
            sender_actor,
            true,
            Some((&current_actor, &endpoint)),
            product_agent
                .as_ref()
                .map(|(controller, scope)| (controller, scope)),
        )
        .await?;
        if !current.recipient_actors.contains(&current_actor) {
            return Err(crate::app_error!(
                CapabilityDenied,
                "Signal recipient is no longer eligible"
            ));
        }
        let key = key?;
        if !envelope.is_fresh_at(arkret_canonical::Timestamp::now()) {
            return Err(signal_invalid("Signal expired before emission"));
        }
        let call_invitation = if let Some(device) = session.human_device_id() {
            crate::routing::call_admission::delivery_for_device(
                state,
                &envelope,
                &recipient,
                &arkret_wire::DeviceId::new(device)
                    .map_err(|e| AppError::param_invalid(e.to_string()))?,
            )
            .await?
        } else {
            None
        };
        let authority = arkret_models_collaboration::SignalDeliveryAuthority {
            product_authority: current.product_authority,
            call_invitation,
            key,
        };
        authority
            .validate_for_recipient(&envelope, &recipient)
            .map_err(structural_error)?;
        Ok(authority)
    }
    .await;
    #[cfg(feature = "conformance-harness")]
    emission_probe::record(probe.as_deref(), &envelope, &decision)?;
    let authority = decision?;
    #[cfg(feature = "conformance-harness")]
    tracing::debug!(
        envelope_digest = ?envelope.envelope_digest(),
        admission_ms = admission_started.elapsed().as_millis() as u64,
        envelope_age_ms = arkret_canonical::Timestamp::now().duration_since(envelope.sent_at).as_millis(),
        "Signal physical delivery admitted"
    );
    Ok(SignalStreamFrame::signal(envelope, authority))
}

/// Project the accepted public key ceiling into this Realm, without leaking
/// another Realm or private controller participation preference to recipients.
async fn signal_product_agent(
    state: &AppState,
    envelope: &SignalEnvelope,
    key: &arkret_wire::StationSigningKey,
) -> Result<
    Option<(
        arkret_wire::AccountId,
        arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    )>,
    AppError,
> {
    if matches!(
        envelope.sender_endpoint,
        arkret_wire::EndpointId::Device { .. }
    ) {
        return Ok(None);
    }
    let record = crate::routing::identity::agent_pcr::agent_record_for_actor(
        state,
        &envelope.sender_actor_id,
    )
    .await
    .map_err(|_| signal_rail_unavailable("resolve accepted Agent product ceiling"))?
    .ok_or_else(|| signal_proof_invalid("Agent product authorization is unavailable"))?;
    let controller =
        crate::routing::identity::agent_pcr::agent_controller_account(state, &record).await?;
    let binding = record
        .runtime_bindings()
        .map_err(|_| signal_proof_invalid("Agent product runtime is inconsistent"))?
        .active_binding
        .ok_or_else(|| signal_proof_invalid("Agent product runtime is unavailable"))?;
    if binding.authorized_event_ref != key.authorization_ref
        || binding.verification_method != key.verification_method
    {
        return Err(signal_proof_invalid(
            "Agent product key authorization changed",
        ));
    }
    let mut scope = binding
        .key_authorization_event
        .as_agent_key_authorize()
        .map_err(|_| signal_proof_invalid("Agent product key ceiling is invalid"))?
        .agent_key_scope;
    if state
        .authority_commits()
        .sidecar_private_realm_id(&envelope.scope_ref)
        .await
        .map_err(|_| signal_rail_unavailable("resolve Signal scope type"))?
        .is_some()
    {
        return Ok(Some((controller, scope)));
    }
    scope.actions.retain(|action| {
        matches!(
            action.as_str(),
            arkret_wire::CapabilityActionId::MESSAGE_STREAM_SEND
                | arkret_wire::CapabilityActionId::MESSAGE_CREATE
                | arkret_wire::CapabilityActionId::TYPING_BROADCAST
        )
    });
    let Some(realm_id) = envelope.scope_ref.realm_id() else {
        return Ok(Some((controller, scope)));
    };
    let mut projected = Vec::new();
    let mut has_content_selector = false;
    for mut resource in scope.resources {
        let selector = arkret_policy::agent_content_ceiling::key_scope_content_selector(&resource)
            .map_err(|_| signal_proof_invalid("Agent product resource ceiling is invalid"))?;
        let Some(selector) = selector else {
            continue;
        };
        has_content_selector = true;
        if selector
            .realm_id
            .as_ref()
            .is_some_and(|realm| realm != realm_id)
        {
            continue;
        }
        if !matches!(
            selector.kind,
            arkret_wire::ResourceSelectorKind::Realm | arkret_wire::ResourceSelectorKind::Strand
        ) {
            continue;
        }
        resource.realm_id = Some(realm_id.clone());
        projected.push(resource);
    }
    if !has_content_selector && !scope.actions.is_empty() {
        projected.push(arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResource {
            kind: arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResourceKind::Realm,
            realm_id: Some(realm_id.clone()), resource_ref: None, schema_ref: None, operation: None, service_id: None,
        });
    }
    scope.resources = projected;
    Ok(Some((controller, scope)))
}

async fn require_signal_content_mapping(
    state: &AppState,
    session: &SessionIdentityState,
    realm: &arkret_wire::RealmId,
) -> Result<(), AppError> {
    // The encrypted Signal rail has no registered durable content-action
    // mapping. Independent Direct/control authority keeps its own contract.
    if session.agent_session().is_some() {
        let actor =
            crate::routing::identity::session_actor::validated_session_actor(state, session)
                .await?;
        if let Some(account) = actor.as_account_id()
            && let Some(agent) =
                crate::routing::identity::agent_pcr::agent_record_for_actor(state, &actor)
                    .await
                    .map_err(|_| signal_rail_unavailable("resolve Signal independent scope"))?
        {
            let controller =
                crate::routing::identity::agent_pcr::agent_controller_account(state, &agent)
                    .await?;
            if state
                .authority_commits()
                .agent_owner_direct_scope(realm, account, &controller)
                .await
                .map_err(|_| signal_rail_unavailable("resolve Signal independent scope"))?
            {
                // This selects the existing participant rail, not a durable
                // content read. Every caller still checks current scope, MLS,
                // runtime key, lifecycle, proof and TTL at its Signal boundary.
                return Ok(());
            }
        }
    }
    let input = coland_storage::AccountContentDeliveryInput {
        realms: vec![realm.clone()],
        unresolved_content_realms: vec![realm.clone()],
        ..Default::default()
    };
    if let Some(guard) = super::content_delivery_guard(state, session, &input).await? {
        guard
            .finish()
            .await
            .map_err(|_| signal_rail_unavailable("release its current delivery cut"))?;
        return Err(AppError::capability_denied(
            "Signal content-action mapping is unavailable",
        ));
    }
    Ok(())
}

fn signal_recipient_endpoint(
    session: &SessionIdentityState,
) -> Result<arkret_wire::EndpointId, AppError> {
    if let Some(device) = session.human_device_id() {
        return Ok(arkret_wire::EndpointId::Device {
            device_id: arkret_wire::DeviceId::new(device)
                .map_err(|e| AppError::param_invalid(e.to_string()))?,
        });
    }
    if let Some(grant) = session.session_grant.as_ref()
        && let arkret_models_identity::session_credential::SessionGrantHolderBinding::AgentRuntime {
            verification_method,
            ..
        } = &grant.holder_binding
    {
        return Ok(arkret_wire::EndpointId::AgentRuntime {
            verification_method: verification_method.clone(),
        });
    }
    Err(signal_proof_invalid(
        "Signal recipient has no current endpoint",
    ))
}

async fn signal_stream_keys(
    state: &AppState,
    actor: &arkret_wire::ActorId,
) -> Result<Vec<String>, AppError> {
    let realms = state
        .authority_commits()
        .signal_recipient_realms(actor)
        .await
        .map_err(|_| signal_rail_unavailable("establish live recipient cut"))?;
    let sidecars = state
        .authority_commits()
        .signal_recipient_sidecars(actor)
        .await
        .map_err(|_| signal_rail_unavailable("establish private recipient cut"))?;
    Ok(realms
        .into_iter()
        .map(|id| id.to_string())
        .chain(sidecars.into_iter().map(|id| id.to_string()))
        .collect())
}

async fn signal_subscription_start(
    state: &AppState,
    session: &SessionIdentityState,
) -> Result<BTreeMap<String, u64>, AppError> {
    let actor =
        crate::routing::identity::session_actor::validated_session_actor(state, session).await?;
    let realms = signal_stream_keys(state, &actor).await?;
    let mut starts = BTreeMap::new();
    for realm in realms {
        let records = state
            .deliveries()
            .signals_for_realm(realm.as_str())
            .await
            .map_err(|_| signal_rail_unavailable("establish live relay cut"))?;
        starts.insert(
            realm.to_string(),
            records.iter().map(|row| row.position).max().unwrap_or(0),
        );
    }
    Ok(starts)
}

/// Every unexpired Signal this live connection is eligible for and has not already been
/// handed, ascending by relay position. The watermark is advanced as the batch
/// is taken, so the same envelope is not re-emitted on the next poll or on a
/// reconnect inside the TTL window.
pub(crate) async fn pending_signals_for_subscriber(
    state: &AppState,
    session: &SessionIdentityState,
    live_starts: &mut BTreeMap<String, u64>,
) -> Vec<SignalEnvelope> {
    let now = arkret_canonical::Timestamp::now();
    let mut delivered = Vec::new();
    let Ok(actor) =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)
    else {
        return delivered;
    };
    let Some(account_id) = actor.as_account_id() else {
        return delivered;
    };
    let actor_key = actor.to_string();
    let Ok(member_realms) = signal_stream_keys(state, &actor).await else {
        return delivered;
    };
    let Ok(endpoint) = signal_recipient_endpoint(session) else {
        return delivered;
    };
    let endpoint_key = match &endpoint {
        arkret_wire::EndpointId::Device { device_id } => device_id.as_str(),
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => verification_method.as_str(),
    };
    for realm in member_realms {
        let realm_id = realm.to_string();
        let Ok(watermark) = state
            .deliveries()
            .signal_watermark(&actor_key, endpoint_key, &realm_id)
            .await
        else {
            continue;
        };
        let Ok(records) = state.deliveries().signals_for_realm(&realm_id).await else {
            continue;
        };
        // A newly eligible Realm starts live here, never at its retained backlog.
        let start = live_starts
            .entry(realm_id.clone())
            .or_insert_with(|| records.iter().map(|row| row.position).max().unwrap_or(0));
        let watermark = watermark.max(*start);
        let mut highest = watermark;
        for record in records {
            highest = highest.max(record.position);
            if record.position <= watermark || record.expires_at <= now {
                continue;
            }
            // The exact sending endpoint never receives its own Signal back.
            if record.sender_actor_id == actor_key && record.envelope.sender_endpoint == endpoint {
                continue;
            }
            if !signal_visible_to_subscriber(state, &record, &actor).await {
                continue;
            }
            delivered.push(record.envelope);
        }
        if highest > watermark
            && let Err(error) = state
                .deliveries()
                .advance_signal_watermark(account_id, endpoint_key, &realm_id, highest)
                .await
        {
            tracing::warn!(%error,"Signal subscriber watermark is unavailable");
        }
    }
    delivered
}

/// Every frame re-observes sender authority and exact current recipient eligibility.
async fn signal_visible_to_subscriber(
    state: &AppState,
    record: &coland_storage::SignalRelayRecord,
    actor: &arkret_wire::ActorId,
) -> bool {
    verify_signal_scope_authority(state, &record.envelope, &record.envelope.sender_actor_id)
        .await
        .is_ok_and(|authority| authority.recipient_actors.contains(actor))
}

#[cfg(test)]
mod tests {
    use salvo::http::StatusCode;

    use super::*;

    #[test]
    fn only_call_installations_on_a_subscribed_realm_wake_media_leases() {
        let realms = BTreeMap::from([("parent".to_owned(), 7)]);
        let mut wake = EventNotification {
            realm_id: "parent".to_owned(),
            kind: crate::state::EventNotificationKind::CallLeaseRefresh,
        };
        assert!(lease_wakeup(&wake, &realms));
        wake.realm_id = "other".to_owned();
        assert!(!lease_wakeup(&wake, &realms));
        let ordinary = EventNotification::event(
            "parent".to_owned(),
            "event".to_owned(),
            serde_json::json!({}),
        );
        assert!(!lease_wakeup(&ordinary, &realms));
    }

    #[test]
    fn preflight_rejects_malformed_or_oversized_batches_before_dispatch() {
        for (input, status) in [
            (b"{".as_slice(), 400),
            (br#"{"signals":[]}"#, 422),
            (br#"{"signals":[{}]}"#, 422),
        ] {
            assert_eq!(
                parse_signal_batch(input)
                    .unwrap_err()
                    .http_status()
                    .as_u16(),
                status
            );
        }
        let bytes =
            serde_json::to_vec(&serde_json::json!({"signals":[{"ciphertext":"x".repeat(65_537)}]}))
                .unwrap();
        assert_eq!(
            parse_signal_batch(&bytes)
                .unwrap_err()
                .http_status()
                .as_u16(),
            413
        );
    }

    #[test]
    fn agent_signal_key_comes_from_runtime_authorization_independently_of_session_key() {
        use arkret_signatures::PublicKeyMaterial;
        let runtime_bytes = [0x73; 32];
        let session_bytes = [0x74; 32];
        let runtime_digest = PublicKeyMaterial::Ed25519Raw {
            bytes: runtime_bytes.to_vec(),
        }
        .raw_ed25519_digest()
        .unwrap();
        let session_digest = PublicKeyMaterial::Ed25519Raw {
            bytes: session_bytes.to_vec(),
        }
        .raw_ed25519_digest()
        .unwrap();
        assert_ne!(runtime_digest, session_digest);
        let runtime_key = serde_json::from_value(serde_json::json!({
            "kty": "OKP", "algorithm": "Ed25519",
            "key": arkret_canonical::base64url_encode(runtime_bytes),
        }))
        .unwrap();
        let selected = agent_runtime_signal_public_key(&runtime_key, &runtime_digest).unwrap();
        assert_eq!(selected.raw_ed25519_digest().unwrap(), runtime_digest);
        assert!(agent_runtime_signal_public_key(&runtime_key, &session_digest).is_err());
    }

    #[test]
    fn signal_device_directory_never_substitutes_a_same_principal_local_account() {
        let principal = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let local = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal.clone(),
            station.clone(),
        ));
        let foreign = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        ));
        let service = arkret_wire::ActorId::service(principal);
        assert!(require_local_signal_device_account(&local, station.as_str()).is_ok());
        assert!(require_local_signal_device_account(&foreign, station.as_str()).is_err());
        assert!(require_local_signal_device_account(&service, station.as_str()).is_err());
    }

    #[test]
    fn only_active_registry_ciphersuites_are_accepted() {
        assert!(mls_ciphersuite_is_active(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
        ));
        // Reserved rows fail closed until their profile is activated.
        assert!(!mls_ciphersuite_is_active(
            "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519"
        ));
        assert!(!mls_ciphersuite_is_active("AES128GCM"));
    }

    #[test]
    fn item_failures_use_closed_pairs_and_hide_eligibility_details() {
        use arkret_wire::ErrorCode;
        for (err, expected) in [
            (
                signal_proof_invalid("bad signature"),
                SignalRejectionReason::ProofInvalid,
            ),
            (
                signal_invalid("expired"),
                SignalRejectionReason::ParamInvalid,
            ),
            (
                crate::app_error!(NotFound, "hidden"),
                SignalRejectionReason::SignalClassDenied,
            ),
            (
                AppError::capability_denied("excluded"),
                SignalRejectionReason::SignalClassDenied,
            ),
            (
                signal_rail_unavailable("publish"),
                SignalRejectionReason::SignalDeliveryUnavailable,
            ),
            (
                crate::app_error!(RateLimited, "scope"),
                SignalRejectionReason::SignalScopeRateLimited,
            ),
        ] {
            assert_eq!(signal_rejection(&err), expected);
        }
        assert_eq!(
            SignalRejectionReason::ProofInvalid.error_code(),
            ErrorCode::SignatureInvalid
        );
    }

    #[test]
    fn ttl_overrun_surfaces_the_registered_wire_code() {
        let error = structural_error(arkret_wire::WireError::ProtocolReason {
            code: arkret_wire::ErrorCode::InvalidRequest,
            reason: arkret_wire::ReasonCode::SignalTtlOutOfRange,
            message: "signal lifetime rejected".to_owned(),
        });
        assert_eq!(
            error.reason_code.as_deref(),
            Some("signal_ttl_out_of_range")
        );
        assert_eq!(error.wire_code(), "invalid_request");
        assert_eq!(
            signal_rejection(&error),
            SignalRejectionReason::SignalTtlOutOfRange
        );
    }

    #[test]
    fn other_structural_rejections_stay_on_the_generic_param_code() {
        let error = structural_error(arkret_wire::WireError::Protocol(
            "signal payload aead_profile must name an active MLS ciphersuite".to_owned(),
        ));
        assert!(error.reason_code.is_none());
        assert_eq!(error.wire_code(), "invalid_request");
    }

    #[test]
    fn signal_byte_overflow_retains_the_registered_wire_code() {
        let error = structural_error(arkret_wire::WireError::ProtocolCode {
            code: arkret_wire::ErrorCode::PayloadTooLarge,
            message: "signal envelope exceeds 65536 canonical bytes".to_owned(),
        });
        assert_eq!(error.wire_code(), "payload_too_large");
        assert_eq!(error.http_status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn cursorless_signal_rollover_does_not_inherit_durable_stream_cooldown() {
        assert_eq!(
            SIGNAL_SUBSCRIBE_RECONNECT_AFTER_MS,
            SIGNAL_SUBSCRIBE_POLL_MS
        );
        const {
            assert!(
                SIGNAL_SUBSCRIBE_RECONNECT_AFTER_MS < super::super::SUBSCRIBE_RECONNECT_AFTER_MS
            );
        }
    }
}

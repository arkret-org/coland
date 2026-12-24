//! Station-owned authenticated push registration surfaces.
//!
//! Surfaces:
//! - `POST /_arkret/edge/push/device-registrations/register` — register a device token + push
//!   gateway
//! - `POST /_arkret/edge/push/device-registrations/unregister` — remove an authenticated actor's
//!   device token
//!
//! Both operations require a DPoP-bound account device grant.
//! Spec rule: no DID in push payload / TURN username.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::JsonBody;
use salvo::prelude::*;
use serde_json::json;

use super::audit::append_audit_log;
use super::{authenticated_session, hmac_sha256, now};
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::{PushRegisterDeviceRequestBody, PushUnregisterDeviceRequestBody};

pub(crate) const PUSH_TARGET_SALT_ROTATION_SECONDS: i64 = 30 * 24 * 60 * 60;

pub(super) fn push_target_salt_epoch_id_at(now: arkret_canonical::Timestamp) -> String {
    let epoch = now
        .as_second()
        .div_euclid(PUSH_TARGET_SALT_ROTATION_SECONDS);
    format!("ak.push.salt_epoch.{epoch}")
}

const PUSH_TARGET_ID_PREFIX: &str = "ak:pseudonym:push:";

pub(super) fn derive_push_target_id(
    root_key: &[u8; 32],
    account_id: &arkret_wire::AccountId,
    device_id: &str,
    push_route_id: &str,
    salt_epoch_id: &str,
) -> Result<arkret_identifiers::PushTargetId, AppError> {
    let input = json!({
        "account_id": account_id,
        "device_id": device_id,
        "push_route_id": push_route_id,
        "salt_epoch_id": salt_epoch_id,
    });
    let canonical = arkret_canonical::canonical_json_bytes(&input)
        .map_err(|error| AppError::internal(format!("push target canonicalize: {error}")))?;
    let epoch_key = hmac_sha256(root_key, salt_epoch_id.as_bytes());
    let tag = hmac_sha256(&epoch_key, &canonical);
    let tag = URL_SAFE_NO_PAD.encode(tag);
    arkret_identifiers::PushTargetId::new(format!("{PUSH_TARGET_ID_PREFIX}{tag}"))
        .map_err(|error| AppError::internal(format!("derived push target is invalid: {error}")))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.edge.push.device_registration.command.register",
        request_body = PushRegisterDeviceRequestBody,
        tags("interop")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.edge.push.device_registration.command.register.v1")
)]
pub(super) async fn push_register(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_push::models_push::PushRegisterDeviceResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = match authenticated_session(state, req).await {
        Ok(session) => session,
        Err((_status, code, message)) => {
            return Err(AppError::from_rejection(
                coland_http::error::ErrorCode::from_wire(code)
                    .unwrap_or(coland_http::error::ErrorCode::InternalError),
                message,
            ));
        }
    };
    // Use the protocol error instead of a framework extraction error. Never
    // echo the body or a provider token in a rejection.
    let body = req
        .parse_json::<PushRegisterDeviceRequestBody>()
        .await
        .map_err(|_| AppError::schema_violation("invalid push registration body"))?;
    let device_id = arkret_wire::DeviceId::new(
        session
            .human_device_id()
            .cloned()
            .ok_or_else(|| AppError::capability_denied("push requires a device holder"))?,
    )
    .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let account_id = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if account_id.station_id.as_str() != state.service_id() {
        return Err(AppError::param_invalid(
            "registration account must belong to this Station",
        ));
    }
    let authorization =
        crate::routing::identity::device_generation::active_device_revocation_gate_selector(
            state,
            account_id.principal_id.as_str(),
            device_id.as_str(),
        )
        .await
        .map_err(|error| AppError::capability_denied(error.to_string()))?;
    let prepared_at = now();
    let session_revocation_ref = match session.session_grant.as_ref() {
        Some(grant)
            if grant.credential_class
                == arkret_models_identity::SessionGrantCredentialClass::Standard
                && matches!(
                    &grant.holder_binding,
                    arkret_models_identity::SessionGrantHolderBinding::HumanDevice { .. }
                )
                && grant
                    .revocation_ref
                    .starts_with("org.arkret.coauth.browser_session:")
                && grant.revocation_ref != "org.arkret.coauth.browser_session:" =>
        {
            Some(grant.revocation_ref.as_str())
        }
        #[cfg(any(test, feature = "conformance-harness"))]
        None if state.config().development_harness_enabled() => None,
        _ => {
            return Err(AppError::unauthenticated(
                "public push registration requires a browser-bound standard human grant",
            ));
        }
    };
    let submission = signed_route(
        state,
        &session,
        &account_id,
        &device_id,
        &body.event,
        body.registration_intent_digest()
            .map_err(|e| AppError::param_invalid(e.to_string()))?,
        false,
    )
    .await?;
    let outcome = super::push_handoff::register(
        state,
        super::push_handoff::PublicPushRegistration {
            account_id,
            submission,
            authorization: &authorization,
            body,
            prepared_at,
            session_revocation_ref,
        },
    )
    .await?;
    json_ok(outcome)
}

async fn signed_route(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    account: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
    event: &arkret_wire::Event,
    digest: arkret_wire::Hash,
    revoking: bool,
) -> Result<coland_storage::ActorPrivateEventSubmission, AppError> {
    use arkret_models_identity::device_push_route::DevicePushRoutePayload;
    arkret_wire::ActorPrivateEventSubmitRequestBody {
        event: event.clone(),
    }
    .validate()
    .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let payload: DevicePushRoutePayload = serde_json::from_value(serde_json::json!(&event.payload))
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let scope = payload.scope();
    let matches = match &payload {
        DevicePushRoutePayload::Active(p) => !revoking && p.registration_intent_digest == digest,
        DevicePushRoutePayload::Revoked(p) => revoking && p.registration_intent_digest == digest,
    };
    if !matches
        || event.kind != arkret_wire::EventKind::DevicePushRoute
        || event.actor_id.as_account_id() != Some(account)
        || &scope.account_id != account
        || &scope.device_id != device
    {
        return Err(AppError::capability_denied(
            "push event differs from authenticated route intent",
        ));
    }
    let guard = crate::state::verify_self_event_producer(state, session, event)
        .await
        .map_err(crate::state::actor_private_refusal)?;
    Ok(coland_storage::ActorPrivateEventSubmission {
        canonical_event_digest: crate::state::canonical_event_digest(event)
            .map_err(crate::state::actor_private_refusal)?,
        event: event.clone(),
        owner: account.clone(),
        effect: coland_storage::ActorPrivateEventEffect::DevicePushRoute(payload),
        producer_guard: Some(guard),
        accepted_at: now(),
    })
}

pub(super) fn push_route_id_for_registration(
    gateway_id: &arkret_wire::DidCoreId,
    body: &PushRegisterDeviceRequestBody,
) -> Result<String, AppError> {
    body.intent()
        .push_route_id(gateway_id)
        .map_err(|e| AppError::param_invalid(e.to_string()))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.edge.push.device_registration.command.unregister",
        tags("interop")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.edge.push.device_registration.command.unregister.v1")
)]
pub(super) async fn push_unregister(
    aa: AuthArgs,
    body: JsonBody<PushUnregisterDeviceRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> Result<(), AppError> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let body = body.into_inner();
    match session.session_grant.as_ref() {
        Some(grant)
            if grant.credential_class
                == arkret_models_identity::SessionGrantCredentialClass::Standard
                && matches!(
                    &grant.holder_binding,
                    arkret_models_identity::SessionGrantHolderBinding::HumanDevice { .. }
                ) => {}
        #[cfg(any(test, feature = "conformance-harness"))]
        None if state.config().development_harness_enabled() => {}
        _ => {
            return Err(AppError::unauthenticated(
                "push requires a standard human grant",
            ));
        }
    }
    let device_id = arkret_wire::DeviceId::new(
        session
            .human_device_id()
            .ok_or_else(|| AppError::unauthenticated("push requires a device"))?
            .clone(),
    )
    .map_err(|_| AppError::unauthenticated("invalid holder device"))?;
    let account_id = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if account_id.station_id.as_str() != state.service_id() {
        return Err(AppError::param_invalid(
            "registration account must belong to this Station",
        ));
    }
    crate::routing::identity::device_generation::active_device_revocation_gate_selector(
        state,
        account_id.principal_id.as_str(),
        device_id.as_str(),
    )
    .await
    .map_err(|error| AppError::capability_denied(error.to_string()))?;
    let submission = signed_route(
        state,
        &session,
        &account_id,
        &device_id,
        &body.event,
        body.registration_intent_digest()
            .map_err(|e| AppError::param_invalid(e.to_string()))?,
        true,
    )
    .await?;
    let public_confirmed = super::push_handoff::unregister(
        state,
        &account_id,
        &device_id,
        Some(body.registration_id.as_str()),
        Some(&submission),
        None,
    )
    .await?;
    // No matching installation or a completed exact retry is a write-free 204.
    if public_confirmed > 0 {
        append_audit_log(
            state,
            Some(&session.actor),
            "push.unregister_device",
            json!({
                "device_id": device_id,
                "public_handoffs_confirmed": public_confirmed,
            }),
            "accepted",
        )
        .await;
    }
    res.status_code(StatusCode::NO_CONTENT);
    Ok(())
}

#[cfg(test)]
pub(super) fn registration_fixture(value: serde_json::Value) -> PushRegisterDeviceRequestBody {
    use arkret_wire::{
        AccountId, ActorId, DidCoreId, DidUrl, EventId, ProducerEventProof, RealmId, ScopeRef,
    };
    let intent: arkret_push::models_push::PushRegisterDeviceIntent =
        serde_json::from_value(value).unwrap();
    let device =
        arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap();
    let account = AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let gateway = DidCoreId::new("ak:did_core:web:push.example").unwrap();
    let digest = intent.registration_intent_digest().unwrap();
    let payload = json!({"account_id":account,"device_id":device,"push_route":intent.push_route_id(&gateway).unwrap(),"expected_server_revision":"0","registration_intent_digest":digest,"push_gateway_id":gateway,"encryption_key":"public-key","capabilities":["blind_wakeup"]});
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [4; 32],
    ));
    let created_at = "2026-04-26T00:00:00.000Z".parse().unwrap();
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.device.push_route",
        ScopeRef::Realm { realm_id },
        ActorId::account(account),
        payload,
        created_at,
    )
    .unwrap();
    event.producer_proof = Some(ProducerEventProof {
        verification_method: DidUrl::new(format!("did:web:alice.example#{device}")).unwrap(),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &digest,
        )),
    });
    intent.with_event(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration() -> PushRegisterDeviceRequestBody {
        registration_fixture(json!({
            "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
            "push_gateway_url": "https://push.example/",
            "push_key": "provider-token",
            "platform": "ios",
            "app_id": "inkson"
        }))
    }

    #[test]
    fn registration_target_binds_gateway_channel_account_device_epoch_and_secret() {
        let gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push.example").unwrap();
        let other_gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push-2.example").unwrap();
        let account = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let body = registration();
        let route = push_route_id_for_registration(&gateway, &body).unwrap();
        let derive = |key, account: &arkret_wire::AccountId, device: &str, route: &str, epoch| {
            derive_push_target_id(key, account, device, route, epoch).unwrap()
        };
        let epoch = "ak.push.salt_epoch.42";
        let target = derive(
            &[7; 32],
            &account,
            body.event.payload["device_id"].as_str().unwrap(),
            &route,
            epoch,
        );
        assert_eq!(
            target,
            derive(
                &[7; 32],
                &account,
                body.event.payload["device_id"].as_str().unwrap(),
                &route,
                epoch
            )
        );
        for changed_route in [
            push_route_id_for_registration(&other_gateway, &body).unwrap(),
            {
                let mut changed = body.clone();
                changed.platform = Some("android".to_owned());
                push_route_id_for_registration(&gateway, &changed).unwrap()
            },
            {
                let mut changed = body.clone();
                changed.app_id = Some("inkson.voip".to_owned());
                push_route_id_for_registration(&gateway, &changed).unwrap()
            },
        ] {
            assert_ne!(
                target,
                derive(
                    &[7; 32],
                    &account,
                    body.event.payload["device_id"].as_str().unwrap(),
                    &changed_route,
                    epoch
                )
            );
        }
        for changed_account in [
            arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
                account.station_id.clone(),
            ),
            arkret_wire::AccountId::new(
                account.principal_id.clone(),
                arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
            ),
        ] {
            assert_ne!(
                target,
                derive(
                    &[7; 32],
                    &changed_account,
                    body.event.payload["device_id"].as_str().unwrap(),
                    &route,
                    epoch
                )
            );
        }
        assert_ne!(
            target,
            derive(
                &[7; 32],
                &account,
                "ak:device:01904100-0000-7000-8000-000000000002",
                &route,
                epoch
            )
        );
        assert_ne!(
            target,
            derive(
                &[7; 32],
                &account,
                body.event.payload["device_id"].as_str().unwrap(),
                &route,
                "ak.push.salt_epoch.43"
            )
        );
        assert_ne!(
            target,
            derive(
                &[8; 32],
                &account,
                body.event.payload["device_id"].as_str().unwrap(),
                &route,
                epoch
            )
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(target.as_str().strip_prefix(PUSH_TARGET_ID_PREFIX).unwrap())
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn route_survives_token_replacement_and_url_spelling_without_merging_channels() {
        let gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push.example").unwrap();
        let body = registration();
        let route = push_route_id_for_registration(&gateway, &body).unwrap();
        let mut changed = body.clone();
        changed.push_key = arkret_push::PushKey::new("rotated-token").unwrap();
        changed.visible_notification_opt_in = Some(true);
        changed.push_gateway_url = "https://PUSH.example:443/_arkret/edge/push/notify".to_owned();
        assert_eq!(
            route,
            push_route_id_for_registration(&gateway, &changed).unwrap()
        );
        // Exact provider strings and absent fields must not collapse together.
        for (platform, app) in [
            (None, None),
            (Some("ios"), None),
            (None, Some("inkson")),
            (Some("ios"), Some(" inkson ")),
            (Some("ios|inkson"), Some("")),
        ] {
            changed.platform = platform.map(str::to_owned);
            changed.app_id = app.map(str::to_owned);
            assert_ne!(
                route,
                push_route_id_for_registration(&gateway, &changed).unwrap()
            );
        }
    }
}

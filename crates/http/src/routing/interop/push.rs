//! Station-owned authenticated push registration surfaces.
//!
//! Surfaces:
//! - `POST /_arkret/edge/push/register-device` — register a device token + push gateway
//! - `POST /_arkret/edge/push/unregister-device` — remove an authenticated actor's device token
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
use super::{authenticated_session, hmac_sha256, now, sha256_hex};
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::{PushRegisterDeviceRequestBody, PushUnregisterDeviceRequestBody};

pub(crate) const PUSH_TARGET_SALT_ROTATION_SECONDS: i64 = 30 * 24 * 60 * 60;

pub(super) fn push_target_salt_epoch_id_at(now: chrono::DateTime<chrono::Utc>) -> String {
    let epoch = now
        .timestamp()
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
    salvo::oapi::endpoint(operation_id = "ak.edge.push.command.register_device", tags("interop"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.edge.push.command.register_device.v1"))]
pub(super) async fn push_register(
    body: JsonBody<PushRegisterDeviceRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_models_integration::models_push::PushRegisterDeviceResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let auth_result = authenticated_session(state, req);
    let body = body.into_inner();
    let session = match auth_result.await {
        Ok(session) => session,
        Err((_status, code, message)) => {
            return Err(AppError::from_rejection(
                coland_http::error::ErrorCode::from_wire(code)
                    .unwrap_or(coland_http::error::ErrorCode::InternalError),
                message,
            ));
        }
    };
    if session.human_device_id().map(String::as_str) != Some(body.device_id.as_str()) {
        return Err(AppError::capability_denied(
            "push device does not match holder",
        ));
    }
    let account_id = crate::routing::identity::auth_grant_dpop::authenticated_session_account_id(
        state, &session,
    )
    .await?;
    if account_id.station_id.as_str() != state.service_id() {
        return Err(AppError::param_invalid(
            "registration account must belong to this Station",
        ));
    }
    let device_id = body.device_id.as_str().to_owned();
    let authorization =
        crate::routing::identity::device_generation::active_device_revocation_gate_selector(
            state,
            account_id.principal_id.as_str(),
            &device_id,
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
    let outcome = super::push_handoff::register(
        state,
        super::push_handoff::PublicPushRegistration {
            account_id,
            authorization: &authorization,
            body,
            prepared_at,
            session_revocation_ref,
        },
    )
    .await?;
    json_ok(outcome)
}

pub(super) fn push_route_id_for_registration(
    gateway_id: &arkret_wire::DidCoreId,
    body: &PushRegisterDeviceRequestBody,
) -> Result<String, AppError> {
    // Bind the onboarded Gateway identity and the exact provider channel.
    // A token or opt-in update replaces the installation on this same route;
    // neither changes its target context. URL spelling is only a locator.
    let channel = json!({
        "destination_gateway_id": gateway_id,
        "platform": body.platform,
        "app_id": body.app_id,
    });
    let canonical = arkret_canonical::canonical_json_bytes(&channel)
        .map_err(|error| AppError::internal(format!("push route canonicalize: {error}")))?;
    Ok(format!("gateway:{}", sha256_hex(&canonical)))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.edge.push.command.unregister_device",
        tags("interop")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.edge.push.command.unregister_device.v1"))]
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
    let public_confirmed = super::push_handoff::unregister(
        state,
        &account_id,
        &device_id,
        Some(body.registration_id.as_str()),
        None,
    )
    .await?;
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
    res.status_code(StatusCode::NO_CONTENT);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration() -> PushRegisterDeviceRequestBody {
        serde_json::from_value(json!({
            "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
            "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
            "push_gateway_url": "https://push.example/",
            "push_key": "provider-token",
            "platform": "ios",
            "app_id": "inkson"
        }))
        .unwrap()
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
        let target = derive(&[7; 32], &account, body.device_id.as_str(), &route, epoch);
        assert_eq!(
            target,
            derive(&[7; 32], &account, body.device_id.as_str(), &route, epoch)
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
                    body.device_id.as_str(),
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
                    body.device_id.as_str(),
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
                body.device_id.as_str(),
                &route,
                "ak.push.salt_epoch.43"
            )
        );
        assert_ne!(
            target,
            derive(&[8; 32], &account, body.device_id.as_str(), &route, epoch)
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
        changed.push_key = arkret_models_integration::PushKey::new("rotated-token").unwrap();
        changed.visible_notification_opt_in = true;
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

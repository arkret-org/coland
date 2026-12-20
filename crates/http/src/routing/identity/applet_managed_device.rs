//! Session-free managed Device transport identity. Business permission is
//! checked by each consumer against its authoritative target resources.

use arkret_models_applet::AppletManagedDeviceMetadata;
use arkret_signatures::http_signature::{HttpSignatureScenario, SignatureVerificationPolicy};
use arkret_wire::ServiceOperationId;
use coland_http::error::AppError;
use coland_http::http_signature;
use salvo::prelude::Request;

use crate::state::AppState;

/// Process-local result of the mounted authentication hoop. Never a Session,
/// wire credential, resource permission or reusable delivery authorization.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedAppletManagedDevice {
    pub metadata: AppletManagedDeviceMetadata,
    pub authority: coland_storage::AppletManagedDeviceAuthority,
    pub operation: ServiceOperationId,
    pub transport_expires_at: arkret_canonical::Timestamp,
}

fn refused(detail: impl std::fmt::Display) -> AppError {
    AppError::unauthenticated(format!("managed Device authentication failed: {detail}"))
}

fn authority_error(error: coland_storage::PersistenceError) -> AppError {
    match error {
        coland_storage::PersistenceError::Conflict(_) => refused("current identity refused"),
        _ => crate::app_error!(
            TemporarilyUnavailable,
            "managed Device current authority is unavailable"
        ),
    }
}

fn content_delivery_error(error: coland_services::ServiceError) -> AppError {
    tracing::debug!(stage = "native_delivery_cut", error = %error, "native content preparation refused");
    if error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable) {
        crate::app_error!(
            TemporarilyUnavailable,
            "native content authority cut is unavailable"
        )
    } else {
        AppError::not_found("native content is unavailable")
    }
}

fn one_header<'a>(req: &'a Request, name: &str) -> Result<&'a str, AppError> {
    let all_values = req.headers().get_all(name);
    let mut values = all_values.iter();
    let value = values
        .next()
        .ok_or_else(|| refused(format!("missing {name}")))?;
    if values.next().is_some() {
        return Err(refused(format!("ambiguous {name}")));
    }
    value
        .to_str()
        .map_err(|_| refused(format!("invalid {name}")))
}

pub(crate) async fn verify(
    state: &AppState,
    req: &mut Request,
) -> Result<VerifiedAppletManagedDevice, AppError> {
    for name in [
        "authorization",
        "dpop",
        "source-service-id",
        "arkret-realm-actor-control",
    ] {
        if req.headers().contains_key(name) {
            return Err(refused("mixed authentication credentials"));
        }
    }
    for name in [
        "signature-input",
        "signature",
        "content-digest",
        "idempotency-key",
        "content-type",
    ] {
        if req.headers().contains_key(name) {
            one_header(req, name)?;
        }
    }
    let operation = ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
        .filter(|operation| arkret_wire::applet_managed_device_scope_rule(*operation).is_some())
        .ok_or_else(|| refused("operation is outside the managed Device allowlist"))?;
    if !super::session_pop::request_matches_operation(req, operation) {
        return Err(refused(
            "operation does not match the actual method and path",
        ));
    }
    let metadata =
        AppletManagedDeviceMetadata::from_header_value(one_header(req, "arkret-managed-device")?)
            .map_err(refused)?;
    if one_header(req, "destination-service-id").ok() != Some(state.service_id().as_str()) {
        return Err(crate::app_error!(
            HttpSignatureInvalid,
            "managed Device request must target this Station"
        ));
    }
    http_signature::reject_content_encoding(req, || refused("Content-Encoding is not permitted"))?;
    let bytes = req.payload().await.map_err(refused)?.to_vec();
    let mut conditional = Vec::new();
    if !bytes.is_empty() {
        conditional.push("content-digest");
    }
    if req.headers().contains_key("idempotency-key") {
        conditional.push("idempotency-key");
    }
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::AppletManagedDeviceV1,
        &conditional,
    )
    .map_err(refused)?;
    let input = http_signature::preflight(
        req,
        &bytes,
        &policy,
        operation.descriptor().body_class != Some("binary_stream"),
    )?;

    // Accepted native PUT outcomes remain recoverable after business status,
    // epoch or recipient changes. Authenticate the real original credential
    // here; only the storage first-PUT branch may grant a new publication.
    let put_outcome = operation == ServiceOperationId::SelfKeysBackupsResourceReplaceV1;
    let authority = if put_outcome {
        coland_storage::DeviceRevocationStore::native_backup_put_device_credential(
            state.persistence(),
            &metadata.actor_id,
            &metadata.device_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
    } else {
        coland_storage::DeviceRevocationStore::applet_managed_device_authority(
            state.persistence(),
            &metadata.actor_id,
            &metadata.device_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
    }
    .map_err(authority_error)?
    .ok_or_else(|| refused("accepted identity unavailable"))?;
    if metadata.authorization_event_id != authority.authorization_ref.event_id
        || authority.governance_service_id != state.service_core_id()
        || metadata.applet_id != authority.applet_id
        || !authority.scopes.contains_scope(&metadata.effective_scope)
    {
        return Err(refused(
            "metadata does not bind the current original authorization",
        ));
    }
    let scope_rule = arkret_wire::applet_managed_device_scope_rule(operation);
    // This is only the original action ceiling. Each exact root handler
    // still checks its native role, target and current transactional gates;
    // no ordinary business grant is substituted for that consumer.
    if let Some(arkret_wire::ManagedDeviceScopeRule::AllActionsAndControl { control, .. }) =
        scope_rule
        && (control != arkret_wire::ManagedDeviceControl::NativeRootBackup
            || !matches!(
                operation,
                ServiceOperationId::SelfKeysBackupsResourceReplaceV1
                    | ServiceOperationId::SelfKeysBackupsReadListV1
                    | ServiceOperationId::SelfKeysBackupUnlockChallengeCommandIssueV1
                    | ServiceOperationId::SelfKeysBackupsCommandUnlockV1
            ))
    {
        return Err(refused(
            "no implemented native root consumer for this combined control rule",
        ));
    }
    if let Some(
        arkret_wire::ManagedDeviceScopeRule::AllActions(actions)
        | arkret_wire::ManagedDeviceScopeRule::AllActionsAndControl { actions, .. },
    ) = scope_rule
        && !authority.scopes.permits(&metadata.effective_scope, actions)
    {
        return Err(refused(
            "original scope does not cover the operation's required actions",
        ));
    }
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let key_id = format!("did:key:{fingerprint}#{fingerprint}");
    if input.label != "sig1" || input.key_id != key_id {
        return Err(refused(
            "keyid is not the exact accepted Device fingerprint URL",
        ));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&authority.public_key).map_err(refused)?;
    let verified = http_signature::verify_signed_http_request(
        req,
        &crate::routing::federation::signature_target_uri(req, state),
        &crate::routing::federation::signature_authority(req, state),
        &bytes,
        &key,
        &policy,
    )
    .map_err(http_signature::transport_error)?;
    http_signature::claim_transport_nonce(
        state,
        &metadata.actor_id.to_string(),
        &verified.signature_input,
    )
    .await?;
    let signature_expires_at =
        arkret_canonical::Timestamp::from_parts(verified.signature_input.expires, 0)
            .ok_or_else(|| refused("signature expiry cannot be represented"))?;
    let authority = if put_outcome {
        coland_storage::DeviceRevocationStore::recheck_native_backup_put_device(
            state.persistence(),
            &authority,
            &metadata,
            signature_expires_at,
        )
        .await
    } else {
        state
            .device_credentials()
            .recheck_applet_managed_device(&authority, &metadata, signature_expires_at)
            .await
    }
    .map_err(authority_error)?;
    Ok(VerifiedAppletManagedDevice {
        metadata,
        authority,
        operation,
        transport_expires_at: signature_expires_at,
    })
}

/// Resolve the real Service identity for one native content response. Storage
/// independently rechecks registration, exact scope and current installation.
pub(crate) async fn content_delivery_guard(
    state: &AppState,
    device: &VerifiedAppletManagedDevice,
    views: &[arkret_wire::CommittedEventView],
) -> Result<Box<dyn coland_storage::AccountContentDeliveryGuard>, AppError> {
    content_delivery_guard_for_input(
        state,
        device,
        coland_storage::AccountContentDeliveryInput::committed(views),
    )
    .await
}

pub(crate) async fn content_delivery_guard_for_input(
    state: &AppState,
    device: &VerifiedAppletManagedDevice,
    mut input: coland_storage::AccountContentDeliveryInput,
) -> Result<Box<dyn coland_storage::AccountContentDeliveryGuard>, AppError> {
    let unavailable = || AppError::not_found("native content is unavailable");
    input.applet_endpoint = Some(scope_guard(state, device).await?);
    input.credential_expires_at = Some(device.transport_expires_at);
    state
        .authority_commits()
        .acquire_realm_actor_content_delivery(
            &device.authority.actor_id,
            &state.service_core_id(),
            &input,
        )
        .await
        .map_err(content_delivery_error)?
        .ok_or_else(unavailable)
}

/// Current resolver evidence only; each native writer rechecks its actual
/// resource, Device and installation under the accepting transaction's locks.
pub(crate) async fn scope_guard(
    state: &AppState,
    device: &VerifiedAppletManagedDevice,
) -> Result<coland_storage::AppletManagedDeviceScopeGuard, AppError> {
    scope_guard_for_authority(state, &device.authority, &device.metadata.effective_scope).await
}

pub(crate) async fn scope_guard_for_authority(
    state: &AppState,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    effective_scope: &arkret_wire::ScopeRef,
) -> Result<coland_storage::AppletManagedDeviceScopeGuard, AppError> {
    let unavailable = || AppError::not_found("native scope identity is unavailable");
    let record = crate::routing::extensions::applet_bridge::record::applet_record(
        state,
        authority.applet_id.as_str(),
        authority.source_service_id.as_str(),
        effective_scope,
    )
    .await
    .ok()
    .flatten()
    .ok_or_else(unavailable)?;
    let epoch = crate::routing::extensions::applet_bridge::registration_epoch_evidence_from_event(
        &record.registration_event,
    )
    .map_err(|_| unavailable())?;
    let service_did_document = crate::jws_verify::resolve_did_document_async(state, &epoch.did)
        .await
        .map_err(|_| {
            crate::app_error!(
                TemporarilyUnavailable,
                "current Applet Service identity is unavailable"
            )
        })?;
    Ok(coland_storage::AppletManagedDeviceScopeGuard {
        authority: authority.clone(),
        effective_scope: effective_scope.clone(),
        service_did_document,
    })
}

#[cfg(test)]
mod content_delivery_error_tests {
    use super::*;

    #[test]
    fn only_typed_content_cut_races_escape_the_uniform_hidden_denial() {
        let busy = content_delivery_error(coland_services::ServiceError::Conflict(
            "temporarily_unavailable: native authority cut is changing".into(),
        ));
        assert_eq!(busy.wire_code(), "temporarily_unavailable");
        assert_eq!(busy.http_status().as_u16(), 503);
        for error in [
            coland_services::ServiceError::Conflict(
                "capability_denied: current permission was revoked".into(),
            ),
            coland_services::ServiceError::Database("a real unclassified database fault".into()),
        ] {
            let hidden = content_delivery_error(error);
            assert_eq!(hidden.wire_code(), "not_found");
            assert_eq!(hidden.http_status().as_u16(), 404);
        }
    }
}

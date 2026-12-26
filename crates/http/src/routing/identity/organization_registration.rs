use arkret_identifiers::DidCoreId;
use arkret_models_identity::{
    OrganizationRegistrationChallenge, OrganizationRegistrationResponseBody,
    OrganizationRegistrationRevokeRequestBody, OrganizationRegistrationScope,
};
#[cfg(feature = "openapi")]
use arkret_models_identity::{
    OrganizationRegistrationChallengeRequestBody, OrganizationRegistrationEnsureRequestBody,
};
use arkret_signatures::Ed25519DetachedJwsSigner;
use arkret_wire::ReasonCode;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::organization_registration::{
    OrganizationRegistrationError, OrganizationRegistrationErrorCode,
    OrganizationRegistrationReceiptSigner,
};
use salvo::extract::JsonBody;
use salvo::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::routing::federation::signature::verified_peer_source;
use crate::state::AppState;

struct CurrentReceiptSigner {
    issuer_id: DidCoreId,
    verification_method: arkret_wire::DidUrl,
    signer: Ed25519DetachedJwsSigner,
}

impl CurrentReceiptSigner {
    fn from_state(state: &AppState) -> Result<Self, AppError> {
        let issuer_id = DidCoreId::new(state.service_id().clone())
            .map_err(|error| AppError::internal(format!("service core id is invalid: {error}")))?;
        let issuer_did = state.service_resolution_commitment().did.clone();
        let verification_method = arkret_wire::DidUrl::new(format!("{issuer_did}#station-signing"))
            .map_err(|error| {
                AppError::internal(format!(
                    "service assertion verification method is invalid: {error}"
                ))
            })?;
        let signer = Ed25519DetachedJwsSigner::new(
            state.station_signing_key().as_ref().clone(),
            verification_method.as_str().to_owned(),
        );
        Ok(Self {
            issuer_id,
            verification_method,
            signer,
        })
    }
}

impl OrganizationRegistrationReceiptSigner for CurrentReceiptSigner {
    fn issuer_id(&self) -> &DidCoreId {
        &self.issuer_id
    }

    fn verification_method(&self) -> &arkret_wire::DidUrl {
        &self.verification_method
    }

    fn sign_raw_base64url(&self, signing_bytes: &[u8]) -> Result<String, String> {
        Ok(self.signer.sign_raw_base64url(signing_bytes))
    }
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(
    operation_id = "ak.root.identity.organization_registration.command.prepare",
    request_body = OrganizationRegistrationChallengeRequestBody,
    summary = "Prepare an external organization DID registration",
    tags("organization_registration")
))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn prepare(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<OrganizationRegistrationChallenge> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    require_registry_admin(state, verified_peer_source(req)?)?;
    let body = parse_registration_body(req).await?;
    let issuer = DidCoreId::new(state.service_id().clone())
        .map_err(|error| AppError::internal(format!("service core id is invalid: {error}")))?;
    let origin = state
        .config()
        .public_base_url
        .trim_end_matches('/')
        .to_owned();
    let challenge = state
        .organization_registrations()
        .prepare(
            body,
            &origin,
            state.config().trust_domain.as_str(),
            &issuer,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(map_error)?;
    json_ok(challenge)
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(
    operation_id = "ak.root.identity.organization_registration.command.ensure",
    request_body = OrganizationRegistrationEnsureRequestBody,
    summary = "Ensure an external organization DID registration",
    tags("organization_registration")
))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn ensure(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<OrganizationRegistrationResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    require_registry_admin(state, verified_peer_source(req)?)?;
    let body = parse_registration_body(req).await?;
    let signer = CurrentReceiptSigner::from_state(state)?;
    let outcome = state
        .organization_registrations()
        .ensure(body, &signer, arkret_canonical::Timestamp::now())
        .await
        .map_err(map_error)?;
    json_ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.root.identity.organization_registration.resource.get",
        summary = "Get an external organization DID registration",
        tags("organization_registration")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn get(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<OrganizationRegistrationResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let organization_id = DidCoreId::new(
        req.param::<String>("organization_id")
            .ok_or_else(|| AppError::param_invalid("missing organization_id"))?,
    )
    .map_err(|error| AppError::param_invalid(format!("invalid organization_id: {error}")))?;
    let mut outcome = require_registration_manager(state, req, &organization_id)
        .await?
        .outcome;
    outcome.created = false;
    json_ok(outcome)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.root.identity.organization_registration.command.revoke",
        summary = "Revoke an external organization DID registration",
        tags("organization_registration")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn revoke(
    depot: &mut Depot,
    req: &mut Request,
    body: JsonBody<OrganizationRegistrationRevokeRequestBody>,
) -> JsonResult<OrganizationRegistrationResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = body.into_inner();
    let current = require_registration_manager(state, req, &request.organization_id).await?;
    let signer = CurrentReceiptSigner::from_state(state)?;
    let outcome = state
        .organization_registrations()
        .revoke(
            request,
            &current,
            &signer,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(map_error)?;
    json_ok(outcome)
}

async fn require_registration_manager(
    state: &AppState,
    req: &Request,
    organization_id: &DidCoreId,
) -> Result<coland_storage::OrganizationRegistrationCurrent, AppError> {
    // The admin named in the control proof is a beneficiary, never a
    // substitute for authenticating the Service that submits the request.
    let source = verified_peer_source(req)?;
    state
        .organization_registrations()
        .current(organization_id)
        .await
        .map_err(map_error)?
        .filter(|current| {
            state.is_admin_principal(source.as_str())
                || source == &current.generation.local_admin_subject_id
        })
        .ok_or_else(indistinguishable_not_found)
}

fn require_registry_admin(state: &AppState, source: &DidCoreId) -> Result<(), AppError> {
    if state.is_admin_principal(source.as_str()) {
        return Ok(());
    }
    Err(AppError::capability_denied(
        "organization registration requires a trusted deployment administrator",
    ))
}

async fn parse_registration_body<T: DeserializeOwned>(req: &mut Request) -> Result<T, AppError> {
    let body = req
        .parse_json::<Value>()
        .await
        .map_err(|error| crate::app_error!(SchemaViolation, error.to_string()))?;
    if let Some(scopes) = body.get("requested_scopes").and_then(Value::as_array) {
        for scope in scopes {
            if scope.is_string()
                && serde_json::from_value::<OrganizationRegistrationScope>(scope.clone()).is_err()
            {
                return Err(crate::app_error!(
                    Unsupported,
                    "organization registration scope is unsupported",
                )
                .with_rejection_code(ReasonCode::UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE));
            }
        }
    }
    serde_json::from_value(body)
        .map_err(|error| crate::app_error!(SchemaViolation, error.to_string()))
}

fn indistinguishable_not_found() -> AppError {
    crate::app_error!(NotFound, "organization registration was not found")
        .with_rejection_code(ReasonCode::DID_NOT_FOUND)
}

fn map_error(error: OrganizationRegistrationError) -> AppError {
    let detail = error.detail;
    match error.code {
        OrganizationRegistrationErrorCode::SchemaViolation => {
            crate::app_error!(SchemaViolation, detail)
        }
        OrganizationRegistrationErrorCode::DidNotFound => indistinguishable_not_found(),
        OrganizationRegistrationErrorCode::ChallengeInvalid => {
            crate::app_error!(InvalidRequest, detail)
                .with_rejection_code(ReasonCode::ORGANIZATION_REGISTRATION_CHALLENGE_INVALID)
        }
        OrganizationRegistrationErrorCode::ControlProofInvalid => {
            crate::app_error!(SignatureInvalid, detail)
                .with_rejection_code(ReasonCode::ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID)
        }
        OrganizationRegistrationErrorCode::QuorumNotMet => {
            crate::app_error!(InvalidRequest, detail)
                .with_rejection_code(ReasonCode::ORGANIZATION_REGISTRATION_QUORUM_NOT_MET)
        }
        OrganizationRegistrationErrorCode::ScopeUnsupported => {
            crate::app_error!(Unsupported, detail)
                .with_rejection_code(ReasonCode::UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE)
        }
        OrganizationRegistrationErrorCode::Revoked => crate::app_error!(FailedPrecondition, detail)
            .with_rejection_code(ReasonCode::ORGANIZATION_REGISTRATION_REVOKED),
        OrganizationRegistrationErrorCode::Stale => crate::app_error!(FailedPrecondition, detail)
            .with_rejection_code(ReasonCode::ORGANIZATION_REGISTRATION_STALE),
        OrganizationRegistrationErrorCode::Internal => AppError::internal(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_header_alone_cannot_identify_a_registration_manager() {
        let mut request = Request::new();
        request
            .add_header("source-service-id", "ak:did_core:webvh:z6mkactor", true)
            .unwrap();
        assert!(verified_peer_source(&request).is_err());
    }
}

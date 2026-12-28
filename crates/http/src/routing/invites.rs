//! Invite addressing protocol surface.
//!
//! Implements the v1 private invite delivery endpoint and the body-only
//! online locator resolver from `sync/invite-addressing.md`.

#[cfg(feature = "conformance-harness")]
mod delivery_probe;
mod locator_list;
pub(super) mod private_retry;
mod route;

use arkret_canonical as canonical;
use arkret_identifiers::{DidCoreId, Hash, InviteLocatorId};
use arkret_models_identity::ServiceResolutionCarrier;
use arkret_models_identity::proof::DetachedPayloadProof;
#[cfg(test)]
use arkret_models_kernel::governance::invite_addressing::{
    DisclosedInviteDeliveryOutcome, DisclosureLevel, InviteDelivery, InviteDeliveryEntry,
};
use arkret_models_kernel::governance::invite_addressing::{
    IntroductionEvidence, InviteDeliveryEvidence, InviteDeliveryOutcomeStatus,
    InviteDeliveryRequestBody, InviteDeliveryResponseBody, InviteLocatorIssueRequestBody,
    InviteLocatorIssueResponseBody, InviteLocatorResolveRequestBody,
    InviteLocatorRevokeRequestBody, InviteLocatorRevokeResponseBody, InviteReceivePolicy,
    PrincipalLocator, PrincipalLocatorProof, PrincipalLocatorProofPurpose,
    SelfInviteDispatchRequestBody,
};
use arkret_models_kernel::governance::realm_join_intake::{
    AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
};
use arkret_wire::receive_policy::EffectiveNewSourceQuota;
#[cfg(test)]
use arkret_wire::{AccountDataKey, InviteReceiveAction};
use arkret_wire::{ReceivePolicyConstraints, ReceivePolicySurface};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(test)]
use coland_domain::invite_receive::*;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_http::util::sha256_hex;
use coland_services::events::{
    AcceptedEvent, InviteLocatorRotateCommand as InviteLocatorRotateMutation,
    InviteLocatorState as InviteLocatorRecord,
};
use coland_services::identity::SessionIdentityState as SessionRecord;
use coland_storage::{IdempotencyRecord, NewSourceAdmission};
use jiff::SignedDuration;
use salvo::extract::JsonBody;
use salvo::http::HeaderValue;
use salvo::prelude::*;
use serde_json::{Value, json};

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::now;

const HEADER_SOURCE_SERVICE_ID: &str = "source-service-id";
const HEADER_DESTINATION_SERVICE_ID: &str = "destination-service-id";
/// HTTP binding of `ak.peer.invites.command.submit.v1` — the only endpoint a
/// remote private invite delivery is ever addressed to.
const PEER_INVITES_ENDPOINT: &str = "/_arkret/peer/invites";
const ACTIVE_LOCATOR_LIMIT: usize = 16;
const INVITE_LOCATOR_CACHE_CONTROL: &str = "private, no-store";

pub(crate) fn peer_router() -> Router {
    Router::new().push(Router::with_path("invites").post(peer_invites_submit))
}

pub(crate) fn open_router() -> Router {
    Router::new().push(Router::with_path("invite-locators/resolve").post(resolve_invite_locator))
}

pub(crate) fn self_router() -> Router {
    Router::new()
        .push(
            Router::with_path("invite-locators")
                .get(locator_list::list_invite_locators)
                .post(issue_invite_locator),
        )
        .push(Router::with_path("invite-locators/revoke").post(revoke_invite_locator))
        .push(Router::with_path("invites/dispatch").post(self_invites_dispatch))
}

fn new_invite_locator(
    subject_id: &str,
    recipient_id: &str,
    options: InviteLocatorIssueRequestBody,
) -> Result<(InviteLocatorRecord, String), AppError> {
    options
        .validate_minimal()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let issued_at = canonical::normalize_timestamp_canonical(now());
    let expires_at = issued_at
        + SignedDuration::from_millis(
            i64::try_from(options.effective_ttl_ms()).unwrap_or(i64::MAX),
        );
    let (token, token_digest) = new_invite_locator_secret();
    let record = InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:{}", uuid::Uuid::now_v7()),
        token_digest,
        subject_id: subject_id.to_owned(),
        recipient_id: recipient_id.to_owned(),
        service_resolution: None,
        issued_at,
        expires_at,
        one_time_use: options.one_time_use.unwrap_or(false),
        display_hint: options.display_hint.flatten(),
        revoked_at: None,
        consumed_at: None,
    };
    Ok((record, token))
}

fn new_invite_locator_secret() -> (String, String) {
    let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>());
    let token_digest = format!("sha256:{}", sha256_hex(token.as_bytes()));
    (token, token_digest)
}

fn set_invite_locator_secret_response_headers(res: &mut Response) {
    res.headers_mut().insert(
        "cache-control",
        HeaderValue::from_static(INVITE_LOCATOR_CACHE_CONTROL),
    );
}

fn locator_issue_outcome(
    record: &InviteLocatorRecord,
    locator_token: String,
) -> Result<InviteLocatorIssueResponseBody, AppError> {
    Ok(InviteLocatorIssueResponseBody {
        locator_id: InviteLocatorId::new(record.locator_id.clone())
            .map_err(|error| AppError::internal(format!("stored invite locator id: {error}")))?,
        locator_token,
        expires_at: record.expires_at,
        one_time_use: record.one_time_use,
    })
}

fn invite_locator_owner(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
) -> Result<arkret_wire::AccountId, AppError> {
    crate::routing::identity::session_actor::session_actor_from_credential(state, session)?
        .as_account_id()
        .cloned()
        .ok_or_else(|| AppError::capability_denied("invite locator owner must be an Account"))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(summary = "Issue an invite locator", tags("invites"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn issue_invite_locator(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
    body: JsonBody<InviteLocatorIssueRequestBody>,
) -> JsonResult<InviteLocatorIssueResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let owner = invite_locator_owner(state, &session)?;
    let body = body.into_inner();
    body.validate_minimal()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let key = super::consent_private::request_key(req)?;
    let key_digest = canonical::canonical_sha256(&(
        &owner,
        arkret_wire::ServiceOperationId::SELF_INVITE_LOCATOR_COMMAND_ISSUE_V1,
        &key,
    ))
    .map_err(|_| AppError::param_invalid("invalid locator key"))?;
    let request_hash = canonical::canonical_sha256(&body)
        .map_err(|_| AppError::param_invalid("invalid issue request"))?;
    let (mut record, token) = new_invite_locator(
        owner.principal_id.as_str(),
        owner.station_id.as_str(),
        body.clone(),
    )?;
    record.service_resolution = Some(ServiceResolutionCarrier::ResolutionUrl {
        resolution_url: format!(
            "{}{}",
            state.config().public_base_url.trim_end_matches('/'),
            arkret_models_identity::canonical_service_resolution_path(&owner.station_id)
        ),
    });
    let replacement = body.replaces_locator_id.as_ref().map(|old| {
        (
            old.as_str(),
            InviteLocatorRotateMutation {
                locator_id: record.locator_id.clone(),
                token_digest: record.token_digest.clone(),
                issued_at: record.issued_at,
                ttl_ms: body.ttl_ms,
                one_time_use: body.one_time_use,
                display_hint: body.display_hint.clone(),
            },
        )
    });
    let cipher = private_retry::seal(
        state,
        "locator-issue",
        &key_digest,
        record.issued_at + SignedDuration::from_hours(1),
        token.as_bytes(),
    )?;
    let outcome = state
        .invite_requests()
        .locator_issue_or_replay(coland_storage::InviteLocatorIssue {
            proposed: &record,
            replacement,
            key_digest: &key_digest,
            request_hash: &request_hash,
            token_ciphertext: &cipher,
            active_limit: ACTIVE_LOCATOR_LIMIT,
        })
        .await
        .map_err(|error| match error {
            coland_storage::PersistenceError::Conflict(_) => {
                crate::state::actor_private_refusal(error.into())
            }
            _ => AppError::internal("private locator transaction failed"),
        })?;
    match outcome {
        coland_storage::IssuedLocator::Available(original, secret) => {
            let (_, clear) = private_retry::open(state, "locator-issue", &key_digest, &secret)?;
            if original.token_digest != canonical::sha256_digest(clear.as_slice())
                || original.expires_at <= now()
            {
                return Err(invite_locator_not_found());
            }
            let token = String::from_utf8(clear.to_vec())
                .map_err(|_| AppError::internal("invalid locator result"))?;
            set_invite_locator_secret_response_headers(res);
            json_ok(locator_issue_outcome(&original, token)?)
        }
        coland_storage::IssuedLocator::Conflict => {
            Err(AppError::conflict("locator key already bound")
                .with_wire_code("duplicate_conflict"))
        }
        coland_storage::IssuedLocator::Unavailable => Err(invite_locator_not_found()),
        coland_storage::IssuedLocator::ActiveLimitReached => Err(crate::app_error!(
            FailedPrecondition,
            "active invite locator limit reached"
        )),
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(summary = "Revoke an invite locator", tags("invites"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn revoke_invite_locator(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    body: JsonBody<InviteLocatorRevokeRequestBody>,
) -> JsonResult<InviteLocatorRevokeResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let owner = invite_locator_owner(state, &session)?;
    let body = body.into_inner();
    body.validate_minimal()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let revoked_at = now();
    let Some(record) = state
        .invite_locators()
        .revoke_locator(&owner, body.locator_id.as_str(), revoked_at)
        .await
        .map_err(crate::state::actor_private_refusal)?
    else {
        return Err(invite_locator_not_found());
    };
    json_ok(InviteLocatorRevokeResponseBody {
        locator_id: InviteLocatorId::new(record.locator_id)
            .map_err(|error| AppError::internal(format!("stored invite locator id: {error}")))?,
        revoked_at: record.revoked_at.unwrap_or(revoked_at),
    })
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.invites.command.submit",
        summary = "Submit a peer invite delivery",
        tags("invites")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.invites.command.submit.v1"))]
async fn peer_invites_submit(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<InviteDeliveryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    super::events::peer::validate_peer_request(state, req, true).await?;
    let invalid =
        || AppError::json_invalid("invalid ak.peer.invites.command.submit.v1 request body");
    let raw_payload = req.payload().await.map_err(|_| invalid())?;
    if raw_payload.len() > 8 * 1024 * 1024 {
        return Err(AppError::payload_too_large(
            "ak.peer.invites.command.submit.v1 request exceeds 8388608 bytes",
        ));
    }
    let body =
        arkret_canonical::parse_json_rejecting_duplicate_keys_within(raw_payload, 8 * 1024 * 1024)
            .map_err(|_| invalid())?;
    if let Some(entries) = body.get("endpoint_auth_bundles").and_then(Value::as_array)
        && entries.len() == 1
        && canonical::canonical_json_bytes(&entries[0]).is_ok_and(|bytes| bytes.len() > 262_144)
    {
        return Err(AppError::payload_too_large(
            "invite endpoint_auth_bundles entry exceeds 262144 canonical bytes",
        ));
    }
    let schema_error = || {
        super::events::peer::schema_violation(
            "private Invite delivery violates the declared schema",
        )
    };
    let delivery: InviteDeliveryRequestBody =
        serde_json::from_value(body.clone()).map_err(|_| schema_error())?;
    if serde_json::to_value(&delivery).map_err(|_| schema_error())? != body {
        return Err(schema_error());
    }
    delivery.validate_minimal().map_err(|_| schema_error())?;

    let destination_id = required_header(req, HEADER_DESTINATION_SERVICE_ID)?;
    if destination_id != delivery.invite_address.account_id.station_id.as_str() {
        return Err(super::events::peer::cross_domain_replay(
            "Destination-Service-ID must equal invite_address.account_id.station_id",
        ));
    }
    let source_id = required_header(req, HEADER_SOURCE_SERVICE_ID)?;

    json_ok(
        receive_private_invite_delivery(
            state,
            &delivery,
            &body,
            &source_id,
            &super::consent_private::request_key(req)?,
            "peer.invites.submit",
        )
        .await?,
    )
}

fn require_original_locator(body: &Value, locator: &PrincipalLocator) -> Result<(), AppError> {
    let exact = serde_json::to_value(locator)
        .map_err(|_| AppError::param_invalid("invalid private locator"))?;
    if body.pointer("/introduction_evidence/principal_locator") != Some(&exact) {
        return Err(AppError::param_invalid(
            "private locator does not preserve the signed object",
        ));
    }
    Ok(())
}

fn invite_deadline(event: &arkret_wire::Event) -> Result<arkret_canonical::Timestamp, AppError> {
    match event.payload.get("expires_at") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| AppError::param_invalid("invalid Invite deadline")),
        None => event
            .created_at
            .checked_add(jiff::SignedDuration::from_hours((7) * 24))
            .ok_or_else(|| AppError::param_invalid("invalid Invite deadline")),
    }
}

fn opaque_refusal() -> InviteDeliveryResponseBody {
    InviteDeliveryResponseBody {
        status: InviteDeliveryOutcomeStatus::Deferred,
        disclosed_outcome: None,
        received_at: Some(now()),
        retry_after_ms: None,
    }
}

async fn receive_private_invite_delivery(
    state: &AppState,
    delivery: &InviteDeliveryRequestBody,
    body: &Value,
    source_id: &str,
    idempotency_key: &str,
    audit_operation: &'static str,
) -> Result<InviteDeliveryResponseBody, AppError> {
    if delivery.invite_address.account_id.station_id != state.service_core_id() {
        return Err(super::events::peer::cross_domain_replay(
            "Invite recipient differs from its hosting Station",
        ));
    }
    validate_invite_delivery_event_binding(body, delivery)?;
    #[cfg(feature = "conformance-harness")]
    delivery_probe::pause(
        state,
        &delivery.invite_address.account_id,
        &arkret_wire::InviteId::from_event_id(&delivery.invite_event.event_id),
    )
    .await?;
    let source =
        DidCoreId::new(source_id.to_owned()).map_err(|e| AppError::param_invalid(e.to_string()))?;
    let holder = &delivery.invite_address.account_id;
    if delivery
        .invite_event
        .actor_id
        .as_account_id()
        .is_none_or(|account| account.station_id != source)
    {
        return Err(super::events::peer::cross_domain_replay(
            "Invite source is not the inviter Station",
        ));
    }
    arkret_event_draft::validate_event_for_submit(&delivery.invite_event)
        .map_err(|_| super::events::peer::schema_violation("invalid invite Event"))?;
    let verified = verify_invite_commit(state, delivery).await?;
    let mut until = invite_deadline(&delivery.invite_event)?;
    if until <= now() {
        return Ok(opaque_refusal());
    }
    let intent = coland_storage::invite_delivery_intent(&source, delivery)
        .map_err(|_| AppError::param_invalid("invalid invite delivery intent"))?;
    if let InviteDeliveryEvidence::LocatorRef {
        principal_locator_digest,
    } = &delivery.introduction_evidence
    {
        cache_verified_invite_endpoint_bundle(state, delivery, &verified).await?;
        let key_digest = Hash::new(
            canonical::canonical_sha256(&(&source, idempotency_key))
                .map_err(|_| AppError::param_invalid("invalid invite key"))?,
        )
        .map_err(|_| AppError::param_invalid("invalid invite key"))?;
        let request_digest = Hash::new(
            canonical::canonical_sha256(body)
                .map_err(|_| AppError::param_invalid("invalid transport body"))?,
        )
        .map_err(|_| AppError::param_invalid("invalid request digest"))?;
        let bound = state
            .invite_requests()
            .locator_bind_delivery(
                holder,
                principal_locator_digest,
                &intent,
                coland_storage::InviteTransportAttempt {
                    key_digest: &key_digest,
                    request_digest: &request_digest,
                },
                until,
                now(),
            )
            .await
            .map_err(|error| match error {
                coland_storage::PersistenceError::Conflict(_) => {
                    AppError::conflict("different Invite delivery intent")
                        .with_wire_code("duplicate_conflict")
                }
                _ => AppError::internal("private invitation authority is unavailable"),
            })?;
        let Some(deadline) = bound else {
            return Ok(opaque_refusal());
        };
        until = deadline;
    }
    let command=arkret_models_collaboration::consent_private::ConsentPrivateCommand::InviteDelivery(arkret_models_collaboration::consent_private::ConsentPrivateInviteDeliveryCommand{
        kind:arkret_models_collaboration::consent_private::ConsentPrivateInviteDeliveryCommandKind::InviteDelivery,
        body:arkret_models_collaboration::consent_private::ConsentPrivateInviteDeliveryBody{notification_source_service_id:source,delivery:delivery.clone()},
    });
    let context=arkret_models_collaboration::consent_private::ConsentPrivateContext::Station(arkret_models_collaboration::consent_private::ConsentPrivateStationContext{kind:arkret_models_collaboration::consent_private::ConsentPrivateStationContextKind::Station,actor_id:arkret_wire::ActorId::service(state.service_core_id())});
    let outcome = super::consent_private::execute_until(
        state,
        &delivery.invite_address.account_id,
        context,
        command,
        Some(
            if matches!(
                delivery.introduction_evidence,
                InviteDeliveryEvidence::LocatorRef { .. }
            ) {
                intent.as_str()
            } else {
                idempotency_key
            },
        ),
        None,
        Some(until),
    )
    .await;
    match outcome {
        Ok(arkret_models_collaboration::consent_private::ConsentPrivateCommandResponseBody::InviteDelivery(outcome))=>Ok(outcome.body),
        Ok(_)=>Err(AppError::internal("Invite authority returned another closed command")),
        Err(error)=>{
            // Authorization/source failures stay failures. Private authority
            // availability never reveals the holder's policy to the requester.
            if error.wire_code()=="temporarily_unavailable" {
                tracing::warn!(op=audit_operation, %error, "private Invite authority is unavailable");
                Ok(InviteDeliveryResponseBody{status:InviteDeliveryOutcomeStatus::Deferred,disclosed_outcome:None,received_at:Some(now()),retry_after_ms:None})
            } else {Err(error)}
        }
    }
}

pub(crate) async fn prepare_private_invite(
    state: &AppState,
    request: &arkret_models_collaboration::consent_private::ConsentPrivateProxyRequestBody,
    key: Option<&str>,
) -> Result<Option<coland_storage::PreparedPrivateInviteDelivery>, AppError> {
    if let arkret_models_collaboration::consent_private::ConsentPrivateCommand::InviteDelivery(
        message,
    ) = &request.command
        && request.expires_at > invite_deadline(&message.body.delivery.invite_event)?
    {
        return Err(AppError::param_invalid(
            "Invite proxy outlives the original",
        ));
    }
    let prepared =
        prepare_native_invite(state, &request.holder_account_id, &request.command, key).await?;
    prepared
        .map(|p| p.bind_proxy(request))
        .transpose()
        .map_err(|e| AppError::param_invalid(e.to_string()))
}
pub(crate) async fn prepare_native_invite(
    state: &AppState,
    holder: &arkret_wire::AccountId,
    command: &arkret_models_collaboration::consent_private::ConsentPrivateCommand,
    key: Option<&str>,
) -> Result<Option<coland_storage::PreparedPrivateInviteDelivery>, AppError> {
    let full_command = command;
    let arkret_models_collaboration::consent_private::ConsentPrivateCommand::InviteDelivery(
        command,
    ) = command
    else {
        return Ok(None);
    };
    let delivery = &command.body.delivery;
    delivery
        .validate_minimal()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let body =
        serde_json::to_value(delivery).map_err(|e| AppError::param_invalid(e.to_string()))?;
    validate_invite_delivery_event_binding(&body, delivery)?;
    arkret_event_draft::validate_event_for_submit(&delivery.invite_event)
        .map_err(|e| super::events::peer::schema_violation(e.to_string()))?;
    let verified = verify_invite_commit(state, delivery).await?;
    if &delivery.invite_address.account_id != holder
        || delivery
            .invite_event
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.station_id != command.body.notification_source_service_id)
        || invite_deadline(&delivery.invite_event)? <= now()
    {
        return Err(AppError::param_invalid(
            "invalid or expired private invite source",
        ));
    }
    cache_verified_invite_endpoint_bundle(state, delivery, &verified).await?;
    // H has locked and bound this issuance. The H-authenticated proxy is the
    // only authority for that local fact. G independently checks its original.
    let locator_verified = matches!(
        delivery.introduction_evidence,
        InviteDeliveryEvidence::LocatorRef { .. }
    );
    if locator_verified {
        let expected = coland_storage::invite_delivery_intent(
            &command.body.notification_source_service_id,
            delivery,
        )
        .map_err(|_| AppError::param_invalid("invalid invite delivery intent"))?;
        if key != Some(expected.as_str()) {
            return Err(
                AppError::conflict("Invite intent differs from authenticated binding")
                    .with_wire_code("duplicate_conflict"),
            );
        }
    }
    let constraints = constraints_for_surface(state, ReceivePolicySurface::InviteDelivery).cloned();
    Ok(Some(
        coland_storage::PreparedPrivateInviteDelivery::from_verified_native_receipt(
            key.ok_or_else(|| AppError::param_invalid("Invite requires Idempotency-Key"))?,
            holder,
            full_command,
            &verified,
            locator_verified,
            constraints,
        )
        .map_err(|e| AppError::param_invalid(e.to_string()))?,
    ))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.invites.command.dispatch",
        summary = "Dispatch a private invite delivery",
        tags("invites")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.invites.command.dispatch.v1"))]
async fn self_invites_dispatch(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<InviteDeliveryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let raw_body = req
        .payload()
        .await
        .map_err(|_| {
            AppError::json_invalid("invalid ak.self.invites.command.dispatch.v1 request body")
        })?
        .to_vec();
    let body =
        arkret_canonical::parse_json_rejecting_duplicate_keys_within(&raw_body, 16 * 1024 * 1024)
            .map_err(|_| {
            AppError::json_invalid("invalid ak.self.invites.command.dispatch.v1 request body")
        })?;
    let dispatch: SelfInviteDispatchRequestBody = serde_json::from_value(body.clone())
        .map_err(|_| AppError::param_invalid("invalid private invite dispatch"))?;
    dispatch
        .validate_minimal()
        .map_err(|_| AppError::param_invalid("invalid private invite dispatch"))?;

    let key = super::consent_private::request_key(req)?;
    let session_principal = DidCoreId::new(session.actor.clone())
        .map_err(|error| AppError::internal(format!("session actor is invalid: {error}")))?;
    let session_station = DidCoreId::new(session.audience.clone())
        .map_err(|error| AppError::internal(format!("session audience is invalid: {error}")))?;
    let session_actor = if session.agent_session().is_some() {
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            session_principal,
            session_station,
        ))
    } else {
        let account_pk = session
            .account_pk
            .ok_or_else(|| AppError::unauthenticated("session account binding is missing"))?;
        let account = state
            .identities()
            .account_by_id(account_pk)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .ok_or_else(|| AppError::unauthenticated("session account no longer exists"))?;
        if account.account_id.principal_id != session_principal
            || account.account_id.station_id != session_station
        {
            return Err(AppError::unauthenticated(
                "session does not bind the stored account",
            ));
        }
        arkret_wire::ActorId::account(account.account_id)
    };
    let target = &dispatch.invite_address.account_id;
    let locator = if let IntroductionEvidence::LocatorRef { principal_locator } =
        &dispatch.introduction_evidence
    {
        // D covers the exact object, not a deserialized reconstruction
        // that could silently discard explicit nulls or normalize timestamps.
        require_original_locator(&body, principal_locator)?;
        if &principal_locator.account_id != target {
            return Err(AppError::param_invalid(
                "invitation locator Account differs",
            ));
        }
        Some(principal_locator)
    } else {
        None
    };
    let evidence = dispatch
        .introduction_evidence
        .delivery_evidence()
        .map_err(|_| AppError::param_invalid("invalid invite introduction evidence"))?;
    if let Some(event) = &dispatch.signed_invite_event {
        if event.actual_signer() != &event.actor_id
            || event
                .account_device_producer()
                .map_err(|e| AppError::param_invalid(e.to_string()))?
                .is_none()
        {
            return Err(invite_event_precondition(
                "directed Invite requires a Human Account Device producer",
            ));
        }
        if event.executed_by.as_ref().unwrap_or(&event.actor_id) != &session_actor
            || event
                .actor_id
                .as_account_id()
                .is_none_or(|a| a.station_id != state.service_core_id())
        {
            return Err(invite_event_precondition(
                "Invite not hosted by authenticated inviter Station",
            ));
        }
        validate_invite_target(
            &json!({"invite_event":event,"introduction_evidence":evidence}),
            target,
        )?;
    }
    // Re-dispatch must bind an already accepted and live original before
    // attempting remote discovery. The first-send path submits only below,
    // after the reservation and locator verification.
    let existing = if dispatch.invite_id.is_some() {
        Some(require_dispatchable_invite_event(state, &session, &session_actor, &dispatch).await?)
    } else {
        None
    };
    route::verified_invite_route(
        state,
        &target.station_id,
        dispatch.service_resolution.as_ref(),
        locator,
    )
    .await?;
    let locator_deadline = locator.map(|value| value.expires_at);
    let op = arkret_wire::ServiceOperationId::SELF_INVITES_COMMAND_DISPATCH_V1;
    let request_hash = canonical::canonical_sha256(&dispatch)
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let store = state.request_receipts();
    let timestamp = now();
    let proposed = IdempotencyRecord {
        authenticated_actor: session_actor.clone(),
        operation: op.to_owned(),
        idempotency_key: key.clone(),
        request_hash,
        response_status: 202,
        response_body: Value::Null,
        created_at: timestamp,
        expires_at: timestamp + jiff::SignedDuration::from_hours((1) * 24),
    };
    let pending = match store
        .scoped_idempotency_record(&session_actor, op, &key)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    {
        Some(existing) => existing,
        None => {
            store
                .record_idempotency(&proposed)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            store
                .scoped_idempotency_record(&session_actor, op, &key)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?
                .ok_or_else(|| AppError::internal("Invite reservation missing"))?
        }
    };
    if pending.request_hash != proposed.request_hash {
        return Err(AppError::conflict("Invite key has another intent")
            .with_wire_code("duplicate_conflict"));
    }
    if pending.response_status == 200 {
        let mut prior: InviteDeliveryResponseBody =
            serde_json::from_value(pending.response_body)
                .map_err(|_| AppError::internal("invalid prior invitation result"))?;
        // A replay of an old self result cannot prove current disclosure rights.
        prior.disclosed_outcome = None;
        return json_ok(prior);
    }
    let accepted = match existing {
        Some(original) => original,
        None => {
            require_dispatchable_invite_event(state, &session, &session_actor, &dispatch).await?
        }
    };
    // `canonical_bytes` is the Event digest preimage and deliberately omits
    // identity/proof fields such as `event_id`.  Private delivery carries the
    // complete accepted Event, which is stored separately as the envelope.
    let invite_event: arkret_wire::Event = serde_json::from_value(accepted.envelope.clone())
        .map_err(|error| AppError::internal(format!("stored invite Event is invalid: {error}")))?;
    let (invite_commit, governance) = governance_invite_commit(state, &invite_event).await?;
    let producer_signer_fact = state
        .authority_commits()
        .account_device_signer_fact(&invite_event, &invite_commit)
        .await
        .map_err(receipt_refusal)?
        .ok_or_else(|| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::TemporarilyUnavailable,
                "original accepted Invite Human signer fact is unavailable",
            )
        })?;
    let endpoint_auth_bundle = state
        .persistence()
        .endpoint_authority()
        .endpoint_auth_bundle_by_id(&producer_signer_fact.endpoint_bundle_ref)
        .await
        .map_err(|error| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::TemporarilyUnavailable,
                format!("original accepted Invite endpoint auth bundle is unavailable: {error}"),
            )
        })?;
    if canonical::canonical_json_bytes(&endpoint_auth_bundle)
        .map_err(|error| AppError::internal(format!("invite bundle canonical bytes: {error}")))?
        .len()
        > 262_144
    {
        return Err(AppError::payload_too_large(
            "invite endpoint_auth_bundles entry exceeds 262144 canonical bytes",
        ));
    }
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_user_chain_dual_cut(
        &producer_signer_fact,
        &endpoint_auth_bundle,
        invite_commit.committed_at,
        &arkret_wire::EndpointAuthPins::default(),
    )
    .map_err(|error| {
        AppError::from_rejection(
            coland_http::error::ErrorCode::SignatureInvalid,
            error.to_string(),
        )
    })?;
    let delivery = InviteDeliveryRequestBody::new(
        invite_event,
        invite_commit,
        producer_signer_fact,
        vec![RealmJoinCandidate {
            service_kind: RealmJoinCandidateServiceKind::Station,
            service_id: governance,
            endpoint_url: None,
            source: AuthorityLocatorSource::Invite,
        }],
        dispatch.invite_address,
        evidence,
        vec![endpoint_auth_bundle],
    )
    .map_err(|e| AppError::internal(format!("invite submission encoding: {e}")))?;
    delivery
        .validate_minimal()
        .map_err(|error| AppError::internal(format!("invite delivery is malformed: {error}")))?;
    let delivery_body = serde_json::to_value(&delivery)
        .map_err(|error| AppError::internal(format!("invite delivery encoding failed: {error}")))?;
    if canonical::canonical_json_bytes(&delivery_body)
        .map_err(|error| AppError::internal(format!("invite delivery canonical bytes: {error}")))?
        .len()
        > 8 * 1024 * 1024
    {
        return Err(AppError::payload_too_large(
            "invite delivery request exceeds 8388608 bytes",
        ));
    }

    let hop_key = canonical::canonical_sha256(&(op, &session_actor, &key))
        .map_err(|e| AppError::internal(e.to_string()))?;
    if delivery.invite_address.account_id.station_id.as_str() == state.service_id() {
        // §7 — the local target runs the same steps 4-9 the peer ingress runs.
        let local = receive_private_invite_delivery(
            state,
            &delivery,
            &delivery_body,
            state.service_id(),
            &hop_key,
            "self.invites.dispatch",
        )
        .await?;
        if !matches!(local.status, InviteDeliveryOutcomeStatus::Deferred) {
            let completed = IdempotencyRecord {
                response_status: 200,
                response_body: serde_json::to_value(&local)
                    .map_err(|e| AppError::internal(e.to_string()))?,
                ..pending.clone()
            };
            store
                .complete_idempotency_reservation(&pending, &completed)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
        }
        return json_ok(local);
    }
    json_ok(
        enqueue_remote_invite_delivery(
            state,
            &delivery,
            &delivery_body,
            &accepted,
            &hop_key,
            &pending,
            locator_deadline,
        )
        .await?,
    )
}

/// Spec invite-addressing.md §7 — the accepted Event preconditions
/// of `ak.self.invites.command.dispatch.v1`.
///
/// The order is closed: resolve the accepted Event by `event_id` first, then
/// compare its stored signing actor.
/// Each failure is `failed_precondition` carrying its own reason code, and none
/// of them may produce a delivery, an outbox enqueue or a holder-private write,
/// so they are evaluated before either dispatch branch does anything at all.
///
/// This operation MUST NOT re-verify the signature of an Event this service
/// already admitted. Delivery uses the accepted, validated Event envelope stored at admission;
/// `canonical_bytes` is only the digest preimage and is never a wire Event carrier.
async fn require_dispatchable_invite_event(
    state: &AppState,
    session: &SessionRecord,
    session_actor: &arkret_wire::ActorId,
    dispatch: &SelfInviteDispatchRequestBody,
) -> Result<AcceptedEvent, AppError> {
    let event_id = match (&dispatch.invite_id, &dispatch.signed_invite_event) {
        (Some(id), None) => id.event_id(),
        (None, Some(event)) => {
            if event.executed_by.as_ref().unwrap_or(&event.actor_id) != session_actor {
                return Err(invite_event_precondition(
                    "Invite signer differs from session",
                ));
            }
            let submission = arkret_wire::EventAdmissionSubmission::new(event.clone());
            submission
                .validate()
                .map_err(|e| super::events::peer::schema_violation(e.to_string()))?;
            let request = arkret_wire::AuthoritySubmitRequestBody::Event(submission.clone());
            let outcome = state
                .authority()
                .submit_self_event(session, submission)
                .await
                .map_err(|error| {
                    super::authority_commit::occupied_invite_problem(&error)
                        .map(AppError::from_frozen_problem)
                        .unwrap_or_else(|| {
                            invite_event_precondition("Invite acceptance unconfirmed")
                        })
                })?;
            outcome
                .validate_for_request(&request)
                .map_err(|_| invite_event_precondition("Invite acceptance has invalid binding"))?;
            if !matches!(
                outcome,
                arkret_wire::AuthoritySubmitResponseBody::Accepted { .. }
            ) {
                return Err(invite_event_precondition("Invite has not been accepted"));
            }
            event.event_id.clone()
        }
        _ => {
            return Err(super::events::peer::schema_violation(
                "Invite dispatch requires exactly one selector",
            ));
        }
    };
    let Some(accepted) = state
        .event_queries()
        .canonical_event(event_id.as_str())
        .await
        .map_err(|error| AppError::internal(format!("invite event lookup: {error}")))?
    else {
        return Err(invite_event_precondition(
            "invite_event has not been accepted by this Station",
        ));
    };
    let accepted_actor: arkret_wire::ActorId = serde_json::from_str(&accepted.actor_id)
        .map_err(|error| AppError::internal(format!("stored Event actor is invalid: {error}")))?;
    let event: arkret_wire::Event =
        serde_json::from_value(accepted.envelope.clone()).map_err(|error| {
            AppError::internal(format!("stored Event envelope is invalid: {error}"))
        })?;
    if event.actor_id != accepted_actor {
        return Err(AppError::internal(
            "stored Event actor does not match its canonical envelope",
        ));
    }
    if event.executed_by.as_ref().unwrap_or(&accepted_actor) != session_actor {
        return Err(invite_event_precondition(
            "invite_event was not signed by the authenticated session actor",
        ));
    }
    if dispatch
        .signed_invite_event
        .as_ref()
        .is_some_and(|signed| signed != &event)
    {
        return Err(invite_event_precondition(
            "Invite envelope differs from accepted event",
        ));
    }
    let evidence = dispatch
        .introduction_evidence
        .delivery_evidence()
        .map_err(|_| AppError::param_invalid("invalid invite introduction evidence"))?;
    validate_invite_target(
        &json!({"invite_event":event,"introduction_evidence":evidence}),
        &dispatch.invite_address.account_id,
    )?;
    if invite_deadline(&event)? <= now() {
        return Err(invite_event_precondition("accepted Invite has expired"));
    }
    if let Some(id) = &dispatch.invite_id {
        let realm = event
            .require_realm_id()
            .map_err(|_| invite_event_precondition("Invite Realm unavailable"))?;
        let target = &dispatch.invite_address.account_id;
        let candidates = state
            .invite_requests()
            .open_directed_invites_for_invitee(target, Some(&realm))
            .await
            .map_err(|_| invite_event_precondition("Invite state unconfirmed"))?;
        let mut matches = candidates.iter().filter(|row| row.invite_id == *id);
        if !matches.next().is_some_and(|row| {
            row.realm_id == realm
                && row.invitee_account_id == *target
                && row.state == arkret_wire::InviteState::Pending
                && row.inviter == event.actor_id
                && row.expires_at > now()
                && event
                    .payload
                    .get("introduction_evidence_digest")
                    .and_then(Value::as_str)
                    == Some(row.introduction_evidence_digest.as_str())
        }) || matches.next().is_some()
        {
            return Err(invite_event_precondition(
                "No unique current directed Invite",
            ));
        }
    }
    Ok(accepted)
}

/// The inviter's hosting Station issues the private delivery. Its authority
/// hint identifies the current Realm governor, which can be a different Station.
async fn governance_invite_commit(
    state: &AppState,
    invite_event: &arkret_wire::Event,
) -> Result<(arkret_wire::StreamCommit, DidCoreId), AppError> {
    if invite_event
        .actor_id
        .as_account_id()
        .is_none_or(|a| a.station_id != state.service_core_id())
    {
        return Err(invite_event_precondition(
            "Invite source differs from hosting Station",
        ));
    }
    let authority = state
        .authority_commits()
        .current_authority(
            &invite_event
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        )
        .await
        .map_err(|error| AppError::internal(format!("invite Realm authority lookup: {error}")))?
        .ok_or_else(|| invite_event_precondition("Current Realm governance unavailable"))?;
    let committed = state
        .authority_commits()
        .committed_event(&invite_event.event_id)
        .await
        .map_err(|error| AppError::internal(format!("invite commit lookup: {error}")))?
        .ok_or_else(|| {
            invite_event_precondition("invite_event has no Realm-stream authority commit")
        })?;
    Ok((committed.commit, authority.service_id))
}

fn invite_event_precondition(message: &'static str) -> AppError {
    crate::app_error!(FailedPrecondition, message).with_wire_code("failed_precondition")
}

/// Spec invite-addressing.md §7 — hand the exact canonical request body to the
/// durable service-to-service outbox bound for `ak.peer.invites.command.submit.v1`.
///
/// The payload is the JCS form of the bytes the caller sent, never a
/// re-encoding of the typed model, so every retry under the same
/// `idempotency_key` reproduces byte-identical wire bytes and the receiver
/// computes the same request digest. Deduplication is the outbox's own
/// `(peer_id, idempotency_key)` uniqueness.
async fn enqueue_remote_invite_delivery(
    state: &AppState,
    delivery: &InviteDeliveryRequestBody,
    body: &Value,
    accepted: &AcceptedEvent,
    idempotency_key: &str,
    pending: &IdempotencyRecord,
    locator_deadline: Option<arkret_canonical::Timestamp>,
) -> Result<InviteDeliveryResponseBody, AppError> {
    validate_invite_delivery_event_binding(body, delivery)?;
    let recipient_id = &delivery.invite_address.account_id.station_id;
    let entry =
        super::federation::resolved_peer_target(state, recipient_id.as_str(), "station", false)
            .await
            .map_err(|_| route::no_route())?;
    let payload_json =
        String::from_utf8(canonical::canonical_json_bytes(body).map_err(|error| {
            super::events::peer::schema_violation(format!(
                "ak.self.invites.command.dispatch.v1 body is not canonicalizable: {error}"
            ))
        })?)
        .map_err(|error| {
            AppError::internal(format!("invite delivery body is not utf8: {error}"))
        })?;
    if payload_json.len() > 8 * 1024 * 1024 {
        return Err(AppError::payload_too_large(
            "invite delivery request exceeds 8388608 bytes",
        ));
    }
    let payload_json = if let Some(until) = locator_deadline {
        private_retry::seal(
            state,
            recipient_id.as_str(),
            idempotency_key,
            until.min(invite_deadline(&delivery.invite_event)?),
            payload_json.as_bytes(),
        )?
    } else {
        payload_json
    };
    let enqueued_id = uuid::Uuid::new_v4().to_string();
    let delivery_row = coland_storage::FederationOutboxRecord::pending(
        enqueued_id.clone(),
        recipient_id.clone(),
        entry.base_url,
        PEER_INVITES_ENDPOINT.to_owned(),
        idempotency_key.to_owned(),
        payload_json,
        now().as_second(),
    );
    let response = InviteDeliveryResponseBody {
        status: InviteDeliveryOutcomeStatus::Accepted,
        disclosed_outcome: None,
        received_at: Some(now()),
        retry_after_ms: None,
    };
    let completed = IdempotencyRecord {
        response_status: 200,
        response_body: serde_json::to_value(&response)
            .map_err(|e| AppError::internal(e.to_string()))?,
        ..pending.clone()
    };
    if !state
        .invite_requests()
        .complete_invite_dispatch(pending, &completed, &delivery_row)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    {
        let existing = state
            .request_receipts()
            .scoped_idempotency_record(
                &pending.authenticated_actor,
                &pending.operation,
                &pending.idempotency_key,
            )
            .await
            .map_err(|e| AppError::internal(e.to_string()))?
            .filter(|row| row.response_status == 200 && row.request_hash == pending.request_hash)
            .ok_or_else(|| invite_event_precondition("Invite dispatch did not commit"))?;
        return serde_json::from_value(existing.response_body)
            .map_err(|e| AppError::internal(e.to_string()));
    }
    super::append_audit_log(
        state,
        None,
        "self.invites.dispatch",
        json!({
            "idempotency_key": idempotency_key,
            "event_id": accepted.event_id,
            "invitee_id": delivery.invite_address.account_id.principal_id,
            "recipient_id": delivery.invite_address.account_id.station_id,
            "introduction_kind": delivery.introduction_evidence.kind(),
            "outbox_id": enqueued_id,
            "endpoint": PEER_INVITES_ENDPOINT,
        }),
        "accepted",
    )
    .await;
    Ok(response)
}

/// Merge one accepted delivery into the current `ak.account.invite_delivery`
/// cell (spec invite-addressing.md §7 write semantics): purge entries expired
/// at `received_at`, replace any prior entry for the same invite, append the
/// new entry, then evict the oldest entries beyond
/// [`InviteDelivery::MAX_ENTRIES`]. The result is validated against the SDK
/// cell contract before it is offered to the CAS write.

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.open.invite_locator.read.resolve",
        summary = "Resolve an invite locator",
        tags("invites")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.open.invite_locator.read.resolve.v1"))]
async fn resolve_invite_locator(
    res: &mut Response,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PrincipalLocator> {
    set_invite_locator_secret_response_headers(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    if locator_token_appears_in_url(req) {
        return Err(AppError::param_invalid(
            "locator_token must be sent in the JSON body, never in URL path or query",
        ));
    }
    let body = req
        .parse_json::<InviteLocatorResolveRequestBody>()
        .await
        .map_err(|_| AppError::json_invalid("invalid invite locator resolve request body"))?;
    body.validate_minimal()
        .map_err(|_| invite_locator_not_found())?;
    let locator_token = body.locator_token.as_str();
    let token_digest = format!("sha256:{}", sha256_hex(locator_token.as_bytes()));
    let locator_ref = state
        .invite_locators()
        .pending_resolution_locator(&token_digest, now())
        .await
        .map_err(|_| AppError::internal("private locator resolution unavailable"))?
        .ok_or_else(invite_locator_not_found)?;
    let subject_id =
        DidCoreId::new(locator_ref.subject_id.clone()).map_err(|_| invite_locator_not_found())?;
    let issued_at = locator_ref.issued_at;
    let expires_at = locator_ref.expires_at;
    let locator_ref_digest = Hash::new(locator_ref.token_digest.clone())
        .map_err(|error| AppError::internal(format!("locator_ref_digest invalid: {error}")))?;
    let display_hint = locator_ref.display_hint.clone();
    let recipient_id = DidCoreId::new(locator_ref.recipient_id.clone()).map_err(|error| {
        AppError::internal(format!(
            "configured service DID invalid for principal locator: {error}"
        ))
    })?;
    let mut locator = PrincipalLocator {
        schema: arkret_wire::SchemaId::PRINCIPAL_LOCATOR_V1.to_owned(),
        account_id: arkret_wire::AccountId::new(subject_id, recipient_id.clone()),
        service_resolution: locator_ref
            .service_resolution
            .clone()
            .ok_or_else(invite_locator_not_found)?,
        route_assistance: None,
        issued_at,
        expires_at,
        locator_ref_digest,
        display_hint,
        proofs: Vec::new(),
    };
    let mut proof =
        DetachedPayloadProof {
            signature: None,
            proof_purpose: None,
            verification_method: state
                .service_verification_method("station-signing")
                .map_err(|error| {
                    AppError::internal(format!("principal locator signing method: {error}"))
                })?,
            payload_digest: Some(locator.payload_digest().map_err(|error| {
                AppError::internal(format!("principal locator digest: {error}"))
            })?),
            created_at: now(),
            domain: None,
            audience: None,
        };
    let signing_bytes = locator
        .proof_signing_bytes(&proof)
        .map_err(|error| AppError::internal(format!("principal locator transcript: {error}")))?;
    use ed25519_dalek::Signer as _;
    proof.signature = Some(arkret_canonical::base64url_encode(
        state.station_signing_key().sign(&signing_bytes).to_bytes(),
    ));
    locator.proofs = vec![PrincipalLocatorProof {
        proof_purpose: PrincipalLocatorProofPurpose::RecipientServiceAcceptance,
        proof,
    }];
    locator.validate_minimal().map_err(|error| {
        AppError::internal(format!("principal locator validation failed: {error}"))
    })?;
    let reference = locator
        .delivery_reference()
        .map_err(|_| AppError::internal("invalid signed locator"))?;
    if !state
        .invite_requests()
        .locator_register_resolution(&locator_ref, &reference, now())
        .await
        .map_err(|_| AppError::internal("invite registration unavailable"))?
    {
        return Err(invite_locator_not_found());
    }
    json_ok(locator)
}

/// Run the new-source admission chokepoint for one first contact.
///
/// `consent-model.md` section 6.1.1.3 puts all three first-contact surfaces --
/// private invite delivery, `ak.self.consent.command.request.v1` and a stranger's
/// first Contact request -- on this one seen-source ledger and this one quota,
/// so they share the function, the digest and the effective ceiling. Only the
/// object dropped on refusal differs: a quarantine entry for the first two, the
/// establishment of the Contact `pending_incoming` row for the third
/// (`identity/contact-and-direct-conversation.md` section 1.1).
///
/// Returns `true` when the caller may proceed -- either because this source was
/// already admitted inside the retention window, or because it fit under both
/// sliding ceilings and was just charged. `false` means the delivery is silently
/// dropped: no ledger write, no cell write, and the same opaque outcome the
/// requester sees for every other member of the section 6.1.1 equivalence class.
pub(crate) async fn admit_quarantine_new_source(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    inviter_id: &str,
    received_at: arkret_canonical::Timestamp,
) -> Result<bool, AppError> {
    let quota = effective_new_source_quota(state, account_id)?;
    let source_digest = new_source_ledger_digest(state, account_id, inviter_id).await?;
    let admission = state
        .persistence()
        .invite_new_source_ledger_store()
        .admit_new_source(account_id, &source_digest, received_at, &quota)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(admission != NewSourceAdmission::Denied)
}

/// Intersect the deployment ceiling with the holder override.
///
/// An absent deployment object is not "quota off": section 6.1.1.1 makes the
/// quota a MUST, so the specification defaults apply and the empty constraints
/// object produces exactly those.
///
/// `applies_to` is deliberately NOT consulted here. Section 6.1.1.1 makes
/// `new_source_quota` the threshold of the single holder admission chokepoint
/// of section 6.1.1.3, where invite delivery, contact delivery and the section
/// 6.1.2 consent request share one ledger and one set of thresholds; filtering
/// it per surface would put two sets of thresholds on one ledger. `applies_to`
/// only selects the introduction-evidence and disclosure members, which is why
/// `constraints_for_surface` still applies it everywhere else in this file.
pub(crate) fn effective_new_source_quota(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Result<EffectiveNewSourceQuota, AppError> {
    let constraints = state
        .config()
        .receive_policy_constraints
        .as_ref()
        .and_then(|constraints| constraints.new_source_quota.clone())
        .unwrap_or_default();
    let policy = resolve_core_invite_receive_policy(state, account_id);
    constraints
        .effective(policy.new_source_quota.as_ref())
        .map_err(|error| AppError::internal(error.to_string()))
}

/// Equality-only source tag under the holder's immutable durable private key.
pub(crate) async fn new_source_ledger_digest(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    inviter_id: &str,
) -> Result<String, AppError> {
    let source = arkret_wire::DidCoreId::new(inviter_id.to_owned())
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    state
        .persistence()
        .invite_new_source_ledger_store()
        .source_digest(account_id, &source)
        .await
        .map_err(|error| crate::app_error!(TemporarilyUnavailable, error.to_string()))
}

/// Effective trust tier of an introduction evidence kind, *after* any
/// `consent_grant` verification downgrade has been resolved by the caller.
/// Read the subject's private `invite_receive_policy`, falling back to the
/// conservative protocol default when the subject has never published one.
///
/// `invite-addressing.md` section 5 makes that default normative: a subject
/// without a published policy accepts only the high-trust introduction kinds
/// and quarantines or drops everything else. Erroring out instead would both
/// break that default and leak, through a distinguishable status, whether the
/// subject has ever published a policy — which section 5.1 requires to stay
/// indistinguishable from an ordinary quarantine.
pub(crate) fn resolve_core_invite_receive_policy(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> InviteReceivePolicy {
    state
        .contacts()
        .invite_policy(account_id)
        .unwrap_or_else(|| InviteReceivePolicy::spec_default(account_id.clone()))
}

#[cfg(test)]
fn evaluate_explicit_invite(
    state: &AppState,
    policy: &InviteReceivePolicy,
    inviter_actor_id: &arkret_wire::ActorId,
    subject: &str,
    recipient_id: &str,
    source_id: &str,
    same_station: bool,
    verified_consent: bool,
) -> ReceiveDecision {
    let at = now();
    coland_domain::invite_receive::evaluate_resolved(
        constraints_for_surface(state, ReceivePolicySurface::InviteDelivery),
        false,
        at,
        policy,
        &InviteDeliveryEvidence::ExplicitAddress,
        inviter_actor_id,
        subject,
        recipient_id,
        source_id,
        same_station,
        verified_consent,
    )
}

fn constraints_for_surface(
    state: &AppState,
    surface: ReceivePolicySurface,
) -> Option<&ReceivePolicyConstraints> {
    state
        .config()
        .receive_policy_constraints
        .as_ref()
        .filter(|constraints| {
            constraints
                .applies_to
                .as_ref()
                .is_none_or(|surfaces| surfaces.contains(&surface))
        })
}

/// Verify the original Invite Full receipt using its governance chain,
/// exact immutable signer fact and actual Event Ed signature before holder
/// lookup. Locator hints discover the authority; no member scan or current
/// producer key lookup supplies the missing historical fact.
async fn verify_invite_commit(
    state: &AppState,
    delivery: &InviteDeliveryRequestBody,
) -> Result<
    arkret_identity::account_device_signer_evidence::VerifiedAccountDeviceHistoricalSignerFact,
    AppError,
> {
    // Reject malformed or cryptographically impossible source material before
    // network discovery and before any holder-private lookup. This is a
    // rejection-only precheck: successful receipt still requires the complete
    // independent historical governance verification below.
    delivery.validate_minimal().map_err(|e| {
        AppError::from_rejection(
            coland_http::error::ErrorCode::SchemaViolation,
            e.to_string(),
        )
    })?;
    {
        let fact = &delivery.producer_signer_fact;
        let [entry] = delivery.endpoint_auth_bundles.as_slice() else {
            return Err(AppError::from_rejection(
                coland_http::error::ErrorCode::SchemaViolation,
                "invite delivery requires exact single-entry endpoint_auth_bundles",
            ));
        };
        if entry.endpoint_bundle_ref != fact.endpoint_bundle_ref {
            return Err(AppError::from_rejection(
                coland_http::error::ErrorCode::SignatureInvalid,
                "Invite endpoint dictionary does not match the signed fact",
            ));
        }
        entry
            .bundle
            .validate_shape()
            .map_err(|e| AppError::schema_violation(e.to_string()))?;
        let suite = delivery
            .invite_event
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            .digest_suite_code()
            .digest_suite();
        fact.validate_commit_binding(
            &arkret_wire::CommittedEventFullView {
                event: delivery.invite_event.clone(),
                commit: delivery.invite_commit.clone(),
            },
            suite,
        )
        .map_err(|error| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::SignatureInvalid,
                error.to_string(),
            )
        })?;
        if let Ok(cached) = state
            .persistence()
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(&fact.endpoint_bundle_ref)
            .await
            && cached != *entry
        {
            return Err(AppError::from_rejection(
                coland_http::error::ErrorCode::SignatureInvalid,
                "delivered endpoint_auth_bundles entry conflicts with verified archive",
            ));
        }
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_user_chain_dual_cut(
            fact,
            entry,
            delivery.invite_commit.committed_at,
            &arkret_wire::EndpointAuthPins::default(),
        )
        .map_err(|error| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::SignatureInvalid,
                error.to_string(),
            )
        })?;
    }
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(
        &delivery.invite_event, &delivery.producer_signer_fact,
        delivery.invite_event.require_realm_id()
            .map_err(|e| AppError::schema_violation(e.to_string()))?.digest_suite_code().digest_suite()
    ).map_err(|e| AppError::from_rejection(coland_http::error::ErrorCode::SignatureInvalid, e.to_string()))?;
    let unavailable = |detail: String| {
        AppError::from_rejection(
            coland_http::error::ErrorCode::TemporarilyUnavailable,
            detail,
        )
    };
    let nonce = invite_authority_nonce();
    let realm_id = &delivery
        .invite_event
        .require_realm_id()
        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?;
    let mut located = super::realm_join::resolve_verified_authority(
        state,
        realm_id,
        &delivery.authority_locator_hints,
        &nonce,
    )
    .await
    .map_err(|error| unavailable(format!("invite Realm authority is unavailable: {error}")))?;
    super::realm_join::insert_historical_method_key(
        state,
        &mut located.keys,
        &delivery.invite_commit.signature.verification_method,
        delivery.invite_commit.signature.created_at,
        &located.bundle,
    )
    .await
    .map_err(|error| unavailable(format!("invite_commit signing key is unavailable: {error}")))?;
    let received = coland_services::committed_receipt::verify_committed_event_receipt_with_source(
        state.persistence(),
        &delivery.invite_event,
        &delivery.invite_commit,
        coland_services::committed_receipt::CommitContinuity::Standalone,
        &located.authority,
        &located.keys,
        &state.service_core_id(),
        realm_id.digest_suite_code().digest_suite(),
        Some(&delivery.producer_signer_fact.clone().into()),
    )
    .await
    .map_err(receipt_refusal)?;
    match received {
        coland_services::committed_receipt::ReceivedProducer::GovernanceCommittedHumanDevice
        | coland_services::committed_receipt::ReceivedProducer::HostedHumanDevice(_) => {
            arkret_identity::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
                delivery,&located.authority,&located.keys,
            )
            .map_err(|e| {
                AppError::from_rejection(
                    coland_http::error::ErrorCode::SignatureInvalid,
                    e.to_string(),
                )
            })
        },
        coland_services::committed_receipt::ReceivedProducer::OtherSigner
        | coland_services::committed_receipt::ReceivedProducer::GovernanceCommittedService => Err(unavailable(
            "invite producer is not a human Account device; its signer evidence is not connected"
                .to_owned(),
        )),
    }
}

async fn cache_verified_invite_endpoint_bundle(
    state: &AppState,
    delivery: &InviteDeliveryRequestBody,
    verified: &arkret_identity::account_device_signer_evidence::VerifiedAccountDeviceHistoricalSignerFact,
) -> Result<(), AppError> {
    let fact = verified.fact();
    let Some(account) = fact.actor.as_account_id() else {
        return Ok(());
    };
    if account.station_id == state.service_core_id() {
        return Ok(());
    }
    let [entry] = delivery.endpoint_auth_bundles.as_slice() else {
        return Ok(());
    };
    state
        .persistence()
        .endpoint_authority()
        .verify_and_store_remote_endpoint_bundle(
            entry,
            account,
            &fact.device_id,
            &fact.key.authorization_ref.event_id,
            fact.accepted_at,
        )
        .await
        .map_err(|error| {
            AppError::from_rejection(
                coland_http::error::ErrorCode::SignatureInvalid,
                error.to_string(),
            )
        })
}

fn invite_authority_nonce() -> arkret_wire::Base64UrlString {
    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        rand::random::<[u8; 32]>(),
    ))
    .expect("32 random bytes encode as canonical base64url")
}

fn receipt_refusal(error: coland_services::ServiceError) -> AppError {
    let code = match &error {
        coland_services::ServiceError::SchemaViolation(_) => {
            Some(coland_http::error::ErrorCode::SchemaViolation)
        }
        _ => error
            .conflict_code()
            .and_then(|code| coland_http::error::ErrorCode::from_wire(code.as_str())),
    };
    match code {
        Some(code) => AppError::from_rejection(code, error.to_string()),
        None => AppError::internal(error.to_string()),
    }
}

/// Spec invite-addressing.md §7 step 4's first clause.
fn validate_invite_delivery_event_kind(body: &Value) -> Result<(), AppError> {
    if body.pointer("/invite_event/kind").and_then(Value::as_str)
        != Some(arkret_wire::EventKind::InviteCreate.as_str())
    {
        return Err(super::events::peer::schema_violation(
            "invite_event.kind must be ak.invite.create",
        ));
    }
    Ok(())
}

/// Spec invite-addressing.md §7 steps 4-7 — the target-independent bindings
/// between `invite_event` and the delivery envelope. The receiving service and
/// the dispatching service both owe these.
fn validate_invite_delivery_event_binding(
    body: &Value,
    delivery: &InviteDeliveryRequestBody,
) -> Result<(), AppError> {
    validate_invite_target(body, &delivery.invite_address.account_id)
}
fn validate_invite_target(body: &Value, expected: &arkret_wire::AccountId) -> Result<(), AppError> {
    validate_invite_delivery_event_kind(body)?;
    let payload = body
        .pointer("/invite_event/payload")
        .and_then(Value::as_object)
        .ok_or_else(|| super::events::peer::schema_violation("invite_event.payload is required"))?;
    let invitee = payload
        .get("invitee_account_id")
        .cloned()
        .and_then(|value| serde_json::from_value::<arkret_wire::AccountId>(value).ok());
    if invitee.as_ref() != Some(expected) {
        return Err(super::events::peer::schema_violation(
            "invite_event.payload.invitee_account_id must bind invite_address subject and recipient Station",
        ));
    }
    let evidence_digest =
        canonical::canonical_sha256(&body["introduction_evidence"]).map_err(|error| {
            super::events::peer::schema_violation(format!(
                "introduction_evidence is not canonical-hashable: {error}"
            ))
        })?;
    if payload
        .get("introduction_evidence_digest")
        .and_then(Value::as_str)
        != Some(evidence_digest.as_str())
    {
        return Err(super::events::peer::schema_violation(
            "invite_event.payload.introduction_evidence_digest must equal digest(canonical_json(introduction_evidence))",
        ));
    }
    Ok(())
}

fn required_header(req: &Request, name: &'static str) -> Result<String, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            super::events::peer::schema_violation(format!(
                "required federation header {name} missing"
            ))
        })
}

fn locator_token_appears_in_url(req: &Request) -> bool {
    req.uri().query().is_some()
}

fn invite_locator_not_found() -> AppError {
    AppError::not_found("invite locator not found")
}

#[cfg(test)]
mod invite_locator_security_tests {

    use coland_services::identity::AccountProfileState;
    use coland_test_support::AppStateTestExt as _;
    use coland_test_support::pcr_genesis::PcrGenesisFixture;

    use super::*;

    const PRODUCTION_HOLDER: &str = "ak:did_core:web:holder.example";
    const PRODUCTION_INVITER: &str = "ak:did_core:web:inviter_id.example";
    const PRODUCTION_REALM: &str = "ak:realm:AYkVIjHoT1TUr0UDS-J-SsVmyIMnmNBsp4GAAxZiFj2W";
    const PRODUCTION_INVITE_EVENT: &str = "ak:event:AbMdINsWEW01xiLsvC3anbe65njppPPCVoNeYM6ES_E2";

    #[test]
    fn invite_authority_nonce_satisfies_the_registered_bundle_request_contract() {
        let request = arkret_wire::RealmAuthorityBundleRequestBody {
            realm_id: PRODUCTION_REALM.parse().unwrap(),
            nonce: invite_authority_nonce(),
        };
        request.validate().unwrap();
        assert_ne!(request.nonce, invite_authority_nonce());
        let mut short = request;
        short.nonce = arkret_wire::Base64UrlString::new(
            URL_SAFE_NO_PAD.encode(uuid::Uuid::new_v4().as_bytes()),
        )
        .unwrap();
        assert!(short.validate().is_err());
    }

    #[tokio::test]
    async fn locator_trust_requires_the_account_bound_recipient_signature() {
        let directory = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            arkret_keystore::EncryptedFileKeyStore::new(
                directory.path().join("vault"),
                crate::config::SERVICE_IDENTITY_KEYSTORE_APP,
                rand::random(),
            )
            .unwrap(),
        );
        crate::config::provision_service_custody_key(store.as_ref()).unwrap();
        let state = crate::routing::webvh_test_station().with_verifier_private_keystore(store);
        let created_at = now();
        state
            .identities()
            .save_account(AccountProfileState {
                pk: coland_storage::AccountPk(0),
                account_id: arkret_wire::AccountId::new(
                    DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
                    state.service_core_id().clone(),
                ),
                principal_id: DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
                localpart: "holder".to_owned(),
                display_name: None,
                biography: None,
                avatar_blob_ref: None,
                created_at,
            })
            .await
            .expect("holder account");

        let station = state.service_core_id();
        let options = InviteLocatorIssueRequestBody {
            one_time_use: Some(true),
            ..Default::default()
        };
        let request_hash = canonical::canonical_sha256(&options).unwrap();
        let (mut record, token) =
            new_invite_locator(PRODUCTION_HOLDER, state.service_id(), options).unwrap();
        record.service_resolution = Some(ServiceResolutionCarrier::ResolutionUrl {
            resolution_url: format!(
                "{}{}",
                state.config().public_base_url,
                arkret_models_identity::canonical_service_resolution_path(&station)
            ),
        });
        let key = canonical::canonical_sha256(&(PRODUCTION_HOLDER, "issue", uuid::Uuid::now_v7()))
            .unwrap();
        let cipher = private_retry::seal(
            &state,
            "locator-issue",
            &key,
            record.issued_at + SignedDuration::from_hours(1),
            token.as_bytes(),
        )
        .unwrap();
        let outcome = state
            .invite_requests()
            .locator_issue_or_replay(coland_storage::InviteLocatorIssue {
                proposed: &record,
                replacement: None,
                key_digest: &key,
                request_hash: &request_hash,
                token_ciphertext: &cipher,
                active_limit: ACTIVE_LOCATOR_LIMIT,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            coland_storage::IssuedLocator::Available(..)
        ));
        let mut response = salvo::test::TestClient::post(format!(
            "{}/_arkret/open/invite-locators/resolve",
            state.config().public_base_url
        ))
        .json(&InviteLocatorResolveRequestBody::new(&token))
        .send(&crate::service(state.clone()))
        .await;
        use salvo::test::ResponseExt as _;
        let locator: PrincipalLocator = response.take_json().await.unwrap();
        let replay = salvo::test::TestClient::post(format!(
            "{}/_arkret/open/invite-locators/resolve",
            state.config().public_base_url
        ))
        .json(&InviteLocatorResolveRequestBody::new(&token))
        .send(&crate::service(state.clone()))
        .await;
        assert_eq!(replay.status_code, Some(salvo::http::StatusCode::NOT_FOUND));
        let at = now();
        let resolution =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                &state,
            )
            .await
            .unwrap();
        let expected = arkret_wire::AccountId::new(
            DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
            station,
        );
        arkret_identity::verify_principal_locator(
            &locator,
            &expected,
            &resolution,
            Some(&token),
            at,
        )
        .unwrap();
        let other_token = new_invite_locator_secret().0;
        assert!(
            arkret_identity::verify_principal_locator(
                &locator,
                &expected,
                &resolution,
                Some(&other_token),
                at
            )
            .is_err()
        );
        let mut legacy = locator.clone();
        let binding = locator
            .proof_signing_bytes(&locator.proofs[0].proof)
            .unwrap();
        legacy.proofs[0].proof.signature = None;
        legacy.proofs[0].proof.signature = Some(
            arkret_signatures::jws::sign_jws_ed25519(
                &binding,
                state.station_signing_key().as_ref(),
            )
            .unwrap(),
        );
        assert!(
            arkret_identity::verify_principal_locator(
                &legacy,
                &expected,
                &resolution,
                Some(&token),
                at,
            )
            .is_err()
        );

        let station = &state.service_core_id();
        let mut raw =
            json!({"introduction_evidence":{"kind":"locator_ref","principal_locator":&locator}});
        require_original_locator(&raw, &locator).unwrap();
        raw["introduction_evidence"]["principal_locator"]["route_assistance"] = Value::Null;
        assert!(require_original_locator(&raw, &locator).is_err());
        let other = &locator.account_id.principal_id;
        assert!(
            route::verified_invite_route(&state, station, None, None)
                .await
                .is_ok()
        );
        assert!(
            route::verified_invite_route(&state, station, None, Some(&locator))
                .await
                .is_ok()
        );
        assert!(
            route::verified_invite_route(&state, other, None, Some(&locator))
                .await
                .is_err()
        );
        assert!(
            route::verified_invite_route(
                &state,
                station,
                Some(&locator.service_resolution),
                Some(&locator)
            )
            .await
            .is_err()
        );
        assert!(
            route::verified_invite_route(&state, other, None, None)
                .await
                .is_err()
        );

        let mut forged = locator.clone();
        forged.account_id.principal_id = DidCoreId::new(PRODUCTION_INVITER.to_owned()).unwrap();
        forged.proofs[0].proof.payload_digest = Some(forged.payload_digest().unwrap());
        assert!(
            route::verified_invite_route(&state, station, None, Some(&forged))
                .await
                .is_err()
        );
        use ed25519_dalek::Signer as _;
        let mut wrong = locator.clone();
        let mut payload = serde_json::to_value(&locator).unwrap();
        payload.as_object_mut().unwrap().remove("proofs");
        wrong.proofs[0].proof.signature = Some(arkret_canonical::base64url_encode(
            state
                .station_signing_key()
                .sign(&canonical::canonical_json_bytes(&payload).unwrap())
                .to_bytes(),
        ));
        assert!(
            arkret_identity::verify_principal_locator(
                &wrong,
                &expected,
                &resolution,
                Some(&token),
                at,
            )
            .is_err()
        );
        assert!(
            arkret_identity::verify_principal_locator(
                &locator,
                &expected,
                &resolution,
                Some(&token),
                locator.expires_at,
            )
            .is_err()
        );

        // Only the registered signed original can bind a delivery. The token
        // digest cannot substitute for it, even for the same account.
        let digest = |value: &str| Hash::new(canonical::canonical_sha256(&value).unwrap()).unwrap();
        let bind = async |reference: &Hash, intent: &str, attempt: &str| {
            state
                .invite_requests()
                .locator_bind_delivery(
                    &expected,
                    reference,
                    &digest(intent),
                    coland_storage::InviteTransportAttempt {
                        key_digest: &digest(attempt),
                        request_digest: &digest("request"),
                    },
                    locator.expires_at,
                    now(),
                )
                .await
                .unwrap()
        };
        let signed = locator.delivery_reference().unwrap();
        assert!(
            bind(&locator.locator_ref_digest, "one", "token")
                .await
                .is_none()
        );
        let accepted = bind(&signed, "one", "first").await.unwrap();
        assert_eq!(bind(&signed, "one", "retry").await, Some(accepted));
        assert!(bind(&signed, "two", "other").await.is_none());
    }

    async fn production_holder_state() -> AppState {
        production_holder_state_with_config(crate::config::AppConfig {
            development_mode: false,
            seed_demo_data: false,
            object_storage: crate::config::ObjectStorageConfig::local(
                std::env::temp_dir().join("coland-invite-service-fanout-test-blobs"),
            ),
            ..crate::config::AppConfig::test_default()
        })
        .await
    }

    async fn production_holder_state_with_config(config: crate::config::AppConfig) -> AppState {
        let state = AppState::new(config, None);
        let created_at = now();
        state
            .identities()
            .save_account(AccountProfileState {
                pk: coland_storage::AccountPk(0),
                account_id: arkret_wire::AccountId::new(
                    DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
                    state.service_core_id().clone(),
                ),
                principal_id: DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
                localpart: "holder".to_owned(),
                display_name: None,
                biography: None,
                avatar_blob_ref: None,
                created_at,
            })
            .await
            .expect("holder account");
        state
    }

    /// A production Station whose holder stands on a genuinely accepted PCR
    /// genesis. Station-materialized fanout reaches only devices of the
    /// holder's accepted device projection, so the founding device is the one
    /// target (device-lifecycle.md section 7).
    async fn accepted_holder_state() -> (AppState, String, String) {
        let config = crate::config::AppConfig {
            development_mode: false,
            seed_demo_data: false,
            object_storage: crate::config::ObjectStorageConfig::local(
                std::env::temp_dir().join("coland-invite-service-fanout-test-blobs"),
            ),
            ..crate::config::AppConfig::test_default()
        };
        let service_did = AppState::new(config.clone(), None).service_did();
        let persisted = coland_test_support::app_state_with_service_did(
            coland_test_support::app_config(),
            service_did,
        );
        let state = AppState::new_with_persistence(config, None, persisted.test_persistence());
        let fixture = PcrGenesisFixture::new(state.service_did());
        fixture
            .admit_into(state.test_persistence().as_ref())
            .await
            .expect("accepted PCR genesis");
        let holder = fixture.history.account.principal_id.clone();
        state
            .identities()
            .save_account(AccountProfileState {
                pk: coland_storage::AccountPk(0),
                account_id: arkret_wire::AccountId::new(holder.clone(), state.service_core_id()),
                principal_id: holder.clone(),
                localpart: "holder".to_owned(),
                display_name: None,
                biography: None,
                avatar_blob_ref: None,
                created_at: now(),
            })
            .await
            .expect("holder account");
        (
            state,
            holder.to_string(),
            fixture.history.founding_device_id.to_string(),
        )
    }

    fn fixture_locator_hint() -> RealmJoinCandidate {
        RealmJoinCandidate {
            service_kind: RealmJoinCandidateServiceKind::Station,
            service_id: DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
            endpoint_url: None,
            source: AuthorityLocatorSource::Invite,
        }
    }

    fn production_invite_delivery(state: &AppState) -> Value {
        production_invite_delivery_for(state, PRODUCTION_HOLDER)
    }

    fn production_invite_delivery_for(state: &AppState, holder: &str) -> Value {
        let event: arkret_wire::Event = serde_json::from_value(json!({
            "event_id": PRODUCTION_INVITE_EVENT,
            "kind": arkret_wire::EventKind::InviteCreate.as_str(),
            "scope_ref": { "kind": "realm", "realm_id": PRODUCTION_REALM },
            "actor_id": {"kind": "account", "account_id": {
                "principal_id": PRODUCTION_INVITER, "station_id": state.service_id()
            }},
            "created_at": "2026-08-21T00:00:00.000Z",
            "payload": {
                "invitee_account_id": {"principal_id": holder, "station_id": state.service_id()},
                "introduction_evidence_digest": canonical::canonical_sha256(&IntroductionEvidence::ExplicitAddress).unwrap(),
                "expires_at": "2099-01-01T00:00:00.000Z"
            }
        }))
        .expect("invite Event");
        let service_id = DidCoreId::new(state.service_id().to_owned()).unwrap();
        let address = arkret_models_kernel::governance::invite_addressing::InviteAddress::station(
            DidCoreId::new(holder.to_owned()).unwrap(),
            service_id,
        );
        // These fixtures exercise the receive policy, quarantine and fanout
        // helpers directly; §7 step 4 has its own coverage and is not on their
        // path.
        let invite_commit = arkret_wire::StreamCommit {
            producer_signer_fact_digest: None,
            commit_id: arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                event.event_id.as_str().as_bytes(),
            )),

            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: event.require_realm_id().expect("Realm fixture"),
            },
            stream_position: 1,
            previous_commit_ref: Some(arkret_wire::StreamCommitId::from_digest([0x01; 32])),
            event_ref: event.event_id.clone(),
            governance_generation: 0,
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                event.require_realm_id().expect("Realm fixture").event_id(),
            ),
            committed_at: now(),
            signature: arkret_wire::DetachedObjectSignature {
                verification_method: state
                    .service_verification_method("station-signing")
                    .unwrap(),
                created_at: now(),
                // Preserve a correctly shaped but invalid station signature for step-4 refusal.
                signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    [0; 64],
                ))
                .unwrap(),
            },
        };
        json!({
            "schema": arkret_wire::SchemaId::INVITE_DELIVERY_REQUEST_V1,
            "invite_event": event, "invite_commit": invite_commit,
            "authority_locator_hints": [{"service_kind":"station", "service_id":state.service_core_id(),
                "source":"invite"}],
            "invite_address":address, "introduction_evidence":IntroductionEvidence::ExplicitAddress
        })
    }

    /// `invite-addressing.md` §7 — a step-4 rejection MUST leave zero
    /// holder-private writes, zero outbox entries and zero quota charged.
    ///
    /// A malformed notification fails before any holder-private lookup or write.
    async fn prepare_test_invite_source(
        state: &AppState,
        delivery: &InviteDeliveryRequestBody,
        key: Option<&str>,
    ) -> Result<Option<coland_storage::PreparedPrivateInviteDelivery>, AppError> {
        use arkret_models_collaboration::consent_private::{
            ConsentPrivateCommand, ConsentPrivateInviteDeliveryBody,
            ConsentPrivateInviteDeliveryCommand, ConsentPrivateInviteDeliveryCommandKind,
        };
        let command = ConsentPrivateCommand::InviteDelivery(ConsentPrivateInviteDeliveryCommand {
            kind: ConsentPrivateInviteDeliveryCommandKind::InviteDelivery,
            body: ConsentPrivateInviteDeliveryBody {
                notification_source_service_id: state.service_core_id(),
                delivery: delivery.clone(),
            },
        });
        prepare_native_invite(state, &delivery.invite_address.account_id, &command, key).await
    }

    #[tokio::test]
    async fn a_step_four_rejection_writes_nothing_holder_private() {
        let state = production_holder_state().await;
        let delivery = production_invite_delivery(&state);
        assert!(
            serde_json::from_value::<InviteDeliveryRequestBody>(delivery.clone()).is_err(),
            "missing original signer fact and digest must fail before holder lookup"
        );
        let holder_actor = arkret_wire::ActorId::account(
            serde_json::from_value(delivery["invite_address"]["account_id"].clone()).unwrap(),
        )
        .to_string();
        assert!(
            state
                .account_data()
                .entry(&holder_actor, AccountDataKey::ACCOUNT_HOLDER_QUARANTINE)
                .await
                .expect("holder quarantine read")
                .is_none(),
            "a step-4 rejection must not create the holder quarantine cell"
        );
        assert!(
            state
                .account_data()
                .entry(&holder_actor, AccountDataKey::ACCOUNT_INVITE_DELIVERY)
                .await
                .expect("holder invite delivery read")
                .is_none(),
            "a step-4 rejection must not create the holder invite delivery cell"
        );
    }

    #[tokio::test]
    async fn genuine_invite_source_refusals_precede_holder_quarantine_delivery_and_outbox_writes() {
        use coland_storage::EventCommitUnitOfWork as _;
        use coland_test_support::AppStateTestExt as _;
        let (state, holder, _) = accepted_holder_state().await;
        let (sender, pool) =
            coland_test_support::app_state_with_pool(coland_test_support::app_config());
        let fixture =
            coland_test_support::historical_human::HumanFixture::new(&pool, sender.service_did())
                .await;
        fixture.admit(&pool).await;
        let pcr = &fixture.pcr;
        let template = production_invite_delivery_for(&state, &holder);
        let previous = fixture.unit.transactions.last().unwrap();
        let at = previous.commit.committed_at + SignedDuration::from_secs(1);
        let event = coland_test_support::device_authorization_history::sign_event(
            arkret_wire::test_support::raw_event_at(
                arkret_wire::EventKind::InviteCreate.as_str(),
                previous.event.scope_ref.clone(),
                pcr.history.account.principal_id.clone(),
                pcr.history.account.station_id.clone(),
                template["invite_event"]["payload"].clone(),
                at,
            )
            .unwrap(),
            pcr.history.device_verification_method.clone(),
            pcr.history.founding_device_signing_seed,
        );
        let request =
            coland_test_support::historical_human::request_for_event(&fixture, previous, event, at);
        coland_storage_postgres::PgEventCommitUnitOfWork::new(pool.clone())
            .commit_event(request.clone())
            .await
            .unwrap();
        let accepted = sender
            .test_persistence()
            .authority_commits()
            .committed_event(&request.authority_commit.event.event_id)
            .await
            .unwrap()
            .unwrap();
        let fact = sender
            .test_persistence()
            .authority_commits()
            .account_device_signer_fact(&accepted.event, &accepted.commit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Some(fact.clone().into()),
            request.authority_commit.producer_signer_fact
        );
        arkret_signatures::detached_object::verify_detached_object_signature(
            &accepted.commit.signature,
            &arkret_canonical::canonical::unsigned_value(&accepted.commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: ed25519_dalek::SigningKey::from_bytes(
                    &coland_test_support::device_authorization_history::STATION_AUTHORITY_SEED,
                )
                .verifying_key()
                .to_bytes()
                .to_vec(),
            },
        )
        .unwrap();
        let bundle = sender
            .test_persistence()
            .endpoint_auth_bundle_by_id(&fact.endpoint_bundle_ref)
            .await
            .unwrap();
        let valid = InviteDeliveryRequestBody::new(
            accepted.event,
            accepted.commit,
            fact,
            serde_json::from_value(template["authority_locator_hints"].clone()).unwrap(),
            serde_json::from_value(template["invite_address"].clone()).unwrap(),
            serde_json::from_value(template["introduction_evidence"].clone()).unwrap(),
            vec![bundle.clone()],
        )
        .unwrap();
        assert!(
            state
                .test_persistence()
                .federation_outbox()
                .snapshot_all()
                .await
                .unwrap()
                .is_empty()
        );
        let mut missing = serde_json::to_value(&valid).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("producer_signer_fact");
        assert!(serde_json::from_value::<InviteDeliveryRequestBody>(missing).is_err());
        let mut missing_bundles = serde_json::to_value(&valid).unwrap();
        missing_bundles
            .as_object_mut()
            .unwrap()
            .remove("endpoint_auth_bundles");
        assert!(serde_json::from_value::<InviteDeliveryRequestBody>(missing_bundles).is_err());
        let mut empty_bundles = valid.clone();
        empty_bundles.endpoint_auth_bundles.clear();
        let mut extra_bundles = valid.clone();
        extra_bundles.endpoint_auth_bundles.push(bundle.clone());
        let mut mismatched_bundle_ref = valid.clone();
        mismatched_bundle_ref
            .producer_signer_fact
            .endpoint_bundle_ref = arkret_wire::EndpointBundleRef::from_digest([0x55; 32]);
        mismatched_bundle_ref
            .invite_commit
            .producer_signer_fact_digest =
            Some(mismatched_bundle_ref.producer_signer_fact.digest().unwrap());
        coland_test_support::historical_human::seal_commit(
            &mut mismatched_bundle_ref.invite_commit,
            &pcr.history.station_did,
        );
        // Inconsistent account coordinates fail shape validation. Exercise
        // content-address failure separately with a well-shaped bundle.
        let mut malformed_bundle = valid.clone();
        malformed_bundle.endpoint_auth_bundles[0].bundle.account_id =
            valid.invite_address.account_id.clone();
        assert!(
            malformed_bundle.endpoint_auth_bundles[0]
                .bundle
                .validate_shape()
                .is_err()
        );
        let mut wrong_bundle = valid.clone();
        let entry = &mut wrong_bundle.endpoint_auth_bundles[0];
        entry
            .bundle
            .generation_entries
            .last_mut()
            .unwrap()
            .certificate
            .anchor_device_pop_signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0x79; 64]))
                .unwrap();
        entry.bundle.validate_shape().unwrap();
        assert_ne!(
            entry.bundle.content_ref().unwrap(),
            entry.endpoint_bundle_ref
        );
        let mut wrong_digest = valid.clone();
        wrong_digest.invite_commit.producer_signer_fact_digest =
            Some(arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"another fact")).unwrap());
        let mut wrong_key = valid.clone();
        wrong_key.producer_signer_fact.key.public_key_base64url =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&[0x79; 32])
                    .verifying_key()
                    .as_bytes(),
            ))
            .unwrap();
        wrong_key.invite_commit.producer_signer_fact_digest =
            Some(wrong_key.producer_signer_fact.digest().unwrap());
        coland_test_support::historical_human::seal_commit(
            &mut wrong_key.invite_commit,
            &pcr.history.station_did,
        );
        let mut legacy = valid.clone();
        legacy.invite_commit.producer_signer_fact_digest = None;
        coland_test_support::historical_human::seal_commit(
            &mut legacy.invite_commit,
            &pcr.history.station_did,
        );
        for (name, delivery, code) in [
            ("empty_bundles", empty_bundles, "schema_violation"),
            ("extra_bundles", extra_bundles, "schema_violation"),
            (
                "mismatched_bundle_ref",
                mismatched_bundle_ref,
                "signature_invalid",
            ),
            ("malformed_bundle", malformed_bundle, "schema_violation"),
            ("wrong_bundle", wrong_bundle, "signature_invalid"),
            ("wrong_digest", wrong_digest, "signature_invalid"),
            ("wrong_real_key", wrong_key, "signature_invalid"),
            ("missing_digest", legacy, "schema_violation"),
        ] {
            let error = prepare_test_invite_source(&state, &delivery, Some("test-invite"))
                .await
                .err()
                .unwrap();
            assert_eq!(error.wire_code(), code, "{name}");
            let holder = arkret_wire::ActorId::account(delivery.invite_address.account_id.clone())
                .to_string();
            for key in [
                AccountDataKey::ACCOUNT_HOLDER_QUARANTINE,
                AccountDataKey::ACCOUNT_INVITE_DELIVERY,
            ] {
                assert!(
                    state
                        .account_data()
                        .entry(&holder, key)
                        .await
                        .unwrap()
                        .is_none(),
                    "{name}: zero holder-private writes"
                );
            }
            assert!(
                state
                    .test_persistence()
                    .federation_outbox()
                    .snapshot_all()
                    .await
                    .unwrap()
                    .is_empty(),
                "{name}: zero receiver outbox writes"
            );
            assert!(
                state
                    .test_persistence()
                    .authority_commits()
                    .committed_event(&delivery.invite_event.event_id)
                    .await
                    .unwrap()
                    .is_none(),
                "{name}: receipt does not admit target Event/Commit"
            );
            assert!(
                state
                    .test_persistence()
                    .endpoint_auth_bundle_by_id(&valid.producer_signer_fact.endpoint_bundle_ref)
                    .await
                    .is_err(),
                "{name}: zero remote bundle cache writes on rejection"
            );
        }
    }

    #[test]
    fn issued_secret_is_192_bit_opaque_and_never_enters_the_durable_record() {
        let (record, token) = new_invite_locator(
            "did:webvh:z6mkfixture:alice.example",
            "did:webvh:z6mkfixture:ps.example",
            InviteLocatorIssueRequestBody::default(),
        )
        .unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&token).unwrap().len(), 24);
        assert!(serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(&token).unwrap()).is_err());
        let durable = format!("{record:?}");
        assert!(!durable.contains(&token));
        assert_eq!(
            record.token_digest,
            format!("sha256:{}", sha256_hex(token.as_bytes()))
        );
    }

    /// `consent-model.md` section 6.1 step 2 -- under the holder's
    /// `require_explicit_consent` profile every delivery without verified
    /// `consent_grant` evidence is an opaque drop, even when the evidence kind
    /// is allowlisted, configured to notify and disclosed with `outcome`. The
    /// drop is what upstream maps to the same opaque `deferred` as a
    /// quarantine, so the profile itself is not observable by the requester.
    #[tokio::test]
    async fn require_explicit_consent_profile_drops_every_non_consent_grant_delivery() {
        let state = production_holder_state().await;
        let holder_account = arkret_wire::AccountId::new(
            DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
            state.service_core_id().clone(),
        );
        let mut policy = InviteReceivePolicy::spec_default(holder_account);
        policy
            .holder_allowed_introduction_kinds
            .extend(["explicit_address".to_owned(), "same_station".to_owned()]);
        policy.explicit_address_behavior = InviteReceiveAction::Notify;
        policy.disclosure = Some(
            arkret_models_kernel::governance::invite_addressing::DisclosurePolicy {
                high_trust: Some(DisclosureLevel::Outcome),
                discovery_trust: Some(DisclosureLevel::Outcome),
                low_trust: Some(DisclosureLevel::Outcome),
            },
        );
        let inviter_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new(PRODUCTION_INVITER.to_owned()).unwrap(),
            state.service_core_id().clone(),
        ));
        let evaluate_invite = |policy: &InviteReceivePolicy| {
            evaluate_explicit_invite(
                &state,
                policy,
                &inviter_actor,
                PRODUCTION_HOLDER,
                state.service_id(),
                state.service_id(),
                true,
                false,
            )
        };
        let evaluate_contact = |policy: &InviteReceivePolicy| {
            coland_domain::invite_receive::evaluate_resolved(
                constraints_for_surface(&state, ReceivePolicySurface::ContactRequest),
                false,
                now(),
                policy,
                &InviteDeliveryEvidence::ExplicitAddress,
                &inviter_actor,
                PRODUCTION_HOLDER,
                state.service_id(),
                state.service_id(),
                false,
                false,
            )
        };

        // Default profile: the holder's own notify choice stands.
        assert_eq!(
            policy.consent_profile.unwrap_or_default(),
            arkret_wire::ConsentProfile::Default
        );
        assert_eq!(evaluate_invite(&policy).action, InviteReceiveAction::Notify);
        assert_eq!(
            evaluate_contact(&policy).action,
            InviteReceiveAction::Notify
        );

        policy.consent_profile = Some(arkret_wire::ConsentProfile::RequireExplicitConsent);
        let invite = evaluate_invite(&policy);
        assert_eq!(invite.action, InviteReceiveAction::Drop);
        assert!(
            invite.disclosed_outcome.is_none(),
            "the profile drop must stay inside the opaque deferred class"
        );
        let contact = evaluate_contact(&policy);
        assert_eq!(contact.action, InviteReceiveAction::Drop);
        assert!(contact.disclosed_outcome.is_none());
    }

    /// `invite-addressing.md` §5 — `holder_allowed_introduction_kinds` is an
    /// allowlist and an evidence kind outside it MUST NOT reach a user
    /// notification, however the holder configured that kind's own behavior.
    /// The behavior field alone used to decide the outcome, so a holder who set
    /// `explicit_address_behavior = notify` without allowlisting the kind was
    /// notified anyway.
    #[tokio::test]
    async fn a_kind_outside_the_allowlist_never_notifies() {
        let state = production_holder_state().await;
        let holder_account = arkret_wire::AccountId::new(
            DidCoreId::new(PRODUCTION_HOLDER.to_owned()).unwrap(),
            state.service_core_id().clone(),
        );
        let mut policy = InviteReceivePolicy::spec_default(holder_account);
        policy.explicit_address_behavior = InviteReceiveAction::Notify;
        policy.handle_claim_behavior = Some(InviteReceiveAction::Notify);
        let inviter_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new(PRODUCTION_INVITER.to_owned()).unwrap(),
            state.service_core_id().clone(),
        ));

        // `spec_default` allowlists only the high-trust kinds, so the delivery
        // downgrades to the low-trust tier and must stay out of the inbox.
        let invite = evaluate_explicit_invite(
            &state,
            &policy,
            &inviter_actor,
            PRODUCTION_HOLDER,
            state.service_id(),
            state.service_id(),
            true,
            false,
        );
        assert_eq!(invite.effective_kind, "same_station");
        assert_eq!(invite.action, InviteReceiveAction::Quarantine);

        let contact = coland_domain::invite_receive::evaluate_resolved(
            constraints_for_surface(&state, ReceivePolicySurface::ContactRequest),
            false,
            now(),
            &policy,
            &InviteDeliveryEvidence::ExplicitAddress,
            &inviter_actor,
            PRODUCTION_HOLDER,
            state.service_id(),
            state.service_id(),
            false,
            false,
        );
        assert_eq!(contact.effective_kind, "explicit_address");
        assert_eq!(contact.action, InviteReceiveAction::Quarantine);

        // Allowlisting the kind is what makes the holder's own `notify` choice
        // effective.
        policy
            .holder_allowed_introduction_kinds
            .push("same_station".to_owned());
        let invite = evaluate_explicit_invite(
            &state,
            &policy,
            &inviter_actor,
            PRODUCTION_HOLDER,
            state.service_id(),
            state.service_id(),
            true,
            false,
        );
        assert_eq!(invite.action, InviteReceiveAction::Notify);
    }

    #[tokio::test]
    async fn invite_delivery_binding_rejects_same_principal_at_another_station() {
        let state = production_holder_state().await;
        let delivery = production_invite_delivery(&state);
        let body = delivery;
        let target = serde_json::from_value(body["invite_address"]["account_id"].clone()).unwrap();
        validate_invite_target(&body, &target).unwrap();
        let mut wrong_station = body.clone();
        wrong_station["invite_event"]["payload"]["invitee_account_id"]["station_id"] =
            json!("ak:did_core:web:another-station.example");
        assert!(validate_invite_target(&wrong_station, &target).is_err());
        let mut bare_principal = body;
        bare_principal["invite_event"]["payload"]["invitee_account_id"] = json!(PRODUCTION_HOLDER);
        assert!(validate_invite_target(&bare_principal, &target).is_err());
    }

    #[test]
    fn quarantine_is_never_disclosed_even_on_outcome_routes() {
        assert_eq!(
            disclosed_outcome_for_action(
                DisclosureLevel::Outcome,
                &InviteReceiveAction::Quarantine
            ),
            None
        );
        assert_eq!(
            disclosed_outcome_for_action(DisclosureLevel::Outcome, &InviteReceiveAction::Notify),
            Some(DisclosedInviteDeliveryOutcome::Delivered)
        );
        assert_eq!(
            disclosed_outcome_for_action(DisclosureLevel::Outcome, &InviteReceiveAction::Drop),
            Some(DisclosedInviteDeliveryOutcome::Blocked)
        );
    }

    #[test]
    fn invite_delivery_entry_activity_follows_expiry() {
        let at = "2026-08-01T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let entry_with_expiry = |expires_at: &str| InviteDeliveryEntry {
            invite_id: arkret_identifiers::InviteId::new(
                "ak:invite:AZYDg8DDhw3K_txXc2FaKw9baWMbenl1vvUcRFfpjp3K".to_owned(),
            )
            .unwrap(),
            realm_id: arkret_identifiers::RealmId::new(
                "ak:realm:AYkVIjHoT1TUr0UDS-J-SsVmyIMnmNBsp4GAAxZiFj2W".to_owned(),
            )
            .unwrap(),
            inviter_account_id: arkret_wire::AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
                DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
            ),
            authority_locator_hints: vec![fixture_locator_hint()],
            received_at: at,
            expires_at: expires_at.parse::<arkret_canonical::Timestamp>().unwrap(),
        };
        assert!(invite_delivery_entry_active(
            &entry_with_expiry("2026-08-05T10:00:00.000Z"),
            at
        ));
        assert!(!invite_delivery_entry_active(
            &entry_with_expiry("2026-07-05T10:00:00.000Z"),
            at
        ));
        assert!(!invite_delivery_entry_active(
            &entry_with_expiry("2026-08-01T00:00:00.000Z"),
            at
        ));
    }

    #[test]
    fn invite_delivery_cell_merge_matches_the_spec_write_semantics() {
        let at = "2026-08-01T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let entry =
            |received_at: arkret_canonical::Timestamp, expires_at: &str| InviteDeliveryEntry {
                invite_id: arkret_identifiers::InviteId::new(
                    "ak:invite:AZYDg8DDhw3K_txXc2FaKw9baWMbenl1vvUcRFfpjp3K".to_owned(),
                )
                .unwrap(),
                realm_id: arkret_identifiers::RealmId::new(
                    "ak:realm:AYkVIjHoT1TUr0UDS-J-SsVmyIMnmNBsp4GAAxZiFj2W".to_owned(),
                )
                .unwrap(),
                inviter_account_id: arkret_wire::AccountId::new(
                    DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
                    DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
                ),
                authority_locator_hints: vec![fixture_locator_hint()],
                received_at,
                expires_at: expires_at.parse::<arkret_canonical::Timestamp>().unwrap(),
            };

        // A redelivery of the same invite replaces the previous entry instead
        // of taking a second slot, and an expired prior entry is purged.
        let earlier = at - jiff::SignedDuration::from_hours((1) * 24);
        let prior = InviteDelivery::new(at, vec![entry(earlier, "2026-07-05T10:00:00.000Z")]);
        let merged =
            merge_invite_delivery_cell(Some(prior), entry(at, "2026-08-05T10:00:00.000Z"), at)
                .expect("merge into a cell holding only a stale entry");
        assert_eq!(merged.delivery_entries.len(), 1);
        assert_eq!(merged.delivery_entries[0].received_at, at);
        assert_eq!(merged.updated_at, at);
        assert_eq!(merged.schema, InviteDelivery::SCHEMA);
        merged.validate().expect("merged cell validates");

        // Overflow evicts from the front (oldest first) down to the cap.
        let invite_id_for = |seed: u8| {
            arkret_identifiers::InviteId::from_event_id(&arkret_identifiers::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [seed; 32],
            ))
        };
        let full = InviteDelivery::new(
            at,
            (0..InviteDelivery::MAX_ENTRIES)
                .map(|index| {
                    let mut held = entry(earlier, "2026-08-05T10:00:00.000Z");
                    held.invite_id = invite_id_for(index as u8);
                    held
                })
                .collect(),
        );
        let mut new_entry = entry(at, "2026-08-05T10:00:00.000Z");
        new_entry.invite_id = invite_id_for(u8::MAX);
        let merged =
            merge_invite_delivery_cell(Some(full), new_entry, at).expect("merge into a full cell");
        assert_eq!(merged.delivery_entries.len(), InviteDelivery::MAX_ENTRIES);
        assert_eq!(
            merged
                .delivery_entries
                .last()
                .map(|entry| entry.invite_id.clone()),
            Some(invite_id_for(u8::MAX))
        );
    }
}

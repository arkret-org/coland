//! G3.S1 — MLS / E2EE lifecycle HTTP surface.
//!
//! Spec-canonical binding under `/_arkret/self/keys/keypackages/*` (see
//! `arkret-service-api.openapi.yaml §/keys/keypackages/*`):
//!
//! - `POST /_arkret/self/keys/keypackages/upload` — op `ak.self.keys.keypackages.command.upload.v1`
//!   (publishes a fresh KeyPackage).
//! - `POST /_arkret/self/keys/keypackages/claim`  — op `ak.self.keys.keypackages.command.claim.v1`
//!   (atomically claim a published KeyPackage; second claim of the same id returns `409
//!   cas_conflict`).
//!
//! MLS *commits* have no dedicated REST surface: clients submit
//! `ak.mls.genesis` and `ak.mls.commit` through `POST /_arkret/self/events`
//! (`ak.self.events.command.submit.v1`), and the MLS authority unit
//! (`state::authority_mls_unit`) installs the `mls_group` typed current with
//! every Welcome at the covering StreamCommit.
//!
//! Each handler:
//!   1. authenticates the caller via [`AuthArgs`] (DPoP SessionGrant);
//!   2. applies the KeyPackage lifecycle transition to the durable ledger;
//!   3. mirrors accepted KeyPackage state into the in-process projection.
//!
//! Deferred (mapped to TODO(G3.S1-followup) markers in `reducer/mls.rs`):
//!   - decryption_pending   — deferred-decryption queue + retry.
//!
//! Recipient-private Welcome delivery is carried by the formal authority-commit
//! transaction, never by a shared Realm Event.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_identifiers::{Hash, RealmId};
use arkret_models_collaboration::agent_operations::AgentLifecycleState;
use arkret_models_crypto::{
    KeyOperationSignature, KeyPackageClaimRecord, KeyPackageClaimTerminalReceipt,
    KeyPackageClaimTerminalState, KeyPackageConsumeReceipt, KeyPackageUploadEntry,
    KeyPackagesClaimQueryRequestBody, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
    KeyPackagesConsumeResponseBody, KeyPackagesRevokeRequestBody, KeyPackagesRevokeResponseBody,
    KeyPackagesUploadRequestBody, KeyPackagesUploadResponseBody, PeerKeyPackageClaimErrorCode,
    PeerKeyPackageClaimPurpose, PeerKeyPackageClaimReceipt, PeerKeyPackageRequesterAuthorization,
    PeerKeyPackagesClaimQueryRequestBody, PeerKeyPackagesClaimQueryResponseBody,
    PeerKeyPackagesClaimQueryState, RecipientMlsDurableReceipt,
    keypackage_claim_authorization_signing_bytes,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_domain::reducer::mls::KeyPackageTrustBinding;
use coland_http::error::AppError;
use coland_http::result::{GuardedJsonResult, JsonResult, guarded_json_ok, json_ok};
use coland_services::events::{
    MlsKeyPackageState as MlsKeyPackageRow,
    PeerKeyPackageClaimCommand as PeerKeyPackageClaimAttempt,
    PeerKeyPackageClaimLedgerState as PeerKeyPackageClaimLedgerRecord,
    PeerKeyPackageClaimLedgerWriteResult,
    PeerKeyPackageClaimResult as PeerKeyPackageClaimAttemptResult, PersistedKeyPackageClaimState,
    PersistedKeyPackageReusePolicy,
};
use coland_services::identity::SessionIdentityState as SessionRecord;
use ed25519_dalek::Signer as _;
use salvo::extract::JsonBody;
use salvo::prelude::*;
use serde_json::Value;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::now;

/// Canonical MLS event-payload field readers shared by every surface that
/// inspects a raw `ak.mls.*` payload (submit preflight, projection mirroring,
/// sync visibility, sidecar binding, MIMI interop, Realm epoch rotation).
pub(crate) mod payload_fields;

mod claim_finality_worker;
mod keypackage_disposal;
pub(crate) mod post_join;
pub use claim_finality_worker::spawn_mls_claim_maintenance;
mod mls_keypackage_native;
mod mls_keypackage_upload;

mod first_leaf;
mod mls_removal_targets_read;
mod mls_roster_read;
mod recovery_scope_cleanup;

async fn ensure_keypackage_owner_account_active(
    state: &AppState,
    owner_account_id: &arkret_wire::AccountId,
) -> Result<(), AppError> {
    let account = state
        .identities()
        .account(owner_account_id)
        .await
        .map_err(|error| AppError::internal(format!("owner account lookup failed: {error}")))?
        .ok_or_else(|| AppError::capability_denied("owner account is unavailable"))?;
    if state.account_lifecycle_status(&account.account_id)
        != arkret_models_kernel::objects::account_status::AccountStatus::Active
    {
        return Err(AppError::capability_denied("owner account is not active"));
    }
    Ok(())
}

async fn local_keypackage_owner_account_id(
    state: &AppState,
    session: &SessionRecord,
) -> Result<arkret_wire::AccountId, AppError> {
    if session.agent_session().is_some() {
        let principal_id = arkret_wire::DidCoreId::new(session.actor.clone())
            .map_err(|_| AppError::capability_denied("Agent principal id is invalid"))?;
        let station_id = arkret_wire::DidCoreId::new(state.service_id().clone())
            .map_err(|_| AppError::internal("local Station id is invalid"))?;
        let actor =
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(principal_id, station_id));
        let agent = crate::routing::identity::agent_pcr::agent_record_for_actor(state, &actor)
            .await?
            .ok_or_else(|| AppError::capability_denied("Agent principal is unavailable"))?;
        let controller =
            crate::routing::identity::agent_pcr::agent_controller_account(state, &agent).await?;
        let account = state
            .identities()
            .account(&controller)
            .await
            .map_err(|error| {
                AppError::internal(format!("Agent controller Account lookup failed: {error}"))
            })?
            .ok_or_else(|| {
                AppError::capability_denied("Agent controller Account is unavailable")
            })?;
        ensure_keypackage_owner_account_active(state, &account.account_id).await?;
        return Ok(account.account_id);
    }

    let actor_id = &session.actor;
    let principal_id = arkret_wire::DidCoreId::new(actor_id.to_owned())
        .map_err(|_| AppError::capability_denied("owner principal id is invalid"))?;
    let station_id = arkret_wire::DidCoreId::new(state.service_id().clone())
        .map_err(|_| AppError::internal("local Station id is invalid"))?;
    let account_id = arkret_wire::AccountId::new(principal_id, station_id);
    let account = state
        .identities()
        .account(&account_id)
        .await
        .map_err(|error| AppError::internal(format!("owner account lookup failed: {error}")))?
        .ok_or_else(|| AppError::capability_denied("owner account is unavailable"))?;
    if account.principal_id.as_str() != actor_id {
        return Err(AppError::capability_denied(
            "owner account principal binding is invalid",
        ));
    }
    if state.account_lifecycle_status(&account.account_id)
        != arkret_models_kernel::objects::account_status::AccountStatus::Active
    {
        return Err(AppError::capability_denied("owner account is not active"));
    }
    Ok(account.account_id)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum KeyPackageTrustSelector {
    Principal(KeyPackageTrustBinding),
    PerDevice(BTreeMap<String, KeyPackageTrustBinding>),
}

/// Lift the reducer's exactly-one-of validation into this layer's error type.
/// The reducer owns the rule and the `claim_generation_mismatch` reason code;
/// only the operator-facing message differs per call site.
fn trust_binding_from_parts(
    device_authorize_event_id: Option<String>,
    agent_key_authorize_event_id: Option<String>,
    message: &'static str,
) -> Result<KeyPackageTrustBinding, AppError> {
    KeyPackageTrustBinding::from_parts(device_authorize_event_id, agent_key_authorize_event_id)
        .map_err(|reason_code| {
            crate::app_error!(FailedPrecondition, message).with_rejection_code(reason_code)
        })
}

fn trust_binding_from_keypackage(
    kp: &MlsKeyPackageRow,
) -> Result<KeyPackageTrustBinding, AppError> {
    trust_binding_from_parts(
        kp.device_authorize_event_id.clone(),
        kp.agent_key_authorize_event_id.clone(),
        "KeyPackage trust binding is invalid",
    )
}

fn trust_binding_from_row(row: &MlsKeyPackageRow) -> Result<KeyPackageTrustBinding, AppError> {
    trust_binding_from_parts(
        row.device_authorize_event_id.clone(),
        row.agent_key_authorize_event_id.clone(),
        "KeyPackage claim is missing a valid trust binding",
    )
}

fn trust_binding_matches_keypackage(
    binding: &KeyPackageTrustBinding,
    kp: &MlsKeyPackageRow,
) -> bool {
    kp.device_authorize_event_id == binding.device_authorize_event_id
        && kp.agent_key_authorize_event_id == binding.agent_key_authorize_event_id
}

impl KeyPackageTrustSelector {
    fn matches_keypackage(&self, kp: &MlsKeyPackageRow) -> bool {
        match self {
            Self::Principal(binding) => trust_binding_matches_keypackage(binding, kp),
            Self::PerDevice(bindings) => bindings
                .get(kp.device_id.as_deref().unwrap_or(""))
                .is_some_and(|binding| trust_binding_matches_keypackage(binding, kp)),
        }
    }
}

/// Mount the `/keys/keypackages/*` sub-router. Mounted under
/// `/_arkret/self` from `routing::mod::arkret_protocol_router`.
///
/// Spec-canonical paths (see
/// `arkret-service-api.openapi.yaml §/keys/keypackages/*`):
///   - `POST /_arkret/self/keys/keypackages/upload`
///   - `POST /_arkret/self/keys/keypackages/claim`
pub fn router() -> Router {
    protocol_router()
}

pub fn protocol_router() -> Router {
    Router::new()
        .push(
            Router::with_path("keys").push(
                Router::with_path("keypackages")
                    .push(Router::with_path("upload").post(upload_keypackage))
                    .push(Router::with_path("claim").post(claim_keypackage))
                    .push(Router::with_path("consume").post(consume_keypackages))
                    .push(Router::with_path("revoke").post(revoke_keypackages)),
            ),
        )
        .push(Router::with_path("keys/keypackage-claims/resolve").post(query_own_keypackage_claim))
        .push(
            Router::with_path("keys/keypackage-disposals/resolve").post(keypackage_disposal::read),
        )
        .push(
            Router::with_path("mls/group-state-material/resolve")
                .post(resolve_self_mls_group_state_material),
        )
        .push(
            Router::with_path("mls/roster-authority/resolve")
                .post(mls_roster_read::resolve_self_mls_roster_authority),
        )
        .push(
            Router::with_path("mls/removal-targets/resolve")
                .post(mls_removal_targets_read::resolve_self_mls_removal_targets),
        )
        .push(Router::with_path("mls/first-leaves/reconcile").post(first_leaf::reconcile_self))
        .push(
            Router::with_path("mls/recovery-scopes/reconcile")
                .post(recovery_scope_cleanup::reconcile),
        )
        .push(
            Router::with_path("mls/content-recoveries/{authorization_event_id}")
                .get(read_content_recovery_preparation),
        )
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.mls.content_recovery.resource.get",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.mls.content_recovery.resource.get.v1"))]
async fn read_content_recovery_preparation(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<arkret_models_crypto::ContentRecoveryPreparation> {
    use coland_storage::HumanPcrHistoryRead;

    use crate::routing::events::pcr_history;

    let missing =
        || AppError::indistinguishable_not_found("content recovery preparation not found");
    let unavailable = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "native content recovery preparation is unavailable"
        )
    };
    let state = depot.get_typed::<AppState>().expect("state injected");
    let authorization = req
        .param::<String>("authorization_event_id")
        .and_then(|value| arkret_wire::EventId::new(value).ok())
        .ok_or_else(missing)?;
    let session = aa.authenticated_session(state, req).await.map_err(|_| {
        tracing::debug!("Content recovery preparation could not authenticate the session");
        missing()
    })?;
    if session.agent_session().is_some() {
        let input = crate::routing::events::own_agent_operation(
            state,
            &session,
            arkret_wire::ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
        )
        .await
        .map_err(|_| {
            tracing::debug!(
                "Content recovery preparation could not bind the current Agent endpoint"
            );
            missing()
        })?;
        return match state
            .security_transactions()
            .agent_content_recovery_preparation(&input, &authorization)
            .await
            .map_err(|_| unavailable())?
        {
            HumanPcrHistoryRead::Ready { value, guard } => guarded_json_ok(value, Some(guard)),
            _ => Err(missing()),
        };
    }
    let mut reader = pcr_history::standard_reader(state, &session)
        .await
        .map_err(|_| missing())?;
    let mut result = state
        .security_transactions()
        .human_content_recovery_preparation(&reader, &authorization)
        .await
        .map_err(|_| unavailable())?;
    if matches!(result, HumanPcrHistoryRead::CurrentStatusRequired) {
        pcr_history::resolve_current_status(state, &session, &mut reader)
            .await
            .map_err(|_| unavailable())?;
        result = state
            .security_transactions()
            .human_content_recovery_preparation(&reader, &authorization)
            .await
            .map_err(|_| unavailable())?;
    }
    match result {
        HumanPcrHistoryRead::Ready { value, guard } => guarded_json_ok(value, Some(guard)),
        HumanPcrHistoryRead::CurrentStatusRequired => Err(unavailable()),
        HumanPcrHistoryRead::NotApplicable => Err(missing()),
    }
}

pub(crate) fn peer_router() -> Router {
    Router::new()
        .push(
            Router::with_path("keys/keypackages")
                .push(Router::with_path("claim").post(peer_claim_keypackage)),
        )
        .push(
            Router::with_path("mls/group-state-material/resolve")
                .post(resolve_peer_mls_group_state_material),
        )
        .push(
            Router::with_path("mls/recovery-scopes/reconcile")
                .post(recovery_scope_cleanup::reconcile_peer),
        )
        .push(Router::with_path("keys/keypackage-claims/resolve").post(peer_query_keypackage_claim))
        .push(Router::with_path("mls/claim-finality/resolve").post(peer_claim_finality))
        .push(
            Router::with_path("mls/roster-authority/resolve")
                .post(mls_roster_read::resolve_peer_mls_roster_authority),
        )
        .push(
            Router::with_path("mls/removal-targets/resolve")
                .post(mls_removal_targets_read::resolve_peer_mls_removal_targets),
        )
        .push(Router::with_path("mls/first-leaves/reconcile").post(first_leaf::reconcile_peer))
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(operation_id = "ak.peer.mls.claim_finality.read.resolve", request_body=serde_json::Value, tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn peer_claim_finality(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let peer = crate::routing::events::peer::authenticated_peer_context(state, req, true).await?;
    let request = req
        .parse_json::<arkret_wire::MlsClaimFinalityRequestBody>()
        .await
        .map_err(|_| crate::app_error!(SchemaViolation, "invalid claim finality request"))?;
    let proof = request.claim_attestation;
    let pending = serde_json::json!({"pending":true});
    if proof.validate_shape().is_err() {
        return json_ok(pending);
    }
    if let Some(actor) = proof.actor_id.as_realm_actor_id() {
        let Ok(current) = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &actor.realm_id,
            &peer.source_service_id,
        )
        .await
        else {
            return json_ok(pending);
        };
        if !current.authority.authorizes_issuer_at(
            &proof.issuer_station_id,
            proof.claim_authority_ref.as_ref(),
            proof.claimed_at,
        ) {
            return json_ok(pending);
        }
    } else if proof.issuer_station_id != peer.source_service_id {
        return json_ok(pending);
    }
    let Ok(history) = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &proof.issuer_station_id,
        None,
    )
    .await
    else {
        return json_ok(pending);
    };
    if arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
        &proof,
        &proof.issuer_station_id,
        &history,
    )
    .is_err()
    {
        return json_ok(pending);
    }
    let key = state.station_signing_key();
    let method = state
        .service_verification_method("station-signing")
        .map_err(|e| AppError::internal(e.to_string()))?;
    let outcome = state
        .mls_admission()
        .claim_finality(&proof, &state.service_core_id(), &method, &move |bytes| {
            key.sign(bytes).to_bytes()
        })
        .await
        .map_err(|e| AppError::internal(e.to_string()))?;
    json_ok(serde_json::to_value(outcome).map_err(|e| AppError::internal(e.to_string()))?)
}

pub(crate) fn mls_group_state_material_not_found() -> AppError {
    AppError::not_found("MLS group-state material not found")
}

pub(crate) fn mls_group_state_material_revision_unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "authorized MLS group-state material is unavailable at the requested cut",
    )
    .with_rejection_code(arkret_wire::ReasonCode::REVISION_UNAVAILABLE)
}

fn mls_binding_mismatch(member_read: bool) -> AppError {
    if member_read {
        mls_group_state_material_revision_unavailable()
    } else {
        crate::app_error!(
            FailedPrecondition,
            "MLS material differs from the accepted public binding"
        )
        .with_rejection_code(arkret_wire::ReasonCode::STATE_MISMATCH)
    }
}

/// A member's Account Station checks the exact authenticated Actor and the current
/// and target membership cut before asking governance for the public bytes.
/// Governance independently repeats that check for the signed peer request.
#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.mls.group_state_material.read.resolve",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.mls.group_state_material.read.resolve.v1")
)]
async fn resolve_self_mls_group_state_material(
    aa: AuthArgs,
    body: JsonBody<
        arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
    >,
    depot: &mut Depot,
    req: &mut Request,
) -> GuardedJsonResult<
    arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = body.into_inner();
    request
        .validate()
        .map_err(|error| mls_group_state_material_schema_violation(error.to_string()))?;
    let guard = if let Ok(device) = depot.get_typed::<
        crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    >() {
        if device.operation != arkret_wire::ServiceOperationId::SelfMlsGroupStateMaterialReadResolveV1
            || request.caller_actor_id != device.authority.actor_id.clone()
            || device.authority.governance_service_id != state.service_core_id()
            || request.effective_scope != device.metadata.effective_scope
        {
            return Err(mls_group_state_material_not_found());
        }
        Some(crate::routing::identity::applet_managed_device::content_delivery_guard_for_input(
            state,
            device,
            coland_storage::AccountContentDeliveryInput {
                realms:request.effective_scope.realm_id().cloned().into_iter().collect(),
                mls_group_material_reads: vec![request.clone()],
                ..Default::default()
            },
        ).await?)
    } else {
        let session = aa.authenticated_session(state, req).await?;
        let caller = crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
        if request.caller_actor_id != caller || caller.as_account_id().map(|account| &account.station_id) != Some(&state.service_core_id()) {
            return Err(mls_group_state_material_not_found());
        }
        None
    };
    guarded_json_ok(
        read_member_group_state_material(state, &request).await?,
        guard,
    )
}

pub(crate) async fn read_member_group_state_material(
    state: &AppState,
    request: &arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
) -> Result<
    arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
    AppError,
> {
    use coland_storage::MlsMemberGroupStateMaterialRead as Read;
    let peer_request = request.as_peer_request();
    let commits = state.authority_commits();
    let mut local_read = commits
        .mls_member_group_state_material_read(&peer_request, &state.service_core_id(), None)
        .await;
    let needs_cut = match &local_read {
        Ok(Read::RevisionUnavailable) => true,
        Err(error) => matches!(
            error.conflict_code(),
            Some(
                coland_storage::ConflictCode::TemporarilyUnavailable
                    | coland_storage::ConflictCode::RevisionUnavailable
            )
        ),
        _ => false,
    };
    // Receiving an MLS Commit can invalidate the previously verified replica
    // authorization cut. Reuse the hosted-reader baseline recovery, then
    // independently repeat the native member/material gate. A held Commit
    // alone never permits delivery and no missing/foreign target is refreshed.
    if needs_cut
        && let Some(account) = request.caller_actor_id.as_account_id()
        && account.station_id == state.service_core_id()
        && let Ok(stream) = arkret_wire::StreamRef::from_scope(&request.effective_scope, None)
        && let Ok(Some(held)) = commits.held_stream_head_commit(&stream).await
        && let Ok(Some(authority)) = commits
            .current_authority(
                request
                    .effective_scope
                    .require_realm_id()
                    .map_err(|_| mls_group_state_material_not_found())?,
            )
            .await
        && authority.service_id != state.service_core_id()
        && crate::state::recover_member_read_cut(state, &held, account)
            .await
            .is_ok()
    {
        local_read = commits
            .mls_member_group_state_material_read(&peer_request, &state.service_core_id(), None)
            .await;
    }
    let local_read = local_read.map_err(|error| {
        if matches!(
            error.conflict_code(),
            Some(
                coland_storage::ConflictCode::TemporarilyUnavailable
                    | coland_storage::ConflictCode::RevisionUnavailable
            )
        ) {
            mls_group_state_material_revision_unavailable()
        } else {
            AppError::internal(format!("member MLS material authorization: {error}"))
        }
    })?;
    let published = match local_read {
        Read::NotFound => return Err(mls_group_state_material_not_found()),
        Read::RevisionUnavailable => return Err(mls_group_state_material_revision_unavailable()),
        Read::Authorized { group_state_event } => group_state_event,
    };
    if state
        .authority_commits()
        .sidecar_private_realm_id(&request.effective_scope)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        let event = published.ok_or_else(mls_group_state_material_revision_unavailable)?;
        return serve_group_state_material(state, &peer_request, &event.event).await;
    }
    let request_realm_id = request
        .effective_scope
        .require_realm_id()
        .map_err(|_| mls_group_state_material_not_found())?
        .clone();
    let authority = state
        .authority_commits()
        .current_authority(&request_realm_id)
        .await
        .map_err(|error| AppError::internal(format!("MLS material authority lookup: {error}")))?
        .ok_or_else(mls_group_state_material_not_found)?;
    if authority.service_id == state.service_core_id() {
        let event = published.ok_or_else(mls_group_state_material_revision_unavailable)?;
        return serve_group_state_material(state, &peer_request, &event.event).await;
    }

    crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &request_realm_id,
        &authority.service_id,
    )
    .await
    .map_err(|_| mls_group_state_material_revision_unavailable())?;

    // The Account Station never exposes a peer credential to the device. The
    // signed request carries the same exact caller and target selectors that
    // the governance Station will recheck at its own durable cut.
    read_peer_group_state_material(state, &authority.service_id, &peer_request).await
}

pub(crate) async fn read_peer_group_state_material(
    state: &AppState,
    governor: &arkret_wire::DidCoreId,
    peer_request: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
) -> Result<
    arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
    AppError,
> {
    let body = arkret_canonical::canonical_json_bytes(peer_request)
        .map_err(|error| AppError::internal(format!("MLS material peer body: {error}")))?;
    let max_bytes =
        arkret_models_kernel::mls_group_state_material::MLS_GROUP_STATE_MATERIAL_MAX_RESPONSE_BYTES
            as usize
            * 2;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        governor.as_str(),
        arkret_wire::PATH_PEER_MLS_GROUP_STATE_MATERIAL,
        &body,
        max_bytes,
    )
    .await
    .map_err(|error| AppError::internal(format!("MLS material peer read: {error}")))?;
    match response.status {
        404 => return Err(mls_group_state_material_not_found()),
        409 | 503 => return Err(mls_group_state_material_revision_unavailable()),
        200 => {}
        _ => return Err(mls_group_state_material_revision_unavailable()),
    }
    let outcome: arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody =
        serde_json::from_slice(&response.body)
            .map_err(|_| mls_group_state_material_revision_unavailable())?;
    outcome
        .validate_for_request(peer_request)
        .map_err(|_| mls_group_state_material_revision_unavailable())?;
    Ok(outcome)
}

// The body is parsed by hand after the peer trust check, so the extractor does
// not document it; the registry declares this POST with a request schema, so
// the generated document must still publish it.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(
    operation_id = "ak.peer.mls.group_state_material.read.resolve",
    request_body = arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
    tags("governance")
))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.peer.mls.group_state_material.read.resolve.v1")
)]
async fn resolve_peer_mls_group_state_material(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody> {
    use arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody;

    let state = depot.get_typed::<AppState>().expect("state injected");
    super::events::peer::validate_peer_request(state, req, true).await?;
    let source_id = super::events::peer::source_id_from_request(req)?;
    let request = req
        .parse_json::<MlsGroupStateMaterialRequestBody>()
        .await
        .map_err(|error| mls_group_state_material_schema_violation(error.to_string()))?;
    request
        .validate()
        .map_err(|error| mls_group_state_material_schema_violation(error.to_string()))?;

    // federation.md §4.1.1: public state is served only to a peer whose
    // replication right on the Realm stream covers its Commit at this
    // governing cut, the rule a peer stream scan applies.
    let source = arkret_wire::DidCoreId::new(source_id.clone())
        .map_err(|_| mls_group_state_material_not_found())?;
    let event = if let Some(caller) = &request.caller_actor_id {
        use coland_storage::MlsMemberGroupStateMaterialRead as Read;

        if crate::routing::actor_delivery_station(state, caller).await? != source {
            return Err(mls_group_state_material_not_found());
        }
        match state
            .authority_commits()
            .mls_member_group_state_material_read(&request, &state.service_core_id(), Some(&source))
            .await
            .map_err(|error| {
                AppError::internal(format!("peer member MLS material read: {error}"))
            })? {
            Read::NotFound => return Err(mls_group_state_material_not_found()),
            Read::RevisionUnavailable => {
                return Err(mls_group_state_material_revision_unavailable());
            }
            Read::Authorized {
                group_state_event: Some(published),
            } => published.event,
            Read::Authorized {
                group_state_event: None,
            } => {
                return Err(mls_group_state_material_revision_unavailable());
            }
        }
    } else {
        state
            .authority_commits()
            .committed_event_for_peer(
                &request.group_state_event_id,
                &source,
                &state.service_core_id(),
            )
            .await
            .map_err(|error| AppError::internal(format!("peer MLS public-state read: {error}")))?
            .ok_or_else(mls_group_state_material_not_found)?
            .event
    };
    json_ok(serve_group_state_material(state, &request, &event).await?)
}

/// The accepted group-state selector and public bytes are checked identically
/// for the original peer replication read and the member-authorized path.
pub(crate) async fn serve_group_state_material(
    state: &AppState,
    request: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody,
    event: &arkret_wire::Event,
) -> Result<
    arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
    AppError,
> {
    use arkret_models_kernel::mls_group_state_material::{
        MLS_GROUP_STATE_MATERIAL_MAX_RESPONSE_BYTES, MlsGroupStateMaterialResponseBody,
    };
    let unavailable_material = || {
        if request.caller_actor_id.is_some() {
            mls_group_state_material_revision_unavailable()
        } else {
            mls_group_state_material_not_found()
        }
    };
    if event.event_id != request.group_state_event_id || event.scope_ref != request.effective_scope
    {
        return Err(mls_group_state_material_not_found());
    }
    let binding_mismatch = || mls_binding_mismatch(request.caller_actor_id.is_some());
    let value = serde_json::to_value(&event.payload).map_err(|_| binding_mismatch())?;
    let (binding, info_ref, tree_ref) = match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(value).map_err(|_| binding_mismatch())?;
            payload.validate().map_err(|_| binding_mismatch())?;
            (
                payload.governance_binding,
                payload.group_info_ref,
                payload.ratchet_tree_ref,
            )
        }
        arkret_wire::EventKind::MlsCommit => {
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(value).map_err(|_| binding_mismatch())?;
            payload.validate().map_err(|_| binding_mismatch())?;
            (
                payload.governance_binding().clone(),
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Err(binding_mismatch()),
    };
    let group_id = request
        .effective_scope
        .canonical_mls_group_id()
        .map_err(|_| binding_mismatch())?;
    if binding.effective_scope() != &request.effective_scope
        || binding.mls_group_id().ok().as_ref() != Some(&group_id)
        || binding.next_epoch() != request.epoch
        || info_ref != request.group_info_ref
        || tree_ref != request.ratchet_tree_ref
    {
        return Err(binding_mismatch());
    }

    let limit = request
        .max_response_bytes
        .unwrap_or(MLS_GROUP_STATE_MATERIAL_MAX_RESPONSE_BYTES) as usize;
    let group_info_bytes = load_mls_public_blob(state, request.group_info_ref.as_str(), limit)
        .await
        .map_err(|_| unavailable_material())?;
    let ratchet_tree_bytes = load_mls_public_blob(
        state,
        request.ratchet_tree_ref.as_str(),
        limit - group_info_bytes.len(),
    )
    .await
    .map_err(|_| unavailable_material())?;
    let outcome = MlsGroupStateMaterialResponseBody {
        effective_scope: request.effective_scope.clone(),
        epoch: request.epoch,
        group_state_event_id: request.group_state_event_id.clone(),
        group_info_ref: request.group_info_ref.clone(),
        group_info_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(&group_info_bytes),
        )
        .map_err(|error| AppError::internal(error.to_string()))?,
        ratchet_tree_ref: request.ratchet_tree_ref.clone(),
        ratchet_tree_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(&ratchet_tree_bytes),
        )
        .map_err(|error| AppError::internal(error.to_string()))?,
    };
    // Selector echo, raw-byte content addresses and the response bound are
    // checked by the same validator the consumer runs; the RFC 9420 check then
    // proves GroupInfo and the ratchet tree describe the requested group at
    // the exact accepted epoch. Stored material failing either is not served.
    let validated = outcome
        .validate_for_request(request)
        .map_err(|_| binding_mismatch())?;
    let tracker = arkret_mls::MlsPublicGroupTracker::from_accepted_external(
        &validated.group_info_bytes,
        &validated.ratchet_tree_bytes,
        group_id.as_str(),
        request.epoch,
    )
    .map_err(|_| binding_mismatch())?;
    tracker
        .verify_publication(&validated.group_info_bytes, &validated.ratchet_tree_bytes)
        .map_err(|_| binding_mismatch())?;
    Ok(outcome)
}

fn mls_group_state_material_schema_violation(message: impl Into<String>) -> AppError {
    super::events::peer::schema_violation(format!(
        "invalid MLS group-state material request: {}",
        message.into()
    ))
}

/// Read one public MLS blob (`group_info_ref` / `ratchet_tree_ref`) under a hard
/// byte bound, refusing redacted rows and any object whose delivered length
/// disagrees with the durable `size_bytes` the caller budgeted against.
///
/// The bound is checked twice on purpose: once against the declared size before
/// the object store is touched, so an oversized blob never streams, and once
/// against the delivered bytes, so a store that returns more than it declared
/// cannot slip past the budget the caller already spent.
pub(crate) async fn load_mls_public_blob(
    state: &AppState,
    blob_ref: &str,
    limit: usize,
) -> Result<Vec<u8>, AppError> {
    let blob = state
        .deliveries()
        .blob(blob_ref)
        .await
        .map_err(|error| AppError::internal(format!("MLS blob metadata lookup: {error}")))?
        .filter(|blob| !blob.redacted && blob.size_bytes >= 0)
        .ok_or_else(|| AppError::not_found("MLS group-state material not found"))?;
    let declared_size = usize::try_from(blob.size_bytes)
        .map_err(|_| AppError::not_found("MLS group-state material not found"))?;
    if declared_size > limit {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "MLS group-state material exceeds requested bound",
        ));
    }
    let bytes = match state
        .deliveries()
        .accepted_mls_public_bytes(blob_ref)
        .await
        .map_err(|error| AppError::internal(format!("MLS publication lookup: {error}")))?
    {
        Some(bytes) => bytes,
        None => state
            .deliveries()
            .read_object_bounded(&blob.storage_key, declared_size)
            .await
            .map_err(|_| AppError::not_found("MLS group-state material not found"))?,
    };
    if bytes.len() != declared_size || bytes.len() > limit {
        return Err(AppError::not_found("MLS group-state material not found"));
    }
    Ok(bytes)
}

// ── publish ───────────────────────────────────────────────────────────

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.keypackages.command.upload",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.keypackages.command.upload.v1"))]
async fn upload_keypackage(
    aa: AuthArgs,
    body: JsonBody<KeyPackagesUploadRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<KeyPackagesUploadResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    let verified = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    let mls_keypackage_upload::UploadAuthority {
        owner_actor_id,
        device_id,
        trust_binding,
        publish_trust_anchor,
        native,
    } = mls_keypackage_upload::resolve(state, &aa, req, &body, verified).await?;
    let actor_id = match body.actor_id.as_realm_actor_id() {
        Some(bot) => bot.bot_id.to_string(),
        None => body.actor_id.require_signing_principal_id()?.to_string(),
    };
    let endpoint_device_id = device_id.as_deref();
    let mut records = Vec::with_capacity(body.keypackages.len());
    let mut references = std::collections::BTreeSet::new();
    // Validate the entire signed batch before either durable or in-memory writes.
    for entry in &body.keypackages {
        let keypackage_id = entry.keypackage_id.clone();
        let keypackage_ref = entry.keypackage_ref.clone();
        let key_package_bytes =
            decode_key_package(entry.keypackage.as_str()).map_err(AppError::param_invalid)?;
        let keypackage_digest = arkret_canonical::sha256_digest(&key_package_bytes);
        if keypackage_id.is_empty()
            || keypackage_ref != keypackage_digest
            || !references.insert(keypackage_ref.clone())
        {
            return Err(AppError::param_invalid(
                "invalid or duplicate KeyPackage reference",
            ));
        }
        validate_keypackage_ciphersuite(entry, &key_package_bytes)
            .map_err(AppError::param_invalid)?;
        let capabilities =
            validate_capabilities(&entry.capabilities).map_err(AppError::param_invalid)?;
        arkret_mls::validate_keypackage_capability_binding(&key_package_bytes, &capabilities)
            .map_err(|_| {
                AppError::param_invalid("keypackage_capabilities_signed_binding_invalid")
            })?;
        if let Some(authorize_event_id) = trust_binding
            .as_ref()
            .and_then(|binding| binding.agent_key_authorize_event_id.as_deref())
            && let Err(reason) = validate_agent_keypackage_leaf(
                state,
                body.actor_id.require_signing_principal_id()?,
                authorize_event_id,
                &key_package_bytes,
            )
            .await
        {
            return Err(AppError::param_invalid(reason));
        }
        if let Some((guard, _)) = &native {
            if let Err(reason) = validate_actor_keypackage_leaf(
                &body.actor_id,
                &guard.authority.public_key,
                &key_package_bytes,
            ) {
                return Err(AppError::param_invalid(reason));
            }
        } else if let Some(endpoint_device_id) = endpoint_device_id
            && let Err(reason) = validate_device_keypackage_leaf(
                state,
                body.actor_id.require_signing_principal_id()?,
                endpoint_device_id,
                &key_package_bytes,
            )
            .await
        {
            return Err(AppError::param_invalid(reason));
        }
        let created_at = entry.created_at.as_second();
        let expires_at = entry.expires_at.as_second();
        let last_resort = entry.last_resort.unwrap_or(false);
        if last_resort
            && (state.config().sovereign_enclave_enabled || !state.config().mls_last_resort_enabled)
        {
            return Err(AppError::schema_violation(
                "last-resort KeyPackages are disabled",
            ));
        }
        arkret_mls::validate_keypackage_reuse(&key_package_bytes, last_resort, None)
            .map_err(|e| AppError::schema_violation(e.to_string()))?;

        // KeyPackage upload is a local HTTP/storage workflow, not an accepted
        // Event. Keep its reducer input typed instead of manufacturing a
        // `ProjectedEventOperation` with a synthetic Event identity.
        let trust_anchor = publish_trust_anchor.clone();
        let projection = coland_domain::reducer::mls::MlsKeyPackagePublishProjection {
            keypackage_id: keypackage_id.clone(),
            keypackage_ref: keypackage_ref.clone(),
            keypackage_digest,
            owner_actor_id: owner_actor_id.clone(),
            effective_scope: native
                .as_ref()
                .map(|(guard, _)| guard.effective_scope.clone()),
            actor_id: actor_id.clone(),
            device_id: device_id.clone(),
            lifetime: coland_domain::reducer::KeyPackageLifetimeProjection {
                not_before: created_at,
                not_after: expires_at,
            },
            key_package_bytes,
            capabilities,
            last_resort,
            trust_anchor,
            created_at,
        };
        let record =
            match coland_services::projection::ProjectionService::prepare_mls_keypackage_publish(
                &projection,
            ) {
                Ok(record) => record,
                Err(reason) => {
                    return Err(AppError::param_invalid(reason));
                }
            };
        records.push(record);
    }

    let stored = state
        .mls_key_packages()
        .store_key_package_batch(
            &records,
            native.as_ref().map(|(guard, expires)| (guard, *expires)),
            &body,
        )
        .await
        .map_err(mls_keypackage_upload::service_error)?;
    let keypackage_refs = records
        .iter()
        .map(|record| record.keypackage_ref.clone())
        .collect();
    let accepted_count = records.len() as u32;
    state.projections().retain_mls_key_package_batch(stored);
    json_ok(KeyPackagesUploadResponseBody {
        accepted_count,
        keypackage_refs,
    })
}

// ── claim ─────────────────────────────────────────────────────────────

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.keys.keypackages.command.claim",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.keys.keypackages.command.claim.v1"))]
async fn peer_claim_keypackage(
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let Json(outcome) = peer_claim_keypackage_inner(depot, req).await?;
    guard_native_claim_command_outcome(depot, req, outcome).await
}

async fn guard_native_claim_command_outcome(
    depot: &mut Depot,
    req: &mut Request,
    outcome: PeerKeyPackagesClaimQueryResponseBody,
) -> coland_http::result::GuardedJsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let command = req
        .parse_json::<KeyPackagesClaimRequestBody>()
        .await
        .map_err(|_| peer_claim_failed())?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let guard = if let Some(claim) = &outcome.claim_outcome {
        mls_keypackage_native::delivery_guard(
            state,
            arkret_wire::ServiceOperationId::PeerKeysKeypackagesCommandClaimV1,
            claim,
            None,
            mls_keypackage_native::peer_deadline(req)?,
            Some(&command),
            Vec::new(),
        )
        .await?
    } else {
        None
    };
    coland_http::result::guarded_json_ok(outcome, guard)
}

async fn peer_claim_keypackage_inner(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    peer_claim_keypackage_with_room(depot, req, None).await
}

pub(crate) async fn mimi_claim_keypackage(
    depot: &mut Depot,
    req: &mut Request,
    room: &arkret_wire::MimiRoomUri,
) -> coland_http::result::GuardedJsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let Json(outcome) = peer_claim_keypackage_with_room(depot, req, Some(room)).await?;
    guard_native_claim_command_outcome(depot, req, outcome).await
}

async fn peer_claim_keypackage_with_room(
    depot: &mut Depot,
    req: &mut Request,
    mimi_room: Option<&arkret_wire::MimiRoomUri>,
) -> JsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let (body, authorization) =
        verify_peer_claim_source_attestation(state, req, mimi_room.is_some()).await?;
    if mimi_room.is_some()
        && (body.last_resort_allowed == Some(true)
            || !body
                .required_capabilities
                .iter()
                .any(|value| value.as_str() == "mimi.content.v1"))
    {
        return Err(peer_claim_failed());
    }
    let digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&body)
            .map_err(|error| AppError::internal(error.to_string()))?,
    )
    .map_err(|error| AppError::internal(error.to_string()))?;
    let source_id = body.service_binding.source_id.to_string();
    let query = PeerKeyPackagesClaimQueryRequestBody {
        claim_request_token: body.claim_request_token.clone(),
        request_digest: digest,
    };
    // Source/transport and canonical bytes are authenticated above. Existing
    // ledger identity is resolved before the original execution window.
    if state
        .mls_key_packages()
        .peer_claim(&source_id, body.claim_request_token.as_str())
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .is_some_and(|row| {
            row.state != "pending" || row.request_digest != query.request_digest.as_str()
        })
    {
        return query_claim_ledger(state, query, source_id).await;
    }
    let execution =
        claim_keypackage_at_destination_with_room(state, &body, authorization, None, mimi_room)
            .await;
    match execution {
        Ok(_) => query_claim_ledger(state, query, source_id).await,
        Err(error) => {
            if state
                .mls_key_packages()
                .peer_claim(&source_id, body.claim_request_token.as_str())
                .await
                .map_err(|failure| AppError::internal(failure.to_string()))?
                .is_some()
            {
                query_claim_ledger(state, query, source_id).await
            } else {
                Err(error)
            }
        }
    }
}

async fn claim_keypackage_at_destination(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    authorization: VerifiedClaimAuthorization,
    native_requester: Option<&(coland_storage::AppletManagedDeviceScopeGuard, Timestamp)>,
) -> JsonResult<KeyPackagesClaimResponseBody> {
    claim_keypackage_at_destination_with_room(state, body, authorization, native_requester, None)
        .await
}

async fn claim_keypackage_at_destination_with_room(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    authorization: VerifiedClaimAuthorization,
    native_requester: Option<&(coland_storage::AppletManagedDeviceScopeGuard, Timestamp)>,
    mimi_room: Option<&arkret_wire::MimiRoomUri>,
) -> JsonResult<KeyPackagesClaimResponseBody> {
    let ordinary_realm = match &body.intended_scope {
        arkret_wire::ScopeRef::Realm { realm_id } => Some(realm_id),
        _ => None,
    };
    let target_principal_id = body
        .unsigned_request()
        .target_principal_id()
        .map(|id| id.to_string())
        .or_else(|| {
            body.target_actor_id
                .as_ref()?
                .as_realm_actor_id()
                .map(|bot| bot.bot_id.to_string())
        })
        .ok_or_else(|| peer_claim_schema_violation("claim target identity is incomplete"))?;
    let requester_id = body
        .unsigned_request()
        .requester_principal_id(&body.requester_authorization)
        .map(|id| id.to_string())
        .or_else(|| {
            body.requester_actor_id
                .as_ref()?
                .as_realm_actor_id()
                .map(|bot| bot.bot_id.to_string())
        })
        .ok_or_else(|| peer_claim_schema_violation("claim requester identity is incomplete"))?;
    let body_value = serde_json::to_value(body)
        .map_err(|error| AppError::internal(format!("KeyPackage claim serialize: {error}")))?;
    let source_id = body.service_binding.source_id.as_str().to_owned();
    let claim_request_token = body.claim_request_token.as_str();
    let request_digest = arkret_canonical::canonical_sha256(&body_value)
        .map_err(|error| AppError::internal(format!("peer claim digest: {error}")))?;
    authorization.validate_request(&request_digest)?;
    revoke_expired_peer_claims(state).await?;
    if let Some(existing) = state
        .mls_key_packages()
        .peer_claim(&source_id, claim_request_token)
        .await
        .map_err(|error| AppError::internal(format!("peer claim ledger lookup: {error}")))?
    {
        if existing.state != "pending" || existing.request_digest != request_digest {
            return replay_peer_claim(existing, &request_digest);
        }
        if existing
            .claim_expires_at_unix_ms
            .is_some_and(|end| now().as_millisecond() >= end)
        {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
    }
    validate_peer_claim_window_shape(body)?;
    if body.service_binding.source_id == state.service_core_id() {
        validate_peer_claim_time_window(body)?;
    }
    match state
        .mls_key_packages()
        .record_peer_claim_attempt(body)
        .await
        .map_err(|error| AppError::internal(format!("peer claim attempt budget: {error}")))?
    {
        coland_storage::PeerKeyPackageClaimRateDecision::Allowed => {}
        coland_storage::PeerKeyPackageClaimRateDecision::DuplicateConflict => {
            return Err(peer_claim_duplicate_conflict());
        }
        coland_storage::PeerKeyPackageClaimRateDecision::Unavailable => {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
        coland_storage::PeerKeyPackageClaimRateDecision::RateLimited => {
            tracing::warn!(outward_bucket = "claim_failed", "KeyPackage claim rejected");
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
    }

    let native_targets = mls_keypackage_native::targets(state, body).await?;
    let mut awaiting_winning_join_grant = false;
    let mut awaiting_leaf_history = false;
    let post_join = if body.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
        && body.leaf_allocation.is_none()
        && body.target_account_id.is_some()
        && let Some(join) = &body.target_membership_commit_id
    {
        let winning_grant = state
            .mls_admission()
            .join_grant(join)
            .await
            .map_err(|_| peer_claim_failed())?;
        let candidate_grant = match winning_grant {
            Some(grant) => Some(grant),
            None => {
                if let (Some(realm), Some(target_account), [target_device]) = (
                    ordinary_realm,
                    body.target_account_id.as_ref(),
                    body.target_device_ids.as_slice(),
                ) {
                    let submitted = state
                        .mls_admission()
                        .pending_submitted_join_grant(realm, target_account, target_device, join)
                        .await
                        .map_err(|_| peer_claim_failed())?;
                    if submitted.is_some() {
                        awaiting_winning_join_grant = true;
                    }
                    submitted
                } else {
                    None
                }
            }
        };
        if let Some(grant) = candidate_grant {
            if !native_targets.is_empty()
                || grant.effective_scope != body.intended_scope
                || body.target_device_ids.len() != 1
                || body.last_resort_allowed == Some(true)
                || grant.target.actor_id.as_account_id() != body.target_account_id.as_ref()
                || !matches!(&grant.target.endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str() == body.target_device_ids[0].as_str())
                || grant.validate_live_at(now()).is_err()
            {
                record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                return Err(peer_claim_failed());
            }
            let mut allocation = match post_join::authorize_allocation(
                state,
                &grant.target,
                grant.issued_at,
                grant.expires_at,
                &grant.signing_bytes().map_err(|_| peer_claim_failed())?,
                &grant.signature,
            )
            .await
            {
                Ok(allocation) => allocation,
                Err(_) => {
                    record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                    return Err(peer_claim_failed());
                }
            };
            allocation.grant = Some(grant);
            Some(allocation)
        } else {
            None
        }
    } else if let Some(grant) = &body.leaf_allocation {
        if !native_targets.is_empty()
            || grant.effective_scope != body.intended_scope
            || body.target_membership_commit_id.as_ref() != Some(&grant.target_membership_commit_id)
            || body.target_device_ids.len() != 1
            || body.last_resort_allowed == Some(true)
            || grant.target.actor_id.as_account_id() != body.target_account_id.as_ref()
            || !matches!(&grant.target.endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str() == body.target_device_ids[0].as_str())
            || !grant.is_live_at(now())
        {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
        let Some(signature) = grant.signature.as_ref() else {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        };
        let mut allocation = match post_join::authorize_allocation(
            state,
            &grant.target,
            grant.issued_at,
            grant.expires_at,
            &grant.signing_bytes().map_err(|_| peer_claim_failed())?,
            signature,
        )
        .await
        {
            Ok(allocation) => allocation,
            Err(_) => {
                record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                return Err(peer_claim_failed());
            }
        };
        match mls_roster_read::leaf_creation_history(state, grant).await {
            Ok(history) => allocation.leaf_history = history,
            Err(error) => {
                tracing::debug!(reason=%error.message,"leaf allocation history not yet verified");
                awaiting_leaf_history = true;
            }
        }
        Some(allocation)
    } else {
        None
    };
    let allocation_deadline = post_join
        .as_ref()
        .and_then(|a| a.grant.as_ref())
        .map_or(body.expires_at, |g| body.expires_at.min(g.expires_at));
    let allocation_deadline = body
        .leaf_allocation
        .as_ref()
        .map_or(allocation_deadline, |grant| {
            allocation_deadline.min(grant.expires_at)
        });
    let now_unix_ms = now().as_millisecond();
    let now_secs = now_unix_ms.div_euclid(1000);
    if allocation_deadline.as_millisecond() <= now_unix_ms {
        record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
        return Err(peer_claim_failed());
    }
    let store_pending_reservation = || async {
        let pending = PeerKeyPackageClaimLedgerRecord {
            source_id: source_id.clone(),
            claim_request_token: claim_request_token.to_owned(),
            request_digest: request_digest.clone(),
            key_package_use: "none".into(),
            state: "pending".into(),
            outcome: None,
            consume_receipt: None,
            terminal_receipt: None,
            keypackage_id: None,
            claim_expires_at_unix_ms: Some(allocation_deadline.as_millisecond()),
            expires_at: (body.expires_at + jiff::SignedDuration::from_mins(10)).as_second(),
            updated_at: now_secs,
        };
        state
            .mls_key_packages()
            .store_peer_claim_terminal(&pending)
            .await
            .map_err(|error| AppError::internal(format!("peer claim reservation: {error}")))
    };

    let required_capabilities = body
        .required_capabilities
        .iter()
        .map(|value| value.as_str().to_owned())
        .collect::<Vec<_>>();
    let required_capabilities = required_capability_set(&required_capabilities)?;
    let target_device_ids = body
        .target_device_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    let target_principal_id = target_principal_id.as_str();
    let target_keypackage_ref = body
        .target_keypackage_ref
        .as_ref()
        .map(|reference| reference.as_str());
    let trust_selector = if !native_targets.is_empty() {
        KeyPackageTrustSelector::PerDevice(
            native_targets
                .iter()
                .map(|(device, guard)| {
                    (
                        device.clone(),
                        KeyPackageTrustBinding::device_authorize(
                            guard.authority.authorization_ref.event_id.to_string(),
                        ),
                    )
                })
                .collect(),
        )
    } else {
        match current_keypackage_claim_trust_selector(
            state,
            &arkret_wire::DidCoreId::new(target_principal_id.to_owned())
                .map_err(|_| peer_claim_schema_violation("claim target identity is invalid"))?,
            &target_device_ids,
            Some(body),
        )
        .await
        {
            Ok(selector) => selector,
            // A busy authority cut is not a terminal policy decision. Retain
            // the exact token and digest, with no allocation or target detail.
            Err(error) if error.code == arkret_wire::ErrorCode::TemporarilyUnavailable => {
                store_pending_reservation().await?;
                return Err(claim_pending());
            }
            Err(_) => {
                record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                return Err(peer_claim_failed());
            }
        }
    };
    let candidate_ids = {
        let keypackages = state
            .mls_key_packages()
            .peer_claim_candidates(body)
            .await
            .map_err(|error| AppError::internal(format!("peer claim candidates: {error}")))?;
        let mut candidates = keypackages
            .iter()
            .filter_map(|keypackage| {
                if ordinary_keypackage_is_available(keypackage)
                    || (post_join.as_ref().is_some_and(|a| a.grant.is_some())
                        && !keypackage.last_resort
                        && keypackage.consumed_at.is_none()
                        && keypackage.claimed_by_mls_group_id.as_deref()
                            == Some(body.mls_group_id.as_str()))
                {
                    Some((0_u8, keypackage))
                } else if body.last_resort_allowed == Some(true)
                    && ordinary_realm
                        .is_some_and(|r| last_resort_matches_realm(keypackage, r.as_str()))
                {
                    Some((1_u8, keypackage))
                } else {
                    None
                }
            })
            .filter(|(_, keypackage)| {
                target_keypackage_ref.is_none_or(|expected| keypackage.keypackage_ref == expected)
            })
            .filter(|(_, keypackage)| {
                keypackage.effective_scope.as_ref().is_none_or(|scope| {
                    scope
                        .canonical_mls_group_id()
                        .is_ok_and(|group| group == body.mls_group_id)
                })
            })
            .filter(|(_, keypackage)| {
                keypackage.lifetime_not_after.saturating_mul(1000)
                    >= allocation_deadline.as_millisecond()
            })
            .filter(|(_, keypackage)| {
                keypackage_matches_claim(
                    keypackage,
                    target_principal_id,
                    &target_device_ids,
                    &trust_selector,
                    now_secs,
                    &required_capabilities,
                )
            })
            .map(|(priority, keypackage)| {
                (
                    priority,
                    keypackage.created_at,
                    keypackage.id.clone(),
                    trust_binding_from_keypackage(keypackage),
                )
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            (&left.0, &left.1, &left.2).cmp(&(&right.0, &right.1, &right.2))
        });
        candidates
    };
    tracing::debug!(
        count = candidate_ids.len(),
        "eligible KeyPackage candidates"
    );
    if candidate_ids.is_empty() {
        record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
        return Err(peer_claim_failed());
    }
    if let (Some(allocation), Some(realm), Some(target_account), Some(join)) = (
        post_join.as_ref(),
        ordinary_realm,
        body.target_account_id.as_ref(),
        body.target_membership_commit_id.as_ref(),
    ) {
        if ensure_keypackage_owner_account_active(state, target_account)
            .await
            .is_err()
        {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
        let target_actor = arkret_wire::ActorId::account(target_account.clone());
        let rep_state = state
            .mls_admission()
            .ordinary_human_join_replication_state(
                realm,
                &target_actor,
                join,
                &state.service_core_id(),
            )
            .await
            .map_err(|error| {
                AppError::internal(format!("ordinary join replication check: {error}"))
            })?;
        if rep_state
            == coland_storage::OrdinaryHumanJoinReplicationState::CoveredSupersededOrDeparted
        {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
        if awaiting_winning_join_grant {
            if rep_state == coland_storage::OrdinaryHumanJoinReplicationState::AwaitingReplication {
                store_pending_reservation().await?;
                return Err(crate::app_error!(
                    TemporarilyUnavailable,
                    "claim evidence unavailable"
                ));
            }
            // Replication may have installed the winning grant between the
            // initial lookup and the membership read. Never allocate from a
            // submitted grant alone or freeze a failure for that exact winner.
            let Ok(winner) = state.mls_admission().join_grant(join).await else {
                store_pending_reservation().await?;
                return Err(claim_pending());
            };
            if winner.is_none() || winner != allocation.grant {
                record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                return Err(peer_claim_failed());
            }
        }
        if awaiting_leaf_history {
            if rep_state == coland_storage::OrdinaryHumanJoinReplicationState::LocalGovernor {
                record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
                return Err(peer_claim_failed());
            }
            store_pending_reservation().await?;
            return Err(crate::app_error!(
                TemporarilyUnavailable,
                "claim evidence unavailable"
            ));
        }
        let policy_authorized =
            peer_claim_policy_authorized(state, body, &source_id, !native_targets.is_empty())
                .await?;
        if !policy_authorized {
            if rep_state != coland_storage::OrdinaryHumanJoinReplicationState::LocalGovernor {
                store_pending_reservation().await?;
                return Err(crate::app_error!(
                    TemporarilyUnavailable,
                    "claim evidence unavailable"
                ));
            }
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
    } else {
        let policy_authorized =
            peer_claim_policy_authorized(state, body, &source_id, !native_targets.is_empty())
                .await?;
        if !policy_authorized {
            tracing::warn!(
                %source_id,
                requester_id = %requester_id,
                target_principal_id = %target_principal_id,
                policy_authorized,
                "peer KeyPackage claim authorization rejected"
            );
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
    }

    for (priority, _, candidate_id, binding) in candidate_ids {
        let binding = binding.map_err(|_| peer_claim_failed())?;
        let Some(mut predicted) = state
            .mls_key_packages()
            .key_package(&candidate_id)
            .await
            .map_err(|error| AppError::internal(format!("peer claim candidate lookup: {error}")))?
        else {
            continue;
        };
        let native_target = predicted
            .device_id
            .as_ref()
            .and_then(|id| native_targets.get(id));
        if predicted.effective_scope.is_some() != native_target.is_some() {
            continue;
        }
        if native_target.is_none() {
            let Some(account) = predicted.owner_actor_id.as_account_id() else {
                continue;
            };
            if ensure_keypackage_owner_account_active(state, account)
                .await
                .is_err()
            {
                continue;
            }
        }
        if target_keypackage_ref
            .is_some_and(|expected| predicted.keypackage_ref.as_str() != expected)
        {
            continue;
        }
        let is_last_resort = priority == 1;
        if is_last_resort {
            if !state.config().mls_last_resort_enabled || state.config().sovereign_enclave_enabled {
                continue;
            }
            let mut ceiling = None;
            if let Some(account) = predicted.owner_actor_id.as_account_id() {
                let Some(auth) = predicted
                    .device_authorize_event_id
                    .as_ref()
                    .or(predicted.agent_key_authorize_event_id.as_ref())
                else {
                    continue;
                };
                let Ok(auth) = arkret_wire::EventId::new(auth.clone()) else {
                    continue;
                };
                let current = state
                    .endpoint_authority()
                    .endpoint_auth_bundle(account, &auth, arkret_canonical::Timestamp::now())
                    .await
                    .map_err(|_| peer_claim_failed())?;
                if arkret_mls::endpoint_bundle_ref_from_key_package_bytes(
                    &predicted.key_package_bytes,
                )
                .ok()
                .flatten()
                .as_ref()
                    != Some(&current.endpoint_bundle_ref)
                {
                    continue;
                }
                ceiling = current
                    .bundle
                    .capability_certificates
                    .iter()
                    .map(|cert| cert.expires_at)
                    .min();
            }
            if arkret_mls::validate_keypackage_reuse(&predicted.key_package_bytes, true, ceiling)
                .is_err()
            {
                continue;
            }
        }
        if if is_last_resort {
            body.last_resort_allowed != Some(true)
                || ordinary_realm.is_none_or(|r| !last_resort_matches_realm(&predicted, r.as_str()))
        } else {
            !ordinary_keypackage_is_available(&predicted)
                && !(post_join.as_ref().is_some_and(|a| a.grant.is_some())
                    && !predicted.last_resort
                    && predicted.consumed_at.is_none()
                    && predicted.claimed_by_mls_group_id.as_deref()
                        == Some(body.mls_group_id.as_str()))
        } {
            continue;
        }
        if !is_last_resort {
            predicted.claimed_by_mls_group_id = Some(body.mls_group_id.as_str().to_owned());
            predicted.claimed_at = Some(now_secs);
            predicted.claim_expires_at_unix_ms = Some(allocation_deadline.as_millisecond());
            predicted.consumed_at = None;
        }
        let draft = prepare_peer_claim_outcome(
            state,
            body,
            &source_id,
            &request_digest,
            &predicted,
            unix_millis_datetime(now_unix_ms)?,
            allocation_deadline,
        )
        .await?;
        let outcome_value = serde_json::to_value(&draft).map_err(|error| {
            AppError::internal(format!("peer claim outcome serialize: {error}"))
        })?;
        let ledger = PeerKeyPackageClaimLedgerRecord {
            source_id: source_id.clone(),
            claim_request_token: claim_request_token.to_owned(),
            request_digest: request_digest.clone(),
            key_package_use: if is_last_resort {
                "last_resort"
            } else {
                "single_use"
            }
            .to_owned(),
            state: if is_last_resort {
                "last_resort_claimed"
            } else {
                "claimed"
            }
            .to_owned(),
            outcome: Some(outcome_value),
            consume_receipt: None,
            terminal_receipt: None,
            keypackage_id: Some(candidate_id.clone()),
            claim_expires_at_unix_ms: Some(allocation_deadline.as_millisecond()),
            expires_at: (body.expires_at + jiff::SignedDuration::from_mins(10)).as_second(),
            updated_at: now_secs,
        };
        let device_revocation_gate =
            if native_target.is_none() && binding.device_authorize_event_id.is_some() {
                let Some(predicted_device_id) = predicted.device_id.as_deref() else {
                    continue;
                };
                match keypackage_device_revocation_gate(
                    state,
                    &predicted.actor_id,
                    predicted_device_id,
                    binding.device_authorize_event_id.as_deref(),
                )
                .await
                {
                    Ok(selector) => selector,
                    Err(_) => continue,
                }
            } else {
                None
            };
        let attempt_result = state
            .mls_key_packages()
            .claim_peer_key_package(PeerKeyPackageClaimAttempt {
                welcome_queue_capacity: state.config().mls_welcome_queue_capacity,
                admission: Some(&coland_storage::MlsKeyPackageClaimAdmission {
                    post_join: post_join.clone(),
                    sign_claim: {
                        let key = state.station_signing_key();
                        std::sync::Arc::new(move |bytes| key.sign(bytes).to_bytes())
                    },
                    mimi_room_uri: mimi_room.cloned(),
                    request: body.clone(),
                    claim_issuer_resolution: Some(crate::routing::system::service_resolution::current_authenticated_service_resolution(state).await?),
                    requester: native_requester.cloned(),
                }),
                applet_device_scope_guard: native_target,
                keypackage_id: &candidate_id,
                mls_group_id: body.mls_group_id.as_str(),
                device_authorize_event_id: binding.device_authorize_event_id.as_deref(),
                agent_key_authorize_event_id: binding.agent_key_authorize_event_id.as_deref(),
                device_revocation_gate: device_revocation_gate.as_ref(),
                claimed_at_unix_ms: now_unix_ms,
                claim_expires_at_unix_ms: allocation_deadline.as_millisecond(),
                ledger: &ledger,
            })
            .await;
        if post_join.is_some()
            && attempt_result.as_ref().is_err_and(|error| {
                error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable)
            })
        {
            store_pending_reservation().await?;
        }
        if attempt_result.as_ref().is_err_and(|error| {
            error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied)
        }) {
            record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
        }
        match attempt_result.map_err(mls_keypackage_native::claim_error)? {
            PeerKeyPackageClaimAttemptResult::Claimed(claimed, ledger) => {
                debug_assert_eq!(claimed.id, candidate_id);
                state.projections().retain_mls_key_package(*claimed);
                return replay_peer_claim(*ledger, &request_digest);
            }
            PeerKeyPackageClaimAttemptResult::Existing(existing) => {
                return replay_peer_claim(*existing, &request_digest);
            }
            PeerKeyPackageClaimAttemptResult::KeyPackageUnavailable => continue,
        }
    }

    record_peer_claim_failed(state, body, &source_id, &request_digest).await?;
    Err(peer_claim_failed())
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.keys.keypackage_claim.read.resolve",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.keys.keypackage_claim.read.resolve.v1"))]
async fn peer_query_keypackage_claim(
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let Json(outcome) = peer_query_keypackage_claim_inner(depot, req).await?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let guard = if let Some(claim) = &outcome.claim_outcome {
        mls_keypackage_native::delivery_guard(
            state,
            arkret_wire::ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1,
            claim,
            None,
            mls_keypackage_native::peer_deadline(req)?,
            None,
            Vec::new(),
        )
        .await?
    } else {
        None
    };
    coland_http::result::guarded_json_ok(outcome, guard)
}

async fn peer_query_keypackage_claim_inner(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = req
        .parse_json::<PeerKeyPackagesClaimQueryRequestBody>()
        .await
        .map_err(|_| AppError::json_invalid("invalid peer KeyPackage claim query body"))?;
    crate::routing::events::peer::validate_peer_request(state, req, true).await?;
    body.validate_shape()
        .map_err(|error| peer_claim_schema_violation(error.to_string()))?;
    let transport = peer_claim_transport_binding(state, req, false)?;
    let source_id = transport.source_id.as_str().to_owned();
    query_claim_ledger(state, body, source_id).await
}

async fn query_claim_ledger(
    state: &AppState,
    body: PeerKeyPackagesClaimQueryRequestBody,
    source_id: String,
) -> JsonResult<PeerKeyPackagesClaimQueryResponseBody> {
    revoke_expired_peer_claims(state).await?;
    let mut source_id = source_id;
    let mut record = state
        .mls_key_packages()
        .peer_claim(&source_id, body.claim_request_token.as_str())
        .await
        .map_err(|error| AppError::internal(format!("peer claim query ledger: {error}")))?;
    if let Some(original) = state
        .mls_key_packages()
        .peer_claim_original(
            body.claim_request_token.as_str(),
            body.request_digest.as_str(),
        )
        .await
        .map_err(|error| AppError::internal(format!("peer claim query original: {error}")))?
        && let Some(requester) = original
            .requester_actor_id
            .as_ref()
            .and_then(arkret_wire::ActorId::as_realm_actor_id)
    {
        // The retained original supplied the requester identity. Neither the
        // transport caller nor the query may choose a Realm or another source.
        let source = arkret_wire::DidCoreId::new(source_id.clone())
            .map_err(|error| AppError::internal(error.to_string()))?;
        let located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &requester.realm_id,
            &source,
        )
        .await?;
        let authority = &located.authority;
        let original_source = &original.service_binding.source_id;
        let PeerKeyPackageRequesterAuthorization::RealmDevice { signed_at, .. } =
            &original.requester_authorization
        else {
            return Err(peer_claim_failed());
        };
        if requester.realm_id
            != *original
                .intended_scope
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            || !authority.authorizes_issuer_at(original_source, None, *signed_at)
        {
            return Err(peer_claim_failed());
        }
        source_id = original_source.to_string();
        record = state
            .mls_key_packages()
            .peer_claim(&source_id, body.claim_request_token.as_str())
            .await
            .map_err(|error| AppError::internal(format!("peer claim recovered ledger: {error}")))?;
    }
    let Some(mut record) = record else {
        return json_ok(PeerKeyPackagesClaimQueryResponseBody {
            claim_request_token: body.claim_request_token,
            state: PeerKeyPackagesClaimQueryState::Unknown,
            claim_outcome: None,
            consume_receipt: None,
            terminal_receipt: None,
            retry_after_ms: None,
            error_code: None,
        });
    };
    if record.request_digest != body.request_digest.as_str() {
        return Err(peer_claim_duplicate_conflict());
    }
    if record.keypackage_id.is_some()
        && record.key_package_use == "single_use"
        && matches!(
            record.state.as_str(),
            "claimed" | "consumed" | "revoked" | "expired"
        )
        && now().as_second() >= record.expires_at
    {
        let source = arkret_wire::DidCoreId::new(&source_id)
            .map_err(|e| AppError::internal(e.to_string()))?;
        state
            .mls_admission()
            .freeze_claim_closure(
                &source_id,
                body.claim_request_token.as_str(),
                body.request_digest.as_str(),
                &state.service_core_id(),
                &|kind, at, destination| {
                    build_peer_claim_terminal_receipt(
                        state,
                        body.claim_request_token.clone(),
                        body.request_digest.clone(),
                        kind,
                        None,
                        source.clone(),
                        destination.clone(),
                        at,
                    )
                    .map_err(|e| coland_storage::PersistenceError::Internal(e.to_string()))
                },
            )
            .await
            .map_err(|e| AppError::internal(e.to_string()))?;
        record = state
            .mls_key_packages()
            .peer_claim(&source_id, body.claim_request_token.as_str())
            .await
            .map_err(|e| AppError::internal(e.to_string()))?
            .ok_or_else(|| AppError::internal("claim ledger is unavailable"))?;
    }
    if record.state == "pending"
        && record
            .claim_expires_at_unix_ms
            .is_some_and(|end| now().as_millisecond() >= end)
    {
        let receipt = build_peer_claim_terminal_receipt(
            state,
            body.claim_request_token.clone(),
            body.request_digest.clone(),
            KeyPackageClaimTerminalState::NeverClaimed,
            None,
            arkret_wire::DidCoreId::new(source_id.clone())
                .map_err(|e| AppError::internal(e.to_string()))?,
            state.service_core_id(),
            now(),
        )?;
        record.state = "claim_failed".into();
        record.terminal_receipt =
            Some(serde_json::to_value(receipt).map_err(|e| AppError::internal(e.to_string()))?);
        record.updated_at = now().as_second();
        if let PeerKeyPackageClaimLedgerWriteResult::Existing(existing) = state
            .mls_key_packages()
            .store_peer_claim_terminal(&record)
            .await
            .map_err(|e| AppError::internal(e.to_string()))?
        {
            record = *existing;
        }
    }
    let claim_outcome = record
        .outcome
        .clone()
        .map(serde_json::from_value::<KeyPackagesClaimResponseBody>)
        .transpose()
        .map_err(|error| {
            AppError::internal(format!("stored peer claim outcome invalid: {error}"))
        })?;
    let (state_value, error_code) = match record.state.as_str() {
        "pending" => (PeerKeyPackagesClaimQueryState::Pending, None),
        "unaccepted_expired" => (PeerKeyPackagesClaimQueryState::UnacceptedExpired, None),
        "closed_consumed" => (PeerKeyPackagesClaimQueryState::ClosedConsumed, None),
        "closed_invalidated" => (PeerKeyPackagesClaimQueryState::ClosedInvalidated, None),
        "closed_mixed" => (PeerKeyPackagesClaimQueryState::ClosedMixed, None),
        "claimed" | "last_resort_claimed" => (PeerKeyPackagesClaimQueryState::Claimed, None),
        "consumed" => (PeerKeyPackagesClaimQueryState::Consumed, None),
        "expired" => (PeerKeyPackagesClaimQueryState::Expired, None),
        "revoked" => (PeerKeyPackagesClaimQueryState::Revoked, None),
        "claim_failed" => (
            PeerKeyPackagesClaimQueryState::ClaimFailed,
            Some(PeerKeyPackageClaimErrorCode::ClaimFailed),
        ),
        _ => return Err(AppError::internal("stored peer claim state invalid")),
    };
    let consume_receipt = record
        .consume_receipt
        .clone()
        .map(serde_json::from_value::<KeyPackageConsumeReceipt>)
        .transpose()
        .map_err(|error| AppError::internal(format!("stored consume receipt invalid: {error}")))?;
    let mut terminal_receipt = record
        .terminal_receipt
        .clone()
        .map(serde_json::from_value::<KeyPackageClaimTerminalReceipt>)
        .transpose()
        .map_err(|error| AppError::internal(format!("stored terminal receipt invalid: {error}")))?;
    if matches!(record.state.as_str(), "expired" | "revoked") && terminal_receipt.is_none() {
        let claim = claim_outcome.as_ref().ok_or_else(|| {
            AppError::internal(
                "terminal peer claim has no durable claim_outcome source; refusing to fabricate a receipt",
            )
        })?;
        let refs = claim
            .claims
            .iter()
            .map(|claim| claim.keypackage_ref.clone())
            .collect::<Vec<_>>();
        if refs.is_empty() {
            return Err(AppError::internal(
                "terminal peer claim has no durable KeyPackage refs; refusing to fabricate a receipt",
            ));
        }
        let terminal_state = if record.state == "expired" {
            KeyPackageClaimTerminalState::Expired
        } else {
            KeyPackageClaimTerminalState::Revoked
        };
        let receipt = build_peer_claim_terminal_receipt(
            state,
            body.claim_request_token.clone(),
            body.request_digest.clone(),
            terminal_state,
            Some(refs),
            arkret_wire::DidCoreId::new(source_id.clone()).map_err(|error| {
                AppError::internal(format!("peer source service id invalid: {error}"))
            })?,
            state.service_core_id(),
            now(),
        )?;
        let receipt_value = serde_json::to_value(&receipt)
            .map_err(|error| AppError::internal(format!("terminal receipt serialize: {error}")))?;
        let attached = state
            .mls_key_packages()
            .attach_peer_claim_terminal_receipt(
                &source_id,
                body.claim_request_token.as_str(),
                body.request_digest.as_str(),
                &receipt_value,
                now().as_second(),
            )
            .await
            .map_err(|error| AppError::internal(format!("terminal receipt persist: {error}")))?
            .ok_or_else(|| {
                AppError::conflict("peer claim terminal state changed while persisting receipt")
            })?;
        terminal_receipt = Some(
            serde_json::from_value(attached.terminal_receipt.ok_or_else(|| {
                AppError::internal("persisted terminal claim omitted its winning receipt")
            })?)
            .map_err(|error| {
                AppError::internal(format!("persisted terminal receipt invalid: {error}"))
            })?,
        );
    }
    if record.state == "consumed" && consume_receipt.is_none() {
        return Err(AppError::internal(
            "consumed peer claim has no durable consume_receipt; refusing to fabricate one",
        ));
    }
    if record.state == "claim_failed" && terminal_receipt.is_none() {
        return Err(AppError::internal(
            "failed peer claim has no durable terminal_receipt; refusing to fabricate one",
        ));
    }
    let outcome = PeerKeyPackagesClaimQueryResponseBody {
        claim_request_token: body.claim_request_token,
        state: state_value,
        claim_outcome: if matches!(
            state_value,
            PeerKeyPackagesClaimQueryState::UnacceptedExpired
                | PeerKeyPackagesClaimQueryState::ClosedConsumed
                | PeerKeyPackagesClaimQueryState::ClosedInvalidated
                | PeerKeyPackagesClaimQueryState::ClosedMixed
        ) {
            None
        } else {
            claim_outcome
        },
        consume_receipt: if state_value == PeerKeyPackagesClaimQueryState::Consumed {
            consume_receipt
        } else {
            None
        },
        terminal_receipt,
        retry_after_ms: (record.state == "pending").then_some(1000),
        error_code,
    };
    outcome
        .validate_shape()
        .map_err(|error| AppError::internal(format!("stored peer claim query shape: {error}")))?;
    json_ok(outcome)
}

#[derive(Debug)]
struct PeerClaimHttpTransportBinding {
    source_id: arkret_wire::DidCoreId,
    destination_id: arkret_wire::DidCoreId,
}

/// Private, exact-body authority carried only from successful source admission.
/// Peer HTTP signatures attest source-local participant verification; the
/// destination must never substitute its own same-principal device directory.
struct VerifiedClaimAuthorization {
    request_digest: String,
}

impl VerifiedClaimAuthorization {
    fn for_verified_request(body: &KeyPackagesClaimRequestBody) -> Result<Self, AppError> {
        Ok(Self {
            request_digest: arkret_canonical::canonical_sha256(body).map_err(|error| {
                AppError::internal(format!("claim authorization digest: {error}"))
            })?,
        })
    }

    fn validate_request(&self, request_digest: &str) -> Result<(), AppError> {
        if self.request_digest != request_digest {
            return Err(peer_claim_schema_violation(
                "claim changed after source authentication",
            ));
        }
        // The context authenticates exact bytes. Execution freshness belongs
        // after the durable ledger lookup, including for native self callers.
        Ok(())
    }
}

async fn verify_peer_claim_source_attestation(
    state: &AppState,
    req: &mut Request,
    local_mimi: bool,
) -> Result<(KeyPackagesClaimRequestBody, VerifiedClaimAuthorization), AppError> {
    // Authenticate before any target lookup to preserve opaque peer admission.
    crate::routing::events::peer::validate_peer_request(state, req, true).await?;
    // Decode exactly the body whose digest the source signature authenticated;
    // callers cannot pair a verified request with a separately supplied DTO.
    let body = req
        .parse_json::<KeyPackagesClaimRequestBody>()
        .await
        .map_err(|error| {
            if matches!(&error, salvo::http::ParseError::SerdeJson(error) if error.is_data()) {
                peer_claim_schema_violation("peer KeyPackage claim body violates its schema")
            } else {
                AppError::json_invalid("invalid peer KeyPackage claim request body")
            }
        })?;
    if body.sidecar_device_allocation.is_some() {
        return Err(peer_claim_failed());
    }
    let transport = peer_claim_transport_binding(state, req, local_mimi)?;
    if body.service_binding.source_id != transport.source_id
        || body.service_binding.destination_id != transport.destination_id
    {
        return Err(peer_claim_schema_violation(
            "request service_binding must equal the authenticated HTTP service coordinates",
        ));
    }
    if peer_required_header(req, "idempotency-key")? != body.claim_request_token.as_str() {
        return Err(peer_claim_schema_violation(
            "Idempotency-Key must equal claim_request_token",
        ));
    }
    body.validate_shape()
        .map_err(|error| peer_claim_schema_violation(error.to_string()))?;
    if let PeerKeyPackageRequesterAuthorization::Device {
        verification_method,
        requester_device_id,
        ..
    } = &body.requester_authorization
        && !verification_method.binds_device(
            &body
                .requester_account_id
                .as_ref()
                .ok_or_else(|| peer_claim_schema_violation("device requester omits AccountId"))?
                .principal_id,
            requester_device_id,
        )
    {
        return Err(peer_claim_schema_violation(
            "requester device verification method must bind requester AccountId principal and requester_device_id",
        ));
    }
    // The authenticated canonical body is the attestation. This function does
    // not resolve a remote participant through a local principal-keyed facet.
    let authorization = VerifiedClaimAuthorization::for_verified_request(&body)?;
    Ok((body, authorization))
}

fn peer_claim_transport_binding(
    state: &AppState,
    req: &Request,
    local_mimi: bool,
) -> Result<PeerClaimHttpTransportBinding, AppError> {
    let source_id = arkret_wire::DidCoreId::new(peer_required_header(req, "source-service-id")?)
        .map_err(|_| peer_claim_schema_violation("source-service-id must be a core_id"))?;
    let destination_id =
        arkret_wire::DidCoreId::new(peer_required_header(req, "destination-service-id")?)
            .map_err(|_| peer_claim_schema_violation("destination-service-id must be a core_id"))?;
    // validate_peer_request verified both service domains. A present pair
    // means cross-domain, which this claim policy does not authorize.
    if destination_id.as_str() != state.service_id()
        || (source_id == destination_id && !local_mimi)
        || req.headers().contains_key("source-trust-domain")
        || req.headers().contains_key("destination-trust-domain")
    {
        return Err(crate::routing::events::peer::cross_domain_replay(
            "peer KeyPackage claim transport binding does not target this service in the same trust domain",
        ));
    }
    Ok(PeerClaimHttpTransportBinding {
        source_id,
        destination_id,
    })
}

fn validate_peer_claim_window_shape(body: &KeyPackagesClaimRequestBody) -> Result<(), AppError> {
    let authorization = &body.requester_authorization;
    let signed_at = match authorization {
        PeerKeyPackageRequesterAuthorization::Device { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::RealmDevice { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::Agent { signed_at, .. } => *signed_at,
    };
    if body.expires_at <= signed_at
        || body.expires_at - signed_at > jiff::SignedDuration::from_secs(300)
    {
        return Err(peer_claim_schema_violation(
            "peer KeyPackage claim authorization time window is invalid",
        ));
    }
    Ok(())
}

fn validate_peer_claim_time_window(body: &KeyPackagesClaimRequestBody) -> Result<(), AppError> {
    let authorization = &body.requester_authorization;
    let signed_at = match authorization {
        PeerKeyPackageRequesterAuthorization::Device { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::RealmDevice { signed_at, .. }
        | PeerKeyPackageRequesterAuthorization::Agent { signed_at, .. } => *signed_at,
    };
    let current = now();
    if !arkret_wire::ProtocolTimeToleranceScenario::ClaimRequest.accepts_window(
        signed_at,
        body.expires_at,
        current,
    ) {
        return Err(peer_claim_schema_violation(
            "peer KeyPackage claim authorization time window is invalid",
        ));
    }
    Ok(())
}

async fn verify_local_claim_participant_authorization(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
) -> Result<bool, AppError> {
    if body.service_binding.source_id != state.service_core_id() {
        return Ok(false);
    }
    let authorization = &body.requester_authorization;
    let requester_id = body
        .unsigned_request()
        .requester_principal_id(authorization)
        .ok_or_else(|| peer_claim_schema_violation("claim requester identity is incomplete"))?;
    let target_principal_id = body
        .unsigned_request()
        .target_principal_id()
        .map(|id| id.to_string())
        .or_else(|| {
            body.target_actor_id
                .as_ref()?
                .as_realm_actor_id()
                .map(|bot| bot.bot_id.to_string())
        })
        .ok_or_else(|| peer_claim_schema_violation("claim target identity is incomplete"))?;
    let reject = |reason: &'static str| {
        tracing::warn!(
            requester_id = %requester_id,
            target_principal_id = %target_principal_id,
            reason,
            "peer KeyPackage participant authorization rejected"
        );
        Ok::<bool, AppError>(false)
    };
    if let PeerKeyPackageRequesterAuthorization::Agent {
        verification_method,
        agent_key_authorize_event_id,
        signature,
        ..
    } = authorization
    {
        let Some(account) = body
            .requester_account_id
            .as_ref()
            .filter(|a| a.station_id == body.service_binding.source_id)
        else {
            return reject("agent_account_mismatch");
        };
        let requester_agent_id = &account.principal_id;
        let agent_actor = arkret_wire::ActorId::account(account.clone());
        let agent =
            crate::routing::identity::agent_pcr::agent_record_for_actor(state, &agent_actor)
                .await?;
        let Some(agent) = agent else {
            return reject("agent_missing");
        };
        if agent.state != AgentLifecycleState::Active
            || !current_agent_key_authorization_matches_method(
                state,
                requester_agent_id,
                agent_key_authorize_event_id.as_str(),
                verification_method.as_str(),
            )
            .await
            || requester_agent_id != &requester_id
        {
            return reject("agent_authorization_stale");
        }
        if signature
            .signature_algorithm
            .as_ref()
            .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
            || signature.kid.as_str() != verification_method.as_str()
        {
            return reject("agent_signature_shape");
        }
        let signing_bytes = keypackage_claim_authorization_signing_bytes(
            &body.unsigned_request(),
            &body.service_binding,
            authorization,
        )
        .map_err(|error| {
            AppError::internal(format!("peer claim authorization transcript: {error}"))
        })?;
        return match verify_agent_keypackage_batch(
            state,
            requester_agent_id,
            agent_key_authorize_event_id.as_str(),
            signature,
            &signing_bytes,
        )
        .await
        {
            Ok(()) => Ok(true),
            Err(_) => reject("agent_signature_invalid"),
        };
    }
    let (verification_method, signature, requester_device_id, device_authorize_event_id) =
        match authorization {
            PeerKeyPackageRequesterAuthorization::Device {
                verification_method,
                requester_device_id,
                device_authorize_event_id,
                signature,
                ..
            } => (
                verification_method,
                signature,
                requester_device_id,
                device_authorize_event_id,
            ),
            PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
                return reject("realm_device_requires_native_authority");
            }
            PeerKeyPackageRequesterAuthorization::Agent { .. } => unreachable!(),
        };
    if signature
        .signature_algorithm
        .as_ref()
        .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
    {
        return reject("signature_algorithm");
    }
    let signing_bytes = keypackage_claim_authorization_signing_bytes(
        &body.unsigned_request(),
        &body.service_binding,
        authorization,
    )
    .map_err(|error| AppError::internal(format!("peer claim authorization transcript: {error}")))?;
    let key = {
        let device_id = requester_device_id;
        let facet =
            crate::routing::identity::device_signing::try_resolve_device_signing_directory_facet(
                state,
                requester_id.as_str(),
                device_id.as_str(),
            )
            .await
            .map_err(|error| {
                AppError::internal(format!("requester_id device directory: {error}"))
            })?;
        if !matches!(
            facet.status,
            crate::routing::identity::device_signing::DeviceStatus::Active
        ) || facet
            .device_authorize_event_id
            .as_ref()
            .map(ToString::to_string)
            .as_deref()
            != Some(device_authorize_event_id.as_str())
            || !verification_method.binds_device(&requester_id, device_id)
        {
            return reject("local_device_directory_binding");
        }
        let Some(multibase) = facet
            .signing_key_did
            .as_deref()
            .and_then(|value| value.strip_prefix("did:key:"))
        else {
            return reject("local_device_directory_key_format");
        };
        crate::routing::identity::device_signing::decode_ed25519_key(multibase, "multibase")
            .map_err(|_| peer_claim_failed())?
    };
    let signature_valid = crate::routing::identity::device_signing::ed25519_verify(
        &key,
        &signing_bytes,
        signature.signature.as_str(),
    );
    if !signature_valid {
        return reject("directory_governance_proof_signature_invalid");
    }
    Ok(true)
}

/// Record which destination gate refused a claim; the external answer stays
/// the uniform `claim_failed`.
fn policy_refused(reason: &'static str) -> bool {
    tracing::debug!(reason, "peer KeyPackage claim policy refused");
    false
}

async fn peer_claim_policy_authorized(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    source_id: &str,
    native_target_current: bool,
) -> Result<bool, AppError> {
    let requester_id = body
        .unsigned_request()
        .requester_principal_id(&body.requester_authorization);
    let target_authority_current = if native_target_current {
        true
    } else if body.target_actor_id.is_some() {
        false
    } else if let (Some(agent_id), Some(method), Some(event_id)) = (
        &body.target_agent_account_id,
        &body.target_agent_verification_method,
        &body.target_agent_key_authorize_event_id,
    ) {
        current_agent_key_authorization_matches_method(
            state,
            &agent_id.principal_id,
            event_id.as_str(),
            method.as_str(),
        )
        .await
    } else {
        state
            .identities()
            .account(
                body.target_account_id
                    .as_ref()
                    .ok_or_else(|| peer_claim_schema_violation("human target omits AccountId"))?,
            )
            .await
            .map_err(|error| AppError::internal(format!("target authority lookup: {error}")))?
            .is_some()
    };
    if !target_authority_current {
        return Ok(policy_refused("target_authority_not_current"));
    }
    if let Some(allowed) = state
        .authority_commits()
        .personal_keypackage_claim_allowed(body)
        .await
        .map_err(mls_keypackage_native::claim_error)?
    {
        return Ok(allowed);
    }
    match body.claim_purpose {
        // Call allocation must have been settled by the exact roster cut above.
        PeerKeyPackageClaimPurpose::CallParticipation => {
            return Ok(policy_refused("no_current_call_roster"));
        }
        PeerKeyPackageClaimPurpose::RealmMembership => {
            // device-lifecycle §9.2.1 / §9.2.2: the requester and the target
            // are both current joined members of the exact Realm in this
            // service's own accepted state, and the requester is routed
            // through the authenticated source service.
            let source = arkret_wire::DidCoreId::new(source_id.to_owned())
                .map_err(|_| AppError::param_invalid("invalid source_id"))?;
            let requester_actor = if let Some(actor) = &body.requester_actor_id {
                if super::actor_delivery_station(state, actor).await? != source {
                    return Ok(policy_refused("requester_route_unacceptable"));
                }
                actor.clone()
            } else {
                let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                    requester_id.clone().ok_or_else(|| {
                        peer_claim_schema_violation("claim requester identity is incomplete")
                    })?,
                    source,
                ));
                if body
                    .requester_account_id
                    .as_ref()
                    .is_some_and(|account| actor.as_account_id() != Some(account))
                {
                    return Ok(policy_refused("requester_route_unacceptable"));
                }
                actor
            };
            let target_actor = match (
                &body.target_account_id,
                &body.target_agent_account_id,
                &body.target_actor_id,
            ) {
                (Some(account), None, None) => arkret_wire::ActorId::account(account.clone()),
                (None, Some(agent), None) => arkret_wire::ActorId::account(agent.clone()),
                (None, None, Some(actor)) => actor.clone(),
                _ => return Ok(policy_refused("target_not_routed_member")),
            };
            for (actor, reason) in [
                (&requester_actor, "requester_not_joined"),
                (&target_actor, "target_not_joined"),
            ] {
                if !state
                    .authority_commits()
                    .accepted_current_member_joined(
                        body.intended_scope
                            .require_realm_id()
                            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
                        actor,
                    )
                    .await
                    .map_err(|error| {
                        AppError::internal(format!("claim membership read: {error}"))
                    })?
                {
                    return Ok(policy_refused(reason));
                }
            }
        }
        PeerKeyPackageClaimPurpose::DirectConversation => {
            let scope = "direct_message";
            let contact = crate::routing::identity::account::accepted_contact_for_pair(
                state,
                &arkret_wire::ActorId::account(body.target_account_id.clone().ok_or_else(
                    || {
                        peer_claim_schema_violation(
                            "direct-conversation target must be an AccountId",
                        )
                    },
                )?),
                &arkret_wire::ActorId::account(body.requester_account_id.clone().ok_or_else(
                    || {
                        peer_claim_schema_violation(
                            "direct-conversation requester must be an AccountId",
                        )
                    },
                )?),
                scope,
            )
            .await?;
            let Some(contact) = contact else {
                return Ok(policy_refused("direct_contact_missing"));
            };
            if contact
                .peer_host_id
                .as_ref()
                .map(arkret_wire::DidCoreId::as_str)
                != Some(source_id)
            {
                return Ok(policy_refused("direct_contact_host_mismatch"));
            }
            let trust_domain = state.config().trust_domain.clone();
            let expected_pair_key = arkret_models_collaboration::objects::direct_conversation::direct_conversation_pair_key(
                trust_domain,
                arkret_models_collaboration::objects::direct_conversation::DirectConversationPairKeyParticipant::unmapped(
                    arkret_wire::ActorId::account(body.requester_account_id.clone().ok_or_else(|| {
                        peer_claim_schema_violation("direct-conversation requester must be an AccountId")
                    })?),
                ),
                arkret_models_collaboration::objects::direct_conversation::DirectConversationPairKeyParticipant::unmapped(
                    arkret_wire::ActorId::account(body.target_account_id.clone().ok_or_else(|| {
                        peer_claim_schema_violation("direct-conversation target must be an AccountId")
                    })?),
                ),
            )
            .map_err(|_| peer_claim_failed())?;
            if body.pair_key.as_ref() != Some(&expected_pair_key)
                || body.last_resort_allowed == Some(true)
                || body.strand_id.is_none()
            {
                return Ok(policy_refused("direct_binding_mismatch"));
            }
        }
    }
    Ok(true)
}

async fn prepare_peer_claim_outcome(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    source_id: &str,
    request_digest: &str,
    claimed: &MlsKeyPackageRow,
    draft_claimed_at: arkret_canonical::Timestamp,
    allocation_deadline: arkret_canonical::Timestamp,
) -> Result<KeyPackagesClaimResponseBody, AppError> {
    let service_did = state.service_resolution_commitment().did.clone();
    let verification_method = format!("{service_did}#station-signing");
    let claim_authority_ref = if body.target_actor_id.is_some() {
        let authority = state
            .authority_commits()
            .current_authority(
                body.intended_scope
                    .require_realm_id()
                    .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
            )
            .await
            .map_err(|_| peer_claim_failed())?
            .ok_or_else(peer_claim_failed)?;
        if authority.service_id != state.service_core_id() {
            return Err(peer_claim_failed());
        }
        Some(authority.authority_ref)
    } else {
        None
    };
    let mut receipt = PeerKeyPackageClaimReceipt {
        claim_request_token: body.claim_request_token.clone(),
        request_digest: Hash::new(request_digest.to_owned())
            .map_err(|error| AppError::internal(format!("request digest invalid: {error}")))?,
        claims_digest: Hash::new(arkret_canonical::sha256_digest([])).expect("SHA-256 digest"),
        source_id: arkret_wire::DidCoreId::new(source_id.to_owned())
            .map_err(|error| AppError::internal(format!("source service id invalid: {error}")))?,
        destination_id: arkret_wire::DidCoreId::new(state.service_id().clone())
            .map_err(|error| AppError::internal(format!("service id invalid: {error}")))?,
        claim_authority_ref,
        // Admission validates the draft before the transaction signs it. The
        // storage row's whole seconds would extend a 300 s window by up to 999 ms.
        claimed_at: draft_claimed_at,
        expires_at: allocation_deadline,
        signature: KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(verification_method.clone())
                .map_err(|error| AppError::internal(format!("receipt kid invalid: {error}")))?,
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA")
                .expect("placeholder receipt signature is base64url"),
        },
    };
    let record = keypackage_claim_record(state, claimed, body, &receipt).await?;
    // The authorization lock validates the draft before allocation. Finalization
    // signs the timestamped record and recalculates this digest under the same lock.
    let claims = vec![record];
    receipt.claims_digest = Hash::new(
        arkret_canonical::canonical_sha256(&claims)
            .map_err(|error| AppError::internal(format!("draft claim digest: {error}")))?,
    )
    .map_err(|error| AppError::internal(format!("draft claim digest invalid: {error}")))?;
    let endpoint_auth_bundles = if let Some(owner) = claimed.owner_actor_id.as_account_id() {
        let attestation = &claims[0].claim_attestation;
        let bundle = state
            .endpoint_authority()
            .endpoint_auth_bundle(
                owner,
                &attestation.authorization_event_ref,
                receipt.claimed_at,
            )
            .await
            .map_err(|_| peer_claim_failed())?;
        if attestation.endpoint_bundle_ref.as_ref() != Some(&bundle.endpoint_bundle_ref) {
            return Err(peer_claim_failed());
        }
        vec![bundle]
    } else {
        if claims[0].claim_attestation.endpoint_bundle_ref.is_some() {
            return Err(peer_claim_failed());
        }
        vec![]
    };
    Ok(KeyPackagesClaimResponseBody {
        endpoint_auth_bundles,
        claims,
        claim_receipt: receipt,
    })
}

async fn record_peer_claim_failed(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    source_id: &str,
    request_digest: &str,
) -> Result<(), AppError> {
    let timestamp = now().as_second();
    let terminal_receipt = build_peer_claim_terminal_receipt(
        state,
        body.claim_request_token.clone(),
        Hash::new(request_digest.to_owned()).map_err(|error| {
            AppError::internal(format!("peer claim request digest invalid: {error}"))
        })?,
        KeyPackageClaimTerminalState::NeverClaimed,
        None,
        arkret_wire::DidCoreId::new(source_id.to_owned())
            .map_err(|error| AppError::internal(format!("peer service DID invalid: {error}")))?,
        state.service_core_id(),
        now(),
    )?;
    let record = PeerKeyPackageClaimLedgerRecord {
        source_id: source_id.to_owned(),
        claim_request_token: body.claim_request_token.as_str().to_owned(),
        request_digest: request_digest.to_owned(),
        key_package_use: "none".to_owned(),
        state: "claim_failed".to_owned(),
        outcome: None,
        consume_receipt: None,
        terminal_receipt: Some(serde_json::to_value(terminal_receipt).map_err(|error| {
            AppError::internal(format!("peer claim terminal receipt serialize: {error}"))
        })?),
        keypackage_id: None,
        claim_expires_at_unix_ms: None,
        expires_at: (body.expires_at + jiff::SignedDuration::from_mins(10)).as_second(),
        updated_at: timestamp,
    };
    match state
        .mls_key_packages()
        .store_peer_claim_terminal(&record)
        .await
        .map_err(|error| AppError::internal(format!("peer claim failure ledger: {error}")))?
    {
        PeerKeyPackageClaimLedgerWriteResult::Inserted => Ok(()),
        PeerKeyPackageClaimLedgerWriteResult::Existing(existing)
            if existing.request_digest == request_digest =>
        {
            Ok(())
        }
        PeerKeyPackageClaimLedgerWriteResult::Existing(_) => Err(peer_claim_duplicate_conflict()),
    }
}

fn build_peer_claim_terminal_receipt(
    state: &AppState,
    claim_request_token: arkret_wire::Base64UrlString,
    request_digest: Hash,
    terminal_state: KeyPackageClaimTerminalState,
    keypackage_refs: Option<Vec<String>>,
    source_id: arkret_wire::DidCoreId,
    destination_id: arkret_wire::DidCoreId,
    terminal_at: Timestamp,
) -> Result<KeyPackageClaimTerminalReceipt, AppError> {
    let verification_method = format!(
        "{}#station-signing",
        state.service_resolution_commitment().did
    );
    let mut receipt = KeyPackageClaimTerminalReceipt {
        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1,
        )
        .expect("terminal receipt domain is non-empty"),
        claim_request_token,
        request_digest,
        terminal_state,
        keypackage_refs,
        source_id,
        destination_id,
        terminal_at,
        signature: KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(verification_method)
                .expect("service signing method is non-empty"),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA")
                .expect("placeholder signature is base64url"),
        },
    };
    let signing_input = receipt.canonical_signing_bytes().map_err(|error| {
        AppError::internal(format!(
            "terminal receipt signing transcript invalid: {error}"
        ))
    })?;
    receipt.signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(state.station_signing_key().sign(&signing_input).to_bytes()),
    )
    .map_err(|error| AppError::internal(format!("terminal receipt signature invalid: {error}")))?;
    Ok(receipt)
}

fn replay_peer_claim(
    record: PeerKeyPackageClaimLedgerRecord,
    request_digest: &str,
) -> JsonResult<KeyPackagesClaimResponseBody> {
    if record.request_digest != request_digest {
        return Err(peer_claim_duplicate_conflict());
    }
    if record.state == "pending" {
        return Err(claim_pending());
    }
    if !matches!(
        record.state.as_str(),
        "claimed" | "last_resort_claimed" | "consumed" | "expired" | "revoked"
    ) {
        return Err(peer_claim_failed());
    }
    let Some(outcome) = record.outcome else {
        return Err(peer_claim_failed());
    };
    let outcome: KeyPackagesClaimResponseBody =
        serde_json::from_value(outcome).map_err(|error| {
            AppError::internal(format!("stored peer claim outcome invalid: {error}"))
        })?;
    outcome
        .validate_shape()
        .map_err(|error| AppError::internal(format!("stored peer claim outcome shape: {error}")))?;
    json_ok(outcome)
}

async fn revoke_expired_peer_claims(state: &AppState) -> Result<(), AppError> {
    let revoked = state
        .mls_key_packages()
        .revoke_expired_peer_claims(now().as_millisecond())
        .await
        .map_err(|error| AppError::internal(format!("peer claim expiry sweep: {error}")))?;
    if revoked.is_empty() {
        return Ok(());
    }
    state.projections().mark_key_packages_revoked(&revoked);
    Ok(())
}

fn peer_required_header(req: &Request, name: &'static str) -> Result<String, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| peer_claim_schema_violation(format!("required header {name} missing")))
}

fn peer_claim_schema_violation(message: impl Into<String>) -> AppError {
    crate::routing::events::peer::schema_violation(message)
}

fn peer_claim_duplicate_conflict() -> AppError {
    AppError::conflict("claim_request_token is already bound to another request")
        .with_wire_code("duplicate_conflict")
}

async fn check_claim_source_digest(
    state: &AppState,
    body: &KeyPackagesClaimRequestBody,
    digest: &str,
) -> Result<(), AppError> {
    if !state
        .mls_key_packages()
        .claim_source_digest_matches(
            body.service_binding.source_id.as_str(),
            body.claim_request_token.as_str(),
            digest,
        )
        .await
        .map_err(mls_keypackage_native::claim_error)?
    {
        return Err(peer_claim_duplicate_conflict());
    }
    Ok(())
}

fn claim_pending() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "KeyPackage claim is pending completion"
    )
}

fn self_claim_error(error: AppError) -> AppError {
    if error.code == arkret_wire::ErrorCode::TemporarilyUnavailable {
        return claim_pending();
    }
    error
}

fn peer_claim_failed() -> AppError {
    crate::app_error!(InvalidRequest, "KeyPackage claim failed").with_rejection_code("claim_failed")
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.keypackages.command.claim",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.keypackages.command.claim.v1"))]
async fn claim_keypackage(
    aa: AuthArgs,
    body: JsonBody<KeyPackagesClaimRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<KeyPackagesClaimResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    let original_command = body.clone();
    let native = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    let session = if native.is_none() {
        Some(crate::boxed_future(|| aa.authenticated_session(state, req)).await?)
    } else {
        None
    };
    {
        let header_values = req.headers().get_all("idempotency-key");
        let mut header_values = header_values.iter();
        if header_values.next().and_then(|value| value.to_str().ok())
            != Some(body.claim_request_token.as_str())
            || header_values.next().is_some()
        {
            return Err(peer_claim_failed());
        }
    }
    let source = if let Some(native) = native {
        Some(mls_keypackage_native::requester(state, native, &body).await?)
    } else {
        None
    };
    let (Json(outcome), credential_deadline) = if let Some(source) = &source {
        (
            crate::boxed_future(|| mls_keypackage_native::claim(state, &body, source))
                .await
                .map_err(self_claim_error)?,
            source.1,
        )
    } else {
        let session = session.expect("the non-native branch authenticated its real session above");
        let deadline = session.expires_at;
        (
            crate::boxed_future(|| claim_keypackage_session(state, session, body))
                .await
                .map_err(self_claim_error)?,
            deadline,
        )
    };
    let (credential_deadline, remote_devices) = if source.is_some() {
        mls_keypackage_native::verify_ordinary_target(
            state,
            &original_command,
            &outcome,
            credential_deadline,
        )
        .await?
    } else {
        (credential_deadline, Vec::new())
    };
    let peer_outcome = KeyPackagesClaimResponseBody {
        endpoint_auth_bundles: outcome.endpoint_auth_bundles.clone(),
        claims: outcome.claims.clone(),
        claim_receipt: outcome.claim_receipt.clone(),
    };
    let guard = mls_keypackage_native::delivery_guard(
        state,
        arkret_wire::ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
        &peer_outcome,
        source.as_ref(),
        credential_deadline,
        Some(&original_command),
        remote_devices,
    )
    .await?;
    coland_http::result::guarded_json_ok(outcome, guard)
}

pub(crate) async fn claim_keypackage_session(
    state: &AppState,
    session: SessionRecord,
    body: KeyPackagesClaimRequestBody,
) -> JsonResult<KeyPackagesClaimResponseBody> {
    if session.agent_session().is_some()
        != matches!(
            &body.requester_authorization,
            PeerKeyPackageRequesterAuthorization::Agent { .. }
        )
    {
        return Err(AppError::capability_denied(
            "KeyPackage requester branch must match the calling session",
        ));
    }
    let requester_id = body
        .unsigned_request()
        .requester_principal_id(&body.requester_authorization)
        .ok_or_else(|| peer_claim_schema_violation("claim requester identity is incomplete"))?;
    body.unsigned_request()
        .target_principal_id()
        .map(|id| id.to_string())
        .or_else(|| {
            body.target_actor_id
                .as_ref()?
                .as_realm_actor_id()
                .map(|bot| bot.bot_id.to_string())
        })
        .ok_or_else(|| peer_claim_schema_violation("claim target identity is incomplete"))?;
    let session_actor =
        crate::routing::identity::session_actor::validated_session_actor(state, &session).await?;
    if matches!(
        &body.requester_authorization,
        PeerKeyPackageRequesterAuthorization::Device { .. }
    ) && session_actor.as_account_id() != body.requester_account_id.as_ref()
        || matches!(
            &body.requester_authorization,
            PeerKeyPackageRequesterAuthorization::Agent { .. }
        ) && session_actor.require_signing_principal_id()? != &requester_id
    {
        return Err(AppError::capability_denied(
            "requester account must match the calling session and source Station",
        ));
    }
    body.validate_shape().map_err(|error| {
        if body.sidecar_device_allocation.is_some() {
            peer_claim_failed()
        } else {
            peer_claim_schema_violation(error.to_string())
        }
    })?;
    let peer_body = body.clone();
    let local_service_id = state.service_id();
    if body.service_binding.source_id.as_str() != local_service_id {
        return Err(peer_claim_schema_violation(
            "self claim transport source must be the authenticated local service",
        ));
    }
    match &body.requester_authorization {
        PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id,
            ..
        } if requester_device_id.as_str() == session.require_human_device_id() => {}
        PeerKeyPackageRequesterAuthorization::Agent { .. }
            if session_actor.as_account_id() == body.requester_account_id.as_ref() => {}
        _ => {
            return Err(AppError::capability_denied(
                "requester authorization must match the authenticated session AccountId",
            ));
        }
    }
    if !verify_local_claim_participant_authorization(state, &peer_body).await? {
        return Err(AppError::capability_denied(
            "requester authorization is not current at the source service",
        ));
    }
    let authorization = VerifiedClaimAuthorization::for_verified_request(&peer_body)?;
    let request_digest = arkret_canonical::canonical_sha256(&peer_body)
        .map_err(|error| AppError::internal(format!("self claim digest: {error}")))?;
    check_claim_source_digest(state, &body, &request_digest).await?;
    // The real session, exact Account/device, source and participant signature
    // are authenticated above. Recovery reads the same durable ledger for a
    // local destination and a completed remote relay, before new execution
    // freshness and Realm policy. It cannot allocate another KeyPackage.
    revoke_expired_peer_claims(state).await?;
    if let Some(existing) = state
        .mls_key_packages()
        .peer_claim(local_service_id, body.claim_request_token.as_str())
        .await
        .map_err(|error| AppError::internal(format!("self claim replay ledger: {error}")))?
    {
        if existing.state != "pending" || existing.request_digest != request_digest {
            return replay_peer_claim(existing, &request_digest);
        }
        if body.service_binding.destination_id.as_str() == local_service_id
            && (body.expires_at <= now()
                || existing
                    .claim_expires_at_unix_ms
                    .is_some_and(|deadline| deadline <= now().as_millisecond()))
        {
            record_peer_claim_failed(state, &peer_body, local_service_id, &request_digest).await?;
            return Err(peer_claim_failed());
        }
        // Even an exact pending replay must pass current local membership
        // and route checks before it can resume the same reservation.
    }
    // A remote original may outlive its allocation window after a lost
    // response. The home journal below permits only an exact retained replay.
    // The destination independently refuses fresh execution after expiry.
    if body.service_binding.destination_id.as_str() == local_service_id || body.expires_at > now() {
        validate_peer_claim_time_window(&peer_body)?;
    }
    let personal = state
        .authority_commits()
        .personal_keypackage_claim_allowed(&body)
        .await
        .map_err(mls_keypackage_native::claim_error)?;
    if personal == Some(false) {
        return Err(peer_claim_failed());
    }
    if personal.is_none()
        && body.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
        && !state
            .authority_commits()
            .accepted_current_member_joined(
                body.intended_scope
                    .require_realm_id()
                    .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
                &session_actor,
            )
            .await
            .map_err(|error| AppError::internal(format!("claim membership read: {error}")))?
    {
        // This is a claim policy refusal after requester authentication,
        // covered by the target_private_claim outward bucket.
        return Err(peer_claim_failed());
    }
    if body.service_binding.destination_id.as_str() != local_service_id {
        let destination = body.service_binding.destination_id.as_str();
        // The destination is the exact target account's own Station, and that
        // account is a current joined member in this service's accepted
        // state; nothing is inferred from a principal or an endpoint.
        let target_actor = match (
            &body.target_account_id,
            &body.target_agent_account_id,
            &body.target_actor_id,
        ) {
            (Some(account), None, None) => arkret_wire::ActorId::account(account.clone()),
            (None, Some(agent_id), None) => arkret_wire::ActorId::account(agent_id.clone()),
            (None, None, Some(actor)) => actor.clone(),
            _ => {
                return Err(AppError::capability_denied(
                    "target actor route is not current",
                ));
            }
        };
        if super::actor_delivery_station(state, &target_actor)
            .await?
            .as_str()
            != destination
            // Signed post-join intents are checked against the exact J in the source transaction.
            || (body.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
                && !state
                    .authority_commits()
                    .accepted_current_member_joined(body.intended_scope.require_realm_id().map_err(|e|crate::error::AppError::schema_violation(e.to_string()))?, &target_actor)
                    .await
                    .map_err(|error| {
                        AppError::internal(format!("claim target membership read: {error}"))
                    })?)
        {
            return Err(AppError::capability_denied(
                "destination Station must match the exact target account in the Realm",
            ));
        }
        let target =
            crate::routing::federation::resolved_peer_target(state, destination, "station", false)
                .await
                .map_err(|error| {
                    crate::app_error!(
                        TemporarilyUnavailable,
                        format!("remote KeyPackage authority route unavailable: {error}"),
                    )
                })?;
        let payload = String::from_utf8(arkret_canonical::canonical_json_bytes(&body).map_err(
            |error| AppError::internal(format!("remote claim canonical body: {error}")),
        )?)
        .map_err(|error| AppError::internal(format!("remote claim body utf8: {error}")))?;
        // Recheck the real requester under its home PCR lock and preserve the
        // exact command before any transport can leave this Station. The
        // destination's allocation ledger cannot close our recovery census.
        state
            .mls_key_packages()
            .prepare_ordinary_claim_source(&body, session.expires_at)
            .await
            .map_err(mls_keypackage_native::claim_error)?;
        crate::routing::federation::outbox::enqueue_outbound(
            state,
            &target.base_url,
            destination,
            "/_arkret/peer/keys/keypackages/claim",
            body.claim_request_token.as_str(),
            &payload,
        )
        .await
        .map_err(|error| {
            tracing::warn!(%error,"retained KeyPackage claim is awaiting relay");
            claim_pending()
        })?;
        return Err(claim_pending());
    }
    if body.target_membership_commit_id.is_some()
        && body.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
    {
        state
            .mls_key_packages()
            .prepare_ordinary_claim_source(&body, session.expires_at)
            .await
            .map_err(mls_keypackage_native::claim_error)?;
    }
    claim_keypackage_at_destination(state, &peer_body, authorization, None).await
}

/// The one recipient endpoint a claim read is answered for
/// (device-lifecycle.md §9 `claims/query`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ClaimReader {
    /// A real Account Device: its complete AccountId and device.
    Device {
        actor: arkret_wire::ActorId,
        device_id: String,
        authorize_event_id: String,
    },
    /// An Agent runtime session under its current key authorization.
    Agent {
        account: arkret_wire::AccountId,
        verification_method: String,
        authorize_event_id: String,
    },
}

/// Whether `record` is the claim of exactly `reader`'s endpoint.
fn claim_record_names_reader(record: &KeyPackageClaimRecord, reader: &ClaimReader) -> bool {
    match reader {
        ClaimReader::Device {
            actor,
            device_id,
            authorize_event_id,
        } => {
            &record.actor_id == actor
                && record
                    .endpoint
                    .device_id()
                    .is_some_and(|d| d.as_str() == device_id.as_str())
                && record.authorization_event_id.as_str() == authorize_event_id.as_str()
        }
        ClaimReader::Agent {
            account,
            verification_method,
            authorize_event_id,
        } => {
            record.actor_id.as_account_id() == Some(account)
                && record
                    .endpoint
                    .agent_verification_method()
                    .is_some_and(|method| method.as_str() == verification_method.as_str())
                && record.authorization_event_id.as_str() == authorize_event_id.as_str()
        }
    }
}

/// The endpoint an authenticated session reads claims as, or `None` when the
/// session names no current endpoint.
async fn claim_reader(state: &AppState, session: &SessionRecord) -> Option<ClaimReader> {
    match crate::routing::identity::device_messages::recipient_queue_selector(session).ok()? {
        coland_services::delivery::RecipientQueueSelector::HumanDevice { device_id, .. } => {
            let actor =
                crate::routing::identity::session_actor::validated_session_actor(state, session)
                    .await
                    .ok()?;
            let account = actor.as_account_id()?;
            let facet=crate::routing::identity::device_signing::try_resolve_device_signing_directory_facet(state,account.principal_id.as_str(),&device_id).await.ok()?;
            if !matches!(
                facet.status,
                crate::routing::identity::device_signing::DeviceStatus::Active
            ) {
                return None;
            }
            let authorize_event_id = facet.device_authorize_event_id?.to_string();
            Some(ClaimReader::Device {
                actor,
                device_id,
                authorize_event_id,
            })
        }
        coland_services::delivery::RecipientQueueSelector::AgentRuntime {
            agent_id,
            verification_method,
            authorization_event_ref,
        } => {
            let actor =
                crate::routing::identity::session_actor::validated_session_actor(state, session)
                    .await
                    .ok()?;
            let principal = arkret_wire::DidCoreId::new(agent_id.clone()).ok()?;
            if actor.as_account_id()?.principal_id != principal {
                return None;
            }
            current_agent_key_authorization_matches_method(
                state,
                &principal,
                &authorization_event_ref,
                &verification_method,
            )
            .await
            .then_some(ClaimReader::Agent {
                account: actor.as_account_id()?.clone(),
                verification_method,
                authorize_event_id: authorization_event_ref,
            })
        }
    }
}

fn keypackage_claim_unknown() -> AppError {
    crate::app_error!(NotFound, "KeyPackage claim is unknown")
        .with_rejection_code(arkret_wire::ReasonCode::KEYPACKAGE_UNKNOWN)
}

/// `ak.self.keys.keypackage_claim.read.resolve.v1`: the byte-identical outcome of
/// the claim request that allocated `claim_id`, for that claim's own
/// endpoint only (device-lifecycle.md §9 `claims/query`).
///
/// An unknown id, another endpoint's claim, a replaced Agent authorization,
/// a failed claim without an outcome and a ledger row past its §9.2.3
/// retention all answer the same `keypackage_unknown`. Nothing is written.
#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.keypackage_claim.read.resolve",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.keypackage_claim.read.resolve.v1"))]
async fn query_own_keypackage_claim(
    aa: AuthArgs,
    body: JsonBody<KeyPackagesClaimQueryRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<KeyPackagesClaimResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    let native = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .ok();
    let reader = if let Some(native) = native {
        ClaimReader::Device {
            authorize_event_id: native.authority.authorization_ref.event_id.to_string(),
            actor: native.authority.actor_id.clone(),
            device_id: native.authority.device_id.to_string(),
        }
    } else {
        let session = aa.authenticated_session(state, req).await?;
        claim_reader(state, &session)
            .await
            .ok_or_else(keypackage_claim_unknown)?
    };
    let row = state
        .mls_key_packages()
        .peer_claim_by_claim_id(body.claim_id.as_str())
        .await
        .map_err(|error| AppError::internal(format!("claim read ledger: {error}")))?
        .filter(|row| row.keypackage_id.is_some() && row.expires_at > now().as_second())
        .ok_or_else(keypackage_claim_unknown)?;
    let retention_deadline = arkret_canonical::Timestamp::from_parts(row.expires_at, 0)
        .ok_or_else(keypackage_claim_unknown)?;
    let outcome = row
        .outcome
        .map(serde_json::from_value::<KeyPackagesClaimResponseBody>)
        .transpose()
        .map_err(|error| AppError::internal(format!("stored claim outcome invalid: {error}")))?
        .ok_or_else(keypackage_claim_unknown)?;
    let original = state
        .mls_key_packages()
        .peer_claim_original(&row.claim_request_token, &row.request_digest)
        .await
        .map_err(|_| keypackage_claim_unknown())?
        .ok_or_else(keypackage_claim_unknown)?;
    outcome
        .validate_for_request(&original)
        .map_err(|_| keypackage_claim_unknown())?;
    let issuer_bound = if native.is_some() && original.target_actor_id.is_some() {
        state
            .mls_key_packages()
            .realm_claim_issuer_resolution(
                outcome.claim_receipt.source_id.as_str(),
                outcome.claim_receipt.claim_request_token.as_str(),
            )
            .await
            .map_err(|_| keypackage_claim_unknown())?
            .is_some()
    } else {
        outcome.claim_receipt.destination_id.as_str() == state.service_id()
    };
    let owned = issuer_bound
        && outcome
            .claims
            .iter()
            .find(|record| record.claim_id == body.claim_id.as_str())
            .is_some_and(|record| claim_record_names_reader(record, &reader));
    if !owned {
        return Err(keypackage_claim_unknown());
    }
    let guard = if let Some(native) = native {
        let record = outcome
            .claims
            .iter()
            .find(|record| record.claim_id == body.claim_id.as_str())
            .ok_or_else(keypackage_claim_unknown)?;
        if record.authorization_event_id != native.authority.authorization_ref.event_id
            || original.intended_scope != native.metadata.effective_scope
            || native
                .metadata
                .effective_scope
                .canonical_mls_group_id()
                .ok()
                .as_ref()
                != Some(&original.mls_group_id)
        {
            return Err(keypackage_claim_unknown());
        }
        let source = (
            crate::routing::identity::applet_managed_device::scope_guard(state, native)
                .await
                .map_err(|_| keypackage_claim_unknown())?,
            native.transport_expires_at.min(retention_deadline),
        );
        mls_keypackage_native::delivery_guard(
            state,
            arkret_wire::ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            &outcome,
            Some(&source),
            source.1,
            None,
            Vec::new(),
        )
        .await
        .map_err(|_| keypackage_claim_unknown())?
    } else {
        None
    };
    coland_http::result::guarded_json_ok(outcome, guard)
}

async fn require_relay_source(
    state: &AppState,
    request: &KeyPackagesClaimRequestBody,
) -> Result<(), String> {
    if request.service_binding.source_id == state.service_core_id() {
        return Ok(());
    }
    let requester = request
        .requester_actor_id
        .as_ref()
        .and_then(arkret_wire::ActorId::as_realm_actor_id)
        .ok_or_else(|| "ordinary claim source cannot change Station".to_owned())?;
    let digest = arkret_canonical::canonical_sha256(request).map_err(|error| error.to_string())?;
    let retained = state
        .mls_key_packages()
        .peer_claim_original(request.claim_request_token.as_str(), &digest)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "source successor lacks the imported original request".to_owned())?;
    if arkret_canonical::canonical_json_bytes(&retained).map_err(|error| error.to_string())?
        != arkret_canonical::canonical_json_bytes(request).map_err(|error| error.to_string())?
    {
        return Err("source successor original request differs".into());
    }
    let located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &requester.realm_id,
        &state.service_core_id(),
    )
    .await
    .map_err(|error| error.message)?;
    let PeerKeyPackageRequesterAuthorization::RealmDevice { signed_at, .. } =
        &request.requester_authorization
    else {
        return Err("Realm requester lacks its original Device authorization".into());
    };
    if !located
        .authority
        .authorizes_issuer_at(&request.service_binding.source_id, None, *signed_at)
    {
        return Err("original source is outside the Realm governance history".into());
    }
    Ok(())
}

pub(crate) async fn capture_relayed_keypackage_claim_outcome(
    state: &AppState,
    destination_id: &str,
    request_body: &str,
    response_body: &str,
) -> Result<(), String> {
    let request: KeyPackagesClaimRequestBody =
        serde_json::from_str(request_body).map_err(|error| error.to_string())?;
    let outcome: KeyPackagesClaimResponseBody =
        serde_json::from_str(response_body).map_err(|error| error.to_string())?;
    if request.requester_actor_id.is_some() {
        let query = PeerKeyPackagesClaimQueryResponseBody {
            claim_request_token: request.claim_request_token.clone(),
            state: PeerKeyPackagesClaimQueryState::Claimed,
            claim_outcome: Some(
                serde_json::from_value(serde_json::to_value(&outcome).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?,
            ),
            consume_receipt: None,
            terminal_receipt: None,
            retry_after_ms: None,
            error_code: None,
        };
        mls_keypackage_native::capture_source_result(state, &request.clone(), &query)
            .await
            .map_err(|e| e.message)?;
        return Ok(());
    }
    outcome
        .validate_shape()
        .map_err(|error| error.to_string())?;
    require_relay_source(state, &request).await?;
    let receipt = &outcome.claim_receipt;
    if receipt.source_id != request.service_binding.source_id
        || receipt.destination_id != request.service_binding.destination_id
        || outcome.validate_for_request(&request).is_err()
    {
        return Err("relayed KeyPackage claim outcome binding mismatch".to_owned());
    }
    if let Some(target) = request
        .target_actor_id
        .as_ref()
        .and_then(arkret_wire::ActorId::as_realm_actor_id)
    {
        let destination = arkret_wire::DidCoreId::new(destination_id.to_owned())
            .map_err(|error| error.to_string())?;
        let located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &target.realm_id,
            &destination,
        )
        .await
        .map_err(|error| error.message)?;
        if receipt.claim_authority_ref.is_none()
            || !located.authority.authorizes_issuer_at(
                &receipt.destination_id,
                receipt.claim_authority_ref.as_ref(),
                receipt.claimed_at,
            )
        {
            return Err("relayed claim lacks its original governing tenure".into());
        }
    } else if request.service_binding.destination_id.as_str() != destination_id {
        return Err("ordinary claim destination cannot change Station".into());
    }
    let request_digest =
        arkret_canonical::canonical_sha256(&request).map_err(|error| error.to_string())?;
    if receipt.request_digest.as_str() != request_digest {
        return Err("relayed KeyPackage claim request digest mismatch".to_owned());
    }
    // The wire fixes Ed25519 and omits algorithm metadata. Reject a
    // conflicting local annotation before verifying the issuer history and signature.
    if receipt
        .signature
        .signature_algorithm
        .as_ref()
        .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
    {
        return Err("relayed KeyPackage claim receipt algorithm invalid".to_owned());
    }
    let history = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &request.service_binding.destination_id,
        None,
    )
    .await
    .map_err(|_| "authenticated claim issuer history unavailable".to_owned())?;
    state
        .mls_admission()
        .retain_outbound_claim_history(&outcome, &history)
        .await
        .map_err(|error| error.to_string())?;
    let is_last_resort = outcome
        .claims
        .iter()
        .any(|claim| claim.last_resort == Some(true));
    let record = PeerKeyPackageClaimLedgerRecord {
        source_id: request.service_binding.source_id.to_string(),
        claim_request_token: request.claim_request_token.as_str().to_owned(),
        request_digest,
        key_package_use: if is_last_resort {
            "last_resort"
        } else {
            "single_use"
        }
        .to_owned(),
        state: if is_last_resort {
            "last_resort_claimed"
        } else {
            "claimed"
        }
        .to_owned(),
        outcome: Some(serde_json::to_value(outcome).map_err(|error| error.to_string())?),
        consume_receipt: None,
        terminal_receipt: None,
        keypackage_id: None,
        claim_expires_at_unix_ms: Some(request.expires_at.as_millisecond()),
        expires_at: (request.expires_at + jiff::SignedDuration::from_mins(10)).as_second(),
        updated_at: now().as_second(),
    };
    match state
        .mls_key_packages()
        .store_peer_claim_terminal(&record)
        .await
        .map_err(|error| error.to_string())?
    {
        PeerKeyPackageClaimLedgerWriteResult::Inserted => Ok(()),
        PeerKeyPackageClaimLedgerWriteResult::Existing(existing)
            if existing.request_digest == record.request_digest
                && existing.key_package_use == record.key_package_use
                && existing.outcome == record.outcome =>
        {
            Ok(())
        }
        PeerKeyPackageClaimLedgerWriteResult::Existing(_) => {
            Err("relayed KeyPackage claim request id conflict".to_owned())
        }
    }
}

pub(crate) async fn capture_relayed_keypackage_claim_query(
    state: &AppState,
    destination_id: &str,
    request_body: &str,
    query: &PeerKeyPackagesClaimQueryResponseBody,
) -> Result<(), String> {
    let original: KeyPackagesClaimRequestBody =
        serde_json::from_str(request_body).map_err(|e| e.to_string())?;
    if original.requester_actor_id.is_some() {
        mls_keypackage_native::capture_source_result(state, &original, query)
            .await
            .map_err(|e| e.message)?;
        return Ok(());
    }
    query.validate_shape().map_err(|error| error.to_string())?;
    if matches!(
        query.state,
        PeerKeyPackagesClaimQueryState::Claimed | PeerKeyPackagesClaimQueryState::Consumed
    ) {
        let outcome = query
            .claim_outcome
            .as_ref()
            .ok_or_else(|| "claim query omitted its outcome".to_owned())?;
        capture_relayed_keypackage_claim_outcome(
            state,
            destination_id,
            request_body,
            &serde_json::to_string(outcome).map_err(|error| error.to_string())?,
        )
        .await?;
        if query.state == PeerKeyPackagesClaimQueryState::Claimed {
            return Ok(());
        }
        let request: KeyPackagesClaimRequestBody =
            serde_json::from_str(request_body).map_err(|error| error.to_string())?;
        let request_digest =
            arkret_canonical::canonical_sha256(&request).map_err(|error| error.to_string())?;
        let consume = query
            .consume_receipt
            .as_ref()
            .ok_or_else(|| "consumed claim query omitted its consume receipt".to_owned())?;
        consume.validate_shape().map_err(str::to_owned)?;
        let claim = outcome
            .claims
            .first()
            .filter(|_| outcome.claims.len() == 1)
            .ok_or_else(|| "consumed claim query has no unique claim".to_owned())?;
        let durable = &consume.recipient_durable_receipt;
        let recipient_matches = durable.recipient_actor_id == claim.actor_id
            && durable.recipient_endpoint == claim.endpoint
            && durable.authorization_event_id == claim.authorization_event_id
            && match &claim.endpoint {
                arkret_wire::EndpointId::AgentRuntime {
                    verification_method,
                } => {
                    request.target_agent_account_id.as_ref() == claim.actor_id.as_account_id()
                        && request.target_agent_verification_method.as_ref()
                            == Some(verification_method)
                        && request.target_agent_key_authorize_event_id.as_ref()
                            == Some(&claim.authorization_event_id)
                }
                arkret_wire::EndpointId::Device { .. }
                    if claim.actor_id.as_account_id().is_some() =>
                {
                    request.target_account_id.as_ref() == claim.actor_id.as_account_id()
                }
                arkret_wire::EndpointId::Device { .. } => {
                    request.target_actor_id.as_ref() == Some(&claim.actor_id)
                }
            };
        if consume.recipient_durable_receipt.claim_request_token != request.claim_request_token
            || consume.recipient_durable_receipt.recipient_id
                != outcome.claim_receipt.destination_id
            || consume.recipient_durable_receipt.claim_id.as_str() != claim.claim_id
            || consume.recipient_durable_receipt.keypackage_ref.as_str() != claim.keypackage_ref
            || !recipient_matches
            || durable.effective_scope != request.intended_scope
            || durable
                .effective_scope
                .canonical_mls_group_id()
                .ok()
                .as_ref()
                != Some(&request.mls_group_id)
            || durable.durable_at > consume.consumed_at
            || consume.consumed_at < outcome.claim_receipt.claimed_at
        {
            return Err("consumed claim query receipt binding mismatch".to_owned());
        }
        let consume_issuer = if let Some(target) = request
            .target_actor_id
            .as_ref()
            .and_then(arkret_wire::ActorId::as_realm_actor_id)
        {
            let method_did = consume
                .signature
                .kid
                .as_str()
                .split('#')
                .next()
                .ok_or_else(|| "consume receipt has no method controller".to_owned())?;
            let issuer = arkret_wire::Did::new(method_did.to_owned())
                .and_then(|did| arkret_wire::project_did_to_core_id(&did))
                .map_err(|error| error.to_string())?;
            let current =
                super::actor_delivery_station(state, request.target_actor_id.as_ref().unwrap())
                    .await
                    .map_err(|error| error.message)?;
            let located = crate::routing::realm_join::resolve_verified_authority_of_service(
                state,
                &target.realm_id,
                &current,
            )
            .await
            .map_err(|error| error.message)?;
            if !located
                .authority
                .authorizes_issuer_at(&issuer, None, consume.consumed_at)
                || !located.authority.authorizes_issuer_at(
                    &outcome.claim_receipt.destination_id,
                    outcome.claim_receipt.claim_authority_ref.as_ref(),
                    outcome.claim_receipt.claimed_at,
                )
            {
                return Err(
                    "consume and claim issuers are outside the verified Realm governance history"
                        .into(),
                );
            }
            issuer
        } else {
            consume.recipient_durable_receipt.recipient_id.clone()
        };
        crate::jws_verify::validate_verification_method_controller(
            consume_issuer.as_str(),
            consume.signature.kid.as_str(),
        )?;
        let signing_bytes = consume
            .canonical_signing_bytes()
            .map_err(|error| error.to_string())?;
        let key = crate::jws_verify::resolve_ed25519_pubkey_at(
            state,
            consume.signature.kid.as_str(),
            consume.consumed_at,
        )
        .await?;
        if !crate::routing::identity::device_signing::ed25519_verify(
            &key,
            &signing_bytes,
            consume.signature.signature.as_str(),
        ) {
            return Err("consumed claim query receipt signature invalid".to_owned());
        }
        let consume_value = serde_json::to_value(consume).map_err(|error| error.to_string())?;
        let outcome_value = serde_json::to_value(outcome).map_err(|error| error.to_string())?;
        let attached = state
            .mls_key_packages()
            .transition_peer_claim_consumed(
                request.service_binding.source_id.as_str(),
                request.claim_request_token.as_str(),
                &request_digest,
                &outcome_value,
                &consume_value,
                consume.consumed_at.as_millisecond(),
            )
            .await
            .map_err(|error| error.to_string())?;
        if attached.is_none() {
            let winner = state
                .mls_key_packages()
                .peer_claim(
                    request.service_binding.source_id.as_str(),
                    request.claim_request_token.as_str(),
                )
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| {
                    "consumed claim query could not reload its durable source ledger".to_owned()
                })?;
            if !consumed_query_source_winner_matches(
                &winner.state,
                &winner.request_digest,
                winner.consume_receipt.as_ref(),
                &request_digest,
                &consume_value,
            ) {
                return Err(
                    "consumed claim query conflicts with the durable source winner".to_owned(),
                );
            }
        }
        return Ok(());
    }
    let request: KeyPackagesClaimRequestBody =
        serde_json::from_str(request_body).map_err(|error| error.to_string())?;
    let request_digest =
        arkret_canonical::canonical_sha256(&request).map_err(|error| error.to_string())?;
    let terminal = query
        .terminal_receipt
        .as_ref()
        .ok_or_else(|| "terminal claim query omitted its signed receipt".to_owned())?;
    require_relay_source(state, &request).await?;
    if query.claim_request_token != request.claim_request_token
        || terminal.validate_shape().is_err()
        || terminal.claim_request_token != request.claim_request_token
        || terminal.request_digest.as_str() != request_digest
        || terminal.source_id != request.service_binding.source_id
        || terminal.destination_id != request.service_binding.destination_id
        || Some(terminal.terminal_state) != query.state.terminal_state()
    {
        return Err("terminal claim query binding mismatch".to_owned());
    }
    if query.state == PeerKeyPackagesClaimQueryState::ClosedMixed
        && (request.target_device_ids.len() == 1
            || request.target_agent_account_id.is_some()
            || request.target_keypackage_ref.is_some())
    {
        return Err("mixed terminal receipt for a single requested target".to_owned());
    }
    let method = terminal
        .signature
        .kid
        .as_str()
        .split_once('#')
        .ok_or_else(|| "terminal receipt lacks a signing method".to_owned())?
        .0;
    let issuer = arkret_wire::Did::new(method)
        .and_then(|did| arkret_wire::project_did_to_core_id(&did))
        .map_err(|error| error.to_string())?;
    if let Some(target) = request
        .target_actor_id
        .as_ref()
        .and_then(arkret_wire::ActorId::as_realm_actor_id)
    {
        let destination = arkret_wire::DidCoreId::new(destination_id).map_err(|e| e.to_string())?;
        let located = super::realm_join::resolve_verified_authority_of_service(
            state,
            &target.realm_id,
            &destination,
        )
        .await
        .map_err(|e| e.message)?;
        if !located.authority.authorizes_successor_at(
            &terminal.destination_id,
            &issuer,
            terminal.terminal_at,
        ) {
            return Err("terminal receipt lacks continuous recipient governance".into());
        }
    } else if issuer != terminal.destination_id || issuer.as_str() != destination_id {
        return Err("terminal receipt differs from fixed recipient Station".into());
    }
    let history =
        crate::routing::identity::agents::evidence::fetch_service_resolution(state, &issuer, None)
            .await
            .map_err(|_| "terminal issuer history unavailable".to_owned())?;
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(
        terminal, &issuer, &history,
    )
    .map_err(|e| e.to_string())?;
    let state_name = match query.state {
        PeerKeyPackagesClaimQueryState::ClaimFailed => "claim_failed",
        PeerKeyPackagesClaimQueryState::UnacceptedExpired => "unaccepted_expired",
        PeerKeyPackagesClaimQueryState::ClosedConsumed => "closed_consumed",
        PeerKeyPackagesClaimQueryState::ClosedInvalidated => "closed_invalidated",
        PeerKeyPackagesClaimQueryState::ClosedMixed => "closed_mixed",
        PeerKeyPackagesClaimQueryState::Expired => "expired",
        PeerKeyPackagesClaimQueryState::Revoked => "revoked",
        _ => return Err("non-terminal claim query cannot close relay".to_owned()),
    };
    if matches!(state_name, "expired" | "revoked") {
        let outcome = query.claim_outcome.as_ref().ok_or_else(|| {
            "terminal successful claim query omitted its claim outcome".to_owned()
        })?;
        let outcome_refs = outcome
            .claims
            .iter()
            .map(|claim| claim.keypackage_ref.as_str())
            .collect::<Vec<_>>();
        let terminal_refs = terminal.keypackage_refs.as_deref().ok_or_else(|| {
            "terminal successful claim receipt omitted KeyPackage refs".to_owned()
        })?;
        if !terminal_claim_coordinates_match(
            state_name,
            request.expires_at.as_millisecond(),
            terminal.terminal_at.as_millisecond(),
            terminal_refs.iter().map(String::as_str),
            outcome_refs,
        ) {
            return Err("terminal claim query receipt coordinates mismatch".to_owned());
        }
    }
    let terminal_receipt_value =
        serde_json::to_value(terminal).map_err(|error| error.to_string())?;
    let record = PeerKeyPackageClaimLedgerRecord {
        source_id: state.service_id().clone(),
        claim_request_token: request.claim_request_token.as_str().to_owned(),
        request_digest,
        key_package_use: "none".to_owned(),
        state: state_name.to_owned(),
        outcome: query
            .claim_outcome
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| error.to_string())?,
        consume_receipt: query
            .consume_receipt
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| error.to_string())?,
        terminal_receipt: Some(terminal_receipt_value.clone()),
        keypackage_id: None,
        claim_expires_at_unix_ms: Some(request.expires_at.as_millisecond()),
        expires_at: (request.expires_at + jiff::SignedDuration::from_mins(10)).as_second(),
        updated_at: now().as_second(),
    };
    if matches!(state_name, "expired" | "revoked") {
        let expected_outcome = record.outcome.as_ref().ok_or_else(|| {
            "terminal successful claim query omitted its claim outcome".to_owned()
        })?;
        if state
            .mls_key_packages()
            .transition_peer_claim_terminal(
                coland_services::events::PeerClaimTerminalTransitionCommand {
                    source_id: state.service_id(),
                    claim_request_token: request.claim_request_token.as_str(),
                    request_digest: &record.request_digest,
                    expected_outcome,
                    terminal_state: state_name,
                    terminal_receipt: &terminal_receipt_value,
                    now_unix_ms: now().as_millisecond(),
                },
            )
            .await
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Ok(());
        }
        if let Some(existing) = state
            .mls_key_packages()
            .peer_claim(state.service_id(), request.claim_request_token.as_str())
            .await
            .map_err(|error| error.to_string())?
        {
            if existing.request_digest == record.request_digest
                && existing.state == state_name
                && existing.outcome == record.outcome
                && existing.terminal_receipt.as_ref() == Some(&terminal_receipt_value)
            {
                return Ok(());
            }
            return Err("terminal claim query conflicts with durable source ledger".to_owned());
        }
    }
    match state
        .mls_key_packages()
        .store_peer_claim_terminal(&record)
        .await
        .map_err(|error| error.to_string())?
    {
        PeerKeyPackageClaimLedgerWriteResult::Inserted => Ok(()),
        PeerKeyPackageClaimLedgerWriteResult::Existing(existing)
            if claim_failed_source_winner_matches(&existing, &record) =>
        {
            Ok(())
        }
        PeerKeyPackageClaimLedgerWriteResult::Existing(_) => {
            Err("terminal claim query request id conflict".to_owned())
        }
    }
}

fn consumed_query_source_winner_matches(
    state: &str,
    stored_request_digest: &str,
    stored_consume_receipt: Option<&Value>,
    expected_request_digest: &str,
    expected_consume_receipt: &Value,
) -> bool {
    state == "consumed"
        && stored_request_digest == expected_request_digest
        && stored_consume_receipt == Some(expected_consume_receipt)
}

fn terminal_claim_coordinates_match<'a>(
    state: &str,
    request_expires_at_unix_ms: i64,
    terminal_at_unix_ms: i64,
    terminal_refs: impl IntoIterator<Item = &'a str>,
    outcome_refs: impl IntoIterator<Item = &'a str>,
) -> bool {
    terminal_refs.into_iter().eq(outcome_refs)
        && (state != "expired" || terminal_at_unix_ms >= request_expires_at_unix_ms)
}

fn claim_failed_source_winner_matches(
    stored: &PeerKeyPackageClaimLedgerRecord,
    expected: &PeerKeyPackageClaimLedgerRecord,
) -> bool {
    stored.request_digest == expected.request_digest
        && stored.key_package_use == "none"
        && matches!(
            expected.state.as_str(),
            "claim_failed"
                | "unaccepted_expired"
                | "closed_consumed"
                | "closed_invalidated"
                | "closed_mixed"
        )
        && stored.state == expected.state
        && stored.outcome.is_none()
        && stored.consume_receipt.is_none()
        && stored.keypackage_id.is_none()
        && stored.claim_expires_at_unix_ms == expected.claim_expires_at_unix_ms
        && stored.expires_at == expected.expires_at
        && stored.terminal_receipt == expected.terminal_receipt
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.keypackages.command.consume",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.keypackages.command.consume.v1"))]
async fn consume_keypackages(
    aa: AuthArgs,
    body: JsonBody<RecipientMlsDurableReceipt>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<KeyPackagesConsumeResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    if let Ok(native) = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>(
    ) {
        return crate::boxed_future(|| mls_keypackage_native::consume(state, native, &body)).await;
    }
    let session = aa.authenticated_session(state, req).await?;
    let durable_receipt = &body;
    let recipient_principal_id = durable_receipt
        .recipient_principal_id()
        .ok_or_else(|| AppError::param_invalid("durable recipient identity is incomplete"))?;
    if recipient_principal_id.as_str() != session.actor
        || durable_receipt.recipient_actor_id
            != crate::routing::identity::session_actor::validated_session_actor(state, &session)
                .await?
    {
        return Err(AppError::capability_denied(
            "durable recipient principal must match the calling principal",
        ));
    }
    if let Some(consume_receipt) =
        validate_recipient_durable_receipt(state, &session, &body).await?
    {
        return json_ok(consume_receipt);
    }
    let group_id = body
        .effective_scope
        .canonical_mls_group_id()
        .map_err(|error| AppError::schema_violation(error.to_string()))?
        .to_string();
    // Only a new consumption needs the current publication and lifecycle CAS.
    let record = state
        .mls_key_packages()
        .key_package_by_ref(durable_receipt.keypackage_ref.as_str())
        .await
        .map_err(|error| AppError::internal(format!("KeyPackage lookup failed: {error}")))?
        .ok_or_else(|| AppError::conflict("KeyPackage is missing or no longer claimable"))?;
    // Upload stores the controlling Account as the owner. The signed
    // recipient checked above remains the actual Device or Agent principal.
    let owner = local_keypackage_owner_account_id(state, &session).await?;
    if !keypackage_record_matches_consumer(&record, &body, &session, &owner) {
        return Err(AppError::capability_denied(
            "KeyPackage consume endpoint is not the published owner",
        ));
    }
    let lifecycle = record.lifecycle().map_err(AppError::internal)?;
    let reusable = matches!(
        lifecycle.reuse_policy,
        PersistedKeyPackageReusePolicy::LastResort { .. }
    );
    // A concurrent consumer can win between the Welcome lookup and this
    // read. The CAS below then recovers and compares its exact receipt.
    if !matches!(
        lifecycle.claim_state,
        PersistedKeyPackageClaimState::Claimed { .. }
            | PersistedKeyPackageClaimState::Consumed { .. }
    ) && !(reusable
        && matches!(
            lifecycle.claim_state,
            PersistedKeyPackageClaimState::Available
        ))
    {
        return Err(AppError::conflict(
            "KeyPackage has no active claim to consume",
        ));
    }
    let issuer_resolution =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await?;
    let consumed_at_datetime = now();
    let consumed_at_unix_ms = consumed_at_datetime.as_millisecond();
    let prepared_consume_receipt =
        build_keypackage_consume_receipt(state, &body, consumed_at_datetime)?;
    let Some(consumed) = state
        .mls_key_packages()
        .consume_key_package_claim(
            &record.id,
            &group_id,
            consumed_at_unix_ms,
            Some(coland_storage::MlsKeyPackageConsumeEvidence {
                request: &body,
                receipt: &prepared_consume_receipt,
                issuer_resolution: &issuer_resolution,
            }),
        )
        .await
        .map_err(mls_keypackage_upload::service_error)?
    else {
        let winner = state
            .mls_key_packages()
            .peer_claim_by_claim_id(body.claim_id.as_str())
            .await
            .map_err(|error| {
                AppError::internal(format!("concurrent consume winner lookup failed: {error}"))
            })?
            .filter(|ledger| {
                matches!(
                    ledger.state.as_str(),
                    "consumed" | "closed_consumed" | "closed_mixed"
                )
            })
            .and_then(|ledger| ledger.consume_receipt)
            .map(serde_json::from_value::<KeyPackageConsumeReceipt>)
            .transpose()
            .map_err(|error| {
                AppError::internal(format!("concurrent consume receipt invalid: {error}"))
            })?
            .ok_or_else(|| AppError::conflict("KeyPackage claim changed before consume"))?;
        return json_ok(recover_consume_response(state, &body, winner).await?);
    };
    if !reusable {
        state
            .projections()
            .mark_key_package_consumed(&consumed.id, consumed_at_unix_ms.div_euclid(1000));
    }
    // Wake both endpoints only once the winning recipient durably installed
    // the Call group. A queued Welcome or an Add alone is not installation.
    if let arkret_wire::ScopeRef::Call { parent_scope, .. } = &body.effective_scope
        && let Some(realm) = parent_scope.as_realm_scope()
    {
        let _ = state.publish_event_notification(crate::state::EventNotification {
            realm_id: realm.to_string(),
            kind: crate::state::EventNotificationKind::CallLeaseRefresh,
        });
    }
    json_ok(build_keypackage_consume_response(
        &issuer_resolution,
        prepared_consume_receipt,
    )?)
}

async fn validate_recipient_durable_receipt(
    state: &AppState,
    session: &SessionRecord,
    body: &RecipientMlsDurableReceipt,
) -> Result<Option<KeyPackagesConsumeResponseBody>, AppError> {
    let receipt = body;
    let recipient_principal_id = receipt
        .recipient_principal_id()
        .ok_or_else(|| AppError::param_invalid("durable recipient identity is incomplete"))?;
    if receipt.domain.as_str() != arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1
    {
        return Err(AppError::schema_violation(
            "invalid recipient durable receipt domain",
        ));
    }
    let signing_input = receipt.canonical_signing_bytes().map_err(|error| {
        AppError::internal(format!(
            "durable receipt signing transcript invalid: {error}"
        ))
    })?;
    verify_keypackage_consumer_signature(
        state,
        session,
        &recipient_principal_id,
        receipt,
        &receipt.signature,
        &signing_input,
    )
    .await?;
    receipt_matches_welcome_binding(state, body).await
}

/// Authenticate the exact claimant before disclosing the Welcome state.
/// An accepted consume is recovered from its frozen original, even if the
/// current binding later changes. ACK and consume are independent.
async fn receipt_matches_welcome_binding(
    state: &AppState,
    body: &RecipientMlsDurableReceipt,
) -> Result<Option<KeyPackagesConsumeResponseBody>, AppError> {
    let receipt = body;
    let mismatch = |detail: &str| {
        AppError::conflict(format!("KeyPackage consume: {detail}"))
            .with_rejection_code(arkret_wire::ReasonCode::KEYPACKAGE_WELCOME_BINDING_MISMATCH)
    };
    let claim_id = body.claim_id.as_str();
    let ledger = state
        .mls_key_packages()
        .peer_claim_by_claim_id(claim_id)
        .await
        .map_err(|error| AppError::internal(format!("consume claim ledger: {error}")))?
        .ok_or_else(keypackage_claim_unknown)?;
    if matches!(
        ledger.state.as_str(),
        "consumed" | "closed_consumed" | "closed_mixed"
    ) {
        let stored: KeyPackageConsumeReceipt = serde_json::from_value(
            ledger
                .consume_receipt
                .ok_or_else(keypackage_claim_unknown)?,
        )
        .map_err(|e| AppError::internal(format!("retained consume receipt: {e}")))?;
        let original = &stored.recipient_durable_receipt;
        if original.claim_id != receipt.claim_id
            || original.recipient_actor_id != receipt.recipient_actor_id
            || original.recipient_endpoint != receipt.recipient_endpoint
            || original.authorization_event_id != receipt.authorization_event_id
        {
            return Err(keypackage_claim_unknown());
        }
        return recover_consume_response(state, body, stored)
            .await
            .map(Some);
    }
    let outcome = ledger
        .outcome
        .map(serde_json::from_value::<KeyPackagesClaimResponseBody>)
        .transpose()
        .map_err(|error| AppError::internal(format!("stored claim outcome invalid: {error}")))?
        .ok_or_else(keypackage_claim_unknown)?;
    let record = outcome
        .claims
        .iter()
        .find(|record| record.claim_id == claim_id)
        .ok_or_else(keypackage_claim_unknown)?;
    if receipt.recipient_actor_id != record.actor_id
        || receipt.recipient_endpoint != record.endpoint
        || receipt.authorization_event_id != record.authorization_event_id
    {
        return Err(keypackage_claim_unknown());
    }
    let request = &record.claim_attestation;
    if matches!(
        ledger.state.as_str(),
        "closed_invalidated" | "unaccepted_expired"
    ) || receipt.recipient_id.as_str() != state.service_id()
        || receipt.recipient_id != outcome.claim_receipt.destination_id
        || receipt.claim_request_token != outcome.claim_receipt.claim_request_token
        || receipt.keypackage_ref.as_str() != record.keypackage_ref
        || receipt.effective_scope != request.intended_scope
        || receipt
            .effective_scope
            .canonical_mls_group_id()
            .ok()
            .as_ref()
            != Some(&request.mls_group_id)
    {
        return Err(mismatch("the receipt differs from the exact claim record"));
    }
    let binding = state
        .mls_key_packages()
        .claim_welcome_binding(claim_id)
        .await
        .map_err(|error| AppError::internal(format!("claim Welcome binding: {error}")))?
        .ok_or_else(|| {
            AppError::conflict("KeyPackage consume: Welcome binding is pending")
                .with_rejection_code(arkret_wire::ReasonCode::KEYPACKAGE_WELCOME_BINDING_PENDING)
        })?;
    if binding.source_id != ledger.source_id
        || binding.claim_request_token != ledger.claim_request_token
    {
        return Err(mismatch(
            "the Welcome binding belongs to a different claim request",
        ));
    }
    if receipt.welcome_ref.as_str() != binding.welcome_id
        || receipt.welcome_digest.as_str() != binding.welcome_digest
    {
        return Err(mismatch(
            "the receipt names another Welcome than the claim's",
        ));
    }
    let commit_ref = arkret_wire::EventId::new(binding.commit_event_ref.clone())
        .map_err(|error| AppError::internal(format!("stored Welcome Commit ref: {error}")))?;
    let commit = state
        .authority_commits()
        .committed_event(&commit_ref)
        .await
        .map_err(|error| AppError::internal(format!("Welcome Commit lookup: {error}")))?
        .ok_or_else(|| AppError::internal("the bound Welcome Commit is not committed"))?;
    let payload: arkret_models_crypto::MlsCommitPayload =
        serde_json::to_value(&commit.event.payload)
            .and_then(serde_json::from_value)
            .map_err(|error| {
                AppError::internal(format!("bound Welcome Commit payload: {error}"))
            })?;
    if receipt.mls_epoch != payload.next_epoch() {
        return Err(mismatch(
            "the receipt epoch is not the Welcome Commit's epoch",
        ));
    }
    if !arkret_wire::ProtocolTimeToleranceScenario::MlsClaimReplay.accepts_window(
        request.claimed_at,
        request.expires_at,
        commit.commit.committed_at,
    ) {
        return Err(mismatch(
            "the Add was not admitted within the original claim window",
        ));
    }
    Ok(None)
}

async fn verify_keypackage_consumer_signature(
    state: &AppState,
    session: &SessionRecord,
    owner: &arkret_wire::DidCoreId,
    consumer: &RecipientMlsDurableReceipt,
    signature: &KeyOperationSignature,
    signing_input: &[u8],
) -> Result<(), AppError> {
    let recipient_is_agent = matches!(
        consumer.recipient_endpoint,
        arkret_wire::EndpointId::AgentRuntime { .. }
    );
    if session.agent_session().is_some() != recipient_is_agent {
        return Err(AppError::capability_denied(
            "durable recipient signer branch must match the calling session",
        ));
    }
    match &consumer.recipient_endpoint {
        arkret_wire::EndpointId::Device {
            device_id: recipient_device_id,
        } => {
            if recipient_device_id.as_str() != session.require_human_device_id() {
                return Err(AppError::capability_denied(
                    "durable recipient device must match the calling session",
                ));
            }
            verify_device_keypackage_signature(
                state,
                owner,
                recipient_device_id.as_str(),
                consumer.authorization_event_id.as_str(),
                signature,
                signing_input,
            )
            .await
        }
        arkret_wire::EndpointId::AgentRuntime {
            verification_method: recipient_agent_verification_method,
        } => {
            let agent_key_authorize_event_id = &consumer.authorization_event_id;
            let recipient_agent_id = owner;
            if !matches!(session.session_grant.as_ref().map(|g| &g.holder_binding),
              Some(arkret_models_identity::session_credential::SessionGrantHolderBinding::AgentRuntime {verification_method,agent_key_authorization_ref,..})
                if verification_method == recipient_agent_verification_method && agent_key_authorization_ref == agent_key_authorize_event_id)
            {
                return Err(AppError::capability_denied(
                    "Agent consume differs from session authorization",
                ));
            }
            crate::routing::identity::auth::revalidate_agent_operation(state, session).await?;
            if signature.kid.as_str() != recipient_agent_verification_method.as_str()
                || !current_agent_key_authorization_matches_method(
                    state,
                    recipient_agent_id,
                    agent_key_authorize_event_id.as_str(),
                    recipient_agent_verification_method.as_str(),
                )
                .await
            {
                return Err(AppError::capability_denied(
                    "Agent consume authority is not current",
                ));
            }
            verify_agent_keypackage_batch(
                state,
                recipient_agent_id,
                agent_key_authorize_event_id.as_str(),
                signature,
                signing_input,
            )
            .await
            .map_err(|error| {
                if error == "device_signature_invalid" {
                    crate::app_error!(SignatureInvalid, "Agent consume signature rejected")
                } else {
                    AppError::capability_denied("Agent consume authority is not current")
                }
            })?;
            Ok(())
        }
    }
}

fn keypackage_record_matches_consumer(
    record: &coland_services::events::MlsKeyPackageState,
    body: &RecipientMlsDurableReceipt,
    session: &SessionRecord,
    owner: &arkret_wire::AccountId,
) -> bool {
    if record.owner_actor_id.as_account_id() != Some(owner) || session.actor != record.actor_id {
        return false;
    }
    match &body.recipient_endpoint {
        arkret_wire::EndpointId::Device { device_id } => {
            record.device_id.as_deref() == Some(device_id.as_str())
                && record.endpoint_verification_method.is_none()
                && record.device_authorize_event_id.as_deref()
                    == Some(body.authorization_event_id.as_str())
        }
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => {
            record.device_id.is_none()
                && record.endpoint_verification_method.as_deref()
                    == Some(verification_method.as_str())
                && record.agent_key_authorize_event_id.as_deref()
                    == Some(body.authorization_event_id.as_str())
        }
    }
}

fn build_keypackage_consume_response(
    history: &arkret_models_identity::AuthenticatedServiceResolution,
    receipt: KeyPackageConsumeReceipt,
) -> Result<KeyPackagesConsumeResponseBody, AppError> {
    // The projection carries exactly the key used to verify the original.
    let consume_signing_key =
        arkret_identity::keypackage_claim_receipt::verified_keypackage_consume_signing_key(
            &receipt,
            &history.service_id,
            history,
        )
        .map_err(|e| AppError::internal(format!("consume receipt signature: {e}")))?;
    Ok(KeyPackagesConsumeResponseBody {
        consume_receipt: arkret_models_crypto::KeyPackageConsumeReceiptProjection::from_receipt(
            &receipt,
        ),
        consume_signing_key,
    })
}

fn build_keypackage_consume_receipt(
    state: &AppState,
    body: &RecipientMlsDurableReceipt,
    consumed_at: Timestamp,
) -> Result<KeyPackageConsumeReceipt, AppError> {
    let verification_method = format!(
        "{}#station-signing",
        state.service_resolution_commitment().did
    );
    let mut receipt = KeyPackageConsumeReceipt {
        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1,
        )
        .expect("receipt domain is non-empty"),
        request_digest: consume_request_digest(body)?,
        recipient_durable_receipt: body.clone(),
        consumed_at,
        signature: KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(verification_method)
                .expect("service signing method is non-empty"),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA")
                .expect("placeholder signature is base64url"),
        },
    };
    let signing_input = receipt.canonical_signing_bytes().map_err(|error| {
        AppError::internal(format!(
            "consume receipt signing transcript invalid: {error}"
        ))
    })?;
    receipt.signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(state.station_signing_key().sign(&signing_input).to_bytes()),
    )
    .map_err(|error| AppError::internal(format!("consume receipt signature invalid: {error}")))?;
    Ok(receipt)
}

fn consume_request_digest(
    body: &RecipientMlsDurableReceipt,
) -> Result<arkret_wire::Hash, AppError> {
    let digest = arkret_models_crypto::keypackages_consume_request_digest(body)
        .map_err(|error| AppError::internal(format!("consume request digest failed: {error}")))?;
    arkret_wire::Hash::new(digest)
        .map_err(|error| AppError::internal(format!("consume request digest invalid: {error}")))
}

async fn recover_consume_response(
    state: &AppState,
    body: &RecipientMlsDurableReceipt,
    receipt: KeyPackageConsumeReceipt,
) -> Result<KeyPackagesConsumeResponseBody, AppError> {
    receipt
        .validate_shape()
        .map_err(|error| AppError::internal(format!("stored consume receipt shape: {error}")))?;
    if receipt.recipient_durable_receipt.recipient_id.as_str() != state.service_id()
        || receipt.request_digest != consume_request_digest(body)?
        || serde_json::to_value(&receipt.recipient_durable_receipt).map_err(|error| {
            AppError::internal(format!("stored durable receipt serialize: {error}"))
        })? != serde_json::to_value(body).map_err(|error| {
            AppError::internal(format!("request durable receipt serialize: {error}"))
        })?
    {
        return Err(
            AppError::conflict("consume replay differs from the durably accepted request")
                .with_rejection_code(arkret_wire::ReasonCode::KEYPACKAGE_ALREADY_CONSUMED),
        );
    }
    // Read only the frozen issuer evidence for the winning receipt.
    let binding = state
        .mls_key_packages()
        .claim_welcome_binding(body.claim_id.as_str())
        .await
        .map_err(|e| AppError::internal(format!("consume issuer lookup: {e}")))?
        .ok_or_else(|| AppError::conflict("consume original is missing"))?;
    let history = binding
        .consume_issuer_resolution
        .ok_or_else(|| AppError::conflict("consume signing history is missing"))?;
    let digest = arkret_canonical::canonical_sha256(&receipt)
        .map_err(|e| AppError::internal(format!("consume original: {e}")))?;
    if history.service_id.as_str() != state.service_id()
        || binding
            .consume_receipt_digest
            .as_ref()
            .map(|hash| hash.as_str())
            != Some(digest.as_str())
    {
        return Err(AppError::conflict(
            "consume original and signing history disagree",
        ));
    }
    build_keypackage_consume_response(&history, receipt)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.keypackages.command.revoke",
        tags("mls.rs")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.keypackages.command.revoke.v1"))]
async fn revoke_keypackages(
    aa: AuthArgs,
    body: JsonBody<KeyPackagesRevokeRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<KeyPackagesRevokeResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    body.validate_shape().map_err(AppError::param_invalid)?;
    if let Ok(native) = depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>(
    ) {
        if body.endpoint.device_id() != Some(&native.authority.device_id) {
            return Err(AppError::capability_denied(
                "KeyPackage revoke must name the authenticated Device",
            ));
        }
        let result = state
            .mls_key_packages()
            .revoke_for_endpoint(
                &body,
                coland_storage::MlsKeyPackageRevokeSigner::Managed {
                    authority: &native.authority,
                    scope: &native.metadata.effective_scope,
                    expires_at: native.transport_expires_at,
                },
            )
            .await
            .map_err(mls_keypackage_upload::service_error)?;
        let ids = result
            .records
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        state.projections().mark_key_packages_revoked(&ids);
        return json_ok(result.outcome);
    }
    let session = aa.authenticated_session(state, req).await?;
    if session.agent_session().is_some() {
        let principal_id = mls_keypackage_upload::authenticated_agent_endpoint(
            &session,
            &body.endpoint,
            body.agent_key_authorize_event_id.as_ref(),
        )?;
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal_id,
            state.service_core_id().clone(),
        ));
        let controller = arkret_wire::ActorId::account(
            local_keypackage_owner_account_id(state, &session).await?,
        );
        let result = state
            .mls_key_packages()
            .revoke_for_endpoint(
                &body,
                coland_storage::MlsKeyPackageRevokeSigner::Agent {
                    actor: &actor,
                    controller: &controller,
                },
            )
            .await
            .map_err(mls_keypackage_upload::service_error)?;
        let ids = result
            .records
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        state.projections().mark_key_packages_revoked(&ids);
        return json_ok(result.outcome);
    }
    if session.account_pk.is_none() {
        return Err(AppError::capability_denied(
            "KeyPackage revoke requires a real Account Device signer",
        ));
    }
    let session_owner_account_id = local_keypackage_owner_account_id(state, &session).await?;
    let device_id = body
        .endpoint
        .device_id()
        .ok_or_else(|| {
            AppError::capability_denied("Device session cannot revoke Agent KeyPackages")
        })?
        .to_string();
    if device_id.as_str() != session.require_human_device_id() {
        return Err(AppError::capability_denied(
            "device_id must match the calling session",
        ));
    }
    let selector =
        crate::routing::identity::device_generation::active_device_revocation_gate_selector(
            state,
            &session.actor,
            &device_id,
        )
        .await
        .map_err(|_| AppError::capability_denied("KeyPackage Device is unavailable"))?;
    if selector.principal_id != session_owner_account_id.principal_id
        || selector.station_id != session_owner_account_id.station_id
    {
        return Err(AppError::capability_denied(
            "KeyPackage Device belongs to another account",
        ));
    }
    let result = state
        .mls_key_packages()
        .revoke_for_endpoint(
            &body,
            coland_storage::MlsKeyPackageRevokeSigner::Session(&selector),
        )
        .await
        .map_err(mls_keypackage_upload::service_error)?;
    let ids = result
        .records
        .into_iter()
        .map(|row| row.id)
        .collect::<Vec<_>>();
    state.projections().mark_key_packages_revoked(&ids);
    json_ok(result.outcome)
}

/// The governance binding of the Event that made `current` the scope's
/// current group: its accepted Genesis or winning Commit. It is read from the
/// exact committed Event, never restated in the typed current.
pub(crate) async fn current_mls_group_binding(
    state: &AppState,
    current: &arkret_wire::MlsGroupValue,
) -> Result<arkret_models_crypto::MlsGovernanceBindingPayload, AppError> {
    let event = state
        .event_queries()
        .canonical_event(current.current_mls_commit_event_ref.as_str())
        .await
        .map_err(|error| AppError::internal(format!("current MLS Event lookup: {error}")))?
        .ok_or_else(|| AppError::internal("the current MLS group Event is unavailable"))?;
    let binding = event
        .envelope
        .get("payload")
        .and_then(payload_fields::governance_binding)
        .cloned()
        .ok_or_else(|| AppError::internal("the current MLS Event has no governance binding"))?;
    serde_json::from_value(binding)
        .map_err(|error| AppError::internal(format!("current MLS governance binding: {error}")))
}

// ── helpers ───────────────────────────────────────────────────────────

async fn keypackage_device_revocation_gate(
    state: &AppState,
    actor_id: &str,
    device_id: &str,
    device_authorize_event_id: Option<&str>,
) -> Result<Option<coland_storage::DeviceRevocationGateSelector>, AppError> {
    let Some(device_authorize_event_id) = device_authorize_event_id else {
        return Ok(None);
    };
    let selector =
        crate::routing::identity::device_generation::active_device_revocation_gate_selector(
            state, actor_id, device_id,
        )
        .await
        .map_err(|_| {
            crate::app_error!(
                InvalidRequest,
                "KeyPackage device authorization is unavailable",
            )
        })?;
    if selector.authorization_ref.event_id.as_str() != device_authorize_event_id {
        return Err(crate::app_error!(
            InvalidRequest,
            "KeyPackage device authorization is not current",
        ));
    }
    Ok(Some(selector))
}

/// A published KeyPackage names exactly the active registry suite its bytes
/// declare (encryption-and-audit §2.1). An unregistered or reserved suite, a
/// second advertised suite, or an outer label that differs from the bytes is
/// `unsupported_ciphersuite`; nothing is tried in turn or rewritten locally.
fn validate_keypackage_ciphersuite(
    entry: &KeyPackageUploadEntry,
    key_package_bytes: &[u8],
) -> Result<(), &'static str> {
    if arkret_mls::author_leaf_from_key_package_bytes(key_package_bytes, 0).is_err() {
        return Err("key_package_invalid");
    }
    let declared = arkret_mls::keypackage_ciphersuite_canonical_id(key_package_bytes)
        .map_err(|_| arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE)?;
    if entry.cipher_suites.len() != 1
        || entry.cipher_suites[0] != declared
        || !arkret_wire::MLS_CIPHERSUITES
            .iter()
            .any(|suite| suite.canonical_id == declared && suite.status == "active")
    {
        return Err(arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE);
    }
    Ok(())
}

fn validate_capabilities(capabilities: &[String]) -> Result<Vec<String>, String> {
    let capabilities_ref = capabilities.iter().map(String::as_str).collect::<Vec<_>>();
    arkret_models_crypto::validate_advertised_keypackage_capabilities(&capabilities_ref)
        .map_err(|_| "capabilities_invalid".to_owned())?;
    Ok(capabilities.to_vec())
}

fn decode_key_package(encoded: &str) -> Result<Vec<u8>, String> {
    arkret_canonical::base64url_decode(encoded)
        .map_err(|_| "key_package_invalid_b64".to_owned())
        .and_then(|bytes| {
            if bytes.is_empty() {
                Err("key_package_empty".to_owned())
            } else {
                Ok(bytes)
            }
        })
}

async fn verify_agent_keypackage_batch(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    authorize_event_id: &str,
    signature: &KeyOperationSignature,
    signing_input: &[u8],
) -> Result<(), String> {
    let authorized_key =
        current_agent_keypackage_authorized_key(state, principal, authorize_event_id).await?;
    let verification_method = authorized_key.verification_method.as_str();
    let expected_public_key_digest = authorized_key.public_key_digest.as_str();
    let public_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(authorized_key.public_key.key.as_str())
        .map_err(|_| "claim_generation_mismatch".to_owned())?
        .as_slice()
        .try_into()
        .map_err(|_| "claim_generation_mismatch".to_owned())?;
    // `from_event` already validates the four-field Agent key and computes
    // its digest from these raw bytes. Its projection deliberately omits
    // `kid`, so passing it back through the full wire-key parser fails.
    if arkret_canonical::sha256_digest(public_key) != expected_public_key_digest
        || signature.kid.as_str() != verification_method
        || signature
            .signature_algorithm
            .as_ref()
            .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
    {
        return Err("claim_generation_mismatch".to_owned());
    }
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &public_key,
        verification_method,
        signing_input,
        signature,
    )
    .map_err(|_| "device_signature_invalid".to_owned())
}

async fn current_agent_keypackage_authorized_key(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    authorize_event_id: &str,
) -> Result<arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey, String> {
    if !current_agent_key_authorization_matches(state, principal, authorize_event_id).await {
        return Err("claim_generation_mismatch".to_owned());
    }
    let accepted = state
        .event_queries()
        .accepted_event(authorize_event_id)
        .await
        .map_err(|_| "claim_generation_mismatch".to_owned())?
        .ok_or_else(|| "claim_generation_mismatch".to_owned())?;
    let event = serde_json::from_value::<arkret_wire::Event>(accepted.envelope)
        .map_err(|_| "claim_generation_mismatch".to_owned())?;
    if event.kind != arkret_wire::EventKind::AgentKeyAuthorize
        || event
            .actor_id
            .require_signing_principal_id()
            .map_err(|error| error.to_string())?
            .as_str()
            != principal.as_str()
    {
        return Err("claim_generation_mismatch".to_owned());
    }
    let authorized_key =
        arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
            &event,
        )
        .map_err(|_| "claim_generation_mismatch".to_owned())?;
    if authorized_key.agent_key_authorize_event_id.as_str() != authorize_event_id
        || authorized_key.agent_id != *principal
    {
        return Err("claim_generation_mismatch".to_owned());
    }
    Ok(authorized_key)
}

async fn validate_agent_keypackage_leaf(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    authorize_event_id: &str,
    key_package_bytes: &[u8],
) -> Result<(), String> {
    let binding =
        current_agent_keypackage_authorized_key(state, principal, authorize_event_id).await?;
    let public_key = URL_SAFE_NO_PAD
        .decode(binding.public_key.key.as_str())
        .map_err(|_| "claim_generation_mismatch".to_owned())?;
    let owner = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        principal.clone(),
        state.service_core_id(),
    ));
    validate_actor_keypackage_leaf(&owner, &public_key, key_package_bytes)
}

/// The KeyPackage LeafNode must carry the owner's exact v1 BasicCredential,
/// `UTF8(RFC8785_JCS(actor_id))` of the complete ActorId (never a collapsed
/// principal, DID or device id), and be signed by the owner's authorized key
/// (encryption-and-audit §2.1).
fn validate_actor_keypackage_leaf(
    owner: &arkret_wire::ActorId,
    public_key: &[u8],
    key_package_bytes: &[u8],
) -> Result<(), String> {
    let expected_identity = arkret_models_crypto::mls_basic_credential_identity(owner)
        .map_err(|_| "claim_generation_mismatch".to_owned())?;
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(key_package_bytes, 0)
        .map_err(|_| "key_package_invalid".to_owned())?;
    match leaf.credential {
        arkret_mls::AuthorLeafCredential::Basic { identity }
            if identity.as_slice() == expected_identity.as_slice() => {}
        _ => return Err("claim_generation_mismatch".to_owned()),
    }
    if leaf.signature_key.as_slice() != public_key {
        return Err("claim_generation_mismatch".to_owned());
    }
    Ok(())
}

async fn validate_device_keypackage_leaf(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    device_id: &str,
    key_package_bytes: &[u8],
) -> Result<(), String> {
    let device = crate::routing::identity::device_signing::current_device_identity(
        state,
        principal.as_str(),
        device_id,
    )
    .await
    .map_err(|_| "claim_generation_mismatch".to_owned())?
    .ok_or_else(|| "claim_generation_mismatch".to_owned())?;
    if device.verification_state != "verified" || device.revoked_at.is_some() {
        return Err("claim_generation_mismatch".to_owned());
    }
    let device_public_key = device
        .payload
        .get("device_public_key_did")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "claim_generation_mismatch".to_owned())?;
    let verifying_key = crate::routing::identity::device_signing::decode_ed25519_key(
        device_public_key,
        "multibase",
    )
    .map_err(|_| "claim_generation_mismatch".to_owned())?;
    let owner = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        principal.clone(),
        state.service_core_id(),
    ));
    validate_actor_keypackage_leaf(&owner, &verifying_key.to_bytes(), key_package_bytes)
}

async fn verify_device_keypackage_signature(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    device_id: &str,
    authorization_event_id: &str,
    signature: &KeyOperationSignature,
    signing_input: &[u8],
) -> Result<(), AppError> {
    let device = crate::routing::identity::device_signing::current_device_identity(
        state,
        principal.as_str(),
        device_id,
    )
    .await
    .map_err(|error| AppError::internal(error.to_string()))?
    .filter(|device| device.verification_state == "verified" && device.revoked_at.is_none())
    .ok_or_else(|| {
        crate::app_error!(EndpointRevokedOrFenced, "consume requires an active device")
            .with_rejection_code(arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED)
    })?;
    if device
        .payload
        .get("device_authorize_event_id")
        .and_then(Value::as_str)
        != Some(authorization_event_id)
    {
        return Err(AppError::capability_denied(
            "consume must match the current device authorization",
        ));
    }
    let device_public_key = device
        .payload
        .get("device_public_key_did")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::param_invalid("authorized device signing key is unavailable"))?;
    if !crate::routing::identity::device_signature_kid_points_to_device_key(
        signature.kid.as_str(),
        principal.as_str(),
        device_public_key,
    ) {
        return Err(AppError::schema_violation(
            "KeyPackage signature kid does not point to the authorized device key",
        ));
    }
    let verifying_key = crate::routing::identity::device_signing::decode_ed25519_key(
        device_public_key,
        "multibase",
    )
    .map_err(|error| AppError::param_invalid(format!("device signing key is invalid: {error}")))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &verifying_key.to_bytes(),
        signature.kid.as_str(),
        signing_input,
        signature,
    )
    .map_err(|_| crate::app_error!(SignatureInvalid, "device_signature_invalid"))
}

fn required_capability_set(capabilities: &[String]) -> Result<BTreeSet<String>, AppError> {
    let capabilities_ref = capabilities.iter().map(String::as_str).collect::<Vec<_>>();
    arkret_models_crypto::validate_required_keypackage_capabilities(
        &capabilities_ref,
        &capabilities_ref,
    )
    .map_err(|_| AppError::param_invalid("required_capabilities is invalid or unsupported"))?;
    Ok(capabilities.iter().cloned().collect())
}

fn capabilities_satisfy(published: &[String], required: &BTreeSet<String>) -> bool {
    let published: BTreeSet<_> = published.iter().cloned().collect();
    required.is_subset(&published)
}

async fn current_agent_keypackage_trust_binding(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
) -> Result<Option<KeyPackageTrustBinding>, AppError> {
    let Some(agent) = state
        .agent_principals()
        .agent(principal.as_str())
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
    else {
        return Ok(None);
    };
    if agent.state != AgentLifecycleState::Active {
        return Err(crate::app_error!(
            FailedPrecondition,
            "Agent must be active before publishing or claiming a KeyPackage",
        )
        .with_internal_reason("claim_generation_mismatch"));
    }
    let event_ref = agent.authorized_event_ref.as_deref().ok_or_else(|| {
        crate::app_error!(
            FailedPrecondition,
            "Agent has no accepted key authorization",
        )
        .with_internal_reason("claim_generation_mismatch")
    })?;
    let verification_method = agent
        .authorized_verification_method
        .as_deref()
        .ok_or_else(|| {
            crate::app_error!(FailedPrecondition, "Agent key authorization is incomplete",)
                .with_internal_reason("claim_generation_mismatch")
        })?;
    // Use the same typed, committed PCR cut as direct Agent submissions.
    // key_authorize binds the runtime method under public_key. The Agent is
    // the actor, while the accountable controller executes the authorization.
    let invalid = || {
        crate::app_error!(
            FailedPrecondition,
            "Agent key authorization does not match current accepted state",
        )
        .with_internal_reason("claim_generation_mismatch")
    };
    let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        principal.clone(),
        state.service_core_id(),
    ));
    let method = arkret_wire::DidUrl::new(verification_method).map_err(|_| invalid())?;
    let (_, current) =
        crate::routing::identity::current_signer_evidence::current_agent_endpoint_key(
            state, &actor, &method,
        )
        .await
        .map_err(|_| invalid())?;
    if current.event_id.as_str() != event_ref {
        return Err(invalid());
    }
    let accepted = state
        .authority_commits()
        .committed_event(&current.event_id)
        .await
        .map_err(|error| {
            AppError::internal(format!("Agent key authorization lookup failed: {error}"))
        })?
        .ok_or_else(invalid)?;
    let event = &accepted.event;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            event,
        )
        .map_err(|_| invalid())?;
    let controller = event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or_else(invalid)?;
    if accepted.commit.commit_id != current.commit_id
        || accepted.commit.stream_ref != current.stream_ref
        || accepted.commit.stream_position != current.stream_position
        || accepted.commit.event_ref != current.event_id
        || event.event_id != current.event_id
        || event.actor_id != actor
        || payload.agent_id != *principal
        || payload.public_key.verification_method != method
        || payload.accountable_principal_id != controller.principal_id
        || controller.principal_id.as_str() != agent.controller_principal_id
        || controller.station_id != state.service_core_id()
        || payload
            .expires_at
            .is_some_and(|expires_at| expires_at <= now())
    {
        return Err(invalid());
    }
    Ok(Some(KeyPackageTrustBinding::agent_key_authorize(
        event_ref.to_owned(),
    )))
}

pub(crate) async fn current_agent_key_authorization_matches(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    authorize_event_id: &str,
) -> bool {
    current_agent_keypackage_trust_binding(state, principal)
        .await
        .ok()
        .flatten()
        .and_then(|binding| binding.agent_key_authorize_event_id)
        .as_deref()
        == Some(authorize_event_id)
}

pub(crate) async fn current_agent_key_authorization_matches_method(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    authorize_event_id: &str,
    verification_method: &str,
) -> bool {
    if !current_agent_key_authorization_matches(state, principal, authorize_event_id).await {
        return false;
    }
    state
        .agent_principals()
        .agent(principal.as_str())
        .await
        .ok()
        .flatten()
        .and_then(|agent| agent.authorized_verification_method)
        .as_deref()
        == Some(verification_method)
}

async fn current_keypackage_trust_binding(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    device_id: &str,
) -> Result<KeyPackageTrustBinding, AppError> {
    if let Some(binding) = current_agent_keypackage_trust_binding(state, principal).await? {
        return Ok(binding);
    }
    let device = crate::routing::identity::device_signing::current_device_identity(
        state,
        principal.as_str(),
        device_id,
    )
    .await
    .map_err(|error| AppError::internal(error.to_string()))?
    .ok_or_else(|| {
        crate::app_error!(
            FailedPrecondition,
            "accepted device authorization is required for KeyPackage publish",
        )
        .with_internal_reason("claim_generation_mismatch")
    })?;
    device_authorize_trust_binding(&device).ok_or_else(|| {
        crate::app_error!(
            FailedPrecondition,
            "accepted device authorization is required for KeyPackage publish",
        )
        .with_internal_reason("claim_generation_mismatch")
    })
}

async fn current_keypackage_claim_trust_selector(
    state: &AppState,
    principal: &arkret_wire::DidCoreId,
    target_device_ids: &BTreeSet<String>,
    claim: Option<&KeyPackagesClaimRequestBody>,
) -> Result<KeyPackageTrustSelector, AppError> {
    if let Some(binding) = current_agent_keypackage_trust_binding(state, principal).await? {
        if let Some(claim) = claim
            && let Some(realm) = claim.intended_scope.realm_id()
        {
            // Sidecar admission uses the owner's confirmed roster and the
            // exact authorized endpoint. An Agent awaiting Add cannot yet
            // have a joined MemberState in that private Realm. Allocation
            // rechecks this same claim under the storage transaction locks.
            if let Some(allowed) = state
                .authority_commits()
                .personal_keypackage_claim_allowed(claim)
                .await
                .map_err(mls_keypackage_native::claim_error)?
            {
                if !allowed
                    || claim.claim_purpose != PeerKeyPackageClaimPurpose::RealmMembership
                    || claim.target_agent_account_id.as_ref().is_none_or(|agent| {
                        &agent.principal_id != principal
                            || agent.station_id.as_str() != state.service_id()
                    })
                {
                    return Err(peer_claim_failed());
                }
                return Ok(KeyPackageTrustSelector::Principal(binding));
            }
            let realm_id = realm.as_str();
            let agent = state
                .agent_principals()
                .agent(principal.as_str())
                .await
                .map_err(|error| AppError::internal(error.to_string()))?
                .ok_or_else(|| {
                    crate::app_error!(FailedPrecondition, "Agent membership is unavailable",)
                        .with_internal_reason("claim_generation_mismatch")
                })?;
            crate::routing::identity::agent_pcr::validate_effective_agent_realm_membership(
                state,
                &agent,
                realm_id,
                now(),
            )
            .await
            .map_err(|error| {
                tracing::warn!(agent_id = %principal, %realm_id, error = %error,
                    "Agent KeyPackage claim rejected by effective membership");
                crate::app_error!(FailedPrecondition, "Agent is not an effective Realm member",)
                    .with_internal_reason("claim_generation_mismatch")
            })?;
        }
        return Ok(KeyPackageTrustSelector::Principal(binding));
    }
    let mut bindings = BTreeMap::new();
    if target_device_ids.is_empty() {
        for device in crate::routing::identity::device_signing::current_device_identities(
            state,
            principal.as_str(),
        )
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        {
            if let Some(binding) = device_authorize_trust_binding(&device) {
                bindings.insert(device.device_id, binding);
            }
        }
    } else {
        for device_id in target_device_ids {
            if let Some(device) = crate::routing::identity::device_signing::current_device_identity(
                state,
                principal.as_str(),
                device_id,
            )
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
                && let Some(binding) = device_authorize_trust_binding(&device)
            {
                bindings.insert(device_id.clone(), binding);
            }
        }
    }
    Ok(KeyPackageTrustSelector::PerDevice(bindings))
}

fn device_authorize_trust_binding(
    device: &coland_services::identity::DeviceIdentity,
) -> Option<KeyPackageTrustBinding> {
    if device.revoked_at.is_some() || device.verification_state != "verified" {
        return None;
    }
    device
        .payload
        .get("device_authorize_event_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|event_id| KeyPackageTrustBinding::device_authorize(event_id.to_owned()))
}

/// Whether `actor_id` currently has a KeyPackage that the canonical Realm
/// membership admission path can actually claim.
///
/// This intentionally reuses the same accepted-device trust
/// selector and capability-subset rules as `claim_keypackages_for_request`.
/// Merely having an untrusted or capability-incomplete KeyPackage row is not
/// sufficient for the Agent `leave -> join` carve-out in actor.md
/// section 3.3 / realm-and-space.md section 2.7.
pub(crate) async fn has_claimable_realm_membership_keypackage(
    state: &AppState,
    actor_id: &str,
    intended_realm_id: &str,
) -> bool {
    let Ok(principal) = arkret_wire::DidCoreId::new(actor_id.to_owned()) else {
        return false;
    };
    let target_device_ids = BTreeSet::new();
    // This is the admission preflight for the membership transition which
    // establishes the Agent's effective Realm membership. Requiring that
    // membership inside the trust selector would make the first join
    // impossible. The accepted Agent-key authorization is still checked
    // here, and the KeyPackage's Realm binding is checked below; actual claim
    // paths continue to pass the full claim and recheck effective
    // membership at commit time.
    let Ok(trust_selector) =
        current_keypackage_claim_trust_selector(state, &principal, &target_device_ids, None).await
    else {
        return false;
    };
    let required_capabilities = arkret_models_crypto::ACTIVE_KEYPACKAGE_CAPABILITIES
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<BTreeSet<_>>();
    let now_secs = now().as_second();
    state
        .projections()
        .mls_key_package_records()
        .iter()
        .any(|keypackage| {
            (ordinary_keypackage_is_available(keypackage)
                || last_resort_matches_realm(keypackage, intended_realm_id))
                && keypackage_matches_claim(
                    keypackage,
                    actor_id,
                    &target_device_ids,
                    &trust_selector,
                    now_secs,
                    &required_capabilities,
                )
        })
}

fn ordinary_keypackage_is_available(keypackage: &MlsKeyPackageRow) -> bool {
    keypackage.lifecycle().is_ok_and(|lifecycle| {
        matches!(
            lifecycle.reuse_policy,
            PersistedKeyPackageReusePolicy::SingleUse
        ) && matches!(
            lifecycle.claim_state,
            PersistedKeyPackageClaimState::Available
        )
    })
}

fn keypackage_matches_claim(
    kp: &MlsKeyPackageRow,
    actor_id: &str,
    target_device_ids: &BTreeSet<String>,
    trust_selector: &KeyPackageTrustSelector,
    now_secs: i64,
    required_capabilities: &BTreeSet<String>,
) -> bool {
    kp.actor_id == actor_id
        && (target_device_ids.is_empty()
            || kp
                .device_id
                .as_ref()
                .is_some_and(|device_id| target_device_ids.contains(device_id)))
        && kp.lifecycle().is_ok_and(|lifecycle| {
            matches!(
                lifecycle.claim_state,
                PersistedKeyPackageClaimState::Available
                    | PersistedKeyPackageClaimState::Claimed { .. }
            )
        })
        && trust_selector.matches_keypackage(kp)
        && kp.lifetime_not_after > now_secs
        && capabilities_satisfy(&kp.capabilities, required_capabilities)
}

fn last_resort_matches_realm(kp: &MlsKeyPackageRow, intended_realm_id: &str) -> bool {
    kp.lifecycle().is_ok_and(|lifecycle| {
        matches!(
            lifecycle.reuse_policy,
            PersistedKeyPackageReusePolicy::LastResort { ref bound_realm_id }
                if bound_realm_id
                    .as_ref()
                    .map(RealmId::as_str)
                    .is_none_or(|realm_id| realm_id == intended_realm_id)
        ) && matches!(
            lifecycle.claim_state,
            PersistedKeyPackageClaimState::Available
        )
    })
}

async fn keypackage_claim_record(
    state: &AppState,
    record: &MlsKeyPackageRow,
    request: &KeyPackagesClaimRequestBody,
    receipt: &PeerKeyPackageClaimReceipt,
) -> Result<KeyPackageClaimRecord, AppError> {
    if record.device_authorize_event_id.is_none() && record.agent_key_authorize_event_id.is_none() {
        return Err(AppError::capability_denied(
            "retired pairwise KeyPackage cannot be claimed",
        ));
    }
    let owner = &record.owner_actor_id;
    let actor_id = if record.agent_key_authorize_event_id.is_some() {
        let principal_id = arkret_wire::DidCoreId::new(record.actor_id.clone())
            .map_err(|_| peer_claim_failed())?;
        let controller_account = owner.as_account_id().ok_or_else(peer_claim_failed)?;
        let agent_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal_id.clone(),
            controller_account.station_id.clone(),
        ));
        let agent =
            crate::routing::identity::agent_pcr::agent_record_for_actor(state, &agent_actor)
                .await?
                .ok_or_else(peer_claim_failed)?;
        let controller =
            crate::routing::identity::agent_pcr::agent_controller_account(state, &agent).await?;
        if &controller != controller_account
            || request.target_account_id.is_some()
            || request.target_actor_id.is_some()
            || request.target_agent_account_id.as_ref() != agent_actor.as_account_id()
        {
            return Err(peer_claim_failed());
        }
        agent_actor
    } else {
        let target_matches = if let Some(bot) = owner.as_realm_actor_id() {
            request.target_actor_id.as_ref() == Some(owner)
                && record.actor_id == bot.bot_id.as_str()
                && request.target_account_id.is_none()
                && request.target_agent_account_id.is_none()
        } else {
            request.target_account_id.as_ref() == owner.as_account_id()
                && owner.require_signing_principal_id()?.as_str() == record.actor_id
                && request.target_actor_id.is_none()
                && request.target_agent_account_id.is_none()
        };
        if !target_matches {
            return Err(peer_claim_failed());
        }
        owner.clone()
    };
    let trust_binding = Some(trust_binding_from_row(record)?);
    let (device_id, agent_verification_method) = if trust_binding
        .as_ref()
        .and_then(|binding| binding.agent_key_authorize_event_id.as_ref())
        .is_some()
    {
        let principal_id = actor_id.require_signing_principal_id()?;
        let agent = state
            .agent_principals()
            .agent(principal_id.as_str())
            .await
            .map_err(|error| AppError::internal(format!("target Agent lookup failed: {error}")))?
            .ok_or_else(|| AppError::internal("target Agent projection is unavailable"))?;
        let method = agent
            .authorized_verification_method
            .ok_or_else(|| AppError::internal("target Agent verification method is unavailable"))?;
        let method = arkret_wire::DidUrl::new(method).map_err(|error| {
            AppError::internal(format!("target Agent verification method invalid: {error}"))
        })?;
        (None, Some(method))
    } else {
        (
            record
                .device_id
                .clone()
                .map(arkret_wire::DeviceId::new)
                .transpose()
                .map_err(|error| AppError::internal(format!("invalid device_id: {error}")))?,
            None,
        )
    };
    let keypackage = URL_SAFE_NO_PAD.encode(&record.key_package_bytes);
    let claim_id = format!("ak:keypackage_claim:{}", uuid::Uuid::now_v7());
    let endpoint = match (&device_id, &agent_verification_method) {
        (Some(device_id), None) => arkret_wire::EndpointId::Device {
            device_id: device_id.clone(),
        },
        (None, Some(method)) => arkret_wire::EndpointId::AgentRuntime {
            verification_method: method.clone(),
        },
        _ => return Err(peer_claim_failed()),
    };
    let authorization = record
        .device_authorize_event_id
        .as_ref()
        .or(record.agent_key_authorize_event_id.as_ref())
        .ok_or_else(peer_claim_failed)?;
    let requester = request
        .requester_actor_id
        .clone()
        .or_else(|| {
            request
                .requester_account_id
                .clone()
                .map(arkret_wire::ActorId::account)
        })
        .ok_or_else(peer_claim_failed)?;
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(&record.key_package_bytes, 0)
        .map_err(|_| peer_claim_failed())?;
    let claim_attestation = arkret_models_crypto::KeyPackageClaimAttestation {
        endpoint_bundle_ref: arkret_mls::endpoint_bundle_ref_from_key_package_bytes(
            &record.key_package_bytes,
        )
        .map_err(|_| peer_claim_failed())?,
        leaf_allocation_digest: request
            .leaf_allocation
            .as_ref()
            .map(|a| {
                arkret_canonical::canonical_sha256(a)
                    .map_err(|_| peer_claim_failed())
                    .and_then(|digest| Hash::new(digest).map_err(|_| peer_claim_failed()))
            })
            .transpose()?,
        issuer_station_id: receipt.destination_id.clone(),
        source_station_id: receipt.source_id.clone(),
        claim_request_token: request.claim_request_token.clone(),
        request_digest: receipt.request_digest.clone(),
        claim_id: arkret_wire::KeypackageClaimId::new(claim_id.clone())
            .map_err(|_| peer_claim_failed())?,
        intended_scope: request.intended_scope.clone(),
        mls_group_id: request.mls_group_id.clone(),
        target_membership_commit_id: request.target_membership_commit_id.clone(),
        requester_actor_id: requester,
        actor_id: actor_id.clone(),
        endpoint,
        authorization_event_ref: arkret_wire::EventId::new(authorization)
            .map_err(|_| peer_claim_failed())?,
        keypackage_ref: arkret_wire::NonEmptyString::new(record.keypackage_ref.clone())
            .map_err(|_| peer_claim_failed())?,
        leaf_signature_key_base64url: arkret_wire::Base64UrlString::new(
            URL_SAFE_NO_PAD.encode(leaf.signature_key),
        )
        .map_err(|_| peer_claim_failed())?,
        claim_authority_ref: receipt.claim_authority_ref.clone(),
        claimed_at: receipt.claimed_at,
        expires_at: receipt.expires_at,
        signature: receipt.signature.clone(),
    };
    Ok(KeyPackageClaimRecord {
        endpoint: claim_attestation.endpoint.clone(),
        authorization_event_id: claim_attestation.authorization_event_ref.clone(),
        claim_attestation,
        claim_id,
        keypackage_ref: record.keypackage_ref.clone(),
        actor_id,
        keypackage,
        capabilities: record.capabilities.clone(),
        expires_at: match record.claim_expires_at_unix_ms {
            Some(expires_at_unix_ms) => unix_millis_datetime(expires_at_unix_ms)?,
            None => unix_timestamp_datetime(record.lifetime_not_after)?,
        },
        revocation_status: Some("active".to_owned()),
        last_resort: record.last_resort.then_some(true),
    })
}

fn unix_timestamp_datetime(timestamp: i64) -> Result<Timestamp, AppError> {
    arkret_canonical::Timestamp::from_parts(timestamp, 0)
        .ok_or_else(|| AppError::internal(format!("invalid unix timestamp: {timestamp}")))
}

fn unix_millis_datetime(timestamp_millis: i64) -> Result<Timestamp, AppError> {
    arkret_canonical::Timestamp::from_millisecond(timestamp_millis)
        .ok()
        .ok_or_else(|| {
            AppError::internal(format!(
                "invalid unix millisecond timestamp: {timestamp_millis}"
            ))
        })
}

#[cfg(test)]
mod trust_binding_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn private_claim_contention_is_retryable_without_revealing_the_endpoint() {
        let busy = coland_services::ServiceError::Conflict(
            "temporarily_unavailable: claim Agent current is busy".into(),
        );
        let error = mls_keypackage_native::claim_error(busy);
        assert_eq!(error.http_status().as_u16(), 503);
        assert_eq!(error.wire_code(), "temporarily_unavailable");
        assert!(!error.message.contains("Agent"));
        assert_eq!(self_claim_error(error).message, claim_pending().message);

        let denied = coland_services::ServiceError::Conflict(
            "capability_denied: claim Account is inactive".into(),
        );
        assert_eq!(
            mls_keypackage_native::claim_error(denied)
                .http_status()
                .as_u16(),
            400
        );
    }

    #[test]
    fn self_claim_wait_never_discloses_target_state_or_masks_terminal_errors() {
        for detail in [
            "relay queued",
            "waiting for governance replication",
            "target returned pending",
        ] {
            let error = self_claim_error(crate::app_error!(TemporarilyUnavailable, detail));
            assert_eq!(error.http_status().as_u16(), 503);
            assert_eq!(error.wire_code(), "temporarily_unavailable");
            assert_eq!(
                error.message.as_ref(),
                "KeyPackage claim is pending completion"
            );
            assert!(error.reason_code.is_none());
        }
        let duplicate = self_claim_error(peer_claim_duplicate_conflict());
        assert_eq!(duplicate.http_status().as_u16(), 409);
        assert_eq!(duplicate.wire_code(), "duplicate_conflict");
        let failed = self_claim_error(peer_claim_failed());
        assert_eq!(failed.http_status().as_u16(), 400);
        assert_eq!(failed.wire_code(), "invalid_request");
        assert_eq!(failed.reason_code.as_deref(), Some("claim_failed"));
    }

    #[test]
    fn mls_material_binding_error_respects_the_read_surface() {
        let member = mls_binding_mismatch(true);
        assert_eq!(member.http_status().as_u16(), 503);
        assert_eq!(member.reason_code.as_deref(), Some("revision_unavailable"));
        let replica = mls_binding_mismatch(false);
        assert_eq!(replica.http_status().as_u16(), 409);
        assert_eq!(replica.wire_code(), "failed_precondition");
        assert_eq!(replica.reason_code.as_deref(), Some("state_mismatch"));
        assert_eq!(
            mls_group_state_material_not_found().http_status().as_u16(),
            404
        );
    }

    /// The requesting device's exact identity and its accepted authorization.
    struct ClaimRequester {
        principal_id: String,
        device_id: String,
        verification_method: String,
        device_authorize_event_id: String,
    }

    fn fixed_claim_requester() -> ClaimRequester {
        ClaimRequester {
            principal_id: "ak:did_core:web:claim-requester.example".to_owned(),
            device_id: "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
            verification_method:
                "did:web:claim-requester.example#ak:device:01904100-0000-7000-8000-000000000001"
                    .to_owned(),
            device_authorize_event_id: "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM"
                .to_owned(),
        }
    }

    fn signed_claim_authorization_fixture(
        source: arkret_wire::DidCoreId,
        destination: arkret_wire::DidCoreId,
        requester: &ClaimRequester,
        key: &ed25519_dalek::SigningKey,
    ) -> KeyPackagesClaimRequestBody {
        let signed_at = arkret_canonical::normalize_timestamp_canonical(now());
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: "ak:realm:ARaz6Z8HFGLoPkpji4ac9NxCUjXT81HDezufw7yJGiju"
                .parse()
                .unwrap(),
        };
        let mut body: KeyPackagesClaimRequestBody = serde_json::from_value(serde_json::json!({
            "claim_request_token": URL_SAFE_NO_PAD.encode([71_u8; 16]),
            "target_account_id": {
                "principal_id": "ak:did_core:web:claim-target.example",
                "station_id": destination.clone()
            },
            "target_device_ids": ["ak:device:01904100-0000-7000-8000-000000000002"],
            "requester_account_id": {
                "principal_id": requester.principal_id,
                "station_id": source.clone()
            },
            "intended_scope": scope,
            "mls_group_id": scope.canonical_mls_group_id().unwrap(),
            "claim_kind": "realm_membership",
            "required_capabilities": ["ak.content.v1"],
            "expires_at": arkret_canonical::format_timestamp_canonical(signed_at + jiff::SignedDuration::from_mins(4)),
            "service_binding": {"source_id": source, "destination_id": destination},
            "requester_authorization": {
                "kind": "device",
                "verification_method": requester.verification_method,
                "requester_device_id": requester.device_id,
                "device_authorize_event_id": requester.device_authorize_event_id,
                "signed_at": arkret_canonical::format_timestamp_canonical(signed_at),
                "signature": {
                    "verification_method": requester.verification_method,
                    "signature": "AA"
                }
            }
        }))
        .unwrap();
        let bytes = keypackage_claim_authorization_signing_bytes(
            &body.unsigned_request(),
            &body.service_binding,
            &body.requester_authorization,
        )
        .unwrap();
        let PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
            &mut body.requester_authorization
        else {
            unreachable!();
        };
        signature.signature =
            arkret_wire::Base64UrlString::new(URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes()))
                .unwrap();
        body.validate_shape().unwrap();
        body
    }

    #[test]
    fn verified_claim_context_binds_bytes_independently_of_execution_freshness() {
        let source = arkret_wire::DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination =
            arkret_wire::DidCoreId::new("ak:did_core:web:destination.example").unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[71_u8; 32]);
        let body =
            signed_claim_authorization_fixture(source, destination, &fixed_claim_requester(), &key);
        let authorization = VerifiedClaimAuthorization::for_verified_request(&body).unwrap();
        let digest = arkret_canonical::canonical_sha256(&body).unwrap();
        authorization.validate_request(&digest).unwrap();
        let mut tampered = body.clone();
        tampered.service_binding.source_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:other-source.example").unwrap();
        assert!(
            authorization
                .validate_request(&arkret_canonical::canonical_sha256(&tampered).unwrap())
                .is_err()
        );
        tampered = body;
        tampered.expires_at = now() - jiff::SignedDuration::from_secs(1);
        let expired = VerifiedClaimAuthorization::for_verified_request(&tampered).unwrap();
        expired
            .validate_request(&arkret_canonical::canonical_sha256(&tampered).unwrap())
            .unwrap();
        assert!(validate_peer_claim_time_window(&tampered).is_err());
    }

    #[tokio::test]
    async fn local_claim_verifier_never_lends_same_principal_device_to_foreign_station() {
        let state = AppState::new(crate::config::AppConfig::test_default(), None);
        // The requester stands on a genuinely accepted PCR genesis: its founding
        // device is the only authority a claim authorization may cite.
        let fixture = coland_test_support::pcr_genesis::PcrGenesisFixture::new(state.service_did());
        fixture
            .admit_into(state.test_persistence().as_ref())
            .await
            .expect("accepted PCR genesis");
        let history = &fixture.history;
        let requester = ClaimRequester {
            principal_id: history.account.principal_id.to_string(),
            device_id: history.founding_device_id.to_string(),
            verification_method: history.device_verification_method.to_string(),
            device_authorize_event_id: history.events[1].event_id.to_string(),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&history.founding_device_signing_seed);
        let local = signed_claim_authorization_fixture(
            state.service_core_id(),
            state.service_core_id(),
            &requester,
            &key,
        );
        assert!(
            verify_local_claim_participant_authorization(&state, &local)
                .await
                .unwrap()
        );
        // Even a valid signature by this local device cannot lend its accepted
        // authorization to a request belonging to another Station account.
        let foreign = signed_claim_authorization_fixture(
            arkret_wire::DidCoreId::new("ak:did_core:web:foreign-station.example").unwrap(),
            state.service_core_id(),
            &requester,
            &key,
        );
        assert!(
            !verify_local_claim_participant_authorization(&state, &foreign)
                .await
                .unwrap()
        );
    }

    fn device_keypackage(
        owner: &arkret_wire::ActorId,
    ) -> (KeyPackageUploadEntry, Vec<u8>, [u8; 32]) {
        let identity = arkret_mls::ArkretMlsIdentity::new_test_human_device(
            owner.clone(),
            arkret_wire::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000011").unwrap(),
        )
        .unwrap();
        let signing_key_b64 = &identity
            .endpoint_auth_bundle()
            .unwrap()
            .bundle
            .generation_entries[0]
            .certificate
            .anchor_signing_key;
        let verifying_key: [u8; 32] = arkret_canonical::base64url_decode(signing_key_b64.as_str())
            .unwrap()
            .try_into()
            .unwrap();
        let record = identity.key_package_record().unwrap();
        let entry = identity.key_package_upload_entry(&record).unwrap();
        let bytes = decode_key_package(entry.keypackage.as_str()).unwrap();
        (entry, bytes, verifying_key)
    }

    /// A published LeafNode carries `UTF8(RFC8785_JCS(actor_id))` of the
    /// complete owner ActorId and the owner's authorized key; a collapsed
    /// principal, device id or another Station's AccountId is refused.
    #[test]
    fn keypackage_leaf_must_carry_the_complete_owner_actor() {
        let principal = arkret_wire::DidCoreId::new("ak:did_core:web:kp-owner.example").unwrap();
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:kp-station.example").unwrap();
        let owner =
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(principal.clone(), station));
        let (_, bytes, verifying_key) = device_keypackage(&owner);
        validate_actor_keypackage_leaf(&owner, &verifying_key, &bytes).unwrap();

        let other_station = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ));
        let collapsed = arkret_wire::ActorId::service(principal);
        for wrong_owner in [other_station, collapsed] {
            assert_eq!(
                validate_actor_keypackage_leaf(&wrong_owner, &verifying_key, &bytes),
                Err("claim_generation_mismatch".to_owned())
            );
        }
        let mut other_key = verifying_key;
        other_key[0] ^= 0x01;
        assert_eq!(
            validate_actor_keypackage_leaf(&owner, &other_key, &bytes),
            Err("claim_generation_mismatch".to_owned())
        );
    }

    /// Publication names exactly the active registry suite the bytes declare.
    #[test]
    fn keypackage_upload_names_only_the_declared_active_suite() {
        let owner = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:kp-suite.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:kp-station.example").unwrap(),
        ));
        let (entry, bytes, _) = device_keypackage(&owner);
        validate_keypackage_ciphersuite(&entry, &bytes).unwrap();
        for cipher_suites in [
            vec!["MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519".to_owned()],
            vec!["0x7fff".to_owned()],
            vec![
                "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519".to_owned(),
                "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned(),
            ],
            Vec::new(),
        ] {
            let mut presented = entry.clone();
            presented.cipher_suites = cipher_suites;
            assert_eq!(
                validate_keypackage_ciphersuite(&presented, &bytes),
                Err("unsupported_ciphersuite")
            );
        }
        assert_eq!(
            validate_keypackage_ciphersuite(&entry, b"not a keypackage"),
            Err("key_package_invalid")
        );
    }

    #[test]
    fn agent_binding_is_an_exclusive_branch() {
        let event_id = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let binding = trust_binding_from_parts(None, Some(event_id.to_owned()), "invalid").unwrap();
        assert_eq!(
            binding.agent_key_authorize_event_id.as_deref(),
            Some(event_id)
        );
        assert!(trust_binding_from_parts(None, None, "invalid").is_err());
        assert!(
            trust_binding_from_parts(
                Some(event_id.to_owned()),
                Some(event_id.to_owned()),
                "invalid"
            )
            .is_err()
        );
    }

    #[test]
    fn stored_agent_endpoint_preserves_exclusive_authorization_binding() {
        let authorization = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let mut row = MlsKeyPackageRow {
            id: "keypackage-fixture".into(),
            keypackage_ref: format!("sha256:{}", "1".repeat(64)),
            keypackage_digest: format!("sha256:{}", "2".repeat(64)),
            owner_actor_id: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            )),
            effective_scope: None,
            actor_id: "ak:did_core:web:agent.example".into(),
            device_id: None,
            endpoint_verification_method: Some("did:web:agent.example#runtime-1".into()),
            key_package_bytes: vec![],
            capabilities: vec![],
            capabilities_digest: format!("sha256:{}", "3".repeat(64)),
            last_resort: false,
            last_resort_realm_id: None,
            lifetime_not_before: 0,
            lifetime_not_after: i64::MAX,
            claimed_by_mls_group_id: None,
            device_authorize_event_id: None,
            agent_key_authorize_event_id: Some(authorization.into()),
            claimed_at: None,
            claim_expires_at_unix_ms: None,
            consumed_at: None,
            created_at: 0,
        };
        for binding in [
            trust_binding_from_keypackage(&row),
            trust_binding_from_row(&row),
        ] {
            let binding = binding.unwrap();
            assert_eq!(
                binding.agent_key_authorize_event_id.as_deref(),
                Some(authorization)
            );
        }
        row.device_authorize_event_id = Some(authorization.into());
        assert!(trust_binding_from_keypackage(&row).is_err());
        assert!(trust_binding_from_row(&row).is_err());
    }

    #[test]
    fn repeated_consumed_query_accepts_only_the_exact_durable_winner() {
        let receipt = json!({"domain": "ak.keypackage.consume_receipt.v1"});
        assert!(consumed_query_source_winner_matches(
            "consumed",
            "sha256:request",
            Some(&receipt),
            "sha256:request",
            &receipt,
        ));
        assert!(!consumed_query_source_winner_matches(
            "consumed",
            "sha256:request",
            Some(&receipt),
            "sha256:other",
            &receipt,
        ));
        assert!(!consumed_query_source_winner_matches(
            "last_resort_claimed",
            "sha256:request",
            Some(&receipt),
            "sha256:request",
            &receipt,
        ));
    }

    #[test]
    fn terminal_query_requires_exact_refs_and_non_early_expiry() {
        assert!(terminal_claim_coordinates_match(
            "expired",
            20_500,
            20_500,
            ["kp-a", "kp-b"],
            ["kp-a", "kp-b"],
        ));
        assert!(!terminal_claim_coordinates_match(
            "expired",
            20_500,
            20_499,
            ["kp-a", "kp-b"],
            ["kp-a", "kp-b"],
        ));
        assert!(!terminal_claim_coordinates_match(
            "expired",
            20_500,
            20_500,
            ["kp-b", "kp-a"],
            ["kp-a", "kp-b"],
        ));
        assert!(terminal_claim_coordinates_match(
            "revoked",
            20_500,
            19_000,
            ["kp-a"],
            ["kp-a"],
        ));
    }

    #[test]
    fn claim_failed_query_rejects_a_contradictory_existing_winner() {
        let expected = PeerKeyPackageClaimLedgerRecord {
            source_id: "ak:did_core:web:source.example".to_owned(),
            claim_request_token: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            request_digest:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            key_package_use: "none".to_owned(),
            keypackage_id: None,
            outcome: None,
            terminal_receipt: Some(json!({"terminal_state": "never_claimed"})),
            consume_receipt: None,
            claim_expires_at_unix_ms: Some(20_500),
            expires_at: 620,
            state: "claim_failed".to_owned(),
            updated_at: 10,
        };
        let mut replay = expected.clone();
        replay.updated_at = 11;
        assert!(claim_failed_source_winner_matches(&replay, &expected));

        let mut contradictory = expected.clone();
        contradictory.key_package_use = "last_resort".to_owned();
        contradictory.state = "last_resort_claimed".to_owned();
        contradictory.outcome = Some(json!({"claims": ["kp-a"]}));
        assert!(!claim_failed_source_winner_matches(
            &contradictory,
            &expected
        ));
    }

    /// device-lifecycle.md §9 `claims/query`: a claim is read only by its own
    /// exact endpoint -- the complete AccountId and device, or the Agent with
    /// its exact method and authorize Event -- never by the same principal on
    /// another Station, another device or a replaced Agent authorization.
    #[test]
    fn a_claim_record_is_read_only_by_its_exact_endpoint() {
        let station = "ak:did_core:web:claim-read-station.example";
        let account = |station: &str| {
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:claim-owner.example").unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            ))
        };
        let device = "ak:device:01964137-0000-7000-8000-000000000021";
        let at = arkret_canonical::normalize_timestamp_canonical(now());
        let expires_at = at + jiff::SignedDuration::from_mins(2);
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: "ak:realm:ARaz6Z8HFGLoPkpji4ac9NxCUjXT81HDezufw7yJGiju"
                .parse()
                .unwrap(),
        };
        let claim = |actor_id: arkret_wire::ActorId,
                     endpoint: arkret_wire::EndpointId,
                     authorization: arkret_wire::EventId,
                     claim_id: &str| {
            let keypackage_ref = arkret_canonical::sha256_digest([0_u8]);
            let claim_attestation = coland_test_support::signed_claim::issue(
                None,
                &scope,
                &account(station),
                &actor_id,
                endpoint.clone(),
                &authorization,
                &arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([13; 32]))
                    .unwrap(),
                arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"request")).unwrap(),
                &arkret_wire::KeypackageClaimId::new(claim_id.to_owned()).unwrap(),
                &keypackage_ref,
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([17; 32]))
                    .unwrap(),
                at,
                expires_at,
                "did:web:claim-read-station.example#authority",
                &[19; 32],
            );
            claim_attestation.validate_shape().unwrap();
            let record = KeyPackageClaimRecord {
                endpoint,
                authorization_event_id: authorization,
                claim_attestation,
                claim_id: claim_id.to_owned(),
                keypackage_ref,
                actor_id,
                keypackage: "AA".to_owned(),
                capabilities: vec!["ak.content.v1".to_owned()],
                expires_at,
                revocation_status: None,
                last_resort: None,
            };
            record.validate_shape().unwrap();
            record
        };
        let record = claim(
            account(station),
            arkret_wire::EndpointId::Device {
                device_id: arkret_wire::DeviceId::new(device).unwrap(),
            },
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [67; 32]),
            "ak:keypackage_claim:01964137-0000-7000-8000-000000000022",
        );
        let owner = ClaimReader::Device {
            authorize_event_id: record.authorization_event_id.to_string(),
            actor: account(station),
            device_id: device.to_owned(),
        };
        assert!(claim_record_names_reader(&record, &owner));
        for other in [
            ClaimReader::Device {
                authorize_event_id: record.authorization_event_id.to_string(),
                actor: account("ak:did_core:web:other-station.example"),
                device_id: device.to_owned(),
            },
            ClaimReader::Device {
                authorize_event_id: record.authorization_event_id.to_string(),
                actor: account(station),
                device_id: "ak:device:01964137-0000-7000-8000-000000000023".to_owned(),
            },
        ] {
            assert!(!claim_record_names_reader(&record, &other), "{other:?}");
        }

        let agent = "ak:did_core:web:claim-agent.example";
        let method = "did:web:claim-agent.example#runtime";
        let authorize = "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM";
        let agent_record = claim(
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new(agent).unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            )),
            arkret_wire::EndpointId::AgentRuntime {
                verification_method: arkret_wire::DidUrl::new(method).unwrap(),
            },
            arkret_wire::EventId::new(authorize).unwrap(),
            "ak:keypackage_claim:01964137-0000-7000-8000-000000000024",
        );
        let runtime = ClaimReader::Agent {
            account: agent_record.actor_id.as_account_id().unwrap().clone(),
            verification_method: method.to_owned(),
            authorize_event_id: authorize.to_owned(),
        };
        assert!(claim_record_names_reader(&agent_record, &runtime));
        assert!(!claim_record_names_reader(&record, &runtime));
        assert!(!claim_record_names_reader(&agent_record, &owner));
        let mut other_station = agent_record.actor_id.as_account_id().unwrap().clone();
        other_station.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
        assert!(!claim_record_names_reader(
            &agent_record,
            &ClaimReader::Agent {
                account: other_station,
                verification_method: method.to_owned(),
                authorize_event_id: authorize.to_owned()
            }
        ));
        let replaced = ClaimReader::Agent {
            account: agent_record.actor_id.as_account_id().unwrap().clone(),
            verification_method: method.to_owned(),
            authorize_event_id: "ak:event:AQ3uiXLNG8rmS8ghzZ8LQ9xk2-NHOvG9AuFbl3QdMB0f".to_owned(),
        };
        assert!(!claim_record_names_reader(&agent_record, &replaced));
    }
}

//! First admission of the designated executor's one-use membership reduction.
use arkret_models_kernel::authority_commit::{
    MembershipCompensationAcceptanceOutcome, MembershipCompensationUnitSubmission,
    PeerAuthorityForwardCompensationRequestBody,
};
use arkret_wire::{ActorId, DidUrl, ErrorCode};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::MembershipCompensationExecutorSource;

use super::AppState;

fn invalid(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::protocol(ErrorCode::MembershipCompensationConflict, error.to_string())
}
fn bad_signature(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::protocol(ErrorCode::SignatureInvalid, error.to_string())
}

async fn station_history(
    state: &AppState,
    service: &arkret_wire::DidCoreId,
) -> ServiceResult<arkret_models_identity::AuthenticatedServiceResolution> {
    crate::routing::identity::agents::evidence::fetch_service_resolution(state, service, None)
        .await
        .map_err(|_| {
            ServiceError::protocol(
                ErrorCode::RevisionUnavailable,
                "original Station history unavailable",
            )
        })
}

impl AppState {
    /// Resolve the current governor independently of an operator-supplied receipt.
    pub async fn join_claim_governor_history(
        &self,
        terminal: &arkret_wire::MlsJoinClaimTerminalReceipt,
    ) -> ServiceResult<arkret_models_identity::AuthenticatedServiceResolution> {
        let governor =
            super::authority_locator::verified_governor(self, &terminal.realm_id).await?;
        if governor.service_id != terminal.governor_service_id {
            return Err(invalid("terminal signer is not the current governor"));
        }
        station_history(self, &governor.service_id).await
    }
}

async fn require_private_originals(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
) -> ServiceResult<()> {
    let event = &unit.event_submission.event;
    let comp = &unit
        .membership_compensation_evidence
        .mls_join_timeout_compensation;
    let join = &comp.join_commit_id;
    let realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    let original = state
        .authority_commits()
        .compensation_activation(&realm_id, join)
        .await?
        .filter(|source| &source.join.commit.commit_id == join)
        .ok_or_else(|| invalid("compensation has no matching activated delegation"))?;
    let executor = event
        .executed_by
        .as_ref()
        .ok_or_else(|| invalid("compensation requires an explicit executor"))?;
    let r = &original.receipt.reservation;
    let allowed_executor =
        matches!(executor,ActorId::Service {service_id} if service_id == &state.service_core_id());
    if !allowed_executor {
        return Err(invalid(
            "compensation executor is not authorized by the join reservation",
        ));
    }
    let source = &original.join;
    let fact = state
        .authority_commits()
        .producer_signer_fact(&source.event, &source.commit)
        .await?
        .ok_or_else(|| invalid("original membership signer unavailable"))?;
    let suite = realm_id.digest_suite_code().digest_suite();
    fact.validate_commit_binding(
        &arkret_wire::CommittedEventFullView {
            event: source.event.clone(),
            commit: source.commit.clone(),
        },
        suite,
    )
    .map_err(invalid)?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        &source.event,
        &fact,
        suite,
    )
    .map_err(bad_signature)?;
    r.verify_member_event(&source.event).map_err(invalid)?;
    if r.timeout_authorization.is_none() || comp.checked_at < r.expires_at {
        return Err(invalid("missing or premature reservation authority"));
    }
    // Admission verified the issuer signature before committing J. The
    // activation reader checks the exact winning digest, including after
    // handoff. Timeout must not depend on a live connection to the issuer.
    original.receipt.validate_linkage().map_err(invalid)
}

async fn accept(
    state: &AppState,
    unit: &MembershipCompensationUnitSubmission,
    source: &MembershipCompensationExecutorSource,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    require_private_originals(state, unit).await?;
    let event = &unit.event_submission.event;
    let operation = crate::routing::events::event_log::event_operation_id(
        &serde_json::to_value(event).map_err(invalid)?,
        event.event_id.as_str(),
    )
    .ok_or_else(|| invalid("invalid original operation identity"))?;
    let method = DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(invalid)?;
    state
        .authority_commits()
        .commit_compensation(
            unit,
            source,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            &operation,
        )
        .await
}

pub(super) async fn peer(
    _state: &AppState,
    _peer: &AuthenticatedPeerContext,
    _request: PeerAuthorityForwardCompensationRequestBody,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    Err(invalid(
        "only the governor's local timeout transaction may execute a reserved leave",
    ))
}

pub(super) async fn submit_self(
    _state: &AppState,
    _session: &SessionIdentityState,
    _unit: MembershipCompensationUnitSubmission,
) -> ServiceResult<MembershipCompensationAcceptanceOutcome> {
    Err(invalid("members cannot submit a reserved timeout"))
}

pub fn spawn_join_timeout_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(5));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut after = String::new();
        loop {
            timer.tick().await;
            if state.is_draining() {
                break;
            }
            let due = match state
                .authority_commits()
                .due_join_timeouts(&state.service_core_id(), &after)
                .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(%error,"join timeout scan failed");
                    continue;
                }
            };
            if due.is_empty() {
                after.clear();
                continue;
            }
            for (actor, realm, cut) in due {
                after = cut.join_commit_id.to_string();
                if let Err(error) = Box::pin(execute_timeout(&state, actor, realm, cut)).await {
                    tracing::debug!(%error,"reserved join changed or timeout unavailable");
                }
            }
        }
    })
}

async fn execute_timeout(
    state: &AppState,
    actor: ActorId,
    realm: arkret_wire::RealmId,
    cut: arkret_wire::MlsJoinTimeoutCompensation,
) -> ServiceResult<()> {
    use arkret_models_kernel::authority_commit::{
        MembershipCompensationEvidence, MembershipCompensationUnitKind,
    };
    let suite = realm.digest_suite_code().digest_suite();
    let method = state
        .service_verification_method("station-signing")
        .map_err(invalid)?;
    let payload =
        serde_json::json!({"realm_id":realm,"member_actor_id":actor,"membership":"leave"});
    let event = arkret_wire::Event {
        event_id: arkret_wire::EventId::from_digest(suite, [0; 32]),
        kind: arkret_wire::EventKind::MemberState,
        scope_ref: arkret_wire::ScopeRef::Realm { realm_id: realm },
        actor_id: actor,
        executed_by: Some(ActorId::service(state.service_core_id())),
        authorization_ref: Some(
            arkret_wire::AuthorizationRef::new(
                arkret_wire::AuthoritySourceId::MLS_JOIN_TIMEOUT_COMPENSATION_V1,
            )
            .map_err(invalid)?,
        ),
        applet_id: None,
        external_ref: None,
        created_at: cut.checked_at,
        semantic_refs: Vec::new(),
        payload: serde_json::from_value(payload).map_err(invalid)?,
        producer_proof: None,
    };
    let mut authored =
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(event, suite).map_err(invalid)?;
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(
        state.station_signing_key().as_ref().clone(),
        method.as_str(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new(),
    )
    .map_err(invalid)?;
    let unit = MembershipCompensationUnitSubmission {
        unit_kind: MembershipCompensationUnitKind::MembershipCompensation,
        event_submission: arkret_wire::EventAdmissionSubmission::new(authored.into_event()),
        membership_compensation_evidence: MembershipCompensationEvidence {
            mls_join_timeout_compensation: cut,
        },
    };
    unit.validate().map_err(invalid)?;
    let history =
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state)
            .await
            .map_err(|e| invalid(e.message))?;
    accept(
        state,
        &unit,
        &MembershipCompensationExecutorSource::Station(Box::new(history)),
    )
    .await?;
    Ok(())
}

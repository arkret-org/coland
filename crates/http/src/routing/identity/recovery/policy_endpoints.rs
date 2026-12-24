use super::*;

/// Resolve the exact AccountId for a self recovery-policy read. The optional
/// selector is canonical JSON for that same account; principal-only selectors
/// are not accepted.
pub(super) async fn resolve_recovery_read_account(
    aa: &AuthArgs,
    state: &AppState,
    req: &mut Request,
    account_id_param: Option<String>,
) -> Result<arkret_wire::AccountId, AppError> {
    let session = aa.authenticated_session(state, req).await?;
    if session.human_device_id().is_none() {
        return Err(crate::app_error!(
            CapabilityDenied,
            "recovery policy requires a human device or recovery candidate"
        ));
    }
    if session.session_grant.as_ref().is_some_and(|grant| {
        grant.credential_class
            == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
    }) {
        recovery_grant_coordinates(&session)?;
    }
    let session_actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let account_id = session_actor.as_account_id().cloned().ok_or_else(|| {
        crate::app_error!(
            CapabilityDenied,
            "recovery policy requires an account actor",
        )
        .with_internal_reason("recovery_account_isolation")
    })?;
    if let Some(requested) = account_id_param.filter(|value| !value.trim().is_empty()) {
        let requested: arkret_wire::AccountId = serde_json::from_str(&requested).map_err(|_| {
            AppError::schema_violation("account_id must be RFC 8785 JCS(AccountId)")
        })?;
        if requested != account_id {
            return Err(crate::app_error!(
                CapabilityDenied,
                "account_id does not match the authenticated account",
            )
            .with_internal_reason("recovery_account_isolation"));
        }
    }
    Ok(account_id)
}

pub(super) fn typed_recovery_policy_summary(
    record: &coland_services::identity::RecoveryPolicyState,
) -> Result<RecoveryPolicySummary, AppError> {
    let policy: RecoveryPolicy = serde_json::from_value(record.raw_payload.clone())
        .map_err(|error| stored_recovery_type_error("policy payload", error))?;
    policy
        .validate_shape()
        .map_err(|error| stored_recovery_type_error("policy methods", error))?;
    Ok(RecoveryPolicySummary {
        policy_id: PolicyId::new(record.policy_id.clone())
            .map_err(|error| stored_recovery_type_error("policy id", error))?,
        account_id: record.account_id.clone(),
        policy_revision: u64::from(record.version),
        acceptance_basis_ref: record.acceptance_basis.clone(),
        recovery_policy_ref: None,
        trust_domain: TrustDomainId::new(record.trust_domain.clone())
            .map_err(|error| stored_recovery_type_error("policy trust domain", error))?,
        methods: policy.methods.clone(),
        supersedes_id: record
            .supersedes
            .as_ref()
            .map(|value| PolicyId::new(value.clone()))
            .transpose()
            .map_err(|error| stored_recovery_type_error("superseded policy id", error))?,
        expires_at: record.expires_at,
        issued_at: record.issued_at,
        accepted_at: Some(record.accepted_at),
        policy: Some(
            serde_json::from_value(record.raw_payload.clone())
                .map_err(|error| stored_recovery_type_error("policy payload", error))?,
        ),
    })
}

pub(super) fn recovery_policy_ref_from_summary(
    summary: &RecoveryPolicySummary,
) -> RecoveryPolicyRef {
    summary
        .recovery_policy_ref
        .clone()
        .unwrap_or_else(|| RecoveryPolicyRef {
            policy_id: summary.policy_id.clone(),
            policy_revision: summary.policy_revision,
        })
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.recovery_policy.resource.get",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.recovery_policy.resource.get.v1"))]
pub(super) async fn recovery_policy_get(
    aa: AuthArgs,
    account_id: QueryParam<String, false>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<RecoveryPolicyStatusView> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let account = resolve_recovery_read_account(&aa, state, req, account_id.into_inner()).await?;
    let active = state
        .recovery_policies()
        .active_policy(&account)
        .await
        .map_err(recovery_service_error)?;
    let active_policy = active
        .as_ref()
        .map(typed_recovery_policy_summary)
        .transpose()?;
    let recovery_policy_ref = active_policy.as_ref().map(recovery_policy_ref_from_summary);
    let mut response = RecoveryPolicyStatusView {
        account_id: Some(account),
        active_policy,
        recovery_policy_ref,
        evaluated_at: None,
        authority_stream_head: None,
        current_device_generation: None,
        current_endpoint_auth_bundle: None,
        policy_signer_capability_path: None,
        publication_authority_context: None,
        publication_authority_context_digest: None,
    };
    if let Some(active) = active {
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let (generation, head, context) = recovery_snapshot(state, &active, at).await?;
        let policy = response
            .active_policy
            .as_ref()
            .and_then(|s| s.policy.as_ref())
            .ok_or_else(|| AppError::conflict("missing accepted policy original"))?;
        let (bundle, path) = state
            .endpoint_authority()
            .recovery_policy_evidence(policy, active.accepted_at, at)
            .await
            .map_err(|_| AppError::conflict("policy signer evidence unavailable"))?;
        // Fence the independently backed authority reads against the same
        // confirmed PCR cut. Never combine evidence straddling a rotation.
        let confirmed = crate::routing::identity::device_generation::load_confirmed_device_history(
            state,
            &active.account_id,
        )
        .await
        .map_err(super::session_endpoints::recovery_proof_authority_error)?
        .ok_or_else(|| AppError::conflict("no confirmed PCR generation"))?;
        if confirmed.confirmed_head() != &head || confirmed.generation() != generation {
            return Err(AppError::conflict(
                "PCR changed during recovery policy read",
            ));
        }
        response.current_endpoint_auth_bundle = Some(bundle);
        response.policy_signer_capability_path = Some(path);
        response.evaluated_at = Some(at);
        response.current_device_generation = Some(generation);
        response.authority_stream_head = Some(head);
        response.publication_authority_context_digest = context
            .as_ref()
            .map(|context| context.checked_recovery_digest(&active.acceptance_basis))
            .transpose()
            .map_err(|e| stored_recovery_type_error("publication digest", e))?;
        response.publication_authority_context = context;
    }
    response
        .validate_shape()
        .map_err(|e| stored_recovery_type_error("policy status", e))?;
    json_ok(response)
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.identity.recovery_policies.get", tags("identity")];
#[tracing::instrument(
    skip_all,
    fields(op = "org.arkret.coland.identity.recovery_policies.get")
)]
pub(super) async fn recovery_policies_get(
    aa: AuthArgs,
    account_id: QueryParam<String, false>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ColandRecoveryPoliciesOutcome> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let account = resolve_recovery_read_account(&aa, state, req, account_id.into_inner()).await?;
    let policies = state
        .recovery_policies()
        .policy_history(&account)
        .await
        .map_err(recovery_service_error)?;
    let policies = policies
        .iter()
        .map(typed_recovery_policy_summary)
        .collect::<Result<Vec<_>, _>>()?;
    json_ok(ColandRecoveryPoliciesOutcome { policies })
}
}

/// The self admission boundary owns this high-risk branch. The approval
/// remains private transport evidence and is consumed by the PCR transaction.
pub(crate) async fn submit_recovery_policy(
    state: &AppState,
    session: &SessionRecord,
    request: &arkret_wire::EventAdmissionSubmission,
) -> coland_services::ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
    use arkret_models_identity::{SessionGrantCredentialClass, SessionGrantHolderBinding};
    use arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody;
    use arkret_wire::{AuthorityCommitStatus, AuthoritySubmitResponseBody};
    use coland_services::ServiceError;
    use coland_storage::RecoveryPolicyPublicationOutcome;

    let event = &request.event;
    let approval = request.recovery_policy_approval.as_deref().ok_or_else(|| {
        ServiceError::protocol(
            ErrorCode::FailedPrecondition,
            "one-time Account Authority approval required",
        )
    })?;
    let metadata = session
        .session_grant
        .as_ref()
        .filter(|grant| {
            grant.credential_class == SessionGrantCredentialClass::Standard
                && matches!(
                    grant.holder_binding,
                    SessionGrantHolderBinding::HumanDevice { .. }
                )
        })
        .ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::CapabilityDenied,
                "recovery policy requires a standard Human Device SessionGrant",
            )
        })?;
    let producer = event
        .account_device_producer()
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?
        .ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::CapabilityDenied,
                "recovery policy requires an actual Account Device producer",
            )
        })?;
    let actor = crate::routing::identity::session_actor::validated_session_actor(state, session)
        .await
        .map_err(|error| ServiceError::protocol(error.code, error.message))?;
    let payload = event.payload.get("value").ok_or_else(|| {
        ServiceError::SchemaViolation("recovery policy Event has no value".into())
    })?;
    if payload
        .get("methods")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|methods| {
            methods
                .iter()
                .filter_map(|method| method.get("kind").and_then(serde_json::Value::as_str))
                .any(|kind| {
                    !matches!(
                        kind,
                        "did_root"
                            | "recovery_unlock"
                            | "device_quorum"
                            | "trusted_recovery_service"
                    )
                })
        })
    {
        return Err(ServiceError::Conflict(format!(
            "{}: unregistered recovery policy proof kind",
            arkret_wire::ReasonCode::RECOVERY_PROOF_KIND_UNKNOWN
        )));
    }
    let policy_account = validate_recovery_policy(payload)
        .map_err(|error| ServiceError::protocol(error.code, error.message))?;
    let origin = state
        .principal_directory()
        .principal_resolution_for_realm(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?
        .ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::FailedPrecondition,
                "recovery policy requires the original Human PCR",
            )
        })?;
    let governance = arkret_wire::GenesisGovernance::from_genesis(&origin.genesis_event)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let core = &approval.core;
    let station = state.service_core_id();
    if actor.as_account_id() != Some(&policy_account) || metadata.account_id != policy_account {
        return Err(ServiceError::Conflict(format!(
            "{}: policy does not bind the authenticated Account",
            arkret_wire::ReasonCode::RECOVERY_PRINCIPAL_ISOLATION
        )));
    }
    if !governance.is_human()
        || origin.account_id != policy_account
        || event.actor_id != actor
        || event.executed_by.is_some()
        || policy_account.station_id != station
        || metadata.audience_id != station
        || core.account_id != policy_account
        || session.human_device_id().map(String::as_str) != Some(producer.device_id.as_str())
        || core.device_id != producer.device_id
        || core.session_grant_ref != metadata.grant_ref()
        || core.holder_jkt != metadata.cnf_jkt
        || core.expires_at > metadata.expires_at
        || core.issued_at > arkret_canonical::Timestamp::now()
        || core.target
            != RecoveryPolicyApprovalRequestBody::for_event(event)
                .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?
    {
        return Err(ServiceError::protocol(
            ErrorCode::FailedPrecondition,
            "approval does not bind the exact Account, Station, SessionGrant, Device and Event",
        ));
    }
    let public_key = crate::routing::events::peer::recovery_policy_approval_key(state, core)
        .await
        .map_err(|error| ServiceError::protocol(error.code, error.message))?;
    arkret_signatures::recovery_policy_approval::verify_recovery_policy_approval(
        approval,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_bytes().to_vec(),
        },
    )
    .map_err(|error| ServiceError::protocol(ErrorCode::SignatureInvalid, error))?;

    let committed_at = arkret_canonical::Timestamp::now();
    let method = state
        .service_verification_method("station-signing")
        .map_err(ServiceError::Internal)?;
    let commit = state
        .authority_commits()
        .prepare_self_event_transaction(
            event,
            &station,
            method,
            state.station_signing_key().as_ref(),
            committed_at,
        )
        .await?;
    let outcome = state
        .recovery_policies()
        .commit_publication(coland_storage::RecoveryPolicyPublicationWrite {
            commit,
            queued_at: committed_at,
            approval: Some(coland_storage::VerifiedRecoveryPolicyApproval {
                approval: approval.clone(),
                verification_key: public_key.to_bytes(),
            }),
        })
        .await?;
    let (status, record) = match outcome {
        RecoveryPolicyPublicationOutcome::Committed(record) => {
            (AuthorityCommitStatus::Committed, record)
        }
        RecoveryPolicyPublicationOutcome::Duplicate(record) => {
            (AuthorityCommitStatus::Duplicate, record)
        }
    };
    let accepted = state
        .authority_commits()
        .committed_event(&event.event_id)
        .await?
        .filter(|accepted| {
            accepted.commit.commit_id == record.acceptance_basis && accepted.event == *event
        })
        .ok_or_else(|| {
            ServiceError::protocol(
                ErrorCode::TemporarilyUnavailable,
                "accepted recovery policy StreamCommit is unavailable",
            )
        })?;
    Ok(AuthoritySubmitResponseBody::Accepted {
        status,
        commit: accepted.commit,
    })
}

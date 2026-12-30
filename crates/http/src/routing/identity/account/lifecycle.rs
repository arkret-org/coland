//! Account lifecycle state transitions, deactivation fanout and
//! erasure-execution / erasure-receipt helpers. Split out of `account.rs`
//! (SOL-07-002) as a cohesive unit. Authoritative account lifecycle mutations
//! originate at the Account Authority and replicate via
//! `/_arkret/peer/account-status`.

use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::{
    ErasedClass, ErasureAttemptOutcome, ErasureReceipt, ErasureReceiptPackage, ErasureReceiptProof,
    ErasureScope, ErasureStorageBoundary, ErasureSubject, ErasureSubjectKind,
};

use super::*;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct AccountLifecycleChange {
    pub principal_id: arkret_wire::DidCoreId,
    pub previous_state: String,
    pub state: String,
    pub changed_by: arkret_wire::DidCoreId,
    pub reason: Option<String>,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub changed_at: arkret_canonical::Timestamp,
    pub sessions_revoked: usize,
    pub devices_revoked: usize,
    pub keypackages_retired: usize,
    pub push_routes_revoked: usize,
    pub to_device_messages_dropped: usize,
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_account_lifecycle_state(
    state: &AppState,
    principal_id: &str,
    next_state: &str,
    changed_by: &str,
    reason: Option<String>,
) -> Result<AccountLifecycleChange, AppError> {
    let principal_id = arkret_wire::DidCoreId::new(principal_id.to_owned())
        .map_err(|_| AppError::param_invalid("invalid account identity core"))?;
    let changed_by = arkret_wire::DidCoreId::new(changed_by.to_owned())
        .map_err(|_| AppError::param_invalid("invalid state-change actor identity core"))?;
    let station_id = arkret_wire::DidCoreId::new(state.service_id().to_owned())
        .map_err(|_| AppError::internal("configured service identity is invalid"))?;
    let principal_id_value = principal_id.as_str();
    let changed_by_id_value = changed_by.as_str();
    let next_status = parse_account_lifecycle_target_state(next_state)?;
    let next_state = next_status.as_str();
    let account = state
        .identities()
        .account(&arkret_wire::AccountId::new(
            principal_id.clone(),
            state.service_core_id().clone(),
        ))
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    let Some(account) = account else {
        return Err(AppError::not_found("account not found"));
    };

    let previous_state = state.account_lifecycle_state(&account.account_id);
    if previous_state == "erasure_pending" {
        return Err(
            AppError::conflict("accounts pending erasure cannot transition state")
                .with_internal_reason(arkret_wire::ReasonCode::ACCOUNT_ERASED),
        );
    }
    if previous_state == "deactivated" && next_state == "active" {
        // This product-private admin surface has no Account Authority
        // recovery-completion record or replacement-device generation proof.
        // Protocol reactivation is admitted only by the signed account-status
        // replica path after those issuer-side gates have succeeded.
        return Err(AppError::conflict(
            "deactivated accounts cannot be reactivated through the local admin surface",
        )
        .with_internal_reason(arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED));
    }

    let changed_at = now();
    let mut sessions_revoked = 0;
    let mut devices_revoked = 0;
    let mut keypackages_retired = 0;
    let mut push_routes_revoked = 0;
    let mut to_device_messages_dropped = 0;
    if previous_state != next_state {
        let record = AccountLifecycleState {
            state: next_state.to_owned(),
            reason: reason.clone(),
            changed_by: Some(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                changed_by.clone(),
                station_id,
            ))),
            changed_at,
        };
        persist_account_lifecycle_record(state, account.pk, &account.account_id, &record).await?;
        if next_state == "deactivated" {
            let fanout = run_account_deactivation_fanout(state, &account.account_id).await?;
            sessions_revoked = fanout.sessions_revoked;
            devices_revoked = fanout.devices_revoked;
            keypackages_retired = fanout.keypackages_retired;
            push_routes_revoked = fanout.push_routes_revoked;
            to_device_messages_dropped = fanout.to_device_messages_dropped;
        } else if next_state == "locked" {
            // account-lifecycle.md §5: locking revokes active sessions while
            // preserving device trust.
            sessions_revoked = revoke_sessions_for_account(state, &account.account_id)
                .await
                .map_err(AppError::internal)?;
        }
        append_account_state_change_audit(
            state,
            principal_id_value,
            changed_by_id_value,
            &previous_state,
            next_state,
            reason.clone(),
            changed_at,
            sessions_revoked,
            devices_revoked,
            keypackages_retired,
            push_routes_revoked,
            to_device_messages_dropped,
        )
        .await;
    }

    Ok(AccountLifecycleChange {
        principal_id,
        previous_state,
        state: next_state.to_owned(),
        changed_by,
        reason,
        changed_at,
        sessions_revoked,
        devices_revoked,
        keypackages_retired,
        push_routes_revoked,
        to_device_messages_dropped,
    })
}

#[cfg(any(test, feature = "test-support"))]
fn parse_account_lifecycle_target_state(next_state: &str) -> Result<AccountStatus, AppError> {
    let Some(status) = AccountStatus::from_wire(next_state) else {
        return Err(AppError::param_invalid(
            "state must be active, soft_logged_out, locked, suspended, or deactivated",
        ));
    };
    if matches!(status, AccountStatus::ErasurePending) {
        return Err(AppError::param_invalid(
            "erasure_pending must use the account erasure flow",
        ));
    }
    Ok(status)
}

#[derive(Default)]
struct AccountDeactivationFanout {
    push_routes_complete: bool,
    sessions_revoked: usize,
    devices_revoked: usize,
    keypackages_retired: usize,
    push_routes_revoked: usize,
    to_device_messages_dropped: usize,
}

async fn run_account_deactivation_fanout(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Result<AccountDeactivationFanout, AppError> {
    let sessions_revoked = revoke_sessions_for_account(state, account_id)
        .await
        .map_err(AppError::internal)?;
    let devices_revoked = revoke_devices_for_account(state, account_id)
        .await
        .map_err(AppError::internal)?;
    // Only the home Station owns the public Gateway handoff. A replica
    // must not enumerate a local principal's routes for a foreign Account.
    // Its exact-tuple private purge still refuses completion if it finds
    // any active registration or unverified Gateway revocation.
    let home = account_id.station_id == state.service_core_id();
    let (to_device_messages_dropped, push_routes_revoked) = if home {
        state
            .push_handoffs()
            .begin_public_push_account_deactivation(account_id, now())
            .await
            .map_err(|error| AppError::internal(error.to_string()))?;
        purge_delivery_state_for_account(state, account_id).await?
    } else {
        (0, 0)
    };
    let keypackages_retired = retire_owner_account_keypackages(state, account_id.clone()).await?;
    // §7.1 Push-route completion criterion: when a push gateway independently
    // holds registration/delivery state, the local purge above does NOT
    // complete the Push-route row — the gateway must be notified over the
    // registered internal channel and report a processing result. A gateway
    // failure raises `deactivation_partial` (retried by the reconciliation
    // worker) instead of failing the deactivation.
    let push_routes_complete =
        !home || crate::deactivation_push_fanout::ensure_fanout(state, account_id).await;
    Ok(AccountDeactivationFanout {
        push_routes_complete,
        sessions_revoked,
        devices_revoked,
        keypackages_retired,
        push_routes_revoked,
        to_device_messages_dropped,
    })
}

async fn purge_delivery_state_for_account(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Result<(usize, usize), AppError> {
    let principal_id = account_id.principal_id.as_str();
    let devices = state
        .identities()
        .devices_for_actor(principal_id)
        .await
        .map_err(|error| AppError::internal(format!("device inventory lookup failed: {error}")))?;
    let mut to_device_messages_dropped = 0usize;
    let mut push_routes_revoked = 0usize;
    for device in devices {
        let purge = purge_device_delivery_state(state, account_id, &device.device_id).await?;
        to_device_messages_dropped += purge.to_device_messages_dropped;
        push_routes_revoked += purge.push_registrations_removed;
    }
    Ok((to_device_messages_dropped, push_routes_revoked))
}

async fn retire_owner_account_keypackages(
    state: &AppState,
    owner_account_id: arkret_wire::AccountId,
) -> Result<usize, AppError> {
    state
        .mls_key_packages()
        .retire_owner_account_keypackages(owner_account_id, now().as_second())
        .await
        .map_err(|error| AppError::internal(format!("mls keypackage retirement failed: {error}")))
}

#[allow(clippy::too_many_arguments)]
async fn append_account_state_change_audit(
    state: &AppState,
    principal_id: &str,
    changed_by: &str,
    previous_state: &str,
    next_state: &str,
    reason: Option<String>,
    changed_at: arkret_canonical::Timestamp,
    sessions_revoked: usize,
    devices_revoked: usize,
    keypackages_retired: usize,
    push_routes_revoked: usize,
    to_device_messages_dropped: usize,
) {
    // Product-private audit actions must not occupy the protocol `ak.` prefix.
    let payload = json!({
        "schema": "org.arkret.coland.account.state_change.v1",
        "actor": changed_by,
        "subject": principal_id,
        "from": previous_state,
        "to": next_state,
        "by": changed_by,
        "reason": reason,
        "timestamp": arkret_canonical::format_timestamp_canonical(changed_at),
        "sessions_revoked": sessions_revoked,
        "devices_revoked": devices_revoked,
        "keypackages_retired": keypackages_retired,
        "push_routes_revoked": push_routes_revoked,
        "to_device_messages_dropped": to_device_messages_dropped,
        "fanout_domains": [
            "bearer_sessions",
            "device_records",
            "keypackages",
            "push_routes",
            "to_device_queue"
        ],
    });
    append_audit_log(
        state,
        Some(principal_id),
        "org.arkret.coland.account.state_change",
        payload.clone(),
        "accepted",
    )
    .await;
    if changed_by != principal_id {
        append_audit_log(
            state,
            Some(changed_by),
            "org.arkret.coland.account.state_change",
            payload,
            "accepted",
        )
        .await;
    }
}

/// Persist operator evidence only when the durable propagation state machine
/// actually crosses the timeout or completion boundary. Target discovery by
/// itself is not an incomplete propagation and must never produce this audit.
pub(crate) async fn audit_account_status_propagation_transition(
    state: &AppState,
    transition: &coland_storage::AccountStatusPropagationProjectionTransition,
    deactivation: bool,
) {
    if !deactivation || (!transition.became_incomplete && !transition.became_complete) {
        return;
    }
    let projection = &transition.projection;
    for (transition_name, incomplete, outcome) in [
        (
            "incomplete",
            transition.became_incomplete,
            "pending_peer_ack",
        ),
        ("complete", transition.became_complete, "accepted"),
    ] {
        if !incomplete {
            continue;
        }
        append_audit_log(
            state,
            Some(projection.account_id.principal_id.as_str()),
            "org.arkret.coland.account.deactivation_propagation",
            json!({
                "schema": "org.arkret.coland.account.deactivation_propagation.v1",
                "account_authority_id": projection.account_authority_id,
                "account_id": projection.account_id,
                "account_status_record_id": projection.account_status_record_id,
                "status_sequence": projection.status_sequence,
                "propagation_state": transition_name,
                "pending_destination_count": projection.pending_destination_count,
                "deadline_at": projection.deadline_at,
                "updated_at": projection.updated_at,
                "deactivation_federation_incomplete": transition_name == "incomplete",
            }),
            outcome,
        )
        .await;
    }
}

pub(crate) fn deactivation_peer_service_targets_for_account(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Vec<Value> {
    let account_actor = arkret_wire::ActorId::account(account_id.clone()).to_string();
    let peers = state.projections().read(|projection| {
        let actor_realms = projection
            .members
            .values()
            .filter(|member| member.member == account_actor && member.state == "join")
            .map(|member| &member.realm_id)
            .collect::<std::collections::BTreeSet<_>>();
        projection
            .members
            .values()
            .filter(|member| member.state == "join" && actor_realms.contains(&member.realm_id))
            .map(|member| {
                (
                    member.realm_id.clone(),
                    member.member.clone(),
                    member.membership_event_ref.clone(),
                )
            })
            .collect::<Vec<_>>()
    });
    let mut targets: std::collections::BTreeMap<
        String,
        (
            std::collections::BTreeSet<String>,
            std::collections::BTreeSet<String>,
        ),
    > = std::collections::BTreeMap::new();
    for (realm_id, actor, frontier) in peers {
        let Ok(member_id) = serde_json::from_str::<arkret_wire::ActorId>(&actor) else {
            continue;
        };
        let Some(account) = member_id.as_account_id() else {
            continue;
        };
        let service_id = account.station_id.as_str();
        if service_id == state.service_id() {
            continue;
        }
        let entry = targets.entry(service_id.to_owned()).or_default();
        entry.0.insert(realm_id);
        if let Some(frontier) = frontier {
            entry.1.insert(frontier.to_owned());
        }
    }
    targets
        .into_iter()
        .map(|(service_id, (realm_ids, membership_frontier))| {
            json!({
                "service_id": service_id,
                "realm_ids": realm_ids.into_iter().collect::<Vec<_>>(),
                "membership_frontier": membership_frontier.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// Merge the rebuildable Realm-membership view into the durable affected
/// service index and return the complete known target set. Later source-family
/// observers use the same store; an index row never expires merely because a
/// current Realm projection no longer exposes the historical relationship.
pub(crate) async fn durable_deactivation_peer_service_targets_for_account(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Result<Vec<Value>, AppError> {
    let projected = deactivation_peer_service_targets_for_account(state, account_id);
    let observed_at = now();
    let local_service_id = arkret_wire::DidCoreId::new(state.service_id().clone())
        .map_err(|error| AppError::internal(format!("local service id is invalid: {error}")))?;
    let mut observations = state
        .account_lifecycle()
        .discover_account_status_affected_services(account_id, &local_service_id, observed_at)
        .await
        .map_err(|error| {
            AppError::internal(format!(
                "affected-service source discovery unavailable: {error}"
            ))
        })?;
    observations.extend(
        projected
            .iter()
            .filter_map(|target| target.get("service_id").and_then(Value::as_str))
            .map(|service_id| {
                Ok(coland_storage::AccountStatusAffectedServiceObservation {
                    service_id: arkret_wire::DidCoreId::new(service_id.to_owned()).map_err(
                        |error| {
                            AppError::internal(format!("affected service id is invalid: {error}"))
                        },
                    )?,
                    source: coland_storage::AccountStatusAffectedServiceSource::RealmMembership,
                    observed_at,
                })
            })
            .collect::<Result<Vec<_>, AppError>>()?,
    );
    let durable = state
        .account_lifecycle()
        .merge_account_status_affected_services(account_id, &observations)
        .await
        .map_err(|error| {
            AppError::internal(format!("affected-service index unavailable: {error}"))
        })?;
    let mut targets = projected
        .into_iter()
        .filter_map(|target| {
            let service_id = target
                .get("service_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)?;
            Some((service_id, target))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    for service_id in durable {
        if service_id.as_str() == state.service_id() {
            continue;
        }
        targets.entry(service_id.to_string()).or_insert_with(|| {
            json!({
                "service_id": service_id,
                "realm_ids": [],
                "membership_frontier": [],
            })
        });
    }
    Ok(targets.into_values().collect())
}

fn deterministic_erasure_receipt_id(
    issuer_id: &arkret_wire::DidCoreId,
    triggering_status_record_id: &arkret_wire::AccountStatusRecordId,
    storage_boundary: ErasureStorageBoundary,
) -> String {
    arkret_models_kernel::governance::erasure::account_erasure_receipt_id(
        issuer_id,
        triggering_status_record_id,
        storage_boundary,
    )
}

/// Drain the original retryable external prerequisites before the same-PG
/// Account-private evidence purge and first signed completion.
pub(crate) async fn prepare_account_status_erasure(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
) -> Result<(), AppError> {
    let fanout = run_account_deactivation_fanout(state, account_id).await?;
    if !fanout.push_routes_complete {
        return Err(crate::app_error!(
            TemporarilyUnavailable,
            "Account erasure is waiting for verified Gateway revoke receipts"
        ));
    }
    crate::routing::interop::erase_resumable_account_parts(state, account_id).await?;
    Ok(())
}

pub(crate) fn account_status_erasure_package(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    triggering_status_record_id: &arkret_wire::AccountStatusRecordId,
    completed_at: arkret_canonical::Timestamp,
) -> Result<ErasureReceiptPackage, AppError> {
    let actor = account_id.principal_id.as_str();
    let package = build_erasure_receipt_package(
        state,
        deterministic_erasure_receipt_id(
            &state.service_core_id(),
            triggering_status_record_id,
            ErasureStorageBoundary::AccountPrivateStore,
        ),
        triggering_status_record_id,
        ErasureSubject {
            kind: ErasureSubjectKind::Principal,
            subject_ref: actor.to_owned(),
        },
        ErasureScope {
            storage_boundary: ErasureStorageBoundary::AccountPrivateStore,
            realm_id: None,
            target_refs: None,
            retention_policy_id: None,
            service_scope: Some("account_status.erasure_execution".to_owned()),
        },
        vec![
            ErasedClass::AccountPrivateState,
            ErasedClass::PushRoutes,
            ErasedClass::DeviceSecrets,
            ErasedClass::ProjectionRows,
        ],
        completed_at,
    )?;
    package
        .validate_bindings()
        .map_err(|error| AppError::internal(format!("erasure package self-check: {error}")))?;
    Ok(package)
}

/// The deployment's independent receipt rail. Realm scope uses its durable
/// destinations; Account erasure without a Realm keeps the exact Actor tuple.
pub(crate) async fn fanout_erasure_receipt(
    state: &AppState,
    package: &ErasureReceiptPackage,
    account_id: Option<&arkret_wire::AccountId>,
) -> Result<(), AppError> {
    let receipt = &package.receipt;
    let peers = if let ErasureTrigger::Event { event_id } = &receipt.trigger {
        let realm = state
            .authority_commits()
            .committed_event(event_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .and_then(|original| original.event.require_realm_id().ok())
            .ok_or_else(|| AppError::capability_denied("missing accepted Realm trigger"))?;
        let governor = state
            .authority_commits()
            .current_authority(&realm)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .ok_or_else(|| AppError::capability_denied("unverified Realm governor"))?;
        if receipt
            .scope
            .as_ref()
            .is_some_and(|scope| scope.realm_id.as_ref() != Some(&realm))
        {
            return Err(AppError::capability_denied(
                "receipt scope differs from its trigger",
            ));
        }
        if governor.service_id != state.service_core_id() {
            return enqueue_erasure_receipt_to_targets(
                state,
                &[governor.service_id],
                package,
                true,
            )
            .await;
        }
        if receipt.scope.is_none() {
            return Err(AppError::capability_denied(
                "the governor cannot issue an empty inventory",
            ));
        }
        state
            .content_authority()
            .historical_content_holders(std::slice::from_ref(&realm))
            .await
    } else {
        let account = account_id.ok_or_else(|| {
            AppError::param_invalid("erasure scope lacks an exact Account or Realm")
        })?;
        let ErasureTrigger::AccountStatusRecord {
            account_status_record_id,
        } = &package.receipt.trigger
        else {
            return Err(AppError::param_invalid("missing Realm for Event erasure"));
        };
        let record = state
            .account_lifecycle()
            .erasure_account_record(account_status_record_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .ok_or_else(|| AppError::capability_denied("no accepted terminal Account record"))?;
        if &record.account_id != account
            || account.principal_id.as_str() != package.receipt.subject.subject_ref
        {
            return Err(AppError::capability_denied(
                "erasure receipt does not bind the accepted Account",
            ));
        }
        if receipt.scope.is_none()
            && (record.account_authority_id == state.service_core_id()
                || record.account_id.station_id == state.service_core_id())
        {
            return Err(AppError::capability_denied(
                "the AA and home cannot issue empty inventories",
            ));
        }
        if record.account_id.station_id != state.service_core_id() {
            // A non-origin execution is feedback to exactly the verified AA.
            return enqueue_erasure_receipt_to_targets(
                state,
                &[record.account_authority_id],
                package,
                false,
            )
            .await;
        }
        let targets = state
            .account_lifecycle()
            .erasure_home_seal(&record)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .ok_or_else(|| AppError::internal("home erasure remains unsealed"))?
            .peers
            .into_iter()
            .map(|peer| peer.service_id)
            .collect::<Vec<_>>();
        return enqueue_erasure_receipt_to_targets(state, &targets, package, false).await;
    }
    .map_err(|error| AppError::internal(format!("historical erasure holders: {error}")))?;
    enqueue_erasure_receipt_to_targets(state, &peers, package, false).await
}

async fn enqueue_erasure_receipt_to_targets(
    state: &AppState,
    peers: &[arkret_wire::DidCoreId],
    package: &ErasureReceiptPackage,
    event_feedback: bool,
) -> Result<(), AppError> {
    if package.receipt.issuer_id != state.service_core_id() {
        return Err(AppError::capability_denied(
            "erasure fanout belongs to another issuer",
        ));
    }
    package
        .validate_bindings()
        .map_err(|error| AppError::internal(format!("outbound erasure package: {error}")))?;
    let body = package.clone();
    let payload = arkret_canonical::canonical_json_string(&body)
        .map_err(|error| AppError::internal(error.to_string()))?;
    for peer in peers
        .iter()
        .filter(|peer| peer.as_str() != state.service_id())
    {
        let key = if event_feedback {
            coland_storage::event_erasure_feedback_key(&body.receipt.receipt_id, peer)
                .map_err(|e| AppError::internal(e.to_string()))?
        } else {
            format!("ak:outbox:erasure-receipt:{}", body.receipt.receipt_id)
        };
        crate::routing::federation::outbox::enqueue_outbound_with_lane(
            state,
            None,
            peer.as_str(),
            "/_arkret/peer/erasure-receipts",
            &key,
            &payload,
            None,
        )
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    }
    Ok(())
}

fn build_erasure_receipt_package(
    state: &AppState,
    receipt_id: String,
    triggering_status_record_id: &arkret_wire::AccountStatusRecordId,
    subject: ErasureSubject,
    scope: ErasureScope,
    erased_classes: Vec<ErasedClass>,
    completed_at: arkret_canonical::Timestamp,
) -> Result<ErasureReceiptPackage, AppError> {
    let issuer = arkret_identifiers::DidCoreId::new(state.service_id().clone())
        .map_err(|error| AppError::internal(format!("service DID is invalid: {error}")))?;
    let completed_at = arkret_canonical::normalize_timestamp_canonical(completed_at);
    let receipt = ErasureReceipt {
        receipt_id,
        trigger: ErasureTrigger::AccountStatusRecord {
            account_status_record_id: triggering_status_record_id.clone(),
        },
        schema: ErasureReceipt::SCHEMA.to_owned(),
        issuer_id: issuer,
        subject,
        applicable_storage_boundaries: vec![scope.storage_boundary],
        supersedes_receipt_id: None,
        scope: Some(scope),
        outcome: ErasureAttemptOutcome::Completed,
        erased_classes: Some(erased_classes),
        verification_linkage: None,
        legal_hold_ref: None,
        completed_at,
        issued_at: Some(completed_at),
        proofs: Vec::new(),
    };
    sign_erasure_receipt(state, receipt)
}

/// Storage calls this only under the accepted terminal record's fence. The
/// resource id is minted once; all delivery attempts read the sealed lookup.
pub(crate) fn admission_erasure_lookup(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
    completed_at: arkret_canonical::Timestamp,
    block: Option<coland_storage::AccountErasureBlock>,
) -> Result<coland_storage::IdempotencyRecord, AppError> {
    use arkret_models_kernel::governance::erasure::{
        ErasureReceiptAcceptance, ErasureReceiptAcceptanceStatus,
    };
    let issuer_id = state.service_core_id();
    if (block.is_none() && issuer_id == record.account_id.station_id)
        || record.account_authority_id != record.account_id.station_id
        || record.status
            != arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        return Err(AppError::capability_denied(
            "invalid terminal erasure admission",
        ));
    }
    let (receipt_id, applicable_storage_boundaries, scope, outcome, erased_classes, legal_hold_ref) =
        match block {
            Some(block) => (
                deterministic_erasure_receipt_id(
                    &issuer_id,
                    &record.account_status_record_id,
                    block.boundary,
                ),
                block.boundaries,
                Some(ErasureScope {
                    storage_boundary: block.boundary,
                    realm_id: None,
                    target_refs: None,
                    retention_policy_id: None,
                    service_scope: Some("account_status.erasure_execution".to_owned()),
                }),
                ErasureAttemptOutcome::BlockedByLegalHold,
                Some(Vec::new()),
                Some(block.legal_hold_ref),
            ),
            None => (
                format!("ak:receipt:{}", uuid::Uuid::now_v7()),
                Vec::new(),
                None,
                ErasureAttemptOutcome::NoApplicableBoundaries,
                None,
                None,
            ),
        };
    let package = sign_erasure_receipt(
        state,
        ErasureReceipt {
            receipt_id: receipt_id.clone(),
            trigger: ErasureTrigger::AccountStatusRecord {
                account_status_record_id: record.account_status_record_id.clone(),
            },
            schema: ErasureReceipt::SCHEMA.to_owned(),
            issuer_id,
            subject: ErasureSubject {
                kind: ErasureSubjectKind::Principal,
                subject_ref: record.account_id.principal_id.to_string(),
            },
            applicable_storage_boundaries,
            supersedes_receipt_id: None,
            scope,
            outcome,
            erased_classes,
            verification_linkage: None,
            legal_hold_ref,
            completed_at,
            issued_at: Some(completed_at),
            proofs: Vec::new(),
        },
    )?;
    crate::routing::federation::erasure_receipts::lookup_record(
        state,
        &package,
        ErasureReceiptAcceptance {
            status: ErasureReceiptAcceptanceStatus::Accepted,
            receipt_id,
        },
        Some(record.account_authority_id.clone()),
    )
}

fn sign_erasure_receipt(
    state: &AppState,
    mut receipt: ErasureReceipt,
) -> Result<ErasureReceiptPackage, AppError> {
    let proof_payload = receipt
        .canonical_proof_input()
        .map_err(|error| AppError::internal(format!("erasure receipt proof input: {error}")))?;
    let verification_method =
        arkret_wire::DidUrl::new(format!("{}#station-signing", state.service_did())).map_err(
            |error| {
                AppError::internal(format!(
                    "erasure receipt verification method is invalid: {error}"
                ))
            },
        )?;
    let signature = arkret_signatures::sign_native_ed25519(
        state.station_signing_key().as_ref(),
        &proof_payload,
    );
    receipt.proofs.push(ErasureReceiptProof {
        verification_method,
        signature,
    });
    receipt
        .validate_minimal()
        .map_err(|error| AppError::internal(format!("erasure receipt self-check: {error}")))?;
    Ok(ErasureReceiptPackage { receipt })
}

async fn persist_account_lifecycle_record(
    state: &AppState,
    account_pk: coland_storage::AccountPk,
    account_id: &arkret_wire::AccountId,
    record: &AccountLifecycleState,
) -> Result<(), AppError> {
    if record.state == "active" {
        state
            .identities()
            .delete_account_lifecycle(account_pk, account_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))
    } else {
        state
            .identities()
            .save_account_lifecycle(account_pk, account_id, record.clone())
            .await
            .map_err(|error| AppError::internal(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_target_accepts_soft_logged_out() {
        assert_eq!(
            parse_account_lifecycle_target_state("soft_logged_out").unwrap(),
            AccountStatus::SoftLoggedOut
        );
    }

    #[test]
    fn lifecycle_target_rejects_erasure_pending() {
        assert!(parse_account_lifecycle_target_state("erasure_pending").is_err());
    }

    #[test]
    fn lifecycle_target_rejects_unknown_state() {
        assert!(parse_account_lifecycle_target_state("pending_deletion").is_err());
    }
}

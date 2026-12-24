//! `committed_replication` on a non-governance member Station
//! (`federation.md` §3 and §4.1.1).
//!
//! Each item is judged in request order and stored or rejected on its own:
//! the producer proof must be self-consistent, the source StreamCommit must
//! verify under the Realm's current authority chain as served and verified
//! from the authenticated source Station, and the Commit must directly follow
//! the stream this Station holds. A human device of an Account this Station
//! hosts is still verified against local PCR. The only way to open a held
//! Realm stream is the verified join of a member this Station hosts, which
//! leaves it pending anchor: this Station then anchors it on the governing
//! Station's bootstrap snapshot, and fills any gap in front of a replica
//! that arrived before its predecessors, through the peer reads
//! ([`super::replica_anchor`]). Nothing is admitted, re-signed or fanned out
//! again.

use std::collections::BTreeMap;

use arkret_models_kernel::authority_commit::{
    CommittedEventReplicationOutcome, CommittedEventSubmission, CommittedReplicationBranch,
    PeerCommittedReplicationRequestBody, PeerCommittedReplicationResponseBody,
};
use arkret_models_kernel::governance::membership_invite::{
    MembershipPayload, MembershipPayloadState,
};
use arkret_wire::{ErrorCode, RealmId, StreamRef};
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_services::committed_receipt::{
    CommitContinuity, verify_committed_event_receipt_with_source,
};
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{
    CommittedReplica, CommittedReplicaOutcome, CommittedReplicaRole, ConflictCode,
    VerifiedMlsWelcome,
};

use super::AppState;
use crate::routing::realm_join::LocatedRealmAuthority;

fn temporarily_unavailable(detail: impl std::fmt::Display) -> ServiceError {
    ServiceError::Conflict(format!(
        "{}: {detail}",
        ConflictCode::TemporarilyUnavailable
    ))
}

/// The reason one item was not stored. A local store or read fault is not a
/// judgement of the item, so it fails the whole request and the source
/// retries the unconfirmed items.
fn rejection_reason(error: ServiceError) -> ServiceResult<String> {
    match &error {
        ServiceError::SchemaViolation(_) => Ok(ErrorCode::SCHEMA_VIOLATION.to_owned()),
        ServiceError::MlsApprovalShortfall(_) => Err(error),
        ServiceError::UnsupportedEventKind(_) => {
            Ok(arkret_wire::ReasonCode::UNSUPPORTED_EVENT_KIND.to_owned())
        }
        ServiceError::NotFound(_) => Ok(ConflictCode::DependencyMissing.as_str().to_owned()),
        ServiceError::Conflict(detail) => {
            if error.conflict_code() == Some(ConflictCode::TemporarilyUnavailable) {
                return Err(error);
            }
            let token = detail
                .split_once(": ")
                .map_or(detail.as_str(), |(head, _)| head);
            let registered =
                ConflictCode::from_detail(token).is_some() || ErrorCode::from_wire(token).is_some();
            Ok(if registered {
                token.to_owned()
            } else {
                ErrorCode::FAILED_PRECONDITION.to_owned()
            })
        }
        ServiceError::Database(_) | ServiceError::Internal(_) => Err(error),
    }
}

/// The hosted member whose verified join the item is, the one Event that may
/// open its held Realm stream: the member's own `ak.member.state{join}` or
/// the directed invitee's `ak.invite.accept`, which is that invitee's join
/// (`governance-objects.md` §5.3).
pub(super) fn hosted_member_join(
    state: &AppState,
    event: &arkret_wire::Event,
    source_commit: &arkret_wire::StreamCommit,
) -> Option<arkret_wire::AccountId> {
    if source_commit.stream_ref
        != arkret_wire::StreamRef::from_scope(&event.scope_ref, None).ok()?
    {
        return None;
    }
    hosted_member_join_event(state, event)
}

/// Classify an opening join without granting admission or replica authority.
pub(super) fn hosted_member_join_event(
    state: &AppState,
    event: &arkret_wire::Event,
) -> Option<arkret_wire::AccountId> {
    let event_realm_id = event.require_realm_id().ok()?;
    let member = match event.kind {
        arkret_wire::EventKind::MemberState => {
            let payload = serde_json::to_value(&event.payload)
                .and_then(serde_json::from_value::<MembershipPayload>)
                .ok()?;
            if payload.membership != MembershipPayloadState::Join
                || payload
                    .realm_id
                    .as_ref()
                    .is_some_and(|realm_id| realm_id != &event_realm_id)
            {
                return None;
            }
            payload.member_id
        }
        arkret_wire::EventKind::InviteAccept | arkret_wire::EventKind::RealmInviteLinkAccept => {
            event.actor_id.clone()
        }
        _ => return None,
    };
    match member {
        arkret_wire::ActorId::Account { account_id }
            if account_id.station_id == state.service_core_id() =>
        {
            Some(account_id)
        }
        _ => None,
    }
}

/// encryption-and-audit.md §2.2 (cross-station recipient): the Welcomes of a
/// replicated `ak.mls.commit` whose recipients this Station hosts and whose
/// claims, as this Station's own claim destination, it re-verifies against
/// its ledger exactly as the governance Station verifies a local recipient's
/// claim (device-lifecycle.md §9.2.3). A Welcome that fails is dropped with a
/// restricted log line and never judges the Commit replica.
async fn verified_replicated_welcomes(
    state: &AppState,
    item: &CommittedEventSubmission,
) -> ServiceResult<Vec<VerifiedMlsWelcome>> {
    let event = &item.event_submission.event;
    let mut verified = Vec::new();
    for welcome in item.welcomes.iter().flatten() {
        let refused = |detail: &dyn std::fmt::Display| {
            tracing::warn!(
                welcome_id = %welcome.welcome_id.as_str(),
                %detail,
                "replicated MLS Welcome refused by its claim destination"
            );
        };
        if crate::routing::actor_delivery_station(state, &welcome.recipient_actor_id)
            .await
            .map_err(|error| {
                coland_services::ServiceError::Conflict(format!("temporarily_unavailable: {error}"))
            })?
            != state.service_core_id()
        {
            refused(&"the recipient is not hosted here");
            continue;
        }
        let preparation: ServiceResult<_> = async {
            let (claim, record, _, resolution) = super::authority_mls_unit::resolve_claim(
                state,
                event,
                welcome,
                Some(item.source_commit.committed_at),
            )
            .await?;
            let guard = super::authority_mls_unit::native_welcome_target(state, welcome).await?;
            arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
                &record.claim_attestation,
                &resolution.service_id,
                &resolution,
            )
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
            let source = arkret_models_kernel::authority_commit::MlsAddClaimSource {
                claim_attestation: record.claim_attestation,
                claim_issuer_resolution: resolution,
                leaf_allocation: None,
            };
            Ok((claim, guard, source))
        }
        .await;
        match preparation {
            Ok((claim, guard, source)) => {
                verified.push(VerifiedMlsWelcome {
                    delivery: welcome.clone(),
                    claim: Some(claim),
                    applet_device_scope_guard: guard,
                    claim_bundle: None,
                    claim_source: Some(source),
                });
            }
            Err(error @ (ServiceError::Database(_) | ServiceError::Internal(_))) => {
                return Err(error);
            }
            Err(error) => refused(&error),
        }
    }
    Ok(verified)
}

/// Install the existing hosted reader's current projection when available.
/// Acquisition is best effort so temporary unavailability cannot reject the
/// accepted replication. The native delivery gate still checks the local cut.
async fn refresh_welcome_baseline(
    state: &AppState,
    commit: &arkret_wire::StreamCommit,
    welcomes: &[VerifiedMlsWelcome],
    authority: &LocatedRealmAuthority,
) {
    if !welcomes.iter().any(|welcome| {
        matches!(
            welcome.delivery.recipient_endpoint,
            arkret_wire::EndpointId::AgentRuntime { .. }
        )
    }) || !matches!(
        arkret_wire::GenesisGovernance::from_genesis(&authority.bundle.genesis_event),
        Ok(arkret_wire::GenesisGovernance::Collaboration)
    ) {
        return;
    }
    if let Ok(Some(head)) = state
        .authority_commits()
        .replica_authorization_head(&commit.stream_ref)
        .await
        && (head.stream_position > commit.stream_position
            || (head.stream_position == commit.stream_position
                && head.commit_id == commit.commit_id))
    {
        return;
    }
    if crate::boxed_future(|| super::replica_anchor::refresh_current_baseline(state, commit, None))
        .await
        .is_err()
    {
        tracing::warn!(
            stage = "replicated_welcome_baseline_pending",
            "verified Welcome awaits local current"
        );
    }
}

async fn prepare_or_replicate_one(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    authorities: &mut BTreeMap<RealmId, LocatedRealmAuthority>,
    item: &CommittedEventSubmission,
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    receipt: Option<&coland_storage::IdempotencyRecord>,
    deferred: Option<&mut Vec<CommittedReplica>>,
) -> ServiceResult<(CommittedReplicaOutcome, bool)> {
    item.validate()
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    let event = &item.event_submission.event;
    if item.join_grant.is_some() && hosted_member_join(state, event, &item.source_commit).is_none()
    {
        return Err(ServiceError::SchemaViolation(
            "winning grant must be delivered only to the joining member's Station".into(),
        ));
    }
    super::authority_port::refuse_actor_private_event(&event.kind)?;
    let commit = &item.source_commit;
    if state
        .authority_commits()
        .is_stream_quarantined(&commit.stream_ref)
        .await?
    {
        return Err(ServiceError::Conflict(format!(
            "{}: stream is frozen due to persisted federation equivocation evidence",
            ConflictCode::ForkQuarantine
        )));
    }
    if event.is_sidecar_genesis()
        || state
            .authority_commits()
            .sidecar_private_realm_id(&event.scope_ref)
            .await?
            .is_some()
        || !matches!(commit.stream_ref, StreamRef::Realm { .. })
    {
        return Err(ServiceError::UnsupportedEventKind(
            "replication requires a shared Realm original".to_owned(),
        ));
    }
    let current_authority = state
        .authority_commits()
        .current_authority(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .await?;
    if current_authority
        .as_ref()
        .is_some_and(|authority| authority.service_id == state.service_core_id())
    {
        return Err(ServiceError::Conflict(format!(
            "{}: this Station governs the Realm and accepts no replica of it",
            ConflictCode::ForkQuarantine
        )));
    }
    if !authorities.contains_key(
        &event
            .require_realm_id()
            .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
    ) {
        let located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &event.require_realm_id().map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            &peer.source_service_id,
        )
        .await
        .map_err(|error| {
            if current_authority
                .as_ref()
                .is_some_and(|authority| authority.service_id != peer.source_service_id)
            {
                ServiceError::Conflict(
                    "capability_denied: the authenticated peer is not the Realm's current origin service"
                        .to_owned(),
                )
            } else {
                temporarily_unavailable(format!("source Realm authority: {error}"))
            }
        })?;
        authorities.insert(
            event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            located,
        );
    }
    let located = authorities
        .get_mut(
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        )
        .ok_or_else(|| ServiceError::internal("verified Realm authority vanished"))?;
    let welcomes = verified_replicated_welcomes(state, item).await?;
    if let Some(existing) = state
        .authority_commits()
        .committed_event_by_commit_id(&commit.commit_id)
        .await?
        .filter(|_| deferred.is_none())
    {
        if existing.commit == *commit && existing.event == *event {
            let original_fact = state
                .authority_commits()
                .producer_signer_fact(event, commit)
                .await?;
            if original_fact != item.producer_signer_fact {
                return Err(ServiceError::Conflict(
                    "duplicate_conflict: original replicated Human source differs".into(),
                ));
            }
            if receipt.is_none()
                && item.join_grant.is_none()
                && welcomes.is_empty()
                && !matches!(
                    event.kind,
                    arkret_wire::EventKind::MlsGenesis
                        | arkret_wire::EventKind::MlsCommit
                        | arkret_wire::EventKind::RealmGovernanceStationChange
                )
            {
                return Ok((CommittedReplicaOutcome::Duplicate, false));
            }
            // A replay may retain exact Genesis provenance or queue outstanding
            // Welcomes only after re-proving this authenticated peer's origin.
            if receipt.is_none() && item.join_grant.is_none() {
                refresh_welcome_baseline(state, commit, &welcomes, located).await;
                let outcome = state
                    .authority_commits()
                    .queue_replicated_welcomes(
                        event,
                        commit,
                        item.genesis_event_ref.as_ref(),
                        &welcomes,
                        crate::wire::now(),
                    )
                    .await?;
                refresh_welcome_baseline(state, commit, &welcomes, located).await;
                return Ok((outcome, false));
            }
        } else {
            return Err(ServiceError::Conflict(format!(
                "{}: the Commit id is held with different content",
                ConflictCode::DuplicateConflict
            )));
        }
    }
    if arkret_identity::RealmAuthorityKeyDirectory::public_key_at(
        &located.keys,
        &commit.signature.verification_method,
        commit.signature.created_at,
    )
    .is_none()
    {
        crate::routing::realm_join::insert_historical_method_key(
            state,
            &mut located.keys,
            &commit.signature.verification_method,
            commit.signature.created_at,
            &located.bundle,
        )
        .await
        .map_err(|error| temporarily_unavailable(format!("StreamCommit signing key: {error}")))?;
    }
    // The locked installation proves exact replay or direct succession.
    // An unlocked head can advance after the duplicate lookup and wrongly
    // reject the same Commit concurrently delivered by another peer request.
    // Receipt verification still checks every signature and Event binding.
    verify_committed_event_receipt_with_source(
        state.persistence(),
        event,
        commit,
        CommitContinuity::Standalone,
        &located.authority,
        &located.keys,
        &state.service_core_id(),
        state.projections().realm_digest_suite(
            event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                .as_str(),
        ),
        item.producer_signer_fact.as_ref(),
    )
    .await?;
    if let Some(existing) = state
        .authority_commits()
        .equivocating_commit_at_coordinate(
            &commit.stream_ref,
            commit.governance_generation,
            commit.stream_position,
            &commit.commit_id,
        )
        .await?
    {
        state
            .authority_commits()
            .record_stream_equivocation_quarantine(&existing, commit)
            .await?;
        return Err(ServiceError::Conflict(format!(
            "{}: verified equivocation at stream position {} triggered persistent quarantine",
            ConflictCode::ForkQuarantine,
            commit.stream_position
        )));
    }
    let role = if let Some(member_account_id) = hosted_member_join(state, event, commit) {
        CommittedReplicaRole::OpeningJoin { member_account_id }
    } else if deferred.is_none()
        && super::authority_forward::own_membership::ordinary_action(event)
            == Some(MembershipPayloadState::Leave)
        && event
            .actor_id
            .as_account_id()
            .is_some_and(|a| a.station_id == state.service_core_id())
        && item.event_submission == arkret_wire::EventAdmissionSubmission::new(event.clone())
        && item.join_grant.is_none()
        && item.genesis_event_ref.is_none()
        && item.welcomes.is_none()
        && item.producer_signer_fact.is_some()
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&located.bundle.genesis_event)
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
            arkret_wire::GenesisGovernance::Collaboration
        )
        && super::authority_forward::own_membership::original_signer_bound(
            state, located, event, commit,
        )
        .await?
    {
        CommittedReplicaRole::OwnLeave
    } else if let Some(target) = termination_target(state, item)
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&located.bundle.genesis_event)
                .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
            arkret_wire::GenesisGovernance::Collaboration
        )
    {
        CommittedReplicaRole::GovernanceTermination {
            target,
            seal_only: deferred.is_some(),
        }
    } else {
        CommittedReplicaRole::HeldStream
    };
    let replica = CommittedReplica {
        scan_redaction: None,
        endpoint_auth_bundle: item
            .producer_signer_fact
            .as_ref()
            .and_then(|fact| fact.user_bundle_id())
            .and_then(|id| bundles.iter().find(|entry| &entry.endpoint_bundle_id == id))
            .cloned(),
        join_grant: item.join_grant.clone(),
        local_service_id: state.service_core_id(),
        authority: located.current_authority(),
        historical_commit: (commit.governance_generation < located.authority.current_generation())
            .then(|| {
                located
                    .authority
                    .verify_historical_commit(commit, &located.keys)
            })
            .transpose()
            .map_err(temporarily_unavailable)?,
        event: event.clone(),
        commit: commit.clone(),
        producer_signer_fact: item.producer_signer_fact.clone(),
        genesis_event_ref: item.genesis_event_ref.clone(),
        role,
        received_at: crate::wire::now(),
        welcomes,
    };
    if let Some(deferred) = deferred {
        deferred.push(replica);
        return Ok((CommittedReplicaOutcome::Stored, false));
    }
    // A covering snapshot installs independently of the accepted originals.
    // With a healthy governor the queue can therefore first become visible at
    // the correct cut. If a pending cut needs the physical Add, retry after
    // storing it. A preceding acquisition never substitutes for this write.
    refresh_welcome_baseline(state, commit, &replica.welcomes, located).await;
    let (outcome, fresh) = state
        .authority_commits()
        .install_committed_peer_replica(&replica, receipt)
        .await?;
    refresh_welcome_baseline(state, commit, &replica.welcomes, located).await;
    if fresh {
        crate::routing::events::notify::dispatch_committed_event_notifications(state, event).await;
    }
    Ok((outcome, fresh))
}

async fn replicate_one(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    authorities: &mut BTreeMap<RealmId, LocatedRealmAuthority>,
    item: &CommittedEventSubmission,
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    receipt: Option<&coland_storage::IdempotencyRecord>,
) -> ServiceResult<(CommittedReplicaOutcome, bool)> {
    let outcome =
        prepare_or_replicate_one(state, peer, authorities, item, bundles, receipt, None).await;
    if outcome
        .as_ref()
        .is_err_and(|error| needs_reaction_baseline(&item.event_submission.event.kind, error))
    {
        // The failed native transaction has already rolled back. A fresh
        // complete governing Snapshot can cover a formerly hidden target;
        // replaying its old ADD history cannot supply the missing baseline.
        super::replica_anchor::refresh_current_baseline(state, &item.source_commit, None)
            .await
            .map_err(temporarily_unavailable)?;
        authorities.remove(
            &item
                .event_submission
                .event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        );
        return prepare_or_replicate_one(state, peer, authorities, item, bundles, receipt, None)
            .await.map_err(|error| {
                if needs_reaction_baseline(&item.event_submission.event.kind, &error) {
                    temporarily_unavailable("Reaction current still requires a complete governing Snapshot after one refresh")
                } else { error }
            });
    }
    outcome
}

fn needs_reaction_baseline(kind: &arkret_wire::EventKind, error: &ServiceError) -> bool {
    matches!(
        kind,
        arkret_wire::EventKind::ReactionAdd | arkret_wire::EventKind::ReactionRemove
    ) && error.conflict_code() == Some(ConflictCode::DependencyMissing)
}

/// Judge every item of one `committed_replication` request in order.
fn termination_target(
    state: &AppState,
    item: &CommittedEventSubmission,
) -> Option<arkret_wire::AccountId> {
    let event = &item.event_submission.event;
    if event.kind != arkret_wire::EventKind::MemberState
        || item.join_grant.is_some()
        || item.welcomes.is_some()
        || item.genesis_event_ref.is_some()
    {
        return None;
    }
    let payload: MembershipPayload =
        serde_json::from_value(serde_json::to_value(&event.payload).ok()?).ok()?;
    if !matches!(
        payload.membership,
        MembershipPayloadState::Leave | MembershipPayloadState::Ban
    ) || payload.strand_id.is_some()
        || payload
            .realm_id
            .as_ref()
            .is_some_and(|id| Some(id) != event.require_realm_id().ok().as_ref())
        || payload.member_id == event.actor_id
    {
        return None;
    }
    payload
        .member_id
        .as_account_id()
        .filter(|a| a.station_id == state.service_core_id())
        .cloned()
}

pub(super) async fn receive(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    request: PeerCommittedReplicationRequestBody,
) -> ServiceResult<PeerCommittedReplicationResponseBody> {
    arkret_wire::validate_endpoint_auth_dictionary(
        &request.endpoint_auth_bundles,
        request
            .replications
            .iter()
            .filter_map(|r| r.producer_signer_fact.as_ref()?.user_bundle_id()),
    )
    .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
    validate_replication_batch_coordinates(&request.replications)?;
    let mut authorities = BTreeMap::new();
    // Seal before computing receipts. A pending sibling can itself be terminated
    // later in this batch. No item in this pass may install shared stream rows.
    for item in &request.replications {
        if termination_target(state, item).is_none() {
            continue;
        }
        let mut prepared = Vec::new();
        if prepare_or_replicate_one(
            state,
            peer,
            &mut authorities,
            item,
            &request.endpoint_auth_bundles,
            peer.replay_receipt.as_ref(),
            Some(&mut prepared),
        )
        .await
        .is_ok()
            && let Some(replica) = prepared.pop()
            && matches!(
                replica.role,
                CommittedReplicaRole::GovernanceTermination { .. }
            )
        {
            // The regular pass below independently verifies and reports per-item errors.
            let _ = state
                .authority_commits()
                .install_committed_peer_replica(&replica, None)
                .await;
        }
    }
    let mut replication_outcomes = Vec::with_capacity(request.replications.len());
    let mut converge = std::collections::BTreeSet::new();
    for item in &request.replications {
        let receipt = peer
            .replay_receipt
            .as_ref()
            .map(|base| -> ServiceResult<_> {
                let mut receipt = base.clone();
                let commit = &item.source_commit;
                receipt.idempotency_key = arkret_canonical::canonical_sha256(&(
                    &peer.source_service_id,
                    state.service_core_id(),
                    &commit.stream_ref,
                    commit.governance_generation,
                    commit.stream_position,
                    &commit.commit_id,
                ))
                .map_err(|error| ServiceError::Internal(error.to_string()))?
                .to_string();
                receipt.request_hash = arkret_canonical::canonical_sha256(item)
                    .map_err(|error| ServiceError::Internal(error.to_string()))?
                    .to_string();
                Ok(receipt)
            })
            .transpose()?;
        let record = match replicate_one(
            state,
            peer,
            &mut authorities,
            item,
            &request.endpoint_auth_bundles,
            receipt.as_ref(),
        )
        .await
        {
            Ok((CommittedReplicaOutcome::Stored, fresh)) => {
                // A stored join that opened the stream leaves it pending
                // anchor; anchoring it is this Station's next step.
                if fresh {
                    converge.insert(item.source_commit.stream_ref.clone());
                }
                CommittedEventReplicationOutcome::Stored {}
            }
            Ok((CommittedReplicaOutcome::Duplicate, _)) => {
                CommittedEventReplicationOutcome::Duplicate {}
            }
            Err(error) => {
                let reason_code = rejection_reason(error)?;
                // A pending anchor or a gap in front of the item: pull the
                // missing prefix so the sender's retry can be stored.
                if reason_code == ConflictCode::DependencyMissing.as_str() {
                    converge.insert(item.source_commit.stream_ref.clone());
                }
                CommittedEventReplicationOutcome::Rejected { reason_code }
            }
        };
        replication_outcomes.push(record);
    }
    for stream in converge {
        super::replica_anchor::spawn_converge_stream(state, stream);
    }
    Ok(PeerCommittedReplicationResponseBody {
        branch: CommittedReplicationBranch::CommittedReplication,
        replication_outcomes,
    })
}

fn validate_replication_batch_coordinates(
    replications: &[CommittedEventSubmission],
) -> ServiceResult<()> {
    let mut seen_commit_ids = std::collections::HashSet::with_capacity(replications.len());
    let mut last_by_stream: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for item in replications {
        item.validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let commit = &item.source_commit;
        if !seen_commit_ids.insert(&commit.commit_id) {
            return Err(ServiceError::SchemaViolation(
                "replication batch contains duplicate commit_id".to_owned(),
            ));
        }
        let stream_key_bytes = arkret_canonical::canonical_json_bytes(&commit.stream_ref)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let key = stream_key_bytes;
        if let Some(&prev_pos) = last_by_stream.get(&key)
            && commit.stream_position <= prev_pos
        {
            return Err(ServiceError::SchemaViolation(format!(
                "replication batch coordinates for stream must be strictly ascending without duplicates (got {} after {})",
                commit.stream_position, prev_pos
            )));
        }
        last_by_stream.insert(key, commit.stream_position);
    }
    Ok(())
}

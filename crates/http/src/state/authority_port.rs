//! Adapter from the public authority protocol to this Station's durable store.
//!
//! Stream reads, guarded ordinary Realm bootstrap and the guarded Event unit
//! are live. A self Event whose Realm another Station governs is forwarded
//! with fresh producer device evidence, and a forwarded Event is admitted
//! here from that evidence (device-lifecycle §8.2.2). Other mutation branches
//! remain closed until the serving layer can prove the producer and current
//! authorization at the authority transaction cut.

use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, AuthorityRealmAuthorityHandoffRequestBody,
    DirectConversationFoundingAcceptanceOutcome, DirectConversationFoundingUnitSubmission,
    OrdinaryRealmBootstrapAcceptanceOutcome, OrdinaryRealmBootstrapUnitSubmission,
    PeerAuthorityForwardEventRequestBody, PeerAuthorityForwardMlsRequestBody,
};
use arkret_wire::{
    AuthoritySubmitResponseBody, EventAdmissionSubmission, MlsCommitSubmission,
    RealmAuthorityBundle, RealmAuthorityBundleRequestBody, RealmAuthorityHandoff,
    StreamScanRequestBody,
};
use coland_services::authority_commit::{AuthenticatedPeerContext, AuthorityProtocolPort};
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};

use super::AppState;

fn ordinary_mls_outcome(
    outcome: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody,
) -> ServiceResult<AuthoritySubmitResponseBody> {
    match outcome {
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
            outcome,
        ) => Ok(outcome),
        _ => Err(ServiceError::internal(
            "complete MLS retry stored an aggregate outcome",
        )),
    }
}

/// The self Event admission unit a kind reaches on this Station.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SelfEventRoute {
    /// `ak.key_backup.active_series`: the same-cut pointer unit.
    KeyBackupPointer,
    /// `ak.identity.accountability_grant`: the issuer-PCR accountability unit.
    AccountabilityGrant,
    Consent,
    /// `ak.mls.genesis`: the Event-carried MLS public-transition unit.
    Mls,
    /// Kinds with an atomic native authorization/source cut in their scope.
    GuardedUnit,
}

fn route_submitted_event(event: &arkret_wire::Event) -> ServiceResult<SelfEventRoute> {
    self_event_route(&event.kind)
}

/// Select the self Event unit for `kind` before any authority cut is read.
///
/// Every other active standard kind has no current-state authority cut here
/// and is refused with the universal `unsupported_event_kind`, never an
/// internal failure, so the refusal is a stable wire code and nothing is
/// written. A kind outside the registry cannot pass envelope validation; if
/// one did, it is a closed-schema violation, not an unsupported active kind.
fn self_event_route(kind: &arkret_wire::EventKind) -> ServiceResult<SelfEventRoute> {
    use arkret_wire::EventKind;
    match kind {
        EventKind::KeyBackupActiveSeries => Ok(SelfEventRoute::KeyBackupPointer),
        EventKind::IdentityAccountabilityGrant => Ok(SelfEventRoute::AccountabilityGrant),
        EventKind::ConsentReplace => Ok(SelfEventRoute::Consent),
        EventKind::MlsGenesis => Ok(SelfEventRoute::Mls),
        EventKind::MlsCommit => Err(ServiceError::SchemaViolation(
            "MLS Commit requires the complete MlsCommitSubmission".into(),
        )),
        EventKind::MlsHistoryRequest
        | EventKind::MlsHistoryGrant
        | EventKind::MlsHistoryRecovery
        | EventKind::RealmActorStatusSet
        | EventKind::RealmActorRecoverySet
        | EventKind::RealmGhostProfileUpdate
        | EventKind::RealmGhostStatusSet
        | EventKind::AppletBridgeError
        | EventKind::SidecarSoloBegin
        | EventKind::SidecarAudienceConfirm
        | EventKind::SidecarPermissionSet
        | EventKind::SidecarEndpointConfirm
        | EventKind::SidecarContextAttach
        | EventKind::SidecarExchangeControl
        | EventKind::RealmOrganization
        | EventKind::RealmOwnerTransfer
        | EventKind::RealmAuthorityReset
        | EventKind::RealmLink
        | EventKind::RealmJoinRule
        | EventKind::RealmHistoryAccess
        | EventKind::RealmDiscovery
        | EventKind::RealmAlias
        | EventKind::RealmSchema
        | EventKind::RealmSearchPolicy
        | EventKind::ActorProfileRealmOverride
        | EventKind::Redaction
        | EventKind::StrandCreate
        | EventKind::RealmProfile
        | EventKind::RealmTombstone
        | EventKind::RealmArchive
        | EventKind::RealmRestore
        | EventKind::RealmFreeze
        | EventKind::RealmUnfreeze
        | EventKind::RealmGovernanceStationChange
        | EventKind::StrandUpdate
        | EventKind::StrandTracksUpdate
        | EventKind::RsvpSet
        | EventKind::StrandArchive
        | EventKind::StrandRestore
        | EventKind::StrandStageSet
        | EventKind::StrandMove
        | EventKind::StrandReorder
        | EventKind::SpaceRebalanceRanks
        | EventKind::StrandWatchSet
        | EventKind::AgentInteractionSet
        | EventKind::AgentActionApprove
        | EventKind::SpaceCreate
        | EventKind::SpaceUpdate
        | EventKind::SpaceParent
        | EventKind::SpaceTombstone
        | EventKind::SchemaDefine
        | EventKind::RealmPolicyBundle
        | EventKind::PolicySet
        | EventKind::PolicyAction
        | EventKind::RealmDefaultStrandSet
        | EventKind::ScopeReadReceiptPolicy
        | EventKind::RealmPlaintextVisibleServices
        | EventKind::RealmPreviewPolicy
        | EventKind::RealmAssetPrivacyPolicy
        | EventKind::MemberIdentityUpdate
        | EventKind::CallCreate
        | EventKind::CallState
        | EventKind::CallRecordingStart
        | EventKind::RealmMediaService
        | EventKind::MessageCreate
        | EventKind::MemberState
        | EventKind::CapabilityGrant
        | EventKind::MessageRevise
        | EventKind::MessageRedact
        | EventKind::PollClose
        | EventKind::ModerationDecision
        | EventKind::ModerationReviewResolve
        | EventKind::ModerationDecisionLift
        | EventKind::RealmInviteLinkCreate
        | EventKind::RealmInviteLinkRevoke
        | EventKind::RealmInviteLinkAccept
        | EventKind::InviteCreate
        | EventKind::InviteRevoke
        | EventKind::InviteCancel
        | EventKind::InviteAccept
        | EventKind::CapabilityRevoke
        | EventKind::CapabilityRelinquish
        | EventKind::RelationCreate
        | EventKind::RelationReplace
        | EventKind::RelationUpdate
        | EventKind::RelationTombstone
        | EventKind::SpaceArchive
        | EventKind::SpaceRestore
        | EventKind::ReactionAdd
        | EventKind::ReactionRemove
        | EventKind::PinAdd
        | EventKind::PinRemove
        | EventKind::PinReorder
        | EventKind::MimiRoomBinding => Ok(SelfEventRoute::GuardedUnit),
        EventKind::Unknown(raw) => Err(ServiceError::SchemaViolation(format!(
            "self Event kind {raw} is not registered"
        ))),
        other => Err(ServiceError::UnsupportedEventKind(format!(
            "this Station has no self Event authority cut for {}",
            other.as_str()
        ))),
    }
}

/// actor-private-effects.md §2.1: the self Event submit and the peer Event
/// ingress admit only shared durable Events. Every `actor_private_event` kind
/// is refused as `unsupported_event_kind` before any producer, forwarding or
/// storage step, so it never enters StreamCommit coverage.
pub(super) fn refuse_actor_private_event(kind: &arkret_wire::EventKind) -> ServiceResult<()> {
    if kind.wire_scope() == arkret_wire::EventWireScope::ActorPrivateEvent {
        return Err(ServiceError::UnsupportedEventKind(format!(
            "{} is an actor-private Event and is never a shared Realm Event",
            kind.as_str()
        )));
    }
    Ok(())
}

/// A shared Event of a kind this Station admits through no unit: the
/// Exact accepted replay and a verified parent terminal still have their
/// ordinary contracts. Otherwise the Direct Conversation profile answers
/// before the universal unsupported-kind refusal. `None` for a routed kind.
pub(super) async fn refuse_unrouted_event(
    state: &AppState,
    event: &arkret_wire::Event,
) -> ServiceResult<Option<AuthoritySubmitResponseBody>> {
    match route_submitted_event(event) {
        Ok(_) => Ok(None),
        Err(unsupported @ ServiceError::UnsupportedEventKind(_)) => {
            if let Some(original) =
                super::authority_self_event_unit::exact_replay(state, event).await?
            {
                return Ok(Some(original));
            }
            if !arkret_wire::events::kinds::is_audit_kind(&event.kind) {
                let material = state
                    .authority_commits()
                    .realm_state_snapshot_material(&event.require_realm_id().map_err(|e| {
                        coland_services::ServiceError::SchemaViolation(e.to_string())
                    })?)
                    .await?;
                if material.is_some_and(|snapshot| {
                    snapshot.current_state_entries.iter().any(|row| {
                        matches!(
                            row,
                            arkret_wire::CurrentState::Value {
                                selector: arkret_wire::CurrentSelector::RealmTombstone,
                                ..
                            }
                        )
                    })
                }) {
                    return Err(ServiceError::protocol(
                        arkret_wire::ErrorCode::FailedPrecondition,
                        "the Realm is terminal and refuses new ordinary Events",
                    ));
                }
            }
            super::authority_direct_conversation::refuse_unadmitted_event(state, event, unsupported)
                .await
                .map(Some)
        }
        Err(error) => Err(error),
    }
}

/// Preconditions shared by every Event admitted through the guarded unit,
/// whether its producer was resolved locally or from a forward.
pub(super) fn require_guarded_unit_event(request: &EventAdmissionSubmission) -> ServiceResult<()> {
    let event = &request.event;
    if route_submitted_event(event)? != SelfEventRoute::GuardedUnit {
        return Err(ServiceError::UnsupportedEventKind(format!(
            "{} is admitted only on its producer's own Station",
            event.kind.as_str()
        )));
    }
    if !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        && !(matches!(event.scope_ref, arkret_wire::ScopeRef::Call { .. })
            && event.kind == arkret_wire::EventKind::MlsGenesis)
        && !(matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. })
            && event.actor_id.as_account_id().is_some()
            && event.executed_by.is_none()
            && matches!(
                event.kind,
                arkret_wire::EventKind::RealmActorStatusSet
                    | arkret_wire::EventKind::RealmActorRecoverySet
                    | arkret_wire::EventKind::RealmGhostProfileUpdate
                    | arkret_wire::EventKind::RealmGhostStatusSet
            ))
    {
        return Err(ServiceError::Conflict(
            "this Event kind has no source target cut in its signed scope".to_owned(),
        ));
    }
    Ok(())
}

/// The other Station that currently governs `realm_id`, if any. Only a
/// durable current-authority record names it; a Realm this Station knows
/// nothing about has no forwarding target.
pub(super) async fn remote_governance(
    state: &AppState,
    realm_id: &arkret_wire::RealmId,
) -> ServiceResult<Option<arkret_wire::DidCoreId>> {
    Ok(state
        .authority_commits()
        .current_authority(realm_id)
        .await?
        .map(|authority| authority.service_id)
        .filter(|service_id| service_id != &state.service_core_id()))
}

#[async_trait::async_trait]
impl AuthorityProtocolPort for AppState {
    async fn submit_managed_device(
        &self,
        metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        authority: &coland_storage::AppletManagedDeviceAuthority,
        request: arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody>
    {
        super::authority_managed_device::submit(self, metadata, authority, request).await
    }

    async fn submit_peer_forward_direct(
        &self,
        peer: &AuthenticatedPeerContext,
        request:Box<arkret_models_collaboration::authority_commit::PeerAuthorityForwardDirectConversationRequestBody>,
    ) -> ServiceResult<
        arkret_models_kernel::authority_commit::DirectConversationFoundingAcceptanceOutcome,
    > {
        Box::pin(super::authority_direct_conversation::forward::accept(
            self, peer, request,
        ))
        .await
    }

    async fn submit_peer_membership_compensation(
        &self,
        peer: &AuthenticatedPeerContext,
        request: arkret_models_kernel::authority_commit::MembershipCompensationFederationSubmission,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
    ) -> ServiceResult<
        arkret_models_kernel::authority_commit::MembershipCompensationAcceptanceOutcome,
    > {
        super::committed_replication::receive_compensation(self, peer, request, bundles).await
    }

    async fn submit_call_founder(
        &self,
        session: &SessionIdentityState,
        unit: arkret_models_kernel::authority_commit::CallFounderSubmission,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::CallFounderOutcome> {
        crate::boxed_future(|| {
            super::authority_self_event_unit::commit_call_founder(self, session, unit)
        })
        .await
    }

    async fn submit_self_ordinary_realm_bootstrap(
        &self,
        session: &SessionIdentityState,
        request: OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: &[u8],
    ) -> ServiceResult<OrdinaryRealmBootstrapAcceptanceOutcome> {
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(
            phase = "entered",
            event_count = request.events.len(),
            "ordinary bootstrap execution boundary"
        );
        request
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let actor = crate::routing::identity::session_actor::validated_session_actor(self, session)
            .await
            .map_err(|error| {
                ServiceError::Conflict(format!("authenticated Account unavailable: {error}"))
            })?;
        if request
            .events
            .iter()
            .any(|item| item.event.actor_id != actor || item.event.executed_by.is_some())
        {
            return Err(ServiceError::protocol(
                arkret_wire::ErrorCode::CapabilityDenied,
                "ordinary bootstrap retry must bind the authenticated Account",
            ));
        }
        if let Some(commits) = self
            .authority_commits()
            .ordinary_realm_bootstrap_replay(&request, exact_request_body)
            .await?
        {
            return Ok(OrdinaryRealmBootstrapAcceptanceOutcome {
                unit_kind: request.unit_kind,
                status: AggregateAcceptanceStatus::Duplicate,
                commits,
            });
        }
        let genesis = &request.events[0].event;
        let existing = self
            .authority_commits()
            .current_authority(
                &genesis
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?;
        let (producer_guards, staged) =
            super::authority_bootstrap_validation::verify_ordinary_realm_bootstrap(
                self,
                session,
                &request,
                existing.is_none(),
            )
            .await?;
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(
            phase = "producer_verified",
            "ordinary bootstrap execution boundary"
        );
        let expected_authority = coland_storage::CurrentRealmAuthority {
            realm_id: genesis
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?
                .clone(),
            generation: 0,
            service_id: self.service_core_id(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                genesis.event_id.clone(),
            ),
            last_handoff_ref: None,
        };
        let method = arkret_wire::DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                self.service_did().as_str(),
            ),
        )
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
        let committed_at = arkret_canonical::Timestamp::now();
        let genesis_state = match request.events.last() {
            Some(slot) if slot.event.kind == arkret_wire::EventKind::MlsGenesis => Some(
                Box::pin(super::authority_mls_unit::verify_genesis(
                    self,
                    &slot.event,
                    slot.mls_group_state_material.as_ref(),
                ))
                .await?,
            ),
            _ => None,
        };
        let mut unit = self
            .authority_commits()
            .prepare_ordinary_realm_bootstrap_unit(
                request.clone(),
                genesis_state,
                exact_request_body.to_vec(),
                &expected_authority,
                method,
                self.station_signing_key().as_ref(),
                committed_at,
            )
            .await?;
        for (submitted, transaction) in request.events.iter().zip(&unit.transactions) {
            unit.event_approvals.push(
                crate::approval_admission::prepare_event_approvals(
                    self,
                    submitted,
                    transaction.commit.committed_at,
                )
                .await?,
            );
        }
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(
            phase = "unit_prepared",
            "ordinary bootstrap execution boundary"
        );
        let result = self
            .authority_commits()
            .admit_self_ordinary_realm_bootstrap_unit(&unit, &producer_guards, committed_at)
            .await?;
        #[cfg(feature = "conformance-harness")]
        tracing::warn!(
            phase = "unit_admitted",
            "ordinary bootstrap execution boundary"
        );
        let (status, commits) = match result {
            coland_storage::OrdinaryRealmBootstrapCommitOutcome::Committed(commits) => {
                (AggregateAcceptanceStatus::Committed, commits)
            }
            coland_storage::OrdinaryRealmBootstrapCommitOutcome::Duplicate(commits) => {
                (AggregateAcceptanceStatus::Duplicate, commits)
            }
        };
        if status == AggregateAcceptanceStatus::Committed {
            let mut repair_needed = false;
            match staged {
                Some(staged) => {
                    if let Err(error) = self.projections().install_staged_realm_bootstrap(staged) {
                        tracing::error!(realm_id = %genesis.require_realm_id().map_err(|e|coland_services::ServiceError::SchemaViolation(e.to_string()))?, reason = %error.reason,
                            "durably committed ordinary bootstrap needs local projection repair");
                        repair_needed = true;
                    }
                }
                None => {
                    tracing::error!(realm_id = %genesis.require_realm_id().map_err(|e|coland_services::ServiceError::SchemaViolation(e.to_string()))?,
                        "durably committed ordinary bootstrap has no staged local projection");
                    repair_needed = true;
                }
            }
            // The directory is a separate, rebuildable view used by the
            // ordinary Realm reads and subsequent local Event admission.
            // Replay only this Realm's confirmed Events; unrelated Station
            // history must not delay the new Realm's accepted response.
            // Durable Commit/current rows remain the truth on read failure.
            match self
                .persistence()
                .hydrate_realm_directory_entry(
                    &genesis.require_realm_id().map_err(|e| {
                        coland_services::ServiceError::SchemaViolation(e.to_string())
                    })?,
                )
                .await
            {
                Ok(Some(entry)) => self.realm_directory().upsert(entry),
                Ok(None) => {
                    tracing::error!(realm_id = %genesis.require_realm_id().map_err(|e|coland_services::ServiceError::SchemaViolation(e.to_string()))?,
                        "durably committed ordinary bootstrap is absent from directory hydration");
                    repair_needed = true;
                }
                Err(error) => {
                    tracing::error!(realm_id = %genesis.require_realm_id().map_err(|e|coland_services::ServiceError::SchemaViolation(e.to_string()))?, %error,
                        "durably committed ordinary bootstrap directory hydration failed");
                    repair_needed = true;
                }
            }
            #[cfg(feature = "conformance-harness")]
            tracing::warn!(
                phase = "directory_reconciled",
                "ordinary bootstrap execution boundary"
            );
            if repair_needed {
                let repair_state = self.clone();
                tokio::spawn(async move {
                    let mut delay = std::time::Duration::from_secs(1);
                    loop {
                        match repair_state.hydrate().await {
                            Ok(()) => break,
                            Err(error) => {
                                tracing::error!(%error, "ordinary bootstrap projection repair failed")
                            }
                        }
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(std::time::Duration::from_secs(30));
                    }
                });
            }
        }
        let outcome = OrdinaryRealmBootstrapAcceptanceOutcome {
            unit_kind: request.unit_kind,
            status,
            commits,
        };
        outcome
            .validate()
            .map_err(|error| ServiceError::Internal(error.to_string()))?;
        Ok(outcome)
    }

    async fn submit_self_direct_conversation_founding(
        &self,
        session: &SessionIdentityState,
        request: DirectConversationFoundingUnitSubmission,
    ) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
        super::authority_direct_conversation::submit_self_direct_conversation_founding(
            self, session, request,
        )
        .await
    }

    async fn submit_self_event(
        &self,
        session: &SessionIdentityState,
        request: EventAdmissionSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        let admission = coland_storage::session_budget::SessionBudgetAdmission::bound(
            &request.event,
            crate::routing::session_budget::anchor(session),
        )
        .with_clock(session.issuer_clock.clone());
        admission
            .scope(self.submit_self_event_in_session(session, request))
            .await
    }

    async fn submit_self_mls(
        &self,
        session: &SessionIdentityState,
        request: MlsCommitSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        let admission = coland_storage::session_budget::SessionBudgetAdmission::bound(
            &request.commit_event,
            crate::routing::session_budget::anchor(session),
        )
        .with_clock(session.issuer_clock.clone());
        admission
            .scope(self.submit_self_mls_in_session(session, request))
            .await
    }

    async fn submit_peer_authority_forward_event(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: PeerAuthorityForwardEventRequestBody,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        coland_storage::session_budget::SessionBudgetAdmission::bound(
            &request.event_submission.event,
            request.session_anchor_at,
        )
        // Keep the forwarded transaction out of the task-local scope's poll frame.
        .scope(crate::boxed_future(|| async {
            super::authority_forward::admit_forwarded_event(self, peer, request, crate::wire::now())
                .await
        }))
        .await
    }

    async fn submit_peer_authority_forward_mls(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: PeerAuthorityForwardMlsRequestBody,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        coland_storage::session_budget::SessionBudgetAdmission::bound(
            &request.mls_submission.commit_event,
            request.session_anchor_at,
        )
        .scope(async {
            super::authority_forward::admit_forwarded_mls(self, peer, request, crate::wire::now())
                .await
        })
        .await
    }

    async fn submit_peer_committed_replication(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: arkret_models_kernel::authority_commit::PeerCommittedReplicationRequestBody,
    ) -> ServiceResult<arkret_models_kernel::authority_commit::PeerCommittedReplicationResponseBody>
    {
        super::committed_replication::receive(self, peer, request).await
    }

    async fn submit_peer_direct_conversation_founding(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: arkret_models_collaboration::authority_commit::DirectConversationFoundingFederationSubmission,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
    ) -> ServiceResult<DirectConversationFoundingAcceptanceOutcome> {
        super::authority_direct_conversation::submit_peer_direct_conversation_founding(
            self, peer, request, bundles,
        )
        .await
    }

    async fn scan_stream_for_account(
        &self,
        account: &arkret_wire::AccountId,
        request: StreamScanRequestBody,
    ) -> ServiceResult<coland_storage::AccountStreamScan> {
        self.authority_commits()
            .scan_stream_for_account(&request, account, &self.service_core_id())
            .await
    }

    async fn scan_stream_for_peer(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: StreamScanRequestBody,
    ) -> ServiceResult<coland_storage::PeerStreamScan> {
        self.authority_commits()
            .scan_stream_for_peer(&request, &peer.source_service_id, &self.service_core_id())
            .await
    }

    /// The current governor's nonce-bound original. A known former governor
    /// remains a locator and never signs a replacement current assertion.
    async fn authority_bundle(
        &self,
        request: RealmAuthorityBundleRequestBody,
    ) -> ServiceResult<RealmAuthorityBundle> {
        crate::routing::realm_join::local_authority_bundle(self, &request.realm_id, &request.nonce)
            .await
            .map_err(|error| {
                if error.code == crate::error::ErrorCode::NotFound {
                    ServiceError::NotFound(error.message.to_string())
                } else {
                    ServiceError::Conflict(format!("temporarily_unavailable: {}", error.message))
                }
            })
    }

    async fn install_authority_handoff(
        &self,
        peer: &coland_services::authority_commit::AuthenticatedPeerContext,
        request: AuthorityRealmAuthorityHandoffRequestBody,
    ) -> ServiceResult<RealmAuthorityHandoff> {
        super::authority_handoff::install(self, peer, request).await
    }
}

impl AppState {
    async fn submit_self_event_in_session(
        &self,
        session: &SessionIdentityState,
        request: EventAdmissionSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        request
            .validate_initial_admission()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let event = &request.event;
        super::authority_agent_pcr_genesis::refuse_standalone_birth(event)?;
        super::authority_forward::refuse_bare_mls_commit(event)?;
        super::authority_self_event_unit::validate_replay_event_identity(event)?;
        if event.kind == arkret_wire::EventKind::MlsHistoryRecovery
            && (event.executed_by.is_some() || event.authorization_ref.is_some())
        {
            return Err(ServiceError::protocol(
                arkret_wire::ErrorCode::CapabilityDenied,
                "recovery progress requires the exact replacement endpoint's own signature",
            ));
        }
        refuse_actor_private_event(&event.kind)?;
        if event.kind == arkret_wire::EventKind::RealmGhostCreate {
            return Box::pin(super::submit_applet_ghost_creation(self, session, &request)).await;
        }
        let sidecar_id = self
            .authority_commits()
            .sidecar_private_realm_id(&event.scope_ref)
            .await?;
        if event.is_sidecar_genesis()
            || sidecar_id.is_some()
                && (!matches!(event.scope_ref, arkret_wire::ScopeRef::Call { .. })
                    || event.kind == arkret_wire::EventKind::MlsGenesis)
        {
            let guard = super::verify_self_event_producer(self, session, event).await?;
            if let (
                arkret_wire::EventKind::MessageCreate
                | arkret_wire::EventKind::SidecarEndpointConfirm,
                arkret_wire::ScopeRef::Realm { .. },
                Some(sidecar_id),
                Some(agent),
            ) = (
                &event.kind,
                &event.scope_ref,
                sidecar_id.as_ref(),
                session.agent_session(),
            ) {
                let denied = || {
                    ServiceError::protocol(
                        arkret_wire::ErrorCode::CapabilityDenied,
                        "private runtime write is not authorized".to_owned(),
                    )
                };
                let scope = agent.metadata.scope_details.as_ref().ok_or_else(denied)?;
                let [project] = scope.realm_ids.as_slice() else {
                    return Err(denied());
                };
                if !scope.strand_ids.is_empty() || scope.constraints.allowed_strand_ids.is_some() {
                    return Err(denied());
                }
                let owner = arkret_wire::AccountId::new(
                    scope.controller_principal_id.clone(),
                    agent.metadata.account_id.station_id.clone(),
                );
                let cut = self
                    .authority_commits()
                    .sidecar_participant_authority_cut(project, sidecar_id, &owner)
                    .await?
                    .ok_or_else(denied)?;
                if cut.controller_account_id != owner
                    || cut.realm_id != *sidecar_id
                    || cut.source_realm_id != *project
                    || !cut
                        .desired_agents
                        .iter()
                        .any(|a| a.agent_account_id == agent.metadata.account_id)
                {
                    return Err(denied());
                }
                let target = arkret_wire::WireResourceSelector::realm(project.clone());
                let facts = coland_storage::OperationFacts {
                    object_kind: Some("message".into()),
                    ..Default::default()
                };
                let operation = coland_storage::AuthorizationOperation {
                    actor: event.actual_signer(),
                    target: &target,
                    // A runtime establishes its plaintext read floor before
                    // it can be granted any private reply capability.
                    actions: if event.kind == arkret_wire::EventKind::SidecarEndpointConfirm {
                        &[arkret_wire::CapabilityActionId::EVENT_READ]
                    } else {
                        &[arkret_wire::CapabilityActionId::SIDECAR_WRITE]
                    },
                    facts: &facts,
                    at: arkret_canonical::Timestamp::now(),
                };
                coland_storage::require_session_content_ceiling(
                    &agent.metadata.scopes,
                    scope,
                    &operation,
                )
                .map_err(|_| denied())?;
            }
            let method = arkret_wire::DidUrl::new(
                crate::routing::federation::federation_service_signature_key_id(
                    self.service_did().as_str(),
                ),
            )
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
            let genesis = if event.kind == arkret_wire::EventKind::MlsGenesis {
                Some(
                    Box::pin(super::authority_mls_unit::verify_genesis(
                        self,
                        event,
                        request.mls_group_state_material.as_ref(),
                    ))
                    .await?,
                )
            } else {
                None
            };
            return self
                .authority_commits()
                .commit_sidecar_control(
                    event,
                    crate::routing::call_admission::check_answer_at_origin(self, event).await?,
                    genesis,
                    Vec::new(),
                    None,
                    guard,
                    method,
                    self.station_signing_key().as_ref(),
                    arkret_canonical::Timestamp::now(),
                )
                .await;
        }

        if sidecar_id.is_none()
            && ((matches!(
                event.kind,
                arkret_wire::EventKind::MessageCreate | arkret_wire::EventKind::MessageRevise
            ) && event
                .payload
                .get("metadata")
                .and_then(|v| v.as_object())
                .is_some_and(|m| m.contains_key("sidecar_exchange_binding")))
                || event.kind == arkret_wire::EventKind::SidecarExchangeControl)
        {
            return Err(ServiceError::SchemaViolation(
                "private exchange material requires its registered Sidecar carrier".into(),
            ));
        }

        if arkret_wire::recovery_policy_approval::is_recovery_policy_event(event) {
            return crate::boxed_future(|| {
                crate::routing::identity::recovery::submit_recovery_policy(self, session, &request)
            })
            .await;
        }
        if let Some(outcome) =
            crate::boxed_future(|| super::authority_pcr::submit_self(self, session, &request))
                .await?
        {
            return Ok(outcome);
        }
        if matches!(event.kind, arkret_wire::EventKind::ConsentReplace) {
            let result =
                crate::boxed_future(|| super::authority_consent::submit(self, session, &request))
                    .await?;
            let (status, record) = match result {
                coland_storage::ConsentAdmissionOutcome::Committed(record) => {
                    (arkret_wire::AuthorityCommitStatus::Committed, record)
                }
                coland_storage::ConsentAdmissionOutcome::Duplicate(record) => {
                    (arkret_wire::AuthorityCommitStatus::Duplicate, record)
                }
            };
            return Ok(AuthoritySubmitResponseBody::Accepted {
                status,
                commit: record.commit,
            });
        }

        // Controller-executed key renewals, revocations and Agent Profiles are decided
        // by the Agent control unit.
        if matches!(
            event.kind,
            arkret_wire::EventKind::AgentKeyAuthorize
                | arkret_wire::EventKind::AgentKeyRevoke
                | arkret_wire::EventKind::AgentPause
                | arkret_wire::EventKind::AgentResume
                | arkret_wire::EventKind::AgentDeactivate
        ) || (matches!(
            event.kind,
            arkret_wire::EventKind::ActorProfileCreate
                | arkret_wire::EventKind::ActorProfileUpdate
                | arkret_wire::EventKind::KeyBackupActiveSeries
                | arkret_wire::EventKind::MlsHistoryRecovery
        ) && event
            .executed_by
            .as_ref()
            .is_some_and(|actor| actor.as_account_id().is_some())
            && event.actor_id.as_account_id().is_some())
        {
            return crate::boxed_future(|| {
                super::authority_agent_control::submit_self_agent_controller_event(
                    self, session, &request,
                )
            })
            .await;
        }
        if let Some(original) = crate::boxed_future(|| async {
            let submission =
                arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
                    request.clone(),
                );
            super::authority_forward::recover_forwarded_original(self, session, &submission).await
        })
        .await?
        {
            return Ok(original);
        }
        let (producer_guard, producer_key) = crate::boxed_future(|| {
            super::authority_producer_validation::verify_self_event_submission_producer_key(
                self, session, event,
            )
        })
        .await
        .inspect_err(|_error| {
            #[cfg(feature = "conformance-harness")]
            crate::routing::trace_submission_refusal(
                "producer_preflight",
                crate::routing::submission_kind_class(&event.kind),
                if session.agent_session().is_some() {
                    "agent"
                } else {
                    "human"
                },
                Some(_error),
            );
        })?;
        if event.kind == arkret_wire::EventKind::MessageCreate
            && let Some(agent) = session.agent_session()
        {
            let denied = |detail: &str| {
                ServiceError::protocol(arkret_wire::ErrorCode::CapabilityDenied, detail.to_owned())
            };
            let scope = agent
                .metadata
                .scope_details
                .as_ref()
                .ok_or_else(|| denied("Agent session has no content scope"))?;
            let (target, facts) = coland_storage::agent_message_content_target(event)?;
            let operation = coland_storage::AuthorizationOperation {
                actor: event.actual_signer(),
                actions: &["ak.message.create"],
                target: &target,
                at: arkret_canonical::Timestamp::now(),
                facts: &facts,
            };
            coland_storage::require_session_content_ceiling(
                &agent.metadata.scopes,
                scope,
                &operation,
            )
            .map_err(|_| denied("Agent session does not authorize this message"))?;
        }
        if let Some(governance) = Box::pin(remote_governance(
            self,
            &event
                .require_realm_id()
                .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
        ))
        .await?
        {
            let outcome = crate::boxed_future(|| {
                super::authority_forward::forward_self_event_with_session(
                    self,
                    &governance,
                    request,
                    session,
                )
            })
            .await;
            #[cfg(feature = "conformance-harness")]
            if let Err(error) = &outcome {
                crate::routing::trace_submission_refusal(
                    "remote_forward",
                    "ordinary_event",
                    if session.agent_session().is_some() {
                        "agent"
                    } else {
                        "human"
                    },
                    Some(error),
                );
            }
            return outcome;
        }
        if let Some(outcome) = Box::pin(refuse_unrouted_event(self, event)).await? {
            return Ok(outcome);
        }
        match route_submitted_event(event)? {
            SelfEventRoute::Mls => {
                if request.approval_signatures.is_some() {
                    return Err(ServiceError::SchemaViolation(
                        "an MLS Event carries no approval signatures".to_owned(),
                    ));
                }
                return crate::boxed_future(|| {
                    super::authority_mls_unit::admit_mls_event(
                        self,
                        event,
                        &[],
                        request.mls_group_state_material.as_ref(),
                        super::authority_self_event_unit::AdmittedProducer::Local(Box::new(
                            producer_guard,
                        )),
                        &producer_key,
                    )
                })
                .await;
            }
            SelfEventRoute::KeyBackupPointer => {
                return crate::boxed_future(|| {
                    super::authority_key_backup_pointer::submit_self_key_backup_pointer(
                        self, &request,
                    )
                })
                .await
                .inspect_err(|_error| {
                    #[cfg(feature = "conformance-harness")]
                    crate::routing::trace_submission_refusal(
                        "key_backup_pointer_unit",
                        "key_backup_pointer",
                        if session.agent_session().is_some() {
                            "agent"
                        } else {
                            "human"
                        },
                        Some(_error),
                    );
                });
            }
            SelfEventRoute::AccountabilityGrant => {
                return crate::boxed_future(|| {
                    super::authority_accountability_grant::submit_self_accountability_grant(
                        self, &request,
                    )
                })
                .await;
            }
            SelfEventRoute::GuardedUnit => {}
            SelfEventRoute::Consent => {
                unreachable!("Consent is admitted before ordinary forwarding")
            }
        }
        require_guarded_unit_event(&request)?;
        let commit = crate::boxed_future(|| {
            super::authority_self_event_unit::commit_event_unit(
                self,
                &request,
                super::authority_self_event_unit::AdmittedProducer::Local(Box::new(producer_guard)),
                super::authority_self_event_unit::SelfEventUnitEffects::default(),
            )
        });
        commit.await.inspect_err(|_error| {
            #[cfg(feature = "conformance-harness")]
            crate::routing::trace_submission_refusal(
                "guarded_event_unit",
                crate::routing::submission_kind_class(&event.kind),
                if session.agent_session().is_some() {
                    "agent"
                } else {
                    "human"
                },
                Some(_error),
            );
        })
    }

    async fn submit_self_mls_in_session(
        &self,
        session: &SessionIdentityState,
        request: MlsCommitSubmission,
    ) -> ServiceResult<AuthoritySubmitResponseBody> {
        use arkret_models_kernel::authority_commit::{
            SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
        };

        request
            .validate()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let event = &request.commit_event;
        super::authority_self_event_unit::validate_replay_event_identity(event)?;
        super::authority_forward::validate_recovery_caller(self, session, event).await?;
        let retry = super::authority_managed_device::mls::MlsRequest::from_request(
            &SelfAuthoritySubmitRequestBody::MlsCommit(request.clone()),
        )?
        .ok_or_else(|| ServiceError::internal("complete MLS retry identity is absent"))?;
        if let Some(original) = retry.replay(self).await? {
            return ordinary_mls_outcome(original);
        }
        let result = crate::boxed_future(|| async {
            let event = &request.commit_event;
            if self
                .authority_commits()
                .sidecar_private_realm_id(&event.scope_ref)
                .await?
                .is_some()
            {
                return Box::pin(super::authority_mls_unit::admit_private_commit(
                    self, session, &request, &retry,
                ))
                .await;
            }
            let replay_request = SelfAuthoritySubmitRequestBody::MlsCommit(request.clone());
            if let Some(original) = crate::boxed_future(|| {
                super::authority_forward::recover_forwarded_original(self, session, &replay_request)
            })
            .await?
            {
                return Ok(original);
            }
            if super::authority_self_event_unit::exact_replay(self, event)
                .await?
                .is_some()
            {
                return Err(ServiceError::Conflict(
                    "duplicate_conflict: MLS Event already has a different complete retry unit"
                        .into(),
                ));
            }
            let (producer_guard, producer_key) = crate::boxed_future(|| {
                super::authority_producer_validation::verify_self_event_producer_key(
                    self, session, event,
                )
            })
            .await?;
            if let Some(governance) = remote_governance(
                self,
                &event
                    .require_realm_id()
                    .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?,
            )
            .await?
            {
                return crate::boxed_future(|| {
                    super::authority_forward::forward_self_mls(self, &governance, request, session)
                })
                .await;
            }
            crate::boxed_future(|| {
                super::authority_mls_unit::admit_native_mls_event(
                    self,
                    event,
                    &request.welcomes,
                    request.mls_group_state_material.as_ref(),
                    super::authority_self_event_unit::AdmittedProducer::Local(Box::new(
                        producer_guard,
                    )),
                    &producer_key,
                    None,
                    Some(retry.clone()),
                    None,
                )
            })
            .await
        })
        .await;
        if let Some(original) = retry.replay(self).await? {
            return ordinary_mls_outcome(original);
        }
        ordinary_mls_outcome(
            retry
                .retain_outcome(self, SelfAuthoritySubmitResponseBody::Ordinary(result?))
                .await?,
        )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn authority_objects_keep_the_http_canonical_and_signature_contract() {
        let (commit, handoff) = arkret_test_kit::authority_objects::objects();
        let commit: arkret_wire::StreamCommit =
            serde_json::from_slice(&serde_json::to_vec(&commit).unwrap()).unwrap();
        let handoff: arkret_wire::RealmAuthorityHandoff =
            serde_json::from_slice(&serde_json::to_vec(&handoff).unwrap()).unwrap();
        arkret_test_kit::authority_objects::assert_canonical_objects(&commit, &handoff);
    }
    use arkret_wire::EventKind;
    use coland_services::ServiceError;

    use super::{
        SelfEventRoute, refuse_actor_private_event, require_guarded_unit_event, self_event_route,
    };

    #[test]
    fn only_kinds_with_a_self_authority_cut_are_routed() {
        assert_eq!(
            self_event_route(&EventKind::KeyBackupActiveSeries).unwrap(),
            SelfEventRoute::KeyBackupPointer
        );
        assert_eq!(
            self_event_route(&EventKind::IdentityAccountabilityGrant).unwrap(),
            SelfEventRoute::AccountabilityGrant
        );
        assert_eq!(
            self_event_route(&EventKind::MlsGenesis).unwrap(),
            SelfEventRoute::Mls
        );
        assert!(matches!(
            self_event_route(&EventKind::MlsCommit),
            Err(coland_services::ServiceError::SchemaViolation(_))
        ));
        {
            let kind = EventKind::ConsentReplace;
            assert_eq!(self_event_route(&kind).unwrap(), SelfEventRoute::Consent);
        }
        for kind in [
            EventKind::AppletBridgeError,
            EventKind::MlsHistoryRequest,
            EventKind::MlsHistoryGrant,
            EventKind::PinAdd,
            EventKind::PinRemove,
            EventKind::PinReorder,
            EventKind::MimiRoomBinding,
            EventKind::SidecarSoloBegin,
            EventKind::SidecarContextAttach,
            EventKind::SidecarExchangeControl,
            EventKind::SpaceUpdate,
            EventKind::SchemaDefine,
            EventKind::RealmPolicyBundle,
            EventKind::RealmGovernanceStationChange,
            EventKind::PolicySet,
            EventKind::PolicyAction,
            EventKind::AgentActionApprove,
            EventKind::MemberIdentityUpdate,
            EventKind::RealmOrganization,
            EventKind::RealmOwnerTransfer,
            EventKind::RealmAuthorityReset,
            EventKind::RealmLink,
            EventKind::RealmJoinRule,
            EventKind::RealmHistoryAccess,
            EventKind::StrandCreate,
            EventKind::RealmProfile,
            EventKind::ScopeReadReceiptPolicy,
            EventKind::RealmPlaintextVisibleServices,
            EventKind::RealmPreviewPolicy,
            EventKind::RealmAssetPrivacyPolicy,
            EventKind::RealmTombstone,
            EventKind::RealmArchive,
            EventKind::RealmRestore,
            EventKind::RealmFreeze,
            EventKind::RealmUnfreeze,
            EventKind::StrandUpdate,
            EventKind::StrandTracksUpdate,
            EventKind::RsvpSet,
            EventKind::StrandArchive,
            EventKind::StrandRestore,
            EventKind::StrandStageSet,
            EventKind::StrandMove,
            EventKind::StrandReorder,
            EventKind::SpaceRebalanceRanks,
            EventKind::StrandWatchSet,
            EventKind::AgentInteractionSet,
            EventKind::SpaceCreate,
            EventKind::SpaceParent,
            EventKind::SpaceTombstone,
            EventKind::RealmDefaultStrandSet,
            EventKind::CallCreate,
            EventKind::CallState,
            EventKind::CallRecordingStart,
            EventKind::RealmMediaService,
            EventKind::MessageCreate,
            EventKind::MemberState,
            EventKind::CapabilityGrant,
            EventKind::MessageRevise,
            EventKind::MessageRedact,
            EventKind::PollClose,
            EventKind::ModerationDecision,
            EventKind::ModerationReviewResolve,
            EventKind::ModerationDecisionLift,
            EventKind::InviteCreate,
            EventKind::InviteRevoke,
            EventKind::InviteCancel,
            EventKind::InviteAccept,
            EventKind::CapabilityRevoke,
            EventKind::CapabilityRelinquish,
            EventKind::RelationCreate,
            EventKind::RelationReplace,
            EventKind::RelationUpdate,
            EventKind::RelationTombstone,
            EventKind::SpaceArchive,
            EventKind::SpaceRestore,
            EventKind::ReactionAdd,
            EventKind::ReactionRemove,
            EventKind::RealmInviteLinkCreate,
            EventKind::RealmInviteLinkRevoke,
            EventKind::RealmInviteLinkAccept,
        ] {
            assert_eq!(
                self_event_route(&kind).unwrap(),
                SelfEventRoute::GuardedUnit
            );
        }
    }

    #[test]
    fn every_other_active_kind_is_unsupported_event_kind_not_internal() {
        let routed = [
            EventKind::MlsHistoryRequest,
            EventKind::MlsHistoryGrant,
            EventKind::MlsHistoryRecovery,
            EventKind::RealmActorStatusSet,
            EventKind::RealmActorRecoverySet,
            EventKind::RealmGhostProfileUpdate,
            EventKind::RealmGhostStatusSet,
            EventKind::AppletBridgeError,
            EventKind::ConsentReplace,
            EventKind::KeyBackupActiveSeries,
            EventKind::IdentityAccountabilityGrant,
            EventKind::MlsGenesis,
            EventKind::MlsCommit,
            EventKind::MemberIdentityUpdate,
            EventKind::RealmOrganization,
            EventKind::RealmOwnerTransfer,
            EventKind::RealmAuthorityReset,
            EventKind::RealmLink,
            EventKind::RealmJoinRule,
            EventKind::RealmHistoryAccess,
            EventKind::StrandCreate,
            EventKind::RealmProfile,
            EventKind::ScopeReadReceiptPolicy,
            EventKind::RealmPlaintextVisibleServices,
            EventKind::RealmPreviewPolicy,
            EventKind::RealmAssetPrivacyPolicy,
            EventKind::RealmTombstone,
            EventKind::RealmArchive,
            EventKind::RealmRestore,
            EventKind::RealmFreeze,
            EventKind::RealmUnfreeze,
            EventKind::StrandUpdate,
            EventKind::StrandTracksUpdate,
            EventKind::RsvpSet,
            EventKind::StrandArchive,
            EventKind::StrandRestore,
            EventKind::StrandStageSet,
            EventKind::StrandMove,
            EventKind::StrandReorder,
            EventKind::SpaceRebalanceRanks,
            EventKind::StrandWatchSet,
            EventKind::AgentInteractionSet,
            EventKind::SpaceCreate,
            EventKind::SpaceParent,
            EventKind::SpaceTombstone,
            EventKind::RealmDefaultStrandSet,
            EventKind::CallCreate,
            EventKind::CallState,
            EventKind::CallRecordingStart,
            EventKind::RealmMediaService,
            EventKind::MessageCreate,
            EventKind::MemberState,
            EventKind::CapabilityGrant,
            EventKind::MessageRevise,
            EventKind::MessageRedact,
            EventKind::ModerationDecision,
            EventKind::ModerationReviewResolve,
            EventKind::ModerationDecisionLift,
            EventKind::InviteCreate,
            EventKind::InviteRevoke,
            EventKind::InviteCancel,
            EventKind::InviteAccept,
            EventKind::CapabilityRevoke,
            EventKind::CapabilityRelinquish,
            EventKind::RelationCreate,
            EventKind::RelationReplace,
            EventKind::RelationUpdate,
            EventKind::RelationTombstone,
            EventKind::SpaceArchive,
            EventKind::SpaceRestore,
            EventKind::ReactionAdd,
            EventKind::ReactionRemove,
            EventKind::MimiRoomBinding,
            EventKind::RealmInviteLinkCreate,
            EventKind::RealmInviteLinkRevoke,
            EventKind::RealmInviteLinkAccept,
            EventKind::PinAdd,
            EventKind::PinRemove,
            EventKind::PinReorder,
            EventKind::RealmPolicyBundle,
            EventKind::RealmGovernanceStationChange,
            EventKind::PolicySet,
            EventKind::PolicyAction,
            EventKind::AgentActionApprove,
            EventKind::SchemaDefine,
            EventKind::SidecarContextAttach,
            EventKind::SidecarExchangeControl,
            EventKind::SidecarSoloBegin,
            EventKind::SidecarAudienceConfirm,
            EventKind::SidecarPermissionSet,
            EventKind::SidecarEndpointConfirm,
            EventKind::SpaceUpdate,
            EventKind::ActorProfileRealmOverride,
            EventKind::PollClose,
            EventKind::RealmAlias,
            EventKind::RealmDiscovery,
            EventKind::RealmSchema,
            EventKind::RealmSearchPolicy,
            EventKind::Redaction,
        ];
        let unique_routed: std::collections::BTreeSet<_> =
            routed.iter().map(EventKind::as_str).collect();
        assert_eq!(
            unique_routed.len(),
            routed.len(),
            "routed kinds must be unique"
        );
        let mut refused = 0;
        for kind in EventKind::ALL.iter().filter(|kind| !routed.contains(kind)) {
            match self_event_route(kind) {
                Err(ServiceError::UnsupportedEventKind(detail)) => {
                    assert!(detail.contains(kind.as_str()), "{detail}");
                }
                other => panic!(
                    "{} must be unsupported_event_kind, got {other:?}",
                    kind.as_str()
                ),
            }
            refused += 1;
        }
        assert_eq!(refused, EventKind::ALL.len() - routed.len());
    }

    #[test]
    fn every_actor_private_kind_is_refused_by_the_shared_ingress() {
        let mut refused = Vec::new();
        for kind in EventKind::ALL {
            if refuse_actor_private_event(kind).is_err() {
                refused.push(kind.as_str());
            }
        }
        refused.sort_unstable();
        assert_eq!(
            refused,
            [
                "ak.account_data.set",
                "ak.agent.action_reject",
                "ak.agent.action_request",
                "ak.agent.participation.set",
                "ak.device.push_route",
                "ak.read_cursor.advance",
            ]
        );
        assert!(matches!(
            refuse_actor_private_event(&EventKind::DevicePushRoute),
            Err(ServiceError::UnsupportedEventKind(_))
        ));
        assert!(refuse_actor_private_event(&EventKind::MessageCreate).is_ok());
    }

    #[test]
    fn native_sidecar_units_do_not_authorize_other_scope_operations() {
        let event_id =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [119; 32]);
        let realm_id = arkret_wire::RealmId::from_event_id(&event_id);
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let mut event = arkret_wire::Event {
            event_id,
            kind: EventKind::MessageCreate,

            scope_ref: scope,
            actor_id: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            )),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
            semantic_refs: Vec::new(),
            payload: Default::default(),
            producer_proof: None,
        };
        for kind in [
            EventKind::MessageCreate,
            EventKind::SidecarContextAttach,
            EventKind::SidecarExchangeControl,
            EventKind::MlsHistoryRequest,
            EventKind::MlsHistoryGrant,
        ] {
            event.kind = kind;
            assert!(
                require_guarded_unit_event(&arkret_wire::EventAdmissionSubmission::new(
                    event.clone()
                ))
                .is_ok()
            );
        }
        event.scope_ref = arkret_wire::ScopeRef::RealmControl {
            realm_id: realm_id.clone(),
        };
        for kind in [
            EventKind::StrandCreate,
            EventKind::RealmProfile,
            EventKind::MessageRevise,
        ] {
            event.kind = kind;
            assert!(
                require_guarded_unit_event(&arkret_wire::EventAdmissionSubmission::new(
                    event.clone()
                ))
                .is_err()
            );
        }
        // This exercises scope dispatch only, not native read or disclosure
        // authority. Those are independently checked by the accepting unit.
        for kind in [EventKind::MlsHistoryRequest, EventKind::MlsHistoryGrant] {
            event.kind = kind;
            event.scope_ref = arkret_wire::ScopeRef::Realm {
                realm_id: event.require_realm_id().expect("Realm fixture"),
            };
            assert!(
                require_guarded_unit_event(&arkret_wire::EventAdmissionSubmission::new(
                    event.clone()
                ))
                .is_ok()
            );
            event.scope_ref = arkret_wire::ScopeRef::RealmControl {
                realm_id: event.require_realm_id().expect("Realm fixture"),
            };
            assert!(
                require_guarded_unit_event(&arkret_wire::EventAdmissionSubmission::new(
                    event.clone()
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn an_unregistered_kind_is_a_schema_violation() {
        assert!(matches!(
            self_event_route(&EventKind::Unknown("ak.example.unregistered".to_owned())),
            Err(ServiceError::SchemaViolation(_))
        ));
    }
}

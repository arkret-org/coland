use super::*;

fn sibling_request(
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
    group: &arkret_wire::MlsGroupValue,
    token: u8,
    lifetime: jiff::SignedDuration,
    permission_commit_id: Option<arkret_wire::StreamCommitId>,
    sender: &pcr_genesis::AcceptedDevice,
) -> arkret_models_crypto::KeyPackagesClaimRequestBody {
    use arkret_models_crypto::KeyOperationSignature;
    let scope = &group.effective_scope;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let controller = &principal.history.account;
    let requester_method = sender.verification_method.clone();
    let requester_authorize = sender.authorization.authorization_ref.event_id.clone();
    let mut claim_command = arkret_models_crypto::KeyPackagesClaimRequestBody {
        sidecar_device_allocation: Some(Box::new(arkret_models_crypto::SidecarDeviceAllocation {
            device_generation: 1,
            device_authorize_event_id: target.authorization.authorization_ref.event_id.clone(),
            genesis_event_id: group.genesis_event_ref.clone(),
            base_group_state_event_id: group.current_mls_commit_event_ref.clone(),
            epoch: group.epoch,
            permission_commit_id,
        })),
        leaf_allocation: None,
        target_membership_commit_id: None,
        claim_request_token: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            [token; 32],
        ))
        .unwrap(),
        target_account_id: Some(controller.clone()),
        target_actor_id: None,
        requester_account_id: Some(controller.clone()),
        requester_actor_id: None,
        intended_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id().unwrap(),
        claim_purpose: arkret_models_crypto::PeerKeyPackageClaimPurpose::RealmMembership,
        required_capabilities: vec![arkret_wire::NonEmptyString::new("ak.content.v1").unwrap()],
        expires_at: now + lifetime,
        target_device_ids: vec![
            arkret_wire::DeviceId::new(target.authorization.device_id.clone()).unwrap(),
        ],
        target_keypackage_ref: None,
        target_agent_account_id: None,
        target_agent_verification_method: None,
        target_agent_key_authorize_event_id: None,
        timeout_ms: None,
        strand_id: None,
        pair_key: None,
        last_resort_allowed: None,
        service_binding: arkret_models_crypto::KeyPackagesClaimServiceBinding {
            source_id: controller.station_id.clone(),
            destination_id: controller.station_id.clone(),
        },
        requester_authorization:
            arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device {
                verification_method: requester_method.clone(),
                requester_device_id: arkret_wire::DeviceId::new(
                    sender.authorization.device_id.clone(),
                )
                .unwrap(),
                device_authorize_event_id: requester_authorize,
                signed_at: now,
                signature: KeyOperationSignature {
                    kid: arkret_wire::NonEmptyString::new(requester_method.to_string()).unwrap(),
                    signature_algorithm: None,
                    signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
                },
            },
    };
    let claim_bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &claim_command.unsigned_request(),
        &claim_command.service_binding,
        &claim_command.requester_authorization,
    )
    .unwrap();
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut claim_command.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &sender.signing_seed,
        requester_method.as_str(),
        &claim_bytes,
    )
    .unwrap();
    claim_command.validate_shape().unwrap();
    claim_command
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Complete,
    RenewAfterExpiry,
    PermissionBeforeAdd,
    FreshPermission,
    GenerationBeforeAdd,
    GenerationBeforeConsume,
    RevokeBeforeAdd,
    RevokeBeforeConsume,
    RevokeSender,
}

#[tokio::test]
async fn expired_uncommitted_claim_reopens_a_single_slot_for_competing_confirmations() {
    fixture_step(fixture_future(|| {
        owner_scenario(Scenario::RenewAfterExpiry)
    }))
    .await;
}

#[tokio::test]
async fn sibling_claim_stops_before_add_when_reader_permission_changes() {
    fixture_step(fixture_future(|| {
        owner_scenario(Scenario::PermissionBeforeAdd)
    }))
    .await;
}

#[tokio::test]
async fn sibling_claim_with_fresh_reader_permission_reaches_consume() {
    fixture_step(fixture_future(|| owner_scenario(Scenario::FreshPermission))).await;
}

#[tokio::test]
async fn recovery_fences_both_devices_between_claim_and_add() {
    fixture_step(fixture_future(|| {
        owner_scenario(Scenario::GenerationBeforeAdd)
    }))
    .await;
}

#[tokio::test]
async fn recovery_fences_handoff_and_signed_consume_after_add() {
    fixture_step(fixture_future(|| {
        owner_scenario(Scenario::GenerationBeforeConsume)
    }))
    .await;
}

async fn advance_generation(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
) {
    use arkret_wire::AccountDeviceRevocationAdmissionDecision;
    use coland_storage::DeviceRevocationStore;
    let owner = &principal.history.account;
    let devices = coland_storage_postgres::PgDeviceRevocationStore { pool: pool.clone() };
    let store: std::sync::Arc<dyn coland_storage::PersistenceStore> =
        std::sync::Arc::new(PgPersistenceStore::new(pool.clone()));
    let write = fixture_future(|| {
        coland_test_support::recovery_unit::prepare(store.clone(), principal, None)
    })
    .await;
    let replacement = write.commits[1].event.event_id.clone();
    let before = devices.pcr_device_generation(owner).await.unwrap().unwrap();
    assert_eq!(before.current_device_generation, 1);
    store
        .security_transactions()
        .commit_recovery_unit(write)
        .await
        .unwrap();
    let after = devices.pcr_device_generation(owner).await.unwrap().unwrap();
    assert_eq!(after.current_device_generation, 2);
    let new_event = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&replacement)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new_event.event.kind, EventKind::DeviceAuthorize);
    use coland_storage::DeviceRevocationGateStatus as Gate;
    assert_eq!(
        devices
            .test_gate_status_in_transaction(&target.authorization)
            .await
            .unwrap(),
        Gate::GenerationMismatch
    );
    let mut unrelated = target.authorization.clone();
    unrelated.authorization_ref.event_id = replacement;
    assert_eq!(
        devices
            .test_gate_status_in_transaction(&unrelated)
            .await
            .unwrap(),
        Gate::AuthorityMismatch
    );
    for device in [
        &principal.history.founding_device_id,
        &arkret_wire::DeviceId::new(target.authorization.device_id.clone()).unwrap(),
    ] {
        let admission = devices
            .pcr_device_admission(owner, device, arkret_canonical::Timestamp::now())
            .await
            .unwrap();
        assert_eq!(
            admission,
            AccountDeviceRevocationAdmissionDecision::GenerationMismatch
        );
    }
}

#[tokio::test]
async fn sibling_revoked_after_claim_cannot_enter_the_tree() {
    fixture_step(fixture_future(|| owner_scenario(Scenario::RevokeBeforeAdd))).await;
}

#[tokio::test]
async fn sibling_revoked_after_add_cannot_receive_or_consume() {
    fixture_step(fixture_future(|| {
        owner_scenario(Scenario::RevokeBeforeConsume)
    }))
    .await;
}

#[tokio::test]
async fn sender_revoked_after_add_invalidates_sibling_welcome() {
    fixture_step(fixture_future(|| owner_scenario(Scenario::RevokeSender))).await;
}

struct OwnerGroup {
    head: coland_storage::AuthorityCommitTransaction,
    group: arkret_mls::ArkretMlsGroup,
}

struct PreparedSiblingClaim {
    package: arkret_models_crypto::MlsKeyPackageRecord,
    claim_id: arkret_wire::KeypackageClaimId,
    outcome: arkret_models_crypto::KeyPackagesClaimResponseBody,
    ledger: coland_storage::PeerKeyPackageClaimLedgerRecord,
    admission: std::sync::Arc<coland_storage::MlsKeyPackageClaimAdmission>,
}

impl PreparedSiblingClaim {
    fn attempt<'a>(
        &'a self,
        target: &'a pcr_genesis::AcceptedDevice,
    ) -> coland_storage::PeerKeyPackageClaimAttempt<'a> {
        let command = &self.admission.request;
        coland_storage::PeerKeyPackageClaimAttempt {
            welcome_queue_capacity: 10000,
            admission: Some(self.admission.clone()),
            applet_device_scope_guard: None,
            keypackage_id: &self.package.keypackage_id,
            mls_group_id: command.mls_group_id.as_str(),
            device_authorize_event_id: Some(
                target.authorization.authorization_ref.event_id.as_str(),
            ),
            agent_key_authorize_event_id: None,
            device_revocation_gate: Some(target.authorization.clone()),
            claimed_at_unix_ms: self.outcome.claim_receipt.claimed_at.as_millisecond(),
            claim_expires_at_unix_ms: command.expires_at.as_millisecond(),
            ledger: &self.ledger,
        }
    }
}

async fn prepare_sibling_claim(
    packages: &coland_storage_postgres::PgMlsKeyPackageStore,
    station: &historical_control_source::HistoricalControlStation,
    identity: &arkret_mls::ArkretMlsIdentity,
    controller: &AccountId,
    target: &pcr_genesis::AcceptedDevice,
    command: &arkret_models_crypto::KeyPackagesClaimRequestBody,
) -> PreparedSiblingClaim {
    use coland_storage::MlsKeyPackageStore;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let authorization = &target.authorization.authorization_ref.event_id;
    let package = identity.key_package_record().unwrap();
    packages
        .put(&coland_storage::MlsKeyPackageRow {
            id: package.keypackage_id.clone(),
            keypackage_ref: package.keypackage_ref.to_string(),
            keypackage_digest: package.keypackage_ref.to_string(),
            owner_actor_id: arkret_wire::ActorId::account(controller.clone()),
            effective_scope: None,
            actor_id: controller.principal_id.to_string(),
            device_id: Some(target.authorization.device_id.clone()),
            endpoint_verification_method: None,
            key_package_bytes: arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
            capabilities: package.capabilities.clone(),
            capabilities_digest: arkret_canonical::canonical_sha256(&package.capabilities).unwrap(),
            last_resort: false,
            last_resort_realm_id: None,
            lifetime_not_before: now.as_second() - 1,
            lifetime_not_after: now.as_second() + 3600,
            claimed_by_mls_group_id: None,
            device_authorize_event_id: Some(authorization.to_string()),
            agent_key_authorize_event_id: None,
            claimed_at: None,
            claim_expires_at_unix_ms: None,
            consumed_at: None,
            created_at: now.as_second(),
        })
        .await
        .unwrap();
    let claim_id = arkret_wire::KeypackageClaimId::new(format!(
        "ak:keypackage_claim:{}",
        uuid::Uuid::now_v7()
    ))
    .unwrap();

    let outcome = sidecar_readiness::claim_outcome(
        &station.did,
        &package,
        &claim_id,
        &command.claim_request_token,
        controller,
        controller,
        &target.verification_method,
        authorization,
        &command.intended_scope,
        now,
        Some(command),
    );
    let (ledger, admission) =
        welcome_queue::claim_inputs(packages, station, &package, command.clone(), &outcome, now)
            .await;

    PreparedSiblingClaim {
        package,
        claim_id,
        outcome,
        ledger,
        admission,
    }
}

#[allow(clippy::too_many_arguments)]
async fn exercise_slot(
    pool: &coland_storage_postgres::PgPool,
    station: &historical_control_source::HistoricalControlStation,
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
    group: &arkret_wire::MlsGroupValue,
    original: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    unit: OwnerGroup,
    sender: &pcr_genesis::AcceptedDevice,
    source: &RealmId,
    scenario: Scenario,
    founder: &pcr_genesis::AcceptedDevice,
) -> Option<OwnerGroup> {
    use coland_storage::{MlsKeyPackageStore, PeerKeyPackageClaimAttemptResult as Outcome};
    let controller = &principal.history.account;
    let authorization = &target.authorization.authorization_ref.event_id;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        arkret_wire::ActorId::account(controller.clone()),
        original.target_device_ids[0].clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&target.signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &PgPersistenceStore::new(pool.clone()),
            controller,
            authorization,
            now,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };

    let renewed;
    let original = if scenario == Scenario::RenewAfterExpiry {
        // Let a real signed reservation lapse without a winning Add. Never
        // change the ledger clock or reuse the original confirmation.
        let short = sibling_request(
            principal,
            target,
            group,
            33,
            jiff::SignedDuration::from_secs(8),
            None,
            sender,
        );
        let stale = fixture_future(|| {
            prepare_sibling_claim(&packages, station, &identity, controller, target, &short)
        })
        .await;
        assert!(matches!(
            packages
                .try_claim_peer(stale.attempt(target))
                .await
                .unwrap(),
            Outcome::Claimed(..)
        ));
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        assert_eq!(
            store
                .personal_keypackage_claim_allowed(original)
                .await
                .unwrap(),
            Some(false)
        );
        loop {
            let remaining = short.expires_at.as_millisecond()
                - arkret_canonical::Timestamp::now().as_millisecond();
            if remaining <= 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(remaining as u64)).await;
        }
        assert!(
            packages
                .get_claim_welcome_binding(stale.claim_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
        renewed = sibling_request(
            principal,
            target,
            group,
            34,
            jiff::SignedDuration::from_mins(4),
            None,
            sender,
        );
        assert_eq!(
            store
                .personal_keypackage_claim_allowed(&renewed)
                .await
                .unwrap(),
            Some(true)
        );
        &renewed
    } else {
        original
    };
    let other = sibling_request(
        principal,
        target,
        group,
        if group.epoch == 0 { 30 } else { 32 },
        jiff::SignedDuration::from_mins(4),
        original
            .sidecar_device_allocation
            .as_ref()
            .unwrap()
            .permission_commit_id
            .clone(),
        sender,
    );
    let left = fixture_future(|| {
        prepare_sibling_claim(&packages, station, &identity, controller, target, original)
    })
    .await;
    let right = fixture_future(|| {
        prepare_sibling_claim(&packages, station, &identity, controller, target, &other)
    })
    .await;
    assert_ne!(left.package.keypackage_id, right.package.keypackage_id);
    let (a, b) = tokio::join!(
        packages.try_claim_peer(left.attempt(target)),
        packages.try_claim_peer(right.attempt(target)),
    );
    let (mut won, accepted, lost, error) = match (a, b) {
        (Ok(Outcome::Claimed(_, accepted)), Err(error)) => (left, accepted, right, error),
        (Err(error), Ok(Outcome::Claimed(_, accepted))) => (right, accepted, left, error),
        (a, b) => panic!(
            "expected exactly one allocation, errors: {:?}, {:?}",
            a.err(),
            b.err()
        ),
    };
    assert!(error.to_string().contains("capability_denied"), "{error}");
    let Outcome::Existing(replay) = packages.try_claim_peer(won.attempt(target)).await.unwrap()
    else {
        panic!("lost reply was not replayed")
    };
    assert_eq!(replay.request_digest, accepted.request_digest);
    // Finalization stamps and signs the actual winning time. Carry the
    // frozen Station response, never the pre-transaction proposal, into Add.
    assert_eq!(
        arkret_canonical::canonical_sha256(&replay.outcome).unwrap(),
        arkret_canonical::canonical_sha256(&accepted.outcome).unwrap()
    );
    won.outcome = serde_json::from_value(accepted.outcome.clone().unwrap()).unwrap();
    won.ledger = *accepted;
    let row = packages
        .get(&lost.package.keypackage_id)
        .await
        .unwrap()
        .unwrap();
    assert!(row.claimed_by_mls_group_id.is_none());
    assert!(row.claimed_at.is_none());
    assert!(
        packages
            .get_peer_claim(&lost.ledger.source_id, &lost.ledger.claim_request_token)
            .await
            .unwrap()
            .is_none()
    );
    fixture_future(|| {
        exercise_winner(
            pool, station, principal, target, group, unit, sender, source, scenario, founder,
            identity, won,
        )
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn exercise_winner(
    pool: &coland_storage_postgres::PgPool,
    station: &historical_control_source::HistoricalControlStation,
    principal: &pcr_genesis::PcrGenesisFixture,
    target: &pcr_genesis::AcceptedDevice,
    group: &arkret_wire::MlsGroupValue,
    unit: OwnerGroup,
    sender: &pcr_genesis::AcceptedDevice,
    source: &RealmId,
    scenario: Scenario,
    founder: &pcr_genesis::AcceptedDevice,
    identity: arkret_mls::ArkretMlsIdentity,
    winner: PreparedSiblingClaim,
) -> Option<OwnerGroup> {
    use coland_storage::MlsKeyPackageStore;
    let PreparedSiblingClaim {
        mut package,
        claim_id,
        outcome: claim_outcome,
        ledger,
        admission,
    } = winner;
    let original = &admission.request;
    let now = claim_outcome.claim_receipt.claimed_at;
    let controller = &principal.history.account;
    let authorization = &target.authorization.authorization_ref.event_id;
    let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };
    use arkret_models_crypto::{
        KeyOperationSignature, KeyPackageConsumeReceipt, MlsGovernanceBindingPayload,
        RecipientMlsDurableReceipt,
    };
    use arkret_wire::ActorId;
    use coland_storage::MlsGroupCurrentStore;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let scope = original.intended_scope.clone();
    let sidecar = scope.realm_id().unwrap().clone();

    let base = group.clone();
    // Use the latest stream predecessor for Add. Only the signed reader
    // cut is stale, so a stream CAS mismatch cannot mask the rejection.
    let head = if scenario == Scenario::PermissionBeforeAdd {
        let cut = read(pool, source, &sidecar, controller)
            .await
            .unwrap()
            .unwrap();
        fixture_future(|| {
            grant_welcome_permission(
                pool,
                &unit.head,
                &cut,
                &principal.history.founding_device_id,
                &base.genesis_event_ref,
            )
        })
        .await
    } else {
        unit.head
    };
    let now = now.max(head.commit.committed_at);
    let mut group = unit.group;
    let previous = if base.epoch == 0 {
        Vec::new()
    } else {
        group.verified_leaf_bindings().unwrap()
    };
    let group_id = scope.canonical_mls_group_id().unwrap();
    let endpoint = claim_outcome.claims[0].endpoint.clone();
    let leaf_key = claim_outcome.claims[0]
        .claim_attestation
        .leaf_signature_key_base64url
        .clone();
    let current = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() }
        .current(&scope)
        .await
        .unwrap()
        .unwrap();
    let mut tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        group.group_id().as_str(),
        base.epoch,
    )
    .unwrap();
    package.state = arkret_models_crypto::MlsKeyPackageState::Claimed;
    package.claim_id = Some(claim_id.to_string());
    let binding = MlsGovernanceBindingPayload::realm(
        sidecar.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        0,
    )
    .unwrap();
    let add = group
        .add_member_with_governance_binding(&package, &binding)
        .unwrap();
    let (add_info, add_tree) = group
        .pending_public_group_state_bytes(&add.commit, &binding)
        .unwrap();
    let transition = tracker
        .process_public_handshake(&arkret_canonical::base64url_decode(&add.commit.commit).unwrap())
        .unwrap();
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        consumed_proposals, ..
    } = transition
    else {
        panic!("real Add required")
    };
    let event = device_authorization_history::sign_event(
        ordinary_realm::event_for_actor(
            EventKind::MlsCommit,
            scope.clone(),
            ActorId::account(controller.clone()),
            serde_json::to_value(
                coland_test_support::mls_content::commit_payload(
                    &group,
                    base.current_mls_commit_event_ref.clone(),
                    base.current_key_access_revision,
                    &add.commit,
                    binding,
                )
                .unwrap(),
            )
            .unwrap(),
            now,
        ),
        sender.verification_method.clone(),
        sender.signing_seed,
    );
    let mut request = ordinary_realm::request_for_event(&head, event, now);
    request.authority_commit.commit.stream_ref = head.commit.stream_ref.clone();
    request.authority_commit.commit.stream_position = head.commit.stream_position + 1;
    request.authority_commit.commit.previous_commit_ref = Some(head.commit.commit_id.clone());
    assert_eq!(tracker.ratchet_tree_bytes().unwrap(), add_tree);
    let leaf = |l: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
        leaf_index: l.leaf_index,
        actor_id: l.actor_id,
        signature_key: l.signature_key,
    };
    request.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope.clone(),
        base: Some(coland_storage::MlsInstalledBase {
            current_mls_commit_event_ref: base.current_mls_commit_event_ref.clone(),
            epoch: base.epoch,
        }),
        epoch: base.epoch + 1,
        public_state: tracker.export_state().unwrap(),
        member_principals: tracker
            .leaves()
            .unwrap()
            .into_iter()
            .map(|l| l.actor_id)
            .collect(),
        consumed_proposals: consumed_proposals
            .into_iter()
            .map(|p| coland_storage::MlsConsumedProposalInstallation {
                ordinal: p.ordinal,
                proposal_ref: p.proposal_ref,
                proposal_type: p.proposal_type,
                proposal_wire: p.proposal_wire,
                sender_leaf: leaf(p.sender_leaf),
                target_before: p.target_before.map(leaf),
                target_after: p.target_after.map(leaf),
            })
            .collect(),
        public_blobs: welcome_public_blobs(&add_info, &add_tree),
    });
    let placeholder = arkret_wire::DetachedObjectSignature {
        verification_method: sender.verification_method.clone(),
        created_at: now,
        signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
    };
    let mut delivery = arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new(format!(
            "ak:mls_welcome_delivery:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),

        effective_scope: scope.clone(),
        commit_event_ref: request.authority_commit.event.event_id.clone(),
        recipient_actor_id: ActorId::account(controller.clone()),
        recipient_endpoint: endpoint.clone(),
        keypackage_claim_ref: claim_id.clone(),
        ciphertext_base64url: add.welcome.ciphertext_base64url,
        producer_proof: placeholder,
    };
    let mut unsigned = serde_json::to_value(&delivery).unwrap();
    unsigned.as_object_mut().unwrap().remove("producer_proof");
    delivery.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        sender.verification_method.clone(),
        now,
        &ed25519_dalek::SigningKey::from_bytes(&sender.signing_seed),
    )
    .unwrap();
    request.authority_commit.welcomes = vec![coland_storage::VerifiedMlsWelcome {
        delivery: delivery.clone(),
        claim: Some(coland_storage::MlsWelcomeClaimLedgerKey {
            source_id: ledger.source_id.clone(),
            claim_request_token: ledger.claim_request_token.clone(),
            request_digest: ledger.request_digest.clone(),
        }),
        applet_device_scope_guard: None,

        claim_bundle: None,
        claim_source: Some(sidecar_readiness::claim_source(
            claim_outcome,
            &delivery,
            tracker
                .leaves()
                .unwrap()
                .into_iter()
                .find(|l| l.signature_key == leaf_key)
                .unwrap()
                .signature_key,
            station.history.clone(),
        )),
    }];
    request.authority_commit.recipient_queue_capacity = 8;
    // Seal this actual sender. The generic profile helper always resigns
    // with the founding device, which would erase the second admission.
    request.authority_commit.commit.governance_generation = 0;
    request.authority_commit.commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(sidecar.event_id());
    source_candidate(pool, &mut request).await;
    if scenario == Scenario::RevokeBeforeAdd {
        fixture_future(|| {
            mls_device_revoke_fixture::accept_revoke(
                pool,
                principal,
                &target.authorization,
                founder,
            )
        })
        .await;
    }
    if scenario == Scenario::GenerationBeforeAdd {
        fixture_future(|| advance_generation(pool, principal, target)).await;
    }
    if matches!(
        scenario,
        Scenario::RevokeBeforeAdd | Scenario::PermissionBeforeAdd | Scenario::GenerationBeforeAdd
    ) {
        let pcr = principal.history.events[0].require_realm_id().unwrap();
        let before = owned_welcome_footprint(pool, &sidecar, &pcr).await;
        if scenario == Scenario::RevokeBeforeAdd {
            use coland_storage::SidecarPort;
            let actors = std::collections::BTreeSet::from([ActorId::account(controller.clone())]);
            let endpoints = [(controller.clone(), endpoint.clone(), authorization.clone())];
            let error = store
                .sidecar_mls_authoring_is_current(
                    &request.authority_commit.event,
                    &actors,
                    &endpoints,
                )
                .await
                .expect_err("revoked recipient must fail the HTTP preflight");
            assert_eq!(
                error.conflict_code(),
                Some(coland_storage::ConflictCode::CapabilityDenied),
                "{error}"
            );
        }
        let error = Box::pin(try_submit_sidecar_mls(pool, &request))
            .await
            .unwrap_err();
        if scenario == Scenario::PermissionBeforeAdd {
            assert_eq!(
                error.conflict_code(),
                Some(coland_storage::ConflictCode::FailedPrecondition),
                "{error}"
            );
        }
        if scenario == Scenario::GenerationBeforeAdd {
            assert_eq!(
                error.conflict_code(),
                Some(coland_storage::ConflictCode::DeviceGenerationFenced),
                "{error}"
            );
        }
        assert_eq!(before, owned_welcome_footprint(pool, &sidecar, &pcr).await);
        let persisted = packages
            .get_peer_claim(&ledger.source_id, &ledger.claim_request_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.state, "claimed");
        assert_eq!(
            arkret_canonical::canonical_sha256(&persisted.outcome).unwrap(),
            arkret_canonical::canonical_sha256(&ledger.outcome).unwrap()
        );
        let unchanged = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() }
            .current(&scope)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.value, base);
        assert!(
            packages
                .get_claim_welcome_binding(claim_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .committed_event(&delivery.commit_event_ref)
                .await
                .unwrap()
                .is_none()
        );
        return None;
    }
    Box::pin(submit_sidecar_mls(pool, &request)).await;
    let accepted = arkret_wire::CommittedEventFullView {
        event: request.authority_commit.event.clone(),
        commit: request.authority_commit.commit.clone(),
    };

    let status =
        || store.sidecar_access_cut(source, &sidecar, controller, &original.target_device_ids[0]);
    assert!(
        !status().await.unwrap().unwrap().3,
        "Welcome alone never makes the device ready"
    );
    let input = coland_storage::AccountContentDeliveryInput {
        future_materials: vec![delivery.clone()],
        credential_expires_at: Some(now + jiff::SignedDuration::from_mins(5)),
        ..Default::default()
    };
    let guard = fixture_delivery_step(pool, controller, &controller.station_id, &input)
        .await
        .unwrap()
        .expect("held owner delivery");
    assert!(guard.permits_handoff());
    guard.finish().await.unwrap();
    let mut wrong = input.clone();
    wrong.future_materials[0].recipient_endpoint = arkret_wire::EndpointId::Device {
        device_id: principal.history.founding_device_id.clone(),
    };
    assert!(
        fixture_delivery_step(pool, controller, &controller.station_id, &wrong)
            .await
            .is_err()
    );
    group.install_accepted_commit(&accepted, &base).unwrap();
    let mut recipient_group = arkret_mls::ArkretMlsGroup::join_from_verified_welcome_delivery(
        identity, &delivery, &accepted,
    )
    .unwrap();
    let device_authorization = principal
        .history
        .events
        .iter()
        .find(|e| e.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let bindings = tracker
        .leaves()
        .unwrap()
        .into_iter()
        .map(|l| {
            if let Some(binding) = previous
                .iter()
                .find(|old| old.signature_key == l.signature_key)
            {
                assert_eq!(binding.leaf_index, l.leaf_index);
                return binding.clone();
            }
            let is_controller = l.signature_key != leaf_key;
            assert!(!is_controller || base.epoch == 0);
            arkret_mls::MlsVerifiedLeafBinding {
                leaf_index: l.leaf_index,
                actor_id: l.actor_id,
                signature_key: l.signature_key,
                endpoint: if is_controller {
                    arkret_models_crypto::MlsEndpointIdentity::human_device(
                        controller.principal_id.clone(),
                        principal.history.founding_device_id.clone(),
                    )
                } else {
                    arkret_models_crypto::MlsEndpointIdentity::human_device(
                        controller.principal_id.clone(),
                        original.target_device_ids[0].clone(),
                    )
                },
                device_authorize_event_id: Some(if is_controller {
                    device_authorization.event_id.clone()
                } else {
                    authorization.clone()
                }),
            }
        })
        .collect::<Vec<_>>();
    // Both actual private groups inherit the exact accepted Add/claim
    // endpoint bindings; the public tree alone is not an authority map.
    group
        .install_verified_leaf_bindings(bindings.clone())
        .unwrap();
    recipient_group
        .install_verified_leaf_bindings(bindings)
        .unwrap();
    assert_eq!(
        recipient_group.export_state_record().unwrap().epoch,
        base.epoch + 1
    );

    let resolution = station.history.clone();
    let station_did = &station.did;
    let consumed_at = now + jiff::SignedDuration::from_secs(1);
    let durable = recipient_group
        .identity()
        .sign_recipient_mls_durable_receipt(RecipientMlsDurableReceipt {
            claim_id: claim_id.clone(),
            domain: arkret_wire::NonEmptyString::new(
                arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
            )
            .unwrap(),
            claim_request_token: original.claim_request_token.clone(),
            keypackage_ref: arkret_wire::NonEmptyString::new(package.keypackage_ref.to_string())
                .unwrap(),
            recipient_actor_id: arkret_wire::ActorId::account(controller.clone()),
            recipient_endpoint: endpoint.clone(),
            authorization_event_id: authorization.clone(),
            recipient_id: controller.station_id.clone(),
            effective_scope: scope.clone(),
            mls_epoch: base.epoch + 1,
            welcome_ref: delivery.welcome_id.clone(),
            welcome_digest: delivery.durable_receipt_digest().unwrap(),
            durable_at: now,
            signature: KeyOperationSignature {
                kid: arkret_wire::NonEmptyString::new(target.verification_method.to_string())
                    .unwrap(),
                signature_algorithm: None,
                signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
            },
        })
        .unwrap();
    let consume = durable.clone();
    let mut receipt = KeyPackageConsumeReceipt {
        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1,
        )
        .unwrap(),
        request_digest: arkret_wire::Hash::new(
            arkret_models_crypto::keypackages_consume_request_digest(&consume).unwrap(),
        )
        .unwrap(),
        recipient_durable_receipt: durable,
        consumed_at,
        signature: KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(format!("{station_did}#authority")).unwrap(),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[83; 32],
        &format!("{station_did}#authority"),
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    if scenario == Scenario::GenerationBeforeConsume {
        fixture_future(|| advance_generation(pool, principal, target)).await;
    }
    if matches!(
        scenario,
        Scenario::RevokeBeforeConsume | Scenario::RevokeSender
    ) {
        let (revoked, authorizer) = if scenario == Scenario::RevokeSender {
            (&sender.authorization, founder)
        } else {
            (&target.authorization, founder)
        };
        fixture_future(|| {
            mls_device_revoke_fixture::accept_revoke(pool, principal, revoked, authorizer)
        })
        .await;
    }
    if matches!(
        scenario,
        Scenario::RevokeBeforeConsume | Scenario::RevokeSender | Scenario::GenerationBeforeConsume
    ) {
        let pcr = principal.history.events[0].require_realm_id().unwrap();
        let before = owned_welcome_footprint(pool, &sidecar, &pcr).await;
        assert!(
            fixture_delivery_step(pool, controller, &controller.station_id, &input)
                .await
                .is_err()
        );
        assert!(
            packages
                .consume_claim(
                    &package.keypackage_id,
                    group_id.as_str(),
                    consumed_at.as_millisecond(),
                    Some(coland_storage::MlsKeyPackageConsumeEvidence {
                        request: &consume,
                        receipt: &receipt,
                        issuer_resolution: &resolution
                    })
                )
                .await
                .is_err()
        );
        assert_eq!(before, owned_welcome_footprint(pool, &sidecar, &pcr).await);
        let unconsumed = packages
            .get_claim_welcome_binding(consume.claim_id.as_str())
            .await
            .unwrap()
            .unwrap();
        assert!(
            unconsumed.consume_receipt_digest.is_none()
                && unconsumed.consume_issuer_resolution.is_none()
        );
        assert!(
            packages
                .get(&package.keypackage_id)
                .await
                .unwrap()
                .unwrap()
                .consumed_at
                .is_none()
        );
        return None;
    }
    packages
        .consume_claim(
            &package.keypackage_id,
            group_id.as_str(),
            consumed_at.as_millisecond(),
            Some(coland_storage::MlsKeyPackageConsumeEvidence {
                request: &consume,
                receipt: &receipt,
                issuer_resolution: &resolution,
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let retained = packages
        .get_claim_welcome_binding(consume.claim_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        retained.consume_receipt_digest.unwrap().as_str(),
        arkret_canonical::canonical_sha256(&receipt).unwrap()
    );
    let frozen = retained.consume_issuer_resolution.unwrap();
    assert_eq!(frozen, resolution);
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
        &receipt,
        &controller.station_id,
        &frozen,
    )
    .unwrap();

    assert!(
        status().await.unwrap().unwrap().3,
        "only the accepted signed consume enables live access"
    );
    Some(OwnerGroup {
        head: request.authority_commit,
        group: recipient_group,
    })
}

pub(super) async fn case_sidecar_cut_requires_exact_controller_and_survives_source_project_leave() {
    fixture_future(|| owner_scenario(Scenario::Complete)).await;
}

async fn owner_scenario(scenario: Scenario) {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    // The sibling capability is valid for 90 days from the PCR's last Commit.
    // Use a live PCR for this case rather than the historical signing fixture.
    let created_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_hours(1),
    );
    let principal = register_controller(
        &pool,
        pcr_genesis::PcrGenesisFixture::new_with(
            station_did.clone(),
            device_authorization_history::DeviceHistoryFixtureOptions {
                local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
                founding_not_before: created_at,
                created_at,
                ..Default::default()
            },
        ),
    )
    .await;
    let controller = principal.history.account.clone();
    let founder = accepted_controller(&pool, station_did.clone()).await;
    let realm = ordinary_realm::bootstrap_unit_for_account(
        "sidecar-participant-cut",
        &founder.history.account,
        &station_did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let last = realm.transactions.last().unwrap();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let join = ordinary_realm::next_request(
        last,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":last.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"join"}),
        last.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let join = Box::pin(ordinary_realm::source_request(&pool, join)).await;
    uow.commit_event(join.clone()).await.unwrap();
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool,
        &join.authority_commit,
        &founder.history.account,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &project_strand.authority_commit,
        &controller,
    ))
    .await;
    let unit = Box::pin(ordinary_realm::ensure_private_unit(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    let cut = read(&pool, realm_id, &sidecar, &controller)
        .await
        .unwrap()
        .unwrap();
    assert!(cut.desired_agents.is_empty());
    assert_eq!(cut.visible_stream_heads.len(), 1);
    assert_eq!(
        cut.visible_stream_heads[0].commit_id,
        project_strand.authority_commit.commit.commit_id
    );
    assert_eq!(
        cut.controller_join_event_ref,
        join.authority_commit.event.event_id
    );
    let (device_cut, effective, group, ready) = store
        .sidecar_access_cut(
            realm_id,
            &sidecar,
            &controller,
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .expect("the original owner's device has a private Sidecar view at H");
    assert_eq!(device_cut, cut);
    assert_eq!(device_cut.realm_id, sidecar);
    assert_eq!(device_cut.source_realm_id, *realm_id);
    assert_eq!(device_cut.controller_account_id, controller);
    assert!(effective.is_empty());
    assert!(group.is_some());
    assert!(ready);
    // A newly authorized sibling has no leaf and cannot use current group
    // traffic until its own explicit allocation, Add, and signed consume.
    let persistence = PgPersistenceStore::new(pool.clone());
    let founder_device = pcr_genesis::AcceptedDevice {
        authorization: fixture_future(|| principal.admit_founding_device(&persistence))
            .await
            .unwrap(),
        verification_method: principal.history.device_verification_method.clone(),
        signing_seed: principal.history.founding_device_signing_seed,
    };
    let mut principal = principal;
    let target = fixture_future(|| principal.admit_accepted_device(&persistence, [113; 32]))
        .await
        .unwrap();
    if matches!(
        scenario,
        Scenario::PermissionBeforeAdd | Scenario::FreshPermission
    ) {
        let (agent, genesis, _) = fixture_future(|| provision_owned_agent(&pool, &principal)).await;
        let key_at = arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(3),
        );
        let (_, key) = fixture_future(|| {
            pending_sidecar_handshake::authorize_first_runtime(
                &pool, &principal, &agent, &genesis, key_at,
            )
        })
        .await;
        fixture_future(|| {
            project_agent_change(
                &pool,
                &project_strand.authority_commit,
                &controller,
                &agent,
                Some(&join.authority_commit.event.event_id),
                key.committed_at,
            )
        })
        .await;
        let readers = read(&pool, realm_id, &sidecar, &controller)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(readers.desired_agents.len(), 1);
        assert_eq!(readers.desired_agents[0].agent_account_id, agent);
    }
    let original = sibling_request(
        &principal,
        &target,
        group.as_ref().unwrap(),
        29,
        jiff::SignedDuration::from_mins(4),
        None,
        &founder_device,
    );
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(true)
    );
    let (_, _, _, target_ready) = store
        .sidecar_access_cut(
            realm_id,
            &sidecar,
            &controller,
            &original.target_device_ids[0],
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!target_ready);
    let mut missing = original.clone();
    missing.sidecar_device_allocation = None;
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&missing)
            .await
            .unwrap(),
        Some(false)
    );
    let alternate = principal.history.events[1].event_id.clone();
    for key in [
        "device_generation",
        "device_authorize_event_id",
        "epoch",
        "genesis_event_id",
        "base_group_state_event_id",
        "permission_commit_id",
    ] {
        let mut changed = original.clone();
        let a = changed.sidecar_device_allocation.as_mut().unwrap();
        match key {
            "device_generation" => a.device_generation += 1,
            "device_authorize_event_id" => a.device_authorize_event_id = alternate.clone(),
            "epoch" => a.epoch += 1,
            "genesis_event_id" => a.genesis_event_id = alternate.clone(),
            "base_group_state_event_id" => a.base_group_state_event_id = alternate.clone(),
            _ => a.permission_commit_id = Some(join.authority_commit.commit.commit_id.clone()),
        }
        changed.validate_shape().unwrap();
        assert_eq!(
            store
                .personal_keypackage_claim_allowed(&changed)
                .await
                .unwrap(),
            Some(false),
            "{key}"
        );
    }
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(true)
    );
    let mut head = unit.genesis.authority_commit;
    let original = if scenario == Scenario::FreshPermission {
        let readers = read(&pool, realm_id, &sidecar, &controller)
            .await
            .unwrap()
            .unwrap();
        head = fixture_future(|| {
            grant_welcome_permission(
                &pool,
                &head,
                &readers,
                &principal.history.founding_device_id,
                &group.as_ref().unwrap().genesis_event_ref,
            )
        })
        .await;
        assert_eq!(
            store
                .personal_keypackage_claim_allowed(&original)
                .await
                .unwrap(),
            Some(false)
        );
        sibling_request(
            &principal,
            &target,
            group.as_ref().unwrap(),
            35,
            jiff::SignedDuration::from_mins(4),
            Some(head.commit.commit_id.clone()),
            &founder_device,
        )
    } else {
        original
    };
    let installed = fixture_future(|| {
        exercise_slot(
            &pool,
            &historical_station,
            &principal,
            &target,
            group.as_ref().unwrap(),
            &original,
            OwnerGroup {
                head,
                group: unit.group,
            },
            &founder_device,
            realm_id,
            if scenario == Scenario::RevokeSender {
                Scenario::Complete
            } else {
                scenario
            },
            &founder_device,
        )
    })
    .await;
    if scenario == Scenario::RevokeSender {
        // A dependent device cannot revoke its issuer. Let B complete
        // consumption, then add C from B and revoke B independently from A.
        let third = fixture_future(|| principal.admit_accepted_device(&persistence, [115; 32]))
            .await
            .unwrap();
        let (_, _, current, ready) = store
            .sidecar_access_cut(
                realm_id,
                &sidecar,
                &controller,
                &original.target_device_ids[0],
            )
            .await
            .unwrap()
            .unwrap();
        assert!(ready);
        let current = current.unwrap();
        let next = sibling_request(
            &principal,
            &third,
            &current,
            31,
            jiff::SignedDuration::from_mins(4),
            None,
            &target,
        );
        let result = fixture_future(|| {
            exercise_slot(
                &pool,
                &historical_station,
                &principal,
                &third,
                &current,
                &next,
                installed.unwrap(),
                &target,
                realm_id,
                scenario,
                &founder_device,
            )
        })
        .await;
        assert!(result.is_none());
        return;
    }
    if matches!(
        scenario,
        Scenario::RenewAfterExpiry | Scenario::FreshPermission
    ) {
        assert!(installed.is_some());
        return;
    }
    if scenario != Scenario::Complete {
        assert!(installed.is_none());
        return;
    }
    assert!(installed.is_some());
    let project_snapshot = store
        .realm_state_snapshot_material_for_account(realm_id, &controller)
        .await
        .unwrap()
        .expect("a joined controller can read the source project");
    assert_eq!(
        project_snapshot.visible_stream_heads,
        cut.visible_stream_heads
    );
    assert!(project_snapshot.current_state_entries.iter().all(|row| {
        !matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Sidecar { realm_id }
                    | arkret_wire::CurrentSelector::SidecarContext { realm_id, .. }
                    | arkret_wire::CurrentSelector::SidecarExchangeControls { realm_id, .. },
                ..
            } if realm_id == &sidecar
        )
    }));
    let another_station = AccountId::new(
        controller.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:foreign-controller.example").unwrap(),
    );
    assert!(matches!(
        read(&pool, realm_id, &sidecar, &another_station).await,
        Err(coland_storage::PersistenceError::Conflict(reason))
            if reason.starts_with("temporarily_unavailable:")
    ));
    assert!(
        read(&pool, realm_id, &sidecar, &founder.history.account)
            .await
            .unwrap()
            .is_none()
    );
    let unknown = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [113; 32],
    ));
    assert!(
        read(&pool, realm_id, &unknown, &controller)
            .await
            .unwrap()
            .is_none()
    );
    let leave = ordinary_realm::next_request(
        &project_strand.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),
            "membership":"leave","reason":"Sidecar authority current matrix"}),
        create.authority_commit.commit.committed_at,
    );
    let leave = ordinary_realm::source_request(&pool, leave).await;
    uow.commit_event(leave).await.unwrap();
    assert_eq!(
        store
            .personal_keypackage_claim_allowed(&original)
            .await
            .unwrap(),
        Some(false)
    );
    assert!(
        read(
            &pool,
            &last.event.require_realm_id().expect("Realm fixture"),
            &sidecar,
            &controller
        )
        .await
        .unwrap()
        .is_none()
    );
}

pub(super) async fn case_sidecar_eligibility_tracks_project_membership_generation() {
    use coland_storage::AgentControlAdmissionWrite;
    let fixture = fixture_step(boxed_owned_consumer_fixture(0)).await;
    let pool = fixture.pool.clone();
    let station_did = &fixture.station.did;
    let principal = &fixture.controller;
    let controller = &principal.history.account;
    let parent = &fixture.controller_join;
    let project = &parent.event.require_realm_id().expect("Realm fixture");
    let (agent, genesis, provision_ref) = Box::pin(provision_owned_agent(&pool, principal)).await;
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool,
        parent,
        &fixture.founder,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &project_strand.authority_commit,
        controller,
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    assert_eq!(realm_id, project);
    assert_ne!(
        &principal.unit.transactions[0]
            .event
            .require_realm_id()
            .unwrap(),
        project
    );
    let no_key = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(no_key.desired_agents.is_empty());
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&provision_ref)
            .await
            .unwrap()
            .is_some()
    );
    let original_genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.event.payload).unwrap()).unwrap();
    let agent_did = original_genesis.object.initial_resolution.unwrap().did;
    let delegation = genesis.event.event_id.to_string();
    let key_at = create
        .authority_commit
        .commit
        .committed_at
        .max(genesis.commit.committed_at);
    let key_event = sidecar_agent::agent_control_event(
        &principal.history,
        &agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        &delegation,
        sidecar_agent::runtime_key_authorization(
            &agent_did,
            controller,
            &genesis.commit.commit_id,
            key_at,
        ),
        key_at,
    );
    let key_commit = sidecar_agent::station_successor(
        &genesis.commit,
        &key_event,
        station_did,
        (key_at - genesis.commit.committed_at).as_secs() + 1,
    );
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    historical_control_source::admit_control(
        &profiles,
        &pool,
        AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: genesis.expected_authority.clone(),
                event: key_event.clone(),
                commit: key_commit.clone(),
                producer_signer_fact: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: key_commit.committed_at,
            agent_runtime_key_claim: Some(sidecar_agent::first_runtime_key_claim(
                &agent,
                controller,
                &genesis.event.require_realm_id().unwrap(),
                key_at,
            )),
        },
    )
    .await
    .unwrap();
    // Both admissions must preserve the original provision and full Human
    // controller. Their different authorization refs belong to the signatures.
    {
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct Witness {
            #[diesel(sql_type = diesel::sql_types::Jsonb)]
            source: serde_json::Value,
        }
        let mut conn = pool.get().await.unwrap();
        for (accepted, kind) in [
            (&genesis.commit, "agent_pcr_genesis"),
            (&key_commit, "agent_pcr_controller"),
        ] {
            let source = diesel::sql_query("SELECT self_admission_provenance AS source FROM producer_signer_keys WHERE commit_id=$1 AND self_admission_kind=$2")
                .bind::<diesel::sql_types::Text,_>(accepted.commit_id.as_str())
                .bind::<diesel::sql_types::Text,_>(kind)
                .get_result::<Witness>(&mut *conn).await.unwrap().source;
            assert_eq!(source["controller_account"], serde_json::json!(controller));
            assert_eq!(
                source["provision_ref"]["event_id"],
                serde_json::json!(provision_ref)
            );
        }
        assert_eq!(
            genesis.event.authorization_ref.as_deref(),
            Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
        );
        assert_eq!(
            key_event.authorization_ref.as_deref(),
            Some(genesis.event.event_id.as_str())
        );
    }
    let not_joined = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(not_joined.desired_agents.is_empty());
    assert_eq!(not_joined.desired_agents, no_key.desired_agents);
    let join = ordinary_realm::next_request(
        &project_strand.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":project_strand.authority_commit.event.require_realm_id().unwrap(),"member_actor_id": arkret_wire::ActorId::account(agent.clone()), "membership":"join",
            "agent_controller_binding": {"controller_account_id":controller,
                "controller_membership_generation_event_id":parent.event.event_id}}),
        key_commit.committed_at.max(parent.commit.committed_at)
            + jiff::SignedDuration::from_millis(1),
    );
    let join = ordinary_realm::source_request(&pool, join).await;
    uow.commit_event(join.clone()).await.unwrap();
    let joined = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        joined
            .desired_agents
            .iter()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>(),
        vec![&agent]
    );
    assert_eq!(
        joined.desired_agents[0].agent_join_event_ref,
        join.authority_commit.event.event_id
    );
    assert_eq!(joined.desired_agents[0].admission_generation, 1);
    assert_ne!(joined.desired_agents, not_joined.desired_agents);
    // The member read below samples the live clock at delivery.
    if let Ok(delay) = std::time::Duration::try_from(
        join.authority_commit.commit.committed_at - arkret_canonical::Timestamp::now(),
    ) {
        tokio::time::sleep(delay).await;
    }
    let member_reader = PgAuthorityCommitStore { pool: pool.clone() };
    let grant_reader =
        coland_storage_postgres::PgCapabilityGrantCurrentStateStore { pool: pool.clone() };
    let authorization = coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
        &grant_reader,
        project,
        &arkret_wire::ActorId::account(agent.clone()),
        join.authority_commit.commit.committed_at,
    )
    .await
    .unwrap();
    assert_eq!(
        authorization
            .agent_ceiling
            .as_ref()
            .unwrap()
            .controller
            .actor
            .as_account_id(),
        Some(controller)
    );
    assert!(matches!(
        member_reader
            .committed_event_for_member(
                &join.authority_commit.event.event_id,
                &arkret_wire::ActorId::account(agent.clone()),
                &controller.station_id,
            )
            .await
            .unwrap(),
        coland_storage::MemberCommittedEventRead::Read(view)
            if matches!(*view, arkret_wire::CommittedEventView::Full(_))
    ));
    let controller_leave = ordinary_realm::next_request(
        &join.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"leave"}),
        join.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let controller_leave = ordinary_realm::source_request(&pool, controller_leave).await;
    uow.commit_event(controller_leave.clone()).await.unwrap();
    assert!(
        coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
            &grant_reader,
            project,
            &arkret_wire::ActorId::account(agent.clone()),
            controller_leave.authority_commit.commit.committed_at,
        )
        .await
        .is_err()
    );
    // Project snapshot and discovery cannot retain membership-derived access after
    // the exact controller incarnation terminates, including after reopening.
    let reopened_reader = PgAuthorityCommitStore { pool: pool.clone() };
    assert!(
        reopened_reader
            .realm_state_snapshot_material_for_account(project, &agent)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .list_realm_streams_for_account(project, &agent, &controller.station_id)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .accepted_realm_reader(project, &arkret_wire::ActorId::account(agent.clone()))
            .await
            .is_err()
    );
    let read_error = member_reader
        .committed_event_for_member(
            &join.authority_commit.event.event_id,
            &arkret_wire::ActorId::account(agent.clone()),
            &controller.station_id,
        )
        .await
        .unwrap_err();
    assert!(
        read_error
            .to_string()
            .contains("controller binding is unavailable"),
        "{read_error}"
    );
    assert!(
        read(&pool, realm_id, &sidecar, controller)
            .await
            .unwrap()
            .is_none()
    );
    let controller_rejoin = ordinary_realm::next_request(
        &controller_leave.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":controller_leave.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(controller.clone()),"membership":"join"}),
        controller_leave.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    let controller_rejoin = ordinary_realm::source_request(&pool, controller_rejoin).await;
    uow.commit_event(controller_rejoin.clone()).await.unwrap();
    assert!(
        coland_storage::CapabilityGrantCurrentStateStore::actor_authorization(
            &grant_reader,
            project,
            &arkret_wire::ActorId::account(agent.clone()),
            controller_rejoin.authority_commit.commit.committed_at,
        )
        .await
        .is_err()
    );
    assert!(
        reopened_reader
            .realm_state_snapshot_material_for_account(project, &agent)
            .await
            .is_err()
    );
    assert!(
        reopened_reader
            .list_realm_streams_for_account(project, &agent, &controller.station_id)
            .await
            .is_err()
    );
    let read_error = member_reader
        .committed_event_for_member(
            &join.authority_commit.event.event_id,
            &arkret_wire::ActorId::account(agent.clone()),
            &controller.station_id,
        )
        .await
        .unwrap_err();
    assert!(
        read_error
            .to_string()
            .contains("controller binding is unavailable"),
        "{read_error}"
    );
    let after_rejoin = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(after_rejoin.desired_agents.is_empty());
    assert_ne!(after_rejoin.desired_agents, joined.desired_agents);
    let leave = ordinary_realm::next_request_for_actor(
        &controller_rejoin.authority_commit,
        EventKind::MemberState,
        arkret_wire::ActorId::account(agent.clone()),
        serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"leave"}),
        controller_rejoin.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    // The v1 ingress has no Agent cleanup carrier. An invalidated Agent
    // self-leave cannot rewrite canonical membership or revive its generation.
    let error = uow.commit_event(leave.clone()).await.unwrap_err();
    assert!(error.to_string().contains("unsupported_feature"));
    let left = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(left.desired_agents.is_empty());
    assert_eq!(left.desired_agents, after_rejoin.desired_agents);
    let fresh_join = ordinary_realm::next_request(
        &controller_rejoin.authority_commit,
        EventKind::MemberState,
        &controller.principal_id,
        serde_json::json!({"realm_id":controller_rejoin.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":arkret_wire::ActorId::account(agent.clone()),"membership":"join",
            "agent_controller_binding":{"controller_account_id":controller,
                "controller_membership_generation_event_id":controller_rejoin.authority_commit.event.event_id}}),
        controller_rejoin.authority_commit.commit.committed_at
            + jiff::SignedDuration::from_millis(1),
    );
    // A new controller generation cannot turn the existing Agent join into
    // another join without an accepted canonical leave transition.
    let error = uow.commit_event(fresh_join.clone()).await.unwrap_err();
    assert!(error.to_string().contains("invalid_membership_transition"));
    assert_eq!(
        member_reader
            .held_stream_head_commit(&controller_rejoin.authority_commit.commit.stream_ref)
            .await
            .unwrap()
            .as_ref(),
        Some(&controller_rejoin.authority_commit.commit),
    );
    let fresh = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(fresh.desired_agents.is_empty());
    assert_eq!(fresh.desired_agents, after_rejoin.desired_agents);
}

pub(super) async fn case_pending_sidecar_handshake_reads_keep_content_private_and_reject_stale_authority()
 {
    boxed_pending_sidecar_handshake().await;
}

// Construct the large scenario outside the harness Future's poll frame.
fn boxed_pending_sidecar_handshake() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(|| pending_sidecar_handshake::run(PendingHandshakeChecks::Full))
}

// Construct the large scenario outside the harness Future's poll frame.
pub(super) fn boxed_consumed_sidecar_agent() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    fixture_future(|| consumed_sidecar_agent_scenario(None, AgentScenario::Consume))
}

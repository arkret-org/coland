use super::*;

pub(super) fn welcome_public_blobs(info: &[u8], tree: &[u8]) -> Vec<coland_storage::MlsPublicBlob> {
    [info, tree]
        .into_iter()
        .map(|bytes| {
            let mut token = [0_u8; 33];
            token[0] = 1;
            token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
            coland_storage::MlsPublicBlob {
                blob_ref: arkret_wire::BlobRef::new(arkret_identifiers::encode_digest_token(
                    "ak:blob:", token,
                ))
                .unwrap(),
                bytes: bytes.to_vec(),
            }
        })
        .collect()
}

pub(super) async fn claim_inputs(
    packages: &coland_storage_postgres::PgMlsKeyPackageStore,
    station: &historical_control_source::HistoricalControlStation,
    package: &arkret_models_crypto::MlsKeyPackageRecord,
    claim_command: arkret_models_crypto::KeyPackagesClaimRequestBody,
    claim_outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    now: arkret_canonical::Timestamp,
) -> (
    coland_storage::PeerKeyPackageClaimLedgerRecord,
    std::sync::Arc<coland_storage::MlsKeyPackageClaimAdmission>,
) {
    use coland_storage::MlsKeyPackageStore;
    let request_id = &claim_command.claim_request_token;
    let controller = claim_command.requester_account_id.as_ref().unwrap();
    let command_digest = arkret_canonical::canonical_sha256(&claim_command).unwrap();
    assert_eq!(
        packages
            .record_peer_claim_attempt(&claim_command)
            .await
            .unwrap(),
        coland_storage::PeerKeyPackageClaimRateDecision::Allowed
    );
    let ledger = coland_storage::PeerKeyPackageClaimLedgerRecord {
        source_id: controller.station_id.to_string(),
        claim_request_token: request_id.to_string(),
        request_digest: command_digest,
        key_package_use: "single_use".into(),
        keypackage_id: Some(package.keypackage_id.clone()),
        outcome: Some(serde_json::to_value(claim_outcome).unwrap()),
        terminal_receipt: None,
        consume_receipt: None,
        claim_expires_at_unix_ms: Some(claim_command.expires_at.as_millisecond()),
        expires_at: now.as_second() + 86400,
        state: "claimed".into(),
        updated_at: now.as_second(),
    };
    let claim_admission = std::sync::Arc::new(coland_storage::MlsKeyPackageClaimAdmission {
        sign_claim: std::sync::Arc::new(|bytes| {
            ed25519_dalek::Signer::sign(&ed25519_dalek::SigningKey::from_bytes(&[83; 32]), bytes)
                .to_bytes()
        }),
        post_join: None,
        request: claim_command,
        requester: None,
        mimi_room_uri: None,
        claim_issuer_resolution: Some(station.history.clone()),
    });
    (ledger, claim_admission)
}

/// Both the initial Add and the later replacement must claim a real package
/// with the controller's complete signed request and the Station's receipt.
pub(super) async fn claim_owned_welcome_package(
    packages: &coland_storage_postgres::PgMlsKeyPackageStore,
    station: &historical_control_source::HistoricalControlStation,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent: &AccountId,
    key_event: &arkret_wire::Event,
    method: &arkret_wire::DidUrl,
    package: &arkret_models_crypto::MlsKeyPackageRecord,
    scope: &arkret_wire::ScopeRef,
    request_id: &arkret_wire::Base64UrlString,
    claim_id: &arkret_wire::KeypackageClaimId,
    now: arkret_canonical::Timestamp,
) -> (
    arkret_models_crypto::KeyPackagesClaimResponseBody,
    coland_storage::PeerKeyPackageClaimLedgerRecord,
) {
    use arkret_models_crypto::KeyOperationSignature;
    use coland_storage::MlsKeyPackageStore;

    let controller = &principal.history.account;
    let requester_method = principal.history.device_verification_method.clone();
    let requester_authorize = principal
        .history
        .events
        .iter()
        .find(|event| event.kind == EventKind::DeviceAuthorize)
        .unwrap()
        .event_id
        .clone();
    let mut claim_command = arkret_models_crypto::KeyPackagesClaimRequestBody {
        sidecar_device_allocation: None,
        leaf_allocation: None,
        target_membership_commit_id: None,
        claim_request_token: request_id.clone(),
        target_account_id: None,
        target_actor_id: None,
        requester_account_id: Some(controller.clone()),
        requester_actor_id: None,
        intended_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id().unwrap(),
        claim_purpose: arkret_models_crypto::PeerKeyPackageClaimPurpose::RealmMembership,
        required_capabilities: package
            .capabilities
            .iter()
            .map(|capability| arkret_wire::NonEmptyString::new(capability).unwrap())
            .collect(),
        expires_at: now + jiff::SignedDuration::from_mins(4),
        target_device_ids: vec![],
        target_keypackage_ref: Some(
            arkret_wire::KeyPackageRef::new(package.keypackage_ref.to_string()).unwrap(),
        ),
        target_agent_account_id: Some(agent.clone()),
        target_agent_verification_method: Some(method.clone()),
        target_agent_key_authorize_event_id: Some(key_event.event_id.clone()),
        timeout_ms: None,
        strand_id: None,
        pair_key: None,
        last_resort_allowed: None,
        service_binding: arkret_models_crypto::KeyPackagesClaimServiceBinding {
            source_id: controller.station_id.clone(),
            destination_id: agent.station_id.clone(),
        },
        requester_authorization:
            arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device {
                verification_method: requester_method.clone(),
                requester_device_id: principal.history.founding_device_id.clone(),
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
        &principal.history.founding_device_signing_seed,
        requester_method.as_str(),
        &claim_bytes,
    )
    .unwrap();
    claim_command.validate_shape().unwrap();
    let claim_outcome = sidecar_readiness::claim_outcome(
        &station.did,
        package,
        claim_id,
        request_id,
        controller,
        agent,
        method,
        &key_event.event_id,
        scope,
        now,
        Some(&claim_command),
    );
    let (ledger, claim_admission) = claim_inputs(
        packages,
        station,
        package,
        claim_command,
        &claim_outcome,
        now,
    )
    .await;
    let group_id = scope.canonical_mls_group_id().unwrap();
    // Allocation stamps the winning claim time and signs it again. The Add
    // and its local reader must use the same ledger response returned by H.
    let coland_storage::PeerKeyPackageClaimAttemptResult::Claimed(_, winner) = packages
        .try_claim_peer(coland_storage::PeerKeyPackageClaimAttempt {
            welcome_queue_capacity: 10_000,
            admission: Some(claim_admission.clone()),
            applet_device_scope_guard: None,
            keypackage_id: &package.keypackage_id,
            mls_group_id: group_id.as_str(),
            device_authorize_event_id: None,
            agent_key_authorize_event_id: Some(key_event.event_id.as_str()),
            device_revocation_gate: None,
            claimed_at_unix_ms: now.as_millisecond(),
            claim_expires_at_unix_ms: claim_admission.request.expires_at.as_millisecond(),
            ledger: &ledger,
        })
        .await
        .unwrap()
    else {
        panic!("expected a winning Agent claim")
    };
    let outcome = serde_json::from_value(winner.outcome.clone().unwrap()).unwrap();
    (outcome, *winner)
}

// The existing accepted Sidecar's actual private controller group replaces
// the same Agent endpoint with a fresh claimed KeyPackage. Its one real
// Remove+Add Commit produces the later signed Welcome without another singleton
// or MLS Genesis. No delivery row, cursor, ciphertext or proof is fabricated.
pub(super) async fn owned_consumer_queue_later_welcome(
    input: &mut OwnedConsumerDeviceFlow,
) -> arkret_wire::MlsWelcomeDelivery {
    let pool = &input.pool;
    let station = &input.station;
    let principal = &input.principal;
    let agent = &input.agent;
    let key_event = &input.key_event;
    let key_commit = &input.key_commit;
    let realm_id = &input.realm;
    let realm_template = &input.realm_template;
    let delivery = &input.delivery;
    let group = &mut input.controller_group;
    let tracker = &mut input.public_tracker;
    let scope = &delivery.effective_scope;
    use coland_storage::authority_ports::*;
    let controller = &principal.history.account;
    let resolution = station.history.clone();
    let authorization =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            key_event,
        )
        .unwrap();
    assert_eq!(authorization.agent_id, agent.principal_id);
    assert_eq!(
        authorization.accountable_principal_id,
        controller.principal_id
    );
    assert_eq!(key_commit.event_ref, key_event.event_id);
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let accepted_authorization = store
        .committed_event(&key_event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        accepted_authorization.event == *key_event,
        "continuation retains the original accepted authorization Event"
    );
    assert!(
        accepted_authorization.commit.commit_id == key_commit.commit_id
            && accepted_authorization.commit.stream_ref == key_commit.stream_ref
            && accepted_authorization.commit.stream_position == key_commit.stream_position,
        "continuation uses the original exact authorization Commit coordinates"
    );
    use arkret_models_crypto::MlsGovernanceBindingPayload;
    use arkret_wire::{ActorId, ScopeRef};
    use coland_storage::{MlsGroupCurrentStore, MlsKeyPackageStore};
    use diesel::sql_types::{BigInt, Text};
    use diesel_async::RunQueryDsl;
    let ScopeRef::Realm { realm_id: sidecar } = scope else {
        panic!("continuation must retain the original accepted Sidecar scope");
    };
    let stream = arkret_wire::StreamRef::from_scope(scope, None).unwrap();
    let current = store
        .held_stream_head_commit(&stream)
        .await
        .unwrap()
        .unwrap();
    let mut head = realm_template.clone();
    head.event = store
        .committed_event(&current.event_ref)
        .await
        .unwrap()
        .unwrap()
        .event;
    head.commit = current;
    head.mls_state = None;
    head.welcomes.clear();
    let at = head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let cut = read(pool, realm_id, sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    let actor = ActorId::account(agent.clone());
    // Use the exact DID URL from the already accepted runtime authorization;
    // Account principal_id is a core ID, not a DID or a method factory.
    let method = authorization.public_key.verification_method.clone();
    assert!(
        authorization.public_key.key.as_str()
            == arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
                    .verifying_key()
                    .as_bytes()
            )
    );
    let identity = arkret_mls::ArkretMlsIdentity::new_agent(
        actor.clone(),
        method.clone(),
        key_event.event_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
            controller,
            &key_event.event_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let mut package = identity.key_package_record().unwrap();
    let now = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap();
    #[derive(diesel::QueryableByName)]
    struct LocalAccount {
        #[diesel(sql_type=BigInt)]
        pk: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let owner = diesel::sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2) ON CONFLICT(principal_id,station_id) DO UPDATE SET principal_id=EXCLUDED.principal_id RETURNING pk")
            .bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
            .get_result::<LocalAccount>(&mut conn).await.unwrap().pk;
    drop(conn);
    // Materialize the serving layer's local endpoint index from the same
    // accepted Agent PCR and runtime authorization used by the cut above.
    let mut record = coland_storage::AgentStore::get(
        &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
        agent.principal_id.as_str(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        record.authorized_verification_method.as_deref(),
        Some(method.as_str())
    );
    assert_eq!(
        record.authorized_event_ref.as_deref(),
        Some(key_event.event_id.as_str())
    );
    // Read through the original persistence-to-service projection; the storage
    // record is not itself the application runtime-binding carrier.
    let principals = coland_services::persistence_identity::build_persistence_identity_services(
        std::sync::Arc::new(PgPersistenceStore::new(pool.clone())),
        std::sync::Arc::new(
            coland_http::state::did_resolver_chain::build_coland_did_resolver(
                &coland_test_support::app_config(),
            ),
        ),
    )
    .agent_principal;
    let accepted_runtime = principals
        .agent(agent.principal_id.as_str())
        .await
        .unwrap()
        .unwrap();
    accepted_runtime
        .runtime_bindings()
        .expect("continuation starts with the original accepted runtime binding");
    let accepted_key_digest =
        arkret_signatures::agent::agent_runtime_public_key_digest(&authorization.public_key)
            .unwrap();
    assert!(
        record.authorized_public_key_digest.as_deref() == Some(accepted_key_digest.as_str()),
        "continuation preserves the accepted runtime key digest domain"
    );
    record.controller_account_pk = Some(coland_storage::AccountPk(owner));
    record.authorized_event_ref = Some(key_event.event_id.to_string());
    record.authorized_verification_method = Some(method.to_string());
    record.authorized_key_event = Some(key_event.clone());
    let evidence = arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
            agent.principal_id.clone(), method.clone(),
            serde_json::from_value(serde_json::json!({
                "kty":"OKP", "crv":"Ed25519", "x":arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[0x61;32]).verifying_key().as_bytes())
             })).unwrap(), accepted_authorization.commit.commit_id.clone(),
            accepted_authorization.commit.committed_at,
        ).unwrap();
    assert!(
        record.current_signer_evidence.as_ref() == Some(&evidence),
        "continuation retains the same accepted signer evidence"
    );
    assert!(
        record.signer_resolution_evidence_ref.as_ref()
            == Some(&evidence.signer_evidence_ref().unwrap()),
        "continuation retains the same content-addressed signer evidence reference"
    );
    record.signer_resolution_evidence_ref = Some(evidence.signer_evidence_ref().unwrap());
    record.current_signer_evidence = Some(evidence);
    // Key-management §7.9 uses the decoded runtime key's sole digest domain,
    // not the digest of its PublicKey JSON carrier. Re-indexing this same
    // accepted authorization must preserve its original qualified binding.
    record.authorized_public_key_digest = Some(accepted_key_digest.to_string());
    coland_storage::AgentStore::put(
        &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
        record,
    )
    .await
    .unwrap();
    let retained_runtime = principals
        .agent(agent.principal_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(
        retained_runtime.runtime_bindings().is_ok(),
        "continuation retains the complete accepted runtime binding"
    );
    let packages = coland_storage_postgres::PgMlsKeyPackageStore { pool: pool.clone() };
    packages
        .put(&coland_storage::MlsKeyPackageRow {
            id: package.keypackage_id.clone(),
            keypackage_ref: package.keypackage_ref.to_string(),
            keypackage_digest: package.keypackage_ref.to_string(),
            owner_actor_id: arkret_wire::ActorId::account(controller.clone()),
            effective_scope: None,
            actor_id: agent.principal_id.to_string(),
            device_id: None,
            endpoint_verification_method: Some(method.to_string()),
            key_package_bytes: arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
            capabilities: package.capabilities.clone(),
            capabilities_digest: arkret_canonical::canonical_sha256(&package.capabilities).unwrap(),
            last_resort: false,
            last_resort_realm_id: None,
            lifetime_not_before: now.as_second() - 1,
            lifetime_not_after: now.as_second() + 3600,
            claimed_by_mls_group_id: None,
            device_authorize_event_id: None,
            agent_key_authorize_event_id: Some(key_event.event_id.to_string()),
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
    let request_id =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([41; 32])).unwrap();
    let (claim_outcome, ledger) = Box::pin(claim_owned_welcome_package(
        &packages,
        station,
        principal,
        agent,
        key_event,
        &method,
        &package,
        scope,
        &request_id,
        &claim_id,
        now,
    ))
    .await;
    package.state = arkret_models_crypto::MlsKeyPackageState::Claimed;
    package.claim_id = Some(claim_id.to_string());
    let groups = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() };
    let base = groups.current(scope).await.unwrap().unwrap().value;
    let binding = MlsGovernanceBindingPayload::realm(
        sidecar.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )
    .unwrap();
    assert_eq!(group.export_state_record().unwrap().epoch, base.epoch);
    assert_eq!(
        group
            .member_endpoint_replacement_actor(&package.endpoint, &actor)
            .unwrap(),
        Some(actor.clone()),
    );
    // Preserve the complete map authenticated by the preceding accepted Add.
    // The real replacement transition below may assign a different leaf index;
    // the public tracker supplies positions and keys, never endpoint authority.
    let prior_bindings = group.verified_leaf_bindings().unwrap();
    let add = group
        .replace_member_endpoint(&package, &actor, Some(&binding))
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
    assert_eq!(
        consumed_proposals
            .iter()
            .filter(|p| p.proposal_type == 3)
            .count(),
        1
    );
    assert_eq!(
        consumed_proposals
            .iter()
            .filter(|p| p.proposal_type == 1)
            .count(),
        1
    );
    assert_eq!(
        tracker
            .leaves()
            .unwrap()
            .iter()
            .filter(|leaf| leaf.actor_id == actor)
            .count(),
        1
    );
    let event = device_authorization_history::sign_event(
        ordinary_realm::event_for_actor(
            EventKind::MlsCommit,
            scope.clone(),
            ActorId::account(controller.clone()),
            serde_json::to_value(
                coland_test_support::mls_content::commit_payload(
                    group,
                    base.current_mls_commit_event_ref.clone(),
                    base.current_key_access_revision,
                    &add.commit,
                    binding,
                )
                .unwrap(),
            )
            .unwrap(),
            at,
        ),
        principal.history.device_verification_method.clone(),
        principal.history.founding_device_signing_seed,
    );
    let mut request = ordinary_realm::request_for_event(&head, event, at);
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
        verification_method: principal.history.device_verification_method.clone(),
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
        recipient_actor_id: actor,
        recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method: method.clone(),
        },
        keypackage_claim_ref: claim_id.clone(),
        ciphertext_base64url: add.welcome.ciphertext_base64url,
        producer_proof: placeholder,
    };
    let mut unsigned = serde_json::to_value(&delivery).unwrap();
    unsigned.as_object_mut().unwrap().remove("producer_proof");
    delivery.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        principal.history.device_verification_method.clone(),
        now,
        &ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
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
                .find(|l| l.actor_id == arkret_wire::ActorId::account(agent.clone()))
                .unwrap()
                .signature_key,
            resolution,
        )),
    }];
    request.authority_commit.recipient_queue_capacity = 8;
    source_candidate(pool, &mut request).await;
    let request = Box::pin(ordinary_realm::source_pcr_request(pool, request)).await;
    Box::pin(submit_sidecar_mls(pool, &request)).await;
    let accepted = arkret_wire::CommittedEventFullView {
        event: request.authority_commit.event.clone(),
        commit: request.authority_commit.commit.clone(),
    };

    group.install_accepted_commit(&accepted, &base).unwrap();
    let mut recipient = arkret_mls::ArkretMlsGroup::join_from_verified_welcome_delivery(
        identity, &delivery, &accepted,
    )
    .unwrap();
    // Install bindings only after the original signed replacement/claim has
    // won admission. Both private groups must carry the accepted transition's
    // complete map before export; joining a Welcome alone does not install it.
    let bindings = tracker
        .leaves()
        .unwrap()
        .into_iter()
        .map(|leaf| {
            let mut matching = prior_bindings
                .iter()
                .filter(|bound| bound.actor_id == leaf.actor_id);
            let mut bound = matching.next().unwrap().clone();
            assert!(matching.next().is_none());
            assert_eq!(bound.signature_key, leaf.signature_key);
            if leaf.actor_id == ActorId::account(agent.clone()) {
                assert_eq!(bound.endpoint, package.endpoint);
                assert_eq!(delivery.recipient_actor_id, bound.actor_id);
            } else {
                assert_eq!(leaf.actor_id, ActorId::account(controller.clone()));
                assert!(bound.device_authorize_event_id.is_some());
            }
            bound.leaf_index = leaf.leaf_index;
            bound
        })
        .collect::<Vec<_>>();
    assert_eq!(bindings.len(), prior_bindings.len());
    group
        .install_verified_leaf_bindings(bindings.clone())
        .unwrap();
    recipient.install_verified_leaf_bindings(bindings).unwrap();
    assert_eq!(group.export_state_record().unwrap().epoch, base.epoch + 1);
    assert_eq!(
        recipient.export_state_record().unwrap().epoch,
        base.epoch + 1
    );
    delivery
}

pub(super) async fn owned_consumer_private_queue_cut_footprint(
    pool: &coland_storage_postgres::PgPool,
    count: usize,
    expected_state: &str,
) -> String {
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT jsonb_build_object( \
        'ack',(SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY acknowledgement_token),'[]'::jsonb) FROM agent_recipient_delivery_ack_tokens x), \
        'cursor',(SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY id),'[]'::jsonb) FROM sync_cursor_handles x), \
        'queue',(SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY welcome_id),'[]'::jsonb) FROM mls_welcome_deliveries x)) AS value"
    ).get_result::<Row>(&mut *conn).await.unwrap();
    let mut snapshot = row.value;
    let queue = snapshot["queue"].as_array_mut().unwrap();
    assert_eq!(queue.len(), count);
    for welcome in queue {
        assert_eq!(welcome["state"], expected_state);
        welcome.as_object_mut().unwrap().remove("state");
    }
    arkret_canonical::canonical_sha256(&snapshot).unwrap()
}

pub(super) async fn owned_consumer_exact_welcome_cursor(
    http: &OwnedConsumerHttpFixture,
    path: &str,
    welcome: &arkret_wire::MlsWelcomeDelivery,
) -> Option<String> {
    use arkret_models_kernel::device_messages::{DeviceMessagesGetResponseBody, RecipientDelivery};
    let mut response = Box::pin(owned_consumer_http_get(
        http,
        path,
        arkret_wire::ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "owned_consumer_exact_welcome_cursor",
    )
    .await;
    let actual = owned_consumer_take_response_json::<DeviceMessagesGetResponseBody>(&mut response)
        .await
        .unwrap();
    assert_eq!(actual.deliveries.len(), 1);
    let RecipientDelivery::MlsWelcome { mls_welcome } = &actual.deliveries[0] else {
        panic!("actual producer-signed Welcome required");
    };
    assert!(
        arkret_canonical::canonical_json_bytes(mls_welcome).unwrap()
            == arkret_canonical::canonical_json_bytes(welcome).unwrap()
    );
    assert!(
        actual
            .acknowledgement_token
            .as_ref()
            .is_some_and(|token| !token.is_empty())
    );
    assert_eq!(actual.has_more, actual.next_cursor.is_some());
    assert!(
        actual
            .next_cursor
            .as_ref()
            .is_none_or(|cursor| !cursor.is_empty())
    );
    actual.next_cursor
}

pub(super) async fn case_owned_agent_device_messages_continuation_owner_leave_allocates_no_new_cut()
{
    boxed_owned_welcome(OwnedWelcomeCase::DeviceMessagesContinuationOwnerLeave).await;
}

pub(super) async fn case_owned_agent_device_messages_continuation_policy_deny_allocates_no_new_cut()
{
    boxed_owned_welcome(OwnedWelcomeCase::DeviceMessagesContinuationPolicyDeny).await;
}

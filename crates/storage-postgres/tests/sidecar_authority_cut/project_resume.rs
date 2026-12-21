use arkret_models_collaboration::events_payloads::message::{ContentBlock, MessageCreatePayload};
use arkret_models_collaboration::sidecar::{SidecarAudienceMode, SidecarAudienceUnsigned};
use arkret_wire::{ActorId, ScopeRef};
use coland_storage::{AuthorityCommitTransaction, MlsGroupCurrentStore, MlsStateInstallation};
use coland_storage_postgres::{PgMlsGroupCurrentStore, PgPool};
use serde_json::json;

use super::*;

#[tokio::test]
async fn project_resume_requires_solo_epoch_and_rechecks_the_frozen_roster() {
    fixture_step(fixture_future(|| resume(false))).await
}

#[tokio::test]
async fn project_resume_disappears_after_the_owner_leaves_but_solo_stays_open() {
    fixture_step(fixture_future(|| resume(true))).await
}

async fn resume(leave_before_confirm: bool) {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    let principal = accepted_controller(&pool, station_did.clone()).await;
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
        json!({"realm_id":last.event.require_realm_id().unwrap(),"member_actor_id":ActorId::account(controller.clone()),"membership":"join"}),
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
    let project = &project_strand.authority_commit;
    let mut create = Box::pin(ordinary_realm::private_create(&pool, project, &controller)).await;
    if leave_before_confirm {
        let at = create.authority_commit.event.created_at;
        let mut payload = serde_json::to_value(&create.authority_commit.event.payload).unwrap();
        payload["object"]["encryption_mode"] = json!("plaintext_allowed");
        payload["object"]["security_class"] = json!("standard");
        let event = ordinary_realm::event_for_actor(
            EventKind::RealmCreate,
            ScopeRef::RealmGenesis,
            ActorId::account(controller.clone()),
            payload,
            at,
        );
        create = ordinary_realm::request_for_event(project, event, at);
    }
    let create = Box::pin(ordinary_realm::source_pcr_request(&pool, create)).await;
    let main = Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);

    let sign = |u: SidecarAudienceUnsigned| {
        u.into_authenticated_view(&controller.station_id)
            .map_err(coland_storage::PersistenceError::wire_validation)
    };
    let view = || async {
        let mut views = store
            .sidecar_views_for_controller(
                &controller,
                Some(realm_id),
                &principal.history.founding_device_id,
                &sign,
            )
            .await
            .unwrap();
        assert_eq!(views.len(), 1);
        views.pop().unwrap()
    };
    let actor = ActorId::account(controller.clone());
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let request = |head: &coland_storage::AuthorityCommitTransaction, kind, payload| {
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
                .max(head.commit.committed_at);
        let event =
            ordinary_realm::event_for_actor(kind, scope.clone(), actor.clone(), payload, at);
        ordinary_realm::source_pcr_request(
            &pool,
            ordinary_realm::request_for_event(head, event, at),
        )
    };
    let initial = view().await;
    assert_eq!(initial.current_permissions.as_deref(), Some([].as_slice()));
    assert!(initial.project_resume_candidate.is_none());
    if leave_before_confirm {
        assert_eq!(
            initial.sidecar.encryption_mode,
            arkret_models_kernel::sidecar_types::SidecarEncryptionMode::PlaintextAllowed
        );
    }
    let revision = initial.audience_state.audience_revision;
    let begin = request(
        &main.authority_commit,
        EventKind::SidecarSoloBegin,
        json!({"expected_audience_revision":revision.to_string()}),
    )
    .await;
    Box::pin(ordinary_realm::submit_private(&pool, &begin))
        .await
        .unwrap();
    let pending = view().await;
    assert_eq!(
        pending.participant_authority.mode,
        SidecarAudienceMode::Solo
    );
    assert!(pending.audience_state.confirmation_pending);
    assert_eq!(
        pending.audience_state.encryption_mode,
        arkret_models_kernel::sidecar_types::SidecarEncryptionMode::MlsRequired
    );
    assert!(pending.mls_context.is_none());
    let message = json!(MessageCreatePayload::with_content(
        initial.main_strand_id.clone(),
        "discussion",
        ContentBlock::text("pending solo may not write")
    ));
    let pending_message = request(
        &begin.authority_commit,
        EventKind::MessageCreate,
        message.clone(),
    )
    .await;
    assert!(
        Box::pin(ordinary_realm::submit_private(&pool, &pending_message))
            .await
            .unwrap_err()
            .to_string()
            .contains("solo audience cannot use project operations")
    );
    assert!(pending.project_resume_candidate.is_none());
    assert_eq!(pending.audience_state.audience_revision, revision + 1);
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::sidecar(
        sidecar.clone(),
        None,
        0,
        0,
        0,
        pending.participant_authority.digest().unwrap(),
    )
    .unwrap();
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        actor.clone(),
        principal.history.founding_device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(principal.history.founding_endpoint())
    .unwrap();
    let mut group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let mut tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        group.group_id().as_str(),
        0,
    )
    .unwrap();
    let blob = |bytes: &[u8]| {
        arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(bytes),
        ))
        .unwrap()
    };
    let authorization = principal
        .history
        .events
        .iter()
        .find(|event| event.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let genesis_payload = serde_json::json!({
        "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        "group_info_ref": blob(&info), "ratchet_tree_ref": blob(&tree),
        "creator_leaf_authority": {
            "leaf_signature_key_base64url": arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed)
                    .verifying_key().as_bytes(),
            ),
            "endpoint": {"kind":"device", "device_id": principal.history.founding_device_id},
            "authorization_event_id": authorization.event_id,
        },
        "governance_binding": binding,
    });

    let mut genesis = request(
        &begin.authority_commit,
        EventKind::MlsGenesis,
        genesis_payload,
    )
    .await;
    genesis.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope.clone(),
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [actor.clone()].into_iter().collect(),
        consumed_proposals: Vec::new(),
        public_blobs: [&info, &tree]
            .into_iter()
            .map(|bytes| coland_storage::MlsPublicBlob {
                blob_ref: blob(bytes),
                bytes: bytes.to_vec(),
            })
            .collect(),
    });
    // Deliberately corrupt the trusted installation input. No Add may enter
    // a pending solo maintenance transaction, even with the owner's signature.
    let leaf = tracker.leaves().unwrap().pop().unwrap();
    let mut injected = ordinary_realm::private_position(&genesis);
    injected
        .mls_state
        .as_mut()
        .unwrap()
        .consumed_proposals
        .push(coland_storage::MlsConsumedProposalInstallation {
            ordinal: 0,
            proposal_ref: vec![1; 32],
            proposal_type: 1,
            proposal_wire: vec![0, 1],
            sender_leaf: coland_storage::MlsProposalLeafProvenance {
                leaf_index: leaf.leaf_index,
                actor_id: leaf.actor_id,
                signature_key: leaf.signature_key,
            },
            target_before: None,
            target_after: None,
        });
    assert!(
        store
            .commit_sidecar_control(&genesis.authority_commit.event, &injected)
            .await
            .unwrap_err()
            .to_string()
            .contains("solo maintenance cannot add a leaf")
    );
    Box::pin(ordinary_realm::submit_private(&pool, &genesis))
        .await
        .unwrap();
    let frozen = view().await;
    assert!(frozen.project_resume_candidate.is_none());
    let mut payload = json!({"expected_audience_revision":(revision+1).to_string(),"participant_authority":pending.participant_authority,"encryption_mode":"mls_required","genesis_event_id":genesis.authority_commit.event.event_id,"epoch":"1"});
    let wrong = request(
        &genesis.authority_commit,
        EventKind::SidecarAudienceConfirm,
        payload.clone(),
    )
    .await;
    assert!(
        Box::pin(ordinary_realm::submit_private(&pool, &wrong))
            .await
            .unwrap_err()
            .to_string()
            .contains("failed_precondition")
    );
    payload["epoch"] = json!("0");
    let activate = request(
        &genesis.authority_commit,
        EventKind::SidecarAudienceConfirm,
        payload,
    )
    .await;
    Box::pin(ordinary_realm::submit_private(&pool, &activate))
        .await
        .unwrap();
    let solo = view().await;
    let candidate = solo.project_resume_candidate.unwrap();
    assert_eq!(
        candidate.solo_intent_event_ref,
        begin.authority_commit.event.event_id
    );
    assert_eq!(candidate.expected_audience_revision, revision + 1);
    assert_eq!(
        candidate.participant_authority,
        initial.participant_authority
    );
    assert_eq!(
        view().await.project_resume_candidate.as_ref(),
        Some(&candidate)
    );
    let target = json!({"expected_audience_revision":(revision+1).to_string(),"participant_authority":candidate.participant_authority,"encryption_mode":"mls_required","genesis_event_id":candidate.genesis_event_ref});
    let missing_device =
        arkret_wire::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000091").unwrap();
    assert_ne!(missing_device, principal.history.founding_device_id);
    // A never-authorized device cannot even read the private listing.
    let refused = store
        .sidecar_views_for_controller(&controller, Some(realm_id), &missing_device, &sign)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, coland_storage::PersistenceError::SchemaViolation(ref reason)
        if reason=="PCR device has no current authorization"),
        "{refused:?}"
    );
    if leave_before_confirm {
        let leave = ordinary_realm::next_request(
            &project_strand.authority_commit,
            EventKind::MemberState,
            &controller.principal_id,
            json!({"member_actor_id":actor,"membership":"leave","reason":"no project resume after leave"}),
            create.authority_commit.commit.committed_at,
        );
        let leave = ordinary_realm::source_request(&pool, leave).await;
        uow.commit_event(leave).await.unwrap();
        let attempt = request(
            &activate.authority_commit,
            EventKind::SidecarAudienceConfirm,
            target,
        )
        .await;
        assert!(
            Box::pin(ordinary_realm::submit_private(&pool, &attempt))
                .await
                .unwrap_err()
                .to_string()
                .contains("failed_precondition")
        );
        let private = view().await;
        assert_eq!(
            private.access_readiness,
            arkret_models_collaboration::sidecar::SidecarAccessReadiness::Ready
        );
        assert!(private.project_resume_candidate.is_none());
        assert_eq!(private.participant_authority, solo.participant_authority);
        assert_eq!(private.audience_state.audience_revision, revision + 1);
        // The private write passes the owner's authority and device checks
        // independently of R. It still cannot send a cleartext original.
        let clear = request(
            &activate.authority_commit,
            EventKind::MessageCreate,
            message,
        )
        .await;
        assert!(
            Box::pin(ordinary_realm::submit_private(&pool, &clear))
                .await
                .unwrap_err()
                .to_string()
                .contains("private Message requires the current MLS state")
        );
        fixture_future(|| {
            send_private_note(
                &pool,
                &principal,
                &activate.authority_commit,
                &initial.main_strand_id,
                &mut group,
            )
        })
        .await;
        return;
    }
    let mut wrong_genesis = target.clone();
    wrong_genesis["genesis_event_id"] = json!(begin.authority_commit.event.event_id);
    let mut downgrade = target.clone();
    downgrade
        .as_object_mut()
        .unwrap()
        .remove("genesis_event_id");
    downgrade["encryption_mode"] = json!("plaintext_allowed");
    for payload in [wrong_genesis, downgrade] {
        let rejected = request(
            &activate.authority_commit,
            EventKind::SidecarAudienceConfirm,
            payload,
        )
        .await;
        assert!(
            Box::pin(ordinary_realm::submit_private(&pool, &rejected))
                .await
                .unwrap_err()
                .to_string()
                .contains("failed_precondition")
        );
    }
    let mut stale = target.clone();
    stale["participant_authority"]["controller_join_event_id"] =
        json!(begin.authority_commit.event.event_id);
    let rejected = request(
        &activate.authority_commit,
        EventKind::SidecarAudienceConfirm,
        stale.clone(),
    )
    .await;
    assert!(
        Box::pin(ordinary_realm::submit_private(&pool, &rejected))
            .await
            .unwrap_err()
            .to_string()
            .contains("failed_precondition")
    );
    assert_eq!(
        view().await.project_resume_candidate.as_ref(),
        Some(&candidate)
    );
    let resume = request(
        &activate.authority_commit,
        EventKind::SidecarAudienceConfirm,
        target,
    )
    .await;
    Box::pin(ordinary_realm::submit_private(&pool, &resume))
        .await
        .unwrap();
    let duplicate = Box::pin(ordinary_realm::submit_private(&pool, &resume))
        .await
        .unwrap();
    assert!(
        matches!(duplicate,arkret_wire::AuthoritySubmitResponseBody::Accepted{status:arkret_wire::AuthorityCommitStatus::Duplicate,commit} if commit == resume.authority_commit.commit)
    );
    let loser = request(
        &resume.authority_commit,
        EventKind::SidecarAudienceConfirm,
        stale,
    )
    .await;
    assert!(
        Box::pin(ordinary_realm::submit_private(&pool, &loser))
            .await
            .unwrap_err()
            .to_string()
            .contains("cas_conflict")
    );
    let resumed = view().await;
    assert_eq!(resumed.audience_state.audience_revision, revision + 2);
    assert_eq!(
        resumed.participant_authority,
        candidate.participant_authority
    );
    assert!(resumed.project_resume_candidate.is_none());
    assert!(resumed.audience_state.confirmation_pending);
    let premature = request(
        &resume.authority_commit,
        EventKind::SidecarSoloBegin,
        json!({"expected_audience_revision":(revision+2).to_string()}),
    )
    .await;
    assert!(
        Box::pin(ordinary_realm::submit_private(&pool, &premature))
            .await
            .unwrap_err()
            .to_string()
            .contains("failed_precondition")
    );
    assert_eq!(view().await.audience_state.audience_revision, revision + 2);
    assert_eq!(
        resumed.mls_context.unwrap().genesis_event_ref,
        candidate.genesis_event_ref
    );
    assert_ne!(
        resumed.access_readiness,
        arkret_models_collaboration::sidecar::SidecarAccessReadiness::Ready
    );

    // Even an empty project must advance the private epoch before reopening.
    let base = PgMlsGroupCurrentStore { pool: pool.clone() }
        .current(&scope)
        .await
        .unwrap()
        .unwrap()
        .value;
    let commit = fixture_future(|| {
        rotate(
            &pool,
            &resume.authority_commit,
            &controller,
            &base,
            &candidate.participant_authority,
            &mut group,
            &mut tracker,
        )
    })
    .await;
    let stable = view().await;
    assert_eq!(
        stable.access_readiness,
        arkret_models_collaboration::sidecar::SidecarAccessReadiness::Ready
    );
    assert_eq!(stable.mls_context.unwrap().epoch, 1);
    assert!(!stable.audience_state.confirmation_pending);
    let next = request(
        &commit,
        EventKind::SidecarSoloBegin,
        json!({"expected_audience_revision":(revision+2).to_string()}),
    )
    .await;
    Box::pin(ordinary_realm::submit_private(&pool, &next))
        .await
        .unwrap();
    let replay = Box::pin(ordinary_realm::submit_private(&pool, &resume))
        .await
        .unwrap();
    assert!(
        matches!(replay,arkret_wire::AuthoritySubmitResponseBody::Accepted{status:arkret_wire::AuthorityCommitStatus::Duplicate,commit} if commit==resume.authority_commit.commit)
    );
    let still_solo = view().await;
    assert_eq!(
        still_solo.participant_authority.solo_intent_event_ref,
        Some(next.authority_commit.event.event_id)
    );
    assert_eq!(still_solo.audience_state.audience_revision, revision + 3);
    assert!(still_solo.audience_state.confirmation_pending);
    assert!(still_solo.project_resume_candidate.is_none());
}

async fn rotate(
    pool: &PgPool,
    head: &AuthorityCommitTransaction,
    controller: &AccountId,
    base: &arkret_wire::MlsGroupValue,
    authority: &arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage,
    group: &mut arkret_mls::ArkretMlsGroup,
    tracker: &mut arkret_mls::MlsPublicGroupTracker,
) -> AuthorityCommitTransaction {
    let scope = group.scope().clone();
    let actor = ActorId::account(controller.clone());
    let mut accepted_bindings = group.verified_leaf_bindings().unwrap();
    let removed: Vec<_> = accepted_bindings
        .iter()
        .filter(|b| b.actor_id != actor)
        .map(|b| b.actor_id.clone())
        .collect();
    let blob = |bytes: &[u8]| {
        arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(bytes)
        ))
        .unwrap()
    };
    let update_binding = arkret_models_crypto::MlsGovernanceBindingPayload::sidecar(
        authority.realm_id.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
        authority.digest().unwrap(),
    )
    .unwrap();
    let envelope = if removed.is_empty() {
        group
            .self_update_commit_with_governance_binding(&update_binding)
            .unwrap()
    } else {
        assert_eq!(authority.mode, SidecarAudienceMode::Solo);
        accepted_bindings.retain(|b| b.actor_id == actor);
        group
            .remove_members_by_actor_with_governance_binding(&removed, &update_binding)
            .unwrap()
            .commit
    };
    let (commit_info, commit_tree) = group
        .pending_public_group_state_bytes(&envelope, &update_binding)
        .unwrap();
    let wire = arkret_canonical::base64url_decode(&envelope.commit).unwrap();
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        consumed_proposals, ..
    } = tracker.process_public_handshake(&wire).unwrap()
    else {
        panic!("a real pending controller Update is required")
    };
    assert_eq!(tracker.ratchet_tree_bytes().unwrap(), commit_tree);
    assert_eq!(tracker.leaves().unwrap().len(), 1);
    assert_eq!(tracker.leaves().unwrap()[0].actor_id, actor);
    assert_eq!(
        consumed_proposals
            .iter()
            .filter(|p| p.proposal_type == 3)
            .count(),
        removed.len()
    );
    let payload = coland_test_support::mls_content::commit_payload(
        group,
        base.current_mls_commit_event_ref.clone(),
        base.current_key_access_revision,
        &envelope,
        update_binding,
    )
    .unwrap();

    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
        .max(head.commit.committed_at);
    let event = ordinary_realm::event_for_actor(
        EventKind::MlsCommit,
        scope.clone(),
        actor.clone(),
        serde_json::to_value(payload).unwrap(),
        at,
    );
    let mut commit = ordinary_realm::source_pcr_request(
        pool,
        ordinary_realm::request_for_event(head, event, at),
    )
    .await;
    let public_blob = |bytes: &[u8]| coland_storage::MlsPublicBlob {
        blob_ref: blob(bytes),
        bytes: bytes.to_vec(),
    };
    commit.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope.clone(),
        base: Some(coland_storage::MlsInstalledBase {
            current_mls_commit_event_ref: base.current_mls_commit_event_ref.clone(),
            epoch: base.epoch,
        }),
        epoch: base.epoch + 1,
        public_state: tracker.export_state().unwrap(),
        member_principals: [actor.clone()].into_iter().collect(),
        consumed_proposals: Vec::new(),
        public_blobs: Vec::new(),
    });
    let leaf =
        |leaf: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
            leaf_index: leaf.leaf_index,
            actor_id: leaf.actor_id,
            signature_key: leaf.signature_key,
        };
    let installed = commit.authority_commit.mls_state.as_mut().unwrap();
    installed.public_blobs = vec![public_blob(&commit_info), public_blob(&commit_tree)];
    installed.consumed_proposals = consumed_proposals
        .into_iter()
        .map(|proposal| coland_storage::MlsConsumedProposalInstallation {
            ordinal: proposal.ordinal,
            proposal_ref: proposal.proposal_ref,
            proposal_type: proposal.proposal_type,
            proposal_wire: proposal.proposal_wire,
            sender_leaf: leaf(proposal.sender_leaf),
            target_before: proposal.target_before.map(leaf),
            target_after: proposal.target_after.map(leaf),
        })
        .collect();

    Box::pin(submit_sidecar_mls(pool, &commit)).await;

    let tx = commit.authority_commit;
    group
        .install_accepted_commit(
            &arkret_wire::CommittedEventFullView {
                event: tx.event.clone(),
                commit: tx.commit.clone(),
            },
            base,
        )
        .unwrap();
    group
        .install_verified_leaf_bindings(accepted_bindings)
        .unwrap();
    tx
}

async fn send_private_note(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    head: &AuthorityCommitTransaction,
    strand: &arkret_wire::StrandId,
    group: &mut arkret_mls::ArkretMlsGroup,
) -> AuthorityCommitTransaction {
    let scope = group.scope().clone();
    let (at, _, mut encrypt) =
        sidecar_exchange_controls::published_epoch(pool, principal, group, head).await;
    let content = encrypt(
        EventKind::MessageCreate,
        arkret_models_collaboration::events_payloads::message::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        br#"{"kind":"ak.content.text","body":"private solo note","format":"plain"}"#,
        vec![],
    );
    let event = ordinary_realm::event_for_actor(
        EventKind::MessageCreate,
        scope,
        ActorId::account(principal.history.account.clone()),
        json!({"strand_id":strand,"track_name":"discussion","encrypted_content":content}),
        at,
    );
    let event = device_authorization_history::sign_event(
        event,
        principal.history.device_verification_method.clone(),
        principal.history.founding_device_signing_seed,
    );
    let note = ordinary_realm::source_pcr_request(
        pool,
        ordinary_realm::request_for_event(head, event, at),
    )
    .await;
    Box::pin(ordinary_realm::submit_private(pool, &note))
        .await
        .unwrap();
    let duplicate = Box::pin(ordinary_realm::submit_private(pool, &note))
        .await
        .unwrap();
    assert!(
        matches!(duplicate,arkret_wire::AuthoritySubmitResponseBody::Accepted{status:arkret_wire::AuthorityCommitStatus::Duplicate,commit} if commit == note.authority_commit.commit)
    );
    let stored = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&note.authority_commit.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.event, note.authority_commit.event);
    assert_eq!(
        stored.commit.stream_position,
        head.commit.stream_position + 1
    );
    let payload = json!(stored.event.payload);
    assert_eq!(payload["encrypted_content"], json!(content));
    assert!(!payload.to_string().contains("private solo note"));
    note.authority_commit
}

#[tokio::test]
async fn project_resume_requires_fresh_agent_generation_add_and_signed_consume() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::Resume)
    }))
    .await;
}

#[tokio::test]
async fn project_resume_excludes_previous_add_and_receipt_after_remove_and_rejoin() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::Rejoin)
    }))
    .await;
}

pub(super) async fn resume_with_agent(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    head: &AuthorityCommitTransaction,
    cut: &coland_storage_postgres::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    base: &arkret_wire::MlsGroupValue,
    group: &mut arkret_mls::ArkretMlsGroup,
    tracker: &mut arkret_mls::MlsPublicGroupTracker,
) -> (AuthorityCommitTransaction, arkret_wire::EventId) {
    let controller = &principal.history.account;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let sign = |u: SidecarAudienceUnsigned| {
        u.into_authenticated_view(&controller.station_id)
            .map_err(coland_storage::PersistenceError::wire_validation)
    };
    let view = || async {
        store
            .sidecar_views_for_controller(
                controller,
                Some(&cut.source_realm_id),
                &principal.history.founding_device_id,
                &sign,
            )
            .await
            .unwrap()
            .into_iter()
            .find(|v| v.participant_authority.realm_id == cut.realm_id)
            .unwrap()
    };
    let scope = group.scope().clone();
    let request = |head: &AuthorityCommitTransaction, kind, payload| {
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
                .max(head.commit.committed_at);
        let event = ordinary_realm::event_for_actor(
            kind,
            scope.clone(),
            ActorId::account(controller.clone()),
            payload,
            at,
        );
        ordinary_realm::source_pcr_request(pool, ordinary_realm::request_for_event(head, event, at))
    };
    let initial = view().await;
    assert_eq!(cut.desired_agents.len(), 1);
    let revision = initial.audience_state.audience_revision;
    let previous_add = head.event.kind == EventKind::MlsCommit;
    if previous_add {
        assert_eq!(head.event.event_id, base.current_mls_commit_event_ref);
        assert_eq!(tracker.leaves().unwrap().len(), 2);
        assert!(!initial.audience_state.confirmation_pending);
    }
    let begin = request(
        head,
        EventKind::SidecarSoloBegin,
        json!({"expected_audience_revision":revision.to_string()}),
    )
    .await;
    Box::pin(ordinary_realm::submit_private(pool, &begin))
        .await
        .unwrap();
    let pending = view().await;
    assert_eq!(
        pending.participant_authority.mode,
        SidecarAudienceMode::Solo
    );
    assert!(pending.participant_authority.desired_agents.is_none());
    if previous_add {
        assert!(matches!(
            store
                .committed_event_for_member(
                    &head.event.event_id,
                    &ActorId::account(cut.desired_agents[0].agent_account_id.clone()),
                    &controller.station_id
                )
                .await
                .unwrap(),
            coland_storage::MemberCommittedEventRead::NotVisible
        ));
    }
    assert!(pending.project_resume_candidate.is_none());
    let update = fixture_future(|| {
        rotate(
            pool,
            &begin.authority_commit,
            controller,
            base,
            &pending.participant_authority,
            group,
            tracker,
        )
    })
    .await;
    let activate = request(
        &update,
        EventKind::SidecarAudienceConfirm,
        json!({
            "expected_audience_revision":(revision+1).to_string(),
            "participant_authority":pending.participant_authority,
            "encryption_mode":"mls_required",
            "genesis_event_id":base.genesis_event_ref,
            "epoch":(base.epoch+1).to_string()
        }),
    )
    .await;
    Box::pin(ordinary_realm::submit_private(pool, &activate))
        .await
        .unwrap();
    let note = fixture_future(|| {
        send_private_note(
            pool,
            principal,
            &activate.authority_commit,
            &initial.main_strand_id,
            group,
        )
    })
    .await;
    let candidate = view().await.project_resume_candidate.unwrap();
    let mut expected = initial.participant_authority.clone();
    expected.desired_agents.as_mut().unwrap()[0].admission_generation += 1;
    assert_eq!(candidate.participant_authority, expected);
    let confirm = |authority| {
        request(
            &note,
            EventKind::SidecarAudienceConfirm,
            json!({
                "expected_audience_revision":candidate.expected_audience_revision.to_string(),
                "participant_authority":authority,
                "encryption_mode":"mls_required",
                "genesis_event_id":candidate.genesis_event_ref
            }),
        )
    };
    let mut omitted = expected.clone();
    omitted.desired_agents = Some(vec![]);
    for wrong in [initial.participant_authority, omitted] {
        let attempt = confirm(wrong).await;
        let reason = Box::pin(ordinary_realm::submit_private(pool, &attempt))
            .await
            .unwrap_err();
        assert!(
            reason.to_string().contains("failed_precondition"),
            "{reason:?}"
        );
        assert_eq!(
            view().await.project_resume_candidate.as_ref(),
            Some(&candidate)
        );
    }
    let resume = confirm(expected.clone()).await;
    Box::pin(ordinary_realm::submit_private(pool, &resume))
        .await
        .unwrap();
    let resumed = view().await;
    assert_eq!(resumed.participant_authority, expected);
    assert!(resumed.audience_state.confirmation_pending);
    assert!(resumed.project_resume_candidate.is_none());
    assert_eq!(resumed.audience_state.audience_revision, revision + 2);
    assert!(
        store
            .sidecar_access_cut(
                &cut.source_realm_id,
                &cut.realm_id,
                controller,
                &principal.history.founding_device_id
            )
            .await
            .unwrap()
            .unwrap()
            .1
            .is_empty()
    );
    (resume.authority_commit, note.event.event_id)
}

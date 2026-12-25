use arkret_wire::ActorId;
use coland_storage::{AuthorityCommitTransaction, MlsStateInstallation};
use coland_storage_postgres::PgPool;
use serde_json::json;

use super::*;

async fn rotate(
    pool: &PgPool,
    head: &AuthorityCommitTransaction,
    controller: &AccountId,
    base: &arkret_wire::MlsGroupValue,
    authority: &coland_storage_postgres::sidecar_authority_cut::SidecarParticipantAuthorityCut,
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
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
        arkret_wire::BlobRef::new(arkret_identifiers::encode_digest_token("ak:blob:", token))
            .unwrap()
    };
    let update_binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        authority.realm_id.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )
    .unwrap();
    let envelope = if removed.is_empty() {
        group
            .self_update_commit_with_governance_binding(&update_binding)
            .unwrap()
    } else {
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
async fn owner_only_requires_fresh_agent_generation_add_and_signed_consume() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::Resume)
    }))
    .await;
}

#[tokio::test]
async fn owner_only_excludes_previous_add_and_receipt_after_remove_and_rejoin() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::Rejoin)
    }))
    .await;
}

pub(super) async fn remove_then_reauthorize(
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
    let initial = store
        .sidecar_views_for_controller(
            controller,
            Some(&cut.source_realm_id),
            &principal.history.founding_device_id,
        )
        .await
        .unwrap()
        .into_iter()
        .find(|v| v.sidecar.id == cut.realm_id)
        .unwrap();
    let update = fixture_future(|| rotate(pool, head, controller, base, cut, group, tracker)).await;
    let note = fixture_future(|| {
        send_private_note(pool, principal, &update, &initial.main_strand_id, group)
    })
    .await;
    let current = read(pool, &cut.source_realm_id, &cut.realm_id, controller)
        .await
        .unwrap()
        .unwrap();
    let permitted = grant_welcome_permission(
        pool,
        &note,
        &current,
        &principal.history.founding_device_id,
        &base.genesis_event_ref,
    )
    .await;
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
    (permitted, note.event.event_id)
}

//! Real RFC application carriers through the governing PostgreSQL transaction.

use arkret_models_collaboration::agent_sidecar::AgentSidecarExchangeControlsValue;
use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::{
    ActorId, CommitStreamRef, CurrentSelector, CurrentState, EncryptedPayloadScheme, EventKind,
    ScopeRef, SemanticRef, SidecarId,
};
use coland_storage::{AuthorityCommitStore, MlsGroupCurrentStore};
use coland_storage_postgres::{PgAuthorityCommitStore, PgPool};

use super::{device_authorization_history, fixture_commit_step, ordinary_realm, pcr_genesis};

pub(super) async fn assert_current(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    sidecar: &SidecarId,
    head: &coland_storage::AuthorityCommitTransaction,
    group: &mut arkret_mls::ArkretMlsGroup,
    agent: &arkret_wire::DidCoreId,
) {
    exercise(pool, principal, sidecar, head, group, agent, None).await
}

async fn exercise(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    sidecar: &SidecarId,
    head: &coland_storage::AuthorityCommitTransaction,
    group: &mut arkret_mls::ArkretMlsGroup,
    agent: &arkret_wire::DidCoreId,
    accepted_context: Option<(arkret_wire::SidecarContextRef, arkret_wire::RealmId)>,
) {
    let controller = &principal.history.account;
    let realm = &head.event.realm_id;
    let scope = ScopeRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let stream = CommitStreamRef::from_scope(&scope, None).unwrap();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let (context, source_realm, before) = if let Some((context, source)) = accepted_context {
        (context, source, None)
    } else {
        let material = store
            .realm_state_snapshot_material_for_account(realm, controller)
            .await
            .unwrap()
            .unwrap();
        let context = material
            .current_state_entries
            .iter()
            .find_map(|row| match row {
                CurrentState::Value {
                    selector:
                        CurrentSelector::SidecarContext {
                            sidecar_id,
                            source_context_ref,
                        },
                    ..
                } if sidecar_id == sidecar => Some(source_context_ref.clone()),
                _ => None,
            })
            .unwrap();
        (context, realm.clone(), Some(material))
    };
    let arkret_wire::SidecarContextRef::Strand { strand_id } = &context else {
        panic!("fixture needs a Strand source")
    };
    let current = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() }
        .current(&scope)
        .await
        .unwrap()
        .unwrap()
        .value;
    publish_human_root(pool, principal, group, &current).await;
    use coland_storage::KeyBackupStore as _;
    let backups = coland_storage_postgres::PgKeyBackupStore { pool: pool.clone() }
        .snapshot_all()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|wire| serde_json::from_value(wire).ok())
        .collect::<Vec<_>>();
    let mut encrypt = |kind: EventKind,
                       content_type: &str,
                       plaintext: &[u8],
                       after: Vec<SemanticRef>|
     -> EncryptedEnvelope {
        let mut original = ordinary_realm::event_for_actor(
            kind.clone(),
            scope.clone(),
            ActorId::account(controller.clone()),
            serde_json::json!({}),
            head.commit.committed_at,
        );
        original.semantic_refs = after;
        let material = coland_test_support::mls_content::retained_material(
            group,
            &original,
            &current.current_mls_commit_event_ref,
            &backups,
        )
        .expect("Sidecar control waits for its native root publication");
        let header = arkret_models_crypto::EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            content_type,
            EncryptedPayloadScheme::EpochContentAead,
            scope.clone(),
            kind.as_str(),
            group.epoch(),
            current.current_mls_commit_event_ref.clone(),
            group.local_content_sender_domain().unwrap(),
            arkret_models_crypto::EventContentRoutingContext::None,
            material,
        )
        .unwrap();
        group
            .encrypt_payload(header, plaintext)
            .unwrap()
            .to_envelope()
            .unwrap()
    };
    let content = encrypt(
        EventKind::MessageCreate,
        arkret_models_collaboration::events_payloads::message::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        b"{\"kind\":\"ak.content.text\",\"body\":\"private request\",\"format\":\"plain\"}",
        Vec::new(),
    );
    let metadata = serde_json::json!({"sidecar_exchange_binding":{
        "schema":"ak.schema.agent_sidecar_event_exchange_binding.v1","exchange_id":"pg-sidecar-current-000001","role":"request",
        "request_context":{"source_track_ref":{"realm_id":source_realm,"strand_id":strand_id,"track_name":"discussion"},
            "source_hlc":"0198ff000000-0001-0a0b0c0d","client_order_key":"pg-request-1","addressed_agent_ids":[agent]}
    }});
    let metadata = encrypt(
        EventKind::MessageCreate,
        arkret_models_collaboration::events_payloads::message::MESSAGE_METADATA_MLS_CONTENT_TYPE,
        &serde_json::to_vec(&metadata).unwrap(),
        Vec::new(),
    );
    let make = async |previous: &coland_storage::AuthorityCommitTransaction,
                      kind,
                      payload,
                      after: Vec<SemanticRef>| {
        let mut event = ordinary_realm::event_for_actor(
            kind,
            scope.clone(),
            ActorId::account(controller.clone()),
            payload,
            head.commit.committed_at,
        );
        event.semantic_refs = after;
        let event = device_authorization_history::sign_event(
            event,
            principal.history.device_verification_method.clone(),
            principal.history.founding_device_signing_seed,
        );
        let mut request =
            ordinary_realm::request_for_event(previous, event, head.commit.committed_at);
        request.authority_commit.commit.stream_ref = stream.clone();
        request.authority_commit.commit.stream_position = previous.commit.stream_position + 1;
        request.authority_commit.commit.previous_commit_ref =
            Some(previous.commit.commit_id.clone());
        super::source_candidate(pool, &mut request).await;
        request
    };
    let request = make(
        head,
        EventKind::MessageCreate,
        serde_json::json!({"strand_id":strand_id,"track_name":"discussion","encrypted_content":content,"encrypted_metadata":metadata}),
        Vec::new(),
    ).await;
    if let Some(before) = &before {
        for plaintext in [true, false] {
            let mut refused_payload =
                serde_json::to_value(&request.authority_commit.event.payload).unwrap();
            if plaintext {
                refused_payload
                    .as_object_mut()
                    .unwrap()
                    .remove("encrypted_content");
                refused_payload["content"] =
                    serde_json::json!({"kind":"ak.content.text","body":"refused","format":"plain"});
            } else {
                refused_payload["strand_id"] = serde_json::to_value(
                    arkret_wire::StrandId::from_event_id(&arkret_wire::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [118; 32],
                    )),
                )
                .unwrap();
            }
            assert!(
                fixture_commit_step(
                    pool,
                    make(head, EventKind::MessageCreate, refused_payload, Vec::new()).await
                )
                .await
                .is_err()
            );
            let after = store
                .realm_state_snapshot_material_for_account(realm, controller)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(after.visible_stream_heads, before.visible_stream_heads);
            assert_eq!(after.current_state_entries, before.current_state_entries);
        }
    }
    fixture_commit_step(pool, request.clone()).await.unwrap();
    assert_archived_fact(&store, &request.authority_commit).await;
    if before.is_some() {
        let messages = store
            .realm_state_snapshot_material_for_account(realm, controller)
            .await
            .unwrap()
            .unwrap();
        assert!(messages.current_state_entries.iter().any(|row| matches!(row,
        CurrentState::Value { selector: CurrentSelector::MessageRevision { message_id }, source_stream_ref, revision, .. }
        if message_id == &arkret_wire::MessageId::from_event_id(&request.authority_commit.event.event_id)
            && source_stream_ref == &stream && revision.commit_id == request.authority_commit.commit.commit_id
    )));
    }
    let control = arkret_models_collaboration::agent_sidecar::AgentSidecarExchangeControl {
        schema: arkret_wire::SchemaId::AGENT_SIDECAR_EXCHANGE_CONTROL_V1.to_owned(),
        exchange_id: "pg-sidecar-current-000001".to_owned(),
        request_event_id: request.authority_commit.event.event_id.clone(),
        basis_event_ids: vec![request.authority_commit.event.event_id.clone()],
        action: arkret_models_collaboration::agent_sidecar::AgentSidecarExchangeAction::Close,
        response_event_ids: Some(Vec::new()),
        failure_reason_code: None,
        expected_coordinator_agent_id: None,
        coordinator_agent_id: None,
    };
    control.validate_shape().unwrap();
    let envelope = encrypt(
        EventKind::AgentSidecarExchangeControl,
        "application/vnd.arkret.agent-sidecar-exchange-control+json",
        &serde_json::to_vec(&control).unwrap(),
        vec![SemanticRef::new(
            control.request_event_id.to_string(),
            "after",
        )],
    );
    let payload =
        arkret_models_collaboration::events_payloads::sidecar::AgentSidecarExchangeControlPayload {
            sidecar_id: sidecar.clone(),
            source_context_ref: context.clone(),
            encrypted_payload: envelope,
        };
    let accepted = make(
        &request.authority_commit,
        EventKind::AgentSidecarExchangeControl,
        serde_json::to_value(&payload).unwrap(),
        vec![SemanticRef::new(
            control.request_event_id.to_string(),
            "after",
        )],
    )
    .await;
    fixture_commit_step(pool, accepted.clone()).await.unwrap();
    fixture_commit_step(pool, accepted.clone()).await.unwrap();
    assert_archived_fact(&store, &accepted.authority_commit).await;
    if before.is_none() {
        return;
    }

    let material = store
        .realm_state_snapshot_material_for_account(realm, controller)
        .await
        .unwrap()
        .unwrap();
    let row = material.current_state_entries.iter().find(|row| matches!(row, CurrentState::Value {selector:CurrentSelector::AgentSidecarExchangeControls {sidecar_id,source_context_ref},..} if sidecar_id == sidecar && source_context_ref == &context)).unwrap();
    let CurrentState::Value {
        source_stream_ref,
        revision,
        value,
        ..
    } = row;
    assert_eq!(source_stream_ref, &stream);
    assert_eq!(
        revision.commit_id,
        accepted.authority_commit.commit.commit_id
    );
    assert_eq!(
        revision.stream_position,
        accepted.authority_commit.commit.stream_position
    );
    let set: AgentSidecarExchangeControlsValue = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(set.assertions().len(), 1);
    assert_eq!(
        set.assertions()[0].tag_id.event_id(),
        &accepted.authority_commit.event.event_id
    );
    assert_eq!(set.assertions()[0].value, payload);
    assert!(
        !serde_json::to_string(row)
            .unwrap()
            .contains(&control.exchange_id)
    );
    for wrong_epoch in [false, true] {
        let mut wrong = serde_json::to_value(&payload).unwrap();
        if wrong_epoch {
            wrong["encrypted_payload"]["encryption_context"]["epoch"] =
                serde_json::json!(current.epoch + 1);
        } else {
            wrong["source_context_ref"]["strand_id"] = serde_json::to_value(
                arkret_wire::StrandId::from_event_id(&arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [119; 32],
                )),
            )
            .unwrap();
        }
        let refused = make(
            &accepted.authority_commit,
            EventKind::AgentSidecarExchangeControl,
            wrong,
            vec![SemanticRef::new(
                control.request_event_id.to_string(),
                "after",
            )],
        )
        .await;
        assert!(fixture_commit_step(pool, refused).await.is_err());
        let after = store
            .realm_state_snapshot_material_for_account(realm, controller)
            .await
            .unwrap()
            .unwrap();
        assert!(
            after.current_state_entries.contains(row),
            "a refused control cannot rewrite the held current set"
        );
        assert_eq!(
            after.visible_stream_heads, material.visible_stream_heads,
            "a refused control cannot advance an accepted native head"
        );
    }
}

async fn publish_human_root(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    group: &arkret_mls::ArkretMlsGroup,
    current: &arkret_wire::MlsGroupValue,
) {
    use arkret_crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_models_crypto::*;
    use coland_storage::{DeviceRevocationStore as _, KeyBackupStore as _};
    use ed25519_dalek::Signer as _;

    let (head, custody) = super::sidecar_agent::history_custody(pool, principal).await;
    let generation = coland_storage_postgres::PgDeviceRevocationStore { pool: pool.clone() }
        .pcr_device_generation(&principal.history.account)
        .await
        .unwrap()
        .unwrap();
    let declaration = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&group.scope().realm_id().event_id())
        .await
        .unwrap()
        .unwrap();
    let context = ContentRootContext {
        effective_scope: group.scope().clone(),
        genesis_event_ref: current.genesis_event_ref.clone(),
        epoch: current.epoch,
        group_state_ref: current.current_mls_commit_event_ref.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id().unwrap().to_owned(),
        encryption_backup_strategy: declaration
            .event
            .as_realm_create()
            .unwrap()
            .object
            .initial_encryption_backup_strategy,
        backup_strategy_ref: declaration.event.event_id,
    };
    let root = group.export_content_root(&context).unwrap();
    let recovery =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&[149; 32], 0).unwrap();
    let signer =
        ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed);
    let packet = ContentRootBackupDraft {
        backup_id: arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7()))
            .unwrap(),
        actor_id: ActorId::account(principal.history.account.clone()),
        created_at: arkret_canonical::normalize_timestamp_canonical(
            chrono::Utc::now().max(head.committed_at),
        ),
        expires_at: None,
        author: ContentRootBackupAuthor::Device {
            binding: arkret_crypto::backup::KeyBackupAuthorizationBinding {
                device_id: principal.history.founding_device_id.clone(),
                verification_method: principal.history.device_verification_method.clone(),
                signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                device_authorize_event_id: principal.history.events[1].event_id.clone(),
            },
            source: KeyBackupSourceCommitRef {
                realm_commit_id: head.commit_id,
                device_generation_ref: generation.current_device_generation_ref,
            },
        },
        recipient_key_ref: custody.recipient_key_ref.to_string(),
        recovery_policy_ref: custody.recovery_policy_ref,
        domain_separation: KeyBackupDomainSeparation {
            subdomain: "key_backup".into(),
            aead_aad_extensions: Default::default(),
        },
        series_id: arkret_wire::BackupSeriesId::new(format!(
            "ak:backup_series:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),
        series_sequence: 0,
        supersedes: None,
        custody: None,
    }
    .seal(
        vec![ContentRootBackupEntry {
            item_kind: ContentRootItemKind::ContentEpochRoot,
            secret_id: "sidecar_current_epoch_root".into(),
            root_ref: arkret_crypto::content_history::content_root_ref(&root, &context).unwrap(),
            root_context: context,
            root_base64url: root,
        }],
        &recovery.backup_hpke_public_key,
        |bytes| Ok(signer.sign(bytes).to_bytes().to_vec()),
    )
    .unwrap();
    let backups = coland_storage_postgres::PgKeyBackupStore { pool: pool.clone() };
    let body = serde_json::to_value(&packet).unwrap();
    backups
        .put(packet.backup_id.to_string(), body.clone())
        .await
        .unwrap();
    assert_eq!(
        backups.get(packet.backup_id.as_str()).await.unwrap(),
        Some(body)
    );
}

async fn assert_archived_fact(
    store: &PgAuthorityCommitStore,
    tx: &coland_storage::AuthorityCommitTransaction,
) {
    let original = store
        .committed_event(&tx.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event, tx.event);
    assert_eq!(original.commit, tx.commit);
    let fact = store
        .account_device_signer_fact(&original.event, &original.commit)
        .await
        .unwrap()
        .unwrap();
    let suite = original.event.realm_id.digest_suite_code().digest_suite();
    fact.validate_commit_binding(
        &arkret_wire::CommittedEventFullView {
            event: original.event.clone(),
            commit: original.commit.clone(),
        },
        suite,
    )
    .unwrap();
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(&original.event,&fact,suite).unwrap();
    assert!(
        matches!(&original.commit.stream_ref,CommitStreamRef::Sidecar {realm_id,..} if realm_id == &original.event.realm_id)
    );
    assert!(
        matches!(&fact.key.authorization_ref.stream_ref,CommitStreamRef::Realm {realm_id} if realm_id == &original.event.realm_id)
    );
}

#[tokio::test]
async fn owner_private_business_rows_retain_their_distinct_signed_facts() {
    super::fixture_step(super::fixture_future(|| positive_business_case())).await;
}

async fn positive_business_case() {
    use coland_storage::{EventCommitUnitOfWork as _, MlsPublicBlob, MlsStateInstallation};
    use coland_storage_postgres::PgEventCommitUnitOfWork;

    use super::owned_consumer_fixture_with_history_scope;
    let (fixture, _) = Box::pin(owned_consumer_fixture_with_history_scope(
        1, false, false, true,
    ))
    .await;
    let principal = &fixture.controller;
    let pool = &fixture.pool;
    let owner = &principal.history.account;
    let discussion = Box::pin(ordinary_realm::open_discussion_unit(
        pool,
        ordinary_realm::bootstrap_unit_for_account(
            "private-business-fact",
            owner,
            &fixture.station.did,
        ),
    ))
    .await;
    let create = Box::pin(ordinary_realm::sourced_private_create(
        pool,
        &discussion.head.authority_commit,
        owner,
    ))
    .await;
    let sidecar = SidecarId::from_event_id(&create.authority_commit.event.event_id);
    let source_realm = discussion.realm_id();
    let context = arkret_wire::SidecarContextRef::Strand {
        strand_id: discussion.strand_id,
    };
    let mut attach = ordinary_realm::attach_request(
        &create,
        &sidecar,
        serde_json::to_value(&context).unwrap(),
        1,
        None,
        &create.authority_commit.event.event_id,
    );
    attach.authority_commit.commit.authority_ref =
        create.authority_commit.commit.authority_ref.clone();
    let attach = Box::pin(ordinary_realm::source_pcr_request(pool, attach)).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    Box::pin(uow.commit_event_batch(ordinary_realm::sidecar_batch(create, attach.clone())))
        .await
        .unwrap();
    let previous = &attach.authority_commit;
    let realm = &previous.event.realm_id;
    let scope = ScopeRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let cut = super::read(pool, realm, &sidecar, owner)
        .await
        .unwrap()
        .unwrap();
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::sidecar(
        realm.clone(),
        sidecar.clone(),
        None,
        0,
        0,
        0,
        cut.participant_authority_digest,
    )
    .unwrap();
    let signer =
        ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed);
    let actor = ActorId::account(owner.clone());
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        actor.clone(),
        principal.history.founding_device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(signer.clone()),
    )
    .unwrap();
    let mut group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        group.group_id().as_str(),
        0,
    )
    .unwrap();
    let public_blob = |bytes: &[u8]| {
        let digest = arkret_canonical::sha256_digest(bytes);
        let sha256 = digest.strip_prefix("sha256:").unwrap().to_owned();
        MlsPublicBlob {
            blob_ref: arkret_wire::BlobRef::new(format!("ak:blob:{digest}")).unwrap(),
            size_bytes: bytes.len().try_into().unwrap(),
            storage_backend: "local".into(),
            storage_key: format!("sha256/{sha256}"),
            sha256,
        }
    };
    let blobs = [public_blob(&info), public_blob(&tree)];
    let at = previous.commit.committed_at;
    let auth = principal
        .history
        .events
        .iter()
        .find(|e| e.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let event = ordinary_realm::event_for_actor(
        EventKind::MlsGenesis,
        scope.clone(),
        actor.clone(),
        serde_json::json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519","group_info_ref":blobs[0].blob_ref,"ratchet_tree_ref":blobs[1].blob_ref,
            "creator_leaf_authority":{"leaf_signature_key_base64url":arkret_canonical::base64url_encode(signer.verifying_key().as_bytes()),"endpoint":{"kind":"device","device_id":principal.history.founding_device_id},"authorization_event_ref":auth.event_id},
            "governance_binding":binding,"created_at":arkret_canonical::format_timestamp_canonical(at)
        }),
        at,
    );
    let mut req = ordinary_realm::request_for_event(previous, event, at);
    req.authority_commit.commit.stream_ref = CommitStreamRef::from_scope(&scope, None).unwrap();
    req.authority_commit.commit.previous_commit_ref = Some(previous.commit.commit_id.clone());
    req.authority_commit.commit.stream_position = previous.commit.stream_position + 1;
    req.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope,
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [actor].into_iter().collect(),
        consumed_proposals: Vec::new(),
        public_blobs: blobs.into(),
    });
    let genesis = Box::pin(ordinary_realm::source_pcr_request(pool, req)).await;
    super::fixture_commit_step(pool, genesis.clone())
        .await
        .unwrap();
    exercise(
        pool,
        principal,
        &sidecar,
        &genesis.authority_commit,
        &mut group,
        &fixture.agents[0].account.principal_id,
        Some((context, source_realm)),
    )
    .await;
}

//! Real RFC application carriers through the governing PostgreSQL transaction.

use arkret_models_collaboration::sidecar::SidecarExchangeControlsValue;
use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::{
    ActorId, CurrentSelector, CurrentState, EncryptedPayloadScheme, EventKind, RealmId, ScopeRef,
    SemanticRef, StreamRef,
};
use coland_storage::MlsGroupCurrentStore;
use coland_storage::authority_ports::*;
use coland_storage_postgres::{PgAuthorityCommitStore, PgPool};

use super::{device_authorization_history, ordinary_realm, pcr_genesis};

pub(super) async fn published_epoch<'a>(
    pool: &PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    group: &'a mut arkret_mls::ArkretMlsGroup,
    head: &coland_storage::AuthorityCommitTransaction,
) -> (
    arkret_canonical::Timestamp,
    u64,
    impl FnMut(EventKind, &str, &[u8], Vec<SemanticRef>) -> EncryptedEnvelope + 'a,
) {
    let scope = group.scope().clone();
    let controller = principal.history.account.clone();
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
    // Publishing the recovery recipient can advance the controller PCR.
    // Admission must observe that revision even when the private head has
    // not moved since the earlier MLS Commit.
    let admission_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now().max(head.commit.committed_at),
    );
    let epoch = current.epoch;
    let encrypt = move |kind: EventKind,
                        content_type: &str,
                        plaintext: &[u8],
                        after: Vec<SemanticRef>|
          -> EncryptedEnvelope {
        let mut original = ordinary_realm::event_for_actor(
            kind.clone(),
            scope.clone(),
            ActorId::account(controller.clone()),
            serde_json::json!({}),
            admission_at,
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
    (admission_at, epoch, encrypt)
}

pub(super) async fn assert_current(
    pool: &PgPool,
    historical_station: &super::historical_control_source::HistoricalControlStation,
    principal: &pcr_genesis::PcrGenesisFixture,
    sidecar: &RealmId,
    target_strand: &arkret_wire::StrandId,
    head: &coland_storage::AuthorityCommitTransaction,
    source_project: &arkret_wire::RealmId,
    group: &mut arkret_mls::ArkretMlsGroup,
    agent: &arkret_wire::DidCoreId,
) {
    let controller = &principal.history.account;
    let native_status = super::management_current_for_accounts(
        pool,
        historical_station,
        std::slice::from_ref(controller),
    )
    .await;
    use arkret_event_draft::EventPayloadExt as _;
    let auth = principal
        .history
        .events
        .iter()
        .find(|e| e.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let reader = coland_storage::OwnerSidecarHistoryReader {
        holder: coland_storage::SidecarHistoryHolder::Controller(
            coland_storage::HumanPcrHistoryReader {
                account_id: controller.clone(),
                device_id: principal.history.founding_device_id.clone(),
                credential_device_binding: Some(
                    arkret_models_identity::session_credential::SessionGrantDeviceBinding {
                        device_id: principal.history.founding_device_id.clone(),
                        authorization_event_id: auth.event_id.clone(),
                        device_generation: auth
                            .as_device_authorize()
                            .unwrap()
                            .authorized_device_generation,
                    },
                ),
                credential_expires_at: arkret_canonical::Timestamp::now()
                    + jiff::SignedDuration::from_mins(10),
                account_status_observation: native_status.observations.into_iter().next(),
            }
            .into(),
        ),
        station_history: historical_station.history.clone(),
    };

    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let stream = StreamRef::from_scope(&scope, None).unwrap();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    // Observe the H-side transaction projections, including unchanged rows on rejection.
    let before = store
        .owner_sidecar_history_material(&reader, &stream, &controller.station_id)
        .await
        .unwrap();
    let context = before
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector:
                    CurrentSelector::SidecarContext {
                        realm_id,
                        source_context_ref,
                    },
                ..
            } if realm_id == sidecar => Some(source_context_ref.clone()),
            _ => None,
        })
        .unwrap();
    let arkret_wire::SidecarContextRef::Strand { strand_id } = &context else {
        panic!("fixture needs a Strand source")
    };
    let (admission_at, epoch, mut encrypt) = published_epoch(pool, principal, group, head).await;
    let content = encrypt(
        EventKind::MessageCreate,
        arkret_models_collaboration::events_payloads::message::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        b"{\"kind\":\"ak.content.text\",\"body\":\"private request\",\"format\":\"plain\"}",
        Vec::new(),
    );
    let metadata = serde_json::json!({"sidecar_exchange_binding":{
        "schema":"ak.schema.sidecar_event_exchange_binding.v1","exchange_id":"pg-sidecar-current-000001","role":"request",
        "request_context":{"source_track_ref":{"realm_id":source_project,"strand_id":strand_id,"track_name":"discussion"},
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
            admission_at,
        );
        event.semantic_refs = after;
        let event = device_authorization_history::sign_event(
            event,
            principal.history.device_verification_method.clone(),
            principal.history.founding_device_signing_seed,
        );
        let request = ordinary_realm::request_for_event(previous, event, admission_at);
        ordinary_realm::source_pcr_request(pool, request).await
    };
    let request = make(
        head,
        EventKind::MessageCreate,
        serde_json::json!({"strand_id":target_strand,"track_name":"discussion",
            "encrypted_content":content,"encrypted_metadata":metadata}),
        Vec::new(),
    )
    .await;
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
            ordinary_realm::submit_private(
                pool,
                &make(head, EventKind::MessageCreate, refused_payload, Vec::new()).await
            )
            .await
            .is_err()
        );
        let after = store
            .owner_sidecar_history_material(&reader, &stream, &controller.station_id)
            .await
            .unwrap();
        assert_eq!(after.visible_stream_heads, before.visible_stream_heads);
        assert_eq!(after.current_state_entries, before.current_state_entries);
    }
    ordinary_realm::submit_private(pool, &request)
        .await
        .unwrap();
    // The private history snapshot does not carry Message revisions. Check
    // the accepted projection against its exact native Commit and carrier.
    {
        use diesel::sql_types::{BigInt, Jsonb, Text};
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct Message {
            #[diesel(sql_type = Jsonb)]
            value: serde_json::Value,
        }
        let mut conn = pool.get().await.unwrap();
        let tx = &request.authority_commit;
        let message = diesel::sql_query(
            "SELECT m.value FROM message_revision_current_states m
             JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.stream_position=m.current_stream_position
             WHERE m.realm_id=$5 AND m.message_id=$1 AND c.stream_ref=$2 AND c.commit_id=$3 AND c.stream_position=$4",
        )
        .bind::<Text,_>(arkret_wire::MessageId::from_event_id(&tx.event.event_id).as_str())
        .bind::<Jsonb,_>(serde_json::json!(stream))
        .bind::<Text,_>(tx.commit.commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(tx.commit.stream_position).unwrap())
        .bind::<Text,_>(sidecar.as_str())
        .get_result::<Message>(&mut *conn).await.unwrap();
        assert_eq!(message.value, serde_json::json!(tx.event.payload));
    }
    let control = arkret_models_collaboration::sidecar::SidecarExchangeControl {
        schema: arkret_wire::SchemaId::SIDECAR_EXCHANGE_CONTROL_V1.to_owned(),
        exchange_id: "pg-sidecar-current-000001".to_owned(),
        request_event_id: request.authority_commit.event.event_id.clone(),
        basis_event_ids: vec![request.authority_commit.event.event_id.clone()],
        action: arkret_models_collaboration::sidecar::SidecarExchangeAction::Close,
        response_event_ids: Some(Vec::new()),
        failure_reason_code: None,
        expected_coordinator_agent_id: None,
        coordinator_agent_id: None,
    };
    control.validate_shape().unwrap();
    let envelope = encrypt(
        EventKind::SidecarExchangeControl,
        "application/vnd.arkret.sidecar-exchange-control+json",
        &serde_json::to_vec(&control).unwrap(),
        vec![SemanticRef::new(
            control.request_event_id.to_string(),
            "after",
        )],
    );
    let payload =
        arkret_models_collaboration::events_payloads::sidecar::SidecarExchangeControlPayload {
            // Source context belongs to the project. Controls belong to the private Strand.
            strand_id: target_strand.clone(),
            audience_revision: None,
            participant_authority_digest: None,
            encrypted_payload: Some(envelope),
            plaintext_control: None,
        };
    let accepted = make(
        &request.authority_commit,
        EventKind::SidecarExchangeControl,
        serde_json::to_value(&payload).unwrap(),
        vec![SemanticRef::new(
            control.request_event_id.to_string(),
            "after",
        )],
    )
    .await;
    let outsider = super::accepted_controller(pool, principal.history.station_did.clone()).await;
    let foreign_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut foreign = ordinary_realm::event_for_actor(
        EventKind::SidecarExchangeControl,
        scope.clone(),
        ActorId::account(outsider.history.account.clone()),
        serde_json::to_value(&payload).unwrap(),
        foreign_at,
    );
    foreign.semantic_refs = accepted.authority_commit.event.semantic_refs.clone();
    let foreign = device_authorization_history::sign_event(
        foreign,
        outsider.history.device_verification_method.clone(),
        outsider.history.founding_device_signing_seed,
    );
    // A valid device signer has its own PCR. Admission still requires the
    // controller of this exact private stream.
    let candidate =
        ordinary_realm::request_for_event(&request.authority_commit, foreign, foreign_at);
    let candidate = ordinary_realm::source_pcr_request(pool, candidate).await;
    assert!(
        ordinary_realm::submit_private(pool, &candidate)
            .await
            .is_err()
    );
    ordinary_realm::submit_private(pool, &accepted)
        .await
        .unwrap();
    ordinary_realm::submit_private(pool, &accepted)
        .await
        .unwrap();
    let material = store
        .owner_sidecar_history_material(&reader, &stream, &controller.station_id)
        .await
        .unwrap();
    let row = material.current_state_entries.iter().find(|row| matches!(row, CurrentState::Value {selector:CurrentSelector::SidecarExchangeControls {realm_id,strand_id},..} if realm_id == sidecar && strand_id == target_strand)).unwrap();
    let CurrentState::Value {
        revision, value, ..
    } = row;
    let _ = &stream;
    assert_eq!(
        revision.commit_id,
        accepted.authority_commit.commit.commit_id
    );
    assert_eq!(
        revision.stream_position,
        accepted.authority_commit.commit.stream_position
    );
    let set: SidecarExchangeControlsValue = serde_json::from_value(value.clone()).unwrap();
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
                serde_json::json!(epoch + 1);
        } else {
            wrong["strand_id"] = serde_json::to_value(arkret_wire::StrandId::from_event_id(
                &arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [119; 32],
                ),
            ))
            .unwrap();
        }
        let refused = make(
            &accepted.authority_commit,
            EventKind::SidecarExchangeControl,
            wrong,
            vec![SemanticRef::new(
                control.request_event_id.to_string(),
                "after",
            )],
        )
        .await;
        assert!(
            ordinary_realm::submit_private(pool, &refused)
                .await
                .is_err()
        );
        let after = store
            .owner_sidecar_history_material(&reader, &stream, &controller.station_id)
            .await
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

    let (head, recipient) =
        super::sidecar_agent::controller_recovery_recipient(pool, principal).await;
    let generation = coland_storage_postgres::PgDeviceRevocationStore { pool: pool.clone() }
        .pcr_device_generation(&principal.history.account)
        .await
        .unwrap()
        .unwrap();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let creation = store
        .committed_event(&group.scope().require_realm_id().unwrap().event_id())
        .await
        .unwrap()
        .unwrap();
    let create = creation.event.as_realm_create().unwrap();
    assert_ne!(creation.event.event_id, current.genesis_event_ref);
    let context = ContentRootContext {
        effective_scope: group.scope().clone(),
        genesis_event_ref: current.genesis_event_ref.clone(),
        epoch: current.epoch,
        group_state_ref: current.current_mls_commit_event_ref.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id().unwrap().to_owned(),
        encryption_backup_strategy: create.object.initial_encryption_backup_strategy,
        backup_strategy_ref: creation.event.event_id,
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
            arkret_canonical::Timestamp::now().max(head.committed_at),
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
                stream_commit_id: head.commit_id,
                device_generation_ref: generation.current_device_generation,
            },
        },
        recipient_key_ref: recipient.recipient_key_ref.to_string(),
        recovery_policy_ref: recipient.recovery_policy_ref,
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

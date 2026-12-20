//! Real RFC public groups through native storage units. Each human MLS leaf
//! carries the authority for its admitted signing key. These are adapter tests,
//! not HTTP admission or complete history-recovery acceptance.

use arkret_mls::{ArkretMlsGroup, ArkretMlsIdentity, ArkretMlsSigner, MlsPublicGroupTracker};
use arkret_models_crypto::{ContentEndpoint, MlsCommitPayload, MlsGovernanceBindingPayload};
use arkret_wire::{ActorId, BlobRef, EndpointId, EventKind};
use coland_storage::authority_ports::*;
use coland_storage::{
    DeliveryPolicyStoreRegistry as _, EventCommitRequest, EventCommitUnitOfWork as _,
    MlsGroupCurrentStore as _, MlsInstalledBase, MlsPublicBlob, MlsStateInstallation,
};
use coland_storage_postgres::test_fixtures::{
    join_material_receipt, ordinary_realm, remote_member_join,
};
use coland_storage_postgres::{
    PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgMlsGroupCurrentStore, PgPool, TestDatabase,
};
use diesel::sql_types::{Jsonb, Text};
use ed25519_dalek::Signer as _;
use horme::RunQueryDsl as _;
use serde_json::{Value, json};

use super::key_backup_tests::{self, RootFixture};

mod history_root_unlock_tests;

mod history_forward_intent_tests;

mod content_backup_source_tests;
mod directory_relationship_tests;
mod history_grant_tests;

fn public_blob(bytes: &[u8]) -> MlsPublicBlob {
    let digest = arkret_canonical::sha256_digest(bytes);
    MlsPublicBlob {
        blob_ref: BlobRef::new(format!("ak:blob:{digest}")).unwrap(),
        bytes: bytes.to_vec(),
    }
}

struct PreparedGroup {
    request: EventCommitRequest,
    group: ArkretMlsGroup,
    tracker: MlsPublicGroupTracker,
    endpoint: ContentEndpoint,
    strategy_event: arkret_wire::Event,
    strand_id: arkret_wire::StrandId,
}

async fn certified_identity(
    pool: &PgPool,
    actor: &ActorId,
    device_id: &arkret_wire::DeviceId,
    authorization: &arkret_wire::EventId,
    seed: &[u8; 32],
) -> ArkretMlsIdentity {
    let bundle = coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
        &coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
        actor.as_account_id().unwrap(),
        authorization,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .unwrap();
    ArkretMlsIdentity::new_human_device(
        actor.clone(),
        device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(seed)),
    )
    .unwrap()
    .with_endpoint_auth_bundle(bundle)
    .unwrap()
}

async fn prepared_group(pool: &PgPool, label: &str, wrong_actor: bool) -> PreparedGroup {
    let discussion = Box::pin(ordinary_realm::open_discussion(pool, label)).await;
    prepared_group_from_discussion(pool, discussion, wrong_actor).await
}

async fn prepared_group_from_discussion(
    pool: &PgPool,
    discussion: ordinary_realm::Discussion,
    wrong_actor: bool,
) -> PreparedGroup {
    let source = discussion
        .head
        .authority_commit
        .producer_signer_fact
        .as_ref()
        .unwrap()
        .as_account_device()
        .unwrap();
    let realm = discussion.realm_id();
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let binding = MlsGovernanceBindingPayload::realm(realm.clone(), None, 0, 0, 0).unwrap();
    let identity = if wrong_actor {
        // Present a real certified endpoint for another account. The native
        // transaction must still reject its mismatch with the Event author.
        let station = &source.actor.as_account_id().unwrap().station_id;
        let label = "unrelated-content-leaf";
        let account = ordinary_realm::human_profile::admit(pool, station, label).await;
        let other = ordinary_realm::human_profile::fixture(station, label);
        certified_identity(
            pool,
            &ActorId::account(account),
            &other.history.founding_device_id,
            &other.history.events[1].event_id,
            &other.history.founding_device_signing_seed,
        )
        .await
    } else {
        let options = super::key_backup_tests::device_authorization_history::DeviceHistoryFixtureOptions::default();
        certified_identity(
            pool,
            &source.actor,
            &source.device_id,
            &source.key.authorization_ref.event_id,
            &options.founding_device_signing_seed,
        )
        .await
    };
    let group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let tracker =
        MlsPublicGroupTracker::from_external(&info, &tree, group.group_id().as_str(), 0).unwrap();
    let leaf = tracker.leaves().unwrap().remove(0);
    if wrong_actor {
        assert_ne!(leaf.actor_id, source.actor);
    } else {
        assert_eq!(leaf.actor_id, source.actor);
        assert_eq!(leaf.signature_key, source.key.public_key_base64url);
    }
    let endpoint = ContentEndpoint {
        actor_id: source.actor.clone(),
        endpoint: EndpointId::Device {
            device_id: source.device_id.clone(),
        },
        authorization_event_ref: source.key.authorization_ref.event_id.clone(),
        signature_key_base64url: leaf.signature_key.to_string(),
    };
    let blobs = vec![public_blob(&info), public_blob(&tree)];
    let at = discussion.committed_at();
    let mut request = ordinary_realm::next_request(
        &discussion.head.authority_commit,
        EventKind::MlsGenesis,
        source.actor.signing_principal_id().unwrap(),
        json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref":blobs[0].blob_ref,"ratchet_tree_ref":blobs[1].blob_ref,
            "creator_leaf_authority":{
                "leaf_signature_key_base64url":endpoint.signature_key_base64url,
                "endpoint":endpoint.endpoint,"authorization_event_id":endpoint.authorization_event_ref
            },"governance_binding":binding,
            "created_at":arkret_canonical::format_timestamp_canonical(at)
        }),
        at,
    );
    request.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope,
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [leaf.actor_id].into_iter().collect(),
        consumed_proposals: vec![],
        public_blobs: blobs,
    });
    let request = ordinary_realm::source_request(pool, request).await;
    PreparedGroup {
        request,
        group,
        tracker,
        endpoint,
        strategy_event: discussion.unit.transactions[0].event.clone(),
        strand_id: discussion.strand_id,
    }
}

#[derive(diesel::QueryableByName)]
struct BindingRow {
    #[diesel(sql_type = Jsonb)]
    payload: Value,
}

async fn current_binding(pool: &PgPool, request: &EventCommitRequest) -> ContentEndpoint {
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query("SELECT binding AS payload FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND current_event_ref=$2")
        .bind::<Text,_>(arkret_canonical::canonical_json_string(&request.authority_commit.event.scope_ref).unwrap())
        .bind::<Text,_>(request.authority_commit.event.event_id.as_str())
        .get_result::<BindingRow>(&mut *conn).await.unwrap();
    serde_json::from_value(row.payload).unwrap()
}

async fn endpoint_history(pool: &PgPool, actor: &ActorId) -> Vec<Value> {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('effective_scope',effective_scope,'genesis_event_id',genesis_event_ref,'binding',binding,'first_source',first_source) AS payload FROM content_endpoint_admission_history WHERE binding->'actor_id'=$1 ORDER BY admission_key")
        .bind::<Jsonb, _>(serde_json::to_value(actor).unwrap())
        .get_results::<BindingRow>(&mut *conn).await.unwrap()
        .into_iter().map(|row| row.payload).collect()
}

fn history_request_payload(prepared: &PreparedGroup) -> Value {
    let base = &prepared.request.authority_commit;
    json!({
        "recipient":prepared.endpoint,
        "recipient_hpke_key_base64url":arkret_canonical::base64url_encode(
            arkret_crypto::hpke::generate_x25519_keypair().unwrap().public_key()),
        "history_cut":{
            "event_id":base.event.event_id,"commit_id":base.commit.commit_id,
            "stream_ref":base.commit.stream_ref,"stream_position":base.commit.stream_position
        },
        "expires_at":arkret_canonical::format_timestamp_canonical(
            base.event.created_at + jiff::SignedDuration::from_secs(600))
    })
}

#[tokio::test]
async fn native_history_request_accepts_exact_current_endpoint_with_certified_leaf_key() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station(ordinary_realm::station().as_str());
    let pool = database.pool();
    let prepared = Box::pin(prepared_group(&pool, "native-history-request", false)).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(prepared.request.clone()).await.unwrap();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let genesis = store
        .committed_event(&prepared.strategy_event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(genesis.event.scope_ref, arkret_wire::ScopeRef::RealmGenesis);
    let mut previous = prepared.request.authority_commit.clone();
    for use_genesis_cut in [false, true] {
        let mut payload = history_request_payload(&prepared);
        if use_genesis_cut {
            payload["history_cut"] = json!({
                "event_id":genesis.event.event_id,"commit_id":genesis.commit.commit_id,
                "stream_ref":genesis.commit.stream_ref,"stream_position":genesis.commit.stream_position
            });
        }
        let request = ordinary_realm::next_request(
            &previous,
            EventKind::MlsHistoryRequest,
            previous.event.actor_id.signing_principal_id().unwrap(),
            payload,
            previous.event.created_at + jiff::SignedDuration::from_millis(1),
        );
        let request = ordinary_realm::source_request(&pool, request).await;
        let key = &request
            .authority_commit
            .producer_signer_fact
            .as_ref()
            .unwrap()
            .as_account_device()
            .unwrap()
            .key
            .public_key_base64url;
        assert_eq!(key.as_str(), prepared.endpoint.signature_key_base64url);
        let id = &request.authority_commit.event.event_id;
        let error = store
            .admit_event_transaction(&request.authority_commit, request.event.received_at)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("native content-history admission is unavailable"),
            "{error}"
        );
        assert!(store.queued_event(id).await.unwrap().is_none());
        assert!(store.committed_event(id).await.unwrap().is_none());
        uow.commit_event(request.clone()).await.unwrap();
        uow.commit_event(request.clone()).await.unwrap();
        let accepted = store.committed_event(id).await.unwrap().unwrap();
        assert_eq!(accepted.event, request.authority_commit.event);
        assert_eq!(accepted.commit, request.authority_commit.commit);
        previous = request.authority_commit;
    }
    assert_eq!(
        current_binding(&pool, &prepared.request).await,
        prepared.endpoint
    );
}

#[tokio::test]
async fn native_history_request_refuses_wrong_leaf_cut_low_order_and_invalid_window_atomically() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station(ordinary_realm::station().as_str());
    let pool = database.pool();
    let prepared = Box::pin(prepared_group(
        &pool,
        "native-history-request-refusals",
        false,
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(prepared.request.clone()).await.unwrap();
    let base = &prepared.request.authority_commit;
    for case in [
        "leaf",
        "endpoint",
        "authorization",
        "actor",
        "cut",
        "low_order",
        "ttl",
        "expired",
    ] {
        let mut payload = history_request_payload(&prepared);
        let mut created_at = base.event.created_at + jiff::SignedDuration::from_millis(1);
        match case {
            "leaf" => {
                payload["recipient"]["signature_key_base64url"] = json!(
                    base.producer_signer_fact
                        .as_ref()
                        .unwrap()
                        .as_account_device()
                        .unwrap()
                        .key
                        .public_key_base64url
                )
            }
            "endpoint" => {
                payload["recipient"]["endpoint"]["device_id"] =
                    json!("ak:device:019a0000-0000-7000-8000-000000000099")
            }
            "authorization" => {
                payload["recipient"]["authorization_event_id"] = json!(base.event.event_id)
            }
            "actor" => {
                payload["recipient"]["actor_id"]["account_id"]["principal_id"] =
                    json!("ak:did_core:web:another-recipient.example")
            }
            "cut" => payload["history_cut"]["stream_position"] = json!(0),
            "low_order" => {
                payload["recipient_hpke_key_base64url"] =
                    json!(arkret_canonical::base64url_encode([0; 32]))
            }
            "ttl" => {
                payload["expires_at"] = json!(arkret_canonical::format_timestamp_canonical(
                    base.event.created_at + jiff::SignedDuration::from_secs(901)
                ))
            }
            "expired" => {
                created_at = base.event.created_at;
                let expiry = created_at + jiff::SignedDuration::from_millis(1);
                assert!(arkret_canonical::Timestamp::now() >= expiry);
                payload["expires_at"] = json!(arkret_canonical::format_timestamp_canonical(expiry))
            }
            _ => unreachable!(),
        }
        let request = ordinary_realm::next_request(
            base,
            EventKind::MlsHistoryRequest,
            base.event.actor_id.signing_principal_id().unwrap(),
            payload,
            created_at,
        );
        let request = ordinary_realm::source_request(&pool, request).await;
        let error = uow
            .commit_event(request.clone())
            .await
            .unwrap_err()
            .to_string();
        let expected = match case {
            "leaf" | "endpoint" | "authorization" | "actor" => {
                "differs from its native current endpoint"
            }
            "cut" => "history cut differs",
            "low_order" => "noncontributory X25519 recipient",
            _ => "bounded validity window",
        };
        assert!(error.contains(expected), "{case}: {error}");
        assert!(
            PgAuthorityCommitStore { pool: pool.clone() }
                .committed_event(&request.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            PgAuthorityCommitStore { pool: pool.clone() }
                .queued_event(&request.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
        let head = PgAuthorityCommitStore { pool: pool.clone() }
            .stream_head(&base.commit.stream_ref)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.commit_id, base.commit.commit_id);
    }
}

#[tokio::test]
async fn certified_mls_leaf_key_binds_to_native_device_and_survives_member_update() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station(ordinary_realm::station().as_str());
    let pool = database.pool();
    let mut prepared = Box::pin(prepared_group(&pool, "independent-content-leaf", false)).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(prepared.request.clone()).await.unwrap();
    assert_eq!(
        current_binding(&pool, &prepared.request).await,
        prepared.endpoint
    );
    let history = endpoint_history(&pool, &prepared.endpoint.actor_id).await;
    assert_eq!(
        history.len(),
        1,
        "empty activated groups need an admission origin"
    );
    assert_eq!(
        history[0]["binding"],
        serde_json::to_value(&prepared.endpoint).unwrap()
    );
    assert_eq!(
        history[0]["genesis_event_id"],
        json!(prepared.request.authority_commit.event.event_id)
    );
    assert_eq!(
        history[0]["first_source"]["commit_id"],
        json!(prepared.request.authority_commit.commit.commit_id)
    );
    prepared
        .group
        .install_local_creator_binding(
            prepared.endpoint.actor_id.clone(),
            Some(prepared.endpoint.authorization_event_ref.clone()),
        )
        .unwrap();

    let base = prepared.request.authority_commit.event.event_id.clone();
    let realm = prepared
        .request
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let binding = MlsGovernanceBindingPayload::realm(realm, Some(base.clone()), 0, 1, 0).unwrap();
    let envelope = prepared
        .group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let (info, tree) = prepared
        .group
        .pending_public_group_state_bytes(&envelope, &binding)
        .unwrap();
    let wire = arkret_canonical::base64url_decode(envelope.commit.as_str()).unwrap();
    prepared.tracker.process_public_handshake(&wire).unwrap();
    prepared.tracker.verify_publication(&info, &tree).unwrap();
    let blobs = vec![public_blob(&info), public_blob(&tree)];
    let payload = MlsCommitPayload::new(
        base.clone(),
        0,
        &envelope,
        binding,
        blobs[0].blob_ref.clone(),
        blobs[1].blob_ref.clone(),
    )
    .unwrap();
    let mut update = ordinary_realm::next_request(
        &prepared.request.authority_commit,
        EventKind::MlsCommit,
        prepared.endpoint.actor_id.signing_principal_id().unwrap(),
        serde_json::to_value(&payload).unwrap(),
        prepared.request.authority_commit.commit.committed_at,
    );
    update.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: prepared.request.authority_commit.event.scope_ref.clone(),
        base: Some(MlsInstalledBase {
            current_mls_commit_event_ref: base,
            epoch: 0,
        }),
        epoch: 1,
        public_state: prepared.tracker.export_state().unwrap(),
        member_principals: [prepared.endpoint.actor_id.clone()].into_iter().collect(),
        consumed_proposals: vec![],
        public_blobs: blobs,
    });
    let update = ordinary_realm::source_request(&pool, update).await;
    let forged = payload
        .with_recovery_binding(arkret_models_crypto::ContentRecoveryBinding {
            replacement: prepared.endpoint.clone(),
            authorization_event_ref: prepared.endpoint.authorization_event_ref.clone(),
            base_group_state_ref: prepared.request.authority_commit.event.event_id.clone(),
            expected_epoch: 0,
            inventory_digest: arkret_wire::Hash::new(format!("sha256:{}", "77".repeat(32)))
                .unwrap(),
        })
        .unwrap();
    let mut forged = ordinary_realm::next_request(
        &prepared.request.authority_commit,
        EventKind::MlsCommit,
        prepared.endpoint.actor_id.signing_principal_id().unwrap(),
        serde_json::to_value(forged).unwrap(),
        prepared.request.authority_commit.commit.committed_at,
    );
    forged.authority_commit.mls_state = update.authority_commit.mls_state.clone();
    let forged = ordinary_realm::source_request(&pool, forged).await;
    let error = uow.commit_event(forged.clone()).await.unwrap_err();
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(message)
            if message == "failed_precondition: local recovery requires the original native source"),
        "{error}"
    );
    let authority = PgAuthorityCommitStore { pool: pool.clone() };
    assert!(
        authority
            .queued_event(&forged.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        authority
            .stream_head(&prepared.request.authority_commit.commit.stream_ref)
            .await
            .unwrap()
            .unwrap()
            .commit_id,
        prepared.request.authority_commit.commit.commit_id
    );
    assert_eq!(
        current_binding(&pool, &prepared.request).await,
        prepared.endpoint
    );
    uow.commit_event(update.clone()).await.unwrap();
    assert_eq!(current_binding(&pool, &update).await, prepared.endpoint);
    assert_eq!(
        endpoint_history(&pool, &prepared.endpoint.actor_id).await,
        history,
        "same endpoint epochs preserve the exact first admission without duplication"
    );
    // A missing derived current row is not an absence proof for the inventory.
    // This is a negative projection-loss fixture, not a fabricated MLS Remove.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM mls_endpoint_current_bindings WHERE scope_key=$1")
        .bind::<Text, _>(
            arkret_canonical::canonical_json_string(&update.authority_commit.event.scope_ref)
                .unwrap(),
        )
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        endpoint_history(&pool, &prepared.endpoint.actor_id).await,
        history
    );
}

#[tokio::test]
async fn another_rfc_leaf_actor_refuses_genesis_without_installing_any_original_or_group() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station(ordinary_realm::station().as_str());
    let pool = database.pool();
    let prepared = Box::pin(prepared_group(&pool, "foreign-content-leaf", true)).await;
    assert!(
        PgEventCommitUnitOfWork::new(pool.clone())
            .commit_event(prepared.request.clone())
            .await
            .is_err()
    );
    let event = &prepared.request.authority_commit.event;
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        PgMlsGroupCurrentStore { pool }
            .current(&event.scope_ref)
            .await
            .unwrap()
            .is_none()
    );
}

async fn owner_discussion(pool: &PgPool, fixture: &RootFixture) -> ordinary_realm::Discussion {
    admit_owner_profile(pool, fixture).await;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        "native-root-dependent-original",
        &fixture.pcr.history.account,
        &fixture.pcr.history.station_did,
    );
    Box::pin(ordinary_realm::open_discussion_unit(pool, unit)).await
}

async fn admit_owner_profile(
    pool: &PgPool,
    fixture: &RootFixture,
) -> coland_storage::AuthorityCommitTransaction {
    let persistence = std::sync::Arc::new(coland_storage_postgres::PgPersistenceStore::new(
        pool.clone(),
    ));
    let app = crate::authority_commit::AuthorityCommitApplication::new(
        crate::persistence::PersistenceHandle::new(persistence.clone()),
        64,
    );
    let event = fixture.pcr.history.event(
        EventKind::ActorProfileCreate,
        json!({"object":{
            "principal_id":fixture.pcr.history.account.principal_id,
            "actor_kind":"user","display_name":"Native content owner"
        }}),
    );
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let transaction = app
        .prepare_self_event_transaction(
            &event,
            &fixture.pcr.history.account.station_id,
            fixture.pcr.history.authority_method(),
            &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
            at,
        )
        .await
        .unwrap();
    persistence
        .actor_profiles()
        .admit_profile(coland_storage::ActorProfileAdmissionWrite {
            commit: transaction.clone(),
            queued_at: at,
        })
        .await
        .unwrap();
    ordinary_realm::human_profile::register_fixture_signer(
        &fixture.pcr.history.account,
        fixture.pcr.history.device_verification_method.clone(),
        fixture.pcr.history.founding_device_signing_seed,
    );
    transaction
}

fn sealed_root_package(
    fixture: &RootFixture,
    context: &arkret_models_crypto::ContentRootContext,
    root: &arkret_models_crypto::ContentRootSecret,
) -> arkret_models_crypto::KeyBackup {
    use arkret_models_crypto::*;
    let package = &fixture.package;
    let entry = ContentRootBackupEntry {
        item_kind: ContentRootItemKind::ContentEpochRoot,
        secret_id: "native_root_0".into(),
        root_context: context.clone(),
        root_ref: arkret_crypto::content_history::content_root_ref(root, context).unwrap(),
        root_base64url: root.clone(),
    };
    let key = package
        .encryption
        .recipient_key_ref
        .as_deref()
        .unwrap()
        .strip_prefix("did:key:")
        .unwrap()
        .split('#')
        .next()
        .unwrap();
    let key = arkret_canonical::decode_multibase_base58btc(key).unwrap();
    assert_eq!(&key[..2], &[0xec, 0x01]);
    let draft = arkret_crypto::content_history::ContentRootBackupDraft {
        backup_id: package.backup_id.clone(),
        actor_id: package.actor_id.clone(),
        created_at: package.created_at,
        expires_at: package.expires_at,
        author: arkret_crypto::content_history::ContentRootBackupAuthor::Device {
            binding: arkret_crypto::backup::KeyBackupAuthorizationBinding {
                device_id: package.signature_proof.device_id.clone().unwrap(),
                verification_method: package.signature_proof.verification_method.clone(),
                signature_algorithm: package.signature_proof.signature_algorithm,
                device_authorize_event_id: package
                    .signature_proof
                    .device_authorize_event_id
                    .clone()
                    .unwrap(),
            },
            source: package.source_commit_ref.clone().unwrap(),
        },
        recipient_key_ref: package.encryption.recipient_key_ref.clone().unwrap(),
        recovery_policy_ref: package.recovery_policy_ref.clone().unwrap(),
        domain_separation: package.domain_separation.clone(),
        series_id: package.series_id.clone(),
        series_sequence: package.series_sequence,
        supersedes: package
            .supersedes_id
            .clone()
            .zip(package.supersedes_digest.clone()),
    };
    draft
        .seal(vec![entry], &key[2..], |bytes| {
            Ok(ed25519_dalek::SigningKey::from_bytes(
                &fixture.pcr.history.founding_device_signing_seed,
            )
            .sign(bytes)
            .to_bytes()
            .to_vec())
        })
        .unwrap()
}

async fn mismatched_sidecar_creator(
    pool: &PgPool,
    fixture: &RootFixture,
    head: &coland_storage::AuthorityCommitTransaction,
    authority_digest: arkret_wire::Hash,
    wrong_creator: &str,
) -> EventCommitRequest {
    let scope = head.event.scope_ref.clone();
    let sidecar_id = scope.require_realm_id().unwrap().clone();
    let binding =
        MlsGovernanceBindingPayload::sidecar(sidecar_id, None, 0, 0, 0, authority_digest).unwrap();
    let actor = ActorId::account(fixture.pcr.history.account.clone());
    let identity = certified_identity(
        pool,
        &actor,
        &fixture.pcr.history.founding_device_id,
        &fixture.pcr.history.events[1].event_id,
        &fixture.pcr.history.founding_device_signing_seed,
    )
    .await;
    let group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let tracker =
        MlsPublicGroupTracker::from_external(&info, &tree, group.group_id().as_str(), 0).unwrap();
    let leaf = tracker.leaves().unwrap().remove(0);
    let endpoint = ContentEndpoint {
        actor_id: actor,
        endpoint: EndpointId::Device {
            device_id: fixture.pcr.history.founding_device_id.clone(),
        },
        authorization_event_ref: fixture.pcr.history.events[1].event_id.clone(),
        signature_key_base64url: leaf.signature_key.to_string(),
    };
    let blobs = vec![public_blob(&info), public_blob(&tree)];
    let mut declared = endpoint.clone();
    match wrong_creator {
        "authorization" => {
            declared.authorization_event_ref = fixture.pcr.history.events[0].event_id.clone()
        }
        "device" => {
            declared.endpoint = EndpointId::Device {
                device_id: arkret_wire::DeviceId::new(format!(
                    "ak:device:{}",
                    uuid::Uuid::now_v7()
                ))
                .unwrap(),
            }
        }
        _ => panic!("unknown negative creator case"),
    }
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
        .max(head.commit.committed_at);
    let event = ordinary_realm::event_for_actor(
        EventKind::MlsGenesis,
        scope.clone(),
        endpoint.actor_id.clone(),
        json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref":blobs[0].blob_ref,"ratchet_tree_ref":blobs[1].blob_ref,
            "creator_leaf_authority":{"leaf_signature_key_base64url":declared.signature_key_base64url,
                "endpoint":declared.endpoint,"authorization_event_id":declared.authorization_event_ref},
            "governance_binding":binding,
            "created_at":arkret_canonical::format_timestamp_canonical(at)
        }),
        at,
    );
    let mut request = ordinary_realm::request_for_event(head, event, at);
    request.authority_commit.mls_state = Some(MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope,
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [endpoint.actor_id.clone()].into_iter().collect(),
        consumed_proposals: vec![],
        public_blobs: blobs,
    });
    ordinary_realm::source_pcr_request(pool, request).await
}

async fn select_root_series(pool: &PgPool, fixture: &mut RootFixture) {
    use arkret_models_kernel::events_payloads::key_backup::{
        ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
    };
    use coland_storage::{
        EventProjectionStoreRegistry as _, KeyBackupActiveSeriesCommitOutcome,
        KeyBackupActiveSeriesCommitWrite,
    };
    let persistence = coland_storage_postgres::PgPersistenceStore::new(pool.clone());
    let history = &mut fixture.pcr.history;
    let head = history.commits.last().unwrap();
    let unsigned = UnsignedKeyBackupActiveSeries::new(
        ActorId::account(history.account.clone()),
        arkret_models_crypto::BackupKind::SecretStorage,
        fixture.package.series_id.clone(),
        1,
        vec![],
        head.commit_id.clone(),
        head.committed_at,
        history.device_verification_method.clone(),
        ControllerBackupTrustAnchor {
            authorize_event_id: history.events[1].event_id.clone(),
            generation_ref: 1,
        },
    )
    .unwrap();
    let signature = ed25519_dalek::SigningKey::from_bytes(&history.founding_device_signing_seed)
        .sign(&unsigned.signing_payload_bytes().unwrap())
        .to_bytes();
    let pointer = unsigned
        .attach_signature(
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(signature))
                .unwrap(),
        )
        .unwrap();
    let event = history.event(EventKind::KeyBackupActiveSeries, json!(pointer));
    history.append(vec![event.clone()]);
    let commit = history.commits.last().unwrap().clone();
    let accepted = persistence
        .key_backups()
        .commit_active_series_pointer(KeyBackupActiveSeriesCommitWrite {
            queued_at: commit.committed_at,
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: fixture.pcr.unit.transactions[1].expected_authority.clone(),
                event,
                commit: commit.clone(),
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: vec![],
                recipient_queue_capacity: 0,
            },
        })
        .await
        .unwrap();
    assert_eq!(
        accepted,
        KeyBackupActiveSeriesCommitOutcome::Committed(commit)
    );
}

async fn owner_recovery_group(pool: &PgPool, fixture: &mut RootFixture) -> PreparedGroup {
    let profile = Box::pin(admit_owner_profile(pool, fixture)).await;
    assert!(profile.producer_signer_fact.is_none());
    fixture.pcr.history.events.push(profile.event);
    fixture.pcr.history.commits.push(profile.commit);
    let unit = ordinary_realm::bootstrap_unit_for_account(
        "owner-recovery-discussion",
        &fixture.pcr.history.account,
        &fixture.pcr.history.station_did,
    );
    let discussion = Box::pin(ordinary_realm::open_discussion_unit(pool, unit)).await;
    let mut prepared = Box::pin(prepared_group_from_discussion(pool, discussion, false)).await;
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(prepared.request.clone())
        .await
        .unwrap();
    prepared
        .group
        .install_local_creator_binding(
            prepared.endpoint.actor_id.clone(),
            Some(prepared.endpoint.authorization_event_ref.clone()),
        )
        .unwrap();
    prepared
}

#[tokio::test]
async fn sidecar_mls_genesis_refuses_mismatched_current_creator_without_membership_fallback() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station("ak:did_core:web:backup-test.example");
    let pool = database.pool();
    let fixture = Box::pin(RootFixture::new(pool.clone())).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let controller = &fixture.pcr.history.account;
    let discussion = Box::pin(owner_discussion(&pool, &fixture)).await;
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &discussion.head.authority_commit,
        controller,
    ))
    .await;
    let head = Box::pin(ordinary_realm::ensure_private(
        &pool,
        &create,
        &discussion.strand_id,
    ))
    .await;
    let authority_digest =
        arkret_models_collaboration::sidecar::sidecar_participant_authority_digest(
            &arkret_wire::RealmId::from_event_id(&create.authority_commit.event.event_id),
            &discussion.realm_id(),
            controller,
            &discussion.unit.transactions.last().unwrap().event.event_id,
            &[],
        )
        .unwrap();
    for case in ["device", "authorization"] {
        let request = Box::pin(mismatched_sidecar_creator(
            &pool,
            &fixture,
            &head.authority_commit,
            authority_digest.clone(),
            case,
        ))
        .await;
        let before = store
            .stream_head(&request.authority_commit.commit.stream_ref)
            .await
            .unwrap();
        let error = Box::pin(ordinary_realm::submit_private(&pool, &request))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("private Genesis must bind the authorized controller device"),
            "{case}: {error}"
        );
        assert_eq!(
            store
                .stream_head(&request.authority_commit.commit.stream_ref)
                .await
                .unwrap(),
            before
        );
        assert!(
            PgMlsGroupCurrentStore { pool: pool.clone() }
                .current(&request.authority_commit.event.scope_ref)
                .await
                .unwrap()
                .is_none()
        );
        let mut conn = pool.get().await.unwrap();
        let count=diesel::sql_query("SELECT to_jsonb(count(*)) AS payload FROM canonical_events WHERE envelope->>'event_id'=$1")
            .bind::<Text,_>(request.authority_commit.event.event_id.as_str()).get_result::<BindingRow>(&mut *conn).await.unwrap();
        assert_eq!(count.payload, json!(0));
    }
}

#[tokio::test]
async fn realm_message_requires_native_root_before_accepting_exact_encrypted_original() {
    Box::pin(recover_encrypted_message(true)).await;
}

#[tokio::test]
async fn prepared_inventory_binds_original_realm_leaf_and_recoverable_root() {
    Box::pin(recover_encrypted_message(false)).await;
}

async fn recover_encrypted_message(unresolved_claim: bool) {
    use arkret_crypto::content_history::*;
    use arkret_models_crypto::*;
    let database = TestDatabase::lease().await;
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(&[83; 32])
            .verifying_key()
            .as_bytes(),
    );
    let station = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    database.bind_device_inventory_station(
        arkret_wire::project_did_to_core_id(&station)
            .unwrap()
            .as_str(),
    );
    let pool = database.pool();
    let words = arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic().unwrap();
    let mut fixture = Box::pin(RootFixture::with_station(
        pool.clone(),
        Some(words),
        station,
    ))
    .await;
    Box::pin(select_root_series(&pool, &mut fixture)).await;
    let mut conn = pool.get().await.unwrap();
    let history=diesel::sql_query("SELECT value AS payload FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_history_access'")
        .bind::<Text,_>(fixture.pcr.history.events[0].require_realm_id().expect("fixture Realm").as_str()).get_result::<BindingRow>(&mut *conn).await.unwrap();
    assert_eq!(history.payload, json!("since_join"));
    drop(conn);
    let prepared = Box::pin(owner_recovery_group(&pool, &mut fixture)).await;
    let genesis = &prepared.request.authority_commit;
    let endpoint = &prepared.endpoint;
    assert!(genesis.producer_signer_fact.is_some());
    assert_eq!(&current_binding(&pool, &prepared.request).await, endpoint);
    assert_eq!(
        endpoint.signature_key_base64url,
        arkret_canonical::base64url_encode(
            ed25519_dalek::SigningKey::from_bytes(
                &fixture.pcr.history.founding_device_signing_seed
            )
            .verifying_key()
            .to_bytes()
        )
    );
    let context = ContentRootContext {
        effective_scope: genesis.event.scope_ref.clone(),
        genesis_event_ref: genesis.event.event_id.clone(),
        epoch: 0,
        group_state_ref: genesis.event.event_id.clone(),
        cipher_suite: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".into(),
        encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
        backup_strategy_ref: prepared.strategy_event.event_id.clone(),
    };
    let root = prepared.group.export_content_root(&context).unwrap();
    let package = sealed_root_package(&fixture, &context, &root);
    let body = "private owner discussion";
    let event = encrypted_message(
        &prepared,
        genesis,
        &context,
        &root,
        &package,
        &fresh_content_key_salt().unwrap(),
        body,
    );
    let write =
        ordinary_realm::request_for_event(genesis, event.clone(), genesis.commit.committed_at);
    let write = Box::pin(ordinary_realm::source_request(&pool, write)).await;
    let transaction = &write.authority_commit;
    assert!(transaction.producer_signer_fact.is_some());
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let before = store
        .stream_head(&transaction.commit.stream_ref)
        .await
        .unwrap();
    let missing = uow.commit_event(write.clone()).await.unwrap_err();
    assert!(
        matches!(&missing,coland_storage::PersistenceError::Conflict(message) if message == "failed_precondition: original root admission unavailable"),
        "{missing}"
    );
    assert!(
        store
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .stream_head(&transaction.commit.stream_ref)
            .await
            .unwrap(),
        before
    );
    let backups = key_backup_tests::service(pool.clone());
    key_backup_tests::put(&backups, &package).await.unwrap();
    uow.commit_event(write.clone()).await.unwrap();
    let original = store
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event, event);
    assert_eq!(original.commit, transaction.commit);
    uow.commit_event(write.clone()).await.unwrap();
    assert_eq!(
        store
            .stream_head(&transaction.commit.stream_ref)
            .await
            .unwrap()
            .unwrap()
            .commit_id,
        original.commit.commit_id
    );
    let envelope: EncryptedEnvelope =
        serde_json::from_value(original.event.payload["encrypted_content"].clone()).unwrap();
    let material = EventContentMaterial::from_original(
        &original.event,
        &envelope,
        context.clone(),
        endpoint.clone(),
    )
    .unwrap();
    let content = material.content_context.clone();
    let header = envelope
        .reconstruct_pre_encryption_header(
            content.encryption_scheme.clone(),
            context.effective_scope.clone(),
            original.event.kind.as_str(),
            arkret_canonical::canonical_json_string(&endpoint.actor_id).unwrap(),
            None,
            material,
        )
        .unwrap();
    let plaintext = serde_json::to_vec(&json!({"text":body})).unwrap();
    let mut conn = pool.get().await.unwrap();
    let recorded=diesel::sql_query("SELECT content_context AS payload FROM content_key_domains WHERE event_id=$1 AND content_path='/payload/encrypted_content'")
        .bind::<Text,_>(event.event_id.as_str()).get_result::<BindingRow>(&mut *conn).await.unwrap();
    assert_eq!(
        serde_json::from_value::<ContentContext>(recorded.payload).unwrap(),
        content
    );
    drop(conn);
    assert_eq!(
        open_content(&root, &header, &envelope.ciphertext).unwrap(),
        plaintext
    );
    let (restored, protected_backup_id) = Box::pin(history_root_unlock_tests::exercise(
        &pool,
        &mut fixture,
        &package,
        transaction,
        genesis,
        unresolved_claim,
    ))
    .await;
    assert_eq!(restored.root_context, context);
    assert_eq!(
        open_content(&restored.root_base64url, &header, &envelope.ciphertext).unwrap(),
        plaintext
    );
    let mut conn = pool.get().await.unwrap();
    let count = diesel::sql_query(
        "SELECT to_jsonb(count(*)) AS payload FROM member_state_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(
        fixture.pcr.history.events[0]
            .require_realm_id()
            .unwrap()
            .as_str(),
    )
    .get_result::<BindingRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(count.payload, json!(0));
    drop(conn);
    let invalid = backups
        .delete_backup(protected_backup_id.as_str())
        .await
        .unwrap_err();
    assert!(
        invalid
            .to_string()
            .contains("last sufficient current-recipient content root package"),
        "{invalid}"
    );
}

fn encrypted_message(
    prepared: &PreparedGroup,
    previous: &coland_storage::AuthorityCommitTransaction,
    context: &arkret_models_crypto::ContentRootContext,
    root: &arkret_models_crypto::ContentRootSecret,
    package: &arkret_models_crypto::KeyBackup,
    salt: &str,
    text: &str,
) -> arkret_wire::Event {
    encrypted_message_with_blob_refs(
        prepared,
        previous,
        context,
        root,
        package,
        (salt, text),
        vec![],
    )
}

fn encrypted_message_with_blob_refs(
    prepared: &PreparedGroup,
    previous: &coland_storage::AuthorityCommitTransaction,
    context: &arkret_models_crypto::ContentRootContext,
    root: &arkret_models_crypto::ContentRootSecret,
    package: &arkret_models_crypto::KeyBackup,
    plaintext: (&str, &str),
    blob_refs: Vec<BlobRef>,
) -> arkret_wire::Event {
    use arkret_crypto::content_history::*;
    use arkret_models_crypto::*;
    let (salt, text) = plaintext;
    let mut event = ordinary_realm::next_request(
        previous,
        EventKind::MessageCreate,
        prepared.endpoint.actor_id.signing_principal_id().unwrap(),
        json!({"strand_id":prepared.strand_id,"track_name":"discussion","body":{"text":text}}),
        previous.commit.committed_at,
    )
    .authority_commit
    .event;
    let content = arkret_models_crypto::ContentKdfContext {
        root_ref: content_root_ref(root, context).unwrap(),
        purpose: ContentPurpose::EventBody,
        encryption_scheme: arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
        producer: prepared.endpoint.clone(),
        content_key_salt: salt.to_owned(),
    }
    .resolve(context.clone())
    .unwrap();
    let key = derive_content_key(root, &content).unwrap();
    let commitment = content_key_commitment(&content, &key).unwrap();
    let protection = ContentProtection {
        root_refs: vec![content.root_ref.clone()],
        blob_refs,
        backup_refs: vec![package.backup_id.clone()],
    };
    let mut outer = serde_json::to_value(&event).unwrap();
    for member in ["event_id", "payload", "producer_proof", "unsigned"] {
        outer.as_object_mut().unwrap().remove(member);
    }
    let header = EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/vnd.arkret.message+json",
        content.encryption_scheme.clone(),
        context.effective_scope.clone(),
        event.kind.as_str(),
        context.epoch,
        context.group_state_ref.clone(),
        arkret_canonical::canonical_json_string(&prepared.endpoint.actor_id).unwrap(),
        EventContentRoutingContext::None,
        EventContentMaterial {
            content_context: content.clone(),
            outer_event: outer,
            protection: protection.clone(),
            key_commitment: commitment.clone(),
        },
    )
    .unwrap();
    let plaintext = serde_json::to_vec(&json!({"text":text})).unwrap();
    let ciphertext = seal_content(root, &header, &plaintext).unwrap();
    assert_eq!(open_content(root, &header, &ciphertext).unwrap(), plaintext);
    let envelope = EncryptedEnvelope {
        version: "1.0".into(),
        content_type: header.content_type,
        encryption_scheme: content.encryption_scheme.clone(),
        encryption_context: EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch: context.epoch,
            group_state_ref: context.group_state_ref.clone(),
            content_key_salt: salt.into(),
            root_ref: content.root_ref.clone(),
            key_commitment: commitment,
            protection,
            routing_context: None,
        },
        ciphertext,
    };
    event.payload.remove("body");
    event.payload.insert(
        "encrypted_content".into(),
        serde_json::to_value(envelope).unwrap(),
    );
    ordinary_realm::human_profile::sign_fixture_event(event).unwrap()
}

#[tokio::test]
async fn encrypted_original_requires_real_root_backup_and_binds_one_immutable_key_domain() {
    let database = TestDatabase::lease().await;
    database.bind_device_inventory_station("ak:did_core:web:backup-test.example");
    let pool = database.pool();
    let mut fixture = Box::pin(RootFixture::new(pool.clone())).await;
    Box::pin(select_root_series(&pool, &mut fixture)).await;
    let discussion = Box::pin(owner_discussion(&pool, &fixture)).await;
    let prepared = Box::pin(prepared_group_from_discussion(&pool, discussion, false)).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(prepared.request.clone()).await.unwrap();
    let context = arkret_models_crypto::ContentRootContext {
        effective_scope: prepared.request.authority_commit.event.scope_ref.clone(),
        genesis_event_ref: prepared.request.authority_commit.event.event_id.clone(),
        epoch: 0,
        group_state_ref: prepared.request.authority_commit.event.event_id.clone(),
        cipher_suite: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".into(),
        encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
        backup_strategy_ref: prepared.strategy_event.event_id.clone(),
    };
    let root = prepared.group.export_content_root(&context).unwrap();
    let package_expires =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
            + jiff::SignedDuration::from_secs(90);
    fixture.package.expires_at = Some(package_expires);
    let package = sealed_root_package(&fixture, &context, &root);
    let salt = arkret_crypto::content_history::fresh_content_key_salt().unwrap();
    let event = encrypted_message(
        &prepared,
        &prepared.request.authority_commit,
        &context,
        &root,
        &package,
        &salt,
        "first protected original",
    );
    let request = ordinary_realm::request_for_event(
        &prepared.request.authority_commit,
        event.clone(),
        prepared.request.authority_commit.commit.committed_at,
    );
    let request = ordinary_realm::source_request(&pool, request).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let before = store
        .stream_head(&request.authority_commit.commit.stream_ref)
        .await
        .unwrap();
    let issuer = fixture.pcr.history.account.station_id.clone();
    let destination = arkret_wire::DidCoreId::new("ak:did_core:web:governor.example").unwrap();
    let service_method = arkret_wire::DidUrl::new("did:web:backup-test.example#authority").unwrap();
    assert!(
        store
            .prepare_content_backup_source(&event, &issuer, &destination, &service_method, None)
            .await
            .is_err()
    );
    assert!(store.queued_event(&event.event_id).await.unwrap().is_none());
    let absent_root = uow.commit_event(request.clone()).await.unwrap_err();
    assert!(
        matches!(&absent_root, coland_storage::PersistenceError::Conflict(message)
            if message == "failed_precondition: original root admission unavailable"),
        "unexpected refusal: {absent_root:?}"
    );
    assert!(
        store
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .stream_head(&request.authority_commit.commit.stream_ref)
            .await
            .unwrap(),
        before
    );
    let backups = key_backup_tests::service(pool.clone());
    key_backup_tests::put(&backups, &package).await.unwrap();
    fixture.package = key_backup_tests::successor(&package);
    let replacement = sealed_root_package(&fixture, &context, &root);
    assert_ne!(replacement.encryption.aead.enc, package.encryption.aead.enc);
    key_backup_tests::put(&backups, &replacement).await.unwrap();
    let mut unknown = package.clone();
    unknown.backup_id =
        arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7())).unwrap();
    let unknown_event = encrypted_message(
        &prepared,
        &prepared.request.authority_commit,
        &context,
        &root,
        &unknown,
        &arkret_crypto::content_history::fresh_content_key_salt().unwrap(),
        "unadmitted backup reference cannot borrow a matching replacement",
    );
    let unknown_request = ordinary_realm::source_request(
        &pool,
        ordinary_realm::request_for_event(
            &prepared.request.authority_commit,
            unknown_event.clone(),
            prepared.request.authority_commit.commit.committed_at,
        ),
    )
    .await;
    assert!(
        store
            .prepare_content_backup_source(
                &unknown_event,
                &issuer,
                &destination,
                &service_method,
                None
            )
            .await
            .is_err()
    );
    assert!(
        store
            .queued_event(&unknown_event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let error = uow.commit_event(unknown_request).await.unwrap_err();
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(message)
            if message == "failed_precondition: original root admission unavailable"),
        "{error}"
    );
    assert!(
        store
            .committed_event(&unknown_event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .stream_head(&request.authority_commit.commit.stream_ref)
            .await
            .unwrap(),
        before
    );

    assert!(
        backups
            .delete_backup(package.backup_id.as_str())
            .await
            .unwrap()
    );
    assert!(
        backups
            .backup(package.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    let source = store
        .prepare_content_backup_source(&event, &issuer, &destination, &service_method, None)
        .await
        .unwrap();
    assert_eq!(source.event_ref, event.event_id);
    assert_eq!(source.producer, prepared.endpoint);
    let proof = event.producer_proof.as_ref().unwrap();
    assert_eq!(
        source.producer_verification_method,
        proof.verification_method
    );
    assert_eq!(
        source.producer_signature.as_str(),
        proof.ed25519_signature().unwrap()
    );
    assert!(source.expires_at <= package_expires);
    assert!(source.expires_at > source.attested_at);
    assert!(store.queued_event(&event.event_id).await.unwrap().is_some());
    assert!(
        store
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .stream_head(&request.authority_commit.commit.stream_ref)
            .await
            .unwrap(),
        before
    );
    assert!(
        store
            .prepare_content_backup_source(&event, &issuer, &issuer, &service_method, None)
            .await
            .is_err()
    );
    // The frozen original still names the deleted first package. The current
    // sufficient package is a native mapping, never a rewritten Event.

    uow.commit_event(request.clone()).await.unwrap();
    uow.commit_event(request.clone()).await.unwrap();
    assert_eq!(
        store
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap()
            .event,
        event
    );

    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query("SELECT content_context AS payload FROM content_key_domains WHERE event_id=$1 AND content_path='/payload/encrypted_content'")
        .bind::<Text,_>(event.event_id.as_str()).get_result::<BindingRow>(&mut *conn).await.unwrap();
    let recorded: arkret_models_crypto::ContentContext =
        serde_json::from_value(row.payload).unwrap();
    assert_eq!(recorded.producer, prepared.endpoint);
    assert_eq!(recorded.root_context, context);
    drop(conn);
    let last_root = backups
        .delete_backup(replacement.backup_id.as_str())
        .await
        .unwrap_err();
    assert!(
        last_root
            .to_string()
            .contains("last sufficient current-recipient content root package"),
        "unexpected deletion refusal: {last_root:?}"
    );
    // The changed plaintext is intentionally given the same key/nonce domain.
    // The native ledger must refuse it even though its Event/AAD differ.
    let reused = encrypted_message(
        &prepared,
        &request.authority_commit,
        &context,
        &root,
        &package,
        &salt,
        "different protected original",
    );
    let reused_request = ordinary_realm::request_for_event(
        &request.authority_commit,
        reused.clone(),
        request.authority_commit.commit.committed_at,
    );
    let reused_request = ordinary_realm::source_request(&pool, reused_request).await;
    let reused_domain = uow.commit_event(reused_request).await.unwrap_err();
    assert!(
        reused_domain.to_string().contains("key and nonce domain"),
        "unexpected reuse refusal: {reused_domain:?}"
    );
    assert!(
        store
            .committed_event(&reused.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .stream_head(&request.authority_commit.commit.stream_ref)
            .await
            .unwrap()
            .unwrap()
            .commit_id,
        request.authority_commit.commit.commit_id
    );
}

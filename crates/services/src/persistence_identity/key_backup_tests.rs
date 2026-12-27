//! Real PCR genesis and policy admission followed by the production backup
//! persistence port. These cases exercise writer/recipient checks and immutable
//! root-package transactions; they do not claim content decryption or E2E.

mod retention;
use arkret_models_crypto::{KeyBackup, RecoveryPolicy, recovery_policy_signature_transcript_bytes};
use arkret_wire::{BackupId, BackupSeriesId, Hash};
use coland_storage::{
    AuthorityCommitTransaction, DeliveryPolicyStoreRegistry, RecoveryPolicyPublicationWrite,
};
pub(super) use coland_storage_postgres::test_fixtures::device_authorization_history;
use coland_storage_postgres::test_fixtures::pcr_genesis;
use coland_storage_postgres::{PgPersistenceStore, PgPool, TestDatabase};
use ed25519_dalek::{Signer as _, SigningKey};
pub(super) use retention::sealed;
use serde_json::json;

fn sign(package: &mut KeyBackup) {
    package.signature_proof.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&[81; 32])
                .sign(&package.signing_payload_bytes().unwrap())
                .to_bytes(),
        ))
        .unwrap();
}

async fn database() -> TestDatabase {
    let database = TestDatabase::lease().await;
    let station = arkret_wire::project_did_to_core_id(
        &arkret_wire::Did::new("did:web:backup-test.example").unwrap(),
    )
    .unwrap();
    database.bind_device_inventory_station(station.as_str());
    database
}

pub(super) struct RootFixture {
    pub(super) package: KeyBackup,
    pub(super) pcr: pcr_genesis::PcrGenesisFixture,
    pub(super) policy: RecoveryPolicy,
    pub(super) recovery_words: Option<zeroize::Zeroizing<String>>,
}

impl RootFixture {
    pub(super) async fn new(pool: PgPool) -> Self {
        Box::pin(Self::with_recovery_words(pool, None)).await
    }

    pub(super) async fn new_for_station(pool: PgPool, station: arkret_wire::Did) -> Self {
        Box::pin(Self::with_station(pool, None, station)).await
    }

    pub(super) async fn new_with_recovery_words(pool: PgPool) -> Self {
        let words =
            arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic().unwrap();
        Box::pin(Self::with_recovery_words(pool, Some(words))).await
    }

    async fn with_recovery_words(
        pool: PgPool,
        recovery_words: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Box::pin(Self::with_station(
            pool,
            recovery_words,
            arkret_wire::Did::new("did:web:backup-test.example").unwrap(),
        ))
        .await
    }

    pub(super) async fn with_station(
        pool: PgPool,
        recovery_words: Option<zeroize::Zeroizing<String>>,
        station: arkret_wire::Did,
    ) -> Self {
        let material = recovery_words.as_ref().map(|words| {
            arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
                words, "", 1,
            )
            .unwrap()
        });
        let persistence = PgPersistenceStore::new(pool);
        let mut package = root_package();
        if let Some(material) = &material {
            let key = &material.backup_hpke_public_key_multikey;
            package.encryption.recipient_key_ref = Some(format!("did:key:{key}#{key}"));
        }
        let proof_key = material.as_ref().map_or_else(
            || {
                arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                    &SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes(),
                )
            },
            |material| material.recovery_proof_public_key_multikey.clone(),
        );
        let backup_key = package
            .encryption
            .recipient_key_ref
            .as_deref()
            .unwrap()
            .strip_prefix("did:key:")
            .unwrap()
            .split('#')
            .next()
            .unwrap();
        let history = device_authorization_history::DeviceHistoryFixture::new_with_policy(
            station,
            device_authorization_history::DeviceHistoryFixtureOptions {
                local_id: format!("backup-{}", uuid::Uuid::now_v7().simple()),
                founding_device_id: arkret_wire::DeviceId::new(format!(
                    "ak:device:{}",
                    uuid::Uuid::now_v7()
                ))
                .unwrap(),
                ..Default::default()
            },
            |policy| {
                let now = arkret_canonical::format_timestamp_canonical(policy.issued_at);
                let expiry = arkret_canonical::format_timestamp_canonical(
                    policy.issued_at + jiff::SignedDuration::from_hours(1000 * 24),
                );
                policy.trust_domain = arkret_wire::TrustDomainId::new(
                    "ak:trust_domain:backup-test.example".to_owned(),
                )
                .unwrap();
                policy.methods = serde_json::from_value(json!([{"kind":"recovery_unlock","keys":[{
                    "verification_method":format!("did:key:{proof_key}#{proof_key}"),
                    "public_key_multibase":proof_key,"signature_algorithm":"Ed25519",
                    "not_before":now,"expires_at":expiry,"backup_hpke":{
                        "key_agreement_ref":package.encryption.recipient_key_ref,
                        "public_key_multibase":backup_key,"key_agreement_algorithm":"X25519",
                        "hpke_suites":["ak.hpke_x25519_aead_chacha20poly1305.v1"],
                        "use":"backup_hpke","not_before":now,"expires_at":expiry
                    }
                }]},{"kind":"did_root"}]))
                .unwrap();
            },
        );
        let pcr = pcr_genesis::PcrGenesisFixture::from_history(history);
        pcr.register_private_owner(&persistence).await.unwrap();
        pcr.admit_into(&persistence).await.unwrap();
        package.actor_id = arkret_wire::ActorId::account(pcr.history.account.clone());
        package.signature_proof.device_id = Some(pcr.history.founding_device_id.clone());
        package.signature_proof.verification_method =
            pcr.history.device_verification_method.clone();
        package.signature_proof.device_authorize_event_id =
            Some(pcr.history.events[1].event_id.clone());
        package.source_commit_ref.as_mut().unwrap().stream_commit_id =
            pcr.history.commits[1].commit_id.clone();
        package.created_at = pcr.history.events[1].created_at;
        let policy = pcr.history.initial_policy.clone();
        package.recovery_policy_ref.as_mut().unwrap().policy_id = policy.policy_id.clone();
        package.created_at = policy.issued_at.max(package.created_at);
        sign(&mut package);
        Self {
            package,
            pcr,
            policy,
            recovery_words,
        }
    }

    pub(super) async fn publish(
        persistence: &PgPersistenceStore,
        pcr: &mut pcr_genesis::PcrGenesisFixture,
        previous: &RecoveryPolicy,
        mut policy: RecoveryPolicy,
    ) -> RecoveryPolicy {
        // A republished policy is signed at the current PCR cut, not at
        // the original policy's issuance several revisions earlier.
        policy.issued_at = pcr.history.commits.last().unwrap().committed_at;
        policy.signature_proof.signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&pcr.history.founding_device_signing_seed)
                    .sign(&recovery_policy_signature_transcript_bytes(&policy).unwrap())
                    .to_bytes(),
            ))
            .unwrap();
        let event = pcr.history.event(
            arkret_wire::EventKind::PolicySet,
            policy_payload(pcr, previous, &policy),
        );
        pcr.history.append(vec![event.clone()]);
        persistence
            .recovery_policies()
            .commit_publication(RecoveryPolicyPublicationWrite {
                approval: None,
                commit: AuthorityCommitTransaction {
                    expected_authority: pcr.unit.transactions[1].expected_authority.clone(),
                    event,
                    commit: pcr.history.commits.last().unwrap().clone(),
                    producer_signer_fact: None,
                    mls_state: None,
                    welcomes: vec![],
                    recipient_queue_capacity: 0,
                },
                queued_at: policy.issued_at,
            })
            .await
            .unwrap();
        policy
    }

    pub(super) async fn rewrap(&mut self, pool: PgPool, original: &KeyBackup) -> KeyBackup {
        let mut policy = self.policy.clone();
        policy.policy_id =
            arkret_wire::PolicyId::new(format!("ak:policy:{}", uuid::Uuid::now_v7())).unwrap();
        policy.policy_revision += 1;
        policy.supersedes_id = Some(self.policy.policy_id.clone());
        self.policy = Self::publish(
            &PgPersistenceStore::new(pool),
            &mut self.pcr,
            &self.policy,
            policy,
        )
        .await;
        let mut copy = fresh_deposit(original);
        copy.created_at = copy.created_at.max(self.policy.issued_at);
        copy.recovery_policy_ref = Some(arkret_models_crypto::RecoveryPolicyRef {
            policy_id: self.policy.policy_id.clone(),
            policy_revision: self.policy.policy_revision,
        });
        sign(&mut copy);
        copy
    }

    async fn revoke_recipient(&mut self, pool: PgPool) {
        let mut successor = self.policy.clone();
        successor.policy_id =
            arkret_wire::PolicyId::new(format!("ak:policy:{}", uuid::Uuid::now_v7())).unwrap();
        successor.supersedes_id = Some(self.policy.policy_id.clone());
        successor.policy_revision += 1;
        successor.methods.clear();
        self.policy = Self::publish(
            &PgPersistenceStore::new(pool),
            &mut self.pcr,
            &self.policy,
            successor,
        )
        .await;
    }
}

use super::{Arc, KeyBackupService, PersistenceKeyBackups, Value};

pub(super) fn service(pool: PgPool) -> KeyBackupService {
    KeyBackupService::new(Arc::new(PersistenceKeyBackups(Arc::new(
        PgPersistenceStore::new(pool),
    ))))
}

pub(super) fn policy_payload(
    pcr: &pcr_genesis::PcrGenesisFixture,
    previous: &RecoveryPolicy,
    policy: &RecoveryPolicy,
) -> Value {
    use arkret_wire::{EndpointAuthorityMethod, EndpointAuthorityProof, RecoveryPolicyCert};
    let founding: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&pcr.history.events[1].payload).unwrap())
            .unwrap();
    let initial = founding.account_generation_certificate.unwrap();
    let mut cert = RecoveryPolicyCert {
        account_id: policy.account_id.clone(),
        // This fixture signs either with the founding device or its single
        // post-recovery successor.
        device_generation: initial.device_generation
            + u64::from(
                policy.signature_proof.verification_method
                    != pcr.history.device_verification_method,
            ),
        previous_policy_digest: Hash::new(
            arkret_canonical::canonical_sha256(&previous.endpoint_projection().unwrap()).unwrap(),
        )
        .unwrap(),
        policy: policy.endpoint_projection().unwrap(),
        authority_proof: EndpointAuthorityProof {
            method: EndpointAuthorityMethod::DidRoot,
            signer_kids: initial.authority_proof.signer_kids,
            device_witnesses: vec![],
            recovery_service_audience: None,
            signatures: vec![],
        },
        republication_device_approval: None,
    };
    let input = arkret_signatures::endpoint_auth::recovery_policy_certificate_input(&cert).unwrap();
    cert.authority_proof.signatures.push(
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(
                &device_authorization_history::DeviceHistoryFixtureOptions::default().root_seed,
            )
            .sign(&input)
            .to_bytes(),
        ))
        .unwrap(),
    );
    json!({"policy_id":policy.policy_id, "value":policy,"recovery_policy_certificate":cert})
}

fn root_package() -> KeyBackup {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
    ))
    .unwrap();
    let mut package: KeyBackup =
        serde_json::from_value(fixture["root_backup"]["envelope"].clone()).unwrap();
    package.backup_id = fresh_id();
    package.series_id = BackupSeriesId::new(package.backup_id.as_str().replacen(
        "ak:backup:",
        "ak:backup_series:",
        1,
    ))
    .unwrap();
    package.validate().unwrap();
    package
}

fn fresh_id() -> BackupId {
    BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7())).unwrap()
}

pub(super) fn fresh_deposit(previous: &KeyBackup) -> KeyBackup {
    let mut next = previous.clone();
    next.backup_id = fresh_id();
    next.series_id = BackupSeriesId::new(next.backup_id.as_str().replacen(
        "ak:backup:",
        "ak:backup_series:",
        1,
    ))
    .unwrap();
    sign(&mut next);
    next
}

pub(super) async fn put(
    service: &KeyBackupService,
    package: &KeyBackup,
) -> crate::ServiceResult<()> {
    service
        .store_backup(
            package.backup_id.to_string(),
            serde_json::to_value(package).unwrap(),
            None,
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn root_package_identity_is_immutable_and_exact_retry_survives_reopen() {
    let database = database().await;
    let store = service(database.pool());
    let fixture = RootFixture::new(database.pool()).await;
    let original = fixture.package;
    put(&store, &original).await.unwrap();
    put(&store, &original).await.unwrap();
    let mut changed = original.clone();
    changed.contents[0].root_ref =
        Some(arkret_wire::Sha256Digest::new(format!("sha256:{}", "7".repeat(64))).unwrap());
    sign(&mut changed);
    let error = put(&store, &changed).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::DuplicateConflict)
    );
    let reopened = service(database.pool());
    assert_eq!(
        reopened.backup(original.backup_id.as_str()).await.unwrap(),
        Some(serde_json::to_value(&original).unwrap())
    );
    put(&reopened, &original).await.unwrap();
}

#[tokio::test]
async fn concurrent_deposits_return_the_same_recipient_winner() {
    let database = database().await;
    let store = service(database.pool());
    let fixture = RootFixture::new(database.pool()).await;
    let left = fixture.package;
    let right = fresh_deposit(&left);
    let (a, b) = tokio::join!(
        store.store_backup(left.backup_id.to_string(), json!(left), None),
        store.store_backup(right.backup_id.to_string(), json!(right), None)
    );
    let winner = a.unwrap();
    assert_eq!(winner, b.unwrap());
    assert!(winner == left || winner == right);
    let loser = if winner == left { right } else { left };
    assert!(
        store
            .backup(loser.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn another_subject_cannot_rebind_an_existing_backup_identity() {
    let database = database().await;
    let store = service(database.pool());
    let fixture = RootFixture::new(database.pool()).await;
    let original = fixture.package;
    put(&store, &original).await.unwrap();
    let mut other = RootFixture::new(database.pool()).await.package;
    other.backup_id = original.backup_id.clone();
    other.series_id = original.series_id.clone();
    sign(&mut other);
    let error = put(&store, &other).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::DuplicateConflict)
    );
    assert_eq!(
        store.backup(original.backup_id.as_str()).await.unwrap(),
        Some(serde_json::to_value(original).unwrap())
    );
}

#[tokio::test]
async fn unadmitted_writer_and_forged_native_signature_leave_no_root_package() {
    let database = database().await;
    let store = service(database.pool());
    let unadmitted = root_package();
    let error = put(&store, &unadmitted).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::DeviceUnauthorized)
    );
    assert!(
        store
            .backup(unadmitted.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    let fixture = RootFixture::new(database.pool()).await;
    let mut forged = fixture.package;
    forged.signature_proof.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([7; 64])).unwrap();
    let error = put(&store, &forged).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::SignatureInvalid)
    );
    assert!(
        store
            .backup(forged.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn policy_revocation_after_preparation_rejects_new_root_and_keeps_old_original() {
    let database = database().await;
    let store = service(database.pool());
    let mut fixture = RootFixture::new(database.pool()).await;
    put(&store, &fixture.package).await.unwrap();
    let prepared = fresh_deposit(&fixture.package);
    fixture.revoke_recipient(database.pool()).await;
    let error = put(&store, &prepared).await.unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::RecoveryPolicyMismatch)
    );
    assert!(
        store
            .backup(prepared.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .backup(fixture.package.backup_id.as_str())
            .await
            .unwrap(),
        Some(serde_json::to_value(&fixture.package).unwrap())
    );
}

#[tokio::test]
async fn wrong_generation_authorization_or_pcr_cannot_replace_a_deposit() {
    use coland_storage::ConflictCode;
    let database = database().await;
    let store = service(database.pool());
    let fixture = RootFixture::new(database.pool()).await;
    let foreign = RootFixture::new(database.pool()).await;
    put(&store, &fixture.package).await.unwrap();
    let valid = fresh_deposit(&fixture.package);
    for (case, expected) in [
        ("generation", ConflictCode::BackupRevisionStale),
        ("authorization", ConflictCode::SignatureInvalid),
        ("pcr", ConflictCode::BackupRevisionStale),
    ] {
        let mut wrong = valid.clone();
        match case {
            "generation" => {
                wrong
                    .source_commit_ref
                    .as_mut()
                    .unwrap()
                    .device_generation_ref += 1
            }
            "authorization" => {
                wrong.signature_proof.device_authorize_event_id = foreign
                    .package
                    .signature_proof
                    .device_authorize_event_id
                    .clone()
            }
            _ => wrong.source_commit_ref = foreign.package.source_commit_ref.clone(),
        }
        sign(&mut wrong);
        let error = put(&store, &wrong).await.unwrap_err();
        assert_eq!(error.conflict_code(), Some(expected), "{case}");
        assert!(
            store
                .backup(valid.backup_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut wrong = valid.clone();
    wrong.ciphertext_digest = Hash::new(format!("sha256:{}", "6".repeat(64))).unwrap();
    assert!(wrong.signing_payload_bytes().is_err());
    assert!(serde_json::to_value(&wrong).is_err());
    assert!(
        store
            .backup(valid.backup_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    put(&store, &valid).await.unwrap();
}

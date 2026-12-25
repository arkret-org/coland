//! Encrypted key-backup CRUD.

use arkret_canonical::Timestamp;
use arkret_identifiers::{BackupId, EventId};
use arkret_models_crypto::{
    AccountKeyBackupUnlockProof, BackupKind, KeyBackup, KeyBackupKdfName, KeyBackupRecipientMethod,
    KeysBackupsEraseRequestBody, KeysBackupsUnlockRequestBody, RecoveryPolicy,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use ed25519_dalek::Signature;
use salvo::extract::{JsonBody, PathParam, QueryParam};
use salvo::prelude::*;
use serde_json::{Value, json};

use super::append_audit_log;
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::{KeyBackupPutStatus, KeysBackupsPage, KeysBackupsReplaceResponseBody};

mod delete;
mod handlers;
mod listing;
fn storage_error(error: coland_storage::PersistenceError) -> AppError {
    use coland_storage::ConflictCode;
    if let coland_storage::PersistenceError::SchemaViolation(detail) = &error {
        return crate::app_error!(SchemaViolation, detail.clone());
    }
    match error.conflict_code() {
        Some(ConflictCode::RecipientQueueAtCapacity) => {
            crate::app_error!(QuotaExceeded, error.to_string())
        }
        Some(ConflictCode::CapabilityDenied) => {
            crate::app_error!(CapabilityDenied, error.to_string())
        }
        Some(ConflictCode::RealmFrozen) => crate::app_error!(FailedPrecondition, error.to_string()),
        Some(ConflictCode::EpochUpdateRequired) => {
            crate::app_error!(FailedPrecondition, error.to_string())
                .with_reason_code(arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED)
        }
        Some(ConflictCode::SeriesChainBroken) => {
            crate::app_error!(FailedPrecondition, error.to_string())
                .with_reason_code(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN)
        }
        Some(ConflictCode::SeriesSeqNotMonotonic) => {
            crate::app_error!(FailedPrecondition, error.to_string())
                .with_reason_code(arkret_wire::ReasonCode::SERIES_SEQ_NOT_MONOTONIC)
        }
        Some(ConflictCode::SeriesPredecessorNotFound) => {
            crate::app_error!(FailedPrecondition, error.to_string())
                .with_reason_code(arkret_wire::ReasonCode::SERIES_PREDECESSOR_NOT_FOUND)
        }
        Some(ConflictCode::DuplicateConflict) => {
            crate::app_error!(DuplicateConflict, error.to_string())
        }
        Some(ConflictCode::SchemaViolation) => {
            crate::app_error!(SchemaViolation, error.to_string())
        }
        Some(ConflictCode::SignatureInvalid) => {
            crate::app_error!(SignatureInvalid, error.to_string())
        }
        Some(ConflictCode::DeviceUnauthorized) => {
            crate::app_error!(EndpointRevokedOrFenced, error.to_string())
        }
        Some(ConflictCode::DeviceGenerationFenced) => {
            crate::app_error!(EndpointRevokedOrFenced, error.to_string())
        }
        Some(ConflictCode::DeviceRevoked) => {
            crate::app_error!(EndpointRevokedOrFenced, error.to_string())
        }
        Some(ConflictCode::FailedPrecondition) => {
            crate::app_error!(FailedPrecondition, error.to_string())
        }
        Some(ConflictCode::TemporarilyUnavailable) => {
            crate::app_error!(TemporarilyUnavailable, error.to_string())
        }
        _ => AppError::internal(error.to_string()),
    }
}
mod sidecar;
mod unlock;
mod validation;

use delete::*;
use handlers::*;
use listing::*;
use unlock::*;
use validation::*;

pub(super) fn protocol_router() -> Router {
    Router::new()
        .push(Router::with_path("keys/backups/{backup_id}").put(put_key_backup))
        .push(Router::with_path("keys/backups/erase").post(delete_key_backup))
        .push(
            // key-management.md §7.8.1 step 1: the server mints every freshness
            // value for a high-risk delete. Without this endpoint the deletion command
            // below has nothing valid to consume.
            Router::with_path("keys/backups/{backup_id}/delete-challenges")
                .post(issue_key_backup_delete_challenge),
        )
        .push(Router::with_path("keys/backups/{backup_id}/unlock").post(unlock_key_backup))
        .push(
            Router::with_path("keys/backups/{backup_id}/unlock-challenges")
                .post(issue_key_backup_unlock_challenge),
        )
        .push(Router::with_path("keys/backups").get(list_key_backups))
}

pub(crate) fn admin_router() -> Router {
    Router::with_path("key-backups").get(list_key_backups_admin)
}

fn local_backup_actor(
    state: &AppState,
    principal_id: &str,
) -> Result<arkret_wire::ActorId, AppError> {
    Ok(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(principal_id.to_owned()).map_err(|error| {
            AppError::capability_denied(format!("invalid account principal: {error}"))
        })?,
        state.service_core_id(),
    )))
}

fn backup_actor_matches(backup: &Value, actor_id: &arkret_wire::ActorId) -> bool {
    backup
        .get("actor_id")
        .cloned()
        .and_then(|value| serde_json::from_value::<arkret_wire::ActorId>(value).ok())
        .is_some_and(|owner| &owner == actor_id)
}

pub(crate) async fn recovery_unlock_manifest(
    state: &AppState,
    account: &arkret_wire::AccountId,
) -> Result<Value, AppError> {
    let basis = state
        .key_backups()
        .confirmed_active_series_basis(account)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| AppError::internal("confirmed PCR pointer basis is absent"))?;
    let pointers = basis.state;
    let actor = arkret_wire::ActorId::account(account.clone()).to_string();
    let query = coland_services::identity::KeyBackupListQuery {
        actor_id: actor.clone(),
        backup_kind: None,
        series_id: None,
        after: None,
        limit: 1,
    };
    let revision = state
        .key_backups()
        .list_page(&query)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .revision;
    let backups = state
        .key_backups()
        .backups_for_actor(&actor)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    let mut manifest = Vec::new();
    for backup in backups {
        let typed: KeyBackup = serde_json::from_value(backup.clone())
            .map_err(|error| AppError::internal(error.to_string()))?;
        let selected = match typed.backup_kind {
            BackupKind::SecretStorage => {
                pointers.secret_storage.series_id() == Some(&typed.series_id)
            }
            BackupKind::ContentEpochRootDeposit => true,
        };
        // Controller deposits require the independent current-device
        // history gate and cannot be unlocked by a replacement candidate.
        if selected
            && backup
                .pointer("/signature_proof/agent_authorization_event_id")
                .is_none()
            && backup
                .get("expires_at")
                .and_then(Value::as_str)
                .is_none_or(|time| {
                    time.parse::<arkret_canonical::Timestamp>()
                        .is_ok_and(|time| time > arkret_canonical::Timestamp::now())
                })
        {
            manifest.push(backup);
        }
    }
    if revision
        != state
            .key_backups()
            .list_page(&query)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .revision
    {
        return Err(AppError::conflict(
            "backup manifest changed during verification",
        ));
    }
    // Freeze the confirmed Account Authority basis from the current active-series
    // projection. This is the response DTO's authority_commit_id, separate from
    // the signed active-series payload's source_commit_ref (§7.6.1).
    // The revision below detects changes to the backup set itself.
    let frozen = json!({
        "backups": manifest,
        "revision": revision,
        "actor_id": actor,
        "realm_id": pointers.control_realm_id,
        "authority_commit_id": pointers.authority_commit_id,
        "committed_ref": basis.committed_ref,
    });
    Ok(frozen)
}
#[cfg(test)]
mod tests {
    use arkret_identifiers::DidCoreId;
    use coland_http::error::ErrorCode;
    use serde_json::json;

    use super::*;

    const ACTOR: &str = "ak:did_core:web:alice.example";
    const BACKUP_ID: &str = "ak:backup:01964137-0000-7000-8000-000000000001";
    const DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000001";

    fn backup_account_actor(principal_id: &str) -> arkret_wire::ActorId {
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new(principal_id.to_owned()).unwrap(),
            crate::test_event::station_id(),
        ))
    }

    fn validate_key_backup_body(
        backup_id: &str,
        actor_id: &str,
        body: &Value,
    ) -> Result<(), AppError> {
        let typed_backup_id = BackupId::new(backup_id.to_owned()).map_err(|error| {
            AppError::param_invalid(format!(
                "backup_id must be a ak:backup:<uuidv7> typed id: {error}"
            ))
        })?;
        let backup = typed_key_backup_body(body)?;
        validate_key_backup_body_typed(&typed_backup_id, &backup_account_actor(actor_id), &backup)
    }

    fn typed_key_backup_body(body: &Value) -> Result<KeyBackup, AppError> {
        serde_json::from_value(body.clone()).map_err(|error| {
            schema_error(format!(
                "key backup payload failed SDK type validation: {error}"
            ))
        })
    }

    #[test]
    fn key_backup_ciphertext_digest_uses_decoded_bytes() {
        let mut body = key_backup_body("secret_storage", passphrase_encryption());
        let backup = typed_key_backup_body(&body).unwrap();
        validate_key_backup_ciphertext_digest_typed(&backup).unwrap();
        assert_eq!(
            backup.ciphertext_digest.as_str(),
            arkret_canonical::sha256_digest([0, 0, 0])
        );
        body["ciphertext"] = json!("AAAB");
        let changed = typed_key_backup_body(&body).unwrap();
        assert_eq!(
            changed.ciphertext_digest.as_str(),
            arkret_canonical::sha256_digest([0, 0, 1])
        );
        assert_ne!(backup.ciphertext_digest, changed.ciphertext_digest);
        for supplied in [
            arkret_canonical::blake3_digest([0, 0, 1]),
            arkret_canonical::sha256_digest([0, 0, 1]),
        ] {
            body["ciphertext_digest"] = json!(supplied);
            assert!(typed_key_backup_body(&body).is_err());
        }
    }

    #[test]
    fn key_backup_signer_must_be_the_session_device() {
        let body = key_backup_body("secret_storage", passphrase_encryption());
        let backup = typed_key_backup_body(&body).unwrap();
        validate_key_backup_session_device(&backup, DEVICE_ID).unwrap();
        assert!(
            validate_key_backup_session_device(
                &backup,
                "ak:device:01964137-0000-7000-8000-000000000002"
            )
            .is_err()
        );
    }

    fn key_backup_body(backup_kind: &str, encryption: Value) -> Value {
        let mut body = json!({
            "backup_id": BACKUP_ID,
            "actor_id": backup_account_actor(ACTOR),
            "device_id": DEVICE_ID,
            "backup_version": "kb_1",
            "created_at": "2026-05-30T00:00:00.000Z",
            "series_id": "ak:backup_series:01964137-0000-7000-8000-000000000001",
            "series_sequence": 0,
            "encryption": encryption,
            "contents": [{
                "item_kind": "recovery_key_share",
                "secret_key": "test-secret"
            }],
            "ciphertext": "AAAA",
            "signature_proof": {
                "device_id": DEVICE_ID,
                "verification_method": "did:web:alice.example#device",
                "signature_algorithm": "Ed25519",
                "signature": "c2lnbmF0dXJl",
                "device_authorize_event_id": "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD"
            }
        });
        if backup_kind != "secret_storage" {
            body["backup_kind"] = json!(backup_kind);
        }
        if body["encryption"]["recipient_kind"].as_str() == Some("passphrase_kdf") {
            body["encryption"]["key_commitment"] =
                json!("sha256:2222222222222222222222222222222222222222222222222222222222222222");
        }
        if body["encryption"]["recipient_kind"].as_str() == Some("recovery_public_key") {
            body["recovery_policy_ref"] = json!({
                "policy_id": "ak:policy:01964137-0000-7000-8000-000000000001",
                "policy_revision": 1
            });
        }
        body
    }

    fn passphrase_encryption() -> Value {
        json!({
            "recipient_kind": "passphrase_kdf",
            "kdf": {
                "name": "argon2id",
                "salt": "MDAwMDAwMDAwMDAwMDAwMA",
                "parameters": {
                    "memory_kib": 65_536,
                    "iterations": 3,
                    "parallelism": 1
                }
            },
            "aead": {
                "name": "xchacha20_poly1305",
                "aead_profile": "ak.aead.xchacha20_poly1305.v1",
                "nonce": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
                "nonce_salt": "MDAwMDAwMDAwMDAwMDAwMA"
            }
        })
    }

    fn secret_storage_key_encryption() -> Value {
        json!({
            "recipient_kind": "secret_storage_key",
            "recipient_key_ref": "mls_group_secrets_backup_key",
            "aead": {
                "name": "xchacha20_poly1305",
                "aead_profile": "ak.aead.xchacha20_poly1305.v1",
                "nonce": "nonce"
            }
        })
    }

    fn recovery_public_key_encryption() -> Value {
        json!({
            "recipient_kind": "recovery_public_key",
            "recipient_key_ref": "did:web:alice.example#recovery",
            "aead": {
                // Absent hpke_suite selector denotes the v1 default-MUST HPKE suite
                // ak.hpke_x25519_aead_chacha20poly1305.v1, whose AEAD is chacha20_poly1305.
                "name": "chacha20_poly1305",
                "aead_profile": "ak.aead.chacha20_poly1305.v1",
                "enc": arkret_canonical::base64url_encode([0x11; 32])
            }
        })
    }

    #[test]
    fn recovery_public_key_requires_enc() {
        let mut enc = recovery_public_key_encryption();
        enc["aead"].as_object_mut().unwrap().remove("enc");
        let body = key_backup_body("secret_storage", enc);
        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("recovery_public_key without aead.enc must be rejected");
        assert!(err.message.contains("enc"));
    }

    #[test]
    fn recovery_public_key_rejects_unregistered_hpke_suite_schema_violation() {
        let mut enc = recovery_public_key_encryption();
        enc["aead"]["name"] = json!("aes_256_gcm");
        enc["aead"].as_object_mut().unwrap().remove("aead_profile");
        enc["hpke_suite"] = json!("ak.hpke_x25519_aead_aes256gcm.v1");
        let mut body = key_backup_body("secret_storage", enc);
        validate_key_backup_body(BACKUP_ID, ACTOR, &body).unwrap();

        body["encryption"]["hpke_suite"] = json!("ak.hpke_p256_aead_aes256gcm.v1");
        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body).unwrap_err();
        assert_eq!(err.code, ErrorCode::SchemaViolation);
    }

    #[test]
    fn auth_data_rejects_missing_device_trust_anchor() {
        let mut body = key_backup_body("secret_storage", passphrase_encryption());
        body["signature_proof"]
            .as_object_mut()
            .unwrap()
            .remove("device_authorize_event_id");

        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("key backup signature_proof must have a device trust anchor");
        assert_eq!(err.code, ErrorCode::SchemaViolation);
        assert!(
            err.message
                .contains("select exactly one native Device or Agent author")
        );
    }

    #[test]
    fn passphrase_kdf_requires_nonce_salt_and_key_commitment() {
        // Drop nonce_salt -> reject.
        let mut enc = passphrase_encryption();
        enc["aead"].as_object_mut().unwrap().remove("nonce_salt");
        let body = key_backup_body("secret_storage", enc);
        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("passphrase_kdf without nonce_salt must be rejected");
        assert!(err.message.contains("inconsistent encryption fields"));

        // Drop key_commitment -> reject.
        let mut body2 = key_backup_body("secret_storage", passphrase_encryption());
        body2["encryption"]
            .as_object_mut()
            .unwrap()
            .remove("key_commitment");
        let err2 = validate_key_backup_body(BACKUP_ID, ACTOR, &body2)
            .expect_err("passphrase_kdf without key_commitment must be rejected");
        assert!(err2.message.contains("inconsistent encryption fields"));
    }

    #[test]
    fn unsupported_recipient_method_is_rejected() {
        let mut encryption = passphrase_encryption();
        encryption["recipient_kind"] = json!("unknown_magic_key");
        let body = key_backup_body("secret_storage", encryption);

        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("unknown recipient methods must not pass schema validation");
        assert_eq!(err.code, ErrorCode::SchemaViolation);
        assert!(err.message.contains("unknown_magic_key"));
    }

    #[test]
    fn passphrase_kdf_still_requires_kdf_metadata() {
        let mut encryption = passphrase_encryption();
        encryption.as_object_mut().unwrap().remove("kdf");
        let body = key_backup_body("secret_storage", encryption);

        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("passphrase_kdf without kdf metadata is invalid");
        assert_eq!(err.code, ErrorCode::SchemaViolation);
        // The SDK encryption type validation gate fires first and rejects the
        // missing kdf ("passphrase_kdf requires `kdf`") before coland's domain check.
        assert!(err.message.contains("kdf"));
    }

    #[test]
    fn secret_storage_rejects_plaintext_fields() {
        let mut body = key_backup_body("secret_storage", secret_storage_key_encryption());
        body["plaintext"] = json!("raw group state");

        let err = validate_key_backup_body(BACKUP_ID, ACTOR, &body)
            .expect_err("coland must store only opaque backup ciphertext");
        assert_eq!(err.code, ErrorCode::SchemaViolation);
    }

    #[test]
    fn duplicate_backup_id_rejects_cross_actor_overwrite() {
        let existing = json!({
            "backup_id": BACKUP_ID,
            "actor_id": backup_account_actor("ak:did_core:web:bob.example")
        });

        let err =
            key_backup_idempotent_retry(Some(&existing), &backup_account_actor(ACTOR), &existing)
                .expect_err("other actor must not overwrite backup_id");

        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        assert_eq!(
            err.http_status(),
            coland_http::error::error_http_status(err.code)
        );
    }

    #[test]
    fn duplicate_backup_id_accepts_same_actor_retry() {
        let existing = json!({
            "backup_id": BACKUP_ID,
            "actor_id": backup_account_actor(ACTOR)
        });

        let duplicate =
            key_backup_idempotent_retry(Some(&existing), &backup_account_actor(ACTOR), &existing)
                .expect("same actor idempotent retry is allowed");

        assert!(duplicate);
    }

    #[test]
    fn duplicate_backup_id_rejects_same_principal_at_another_station() {
        let owner = backup_account_actor(ACTOR);
        let other_account = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new(ACTOR.to_owned()).unwrap(),
            DidCoreId::new("ak:did_core:web:other-station.example".to_owned()).unwrap(),
        ));
        let existing = json!({"backup_id": BACKUP_ID, "actor_id": owner});
        assert!(!backup_actor_matches(&existing, &other_account));
        let error = key_backup_idempotent_retry(Some(&existing), &other_account, &existing)
            .expect_err("Station change creates a distinct account, not an overwrite authority");
        assert_eq!(error.code, ErrorCode::CapabilityDenied);
    }

    #[test]
    fn duplicate_backup_id_rejects_different_content() {
        let existing = json!({
            "backup_id": BACKUP_ID,
            "actor_id": backup_account_actor(ACTOR),
            "ciphertext": "first"
        });
        let incoming = json!({
            "backup_id": BACKUP_ID,
            "actor_id": backup_account_actor(ACTOR),
            "ciphertext": "second"
        });

        let err =
            key_backup_idempotent_retry(Some(&existing), &backup_account_actor(ACTOR), &incoming)
                .expect_err("same id with different content must conflict");

        assert_eq!(err.code, ErrorCode::DuplicateConflict);
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
    }

    fn delete_challenge_fixture() -> arkret_models_crypto::KeysBackupsDeleteChallenge {
        arkret_models_crypto::KeysBackupsDeleteChallenge {
            challenge_token: arkret_wire::Base64UrlString::new("AQEBAQEBAQEBAQEBAQEBAQ").unwrap(),
            challenge: arkret_wire::Base64UrlString::new(
                "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio",
            )
            .unwrap(),
            operation: "ak.self.keys.backup.command.erase.v1".to_owned(),
            account_id: arkret_wire::AccountId::new(
                DidCoreId::new(ACTOR.to_owned()).unwrap(),
                DidCoreId::new("ak:did_core:web:coland.test".to_owned()).unwrap(),
            ),
            backup_id: BackupId::new(BACKUP_ID.to_owned()).unwrap(),
            tail_backup_id: BackupId::new(BACKUP_ID.to_owned()).unwrap(),
            policy_authority_commit_ref: Some(
                arkret_wire::StreamCommitId::new(
                    "ak:stream_commit:AaqYRIvfU1dlhNUwPI738fd8hrfVhnXOuhoGWViFf258",
                )
                .unwrap(),
            ),
            root_authority_commit_ref: arkret_wire::StreamCommitId::new(
                "ak:stream_commit:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
            )
            .unwrap(),
            active_series_id: arkret_wire::BackupSeriesId::new(
                "ak:backup_series:01964137-0000-7000-8000-000000000001",
            )
            .unwrap(),
            series_pointer_revision: 1,
            series_tail_mutation_revision: 2,
            audience: arkret_wire::NonEmptyString::new("https://coland.test").unwrap(),
            service_id: DidCoreId::new("ak:did_core:web:coland.test".to_owned()).unwrap(),
            request_id: arkret_wire::RequestId::new(
                "ak:request:01964137-0000-7000-8000-000000000002",
            )
            .unwrap(),
            issued_at: "2026-08-01T00:00:00.000Z".parse().unwrap(),
            expires_at: "2026-08-01T00:05:00.000Z".parse().unwrap(),
        }
    }

    #[test]
    fn delete_challenge_uses_one_canonical_32_byte_value_and_rejects_legacy_nonce() {
        let challenge = delete_challenge_fixture();
        challenge.validate_at(challenge.issued_at).unwrap();
        let original = serde_json::to_value(&challenge).unwrap();
        for (field, value) in [
            ("nonce", json!("legacy-extra")),
            ("challenge", json!("A".repeat(42) + "B")),
            ("challenge", json!("A".repeat(44))),
            ("challenge", json!("A".repeat(42) + "=")),
            (
                "tail_backup_id",
                json!("ak:backup:01964137-0000-7000-8000-000000000099"),
            ),
            ("series_pointer_revision", json!("0")),
            (
                "expires_at",
                json!(arkret_canonical::format_timestamp_canonical(
                    challenge.issued_at
                        + jiff::SignedDuration::from_secs(300)
                        + jiff::SignedDuration::from_millis(1)
                )),
            ),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            if let Ok(changed) =
                serde_json::from_value::<arkret_models_crypto::KeysBackupsDeleteChallenge>(changed)
            {
                assert!(changed.validate_at(challenge.issued_at).is_err(), "{field}");
            }
        }
        let bytes = arkret_canonical::base64url_decode(challenge.challenge.as_str()).unwrap();
        assert_eq!(bytes, vec![42; 32]);
        assert_eq!(
            arkret_canonical::base64url_encode(&bytes),
            challenge.challenge.as_str()
        );
    }

    /// §7.8.1 step 2: the transcript's key set is fixed, includes all six
    /// frozen authority/revision anchors, and encodes an absent `reason` as
    /// JSON `null` rather than omitting it.
    #[test]
    fn delete_intent_transcript_has_the_fixed_key_set_and_null_reason() {
        let challenge = delete_challenge_fixture();
        let transcript = challenge.delete_intent_transcript_for_did_root(None);
        let object = transcript.as_object().expect("transcript is an object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "account_id",
                "active_series_id",
                "audience",
                "authority_branch",
                "backup_id",
                "challenge",
                "challenge_token",
                "context",
                "expires_at",
                "issued_at",
                "operation",
                "policy_authority_commit_ref",
                "reason",
                "request_id",
                "root_authority_commit_ref",
                "series_pointer_revision",
                "series_tail_mutation_revision",
                "service_id",
                "tail_backup_id",
            ]
        );
        assert_eq!(
            object["context"],
            arkret_wire::ProofContextId::KEY_BACKUP_DELETE_PROOF_V1
        );
        assert_eq!(object["authority_branch"], "did_root");
        assert_eq!(object["operation"], "ak.self.keys.backup.command.erase.v1");
        assert!(
            object["reason"].is_null(),
            "an absent reason MUST be encoded as JSON null, not omitted"
        );
    }

    /// §7.8.1 step 5: tampering with any transcript field (including any of the
    /// six frozen anchors) MUST change the delete-intent digest.
    #[test]
    fn tampering_any_transcript_field_changes_the_delete_intent_digest() {
        let base = delete_challenge_fixture();
        let baseline = base.delete_intent_digest(None).expect("digest");

        // `reason` is signed, so adding one moves the digest.
        assert_ne!(
            baseline,
            base.delete_intent_digest(Some("device lost"))
                .expect("digest")
        );

        let mut tampered_backup = base.clone();
        let other_backup =
            BackupId::new("ak:backup:01964137-0000-7000-8000-000000000099".to_owned()).unwrap();
        tampered_backup.backup_id = other_backup.clone();
        tampered_backup.tail_backup_id = other_backup;
        assert_ne!(
            baseline,
            tampered_backup.delete_intent_digest(None).unwrap()
        );

        let mut tampered_policy = base.clone();
        tampered_policy.policy_authority_commit_ref = None;
        assert_ne!(
            baseline,
            tampered_policy.delete_intent_digest(None).unwrap()
        );

        let mut tampered_root = base.clone();
        tampered_root.root_authority_commit_ref = arkret_wire::StreamCommitId::new(
            "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        )
        .unwrap();
        assert_ne!(baseline, tampered_root.delete_intent_digest(None).unwrap());

        let mut tampered_pointer_rev = base.clone();
        tampered_pointer_rev.series_pointer_revision = 2;
        assert_ne!(
            baseline,
            tampered_pointer_rev.delete_intent_digest(None).unwrap()
        );

        let mut tampered_tail_rev = base.clone();
        tampered_tail_rev.series_tail_mutation_revision = 3;
        assert_ne!(
            baseline,
            tampered_tail_rev.delete_intent_digest(None).unwrap()
        );

        let mut tampered_audience = base.clone();
        tampered_audience.audience = arkret_wire::NonEmptyString::new("https://evil.test").unwrap();
        assert_ne!(
            baseline,
            tampered_audience.delete_intent_digest(None).unwrap()
        );

        let mut tampered_challenge = base.clone();
        tampered_challenge.challenge =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([43; 32]))
                .unwrap();
        assert_ne!(
            baseline,
            tampered_challenge.delete_intent_digest(None).unwrap()
        );

        let mut tampered_service = base.clone();
        tampered_service.service_id =
            DidCoreId::new("ak:did_core:web:other.test".to_owned()).unwrap();
        assert!(tampered_service.delete_intent_digest(None).is_err());
        tampered_service.account_id.station_id = tampered_service.service_id.clone();
        assert_ne!(
            baseline,
            tampered_service.delete_intent_digest(None).unwrap()
        );

        // The freshness window is signed too, so a replayed challenge cannot be
        // re-dated into a fresh one.
        let mut tampered_window = base;
        tampered_window.expires_at = "2026-08-01T01:00:00.000Z".parse().unwrap();
        assert!(tampered_window.delete_intent_digest(None).is_err());
        tampered_window.expires_at =
            tampered_window.issued_at + jiff::SignedDuration::from_secs(299);
        assert_ne!(
            baseline,
            tampered_window.delete_intent_digest(None).unwrap()
        );
    }

    // ── §7.6 genesis-envelope shape ──────────────────────────────────────

    #[test]
    fn genesis_envelope_rejects_supersedes() {
        let body = key_backup_body("secret_storage", passphrase_encryption());
        let mut with_supersedes = body.clone();
        with_supersedes["supersedes_id"] = json!("ak:backup:01964137-0000-7000-8000-0000000000ff");
        assert!(typed_key_backup_body(&with_supersedes).is_err());

        let mut backup = typed_key_backup_body(&body).expect("typed key backup");
        backup.supersedes_id = Some(
            BackupId::new("ak:backup:01964137-0000-7000-8000-0000000000ff".to_owned()).unwrap(),
        );
        let err = validate_series_genesis_shape_typed(&backup)
            .expect_err("genesis envelope carrying `supersedes_id` must be series_chain_broken");
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
        assert_eq!(
            err.reason_code.as_deref(),
            Some(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN)
        );
        assert!(err.message.contains("`supersedes_id`"));
    }

    #[test]
    fn genesis_envelope_rejects_supersedes_digest() {
        // Spec key-management.md §7.6 — genesis MUST NOT carry
        // `supersedes_digest` even when `supersedes` itself is absent.
        let body = key_backup_body("secret_storage", passphrase_encryption());
        let mut with_digest = body.clone();
        with_digest["supersedes_digest"] =
            json!("sha256:3333333333333333333333333333333333333333333333333333333333333333");
        assert!(typed_key_backup_body(&with_digest).is_err());

        let mut backup = typed_key_backup_body(&body).expect("typed key backup");
        backup.supersedes_digest = Some(
            arkret_wire::Hash::new(
                "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            )
            .unwrap(),
        );
        let err = validate_series_genesis_shape_typed(&backup).expect_err(
            "genesis envelope carrying `supersedes_digest` must be series_chain_broken",
        );
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
        assert_eq!(
            err.reason_code.as_deref(),
            Some(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN)
        );
        assert!(err.message.contains("supersedes_digest"));
    }

    #[test]
    fn genesis_envelope_rejects_null_predecessor_fields() {
        let body = key_backup_body("secret_storage", passphrase_encryption());
        validate_series_genesis_shape_typed(&typed_key_backup_body(&body).unwrap()).unwrap();
        for fields in [
            &["supersedes_id"][..],
            &["supersedes_digest"][..],
            &["supersedes_id", "supersedes_digest"][..],
        ] {
            let mut legacy = body.clone();
            for field in fields {
                legacy[*field] = Value::Null;
            }
            assert!(typed_key_backup_body(&legacy).is_err());
        }
    }

    // ── §7.8 download-quota clamp ────────────────────────────────────────

    #[test]
    fn download_limit_defaults_and_clamps_to_spec_range() {
        use coland_services::runtime_guards::{
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_DEFAULT, KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MAX,
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MIN,
        };

        // Unset → spec default (64).
        assert_eq!(
            coland_services::runtime_guards::clamp_key_backup_daily_download_limit(None),
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_DEFAULT
        );
        // In-range values are honored as-is.
        assert_eq!(
            coland_services::runtime_guards::clamp_key_backup_daily_download_limit(Some(100)),
            100
        );
        // Outside the spec-allowed [16, 256] range the value is clamped —
        // §7.8 forbids relaxing past the ceiling, and a sub-floor value
        // would break a single legitimate long-series restore.
        assert_eq!(
            coland_services::runtime_guards::clamp_key_backup_daily_download_limit(Some(1)),
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MIN
        );
        assert_eq!(
            coland_services::runtime_guards::clamp_key_backup_daily_download_limit(Some(100_000)),
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MAX
        );
    }
}

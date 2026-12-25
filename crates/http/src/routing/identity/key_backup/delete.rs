//! High-risk key-backup tail-delete authority (`key-management.md` §7.8 / §7.8.1).
//!
//! Online active-series tail erasure is a three-step protocol with zero
//! `RecoverySession` dependency:
//!
//! 1. An authenticated online active human device requests a delete challenge
//!    (`issue_key_backup_delete_challenge`). Under the shared series lock, the server verifies the
//!    target `backup_id` is the current tail of the active series and atomically freezes the 6
//!    authority/revision anchors (`tail_backup_id`, `policy_authority_commit_ref`,
//!    `root_authority_commit_ref`, `active_series_id`, `series_pointer_revision`,
//!    `series_tail_mutation_revision`) into a durable, single-use challenge (TTL <= 300 s).
//! 2. Every leaf proof in the selected `HighRiskAuthorityProof` branch signs the canonical JCS
//!    binding bytes over the branch-bound delete-intent transcript.
//! 3. After `(account_id, backup_id, request_id)` idempotency replay is checked first, the server
//!    verifies one of the four closed online branches (`recovery_unlock`, `device_quorum`,
//!    `did_root`, `trusted_recovery_service`), rechecks all frozen anchors and dual revisions under
//!    the series lock, deletes the tail envelope, advances `series_tail_mutation_revision`,
//!    consumes the challenge, and records the `204` idempotency outcome in one transaction.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_identity::W3cDidDocument;
use arkret_identity::principal_control::{
    DirectIdentityControlPurpose, native_identity_control_key_from_verified_selection,
};
use arkret_models_crypto::{
    BackupActiveSeriesPointer, HighRiskAuthorityProof, HighRiskDeviceQuorumSignature,
    HighRiskTrustedRecoveryServiceProofBody, KeysBackupsDeleteChallenge,
    KeysBackupsIssueDeleteChallengeRequestBody, RecoveryMethod, RecoveryPolicy,
};
use arkret_signatures::{PublicKeyMaterial, verify_ed25519_raw_transcript_signature};
use arkret_wire::{
    Base64UrlString, DeviceId, DidUrl, NonEmptyString, PayloadProof, ServiceOperationId,
    StreamCommitId,
};
use ed25519_dalek::VerifyingKey;
use jiff::SignedDuration;
use rand::RngExt as _;

use super::*;

/// Section 7.8.1 limits the TTL to 300 seconds.
pub(super) const DELETE_CHALLENGE_TTL_SECONDS: i64 = 300;

/// The operation every delete challenge and transcript is bound to.
pub(super) const KEY_BACKUP_DELETE_OPERATION: &str =
    ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1;

/// How long the `(account_id, backup_id, request_id)` terminal outcome is
/// replayable (§7.8.1 step 4). Matches the generic `Idempotency-Key` TTL.
pub(super) const KEY_BACKUP_DELETE_IDEMPOTENCY_TTL_SECONDS: i64 = 86_400;

/// Require an online authenticated active human device session. Agent runtime
/// sessions and candidate-device `recovery_session` grants are never eligible
/// to issue or consume an online backup tail-erase challenge.
pub(super) fn require_online_human_device_session(
    session: &coland_services::identity::SessionIdentityState,
) -> Result<&str, AppError> {
    if session.agent_session().is_some() {
        return Err(AppError::not_found("key backup unavailable"));
    }
    if session.session_grant.as_ref().is_some_and(|grant| {
        grant.credential_class
            == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
    }) {
        return Err(AppError::capability_denied(
            "key backup tail erase requires an active online human device session, not a recovery session grant",
        ));
    }
    session
        .human_device_id()
        .map(String::as_str)
        .ok_or_else(|| AppError::capability_denied("human device session required"))
}

/// The service origin a challenge is bound to.
fn service_audience(state: &AppState) -> Result<String, AppError> {
    let url = reqwest::Url::parse(&state.config().public_base_url)
        .map_err(|error| AppError::internal(format!("public_base_url is invalid: {error}")))?;
    let origin = url.origin().ascii_serialization();
    if origin == "null" {
        return Err(AppError::internal(
            "public_base_url has no origin for the key-backup delete challenge",
        ));
    }
    Ok(origin)
}

fn random_base64url(bytes: usize) -> Base64UrlString {
    let mut buffer = vec![0u8; bytes];
    rand::rng().fill(buffer.as_mut_slice());
    Base64UrlString::new(URL_SAFE_NO_PAD.encode(&buffer))
        .expect("base64url of random bytes is a valid Base64UrlString")
}

/// `POST /_arkret/self/keys/backups/{backup_id}/delete-challenges`.
///
/// Owning the backup is checked here rather than only at erase time so an
/// unrelated principal cannot use this endpoint to learn whether a backup id
/// exists.
#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.backup.delete_challenge.command.issue",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.keys.backup.delete_challenge.command.issue.v1")
)]
pub(super) async fn issue_key_backup_delete_challenge(
    aa: AuthArgs,
    backup_id: PathParam<String>,
    body: JsonBody<KeysBackupsIssueDeleteChallengeRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<KeysBackupsDeleteChallenge> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let _ = require_online_human_device_session(&session)?;
    let backup_id = backup_id.into_inner();
    let request_body = body.into_inner();
    request_body
        .validate()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    let request_id = request_body.request_id;
    if let Err(error) = require_owned_backup(state, &backup_id, &session.actor).await {
        // A successful delete removed the object. Consult only this caller's
        // existing outcome, without minting a second challenge or exposing
        // another account's object or request identity.
        if error.code == crate::error::ErrorCode::NotFound {
            let actor = local_backup_actor(state, &session.actor)?;
            let key = format!(
                "{KEY_BACKUP_DELETE_OPERATION}:{backup_id}:{}",
                request_id.as_str()
            );
            if state
                .jobs()
                .scoped_idempotency_record(&actor, "ak.self.keys.backup.command.erase", &key)
                .await
                .map_err(|e| AppError::internal(format!("delete outcome lookup failed: {e}")))?
                .is_some()
            {
                return Err(AppError::conflict("delete challenge already consumed"));
            }
        }
        return Err(error);
    }

    let principal_id =
        arkret_identifiers::DidCoreId::new(session.actor.clone()).map_err(|error| {
            AppError::capability_denied(format!("authenticated actor is not a valid DID: {error}"))
        })?;
    let typed_backup_id = BackupId::new(backup_id.clone())
        .map_err(|error| AppError::param_invalid(format!("backup_id is invalid: {error}")))?;
    let service_id = arkret_identifiers::DidCoreId::new(state.service_id().clone())
        .map_err(|error| AppError::internal(format!("service_id is not a valid DID: {error}")))?;
    let audience = NonEmptyString::new(service_audience(state)?)
        .map_err(|error| AppError::internal(format!("service audience is invalid: {error}")))?;
    let account_id = arkret_wire::AccountId::new(principal_id, state.service_core_id());

    let basis = state
        .key_backups()
        .confirmed_active_series_basis(&account_id)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| {
            super::unlock::backup_revision_stale("confirmed PCR pointer basis is absent")
        })?;
    let BackupActiveSeriesPointer::Active {
        active_series_id,
        series_pointer_revision,
        series_tail_mutation_revision,
        ..
    } = basis.state.secret_storage
    else {
        return Err(super::unlock::backup_revision_stale(
            "no active key backup series is selected",
        ));
    };
    let policy_authority_commit_ref = state
        .recovery_policies()
        .active_policy(&account_id)
        .await
        .map_err(|error| AppError::internal(format!("recovery policy lookup failed: {error}")))?
        .map(|policy| policy.acceptance_basis);

    let issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let challenge = KeysBackupsDeleteChallenge {
        challenge_token: random_base64url(16),
        // One exact 32-byte server challenge supplies all random freshness.
        challenge: random_base64url(32),
        operation: KEY_BACKUP_DELETE_OPERATION.to_owned(),
        account_id,
        backup_id: typed_backup_id.clone(),
        tail_backup_id: typed_backup_id,
        policy_authority_commit_ref,
        root_authority_commit_ref: basis.committed_ref.commit_id,
        active_series_id,
        series_pointer_revision,
        series_tail_mutation_revision,
        audience,
        service_id,
        request_id,
        issued_at,
        expires_at: issued_at + SignedDuration::from_secs(DELETE_CHALLENGE_TTL_SECONDS),
    };

    challenge
        .validate_at(issued_at)
        .map_err(|error| AppError::internal(error.to_string()))?;
    let record = coland_services::identity::KeyBackupDeleteChallengeRecord {
        challenge_token: challenge.challenge_token.as_str().to_owned(),
        account_id: challenge.account_id.clone(),
        backup_id: challenge.backup_id.as_str().to_owned(),
        request_id: challenge.request_id.as_str().to_owned(),
        challenge: serde_json::to_value(&challenge).map_err(|error| {
            AppError::internal(format!("delete challenge is not serializable: {error}"))
        })?,
        issued_at: challenge.issued_at,
        expires_at: challenge.expires_at,
        consumed_at: None,
    };
    let issued = state
        .key_backups()
        .issue_delete_challenge(record, issued_at)
        .await
        .map_err(|error| {
            if error.conflict_code() == Some(coland_storage::ConflictCode::DuplicateConflict) {
                return AppError::conflict("delete challenge is terminal; use a new request_id");
            }
            if error.conflict_code() == Some(coland_storage::ConflictCode::BackupRevisionStale) {
                return super::unlock::backup_revision_stale(
                    "backup is not the current active series tail",
                );
            }
            AppError::internal(format!("delete challenge could not be issued: {error}"))
        })?;
    // The store returns the *held* challenge when one is still valid for this
    // `(account_id, backup_id, request_id)`, so a retry of this call keeps
    // returning the challenge the client may already be signing.
    let issued: KeysBackupsDeleteChallenge =
        serde_json::from_value(issued.challenge).map_err(|error| {
            AppError::internal(format!("stored delete challenge is corrupt: {error}"))
        })?;
    issued
        .validate()
        .map_err(|error| AppError::internal(format!("stored delete challenge invalid: {error}")))?;
    json_ok(issued)
}

async fn require_owned_backup(
    state: &AppState,
    backup_id: &str,
    actor_id: &str,
) -> Result<Value, AppError> {
    let account_actor = local_backup_actor(state, actor_id)?;
    state
        .key_backups()
        .backup(backup_id)
        .await
        .map_err(|error| AppError::internal(format!("key backup lookup failed: {error}")))?
        .filter(|backup| backup_actor_matches(backup, &account_actor))
        .ok_or_else(|| AppError::not_found("key backup not found"))
}

/// `HighRiskAuthorityProof` is closed over the four registered online branches
/// (`recovery_unlock`, `device_quorum`, `did_root`, `trusted_recovery_service`);
/// an ordinary single current-device proof is never accepted here.
pub(super) struct PackageErase {
    pub request_id: arkret_wire::RequestId,
    pub challenge_token: Base64UrlString,
    pub reason: Option<arkret_wire::AuditReasonText>,
    pub proof: HighRiskAuthorityProof,
}

/// The verified challenge an erase command is authorized against.
pub(super) struct AuthorizedKeyBackupDelete {
    pub(super) challenge_token: String,
    pub(super) gate: coland_storage::KeyBackupDeleteGate,
    pub(super) proof_branch: &'static str,
}

/// Verify an erase request against its server-issued challenge and one of the
/// four online `HighRiskAuthorityProof` branches without `RecoverySession`.
///
/// Does **not** consume the challenge: consumption belongs in the same database
/// transaction as the delete it authorizes, so a verified-but-stale delete does
/// not burn the challenge. See [`consume_key_backup_delete_challenge`].
pub(super) async fn authorize_key_backup_delete(
    state: &AppState,
    body: &PackageErase,
    backup_id: &str,
    actor_id: &str,
    initiating_session_device_id: &str,
    replay: coland_storage::IdempotencyRecord,
    now: Timestamp,
) -> Result<AuthorizedKeyBackupDelete, AppError> {
    let challenge = load_valid_challenge(state, body, backup_id, actor_id, now).await?;
    let transcript =
        challenge.delete_intent_transcript_for_proof(body.reason.as_deref(), &body.proof);

    let mut quorum_devices = Vec::new();
    let mut initiating_device = None;
    let (proof_branch, require_active_policy, expected_policy) = match &body.proof {
        HighRiskAuthorityProof::RecoveryUnlock(branch) => {
            let (accepted_raw, policy) =
                require_frozen_active_recovery_policy(state, &challenge, now).await?;
            verify_recovery_unlock_delete_against_policy(
                &challenge,
                &transcript,
                &policy,
                &branch.proof,
                now,
            )?;
            ("recovery_unlock", true, Some(accepted_raw))
        }
        HighRiskAuthorityProof::DeviceQuorum(branch) => {
            let (accepted_raw, policy) =
                require_frozen_active_recovery_policy(state, &challenge, now).await?;
            let verified_members = verify_device_quorum_delete(
                state,
                &challenge,
                &transcript,
                &policy,
                branch.min_device_count,
                &branch.signatures,
                now,
            )
            .await?;
            quorum_devices = verified_members;
            ("device_quorum", true, Some(accepted_raw))
        }
        HighRiskAuthorityProof::DidRoot(branch) => {
            let expected_raw =
                verify_did_root_delete(state, &challenge, &transcript, &branch.proof, now).await?;
            ("did_root", false, expected_raw)
        }
        HighRiskAuthorityProof::TrustedRecoveryService(branch) => {
            let (accepted_raw, policy) =
                require_frozen_active_recovery_policy(state, &challenge, now).await?;
            let verified_initiating_device = verify_trusted_service_delete(
                state,
                &challenge,
                &transcript,
                &policy,
                initiating_session_device_id,
                branch,
                now,
            )
            .await?;
            initiating_device = Some(verified_initiating_device);
            ("trusted_recovery_service", true, Some(accepted_raw))
        }
    };

    let current_basis = state
        .key_backups()
        .confirmed_active_series_basis(&challenge.account_id)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| {
            super::unlock::backup_revision_stale("confirmed PCR pointer basis is absent")
        })?;
    let frozen_pointer = current_basis.state.secret_storage;
    if current_basis.committed_ref.commit_id != challenge.root_authority_commit_ref
        || !matches!(&frozen_pointer, BackupActiveSeriesPointer::Active {active_series_id, series_pointer_revision,series_tail_mutation_revision,..}
 if active_series_id==&challenge.active_series_id && *series_pointer_revision==challenge.series_pointer_revision && *series_tail_mutation_revision==challenge.series_tail_mutation_revision)
    {
        return Err(super::unlock::backup_revision_stale(
            "backup pointer or series tail changed",
        ));
    }

    Ok(AuthorizedKeyBackupDelete {
        challenge_token: challenge.challenge_token.as_str().to_owned(),
        gate: coland_storage::KeyBackupDeleteGate {
            basis: coland_storage::KeyBackupPointerBasis {
                account_id: challenge.account_id,
                secret_storage: frozen_pointer,
            },
            tail_backup_id: challenge.tail_backup_id,
            root_authority_commit_ref: challenge.root_authority_commit_ref,
            policy_authority_commit_ref: challenge.policy_authority_commit_ref,
            require_active_policy,
            quorum_devices,
            initiating_device,
            expected_policy,
            replay,
        },
        proof_branch,
    })
}

/// Consume the challenge. `false` means a concurrent request already consumed
/// it, which is the single-use guarantee doing its job.
pub(super) async fn consume_key_backup_delete_challenge(
    state: &AppState,
    authorized: &AuthorizedKeyBackupDelete,
    backup: Value,
    now: Timestamp,
) -> Result<(), AppError> {
    let consumed = state
        .key_backups()
        .consume_delete_challenge(&authorized.gate, &authorized.challenge_token, backup, now)
        .await
        .map_err(|error| {
            if error.conflict_code() == Some(coland_storage::ConflictCode::BackupRevisionStale) {
                super::unlock::backup_revision_stale("backup pointer or series tail changed")
            } else if error.conflict_code()
                == Some(coland_storage::ConflictCode::BackupDeleteBreaksLiveKeyCoverage)
            {
                crate::app_error!(
                    FailedPrecondition,
                    "backup deletion would remove live recovery key coverage"
                )
                .with_reason_code(arkret_wire::ReasonCode::BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE)
            } else if error.conflict_code()
                == Some(coland_storage::ConflictCode::FailedPrecondition)
            {
                crate::app_error!(
                    FailedPrecondition,
                    "backup deletion authority precondition failed"
                )
            } else {
                AppError::internal(format!("delete challenge could not be consumed: {error}"))
            }
        })?;
    if consumed {
        return Ok(());
    }
    Err(
        AppError::conflict("key backup delete challenge was already consumed")
            .with_wire_code("failed_precondition")
            .with_reason_detail("single-use delete challenge (key-management.md §7.8.1)"),
    )
}

/// Every check §7.8.1 step 3 puts *before* the proof branch: replay, expiry,
/// path/tail binding, audience, and service identity.
async fn load_valid_challenge(
    state: &AppState,
    body: &PackageErase,
    backup_id: &str,
    actor_id: &str,
    now: Timestamp,
) -> Result<KeysBackupsDeleteChallenge, AppError> {
    let record = state
        .key_backups()
        .delete_challenge(body.challenge_token.as_str())
        .await
        .map_err(|error| AppError::internal(format!("delete challenge lookup failed: {error}")))?
        .ok_or_else(|| AppError::capability_denied("key backup delete challenge is unknown"))?;
    if record.consumed_at.is_some() {
        return Err(AppError::capability_denied(
            "key backup delete challenge was already consumed",
        ));
    }
    if record.expires_at <= now {
        return Err(AppError::capability_denied(
            "key backup delete challenge has expired",
        ));
    }
    let challenge: KeysBackupsDeleteChallenge =
        serde_json::from_value(record.challenge).map_err(|error| {
            AppError::internal(format!("stored delete challenge is corrupt: {error}"))
        })?;
    challenge
        .validate_at(now)
        .map_err(|error| AppError::capability_denied(error.to_string()))?;
    let caller_account = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(actor_id.to_owned()).map_err(|error| {
            AppError::capability_denied(format!("authenticated actor is invalid: {error}"))
        })?,
        state.service_core_id(),
    );
    if challenge.account_id != caller_account {
        return Err(AppError::capability_denied(
            "key backup delete challenge belongs to another account",
        ));
    }
    if challenge.backup_id.as_str() != backup_id || challenge.tail_backup_id != challenge.backup_id
    {
        return Err(AppError::capability_denied(
            "key backup delete challenge was issued for another backup",
        ));
    }
    if challenge.request_id != body.request_id {
        return Err(AppError::capability_denied(
            "key backup delete challenge was issued for another request_id",
        ));
    }
    if challenge.operation != KEY_BACKUP_DELETE_OPERATION {
        return Err(AppError::capability_denied(
            "key backup delete challenge was issued for another operation",
        ));
    }
    if challenge.audience.as_str() != service_audience(state)? {
        return Err(AppError::capability_denied(
            "key backup delete challenge was issued for another audience",
        ));
    }
    if challenge.service_id.as_str() != state.service_id().as_str() {
        return Err(AppError::capability_denied(
            "key backup delete challenge was issued by another service",
        ));
    }
    Ok(challenge)
}

/// Verify one leaf `PayloadProof` over `challenge.delete_proof_binding_bytes`:
/// requires bare 64-byte Ed25519 `signature` (`jws == None`), `created_at`
/// within the registered verifier clock tolerance, exact `payload_digest`,
/// and a valid Ed25519 signature over the JCS binding object.
fn verify_delete_leaf_proof(
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    proof: &PayloadProof,
    verifying_key: &VerifyingKey,
    now: Timestamp,
) -> Result<(), AppError> {
    let Some(signature) = proof.signature.as_deref() else {
        return Err(AppError::schema_violation(
            "key backup delete proof signature is missing",
        ));
    };
    if !arkret_wire::ProtocolTimeToleranceScenario::ChallengeProof.accepts_at(proof.created_at, now)
    {
        return Err(crate::app_error!(
            SignatureInvalid,
            "key backup delete proof exceeds the verifier clock tolerance"
        ));
    }
    let (expected_digest, binding_bytes) = challenge
        .delete_proof_binding_bytes(transcript, &proof.verification_method, proof.created_at)
        .map_err(|error| {
            AppError::internal(format!("delete-proof binding bytes failed: {error}"))
        })?;
    if proof.payload_digest.as_ref() != Some(&expected_digest) {
        return Err(crate::app_error!(
            SignatureInvalid,
            "key backup delete proof does not cover the canonical delete-intent transcript"
        ));
    }
    let material = PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    };
    verify_ed25519_raw_transcript_signature(&binding_bytes, signature, &material).map_err(|_| {
        crate::app_error!(
            SignatureInvalid,
            "key backup delete proof signature verification failed"
        )
    })
}

fn ensure_recovery_policy_active_at(
    policy: &RecoveryPolicy,
    at: Timestamp,
) -> Result<(), AppError> {
    policy.validate_shape().map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "accepted recovery policy shape is invalid: {error}"
        )
    })?;
    if policy.methods.is_empty() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "explicitly revoked recovery policy cannot authorize backup tail deletion"
        ));
    }
    if policy.not_before.is_some_and(|not_before| at < not_before) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "accepted recovery policy is not yet active"
        ));
    }
    if policy.expires_at.is_some_and(|expires_at| expires_at <= at) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "accepted recovery policy has expired"
        ));
    }
    Ok(())
}

async fn require_frozen_active_recovery_policy(
    state: &AppState,
    challenge: &KeysBackupsDeleteChallenge,
    now: Timestamp,
) -> Result<(Value, RecoveryPolicy), AppError> {
    let Some(expected_commit_ref) = challenge.policy_authority_commit_ref.as_ref() else {
        return Err(crate::app_error!(
            FailedPrecondition,
            "delete challenge froze no active recovery policy for this authority branch"
        ));
    };
    let accepted = state
        .recovery_policies()
        .active_policy(&challenge.account_id)
        .await
        .map_err(|error| AppError::internal(format!("recovery policy lookup failed: {error}")))?
        .ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                "no accepted recovery policy for this account (key-management.md §7.8.1)"
            )
        })?;
    if &accepted.acceptance_basis != expected_commit_ref {
        return Err(super::unlock::backup_revision_stale(
            "accepted recovery policy changed after delete challenge issuance",
        ));
    }
    let policy: RecoveryPolicy =
        serde_json::from_value(accepted.raw_payload.clone()).map_err(|error| {
            crate::app_error!(
                FailedPrecondition,
                "accepted recovery policy is invalid: {error}"
            )
        })?;
    ensure_recovery_policy_active_at(&policy, now)?;
    Ok((accepted.raw_payload, policy))
}

/// Branch 1 (`recovery_unlock`): online verification directly against the active
/// `RecoveryPolicy` anchored by `challenge.policy_authority_commit_ref`, with
/// zero `RecoverySession`.
fn verify_recovery_unlock_delete_against_policy(
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    policy: &RecoveryPolicy,
    proof: &PayloadProof,
    now: Timestamp,
) -> Result<(), AppError> {
    if challenge.policy_authority_commit_ref.is_none() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "recovery_unlock backup delete requires a frozen policy_authority_commit_ref"
        ));
    }
    ensure_recovery_policy_active_at(policy, now)?;
    let Some(RecoveryMethod::RecoveryUnlock { keys }) = policy
        .methods
        .iter()
        .find(|method| matches!(method, RecoveryMethod::RecoveryUnlock { .. }))
    else {
        return Err(crate::app_error!(
            FailedPrecondition,
            "accepted recovery policy enables no recovery_unlock method"
        ));
    };
    let Some(entry) = keys
        .iter()
        .find(|entry| entry.verification_method == proof.verification_method)
    else {
        return Err(crate::app_error!(
            FailedPrecondition,
            "verification_method does not match any active recovery_unlock signing key"
        ));
    };
    for evaluated_at in [proof.created_at, now] {
        if evaluated_at < entry.not_before
            || evaluated_at >= entry.expires_at
            || entry
                .revoked_at
                .is_some_and(|revoked_at| evaluated_at >= revoked_at)
        {
            return Err(crate::app_error!(
                FailedPrecondition,
                "recovery_unlock signing key is revoked or outside its validity window"
            ));
        }
    }
    let key = crate::routing::identity::device_signing::decode_ed25519_key(
        &entry.public_key_multibase,
        "multibase",
    )
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "recovery_unlock signing key material is invalid: {error}"
        )
    })?;
    verify_delete_leaf_proof(challenge, transcript, proof, &key, now)
}

/// Branch 2 (`device_quorum`): verify each signature against an active
/// current-generation device key belonging to `device_quorum.member_ids`,
/// deduplicate by `device_id`, and require deduplicated valid count >=
/// `min_device_count` (which itself equals the policy threshold).
fn verify_device_quorum_delete_with_resolved_keys(
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    policy: &RecoveryPolicy,
    min_device_count: u32,
    signatures: &[HighRiskDeviceQuorumSignature],
    now: Timestamp,
    resolve_device_key: impl Fn(&DeviceId, &DidUrl) -> Result<VerifyingKey, AppError>,
) -> Result<Vec<DeviceId>, AppError> {
    if challenge.policy_authority_commit_ref.is_none() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "device_quorum backup delete requires a frozen policy_authority_commit_ref"
        ));
    }
    let Some(RecoveryMethod::DeviceQuorum {
        min_device_count: policy_min_device_count,
        member_ids,
    }) = policy
        .methods
        .iter()
        .find(|method| matches!(method, RecoveryMethod::DeviceQuorum { .. }))
    else {
        return Err(crate::app_error!(
            FailedPrecondition,
            "accepted recovery policy has no device_quorum method"
        ));
    };
    if min_device_count != *policy_min_device_count {
        return Err(crate::app_error!(
            FailedPrecondition,
            "key backup delete quorum min_device_count {min_device_count} does not equal accepted policy min_device_count={policy_min_device_count}"
        ));
    }
    let mut deduplicated_devices = BTreeSet::new();
    for contribution in signatures {
        if !member_ids.contains(&contribution.device_id) {
            return Err(crate::app_error!(
                FailedPrecondition,
                "device is not a member of the accepted recovery policy device_quorum"
            ));
        }
        let key = resolve_device_key(
            &contribution.device_id,
            &contribution.proof.verification_method,
        )?;
        verify_delete_leaf_proof(challenge, transcript, &contribution.proof, &key, now)?;
        deduplicated_devices.insert(contribution.device_id.clone());
    }
    if (deduplicated_devices.len() as u32) < *policy_min_device_count {
        return Err(crate::app_error!(
            FailedPrecondition,
            "key backup delete quorum has {} distinct valid member signatures, below min_device_count={policy_min_device_count}",
            deduplicated_devices.len()
        ));
    }
    Ok(deduplicated_devices.into_iter().collect())
}

async fn verify_device_quorum_delete(
    state: &AppState,
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    policy: &RecoveryPolicy,
    min_device_count: u32,
    signatures: &[HighRiskDeviceQuorumSignature],
    now: Timestamp,
) -> Result<Vec<DeviceId>, AppError> {
    let mut resolved_keys = std::collections::BTreeMap::new();
    for contribution in signatures {
        let key = crate::jws_verify::resolve_principal_authorized_device_key_with_account_authority_async(
            contribution.proof.verification_method.as_str(),
            &challenge.account_id,
            &contribution.device_id,
            state,
        )
        .await
        .map_err(|error| crate::app_error!(FailedPrecondition, error.to_string()))?;
        resolved_keys.insert(
            (
                contribution.device_id.clone(),
                contribution.proof.verification_method.clone(),
            ),
            key,
        );
    }
    verify_device_quorum_delete_with_resolved_keys(
        challenge,
        transcript,
        policy,
        min_device_count,
        signatures,
        now,
        |device_id, method| {
            resolved_keys
                .get(&(device_id.clone(), method.clone()))
                .cloned()
                .ok_or_else(|| {
                    crate::app_error!(FailedPrecondition, "authorized device key missing")
                })
        },
    )
}

fn is_delegated_pcr_device_fragment(verification_method: &DidUrl) -> bool {
    verification_method
        .as_str()
        .rsplit_once('#')
        .is_some_and(|(_, fragment)| DeviceId::new(fragment.to_owned()).is_ok())
}

fn did_document_authorizes_capability_invocation(
    document: &W3cDidDocument,
    verification_method: &str,
) -> bool {
    let Some(entries) = document
        .raw_properties
        .get("capabilityInvocation")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let matches_id = |candidate: &str| -> bool {
        if candidate == verification_method {
            return true;
        }
        candidate
            .strip_prefix('#')
            .is_some_and(|fragment| format!("{}#{fragment}", document.id) == verification_method)
    };
    entries.iter().any(|entry| match entry {
        Value::String(reference) => matches_id(reference),
        Value::Object(embedded) => embedded
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(matches_id),
        _ => false,
    })
}

fn validate_did_root_policy_gate(
    frozen_policy_commit_ref: Option<&StreamCommitId>,
    active_policy: Option<(&StreamCommitId, &RecoveryPolicy)>,
    now: Timestamp,
) -> Result<(), AppError> {
    match (frozen_policy_commit_ref, active_policy) {
        (None, None) => Ok(()),
        (Some(expected), Some((actual, policy))) if expected == actual => {
            // An explicitly revoked `methods: []` policy revokes all high-risk
            // factors and never degrades into an unconfigured fallback. When a
            // non-revoked policy is present, `0803` §2.1 & `0807` §2.4 permit
            // online backup tail-erase with DID-root owner consent even when
            // cold-root device reanchoring (`did_root` in `methods`) is not
            // enabled.
            ensure_recovery_policy_active_at(policy, now)
        }
        _ => Err(super::unlock::backup_revision_stale(
            "accepted recovery policy changed after delete challenge issuance",
        )),
    }
}

/// Branch 3 (`did_root`): permitted for `0803` online backup tail-erase even
/// when `active_policy` is `None` or `did_root` is not enabled in
/// `RecoveryPolicy` (unless an accepted policy explicitly revoked all factors
/// with `methods: []`). Requires DID root / `capabilityInvocation` control
/// authority, never a delegated `#ak:device:...` PCR device key.
async fn verify_did_root_delete(
    state: &AppState,
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    proof: &PayloadProof,
    now: Timestamp,
) -> Result<Option<Value>, AppError> {
    if is_delegated_pcr_device_fragment(&proof.verification_method) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "did_root backup delete requires DID root control authority, not a PCR device key"
        ));
    }
    let active = state
        .recovery_policies()
        .active_policy(&challenge.account_id)
        .await
        .map_err(|error| AppError::internal(format!("recovery policy lookup failed: {error}")))?;
    let parsed_active = match &active {
        Some(record) => {
            let policy: RecoveryPolicy = serde_json::from_value(record.raw_payload.clone())
                .map_err(|error| {
                    crate::app_error!(
                        FailedPrecondition,
                        "accepted recovery policy is invalid: {error}"
                    )
                })?;
            Some((record, policy))
        }
        None => None,
    };
    validate_did_root_policy_gate(
        challenge.policy_authority_commit_ref.as_ref(),
        parsed_active
            .as_ref()
            .map(|(record, policy)| (&record.acceptance_basis, policy)),
        now,
    )?;

    let key =
        resolve_did_root_verifying_key(state, &challenge.account_id, &proof.verification_method)
            .await?;
    verify_delete_leaf_proof(challenge, transcript, proof, &key, now)?;
    Ok(parsed_active.map(|(record, _)| record.raw_payload.clone()))
}

async fn resolve_did_root_verifying_key(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    verification_method: &DidUrl,
) -> Result<VerifyingKey, AppError> {
    if is_delegated_pcr_device_fragment(verification_method) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "did_root backup delete requires DID root control authority, not a PCR device key"
        ));
    }
    let authority = state
        .principal_directory()
        .principal_resolution_by_account_id(account_id)
        .await
        .map_err(|error| {
            AppError::internal(format!(
                "principal account authority lookup failed: {error}"
            ))
        })?
        .ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                "principal account authority is not durably accepted"
            )
        })?;
    let principal_did = &authority.projection.did;
    if principal_did.method() == "webvh" {
        let pinned = state
            .dids()
            .resolve_current_webvh_state(principal_did)
            .await
            .map_err(|error| {
                crate::app_error!(
                    FailedPrecondition,
                    "current principal WebVH root history unavailable: {error}"
                )
            })?;
        if verification_method.as_str().starts_with("did:key:") {
            let control = native_identity_control_key_from_verified_selection(
                &pinned.did,
                &account_id.principal_id,
                &pinned.update_keys,
                verification_method,
                DirectIdentityControlPurpose::ApprovalSignature,
            )
            .map_err(|error| {
                crate::app_error!(
                    FailedPrecondition,
                    "did_root verification_method does not match current WebVH root key: {error}"
                )
            })?;
            return arkret_signatures::native_ed25519_key(control.public_key()).map_err(|error| {
                crate::app_error!(
                    FailedPrecondition,
                    "did_root WebVH control key is invalid: {error}"
                )
            });
        }
        crate::jws_verify::validate_verification_method_controller(
            account_id.principal_id.as_str(),
            verification_method.as_str(),
        )
        .map_err(|error| {
            crate::app_error!(
                FailedPrecondition,
                "did_root verification_method controller mismatch: {error}"
            )
        })?;
        let document = crate::jws_verify::decode_pinned_did_document(&pinned.document)
            .map_err(|error| crate::app_error!(FailedPrecondition, error))?;
        let matches_update_key = document
            .verification_methods
            .get(verification_method.as_str())
            .is_some_and(|multibase| {
                pinned
                    .update_keys
                    .iter()
                    .any(|root| root.strip_prefix("did:key:").unwrap_or(root) == multibase)
            });
        if !matches_update_key
            && !did_document_authorizes_capability_invocation(
                &document,
                verification_method.as_str(),
            )
        {
            return Err(crate::app_error!(
                FailedPrecondition,
                "did_root verification_method has neither WebVH root update authority nor capabilityInvocation"
            ));
        }
        return arkret_identity::jws::resolve_ed25519_pubkey_from_document(
            &document,
            verification_method.as_str(),
        )
        .map_err(|error| {
            crate::app_error!(
                FailedPrecondition,
                "did_root verification_method key resolution failed: {error}"
            )
        });
    }

    crate::jws_verify::validate_verification_method_controller(
        account_id.principal_id.as_str(),
        verification_method.as_str(),
    )
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "did_root verification_method controller mismatch: {error}"
        )
    })?;
    let document = crate::jws_verify::resolve_did_document_async(state, principal_did)
        .await
        .map_err(|error| crate::app_error!(FailedPrecondition, error))?;
    if !did_document_authorizes_capability_invocation(&document, verification_method.as_str()) {
        return Err(crate::app_error!(
            FailedPrecondition,
            "did_root verification_method is not authorized for capabilityInvocation on the principal DID Document"
        ));
    }
    crate::jws_verify::resolve_ed25519_pubkey_async(state, verification_method.as_str())
        .await
        .map_err(|error| {
            crate::app_error!(
                FailedPrecondition,
                "did_root verification_method key invalid: {error}"
            )
        })
}

fn extract_initiating_device_id(
    principal_id: &arkret_wire::DidCoreId,
    initiating_session_device_id: &str,
    verification_method: &DidUrl,
) -> Result<DeviceId, AppError> {
    crate::jws_verify::validate_verification_method_controller(
        principal_id.as_str(),
        verification_method.as_str(),
    )
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "initiating_device_proof controller invalid: {error}"
        )
    })?;
    let (_, fragment) = verification_method
        .as_str()
        .rsplit_once('#')
        .ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                "initiating_device_proof verification_method has no device fragment"
            )
        })?;
    let proof_device_id = DeviceId::new(fragment.to_owned()).map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "initiating_device_proof fragment is not a DeviceId: {error}"
        )
    })?;
    if let Ok(session_device_id) = DeviceId::new(initiating_session_device_id.to_owned())
        && proof_device_id != session_device_id
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "initiating_device_proof must be signed by the authenticated initiating human device"
        ));
    }
    Ok(proof_device_id)
}

fn verify_trusted_service_delete_with_keys(
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    policy: &RecoveryPolicy,
    initiating_session_device_id: &str,
    body: &HighRiskTrustedRecoveryServiceProofBody,
    initiating_device_key: &VerifyingKey,
    recovery_service_key: &VerifyingKey,
    now: Timestamp,
) -> Result<DeviceId, AppError> {
    if challenge.policy_authority_commit_ref.is_none() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "trusted_recovery_service backup delete requires a frozen policy_authority_commit_ref"
        ));
    }
    let matching = policy
        .methods
        .iter()
        .filter_map(|method| match method {
            RecoveryMethod::TrustedRecoveryService { services } => Some(services),
            _ => None,
        })
        .flatten()
        .filter(|entry| {
            entry.service_id == body.recovery_service_id
                && entry.authorization_verification_method
                    == body.recovery_service_proof.verification_method
                && entry.audience.as_str() == challenge.audience.as_str()
        })
        .count();
    if matching != 1 {
        return Err(crate::app_error!(
            FailedPrecondition,
            "trusted recovery service, signing method and audience must match exactly one active policy entry"
        ));
    }
    crate::jws_verify::validate_verification_method_controller(
        body.recovery_service_id.as_str(),
        body.recovery_service_proof.verification_method.as_str(),
    )
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "trusted delete service verification_method controller invalid: {error}"
        )
    })?;
    let initiating_device_id = extract_initiating_device_id(
        &challenge.account_id.principal_id,
        initiating_session_device_id,
        &body.initiating_device_proof.verification_method,
    )?;
    verify_delete_leaf_proof(
        challenge,
        transcript,
        &body.initiating_device_proof,
        initiating_device_key,
        now,
    )?;
    verify_delete_leaf_proof(
        challenge,
        transcript,
        &body.recovery_service_proof,
        recovery_service_key,
        now,
    )?;
    Ok(initiating_device_id)
}

/// Branch 4 (`trusted_recovery_service`): dual-signed online proof without any
/// `RecoverySession`. Requires both `initiating_device_proof` (signed by the
/// authenticated active current-generation human device) and
/// `recovery_service_proof` (signed by the active policy's matched service
/// `authorization_verification_method`) over the identical transcript.
#[allow(clippy::too_many_arguments)]
async fn verify_trusted_service_delete(
    state: &AppState,
    challenge: &KeysBackupsDeleteChallenge,
    transcript: &serde_json::Value,
    policy: &RecoveryPolicy,
    initiating_session_device_id: &str,
    body: &HighRiskTrustedRecoveryServiceProofBody,
    now: Timestamp,
) -> Result<DeviceId, AppError> {
    let initiating_device_id = extract_initiating_device_id(
        &challenge.account_id.principal_id,
        initiating_session_device_id,
        &body.initiating_device_proof.verification_method,
    )?;
    let initiating_device_key =
        crate::jws_verify::resolve_principal_authorized_device_key_with_account_authority_async(
            body.initiating_device_proof.verification_method.as_str(),
            &challenge.account_id,
            &initiating_device_id,
            state,
        )
        .await
        .map_err(|error| crate::app_error!(FailedPrecondition, error.to_string()))?;
    crate::jws_verify::validate_verification_method_controller(
        body.recovery_service_id.as_str(),
        body.recovery_service_proof.verification_method.as_str(),
    )
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "trusted delete service verification_method controller invalid: {error}"
        )
    })?;
    let service_key = crate::jws_verify::resolve_ed25519_pubkey_async(
        state,
        body.recovery_service_proof.verification_method.as_str(),
    )
    .await
    .map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            "trusted delete service key invalid: {error}"
        )
    })?;
    verify_trusted_service_delete_with_keys(
        challenge,
        transcript,
        policy,
        initiating_session_device_id,
        body,
        &initiating_device_key,
        &service_key,
        now,
    )
}

pub(super) fn ensure_key_backup_delete_is_series_tail(
    actor_id: &arkret_wire::ActorId,
    backup: &Value,
    owned_backups: &[Value],
) -> Result<(), AppError> {
    let series_id = backup
        .get("series_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let series_sequence = backup
        .get("series_sequence")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if series_id.is_empty() {
        return Ok(());
    }
    for existing in owned_backups {
        if !backup_actor_matches(existing, actor_id) {
            continue;
        }
        if existing.get("series_id").and_then(Value::as_str) != Some(series_id) {
            continue;
        }
        if existing
            .get("series_sequence")
            .and_then(Value::as_u64)
            .is_some_and(|sequence| sequence > series_sequence)
        {
            return Err(super::unlock::backup_revision_stale(
                "key backup series non-tail envelopes cannot be individually deleted",
            ));
        }
    }
    Ok(())
}

pub(super) async fn ensure_key_backup_delete_allowed(
    state: &AppState,
    actor_id: &str,
    backup: &Value,
) -> Result<(), AppError> {
    let owned_backups = owned_key_backup_snapshot(state, actor_id).await?;
    ensure_key_backup_delete_is_series_tail(
        &local_backup_actor(state, actor_id)?,
        backup,
        &owned_backups,
    )
}

#[cfg(test)]
mod high_risk_online_delete_tests {
    use std::collections::BTreeMap;

    use arkret_models_crypto::{
        DeviceQuorumProofKind, DidRootProofKind, HighRiskDeviceQuorumProofBody,
        HighRiskDidRootProofBody, HighRiskRecoveryUnlockProofBody, RecoveryUnlockProofKind,
        TrustedRecoveryServiceProofKind,
    };
    use coland_http::error::ErrorCode;
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    const PRINCIPAL_DID: &str = "did:web:alice.example";
    const PRINCIPAL_CORE: &str = "ak:did_core:web:alice.example";
    const STATION_CORE: &str = "ak:did_core:web:station.example";
    const SERVICE_CORE: &str = "ak:did_core:web:recovery.example";
    const BACKUP_B: &str = "ak:backup:0196419b-0000-7000-8000-000000000202";
    const SERIES_ID: &str = "ak:backup_series:0196419b-0000-7000-8000-000000000300";
    const DEVICE_1: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
    const DEVICE_2: &str = "ak:device:0196419b-0000-7000-8000-000000000002";
    const DEVICE_3_NON_MEMBER: &str = "ak:device:0196419b-0000-7000-8000-000000000003";
    const POLICY_COMMIT: &str = "ak:stream_commit:AaqYRIvfU1dlhNUwPI738fd8hrfVhnXOuhoGWViFf258";
    const ROOT_COMMIT: &str = "ak:stream_commit:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV";

    fn signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    fn challenge_fixture(policy_commit: Option<&str>) -> KeysBackupsDeleteChallenge {
        KeysBackupsDeleteChallenge {
            challenge_token: Base64UrlString::new("delchal_0196419b000070008000000000000400")
                .unwrap(),
            challenge: Base64UrlString::new(arkret_canonical::base64url_encode([5u8; 32])).unwrap(),
            operation: KEY_BACKUP_DELETE_OPERATION.to_owned(),
            account_id: arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new(PRINCIPAL_CORE.to_owned()).unwrap(),
                arkret_wire::DidCoreId::new(STATION_CORE.to_owned()).unwrap(),
            ),
            backup_id: BackupId::new(BACKUP_B.to_owned()).unwrap(),
            tail_backup_id: BackupId::new(BACKUP_B.to_owned()).unwrap(),
            policy_authority_commit_ref: policy_commit
                .map(|id| StreamCommitId::new(id.to_owned()).unwrap()),
            root_authority_commit_ref: StreamCommitId::new(ROOT_COMMIT.to_owned()).unwrap(),
            active_series_id: arkret_wire::BackupSeriesId::new(SERIES_ID.to_owned()).unwrap(),
            series_pointer_revision: 1,
            series_tail_mutation_revision: 2,
            audience: NonEmptyString::new("https://station.example").unwrap(),
            service_id: arkret_wire::DidCoreId::new(STATION_CORE.to_owned()).unwrap(),
            request_id: arkret_wire::RequestId::new(
                "ak:request:0196419b-0000-7000-8000-000000000500",
            )
            .unwrap(),
            issued_at: "2026-06-19T00:00:00.000Z".parse().unwrap(),
            expires_at: "2026-06-19T00:05:00.000Z".parse().unwrap(),
        }
    }

    fn sign_leaf_proof(
        challenge: &KeysBackupsDeleteChallenge,
        transcript: &serde_json::Value,
        verification_method: &str,
        created_at: Timestamp,
        signer: &SigningKey,
    ) -> PayloadProof {
        let method = DidUrl::new(verification_method.to_owned()).unwrap();
        let (digest, binding_bytes) = challenge
            .delete_proof_binding_bytes(transcript, &method, created_at)
            .unwrap();
        let signature = arkret_canonical::base64url_encode(signer.sign(&binding_bytes).to_bytes());
        PayloadProof {
            verification_method: method,
            payload_digest: Some(digest),
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(signature),
        }
    }

    fn active_policy_fixture(recovery_unlock_signer: &SigningKey) -> (RecoveryPolicy, DidUrl) {
        let unlock_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            recovery_unlock_signer.verifying_key().as_bytes(),
        );
        let unlock_method =
            DidUrl::new(format!("did:key:{unlock_multibase}#{unlock_multibase}")).unwrap();
        // Distinct X25519 multibase (0xec01 prefix + 32 bytes) for backup_hpke.
        let mut x25519_prefixed = vec![0xec, 0x01];
        x25519_prefixed.extend_from_slice(&[0x44; 32]);
        let hpke_multibase = format!("z{}", bs58::encode(x25519_prefixed).into_string());
        let policy: RecoveryPolicy = serde_json::from_value(json!({
            "schema": "ak.schema.recovery_policy.v1",
            "policy_id": "ak:policy:0196419b-0000-7000-8000-000000000600",
            "account_id": {
                "principal_id": PRINCIPAL_CORE,
                "station_id": STATION_CORE
            },
            "policy_revision": 1,
            "supersedes_id": null,
            "trust_domain": "ak:trust_domain:station.example",
            "issued_at": "2026-06-01T00:00:00.000Z",
            "signature_proof": {
                "verification_method": format!("{PRINCIPAL_DID}#{DEVICE_1}"),
                "signature_algorithm": "Ed25519",
                "signature": arkret_canonical::base64url_encode([9u8; 64])
            },
            "methods": [
                {
                    "kind": "recovery_unlock",
                    "keys": [{
                        "verification_method": unlock_method,
                        "public_key_multibase": unlock_multibase,
                        "signature_algorithm": "Ed25519",
                        "not_before": "2026-06-01T00:00:00.000Z",
                        "expires_at": "2027-06-01T00:00:00.000Z",
                        "backup_hpke": {
                            "key_agreement_ref": format!("did:key:{hpke_multibase}#{hpke_multibase}"),
                            "public_key_multibase": hpke_multibase,
                            "key_agreement_algorithm": "X25519",
                            "hpke_suites": ["ak.hpke_x25519_aead_chacha20poly1305.v1"],
                            "use": "backup_hpke",
                            "not_before": "2026-06-01T00:00:00.000Z",
                            "expires_at": "2027-06-01T00:00:00.000Z"
                        }
                    }]
                },
                {
                    "kind": "device_quorum",
                    "min_device_count": 2,
                    "member_ids": [DEVICE_1, DEVICE_2]
                },
                {
                    "kind": "trusted_recovery_service",
                    "services": [{
                        "service_id": SERVICE_CORE,
                        "audience": "https://station.example",
                        "authorization_verification_method": "did:web:recovery.example#recovery-auth-1"
                    }]
                }
            ]
        }))
        .unwrap();
        policy.validate_shape().unwrap();
        (policy, unlock_method)
    }

    #[test]
    fn recovery_unlock_branch_verifies_online_without_recovery_session_and_rejects_tamper() {
        let challenge = challenge_fixture(Some(POLICY_COMMIT));
        let signer = signing_key(0x21);
        let (policy, unlock_method) = active_policy_fixture(&signer);
        let proof_at: Timestamp = "2026-06-19T00:01:00.000Z".parse().unwrap();
        let now: Timestamp = "2026-06-19T00:01:30.000Z".parse().unwrap();

        let dummy_branch =
            HighRiskAuthorityProof::RecoveryUnlock(HighRiskRecoveryUnlockProofBody {
                kind: RecoveryUnlockProofKind::RecoveryUnlock,
                proof: PayloadProof {
                    verification_method: unlock_method.clone(),
                    payload_digest: None,
                    created_at: proof_at,
                    domain: None,
                    audience: None,
                    proof_purpose: None,
                    signature: Some(arkret_canonical::base64url_encode([0u8; 64])),
                },
            });
        let transcript =
            challenge.delete_intent_transcript_for_proof(Some("tail cleanup"), &dummy_branch);
        let leaf = sign_leaf_proof(
            &challenge,
            &transcript,
            unlock_method.as_str(),
            proof_at,
            &signer,
        );
        verify_recovery_unlock_delete_against_policy(&challenge, &transcript, &policy, &leaf, now)
            .expect("online recovery_unlock proof must verify without RecoverySession");

        // Tampering reason, dual revisions, or consumer context invalidates binding bytes.
        let tampered_reason_tx = challenge.delete_intent_transcript_for_proof(None, &dummy_branch);
        let err = verify_recovery_unlock_delete_against_policy(
            &challenge,
            &tampered_reason_tx,
            &policy,
            &leaf,
            now,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureInvalid);

        let mut stale_challenge = challenge.clone();
        stale_challenge.series_tail_mutation_revision += 1;
        let stale_tx =
            stale_challenge.delete_intent_transcript_for_proof(Some("tail cleanup"), &dummy_branch);
        let err = verify_recovery_unlock_delete_against_policy(
            &stale_challenge,
            &stale_tx,
            &policy,
            &leaf,
            now,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureInvalid);

        // Wrong consumer context signed with the real key must fail closed as SignatureInvalid.
        let mut wrong_context_tx = transcript.clone();
        wrong_context_tx["context"] = json!("ak.account_status_record_proof.v1");
        let wrong_context_leaf = sign_leaf_proof(
            &challenge,
            &wrong_context_tx,
            unlock_method.as_str(),
            proof_at,
            &signer,
        );
        let err = verify_recovery_unlock_delete_against_policy(
            &challenge,
            &transcript,
            &policy,
            &wrong_context_leaf,
            now,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureInvalid);

        // Out-of-window created_at must fail closed.
        let expired_leaf = sign_leaf_proof(
            &challenge,
            &transcript,
            unlock_method.as_str(),
            challenge.expires_at + SignedDuration::from_millis(1),
            &signer,
        );
        assert_eq!(
            verify_recovery_unlock_delete_against_policy(
                &challenge,
                &transcript,
                &policy,
                &expired_leaf,
                now
            )
            .unwrap_err()
            .code,
            ErrorCode::SignatureInvalid
        );
    }

    #[test]
    fn device_quorum_branch_verifies_distinct_policy_members_and_rejects_duplicates_or_non_members()
    {
        let challenge = challenge_fixture(Some(POLICY_COMMIT));
        let (policy, _) = active_policy_fixture(&signing_key(0x21));
        let dev1_signer = signing_key(0x31);
        let dev2_signer = signing_key(0x32);
        let dev3_signer = signing_key(0x33);
        let proof_at_1: Timestamp = "2026-06-19T00:01:00.000Z".parse().unwrap();
        let proof_at_2: Timestamp = "2026-06-19T00:01:05.000Z".parse().unwrap();

        let method_1 = format!("{PRINCIPAL_DID}#{DEVICE_1}");
        let method_2 = format!("{PRINCIPAL_DID}#{DEVICE_2}");
        let method_3 = format!("{PRINCIPAL_DID}#{DEVICE_3_NON_MEMBER}");
        let directory: BTreeMap<(String, String), VerifyingKey> = BTreeMap::from([
            (
                (DEVICE_1.to_owned(), method_1.clone()),
                dev1_signer.verifying_key(),
            ),
            (
                (DEVICE_2.to_owned(), method_2.clone()),
                dev2_signer.verifying_key(),
            ),
            (
                (DEVICE_3_NON_MEMBER.to_owned(), method_3.clone()),
                dev3_signer.verifying_key(),
            ),
        ]);
        let resolver = |device_id: &DeviceId, method: &DidUrl| {
            directory
                .get(&(device_id.as_str().to_owned(), method.as_str().to_owned()))
                .cloned()
                .ok_or_else(|| crate::app_error!(FailedPrecondition, "unknown device"))
        };

        let transcript = challenge.delete_intent_transcript_for_device_quorum(None, 2);
        let sig1 = HighRiskDeviceQuorumSignature {
            device_id: DeviceId::new(DEVICE_1.to_owned()).unwrap(),
            proof: sign_leaf_proof(&challenge, &transcript, &method_1, proof_at_1, &dev1_signer),
        };
        let sig2 = HighRiskDeviceQuorumSignature {
            device_id: DeviceId::new(DEVICE_2.to_owned()).unwrap(),
            proof: sign_leaf_proof(&challenge, &transcript, &method_2, proof_at_2, &dev2_signer),
        };
        let sig3_non_member = HighRiskDeviceQuorumSignature {
            device_id: DeviceId::new(DEVICE_3_NON_MEMBER.to_owned()).unwrap(),
            proof: sign_leaf_proof(&challenge, &transcript, &method_3, proof_at_2, &dev3_signer),
        };

        let verified = verify_device_quorum_delete_with_resolved_keys(
            &challenge,
            &transcript,
            &policy,
            2,
            &[sig1.clone(), sig2.clone()],
            proof_at_2,
            resolver,
        )
        .expect("two distinct active quorum members must verify");
        assert_eq!(verified.len(), 2);

        // Duplicate device_id below threshold must fail closed as FailedPrecondition.
        let dup_err = verify_device_quorum_delete_with_resolved_keys(
            &challenge,
            &transcript,
            &policy,
            2,
            &[sig1.clone(), sig1.clone()],
            proof_at_2,
            resolver,
        )
        .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::FailedPrecondition);

        // Active account device outside `device_quorum.member_ids` must fail closed.
        let non_member_err = verify_device_quorum_delete_with_resolved_keys(
            &challenge,
            &transcript,
            &policy,
            2,
            &[sig1, sig3_non_member],
            proof_at_2,
            resolver,
        )
        .unwrap_err();
        assert_eq!(non_member_err.code, ErrorCode::FailedPrecondition);

        let shape = HighRiskDeviceQuorumProofBody {
            kind: DeviceQuorumProofKind::DeviceQuorum,
            min_device_count: 2,
            signatures: vec![sig2],
        };
        assert_eq!(
            HighRiskAuthorityProof::DeviceQuorum(shape).authority_branch(),
            "device_quorum"
        );
    }

    #[test]
    fn did_root_branch_allows_unconfigured_or_non_did_root_policy_but_rejects_revoked_or_device_keys()
     {
        let now: Timestamp = "2026-06-19T00:01:00.000Z".parse().unwrap();
        let root_signer = signing_key(0x41);
        let root_method = format!("{PRINCIPAL_DID}#root-control-1");

        // 1. Permitted when active_policy is None (policy_authority_commit_ref == None).
        let unconfigured_challenge = challenge_fixture(None);
        validate_did_root_policy_gate(
            unconfigured_challenge.policy_authority_commit_ref.as_ref(),
            None,
            now,
        )
        .expect("did_root online tail erase is permitted when no recovery policy exists");

        // 2. Permitted when active_policy exists without `did_root` in `methods` (0803 exception),
        //    but rejected when explicitly revoked with `methods: []`.
        let (policy_without_did_root, _) = active_policy_fixture(&signing_key(0x21));
        assert!(
            !policy_without_did_root
                .methods
                .iter()
                .any(|m| matches!(m, RecoveryMethod::DidRoot))
        );
        let policy_commit = StreamCommitId::new(POLICY_COMMIT.to_owned()).unwrap();
        validate_did_root_policy_gate(
            Some(&policy_commit),
            Some((&policy_commit, &policy_without_did_root)),
            now,
        )
        .expect("did_root online tail erase is permitted even when policy omits did_root");

        let mut revoked_policy = policy_without_did_root;
        revoked_policy.methods.clear();
        let revoked_err = validate_did_root_policy_gate(
            Some(&policy_commit),
            Some((&policy_commit, &revoked_policy)),
            now,
        )
        .unwrap_err();
        assert_eq!(revoked_err.code, ErrorCode::FailedPrecondition);

        // 3. Require capabilityInvocation on DID Document and reject `#ak:device:...` fragments.
        assert!(is_delegated_pcr_device_fragment(
            &DidUrl::new(format!("{PRINCIPAL_DID}#{DEVICE_1}")).unwrap()
        ));
        assert!(!is_delegated_pcr_device_fragment(
            &DidUrl::new(root_method.clone()).unwrap()
        ));
        let root_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            root_signer.verifying_key().as_bytes(),
        );
        let doc = W3cDidDocument {
            id: arkret_wire::Did::new(PRINCIPAL_DID.to_owned()).unwrap(),
            verification_methods: BTreeMap::from([(root_method.clone(), root_multibase)]),
            also_known_as: Vec::new(),
            updated_at: None,
            raw_properties: BTreeMap::from([(
                "capabilityInvocation".to_owned(),
                json!([root_method.clone()]),
            )]),
        };
        assert!(did_document_authorizes_capability_invocation(
            &doc,
            &root_method
        ));
        assert!(!did_document_authorizes_capability_invocation(
            &doc,
            &format!("{PRINCIPAL_DID}#authentication-only")
        ));

        // 4. Verify signature over `did_root` binding bytes and reject cross-branch replay.
        let dr_tx = unconfigured_challenge.delete_intent_transcript_for_did_root(None);
        let dr_leaf = sign_leaf_proof(
            &unconfigured_challenge,
            &dr_tx,
            &root_method,
            now,
            &root_signer,
        );
        verify_delete_leaf_proof(
            &unconfigured_challenge,
            &dr_tx,
            &dr_leaf,
            &root_signer.verifying_key(),
            now,
        )
        .expect("did_root leaf signature must verify");
        let ru_tx = unconfigured_challenge.delete_intent_transcript_for_recovery_unlock(None);
        assert_eq!(
            verify_delete_leaf_proof(
                &unconfigured_challenge,
                &ru_tx,
                &dr_leaf,
                &root_signer.verifying_key(),
                now,
            )
            .unwrap_err()
            .code,
            ErrorCode::SignatureInvalid
        );
        let branch = HighRiskAuthorityProof::DidRoot(HighRiskDidRootProofBody {
            kind: DidRootProofKind::DidRoot,
            proof: dr_leaf,
        });
        assert_eq!(branch.authority_branch(), "did_root");
    }

    #[test]
    fn trusted_recovery_service_branch_verifies_dual_online_proofs_and_binds_initiating_device() {
        let challenge = challenge_fixture(Some(POLICY_COMMIT));
        let (policy, _) = active_policy_fixture(&signing_key(0x21));
        let device_signer = signing_key(0x51);
        let service_signer = signing_key(0x52);
        let proof_at: Timestamp = "2026-06-19T00:02:00.000Z".parse().unwrap();

        let service_id = arkret_wire::DidCoreId::new(SERVICE_CORE.to_owned()).unwrap();
        let device_method = format!("{PRINCIPAL_DID}#{DEVICE_1}");
        let service_method = "did:web:recovery.example#recovery-auth-1";
        let transcript = challenge.delete_intent_transcript_for_trusted_recovery_service(
            Some("rotate tail"),
            &service_id,
        );
        let initiating_device_proof = sign_leaf_proof(
            &challenge,
            &transcript,
            &device_method,
            proof_at,
            &device_signer,
        );
        let recovery_service_proof = sign_leaf_proof(
            &challenge,
            &transcript,
            service_method,
            proof_at,
            &service_signer,
        );
        let body = HighRiskTrustedRecoveryServiceProofBody {
            kind: TrustedRecoveryServiceProofKind::TrustedRecoveryService,
            recovery_service_id: service_id,
            initiating_device_proof,
            recovery_service_proof,
        };

        let verified_device = verify_trusted_service_delete_with_keys(
            &challenge,
            &transcript,
            &policy,
            DEVICE_1,
            &body,
            &device_signer.verifying_key(),
            &service_signer.verifying_key(),
            proof_at,
        )
        .expect("dual-signed online trusted_recovery_service proof must verify");
        assert_eq!(verified_device.as_str(), DEVICE_1);

        // Session device mismatch must fail closed.
        let wrong_session_err = verify_trusted_service_delete_with_keys(
            &challenge,
            &transcript,
            &policy,
            DEVICE_2,
            &body,
            &device_signer.verifying_key(),
            &service_signer.verifying_key(),
            proof_at,
        )
        .unwrap_err();
        assert_eq!(wrong_session_err.code, ErrorCode::FailedPrecondition);

        // Swapping either key or tampering binding bytes must fail SignatureInvalid.
        let bad_sig_err = verify_trusted_service_delete_with_keys(
            &challenge,
            &transcript,
            &policy,
            DEVICE_1,
            &body,
            &device_signer.verifying_key(),
            &device_signer.verifying_key(),
            proof_at,
        )
        .unwrap_err();
        assert_eq!(bad_sig_err.code, ErrorCode::SignatureInvalid);
    }
}

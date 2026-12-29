use super::*;

pub(super) async fn enforce_recovery_policy_ref_typed(
    state: &AppState,
    _actor_id: &str,
    backup: &KeyBackup,
) -> Result<(), AppError> {
    let Some((ref_policy_id, ref_version)) = typed_recovery_policy_ref(backup) else {
        return Ok(());
    };

    let active = state
        .recovery_policies()
        .active_policy(backup.actor_id.as_account_id().ok_or_else(|| {
            AppError::capability_denied("recovery policy key backup requires an account actor")
        })?)
        .await
        .map_err(|error| AppError::internal(format!("recovery policy lookup failed: {error}")))?
        .ok_or_else(|| {
            AppError::conflict("no accepted recovery policy for exact backup account")
                .with_rejection_code("recovery_policy_mismatch")
        })?;

    if ref_policy_id != active.policy_id.as_str() || ref_version != active.version as u64 {
        return Err(AppError::conflict(format!(
            "recovery_policy_ref {ref_policy_id:?} v{ref_version:?} does not match active policy \
             `{}` v{}",
            active.policy_id, active.version
        ))
        .with_rejection_code("recovery_policy_mismatch"));
    }
    Ok(())
}

pub(super) async fn enforce_key_backup_series_chain_typed(
    state: &AppState,
    backup: &KeyBackup,
) -> Result<(), AppError> {
    let series_id = backup.series_id.as_str();
    let series_sequence = backup.series_sequence;
    let mut max_existing_seq: Option<u64> = None;
    let mut predecessor: Option<Value> = None;
    let supersedes = backup
        .supersedes_id
        .as_ref()
        .map(|backup_id| backup_id.as_str().to_owned());
    let snapshot = state
        .key_backups()
        .backups_for_actor(&backup.actor_id.to_string())
        .await
        .map_err(|error| {
            AppError::internal(format!("key backup series chain lookup failed: {error}"))
        })?;
    for existing in snapshot {
        if existing.get("series_id").and_then(Value::as_str) != Some(series_id) {
            continue;
        }
        if let Some(sequence) = existing.get("series_sequence").and_then(Value::as_u64) {
            max_existing_seq =
                Some(max_existing_seq.map_or(sequence, |current| current.max(sequence)));
        }
        if let Some(predecessor_id) = supersedes.as_deref()
            && existing.get("backup_id").and_then(Value::as_str) == Some(predecessor_id)
        {
            predecessor = Some(existing.clone());
        }
    }

    if series_sequence == 0 {
        validate_series_genesis_shape_typed(backup)?;
        if let Some(existing_seq) = max_existing_seq {
            return Err(crate::app_error!(
                FailedPrecondition,
                format!(
                    "series_seq_not_monotonic: genesis envelope for series already has sequence={existing_seq} persisted"
                ),
            )
            .with_reason_code(arkret_wire::ReasonCode::SERIES_SEQ_NOT_MONOTONIC));
        }
        return Ok(());
    }

    let supersedes_digest = backup
        .supersedes_digest
        .as_ref()
        .map(arkret_wire::Hash::as_str)
        .unwrap_or_default();
    if supersedes.is_none() || supersedes_digest.is_empty() {
        return Err(crate::app_error!(
            FailedPrecondition,
            "series_chain_broken: successor envelope requires `supersedes` + `supersedes_digest`",
        )
        .with_reason_code(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN));
    }
    let expected = max_existing_seq.map(|sequence| sequence + 1);
    if expected != Some(series_sequence) {
        return Err(crate::app_error!(
            FailedPrecondition,
            format!(
                "series_seq_not_monotonic: expected series_sequence={} but got {series_sequence}",
                expected
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "1 (no predecessor)".to_owned())
            ),
        )
        .with_reason_code(arkret_wire::ReasonCode::SERIES_SEQ_NOT_MONOTONIC));
    }
    let Some(predecessor) = predecessor else {
        return Err(crate::app_error!(
            NotFound,
            "series_predecessor_not_found: `supersedes` references a backup_id that is not persisted",
        )
        .with_reason_code(arkret_wire::ReasonCode::SERIES_PREDECESSOR_NOT_FOUND));
    };
    let expected_digest = key_backup_canonical_digest_without_signature(&predecessor)?;
    // SOL-SEC-05 — constant-time digest comparison so a timing side channel
    // cannot leak how many leading bytes of the supersedes digest matched.
    let digests_equal = {
        use subtle::ConstantTimeEq as _;
        let left = supersedes_digest.as_bytes();
        let right = expected_digest.as_bytes();
        left.len() == right.len() && bool::from(left.ct_eq(right))
    };
    if !digests_equal {
        return Err(crate::app_error!(
            FailedPrecondition,
            "series_chain_broken: supersedes_digest does not match predecessor canonical digest",
        )
        .with_reason_code(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN));
    }
    Ok(())
}

pub(super) fn key_backup_idempotent_retry(
    existing: Option<&Value>,
    actor_id: &arkret_wire::ActorId,
    incoming: &Value,
) -> Result<bool, AppError> {
    if let Some(existing) = existing
        && !backup_actor_matches(existing, actor_id)
    {
        return Err(AppError::capability_denied(
            "backup_id is already owned by a different actor",
        ));
    }
    let Some(existing) = existing else {
        return Ok(false);
    };
    let existing_bytes = arkret_canonical::canonical_json_bytes(existing).map_err(|error| {
        AppError::internal(format!("stored key backup is not canonical: {error}"))
    })?;
    let incoming_bytes = arkret_canonical::canonical_json_bytes(incoming).map_err(|error| {
        AppError::internal(format!("key backup canonicalization failed: {error}"))
    })?;
    if existing_bytes != incoming_bytes {
        return Err(crate::app_error!(
            DuplicateConflict,
            "backup_id already exists with different canonical content",
        ));
    }
    Ok(true)
}

pub(super) async fn owned_key_backup_snapshot(
    state: &AppState,
    actor_id: &str,
) -> Result<Vec<Value>, AppError> {
    // Fail closed on DB read errors: an empty snapshot would silently skip
    // deletion eligibility checks and could let a useful recovery envelope be
    // deleted.
    let snapshot = state
        .key_backups()
        .backups_for_actor(&local_backup_actor(state, actor_id)?.to_string())
        .await
        .map_err(|error| {
            AppError::internal(format!("key backup snapshot lookup failed: {error}"))
        })?;
    Ok(snapshot)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.keys.backup.resource.replace",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.backup.resource.replace.v1"))]
pub(super) async fn put_key_backup(
    aa: AuthArgs,
    backup_id: PathParam<String>,
    backup: JsonBody<arkret_models_crypto::KeyBackupUpload>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_models_crypto::KeysBackupsReplaceResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let idempotency_principal_id = arkret_wire::DidCoreId::new(session.actor.clone())
        .map_err(|error| AppError::internal(format!("session actor invalid: {error}")))?;
    let idempotency_key = req
        .headers()
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::param_invalid("Idempotency-Key is required for key-backup PUT"))?
        .to_owned();
    if idempotency_key.len() > 128 {
        return Err(AppError::param_invalid(
            "Idempotency-Key must not exceed 128 bytes",
        ));
    }
    let backup_id = backup_id.into_inner();
    if backup_id.trim().is_empty() {
        return Err(AppError::param_invalid("backup_id is required"));
    }
    // Spec `keys-operations.schema.json#/$defs/backup_id` pins the id to
    // `ak:backup:<uuidv7>`; parse into the SDK typed id up front so a
    // non-conforming id fails before any persistence side effect.
    let typed_backup_id =
        arkret_identifiers::BackupId::new(backup_id.clone()).map_err(|error| {
            AppError::param_invalid(format!(
                "backup_id must be a ak:backup:<uuidv7> typed id: {error}"
            ))
        })?;
    // The signed envelope regains its sole backup_id from the protected path.
    let mut upload = backup.into_inner();
    let initial_event = upload.initial_active_series_event.take();
    if initial_event.is_some() && session.agent_session().is_some() {
        return Err(AppError::capability_denied(
            "initial series requires the account device",
        ));
    }
    let backup = upload
        .bind_path(typed_backup_id.clone())
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let account_actor = local_backup_actor(state, &session.actor)?;
    if session.agent_session().is_some() {
        if backup.backup_id != typed_backup_id {
            return Err(AppError::capability_denied("Agent backup path differs"));
        }
        // The Agent signs a private deposit for its controller. The locked
        // writer cut binds both accounts and the exact Sidecar series.
        let input = super::sidecar::writer(state, &session).await?;
        let writer = coland_storage::AgentRootBackupWriter::Runtime(&input);
        let result = state
            .private_backup()
            .put_agent_root_backup(writer, &backup, &idempotency_key)
            .await
            .map_err(super::storage_error)?;
        return json_ok(result);
    }
    validate_key_backup_body_typed(&typed_backup_id, &account_actor, &backup)?;
    validate_key_backup_session_device(&backup, session.require_human_device_id())?;
    let device_gate =
        crate::routing::identity::device_generation::active_device_revocation_gate_selector(
            state,
            &session.actor,
            session.require_human_device_id(),
        )
        .await
        .map_err(|error| AppError::capability_denied(error.to_string()))?;
    state
        .device_credentials()
        .device_revocation_gate_status(&device_gate)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ensure_allowed()
        .map_err(|error| AppError::capability_denied(error.to_string()))?;
    let backup_value = key_backup_to_value(&backup)?;
    anchor_key_backup_auth_data_trust_root(state, &session.actor, &backup_value).await?;
    let request_hash =
        arkret_canonical::canonical_sha256(&(&backup, &initial_event)).map_err(|error| {
            AppError::param_invalid(format!(
                "key backup body is not canonical-hashable: {error}"
            ))
        })?;
    let authenticated_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        idempotency_principal_id.clone(),
        state.service_core_id(),
    ));
    match state
        .jobs()
        .scoped_idempotency_record(
            &authenticated_actor,
            arkret_wire::ServiceOperationId::SelfKeysBackupResourceReplaceV1.endpoint_id(),
            &idempotency_key,
        )
        .await
        .map_err(|error| AppError::internal(format!("idempotency lookup failed: {error}")))?
    {
        Some(record) if record.request_hash == request_hash => {
            let outcome: KeysBackupsReplaceResponseBody =
                serde_json::from_value(record.response_body).map_err(|error| {
                    AppError::internal(format!(
                        "stored key-backup replay outcome is invalid: {error}"
                    ))
                })?;
            return json_ok(outcome);
        }
        Some(_) => {
            return Err(crate::app_error!(
                DuplicateConflict,
                "Idempotency-Key was reused with a different key-backup body",
            ));
        }
        None => {}
    }
    enforce_recovery_policy_ref_typed(state, &session.actor, &backup).await?;
    if backup.encryption.recipient_method == KeyBackupRecipientMethod::RecoveryPublicKey {
        validate_current_recovery_recipient(state, &backup, arkret_canonical::Timestamp::now())
            .await?;
    }
    let ciphertext_digest = backup.ciphertext_digest.clone();
    let existing = state
        .key_backups()
        .backup(&backup_id)
        .await
        .map_err(|error| AppError::internal(format!("key backup lookup failed: {error}")))?;
    let duplicate = key_backup_idempotent_retry(existing.as_ref(), &account_actor, &backup_value)?;
    if duplicate {
        if let Some(event) = &initial_event {
            let accepted = state
                .authority_commits()
                .committed_event(&event.event_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            if accepted.is_none_or(|entry| entry.event != *event) {
                return Err(crate::app_error!(
                    DuplicateConflict,
                    "initial series event differs"
                ));
            }
        }
        let outcome = KeysBackupsReplaceResponseBody {
            status: KeyBackupPutStatus::Duplicate,
            backup_id: typed_backup_id,
            ciphertext_digest,
        };
        persist_key_backup_idempotency(
            state,
            &idempotency_principal_id,
            &idempotency_key,
            &request_hash,
            &outcome,
        )
        .await;
        return json_ok(outcome);
    }
    if backup.backup_kind == arkret_models_crypto::BackupKind::SecretStorage {
        enforce_key_backup_series_chain_typed(state, &backup).await?;
    }
    let initial = if let Some(event) = initial_event {
        arkret_event_draft::validate_event_for_submit(&event)
            .map_err(|e| AppError::schema_violation(e.to_string()))?;
        let write = crate::state::authority_key_backup_pointer::prepare_pointer(state, &event)
            .await
            .map_err(|e| AppError::param_invalid(e.to_string()))?;
        let created_at = write.queued_at;
        let record = coland_storage::IdempotencyRecord {
            authenticated_actor,
            operation: arkret_wire::ServiceOperationId::SelfKeysBackupResourceReplaceV1
                .endpoint_id()
                .to_owned(),
            idempotency_key: idempotency_key.clone(),
            request_hash: request_hash.clone(),
            response_status: StatusCode::OK.as_u16() as i32,
            response_body: serde_json::to_value(KeysBackupsReplaceResponseBody {
                status: KeyBackupPutStatus::Accepted,
                backup_id: typed_backup_id.clone(),
                ciphertext_digest,
            })
            .map_err(|e| AppError::internal(e.to_string()))?,
            created_at,
            expires_at: created_at + jiff::SignedDuration::from_hours(24),
        };
        Some((write, record))
    } else {
        None
    };
    let atomic_replay = initial.is_some();
    let stored = state
        .key_backups()
        .store_backup(backup_id.clone(), backup_value, initial)
        .await
        .map_err(|error| {
            use coland_storage::ConflictCode;
            match error.conflict_code() {
                Some(ConflictCode::BackupRevisionStale) => {
                    return crate::app_error!(
                        FailedPrecondition,
                        "backup authoring checkpoint changed"
                    )
                    .with_reason_code(arkret_wire::ReasonCode::BACKUP_REVISION_STALE);
                }
                Some(ConflictCode::SchemaViolation) => {
                    return crate::app_error!(SchemaViolation, "backup envelope validation failed");
                }
                Some(ConflictCode::DeviceGenerationFenced) => {
                    return crate::app_error!(
                        EndpointRevokedOrFenced,
                        "backup writer generation was fenced"
                    );
                }
                Some(ConflictCode::DeviceRevoked) => {
                    return crate::app_error!(EndpointRevokedOrFenced, "backup writer was revoked");
                }
                Some(ConflictCode::DeviceUnauthorized) => {
                    return crate::app_error!(
                        EndpointRevokedOrFenced,
                        "backup writer is not authorized"
                    );
                }
                Some(ConflictCode::SignatureInvalid) => {
                    return crate::app_error!(
                        SignatureInvalid,
                        "backup writer signature is invalid"
                    );
                }
                Some(ConflictCode::RecoveryPolicyMismatch) => {
                    return crate::app_error!(
                        FailedPrecondition,
                        "backup recipient policy changed"
                    );
                }
                Some(ConflictCode::UnsupportedHpkeSuite) => {
                    return crate::app_error!(Unsupported, "backup recipient suite is unsupported");
                }
                Some(ConflictCode::SeriesChainBroken) => {
                    return crate::app_error!(
                        FailedPrecondition,
                        "backup predecessor binding differs"
                    )
                    .with_reason_code(arkret_wire::ReasonCode::SERIES_CHAIN_BROKEN);
                }
                Some(ConflictCode::SeriesPredecessorNotFound) => {
                    return crate::app_error!(NotFound, "backup predecessor is missing")
                        .with_reason_code(arkret_wire::ReasonCode::SERIES_PREDECESSOR_NOT_FOUND);
                }
                Some(ConflictCode::SeriesSeqNotMonotonic) => {
                    return crate::app_error!(
                        FailedPrecondition,
                        "backup successor sequence is not current"
                    )
                    .with_reason_code(arkret_wire::ReasonCode::SERIES_SEQ_NOT_MONOTONIC);
                }
                Some(
                    code @ (ConflictCode::BackupOmitsInUseSecret
                    | ConflictCode::SecretIdReusedForDifferentKey),
                ) => {
                    return crate::app_error!(
                        FailedPrecondition,
                        "core backup does not satisfy recovery coverage"
                    )
                    .with_reason_code(code.as_str());
                }
                Some(ConflictCode::FailedPrecondition) => {
                    tracing::warn!(%error, "key backup authority precondition failed");
                    return crate::app_error!(
                        FailedPrecondition,
                        "backup authority precondition failed"
                    );
                }
                Some(ConflictCode::TemporarilyUnavailable) => {
                    return crate::app_error!(
                        TemporarilyUnavailable,
                        "backup authority is unavailable"
                    );
                }
                _ => {}
            }
            if error.conflict_code() == Some(coland_storage::ConflictCode::DuplicateConflict) {
                return crate::app_error!(
                    DuplicateConflict,
                    "backup identity already binds another immutable envelope",
                );
            }
            AppError::internal(error.to_string())
        })?;
    let outcome = KeysBackupsReplaceResponseBody {
        status: if stored.backup_id == typed_backup_id {
            KeyBackupPutStatus::Accepted
        } else {
            KeyBackupPutStatus::Duplicate
        },
        backup_id: stored.backup_id,
        ciphertext_digest: stored.ciphertext_digest,
    };
    if !atomic_replay {
        persist_key_backup_idempotency(
            state,
            &idempotency_principal_id,
            &idempotency_key,
            &request_hash,
            &outcome,
        )
        .await;
    }
    json_ok(outcome)
}

async fn persist_key_backup_idempotency(
    state: &AppState,
    principal_id: &arkret_wire::DidCoreId,
    idempotency_key: &str,
    request_hash: &str,
    outcome: &KeysBackupsReplaceResponseBody,
) {
    let created_at = arkret_canonical::Timestamp::now();
    let response_body = match serde_json::to_value(outcome) {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, idempotency_key, "key-backup replay outcome serialization failed");
            return;
        }
    };
    let record = coland_services::jobs::IdempotencyState {
        authenticated_actor: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            principal_id.clone(),
            state.service_core_id(),
        )),
        operation: arkret_wire::ServiceOperationId::SelfKeysBackupResourceReplaceV1
            .endpoint_id()
            .to_owned(),
        idempotency_key: idempotency_key.to_owned(),
        request_hash: request_hash.to_owned(),
        response_status: StatusCode::OK.as_u16() as i32,
        response_body,
        created_at,
        expires_at: created_at + jiff::SignedDuration::from_hours(24),
    };
    if let Err(error) = state.jobs().store_idempotency_record(record).await {
        tracing::warn!(%error, idempotency_key, "key-backup idempotency outcome persist failed");
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.keys.backup.command.unlock", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.backup.command.unlock.v1"))]
pub(super) async fn unlock_key_backup(
    aa: AuthArgs,
    backup_id: PathParam<String>,
    body: JsonBody<arkret_models_crypto::KeysBackupsUnlockRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> coland_http::result::GuardedJsonResult<arkret_models_applet::KeysBackupsUnlockResponseBody> {
    crate::routing::authority_commit::no_store(res);
    let state = depot.get_typed::<AppState>().expect("state injected");
    let account_proof = match body.into_inner().proof {
        arkret_models_crypto::KeyBackupUnlockProof::CurrentDevice(proof)
        | arkret_models_crypto::KeyBackupUnlockProof::RecoverySession(proof) => proof,
    };
    let session = aa.authenticated_session(state, req).await?;
    if session.agent_session().is_some() {
        return Err(AppError::not_found("key backup unavailable"));
    }
    let backup_id = backup_id.into_inner();
    // spec `keys_backups_unlock_request_body` (additionalProperties: false):
    // `{proof}` only; the unlock proof MUST NOT travel in a header or query.
    let proof = serde_json::to_value(&account_proof).map_err(|error| {
        AppError::internal(format!("key backup unlock proof serialize: {error}"))
    })?;
    let request_digest = arkret_canonical::canonical_sha256(
        &KeysBackupsUnlockRequestBody::account(account_proof.clone()),
    )
    .map_err(|error| AppError::internal(error.to_string()))?;
    let holder = match session.session_grant.as_ref() {
        Some(grant) => arkret_canonical::canonical_json_string(
            &json!({"session_grant_ref":grant.grant_ref(),"cnf_jkt":grant.cnf_jkt}),
        )
        .map_err(|error| AppError::internal(error.to_string()))?,
        None => session.require_human_device_id().clone(),
    };
    if let arkret_models_crypto::KeyBackupUnlockAuthority::RecoverySession {
        recovery_session_id,
    } = &account_proof.authority
    {
        let grant = session
            .session_grant
            .as_ref()
            .ok_or_else(|| AppError::capability_denied("recovery grant required"))?;
        if grant.credential_class
            != arkret_models_identity::SessionGrantCredentialClass::RecoverySession
        {
            return Err(AppError::capability_denied("recovery grant required"));
        }
        if !state
            .key_backups()
            .reserve_recovery_unlock_attempt(
                recovery_session_id.as_str(),
                &holder,
                &request_digest,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .map_err(|error| AppError::capability_denied(error.to_string()))?
        {
            tracing::warn!(recovery_session_id=%recovery_session_id, "recovery backup unlock attempt rate exceeded");
            return Err(crate::app_error!(
                RateLimited,
                "recovery unlock attempt rate limit"
            ));
        }
    }
    let Some(backup) = state
        .key_backups()
        .backup(&backup_id)
        .await
        .map_err(|error| AppError::internal(format!("key backup lookup failed: {error}")))?
    else {
        return Err(AppError::not_found("key backup not found"));
    };
    if !backup_actor_matches(&backup, &local_backup_actor(state, &session.actor)?) {
        return Err(AppError::not_found("key backup not found"));
    }
    // The path `backup_id` and `proof.backup_id` MUST match: the envelope is
    // looked up by the path id and the shape check below requires
    // `proof.backup_id` to equal the envelope's own `backup_id`.
    if let Err(error) = verify_key_backup_unlock_proof(state, &proof, &session, &backup).await {
        tracing::warn!(actor=%session.actor, device=%session.require_human_device_id(), %backup_id, %request_digest, %error, "key backup unlock proof rejected");
        return Err(error);
    }
    let deposit = backup
        .pointer("/signature_proof/agent_authorization_event_id")
        .is_some();
    if deposit
        && !matches!(
            account_proof.authority,
            arkret_models_crypto::KeyBackupUnlockAuthority::CurrentDevice { .. }
        )
    {
        return Err(AppError::not_found("key backup not found"));
    }
    let history_reader = if account_proof.content_history.is_some() || deposit {
        Some(crate::routing::events::pcr_history::current_reader(state, &session).await?)
    } else {
        None
    };
    let basis = match &account_proof.authority {
        arkret_models_crypto::KeyBackupUnlockAuthority::CurrentDevice { .. }
            if history_reader.is_some() =>
        {
            coland_storage::KeyBackupUnlockBasis::CurrentHumanPcrHistory {
                reader: Box::new(
                    history_reader
                        .as_ref()
                        .expect("history reader selected")
                        .clone(),
                ),
                proof: Box::new(account_proof.clone()),
            }
        }
        arkret_models_crypto::KeyBackupUnlockAuthority::CurrentDevice { .. } => {
            coland_storage::KeyBackupUnlockBasis::CurrentDevice {
                basis: unlock_active_basis(state, &account_proof.account_id, &backup).await?,
                device_id: account_proof.requesting_device_id.clone(),
            }
        }
        arkret_models_crypto::KeyBackupUnlockAuthority::RecoverySession { .. } => {
            coland_storage::KeyBackupUnlockBasis::RecoverySession
        }
    };
    let authority_id = match &account_proof.authority {
        arkret_models_crypto::KeyBackupUnlockAuthority::CurrentDevice {
            challenge_token, ..
        } => challenge_token.as_str(),
        arkret_models_crypto::KeyBackupUnlockAuthority::RecoverySession {
            recovery_session_id,
        } => recovery_session_id.as_str(),
    };
    let backup = state
        .key_backups()
        .consume_unlock(coland_storage::KeyBackupUnlockCommand {
            basis: &basis,
            authority_id,
            backup,
            request_digest: &request_digest,
            holder: &holder,
            ip: &unlock_client_ip(req),
            now: arkret_canonical::Timestamp::now(),
            daily_limit: state.config().key_backup_daily_download_limit,
        })
        .await
        .map_err(unlock_consumption_error)?;
    if let Some(reader) = &history_reader {
        // Consumption is durable before a body can be published. Reacquire and
        // recheck the current cut after that commit, holding it through handoff.
        let (value, guard) = state
            .key_backups()
            .human_pcr_history_unlock_delivery(reader, &account_proof, &holder)
            .await
            .map_err(|_| AppError::not_found("key backup history source unavailable"))?;
        return coland_http::result::guarded_json_ok(
            if deposit {
                arkret_models_applet::KeysBackupsUnlockResponseBody::Sidecar(
                    arkret_models_applet::SidecarDepositBackupUnlockResponseBody {
                        backup: value,
                        deposit_signer_key: guard
                            .deposit_signer_key()
                            .ok_or_else(|| AppError::not_found("deposit source unavailable"))?
                            .clone(),
                    },
                )
            } else {
                arkret_models_applet::KeysBackupsUnlockResponseBody::Account(value)
            },
            Some(guard),
        );
    }
    let backup = serde_json::from_value(backup)
        .map_err(|error| AppError::internal(format!("stored key backup invalid: {error}")))?;
    coland_http::result::guarded_json_ok(
        arkret_models_applet::KeysBackupsUnlockResponseBody::Account(backup),
        None,
    )
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.keys.backup.command.erase", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.backup.command.erase.v1"))]
pub(super) async fn delete_key_backup(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> Result<(), AppError> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let session_device_id =
        super::delete::require_online_human_device_session(&session)?.to_owned();
    let idempotency_principal_id = arkret_wire::DidCoreId::new(session.actor.clone())
        .map_err(|error| AppError::internal(format!("session actor invalid: {error}")))?;
    let request = req
        .parse_json::<KeysBackupsEraseRequestBody>()
        .await
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    request
        .validate()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let request_hash = arkret_canonical::canonical_sha256(&request)
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let (backup_id, body) = match request {
        KeysBackupsEraseRequestBody::Package {
            request_id,
            backup_id,
            challenge_token,
            proof,
            reason,
        } => (
            backup_id.to_string(),
            super::delete::PackageErase {
                request_id,
                challenge_token,
                proof,
                reason,
            },
        ),
        KeysBackupsEraseRequestBody::SupersededSeries {
            request_id,
            superseded_series_id,
            ..
        } => {
            state
                .security_transactions()
                .erase_superseded_series(coland_storage::SeriesEraseWrite {
                    account: arkret_wire::AccountId::new(
                        idempotency_principal_id,
                        state.service_core_id(),
                    ),
                    device: arkret_wire::DeviceId::new(session_device_id)
                        .map_err(|e| AppError::schema_violation(e.to_string()))?,
                    series: superseded_series_id,
                    request: request_id,
                    digest: request_hash,
                })
                .await
                .map_err(unlock_consumption_error)?;
            return empty_delete_success(res);
        }
    };
    // key-management.md §7.8.1 step 4 (checked FIRST before dual-revision or
    // object existence checks). The ledger is keyed on
    // `(account_id, backup_id, request_id)`, so an identical lost-response
    // retry replays `204 No Content` even if a newer tail backup C was appended
    // afterwards, while reuse of `request_id` with a different body returns
    // `409 duplicate_conflict`.
    let idempotency_key = format!(
        "{}:{backup_id}:{}",
        KEY_BACKUP_DELETE_OPERATION,
        body.request_id.as_str()
    );
    let authenticated_actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        idempotency_principal_id.clone(),
        state.service_core_id(),
    ));
    if accepted_delete_replay(state, &authenticated_actor, &idempotency_key, &request_hash).await? {
        return empty_delete_success(res);
    }

    let account_actor = local_backup_actor(state, &session.actor)?;
    let owned_backup = state
        .key_backups()
        .backup(&backup_id)
        .await
        .map_err(|error| AppError::internal(format!("key backup lookup failed: {error}")))?
        .filter(|backup| backup_actor_matches(backup, &account_actor));
    let Some(backup) = owned_backup else {
        if accepted_delete_replay(state, &authenticated_actor, &idempotency_key, &request_hash)
            .await?
        {
            return empty_delete_success(res);
        }
        return Err(AppError::not_found("key backup not found"));
    };
    let backup_kind = serde_json::from_value::<arkret_models_crypto::KeyBackup>(backup.clone())
        .map_err(|error| AppError::internal(format!("stored backup is invalid: {error}")))?
        .backup_kind;
    let now = arkret_canonical::Timestamp::now();
    let replay = coland_storage::IdempotencyRecord {
        authenticated_actor: authenticated_actor.clone(),
        operation: arkret_wire::ServiceOperationId::SelfKeysBackupCommandEraseV1
            .endpoint_id()
            .to_owned(),
        idempotency_key: idempotency_key.clone(),
        request_hash: request_hash.clone(),
        response_status: i32::from(StatusCode::NO_CONTENT.as_u16()),
        response_body: Value::Null,
        created_at: now,
        expires_at: now
            + jiff::SignedDuration::from_secs(KEY_BACKUP_DELETE_IDEMPOTENCY_TTL_SECONDS),
    };
    let authorized = match authorize_key_backup_delete(
        state,
        &body,
        &backup_id,
        &session.actor,
        &session_device_id,
        replay,
        now,
    )
    .await
    {
        Ok(authorized) => authorized,
        Err(error) => {
            if accepted_delete_replay(state, &authenticated_actor, &idempotency_key, &request_hash)
                .await?
            {
                return empty_delete_success(res);
            }
            return Err(error);
        }
    };
    if let Err(error) = ensure_key_backup_delete_allowed(state, &session.actor, &backup).await {
        if accepted_delete_replay(state, &authenticated_actor, &idempotency_key, &request_hash)
            .await?
        {
            return empty_delete_success(res);
        }
        return Err(error);
    }
    // Policy/root/dual-revision rechecks, single-use challenge consumption,
    // tail deletion, and 204 idempotency persistence share one storage
    // transaction.
    if let Err(error) =
        consume_key_backup_delete_challenge(state, &authorized, backup.clone(), now).await
    {
        if accepted_delete_replay(state, &authenticated_actor, &idempotency_key, &request_hash)
            .await?
        {
            return empty_delete_success(res);
        }
        return Err(error);
    }
    append_audit_log(
        state,
        Some(&session.actor),
        arkret_wire::event_kind_str::AUDIT_ACCESSED,
        json!({
            "access_kind": "key_backup_delete",
            "backup_id": backup_id.clone(),
            "device_id": session_device_id,
            "backup_kind": backup_kind,
            "series_id": backup.get("series_id").cloned().unwrap_or(Value::Null),
            "series_sequence": backup.get("series_sequence").cloned().unwrap_or(Value::Null),
            // Which of the four §7.8 online authority branches carried this delete.
            "delete_proof_kind": authorized.proof_branch,
        }),
        "deleted",
    )
    .await;
    empty_delete_success(res)
}

fn empty_delete_success(res: &mut Response) -> Result<(), AppError> {
    res.status_code(StatusCode::NO_CONTENT);
    Ok(())
}

async fn accepted_delete_replay(
    state: &AppState,
    actor: &arkret_wire::ActorId,
    key: &str,
    request_hash: &str,
) -> Result<bool, AppError> {
    let record = state
        .jobs()
        .scoped_idempotency_record(
            actor,
            arkret_wire::ServiceOperationId::SelfKeysBackupCommandEraseV1.endpoint_id(),
            key,
        )
        .await
        .map_err(|error| {
            AppError::internal(format!("delete idempotency lookup failed: {error}"))
        })?;
    match record {
        Some(record) if record.request_hash == request_hash => {
            if record.response_status != i32::from(StatusCode::NO_CONTENT.as_u16())
                || !record.response_body.is_null()
            {
                return Err(AppError::internal("stored empty delete outcome is corrupt"));
            }
            Ok(true)
        }
        Some(_) => Err(AppError::conflict(
            "request_id was reused with a different delete request body",
        )
        .with_wire_code("duplicate_conflict")),
        None => Ok(false),
    }
}

/// Map a refusal of the consuming transaction onto the unlock operation's
/// registered failures: a moved pointer, series or generation is
/// `backup_revision_stale`, and a device that stopped being current keeps its
/// device code.
fn unlock_consumption_error(error: coland_services::ServiceError) -> AppError {
    use coland_storage::ConflictCode;

    match error.conflict_code() {
        Some(ConflictCode::SignatureInvalid) => super::unlock::key_backup_untrusted_signature(),
        Some(ConflictCode::BackupRevisionStale) => {
            super::unlock::backup_revision_stale(&error.to_string())
        }
        Some(
            code @ (ConflictCode::DeviceRevoked
            | ConflictCode::DeviceGenerationFenced
            | ConflictCode::DeviceUnauthorized),
        ) => arkret_wire::ErrorCode::from_wire(code.as_str()).map_or_else(
            || AppError::capability_denied(error.to_string()),
            |registered| AppError::from_rejection(registered, error.to_string()),
        ),
        Some(ConflictCode::TemporarilyUnavailable) => {
            crate::app_error!(TemporarilyUnavailable, error.to_string())
        }
        Some(coland_storage::ConflictCode::RateLimited) => {
            crate::app_error!(RateLimited, "backup unlock rate limit")
        }
        _ => AppError::conflict(error.to_string()),
    }
}

fn unlock_client_ip(req: &Request) -> String {
    crate::ratelimit::trusted_forwarded_client(req).unwrap_or_else(|| {
        req.remote_addr()
            .as_ipv4()
            .map(|address| address.ip().to_string())
            .or_else(|| {
                req.remote_addr()
                    .as_ipv6()
                    .map(|address| address.ip().to_string())
            })
            .unwrap_or_else(|| "unknown".to_owned())
    })
}

#[test]
fn unlock_rate_limit_requires_registered_conflict_code() {
    use coland_services::ServiceError;
    for render in [
        unlock_consumption_error,
        super::unlock::history_unlock_error,
    ] {
        assert_eq!(
            render(ServiceError::Conflict("rate_limited: quota".into())).wire_code(),
            "rate_limited"
        );
        assert_ne!(
            render(ServiceError::Database("rate_limited".into())).wire_code(),
            "rate_limited"
        );
        assert_ne!(
            render(ServiceError::Conflict("other: rate_limited".into())).wire_code(),
            "rate_limited"
        );
    }
}

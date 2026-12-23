//! Business history root delivery, independent of old MLS private state and
//! completed identity-recovery sessions. No decrypted root enters this module.

use arkret_event_draft::EventContentEnvelopesExt as _;
use arkret_models_crypto::{
    AccountKeyBackupUnlockProof, ContentHistoryBackupAccess, EncryptedEnvelopeEncryptionContext,
    KeyBackup, KeyBackupUnlockAuthority, KeysBackupsUnlockChallenge, KeysBackupsUnlockRequestBody,
    RecoveryMethod, RecoveryPolicy, RecoveryPolicyRef,
};
use arkret_wire::{ActorId, StreamRef};
use coland_storage::{
    AccountContentDeliveryGuard, HumanPcrHistoryReader, PersistenceError, PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::account_content_delivery::DeliveryGuard;
use crate::{AsyncPgConnection, JsonPayloadRow};

fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "failed_precondition: content history root {detail}"
    ))
}

async fn current_reader(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
) -> PersistenceResult<(arkret_wire::RealmId, arkret_canonical::Timestamp)> {
    let cut = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        conn,
        &reader.account_id,
        &reader.device_id,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?
    .ok_or_else(|| denied("current Device has no accepted PCR"))?;
    let realm = cut.authority.realm_id;
    let expires =
        crate::pcr_history_read::qualify(conn, reader, &realm, &reader.account_id.station_id)
            .await?;
    Ok((realm, expires))
}

/// The current policy may advance while retaining the same backup agreement.
/// Verify the old accepted policy independently, then bind the original public
/// key to an active agreement in the current accepted policy.
pub(crate) async fn recipient(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let account = backup
        .actor_id
        .as_account_id()
        .ok_or_else(|| denied("subject"))?;
    let current = crate::pcr_recovery_policy_unit::current_policy(conn, account)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| denied("current policy unavailable"))?;
    let current: RecoveryPolicy =
        serde_json::from_value(current.raw_payload).map_err(PersistenceError::database)?;
    recipient_for_policy(conn, backup, &current).await
}

/// Resolve the holder's live recipient set once under the policy lock.
pub(crate) async fn required_recipients(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
) -> PersistenceResult<std::collections::BTreeSet<String>> {
    let Some(account) = actor.as_account_id() else {
        return Ok(Default::default());
    };
    let policy = crate::pcr_recovery_policy_unit::current_policy(conn, account)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| denied("current policy unavailable"))?;
    let policy: RecoveryPolicy =
        serde_json::from_value(policy.raw_payload).map_err(PersistenceError::database)?;
    if &policy.account_id != account {
        return Err(denied("policy subject mismatch"));
    }
    required_for_policy(&policy, arkret_canonical::Timestamp::now())
}

pub(crate) fn required_for_policy(
    policy: &RecoveryPolicy,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<std::collections::BTreeSet<String>> {
    let actor = ActorId::account(policy.account_id.clone());
    let reference = RecoveryPolicyRef {
        policy_id: policy.policy_id.clone(),
        policy_revision: policy.policy_revision,
    };
    let mut required = std::collections::BTreeSet::new();
    let mut enabled = false;
    for method in &policy.methods {
        let RecoveryMethod::RecoveryUnlock { keys } = method else {
            continue;
        };
        enabled = true;
        for key in keys {
            let agreement = key.backup_hpke.key_agreement_ref.as_str();
            let recipient = arkret_models_crypto::key_backup::BackupRecoveryRecipient {
                subject: &actor,
                policy_ref: &reference,
                key_agreement_ref: agreement,
                hpke_suite: Some("ak.hpke_x25519_aead_chacha20poly1305.v1"),
            };
            if recipient.validate(policy, at).is_ok() {
                required.insert(agreement.to_owned());
            }
        }
    }
    if enabled && required.is_empty() {
        return Err(denied("no currently usable recovery recipient"));
    }
    Ok(required)
}

pub(crate) async fn recipient_for_policy(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
    current: &RecoveryPolicy,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let account = backup
        .actor_id
        .as_account_id()
        .ok_or_else(|| denied("recipient subject"))?;
    let reference = backup
        .recovery_policy_ref
        .as_ref()
        .ok_or_else(|| denied("policy reference"))?;
    let old = sql_query("SELECT p.raw_payload AS payload FROM recovery_policies p JOIN policy_current_states c ON c.policy_id=('ak:policy:' || p.id::text) AND c.current_commit_id=(p.acceptance_basis #>> '{}') AND c.value=p.raw_payload WHERE p.raw_payload->>'policy_id'=$1 AND p.version=$2 AND p.principal_id=$3 AND p.station_id=$4 FOR SHARE OF p")
        .bind::<Text,_>(reference.policy_id.as_str())
        .bind::<crate::Integer,_>(i32::try_from(reference.policy_revision).map_err(PersistenceError::database)?)
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| denied("original accepted policy unavailable"))?;
    let old: RecoveryPolicy =
        serde_json::from_value(old.payload).map_err(PersistenceError::database)?;
    backup
        .validate_recovery_recipient(&old, backup.created_at)
        .map_err(denied)?;
    let key_ref = backup
        .encryption
        .recipient_key_ref
        .as_deref()
        .ok_or_else(|| denied("HPKE recipient"))?;
    let current_ref = RecoveryPolicyRef {
        policy_id: current.policy_id.clone(),
        policy_revision: current.policy_revision,
    };
    arkret_models_crypto::key_backup::BackupRecoveryRecipient {
        subject: &backup.actor_id,
        policy_ref: &current_ref,
        key_agreement_ref: key_ref,
        hpke_suite: backup.encryption.hpke_suite.as_deref(),
    }
    .validate(current, arkret_canonical::Timestamp::now())
    .map_err(denied)?;
    let key = |policy: &RecoveryPolicy| {
        policy
            .methods
            .iter()
            .filter_map(|method| match method {
                RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
                _ => None,
            })
            .flatten()
            .find(|key| key.backup_hpke.key_agreement_ref.as_str() == key_ref)
            .map(|key| {
                (
                    key.backup_hpke.public_key_multibase.clone(),
                    key.expires_at.min(key.backup_hpke.expires_at),
                )
            })
    };
    let old_key = key(&old).ok_or_else(|| denied("original recipient key"))?;
    let current_key = key(current).ok_or_else(|| denied("current recipient key"))?;
    if old_key.0 != current_key.0 {
        return Err(denied("recipient key changed"));
    }
    Ok(current
        .expires_at
        .map_or(current_key.1, |expiry| expiry.min(current_key.1)))
}

pub(crate) async fn qualify(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    history: &ContentHistoryBackupAccess,
    backup_id: &arkret_wire::BackupId,
) -> PersistenceResult<(KeyBackup, arkret_canonical::Timestamp)> {
    if history.root_refs.is_empty() {
        return Err(denied("empty history selection"));
    }
    let (control, expires) = current_reader(conn, reader).await?;
    let actor = ActorId::account(reader.account_id.clone());
    // A producer can sometimes fetch an individual original outside the
    // current membership window. Root recovery requires the history window too.
    let is_sidecar =
        crate::sidecar_authority_cut::private_id(conn, &history.source.stream_ref.scope_ref())
            .await?;
    let floor = match (&history.source.stream_ref, is_sidecar.as_ref()) {
        (StreamRef::Realm { .. }, Some(sidecar_id)) => {
            let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            crate::sidecar_authority_cut::controller_floor_in_connection(
                conn, &project, sidecar_id, &actor,
            )
            .await?
        }
        (StreamRef::Realm { realm_id }, None) if realm_id != &control => {
            crate::account_stream_scan::snapshot_realm_floor_in_connection(conn, realm_id, &actor)
                .await?
        }
        _ => None,
    };
    if floor.is_none_or(|cut| history.source.stream_position < cut.oldest_position) {
        return Err(denied("outside current business history"));
    }
    let coland_storage::MemberCommittedEventRead::Read(view) =
        crate::account_stream_scan::committed_event_for_member_in_connection(
            conn,
            &history.source.event_id,
            &actor,
            &reader.account_id.station_id,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
    else {
        return Err(denied("original unavailable"));
    };
    let arkret_wire::CommittedEventView::Full(original) = *view else {
        return Err(denied("full original required"));
    };
    if original.commit.commit_id != history.source.commit_id
        || original.commit.stream_ref != history.source.stream_ref
        || original.commit.stream_position != history.source.stream_position
        || original.event.scope_ref != history.source.stream_ref.scope_ref()
    {
        return Err(denied("original coordinates"));
    }
    let coverage = sql_query("SELECT jsonb_build_object('coverage',coverage,'backup_source',backup_source) AS payload FROM content_originals WHERE event_id=$1 AND commit_id=$2 FOR SHARE")
        .bind::<Text,_>(history.source.event_id.as_str()).bind::<Text,_>(history.source.commit_id.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| denied("retained coverage unavailable"))?;
    // A forwarded source was required only for a foreign human original.
    // Verify it at the retained Commit, independently of today's read grant.
    if !coverage.payload["backup_source"].is_null() {
        let bound: coland_storage::BoundContentBackupSource =
            serde_json::from_value(coverage.payload["backup_source"].clone()).map_err(denied)?;
        let attestation = &bound.source.attestation;
        if !arkret_wire::ProtocolTimeToleranceScenario::ContentBackupReplay.accepts_window(
            attestation.attested_at,
            attestation.expires_at,
            original.commit.committed_at,
        ) {
            return Err(denied(
                "original backup source did not cover the retained Commit",
            ));
        }
        bound
            .source
            .validate_submission_binding(
                &original.event,
                &attestation.producer,
                &attestation.destination_service_id,
                &original
                    .event
                    .event_content_protections_digest()
                    .map_err(denied)?,
                &bound.service_resolutions,
            )
            .map_err(denied)?;
        arkret_identity::content_backup_source::verify_content_backup_source_signature(
            &bound.source,
            &bound.service_resolutions,
        )
        .map_err(denied)?;
    }
    let coverage: crate::content_dependencies::StoredContentCoverage =
        serde_json::from_value(coverage.payload["coverage"].clone())
            .map_err(PersistenceError::database)?;
    let carriers = original.event.event_content_envelopes().map_err(denied)?;
    if coverage.source != history.source
        || history.root_refs.iter().any(|root| {
            !coverage.root_refs.contains(root)
                || !carriers.iter().any(|carrier| {
                    let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                        &carrier.envelope.encryption_context;
                    protection.root_refs.contains(root)
                })
        })
    {
        return Err(denied("selection is outside original signed protection"));
    }
    // Mapping is derived from both immutable signed indices and the original
    // Event protection. The caller's alternate backup ID alone grants nothing.
    crate::pcr_recovery_policy_unit::current_policy(conn, &reader.account_id)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    let (subject, custodian) =
        crate::content_root_packages::subjects_in_connection(conn, backup_id).await?;
    if subject != actor || custodian != actor {
        return Err(denied("wrong backup custodian"));
    }
    crate::key_backup::lock_backup_series_in_connection(conn, &subject).await?;
    let wanted = history
        .root_refs
        .iter()
        .map(|root| root.as_str().to_owned())
        .collect::<Vec<_>>();
    let packet = crate::content_root_packages::read_in_connection(conn, backup_id, &wanted)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    if packet.actor != actor
        || packet.recipient_subject != actor
        || history.root_refs.iter().any(|root| {
            !packet.roots.iter().any(|(r, context)| {
                r == root && context.effective_scope == original.event.scope_ref
            })
        })
    {
        return Err(denied("package does not cover the original roots"));
    }
    let mut replacement = false;
    for (root, context) in &packet.roots {
        let accepted = sql_query("SELECT root_context AS payload FROM content_original_roots WHERE event_id=$1 AND root_ref=$2 AND backup_actor_id=$3 FOR SHARE")
            .bind::<Text,_>(history.source.event_id.as_str()).bind::<Text,_>(root.as_str())
            .bind::<Text,_>(packet.actor.to_string()).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| denied("original root context unavailable"))?;
        if accepted.payload != serde_json::to_value(context).map_err(PersistenceError::database)? {
            return Err(denied("original root context changed"));
        }
        let original_ids = carriers
            .iter()
            .filter_map(|carrier| {
                let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                    &carrier.envelope.encryption_context;
                protection
                    .root_refs
                    .contains(root)
                    .then_some(protection.backup_refs.iter().cloned())
            })
            .flatten()
            .collect::<Vec<_>>();
        replacement |= !original_ids.contains(backup_id);
        crate::content_root_packages::require_original_binding(
            conn,
            &original_ids,
            &packet.actor,
            root,
            context,
        )
        .await?;
    }
    let backup = crate::content_root_packages::read_retained_envelope(conn, backup_id).await?;
    if backup.backup_id != *backup_id {
        return Err(denied("backup identity differs"));
    }
    if backup.actor_id != actor {
        return Err(denied("backup must belong to the current Account"));
    }
    // Only secret storage participates in the active series.
    if replacement && backup.backup_kind == arkret_models_crypto::BackupKind::SecretStorage {
        let active = crate::key_backup_current_states::confirmed_key_backup_pointer_for_active_device_in_connection(
            conn, &reader.account_id, &reader.device_id, arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| denied("current series unavailable"))?;
        if active.secret_storage.series_id() != Some(&backup.series_id) {
            return Err(denied("replacement outside the active series"));
        }
    }
    let until = expires
        .min(recipient(conn, &backup).await?)
        .min(backup.expires_at.unwrap_or(expires));
    if until <= arkret_canonical::Timestamp::now() {
        return Err(denied("history packet expired"));
    }
    Ok((backup, until))
}

pub(crate) async fn verify_proof(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    proof: &AccountKeyBackupUnlockProof,
    backup: &KeyBackup,
) -> PersistenceResult<()> {
    proof.validate().map_err(denied)?;
    let KeyBackupUnlockAuthority::CurrentDevice { challenge_token } = &proof.authority else {
        return Err(denied("requires current Device PoP"));
    };
    let stored = sql_query("SELECT challenge AS payload FROM key_backup_unlock_authorities WHERE authority_id=$1 AND kind='current_device'")
        .bind::<Text,_>(challenge_token.as_str()).get_result::<JsonPayloadRow>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?.ok_or_else(|| denied("challenge unavailable"))?;
    let challenge: KeysBackupsUnlockChallenge =
        serde_json::from_value(stored.payload).map_err(PersistenceError::database)?;
    challenge
        .validate_for_request(&challenge.request_body(), &backup.backup_id)
        .map_err(denied)?;
    proof.validate_for_challenge(&challenge).map_err(denied)?;
    if proof.account_id != reader.account_id
        || proof.requesting_device_id != reader.device_id
        || challenge.account_id != proof.account_id
        || challenge.requesting_device_id != proof.requesting_device_id
        || challenge.backup_id != proof.backup_id
        || backup.backup_id != proof.backup_id
        || challenge.series_id != proof.series_id
        || backup.series_id != proof.series_id
        || backup.backup_kind != proof.backup_kind
        || challenge.ciphertext_digest != proof.ciphertext_digest
        || backup.ciphertext_digest != proof.ciphertext_digest
        || challenge.challenge != proof.challenge
        || challenge.audience != proof.audience
        || challenge.service_id != proof.service_id
        || proof.service_id != reader.account_id.station_id
        || challenge.content_history != proof.content_history
        || proof.issued_at != challenge.issued_at
        || !arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge
            .accepts_at(challenge.issued_at, arkret_canonical::Timestamp::now())
        || proof.expires_at != challenge.expires_at
    {
        return Err(denied("proof differs from exact server challenge"));
    }
    let cut = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        conn,
        &reader.account_id,
        &reader.device_id,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?
    .ok_or_else(|| denied("current Device unavailable"))?;
    let authorization = cut
        .authority
        .authorization
        .ok_or_else(|| denied("authorization unavailable"))?;
    let did_key = authorization.payload.device_public_key_did.as_str();
    let fragment = did_key
        .strip_prefix("did:key:")
        .ok_or_else(|| denied("Device key"))?;
    let method = &proof.signature_proof.verification_method;
    if crate::key_backup_current_states::verification_method_device(method, &reader.account_id)
        .as_ref()
        != Some(&reader.device_id)
        && method.as_str() != format!("{did_key}#{fragment}")
        && method.as_str() != format!("{did_key}#device")
    {
        return Err(denied("signer method"));
    }
    let key = arkret_canonical::multibase::decode_ed25519_multibase(fragment).map_err(denied)?;
    if !arkret_signatures::verify_detached_ed25519_signature(
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.to_vec(),
        },
        &proof.signing_payload_bytes().map_err(denied)?,
        proof.signature_proof.signature.as_str(),
    ) {
        return Err(denied("signature invalid"));
    }
    Ok(())
}

pub(crate) fn proof_digest(proof: &AccountKeyBackupUnlockProof) -> PersistenceResult<String> {
    arkret_canonical::canonical_sha256(&KeysBackupsUnlockRequestBody::account(proof.clone()))
        .map_err(PersistenceError::database)
}

/// Direct lookup is restricted to one signed private item for this controller.
/// PCR root reads still require an explicit protection selection.
pub(crate) async fn qualify_request(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    history: Option<&ContentHistoryBackupAccess>,
    id: &arkret_wire::BackupId,
) -> PersistenceResult<(KeyBackup, arkret_canonical::Timestamp)> {
    if let Some(history) = history {
        return qualify(conn, reader, history, id).await;
    }
    let (_, until) = current_reader(conn, reader).await?;
    let actor = ActorId::account(reader.account_id.clone());
    crate::key_backup::lock_backup_series_in_connection(conn, &actor).await?;
    let backup = crate::content_root_packages::read_retained_envelope(conn, id).await?;
    if backup.actor_id != actor
        || backup
            .signature_proof
            .agent_authorization_event_ref
            .is_none()
    {
        return Err(denied("private deposit owner"));
    }
    let [item] = backup.contents.as_slice() else {
        return Err(denied("single private deposit required"));
    };
    Box::pin(require_private_item_access(
        conn,
        &reader.account_id,
        &reader.device_id,
        item,
    ))
    .await?;
    let expires = recipient(conn, &backup)
        .await?
        .min(until)
        .min(backup.expires_at.unwrap_or(until));
    if expires <= arkret_canonical::Timestamp::now() {
        return Err(denied("private deposit expired"));
    }
    Ok((backup, expires))
}

pub(crate) async fn require_private_item_access(
    conn: &mut AsyncPgConnection,
    owner: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
    item: &arkret_models_crypto::SecretStorageContentIndex,
) -> PersistenceResult<()> {
    let actor = ActorId::account(owner.clone());
    let private;
    let sidecar = if let Some(segment) = &item.capture_segment {
        private = segment.realm_id.clone();
        &private
    } else {
        let context = item
            .root_context
            .as_ref()
            .ok_or_else(|| denied("private chat root required"))?;
        private = crate::sidecar_authority_cut::private_id(conn, &context.effective_scope)
            .await?
            .ok_or_else(|| denied("private chat root required"))?;
        &private
    };
    let project = crate::sidecar_authority_cut::source_project(conn, sidecar).await?;
    let floor = crate::sidecar_authority_cut::controller_floor_in_connection(
        conn, &project, sidecar, &actor,
    )
    .await?
    .ok_or_else(|| denied("private history unavailable"))?;
    if let Some(segment) = &item.capture_segment {
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
        };
        let original = crate::committed_disclosure::accepted_full_event_in_connection(
            conn,
            &segment.start_event_ref,
        )
        .await?
        .ok_or_else(|| denied("capture start unavailable"))?;
        if original.commit.stream_position < floor.oldest_position
            || original.event.scope_ref != scope
            || original.event.kind != arkret_wire::EventKind::CallRecordingStart
        {
            return Err(denied("capture scope differs"));
        }
        let start = serde_json::from_value(serde_json::json!(original.event.payload))
            .map_err(PersistenceError::database)?;
        if crate::call_state_current_states::capture::index_for(&original.event, &start)?
            != serde_json::json!(item)
        {
            return Err(denied("segment does not match start"));
        }
        let row=sql_query("SELECT value#>'{details,artifact,blob_ref}' AS payload FROM call_component_current_states
            WHERE source_stream_ref=$1 AND call_id=$2 AND selector->>'recording_id'=$3 AND value->>'status'='ready'")
            .bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(original.commit.stream_ref)).bind::<Text,_>(segment.call_id.as_str())
            .bind::<Text,_>(segment.recording_id.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(||denied("ready artifact unavailable"))?;
        let reference = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let endpoint = arkret_wire::EndpointId::Device {
            device_id: device.clone(),
        };
        if Box::pin(crate::call_state_current_states::capture_blob_access(
            conn, &scope, &actor, &endpoint, &reference,
        ))
        .await?
            != Some(true)
        {
            return Err(denied("capture read unavailable"));
        }
    }
    Ok(())
}

struct HistoryDelivery {
    signer: Option<arkret_models_applet::DepositSignerKey>,
    held: Box<DeliveryGuard>,
    checked_at: arkret_canonical::Timestamp,
    expires: arkret_canonical::Timestamp,
}
#[async_trait::async_trait]
impl AccountContentDeliveryGuard for HistoryDelivery {
    fn deposit_signer_key(&self) -> Option<&arkret_models_applet::DepositSignerKey> {
        self.signer.as_ref()
    }
    fn permits_handoff(&self) -> bool {
        let now = arkret_canonical::Timestamp::now();
        self.checked_at <= now && now < self.expires
    }
    async fn prepare_handoff(&mut self) -> bool {
        self.held.probe().await.is_ok() && self.permits_handoff()
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

pub(crate) async fn issue(
    pool: &crate::PgPool,
    reader: &HumanPcrHistoryReader,
    challenge: &KeysBackupsUnlockChallenge,
) -> PersistenceResult<KeysBackupsUnlockChallenge> {
    challenge
        .validate_for_request(&challenge.request_body(), &challenge.backup_id)
        .map_err(denied)?;
    if challenge.account_id != reader.account_id
        || challenge.requesting_device_id != reader.device_id
        || challenge.service_id != reader.account_id.station_id
    {
        return Err(denied("challenge caller"));
    }
    let history = challenge.content_history.as_ref();
    let mut held = DeliveryGuard::begin(pool).await?;
    current_reader(held.connection(), reader).await?;
    // Check a durable request identity before interpreting a changed selection.
    // The writer repeats this check under its account lock for concurrent first
    // issuance; this immutable read introduces no reverse row-lock ordering.
    let known = sql_query("SELECT challenge AS payload FROM key_backup_unlock_authorities WHERE account_id=$1 AND device_id=$2 AND kind='current_device' AND challenge->>'backup_id'=$3 AND challenge->>'request_id'=$4 ORDER BY verified_at DESC,authority_id DESC LIMIT 1")
        .bind::<Text,_>(arkret_canonical::canonical_json_string(&reader.account_id).map_err(PersistenceError::database)?)
        .bind::<Text,_>(reader.device_id.as_str()).bind::<Text,_>(challenge.backup_id.as_str()).bind::<Text,_>(challenge.request_id.as_str())
        .get_result::<JsonPayloadRow>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    if let Some(known) = known {
        let known: KeysBackupsUnlockChallenge =
            serde_json::from_value(known.payload).map_err(PersistenceError::database)?;
        if known.request_body() != challenge.request_body() {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: unlock issuance request changed".into(),
            ));
        }
    }
    let (backup, _) =
        qualify_request(held.connection(), reader, history, &challenge.backup_id).await?;
    if challenge.series_id != backup.series_id
        || challenge.ciphertext_digest != backup.ciphertext_digest
    {
        return Err(denied("challenge immutable object"));
    }
    let stored = crate::key_backup_unlock::issue_unlock_in_connection(
        held.connection(),
        serde_json::to_value(challenge).map_err(PersistenceError::database)?,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?;
    held.commit().await?;
    serde_json::from_value(stored).map_err(PersistenceError::database)
}

pub(crate) async fn delivery(
    pool: &crate::PgPool,
    reader: &HumanPcrHistoryReader,
    proof: &AccountKeyBackupUnlockProof,
    holder: &str,
) -> PersistenceResult<(KeyBackup, Box<dyn AccountContentDeliveryGuard>)> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let history = proof.content_history.as_ref();
    let (backup, expires) =
        qualify_request(held.connection(), reader, history, &proof.backup_id).await?;
    verify_proof(held.connection(), reader, proof, &backup).await?;
    let KeyBackupUnlockAuthority::CurrentDevice {
        challenge_token, ..
    } = &proof.authority
    else {
        return Err(denied("Device PoP"));
    };
    let delivered = sql_query("SELECT to_jsonb(e) AS payload FROM key_backup_unlock_entries e WHERE authority_id=$1 AND backup_id=$2 AND request_digest=$3 AND holder=$4 AND consumed_at IS NOT NULL FOR SHARE")
        .bind::<Text,_>(challenge_token.as_str()).bind::<Text,_>(proof.backup_id.as_str())
        .bind::<Text,_>(proof_digest(proof)?).bind::<Text,_>(holder)
        .get_result::<JsonPayloadRow>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    if delivered.is_none() {
        return Err(denied("has no durable exact consumption"));
    }
    let signer = if backup
        .signature_proof
        .agent_authorization_event_ref
        .is_some()
    {
        let source=sql_query("SELECT writer_admission AS payload FROM key_backup_identities WHERE id=$1 AND deleted_at IS NULL FOR SHARE")
            .bind::<diesel::sql_types::Uuid,_>(crate::ids::typed_uuid_part_expect_internal(backup.backup_id.as_str())).get_result::<JsonPayloadRow>(held.connection()).await.map_err(PersistenceError::database)?;
        let admission: crate::key_backup_authority::BackupWriterAdmission =
            serde_json::from_value(source.payload).map_err(PersistenceError::database)?;
        Some(admission.deposit_signer(&backup)?)
    } else {
        None
    };
    held.probe().await?;
    Ok((
        backup,
        Box::new(HistoryDelivery {
            signer,
            held,
            checked_at: arkret_canonical::Timestamp::now(),
            expires,
        }),
    ))
}

//! Sole PCR write for an approved device revocation.
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceOrPrincipalRef, DeviceRevokePayload,
};
use arkret_wire::StreamCommit;
use coland_storage::{
    AuthorityCommitWriteOutcome, ConflictCode, DeviceRevokeWrite, PersistenceError,
};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension, RunQueryDsl};

use super::{AsyncPgConnection, PgTransactionError};
use crate::authority_commit::{
    commit_verified_pcr_revoke_in_connection, queue_event_in_connection,
};
use crate::pcr_device_status_fold::PcrDeviceLifecycle;
use crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection;

#[derive(QueryableByName)]
struct RealmLockRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
}

#[derive(QueryableByName)]
struct AcceptedRevocationRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    envelope: serde_json::Value,
}

/// Every refusal carries a registered [`ConflictCode`] prefix so the serving
/// layer can map it to a wire code without reading diagnostics.
fn rejected(code: ConflictCode, reason: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("{code}: {reason}")).into()
}

pub(super) async fn commit_device_revoke_in_connection(
    conn: &mut AsyncPgConnection,
    write: DeviceRevokeWrite,
) -> Result<StreamCommit, PgTransactionError> {
    let resource = &write.approval;
    resource
        .validate_structural()
        .map_err(PersistenceError::wire_validation)?;
    let event = &write.commit.event;
    let commit = &write.commit.commit;
    let authorizer = &resource.authorizing_device_id;
    let payload: DeviceRevokePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(|error| {
        rejected(
            ConflictCode::SchemaViolation,
            &format!("revoke payload is invalid: {error}"),
        )
    })?;
    payload
        .validate()
        .map_err(|error| rejected(ConflictCode::SchemaViolation, &error.to_string()))?;
    if !matches!(&payload.revoked_by, DeviceOrPrincipalRef::DeviceId(id) if id == authorizer) {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "revoke producer differs from the authorizing device",
        ));
    }
    let actor = event.actor_id.as_account_id().ok_or_else(|| {
        rejected(
            ConflictCode::FailedPrecondition,
            "revoke actor is not the transaction Account",
        )
    })?;
    if actor != &resource.account_id || event.executed_by.is_some() {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "revoke actor or executor differs from the transaction",
        ));
    }
    let proof = event.producer_proof.as_ref().ok_or_else(|| {
        rejected(
            ConflictCode::SignatureInvalid,
            "revoke producer proof is absent",
        )
    })?;

    // Every accepted PCR writer takes this row lock before changing its head.
    // Reading device status after it prevents a stale authorization from being
    // used while this revocation advances the same Realm stream.
    let lock = sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .get_result::<RealmLockRow>(&mut *conn)
        .await
        .optional()?
        .ok_or_else(|| rejected(ConflictCode::FailedPrecondition, "PCR authority is absent"))?;
    if lock.realm_id
        != event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str()
    {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "PCR authority lock differs from Event Realm",
        ));
    }
    let accepted = sql_query("SELECT c.commit_json, e.envelope FROM stream_commits c
        JOIN canonical_events e ON e.pk=c.event_pk JOIN device_revoke_approvals a ON a.event_id=e.envelope->>'event_id'
        WHERE a.event_id=$1 AND a.approval=$2")
        .bind::<Text,_>(event.event_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(resource).map_err(PersistenceError::database)?)
        .get_result::<AcceptedRevocationRow>(&mut *conn).await.optional()?;
    if let Some(accepted) = accepted {
        if accepted.envelope != serde_json::to_value(event).map_err(PersistenceError::database)? {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "changed revoke event",
            ));
        }
        return serde_json::from_value(accepted.commit_json)
            .map_err(|e| PersistenceError::database(e).into());
    }
    let now = arkret_canonical::Timestamp::now();
    if resource.revoke_event_id != event.event_id
        || !arkret_wire::ProtocolTimeToleranceScenario::DeviceRevoke.accepts_window(
            resource.issued_at,
            resource.expires_at,
            now,
        )
        || resource.station_id != actor.station_id
        || authorizer == &payload.device_id
        || !proof
            .verification_method
            .binds_device(&actor.principal_id, authorizer)
    {
        return Err(rejected(
            ConflictCode::CapabilityDenied,
            "device revoke approval is expired or mismatched",
        ));
    }
    crate::pcr_private_authority::require_active_account_owner(conn, actor).await?;
    crate::endpoint_authority::require_revoke_devices(
        conn,
        actor,
        authorizer,
        &payload.device_id,
        now,
    )
    .await?;
    let target =
        confirmed_pcr_device_status_cut_in_connection(conn, actor, &payload.device_id, now)
            .await?
            .ok_or_else(|| {
                rejected(
                    ConflictCode::FailedPrecondition,
                    "missing target authorization",
                )
            })?;
    if target.lifecycle != PcrDeviceLifecycle::Active
        || target.authority.current_generation != Some(resource.device_generation)
    {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "stale target authorization",
        ));
    }
    let selector = crate::device_revocations::current_device_binding_in_transaction(
        conn,
        &actor.principal_id,
        &actor.station_id,
        payload.device_id.as_str(),
    )
    .await?
    .ok_or_else(|| rejected(ConflictCode::FailedPrecondition, "missing target binding"))?;
    crate::device_revocations::lock_artifact_devices_in_transaction(conn, &[&selector]).await?;
    let status =
        confirmed_pcr_device_status_cut_in_connection(conn, &resource.account_id, authorizer, now)
            .await?
            .ok_or_else(|| {
                rejected(
                    ConflictCode::FailedPrecondition,
                    "authorizing device has no confirmed PCR cut",
                )
            })?;
    let authorization = status.authority.authorization.as_ref().ok_or_else(|| {
        rejected(
            ConflictCode::FailedPrecondition,
            "authorizing device has no authorization",
        )
    })?;
    if status.authority.realm_id
        != event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
        || status.lifecycle != PcrDeviceLifecycle::Active
        || status.authority.current_generation != Some(resource.device_generation)
    {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "authorizing device is not active at this PCR cut",
        ));
    }
    let did_key = authorization
        .payload
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| {
            rejected(
                ConflictCode::SignatureInvalid,
                "current device authorization has no did:key public key",
            )
        })?;
    let public_key =
        arkret_canonical::multibase::decode_ed25519_multibase(did_key).map_err(|_| {
            rejected(
                ConflictCode::SignatureInvalid,
                "current device authorization key is invalid",
            )
        })?;
    let envelope_bytes = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(|error| {
            rejected(
                ConflictCode::SignatureInvalid,
                &format!("revoke proof envelope is invalid: {error}"),
            )
        })?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &envelope_bytes,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public_key.to_vec(),
        },
        arkret_canonical::DigestSuite::Sha256,
    )
    .map_err(|_| {
        rejected(
            ConflictCode::SignatureInvalid,
            "revoke producer proof does not match current device key",
        )
    })?;

    // Preserve the authorizer's verified pre-revocation cut. A later
    // self-PCR read cannot reconstruct this fact from live Device state.
    let historical = crate::producer_signer_keys::prepare_confirmed_human_outcome_in_connection(
        conn,
        event,
        commit,
        &status,
        &resource.account_id,
        authorizer,
    )
    .await?;
    queue_event_in_connection(conn, event, write.queued_at).await?;
    match commit_verified_pcr_revoke_in_connection(conn, &write.commit).await? {
        AuthorityCommitWriteOutcome::Committed => {
            crate::producer_signer_keys::retain_self_outcome_in_connection(
                conn, event, commit, historical,
            )
            .await?;
        }
        AuthorityCommitWriteOutcome::Duplicate => {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "revoke Event was committed outside this revocation unit",
            ));
        }
        AuthorityCommitWriteOutcome::StaleAuthority(_) => {
            return Err(rejected(
                ConflictCode::CasConflict,
                "PCR authority changed before revoke commit",
            ));
        }
    }
    crate::pcr_device_revocations::project_device_revoke_in_connection(conn, event, commit).await?;
    let transition = coland_storage::DeviceRevocationTransition {
        selector,
        committed_at: commit.committed_at,
        revoke_ref: arkret_wire::CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
            stream_ref: commit.stream_ref.clone(),
        },
    };
    crate::device_revocations::commit_revocation_in_connection(conn, &transition).await?;
    sql_query(
        "INSERT INTO device_revoke_approvals(event_id,approval,realm_id,commit_id)
       VALUES($1,$2,$3,$4)",
    )
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(resource).map_err(PersistenceError::database)?)
    .bind::<Text, _>(&lock.realm_id)
    .bind::<Text, _>(commit.commit_id.as_str())
    .execute(&mut *conn)
    .await?;
    sql_query("UPDATE sessions s SET revoked_at=$4,updated_at=GREATEST(s.updated_at,$4) FROM accounts a WHERE s.account_pk=a.pk AND a.principal_id=$1 AND a.station_id=$2 AND s.actor_id=$1 AND s.device_id=$3 AND s.revoked_at IS NULL")
        .bind::<Text,_>(actor.principal_id.as_str()).bind::<Text,_>(actor.station_id.as_str()).bind::<Text,_>(payload.device_id.as_str()).bind::<Timestamptz,_>(now).execute(&mut *conn).await?;
    sql_query("UPDATE devices SET revoked_at=$4,updated_at=GREATEST(updated_at,$4) WHERE actor_id=$1 AND station_id=$2 AND device_id=$3 AND revoked_at IS NULL")
        .bind::<Text,_>(actor.principal_id.as_str()).bind::<Text,_>(actor.station_id.as_str()).bind::<Text,_>(payload.device_id.as_str()).bind::<Timestamptz,_>(now).execute(&mut *conn).await?;
    sql_query("UPDATE mls_key_packages SET claimed_by_mls_group_id='revoked',claimed_at=NULL,claim_expires_at_unix_ms=NULL WHERE owner_actor_id=$1 AND device_id=$2 AND consumed_at IS NULL")
        .bind::<Jsonb,_>(serde_json::to_value(&event.actor_id).map_err(PersistenceError::database)?).bind::<Text,_>(payload.device_id.as_str()).execute(&mut *conn).await?;
    sql_query("INSERT INTO secret_storage_rotation_needed(realm_id,revoke_commit_id)
        VALUES ($1,$2) ON CONFLICT(realm_id) DO UPDATE SET revoke_commit_id=EXCLUDED.revoke_commit_id, switch_commit_id=NULL")
        .bind::<Text,_>(&lock.realm_id).bind::<Text,_>(commit.commit_id.as_str()).execute(&mut *conn).await?;
    crate::pcr_device_current_states::publish_device_list_change_in_connection(conn, actor).await?;
    Ok(commit.clone())
}

pub(super) async fn erase_superseded_series(
    conn: &mut AsyncPgConnection,
    write: coland_storage::SeriesEraseWrite,
) -> Result<(), PgTransactionError> {
    let account = &write.account;
    crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    let realm = sql_query("SELECT a.realm_id FROM realm_authorities a JOIN principal_resolutions p
        ON a.realm_id=p.pcr_realm_id WHERE p.principal_id=$1 AND p.station_id=$2 AND a.service_id=$2 FOR UPDATE OF a")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<RealmLockRow>(&mut *conn).await.optional()?
        .ok_or_else(|| rejected(ConflictCode::CapabilityDenied,"missing local PCR authority"))?.realm_id;
    let actor = arkret_wire::ActorId::account(account.clone());
    crate::key_backup::lock_backup_series_in_connection(conn, &actor).await?;
    let live = confirmed_pcr_device_status_cut_in_connection(
        conn,
        account,
        &write.device,
        arkret_canonical::Timestamp::now(),
    )
    .await?
    .ok_or_else(|| rejected(ConflictCode::CapabilityDenied, "missing device"))?;
    if live.lifecycle != PcrDeviceLifecycle::Active || live.authority.realm_id.as_str() != realm {
        return Err(rejected(ConflictCode::CapabilityDenied, "inactive device"));
    }
    let receipt = sql_query("SELECT to_jsonb(request_digest) AS payload FROM secret_storage_erase_receipts WHERE realm_id=$1 AND request_id=$2 AND series_id=$3")
        .bind::<Text,_>(&realm).bind::<Text,_>(write.request.as_str()).bind::<Text,_>(write.series.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?;
    if let Some(receipt) = receipt {
        if receipt.payload == write.digest {
            return Ok(());
        }
        return Err(rejected(
            ConflictCode::DuplicateConflict,
            "series erase request changed",
        ));
    }
    let subject = serde_json::to_value(&actor).map_err(PersistenceError::database)?;
    let changed = sql_query("UPDATE superseded_secret_storage s SET erased_at=COALESCE(erased_at,now())
        FROM key_backup_active_series_current_states c
        WHERE c.realm_id=s.realm_id AND c.actor_id=$3 AND c.backup_kind='secret_storage'
        AND c.value->>'active_series_id'<>s.series_id AND s.realm_id=$1 AND s.series_id=$2
        AND EXISTS(SELECT 1 FROM key_backups b WHERE b.payload->'actor_id'=$3 AND b.backup_kind='secret_storage'
                   AND b.series_id=c.value->>'active_series_id')")
        .bind::<Text,_>(&realm).bind::<Text,_>(write.series.as_str()).bind::<Jsonb,_>(&subject)
        .execute(&mut *conn).await?;
    if changed != 1 {
        return Err(rejected(
            ConflictCode::FailedPrecondition,
            "series is not a superseded secret storage series",
        ));
    }
    let rows = sql_query("SELECT payload FROM key_backups WHERE actor_id=$1 AND series_id=$2 AND backup_kind='secret_storage' FOR UPDATE")
        .bind::<Text,_>(actor.to_string()).bind::<Text,_>(write.series.as_str()).load::<crate::JsonPayloadRow>(&mut *conn).await?;
    for row in &rows {
        let packet: arkret_models_crypto::KeyBackup =
            serde_json::from_value(row.payload.clone()).map_err(PersistenceError::database)?;
        if packet.actor_id != actor
            || packet.backup_kind != arkret_models_crypto::BackupKind::SecretStorage
            || packet.series_id != write.series
        {
            return Err(rejected(
                ConflictCode::FailedPrecondition,
                "inconsistent old series",
            ));
        }
        crate::key_backup::core_keys::guard_delete(conn, &packet).await?;
        crate::content_dependencies::guard_delete_in_connection(conn, &packet).await?;
    }
    let count = sql_query("DELETE FROM key_backups WHERE actor_id=$1 AND series_id=$2 AND backup_kind='secret_storage'")
        .bind::<Text,_>(actor.to_string()).bind::<Text,_>(write.series.as_str()).execute(&mut *conn).await?;
    if count != rows.len() {
        return Err(rejected(ConflictCode::CasConflict, "series changed"));
    }
    sql_query("INSERT INTO secret_storage_erase_receipts(realm_id, request_id, request_digest, series_id) VALUES ($1,$2,$3,$4)")
        .bind::<Text,_>(&realm).bind::<Text,_>(write.request.as_str()).bind::<Text,_>(&write.digest).bind::<Text,_>(write.series.as_str()).execute(&mut *conn).await?;
    sql_query("DELETE FROM secret_storage_rotation_needed n WHERE realm_id=$1 AND switch_commit_id IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM superseded_secret_storage s WHERE s.realm_id=n.realm_id AND s.erased_at IS NULL)")
        .bind::<Text,_>(&realm).execute(&mut *conn).await?;
    Ok(())
}

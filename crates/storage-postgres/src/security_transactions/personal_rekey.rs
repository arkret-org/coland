//! Settle one native Account inventory entry when its signed root package is admitted.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{ContentRecoveryInventoryEntry, ContentScopeCleanup, KeyBackup};
use arkret_models_kernel::content_history::ContentRecoverySource;
use arkret_wire::{CommittedEventRef, Event, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncConnection as _;
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use super::content_recovery_source::original_in_scope;
use super::local_rekey::native_inventory;
use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: personal rekey {detail}"))
}

/// Both the home-verified proposal and the governor-accepted original are required.
/// The native source was frozen only after verifying the published replacement and old leaves.
pub(super) async fn forwarded_winner(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let row = sql_query(
        "SELECT f.recovery_source_json AS payload FROM authority_forward_attempts f
         JOIN canonical_events e ON e.pk=f.event_pk
         WHERE e.envelope=$1 AND e.state='committed' AND f.recovery_source_json IS NOT NULL
         AND f.original_submission_json->'commit_event'=e.envelope
         AND f.terminal_outcome_json->'commit'=$2",
    )
    .bind::<Jsonb, _>(json!(event))
    .bind::<Jsonb, _>(json!(commit))
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| invalid("missing original forwarding result"))?;
    let source: ContentRecoverySource = serde_json::from_value(row.payload).map_err(invalid)?;
    let fact = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
        conn, event, commit,
    )
    .await?
    .ok_or_else(|| invalid("missing accepted Device signer"))?;
    source
        .validate_original_binding(event, commit.committed_at, &fact)
        .map_err(invalid)?;
    arkret_identity::content_scope_cleanup::verify_mls_recovery_source(&source).map_err(invalid)?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        event,
        &fact,
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .digest_suite_code()
            .digest_suite(),
    )
    .map_err(invalid)
}

async fn verify_remote_removal(
    conn: &mut AsyncPgConnection,
    removed: &Event,
    commit: &StreamCommit,
    entry: &ContentRecoveryInventoryEntry,
) -> PersistenceResult<()> {
    if entry.effective_scope != removed.scope_ref {
        return Err(invalid("winner differs from inventory scope"));
    }
    let remove = removed.as_mls_commit().map_err(invalid)?;
    let binding = remove
        .recovery_binding()
        .ok_or_else(|| invalid("missing Remove binding"))?;
    let (joined, predecessor) =
        original_in_scope(conn, &binding.base_group_state_ref, &removed.scope_ref).await?;
    let external = joined.as_mls_commit().map_err(invalid)?;
    let previous = external
        .recovery_binding()
        .ok_or_else(|| invalid("missing External binding"))?;
    if previous.replacement != binding.replacement
        || previous.authorization_event_ref != binding.authorization_event_ref
        || previous.inventory_digest != binding.inventory_digest
        || previous.expected_epoch.checked_add(1) != Some(binding.expected_epoch)
        || external.next_epoch() != binding.expected_epoch
        || predecessor.stream_position >= commit.stream_position
    {
        return Err(invalid("winning pair differs from the prepared entry"));
    }
    forwarded_winner(conn, &joined, &predecessor).await?;
    forwarded_winner(conn, removed, commit).await
}

pub(crate) async fn finish_root(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> PersistenceResult<()> {
    let Some(auth) = &backup.signature_proof.device_authorize_event_id else {
        return Ok(());
    };
    if backup.encryption.recipient_method
        != arkret_models_crypto::KeyBackupRecipientMethod::RecoveryPublicKey
        || backup.expires_at.flatten().is_some()
    {
        return Ok(());
    }
    for item in &backup.contents {
        let (Some(root), Some(ctx)) = (&item.root_ref, &item.root_context) else {
            continue;
        };
        let key = crate::mls_group_current_states::scope_key(&ctx.effective_scope)?;
        // Rekeying can proceed with a predecessor. A personal terminal result
        // also requires its outstanding obligations to have been reconciled.
        let relevant = sql_query(
            "SELECT to_jsonb(e.authorization_event_ref) AS payload FROM content_recovery_episodes e
             JOIN canonical_events ev ON ev.envelope->>'event_id'=$3
             WHERE e.authorization_event_ref=$1 AND e.actor_id=$2 AND e.state='prepared'
             AND e.security_completed_at IS NULL AND ev.kind='ak.mls.commit'
             AND ev.envelope->'payload'->'recovery_binding'->>'authorization_event_id'=$1
             AND NOT EXISTS(SELECT 1 FROM content_recovery_scope_results r
                WHERE r.authorization_event_ref=e.authorization_event_ref AND r.scope_key=$4)",
        )
        .bind::<Text, _>(auth.as_str())
        .bind::<Jsonb, _>(json!(backup.actor_id))
        .bind::<Text, _>(ctx.group_state_ref.as_str())
        .bind::<Text, _>(&key)
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if relevant.is_none() {
            continue;
        }
        let (event, commit) =
            original_in_scope(conn, &ctx.group_state_ref, &ctx.effective_scope).await?;
        let payload = event.as_mls_commit().map_err(invalid)?;
        let binding = payload
            .recovery_binding()
            .ok_or_else(|| invalid("missing recovery binding"))?;
        let (inventory, ..) = native_inventory(conn, &event, binding).await?;
        let entry = inventory
            .entries
            .iter()
            .find(|entry| entry.effective_scope == ctx.effective_scope)
            .ok_or_else(|| invalid("scope is absent from prepared inventory"))?;
        if entry.genesis_event_ref != ctx.genesis_event_ref || payload.next_epoch() != ctx.epoch {
            return Err(invalid("root and winning epoch differ"));
        }
        let account = backup
            .actor_id
            .as_account_id()
            .ok_or_else(|| invalid("requires a native Account"))?;
        let sidecar_id =
            crate::sidecar_authority_cut::private_id(conn, &ctx.effective_scope).await?;
        let destination = if sidecar_id.is_some() {
            if !crate::sidecar_access::is_owning_station_in_connection(conn, account).await? {
                continue;
            }
            account.station_id.clone()
        } else if let arkret_wire::ScopeRef::Realm { realm_id } = &ctx.effective_scope {
            crate::authority_commit::locked_authority(conn, realm_id)
                .await
                .map_err(crate::PgTransactionError::into_persistence)?
                .ok_or_else(|| invalid("missing Realm authority"))?
                .service_id
        } else {
            continue;
        };
        let cleanup = super::rekey_exclusions::verified_scope_cleanup(
            conn,
            "origin",
            binding,
            entry,
            &destination,
        )
        .await?;
        if cleanup.superseded_endpoints.is_none()
            || cleanup.predecessors
                != super::recovery_inventory::predecessors_at(
                    conn,
                    &binding.replacement,
                    &inventory.pcr_cut,
                    entry,
                )
                .await?
            || !super::recovery_scope_cleanup::governor::scope_admissions_closed(
                conn,
                &ctx.effective_scope,
                &backup.actor_id,
                &key,
            )
            .await?
        {
            continue;
        }
        if destination == account.station_id {
            let group = crate::mls_group_current_states::held_current_value_in_connection(
                conn,
                &ctx.effective_scope,
                None,
            )
            .await?
            .ok_or_else(|| invalid("missing native group cut"))?;
            if group.current_mls_commit_event_ref != event.event_id || group.epoch != ctx.epoch {
                continue;
            }
            super::rekey_exclusions::record_isolation(conn, &key).await?;
            let isolated=sql_query("SELECT to_jsonb(x.isolation_commit_id) AS payload FROM content_recovery_group_commits x
                WHERE x.authorization_event_ref=$1 AND x.scope_key=$2 AND x.step='external' AND x.isolation_commit_id=$3")
                .bind::<Text,_>(auth.as_str()).bind::<Text,_>(&key).bind::<Text,_>(commit.commit_id.as_str())
                .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if isolated.is_none() {
                continue;
            }
            if let Some(ref sidecar_id) = sidecar_id {
                if &crate::agent_root_backup::sidecar_context(conn, sidecar_id).await? != ctx {
                    return Err(invalid("private root differs from governing scope"));
                }
            } else {
                let declaration = crate::content_dependencies::original_event(
                    conn,
                    &event.require_realm_id().map_err(invalid)?.event_id(),
                )
                .await?;
                crate::content_dependencies::validate_root_basis(conn, ctx, &group, &declaration)
                    .await?;
            }
        } else {
            // The governor checked membership, the RFC tree and isolation at this signed
            // winner. Later business traffic must not change the coordinates of that result.
            verify_remote_removal(conn, &event, &commit, entry).await?;
            let (genesis, _) =
                original_in_scope(conn, &entry.genesis_event_ref, &ctx.effective_scope).await?;
            if genesis
                .as_mls_genesis()
                .map_err(invalid)?
                .cipher_suite
                .as_str()
                != ctx.cipher_suite
            {
                return Err(invalid("root cipher suite differs from accepted Genesis"));
            }
            let declaration = crate::content_dependencies::original_event(
                conn,
                &event.require_realm_id().map_err(invalid)?.event_id(),
            )
            .await?;
            crate::content_dependencies::validate_original_root_basis(conn, ctx, &declaration)
                .await?;
        }
        crate::key_backup_history::recipient(conn, backup).await?;
        let pointer = crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(
            conn, account,
        )
        .await?;
        if pointer
            .as_ref()
            .and_then(|state| state.secret_storage.series_id())
            != Some(&backup.series_id)
        {
            // A staged package can be stored before the Device selects its series.
            continue;
        }
        let result = ContentScopeCleanup::Rekeyed {
            state: arkret_models_crypto::content_history::RekeyedState::Rekeyed,
            effective_scope: ctx.effective_scope.clone(),
            genesis_event_ref: ctx.genesis_event_ref.clone(),
            winning_commit: CommittedEventRef {
                event_id: event.event_id,
                commit_id: commit.commit_id.clone(),
                stream_ref: commit.stream_ref,
                stream_position: commit.stream_position,
            },
            remaining_old_leaf_count: 0,
            root_refs: vec![root.clone().into()],
            backup_refs: vec![backup.backup_id.clone()],
        };
        sql_query("INSERT INTO content_recovery_scope_results(authorization_event_ref,scope_key,winning_commit_id,scope_cleanup)
            VALUES($1,$2,$3,$4) ON CONFLICT(authorization_event_ref,scope_key) DO NOTHING")
            .bind::<Text,_>(auth.as_str()).bind::<Text,_>(&key).bind::<Text,_>(commit.commit_id.as_str())
            .bind::<Jsonb,_>(json!(result)).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        super::recovery_cleanup::publish(conn, &inventory).await?;
    }
    Ok(())
}

/// A signed series selection can make an already staged replacement package readable.
/// Only the native Device pointer unit calls this, after installing its accepted cut.
pub(crate) async fn selected_series(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    series: &arkret_wire::BackupSeriesId,
) -> PersistenceResult<()> {
    let ids = sql_query("SELECT to_jsonb(b.id) AS payload FROM key_backup_identities i
        JOIN key_backups b ON b.id=i.id
        JOIN content_recovery_episodes e ON e.authorization_event_ref=b.payload->'signature_proof'->>'device_authorize_event_id'
        WHERE i.actor_id=$1 AND i.series_id=$2 AND e.actor_id=$3 AND e.state='prepared'
        AND e.security_completed_at IS NULL AND EXISTS(SELECT 1 FROM jsonb_array_elements(i.content_index) item
        JOIN canonical_events ev ON ev.envelope->>'event_id'=item->'root_context'->>'group_state_event_id'
        WHERE ev.kind='ak.mls.commit' AND ev.envelope->'payload'->'recovery_binding'->>'authorization_event_id'=e.authorization_event_ref)
        ORDER BY i.series_sequence")
        .bind::<Text,_>(actor.to_string()).bind::<Text,_>(series.as_str()).bind::<Jsonb,_>(json!(actor))
        .load::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for id in ids {
        let outcome = conn
            .transaction::<_, crate::PgTransactionError, _>(async |conn| {
                let row = sql_query("SELECT payload FROM key_backups WHERE id=($1 #>> '{}')::uuid")
                    .bind::<Jsonb, _>(id.payload)
                    .get_result::<JsonPayloadRow>(&mut *conn)
                    .await?;
                let backup: KeyBackup =
                    serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
                Ok(finish_root(conn, &backup).await?)
            })
            .await
            .map_err(crate::PgTransactionError::into_persistence);
        match outcome {
            Err(
                PersistenceError::Conflict(_)
                | PersistenceError::NotFound(_)
                | PersistenceError::SchemaViolation(_),
            ) => continue,
            result => result?,
        }
    }
    Ok(())
}

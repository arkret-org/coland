//! Replacement-authored progress on the original personal stream.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentRecoveryState;
use arkret_wire::ScopeRef;
use coland_storage::{AuthorityCommitTransaction, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: recovery checkpoint {detail}"))
}

struct NativeProgress {
    replacement: arkret_models_crypto::ContentEndpoint,
    pcr_cut: arkret_wire::CommittedEventRef,
    inventory_blob_ref: arkret_wire::BlobRef,
    state: ContentRecoveryState,
    restored_event_count: u64,
    cleanup_blob_ref: Option<arkret_wire::BlobRef>,
    cleanup_inventory_digest: Option<arkret_wire::Hash>,
}

impl NativeProgress {
    fn from_event(event: &arkret_wire::Event) -> PersistenceResult<Self> {
        use arkret_models_crypto::HistoryRecoveryProgress;
        let HistoryRecoveryProgress::Endpoint(r) =
            event.as_mls_history_progress().map_err(invalid)?;
        Ok(Self {
            replacement: r.replacement,
            pcr_cut: r.pcr_cut,
            inventory_blob_ref: r.inventory_blob_ref,
            state: r.state,
            restored_event_count: r.restored_event_count,
            cleanup_blob_ref: r.cleanup_blob_ref,
            cleanup_inventory_digest: r.cleanup_inventory_digest,
        })
    }
}

pub(crate) async fn accept(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let event = &tx.event;
    if event.executed_by.is_some() {
        return Err(invalid(
            "controller cannot attest deprecated custody progress",
        ));
    }
    let checkpoint = NativeProgress::from_event(event)?;
    let endpoint = &checkpoint.replacement;
    let auth = &endpoint.authorization_event_ref;
    let (inventory, realm, _) =
        super::local_rekey::replacement_inventory(conn, event, endpoint, None).await?;
    let newer = sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE actor_id=$1 AND pcr_cut->'stream_ref'=$2 AND (pcr_cut->>'stream_position')::bigint>$3 LIMIT 1")
        .bind::<Jsonb,_>(serde_json::json!(endpoint.actor_id)).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
        .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?)
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if newer.is_some() {
        return Err(invalid("superseded by a later recovery episode"));
    }
    if event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm
        || event.scope_ref != ScopeRef::realm(realm.clone())
        || checkpoint.pcr_cut != inventory.pcr_cut
        || endpoint
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.station_id != tx.expected_authority.service_id)
        || checkpoint.inventory_blob_ref.as_str()
            != format!(
                "ak:blob:sha256:{}",
                arkret_canonical::sha256_hex(
                    arkret_canonical::canonical_json_bytes(&inventory).map_err(invalid)?
                )
            )
    {
        return Err(invalid("does not bind the prepared personal stream"));
    }
    let suite = realm.digest_suite_code().digest_suite();
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(invalid)?;
    event
        .verify_producer_proof_self_consistency(suite)
        .map_err(invalid)?;
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        event
            .producer_proof
            .as_ref()
            .ok_or_else(|| invalid("missing native signature"))?,
        &arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(invalid)?,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(&endpoint.signature_key_base64url)
                .map_err(invalid)?,
        },
        suite,
    )
    .map_err(invalid)?;
    let total = inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .ok_or_else(|| invalid("invalid event count"))?;
    if checkpoint.restored_event_count > total {
        return Err(invalid("restored original count exceeds the fixed cut"));
    }
    let previous = sql_query(
        "SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position>$3 AND e.state='committed'
           AND e.kind='ak.mls.history_recovery' AND e.envelope->>'executed_by' IS NULL AND e.envelope->'payload'->'replacement'->>'authorization_event_ref'=$4
         ORDER BY c.stream_position DESC LIMIT 1",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
      .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?).bind::<Text,_>(auth.as_str())
      .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = previous {
        let original: arkret_wire::Event = serde_json::from_value(row.payload).map_err(invalid)?;
        let prior = NativeProgress::from_event(&original)?;
        if prior.state == ContentRecoveryState::Ready
            || prior.restored_event_count > checkpoint.restored_event_count
            || prior.replacement != *endpoint
            || prior.inventory_blob_ref != checkpoint.inventory_blob_ref
            || prior.pcr_cut != checkpoint.pcr_cut
        {
            return Err(invalid("conflicts with the previous accepted progress"));
        }
    }
    if checkpoint.state == ContentRecoveryState::Ready {
        super::recovery_cleanup::confirm(
            conn,
            &inventory,
            checkpoint.cleanup_blob_ref.as_ref(),
            checkpoint.cleanup_inventory_digest.as_ref(),
            tx.commit.committed_at,
        )
        .await?;
    }
    Ok(())
}

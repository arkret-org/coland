//! Replacement-authored progress on the original personal stream.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{ContentRecoveryInventory, ContentRecoveryState};
use arkret_wire::{CommittedEventView, ScopeRef, StreamScanDirection, StreamScanRequestBody};
use coland_storage::{AuthorityCommitTransaction, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: recovery checkpoint {detail}"))
}

async fn coverage(
    conn: &mut AsyncPgConnection,
    inventory: &ContentRecoveryInventory,
) -> PersistenceResult<Vec<arkret_models_crypto::ContentCoveragePage>> {
    let cut = &inventory.pcr_cut;
    let realm = cut.stream_ref.realm_id();
    let mut coverage = arkret_event_draft::PcrContentCoverage::new(realm.event_id(), cut.clone())
        .map_err(invalid)?;
    let mut next = 0u64;
    while next <= cut.stream_position {
        let count = (cut.stream_position - next).min(127) + 1;
        let request = StreamScanRequestBody {
            realm_id: realm.clone(),
            stream_ref: cut.stream_ref.clone(),
            direction: StreamScanDirection::After(next.checked_sub(1)),
            limit: count as u16,
        };
        let page = crate::authority_commit::stream_page_in_connection(conn, &request).await?;
        if page.committed_events.len() != count as usize {
            return Err(invalid("has an incomplete original PCR prefix"));
        }
        for view in page.committed_events {
            let CommittedEventView::Full(full) = view else {
                return Err(invalid("original withheld before cut"));
            };
            coverage.append(&full).map_err(invalid)?;
        }
        next = next
            .checked_add(count)
            .ok_or_else(|| invalid("stream length overflows"))?;
    }
    let pages = coverage.finish().map_err(invalid)?;
    for page in &pages {
        let entries = page
            .entries
            .iter()
            .map(|entry| entry.source.event_id.to_string())
            .collect::<Vec<_>>();
        let retained = sql_query(
            "SELECT coalesce(jsonb_agg(o.coverage ORDER BY c.stream_position),'[]'::jsonb) AS payload
             FROM content_originals o JOIN realm_commits c ON c.commit_id=o.commit_id AND c.event_pk=o.event_pk
             WHERE o.event_id=ANY($1) AND o.retain_full_history AND c.realm_id=$2",
        ).bind::<diesel::sql_types::Array<Text>,_>(&entries).bind::<Text,_>(realm.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if retained.payload != serde_json::to_value(&page.entries).map_err(invalid)? {
            return Err(invalid("stored coverage differs from its originals"));
        }
    }
    Ok(pages)
}

pub(crate) fn verify_replacement_signature(
    event: &arkret_wire::Event,
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> PersistenceResult<()> {
    let suite = event.realm_id.digest_suite_code().digest_suite();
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
    Ok(())
}

pub(crate) async fn accept(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let event = &tx.event;
    let checkpoint = event.as_mls_history_recovery().map_err(invalid)?;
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
    if event.realm_id != realm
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
    verify_replacement_signature(event, endpoint)?;
    let pages = coverage(conn, &inventory).await?;
    let total = inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .ok_or_else(|| invalid("invalid event count"))?;
    if checkpoint.restored_event_count > total
        || pages
            .last()
            .is_none_or(|p| p.page_digest != checkpoint.coverage_head_digest)
    {
        return Err(invalid(
            "does not match the original coverage head or count",
        ));
    }
    let previous = sql_query(
        "SELECT e.envelope AS payload FROM canonical_events e JOIN realm_commits c ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position>$3 AND e.state='committed'
           AND e.kind='ak.mls.history_recovery' AND e.envelope->'payload'->'replacement'->>'authorization_event_ref'=$4
         ORDER BY c.stream_position DESC LIMIT 1",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
      .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?).bind::<Text,_>(auth.as_str())
      .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = previous {
        let original: arkret_wire::Event = serde_json::from_value(row.payload).map_err(invalid)?;
        let prior = original.as_mls_history_recovery().map_err(invalid)?;
        if prior.state == ContentRecoveryState::Ready
            || prior.restored_event_count > checkpoint.restored_event_count
            || prior.replacement != *endpoint
            || prior.inventory_blob_ref != checkpoint.inventory_blob_ref
            || prior.pcr_cut != checkpoint.pcr_cut
            || prior.coverage_head_digest != checkpoint.coverage_head_digest
        {
            return Err(invalid("conflicts with the previous accepted progress"));
        }
    }
    if checkpoint.state == ContentRecoveryState::Ready {
        if checkpoint.restored_event_count != total {
            return Err(invalid("ready requires every original"));
        }
        super::recovery_cleanup::confirm(
            conn,
            &inventory,
            &checkpoint,
            &pages,
            tx.commit.committed_at,
        )
        .await?;
    }
    Ok(())
}

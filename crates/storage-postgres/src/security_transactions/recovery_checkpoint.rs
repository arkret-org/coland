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

async fn accept_custody(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
    record: &arkret_models_crypto::AgentCustodianRecovery,
) -> PersistenceResult<()> {
    use arkret_models_crypto::{ContentRecoveryPreparation, ContentRecoveryPreparationState};
    let endpoint = &record.replacement;
    let auth = &endpoint.authorization_event_ref;
    if endpoint.actor_id != tx.event.actor_id
        || record.pcr_cut.stream_ref != tx.commit.stream_ref
        || super::agent_recovery_episode::current(conn, auth, &record.pcr_cut, endpoint)
            .await?
            .is_none()
    {
        return Err(invalid("custody source differs from the active pairing"));
    }
    let retained = sql_query(
        "SELECT to_jsonb(inventory_blob_ref) AS payload FROM content_recovery_episodes
        WHERE authorization_event_ref=$1 AND state='prepared' FOR SHARE",
    )
    .bind::<Text, _>(auth.as_str())
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| invalid("missing prepared episode"))?;
    let inventory_ref: arkret_wire::BlobRef =
        serde_json::from_value(retained.payload).map_err(invalid)?;
    let prep = ContentRecoveryPreparation {
        replacement: endpoint.clone(),
        pcr_cut: record.pcr_cut.clone(),
        state: ContentRecoveryPreparationState::Prepared,
        inventory_blob_ref: Some(inventory_ref.clone()),
        agent_delivery: None,
    };
    let (inventory, _) = super::recovery_inventory::prepared_document(conn, &prep, &inventory_ref)
        .await?
        .ok_or_else(|| invalid("missing private inventory"))?;
    let pages = coverage(conn, &inventory).await?;
    if pages
        .last()
        .is_none_or(|p| p.page_digest != record.coverage_head_digest)
        || record.pcr_cut.stream_position.checked_add(1) != Some(record.verified_event_count)
    {
        return Err(invalid("custodian did not bind the fixed coverage"));
    }
    let reference = record.sealed_manifest_ref.as_str();
    let sha = reference
        .strip_prefix("ak:blob:sha256:")
        .ok_or_else(|| invalid("invalid sealed manifest address"))?;
    let published = sql_query(
        "UPDATE agent_recovery_staged_manifests SET custodian_commit_id=$3
        WHERE authorization_event_ref=$1 AND blob_ref=$2 AND custodian_commit_id IS NULL",
    )
    .bind::<Text, _>(auth.as_str())
    .bind::<Text, _>(reference)
    .bind::<Text, _>(tx.commit.commit_id.as_str())
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if published != 1 {
        return Err(invalid(
            "custodian must identify its privately staged bytes",
        ));
    }
    let reserved = sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,visibility)
        SELECT blob_ref,$3,'application/octet-stream',$4,octet_length(sealed_bytes),'recovery_inventory',$1,'device_bound'
        FROM agent_recovery_staged_manifests WHERE authorization_event_ref=$1 AND blob_ref=$2 ON CONFLICT DO NOTHING")
        .bind::<Text,_>(auth.as_str()).bind::<Text,_>(reference).bind::<Text,_>(sha)
        .bind::<Text,_>(tx.event.actual_signer().to_string()).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if reserved != 1 {
        return Err(invalid("private manifest address already reserved"));
    }
    Ok(())
}

#[derive(PartialEq)]
enum RecoveryEvidence {
    DeviceCoverage(arkret_wire::Hash),
    AgentDelivery(arkret_wire::CommittedEventRef),
}

struct NativeProgress {
    replacement: arkret_models_crypto::ContentEndpoint,
    pcr_cut: arkret_wire::CommittedEventRef,
    inventory_blob_ref: arkret_wire::BlobRef,
    state: ContentRecoveryState,
    restored_event_count: u64,
    cleanup_blob_ref: Option<arkret_wire::BlobRef>,
    cleanup_inventory_digest: Option<arkret_wire::Hash>,
    evidence: RecoveryEvidence,
}

impl NativeProgress {
    fn from_event(event: &arkret_wire::Event) -> PersistenceResult<Self> {
        use arkret_models_crypto::HistoryRecoveryProgress;
        match event.as_mls_history_progress().map_err(invalid)? {
            HistoryRecoveryProgress::Endpoint(r) => Ok(Self {
                evidence: RecoveryEvidence::DeviceCoverage(r.coverage_head_digest),
                replacement: r.replacement,
                pcr_cut: r.pcr_cut,
                inventory_blob_ref: r.inventory_blob_ref,
                state: r.state,
                restored_event_count: r.restored_event_count,
                cleanup_blob_ref: r.cleanup_blob_ref,
                cleanup_inventory_digest: r.cleanup_inventory_digest,
            }),
            HistoryRecoveryProgress::AgentRuntime(r) => Ok(Self {
                evidence: RecoveryEvidence::AgentDelivery(r.custodian_commit),
                replacement: r.replacement,
                pcr_cut: r.pcr_cut,
                inventory_blob_ref: r.inventory_blob_ref,
                state: r.state,
                restored_event_count: r.restored_event_count,
                cleanup_blob_ref: r.cleanup_blob_ref,
                cleanup_inventory_digest: r.cleanup_inventory_digest,
            }),
            HistoryRecoveryProgress::Custodian(_) => {
                Err(invalid("native runtime cannot sign for its custodian"))
            }
        }
    }
}

pub(crate) async fn accept(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let event = &tx.event;
    if event.executed_by.is_some() {
        let arkret_models_crypto::HistoryRecoveryProgress::Custodian(record) =
            event.as_mls_history_progress().map_err(invalid)?
        else {
            return Err(invalid("controller may only attest its own custody"));
        };
        return accept_custody(conn, tx, &record).await;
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
    let pages = coverage(conn, &inventory).await?;
    let total = inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .ok_or_else(|| invalid("invalid event count"))?;
    if checkpoint.restored_event_count > total {
        return Err(invalid("restored original count exceeds the fixed cut"));
    }
    match &checkpoint.evidence {
        RecoveryEvidence::DeviceCoverage(head) => {
            if !matches!(
                endpoint.endpoint,
                arkret_wire::MlsWelcomeRecipientEndpoint::Device { .. }
            ) || pages.last().is_none_or(|p| &p.page_digest != head)
            {
                return Err(invalid("native device coverage does not match"));
            }
        }
        RecoveryEvidence::AgentDelivery(reference) => {
            let accepted = sql_query(
                "SELECT c.commit_json AS payload FROM agent_recovery_staged_manifests m
                JOIN realm_commits c ON c.commit_id=m.custodian_commit_id
                WHERE m.authorization_event_ref=$1 AND m.custodian_commit_id=$2 FOR SHARE OF m,c",
            )
            .bind::<Text, _>(auth.as_str())
            .bind::<Text, _>(reference.commit_id.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| invalid("runtime requires the accepted custodian delivery"))?;
            let commit: arkret_wire::RealmCommit =
                serde_json::from_value(accepted.payload).map_err(invalid)?;
            if commit.event_ref != reference.event_id
                || commit.stream_ref != reference.stream_ref
                || commit.stream_position != reference.stream_position
            {
                return Err(invalid("runtime identifies another custody commit"));
            }
        }
    }
    let previous = sql_query(
        "SELECT e.envelope AS payload FROM canonical_events e JOIN realm_commits c ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position>$3 AND e.state='committed'
           AND e.kind='ak.mls.history_recovery' AND e.envelope->>'executed_by' IS NULL AND e.envelope->'payload'->'replacement'->>'authorization_event_ref'=$4
         ORDER BY c.stream_position DESC LIMIT 1",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
      .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?).bind::<Text,_>(auth.as_str())
      .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = previous {
        let original: arkret_wire::Event = serde_json::from_value(row.payload).map_err(invalid)?;
        let prior = NativeProgress::from_event(&original)?;
        // An older Agent pending record counted private PCR originals. Its count
        // is incomparable to the new recipient-delivery count on the same cut.
        let legacy_agent_pending = matches!(
            (&prior.evidence, &checkpoint.evidence),
            (
                RecoveryEvidence::DeviceCoverage(_),
                RecoveryEvidence::AgentDelivery(_)
            )
        );
        if prior.state == ContentRecoveryState::Ready
            || (!legacy_agent_pending
                && prior.restored_event_count > checkpoint.restored_event_count)
            || prior.replacement != *endpoint
            || prior.inventory_blob_ref != checkpoint.inventory_blob_ref
            || prior.pcr_cut != checkpoint.pcr_cut
            || (!legacy_agent_pending && prior.evidence != checkpoint.evidence)
        {
            return Err(invalid("conflicts with the previous accepted progress"));
        }
    }
    if checkpoint.state == ContentRecoveryState::Ready {
        if matches!(checkpoint.evidence, RecoveryEvidence::DeviceCoverage(_))
            && checkpoint.restored_event_count != total
        {
            return Err(invalid("ready requires every original"));
        }
        super::recovery_cleanup::confirm(
            conn,
            &inventory,
            checkpoint.cleanup_blob_ref.as_ref(),
            checkpoint.cleanup_inventory_digest.as_ref(),
            &pages,
            tx.commit.committed_at,
        )
        .await?;
    }
    Ok(())
}

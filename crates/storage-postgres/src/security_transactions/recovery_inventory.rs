//! Reconcile frozen endpoint sources before publishing the private preparation.
mod census;
mod endpoints;
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_crypto::{
    ContentEndpoint, ContentRecoveryInventory, ContentRecoveryInventoryEntry,
};
use arkret_wire::{
    BlobRef, CommittedEventRef, DidCoreId, EndpointId, EventId, EventKind, ScopeRef,
};
pub(super) use census::{predecessors, predecessors_at};
use coland_storage::{
    HumanPcrHistoryRead, HumanPcrHistoryReader, PersistenceError, PersistenceResult,
};
use diesel::sql_types::{BigInt, Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection as _;
pub(super) use endpoints::frozen_endpoints;
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::{Value, json};

use super::content_recovery_preparation;
use super::content_recovery_source::original_in_scope;
use crate::{AsyncPgConnection, JsonPayloadRow, PgPool, PgTransactionError, pg_conn};

fn invalid(error: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: recovery inventory {error}"))
}

#[derive(QueryableByName)]
struct Document {
    #[diesel(sql_type = Binary)]
    canonical_bytes: Vec<u8>,
    #[diesel(sql_type = Text)]
    inventory_digest: String,
}

const DOCUMENT: &str =
    "SELECT i.canonical_bytes,i.inventory_digest FROM content_recovery_inventory_blobs i
    JOIN blobs b ON b.id=i.blob_ref WHERE i.authorization_event_ref=$1 AND i.blob_ref=$2
    AND b.storage_backend='recovery_inventory' AND b.visibility='device_bound'
    AND NOT b.redacted AND NOT b.legal_hold FOR SHARE OF i,b";

impl Document {
    fn verified(
        &self,
        replacement: &ContentEndpoint,
        cut: &CommittedEventRef,
        authorization: &EventId,
        reference: &BlobRef,
    ) -> PersistenceResult<ContentRecoveryInventory> {
        let inventory: ContentRecoveryInventory =
            serde_json::from_slice(&self.canonical_bytes).map_err(invalid)?;
        if &inventory.replacement != replacement
            || &inventory.pcr_cut != cut
            || inventory.replacement.authorization_event_ref != *authorization
            || arkret_canonical::canonical_json_bytes(&inventory).map_err(invalid)?
                != self.canonical_bytes
            || arkret_crypto::content_history::recovery_inventory_digest(&inventory)
                .map_err(invalid)?
                .as_str()
                != self.inventory_digest
            || {
                let mut token = [0_u8; 33];
                token[0] = 1;
                token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&self.canonical_bytes));
                arkret_identifiers::encode_digest_token("ak:blob:", token)
            } != reference.as_str()
        {
            return Err(invalid(
                "stored private bytes differ from the prepared episode",
            ));
        }
        Ok(inventory)
    }
}

pub(super) async fn prepared_document(
    conn: &mut AsyncPgConnection,
    value: &arkret_models_crypto::ContentRecoveryPreparation,
    inventory_ref: &BlobRef,
) -> PersistenceResult<Option<(ContentRecoveryInventory, Vec<u8>)>> {
    let document = sql_query(DOCUMENT)
        .bind::<Text, _>(value.replacement.authorization_event_ref.as_str())
        .bind::<Text, _>(inventory_ref.as_str())
        .get_result::<Document>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
    document
        .map(|document| {
            let inventory = document.verified(
                &value.replacement,
                &value.pcr_cut,
                &value.replacement.authorization_event_ref,
                inventory_ref,
            )?;
            Ok((inventory, document.canonical_bytes))
        })
        .transpose()
}

pub(super) async fn read(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
    reference: &BlobRef,
) -> PersistenceResult<HumanPcrHistoryRead<Vec<u8>>> {
    read_qualified(
        content_recovery_preparation::qualify(pool, reader, authorization).await?,
        reference,
    )
    .await
}

pub(super) async fn read_qualified(
    qualified: content_recovery_preparation::EpisodeRead,
    reference: &BlobRef,
) -> PersistenceResult<HumanPcrHistoryRead<Vec<u8>>> {
    use coland_storage::AccountContentDeliveryGuard as _;
    use content_recovery_preparation::EpisodeRead;
    let mut episode = match qualified {
        EpisodeRead::NotApplicable => return Ok(HumanPcrHistoryRead::NotApplicable),
        EpisodeRead::CurrentStatusRequired => {
            return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
        }
        EpisodeRead::Qualified(episode) => episode,
    };
    let value = &episode.value;
    let Some(inventory_ref) = value.inventory_blob_ref.as_ref() else {
        episode.held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let Some((inv, canonical_bytes)) =
        prepared_document(episode.held.connection(), value, inventory_ref).await?
    else {
        episode.held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let bytes = if reference == inventory_ref {
        canonical_bytes
    } else if let Some(bytes) =
        super::recovery_cleanup::read(episode.held.connection(), &inv, reference).await?
    {
        bytes
    } else {
        episode.held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    episode.held.probe().await?;
    Ok(crate::pcr_history_read::guarded(
        episode.held,
        episode.expires_at,
        bytes,
    ))
}

pub(super) fn publication_refs(
    event: &arkret_wire::Event,
) -> PersistenceResult<(BlobRef, BlobRef)> {
    use arkret_event_draft::EventPayloadExt as _;
    match event.kind {
        EventKind::MlsGenesis => {
            let p = event.as_mls_genesis().map_err(invalid)?;
            Ok((p.group_info_ref, p.ratchet_tree_ref))
        }
        EventKind::MlsCommit => {
            let p = event.as_mls_commit().map_err(invalid)?;
            Ok((p.group_info_ref().clone(), p.ratchet_tree_ref().clone()))
        }
        _ => Err(invalid("group state is not an MLS original")),
    }
}

// Traverse the frozen links, even when a predecessor subsequently completes.
const EPISODES: &str = "WITH RECURSIVE episodes(id) AS (
    SELECT authorization_event_ref FROM content_recovery_episodes
     WHERE authorization_event_ref=$1 AND state='pending' AND security_completed_at IS NULL
    UNION
    SELECT prior.authorization_event_ref FROM episodes e
    JOIN content_recovery_episodes parent ON parent.authorization_event_ref=e.id
    JOIN content_recovery_census_sources s ON s.authorization_event_ref=e.id AND s.source_kind='predecessor'
    JOIN content_recovery_episodes prior ON prior.authorization_event_ref=s.source->>'authorization_event_id'
     AND prior.actor_id=parent.actor_id AND prior.replacement=s.source->'replacement' AND prior.pcr_cut=s.source->'pcr_cut')";

pub(super) fn verified_leaves(
    tracker: &arkret_mls::MlsPublicGroupTracker,
    reference: &BlobRef,
) -> PersistenceResult<Vec<arkret_mls::MlsPublicEndpointLeaf>> {
    let bytes = tracker.ratchet_tree_bytes().map_err(invalid)?;
    let expected = {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    if reference.as_str() != expected {
        return Err(invalid("RFC tree differs from accepted publication"));
    }
    tracker.leaves().map_err(invalid)
}

/// One request may allocate several packages. Each one needs its own accepted
/// Add, not just the first Welcome or a terminal allocation ledger state.
pub(super) async fn claim_commits(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    source: &Value,
) -> PersistenceResult<Option<Vec<EventId>>> {
    let Some(outcome) = verified_allocation(conn, scope, source).await? else {
        return Ok(None);
    };
    let source_id = field(source, "source_id")?;
    let request_id = field(source, "claim_request_token")?;
    let key = crate::mls_group_current_states::scope_key(scope)?;
    let mut events = BTreeSet::new();
    for entry in &outcome.claims {
        let proof = &entry.claim_attestation;
        let digest = arkret_canonical::canonical_sha256(proof).map_err(invalid)?;
        let matched = sql_query(
            "SELECT to_jsonb(commit_event_ref) AS payload FROM mls_roster_add_claims
            WHERE scope_key=$1 AND claim_id=$2 AND claim_attestation=$3
            UNION SELECT to_jsonb(commit_event_ref) FROM mls_recipient_claim_winners
            WHERE source_id=$4 AND claim_request_token=$5 AND claim_id=$2 AND claim_digest=$6
            UNION SELECT to_jsonb(commit_event_ref) FROM keypackage_claim_welcome_bindings
            WHERE source_id=$4 AND claim_request_token=$5 AND claim_id=$2",
        )
        .bind::<Text, _>(&key)
        .bind::<Text, _>(proof.claim_id.as_str())
        .bind::<Jsonb, _>(json!(proof))
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(request_id)
        .bind::<Text, _>(&digest)
        .get_results::<JsonPayloadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if matched.is_empty() {
            return Ok(None);
        }
        let [winner] = matched.as_slice() else {
            return Err(invalid("conflicting native Add winners"));
        };
        let id: EventId = serde_json::from_value(winner.payload.clone()).map_err(invalid)?;
        let (event, commit) = original_in_scope(conn, &id, scope).await?;
        if event.kind != EventKind::MlsCommit
            || event.actor_id != proof.requester_actor_id
            || commit.committed_at >= proof.expires_at
        {
            return Err(invalid("winning Commit differs from signed claim"));
        }
        events.insert(id);
    }
    Ok((!events.is_empty()).then(|| events.into_iter().collect()))
}

fn group_key(scope: &ScopeRef, genesis: &EventId) -> PersistenceResult<Vec<u8>> {
    arkret_canonical::canonical_json_bytes(
        &json!({"effective_scope":scope,"genesis_event_id":genesis}),
    )
    .map_err(invalid)
}

async fn prepare(
    conn: &mut AsyncPgConnection,
    service: &DidCoreId,
    authorization: &EventId,
) -> PersistenceResult<bool> {
    let row=sql_query("SELECT jsonb_build_object('replacement',replacement,'cut',pcr_cut) AS payload FROM content_recovery_episodes WHERE authorization_event_ref=$1 AND state='pending' AND security_completed_at IS NULL")
        .bind::<Text,_>(authorization.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(false) };
    let replacement: ContentEndpoint =
        serde_json::from_value(row.payload["replacement"].clone()).map_err(invalid)?;
    let cut: CommittedEventRef =
        serde_json::from_value(row.payload["cut"].clone()).map_err(invalid)?;
    let account = replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("missing Account"))?;
    // Follow the native authorization writer's lock order for either endpoint.
    match &replacement.endpoint {
        EndpointId::Device { .. } => {
            crate::pcr_private_authority::lock_holder(conn, account, Some(service)).await?;
        }
        EndpointId::AgentRuntime { .. } => {
            if account.station_id != *service {
                return Ok(false);
            }
            crate::agent_current_states::lock_agent_producer_current(
                conn,
                cut.stream_ref
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                &account.principal_id,
            )
            .await?;
        }
    }
    let pending=sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE authorization_event_ref=$1 AND state='pending' AND security_completed_at IS NULL FOR UPDATE SKIP LOCKED")
        .bind::<Text,_>(authorization.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if pending.is_none() {
        return Ok(false);
    }
    let valid_until = match &replacement.endpoint {
        EndpointId::Device { device_id } => {
            let current =
                crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
                    conn,
                    account,
                    device_id,
                    arkret_canonical::Timestamp::now(),
                )
                .await
                .map_err(PgTransactionError::into_persistence)?;
            let Some(current) = current else {
                return Ok(false);
            };
            if current.admission() != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
                || current
                    .authority
                    .authorization
                    .as_ref()
                    .is_none_or(|native| native.event_id != *authorization)
            {
                return Ok(false);
            }
            let valid_until = current
                .authority
                .authorization
                .as_ref()
                .and_then(|grant| grant.payload.expires_at);
            let realm_id = current.authority.realm_id.clone();
            let completion = super::content_recovery_source::native_completion(
                conn, account, device_id, current,
            )
            .await?;
            if completion.device_authorization_event_ref != cut {
                return Err(invalid("PCR cut differs from signed completion"));
            }
            let (authorize, commit) =
                original_in_scope(conn, authorization, &ScopeRef::Realm { realm_id }).await?;
            if cut.event_id != *authorization
                || cut.commit_id != commit.commit_id
                || cut.stream_position != commit.stream_position
                || cut.stream_ref != commit.stream_ref
                || super::content_recovery_preparation::replacement(account, &authorize)?
                    != replacement
            {
                return Err(invalid("replacement differs from native PCR unit"));
            }
            valid_until
        }
        EndpointId::AgentRuntime { .. } => {
            match super::agent_recovery_episode::current(conn, authorization, &cut, &replacement)
                .await?
            {
                None => return Ok(false),
                Some(until) => until,
            }
        }
    };
    let Some(groups) = census::groups(conn, &replacement).await? else {
        return Ok(false);
    };
    let known_scopes = groups
        .values()
        .map(|(scope, _)| crate::mls_group_current_states::scope_key(scope))
        .collect::<PersistenceResult<BTreeSet<_>>>()?;
    // A missing endpoint index must not turn a real Genesis, Add, or old
    // binding into a false empty inventory. In particular an unattested Add
    // can leave the tree again before recovery. The consumed RFC proposal
    // remains independent evidence that the group belongs in the census.
    let discovered=sql_query(
        "SELECT DISTINCT scope AS payload FROM (
            SELECT e.scope_ref AS scope FROM canonical_events e
             WHERE e.kind IN ('ak.mls.genesis','ak.mls.commit') AND e.state='committed'
               AND COALESCE(NULLIF(e.envelope->'executed_by','null'::jsonb), e.envelope->'actor_id')=$1
            UNION ALL SELECT p.scope_key::jsonb FROM mls_consumed_proposal_provenance p
             WHERE p.proposal_type=1 AND p.target_after_actor_id=$1
            UNION ALL SELECT b.scope_key::jsonb FROM mls_endpoint_current_bindings b WHERE b.actor_id=$1
            UNION ALL SELECT a.scope_key::jsonb FROM mls_roster_add_claims a
             WHERE a.claim_attestation->'actor_id'=$1
         ) native_scopes")
        .bind::<Jsonb,_>(json!(replacement.actor_id)).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in discovered {
        let scope: ScopeRef = serde_json::from_value(row.payload).map_err(invalid)?;
        if matches!(scope, ScopeRef::Call { .. }) {
            continue;
        }
        if !known_scopes.contains(&crate::mls_group_current_states::scope_key(&scope)?) {
            return Ok(false);
        }
    }
    // The census is frozen by the native replacement. A governor's
    // current RFC tree is evidence for settlement, never for enumeration.
    let entries: Vec<_> = groups
        .into_values()
        .map(
            |(effective_scope, genesis_event_ref)| ContentRecoveryInventoryEntry {
                effective_scope,
                genesis_event_ref,
            },
        )
        .collect();
    let mut sets = Vec::new();
    for entry in &entries {
        let Some(set) = endpoints::collect(conn, &replacement, &cut, entry).await? else {
            return Ok(false);
        };
        sets.push(set);
    }
    if valid_until.is_some_and(|until| until <= arkret_canonical::Timestamp::now()) {
        return Ok(false);
    }
    let inventory = ContentRecoveryInventory {
        replacement,
        pcr_cut: cut,
        entries,
    };
    let digest =
        arkret_crypto::content_history::recovery_inventory_digest(&inventory).map_err(invalid)?;
    let bytes = arkret_canonical::canonical_json_bytes(&inventory).map_err(invalid)?;
    let sha = arkret_canonical::sha256_hex(&bytes);
    let reference = {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    let inserted=sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,visibility) VALUES($1,$2,'application/json',$3,$4,'recovery_inventory',$5,'device_bound') ON CONFLICT DO NOTHING")
        .bind::<Text,_>(&reference).bind::<Text,_>(&sha).bind::<Text,_>(inventory.replacement.actor_id.to_string()).bind::<BigInt,_>(i64::try_from(bytes.len()).map_err(invalid)?)
        .bind::<Text,_>(authorization.as_str()).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(invalid("Blob address already reserved"));
    }
    sql_query("INSERT INTO content_recovery_inventory_blobs(blob_ref,authorization_event_ref,inventory_digest,canonical_bytes) VALUES($1,$2,$3,$4)")
        .bind::<Text,_>(&reference).bind::<Text,_>(authorization.as_str()).bind::<Text,_>(digest.as_str()).bind::<Binary,_>(&bytes)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    for (entry, set) in inventory.entries.iter().zip(sets) {
        sql_query("INSERT INTO content_recovery_endpoint_sets(authorization_event_ref,effective_scope,genesis_event_ref,superseded_endpoints) VALUES($1,$2,$3,$4)")
            .bind::<Text,_>(authorization.as_str()).bind::<Jsonb,_>(json!(entry.effective_scope))
            .bind::<Text,_>(entry.genesis_event_ref.as_str()).bind::<Jsonb,_>(json!(set))
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    let published=sql_query("UPDATE content_recovery_episodes SET state='prepared',inventory_blob_ref=$2 WHERE authorization_event_ref=$1 AND state='pending' AND inventory_blob_ref IS NULL")
        .bind::<Text,_>(authorization.as_str()).bind::<Text,_>(&reference).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if published != 1 {
        return Err(invalid("episode changed during publication"));
    }
    if inventory.entries.is_empty() {
        super::recovery_cleanup::publish(conn, &inventory).await?;
    }
    Ok(true)
}

fn field<'a>(source: &'a Value, key: &str) -> PersistenceResult<&'a str> {
    source[key]
        .as_str()
        .ok_or_else(|| invalid(format!("missing {key}")))
}

pub(super) async fn sweep(pool: &PgPool, service: &DidCoreId) -> PersistenceResult<usize> {
    let mut conn = pg_conn(pool).await?;
    let pending=sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE state='pending' AND security_completed_at IS NULL ORDER BY created_at,authorization_event_ref")
        .get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    drop(conn);
    let mut count = 0;
    let mut first_error = None;
    for row in pending {
        let authorization: EventId = serde_json::from_value(row.payload).map_err(invalid)?;
        let mut conn = pg_conn(pool).await?;
        match conn
            .transaction::<_, PgTransactionError, _>(async |conn| {
                Ok(prepare(conn, service, &authorization).await?)
            })
            .await
        {
            Ok(true) => count += 1,
            Ok(false) => (),
            Err(error) => {
                first_error.get_or_insert_with(|| error.into_persistence());
            }
        }
    }
    first_error.map_or(Ok(count), Err)
}

async fn verified_allocation(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    source: &Value,
) -> PersistenceResult<Option<arkret_models_crypto::KeyPackagesClaimResponseBody>> {
    let source_id = field(source, "source_id")?;
    let request_id = field(source, "claim_request_token")?;
    let request_digest = field(source, "request_digest")?;
    let batch = sql_query("SELECT jsonb_build_object('outcome', l.outcome,
            'history', COALESCE(h.resolution, i.claim_issuer_resolution, o.claim_issuer_resolution)) AS payload
        FROM peer_keypackage_claims l
        LEFT JOIN keypackage_claim_sources i USING(source_id,claim_request_token,request_digest)
        LEFT JOIN ordinary_keypackage_claim_sources o USING(source_id,claim_request_token,request_digest)
        LEFT JOIN realm_claim_issuer_histories h ON h.source_id=l.source_id AND h.claim_request_token=l.claim_request_token
        WHERE l.source_id=$1 AND l.claim_request_token=$2 AND l.request_digest=$3 AND l.outcome IS NOT NULL")
        .bind::<Text,_>(source_id).bind::<Text,_>(request_id).bind::<Text,_>(request_digest)
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(batch) = batch else { return Ok(None) };
    if batch.payload["history"].is_null() {
        return Ok(None);
    }
    let history = serde_json::from_value(batch.payload["history"].clone()).map_err(invalid)?;
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(batch.payload["outcome"].clone()).map_err(invalid)?;
    arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(&outcome, &history)
        .map_err(invalid)?;
    let receipt = &outcome.claim_receipt;
    if receipt.source_id.as_str() != source_id
        || receipt.claim_request_token.as_str() != request_id
        || receipt.request_digest.as_str() != request_digest
        || &crate::realm_claim_history::verified_command(conn, &outcome)
            .await?
            .intended_scope
            != scope
    {
        return Err(invalid(
            "signed allocation differs from frozen recovery source",
        ));
    }
    Ok(Some(outcome))
}

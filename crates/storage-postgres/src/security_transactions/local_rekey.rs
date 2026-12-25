//! Atomic admission of a native replacement's two RFC transitions.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentRecoveryInventory;
use arkret_wire::{EndpointId, ScopeRef};
use coland_storage::{
    AuthorityCommitTransaction, MlsStateInstallation, PersistenceError, PersistenceResult,
};
use diesel::sql_types::{Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use super::{content_recovery_preparation, content_recovery_source};
use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: local recovery {detail}"))
}

#[derive(QueryableByName)]
struct Inventory {
    #[diesel(sql_type=Binary)]
    canonical_bytes: Vec<u8>,
    #[diesel(sql_type=Text)]
    blob_ref: String,
    #[diesel(sql_type=Text)]
    inventory_digest: String,
}

pub(super) async fn native_inventory(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    r: &arkret_models_crypto::ContentRecoveryBinding,
) -> PersistenceResult<(
    ContentRecoveryInventory,
    arkret_wire::RealmId,
    arkret_wire::StreamCommit,
)> {
    replacement_inventory(conn, event, &r.replacement, Some(&r.inventory_digest)).await
}

pub(super) async fn replacement_inventory(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    replacement: &arkret_models_crypto::ContentEndpoint,
    expected_digest: Option<&arkret_wire::Hash>,
) -> PersistenceResult<(
    ContentRecoveryInventory,
    arkret_wire::RealmId,
    arkret_wire::StreamCommit,
)> {
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("requires a native Account"))?;
    let producer = event.account_device_producer().map_err(invalid)?;
    let bound = match (&replacement.endpoint, producer) {
        (EndpointId::Device { device_id }, Some(producer)) => {
            &producer.account_id == account && &producer.device_id == device_id
        }
        (
            EndpointId::AgentRuntime {
                verification_method,
            },
            None,
        ) => event
            .producer_proof
            .as_ref()
            .is_some_and(|p| &p.verification_method == verification_method),
        _ => false,
    };
    if !bound {
        return Err(invalid(
            "Event producer differs from the native replacement",
        ));
    }
    if event.actual_signer() != &event.actor_id
        || event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || replacement.actor_id != event.actor_id
        || !matches!(event.scope_ref, ScopeRef::Realm { .. })
        || !crate::content_recovery_fence::locked_active(conn, &event.actor_id).await?
    {
        return Err(invalid("missing native episode"));
    }
    let auth = &replacement.authorization_event_ref;
    let active = sql_query(
        "SELECT i.canonical_bytes,i.blob_ref,i.inventory_digest
         FROM content_recovery_episodes e
         JOIN content_recovery_inventory_blobs i ON i.blob_ref=e.inventory_blob_ref
         AND i.authorization_event_ref=e.authorization_event_ref
         WHERE e.authorization_event_ref=$1
         AND e.actor_id=$2
         AND e.replacement=$3
         AND e.state='prepared'
         AND e.security_completed_at IS NULL
         FOR UPDATE OF e",
    )
    .bind::<Text, _>(auth.as_str())
    .bind::<Jsonb, _>(json!(event.actor_id))
    .bind::<Jsonb, _>(json!(replacement))
    .get_result::<Inventory>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| invalid("has no exact prepared inventory"))?;
    let inv: ContentRecoveryInventory =
        serde_json::from_slice(&active.canonical_bytes).map_err(invalid)?;
    if inv.replacement.actor_id != event.actor_id
        || &inv.replacement != replacement
        || &inv.replacement.authorization_event_ref != auth
        || arkret_crypto::content_history::recovery_inventory_digest(&inv)
            .map_err(invalid)?
            .as_str()
            != active.inventory_digest
        || expected_digest.is_some_and(|d| d.as_str() != active.inventory_digest)
        || arkret_canonical::canonical_json_bytes(&inv).map_err(invalid)? != active.canonical_bytes
        || active.blob_ref
            != {
                let mut token = [0_u8; 33];
                token[0] = 1;
                token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&active.canonical_bytes));
                arkret_identifiers::encode_digest_token("ak:blob:", token)
            }
    {
        return Err(invalid("private inventory original differs"));
    }
    inv.validate().map_err(invalid)?;
    let pcr = inv
        .pcr_cut
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    let (original, authorization_commit) =
        content_recovery_source::original_in_scope(conn, auth, &ScopeRef::realm(pcr.clone()))
            .await?;
    match &replacement.endpoint {
        EndpointId::AgentRuntime { .. } => {
            if super::agent_recovery_episode::current(conn, auth, &inv.pcr_cut, replacement)
                .await?
                .is_none()
            {
                return Err(invalid("replacement native pairing is no longer active"));
            }
        }
        EndpointId::Device { device_id } => {
            let cut =
                crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
                    conn,
                    account,
                    device_id,
                    arkret_canonical::Timestamp::now(),
                )
                .await
                .map_err(crate::PgTransactionError::into_persistence)?
                .ok_or_else(|| invalid("missing current Device"))?;
            if cut.admission() != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
                || cut
                    .authority
                    .authorization
                    .as_ref()
                    .is_none_or(|grant| grant.event_id != *auth)
            {
                return Err(invalid("replacement no longer current"));
            }
            if cut.authority.realm_id != pcr {
                return Err(invalid("replacement differs from the retained PCR"));
            }
            let completion =
                content_recovery_source::native_completion(conn, account, device_id, cut).await?;
            if completion.device_authorization_event_ref != inv.pcr_cut {
                return Err(invalid("changed native completion"));
            }
            if content_recovery_preparation::replacement(account, &original)? != *replacement {
                return Err(invalid("changed native authorization"));
            }
        }
    }
    Ok((inv, pcr, authorization_commit))
}

/// Called in the winning Event transaction, after original Device signature
/// verification and before changing the current public tree or leaf bindings.
pub(crate) async fn accept(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
    state: &MlsStateInstallation,
) -> PersistenceResult<()> {
    let fact = tx
        .producer_signer_fact
        .as_ref()
        .ok_or_else(|| invalid("has no original endpoint signer fact"))?;
    accept_signed(
        conn,
        &tx.event,
        &tx.commit,
        fact,
        &tx.expected_authority.service_id,
        state,
    )
    .await
}

pub(crate) async fn accept_signed(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    fact: &arkret_models_kernel::authority_commit::HistoricalProducerSignerFact,
    governor: &arkret_wire::DidCoreId,
    state: &MlsStateInstallation,
) -> PersistenceResult<()> {
    let source = state
        .recovery_source
        .as_ref()
        .ok_or_else(|| invalid("requires the original native source"))?;
    let a = &source.attestation;
    source
        .validate_original_binding(event, commit.committed_at, fact)
        .map_err(invalid)?;
    arkret_identity::content_scope_cleanup::verify_mls_recovery_source(source).map_err(invalid)?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        event,
        fact,
        event.event_id.digest_suite_code().digest_suite(),
    )
    .map_err(invalid)?;
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("requires an Account"))?;
    let auth = &a.replacement.authorization_event_ref;
    let native = governor == &account.station_id;
    let recovery = event
        .as_mls_commit()
        .map_err(invalid)?
        .recovery_binding()
        .cloned()
        .ok_or_else(|| invalid("missing binding"))?;
    let entry = if native {
        let (inv, pcr, authorization) = native_inventory(conn, event, &recovery).await?;
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
        let authentic = match fact {
            HistoricalProducerSignerFact::AccountDevice(f) => {
                f.accepted_at == authorization.committed_at
            }
            HistoricalProducerSignerFact::AgentRuntime(f) => {
                f.public_key_base64url == recovery.replacement.signature_key_base64url
                    && f.accepted_at == commit.committed_at
            }
            _ => false,
        };
        if !authentic || a.attested_at < authorization.committed_at {
            return Err(invalid("changed authorization time"));
        }
        if let Some(ref sidecar_id) =
            crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?
        {
            let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            if crate::sidecar_access::controller_account_in_connection(conn, &project, sidecar_id)
                .await?
                .as_ref()
                != Some(account)
            {
                return Err(invalid(
                    "only the local controller can replace its private leaf",
                ));
            }
        } else {
            match &event.scope_ref {
                ScopeRef::Realm { realm_id }
                    if realm_id != &pcr
                        && crate::scope_access::scope_member_in_connection(
                            conn,
                            realm_id,
                            &event.scope_ref,
                            &event.actor_id,
                        )
                        .await? => {}
                _ => return Err(invalid("replacement requires an eligible chat group")),
            }
        }
        inv.entries
            .into_iter()
            .find(|e| e.effective_scope == event.scope_ref)
            .ok_or_else(|| invalid("scope absent from inventory"))?
    } else {
        super::federated_rekey::governor_entry(conn, event, &recovery).await?
    };
    let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let retired = sql_query("SELECT retirement_proof AS payload FROM content_recovery_scope_obligations
        WHERE scope_key=$1 AND authorization_event_ref=$2 AND genesis_event_ref=$3 AND retirement_proof IS NOT NULL FOR SHARE")
        .bind::<Text,_>(&key).bind::<Text,_>(auth.as_str()).bind::<Text,_>(entry.genesis_event_ref.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if retired.is_some() {
        return Err(invalid("scope already has an immutable retirement"));
    }
    let group = crate::mls_group_current_states::locked_group(conn, &key)
        .await?
        .ok_or_else(|| invalid("missing accepted group"))?;
    if group.value.genesis_event_ref != entry.genesis_event_ref
        || group.value.epoch != a.previous_epoch
        || group.value.current_mls_commit_event_ref != a.base_group_state_ref
    {
        return Err(invalid("accepted base differs"));
    }
    let group_id = event.scope_ref.canonical_mls_group_id().map_err(invalid)?;
    let mut previous_group = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        group_id.as_str(),
        group.value.epoch,
    )
    .map_err(invalid)?;
    let previous = previous_group.leaves().map_err(invalid)?;
    let next = arkret_mls::MlsPublicGroupTracker::restore(
        &state.public_state,
        group_id.as_str(),
        state.epoch,
    )
    .map_err(invalid)?
    .leaves()
    .map_err(invalid)?;
    let replacement = |leaf: &arkret_mls::MlsPublicEndpointLeaf| {
        leaf.actor_id == event.actor_id
            && leaf.signature_key.as_str() == a.replacement.signature_key_base64url
    };
    let winner = sql_query(
        "SELECT to_jsonb(event_ref) AS payload
         FROM content_recovery_group_commits
         WHERE authorization_event_ref=$1
         AND scope_key=$2
         AND step='external'",
    )
    .bind::<Text, _>(auth.as_str())
    .bind::<Text, _>(&key)
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let step = if winner.is_none() {
        if previous.iter().any(replacement)
            || !next.iter().any(replacement)
            || next.len() != previous.len() + 1
            || !previous.iter().all(|leaf| next.contains(leaf))
            || !state.consumed_proposals.is_empty()
        {
            return Err(invalid("External Commit changed existing leaves"));
        }
        "external"
    } else {
        if winner
            .and_then(|row| row.payload.as_str().map(str::to_owned))
            .as_deref()
            != Some(a.base_group_state_ref.as_str())
            || !previous.iter().any(replacement)
            || state
                .consumed_proposals
                .iter()
                .any(|p| !matches!(p.proposal_type, 3 | 7))
        {
            return Err(invalid("cleanup differs from the accepted External Commit"));
        }
        if !next.iter().any(replacement) {
            return Err(invalid("cleanup did not retain the replacement leaf"));
        }
        "remove"
    };
    let cleanup = super::rekey_exclusions::verified_scope_cleanup(
        conn, "governor", &recovery, &entry, governor,
    )
    .await?;
    let superseded_endpoints = cleanup.superseded_endpoints.as_deref().ok_or_else(|| {
        PersistenceError::Conflict(
            "revision_unavailable: missing signed origin replacement census".into(),
        )
    })?;
    let excluded = super::rekey_exclusions::accepted_endpoints(
        conn,
        &key,
        &group.value,
        &a.replacement,
        &previous,
        superseded_endpoints,
    )
    .await?;
    if step == "external" {
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
        use arkret_models_kernel::mls_roster_authority::{
            MlsRosterRecord, MlsRosterRecoverySource, resolution_digest,
        };
        let (base, _) = crate::mls_roster_authority_read::accepted(conn, &a.base_group_state_ref)
            .await?
            .ok_or_else(|| invalid("missing accepted base event"))?;
        let base_group_info_ref = if base.kind == arkret_wire::EventKind::MlsGenesis {
            base.as_mls_genesis().map_err(invalid)?.group_info_ref
        } else {
            base.as_mls_commit()
                .map_err(invalid)?
                .group_info_ref()
                .clone()
        };
        let id = match fact {
            Fact::AccountDevice(f) => &f.endpoint_bundle_ref,
            Fact::AgentRuntime(f) => &f.endpoint_bundle_ref,
            _ => return Err(invalid("unsupported roster producer")),
        };
        let bundle = crate::endpoint_authority::by_id_in_connection(conn, id).await?;
        let record = MlsRosterRecord::Recovery {
            commit_event: event.clone(),
            covering_commit: commit.clone(),
            producer_signer_fact: fact.clone(),
            recovery_source: MlsRosterRecoverySource {
                attestation: a.clone(),
                origin_resolution_digest: resolution_digest(&source.origin_resolution)
                    .map_err(invalid)?,
            },
            base_group_info_ref,
            base_ratchet_tree_ref: group.value.public_tree_ref.clone(),
        };
        record.validate_shape().map_err(invalid)?;
        crate::mls_group_current_states::require_roster_page_budget(
            &record,
            &[bundle],
            &source.origin_resolution,
        )?;
        let remaining = next
            .iter()
            .filter(|leaf| {
                excluded.iter().any(|old| {
                    leaf.actor_id == old.actor_id
                        && leaf.signature_key.as_str() == old.signature_key_base64url
                })
            })
            .count();
        crate::mls_group_current_states::capacity::reserve(
            event,
            state,
            Some(&group),
            remaining as u64,
        )?;
    }
    if step == "remove" {
        // The replacement author can remove only this actor's exact old
        // leaves. Other actors' obligations belong to the member repair path.
        let removed: std::collections::BTreeSet<_> = previous
            .iter()
            .filter(|leaf| {
                excluded.iter().any(|old| {
                    leaf.actor_id == old.actor_id
                        && leaf.signature_key.as_str() == old.signature_key_base64url
                })
            })
            .map(|leaf| leaf.leaf_index)
            .collect();
        let payload = event.as_mls_commit().map_err(invalid)?;
        let bytes =
            arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(invalid)?;
        let arkret_mls::MlsPublicHandshakeTransition::Commit {
            pure_removals: Some(mut removals),
            sender_leaf: Some(sender),
            ..
        } = previous_group
            .process_public_handshake(&bytes)
            .map_err(invalid)?
        else {
            return Err(invalid("not an authenticated pure Remove"));
        };
        removals.sort_unstable();
        if !replacement(&sender)
            || !removals.iter().eq(removed.iter())
            || previous_group.leaves().map_err(invalid)? != next
        {
            return Err(invalid("Remove differs from accepted tree or sender"));
        }
        if previous
            .iter()
            .filter(|l| !removed.contains(&l.leaf_index) && !replacement(l))
            .any(|l| !next.contains(l))
            || next
                .iter()
                .any(|l| !replacement(l) && !previous.contains(l))
            || next.iter().any(|l| removed.contains(&l.leaf_index))
        {
            return Err(invalid("cleanup is not the exact accepted exclusion"));
        }
    }
    sql_query(
        "INSERT INTO content_recovery_group_commits(authorization_event_ref,scope_key,step,event_ref,commit_id,recovery_source,producer_signer_fact,excluded_endpoints)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind::<Text, _>(auth.as_str())
    .bind::<Text, _>(&key)
    .bind::<Text, _>(step)
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Binary, _>(arkret_canonical::canonical_json_bytes(source).map_err(invalid)?)
    .bind::<Binary, _>(arkret_canonical::canonical_json_bytes(fact).map_err(invalid)?)
    .bind::<Jsonb, _>(json!(excluded))
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn is_accepted_replacement(
    conn: &mut AsyncPgConnection,
    source: &arkret_wire::EventId,
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> PersistenceResult<bool> {
    let row = sql_query(
        "SELECT to_jsonb(c.event_ref) AS payload
         FROM content_recovery_group_commits c
         JOIN content_recovery_episodes e USING(authorization_event_ref)
         WHERE c.event_ref=$1
         AND c.step='external'
         AND e.replacement=$2
         AND e.security_completed_at IS NULL",
    )
    .bind::<Text, _>(source.as_str())
    .bind::<Jsonb, _>(json!(endpoint))
    .get_result::<JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    Ok(row.is_some())
}

/// Under the Realm authority cut, check the group's accepted exclusion and RFC
/// winners. Private root backup and completion remain independent home facts.
pub(crate) async fn require_sendable(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
) -> PersistenceResult<()> {
    let key = crate::mls_group_current_states::scope_key(scope)?;
    super::recovery_scope_cleanup::require_sendable(conn, scope, &key).await?;
    let unresolved = sql_query(
        "WITH obligations AS (
             SELECT x.authorization_event_ref
             FROM content_recovery_group_commits x WHERE x.scope_key=$1 AND x.step='external'
             UNION
             SELECT e.authorization_event_ref
             FROM content_recovery_episodes e JOIN content_recovery_census_sources s USING(authorization_event_ref)
             WHERE s.effective_scope=$2 AND e.security_completed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM content_recovery_scope_obligations g WHERE g.scope_key=$1
                   AND g.authorization_event_ref=e.authorization_event_ref)
         )
         SELECT jsonb_build_object('replacement',a.replacement) AS payload FROM obligations o
         LEFT JOIN content_recovery_episodes a USING(authorization_event_ref)
         WHERE NOT EXISTS (
             SELECT 1 FROM content_recovery_group_commits r
             JOIN stream_commits c ON c.commit_id=r.isolation_commit_id
             JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.mls.commit'
             WHERE r.scope_key=$1 AND r.authorization_event_ref=o.authorization_event_ref AND r.step='external'
         )",
    )
    .bind::<Text, _>(&key)
    .bind::<Jsonb, _>(json!(scope))
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    for row in unresolved {
        if let Some(replacement) = serde_json::from_value::<
            Option<arkret_models_crypto::ContentEndpoint>,
        >(row.payload["replacement"].clone())
        .map_err(invalid)?
            && Box::pin(
                super::recovery_scope_cleanup::governor::isolated_before_rekey(
                    conn,
                    scope,
                    &key,
                    &replacement,
                ),
            )
            .await?
        {
            continue;
        }
        return Err(coland_storage::MlsSendGateRefusal::EpochUpdateRequired.into_conflict());
    }
    Ok(())
}

/// Limit the Human PCR fact to its private MLS recovery originals. Ordinary
/// private history retains its own signer contract. The accepting unit repeats
/// the complete inventory, native source, actual RFC and final authority checks.
pub(crate) async fn prepared_pcr_signer(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<bool> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_event_draft::EventPayloadExt as _;
    if event.kind != arkret_wire::EventKind::MlsCommit
        || event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || event.scope_ref != ScopeRef::realm(event_realm_id.clone())
    {
        return Ok(false);
    }
    let payload = event.as_mls_commit().map_err(invalid)?;
    let Some(binding) = payload.recovery_binding() else {
        return Ok(false);
    };
    if binding.replacement.actor_id != event.actor_id {
        return Ok(false);
    }
    let row = sql_query(
        "SELECT i.canonical_bytes,i.blob_ref,i.inventory_digest
        FROM content_recovery_episodes e JOIN content_recovery_inventory_blobs i
          ON i.blob_ref=e.inventory_blob_ref AND i.authorization_event_ref=e.authorization_event_ref
        WHERE e.state='prepared' AND e.security_completed_at IS NULL AND e.authorization_event_ref=$1
          AND e.actor_id=$2 AND e.replacement=$3 AND i.inventory_digest=$4",
    )
    .bind::<Text, _>(binding.replacement.authorization_event_ref.as_str())
    .bind::<Jsonb, _>(json!(event.actor_id))
    .bind::<Jsonb, _>(json!(binding.replacement))
    .bind::<Text, _>(binding.inventory_digest.as_str())
    .get_result::<Inventory>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(false) };
    let inventory: ContentRecoveryInventory =
        serde_json::from_slice(&row.canonical_bytes).map_err(invalid)?;
    Ok(inventory.pcr_cut.stream_ref
        == (arkret_wire::StreamRef::Realm {
            realm_id: event_realm_id.clone(),
        })
        && inventory.replacement == binding.replacement
        && inventory
            .entries
            .iter()
            .any(|e| e.effective_scope == event.scope_ref)
        && arkret_crypto::content_history::recovery_inventory_digest(&inventory)
            .map_err(invalid)?
            == binding.inventory_digest)
}

pub(crate) fn private_pcr_fact(
    event: &arkret_wire::Event,
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
) -> bool {
    let Ok(event_realm_id) = event.require_realm_id() else {
        return false;
    };
    event.kind == arkret_wire::EventKind::MlsCommit
        && event.scope_ref == ScopeRef::realm(event_realm_id.clone())
        && event.payload.contains_key("recovery_binding")
        && fact.key.authorization_ref.stream_ref.realm_id() == Some(&event_realm_id)
}

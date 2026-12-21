//! The signing Station and Account Station derive the view independently from
//! their own accepted public transitions. No leaf position leaves this module.
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_kernel::mls_roster_authority::{
    MlsRosterAuthorityManifest as Manifest, MlsRosterInstallationPurpose as Purpose,
    MlsRosterInstallationSource as Source,
};
use coland_storage::MlsRosterProjection;
use diesel::sql_types::Nullable;

use super::*;

pub(crate) async fn frozen(
    pool: &PgPool,
    request: &MlsRosterAuthorityReadRequestBody,
    issue: Option<&Manifest>,
) -> PersistenceResult<Option<Manifest>> {
    let mut conn = pg_conn(pool).await?;
    let mut selector = request.clone();
    selector.cursor = None;
    let key = serde_json::to_value(selector).map_err(PersistenceError::database)?;
    let row=if let Some(digest)=&request.full_manifest_digest{
       sql_query("SELECT manifest AS payload FROM mls_roster_frozen_manifests WHERE full_manifest_digest=$1 LIMIT 1")
        .bind::<Text,_>(digest.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()
    }else if request.installation_nonce.is_some(){
        if let Some(manifest)=issue{
            manifest.validate_for_request(request).map_err(PersistenceError::wire_validation)?;
            let digest=arkret_canonical::canonical_sha256(manifest).map_err(PersistenceError::database)?;
            sql_query("INSERT INTO mls_roster_frozen_manifests(selector,full_manifest_digest,manifest) VALUES($1,$2,$3) ON CONFLICT(selector) DO NOTHING")
                 .bind::<Jsonb,_>(&key).bind::<Text,_>(digest).bind::<Jsonb,_>(serde_json::json!(manifest))
                 .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        }
        sql_query("SELECT manifest AS payload FROM mls_roster_frozen_manifests WHERE selector=$1")
            .bind::<Jsonb,_>(key).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()
    }else{return Ok(None)}.map_err(PersistenceError::database)?;
    row.map(|r| serde_json::from_value(r.payload).map_err(PersistenceError::database))
        .transpose()
}

/// Match the entire signed claim to the issuer's retained allocation row.
/// A claim digest without the originally accepted predecessor is insufficient.
pub(crate) async fn retained_allocation(
    pool: &PgPool,
    claim: &arkret_wire::KeyPackageClaimAttestation,
) -> PersistenceResult<Option<coland_storage::MlsRosterAllocationOrigin>> {
    let (Some(digest), Some(join), Some(realm)) = (
        claim.leaf_allocation_digest.as_ref(),
        claim.target_membership_commit_id.as_ref(),
        claim.intended_scope.as_realm_scope(),
    ) else {
        return Ok(None);
    };
    let mut conn = pg_conn(pool).await?;
    let row = sql_query("SELECT a.predecessor AS payload FROM mls_leaf_allocations a
        JOIN peer_keypackage_claims p USING(source_id,claim_request_token)
        WHERE a.realm_id=$1 AND a.join_commit_id=$2 AND a.target_actor_id=$3 AND a.endpoint=$4
          AND a.authorization_event_ref=$5 AND a.source_id=$6 AND a.claim_request_token=$7
          AND a.claim_id=$8 AND a.allocation_digest=$9 AND p.request_digest=$10
          AND EXISTS(SELECT 1 FROM jsonb_array_elements(p.outcome->'claims') c WHERE c->'claim_attestation'=$11)")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(join.as_str())
        .bind::<Jsonb,_>(serde_json::json!(claim.actor_id)).bind::<Jsonb,_>(serde_json::json!(claim.endpoint))
        .bind::<Text,_>(claim.authorization_event_ref.as_str()).bind::<Text,_>(claim.source_station_id.as_str())
        .bind::<Text,_>(claim.claim_request_token.as_str()).bind::<Text,_>(claim.claim_id.as_str())
        .bind::<Text,_>(digest.as_str()).bind::<Text,_>(claim.request_digest.as_str())
        .bind::<Jsonb,_>(serde_json::json!(claim))
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    row.map(|row| {
        let predecessor = if row.payload == serde_json::json!({}) {
            None
        } else {
            Some(serde_json::from_value(row.payload).map_err(PersistenceError::database)?)
        };
        Ok(coland_storage::MlsRosterAllocationOrigin { predecessor })
    })
    .transpose()
}

#[derive(QueryableByName)]
struct Material {
    #[diesel(sql_type=Binary)]
    info: Vec<u8>,
    #[diesel(sql_type=Binary)]
    tree: Vec<u8>,
}
#[derive(QueryableByName)]
struct Origin {
    #[diesel(sql_type=Text)]
    reference: String,
    #[diesel(sql_type=Text)]
    origin_key: String,
    #[diesel(sql_type=Jsonb)]
    actor: serde_json::Value,
    #[diesel(sql_type=BigInt)]
    leaf: i64,
    #[diesel(sql_type=BigInt)]
    created: i64,
    #[diesel(sql_type=Nullable<BigInt>)]
    removed: Option<i64>,
    #[diesel(sql_type=Nullable<BigInt>)]
    ordinal: Option<i64>,
    #[diesel(sql_type=Nullable<BigInt>)]
    sender: Option<i64>,
    #[diesel(sql_type=Nullable<Jsonb>)]
    predecessor: Option<serde_json::Value>,
}

pub(crate) async fn projection(
    pool: &PgPool,
    request: &MlsRosterAuthorityReadRequestBody,
    records: &[MlsRosterRecord],
) -> PersistenceResult<Option<MlsRosterProjection>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        derive(conn, request, records)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn accepted_public_leaves(
    conn: &mut AsyncPgConnection,
    target: &arkret_wire::Event,
    epoch: u64,
) -> PersistenceResult<Option<(arkret_wire::BlobRef, Vec<arkret_mls::MlsPublicEndpointLeaf>)>> {
    use arkret_event_draft::EventPayloadExt as _;
    let (info_ref, tree_ref) = match target.kind {
        EventKind::MlsGenesis if epoch == 0 => {
            let Ok(genesis) = target.as_mls_genesis() else {
                return Ok(None);
            };
            (genesis.group_info_ref, genesis.ratchet_tree_ref)
        }
        EventKind::MlsCommit => {
            let Ok(payload) = target.as_mls_commit() else {
                return Ok(None);
            };
            if payload.next_epoch() != epoch {
                return Ok(None);
            }
            (
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Ok(None),
    };
    let Some(bytes)=sql_query("SELECT a.mls_public_bytes AS info,b.mls_public_bytes AS tree FROM blobs a,blobs b WHERE a.id=$1 AND b.id=$2 AND NOT a.redacted AND NOT b.redacted AND a.mls_public_bytes IS NOT NULL AND b.mls_public_bytes IS NOT NULL")
            .bind::<Text,_>(info_ref.as_str()).bind::<Text,_>(tree_ref.as_str())
            .get_result::<Material>(&mut *conn).await.optional().map_err(PersistenceError::database)? else{return Ok(None)};
    if !info_ref.matches_bytes(&bytes.info) || !tree_ref.matches_bytes(&bytes.tree) {
        return Ok(None);
    }
    let Ok(tracker) = arkret_mls::MlsPublicGroupTracker::from_accepted_external(
        &bytes.info,
        &bytes.tree,
        target
            .scope_ref
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
        epoch,
    ) else {
        return Ok(None);
    };
    let Ok(leaves) = tracker.leaves() else {
        return Ok(None);
    };
    Ok(Some((tree_ref, leaves)))
}

async fn derive(
    conn: &mut AsyncPgConnection,
    request: &MlsRosterAuthorityReadRequestBody,
    records: &[MlsRosterRecord],
) -> PersistenceResult<Option<MlsRosterProjection>> {
    let Some(realm) = request.effective_scope.as_realm_scope() else {
        return Ok(None);
    };
    if crate::direct_conversation_admission::direct_conversation_realm_in_connection(conn, realm)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    let Some((target, commit)) = accepted(conn, &request.target_commit_event_ref).await? else {
        return Ok(None);
    };
    if target.scope_ref != request.effective_scope || commit.event_ref != target.event_id {
        return Ok(None);
    }
    let Some((tree_ref, leaves)) =
        accepted_public_leaves(conn, &target, request.target_epoch).await?
    else {
        return Ok(None);
    };
    let key = crate::mls_group_current_states::scope_key(&request.effective_scope)?;
    let epoch = i64::try_from(request.target_epoch).map_err(PersistenceError::database)?;
    let origins=sql_query(
      "SELECT o.origin_event_ref AS reference,o.origin_signature_key AS origin_key,o.actor_id AS actor,
          o.leaf_index AS leaf,o.created_epoch AS created,r.epoch AS removed,
          a.consumed_proposal_ordinal AS ordinal,a.sender_leaf_index AS sender,p.predecessor
       FROM mls_roster_leaf_origins o
       LEFT JOIN mls_removed_leaf_origins d ON (d.scope_key,d.origin_event_ref,d.origin_signature_key)=(o.scope_key,o.origin_event_ref,o.origin_signature_key)
       LEFT JOIN mls_consumed_proposal_provenance r ON (r.scope_key,r.commit_event_ref,r.consumed_proposal_ordinal)=(d.scope_key,d.removal_event_ref,d.removal_ordinal)
       LEFT JOIN mls_consumed_proposal_provenance a ON a.scope_key=o.scope_key AND a.commit_event_ref=o.origin_event_ref AND a.proposal_type=1 AND a.target_after_leaf_index=o.leaf_index AND a.target_after_signature_key=o.origin_signature_key
       LEFT JOIN mls_roster_add_claims c ON (c.scope_key,c.commit_event_ref,c.consumed_proposal_ordinal)=(a.scope_key,a.commit_event_ref,a.consumed_proposal_ordinal)
       LEFT JOIN mls_leaf_replacements p ON p.scope_key=o.scope_key AND p.claim_id=c.claim_id
       WHERE o.scope_key=$1 AND o.created_epoch<=$2")
      .bind::<Text,_>(&key).bind::<BigInt,_>(epoch).load::<Origin>(&mut *conn).await.map_err(PersistenceError::database)?;
    let Some(sources) = select(records, &origins, epoch, &leaves) else {
        return Ok(None);
    };
    Ok(Some(MlsRosterProjection {
        governance_generation: commit.governance_generation,
        target_ratchet_tree_ref: tree_ref,
        sources,
    }))
}

// Origin intervals are frozen by installation of the verified RFC public
// tracker. Reusing the same leaf position and key never reuses a creation.
fn select(
    records: &[MlsRosterRecord],
    origins: &[Origin],
    target: i64,
    leaves: &[arkret_mls::MlsPublicEndpointLeaf],
) -> Option<Vec<Source>> {
    let mut by_id = BTreeMap::new();
    for origin in origins {
        if by_id
            .insert((origin.reference.as_str(), origin.ordinal), origin)
            .is_some()
        {
            return None;
        }
    }
    let mut ordered = Vec::new();
    let mut at = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        let (event, ordinal, actor, key) = match record {
            MlsRosterRecord::Genesis {
                genesis_event_ref,
                actor_id,
                leaf_signature_key_base64url,
                ..
            } if index == 0 => (
                genesis_event_ref,
                None,
                actor_id,
                leaf_signature_key_base64url.as_str(),
            ),
            MlsRosterRecord::Add {
                commit_event_ref,
                consumed_proposal_ordinal,
                claim_attestation,
                ..
            } => (
                commit_event_ref,
                Some(i64::try_from(*consumed_proposal_ordinal).ok()?),
                &claim_attestation.actor_id,
                claim_attestation.leaf_signature_key_base64url.as_str(),
            ),
            MlsRosterRecord::Recovery { commit_event, .. } => (
                &commit_event.event_id,
                None,
                commit_event.actual_signer(),
                record.recovery_producer_key().ok()?,
            ),
            _ => return None,
        };
        let origin = by_id.remove(&(event.as_str(), ordinal))?;
        if origin.actor != serde_json::json!(actor) || origin.origin_key != key {
            return None;
        }
        at.insert((event, ordinal), index);
        ordered.push(origin);
    }
    if !by_id.is_empty() {
        return None;
    }
    let mut active = BTreeSet::new();
    let mut occupied = BTreeMap::new();
    for (i, row) in ordered.iter().enumerate() {
        if row.removed.is_none_or(|end| end > target) && occupied.insert(row.leaf, i).is_some() {
            return None;
        }
    }
    for leaf in leaves {
        let i = occupied.remove(&i64::from(leaf.leaf_index))?;
        if ordered[i].actor != serde_json::json!(leaf.actor_id) {
            return None;
        }
        active.insert(i);
    }
    if !occupied.is_empty() || active.is_empty() {
        return None;
    }
    let mut pending = active.clone();
    let mut selected = BTreeSet::from([0usize]);
    while let Some(i) = pending.pop_last() {
        if !selected.insert(i) {
            continue;
        }
        let current = ordered[i];
        let mut signer = None;
        for (j, prior) in ordered[..i].iter().enumerate() {
            if prior.created >= current.created
                || prior.removed.is_some_and(|end| end < current.created)
            {
                continue;
            }
            if matches!(records[i], MlsRosterRecord::Recovery { .. }) {
                pending.insert(j);
            }
            if current.sender == Some(prior.leaf) && signer.replace(j).is_some() {
                return None;
            }
        }
        if let MlsRosterRecord::Add {
            sender_actor_id, ..
        } = &records[i]
        {
            let j = signer?;
            if ordered[j].actor != serde_json::json!(sender_actor_id) {
                return None;
            }
            pending.insert(j);
        }
        if let Some(previous) = &current.predecessor {
            let replaced: arkret_wire::MlsReplacedLeaf =
                serde_json::from_value(previous.clone()).ok()?;
            let j = *at.get(&(
                &replaced.commit_event_ref,
                replaced
                    .consumed_proposal_ordinal
                    .map(i64::try_from)
                    .transpose()
                    .ok()?,
            ))?;
            if j >= i {
                return None;
            }
            pending.insert(j);
        }
    }
    selected
        .into_iter()
        .map(|i| {
            Some(Source {
                record_index: u64::try_from(i).ok()?,
                purpose: if i == 0 {
                    Purpose::Genesis
                } else if active.contains(&i) {
                    Purpose::ActiveEndpoint
                } else {
                    Purpose::Dependency
                },
            })
        })
        .collect()
}

//! The hosted controller's accepted bootstrap can identify the writer family
//! at a hidden position. Its omission of a Policy selector proves nothing.
use std::collections::BTreeMap;

use arkret_wire::{
    AccountId, CommitStreamRef, CurrentSelector, CurrentState, RealmId, RealmStateSnapshot,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

#[derive(QueryableByName)]
struct Installed {
    #[diesel(sql_type = Jsonb)]
    doc: serde_json::Value,
    #[diesel(sql_type = Text)]
    snapshot_id: String,
    #[diesel(sql_type = Text)]
    head_id: String,
    #[diesel(sql_type = BigInt)]
    head_pos: i64,
}

#[derive(QueryableByName)]
struct Original {
    #[diesel(sql_type = BigInt)]
    pos: i64,
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Nullable<Text>)]
    prev: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    kind: Option<String>,
    #[diesel(sql_type = Bool)]
    valid: bool,
}

/// Only these state families have registered writers disjoint from
/// ak.policy.set. Other families give no evidence for an unavailable original.
fn excludes_policy(selector: &CurrentSelector) -> bool {
    matches!(
        selector,
        CurrentSelector::RealmGenesis
            | CurrentSelector::RealmProfile
            | CurrentSelector::RealmPolicyBundle
            | CurrentSelector::RealmJoinRule
            | CurrentSelector::RealmHistoryAccess
            | CurrentSelector::RealmDiscovery
            | CurrentSelector::RealmPlaintextVisibleServices
            | CurrentSelector::RealmSetDefaultStrand
            | CurrentSelector::MemberState { .. }
            | CurrentSelector::Strand { .. }
    )
}

pub(super) async fn covers_policy_history(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    reader: &AccountId,
    source: &CommitStreamRef,
) -> PersistenceResult<bool> {
    let source_json = serde_json::to_value(source).map_err(PersistenceError::database)?;
    let selected = sql_query(
        "SELECT s.snapshot_json AS doc,s.snapshot_id,cut.head_commit_id AS head_id,
         cut.head_stream_position AS head_pos FROM replica_authorization_cuts cut
         JOIN realm_authorities g ON g.realm_id=cut.realm_id
         JOIN replica_stream_anchors a ON a.stream_key=$3 AND a.realm_id=g.realm_id
         JOIN realm_state_snapshots s ON s.snapshot_id=a.pin_snapshot_disclosure->>'snapshot_id'
             AND s.realm_id=g.realm_id AND s.governance_generation=g.generation
         JOIN realm_state_snapshot_issuances i ON i.snapshot_id=s.snapshot_id AND i.account_id::jsonb=$4
         WHERE cut.realm_id=$1 AND cut.source_stream_ref=$2
         AND g.service_id<>current_device_inventory_station() AND current_device_inventory_station()=$5
         AND a.pin_snapshot_disclosure->'reader'=$4 AND a.pin_snapshot_disclosure->>'realm'=$1
         AND a.pin_snapshot_disclosure->>'generation'=g.generation::text
         AND s.snapshot_json->>'governance_generation'=g.generation::text
         AND cut.snapshot_stream_position=cut.head_stream_position
         AND a.anchor_commit_id=cut.head_commit_id AND a.anchor_stream_position=cut.head_stream_position
         AND (SELECT c.commit_id FROM realm_commits c WHERE c.realm_id=$1 AND c.stream_ref=$2
              ORDER BY c.stream_position DESC LIMIT 1)=cut.head_commit_id",
    )
    .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(&source_json)
    .bind::<Text,_>(crate::authority_commit::stream_key(source)?)
    .bind::<Jsonb,_>(serde_json::to_value(reader).map_err(PersistenceError::database)?)
    .bind::<Text,_>(reader.station_id.as_str()).get_result::<Installed>(&mut *conn)
    .await.optional().map_err(PersistenceError::database)?;
    let Some(selected) = selected else {
        return Ok(false);
    };
    let snapshot: RealmStateSnapshot =
        serde_json::from_value(selected.doc).map_err(PersistenceError::database)?;
    let head = selected.head_pos as u64;
    if snapshot.require_full_recovery().is_err()
        || snapshot.realm_id != *realm
        || snapshot.snapshot_id.as_str() != selected.snapshot_id
        || crate::issued_realm_snapshots::derived_snapshot_id(&snapshot)? != snapshot.snapshot_id
        || snapshot.signature.context != arkret_wire::DetachedSignatureContext::RealmSnapshot
        || !snapshot.visible_stream_heads.iter().any(|h| {
            &h.stream_ref == source
                && h.stream_position == head
                && h.commit_id.as_str() == selected.head_id
        })
    {
        return Ok(false);
    }
    let mut signed = BTreeMap::new();
    for CurrentState::Value {
        selector,
        source_stream_ref,
        revision,
        ..
    } in &snapshot.current_state_entries
    {
        if source_stream_ref != source {
            continue;
        }
        let evidence = signed.entry(revision.stream_position).or_insert((
            revision.commit_id.as_str(),
            false,
            false,
        ));
        if revision.stream_position > head || evidence.0 != revision.commit_id.as_str() {
            return Ok(false);
        }
        evidence.1 |= excludes_policy(selector);
        evidence.2 |= matches!(selector, CurrentSelector::Policy { .. });
        if evidence.1 && evidence.2 {
            return Ok(false);
        }
    }
    let originals=sql_query(
        "SELECT c.stream_position AS pos,c.commit_id AS id,c.previous_commit_ref AS prev,e.kind,
         COALESCE(c.commit_json->>'realm_id'=$1 AND c.commit_json->'stream_ref'=$2
         AND c.governance_generation=$3 AND c.commit_json->>'governance_generation'=c.governance_generation::text
         AND c.commit_json->>'stream_position'=c.stream_position::text
         AND c.commit_json->>'commit_id'=c.commit_id AND c.commit_json->>'previous_commit_ref' IS NOT DISTINCT FROM c.previous_commit_ref
         AND e.state='committed' AND e.realm_id=$1 AND e.envelope->>'event_id'=c.commit_json->>'event_ref'
         AND e.envelope->>'kind'=e.kind AND ((c.stream_position=0 AND c.previous_commit_ref IS NULL
         AND e.kind='ak.realm.create' AND NOT(e.envelope ? 'realm_id') AND e.envelope->'scope_ref'=jsonb_build_object('kind','realm_genesis'))
         OR (c.stream_position>0 AND e.envelope->>'realm_id'=$1 AND e.envelope->'scope_ref'=$2)),false) AS valid
         FROM realm_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 ORDER BY c.stream_position DESC",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(&source_json)
    .bind::<BigInt,_>(i64::try_from(snapshot.governance_generation).map_err(PersistenceError::database)?)
    .load::<Original>(&mut *conn)
    .await.map_err(PersistenceError::database)?;
    // Gaps break predecessor evidence. A lower original must then have its
    // own signed revision, or descend from another independently signed node.
    let mut expected = Some((head, selected.head_id));
    let mut covered = std::collections::BTreeSet::new();
    for row in originals {
        let pos = row.pos as u64;
        let witness = signed.get(&pos);
        if witness.is_some_and(|w| w.0 != row.id) {
            return Ok(false);
        }
        let linked = expected
            .as_ref()
            .is_some_and(|(p, id)| *p == pos && id == &row.id);
        if expected
            .as_ref()
            .is_some_and(|(p, id)| *p == pos && id != &row.id)
        {
            return Ok(false);
        }
        if row.kind.is_some() && !row.valid {
            return Ok(false);
        }
        if row.valid && (linked || witness.is_some()) {
            let policy = row.kind.as_deref() == Some("ak.policy.set");
            if witness.is_some_and(|w| (w.1 && policy) || (w.2 && !policy)) {
                return Ok(false);
            }
            covered.insert(pos);
            expected = pos.checked_sub(1).zip(row.prev);
        } else {
            expected = None;
        }
    }
    for (pos, (_, non_policy, _)) in signed {
        if non_policy {
            covered.insert(pos);
        }
    }
    Ok(covered.len() as u64 == head + 1)
}

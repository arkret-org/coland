//! The hosted controller's accepted bootstrap can identify the writer family
//! at a hidden position. Its omission of a Policy selector proves nothing.
use std::collections::{BTreeMap, BTreeSet};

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
    snapshot_head_id: String,
    #[diesel(sql_type = BigInt)]
    snapshot_pos: i64,
    #[diesel(sql_type = Text)]
    head_id: String,
    #[diesel(sql_type = BigInt)]
    head_pos: i64,
}

#[derive(QueryableByName)]
struct Original {
    #[diesel(sql_type = BigInt)]
    generation: i64,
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

struct RevisionWitness<'a> {
    id: &'a str,
    excludes_policy: bool,
    policy: bool,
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

pub(super) async fn require_policy_history(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    reader: &AccountId,
    source: &CommitStreamRef,
) -> PersistenceResult<()> {
    let governing = sql_query(
        "SELECT EXISTS(SELECT 1 FROM realm_authorities WHERE realm_id=$1
        AND service_id=current_device_inventory_station() AND service_id=$2) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(reader.station_id.as_str())
    .get_result::<super::Present>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if governing.present {
        return super::require_complete_policy_stream(conn, realm, source, None).await;
    }
    let (head, _) = crate::replica_authorization::exact_current_evidence(conn, source, &[])
        .await?
        .ok_or_else(|| super::refused("the hosted MLS read has no current accepted Realm cut"))?;
    if covers_policy_history(conn, realm, reader, source).await? {
        return Ok(());
    }
    let required = arkret_wire::CurrentRevision {
        commit_id: head.commit_id,
        stream_position: head.stream_position,
    };
    // A complete local prefix must reach the same verified head as the
    // snapshot and held stream. All policy rows still need their CAS history.
    super::require_complete_policy_stream(conn, realm, source, Some(&required)).await
}

async fn covers_policy_history(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    reader: &AccountId,
    source: &CommitStreamRef,
) -> PersistenceResult<bool> {
    let source_json = serde_json::to_value(source).map_err(PersistenceError::database)?;
    let selected = sql_query(
        "SELECT s.snapshot_json AS doc,s.snapshot_id,cut.head_commit_id AS head_id,
         cut.head_stream_position AS head_pos,a.anchor_commit_id AS snapshot_head_id,
         a.anchor_stream_position AS snapshot_pos FROM replica_authorization_cuts cut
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
         AND a.anchor_stream_position=cut.snapshot_stream_position AND a.anchor_commit_id IS NOT NULL
         AND (cut.snapshot_stream_position<cut.head_stream_position OR
             (cut.snapshot_stream_position=cut.head_stream_position AND a.anchor_commit_id=cut.head_commit_id))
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
    let head = u64::try_from(selected.head_pos).map_err(PersistenceError::database)?;
    let snapshot_pos = u64::try_from(selected.snapshot_pos).map_err(PersistenceError::database)?;
    if snapshot.require_full_recovery().is_err()
        || snapshot.realm_id != *realm
        || snapshot.snapshot_id.as_str() != selected.snapshot_id
        || crate::issued_realm_snapshots::derived_snapshot_id(&snapshot)? != snapshot.snapshot_id
        || snapshot.signature.context != arkret_wire::DetachedSignatureContext::RealmSnapshot
        || !snapshot.visible_stream_heads.iter().any(|h| {
            &h.stream_ref == source
                && h.stream_position == snapshot_pos
                && h.commit_id.as_str() == selected.snapshot_head_id
        })
    {
        return Ok(false);
    }
    // The signed endpoint also binds the first post-snapshot predecessor,
    // even when the endpoint has no disclosed typed current of its own.
    let mut signed = BTreeMap::from([(
        snapshot_pos,
        RevisionWitness {
            id: selected.snapshot_head_id.as_str(),
            excludes_policy: false,
            policy: false,
        },
    )]);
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
        let evidence = signed
            .entry(revision.stream_position)
            .or_insert(RevisionWitness {
                id: revision.commit_id.as_str(),
                excludes_policy: false,
                policy: false,
            });
        if revision.stream_position > snapshot_pos || evidence.id != revision.commit_id.as_str() {
            return Ok(false);
        }
        evidence.excludes_policy |= excludes_policy(selector);
        evidence.policy |= matches!(selector, CurrentSelector::Policy { .. });
        if evidence.excludes_policy && evidence.policy {
            return Ok(false);
        }
    }
    let originals=sql_query(
        "SELECT c.governance_generation AS generation,c.stream_position AS pos,c.commit_id AS id,c.previous_commit_ref AS prev,e.kind,
         COALESCE(c.commit_json->>'realm_id'=$1 AND c.commit_json->'stream_ref'=$2
         AND c.commit_json->>'governance_generation'=c.governance_generation::text
         AND c.commit_json->>'stream_position'=c.stream_position::text
         AND c.commit_json->>'commit_id'=c.commit_id AND c.commit_json->>'previous_commit_ref' IS NOT DISTINCT FROM c.previous_commit_ref
         AND e.state='committed' AND e.realm_id=$1 AND e.envelope->>'event_id'=c.commit_json->>'event_ref'
         AND e.envelope->>'kind'=e.kind AND ((c.stream_position=0 AND c.previous_commit_ref IS NULL
         AND e.kind='ak.realm.create' AND NOT(e.envelope ? 'realm_id') AND e.envelope->'scope_ref'=jsonb_build_object('kind','realm_genesis'))
         OR (c.stream_position>0 AND c.previous_commit_ref IS NOT NULL AND e.envelope->>'realm_id'=$1 AND e.envelope->'scope_ref'=$2)),false) AS valid
         FROM realm_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 ORDER BY c.stream_position DESC",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(&source_json)
    .load::<Original>(&mut *conn)
    .await.map_err(PersistenceError::database)?;
    Ok(positions_covered(
        snapshot.governance_generation,
        head,
        &selected.head_id,
        &signed,
        &originals,
    ))
}

fn positions_covered(
    generation: u64,
    head: u64,
    head_id: &str,
    signed: &BTreeMap<u64, RevisionWitness<'_>>,
    originals: &[Original],
) -> bool {
    if signed.values().map(|w| w.id).collect::<BTreeSet<_>>().len() != signed.len() {
        return false;
    }
    // Gaps break predecessor evidence. A lower original must then have its
    // own signed revision, or descend from another independently signed node.
    let mut expected = Some((head, head_id));
    let mut covered = BTreeSet::new();
    for row in originals {
        let Ok(pos) = u64::try_from(row.pos) else {
            return false;
        };
        let witness = signed.get(&pos);
        if pos > head
            || u64::try_from(row.generation).ok() != Some(generation)
            || witness.is_some_and(|w| w.id != row.id)
        {
            return false;
        }
        let linked = expected.is_some_and(|(p, id)| p == pos && id == row.id);
        if expected.is_some_and(|(p, id)| p == pos && id != row.id)
            || (row.kind.is_some() && !row.valid)
        {
            return false;
        }
        if row.valid && (linked || witness.is_some()) {
            let policy = row.kind.as_deref() == Some("ak.policy.set");
            if witness.is_some_and(|w| (w.excludes_policy && policy) || (w.policy && !policy)) {
                return false;
            }
            expected = pos.checked_sub(1).zip(row.prev.as_deref());
            if expected.is_some_and(|(p, id)| signed.get(&p).is_some_and(|w| w.id != id)) {
                return false;
            }
            covered.insert(pos);
        } else {
            expected = None;
        }
    }
    covered.extend(
        signed
            .iter()
            .filter(|(_, w)| w.excludes_policy)
            .map(|(pos, _)| *pos),
    );
    u64::try_from(covered.len()).ok() == head.checked_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original(pos: i64, id: &str, prev: Option<&str>, kind: &str) -> Original {
        Original {
            generation: 0,
            pos,
            id: id.to_owned(),
            prev: prev.map(str::to_owned),
            kind: Some(kind.to_owned()),
            valid: true,
        }
    }

    #[test]
    fn signed_hidden_prefix_and_connected_accepted_suffix_cover_every_position() {
        // Snapshot head is position one. The two later positions are accepted
        // originals reaching the current verified head.
        let mut signed = BTreeMap::from([
            (
                0,
                RevisionWitness {
                    id: "genesis",
                    excludes_policy: true,
                    policy: false,
                },
            ),
            (
                1,
                RevisionWitness {
                    id: "profile",
                    excludes_policy: true,
                    policy: false,
                },
            ),
        ]);
        let mut originals = [
            original(3, "add", Some("policy"), "ak.mls.commit"),
            original(2, "policy", Some("profile"), "ak.policy.set"),
        ];
        assert!(positions_covered(0, 3, "add", &signed, &originals));
        originals[1].generation = 1;
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
        originals[1].generation = 0;
        originals[1].valid = false; // Includes canonical realm, stream, generation and Event checks.
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
        originals[1].valid = true;
        originals[1].prev = Some("different profile".into());
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
        originals[1].prev = Some("profile".into());
        originals[0].prev = Some("different policy".into());
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
        originals[0].prev = Some("policy".into());
        signed.remove(&1);
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
        signed.insert(
            1,
            RevisionWitness {
                id: "profile",
                excludes_policy: false,
                policy: true,
            },
        );
        assert!(!positions_covered(0, 3, "add", &signed, &originals));
    }
}

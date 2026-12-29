//! The hosted controller's accepted bootstrap can identify the writer family
//! at a hidden position. Its omission of a Policy selector proves nothing.
use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::{
    AccountId, CurrentSelector, CurrentState, RealmId, RealmStateSnapshot, StreamRef,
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
    #[diesel(sql_type = Nullable<Jsonb>)]
    genesis: Option<serde_json::Value>,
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
            | CurrentSelector::RealmSettings
            | CurrentSelector::MemberState { .. }
            | CurrentSelector::Strand { .. }
    )
}

pub(super) async fn require_policy_history(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    reader: &AccountId,
    source: &StreamRef,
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
    source: &StreamRef,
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
         AND (SELECT c.commit_id FROM stream_commits c WHERE c.realm_id=$1 AND c.stream_ref=$2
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
        crate::issued_realm_snapshots::load_pages(&mut *conn, selected.doc)
            .await
            .map_err(PersistenceError::database)?;
    let head = u64::try_from(selected.head_pos).map_err(PersistenceError::database)?;
    let snapshot_pos = u64::try_from(selected.snapshot_pos).map_err(PersistenceError::database)?;
    if snapshot.validate_coverage().is_err()
        || &snapshot.realm_id != realm
        || snapshot.snapshot_id.as_str() != selected.snapshot_id
        || crate::issued_realm_snapshots::derived_snapshot_id(&snapshot)? != snapshot.snapshot_id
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
        selector, revision, ..
    } in &snapshot.current_state_entries
    {
        if !matches!(source, StreamRef::Realm { .. }) {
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
         CASE WHEN c.stream_position=0 THEN e.envelope END AS genesis,
         COALESCE(c.commit_json->'stream_ref'=$2
         AND c.commit_json->>'governance_generation'=c.governance_generation::text
         AND c.commit_json->>'stream_position'=c.stream_position::text
         AND c.commit_json->>'commit_id'=c.commit_id AND c.commit_json ? 'previous_commit_id' AND c.commit_json->>'previous_commit_id' IS NOT DISTINCT FROM c.previous_commit_ref
         AND e.state='committed' AND e.realm_id=$1 AND e.envelope->>'event_id'=c.commit_json->>'event_id'
         AND e.envelope->>'kind'=e.kind AND ((c.stream_position=0 AND c.previous_commit_ref IS NULL
         AND e.kind='ak.realm.create' AND e.envelope->'scope_ref'=jsonb_build_object('kind','realm_genesis'))
         OR (c.stream_position>0 AND c.previous_commit_ref IS NOT NULL AND e.envelope->'scope_ref'=$2)),false) AS valid
         FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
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
        superseded_bootstrap_settings(
            &snapshot.realm_id,
            snapshot.governance_generation,
            &snapshot.current_state_entries,
            &originals,
        ),
    ))
}

/// realm-and-space §2.5 and realm_bootstrap_registry fix the required
/// prefix of an atomic ordinary collaboration. An accepted genesis proves
/// completion. A later signed RealmSettings can obscure the initial write,
/// but that slot cannot write an Agent Policy (owned-agent-authority §3).
/// This identifies only its writer family, never a value, revision or link.
fn superseded_bootstrap_settings(
    realm: &RealmId,
    generation: u64,
    current: &[CurrentState],
    originals: &[Original],
) -> Option<u64> {
    use arkret_wire::runtime_contracts::{
        RealmBootstrapPresence, RealmBootstrapProfile, realm_bootstrap_profile_descriptor,
    };
    let profile = realm_bootstrap_profile_descriptor(RealmBootstrapProfile::OrdinaryCollaboration);
    if !profile.atomic || !profile.all_or_nothing || !profile.genesis_confirms_complete_unit {
        return None;
    }
    let position = profile
        .ordered_slots
        .iter()
        .take_while(|slot| slot.presence == RealmBootstrapPresence::Required)
        .position(|slot| slot.event_kind == arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE)?
        as u64;
    if generation != 0
        || !current.iter().any(|entry| {
            matches!(entry, CurrentState::Value { selector: CurrentSelector::RealmSettings, revision, .. }
                if revision.stream_position > position)
        })
    {
        return None;
    }
    let row = originals
        .iter()
        .find(|row| row.pos == 0 && row.valid && row.generation == 0)?;
    let event: arkret_wire::Event = serde_json::from_value(row.genesis.clone()?).ok()?;
    if event.executed_by.is_some()
        || event.require_realm_id().ok()? != *realm
        || !matches!(
            arkret_wire::GenesisGovernance::from_genesis(&event),
            Ok(arkret_wire::GenesisGovernance::Collaboration)
        )
    {
        return None;
    }
    event
        .verify_event_id_matches_content_with_digest_suite(realm.digest_suite_code().digest_suite())
        .ok()?;
    let genesis = current.iter().find(|entry| {
        matches!(entry, CurrentState::Value { selector: CurrentSelector::RealmGenesis, revision, .. }
            if revision.stream_position == 0 && revision.commit_id.as_str() == row.id)
    })?;
    // SnapshotPage assembly restores the full selector value, including schema.
    let CurrentState::Value { value, .. } = genesis;
    (event.payload.get("object")? == value).then_some(position)
}

fn positions_covered(
    generation: u64,
    head: u64,
    head_id: &str,
    signed: &BTreeMap<u64, RevisionWitness<'_>>,
    originals: &[Original],
    replaced_settings: Option<u64>,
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
            let policy = row.kind.as_deref() == Some(arkret_wire::event_kind_str::POLICY_SET);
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
    if let Some(pos) = replaced_settings
        && pos <= head
        && !signed.contains_key(&pos)
        && !originals
            .iter()
            .any(|row| u64::try_from(row.pos).ok() == Some(pos))
    {
        covered.insert(pos);
    }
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
            genesis: None,
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn only_an_exact_ordinary_genesis_and_a_later_signed_settings_revision_prove_the_slot() {
        use arkret_wire::{CurrentRevision, StreamCommitId};
        let bootstrap = crate::test_fixtures::ordinary_realm::bootstrap_unit("policy-coverage");
        let first = &bootstrap.transactions[0];
        let realm = first.event.require_realm_id().unwrap();
        let mut rows = [original(
            0,
            first.commit.commit_id.as_str(),
            None,
            "ak.realm.create",
        )];
        rows[0].genesis = Some(serde_json::json!(first.event));
        let genesis = CurrentState::Value {
            selector: CurrentSelector::RealmGenesis,
            revision: CurrentRevision {
                stream_position: 0,
                commit_id: first.commit.commit_id.clone(),
            },
            value: first.event.payload["object"].clone(),
        };
        let mut current = [
            genesis,
            CurrentState::Value {
                selector: CurrentSelector::RealmSettings,
                revision: CurrentRevision {
                    stream_position: 5,
                    commit_id: StreamCommitId::from_digest([0x81; 32]),
                },
                value: bootstrap.transactions[2].event.payload["settings"].clone(),
            },
        ];
        let prove = |entries: &[CurrentState], rows: &[Original]| {
            superseded_bootstrap_settings(&realm, 0, entries, rows)
        };
        assert_eq!(prove(&current, &rows), Some(2));
        assert_eq!(prove(&current, &[]), None);
        assert_eq!(prove(&current[..1], &rows), None);
        assert_eq!(prove(&current[1..], &rows), None);
        let CurrentState::Value { revision, .. } = &mut current[1];
        revision.stream_position = 2;
        assert_eq!(prove(&current, &rows), None);
        let CurrentState::Value { revision, .. } = &mut current[1];
        revision.stream_position = 5;
        rows[0].genesis.as_mut().unwrap()["payload"]["object"]["purpose"] = "agent_control".into();
        assert_eq!(prove(&current, &rows), None);
    }

    #[test]
    fn superseded_settings_cover_only_the_missing_required_slot() {
        let mut signed = BTreeMap::new();
        for (pos, id) in [
            (0, "genesis"),
            (1, "profile"),
            (3, "member"),
            (4, "strand"),
            (5, "settings"),
        ] {
            signed.insert(
                pos,
                RevisionWitness {
                    id,
                    excludes_policy: true,
                    policy: false,
                },
            );
        }
        let mut rows = vec![
            original(6, "join", Some("settings"), "ak.member.state"),
            original(0, "genesis", None, "ak.realm.create"),
        ];
        assert!(!positions_covered(0, 6, "join", &signed, &rows, None));
        assert!(positions_covered(0, 6, "join", &signed, &rows, Some(2)));
        signed.remove(&4);
        assert!(!positions_covered(0, 6, "join", &signed, &rows, Some(2)));
        signed.insert(
            4,
            RevisionWitness {
                id: "strand",
                excludes_policy: true,
                policy: false,
            },
        );
        signed.insert(
            2,
            RevisionWitness {
                id: "policy",
                excludes_policy: false,
                policy: true,
            },
        );
        assert!(!positions_covered(0, 6, "join", &signed, &rows, Some(2)));
        signed.remove(&2);
        rows.insert(1, original(2, "policy", Some("profile"), "ak.policy.set"));
        assert!(!positions_covered(0, 6, "join", &signed, &rows, Some(2)));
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
        assert!(positions_covered(0, 3, "add", &signed, &originals, None));
        originals[1].generation = 1;
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
        originals[1].generation = 0;
        originals[1].valid = false; // Includes canonical realm, stream, generation and Event checks.
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
        originals[1].valid = true;
        originals[1].prev = Some("different profile".into());
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
        originals[1].prev = Some("profile".into());
        originals[0].prev = Some("different policy".into());
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
        originals[0].prev = Some("policy".into());
        signed.remove(&1);
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
        signed.insert(
            1,
            RevisionWitness {
                id: "profile",
                excludes_policy: false,
                policy: true,
            },
        );
        assert!(!positions_covered(0, 3, "add", &signed, &originals, None));
    }
}

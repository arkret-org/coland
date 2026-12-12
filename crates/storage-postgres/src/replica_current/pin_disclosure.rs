//! Certified reader cuts for the locally held Pin projection.

use arkret_models_collaboration::objects::productivity::PinCurrentValue;
use arkret_wire::{
    AccountId, CommitStreamHead, CurrentSelector, CurrentState, RealmId, RealmStateSnapshot,
    StreamHistoryFloor, StreamRef,
};
use coland_storage::{PersistenceError, PersistenceResult, RealmStateSnapshotMaterial};
use diesel::sql_types::{Jsonb, Nullable, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde::{Deserialize, Serialize};

use super::{ExistingCurrent, malformed, position};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct DisclosureCut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot_id: Option<arkret_wire::RealmSnapshotId>,
    reader: AccountId,
    realm: RealmId,
    generation: u64,
    heads: Vec<CommitStreamHead>,
    floors: Vec<StreamHistoryFloor>,
}

impl DisclosureCut {
    pub(crate) fn belongs_to(&self, account: &AccountId) -> bool {
        self.reader == *account
    }

    pub(crate) fn from_snapshot(
        reader: &AccountId,
        snapshot: &RealmStateSnapshot,
    ) -> coland_storage::PersistenceResult<Self> {
        Ok(Self {
            snapshot_id: Some(snapshot.snapshot_id.clone()),
            reader: reader.clone(),
            realm: snapshot
                .realm_id
                .as_ref()
                .ok_or_else(|| {
                    coland_storage::PersistenceError::SchemaViolation(
                        "Realm snapshot required".into(),
                    )
                })?
                .clone(),
            generation: snapshot.governance_generation,
            heads: snapshot.visible_stream_heads.clone(),
            floors: snapshot.retention_and_history_floor.stream_floors.clone(),
        })
    }

    pub(crate) fn from_material(reader: &AccountId, material: &RealmStateSnapshotMaterial) -> Self {
        Self {
            snapshot_id: None,
            reader: reader.clone(),
            realm: material.realm_id.clone(),
            generation: material.governance_generation,
            heads: material.visible_stream_heads.clone(),
            floors: material.retention_and_history_floor.stream_floors.clone(),
        }
    }

    pub(crate) fn advances_for(&self, previous: &Self, source: &StreamRef) -> bool {
        if self.reader != previous.reader
            || self.realm != previous.realm
            || source.realm_id() != Some(&self.realm)
            || self.generation != previous.generation
        {
            return false;
        }
        let mut head_advanced = false;
        for old in &previous.heads {
            if let Some(new) = self
                .heads
                .iter()
                .find(|head| head.stream_ref == old.stream_ref)
            {
                if new.stream_position < old.stream_position
                    || (new.stream_position == old.stream_position
                        && new.commit_id != old.commit_id)
                {
                    return false;
                }
                head_advanced |= new.stream_position > old.stream_position;
            }
        }
        let old_floor = previous
            .floors
            .iter()
            .find(|floor| &floor.stream_ref == source);
        let new_floor = self.floors.iter().find(|floor| &floor.stream_ref == source);
        let source_covered = [&self.heads, &previous.heads]
            .iter()
            .all(|heads| heads.iter().any(|head| &head.stream_ref == source));
        source_covered
            && matches!((old_floor, new_floor), (Some(old), Some(new)) if head_advanced || new.oldest_position > old.oldest_position)
    }
}

#[derive(diesel::QueryableByName)]
struct StoredCut {
    #[diesel(sql_type = Nullable<Jsonb>)]
    pin_snapshot_disclosure: Option<serde_json::Value>,
}

#[derive(diesel::QueryableByName)]
pub(crate) struct WindowPinBasis {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    pub(crate) pending: bool,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    pub(crate) other_reader: bool,
}

pub(crate) async fn window_basis(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    account: &AccountId,
) -> PersistenceResult<Option<WindowPinBasis>> {
    let key = crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: realm.clone(),
    })?;
    diesel::sql_query("SELECT pin_refresh_pending AS pending,
        ((pin_snapshot_disclosure->'reader') IS DISTINCT FROM $3 AND
        (EXISTS(SELECT 1 FROM pin_current_states WHERE realm_id=$2) OR EXISTS
        (SELECT 1 FROM stream_commit_event_kinds WHERE realm_id=$2 AND kind IN ('ak.pin.add','ak.pin.remove','ak.pin.reorder')))) AS other_reader
        FROM replica_stream_anchors WHERE stream_key=$1 AND realm_id=$2")
        .bind::<Text,_>(&key).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::to_value(account).map_err(malformed)?)
        .get_result::<WindowPinBasis>(conn).await.optional().map_err(PersistenceError::database)
}

pub(crate) async fn previous_cut(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<Option<DisclosureCut>> {
    let key = crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: realm.clone(),
    })?;
    let row = diesel::sql_query("SELECT pin_snapshot_disclosure FROM replica_stream_anchors WHERE stream_key=$1 AND realm_id=$2")
        .bind::<Text,_>(&key).bind::<Text,_>(realm.as_str())
        .get_result::<StoredCut>(conn).await.optional().map_err(PersistenceError::database)?;
    row.and_then(|row| row.pin_snapshot_disclosure)
        .map(serde_json::from_value)
        .transpose()
        .map_err(malformed)
}

pub(super) fn compare(
    previous: &ExistingCurrent,
    row: &CurrentState,
    allow_disclosure: bool,
) -> PersistenceResult<()> {
    let CurrentState::Value {
        source_stream_ref,
        revision,
        value,
        ..
    } = row;
    let incoming: PinCurrentValue = serde_json::from_value(value.clone()).map_err(malformed)?;
    incoming
        .validate_at(source_stream_ref, revision)
        .map_err(malformed)?;
    let conflict = || {
        PersistenceError::Conflict(
            "failed_precondition: Pin current conflicts with its observed stream or revision"
                .into(),
        )
    };
    if previous.source_stream_ref != serde_json::to_value(source_stream_ref).map_err(malformed)?
        || previous.current_stream_position > position(revision.stream_position)?
    {
        return Err(conflict());
    }
    if previous.current_stream_position == position(revision.stream_position)? {
        if previous.current_commit_id != revision.commit_id.as_str() {
            return Err(conflict());
        }
        if previous.value != *value {
            if !allow_disclosure {
                return Err(conflict());
            }
            let old: PinCurrentValue =
                serde_json::from_value(previous.value.clone()).map_err(malformed)?;
            old.validate_at(source_stream_ref, revision)
                .map_err(malformed)?;
            incoming
                .validate_disclosure_change(&old)
                .map_err(|_| conflict())?;
        }
    }
    Ok(())
}

pub(crate) async fn guard_observed_rows(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    entries: &[CurrentState],
    cut: &DisclosureCut,
) -> PersistenceResult<()> {
    if !entries.iter().any(|row| {
        matches!(
            row,
            CurrentState::Value {
                selector: CurrentSelector::Pin { .. },
                ..
            }
        )
    }) {
        return crate::replica_authorization::guard_current_rows(conn, realm, entries).await;
    }
    let Some(previous) = previous_cut(conn, realm).await? else {
        return crate::replica_authorization::guard_current_rows(conn, realm, entries).await;
    };
    let mut strict = Vec::new();
    for row in entries {
        let CurrentState::Value {
            selector,
            source_stream_ref,
            ..
        } = row;
        if !matches!(selector, CurrentSelector::Pin { .. })
            || !cut.advances_for(&previous, source_stream_ref)
        {
            strict.push(row.clone());
            continue;
        }
        let stored = diesel::sql_query("SELECT current_commit_id,current_stream_position,source_stream_ref,value FROM replica_authorization_rows WHERE realm_id=$1 AND selector=$2 FOR SHARE")
            .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::to_value(selector).map_err(malformed)?)
            .get_result::<ExistingCurrent>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        if let Some(stored) = stored {
            compare(&stored, row, true)?;
        }
    }
    crate::replica_authorization::guard_current_rows(conn, realm, &strict).await
}

#[cfg(test)]
mod tests {
    use arkret_wire::{CurrentRevision, DidCoreId, PinScope};
    use diesel::sql_types::{BigInt, Bool};

    use super::*;

    #[tokio::test]
    async fn pin_replica_refresh_preserves_an_unrelated_home_and_advances_the_held_cut() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/reaction-authority-order-fixture.json",
        )
        .unwrap();
        let original = &fixture["original_rows"][1];
        let mut event: arkret_wire::Event =
            serde_json::from_value(original["event"].clone()).unwrap();
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(original["commit"].clone()).unwrap();
        let prior: arkret_wire::StreamCommit =
            serde_json::from_value(fixture["original_rows"][0]["commit"].clone()).unwrap();
        let realm = commit.require_realm_id().expect("Realm fixture");
        let home = PinScope::Realm { id: realm.clone() };
        let other = PinScope::Strand {
            id: arkret_wire::StrandId::from_event_id(&event.event_id),
        };
        let reader = AccountId::new(
            DidCoreId::new("ak:did_core:web:reader.example").unwrap(),
            DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        );
        let previous_id = prior.commit_id.clone();
        assert_eq!(commit.previous_commit_ref.as_ref(), Some(&previous_id));
        let stream = commit.stream_ref.clone();
        let previous = CommitStreamHead {
            stream_ref: stream.clone(),
            commit_id: previous_id.clone(),
            stream_position: prior.stream_position,
        };
        let cut = DisclosureCut {
            snapshot_id: None,
            reader: reader.clone(),
            realm: realm.clone(),
            generation: 0,
            heads: vec![previous.clone()],
            floors: vec![StreamHistoryFloor {
                stream_ref: stream.clone(),
                oldest_position: 0,
            }],
        };
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = database.pool().get().await.unwrap();
        let key = crate::authority_commit::stream_key(&stream).unwrap();
        let source = serde_json::json!(stream);
        diesel::sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,governance_generation,commit_json,committed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind::<Text,_>(previous_id.as_str()).bind::<Text,_>(realm.as_str()).bind::<Text,_>(&key).bind::<Jsonb,_>(&source)
            .bind::<BigInt,_>(i64::try_from(prior.stream_position).unwrap()).bind::<Text,_>(prior.previous_commit_ref.as_ref().unwrap().as_str())
            .bind::<BigInt,_>(i64::try_from(prior.governance_generation).unwrap()).bind::<Jsonb,_>(serde_json::json!(prior)).bind::<diesel::sql_types::Timestamptz,_>(prior.committed_at).execute(&mut *conn).await.unwrap();
        diesel::sql_query("INSERT INTO replica_stream_anchors(stream_key,realm_id,join_commit_id,member_account_id,anchor_commit_id,anchor_stream_position,anchored_at,pin_snapshot_disclosure) VALUES($1,$2,$3,$4,$3,$5,now(),$6)")
            .bind::<Text,_>(&key).bind::<Text,_>(realm.as_str()).bind::<Text,_>(previous_id.as_str()).bind::<Jsonb,_>(serde_json::json!(reader)).bind::<BigInt,_>(i64::try_from(previous.stream_position).unwrap()).bind::<Jsonb,_>(serde_json::json!(cut)).execute(&mut *conn).await.unwrap();
        let revision = CurrentRevision {
            commit_id: previous_id.clone(),
            stream_position: previous.stream_position,
        };
        let visible =
            serde_json::json!({"entries":[{"target_ref":"did:example:visible","rank":"a"}]});
        let mut rows = Vec::new();
        for scope in [&home, &other] {
            let row = CurrentState::Value {
                selector: CurrentSelector::Pin {
                    pin_scope: scope.clone(),
                },
                source_stream_ref: stream.clone(),
                revision: revision.clone(),
                value: visible.clone(),
            };
            rows.push(row);
        }
        super::super::install_snapshot_at_heads_in_connection(
            &mut conn,
            realm,
            &previous,
            std::slice::from_ref(&previous),
            &rows,
            Some(&cut),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let observer = AccountId::new(
            DidCoreId::new("ak:did_core:web:observer.example").unwrap(),
            reader.station_id.clone(),
        );
        let installed = window_basis(&mut conn, realm, &reader)
            .await
            .unwrap()
            .unwrap();
        assert!(!installed.pending && !installed.other_reader);
        let separate = window_basis(&mut conn, realm, &observer)
            .await
            .unwrap()
            .unwrap();
        assert!(!separate.pending && separate.other_reader);
        let mut next = cut.clone();
        next.heads[0].stream_position = commit.stream_position;
        next.heads[0].commit_id = commit.commit_id.clone();
        let mut redacted = rows[0].clone();
        let CurrentState::Value { value, .. } = &mut redacted;
        *value = serde_json::json!({"entries":[]});
        guard_observed_rows(&mut conn, realm, std::slice::from_ref(&redacted), &next)
            .await
            .unwrap();
        assert!(
            guard_observed_rows(&mut conn, realm, std::slice::from_ref(&redacted), &cut)
                .await
                .is_err()
        );
        let mut wrong_reader = next.clone();
        wrong_reader.reader = AccountId::new(
            DidCoreId::new("ak:did_core:web:other.example").unwrap(),
            reader.station_id.clone(),
        );
        assert!(
            guard_observed_rows(
                &mut conn,
                realm,
                std::slice::from_ref(&redacted),
                &wrong_reader
            )
            .await
            .is_err()
        );
        let mut changed = rows[0].clone();
        let CurrentState::Value { value, .. } = &mut changed;
        value["entries"][0]["rank"] = serde_json::json!("b");
        assert!(
            guard_observed_rows(&mut conn, realm, &[changed], &next)
                .await
                .is_err()
        );
        // This test calls the storage projection after native verification.
        event.kind = arkret_wire::EventKind::PinReorder;
        event.payload=serde_json::from_value(serde_json::json!({"pin_scope":home,"target_ref":"did:example:hidden","rank":"z","expected_rank":"a"})).unwrap();
        super::super::advance_in_connection(&mut conn, &event, &commit)
            .await
            .unwrap();
        #[derive(diesel::QueryableByName)]
        struct Status {
            #[diesel(sql_type=Bool)]
            pending: bool,
            #[diesel(sql_type=BigInt)]
            visible_homes: i64,
            #[diesel(sql_type=Bool)]
            retained_other: bool,
        }
        let status=diesel::sql_query("SELECT a.pin_refresh_pending AS pending,(SELECT count(*) FROM pin_current_states WHERE realm_id=$1) AS visible_homes,EXISTS(SELECT 1 FROM pin_current_states WHERE realm_id=$1 AND pin_scope=$2) AS retained_other FROM replica_stream_anchors a WHERE a.realm_id=$1")
            .bind::<Text,_>(event.require_realm_id().expect("Realm fixture").as_str()).bind::<Jsonb,_>(serde_json::json!(other)).get_result::<Status>(&mut *conn).await.unwrap();
        assert!(status.pending && status.retained_other);
        let stale = window_basis(
            &mut conn,
            &event.require_realm_id().expect("Realm fixture"),
            &reader,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(stale.pending && !stale.other_reader);
        assert_eq!(status.visible_homes, 1);
        assert_eq!(
            crate::replica_authorization::verified_head(&mut conn, &stream)
                .await
                .unwrap()
                .unwrap()
                .commit_id,
            commit.commit_id
        );
    }
}

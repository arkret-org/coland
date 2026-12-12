//! Read-only authorization from the governing Station's signed typed rows.
//!
//! These rows retain the existing SDK values and source coordinates. They do
//! not manufacture the private admission provenance omitted by snapshots.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::governance::grant_constraint::{
    AuthorityRootRef, CapabilityGrant,
};
use arkret_wire::{ActorId, CurrentSelector, CurrentState, GrantId, RealmId, ScopeRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("replica authorization row: {detail}"))
}

pub(crate) fn keeps(_selector: &CurrentSelector) -> bool {
    true
}

pub(crate) const CURRENT_REVISION_GUARD_SQL: &str = "SELECT EXISTS(SELECT 1 FROM jsonb_array_elements($2) incoming \
     JOIN LATERAL (SELECT current_commit_id,current_stream_position,source_stream_ref,value \
       FROM replica_authorization_rows WHERE realm_id=$1 AND selector=incoming->'selector' \
       LIMIT 1) stored ON TRUE \
     WHERE stored.current_commit_id=incoming->'revision'->>'commit_id' \
       AND stored.current_stream_position::text=incoming->'revision'->>'stream_position' \
       AND (stored.source_stream_ref IS DISTINCT FROM incoming->'source_stream_ref' \
         OR stored.value IS DISTINCT FROM incoming->'value')) AS present";

/// Compare the complete incoming cut before a snapshot retires old rows.
/// A verified signature does not permit rewriting an already observed revision.
pub(crate) async fn guard_current_rows(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    entries: &[CurrentState],
) -> PersistenceResult<()> {
    #[derive(diesel::QueryableByName)]
    struct Conflict {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        present: bool,
    }
    let conflict = diesel::sql_query(CURRENT_REVISION_GUARD_SQL)
        .bind::<Text, _>(realm.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(entries).map_err(invalid)?)
        .get_result::<Conflict>(conn)
        .await
        .map_err(PersistenceError::database)?;
    if conflict.present {
        return Err(PersistenceError::Conflict(
            "failed_precondition: current revision has conflicting canonical bytes".into(),
        ));
    }
    Ok(())
}

/// Save only a verified snapshot or source-committed reducer result. The
/// enclosing replica transaction installs the rows and its anchor together.
pub(crate) async fn save_row(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    entry: &CurrentState,
    installed_at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    let CurrentState::Value {
        selector,
        source_stream_ref,
        revision,
        value,
    } = entry;
    if !keeps(selector) {
        return Ok(());
    }
    if source_stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm
    {
        return Err(invalid("source stream is outside the Realm"));
    }
    let position = i64::try_from(revision.stream_position)
        .map_err(|_| invalid("source position exceeds PostgreSQL BIGINT"))?;
    let changed = diesel::sql_query(
        "INSERT INTO replica_authorization_rows \
         (realm_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7) \
         ON CONFLICT(realm_id,selector) DO UPDATE SET \
         source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value, \
         updated_at=EXCLUDED.updated_at \
         WHERE replica_authorization_rows.current_commit_id<>EXCLUDED.current_commit_id \
           OR replica_authorization_rows.current_stream_position<>EXCLUDED.current_stream_position \
           OR (replica_authorization_rows.source_stream_ref=EXCLUDED.source_stream_ref \
             AND replica_authorization_rows.value=EXCLUDED.value)",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(selector).map_err(invalid)?)
    .bind::<Jsonb, _>(serde_json::to_value(source_stream_ref).map_err(invalid)?)
    .bind::<Text, _>(revision.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(installed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "failed_precondition: current revision has conflicting canonical bytes".into(),
        ));
    }
    Ok(())
}

#[derive(diesel::QueryableByName)]
struct StoredRow {
    #[diesel(sql_type = Jsonb)]
    selector: serde_json::Value,
}

/// Check current accepted depth/root facts without re-running creation.
pub(crate) fn intact_chain(
    id: &GrantId,
    grants: &BTreeMap<GrantId, CapabilityGrant>,
    realm: &RealmId,
    generation: u64,
    at: chrono::DateTime<chrono::Utc>,
) -> bool {
    let Some(grant) = grants.get(id) else {
        return false;
    };
    let AuthorityRootRef::RealmRoot {
        realm_id,
        authority_event_ref: _,
        authority_generation,
    } = &grant.authority_root_ref
    else {
        return false;
    };
    if realm_id != realm || *authority_generation != generation {
        return false;
    }
    crate::capability_grant_current_states::accepted_grant_root_is_current(
        id,
        grants,
        &grant.authority_root_ref,
        realm,
        at,
    )
    .unwrap_or(false)
}

#[derive(diesel::QueryableByName)]
struct CutRow {
    #[diesel(sql_type=Text)]
    head_commit_id: String,
    #[diesel(sql_type=BigInt)]
    head_stream_position: i64,
}

pub(crate) async fn verified_head(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
) -> PersistenceResult<Option<arkret_wire::CommitStreamHead>> {
    use horme::OptionalExtension as _;
    diesel::sql_query("SELECT head_commit_id,head_stream_position FROM replica_authorization_cuts WHERE realm_id=$1 AND source_stream_ref=$2")
        .bind::<Text, _>(stream.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb, _>(serde_json::to_value(stream).map_err(invalid)?)
        .get_result::<CutRow>(conn).await.optional().map_err(PersistenceError::database)?.map(|row| Ok(arkret_wire::CommitStreamHead { stream_ref:stream.clone(), commit_id:row.head_commit_id.parse().map_err(invalid)?, stream_position:u64::try_from(row.head_stream_position).map_err(invalid)? })).transpose()
}

#[derive(diesel::QueryableByName)]
struct CurrentEvidenceRow {
    #[diesel(sql_type = Jsonb)]
    entry_json: serde_json::Value,
}

#[derive(diesel::QueryableByName)]
struct MemberEvidenceRow {
    #[diesel(sql_type = Text)]
    member_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

/// Exact selector evidence at the verified held replica cut. Point probes
/// exclude unrelated Realm rows and stale bootstrap receipts.
pub(crate) async fn exact_current_evidence(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    selectors: &[CurrentSelector],
) -> PersistenceResult<Option<(arkret_wire::CommitStreamHead, Vec<CurrentState>)>> {
    let realm = stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(head) = verified_head(conn, stream).await? else {
        return Ok(None);
    };
    let known = diesel::sql_query(
        "SELECT commit_id AS head_commit_id,stream_position AS head_stream_position \
         FROM stream_commits WHERE stream_key=$1 \
         UNION ALL SELECT anchor_commit_id AS head_commit_id,anchor_stream_position AS head_stream_position \
         FROM replica_stream_anchors WHERE stream_key=$1 AND anchor_commit_id IS NOT NULL \
         ORDER BY head_stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(crate::authority_commit::stream_key(stream)?)
    .get_result::<CutRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if known.is_none_or(|known| {
        known.head_stream_position != i64::try_from(head.stream_position).unwrap_or(-1)
            || known.head_commit_id != head.commit_id.as_str()
    }) {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(selectors.len());
    for selector in selectors {
        let Some(row) = diesel::sql_query(
            "SELECT jsonb_build_object('selector',selector,'source_stream_ref',source_stream_ref, \
             'revision',jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position), \
             'value',value) AS entry_json FROM replica_authorization_rows WHERE realm_id=$1 AND selector=$2",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(selector).map_err(invalid)?)
        .get_result::<CurrentEvidenceRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        else {
            return Ok(None);
        };
        let entry: CurrentState = serde_json::from_value(row.entry_json).map_err(invalid)?;
        let CurrentState::Value {
            selector: found,
            source_stream_ref,
            revision,
            ..
        } = &entry;
        if found != selector
            || source_stream_ref != stream
            || revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
        {
            return Ok(None);
        }
        entries.push(entry);
    }
    Ok(Some((head, entries)))
}

/// Return a held governing join only when the exact member selector is
/// continuous through the latest known Realm head.
pub(crate) async fn current_join_commit(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
    current_actor_join_commit(conn, realm, &arkret_wire::ActorId::account(account.clone())).await
}

pub(crate) async fn current_actor_join_commit(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let selector = CurrentSelector::MemberState {
        actor_id: actor.clone(),
    };
    let Some((_, rows)) =
        exact_current_evidence(conn, &stream, std::slice::from_ref(&selector)).await?
    else {
        return Ok(None);
    };
    let Some(revision) = rows
        .first()
        .and_then(|row| row.active_realm_member_revision(realm, actor))
    else {
        return Ok(None);
    };
    let row = diesel::sql_query("SELECT commit_json AS payload FROM stream_commits WHERE realm_id=$1 AND commit_id=$2 AND stream_position=$3")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(revision.commit_id.as_str()).bind::<BigInt,_>(i64::try_from(revision.stream_position).map_err(invalid)?)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let commit: arkret_wire::StreamCommit = serde_json::from_value(row.payload).map_err(invalid)?;
    commit.validate_content_address().map_err(invalid)?;
    Ok((*commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        == *realm
        && commit.stream_ref == stream
        && commit.commit_id == revision.commit_id
        && commit.stream_position == revision.stream_position)
        .then_some(commit))
}

/// Unknown coverage is unavailable, never an empty grant set.
/// Complete authorization inputs at the latest verified held Realm cut.
pub(crate) async fn authorization_evidence(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<Option<Vec<CurrentState>>> {
    let rows = diesel::sql_query(
        "SELECT selector FROM replica_authorization_rows WHERE realm_id=$1 \
         AND selector->>'kind' IN ('realm_authority_root','realm_policy_bundle','capability_grant') \
         ORDER BY selector::text",
    )
    .bind::<Text, _>(realm.as_str())
    .load::<StoredRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let selectors = rows
        .into_iter()
        .map(|row| serde_json::from_value::<CurrentSelector>(row.selector).map_err(invalid))
        .collect::<PersistenceResult<Vec<_>>>()?;
    if !selectors.contains(&CurrentSelector::RealmAuthorityRoot)
        || !selectors.contains(&CurrentSelector::RealmPolicyBundle)
    {
        return Ok(None);
    }
    Ok(exact_current_evidence(
        conn,
        &arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        &selectors,
    )
    .await?
    .map(|(_, rows)| rows))
}

/// Point reads from the verified native prefix; unrelated object and message
/// rows are neither loaded nor included in the resolver's change fence.
pub(crate) async fn direct_current_evidence(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    pair_key: &arkret_wire::Hash,
    participants: &[ActorId; 2],
) -> PersistenceResult<Option<(arkret_wire::CommitStreamHead, Vec<CurrentState>)>> {
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let mut members = diesel::sql_query(
        "SELECT member_id,current_commit_id,current_stream_position,value \
         FROM member_state_current_states WHERE realm_id=$1 AND member_id IN ($2,$3) \
         ORDER BY member_id",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(participants[0].to_string())
    .bind::<Text, _>(participants[1].to_string())
    .load::<MemberEvidenceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if members.len() != 2 {
        return Ok(None);
    }
    // One witness is enough to prove that the immutable pair is no longer
    // the complete joined roster. The existing membership index bounds it.
    let additional = diesel::sql_query(
        "SELECT member_id,current_commit_id,current_stream_position,value \
         FROM member_state_current_states WHERE realm_id=$1 AND membership='join' \
         AND member_id NOT IN ($2,$3) ORDER BY member_id LIMIT 1",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(participants[0].to_string())
    .bind::<Text, _>(participants[1].to_string())
    .get_result::<MemberEvidenceRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    members.extend(additional);
    members.sort_by(|left, right| left.member_id.cmp(&right.member_id));
    let mut selectors = vec![
        CurrentSelector::DirectConversationBinding {
            pair_key: pair_key.clone(),
        },
        CurrentSelector::MlsGroup {
            scope_ref: ScopeRef::Realm {
                realm_id: realm.clone(),
            },
        },
    ];
    for member in &members {
        selectors.push(CurrentSelector::MemberState {
            actor_id: serde_json::from_str(&member.member_id).map_err(invalid)?,
        });
    }
    let Some((head, entries)) = exact_current_evidence(conn, &stream, &selectors).await? else {
        return Ok(None);
    };
    for entry in &entries {
        let CurrentState::Value {
            selector: found,
            revision,
            value,
            ..
        } = entry;
        if let CurrentSelector::MemberState { actor_id } = found {
            let member = members
                .iter()
                .find(|member| member.member_id == actor_id.to_string())
                .ok_or_else(|| invalid("selected member is outside the bounded roster"))?;
            let _: arkret_wire::MemberStateValue =
                serde_json::from_value(value.clone()).map_err(invalid)?;
            if member.current_commit_id != revision.commit_id.as_str()
                || u64::try_from(member.current_stream_position).ok()
                    != Some(revision.stream_position)
                || member.value != *value
            {
                return Ok(None);
            }
        }
    }
    Ok(Some((head, entries)))
}

#[cfg(test)]
mod direct_evidence_tests {
    use super::*;
    use crate::test_database::TestDatabase;
    use crate::{RunQueryDsl, pg_conn};

    #[tokio::test]
    async fn bounded_direct_cut_ignores_other_objects_and_detects_roster_and_prefix_changes() {
        let database = TestDatabase::lease().await;
        let mut conn = pg_conn(&database.pool()).await.unwrap();
        let genesis =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        let realm = RealmId::from_event_id(&genesis);
        let stream = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let key = crate::authority_commit::stream_key(&stream).unwrap();
        let commit = arkret_wire::StreamCommitId::from_digest([2; 32]);
        let next_commit = arkret_wire::StreamCommitId::from_digest([3; 32]);
        let pair_key =
            arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"bounded pair")).unwrap();
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let actor = |name: &str| {
            ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
                station.clone(),
            ))
        };
        let pair = [actor("alice"), actor("bob")];
        let mut head = arkret_wire::CommitStreamHead {
            stream_ref: stream.clone(),
            commit_id: commit.clone(),
            stream_position: 0,
        };
        let at = chrono::Utc::now();
        // This is a storage read fixture, not a signed MLS/product fixture.
        diesel::sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,governance_generation,commit_json,committed_at) VALUES($1,$2,$3,$4,0,0,'{}',$5)")
            .bind::<Text,_>(commit.as_str()).bind::<Text,_>(realm.as_str()).bind::<Text,_>(&key)
            .bind::<Jsonb,_>(serde_json::to_value(&stream).unwrap()).bind::<Timestamptz,_>(at)
            .execute(&mut *conn).await.unwrap();
        let entry = |selector: CurrentSelector, value: serde_json::Value| CurrentState::Value {
            selector,
            source_stream_ref: stream.clone(),
            revision: arkret_wire::CurrentRevision {
                commit_id: commit.clone(),
                stream_position: 0,
            },
            value,
        };
        for selector in [
            CurrentSelector::DirectConversationBinding {
                pair_key: pair_key.clone(),
            },
            CurrentSelector::MlsGroup {
                scope_ref: ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
            },
        ] {
            save_row(
                &mut conn,
                &realm,
                &entry(selector, serde_json::json!({})),
                at,
            )
            .await
            .unwrap();
        }
        for member in &pair {
            let value = serde_json::json!({"membership":"join"});
            save_row(
                &mut conn,
                &realm,
                &entry(
                    CurrentSelector::MemberState {
                        actor_id: member.clone(),
                    },
                    value.clone(),
                ),
                at,
            )
            .await
            .unwrap();
            diesel::sql_query("INSERT INTO member_state_current_states(realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,'join',$3,0,$4,$5)")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(member.to_string()).bind::<Text,_>(commit.as_str())
                .bind::<Jsonb,_>(&value).bind::<Timestamptz,_>(at).execute(&mut *conn).await.unwrap();
        }
        assert!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .is_none()
        );
        install_verified_head(&mut conn, &head, at).await.unwrap();
        let (_, original) = direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.len(), 4);
        let original_cut = coland_storage::DirectConversationReplicaCut {
            authority: coland_storage::CurrentRealmAuthority {
                realm_id: realm.clone(),
                generation: 0,
                service_id: station.clone(),
                authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis),
                last_handoff_ref: None,
            },
            head: head.clone(),
            current_state_entries: original.clone(),
        };
        // A malformed unrelated selector/value must never be read or decoded.
        diesel::sql_query("INSERT INTO replica_authorization_rows(realm_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) SELECT $1,jsonb_build_object('unrelated_topic',n),$2,$3,0,'null',$4 FROM generate_series(1,1000) n")
            .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::to_value(&stream).unwrap())
            .bind::<Text,_>(commit.as_str()).bind::<Timestamptz,_>(at).execute(&mut *conn).await.unwrap();
        assert_eq!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .unwrap()
                .1,
            original
        );
        diesel::sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,governance_generation,commit_json,committed_at) VALUES($1,$2,$3,$4,1,$5,0,'{}',$6)")
            .bind::<Text,_>(next_commit.as_str()).bind::<Text,_>(realm.as_str()).bind::<Text,_>(&key)
            .bind::<Jsonb,_>(serde_json::to_value(&stream).unwrap()).bind::<Text,_>(commit.as_str()).bind::<Timestamptz,_>(at)
            .execute(&mut *conn).await.unwrap();
        assert!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .is_none()
        );
        head.commit_id = next_commit;
        head.stream_position = 1;
        install_verified_head(&mut conn, &head, at).await.unwrap();
        let advanced_cut = coland_storage::DirectConversationReplicaCut {
            head: head.clone(),
            ..original_cut.clone()
        };
        assert!(advanced_cut.retains_resolver_facts(&original_cut));
        assert!(!original_cut.retains_resolver_facts(&advanced_cut));
        let mut replaced_cut = advanced_cut.clone();
        let CurrentState::Value { revision, .. } = &mut replaced_cut.current_state_entries[0];
        revision.commit_id = head.commit_id.clone();
        revision.stream_position = head.stream_position;
        assert!(!replaced_cut.retains_resolver_facts(&original_cut));
        replaced_cut = advanced_cut;
        replaced_cut.authority.generation += 1;
        assert!(!replaced_cut.retains_resolver_facts(&original_cut));
        assert_eq!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .unwrap()
                .1,
            original
        );
        let third = actor("charlie");
        let value = serde_json::json!({"membership":"join"});
        diesel::sql_query("INSERT INTO member_state_current_states(realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,'join',$3,0,$4,$5)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(third.to_string()).bind::<Text,_>(commit.as_str())
            .bind::<Jsonb,_>(&value).bind::<Timestamptz,_>(at).execute(&mut *conn).await.unwrap();
        assert!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .is_none()
        );
        save_row(
            &mut conn,
            &realm,
            &entry(
                CurrentSelector::MemberState {
                    actor_id: third.clone(),
                },
                value,
            ),
            at,
        )
        .await
        .unwrap();
        let (_, extended) = direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(extended.len(), 5);
        assert!(extended.iter().any(|entry| matches!(entry,CurrentState::Value { selector:CurrentSelector::MemberState { actor_id },.. } if actor_id==&third)));
        let mut bad = entry(
            CurrentSelector::MemberState {
                actor_id: pair[0].clone(),
            },
            serde_json::json!({"membership":"leave"}),
        );
        // A real successor has its own revision, even when testing a bad roster.
        let CurrentState::Value { revision, .. } = &mut bad;
        revision.commit_id = head.commit_id.clone();
        revision.stream_position = 1;
        save_row(&mut conn, &realm, &bad, at).await.unwrap();
        assert!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .is_none()
        );
        let CurrentState::Value {
            source_stream_ref,
            value,
            ..
        } = &mut bad;
        *value = serde_json::json!({"membership":"join"});
        *source_stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [4; 32],
            )),
        };
        // Foreign source injection is refused by the verified installation boundary.
        assert!(save_row(&mut conn, &realm, &bad, at).await.is_err());
        let CurrentState::Value {
            source_stream_ref,
            revision,
            ..
        } = &mut bad;
        *source_stream_ref = stream;
        revision.stream_position = 2;
        save_row(&mut conn, &realm, &bad, at).await.unwrap();
        assert!(
            direct_current_evidence(&mut conn, &realm, &pair_key, &pair)
                .await
                .unwrap()
                .is_none()
        );
        let store = crate::authority_commit::PgAuthorityCommitStore {
            pool: database.pool(),
        };
        use coland_storage::AuthorityCommitStore as _;
        assert!(
            store
                .direct_conversation_replica_cut(
                    &realm,
                    actor("outsider").as_account_id().unwrap(),
                    &pair_key,
                    &pair
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .direct_conversation_replica_cut(
                    &realm,
                    pair[0].as_account_id().unwrap(),
                    &pair_key,
                    &pair
                )
                .await
                .is_err()
        );
    }
}

/// Exact current evidence retained by verified bootstrap and contiguous
/// replica folding. A stale or unverified stream cannot prove a missing
/// historical Commit, and its row is excluded rather than reconstructed.
pub(crate) async fn snapshot_current_evidence(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    heads: &[arkret_wire::CommitStreamHead],
) -> PersistenceResult<Vec<CurrentState>> {
    let rows = diesel::sql_query(
        "SELECT jsonb_build_object('selector',selector,'source_stream_ref',source_stream_ref, \
         'revision',jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position), \
         'value',value) AS entry_json FROM replica_authorization_rows WHERE realm_id=$1",
    ).bind::<Text, _>(realm.as_str()).load::<CurrentEvidenceRow>(conn)
        .await.map_err(PersistenceError::database)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut verified = BTreeSet::new();
    for head in heads {
        if verified_head(conn, &head.stream_ref).await?.as_ref() == Some(head) {
            verified.insert(head.stream_ref.clone());
        }
    }
    let mut entries = Vec::new();
    for row in rows {
        let entry: CurrentState = serde_json::from_value(row.entry_json).map_err(invalid)?;
        let CurrentState::Value {
            source_stream_ref,
            revision,
            ..
        } = &entry;
        if source_stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != realm
        {
            return Err(invalid("current evidence belongs to another Realm"));
        }
        if verified.contains(source_stream_ref)
            && heads.iter().any(|head| {
                &head.stream_ref == source_stream_ref
                    && (revision.stream_position < head.stream_position
                        || (revision.stream_position == head.stream_position
                            && revision.commit_id == head.commit_id))
            })
        {
            entries.push(entry);
        }
    }
    Ok(entries)
}

pub(crate) async fn install_verified_head(
    conn: &mut AsyncPgConnection,
    head: &arkret_wire::CommitStreamHead,
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    if let Some(previous) = verified_head(conn, &head.stream_ref).await?
        && (previous.stream_position > head.stream_position
            || (previous.stream_position == head.stream_position
                && previous.commit_id != head.commit_id))
    {
        return Err(invalid(
            "snapshot regresses an already verified authorization cut",
        ));
    }
    diesel::sql_query("INSERT INTO replica_authorization_cuts (realm_id,source_stream_ref,head_commit_id,head_stream_position,verified_at,snapshot_stream_position) VALUES($1,$2,$3,$4,$5,$4) ON CONFLICT(realm_id,source_stream_ref) DO UPDATE SET snapshot_stream_position=EXCLUDED.snapshot_stream_position,head_commit_id=EXCLUDED.head_commit_id,head_stream_position=EXCLUDED.head_stream_position,verified_at=EXCLUDED.verified_at")
        .bind::<Text, _>(head.stream_ref.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb, _>(serde_json::to_value(&head.stream_ref).map_err(invalid)?).bind::<Text, _>(head.commit_id.as_str()).bind::<BigInt, _>(i64::try_from(head.stream_position).map_err(invalid)?).bind::<Timestamptz, _>(at).execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn advance_verified_head(
    conn: &mut AsyncPgConnection,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let Some(previous) = verified_head(conn, &commit.stream_ref).await? else {
        return Ok(());
    };
    if commit.stream_position <= previous.stream_position {
        return Ok(());
    }
    if commit.previous_commit_ref.as_ref() != Some(&previous.commit_id)
        || commit.stream_position != previous.stream_position + 1
    {
        return Err(invalid("authorization cut tail is not contiguous"));
    }
    // Advancing a materialized direct successor preserves its segment. It is
    // not a qualified snapshot and cannot create a new observation segment.
    let changed = diesel::sql_query("UPDATE replica_authorization_cuts SET head_commit_id=$3,head_stream_position=$4,verified_at=$5 WHERE realm_id=$1 AND source_stream_ref=$2 AND head_commit_id=$6 AND head_stream_position=$7")
        .bind::<Text,_>(commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(serde_json::to_value(&commit.stream_ref).map_err(invalid)?)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(invalid)?)
        .bind::<Timestamptz,_>(commit.committed_at).bind::<Text,_>(previous.commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(previous.stream_position).map_err(invalid)?)
        .execute(conn).await.map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(invalid(
            "authorization cut changed during successor projection",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_evidence_tests {
    use base64::Engine as _;

    use super::*;
    use crate::pg_conn;
    use crate::test_database::TestDatabase;

    #[tokio::test]
    async fn verified_invite_link_snapshot_rows_survive_without_governing_tables() {
        let database = TestDatabase::lease().await;
        let mut conn = pg_conn(&database.pool()).await.unwrap();
        let genesis =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [61; 32]);
        let realm = RealmId::from_event_id(&genesis);
        let stream = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let key = crate::authority_commit::stream_key(&stream).unwrap();
        let commit = arkret_wire::StreamCommitId::from_digest([62; 32]);
        let later = arkret_wire::StreamCommitId::from_digest([63; 32]);
        let source = arkret_wire::DidCoreId::new("ak:did_core:web:governor.example").unwrap();
        let creator = ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:coordinator.example").unwrap(),
            source.clone(),
        ));
        let event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [64; 32]);
        let link = arkret_wire::RealmInviteLinkId::from_event_id(&event);
        let at = chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0).unwrap();
        // Trusted-row storage fixture, not a claim of signed Event admission.
        diesel::sql_query("INSERT INTO realm_authorities(realm_id,generation,service_id,authority_ref) VALUES($1,0,$2,$3)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(source.as_str())
            .bind::<Jsonb,_>(serde_json::to_value(arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis)).unwrap())
            .execute(&mut *conn).await.unwrap();
        diesel::sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,governance_generation,commit_json,committed_at) VALUES($1,$2,$3,$4,0,0,'{}',$5)")
            .bind::<Text,_>(commit.as_str()).bind::<Text,_>(realm.as_str()).bind::<Text,_>(&key)
            .bind::<Jsonb,_>(serde_json::to_value(&stream).unwrap()).bind::<Timestamptz,_>(at)
            .execute(&mut *conn).await.unwrap();
        let row = |selector, value| CurrentState::Value {
            selector,
            source_stream_ref: stream.clone(),
            revision: arkret_wire::CurrentRevision {
                commit_id: commit.clone(),
                stream_position: 0,
            },
            value,
        };
        let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                .verifying_key()
                .to_bytes(),
        );
        let mut expected = vec![
            row(
                CurrentSelector::RealmInviteLinkDefinition {
                    realm_invite_link_id: link.clone(),
                },
                serde_json::to_value(arkret::RealmInviteLinkDefinitionValue {
                    public_key,
                    expires_at: at + chrono::Duration::hours(1),
                    max_use_count: 2,
                    create_event_id: event.clone(),
                    creator_actor_id: creator,
                })
                .unwrap(),
            ),
            row(
                CurrentSelector::RealmInviteLinkLifecycle {
                    realm_invite_link_id: link.clone(),
                },
                serde_json::to_value(arkret::RealmInviteLinkLifecycle::Active).unwrap(),
            ),
        ];
        for station in [
            "ak:did_core:web:member-a.example",
            "ak:did_core:web:member-b.example",
        ] {
            let account = arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:same-principal.example").unwrap(),
                arkret_wire::DidCoreId::new(station).unwrap(),
            );
            expected.push(row(
                CurrentSelector::RealmInviteLinkUse {
                    realm_invite_link_id: link.clone(),
                    subject_account_id: account.clone(),
                },
                serde_json::to_value(arkret::RealmInviteLinkUseRecord {
                    realm_invite_link_id: link.clone(),
                    subject_account_id: account,
                    accept_event_id: event.clone(),
                })
                .unwrap(),
            ));
        }
        for entry in &expected {
            save_row(&mut conn, &realm, entry, at).await.unwrap();
        }
        let read = async |conn: &mut AsyncPgConnection| {
            crate::authority_commit::realm_state_snapshot_material_in_connection(conn, &realm)
                .await
                .unwrap()
                .unwrap()
                .current_state_entries
        };
        assert!(
            read(&mut conn).await.is_empty(),
            "unverified rows cannot become current material"
        );
        let head = arkret_wire::CommitStreamHead {
            stream_ref: stream.clone(),
            commit_id: commit.clone(),
            stream_position: 0,
        };
        install_verified_head(&mut conn, &head, at).await.unwrap();
        let material = read(&mut conn).await;
        for entry in &expected {
            assert!(
                material.contains(entry),
                "the complete verified invite-link family must be retained: {entry:?}"
            );
        }
        assert_eq!(
            material.len(),
            4,
            "distinct Station bindings keep separate use records"
        );
        #[derive(diesel::QueryableByName)]
        struct Count {
            #[diesel(sql_type = BigInt)]
            present: i64,
        }
        let count = diesel::sql_query(
            "SELECT COUNT(*) AS present FROM realm_invite_link_current_states WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<Count>(&mut *conn)
        .await
        .unwrap();
        assert_eq!(
            count.present, 0,
            "snapshot reads never manufacture governing admission rows"
        );
        diesel::sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,governance_generation,commit_json,committed_at) VALUES($1,$2,$3,$4,1,$5,0,'{}',$6)")
            .bind::<Text,_>(later.as_str()).bind::<Text,_>(realm.as_str()).bind::<Text,_>(&key)
            .bind::<Jsonb,_>(serde_json::to_value(&stream).unwrap()).bind::<Text,_>(commit.as_str()).bind::<Timestamptz,_>(at)
            .execute(&mut *conn).await.unwrap();
        assert!(
            read(&mut conn).await.is_empty(),
            "an advanced held head invalidates the old proof cut"
        );
        let next = arkret_wire::CommitStreamHead {
            stream_ref: stream,
            commit_id: later,
            stream_position: 1,
        };
        install_verified_head(&mut conn, &next, at).await.unwrap();
        let restored = read(&mut conn).await;
        assert_eq!(
            restored, material,
            "refresh preserves original selectors, revisions and values"
        );
        let mut fork = next;
        fork.commit_id = arkret_wire::StreamCommitId::from_digest([65; 32]);
        assert!(
            install_verified_head(&mut conn, &fork, at).await.is_err(),
            "same-position forks cannot replace the installed proof cut"
        );
        assert!(
            snapshot_current_evidence(&mut conn, &realm, &[fork])
                .await
                .unwrap()
                .is_empty(),
            "same-position forks do not authorize retained rows"
        );
        assert_eq!(read(&mut conn).await, restored);
    }
}

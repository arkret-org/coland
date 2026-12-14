//! Typed current writers and replica installers for Realm schema, search
//! policy, and per-Realm Actor Profile override current families.

use arkret_event_draft::EventPayloadExt;
use arkret_models_collaboration::events_payloads::ProfileRealmOverridePayload;
use arkret_models_collaboration::exact_current_state::CanonicalEventDot;
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

use crate::realm_authorization_cut::{RealmAuthorizationCut, lock_realm_authorization_cut};

const OVERRIDE_ALLOWED_ROOTS: [&str; 6] = [
    "display_name",
    "handle",
    "agent_slug",
    "avatar_blob_ref",
    "accountable_principal_ids",
    "profile_fields",
];

fn schema_violation(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.to_string())
}

fn require_realm_singleton_scope(
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    what: &str,
) -> PersistenceResult<arkret_wire::RealmId> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    arkret_schema::validate_event_for_submit(event).map_err(schema_violation)?;
    if event.scope_ref
        != (arkret_wire::ScopeRef::Realm {
            realm_id: event_realm_id.clone(),
        })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || *commit
            .require_realm_id()
            .map_err(PersistenceError::wire_validation)?
            != event_realm_id
        || commit.event_ref != event.event_id
    {
        return Err(PersistenceError::SchemaViolation(format!(
            "{what} requires its exact Realm Event and covering Commit"
        )));
    }
    Ok(event_realm_id)
}

fn position_i64(position: u64) -> PersistenceResult<i64> {
    i64::try_from(position)
        .map_err(|_| schema_violation("stream position exceeds PostgreSQL BIGINT"))
}

pub(crate) async fn upsert_realm_schema_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    commit_id: &str,
    stream_position: i64,
    value: &Value,
    updated_at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    let changed = diesel::sql_query(
        "INSERT INTO realm_schema_current_states \
         (realm_id,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5) \
         ON CONFLICT(realm_id) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE realm_schema_current_states.current_stream_position < EXCLUDED.current_stream_position \
            OR (realm_schema_current_states.current_stream_position = EXCLUDED.current_stream_position \
                AND realm_schema_current_states.current_commit_id = EXCLUDED.current_commit_id \
                AND realm_schema_current_states.value = EXCLUDED.value)",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(commit_id)
    .bind::<BigInt, _>(stream_position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(updated_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "realm_schema current state cannot advance from this Commit".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn commit_realm_schema_authority_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmSchema {
        return Ok(());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    commit_realm_schema_current_state_in_connection(conn, event, commit).await
}

pub(crate) async fn commit_realm_schema_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmSchema {
        return Ok(());
    }
    let event_realm_id = require_realm_singleton_scope(event, commit, "realm_schema")?;
    let payload = EventPayloadExt::as_realm_schema(event).map_err(schema_violation)?;
    if !payload
        .value
        .schema_refs
        .iter()
        .any(|id| id.as_str() == "ak.schema.realm.v1")
    {
        return Err(schema_violation(
            "realm_schema value.schema_refs must include ak.schema.realm.v1",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for id in &payload.value.schema_refs {
        if !seen.insert(id.as_str()) {
            return Err(schema_violation(
                "realm_schema value.schema_refs must be unique",
            ));
        }
    }
    let value = serde_json::to_value(&payload.value).map_err(PersistenceError::database)?;
    upsert_realm_schema_in_connection(
        conn,
        &event_realm_id,
        commit.commit_id.as_str(),
        position_i64(commit.stream_position)?,
        &value,
        commit.committed_at,
    )
    .await
}

pub(crate) async fn upsert_realm_search_policy_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    commit_id: &str,
    stream_position: i64,
    value: &Value,
    updated_at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    let changed = diesel::sql_query(
        "INSERT INTO realm_search_policy_current_states \
         (realm_id,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5) \
         ON CONFLICT(realm_id) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE realm_search_policy_current_states.current_stream_position < EXCLUDED.current_stream_position \
            OR (realm_search_policy_current_states.current_stream_position = EXCLUDED.current_stream_position \
                AND realm_search_policy_current_states.current_commit_id = EXCLUDED.current_commit_id \
                AND realm_search_policy_current_states.value = EXCLUDED.value)",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(commit_id)
    .bind::<BigInt, _>(stream_position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(updated_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "realm_search_policy current state cannot advance from this Commit".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn commit_realm_search_policy_authority_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmSearchPolicy {
        return Ok(());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    commit_realm_search_policy_current_state_in_connection(conn, event, commit).await
}

pub(crate) async fn commit_realm_search_policy_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmSearchPolicy {
        return Ok(());
    }
    let event_realm_id = require_realm_singleton_scope(event, commit, "realm_search_policy")?;
    let policy = EventPayloadExt::as_realm_search_policy(event).map_err(schema_violation)?;
    policy
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    let value = serde_json::to_value(&policy).map_err(PersistenceError::database)?;
    upsert_realm_search_policy_in_connection(
        conn,
        &event_realm_id,
        commit.commit_id.as_str(),
        position_i64(commit.stream_position)?,
        &value,
        commit.committed_at,
    )
    .await
}

fn validate_override_payload(
    payload: &ProfileRealmOverridePayload,
    event_realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<()> {
    if payload.target_realm_id != *event_realm_id {
        return Err(schema_violation(
            "ak.profile.realm_override target_realm_id differs from Event realm_id",
        ));
    }
    payload.patch.validate().map_err(schema_violation)?;
    for (path, _) in payload.patch.iter() {
        let root = path.split('.').next().unwrap_or(path.as_str());
        if !OVERRIDE_ALLOWED_ROOTS.contains(&root) {
            return Err(schema_violation(format!(
                "ak.profile.realm_override patch path `{path}` is not an allowed display path"
            )));
        }
    }
    Ok(())
}

async fn require_profile_owner(
    conn: &mut AsyncPgConnection,
    profile: &arkret_wire::ActorProfileId,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    let owner = diesel::sql_query(
        "SELECT actor_id AS payload FROM actor_profile_current_states WHERE actor_profile_id=$1 FOR SHARE",
    )
    .bind::<Text,_>(profile.as_str())
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await.optional().map_err(PersistenceError::database)?;
    if !owner.is_some_and(|row| row.payload == json!(actor)) {
        return Err(PersistenceError::Conflict(format!(
            "{}: profile ownership is not established for the signing account",
            ConflictCode::CapabilityDenied
        )));
    }
    Ok(())
}

// Serialized assertion sets are dot-ordered. Only the accepted originals
// establish the order in which overlapping display patches must be applied.
async fn override_commit_order(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    assertions: &[Value],
) -> PersistenceResult<Vec<Value>> {
    if assertions.is_empty() {
        return Ok(Vec::new());
    }
    let rows = diesel::sql_query(
        "SELECT a.item AS payload FROM jsonb_array_elements($1) a(item)
         JOIN canonical_events e ON e.envelope->>'event_id' || ':0' = a.item->>'tag_id'
            AND e.kind='ak.profile.realm_override' AND e.state='committed'
            AND e.envelope->'payload'=a.item->'value'
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=$2
            AND c.stream_ref->>'kind'='realm'
         ORDER BY c.stream_position",
    )
    .bind::<Jsonb, _>(json!(assertions))
    .bind::<Text, _>(realm.as_str())
    .load::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if rows.len() != assertions.len() {
        return Err(PersistenceError::Conflict(
            "revision_unavailable: incomplete profile override commit history".into(),
        ));
    }
    Ok(rows.into_iter().map(|row| row.payload).collect())
}

/// Fold override assertions in accepted commit order from `{}` and compute the
/// canonical SHA-256 digest checked by `expected_state_digest`.
fn fold_override_display_state(assertions: &[Value]) -> PersistenceResult<Value> {
    let mut folded = json!({});
    for entry in assertions {
        let patch_value = entry
            .get("value")
            .and_then(|value| value.get("patch"))
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "stored actor_profile_realm_override assertion lacks patch".to_owned(),
                )
            })?;
        let patch: arkret_wire::Patch =
            serde_json::from_value(patch_value.clone()).map_err(PersistenceError::database)?;
        folded = patch.apply(&folded).map_err(PersistenceError::database)?;
    }
    Ok(folded)
}

fn canonical_state_digest(value: &Value) -> PersistenceResult<arkret_wire::Hash> {
    let bytes =
        arkret_canonical::canonical_json_bytes(value).map_err(PersistenceError::database)?;
    arkret_wire::Hash::new(arkret_canonical::sha256_digest(&bytes))
        .map_err(PersistenceError::database)
}

pub(crate) fn validate_profile_realm_override_value(
    value: &Value,
    expected_realm_id: &arkret_wire::RealmId,
    expected_profile_id: &arkret_wire::ActorProfileId,
) -> PersistenceResult<()> {
    let assertions = value
        .get("assertions")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_violation("actor_profile_realm_override value lacks assertions"))?;
    let mut previous = None;
    for entry in assertions {
        let obj = entry.as_object().ok_or_else(|| {
            schema_violation("actor_profile_realm_override entry is not an object")
        })?;
        if obj.len() != 2 || !obj.contains_key("tag_id") || !obj.contains_key("value") {
            return Err(schema_violation(
                "actor_profile_realm_override entry has unexpected fields",
            ));
        }
        let tag_id = obj["tag_id"].as_str().ok_or_else(|| {
            schema_violation("actor_profile_realm_override tag_id is not a string")
        })?;
        let dot: CanonicalEventDot =
            serde_json::from_value(json!(tag_id)).map_err(schema_violation)?;
        if dot.write_index() != 0
            || dot.to_string() != tag_id
            || previous.as_ref().is_some_and(|prev| prev >= &dot)
        {
            return Err(schema_violation(
                "profile override requires strictly ordered canonical Event dots",
            ));
        }
        previous = Some(dot);
        let payload: ProfileRealmOverridePayload =
            serde_json::from_value(obj["value"].clone()).map_err(schema_violation)?;
        if payload.actor_profile_id != *expected_profile_id {
            return Err(schema_violation(
                "actor_profile_realm_override assertion actor_profile_id mismatches selector",
            ));
        }
        validate_override_payload(&payload, expected_realm_id)?;
    }
    Ok(())
}

pub(crate) async fn upsert_actor_profile_realm_override_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    actor_profile_id: &arkret_wire::ActorProfileId,
    commit_id: &str,
    stream_position: i64,
    value: &Value,
    updated_at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<()> {
    let changed = diesel::sql_query(
        "INSERT INTO actor_profile_realm_override_current_states \
         (realm_id,actor_profile_id,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) \
         ON CONFLICT(realm_id,actor_profile_id) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE actor_profile_realm_override_current_states.current_stream_position < EXCLUDED.current_stream_position \
            OR (actor_profile_realm_override_current_states.current_stream_position = EXCLUDED.current_stream_position \
                AND actor_profile_realm_override_current_states.current_commit_id = EXCLUDED.current_commit_id \
                AND actor_profile_realm_override_current_states.value = EXCLUDED.value)",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(actor_profile_id.as_str())
    .bind::<Text, _>(commit_id)
    .bind::<BigInt, _>(stream_position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(updated_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "actor_profile_realm_override current state cannot advance from this Commit".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn commit_profile_realm_override_authority_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    commit_profile_realm_override_inner(conn, event, commit, true).await
}

pub(crate) async fn commit_profile_realm_override_replica_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    commit_profile_realm_override_inner(conn, event, commit, false).await
}

async fn commit_profile_realm_override_inner(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    enforce_authority: bool,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::ProfileRealmOverride {
        return Ok(());
    }
    let event_realm_id =
        require_realm_singleton_scope(event, commit, "actor_profile_realm_override")?;
    let payload = EventPayloadExt::as_profile_realm_override(event).map_err(schema_violation)?;
    validate_override_payload(&payload, &event_realm_id)?;

    if enforce_authority {
        lock_realm_authorization_cut(conn, &event_realm_id).await?;
        let cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
        cut.require_governed_member(&event.kind)?;
        cut.require_open_business_mutation()?;
        require_profile_owner(conn, &payload.actor_profile_id, &event.actor_id).await?;
        if event.executed_by.is_some() || event.applet_id.is_some() {
            return Err(PersistenceError::Conflict(format!(
                "{}: ak.profile.realm_override must be self-authored without delegation",
                ConflictCode::CapabilityDenied
            )));
        }
    }

    #[derive(diesel::QueryableByName)]
    struct PreviousRow {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let existing = diesel::sql_query(
        "SELECT value FROM actor_profile_realm_override_current_states \
         WHERE realm_id=$1 AND actor_profile_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(payload.actor_profile_id.as_str())
    .get_result::<PreviousRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;

    let mut assertions = match existing {
        Some(row) => row
            .value
            .get("assertions")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "stored actor_profile_realm_override value lacks assertions".to_owned(),
                )
            })?,
        None => Vec::new(),
    };

    let tag_id = format!("{}:0", event.event_id.as_str());
    if assertions
        .iter()
        .any(|entry| entry.get("tag_id").and_then(Value::as_str) == Some(tag_id.as_str()))
    {
        return Ok(());
    }

    if enforce_authority {
        let ordered = override_commit_order(conn, &event_realm_id, &assertions).await?;
        let folded_before = fold_override_display_state(&ordered)?;
        if let Some(expected) = &payload.expected_state_digest {
            if *expected != canonical_state_digest(&folded_before)? {
                return Err(PersistenceError::Conflict(format!(
                    "{}: expected_state_digest does not match folded actor_profile_realm_override state",
                    ConflictCode::FailedPrecondition
                )));
            }
        }
        payload
            .patch
            .apply(&folded_before)
            .map_err(schema_violation)?;
    }

    let payload_value = serde_json::to_value(&payload).map_err(PersistenceError::database)?;
    assertions.push(json!({
        "tag_id": tag_id,
        "value": payload_value,
    }));
    // This family has one write per Event (index 0).
    assertions.sort_by(|a, b| a["tag_id"].as_str().cmp(&b["tag_id"].as_str()));
    let value = json!({ "assertions": assertions });
    validate_profile_realm_override_value(&value, &event_realm_id, &payload.actor_profile_id)?;

    upsert_actor_profile_realm_override_in_connection(
        conn,
        &event_realm_id,
        &payload.actor_profile_id,
        commit.commit_id.as_str(),
        position_i64(commit.stream_position)?,
        &value,
        commit.committed_at,
    )
    .await
}

#[cfg(test)]
mod review_guard_tests {
    use diesel_async::SimpleAsyncConnection as _;

    use super::*;

    #[tokio::test]
    async fn profile_owner_and_commit_order_are_independent_of_dot_order() {
        let db = crate::test_database::TestDatabase::lease().await;
        let mut conn = crate::pg_conn(&db.pool()).await.unwrap();
        conn.batch_execute("CREATE TEMP TABLE actor_profile_current_states(actor_profile_id text,actor_id jsonb);
            CREATE TEMP TABLE canonical_events(pk bigint,kind text,state text,envelope jsonb);
            CREATE TEMP TABLE stream_commits(event_pk bigint,realm_id text,stream_ref jsonb,stream_position bigint);").await.unwrap();
        let profile = arkret_wire::ActorProfileId::new(
            "ak:actor_profile:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0",
        )
        .unwrap();
        let realm =
            arkret_wire::RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5")
                .unwrap();
        let account = |station: &str| {
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                "ak:did_core:web:first-account.example".parse().unwrap(),
                station.parse().unwrap(),
            ))
        };
        let owner = account("ak:did_core:web:first.example");
        assert!(
            require_profile_owner(&mut conn, &profile, &owner)
                .await
                .is_err()
        );
        diesel::sql_query("INSERT INTO actor_profile_current_states VALUES($1,$2)")
            .bind::<Text, _>(profile.as_str())
            .bind::<Jsonb, _>(json!(owner))
            .execute(&mut *conn)
            .await
            .unwrap();
        require_profile_owner(&mut conn, &profile, &owner)
            .await
            .unwrap();
        assert!(
            require_profile_owner(
                &mut conn,
                &profile,
                &account("ak:did_core:web:second.example")
            )
            .await
            .is_err()
        );
        let mut assertions = Vec::new();
        for (i, name) in [(1, "last"), (2, "first")] {
            let event =
                arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [i; 32]);
            let value = json!({"actor_profile_id":profile,"target_realm_id":realm,"patch":{"display_name":name}});
            assertions.push(json!({"tag_id":format!("{event}:0"),"value":value}));
            diesel::sql_query("INSERT INTO canonical_events VALUES($1,'ak.profile.realm_override','committed',$2)")
                .bind::<BigInt,_>(i64::from(i)).bind::<Jsonb,_>(json!({"event_id":event,"payload":value})).execute(&mut *conn).await.unwrap();
            diesel::sql_query(
                "INSERT INTO stream_commits VALUES($1,$2,'{\"kind\":\"realm\"}',3-$1)",
            )
            .bind::<BigInt, _>(i64::from(i))
            .bind::<Text, _>(realm.as_str())
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        validate_profile_realm_override_value(&json!({"assertions":assertions}), &realm, &profile)
            .unwrap();
        let ordered = override_commit_order(&mut conn, &realm, &assertions)
            .await
            .unwrap();
        assert_eq!(
            fold_override_display_state(&ordered).unwrap(),
            json!({"display_name":"last"})
        );
        assert!(
            validate_profile_realm_override_value(&json!({"assertions":ordered}), &realm, &profile)
                .is_err()
        );
        conn.batch_execute("DELETE FROM stream_commits")
            .await
            .unwrap();
        assert!(
            override_commit_order(&mut conn, &realm, &assertions)
                .await
                .is_err()
        );
        conn.batch_execute("DROP TABLE pg_temp.actor_profile_current_states, pg_temp.canonical_events, pg_temp.stream_commits").await.unwrap();
    }
}

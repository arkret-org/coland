//! Typed current writers and replica installers for Realm schema, search
//! policy, and per-Realm Actor Profile override current families.

use arkret_event_draft::EventPayloadExt;
use arkret_models_collaboration::events_payloads::ProfileRealmOverridePayload;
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
    arkret_event_draft::validate_event_for_submit(event).map_err(schema_violation)?;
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

fn validate_override_payload(
    payload: &ProfileRealmOverridePayload,
    _event_realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<()> {
    payload.patch.validate().map_err(schema_violation)?;
    for (path, _) in payload.patch.iter() {
        let root = path.split('.').next().unwrap_or(path.as_str());
        if !OVERRIDE_ALLOWED_ROOTS.contains(&root) {
            return Err(schema_violation(format!(
                "ak.actor_profile.realm_override patch path `{path}` is not an allowed display path"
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

pub(crate) fn validate_profile_realm_override_value(
    value: &Value,
    _realm: &arkret_wire::RealmId,
    _profile: &arkret_wire::ActorProfileId,
) -> PersistenceResult<()> {
    serde_json::from_value::<arkret_models_identity::ActorProfileRealmOverrideValue>(value.clone())
        .map_err(schema_violation)?
        .validate()
        .map_err(schema_violation)
}

pub(crate) async fn upsert_actor_profile_realm_override_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    actor_profile_id: &arkret_wire::ActorProfileId,
    commit_id: &str,
    stream_position: i64,
    value: &Value,
    updated_at: arkret_canonical::Timestamp,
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
    if event.kind != arkret_wire::EventKind::ActorProfileRealmOverride {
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
                "{}: ak.actor_profile.realm_override must be self-authored without delegation",
                ConflictCode::CapabilityDenied
            )));
        }
    }

    #[derive(diesel::QueryableByName)]
    struct PreviousRow {
        #[diesel(sql_type = Text)]
        current_commit_id: String,
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let existing = diesel::sql_query(
        "SELECT current_commit_id,value FROM actor_profile_realm_override_current_states \
         WHERE realm_id=$1 AND actor_profile_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(payload.actor_profile_id.as_str())
    .get_result::<PreviousRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;

    if enforce_authority
        && payload.expected_commit_id.as_ref().map(|id| id.as_str())
            != existing.as_ref().map(|row| row.current_commit_id.as_str())
    {
        return Err(PersistenceError::Conflict(
            "commit_revision_mismatch: profile override revision changed".into(),
        ));
    }
    let previous = existing.map_or_else(|| json!({}), |row| row.value);
    let value = payload.patch.apply(&previous).map_err(schema_violation)?;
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
        let mut value = json!({});
        for name in ["one", "two", "three", "four", "five"] {
            let patch: arkret_wire::Patch =
                serde_json::from_value(json!({"display_name":name})).unwrap();
            value = patch.apply(&value).unwrap();
            validate_profile_realm_override_value(&value, &realm, &profile).unwrap();
            assert_eq!(value, json!({"display_name":name}));
        }
        let clear: arkret_wire::Patch =
            serde_json::from_value(json!({"display_name":{"$op":"unset"}})).unwrap();
        assert_eq!(clear.apply(&value).unwrap(), json!({}));
    }
}

//! Registered Realm lifecycle results at the accepting Commit.

use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

#[derive(diesel::QueryableByName)]
struct ReplicaLifecycle {
    #[diesel(sql_type = Bool)]
    terminal: bool,
    #[diesel(sql_type = Bool)]
    archived: bool,
    #[diesel(sql_type = Bool)]
    frozen: bool,
}

/// Only G decides the exclusion set. A replica receives its authenticated
/// successor, while G must still prove the RFC transition before accepting it.
pub(crate) fn repair_candidate(event: &arkret_wire::Event) -> PersistenceResult<bool> {
    use arkret_event_draft::EventPayloadExt as _;
    if !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        || event.kind != arkret_wire::EventKind::MlsCommit
    {
        return Ok(false);
    }
    let p = event
        .as_mls_commit()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    Ok(p.recovery_binding().is_none() && event.executed_by.is_none())
}

/// A fresh successor may project only while its anchored scope is live.
/// Historical rows at or below the installed anchor do not call this gate.
pub(crate) async fn require_replica_live_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let gates = diesel::sql_query(
        "SELECT EXISTS(SELECT 1 FROM realm_bootstrap_current_states \
         WHERE realm_id=$1 AND state_family='realm_tombstone') AS terminal, \
         EXISTS(SELECT 1 FROM realm_bootstrap_current_states \
         WHERE realm_id=$1 AND state_family='realm_lifecycle' AND value->>'archived'='true') AS archived, \
         EXISTS(SELECT 1 FROM realm_bootstrap_current_states \
         WHERE realm_id=$1 AND state_family='realm_lifecycle' AND value->>'frozen'='true') AS frozen",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .get_result::<ReplicaLifecycle>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if gates.terminal
        && !matches!(
            event.kind.as_str(),
            arkret_wire::event_kind_str::AUDIT_ERASURE_RECEIPT
                | arkret_wire::event_kind_str::AUDIT_ACCESSED
        )
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: replica cannot create live effects in a terminal Realm"
                .to_owned(),
        ));
    }
    let payload = serde_json::Value::Object(event.payload.clone().into_iter().collect());
    if event.kind == arkret_wire::EventKind::RealmTombstone {
        let typed: arkret_models_kernel::governance::realm_lifecycle::RealmTombstonePayload =
            serde_json::from_value(payload.clone())
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if typed.successor_realm_id == event_realm_id {
            return Err(PersistenceError::Conflict(
                "failed_precondition: successor must differ from the terminating Realm".to_owned(),
            ));
        }
    }
    if (gates.archived || gates.frozen)
        && !repair_candidate(event)?
        && !arkret_wire::events::kinds::realm_write_gate_exempt(&event.kind, &payload)
    {
        return Err(PersistenceError::Conflict(
            "realm_frozen: replica cannot create live effects in an archived or frozen Realm"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    use arkret_wire::EventKind;
    let (family, value) = match event.kind {
        EventKind::RealmTombstone => {
            use arkret_event_draft::EventPayloadExt as _;
            let body = event
                .as_realm_tombstone()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            let event_realm_id = event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?;
            if body.successor_realm_id == event_realm_id {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: successor must differ from the terminating Realm"
                        .to_owned(),
                ));
            }
            let existing_tombstone = crate::realm_bootstrap_current_states::locked_configuration(
                conn,
                event,
                "realm_tombstone",
            )
            .await?;
            if existing_tombstone.is_some() {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: lifecycle current cannot advance".to_owned(),
                ));
            }
            let prior_lifecycle = crate::realm_bootstrap_current_states::locked_configuration(
                conn,
                event,
                "realm_lifecycle",
            )
            .await?;
            if prior_lifecycle
                .as_ref()
                .map(|row| row.current_commit_id.as_str())
                != body
                    .expected_lifecycle_commit_id
                    .as_ref()
                    .map(|id| id.as_str())
            {
                return Err(PersistenceError::Conflict(
                    "commit_revision_mismatch: lifecycle revision changed".into(),
                ));
            }
            let value = serde_json::to_value(body.to_current_value())
                .map_err(PersistenceError::database)?;
            ("realm_tombstone", value)
        }
        EventKind::RealmLifecycleSet => {
            use arkret_event_draft::EventPayloadExt as _;
            let body = event
                .as_realm_lifecycle_set()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            let prior = crate::realm_bootstrap_current_states::locked_configuration(
                conn,
                event,
                "realm_lifecycle",
            )
            .await?;
            if prior.as_ref().map(|row| row.current_commit_id.as_str())
                != body.expected_commit_id.as_ref().map(|id| id.as_str())
            {
                return Err(PersistenceError::Conflict(
                    "commit_revision_mismatch: lifecycle revision changed".into(),
                ));
            }
            (
                "realm_lifecycle",
                serde_json::json!({"archived":body.archived,"frozen":body.frozen}),
            )
        }
        _ => return Ok(()),
    };
    let position = i64::try_from(commit.stream_position)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let changed = diesel::sql_query(
        "INSERT INTO realm_bootstrap_current_states \
         (realm_id,state_family,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(realm_id,state_family) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE realm_bootstrap_current_states.current_stream_position < EXCLUDED.current_stream_position \
           AND EXCLUDED.state_family <> 'realm_tombstone'",
    )
    .bind::<Text, _>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
    .bind::<Text, _>(family)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(&value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn).await.map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "failed_precondition: lifecycle current cannot advance".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replica_terminal_gate_refuses_destroy_and_live_effects_but_preserves_audit() {
        let database = crate::TestDatabase::lease().await;
        let pool = database.pool();
        let mut conn = pool.get().await.unwrap();
        let realm =
            arkret_wire::RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7")
                .unwrap();
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:holder.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let at = arkret_canonical::Timestamp::now();
        let event = |kind: &str| {
            arkret_wire::test_support::raw_event_for_actor_at(
                kind,
                arkret_wire::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                actor.clone(),
                serde_json::json!({}),
                at,
            )
            .unwrap()
        };
        let terminal = serde_json::json!({"successor_realm_id": "ak:realm:ASR8x2N1qyfyy6I-eob3l-FNhx4FPBTyMJrIfifkksgW"});
        diesel::sql_query("INSERT INTO realm_bootstrap_current_states (realm_id,state_family,current_commit_id,current_stream_position,value,updated_at) VALUES($1,'realm_tombstone',$2,9,$3,$4)")
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(arkret_wire::StreamCommitId::from_digest([73; 32]).as_str())
            .bind::<Jsonb, _>(&terminal).bind::<Timestamptz, _>(at)
            .execute(&mut *conn).await.unwrap();
        for kind in [
            "ak.space.update",
            "ak.realm.lifecycle.set",
            "ak.realm.tombstone",
        ] {
            let error = require_replica_live_in_connection(&mut conn, &event(kind))
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("failed_precondition"),
                "{kind}: {error}"
            );
            assert!(
                !error.to_string().contains("realm_terminal_state"),
                "{kind}: {error}"
            );
        }
        for kind in ["ak.audit.accessed", "ak.audit.erasure_receipt"] {
            require_replica_live_in_connection(&mut conn, &event(kind))
                .await
                .unwrap();
        }
        #[derive(diesel::QueryableByName)]
        struct ValueRow {
            #[diesel(sql_type = Jsonb)]
            value: serde_json::Value,
        }
        let retained = diesel::sql_query("SELECT value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_tombstone'")
            .bind::<Text, _>(realm.as_str()).get_result::<ValueRow>(&mut *conn).await.unwrap();
        assert_eq!(retained.value, terminal);
    }
}

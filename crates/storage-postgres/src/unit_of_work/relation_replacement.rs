//! Fold both conflict domains at one accepting StreamCommit. The governing
//! Station and verified replica share the CAS and materialization code.

use arkret_models_collaboration::events_payloads::{RelationCreatePayload, RelationReplacePayload};
use arkret_wire::relation::{Relation, RelationPrimaryConflictDomain};
use arkret_wire::{Event, RelationState, StreamCommit};
use serde_json::json;

use super::*;

fn current(
    row: &RelationCurrentStateRow,
    domain: &RelationPrimaryConflictDomain,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<Relation> {
    let value: Relation =
        serde_json::from_value(row.value.clone()).map_err(PersistenceError::database)?;
    value
        .validate_current_for_domain(realm, domain)
        .map_err(PersistenceError::wire_validation)?;
    if value.id.as_ref().map(|id| id.as_str()) != Some(row.relation_id.as_str()) {
        return Err(conflict(
            "failed_precondition: inconsistent Relation identity",
        ));
    }
    Ok(value)
}

pub(super) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    authorize: bool,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let payload: RelationReplacePayload = serde_json::from_value(json!(event.payload))
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    payload
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    if authorize {
        crate::relation_current_states::authorize_relation_write_in_connection(
            conn, event, commit, prepared,
        )
        .await?;
    }

    let old = &payload.old_primary_conflict_domain;
    let new = &payload.new_primary_conflict_domain;
    let key = |domain| {
        arkret_canonical::canonical_json_string(domain).map_err(PersistenceError::database)
    };
    let old_key = key(old)?;
    let new_key = key(new)?;
    let (prior, destination) = match old_key.cmp(&new_key) {
        std::cmp::Ordering::Equal => (lock_relation_domain(conn, &realm, &old_key).await?, None),
        std::cmp::Ordering::Less => (
            lock_relation_domain(conn, &realm, &old_key).await?,
            lock_relation_domain(conn, &realm, &new_key).await?,
        ),
        std::cmp::Ordering::Greater => {
            let target = lock_relation_domain(conn, &realm, &new_key).await?;
            (lock_relation_domain(conn, &realm, &old_key).await?, target)
        }
    };
    let row = prior
        .as_ref()
        .filter(|row| {
            row.state == "active"
                && row.relation_id == payload.old_relation_id.as_str()
                && relation_revision_matches(row, &payload.old_expected_commit_id)
        })
        .ok_or_else(|| {
            conflict("failed_precondition: replacement requires the exact active old Relation")
        })?;
    let mut previous = current(row, old, &realm)?;
    if previous.state != Some(RelationState::Active) {
        return Err(conflict(
            "failed_precondition: replacement source is not active",
        ));
    }
    if previous.to_ref == payload.relation.to_ref {
        return Err(PersistenceError::SchemaViolation(
            arkret_wire::ReasonCode::RELATION_REPLACE_SAME_TARGET.into(),
        ));
    }
    if old_key != new_key {
        match (
            destination.as_ref(),
            payload.new_expected_commit_id.as_ref(),
        ) {
            (None, None) => {}
            (Some(row), Some(expected))
                if row.state == "tombstoned"
                    && relation_revision_matches(row, expected)
                    && current(row, new, &realm)?.state == Some(RelationState::Tombstoned) => {}
            _ => {
                return Err(conflict(
                    "failed_precondition: replacement destination has changed",
                ));
            }
        }
    }
    let time = event.created_at.max(commit.committed_at);
    let create = RelationCreatePayload::try_new(
        new.clone(),
        payload.new_expected_commit_id,
        payload.relation,
    )
    .map_err(PersistenceError::wire_validation)?;
    let replacement = relation_current_value_for_create(event, create, time)?;
    if authorize {
        crate::relation_current_states::require_replacement_endpoints(
            conn,
            &previous,
            &replacement,
        )
        .await?;
        crate::relation_current_states::require_relation_value_scope_in_connection(
            conn,
            event,
            commit,
            Some(&previous),
            &replacement,
            true,
        )
        .await?;
    }
    previous.state = Some(RelationState::Tombstoned);
    previous.state_changed_at = Some(time);
    previous.updated_at = Some(time);
    previous.updated_by = Some(event.actor_id.clone());
    if old_key == new_key {
        sql_query("INSERT INTO relation_replacement_history(realm_id,relation_id,domain,replacement_commit_id,value) VALUES($1,$2,$3,$4,$5)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(row.relation_id.as_str())
            .bind::<Jsonb,_>(json!(old)).bind::<Text,_>(commit.commit_id.as_str())
            .bind::<Jsonb,_>(json!(previous)).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    } else {
        store_relation_current(conn, &realm, &old_key, &json!(old), &previous, commit, time)
            .await?;
    }
    store_relation_current(
        conn,
        &realm,
        &new_key,
        &json!(new),
        &replacement,
        commit,
        time,
    )
    .await
}

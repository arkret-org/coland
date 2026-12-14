//! Restricted MLS removal-target projection at one winning tree cut (0332).
//! Never disclose private revocation reasons, device directories, or third-party controls.

use std::collections::BTreeSet;

use arkret_models_collaboration::mls_roster_authority::MlsRemovalTargetsReadRequestBody;
use arkret_wire::{DidCoreId, MlsGroupValue, ScopeRef};
use coland_storage::{MlsRemovalTargetsProjection, MlsRemovalTargetsRead};
use diesel::sql_types::{BigInt, Binary, Jsonb, Text};
use serde_json::json;

use crate::{
    AsyncConnection, AsyncPgConnection, OptionalExtension, PersistenceError, PersistenceResult,
    PgPool, PgTransactionError, QueryableByName, RunQueryDsl, pg_conn, sql_query,
};

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
}

#[derive(QueryableByName)]
struct AuthorityRow {
    #[diesel(sql_type = Text)]
    service_id: String,
    #[diesel(sql_type = BigInt)]
    generation: i64,
}

#[derive(QueryableByName)]
struct CallerLeafRow {
    #[diesel(sql_type = BigInt)]
    leaf_index: i64,
}

#[derive(QueryableByName)]
struct RecoveryTargetRow {
    #[diesel(sql_type = diesel::sql_types::Nullable<BigInt>)]
    leaf_index: Option<i64>,
}

pub(crate) async fn read(
    pool: &PgPool,
    request: &MlsRemovalTargetsReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsRemovalTargetsRead> {
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        read_in_connection(conn, request, issuer, source_peer)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn read_in_connection(
    conn: &mut AsyncPgConnection,
    request: &MlsRemovalTargetsReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsRemovalTargetsRead> {
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;

    // Check caller station alignment for peer requests.
    if let Some(peer) = source_peer
        && request
            .caller_actor_id
            .as_account_id()
            .is_none_or(|account| &account.station_id != peer)
    {
        return Ok(MlsRemovalTargetsRead::NotFound);
    }

    // Resolve governing station and generation.
    let authority_scope = request.effective_scope.authority_scope();
    let private_sidecar = crate::sidecar_authority_cut::private_id(conn, authority_scope).await?;
    let (governance_station_id, governance_generation) = match authority_scope {
        ScopeRef::Realm { .. } if private_sidecar.is_some() => {
            let sidecar_id = private_sidecar.as_ref().expect("checked");
            if source_peer.is_some() {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            let Some(source_realm) = crate::sidecar_authority_cut::source_project(conn, sidecar_id)
                .await
                .ok()
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            let Some(cut) =
                crate::sidecar_access::cut_in_connection(conn, &source_realm, sidecar_id).await?
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            if &cut.controller_account_id.station_id != issuer {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            (issuer.clone(), 0u64)
        }
        ScopeRef::Realm { realm_id } => {
            let row = sql_query(
                "SELECT service_id, generation FROM realm_authorities WHERE realm_id = $1",
            )
            .bind::<Text, _>(realm_id.as_str())
            .get_result::<AuthorityRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let Some(row) = row else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            let station = DidCoreId::new(row.service_id)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            if &station != issuer {
                if source_peer.is_some() {
                    return Ok(MlsRemovalTargetsRead::NotFound);
                }
                return Ok(MlsRemovalTargetsRead::ForwardRequired {
                    governance_station_id: station,
                });
            }
            let generation = u64::try_from(row.generation).map_err(PersistenceError::database)?;
            (station, generation)
        }
        _ => return Ok(MlsRemovalTargetsRead::NotFound),
    };

    let key = crate::mls_group_current_states::scope_key(&request.effective_scope)?;
    let row =
        sql_query("SELECT value, public_state FROM mls_group_current_states WHERE scope_key = $1")
            .bind::<Text, _>(&key)
            .get_result::<GroupRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(MlsRemovalTargetsRead::NotFound);
    };
    let group: MlsGroupValue =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;

    // Check caller scope authorization BEFORE revealing stale-baseline RevisionUnavailable.
    let caller_authorized_for_scope = match &request.effective_scope {
        ScopeRef::Call { .. } => {
            if request.recovery_authorization_event_ref.is_some() {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            let Some(roster) =
                crate::mls_group_current_states::call::roster(conn, &request.effective_scope)
                    .await?
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            if roster
                .joined(&request.caller_actor_id, &request.endpoint)
                .is_none()
            {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            crate::mls_group_current_states::call::leg_current(
                conn,
                &request.effective_scope,
                &request.caller_actor_id,
                &request.endpoint,
                &request.authorization_event_ref,
            )
            .await?
        }
        ScopeRef::Realm { .. } if private_sidecar.is_some() => {
            let sidecar_id = private_sidecar.as_ref().expect("checked");
            let Some(source_realm) = crate::sidecar_authority_cut::source_project(conn, sidecar_id)
                .await
                .ok()
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            let Some(cut) =
                crate::sidecar_access::cut_in_connection(conn, &source_realm, sidecar_id).await?
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            request.caller_actor_id.as_account_id() == Some(&cut.controller_account_id)
        }
        ScopeRef::Realm { realm_id } => {
            let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
                conn,
                realm_id,
                &request.caller_actor_id,
            )
            .await?;
            if !cut.actor_is_joined() || cut.require_open_business_mutation().is_err() {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            if cut.is_direct_conversation() && request.caller_actor_id.as_account_id().is_none() {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            true
        }
        _ => return Ok(MlsRemovalTargetsRead::NotFound),
    };
    if !caller_authorized_for_scope {
        return Ok(MlsRemovalTargetsRead::NotFound);
    }

    // Check caller holds an active leaf on the current winning tree (or is an
    // authorized replacement for the recovery exception).
    let caller_leaf = sql_query(
        "SELECT leaf_index::bigint AS leaf_index FROM mls_endpoint_current_bindings \
         WHERE scope_key = $1 AND current_event_ref = $2 AND actor_id = $3 \
           AND binding->'endpoint' = $4 AND binding->>'authorization_event_ref' = $5 \
         LIMIT 1",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(group.current_mls_commit_event_ref.as_str())
    .bind::<Jsonb, _>(json!(request.caller_actor_id))
    .bind::<Jsonb, _>(json!(request.endpoint))
    .bind::<Text, _>(request.authorization_event_ref.as_str())
    .get_result::<CallerLeafRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(caller_leaf) = caller_leaf else {
        return Ok(MlsRemovalTargetsRead::NotFound);
    };
    let caller_leaf_index =
        u32::try_from(caller_leaf.leaf_index).map_err(PersistenceError::database)?;

    // Baseline check: authorized caller with stale genesis or head gets revision_unavailable.
    if group.genesis_event_ref != request.genesis_event_ref
        || group.current_mls_commit_event_ref != request.current_mls_commit_event_ref
    {
        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
    }

    let gid = request
        .effective_scope
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let Ok(tracker) =
        arkret_mls::MlsPublicGroupTracker::restore(&row.public_state, gid.as_str(), group.epoch)
    else {
        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
    };
    let Ok(tree_bytes) = tracker.ratchet_tree_bytes() else {
        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
    };
    if arkret_wire::BlobRef::from_bytes(&tree_bytes) != group.public_tree_ref {
        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
    }
    let Ok(occupied_leaves) = tracker.leaves() else {
        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
    };
    let occupied_set: BTreeSet<u32> = occupied_leaves.iter().map(|l| l.leaf_index).collect();
    if !occupied_set.contains(&caller_leaf_index) {
        return Ok(MlsRemovalTargetsRead::NotFound);
    }

    let removal_leaf_indices = match &request.effective_scope {
        ScopeRef::Call { .. } => {
            let Some(roster) =
                crate::mls_group_current_states::call::roster(conn, &request.effective_scope)
                    .await?
            else {
                return Ok(MlsRemovalTargetsRead::NotFound);
            };
            match crate::mls_group_current_states::call::call_removal_leaf_indices(
                conn,
                &key,
                &roster,
                &request.effective_scope,
                &group,
                &row.public_state,
            )
            .await
            {
                Ok(indices) => indices,
                Err(_) => return Ok(MlsRemovalTargetsRead::RevisionUnavailable),
            }
        }
        ScopeRef::Realm { .. } => {
            let pending = match crate::security_transactions::rekey_exclusions::pending_leaves(
                conn,
                &key,
                &group.current_mls_commit_event_ref,
            )
            .await
            {
                Ok(set) => set,
                Err(_) => return Ok(MlsRemovalTargetsRead::RevisionUnavailable),
            };
            if pending.contains(&caller_leaf_index) {
                return Ok(MlsRemovalTargetsRead::NotFound);
            }
            if let Some(recovery_ref) = request.recovery_authorization_event_ref.as_ref() {
                if recovery_ref != &request.authorization_event_ref {
                    return Ok(MlsRemovalTargetsRead::NotFound);
                }
                // Only the winning external Commit proves this replacement was admitted.
                // Intersect its frozen exclusions with the current endpoint bindings.
                let indices = sql_query(
                    "SELECT DISTINCT old.leaf_index FROM content_recovery_group_commits r
                     JOIN mls_endpoint_current_bindings caller ON caller.scope_key=r.scope_key
                       AND caller.origin_event_ref=r.event_ref
                     LEFT JOIN mls_endpoint_current_bindings old ON old.scope_key=r.scope_key
                       AND old.current_event_ref=caller.current_event_ref AND old.actor_id=caller.actor_id
                       AND EXISTS (SELECT 1 FROM jsonb_array_elements(r.excluded_endpoints) x
                          WHERE x->'actor_id'=old.actor_id AND x->'endpoint'=old.binding->'endpoint'
                            AND x->>'authorization_event_ref'=old.binding->>'authorization_event_ref')
                     WHERE r.scope_key=$1 AND r.step='external' AND r.authorization_event_ref=$2
                       AND caller.current_event_ref=$3 AND caller.leaf_index=$4",
                )
                .bind::<Text,_>(&key)
                .bind::<Text,_>(recovery_ref.as_str())
                .bind::<Text,_>(group.current_mls_commit_event_ref.as_str())
                .bind::<BigInt,_>(caller_leaf.leaf_index)
                .load::<RecoveryTargetRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                if indices.is_empty() {
                    return Ok(MlsRemovalTargetsRead::NotFound);
                }
                let mut targets = BTreeSet::new();
                for index in indices.into_iter().filter_map(|row| row.leaf_index) {
                    let index = u32::try_from(index).map_err(PersistenceError::database)?;
                    if !pending.contains(&index) || !occupied_set.contains(&index) {
                        return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
                    }
                    targets.insert(index);
                }
                targets.into_iter().collect()
            } else {
                let mut targets = pending;
                if let ScopeRef::Realm { realm_id } = &request.effective_scope {
                    let departed = crate::mls_group_current_states::excluded_members(
                        conn,
                        &key,
                        realm_id,
                        group.covered_key_access_revision,
                    )
                    .await?;
                    for leaf in &occupied_leaves {
                        if departed.contains(&leaf.actor_id.to_string()) {
                            targets.insert(leaf.leaf_index);
                        }
                    }
                }
                if !targets.is_subset(&occupied_set) {
                    return Ok(MlsRemovalTargetsRead::RevisionUnavailable);
                }
                targets.into_iter().collect()
            }
        }
        _ => return Ok(MlsRemovalTargetsRead::NotFound),
    };

    // An endpoint that itself is marked for removal is not an eligible cleanup committer.
    if removal_leaf_indices.contains(&caller_leaf_index) {
        return Ok(MlsRemovalTargetsRead::NotFound);
    }

    Ok(MlsRemovalTargetsRead::Authorized(Box::new(
        MlsRemovalTargetsProjection {
            public_tree_ref: group.public_tree_ref,
            epoch: group.epoch,
            current_key_access_revision: group.current_key_access_revision,
            covered_key_access_revision: group.covered_key_access_revision,
            removal_leaf_indices,
            governance_station_id,
            governance_generation,
        },
    )))
}

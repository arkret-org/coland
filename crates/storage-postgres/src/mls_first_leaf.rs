//! Private consent is scoped to the current membership and exact device authorization.
use arkret_wire::{
    CapabilityActionId, DidCoreId, MlsFirstLeafRequestBody, MlsLeafAllocation, ScopeRef,
    WireResourceSelector,
};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use serde_json::json;

use crate::realm_authorization_cut::{RealmAuthorizationCut, lock_realm_authorization_cut};
use crate::{
    AsyncConnection, AsyncPgConnection, JsonPayloadRow, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, RunQueryDsl, pg_conn, sql_query,
};

pub(crate) async fn reconcile(
    pool: &PgPool,
    request: &MlsFirstLeafRequestBody,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<MlsLeafAllocation>> {
    request
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        reconcile_locked(conn, request, issuer)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

async fn reconcile_locked(
    conn: &mut AsyncPgConnection,
    request: &MlsFirstLeafRequestBody,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<MlsLeafAllocation>> {
    let realm = &request.realm_id;
    let join = &request.target_membership_commit_id;
    let caller = &request.caller;
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    if crate::sidecar_authority_cut::private_id(conn, &scope)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    lock_realm_authorization_cut(conn, realm).await?;
    let key = crate::mls_group_current_states::scope_key(&scope)?;
    let Some(group) =
        crate::mls_group_current_states::held_current_value_in_connection(conn, &scope, None)
            .await?
    else {
        return Ok(None);
    };
    let cut = RealmAuthorizationCut::read(conn, realm, &caller.actor_id).await?;
    if !cut.actor_is_joined()
        || cut.require_open_business_mutation().is_err()
        || cut.is_direct_conversation()
    {
        return Ok(None);
    }
    let Some(member)=sql_query("SELECT to_jsonb(m.member_id) AS payload FROM member_state_current_states m
        JOIN realm_authorities a ON a.realm_id=m.realm_id AND a.service_id=$3
        JOIN realm_bootstrap_current_states r ON r.realm_id=m.realm_id AND r.state_family='realm_genesis' AND r.value->>'purpose'='collaboration'
        JOIN stream_commits j ON j.commit_id=m.current_commit_id
        JOIN stream_commits g ON g.stream_key=j.stream_key AND g.commit_json->>'event_id'=$4
        WHERE m.realm_id=$1 AND m.current_commit_id=$2 AND m.membership='join'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(join.as_str()).bind::<Text,_>(issuer.as_str()).bind::<Text,_>(group.genesis_event_ref.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)? else{return Ok(None)};
    let Some(member) = member.payload.as_str() else {
        return Ok(None);
    };
    let now = arkret_canonical::Timestamp::now();
    if let Some(leaf) = request.leaf_allocation.as_deref() {
        if !leaf.is_live_at(now)
            || leaf.genesis_event_ref != group.genesis_event_ref
            || member != caller.actor_id.to_string()
        {
            return Ok(None);
        }
    } else {
        if !cut.permits_unreserved_current_actions(
            &[CapabilityActionId::MLS_COMMIT],
            &WireResourceSelector::realm(realm.clone()),
            now,
        ) {
            return Ok(None);
        }
        let eligible=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM mls_endpoint_current_bindings WHERE scope_key=$1
            AND current_event_ref=$2 AND actor_id=$3 AND binding->'endpoint'=$4 AND binding->>'authorization_event_id'=$5)) AS payload")
            .bind::<Text,_>(&key).bind::<Text,_>(group.current_mls_commit_event_ref.as_str()).bind::<Jsonb,_>(json!(caller.actor_id))
            .bind::<Jsonb,_>(json!(caller.endpoint)).bind::<Text,_>(caller.authorization_event_ref.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if eligible.payload != true {
            return Ok(None);
        }
    }
    let row=sql_query("WITH candidates AS (
          SELECT allocation,endpoint,authorization_event_ref,expires_at FROM mls_first_leaf_consents
            WHERE $6::jsonb IS NULL AND realm_id=$1 AND join_commit_id=$2 AND target_member_id=$3 AND expires_at>$4
          UNION ALL
          SELECT $6::jsonb,$6::jsonb#>'{target,endpoint}',$6::jsonb#>>'{target,authorization_event_id}',$4 WHERE $6::jsonb IS NOT NULL
        )
        SELECT c.allocation AS payload FROM candidates c
        WHERE NOT EXISTS(SELECT 1 FROM mls_join_winning_grants w WHERE w.realm_id=$1 AND w.join_commit_id=$2
            AND w.join_grant#>'{target,actor_id}'=c.allocation#>'{target,actor_id}'
            AND w.join_grant#>>'{target,authorization_event_id}'=c.authorization_event_ref
            AND (w.join_grant->>'expires_at')::timestamptz>$4)
          AND NOT EXISTS(SELECT 1 FROM stream_commits g JOIN canonical_events e ON g.event_pk=e.pk
            WHERE g.realm_id=$1 AND g.commit_json->>'event_id'=$7
              AND e.envelope->'actor_id'=c.allocation#>'{target,actor_id}'
              AND e.envelope#>'{payload,creator_leaf_authority,endpoint}'=c.endpoint
              AND e.envelope#>>'{payload,creator_leaf_authority,authorization_event_id}'=c.authorization_event_ref)
          AND NOT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings b WHERE b.scope_key=$5
            AND b.actor_id=c.allocation#>'{target,actor_id}' AND b.binding->'endpoint'=c.endpoint
            AND b.binding->>'authorization_event_id'=c.authorization_event_ref)
          AND NOT EXISTS(SELECT 1 FROM mls_roster_add_claims h WHERE h.scope_key=$5
            AND h.claim_attestation->>'target_membership_commit_id'=$2
            AND h.claim_attestation->'endpoint'=c.endpoint AND h.claim_attestation->>'authorization_event_id'=c.authorization_event_ref)
        ORDER BY c.expires_at,c.authorization_event_ref LIMIT 1")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(join.as_str()).bind::<Text,_>(member)
        .bind::<Timestamptz,_>(now).bind::<Text,_>(&key)
        .bind::<diesel::sql_types::Nullable<Jsonb>,_>(request.leaf_allocation.as_ref().map(|a|json!(a)))
        .bind::<Text,_>(group.genesis_event_ref.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let leaf: MlsLeafAllocation =
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    request
        .validate_response(&leaf)
        .map_err(PersistenceError::wire_validation)?;
    if leaf.genesis_event_ref != group.genesis_event_ref || !leaf.is_live_at(now) {
        return Ok(None);
    }
    if request.leaf_allocation.is_some() {
        let written=sql_query("INSERT INTO mls_first_leaf_consents AS c
            (realm_id,join_commit_id,target_member_id,endpoint,authorization_event_ref,allocation,expires_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
            ON CONFLICT(realm_id,join_commit_id,endpoint,authorization_event_ref) DO UPDATE SET
              allocation=EXCLUDED.allocation,expires_at=EXCLUDED.expires_at
            WHERE c.allocation=EXCLUDED.allocation OR c.expires_at<=$8")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(join.as_str()).bind::<Text,_>(member)
            .bind::<Jsonb,_>(json!(caller.endpoint)).bind::<Text,_>(caller.authorization_event_ref.as_str())
            .bind::<Jsonb,_>(json!(leaf)).bind::<Timestamptz,_>(leaf.expires_at).bind::<Timestamptz,_>(now)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if written != 1 {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: live first-leaf consent".into(),
            ));
        }
    }
    Ok(Some(leaf))
}

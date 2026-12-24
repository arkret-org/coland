//! Private custody of authenticated membership terminations. No canonical replica is installed.
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_wire::EventAdmissionSubmission;
use coland_storage::{CommittedReplica, CommittedReplicaOutcome, CommittedReplicaRole};

use super::super::{Binary, PersistenceResult, ids};
use super::*;

#[derive(QueryableByName)]
struct Frozen {
    #[diesel(sql_type = BigInt)]
    pk: i64,
    #[diesel(sql_type = Nullable<Jsonb>)]
    accepted: Option<Value>,
}

#[derive(QueryableByName)]
pub(super) struct Flag {
    #[diesel(sql_type = Bool)]
    pub(super) present: bool,
}

pub(crate) async fn lock_recipient(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended('own-terminal:'||$1::text||':'||$2::jsonb::text,0))")
        .bind::<Text, _>(realm.as_str())
        .bind::<Jsonb, _>(serde_json::json!(actor))
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

pub(super) async fn receive(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<Option<CommittedReplicaOutcome>, PgTransactionError> {
    let event = &replica.event;
    let commit = &replica.commit;
    let (target, seal_only) = match &replica.role {
        CommittedReplicaRole::OwnLeave => (event.actor_id.clone(), false),
        CommittedReplicaRole::GovernanceTermination { target, seal_only } => {
            (arkret_wire::ActorId::account(target.clone()), *seal_only)
        }
        _ => return Ok(None),
    };
    let Some(account) = target.as_account_id() else {
        return Ok(None);
    };
    if account.station_id != replica.local_service_id {
        return Ok(None);
    }
    let fact = replica.producer_signer_fact.as_ref();
    crate::producer_signer_keys::validate_producer_fact_binding(event, commit, fact)?;
    let key = stream_key(&commit.stream_ref)?;
    let position = to_i64(commit.stream_position, "own terminal position")?;
    let envelope = serde_json::json!(event);
    let frozen = if matches!(replica.role, CommittedReplicaRole::OwnLeave) {
        let original = EventAdmissionSubmission::new(event.clone());
        let frozen = sql_query(
            "SELECT e.pk, f.terminal_outcome_json->'commit' AS accepted
        FROM authority_forward_attempts f JOIN canonical_events e ON e.pk=f.event_pk
        WHERE e.id=$1 AND e.envelope=$2 AND f.original_submission_json=$3
          AND f.peer_request_json->>'submission_kind'='authority_forward'
          AND f.peer_request_json->'event_submission'=$4
          AND f.peer_request_json->'producer_device_evidence' IS NOT NULL FOR SHARE OF f",
        )
        .bind::<Binary, _>(
            ids::parse_event_id(event.event_id.as_str())
                .ok_or_else(|| invalid("invalid terminal Event id"))?
                .to_vec(),
        )
        .bind::<Jsonb, _>(&envelope)
        .bind::<Jsonb, _>(serde_json::json!(SelfAuthoritySubmitRequestBody::Event(
            original.clone()
        )))
        .bind::<Jsonb, _>(serde_json::json!(original))
        .get_result::<Frozen>(conn)
        .await
        .optional()?;
        let Some(frozen) = frozen else {
            return Ok(None);
        };
        Some(frozen)
    } else {
        None
    };
    let commit_json = serde_json::json!(commit);
    if frozen
        .as_ref()
        .and_then(|f| f.accepted.as_ref())
        .is_some_and(|v| v != &commit_json)
    {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "accepted forward differs from terminal original",
        ));
    }
    let anchor = locked_anchor(conn, &key).await?;
    let account_json = serde_json::json!(account);
    let pending = anchor
        .as_ref()
        .filter(|a| a.anchor_commit_id.is_none() && a.member_account_id == account_json);
    let pending_id = pending.and_then(|a| a.join_commit_json["commit_id"].as_str());
    let unanchored = anchor
        .as_ref()
        .is_some_and(|a| a.anchor_commit_id.is_none());
    if !unanchored
        && (crate::account_stream_scan::peer_has_independent_interval(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &replica.local_service_id,
            commit.stream_position,
            pending_id,
        )
        .await?
            || hosted_member_basis(
                conn,
                &commit.stream_ref,
                &replica.local_service_id,
                true,
                pending.map(|_| &target),
                position,
            )
            .await?)
    {
        return Ok(None);
    }
    let retired = if let Some(anchor) = anchor {
        let opening: arkret_wire::StreamCommit =
            decode_json(anchor.join_commit_json, "local opening")?;
        if anchor.anchor_commit_id.is_some() {
            if opening.stream_position <= commit.stream_position && anchor.member_account_id == account_json
                && !sql_query("SELECT EXISTS(SELECT 1 FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2) AS present")
                    .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(target.to_string())
                    .get_result::<Flag>(conn).await?.present { return Ok(None); }
            None
        } else {
            if anchor.member_account_id != account_json
                && opening.stream_position < commit.stream_position
                && !seal_only
            {
                return Err(conflict(
                    ConflictCode::DependencyMissing,
                    "another hosted opening is still unanchored",
                ));
            }
            (anchor.member_account_id == account_json
                && opening.stream_position < commit.stream_position)
                .then_some(opening.commit_id)
        }
    } else {
        None
    };
    if sql_query("SELECT EXISTS (SELECT 1 FROM stream_commits WHERE stream_key=$1 AND stream_position=$2 AND commit_id=$3) AS present")
        .bind::<Text,_>(&key).bind::<BigInt,_>(position).bind::<Text,_>(commit.commit_id.as_str())
        .get_result::<Flag>(conn).await?.present { return Ok(None); }
    let conflict_at_cut = sql_query("WITH known AS (
        SELECT commit_json AS c FROM stream_commits WHERE stream_key=$1 AND stream_position BETWEEN $2-1 AND $2+1
        UNION ALL SELECT commit_json FROM own_membership_terminal_originals WHERE stream_key=$1 AND stream_position BETWEEN $2-1 AND $2+1
        UNION ALL SELECT f.terminal_outcome_json->'commit' FROM authority_forward_attempts f
          JOIN canonical_events e ON e.pk=f.event_pk WHERE e.realm_id=$5 AND f.terminal_outcome_json->'commit'->'stream_ref'=$1::text::jsonb)
        SELECT EXISTS (SELECT 1 FROM known WHERE CASE (c->>'stream_position')::bigint-$2
          WHEN 0 THEN c<>$3 WHEN -1 THEN c->>'commit_id' IS DISTINCT FROM $4
          WHEN 1 THEN c->>'previous_commit_id' IS DISTINCT FROM ($3::jsonb->>'commit_id') ELSE false END) AS present")
        .bind::<Text,_>(&key).bind::<BigInt,_>(position).bind::<Jsonb,_>(&commit_json)
        .bind::<Nullable<Text>,_>(commit.previous_commit_ref.as_ref().map(|id|id.as_str()))
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).get_result::<Flag>(conn).await?.present;
    if conflict_at_cut {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "terminal original conflicts with held stream evidence",
        ));
    }
    let member = target.to_string();
    let fact_json = serde_json::json!(fact);
    lock_recipient(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &target,
    )
    .await?;
    let inserted = sql_query("INSERT INTO own_membership_terminal_originals
        (realm_id,stream_key,stream_position,member_id,event_pk,event_json,commit_id,commit_json,producer_signer_fact,retired_join_commit_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(&key).bind::<BigInt,_>(position)
        .bind::<Text,_>(&member).bind::<Nullable<BigInt>,_>(frozen.as_ref().map(|f|f.pk)).bind::<Jsonb,_>(&envelope)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<Jsonb,_>(&commit_json).bind::<Jsonb,_>(&fact_json)
        .bind::<Nullable<Text>,_>(retired.as_ref().map(|j|j.as_str())).execute(conn).await?;
    if inserted == 0 {
        if !sql_query("SELECT EXISTS (SELECT 1 FROM own_membership_terminal_originals WHERE commit_id=$1 AND event_json=$2 AND commit_json=$3 AND producer_signer_fact=$4) AS present")
            .bind::<Text,_>(commit.commit_id.as_str()).bind::<Jsonb,_>(&envelope).bind::<Jsonb,_>(&commit_json).bind::<Jsonb,_>(&fact_json)
            .get_result::<Flag>(conn).await?.present { return Err(conflict(ConflictCode::DuplicateConflict,"terminal original differs")); }
        return Ok(Some(
            if matches!(
                replica.role,
                CommittedReplicaRole::GovernanceTermination { .. }
            ) {
                CommittedReplicaOutcome::Stored
            } else {
                CommittedReplicaOutcome::Duplicate
            },
        ));
    }
    revoke_pending(
        conn,
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
        &target,
    )
    .await?;
    if let Some(join) = retired {
        sql_query("DELETE FROM replica_stream_anchors WHERE stream_key=$1 AND join_commit_id=$2 AND anchor_commit_id IS NULL")
            .bind::<Text,_>(&key).bind::<Text,_>(join.as_str()).execute(conn).await?;
        sql_query("DELETE FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND current_commit_id=$3")
            .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(&member).bind::<Text,_>(join.as_str()).execute(conn).await?;
    }
    Ok(Some(CommittedReplicaOutcome::Stored))
}

pub(super) async fn revoke_pending(
    conn: &mut AsyncPgConnection,
    realm: &str,
    target: &arkret_wire::ActorId,
) -> Result<(), PgTransactionError> {
    sql_query("UPDATE mls_welcome_deliveries w SET state='invalidated' WHERE w.realm_id=$1 AND w.state IN ('queued','deferred')
        AND (w.delivery_json->'recipient_actor_id'=$2 OR (w.recipient_endpoint_kind='agent_runtime'
        AND EXISTS(SELECT 1 FROM agent_principals a WHERE a.id=w.recipient
        AND a.controller_principal_id=$2#>>'{account_id,principal_id}'
        AND w.delivery_json#>>'{recipient_actor_id,account_id,station_id}'=$2#>>'{account_id,station_id}')))
        AND own_terminal_covers_commit(w.commit_event_pk,$2)")
        .bind::<Text,_>(realm).bind::<Jsonb,_>(serde_json::json!(target)).execute(conn).await?;
    sql_query(
        "DELETE FROM mls_first_leaf_consents p USING stream_commits j
        WHERE p.realm_id=$1 AND j.commit_id=p.join_commit_id
          AND p.target_member_id=$2 AND own_terminal_covers_commit(j.event_pk,$3)",
    )
    .bind::<Text, _>(realm)
    .bind::<Text, _>(target.to_string())
    .bind::<Jsonb, _>(serde_json::json!(target))
    .execute(conn)
    .await?;
    Ok(())
}

//! Settle a governor's own scope/actor obligation under its authority writer lock.
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupPending, ContentRecoveryScopeCleanupResponseBody as Response,
    ContentRetiredScopeCleanup, ContentScopeCleanupPendingState,
};
use arkret_wire::{CommittedEventRef, DidCoreId, EventId, EventKind, ScopeRef};
use coland_storage::{
    AccountContentDeliveryGuard as _, MlsGroupCurrentRecord, PersistenceError, PersistenceResult,
    RecoveryScopeCleanupGovernor as Governor, RecoveryScopeCleanupSource as Source,
};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Binary, Jsonb, Nullable, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use super::super::content_recovery_source::original_in_scope;
use super::{history, proof, unavailable};
use crate::{AsyncPgConnection, JsonPayloadRow};

fn failure() -> PersistenceError {
    PersistenceError::Conflict(
        "failed_precondition: retirement requires loss of participation".into(),
    )
}

pub(super) fn conflict(error: horme::Error) -> PersistenceError {
    match &error {
        horme::Error::Query(diesel::result::Error::DatabaseError(_, info))
            if info.message().starts_with("duplicate_conflict:") =>
        {
            PersistenceError::Conflict(info.message().to_owned())
        }
        _ => PersistenceError::database(error),
    }
}

fn check(source: &Source, caller: &DidCoreId, governor: &Governor<'_>) -> PersistenceResult<()> {
    let now = chrono::Utc::now();
    if now >= governor.assertion_expires_at {
        return Err(unavailable("governing authority expired"));
    }
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        source,
        caller,
        governor.service,
        now,
    )
    .map_err(unavailable)
}

#[derive(diesel::QueryableByName)]
struct Observation {
    #[diesel(sql_type=Nullable<Text>)]
    observed_state: Option<String>,
    #[diesel(sql_type=Nullable<Binary>)]
    response_bytes: Option<Vec<u8>>,
}

pub(in super::super) async fn reconcile(
    pool: &crate::PgPool,
    source: &Source,
    caller: &DidCoreId,
    governor: &Governor<'_>,
) -> PersistenceResult<Response> {
    check(source, caller, governor)?;
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let conn = held.connection();
    let auth = &source.attestation;
    let entry = &auth.inventory_entry;
    let scope = &entry.effective_scope;
    let authority = crate::authority_commit::locked_authority(conn, scope.realm_id())
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| unavailable("missing authority"))?;
    if &authority.service_id != governor.service || authority.generation != governor.generation {
        return Err(unavailable("current governing tenure changed"));
    }
    crate::realm_management_archive::require_unfrozen(conn, scope.realm_id()).await?;
    let key = crate::mls_group_current_states::scope_key(scope)?;
    let group = crate::mls_group_current_states::locked_group(conn, &key)
        .await?
        .ok_or_else(|| unavailable("governor lacks accepted target group"))?;
    let native = history::read(conn, auth, &group).await?;
    check(source, caller, governor)?;
    let refs = auth
        .predecessor_authorization_event_refs
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>();
    let row=sql_query("SELECT to_jsonb(reserve_content_recovery_cleanup_intent('governor',$1,$2,$3,$4,$5,$6)) AS payload")
        .bind::<Jsonb,_>(json!(auth.replacement)).bind::<Text,_>(auth.inventory_digest.as_str())
        .bind::<Jsonb,_>(json!(entry)).bind::<Text,_>(&auth.nonce_base64url)
        .bind::<Text,_>(auth.intent_digest().map_err(unavailable)?.as_str()).bind::<Array<Text>,_>(&refs)
        .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(conflict)?;
    let intent = row
        .payload
        .as_i64()
        .ok_or_else(|| unavailable("invalid stable intent"))?;
    let hash = arkret_canonical::canonical_sha256(auth).map_err(unavailable)?;
    let bytes = arkret_canonical::canonical_json_bytes(source).map_err(unavailable)?;
    let observed=sql_query("SELECT observed_state,response_bytes FROM bind_content_recovery_cleanup_challenge($1,$2,$3,$4)")
        .bind::<BigInt,_>(intent).bind::<Text,_>(&auth.delivery_challenge_base64url)
        .bind::<Text,_>(&hash).bind::<Binary,_>(&bytes).get_result::<Observation>(&mut *conn).await.map_err(conflict)?;
    check(source, caller, governor)?;
    if let Some(state) = observed.observed_state {
        let result = if state == "failed_precondition" {
            Err(failure())
        } else {
            serde_json::from_slice(
                &observed
                    .response_bytes
                    .ok_or_else(|| unavailable("missing retained observation"))?,
            )
            .map_err(unavailable)
        };
        held.finish().await?;
        return result;
    }
    // A transient native read must not roll back the accepted minimum I; the
    // caller can use the same challenge again until it has a domain observation.
    sql_query("SAVEPOINT cleanup_effects")
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let outcome = observe(
        conn, intent, source, caller, governor, &group, &native, &key,
    )
    .await;
    let (state, response) = match outcome {
        Ok(Some(result)) => (
            if matches!(result, Response::Pending(_)) {
                "pending"
            } else {
                "retired"
            },
            Some(result),
        ),
        Ok(None) => ("failed_precondition", None),
        Err(error) => {
            sql_query("ROLLBACK TO SAVEPOINT cleanup_effects")
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            held.commit().await?;
            return Err(error);
        }
    };
    if let Err(error) = check(source, caller, governor) {
        sql_query("ROLLBACK TO SAVEPOINT cleanup_effects")
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        held.commit().await?;
        return Err(error);
    }
    let bytes = response
        .as_ref()
        .map(arkret_canonical::canonical_json_bytes)
        .transpose()
        .map_err(unavailable)?;
    sql_query("SELECT record_content_recovery_cleanup_observation($1,$2,$3,$4,$5)")
        .bind::<BigInt, _>(intent)
        .bind::<Text, _>(&auth.delivery_challenge_base64url)
        .bind::<Text, _>(&hash)
        .bind::<Text, _>(state)
        .bind::<Nullable<Binary>, _>(bytes)
        .execute(&mut *conn)
        .await
        .map_err(conflict)?;
    held.commit().await?;
    response.ok_or_else(failure)
}

fn pending() -> Option<Response> {
    Some(Response::Pending(ContentRecoveryScopeCleanupPending {
        state: ContentScopeCleanupPendingState::Pending,
    }))
}

async fn observe(
    conn: &mut AsyncPgConnection,
    intent: i64,
    source: &Source,
    caller: &DidCoreId,
    governor: &Governor<'_>,
    group: &MlsGroupCurrentRecord,
    native: &history::History,
    key: &str,
) -> PersistenceResult<Option<Response>> {
    let auth = &source.attestation;
    let entry = &auth.inventory_entry;
    let scope = &entry.effective_scope;
    let actor = &auth.replacement.actor_id;
    let record = sql_query(
        "SELECT jsonb_build_object('proof',retirement_proof,'excluded',excluded_endpoints,
        'native',retirement_evidence,'resolution',retirement_resolution) AS payload
        FROM content_recovery_scope_obligations WHERE intent_id=$1 FOR UPDATE",
    )
    .bind::<BigInt, _>(intent)
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let rekeyed=sql_query("SELECT to_jsonb(commit_id) AS payload FROM content_recovery_group_commits
        WHERE scope_key=$1 AND authorization_event_ref=$2 AND step='external' AND isolation_commit_id IS NOT NULL")
        .bind::<Text,_>(key).bind::<Text,_>(auth.replacement.authorization_event_ref.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if rekeyed.is_some() {
        return Ok(None);
    }
    if let Some(result) = record
        .as_ref()
        .and_then(|r| r.payload.get("proof"))
        .filter(|v| !v.is_null())
    {
        let cleanup: ContentRetiredScopeCleanup =
            serde_json::from_value(result.clone()).map_err(unavailable)?;
        // A retained historical key and its original native hold are required
        // even when the new delivery is signed by the same Station.
        let retained = &record.as_ref().unwrap().payload;
        if retained["native"].is_null() || retained["resolution"].is_null() {
            return Err(unavailable("incomplete original retirement"));
        }
        verify_predecessors(conn, source).await?;
        return Ok(Some(proof::deliver(auth, caller, cleanup, governor)?));
    }
    let terminal = terminal(conn, scope).await?;
    if terminal.is_none() {
        let own_pcr=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM content_recovery_episodes WHERE
            authorization_event_ref=$1 AND replacement=$2 AND pcr_cut->'stream_ref'->>'realm_id'=$3)) AS payload")
            .bind::<Text,_>(auth.replacement.authorization_event_ref.as_str()).bind::<Jsonb,_>(json!(auth.replacement))
            .bind::<Text,_>(group.realm_id.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if matches!(scope, ScopeRef::Realm { .. }) && own_pcr.payload == true
            || crate::scope_access::scope_member_in_connection(conn, &group.realm_id, scope, actor)
                .await?
        {
            return Ok(None);
        }
    }
    if record.is_none() {
        sql_query("INSERT INTO content_recovery_scope_obligations(intent_id,authorization_event_ref,scope_key,genesis_event_ref,
            first_challenge,excluded_endpoints,first_native_evidence) VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind::<BigInt,_>(intent).bind::<Text,_>(auth.replacement.authorization_event_ref.as_str()).bind::<Text,_>(key)
            .bind::<Text,_>(entry.genesis_event_ref.as_str()).bind::<Text,_>(&auth.delivery_challenge_base64url)
            .bind::<Jsonb,_>(json!(native.excluded)).bind::<Jsonb,_>(&native.evidence)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    if terminal.is_none() && native.old_leaf_present {
        return Ok(pending());
    }
    if !admissions_closed(conn, source, key).await? {
        return Ok(pending());
    }
    verify_predecessors(conn, source).await?;
    if terminal.is_none() && !removals(conn, native, key).await? {
        return Ok(pending());
    }
    let scope_cut = terminal
        .as_ref()
        .filter(|t| t.stream_ref == native.current_cut.stream_ref)
        .unwrap_or(&native.current_cut);
    let cleanup = proof::retire(
        auth,
        governor,
        scope_cut,
        &group.value.current_mls_commit_event_ref,
        group.value.epoch,
        terminal.as_ref(),
    )?;
    let evidence = json!({"history":native.evidence,"terminal":terminal,"cut":scope_cut,"excluded":native.excluded});
    sql_query("UPDATE content_recovery_scope_obligations SET retirement_proof=$2,retirement_source=$3,
        retirement_resolution=$4,retirement_evidence=$5 WHERE intent_id=$1 AND retirement_proof IS NULL")
        .bind::<BigInt,_>(intent).bind::<Jsonb,_>(json!(cleanup))
        .bind::<Binary,_>(arkret_canonical::canonical_json_bytes(source).map_err(unavailable)?)
        .bind::<Jsonb,_>(json!(governor.resolution)).bind::<Jsonb,_>(evidence)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(Some(proof::deliver(auth, caller, cleanup, governor)?))
}

async fn terminal(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
) -> PersistenceResult<Option<CommittedEventRef>> {
    // A tombstone for a collaborative Realm cannot terminate an independent personal Sidecar.
    if !matches!(scope, ScopeRef::Realm { .. }) {
        return Ok(None);
    }
    let row=sql_query("SELECT e.envelope->'event_id' AS payload FROM canonical_events e JOIN realm_commits c ON c.event_pk=e.pk
        WHERE e.state='committed' AND e.scope_ref=$1 AND c.realm_id=$2 AND e.kind='ak.realm.tombstone' ORDER BY c.stream_position LIMIT 1")
        .bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(scope.realm_id().as_str()).get_result::<JsonPayloadRow>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let id: EventId = serde_json::from_value(row.payload).map_err(unavailable)?;
    let (event, commit) = original_in_scope(conn, &id, scope).await?;
    if event.kind != EventKind::RealmTombstone {
        return Err(unavailable("inconsistent terminal original"));
    }
    Ok(Some(CommittedEventRef {
        event_id: event.event_id,
        commit_id: commit.commit_id,
        stream_ref: commit.stream_ref,
        stream_position: commit.stream_position,
    }))
}

async fn admissions_closed(
    conn: &mut AsyncPgConnection,
    source: &Source,
    key: &str,
) -> PersistenceResult<bool> {
    let auth = &source.attestation;
    let account = auth
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing subject"))?;
    let rows=sql_query("SELECT DISTINCT jsonb_build_object('source_id',source_id,'claim_request_id',claim_request_id,
        'request_digest',request_digest) AS payload FROM (
        SELECT source_id,claim_request_id,request_digest,request_body FROM keypackage_claim_sources
        UNION ALL SELECT source_id,claim_request_id,request_digest,request_body FROM ordinary_keypackage_claim_sources
        UNION ALL SELECT source_id,claim_request_id,request_digest,request_body FROM realm_keypackage_claim_sources
        ) src WHERE request_body->'effective_scope'=$1 AND (request_body->'target_account_id'=$2 OR request_body->'requester_account_id'=$2)")
        .bind::<Jsonb,_>(json!(auth.inventory_entry.effective_scope)).bind::<Jsonb,_>(json!(account))
        .get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        if super::super::recovery_inventory::claim_commits(
            conn,
            &auth.inventory_entry.effective_scope,
            &row.payload,
        )
        .await?
        .is_none()
        {
            return Ok(false);
        }
    }
    let pending=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM authority_forward_attempts f JOIN canonical_events e ON e.pk=f.event_pk
        WHERE e.scope_ref=$1 AND e.kind IN ('ak.mls.genesis','ak.mls.commit') AND
        COALESCE(NULLIF(e.envelope->'executed_by','null'::jsonb),e.envelope->'actor_id')=$2 AND e.state<>'committed'
        AND f.terminal_outcome_json IS NULL) OR EXISTS (SELECT 1 FROM mls_consumed_proposal_provenance p LEFT JOIN mls_roster_add_claims c
        USING(scope_key,commit_event_ref,consumed_proposal_ordinal) WHERE p.scope_key=$3 AND p.proposal_type=1 AND c.claim_id IS NULL)) AS payload")
        .bind::<Jsonb,_>(json!(auth.inventory_entry.effective_scope)).bind::<Jsonb,_>(json!(auth.replacement.actor_id)).bind::<Text,_>(key)
        .get_result::<JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    Ok(pending.payload == false)
}

async fn removals(
    conn: &mut AsyncPgConnection,
    history: &history::History,
    key: &str,
) -> PersistenceResult<bool> {
    // A missing leaf or expired claim is insufficient. Each formerly admitted
    // original key must have a verified consumed Remove or transition to a
    // newer key of that same leaf that was itself subsequently removed.
    for e in &history.excluded {
        let row=sql_query("WITH RECURSIVE keys(key,pos,ord) AS (SELECT $3::text,0::bigint,-1::bigint UNION
            SELECT p.target_after_signature_key,p.commit_stream_position,p.consumed_proposal_ordinal FROM keys k
            JOIN mls_consumed_proposal_provenance p ON p.scope_key=$1 AND p.proposal_type=2
            AND p.target_before_actor_id=$2 AND p.target_after_actor_id=$2 AND p.target_before_signature_key=k.key
            AND (p.commit_stream_position,p.consumed_proposal_ordinal)>(k.pos,k.ord))
            SELECT to_jsonb(EXISTS(SELECT 1 FROM keys k JOIN mls_consumed_proposal_provenance p ON p.scope_key=$1
            AND p.proposal_type=3 AND p.target_before_actor_id=$2 AND p.target_before_signature_key=k.key
            AND (p.commit_stream_position,p.consumed_proposal_ordinal)>(k.pos,k.ord))) AS payload")
            .bind::<Text,_>(key).bind::<Jsonb,_>(json!(e.actor_id)).bind::<Text,_>(&e.signature_key_base64url)
            .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if row.payload != true {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn verify_predecessors(
    conn: &mut AsyncPgConnection,
    source: &Source,
) -> PersistenceResult<()> {
    let auth = &source.attestation;
    let refs: Vec<_> = auth
        .predecessor_authorization_event_refs
        .iter()
        .map(|r| r.as_str())
        .collect();
    let rows=sql_query("SELECT jsonb_build_array(i.authorization_event_ref,o.retirement_proof,
        o.excluded_endpoints,o.retirement_evidence) AS payload FROM content_recovery_cleanup_intents i
        LEFT JOIN content_recovery_scope_obligations o ON o.intent_id=i.id WHERE i.custodian='governor' AND i.actor_id=$1
        AND i.effective_scope=$2 AND i.genesis_event_ref=$3 AND i.authorization_event_ref=ANY($4) FOR SHARE OF i")
        .bind::<Jsonb,_>(json!(auth.replacement.actor_id)).bind::<Jsonb,_>(json!(auth.inventory_entry.effective_scope))
        .bind::<Text,_>(auth.inventory_entry.genesis_event_ref.as_str()).bind::<Array<Text>,_>(&refs)
        .get_results::<JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    if rows.len() != refs.len()
        || rows
            .iter()
            .any(|r| r.payload[1].is_null() || r.payload[2].is_null() || r.payload[3].is_null())
    {
        return Err(unavailable(
            "linked predecessor needs original security coverage",
        ));
    }
    Ok(())
}

/// The group send gate uses local RFC isolation and admission facts immediately.
/// It does not wait for a former participant or the owning Station to poll.
pub(in super::super) async fn require_sendable(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    key: &str,
) -> PersistenceResult<()> {
    #[derive(diesel::QueryableByName)]
    struct Obligation {
        #[diesel(sql_type=Binary)]
        source_bytes: Vec<u8>,
        #[diesel(sql_type=Nullable<Jsonb>)]
        proof: Option<serde_json::Value>,
    }
    let rows=sql_query("SELECT c.source_bytes,o.retirement_proof AS proof FROM content_recovery_scope_obligations o
        JOIN content_recovery_cleanup_challenges c ON c.intent_id=o.intent_id AND c.challenge_base64url=o.first_challenge
        WHERE o.scope_key=$1 ORDER BY o.intent_id FOR SHARE OF o,c")
        .bind::<Text,_>(key).get_results::<Obligation>(&mut *conn).await.map_err(PersistenceError::database)?;
    if rows.is_empty() {
        return Ok(());
    }
    let denied = || coland_storage::MlsSendGateRefusal::EpochUpdateRequired.into_conflict();
    let group = crate::mls_group_current_states::locked_group(conn, key)
        .await?
        .ok_or_else(|| unavailable("missing governed group"))?;
    for row in rows {
        if row
            .proof
            .as_ref()
            .is_some_and(|p| p["state"] == "terminated")
        {
            return Err(denied());
        }
        let source: Source = serde_json::from_slice(&row.source_bytes).map_err(unavailable)?;
        if source.attestation.inventory_entry.effective_scope != *scope {
            return Err(unavailable("scope obligation conflicts with group"));
        }
        let native = history::read(conn, &source.attestation, &group).await?;
        if native.old_leaf_present
            || !admissions_closed(conn, &source, key).await?
            || !removals(conn, &native, key).await?
        {
            return Err(denied());
        }
    }
    Ok(())
}

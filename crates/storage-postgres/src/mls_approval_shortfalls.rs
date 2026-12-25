//! Private per-attempt MLS approval decisions. No canonical Event row is needed.
use arkret_wire::problem_details::Problem;
use arkret_wire::{ErrorCode, Event, ReasonCode};
use coland_storage::{MlsApprovalAttempt, PersistenceError, PersistenceResult};
use diesel::sql_types::{Bool, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

#[derive(QueryableByName)]
struct Stored {
    #[diesel(sql_type = Text)]
    event_id: String,
    #[diesel(sql_type = Text)]
    request_hash: String,
    #[diesel(sql_type = Jsonb)]
    problem: serde_json::Value,
}

fn changed() -> PersistenceError {
    PersistenceError::Conflict(
        "duplicate_conflict: MLS approval attempt changed its original".into(),
    )
}

pub(crate) async fn original(
    conn: &mut AsyncPgConnection,
    event: &Event,
    attempt: &MlsApprovalAttempt,
) -> PersistenceResult<Option<Problem>> {
    let row = sql_query(
        "SELECT event_id, request_hash, problem FROM mls_approval_shortfalls
        WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3",
    )
    .bind::<Text, _>(crate::idempotency::actor_key(event.actual_signer())?)
    .bind::<Text, _>(&attempt.operation)
    .bind::<Text, _>(&attempt.idempotency_key)
    .get_result::<Stored>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    if row.event_id != event.event_id.as_str() || row.request_hash != attempt.request_hash {
        return Err(changed());
    }
    serde_json::from_value(row.problem)
        .map(Some)
        .map_err(PersistenceError::database)
}

/// The caller holds the governing Realm row through the business savepoint and
/// the private decision. The key lock also serializes reuse across Realms.
pub(crate) async fn prepare(
    conn: &mut AsyncPgConnection,
    event: &Event,
    attempt: &MlsApprovalAttempt,
) -> PersistenceResult<Option<Problem>> {
    let actor = crate::idempotency::actor_key(event.actual_signer())?;
    crate::unit_of_work::advisory_lock(
        conn,
        format!(
            "mls-approval-attempt:{actor}:{}:{}",
            attempt.operation, attempt.idempotency_key
        ),
    )
    .await?;
    if let Some(problem) = original(conn, event, attempt).await? {
        return Ok(Some(problem));
    }
    #[derive(QueryableByName)]
    struct Conflict {
        #[diesel(sql_type = Bool)]
        changed: bool,
    }
    let conflict = sql_query("SELECT EXISTS(SELECT 1 FROM mls_approval_shortfalls
            WHERE realm_id=$1 AND event_id=$2 AND (comparison_hash<>$3 OR NOT $8))
        OR EXISTS(SELECT 1 FROM idempotency_keys
            WHERE actor_key=$4 AND operation=$5 AND idempotency_key=$6 AND request_hash<>$7) AS changed")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(event.event_id.as_str())
        .bind::<Text,_>(&attempt.comparison_hash).bind::<Text,_>(actor)
        .bind::<Text,_>(&attempt.operation).bind::<Text,_>(&attempt.idempotency_key)
        .bind::<Text,_>(&attempt.request_hash).bind::<Bool,_>(attempt.carries_approvals)
        .get_result::<Conflict>(conn).await
        .map_err(PersistenceError::database)?;
    if conflict.changed {
        return Err(changed());
    }
    Ok(None)
}

pub(crate) async fn retain(
    conn: &mut AsyncPgConnection,
    event: &Event,
    attempt: &MlsApprovalAttempt,
    error: PersistenceError,
) -> PersistenceResult<Problem> {
    let PersistenceError::Conflict(detail) = error else {
        return Err(error);
    };
    let code = ErrorCode::ClaimRequired;
    let problem = Problem::from_code(
        code.as_str(),
        detail
            .strip_prefix("approval_required: ")
            .unwrap_or(&detail),
    )
    .with_status(code.http_status())
    .with_instance(arkret_identifiers::new_prefixed_uuid7("ak:request:"))
    .with_extension(
        "reason_code",
        serde_json::json!(ReasonCode::APPROVAL_REQUIRED),
    );
    sql_query(
        "INSERT INTO mls_approval_shortfalls
        (realm_id,event_id,actor_key,operation,idempotency_key,request_hash,comparison_hash,problem)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind::<Text, _>(
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(crate::idempotency::actor_key(event.actual_signer())?)
    .bind::<Text, _>(&attempt.operation)
    .bind::<Text, _>(&attempt.idempotency_key)
    .bind::<Text, _>(&attempt.request_hash)
    .bind::<Text, _>(&attempt.comparison_hash)
    .bind::<Jsonb, _>(serde_json::to_value(&problem).map_err(PersistenceError::database)?)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(problem)
}

use arkret_models_kernel::authority_commit::{
    PeerAuthorityForwardMlsRequestBody, authority_forward_retry_bytes,
};

#[derive(QueryableByName)]
struct OriginRow {
    #[diesel(sql_type = Jsonb)]
    original_submission: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    peer_request: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    problem: serde_json::Value,
}

pub(crate) async fn forwarded_original(
    conn: &mut AsyncPgConnection,
    event: &Event,
    key: &arkret_wire::UuidV7,
) -> PersistenceResult<Option<coland_storage::ForwardMlsApprovalShortfall>> {
    let row = sql_query(
        "SELECT original_submission, peer_request, problem FROM mls_forward_approval_shortfalls
        WHERE actor_key=$1 AND idempotency_key=$2",
    )
    .bind::<Text, _>(crate::idempotency::actor_key(event.actual_signer())?)
    .bind::<Text, _>(key.as_uuid().to_string())
    .get_result::<OriginRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let original: arkret_wire::MlsCommitSubmission =
        serde_json::from_value(row.original_submission).map_err(PersistenceError::database)?;
    if &original.commit_event != event || original.idempotency_key != *key {
        return Err(changed());
    }
    Ok(Some(coland_storage::ForwardMlsApprovalShortfall {
        original,
        forward: serde_json::from_value(row.peer_request).map_err(PersistenceError::database)?,
        problem: serde_json::from_value(row.problem).map_err(PersistenceError::database)?,
    }))
}

pub(crate) async fn freeze_forwarded_problem(
    conn: &mut AsyncPgConnection,
    request: &PeerAuthorityForwardMlsRequestBody,
    problem: &Problem,
) -> PersistenceResult<()> {
    let event = &request.mls_submission.commit_event;
    let key = &request.mls_submission.idempotency_key;
    let token = crate::ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("invalid MLS Event id".into()))?;
    let stable = authority_forward_retry_bytes(request).map_err(PersistenceError::database)?;
    // Serialize against advancement of the active forwarding journal, including
    // a supplementary submission which races a late copy of the first response.
    #[derive(QueryableByName)]
    struct Active {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        event_pk: i64,
        #[diesel(sql_type = Jsonb)]
        original_submission: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        peer_request: serde_json::Value,
    }
    let active = sql_query(
        "SELECT f.event_pk, original_submission_json AS original_submission,
            peer_request_json AS peer_request FROM authority_forward_attempts f
        JOIN canonical_events e ON e.pk=f.event_pk WHERE e.id=$1 FOR UPDATE OF f",
    )
    .bind::<diesel::sql_types::Binary, _>(token.to_vec())
    .get_result::<Active>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if let Some(saved) = forwarded_original(conn, event, key).await? {
        if authority_forward_retry_bytes(&saved.forward).map_err(PersistenceError::database)?
            == stable
            && saved.problem == *problem
        {
            return Ok(());
        }
        return Err(changed());
    }
    if authority_forward_retry_bytes(&active.peer_request).map_err(PersistenceError::database)?
        != stable
    {
        return Err(changed());
    }
    sql_query("INSERT INTO mls_forward_approval_shortfalls
        (event_pk,actor_key,idempotency_key,original_submission,peer_request,problem) VALUES($1,$2,$3,$4,$5,$6)")
        .bind::<diesel::sql_types::BigInt,_>(active.event_pk)
        .bind::<Text,_>(crate::idempotency::actor_key(event.actual_signer())?)
        .bind::<Text,_>(key.as_uuid().to_string())
        .bind::<Jsonb,_>(active.original_submission).bind::<Jsonb,_>(active.peer_request)
        .bind::<Jsonb,_>(serde_json::to_value(problem).map_err(PersistenceError::database)?)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn advance_origin(
    conn: &mut AsyncPgConnection,
    predecessor: &arkret_wire::UuidV7,
    request: &PeerAuthorityForwardMlsRequestBody,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    request
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let unit = &request.mls_submission;
    if unit.idempotency_key == *predecessor
        || unit.approval_signatures.is_none()
        || unit.recovery_source.is_some()
    {
        return Err(changed());
    }
    let event = &unit.commit_event;
    let saved = forwarded_original(conn, event, predecessor)
        .await?
        .ok_or_else(changed)?;
    if saved
        .forward
        .approval_comparison_digest()
        .map_err(PersistenceError::database)?
        != request
            .approval_comparison_digest()
            .map_err(PersistenceError::database)?
    {
        return Err(changed());
    }
    if forwarded_original(conn, event, &unit.idempotency_key)
        .await?
        .is_some()
    {
        return Err(changed());
    }
    let mut next = saved.original.clone();
    next.idempotency_key = unit.idempotency_key;
    next.approval_signatures
        .clone_from(&unit.approval_signatures);
    let original = serde_json::to_value(&saved.original).map_err(PersistenceError::database)?;
    let token = crate::ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("invalid MLS Event id".into()))?;
    // A competing supplement can replace this attempt only after getting its
    // own authenticated result. Never rewrite a queued or winning attempt.
    let count = sql_query("UPDATE authority_forward_attempts SET original_submission_json=$3,
        peer_request_json=$4,terminal_outcome_json=NULL,status='forwarding',reason_code=NULL,attempted_at=$5
        WHERE event_pk=(SELECT pk FROM canonical_events WHERE id=$1)
        AND original_submission_json=$2 AND terminal_outcome_json IS NULL")
        .bind::<diesel::sql_types::Binary,_>(token.to_vec()).bind::<Jsonb,_>(original)
        .bind::<Jsonb,_>(serde_json::to_value(&next).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(serde_json::to_value(request).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Timestamptz,_>(at).execute(conn).await.map_err(PersistenceError::database)?;
    if count == 1 {
        return Ok(());
    }
    // An identical concurrent submission may already have advanced the row.
    // Compare the full frozen static body even after the other caller won.
    #[derive(QueryableByName)]
    struct Current {
        #[diesel(sql_type = Jsonb)]
        peer: serde_json::Value,
    }
    let current = sql_query(
        "SELECT peer_request_json AS peer FROM authority_forward_attempts
        WHERE event_pk=(SELECT pk FROM canonical_events WHERE id=$1)
        AND original_submission_json=$2 AND peer_request_json IS NOT NULL",
    )
    .bind::<diesel::sql_types::Binary, _>(token.to_vec())
    .bind::<Jsonb, _>(serde_json::to_value(&next).map_err(PersistenceError::database)?)
    .get_result::<Current>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let current = current.ok_or_else(changed)?;
    if authority_forward_retry_bytes(&current.peer).map_err(PersistenceError::database)?
        != authority_forward_retry_bytes(request).map_err(PersistenceError::database)?
    {
        return Err(changed());
    }
    Ok(())
}

use coland_storage::authority_ports::*;
use coland_storage::{
    AcceptedDeviceAuthorizationOutcome, AuthorityCommitTransaction, AuthorityCommitWriteOutcome,
    CurrentRealmAuthority, ForwardAttemptRecord, ForwardAttemptStatus,
    OrdinaryRealmBootstrapCommitOutcome, OrdinaryRealmBootstrapCommitUnit, PcrGenesisCommitOutcome,
    PcrGenesisCommitUnit, QueuedEventRecord, QueuedEventStatus, SelfProducerCommitGuard,
};
use diesel::sql_types::{Bool, SmallInt};
use serde::de::DeserializeOwned;

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Binary, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, Value, async_trait, ids, pg_conn, sql_query,
};
use crate::agent_current_states::lock_agent_producer_current;
use crate::capability_grant_current_states::{
    commit_capability_grant_current_state_in_connection,
    commit_realm_authority_root_current_state_in_connection,
};

mod blob_presign;
mod handoff_current;
mod handoff_replica;
pub(crate) mod membership_compensation;
mod mimi_blob_delivery;
pub(crate) mod replica;

#[derive(Clone)]
pub struct PgAuthorityCommitStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct AuthorityRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = BigInt)]
    generation: i64,
    #[diesel(sql_type = Text)]
    service_id: String,
    #[diesel(sql_type = Jsonb)]
    authority_ref: Value,
    #[diesel(sql_type = Nullable<Text>)]
    last_handoff_ref: Option<String>,
}

#[derive(QueryableByName)]
struct RealmGenerationRow {
    #[diesel(sql_type = BigInt)]
    generation: i64,
}

#[derive(QueryableByName)]
struct EventRow {
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Timestamptz)]
    received_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Nullable<Text>)]
    rejection_reason: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    commit_json: Option<Value>,
    #[diesel(sql_type = Nullable<Text>)]
    forward_status: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    forward_original_submission: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    forward_peer_request: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    forward_terminal_outcome: Option<Value>,
    #[diesel(sql_type = Nullable<Text>)]
    forward_reason_code: Option<String>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    forward_attempted_at: Option<arkret_canonical::Timestamp>,
}

#[derive(QueryableByName)]
struct EventPkRow {
    #[diesel(sql_type = BigInt)]
    event_pk: i64,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Binary)]
    canonical_bytes: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
}

#[derive(QueryableByName)]
struct CommitRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
}

#[derive(QueryableByName)]
struct OrdinaryBootstrapUnitRow {
    #[diesel(sql_type = Text)]
    idempotency_key: String,
    #[diesel(sql_type = Binary)]
    exact_request_body: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    commits_json: Value,
}

#[derive(QueryableByName)]
struct PcrGenesisUnitRow {
    #[diesel(sql_type = Text)]
    registration_evidence_digest: String,
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    idempotency_key: String,
    #[diesel(sql_type = Binary)]
    exact_request_body: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    result_json: Value,
}

#[derive(QueryableByName)]
struct HeadRow {
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Text)]
    commit_id: String,
}

#[derive(QueryableByName)]
struct HeadWithTimeRow {
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = Timestamptz)]
    committed_at: arkret_canonical::Timestamp,
}

pub(crate) async fn clamp_stream_committed_at_in_connection(
    conn: &mut AsyncPgConnection,
    stream_ref: &arkret_wire::StreamRef,
    requested_at: arkret_canonical::Timestamp,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    #[derive(QueryableByName)]
    struct CommittedAtRow {
        #[diesel(sql_type = Timestamptz)]
        committed_at: arkret_canonical::Timestamp,
    }
    let key = stream_key(stream_ref)?;
    let previous = sql_query(
        "SELECT committed_at FROM stream_commits \
         WHERE stream_key = $1 ORDER BY stream_position DESC LIMIT 1 FOR UPDATE",
    )
    .bind::<Text, _>(key)
    .get_result::<CommittedAtRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(|row| row.committed_at);
    coland_storage::clamp_monotonic_committed_at(requested_at, previous)
}

#[derive(QueryableByName)]
struct SnapshotCurrentRow {
    #[diesel(sql_type = Text)]
    selector_kind: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    selector_subject: Option<Value>,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Nullable<Jsonb>)]
    source_stream_ref: Option<Value>,
}

#[derive(QueryableByName)]
struct MimiRoomBindingStorageRow {
    #[diesel(sql_type = Text)]
    mimi_room_uri: String,
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Text)]
    current_event_id: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    source_stream_ref: Option<Value>,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn decode_mimi_room_binding_current(
    row: MimiRoomBindingStorageRow,
) -> PersistenceResult<coland_storage::MimiRoomBindingCurrentRecord> {
    let selector = arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingSelector {
        kind: arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingSelectorKind::MimiRoomBinding,
        mimi_room_uri: arkret_wire::MimiRoomUri::new(row.mimi_room_uri)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?,
    };
    let realm_id: arkret_wire::RealmId =
        decode_text(row.realm_id.clone(), "MIMI current Realm id")?;
    let expected_stream = arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let source: arkret_wire::StreamRef = decode_json(
        row.source_stream_ref
            .ok_or_else(|| invalid("MIMI current has no covering Commit"))?,
        "MIMI current source stream",
    )?;
    if source != expected_stream {
        return Err(invalid("MIMI current belongs to another stream"));
    }
    let current = arkret_models_collaboration::events_payloads::mimi::CurrentMimiRoomBinding {
        selector,
        revision: arkret_wire::CurrentRevision {
            commit_id: decode_text(row.current_commit_id, "MIMI current StreamCommit id")?,
            stream_position: to_u64(row.current_stream_position, "MIMI current stream position")?,
        },
        value: decode_json(row.value, "MIMI current binding payload")?,
    };
    current
        .validate()
        .map_err(|error| PersistenceError::Internal(error.to_string()))?;
    Ok(coland_storage::MimiRoomBindingCurrentRecord {
        current,
        source_event_id: decode_text(row.current_event_id, "MIMI current source Event id")?,
        realm_id,
    })
}

fn invalid_mimi_migration() -> PersistenceError {
    PersistenceError::Conflict(
        coland_storage::ConflictCode::MimiRoomBindingMigrationProofInvalid.to_string(),
    )
}

fn mimi_migration_topology_matches(left: &Value, right: &Value) -> bool {
    [
        "hub_provider_id",
        "follower_provider_ids",
        "local_provider_role",
        "mls_group_id",
    ]
    .iter()
    .all(|field| left.get(*field) == right.get(*field))
}

async fn verify_mimi_migration_in_connection(
    conn: &mut AsyncPgConnection,
    payload: &arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingPayload,
    value: &Value,
    previous: &MimiRoomBindingStorageRow,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingMigrationOutcome;

    let proof = payload
        .migration_proof
        .as_ref()
        .ok_or_else(invalid_mimi_migration)?;
    let outcome = payload
        .migration_outcome
        .ok_or_else(invalid_mimi_migration)?;
    if previous.current_event_id != proof.migrating_event_id.as_str()
        || previous.current_commit_id != proof.migrating_commit_id.as_str()
        || previous.realm_id != payload.binding_scope.realm_id.as_str()
    {
        return Err(invalid_mimi_migration());
    }
    let migrating_row = sql_query(
        "SELECT c.commit_json, e.envelope FROM stream_commits c \
         JOIN canonical_events e ON e.pk=c.event_pk WHERE c.commit_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(proof.migrating_commit_id.as_str())
    .get_result::<CommitStreamRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(invalid_mimi_migration)?;
    let migrating_commit: arkret_wire::StreamCommit =
        decode_json(migrating_row.commit_json, "MIMI migrating StreamCommit")?;
    let migrating_event: arkret_wire::Event =
        decode_json(migrating_row.envelope, "MIMI migrating Event")?;
    if migrating_commit.commit_id != proof.migrating_commit_id
        || migrating_commit.event_ref != proof.migrating_event_id
        || migrating_event.event_id != proof.migrating_event_id
        || migrating_event.kind != arkret_wire::EventKind::MimiRoomBinding
        || *migrating_commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != payload.binding_scope.realm_id
        || migrating_event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != payload.binding_scope.realm_id
        || migrating_commit.stream_position
            != u64::try_from(previous.current_stream_position)
                .map_err(|_| invalid_mimi_migration())?
    {
        return Err(invalid_mimi_migration());
    }
    let migrating_value =
        serde_json::to_value(&migrating_event.payload).map_err(PersistenceError::database)?;
    if migrating_value != previous.value
        || migrating_value.get("status").and_then(Value::as_str) != Some("migrating")
    {
        return Err(invalid_mimi_migration());
    }
    let prior_row = sql_query(
        "SELECT c.commit_json, e.envelope FROM stream_commits c \
         JOIN canonical_events e ON e.pk=c.event_pk \
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position<$3 \
           AND e.envelope->>'kind'='ak.mimi.room_binding' \
           AND e.envelope->'payload'->>'mimi_room_uri'=$4 \
         ORDER BY c.stream_position DESC LIMIT 1 FOR UPDATE",
    )
    .bind::<Text, _>(payload.binding_scope.realm_id.as_str())
    .bind::<Jsonb, _>(
        serde_json::to_value(&migrating_commit.stream_ref).map_err(PersistenceError::database)?,
    )
    .bind::<BigInt, _>(previous.current_stream_position)
    .bind::<Text, _>(payload.mimi_room_uri.as_str())
    .get_result::<CommitStreamRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(invalid_mimi_migration)?;
    let prior_commit: arkret_wire::StreamCommit =
        decode_json(prior_row.commit_json, "MIMI previous accepted StreamCommit")?;
    let prior_event: arkret_wire::Event =
        decode_json(prior_row.envelope, "MIMI previous accepted Event")?;
    if prior_commit.commit_id != proof.previous_accepted_commit_id
        || prior_commit.event_ref != proof.previous_accepted_event_id
        || prior_event.event_id != proof.previous_accepted_event_id
        || prior_event.kind != arkret_wire::EventKind::MimiRoomBinding
        || *prior_commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != payload.binding_scope.realm_id
        || prior_event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != payload.binding_scope.realm_id
        || prior_commit.stream_ref != migrating_commit.stream_ref
    {
        return Err(invalid_mimi_migration());
    }
    let prior_value =
        serde_json::to_value(&prior_event.payload).map_err(PersistenceError::database)?;
    if prior_value.get("status").and_then(Value::as_str) != Some("accepted") {
        return Err(invalid_mimi_migration());
    }
    for state in [&prior_value, &migrating_value] {
        for field in ["profile", "mimi_room_uri", "binding_scope"] {
            if state.get(field) != value.get(field) {
                return Err(invalid_mimi_migration());
            }
        }
    }
    let expected_topology = match outcome {
        MimiRoomBindingMigrationOutcome::Completed => &migrating_value,
        MimiRoomBindingMigrationOutcome::RolledBack => &prior_value,
    };
    if !mimi_migration_topology_matches(value, expected_topology) {
        return Err(invalid_mimi_migration());
    }
    if let Some(group_id) = payload.mls_group_id.as_ref() {
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: payload.binding_scope.realm_id.clone(),
        };
        let key = crate::mls_group_current_states::scope_key(&scope)?;
        let current = crate::mls_group_current_states::locked_group(conn, &key)
            .await?
            .ok_or_else(invalid_mimi_migration)?;
        let derived = scope
            .canonical_mls_group_id()
            .map_err(|_| invalid_mimi_migration())?;
        if current.value.effective_scope != scope || group_id.as_str() != derived.as_str() {
            return Err(invalid_mimi_migration());
        }
        // This tracker was installed only after RFC 9420 GroupInfo/tree or
        // Commit verification. Lock that accepted state in this transaction.
        let tracker = arkret_mls::MlsPublicGroupTracker::restore(
            &current.public_state,
            derived.as_str(),
            current.value.epoch,
        )
        .map_err(|_| invalid_mimi_migration())?;
        let binding = tracker
            .governance_binding()
            .map_err(|_| invalid_mimi_migration())?;
        if tracker.group_id() != derived.as_str()
            || binding.effective_scope() != &scope
            || binding.next_epoch() != current.value.epoch
        {
            return Err(invalid_mimi_migration());
        }
    }
    Ok(())
}

pub(crate) async fn commit_mimi_room_binding_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != arkret_wire::EventKind::MimiRoomBinding {
        return Ok(());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    let value = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let payload: arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingPayload =
        decode_json(value.clone(), "MIMI room binding Event payload")?;
    payload.validate_shape().map_err(invalid)?;
    if payload.binding_scope.realm_id != event_realm_id {
        return Err(PersistenceError::SchemaViolation(
            "MIMI room binding Realm does not match its Event".to_owned(),
        ));
    }
    let room_uri = payload.mimi_room_uri.as_str();
    let previous = sql_query(
        "SELECT b.mimi_room_uri,b.realm_id,b.current_commit_id,b.current_stream_position,b.current_event_id,b.value,c.stream_ref AS source_stream_ref \
         FROM mimi_room_binding_current_states b LEFT JOIN stream_commits c \
         ON c.commit_id=b.current_commit_id AND c.realm_id=b.realm_id \
         AND c.stream_position=b.current_stream_position AND c.commit_json->>'event_id'=b.current_event_id \
         WHERE b.mimi_room_uri=$1 FOR UPDATE OF b",
    )
    .bind::<Text, _>(room_uri)
    .get_result::<MimiRoomBindingStorageRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let expected_status = previous
        .as_ref()
        .and_then(|row| row.value.get("status"))
        .and_then(Value::as_str);
    let next_status = value.get("status").and_then(Value::as_str);
    let allowed = matches!(
        (expected_status, next_status),
        (None, Some("proposed" | "accepted"))
            | (Some("proposed"), Some("accepted" | "revoked"))
            | (Some("accepted"), Some("migrating" | "revoked"))
            | (Some("migrating"), Some("accepted"))
            | (Some("migrating"), Some("revoked"))
    );
    if !allowed {
        return Err(PersistenceError::SchemaViolation(
            "mimi_room_binding_status_transition_invalid".to_owned(),
        ));
    }
    if expected_status == Some("migrating") && next_status == Some("accepted") {
        verify_mimi_migration_in_connection(
            conn,
            &payload,
            &value,
            previous.as_ref().ok_or_else(invalid_mimi_migration)?,
        )
        .await?;
    } else if payload.migration_outcome.is_some() || payload.migration_proof.is_some() {
        return Err(invalid_mimi_migration());
    }
    let stream_position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::SchemaViolation("MIMI current stream position exceeds i64".to_owned())
    })?;
    sql_query(
        "INSERT INTO mimi_room_binding_current_states \
         (mimi_room_uri,realm_id,current_commit_id,current_stream_position,current_event_id,value,updated_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7) \
         ON CONFLICT (mimi_room_uri) DO UPDATE SET \
           realm_id=EXCLUDED.realm_id,current_commit_id=EXCLUDED.current_commit_id, \
           current_stream_position=EXCLUDED.current_stream_position, \
           current_event_id=EXCLUDED.current_event_id,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(room_uri)
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(stream_position)
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

/// The head of every commit stream of one Realm, as a loose index scan.
/// Bytewise stream ordering matches `stream_commits_realm_stream_head_idx`.
/// It cannot be supplied by the global stream-position index with a Realm
/// filter, which can walk unrelated history before finding a stream.
pub(crate) const REALM_STREAM_HEADS_SQL: &str = "\
    WITH RECURSIVE stream_keys AS ( \
    (SELECT stream_key COLLATE \"C\" AS stream_key FROM stream_commits \
    WHERE realm_id=$1 AND stream_key COLLATE \"C\" >= '' COLLATE \"C\" \
    ORDER BY stream_key COLLATE \"C\" LIMIT 1) \
    UNION ALL \
    SELECT (SELECT next_row.stream_key COLLATE \"C\" FROM stream_commits next_row \
    WHERE next_row.realm_id=$1 AND next_row.stream_key COLLATE \"C\" > stream_keys.stream_key \
    ORDER BY next_row.stream_key COLLATE \"C\" LIMIT 1) \
    FROM stream_keys WHERE stream_keys.stream_key IS NOT NULL \
    ) \
    SELECT head.stream_ref,head.stream_position,head.commit_id \
    FROM stream_keys CROSS JOIN LATERAL ( \
    SELECT stream_ref,stream_position,commit_id FROM stream_commits \
    WHERE realm_id=$1 AND stream_key COLLATE \"C\"=stream_keys.stream_key \
    ORDER BY stream_position DESC LIMIT 1 \
    ) head WHERE stream_keys.stream_key IS NOT NULL";

#[derive(QueryableByName)]
struct SnapshotRow {
    #[diesel(sql_type = Jsonb)]
    snapshot_json: Value,
}

#[derive(QueryableByName)]
struct HandoffRow {
    #[diesel(sql_type = Jsonb)]
    handoff_json: Value,
}

#[derive(QueryableByName)]
struct CommitStreamRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
}

#[derive(QueryableByName)]
struct StreamPageRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
    #[diesel(sql_type = Nullable<Jsonb>)]
    envelope: Option<Value>,
}

#[derive(QueryableByName)]
struct PresenceRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}

fn forward_original_conflict(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("duplicate_conflict: {detail}"))
}

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.to_string())
}

/// The Snapshot ref names its complete canonical identity body, never its
/// signature digest. Cryptographic authority verification remains separate.
pub(crate) fn verify_snapshot_content_id(
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> PersistenceResult<()> {
    let body = arkret_canonical::canonical::unsigned_value(snapshot, &["snapshot_id", "signature"])
        .map_err(invalid)?;
    let expected = arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).map_err(invalid)?,
    ));
    if snapshot.snapshot_id != expected {
        return Err(invalid(
            "handoff snapshot canonical content address mismatch",
        ));
    }
    Ok(())
}

fn require_exact_commit_replay(
    existing_commit: &Value,
    candidate_commit: &Value,
) -> PersistenceResult<()> {
    if existing_commit == candidate_commit {
        return Ok(());
    }
    Err(PersistenceError::Conflict(
        "duplicate_conflict: Event already has a different StreamCommit".into(),
    ))
}

/// Recognize a durable replay without bypassing the normal authority writer.
/// The caller holds the Realm authorization lock; only a complete accepted
/// Event and Commit witness can replace a current-state successor check.
pub(crate) async fn is_exact_accepted_event_replay(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct AcceptedReplay {
        #[diesel(sql_type = Binary)]
        canonical_bytes: Vec<u8>,
        #[diesel(sql_type = Jsonb)]
        envelope: Value,
        #[diesel(sql_type = Jsonb)]
        commit_json: Value,
    }
    let existing = sql_query(
        "SELECT e.canonical_bytes,e.envelope,c.commit_json FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.id=$1 AND e.state='committed'",
    )
    .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
    .get_result::<AcceptedReplay>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(existing) = existing else {
        return Ok(false);
    };
    let canonical_bytes =
        arkret_canonical::canonical_json_bytes(&event.digest_payload().map_err(invalid)?)
            .map_err(PersistenceError::database)?;
    if existing.canonical_bytes != canonical_bytes
        || existing.envelope != serde_json::to_value(event).map_err(PersistenceError::database)?
    {
        return Err(PersistenceError::Conflict("event_hash_collision".into()));
    }
    require_exact_commit_replay(
        &existing.commit_json,
        &serde_json::to_value(commit).map_err(PersistenceError::database)?,
    )?;
    Ok(true)
}

fn decode_json<T: DeserializeOwned>(value: Value, what: &str) -> PersistenceResult<T> {
    serde_json::from_value(value)
        .map_err(|error| PersistenceError::Internal(format!("stored {what} is invalid: {error}")))
}

fn decode_text<T: DeserializeOwned>(value: String, what: &str) -> PersistenceResult<T> {
    decode_json(Value::String(value), what)
}

fn to_i64(value: u64, what: &str) -> PersistenceResult<i64> {
    i64::try_from(value).map_err(|_| invalid(format!("{what} exceeds PostgreSQL bigint")))
}

fn to_u64(value: i64, what: &str) -> PersistenceResult<u64> {
    u64::try_from(value)
        .map_err(|_| PersistenceError::Internal(format!("stored {what} is negative")))
}

pub(crate) fn stream_key(stream_ref: &arkret_wire::StreamRef) -> PersistenceResult<String> {
    String::from_utf8(
        arkret_canonical::canonical_json_bytes(stream_ref).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)
}

/// The oldest retained Commit of one stream.
pub(crate) const STREAM_FLOOR_SQL: &str = "SELECT commit_json FROM stream_commits \
     WHERE stream_key = $1 ORDER BY stream_position ASC LIMIT 1";
/// One keyset page toward newer Commits. A member Station's chain node has
/// no Event and is read as its Commit alone.
pub(crate) const STREAM_PAGE_AFTER_SQL: &str = "SELECT c.commit_json, e.envelope \
     FROM stream_commits c LEFT JOIN canonical_events e ON e.pk = c.event_pk \
     WHERE c.stream_key = $1 AND c.stream_position > $2 \
     ORDER BY c.stream_position ASC LIMIT $3";
/// One keyset page toward older Commits.
pub(crate) const STREAM_PAGE_BEFORE_SQL: &str = "SELECT c.commit_json, e.envelope \
     FROM stream_commits c LEFT JOIN canonical_events e ON e.pk = c.event_pk \
     WHERE c.stream_key = $1 AND c.stream_position < $2 \
     ORDER BY c.stream_position DESC LIMIT $3";
/// The newest page of one stream.
pub(crate) const STREAM_PAGE_NEWEST_SQL: &str = "SELECT c.commit_json, e.envelope \
     FROM stream_commits c LEFT JOIN canonical_events e ON e.pk = c.event_pk \
     WHERE c.stream_key = $1 ORDER BY c.stream_position DESC LIMIT $2";

/// One physical keyset page of a single commit stream on the caller's
/// connection (and therefore its read cut). This is not an authorization
/// decision; public callers go through the Account-scoped scan.
pub(crate) async fn stream_page_in_connection(
    conn: &mut AsyncPgConnection,
    request: &arkret_wire::StreamScanRequestBody,
) -> PersistenceResult<arkret_wire::StreamScanResponseBody> {
    request.validate().map_err(invalid)?;
    let key = stream_key(&request.stream_ref)?;
    let floor = sql_query(STREAM_FLOOR_SQL)
        .bind::<Text, _>(&key)
        .get_result::<CommitRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
    let readable_floor = floor
        .map(|row| {
            let commit: arkret_wire::StreamCommit =
                decode_json(row.commit_json, "first StreamCommit")?;
            if commit.stream_position != 0 {
                return Err(invalid("stored stream has no genesis StreamCommit"));
            }
            Ok(arkret_wire::ReadableFloor {
                oldest_position: 0,
                floor_commit_id: commit.commit_id,
                floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
            })
        })
        .transpose()?;
    stream_page_above_floor_in_connection(conn, request, readable_floor).await
}

/// One keyset page of a single commit stream bounded below by `floor`: no
/// Commit under `floor.oldest_position` is returned, and a page that stops
/// at the floor is not reported as truncated (`service-http-binding.md`
/// §3.1). The floor itself is the caller's decision; `None` means the stream
/// has no Commit yet.
pub(crate) async fn stream_page_above_floor_in_connection(
    conn: &mut AsyncPgConnection,
    request: &arkret_wire::StreamScanRequestBody,
    readable_floor: Option<arkret_wire::ReadableFloor>,
) -> PersistenceResult<arkret_wire::StreamScanResponseBody> {
    request.validate().map_err(invalid)?;
    let key = stream_key(&request.stream_ref)?;
    let limit = i64::from(request.limit) + 1;
    let lowest = readable_floor
        .as_ref()
        .map(|floor| to_i64(floor.oldest_position, "readable floor"))
        .transpose()?
        .unwrap_or(0);
    let rows = match request.direction {
        arkret_wire::StreamScanDirection::After(after) => {
            let after = after
                .map(|position| to_i64(position, "stream cursor"))
                .transpose()?
                .unwrap_or(-1)
                .max(lowest - 1);
            sql_query(STREAM_PAGE_AFTER_SQL)
                .bind::<Text, _>(&key)
                .bind::<BigInt, _>(after)
                .bind::<BigInt, _>(limit)
                .load::<StreamPageRow>(&mut *conn)
                .await
        }
        arkret_wire::StreamScanDirection::Before(Some(before)) => {
            let before = to_i64(before, "stream cursor")?;
            sql_query(STREAM_PAGE_BEFORE_SQL)
                .bind::<Text, _>(&key)
                .bind::<BigInt, _>(before)
                .bind::<BigInt, _>(limit)
                .load::<StreamPageRow>(&mut *conn)
                .await
        }
        arkret_wire::StreamScanDirection::Before(None) => {
            sql_query(STREAM_PAGE_NEWEST_SQL)
                .bind::<Text, _>(&key)
                .bind::<BigInt, _>(limit)
                .load::<StreamPageRow>(&mut *conn)
                .await
        }
    }
    .map_err(PersistenceError::database)?;
    let committed_events = rows
        .into_iter()
        .map(|row| {
            let commit = decode_json(row.commit_json, "StreamCommit")?;
            Ok(match row.envelope {
                Some(envelope) => {
                    arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
                        commit,
                        event: decode_json(envelope, "committed Event")?,
                    })
                }
                None => arkret_wire::CommittedEventView::Withheld(
                    arkret_wire::CommittedEventWithheldView {
                        commit,
                        event_disclosure: arkret_wire::EventDisclosure {
                            status: arkret_wire::EventDisclosureStatus::Withheld,
                        },
                    },
                ),
            })
        })
        .collect::<PersistenceResult<Vec<_>>>()?
        .into_iter()
        .filter(|item| {
            readable_floor
                .as_ref()
                .is_none_or(|floor| item.commit().stream_position >= floor.oldest_position)
        })
        .collect::<Vec<_>>();
    // Rows are ordered away from the cursor, so dropping those under the
    // floor keeps the page contiguous; one row beyond `limit` inside the
    // interval is what makes the page truncated.
    let truncated = committed_events.len() > usize::from(request.limit);
    let committed_events = committed_events
        .into_iter()
        .take(usize::from(request.limit))
        .collect::<Vec<_>>();
    let outcome = arkret_wire::StreamScanResponseBody {
        endpoint_auth_bundles: crate::endpoint_authority::stream_bundles(conn, &committed_events)
            .await?,
        committed_events,
        readable_floor,
        truncated,
    };
    outcome.validate_for_request(request).map_err(invalid)?;
    Ok(outcome)
}

fn authority_from_row(row: AuthorityRow) -> PersistenceResult<CurrentRealmAuthority> {
    Ok(CurrentRealmAuthority {
        realm_id: decode_text(row.realm_id, "authority Realm id")?,
        generation: to_u64(row.generation, "authority generation")?,
        service_id: decode_text(row.service_id, "authority service id")?,
        authority_ref: decode_json(row.authority_ref, "authority reference")?,
        last_handoff_ref: row
            .last_handoff_ref
            .map(|value| decode_text(value, "authority handoff id"))
            .transpose()?,
    })
}

// Keep the covering-Commit lookup parameterized per current row. Flattening
// this into a hash join can read the Realm's entire immutable history just
// to materialize a small current cut. LIMIT 1 preserves the unique-id lookup
// and the LEFT JOIN still exposes missing provenance as NULL for validation.
pub(crate) const SNAPSHOT_CURRENT_SQL: &str = "SELECT result.*, \
         CASE WHEN result.selector_kind='message_reactions' THEN ( \
           SELECT r.source_stream_ref FROM message_reactions_current_states r \
           WHERE r.realm_id=$1 AND r.target_ref=(result.selector_subject #>> '{}') \
             AND to_jsonb(r.target_ref)=result.selector_subject \
             AND r.current_commit_id=result.current_commit_id \
             AND r.current_stream_position=result.current_stream_position AND r.value=result.value \
         ) ELSE covering.stream_ref END AS source_stream_ref FROM ( \
         SELECT state_family AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_bootstrap_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'scope_read_receipt_policy'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM scope_read_receipt_policy_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_authority_root'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, \
                jsonb_build_object('controller_actor_id',controller_actor_id, \
                    'controller_epoch',controller_epoch,'authority_generation',authority_generation::text, \
                    'authority_event_id',authority_event_ref) AS value \
           FROM realm_authority_root_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_policy_bundle'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_policy_bundle_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'schema_definition'::text AS selector_kind, to_jsonb(schema_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM schema_definition_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'pin'::text AS selector_kind, pin_scope AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM pin_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'policy'::text AS selector_kind, to_jsonb(policy_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM policy_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'actor_profile'::text AS selector_kind, to_jsonb(actor_profile_id) AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM actor_profile_current_states WHERE realm_id=$1 \
             AND EXISTS(SELECT 1 FROM realm_bootstrap_current_states g WHERE g.realm_id=$1 AND g.state_family='realm_genesis' AND g.value->>'purpose'='collaboration') \
         UNION ALL \
         SELECT 'member_state'::text AS selector_kind, member_id::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM member_state_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'direct_conversation_binding'::text AS selector_kind, to_jsonb(pair_key) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM direct_conversation_binding_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'applet_registration'::text AS selector_kind, jsonb_build_object('kind','applet_registration','applet_id',applet_id,'service_id',service_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM applet_registration_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'member_identity_updates'::text AS selector_kind, \
                jsonb_build_object('kind','member_identity_updates','member_actor_id',member_id::jsonb,'segment',segment) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM member_identity_updates_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'policy_action'::text AS selector_kind, \
                CASE subject_kind WHEN 'realm_action' THEN jsonb_build_object('kind','policy_action','target_kind','realm_action','action_id',subject_id) \
                  ELSE jsonb_build_object('kind','policy_action','target_kind','policy_ref','policy_id',subject_id,'action',action_key) END AS selector_subject, \
                current_commit_id,current_stream_position,value FROM policy_action_current_states WHERE realm_id=$1 \
         UNION ALL \
         SELECT 'call_state'::text AS selector_kind, to_jsonb(call_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM call_state_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT selector->>'kind' AS selector_kind,selector AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM call_component_current_states WHERE realm_id=$1 \
         UNION ALL \
         SELECT 'realm_media_service'::text AS selector_kind,NULL::jsonb AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM realm_media_service_current_states WHERE realm_id=$1 \
         UNION ALL \
         SELECT 'strand'::text AS selector_kind, to_jsonb(strand_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM strand_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'calendar_schedule_source'::text AS selector_kind, to_jsonb(strand_id) AS selector_subject, \
                current_commit_id,current_stream_position,calendar_schedule_source_value AS value \
           FROM strand_current_states WHERE realm_id=$1 AND calendar_schedule_source_value IS NOT NULL \
         UNION ALL \
         SELECT 'rsvp'::text AS selector_kind, \
                jsonb_build_object('kind','rsvp','event_strand_id',event_ref, \
                    'occurrence',occurrence,'responder_actor_id',responder_actor_id) AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM rsvp_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'strand_watch'::text AS selector_kind, \
                jsonb_build_object('kind','strand_watch','strand_id',strand_id,'watcher_actor_id',watcher_actor_id::jsonb) AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM strand_watch_current_states WHERE realm_id=$1 \
         UNION ALL \
         SELECT 'strand_position'::text AS selector_kind, \
                jsonb_build_object('kind','strand_position','board_space_id',board_space_id,'strand_id',strand_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM strand_position_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'space'::text AS selector_kind, to_jsonb(space_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM space_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'space_parent'::text AS selector_kind, to_jsonb(space_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM space_parent_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_set_default_strand'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_set_default_strand_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'mls_group'::text AS selector_kind, value->'effective_scope' AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM mls_group_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'moderation_state'::text AS selector_kind, to_jsonb(target_ref) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM moderation_state_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'object_redaction'::text AS selector_kind, to_jsonb(target_ref) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM object_redaction_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'message_reactions'::text AS selector_kind, to_jsonb(target_ref) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM message_reactions_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT state_kind AS selector_kind, \
                CASE WHEN state_kind='realm_invite_link_use' THEN \
                   jsonb_build_object('kind',state_kind,'realm_invite_link_id',realm_invite_link_id,'subject_account_id',subject_account_id::jsonb) \
                 ELSE jsonb_build_object('kind',state_kind,'realm_invite_link_id',realm_invite_link_id) END AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM realm_invite_link_current_states WHERE realm_id=$1 \
         UNION ALL \
         SELECT 'invite_lifecycle'::text AS selector_kind, to_jsonb(invite_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM invite_lifecycle_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'invite_live_target'::text AS selector_kind, invitee_account_id::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM invite_live_target_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'invite_directed_invitee'::text AS selector_kind, to_jsonb(invite_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM invite_directed_invitee_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'capability_grant'::text AS selector_kind, to_jsonb(grant_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM capability_grant_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_organization'::text AS selector_kind, \
                jsonb_build_object('kind','realm_organization','organization_id',organization_id,'relationship',relationship) AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM realm_organization_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'mimi_room_binding'::text AS selector_kind, to_jsonb(mimi_room_uri) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM mimi_room_binding_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'agent_interaction'::text AS selector_kind, jsonb_build_object('kind','agent_interaction','agent_account_id',agent_account_id) AS selector_subject, \
                current_commit_id,current_stream_position,value \
           FROM agent_interaction_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'agent_status'::text AS selector_kind, to_jsonb(agent_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM agent_status_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'agent_key'::text AS selector_kind, jsonb_build_object('agent_id',agent_id,'agent_key_id',agent_key_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM agent_key_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_schema'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_schema_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_search_policy'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_search_policy_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'actor_profile_realm_override'::text AS selector_kind, to_jsonb(actor_profile_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM actor_profile_realm_override_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'realm_link'::text AS selector_kind, \
                jsonb_build_object('kind','realm_link','target_realm_id',target_realm_id,'link_kind',link_kind) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM realm_link_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'identity_resolution'::text AS selector_kind, NULL::jsonb AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM principal_resolution_current_states WHERE pcr_realm_id = $1 \
         UNION ALL \
         SELECT 'agent_provisioning'::text AS selector_kind, to_jsonb(agent_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM agent_provisioning_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'agent_pcr_genesis_declaration'::text AS selector_kind, to_jsonb(principal_control_realm_id) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM agent_pcr_genesis_declaration_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'agent_selector_claim'::text AS selector_kind, \
                jsonb_build_object('kind','agent_selector_claim','controller_principal_id',controller_principal_id,'agent_slug',agent_slug) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM agent_selector_claim_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT 'key_backup_active_series'::text AS selector_kind, \
                jsonb_build_object('kind','key_backup_active_series','actor_id',actor_id,'backup_kind',backup_kind) AS selector_subject, \
                current_commit_id, current_stream_position, value \
           FROM key_backup_active_series_current_states WHERE realm_id = $1 \
         ) result LEFT JOIN LATERAL ( \
           SELECT stream_ref FROM stream_commits \
           WHERE commit_id=result.current_commit_id \
             AND stream_position=result.current_stream_position \
             AND realm_id=$1 \
             AND (result.selector_kind <> 'mimi_room_binding' OR EXISTS( \
               SELECT 1 FROM canonical_events source_event \
               WHERE source_event.pk=stream_commits.event_pk AND source_event.state='committed' \
                 AND source_event.realm_id=$1 AND source_event.kind='ak.mimi.room_binding' \
                 AND source_event.envelope->'payload'=result.value \
                 AND source_event.envelope->'payload'->'mimi_room_uri'=result.selector_subject \
                 AND source_event.envelope->>'event_id'=stream_commits.commit_json->>'event_id')) \
             LIMIT 1) covering ON TRUE";

pub(crate) async fn realm_state_snapshot_material_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    replica::require_stream_not_quarantined_in_connection(
        conn,
        &arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
    )
    .await
    .map_err(PgTransactionError::into_persistence)?;
    let authority = sql_query(
        "SELECT realm_id, generation, service_id, authority_ref, last_handoff_ref \
         FROM realm_authorities WHERE realm_id = $1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<AuthorityRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(authority_from_row)
    .transpose()?;
    let Some(authority) = authority else {
        return Ok(None);
    };

    let rows = sql_query(REALM_STREAM_HEADS_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .load::<HeadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let mut heads = rows
        .into_iter()
        .map(|row| {
            Ok(arkret_wire::CommitStreamHead {
                stream_ref: decode_json(row.stream_ref, "commit stream ref")?,
                stream_position: to_u64(row.stream_position, "stream position")?,
                commit_id: decode_text(row.commit_id, "StreamCommit id")?,
            })
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    heads.sort_by(|left, right| left.stream_ref.cmp(&right.stream_ref));

    let rows = sql_query(SNAPSHOT_CURRENT_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .load::<SnapshotCurrentRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    // A bootstrap installs verified current rows whose source Commit may be
    // below this member's history floor. Their exact durable replica evidence
    // supplies the source only while its verified cut equals the held head.
    let replica_evidence =
        crate::replica_authorization::snapshot_current_evidence(conn, realm_id, &heads).await?;
    let mut current_state_entries = rows
        .into_iter()
        .map(|row| {
            let selector = match (row.selector_kind.as_str(), row.selector_subject) {
                ("realm_genesis", None) => arkret_wire::CurrentSelector::RealmGenesis,
                ("realm_tombstone", None) => arkret_wire::CurrentSelector::RealmTombstone,
                ("realm_archive", None) => arkret_wire::CurrentSelector::RealmArchive,
                ("realm_freeze", None) => arkret_wire::CurrentSelector::RealmFreeze,
                ("realm_authority_root", None) => arkret_wire::CurrentSelector::RealmAuthorityRoot,
                ("realm_profile", None) => arkret_wire::CurrentSelector::RealmProfile,
                ("realm_preview_policy", None) => arkret_wire::CurrentSelector::RealmPreviewPolicy,
                ("realm_asset_privacy_policy", None) => arkret_wire::CurrentSelector::RealmAssetPrivacyPolicy,
                ("realm_policy_bundle", None) => arkret_wire::CurrentSelector::RealmPolicyBundle,
                ("schema_definition", Some(schema_id)) => arkret_wire::CurrentSelector::SchemaDefinition {
                    schema_id: serde_json::from_value(schema_id).map_err(PersistenceError::database)?,
                },
                ("pin", Some(pin_scope)) => arkret_wire::CurrentSelector::Pin {
                    pin_scope: serde_json::from_value(pin_scope).map_err(PersistenceError::database)?,
                },
                ("policy", Some(policy_id)) => arkret_wire::CurrentSelector::Policy {
                    policy_id: serde_json::from_value(policy_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Policy selector identity is invalid: {error}"
                        ))
                    })?,
                },
                ("sidecar", Some(sidecar_id)) => arkret_wire::CurrentSelector::Sidecar {
                    realm_id: serde_json::from_value(sidecar_id).map_err(PersistenceError::database)?,
                },
                ("policy_action", Some(subject)) => serde_json::from_value(subject).map_err(PersistenceError::database)?,
                ("sidecar_context" | "sidecar_exchange_controls", Some(selector)) => serde_json::from_value(selector).map_err(PersistenceError::database)?,
                ("realm_join_rule", None) => arkret_wire::CurrentSelector::RealmJoinRule,
                ("realm_history_access", None) => arkret_wire::CurrentSelector::RealmHistoryAccess,
                ("scope_read_receipt_policy", None) => arkret_wire::CurrentSelector::ScopeReadReceiptPolicy,
                ("realm_discovery", None) => arkret_wire::CurrentSelector::RealmDiscovery,
                ("realm_alias", None) => arkret_wire::CurrentSelector::RealmAlias,
                ("realm_plaintext_visible_services", None) => {
                    arkret_wire::CurrentSelector::RealmPlaintextVisibleServices
                }
                ("realm_set_default_strand", None) => {
                    arkret_wire::CurrentSelector::RealmSetDefaultStrand
                }
                ("member_state", Some(actor_id)) => arkret_wire::CurrentSelector::MemberState {
                    actor_id: serde_json::from_value(actor_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored snapshot member actor id is invalid: {error}"
                        ))
                    })?,
                },
                ("direct_conversation_binding", Some(pair_key)) => arkret_wire::CurrentSelector::DirectConversationBinding {
                    pair_key: serde_json::from_value(pair_key).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Direct Conversation pair key is invalid: {error}"
                        ))
                    })?,
                },
                ("member_identity_updates", Some(selector)) => serde_json::from_value::<arkret_wire::CurrentSelector>(selector)
                    .map_err(|error| PersistenceError::Internal(format!("stored member identity selector is invalid: {error}")))?,
                ("actor_profile", Some(id)) => arkret_wire::CurrentSelector::ActorProfile {actor_profile_id:serde_json::from_value(id).map_err(PersistenceError::database)?},
                ("applet_registration", Some(selector)) => serde_json::from_value::<arkret_wire::CurrentSelector>(selector).map_err(PersistenceError::database)?,
                ("call_focus"|"call_roster"|"call_moderation"|"call_recording_state"|"call_recording_artifact"|"call_transcript_state"|"call_transcript_artifact",Some(selector)) => serde_json::from_value::<arkret_wire::CurrentSelector>(selector).map_err(PersistenceError::database)?,
                ("realm_media_service",None)=>arkret_wire::CurrentSelector::RealmMediaService,
                ("call_state", Some(call_id)) => arkret_wire::CurrentSelector::CallState {
                    call_id: serde_json::from_value(call_id).map_err(PersistenceError::database)?,
                },
                ("strand", Some(strand_id)) => arkret_wire::CurrentSelector::Strand {
                    strand_id: serde_json::from_value(strand_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Strand selector identity is invalid: {error}"
                        ))
                    })?,
                },
                ("calendar_schedule_source", Some(strand_id)) => arkret_wire::CurrentSelector::CalendarScheduleSource {
                    strand_id: serde_json::from_value(strand_id).map_err(PersistenceError::database)?,
                },
                ("rsvp", Some(selector)) => {
                    serde_json::from_value::<arkret_wire::CurrentSelector>(selector)
                        .map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored RSVP selector is invalid: {error}"
                            ))
                        })?
                }
                ("strand_position", Some(selector)) => {
                    serde_json::from_value::<arkret_wire::CurrentSelector>(selector)
                        .map_err(PersistenceError::database)?
                }
                ("space", Some(space_id)) => arkret_wire::CurrentSelector::Space {
                    space_id: serde_json::from_value(space_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Space selector identity is invalid: {error}"
                        ))
                    })?,
                },
                ("space_parent", Some(space_id)) => arkret_wire::CurrentSelector::SpaceParent {
                    space_id: serde_json::from_value(space_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Space parent selector identity is invalid: {error}"
                        ))
                    })?,
                },
                ("strand_watch", Some(subject)) => serde_json::from_value(subject).map_err(PersistenceError::database)?,
                ("mls_group", Some(scope_ref)) => arkret_wire::CurrentSelector::MlsGroup {
                    scope_ref: serde_json::from_value(scope_ref).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored mls_group scope is invalid: {error}"
                        ))
                    })?,
                },
                ("realm_organization", Some(selector)) => {
                    serde_json::from_value::<arkret_wire::CurrentSelector>(selector)
                        .map_err(PersistenceError::database)?
                }
                ("moderation_state", Some(target_ref)) => {
                    arkret_wire::CurrentSelector::ModerationState {
                        target_ref: serde_json::from_value(target_ref).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored moderation_state target is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("object_redaction", Some(target_ref)) => {
                    arkret_wire::CurrentSelector::ObjectRedaction {
                        target_ref: serde_json::from_value(target_ref).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored object_redaction target is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("message_reactions", Some(target_ref)) => {
                    let target_ref = target_ref.as_str().ok_or_else(|| {
                        PersistenceError::Internal(
                            "stored message_reactions target is not a string".to_owned(),
                        )
                    })?;
                    if !arkret_wire::is_object_ref(target_ref) {
                        return Err(PersistenceError::Internal(
                            "stored message_reactions target is not a formal object_ref"
                                .to_owned(),
                        ));
                    }
                    arkret_wire::CurrentSelector::MessageReactions {
                        target_ref: target_ref.to_owned(),
                    }
                }
                ("realm_invite_link_definition"|"realm_invite_link_lifecycle"|"realm_invite_link_use",Some(subject))=>serde_json::from_value::<arkret_wire::CurrentSelector>(subject).map_err(PersistenceError::database)?,
                ("invite_lifecycle", Some(invite_id)) => {
                    arkret_wire::CurrentSelector::InviteLifecycle {
                        invite_id: serde_json::from_value(invite_id).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored invite_lifecycle selector identity is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("invite_live_target", Some(invitee_account_id)) => {
                    arkret_wire::CurrentSelector::InviteLiveTarget {
                        invitee_account_id: serde_json::from_value(invitee_account_id).map_err(
                            |error| {
                                PersistenceError::Internal(format!(
                                    "stored invite_live_target selector identity is invalid: {error}"
                                ))
                            },
                        )?,
                    }
                }
                ("invite_directed_invitee", Some(invite_id)) => {
                    arkret_wire::CurrentSelector::InviteDirectedInvitee {
                        invite_id: serde_json::from_value(invite_id).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored invite_directed_invitee selector identity is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("capability_grant", Some(grant_id)) => {
                    arkret_wire::CurrentSelector::CapabilityGrant {
                        grant_id: serde_json::from_value(grant_id).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored capability_grant selector identity is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("mimi_room_binding", Some(room_uri)) => {
                    arkret_wire::CurrentSelector::MimiRoomBinding {
                        mimi_room_uri: arkret_wire::MimiRoomUri::new(
                            room_uri.as_str().ok_or_else(|| {
                                PersistenceError::Internal(
                                    "stored MIMI room URI is not a string".to_owned(),
                                )
                            })?,
                        )
                        .map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored snapshot MIMI room URI is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("agent_interaction", Some(subject)) => serde_json::from_value(subject).map_err(PersistenceError::database)?,
                ("agent_status", Some(agent_id)) => arkret_wire::CurrentSelector::AgentStatus {
                    agent_id: serde_json::from_value(agent_id).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Agent status identity is invalid: {error}"
                        ))
                    })?,
                },
                ("agent_key", Some(subject)) => {
                    let mut selector = subject
                        .as_object()
                        .ok_or_else(|| {
                            PersistenceError::Internal(
                                "stored Agent key selector is invalid".to_owned(),
                            )
                        })?
                        .clone();
                    selector.insert("kind".to_owned(), Value::String("agent_key".to_owned()));
                    serde_json::from_value(Value::Object(selector)).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored Agent key selector is invalid: {error}"
                        ))
                    })?
                }
                ("realm_schema", None) => arkret_wire::CurrentSelector::RealmSchema,
                ("realm_search_policy", None) => arkret_wire::CurrentSelector::RealmSearchPolicy,
                ("identity_resolution", None) => {
                    arkret_wire::CurrentSelector::IdentityResolution
                }
                ("actor_profile_realm_override", Some(actor_profile_id)) => {
                    arkret_wire::CurrentSelector::ActorProfileRealmOverride {
                        actor_profile_id: serde_json::from_value(actor_profile_id).map_err(
                            |error| {
                                PersistenceError::Internal(format!(
                                    "stored actor_profile_realm_override selector is invalid: {error}"
                                ))
                            },
                        )?,
                    }
                }
                ("agent_provisioning", Some(agent_id)) => {
                    arkret_wire::CurrentSelector::AgentProvisioning {
                        agent_id: serde_json::from_value(agent_id).map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored agent_provisioning selector is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("agent_pcr_genesis_declaration", Some(principal_control_realm_id)) => {
                    arkret_wire::CurrentSelector::AgentPcrGenesisDeclaration {
                        principal_control_realm_id: serde_json::from_value(
                            principal_control_realm_id,
                        )
                        .map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored agent_pcr_genesis_declaration selector is invalid: {error}"
                            ))
                        })?,
                    }
                }
                ("realm_link" | "agent_selector_claim" | "key_backup_active_series", Some(subject)) => {
                    serde_json::from_value(subject).map_err(PersistenceError::database)?
                }
                _ => {
                    return Err(PersistenceError::Internal(
                        "stored snapshot current selector is invalid".to_owned(),
                    ));
                }
            };
            let revision = arkret_wire::CurrentRevision {
                    commit_id: decode_text(row.current_commit_id, "current StreamCommit id")?,
                    stream_position: to_u64(
                        row.current_stream_position,
                        "current stream position",
                    )?,
                };
            let source_stream = match &selector {
                arkret_wire::CurrentSelector::Sidecar { realm_id }
                | arkret_wire::CurrentSelector::SidecarContext { realm_id, .. }
                | arkret_wire::CurrentSelector::SidecarExchangeControls { realm_id, .. } =>
                    arkret_wire::StreamRef::Realm { realm_id: realm_id.clone() },
                arkret_wire::CurrentSelector::MlsGroup { scope_ref } =>
                    arkret_wire::StreamRef::from_scope(scope_ref, None).map_err(invalid)?,
                _ => arkret_wire::StreamRef::Realm { realm_id: realm_id.clone() },
            };
            let entry = arkret_wire::CurrentState::Value { selector, revision: revision.clone(), value: row.value };
            // The compact wire row omits the redundant stream. It still needs
            // exact covering Commit evidence or the same verified replica row.
            if let Some(source) = row.source_stream_ref {
                let actual: arkret_wire::StreamRef = decode_json(source, "snapshot current source stream")?;
                if actual != source_stream {
                    return Err(invalid("snapshot current source differs from its registered family"));
                }
            } else if !replica_evidence.contains(&entry) {
                return Err(invalid("snapshot current has no covering Commit or exact verified replica row"));
            }
            if !heads.iter().any(|head| head.stream_ref == source_stream
                && (revision.stream_position < head.stream_position
                    || (revision.stream_position == head.stream_position && revision.commit_id == head.commit_id))) {
                return Err(invalid("snapshot current exceeds its covering stream head"));
            }
            Ok(entry)
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    // These public result values are proved by the original snapshot, but do
    // not carry the private admission provenance required by governing tables.
    // Preserve them as read evidence without manufacturing those tables.
    for entry in replica_evidence {
        let arkret_wire::CurrentState::Value { selector, .. } = &entry;
        if matches!(
            selector,
            arkret_wire::CurrentSelector::RealmAuthorityRoot
                | arkret_wire::CurrentSelector::CapabilityGrant { .. }
                | arkret_wire::CurrentSelector::InviteLifecycle { .. }
                | arkret_wire::CurrentSelector::InviteLiveTarget { .. }
                | arkret_wire::CurrentSelector::InviteDirectedInvitee { .. }
                | arkret_wire::CurrentSelector::RealmInviteLinkDefinition { .. }
                | arkret_wire::CurrentSelector::RealmInviteLinkLifecycle { .. }
                | arkret_wire::CurrentSelector::RealmInviteLinkUse { .. }
                | arkret_wire::CurrentSelector::MlsGroup { .. }
                | arkret_wire::CurrentSelector::MimiRoomBinding { .. }
                | arkret_wire::CurrentSelector::ActorProfile { .. }
        ) && !current_state_entries.iter().any(|current| {
            let arkret_wire::CurrentState::Value {
                selector: current_selector,
                ..
            } = current;
            current_selector == selector
        }) {
            current_state_entries.push(entry);
        }
    }
    current_state_entries
        .extend(crate::relation_current_states::snapshot_rows_in_connection(conn, realm_id).await?);
    for entry in &mut current_state_entries {
        if let arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmAuthorityRoot,
            value,
            ..
        } = entry
        {
            *value = validated_snapshot_authority_root(std::mem::take(value))?;
        }
    }
    let mut keyed_entries = current_state_entries
        .into_iter()
        .map(|entry| {
            let compact = entry
                .compact_for_realm(realm_id)
                .map_err(PersistenceError::database)?;
            let arkret_wire::CurrentState::Value { selector, .. } = compact;
            let json = serde_json::to_value(&selector).map_err(PersistenceError::database)?;
            let kind = json["kind"]
                .as_str()
                .ok_or_else(|| PersistenceError::Internal("missing selector kind".into()))?;
            let stream = if kind.starts_with("realm_actor_") {
                arkret_wire::StreamRef::RealmControl {
                    realm_id: realm_id.clone(),
                }
            } else {
                arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                }
            };
            let key = (
                arkret_canonical::canonical_json_bytes(&stream)
                    .map_err(PersistenceError::database)?,
                kind.to_owned(),
                arkret_canonical::canonical_json_bytes(&json)
                    .map_err(PersistenceError::database)?,
            );
            Ok((key, entry))
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    keyed_entries.sort_by(|left, right| left.0.cmp(&right.0));
    let current_state_entries: Vec<_> = keyed_entries.into_iter().map(|(_, entry)| entry).collect();
    let history_access = current_state_entries
        .iter()
        .find_map(|entry| match entry {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmHistoryAccess,
                value,
                ..
            } => Some(value),
            _ => None,
        })
        .map(|value| {
            serde_json::from_value::<arkret_wire::HistoryAccess>(value.clone()).map_err(|error| {
                PersistenceError::Internal(format!(
                    "stored Realm history access is invalid: {error}"
                ))
            })
        })
        .transpose()?
        .unwrap_or(arkret_wire::HistoryAccess::AllHistoryForCurrentMembers);
    let stream_floors = heads
        .iter()
        .map(|head| arkret_wire::StreamHistoryFloor {
            stream_ref: head.stream_ref.clone(),
            oldest_position: 0,
        })
        .collect();
    Ok(Some(coland_storage::RealmStateSnapshotMaterial {
        purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
        history_basis: None,
        realm_id: realm_id.clone(),
        governance_generation: authority.generation,
        visible_stream_heads: heads,
        current_state_entries,
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access,
            stream_floors,
        },
    }))
}

fn validated_snapshot_authority_root(value: Value) -> PersistenceResult<Value> {
    let root: arkret_wire::RealmAuthorityRootValue =
        decode_json(value, "snapshot Realm authority root")?;
    root.validate().map_err(invalid)?;
    serde_json::to_value(root).map_err(PersistenceError::database)
}

pub(crate) async fn locked_authority(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> Result<Option<CurrentRealmAuthority>, PgTransactionError> {
    let row = sql_query(
        "SELECT realm_id, generation, service_id, authority_ref, last_handoff_ref \
         FROM realm_authorities WHERE realm_id = $1 FOR UPDATE",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<AuthorityRow>(conn)
    .await
    .optional()?;
    let current = row.map(authority_from_row).transpose()?;
    if let Some(current) = &current {
        crate::pcr_private_authority::validate_agent_current(conn, current).await?;
    }
    Ok(current)
}

fn same_authority(left: &CurrentRealmAuthority, right: &CurrentRealmAuthority) -> bool {
    left.realm_id == right.realm_id
        && left.generation == right.generation
        && left.service_id == right.service_id
        && left.authority_ref == right.authority_ref
        && left.last_handoff_ref == right.last_handoff_ref
}

/// A committed change freezes every stream of its outgoing tenure. The
/// authority row is already locked, so change admission and every writer
/// have one linearization point; an exact accepted replay remains readable.
pub(crate) async fn require_planned_handoff_write_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    current: &CurrentRealmAuthority,
) -> PersistenceResult<()> {
    let pending = sql_query(
        "SELECT EXISTS(SELECT 1 FROM stream_commits c \
         JOIN canonical_events e ON e.pk=c.event_pk \
         WHERE c.realm_id=$1 AND c.governance_generation=$2 \
           AND e.kind='ak.realm.governance_station.change') AS present",
    )
    .bind::<Text, _>(current.realm_id.as_str())
    .bind::<BigInt, _>(to_i64(current.generation, "governance generation")?)
    .get_result::<PresenceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if pending.present {
        return Err(PersistenceError::Conflict(
            "temporarily_unavailable: the outgoing authority tenure is frozen for planned handoff"
                .into(),
        ));
    }
    if event.kind != arkret_wire::EventKind::RealmGovernanceStationChange {
        return Ok(());
    }
    let payload: arkret_models_kernel::events_payloads::realm::RealmGovernanceStationChangePayload =
        serde_json::from_value(
            serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(invalid)?;
    let head = sql_query(
        "SELECT commit_json FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 \
         ORDER BY stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(current.realm_id.as_str())
    .bind::<Text, _>(stream_key(&arkret_wire::StreamRef::Realm {
        realm_id: current.realm_id.clone(),
    })?)
    .get_result::<CommitRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let head = head
        .map(|row| decode_json::<arkret_wire::StreamCommit>(row.commit_json, "Realm stream head"))
        .transpose()?;
    if payload.expected_governance_generation != current.generation
        || head.as_ref().map(|head| &head.commit_id)
            != Some(&payload.expected_realm_stream_commit_id)
        || payload.new_governance_station_id == current.service_id
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: planned handoff does not match the current authority and Realm head"
                .into(),
        ));
    }
    Ok(())
}

fn signature_service_id(
    signature: &arkret_wire::DetachedObjectSignature,
) -> PersistenceResult<arkret_wire::DidCoreId> {
    let controller = signature
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| invalid("authority signature method has no fragment"))?;
    let did = arkret_wire::Did::new(controller.to_owned()).map_err(invalid)?;
    arkret_identifiers::project_did_to_core_id(&did).map_err(invalid)
}

async fn handoff_originals_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>> {
    let rows = sql_query(
        "SELECT c.commit_json,e.envelope FROM stream_commits c \
         LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
         WHERE c.realm_id=$1 ORDER BY c.stream_key,c.stream_position",
    )
    .bind::<Text, _>(realm_id.as_str())
    .load::<StreamPageRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut fulls = Vec::with_capacity(rows.len());
    let mut previous: Option<arkret_wire::StreamCommit> = None;
    for row in rows {
        let full = arkret_wire::CommittedEventFullView {
            event: decode_json(
                row.envelope
                    .ok_or_else(|| invalid("handoff requires every original Event"))?,
                "handoff Event",
            )?,
            commit: decode_json(row.commit_json, "handoff Commit")?,
        };
        full.validate_shape().map_err(invalid)?;
        full.event
            .verify_event_id_matches_content_with_digest_suite(
                full.event.event_id.digest_suite_code().digest_suite(),
            )
            .map_err(invalid)?;
        full.commit.validate_content_address().map_err(invalid)?;
        if previous
            .as_ref()
            .is_some_and(|previous| previous.stream_ref == full.commit.stream_ref)
        {
            full.commit
                .validate_successor_of(previous.as_ref().unwrap())
                .map_err(invalid)?;
        } else if full.commit.stream_position != 0 || full.commit.previous_commit_ref.is_some() {
            return Err(invalid(
                "handoff requires a complete genesis-to-head chain for every stream",
            ));
        }
        previous = Some(full.commit.clone());
        fulls.push(full);
    }
    Ok(fulls)
}

async fn handoff_inventory_in_connection(
    conn: &mut AsyncPgConnection,
    fulls: &[arkret_wire::CommittedEventFullView],
) -> PersistenceResult<Vec<arkret_models_kernel::authority_commit::HistoricalProducerSignerFactEntry>>
{
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFactEntry;
    let mut entries = Vec::new();
    for full in fulls
        .iter()
        .filter(|full| full.commit.producer_signer_fact_digest.is_some())
    {
        let fact = crate::producer_signer_keys::producer_source_for_commit_in_connection(
            conn,
            &full.event,
            &full.commit,
        )
        .await?
        .ok_or_else(|| invalid("handoff original is missing its immutable signer fact"))?;
        entries.push(HistoricalProducerSignerFactEntry {
            target: arkret_wire::CommittedEventRef {
                event_id: full.event.event_id.clone(),
                commit_id: full.commit.commit_id.clone(),
                stream_ref: full.commit.stream_ref.clone(),
                stream_position: full.commit.stream_position,
            },
            producer_signer_fact: fact,
        });
    }
    let mut keyed = entries
        .into_iter()
        .map(|entry| {
            Ok((
                (
                    arkret_canonical::canonical_json_bytes(&entry.target.stream_ref)
                        .map_err(PersistenceError::database)?,
                    entry.target.stream_position,
                    entry.target.event_id.to_string(),
                    entry.target.commit_id.to_string(),
                ),
                entry,
            ))
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(keyed.into_iter().map(|(_, entry)| entry).collect())
}

pub(crate) async fn require_forward_private_owner(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    if let Some(owner) = event.actual_signer().as_account_id() {
        crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
    }
    Ok(())
}

async fn lock_forward_private_projection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<bool> {
    let Some(owner) = event.actual_signer().as_account_id() else {
        return Ok(true);
    };
    #[derive(QueryableByName)]
    struct Active {
        #[diesel(sql_type = Bool)]
        active: bool,
    }
    let current = sql_query("SELECT lock_account_private_projection($1,$2) AS active")
        .bind::<Text, _>(owner.principal_id.as_str())
        .bind::<Text, _>(owner.station_id.as_str())
        .get_result::<Active>(&mut *conn)
        .await
        .map_err(crate::persistence_query_error)?;
    Ok(current.active)
}

/// Queue one producer Event on a caller-owned connection.
///
/// A Station that admits and commits in a single transaction calls this
/// immediately before [`commit_transaction_in_connection`], so the queued row
/// and its `StreamCommit` become visible together or not at all.
pub(crate) async fn queue_event_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    queued_at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    let event_realm_id = event.realm_id();
    event.validate_for_submit_structural().map_err(invalid)?;
    let canonical_bytes =
        arkret_canonical::canonical_json_bytes(&event.digest_payload().map_err(invalid)?)
            .map_err(PersistenceError::database)?;
    let envelope = serde_json::to_value(event).map_err(PersistenceError::database)?;
    let token = ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| invalid("Event id is not a canonical Event token"))?;
    let realm_pk = match event_realm_id.as_ref() {
        Some(realm) => Some(crate::realm_identity::ensure_realm_pk(conn, realm.as_str()).await?),
        None => None,
    };
    let digest_suite = i16::from(token[0] & 0x0f);
    let existing = sql_query(
        "SELECT pk AS event_pk, state, canonical_bytes, envelope \
         FROM canonical_events WHERE id = $1 FOR UPDATE",
    )
    .bind::<Binary, _>(token.to_vec())
    .get_result::<EventPkRow>(&mut *conn)
    .await
    .optional()?;
    if let Some(existing) = existing {
        if existing.canonical_bytes == canonical_bytes && existing.envelope == envelope {
            return Ok(());
        }
        return Err(PersistenceError::Conflict("event_hash_collision".into()).into());
    }
    sql_query(
        "INSERT INTO canonical_events \
         (id, digest_suite, digest, actor_id, realm_id, realm_pk, scope_ref, kind, canonical_bytes, envelope, state, received_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'queued', $11)",
    )
    .bind::<Binary, _>(token.to_vec())
    .bind::<SmallInt, _>(digest_suite)
    .bind::<Binary, _>(token[1..].to_vec())
    .bind::<Text, _>(event.actor_id.to_string())
    .bind::<Nullable<Text>, _>(event_realm_id.as_ref().map(|id| id.as_str()))
    .bind::<Nullable<BigInt>, _>(realm_pk)
    .bind::<Jsonb, _>(serde_json::to_value(&event.scope_ref).map_err(PersistenceError::database)?)
    .bind::<Text, _>(event.kind.as_str())
    .bind::<Binary, _>(canonical_bytes)
    .bind::<Jsonb, _>(envelope)
    .bind::<Timestamptz, _>(queued_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Installs one authority decision on an existing database transaction.
///
/// Product projections, delivery intents, and the accepted `StreamCommit` must
/// share this connection so a caller can expose either the complete accepted
/// operation or none of it.
pub(crate) async fn commit_transaction_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::None,
        None,
    )
    .await
}

/// The registered Event carrier passes verified detached evidence to lifecycle
/// admission before the fresh Commit, with consumption in the same transaction.
pub(crate) async fn commit_transaction_with_approvals_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::None,
        prepared,
    )
    .await
}

/// The ordinary owner-transfer unit carries the actual finite successor
/// source, not a boolean that another path may use as authority.
pub(crate) async fn commit_owner_transfer_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    source: &coland_storage::OwnerTransferSuccessorSource,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if transaction.event.kind != arkret_wire::EventKind::RealmOwnerTransfer {
        return Err(invalid("owner transfer source entered another Event unit").into());
    }
    crate::boxed_future(|| {
        commit_transaction_with_device_guard_inner(
            conn,
            transaction,
            VerifiedPcrUnit::None,
            prepared,
            Some(source),
            None,
        )
    })
    .await
}

/// The native scope Profile unit is the only ordinary writer of these kinds.
pub(crate) async fn commit_managed_scope_profile_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    admission: &crate::applet_scope_profiles::Admission,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if !admission.applies_to(&transaction.event) {
        return Err(
            PersistenceError::Conflict("scope Profile unit original changed".into()).into(),
        );
    }
    let result = commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::ManagedScopeProfile,
        prepared,
    )
    .await?;
    if matches!(result, AuthorityCommitWriteOutcome::Committed) {
        admission
            .write(conn, &transaction.event, &transaction.commit)
            .await?;
    }
    Ok(result)
}

/// Only the registered PCR genesis, recovery and accepted-device UoWs may
/// call this after they validate the Event/Commit and its authority proof.
pub(crate) async fn commit_verified_pcr_device_transaction_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::Device,
        None,
    )
    .await
}

/// Only the SecurityRotation proposal unit may call this after rechecking the
/// authorizing device against the typed PCR current cut under authority lock.
pub(crate) async fn commit_verified_pcr_revoke_proposal_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RevokeProposal,
        None,
    )
    .await
}

/// Only the KeyBackup pointer unit may call this after rechecking the signing
/// device, generation, source checkpoint and record signature under the PCR
/// authority lock; the same transaction then projects the pointer and marker.
pub(crate) async fn commit_verified_key_backup_pointer_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::KeyBackupPointer,
        None,
    )
    .await
}

/// Only the native manager-series transaction may append after its locked
/// registration, manager, scope, original refs, signatures and pointer CAS checks.
pub(crate) async fn commit_verified_realm_actor_backup_series_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorBackupSeries,
        None,
    )
    .await
}

/// Only the recovery policy publication unit may call this after rechecking
/// the signing device, the version ratchet and the policy signature under the
/// PCR authority lock; the same transaction then records the accepted policy.
pub(crate) async fn commit_verified_recovery_policy_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RecoveryPolicy,
        None,
    )
    .await
}

/// Only the Agent provision unit may call this after rechecking the signing
/// device, the envelope binding and both declarations under the controller
/// PCR authority lock; the same transaction then writes the four results.
pub(crate) async fn commit_verified_agent_provision_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::AgentProvision,
        None,
    )
    .await
}

/// Only the Agent control unit may call this after the provision binding,
/// the controller device cut and the kind's gate under the Agent PCR lock.
pub(crate) async fn commit_verified_agent_control_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    custody: Option<&crate::agent_control::ProfileRootCustody>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    crate::boxed_future(|| {
        commit_transaction_with_device_guard_inner(
            conn,
            transaction,
            VerifiedPcrUnit::AgentControl,
            None,
            None,
            custody,
        )
    })
    .await
}

/// Only the Agent PCR genesis unit may call this after the provision
/// declaration reverse lookup and the controller device cut.
pub(crate) async fn commit_verified_agent_pcr_genesis_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::AgentPcrGenesis,
        None,
    )
    .await
}

/// Only the Organization native one-create unit calls this after the
/// authenticated hosting, native controller/quorum and original producer gates.
pub(crate) async fn commit_verified_organization_pcr_genesis_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::OrganizationPcrGenesis,
        None,
    )
    .await
}

/// Only the Actor Profile and accountability grant units may call this after
/// rechecking the signing device and the kind's same-cut admission under the
/// PCR authority lock; the same transaction then writes the typed result.
pub(crate) async fn commit_verified_pcr_typed_current_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::ProfileOrAccountability,
        None,
    )
    .await
}

/// The registered PCR unit whose same-cut checks already ran on this
/// connection. Generic admission is `None` and cannot write these kinds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifiedPcrUnit {
    RealmActorCreation,
    RealmGhostCreation,
    RealmActorDevice,
    RealmActorRecovery,
    RealmActorOwner,
    RealmActorGovernance,
    None,
    Device,
    RevokeProposal,
    KeyBackupPointer,
    RealmActorBackupSeries,
    RecoveryPolicy,
    ProfileOrAccountability,
    ManagedScopeProfile,
    ContentHistoryRequest,
    ContentHistoryGrant,
    ContentHistoryRecovery,
    AgentProvision,
    AgentPcrGenesis,
    OrganizationPcrGenesis,
    AgentControl,
    Consent,
    IdentityResolution,
    PcrGovernanceChange,
    Applet,
}

/// The closed Applet authoring aggregate independently verifies its fixed set
/// before writing accepted Events and their typed results on this connection.
pub(crate) async fn commit_verified_applet_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::Applet,
        None,
    )
    .await
}

pub(crate) async fn commit_verified_resolution_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::IdentityResolution,
        None,
    )
    .await
}

pub(crate) async fn commit_verified_consent_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::Consent,
        None,
    )
    .await
}

pub(crate) async fn commit_verified_pcr_governance_change_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::PcrGovernanceChange,
        None,
    )
    .await
}

fn is_agent_pcr_genesis(event: &arkret_wire::Event) -> bool {
    event.kind == arkret_wire::EventKind::RealmCreate
        && event
            .payload
            .get("object")
            .and_then(|object| object.get("purpose"))
            .and_then(serde_json::Value::as_str)
            == Some("agent_control")
}

fn is_recovery_policy_set(event: &arkret_wire::Event) -> bool {
    event.kind == arkret_wire::EventKind::PolicySet
        && event
            .payload
            .get("value")
            .and_then(|value| value.get("schema"))
            .and_then(serde_json::Value::as_str)
            == Some(arkret_wire::SchemaId::RECOVERY_POLICY_V1)
}

fn commit_transaction_in_connection_with_device_guard<'a>(
    conn: &'a mut AsyncPgConnection,
    transaction: &'a AuthorityCommitTransaction,
    verified_unit: VerifiedPcrUnit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<AuthorityCommitWriteOutcome, PgTransactionError>>
            + Send
            + 'a,
    >,
> {
    crate::boxed_future(|| {
        commit_transaction_with_device_guard_inner(
            conn,
            transaction,
            verified_unit,
            prepared,
            None,
            None,
        )
    })
}

async fn commit_transaction_with_device_guard_inner(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    verified_unit: VerifiedPcrUnit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    owner_transfer_source: Option<&coland_storage::OwnerTransferSuccessorSource>,
    agent_custody: Option<&crate::agent_control::ProfileRootCustody>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if verified_unit == VerifiedPcrUnit::RealmActorBackupSeries
        && (transaction.event.kind != arkret_wire::EventKind::KeyBackupActiveSeries
            || transaction.event.scope_ref
                != (arkret_wire::ScopeRef::RealmControl {
                    realm_id: transaction
                        .event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                })
            || *transaction
                .commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != transaction
                    .event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || transaction.commit.stream_ref
                != (arkret_wire::StreamRef::RealmControl {
                    realm_id: transaction
                        .event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                }))
    {
        return Err(PersistenceError::Conflict(
            "realm_actor_backup_series_unit_scope_mismatch".into(),
        )
        .into());
    }
    if (transaction.event.kind == arkret_wire::EventKind::MlsHistoryRecovery
        && verified_unit
            != if transaction.event.executed_by.is_some() {
                VerifiedPcrUnit::AgentControl
            } else {
                VerifiedPcrUnit::ContentHistoryRecovery
            })
        || (transaction.event.kind == arkret_wire::EventKind::MlsHistoryGrant
            && verified_unit != VerifiedPcrUnit::ContentHistoryGrant)
        || (transaction.event.kind == arkret_wire::EventKind::MlsHistoryRequest
            && verified_unit != VerifiedPcrUnit::ContentHistoryRequest)
    {
        // These facts need their native current-reader, grant or replacement
        // unit. A generic capability check must never install them unchecked.
        return Err(PersistenceError::Conflict(
            "failed_precondition: native content-history admission is unavailable".into(),
        )
        .into());
    }
    if transaction.event.kind == arkret_wire::EventKind::RealmActorCreate
        && verified_unit != VerifiedPcrUnit::RealmActorCreation
    {
        return Err(PersistenceError::Conflict("realm_actor_creation_unit_required".into()).into());
    }
    if transaction.event.kind == arkret_wire::EventKind::RealmGhostCreate
        && verified_unit != VerifiedPcrUnit::RealmGhostCreation
    {
        return Err(PersistenceError::Conflict("realm_ghost_creation_unit_required".into()).into());
    }
    if matches!(
        transaction.event.scope_ref,
        arkret_wire::ScopeRef::RealmControl { .. }
    ) && !matches!(
        verified_unit,
        VerifiedPcrUnit::RealmActorCreation
            | VerifiedPcrUnit::RealmGhostCreation
            | VerifiedPcrUnit::RealmActorDevice
            | VerifiedPcrUnit::RealmActorRecovery
            | VerifiedPcrUnit::RealmActorOwner
            | VerifiedPcrUnit::RealmActorGovernance
            | VerifiedPcrUnit::ManagedScopeProfile
            | VerifiedPcrUnit::RealmActorBackupSeries
    ) {
        return Err(PersistenceError::Conflict("realm_control_atomic_unit_required".into()).into());
    }
    if transaction.event.kind == arkret_wire::EventKind::IdentityResolutionUpdate
        && verified_unit != VerifiedPcrUnit::IdentityResolution
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: identity resolution atomic unit required".into(),
        )
        .into());
    }
    let verified_pcr_device_unit = verified_unit == VerifiedPcrUnit::Device
        || (verified_unit == VerifiedPcrUnit::RealmActorDevice
            && transaction.event.kind == arkret_wire::EventKind::DeviceAuthorize
            && transaction.event.actor_id.as_realm_actor_id().is_some());
    let verified_pcr_revoke_unit = verified_unit == VerifiedPcrUnit::RevokeProposal
        || (verified_unit == VerifiedPcrUnit::RealmActorOwner
            && transaction.event.kind == arkret_wire::EventKind::DeviceRevoke
            && transaction.event.actor_id.as_realm_actor_id().is_some());
    if matches!(
        transaction.event.kind,
        arkret_wire::EventKind::ConsentReplace
    ) && verified_unit != VerifiedPcrUnit::Consent
    {
        return Err(PersistenceError::Conflict("consent_current_unit_required".to_owned()).into());
    }
    // The pointer's own signature, accepted device authorization, current
    // generation and source checkpoint are rechecked only by the registered
    // pointer unit; generic Event admission must not publish an unchecked
    // pointer.
    if transaction.event.kind == arkret_wire::EventKind::KeyBackupActiveSeries
        && !matches!(
            verified_unit,
            VerifiedPcrUnit::KeyBackupPointer | VerifiedPcrUnit::RealmActorBackupSeries
        )
        && !(verified_unit == VerifiedPcrUnit::AgentControl
            && crate::agent_control::is_agent_control_event(&transaction.event))
    {
        return Err(PersistenceError::Conflict(
            "key_backup_active_series_current_device_authority_unavailable".to_owned(),
        )
        .into());
    }
    // A recovery policy is PCR control state; only its publication unit, which
    // records the accepted policy in the same transaction, may commit it.
    if is_recovery_policy_set(&transaction.event)
        && verified_unit != VerifiedPcrUnit::RecoveryPolicy
    {
        return Err(PersistenceError::Conflict(
            "recovery_policy_publication_unit_required".to_owned(),
        )
        .into());
    }
    // Only the owning PCR or native scope Profile unit may write these
    // results after deciding the original signer and accountability cut.
    if matches!(
        transaction.event.kind,
        arkret_wire::EventKind::ActorProfileCreate
            | arkret_wire::EventKind::ActorProfileUpdate
            | arkret_wire::EventKind::IdentityAccountabilityGrant
    ) && !matches!(
        verified_unit,
        VerifiedPcrUnit::ProfileOrAccountability
            | VerifiedPcrUnit::Applet
            | VerifiedPcrUnit::ManagedScopeProfile
    ) && !(verified_unit == VerifiedPcrUnit::AgentControl
        && crate::agent_control::is_agent_control_event(&transaction.event))
    {
        return Err(PersistenceError::Conflict(
            "actor_profile_or_accountability_unit_required".to_owned(),
        )
        .into());
    }
    if transaction.event.kind == arkret_wire::EventKind::AppletRegistration
        && verified_unit != VerifiedPcrUnit::Applet
    {
        return Err(PersistenceError::Conflict("applet_authoring_unit_required".to_owned()).into());
    }
    if matches!(
        arkret_wire::GenesisGovernance::from_genesis(&transaction.event),
        Ok(arkret_wire::GenesisGovernance::Organization)
    ) && verified_unit != VerifiedPcrUnit::OrganizationPcrGenesis
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: Organization PCR native unit required".into(),
        )
        .into());
    }
    // An Agent PCR genesis is admitted only by the unit that reverse-looks-up
    // its accepted provision declaration (key-management.md section 3.6.3).
    if is_agent_pcr_genesis(&transaction.event) && verified_unit != VerifiedPcrUnit::AgentPcrGenesis
    {
        return Err(
            PersistenceError::Conflict("agent_pcr_genesis_unit_required".to_owned()).into(),
        );
    }
    // Agent key and lifecycle Events decide the controller delegation and
    // the Agent's current key set and lifecycle at one Agent PCR cut; only
    // their unit may commit them.
    if crate::agent_control::is_agent_control_event(&transaction.event)
        && verified_unit != VerifiedPcrUnit::AgentControl
    {
        return Err(PersistenceError::Conflict("agent_control_unit_required".to_owned()).into());
    }
    // ak.agent.provision projects four typed results atomically
    // (key-management.md section 3.6.3); only its unit writes that set.
    if transaction.event.kind == arkret_wire::EventKind::AgentProvision
        && verified_unit != VerifiedPcrUnit::AgentProvision
    {
        return Err(
            PersistenceError::Conflict("agent_provision_atomic_unit_required".to_owned()).into(),
        );
    }
    // No registered atomic revoke UoW yet writes the immutable proposal dot
    // and covering command result. Do not accept an Event that read-side
    // device status cannot fold at the same authority cut.
    if transaction.event.kind == arkret_wire::EventKind::DeviceRevoke && !verified_pcr_revoke_unit {
        return Err(PersistenceError::Conflict(
            "pcr_device_revocation_current_authority_unavailable".to_owned(),
        )
        .into());
    }
    if matches!(
        transaction.event.kind,
        arkret_wire::EventKind::DeviceAuthorize | arkret_wire::EventKind::DeviceReanchor
    ) && !verified_pcr_device_unit
    {
        return Err(PersistenceError::Conflict(
            "pcr_device_current_authority_unavailable".to_owned(),
        )
        .into());
    }

    if matches!(
        transaction.event.kind,
        arkret_wire::EventKind::MlsGenesis
            | arkret_wire::EventKind::MlsCommit
            | arkret_wire::EventKind::MlsHistoryRequest
            | arkret_wire::EventKind::MlsHistoryGrant
    ) {
        #[derive(QueryableByName)]
        struct PresentRow {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            present: bool,
        }
        let stream = &transaction.commit.stream_ref;
        let sidecar_handshake =
            matches!(
                transaction.event.kind,
                arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
            ) && crate::sidecar_authority_cut::private_id(&mut *conn, &transaction.event.scope_ref)
                .await?
                .is_some()
                && stream
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    == &transaction
                        .event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?
                && stream.scope_ref() == transaction.event.scope_ref;
        let forbidden_pcr = sql_query(
            "SELECT EXISTS(SELECT 1 FROM realm_bootstrap_current_states
             WHERE realm_id=$1 AND state_family='realm_genesis'
             AND (value->>'purpose' IN ('agent_control','organization_control')
               OR (value->>'purpose'='principal_control' AND NOT $2))) AS present",
        )
        .bind::<Text, _>(
            transaction
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .bind::<Bool, _>(sidecar_handshake)
        .get_result::<PresentRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .present;
        if forbidden_pcr {
            return Err(invalid("PCR does not admit MLS content or history events").into());
        }
    }

    transaction.validate().map_err(invalid)?;
    if signature_service_id(&transaction.commit.signature)?
        != transaction.expected_authority.service_id
    {
        return Err(invalid(
            "StreamCommit signature method does not belong to the expected authority",
        )
        .into());
    }
    let canonical_bytes = arkret_canonical::canonical_json_bytes(
        &transaction.event.digest_payload().map_err(invalid)?,
    )
    .map_err(PersistenceError::database)?;
    let event_token = ids::parse_event_id(transaction.event.event_id.as_str())
        .ok_or_else(|| invalid("Event id is not a canonical Event token"))?;
    let stream_key = stream_key(&transaction.commit.stream_ref)?;
    let commit_json =
        serde_json::to_value(&transaction.commit).map_err(PersistenceError::database)?;
    let stream_position = to_i64(transaction.commit.stream_position, "stream position")?;
    let governance_generation = to_i64(
        transaction.commit.governance_generation,
        "governance generation",
    )?;

    let current = locked_authority(conn, &transaction.expected_authority.realm_id)
        .await?
        .ok_or_else(|| PersistenceError::NotFound("Realm authority not initialized".into()))?;
    if !same_authority(&current, &transaction.expected_authority) {
        return Ok(AuthorityCommitWriteOutcome::StaleAuthority(current));
    }

    if transaction.event.kind == arkret_wire::EventKind::RealmGovernanceStationChange {
        crate::pcr_private_authority::require_transferable(
            conn,
            &transaction
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    }
    if transaction.event.kind == arkret_wire::EventKind::RealmGovernanceStationChange
        && crate::pcr_private_authority::native_inception(
            conn,
            &transaction
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?
        && verified_unit != VerifiedPcrUnit::PcrGovernanceChange
    {
        return Err(invalid("PCR governance change requires its verified native unit").into());
    }

    let event_row = sql_query(
        "SELECT pk AS event_pk, state, canonical_bytes, envelope \
         FROM canonical_events WHERE id = $1 FOR UPDATE",
    )
    .bind::<Binary, _>(event_token.to_vec())
    .get_result::<EventPkRow>(&mut *conn)
    .await
    .optional()?
    .ok_or_else(|| PersistenceError::NotFound("queued Event not found".into()))?;
    if event_row.canonical_bytes != canonical_bytes
        || event_row.envelope
            != serde_json::to_value(&transaction.event).map_err(PersistenceError::database)?
    {
        return Err(PersistenceError::Conflict("event_hash_collision".into()).into());
    }

    let existing = sql_query("SELECT commit_json FROM stream_commits WHERE event_pk = $1")
        .bind::<BigInt, _>(event_row.event_pk)
        .get_result::<CommitRow>(&mut *conn)
        .await
        .optional()?;
    if let Some(existing) = existing {
        require_exact_commit_replay(&existing.commit_json, &commit_json)?;
        return Ok(AuthorityCommitWriteOutcome::Duplicate);
    }
    if event_row.state != "queued" {
        return Err(PersistenceError::Conflict(format!(
            "Event cannot commit from state {}",
            event_row.state
        ))
        .into());
    }
    if transaction.event.kind == arkret_wire::EventKind::RealmOwnerTransfer
        && owner_transfer_source.is_none()
    {
        return Err(invalid("owner transfer requires its native successor-source unit").into());
    }

    crate::boxed_future(|| {
        crate::content_history_admission::require_in_connection(conn, transaction)
    })
    .await?;

    let lifecycle_approvals = crate::boxed_future(|| {
        crate::realm_authorization_cut::prepare_commit_lifecycle_in_connection(
            conn,
            &transaction.event,
            &transaction.commit,
            prepared,
        )
    })
    .await?;

    require_planned_handoff_write_in_connection(conn, &transaction.event, &current).await?;

    let previous = sql_query(
        "SELECT commit_json FROM stream_commits \
         WHERE stream_key = $1 ORDER BY stream_position DESC LIMIT 1 FOR UPDATE",
    )
    .bind::<Text, _>(&stream_key)
    .get_result::<CommitRow>(&mut *conn)
    .await
    .optional()?;
    match previous {
        Some(previous) => {
            let previous_commit: arkret_wire::StreamCommit =
                decode_json(previous.commit_json, "previous StreamCommit")?;
            // The Station assigns the order (authority-commit-log.md §2/§4):
            // another Commit won this stream after the candidate was built on
            // an older head. Nothing is committed and the exact Event may be
            // retried, so this is `retryable_unavailable`, never a schema fault.
            if previous_commit.stream_ref == transaction.commit.stream_ref
                && previous_commit.stream_position >= transaction.commit.stream_position
            {
                return Err(PersistenceError::Conflict(format!(
                    "{}: stream head advanced to position {} before this StreamCommit",
                    coland_storage::ConflictCode::TemporarilyUnavailable.as_str(),
                    previous_commit.stream_position
                ))
                .into());
            }
            transaction
                .commit
                .validate_successor_of(&previous_commit)
                .map_err(invalid)?;
        }
        None if transaction.commit.stream_position == 0
            && transaction.commit.previous_commit_ref.is_none() => {}
        None => {
            return Err(PersistenceError::Conflict(
                "non-genesis StreamCommit has no stream predecessor".into(),
            )
            .into());
        }
    }

    if let Some(source) = owner_transfer_source {
        crate::capability_grant_current_states::require_owner_transfer_source(
            conn,
            transaction,
            source,
        )
        .await?;
    }
    sql_query(
        "INSERT INTO stream_commits \
         (commit_id, realm_id, stream_key, stream_ref, stream_position, previous_commit_ref, event_pk, governance_generation, commit_json, committed_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind::<Text, _>(transaction.commit.commit_id.as_str())
    .bind::<Nullable<Text>, _>(transaction.commit.realm_id().map(|id| id.as_str()))
    .bind::<Text, _>(&stream_key)
    .bind::<Jsonb, _>(serde_json::to_value(&transaction.commit.stream_ref).map_err(PersistenceError::database)?)
    .bind::<BigInt, _>(stream_position)
    .bind::<Nullable<Text>, _>(transaction.commit.previous_commit_ref.as_ref().map(|id| id.as_str()))
    .bind::<BigInt, _>(event_row.event_pk)
    .bind::<BigInt, _>(governance_generation)
    .bind::<Jsonb, _>(&commit_json)
    .bind::<Timestamptz, _>(transaction.commit.committed_at)
    .execute(&mut *conn)
    .await?;
    sql_query(
        "UPDATE canonical_events SET state = 'committed', committed_at = $2, rejection_reason = NULL \
         WHERE pk = $1 AND state = 'queued'",
    )
    .bind::<BigInt, _>(event_row.event_pk)
    .bind::<Timestamptz, _>(transaction.commit.committed_at)
    .execute(&mut *conn)
    .await?;

    if let Some(source) = owner_transfer_source {
        crate::capability_grant_current_states::retain_owner_transfer_source(
            conn,
            transaction,
            source,
        )
        .await?;
    }
    crate::agent_origin::accept_staged_control_source_in_connection(
        conn,
        &transaction.event,
        &transaction.commit,
    )
    .await?;

    crate::realm_lifecycle_current_states::commit_in_connection(
        conn,
        &transaction.event,
        &transaction.commit,
    )
    .await?;

    let lifecycle_basis = serde_json::json!({"lifecycle_admission":true});
    crate::boxed_future(|| {
        crate::approval_admission::consume_and_audit(
            conn,
            &transaction.event,
            &transaction.commit,
            &lifecycle_approvals,
            &lifecycle_basis,
        )
    })
    .await?;

    crate::boxed_future(|| {
        crate::content_dependencies::commit_in_connection(conn, transaction, agent_custody)
    })
    .await?;
    Ok(AuthorityCommitWriteOutcome::Committed)
}

/// The Event unit has rechecked the current local/forwarded producer and
/// locked the Realm cut. Generic transaction entry points remain closed.
pub(crate) async fn commit_content_history_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    let unit = match transaction.event.kind {
        arkret_wire::EventKind::MlsHistoryRequest => VerifiedPcrUnit::ContentHistoryRequest,
        arkret_wire::EventKind::MlsHistoryGrant => VerifiedPcrUnit::ContentHistoryGrant,
        arkret_wire::EventKind::MlsHistoryRecovery => VerifiedPcrUnit::ContentHistoryRecovery,
        _ => {
            return Err(
                invalid("history unit requires its exact request or grant Event kind").into(),
            );
        }
    };
    commit_transaction_in_connection_with_device_guard(conn, transaction, unit, prepared).await
}

#[cfg(any(test, feature = "test-support"))]
fn require_atomic_admission_outcome(
    outcome: AuthorityCommitWriteOutcome,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    match outcome {
        AuthorityCommitWriteOutcome::Committed => Ok(AuthorityCommitWriteOutcome::Committed),
        AuthorityCommitWriteOutcome::Duplicate => Ok(AuthorityCommitWriteOutcome::Duplicate),
        AuthorityCommitWriteOutcome::StaleAuthority(_) => Err(PersistenceError::Conflict(
            "stale Realm authority during atomic Event admission".into(),
        )
        .into()),
    }
}

#[derive(QueryableByName)]
struct ProducerCurrentValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct ProducerAuthorizationRow {
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
}

pub(crate) async fn check_self_producer_guard_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    guard: &SelfProducerCommitGuard,
    committed_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if let Some((issuer, method, public_key, _)) = guard.call_station_signer() {
        let proof = event
            .producer_proof
            .as_ref()
            .filter(|proof| proof.verification_method == *method)
            .ok_or_else(|| invalid("Call deadline lacks the current Station producer proof"))?;
        if event.kind != arkret_wire::EventKind::CallState
            || event.actor_id
                != (arkret_wire::ActorId::Service {
                    service_id: issuer.clone(),
                })
            || event.applet_id.is_some()
            || event.authorization_ref.is_some()
            || event.executed_by.is_some()
            || !event.semantic_refs.is_empty()
        {
            return Err(invalid(
                "Call deadline requires a direct native Service producer",
            ));
        }
        let suite = match &event.scope_ref {
            arkret_wire::ScopeRef::Realm { realm_id } => {
                realm_id.digest_suite_code().digest_suite()
            }
            _ => return Err(invalid("Station timer requires the exact call stream")),
        };
        event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(invalid)?;
        let envelope = arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(|error| invalid(&error.to_string()))?;
        return arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            proof,
            &envelope,
            &event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: public_key.to_vec(),
            },
            suite,
        )
        .map(|_| ())
        .map_err(|error| invalid(&error.to_string()));
    }
    if let SelfProducerCommitGuard::AppletManagedDevice(guard) = guard {
        let current =
            crate::realm_actor_device_authority::for_event_in_connection(conn, event, committed_at)
                .await
                .map_err(PgTransactionError::into_persistence)?
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "unauthenticated: native managed Device authority is absent".into(),
                    )
                })?;
        if current != guard.authority
            || event.scope_ref != guard.effective_scope
            || event.applet_id.as_ref() != Some(&current.applet_id)
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: managed Device instance or exact scope changed".into(),
            ));
        }
        return Ok(());
    }
    let actor = event.actual_signer().as_account_id().ok_or_else(|| {
        PersistenceError::Conflict("self Event producer is not an account".to_owned())
    })?;
    let method = &event
        .producer_proof
        .as_ref()
        .ok_or_else(|| {
            PersistenceError::Conflict("self Event producer proof is missing".to_owned())
        })?
        .verification_method;
    match guard {
        SelfProducerCommitGuard::AppletManagedDevice(_)
        | SelfProducerCommitGuard::CallDeadline(_)
        | SelfProducerCommitGuard::CaptureClosure(_) => {
            unreachable!("native producers dispatched above")
        }
        SelfProducerCommitGuard::HumanDevice(selector)
        | SelfProducerCommitGuard::HumanDeviceEvidence { selector, .. } => {
            if selector.principal_id != actor.principal_id
                || selector.station_id != actor.station_id
                || !method
                    .as_str()
                    .ends_with(&format!("#{}", selector.device_id))
            {
                return Err(PersistenceError::Conflict(
                    "self Event device guard differs from producer".to_owned(),
                ));
            }
            crate::ensure_gate_allowed_in_transaction(conn, selector).await
        }
        SelfProducerCommitGuard::Agent {
            pcr_realm_id,
            agent_id,
            authorization_ref,
            verification_method,
        } => {
            if agent_id != &actor.principal_id || verification_method != method {
                return Err(PersistenceError::Conflict(
                    "self Event Agent guard differs from producer".to_owned(),
                ));
            }
            // encryption-and-audit.md §2.5.2: an Agent runtime whose authorize
            // is revoked, replaced or expired at this cut is refused with the
            // universal `capability_denied`.
            check_agent_endpoint_current_in_connection(
                conn,
                pcr_realm_id,
                agent_id,
                authorization_ref,
                verification_method,
                committed_at,
            )
            .await
            .map_err(|error| match error {
                PersistenceError::Conflict(detail)
                    if coland_storage::ConflictCode::from_detail(&detail).is_none() =>
                {
                    PersistenceError::Conflict(format!(
                        "{}: {detail}",
                        coland_storage::ConflictCode::CapabilityDenied
                    ))
                }
                other => other,
            })
        }
    }
}

/// Recheck, inside the caller's transaction, that `authorization_ref` is the
/// Agent's committed `ak.agent.key_authorize` and still its single active
/// current key for `verification_method` at `committed_at`, with the Agent
/// active.
/// Shared by Agent-produced Events and Agent-sent DeviceMessages.
pub(crate) async fn check_agent_endpoint_current_in_connection(
    conn: &mut AsyncPgConnection,
    pcr_realm_id: &arkret_wire::RealmId,
    agent_id: &arkret_wire::DidCoreId,
    authorization_ref: &arkret_wire::CommittedEventRef,
    verification_method: &arkret_wire::DidUrl,
    committed_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let method = verification_method;
    if authorization_ref
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != pcr_realm_id
    {
        return Err(PersistenceError::Conflict(
            "Agent guard authorization is outside its PCR Realm".to_owned(),
        ));
    }
    let authorization = sql_query(
        "SELECT e.envelope,c.commit_json FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.id=$1 AND e.state='committed'",
    )
    .bind::<Binary, _>(
        ids::parse_event_id(authorization_ref.event_id.as_str())
            .ok_or_else(|| invalid("Agent authorization Event id is invalid"))?
            .to_vec(),
    )
    .get_result::<ProducerAuthorizationRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| {
        PersistenceError::Conflict("Agent authorization Event is not committed".to_owned())
    })?;
    let source_event: arkret_wire::Event =
        decode_json(authorization.envelope, "Agent authorization Event")?;
    let source_commit: arkret_wire::StreamCommit =
        decode_json(authorization.commit_json, "Agent authorization Commit")?;
    if source_event.kind != arkret_wire::EventKind::AgentKeyAuthorize
        || source_event.event_id != authorization_ref.event_id
        || source_event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *pcr_realm_id
        || source_commit.event_ref != authorization_ref.event_id
        || source_commit.commit_id != authorization_ref.commit_id
        || source_commit.stream_ref != authorization_ref.stream_ref
        || source_commit.stream_position != authorization_ref.stream_position
    {
        return Err(PersistenceError::Conflict(
            "Agent authorization Commit differs from guarded source".to_owned(),
        ));
    }
    lock_agent_producer_current(conn, pcr_realm_id, agent_id).await?;
    let status = sql_query(
        "SELECT value FROM agent_status_current_states WHERE realm_id=$1 AND agent_id=$2 FOR SHARE",
    )
    .bind::<Text, _>(pcr_realm_id.as_str())
    .bind::<Text, _>(agent_id.as_str())
    .get_result::<ProducerCurrentValueRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if status.as_ref().and_then(|row| row.value.as_str()) != Some("active") {
        return Err(PersistenceError::Conflict(
            "Agent producer is no longer active".to_owned(),
        ));
    }
    let rows = sql_query(
        "SELECT value FROM agent_key_current_states WHERE realm_id=$1 AND agent_id=$2 FOR SHARE",
    )
    .bind::<Text, _>(pcr_realm_id.as_str())
    .bind::<Text, _>(agent_id.as_str())
    .load::<ProducerCurrentValueRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut active = Vec::new();
    for row in rows {
        let entries = row
            .value
            .get("authorizations")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "stored Agent key current result has no authorizations".to_owned(),
                )
            })?;
        for entry in entries {
            let Some(raw_method) = entry
                .pointer("/value/verification_method")
                .and_then(Value::as_str)
            else {
                continue;
            };
            let payload: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
                serde_json::from_value(entry.get("value").cloned().unwrap_or(Value::Null))
                .map_err(|error| PersistenceError::Internal(format!("stored Agent key authorization invalid: {error}")))?;
            if payload
                .expires_at
                .is_some_and(|expiry| expiry <= committed_at)
            {
                continue;
            }
            if payload.agent_id != *agent_id
                || entry.get("value")
                    != Some(
                        &serde_json::to_value(&source_event.payload)
                            .map_err(PersistenceError::database)?,
                    )
            {
                return Err(PersistenceError::Conflict(
                    "Agent current authorization differs from its accepted Event".to_owned(),
                ));
            }
            let tag = entry.get("tag_id").and_then(Value::as_str).ok_or_else(|| {
                PersistenceError::Internal("stored Agent authorization has no tag id".to_owned())
            })?;
            active.push((tag.to_owned(), raw_method.to_owned()));
        }
    }
    if active.len() != 1
        || active[0].0 != format!("{}:1", authorization_ref.event_id)
        || active[0].1 != method.as_str()
    {
        return Err(PersistenceError::Conflict(
            "Agent producer authorization changed before commit".to_owned(),
        ));
    }
    Ok(())
}

impl PgAuthorityCommitStore {
    async fn admit_ordinary_realm_bootstrap_unit_inner(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        producer_guards: Option<&[SelfProducerCommitGuard]>,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<OrdinaryRealmBootstrapCommitOutcome> {
        unit.validate().map_err(invalid)?;
        if unit.event_approvals.is_empty()
            && unit
                .submission
                .events
                .iter()
                .any(|item| item.approval_signatures.is_some())
        {
            return Err(invalid(
                "ordinary Realm bootstrap approval history is incomplete",
            ));
        }
        if producer_guards.is_some_and(|guards| guards.len() != unit.transactions.len()) {
            return Err(invalid(
                "ordinary Realm bootstrap needs one producer guard per Event",
            ));
        }
        let first = &unit.transactions[0];
        let authority = &first.expected_authority;
        if authority.generation != 0
            || authority.last_handoff_ref.is_some()
            || authority.authority_ref
                != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    first.event.event_id.clone(),
                )
        {
            return Err(invalid(
                "ordinary Realm bootstrap requires its exact genesis authority",
            ));
        }
        let realm_id = authority.realm_id.as_str().to_owned();
        let key = unit.submission.idempotency_key.as_uuid().to_string();
        let commits = unit
            .transactions
            .iter()
            .map(|transaction| transaction.commit.clone())
            .collect::<Vec<_>>();
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let inserted = sql_query(
                "INSERT INTO ordinary_realm_bootstrap_units \
                 (realm_id,idempotency_key,exact_request_body,commits_json,committed_at) \
                 VALUES ($1,$2,$3,'[]'::jsonb,$4) ON CONFLICT DO NOTHING",
            )
            .bind::<Text, _>(&realm_id)
            .bind::<Text, _>(&key)
            .bind::<Binary, _>(&unit.exact_request_body)
            .bind::<Timestamptz, _>(queued_at)
            .execute(&mut *conn)
            .await?;
            if inserted == 0 {
                let existing = sql_query(
                    "SELECT idempotency_key,exact_request_body,commits_json \
                     FROM ordinary_realm_bootstrap_units WHERE realm_id=$1 FOR UPDATE",
                )
                .bind::<Text, _>(&realm_id)
                .get_result::<OrdinaryBootstrapUnitRow>(&mut *conn)
                .await
                .optional()?;
                let Some(existing) = existing else {
                    return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()).into());
                };
                if existing.idempotency_key != key
                    || existing.exact_request_body != unit.exact_request_body
                {
                    return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()).into());
                }
                let stored = decode_json::<Vec<arkret_wire::StreamCommit>>(
                    existing.commits_json,
                    "ordinary Realm bootstrap committed unit",
                )?;
                if stored.len() != commits.len() || stored.is_empty() {
                    return Err(PersistenceError::Internal(
                        "stored ordinary Realm bootstrap unit is incomplete".to_owned(),
                    )
                    .into());
                }
                return Ok(OrdinaryRealmBootstrapCommitOutcome::Duplicate(stored));
            }
            let authority_inserted = sql_query(
                "INSERT INTO realm_authorities \
                 (realm_id,generation,service_id,authority_ref,last_handoff_ref) \
                 VALUES ($1,0,$2,$3,NULL) ON CONFLICT (realm_id) DO NOTHING",
            )
            .bind::<Text, _>(&realm_id)
            .bind::<Text, _>(authority.service_id.as_str())
            .bind::<Jsonb, _>(
                serde_json::to_value(&authority.authority_ref)
                    .map_err(PersistenceError::database)?,
            )
            .execute(&mut *conn)
            .await?;
            if authority_inserted != 1 {
                return Err(PersistenceError::Conflict("realm_already_exists".to_owned()).into());
            }
            let mut approval_consumption = crate::approval_admission::BootstrapApprovalConsumption::default();
            for (index, transaction) in unit.transactions.iter().enumerate() {
                let approvals = crate::approval_admission::validate_bootstrap_candidate(unit, index)?;
                if let Some(guards) = producer_guards {
                    check_self_producer_guard_in_connection(
                        conn,
                        &transaction.event,
                        &guards[index],
                        transaction.commit.committed_at,
                    )
                    .await?;
                }
                let prepared_human = crate::producer_signer_keys::validate_prepared_local_account_device_in_connection(conn, transaction).await?;
                queue_event_in_connection(conn, &transaction.event, queued_at).await?;
                match commit_transaction_in_connection(conn, transaction).await? {
                    AuthorityCommitWriteOutcome::Committed => {}
                    AuthorityCommitWriteOutcome::Duplicate => {
                        return Err(
                            PersistenceError::Conflict("duplicate_conflict".to_owned()).into()
                        );
                    }
                    AuthorityCommitWriteOutcome::StaleAuthority(_) => {
                        return Err(
                            PersistenceError::Conflict("stale_realm_authority".to_owned()).into(),
                        );
                    }
                }
                if let Some(fact) = prepared_human.as_ref() {
                    crate::producer_signer_keys::retain_prepared_account_device_in_connection(conn, &transaction.event, &transaction.commit, fact).await?;
                    crate::account_device_committed_evidence::retain_from_guard(conn, &transaction.event, &transaction.commit, fact, producer_guards.map(|guards| &guards[index])).await?;
                } else if let Some(guards) = producer_guards {
                    crate::producer_signer_keys::retain_in_connection(
                        conn, &transaction.event, &transaction.commit, Some(&guards[index]),
                    ).await?;
                }
                commit_realm_authority_root_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                )
                .await?;
                crate::realm_bootstrap_current_states::commit_ordinary_bootstrap_singleton_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                )
                .await?;
                crate::unit_of_work::commit_parent_membership_current_states(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                )
                .await?;
                commit_capability_grant_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                 None)
                .await?;
                commit_mimi_room_binding_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                 None)
                .await?;
                let prepared = unit.event_approvals.get(index).and_then(Option::as_ref);
                match transaction.event.kind {
                    arkret_wire::EventKind::StrandCreate => Box::pin(
                        crate::strand_current_states::commit_strand_create_current_state_in_connection(
                            conn, &transaction.event, &transaction.commit, prepared,
                        )
                    ).await?,
                    arkret_wire::EventKind::RealmDefaultStrandSet => Box::pin(
                        crate::realm_default_strand_current_states::commit_realm_default_strand_current_state_in_connection(
                            conn, &transaction.event, &transaction.commit,
                        )
                    ).await?,
                    arkret_wire::EventKind::MlsGenesis => {
                        let mut missing = None;
                        crate::mls_group_current_states::commit_mls_group_current_state_in_connection(
                            conn, transaction, prepared, &mut missing,
                        ).await?;
                        if let Some(error) = missing {
                            return Err(error.into());
                        }
                    }
                    _ => {}
                }
                // This closed founding unit has no pre-existing Realm grants
                // or governance Policy. Evidence is still verified and its
                // nonce consumed at the successful target's accepting cut.
                let approved = approval_consumption.qualify(approvals)?;
                crate::approval_admission::consume_and_audit(conn, &transaction.event, &transaction.commit,
                    &approved, &serde_json::json!({"unit_kind":"ordinary_realm_bootstrap","idempotency_key":key,
                        "commits":unit.transactions.iter().map(|transaction| &transaction.commit).collect::<Vec<_>>()})).await?;
            }
            crate::account_summary::publish_realm_account_summary_in_connection(
                conn,
                &authority.realm_id,
            )
            .await?;
            crate::capability_grant_current_states::require_native_root_creator(
                conn,&unit.transactions[0].event,&unit.transactions[0].commit,
            ).await?;
            sql_query(
                "UPDATE ordinary_realm_bootstrap_units SET commits_json=$2 WHERE realm_id=$1",
            )
            .bind::<Text, _>(&realm_id)
            .bind::<Jsonb, _>(serde_json::to_value(&commits).map_err(PersistenceError::database)?)
            .execute(&mut *conn)
            .await?;
            Ok(OrdinaryRealmBootstrapCommitOutcome::Committed(commits))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

/// Whether `member` is a current joined member of `realm_id` in this
/// Station's accepted state (see
/// [`MembershipPort::accepted_current_member_joined`]).
pub(crate) async fn accepted_current_member_joined_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    member: &arkret_wire::ActorId,
) -> PersistenceResult<bool> {
    let row = sql_query(
        // A row is backed by the Realm-stream Commit that installed it,
        // held here, or -- on a member Station -- by the verified
        // bootstrap snapshot the held replica is anchored on, whose rows
        // name Commits below the replica's floor.
        "SELECT EXISTS (\
            SELECT 1 FROM member_state_current_states m \
            WHERE m.realm_id = $1 AND m.member_id = $2 AND m.membership = 'join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id) \
              AND (EXISTS (SELECT 1 FROM stream_commits c \
                           WHERE c.commit_id = m.current_commit_id \
                             AND c.realm_id = m.realm_id \
                             AND c.stream_position = m.current_stream_position \
                             AND c.stream_ref->>'kind' = 'realm' \
                             AND c.stream_ref->>'realm_id' = m.realm_id) \
                   OR EXISTS (SELECT 1 FROM replica_stream_anchors a \
                              WHERE a.realm_id = m.realm_id \
                                AND a.stream_key=$3 \
                                AND a.anchor_stream_position >= m.current_stream_position))\
         ) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(member.to_string())
    .bind::<Text, _>(stream_key(&arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .get_result::<PresenceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(row.present)
}

#[derive(QueryableByName)]
struct RosterControllerRow {
    #[diesel(sql_type = Jsonb)]
    controller_actor_id: Value,
}

#[derive(QueryableByName)]
struct RosterMemberRow {
    #[diesel(sql_type = Text)]
    member_id: String,
}

/// Exact current membership/controller or the native owner of a Human PCR.
pub(crate) async fn accepted_realm_reader_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<bool> {
    if accepted_current_member_joined_in_connection(conn, realm_id, actor).await? {
        if let Some(controller) =
            crate::agent_management_admission::read_controller_in_connection(conn, realm_id, actor)
                .await?
        {
            return accepted_current_member_joined_in_connection(conn, realm_id, &controller).await;
        }
        return Ok(true);
    }
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    // The owner Account's principal-control Realm, recorded in the same
    // transaction as its PCR genesis.
    Ok(sql_query(
        "SELECT EXISTS (SELECT 1 FROM principal_resolutions \
             WHERE pcr_realm_id = $1 AND principal_id = $2 AND station_id = $3) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<PresenceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present)
}

/// See [`MembershipPort::accepted_realm_roster`]. The governing Station
/// (and a founding peer) holds the root as its own typed current row; a member
/// Station holds the governing Station's verified root row.
pub(crate) async fn accepted_realm_roster_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<coland_storage::AcceptedRealmRoster>> {
    let Some(controller) = sql_query(
        "SELECT controller_actor_id FROM realm_authority_root_current_states WHERE realm_id = $1 \
         UNION ALL \
         SELECT value->'controller_actor_id' AS controller_actor_id FROM replica_authorization_rows \
          WHERE realm_id = $1 AND selector->>'kind' = 'realm_authority_root' \
         LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<RosterControllerRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(None);
    };
    let controller_actor_id: arkret_wire::ActorId =
        serde_json::from_value(controller.controller_actor_id).map_err(|error| {
            PersistenceError::Internal(format!("stored Realm root controller is invalid: {error}"))
        })?;
    let rows = sql_query(
        // The same backing rule as `accepted_current_member_joined_in_connection`.
        "SELECT m.member_id FROM member_state_current_states m \
          WHERE m.realm_id = $1 AND m.membership = 'join' \
            AND (EXISTS (SELECT 1 FROM stream_commits c \
                         WHERE c.commit_id = m.current_commit_id \
                           AND c.realm_id = m.realm_id \
                           AND c.stream_position = m.current_stream_position \
                           AND c.stream_ref->>'kind' = 'realm' \
                           AND c.stream_ref->>'realm_id' = m.realm_id) \
                 OR EXISTS (SELECT 1 FROM replica_stream_anchors a \
                            WHERE a.realm_id = m.realm_id \
                              AND a.stream_key = $2 \
                              AND a.anchor_stream_position >= m.current_stream_position)) \
          ORDER BY m.member_id",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(stream_key(&arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .load::<RosterMemberRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let joined_members = rows
        .into_iter()
        .map(|row| {
            serde_json::from_str::<arkret_wire::ActorId>(&row.member_id).map_err(|error| {
                PersistenceError::Internal(format!("stored Realm member is invalid: {error}"))
            })
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    Ok(Some(coland_storage::AcceptedRealmRoster {
        controller_actor_id,
        joined_members,
    }))
}

impl PgAuthorityCommitStore {
    async fn persist_equivocation_on_quarantine<T>(
        &self,
        outcome: &PersistenceResult<T>,
        commit: &arkret_wire::StreamCommit,
    ) -> PersistenceResult<()> {
        if matches!(
            outcome,
            Err(PersistenceError::Conflict(msg)) if msg.starts_with("fork_quarantine:")
        ) {
            if let Some(existing) = self
                .equivocating_commit_at_coordinate(
                    &commit.stream_ref,
                    commit.governance_generation,
                    commit.stream_position,
                    &commit.commit_id,
                )
                .await?
            {
                replica::record_equivocation_quarantine_independent(&self.pool, &existing, commit)
                    .await?;
            }
        }
        Ok(())
    }
}

mod port_actor_control;
mod port_forward;
mod port_founding;
mod port_handoff;
mod port_history;
mod port_media;
mod port_membership;
mod port_mls;
mod port_producer;
mod port_replica;
mod port_sidecar;
mod port_snapshot;
mod port_stream_commit;

impl AuthorityCommitStore for PgAuthorityCommitStore {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_authority_root_preserves_decimal_generation_and_closed_fields() {
        // Structural PG projection only. Native contracts independently prove
        // the accepted source Commit, controller and signed snapshot closure.
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = database.pool().get().await.unwrap();
        let event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x71; 32]);
        let realm = arkret_wire::RealmId::from_event_id(&event);
        let commit = arkret_wire::StreamCommitId::from_digest([0x72; 32]);
        let actor = arkret_wire::ActorId::service(
            arkret_wire::DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        );
        let generation = 9_007_199_254_740_991_i64;
        sql_query("INSERT INTO realm_authority_root_current_states(realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref,current_commit_id,current_stream_position,updated_at) VALUES($1,$2,0,$3,$4,$5,0,now())")
            .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::to_value(&actor).unwrap())
            .bind::<BigInt,_>(generation).bind::<Text,_>(event.as_str()).bind::<Text,_>(commit.as_str())
            .execute(&mut conn).await.unwrap();
        let rows = sql_query(SNAPSHOT_CURRENT_SQL)
            .bind::<Text, _>(realm.as_str())
            .load::<SnapshotCurrentRow>(&mut conn)
            .await
            .unwrap();
        let [row] = rows.as_slice() else {
            panic!("expected one structural root projection")
        };
        assert_eq!(row.selector_kind, "realm_authority_root");
        let value = validated_snapshot_authority_root(row.value.clone()).unwrap();
        assert_eq!(value["authority_generation"], generation.to_string());
        assert_eq!(value["controller_epoch"], 0);
        let typed: arkret_wire::RealmAuthorityRootValue =
            serde_json::from_value(value.clone()).unwrap();
        assert_eq!(typed.controller_actor_id, actor);
        assert_eq!(typed.authority_event_ref, event);
        for changed in [
            {
                let mut v = value.clone();
                v["authority_generation"] = serde_json::json!(0);
                v
            },
            {
                let mut v = value.clone();
                v["authority_generation"] = serde_json::json!("01");
                v
            },
            {
                let mut v = value.clone();
                v["extra"] = serde_json::json!(true);
                v
            },
            {
                let mut v = value.clone();
                v.as_object_mut().unwrap().remove("authority_event_id");
                v
            },
        ] {
            assert!(validated_snapshot_authority_root(changed).is_err());
        }
        let mut full_range = value;
        full_range["authority_generation"] = serde_json::json!(u64::MAX.to_string());
        assert_eq!(
            validated_snapshot_authority_root(full_range).unwrap()["authority_generation"],
            u64::MAX.to_string()
        );
    }

    #[test]
    fn stale_authority_is_an_atomic_admission_rollback_error() {
        let realm_id = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x61; 32],
        ));
        let authority = CurrentRealmAuthority {
            realm_id,
            generation: 2,
            service_id: arkret_wire::DidCoreId::new("ak:did_core:web:station.example".to_owned())
                .unwrap(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x62; 32],
                ),
            ),
            last_handoff_ref: None,
        };
        assert!(
            require_atomic_admission_outcome(AuthorityCommitWriteOutcome::StaleAuthority(
                authority
            ))
            .is_err(),
            "returning Ok(StaleAuthority) would commit the preceding queue insert"
        );
        assert!(matches!(
            require_atomic_admission_outcome(AuthorityCommitWriteOutcome::Committed),
            Ok(AuthorityCommitWriteOutcome::Committed)
        ));
        assert!(matches!(
            require_atomic_admission_outcome(AuthorityCommitWriteOutcome::Duplicate),
            Ok(AuthorityCommitWriteOutcome::Duplicate)
        ));
    }

    #[test]
    fn duplicate_event_accepts_only_the_exact_stream_commit() {
        let existing = serde_json::json!({
            "commit_id":"ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "stream_position":7,
            "committed_at":"2026-09-21T00:00:00Z"
        });
        assert!(require_exact_commit_replay(&existing, &existing).is_ok());

        let divergent = serde_json::json!({
            "commit_id":"ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "stream_position":7,
            "committed_at":"2026-09-21T00:00:01Z"
        });
        assert!(matches!(
            require_exact_commit_replay(&existing, &divergent),
            Err(PersistenceError::Conflict(reason))
                if reason.starts_with("duplicate_conflict:")
        ));
    }

    #[test]
    fn mimi_migration_topology_preserves_optional_field_presence() {
        let absent = serde_json::json!({
            "hub_provider_id": "ak:did_core:web:hub.example",
            "local_provider_role": "hub"
        });
        let present_empty_followers = serde_json::json!({
            "hub_provider_id": "ak:did_core:web:hub.example",
            "local_provider_role": "hub",
            "follower_provider_ids": []
        });
        assert!(!mimi_migration_topology_matches(
            &absent,
            &present_empty_followers
        ));
        assert!(mimi_migration_topology_matches(&absent, &absent));
        assert_eq!(
            invalid_mimi_migration().conflict_code(),
            Some(coland_storage::ConflictCode::MimiRoomBindingMigrationProofInvalid)
        );
    }
}

#[derive(diesel::QueryableByName)]
struct PcrManifestRow {
    #[diesel(sql_type=Jsonb)]
    manifest: serde_json::Value,
}

impl PgAuthorityCommitStore {
    async fn install_handoff_inner(
        &self,
        handoff: &arkret_wire::RealmAuthorityHandoff,
        final_stream_heads: &[arkret_wire::CommitStreamHead],
        snapshot: &arkret_wire::RealmStateSnapshot,
        management: &arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest,
    ) -> PersistenceResult<()> {
        snapshot.require_full_recovery().map_err(invalid)?;
        management.validate_handoff(handoff).map_err(invalid)?;
        handoff.validate_shape().map_err(invalid)?;
        verify_snapshot_content_id(snapshot)?;
        if final_stream_heads.is_empty()
            || !final_stream_heads
                .windows(2)
                .all(|pair| pair[0].stream_ref < pair[1].stream_ref)
            || final_stream_heads
                .iter()
                .any(|head| head.stream_ref.realm_id() != Some(&handoff.realm_id))
        {
            return Err(invalid(
                "handoff stream heads must be non-empty, sorted, unique, and same-Realm",
            ));
        }
        let heads_digest = arkret_identifiers::Hash::new(
            arkret_canonical::canonical_sha256(&final_stream_heads)
                .map_err(PersistenceError::database)?,
        )
        .map_err(invalid)?;
        if heads_digest != handoff.final_stream_heads_digest
            || snapshot.snapshot_id != handoff.snapshot_ref
            || snapshot.realm_id != handoff.realm_id
            || snapshot.governance_generation != handoff.from_generation
            || snapshot.visible_stream_heads != final_stream_heads
            || signature_service_id(&snapshot.signature)? != handoff.from_service_id
        {
            return Err(invalid("handoff snapshot or stream-head binding mismatch"));
        }
        let snapshot_json = serde_json::to_value(snapshot).map_err(PersistenceError::database)?;
        let handoff_json = serde_json::to_value(handoff).map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::pcr_private_authority::require_transferable(conn, &handoff.realm_id).await?;
            let current = locked_authority(conn, &handoff.realm_id)
                .await?
                .ok_or_else(|| PersistenceError::NotFound("Realm authority not initialized".into()))?;
            if current.generation == handoff.to_generation
                && current.service_id == handoff.to_service_id
                && current.last_handoff_ref.as_ref() == Some(&handoff.handoff_id)
            {
                let held = sql_query("SELECT handoff_json FROM realm_authority_handoffs WHERE handoff_id=$1")
                    .bind::<Text,_>(handoff.handoff_id.as_str()).get_result::<HandoffRow>(&mut *conn).await?;
                let held_snapshot = sql_query("SELECT snapshot_json FROM realm_state_snapshots WHERE snapshot_id=$1")
                    .bind::<Text,_>(snapshot.snapshot_id.as_str()).get_result::<SnapshotRow>(&mut *conn).await?;
                if held.handoff_json != handoff_json || held_snapshot.snapshot_json != snapshot_json {
                    return Err(invalid("handoff replay differs from the installed original").into());
                }
                let held_management = sql_query("SELECT manifest FROM management_private_handoff_imports WHERE handoff_id=$1")
                    .bind::<Text,_>(handoff.handoff_id.as_str()).get_result::<PcrManifestRow>(&mut *conn).await?;
                if held_management.manifest != serde_json::to_value(management).map_err(invalid)? {
                    return Err(invalid("management handoff replay differs from its original manifest").into());
                }
                handoff_originals_in_connection(conn, &handoff.realm_id).await?;
                return Ok(());
            }
            if current.generation != handoff.from_generation
                || current.service_id != handoff.from_service_id
            {
                return Err(PersistenceError::Conflict("failed_precondition: stale Realm authority handoff".into()).into());
            }

            crate::realm_management_archive::verify_import(conn, management).await?;
            crate::mls_claim_finality::install_handoff_clock(conn, handoff).await?;

            let rows = sql_query(
                REALM_STREAM_HEADS_SQL,
            )
            .bind::<Text, _>(handoff.realm_id.as_str())
            .load::<HeadRow>(&mut *conn)
            .await?;
            let mut stored_heads = rows
                .into_iter()
                .map(|row| {
                    Ok(arkret_wire::CommitStreamHead {
                        stream_ref: decode_json(row.stream_ref, "commit stream ref")?,
                        stream_position: to_u64(row.stream_position, "stream position")?,
                        commit_id: decode_text(row.commit_id, "StreamCommit id")?,
                    })
                })
                .collect::<PersistenceResult<Vec<_>>>()?;
            stored_heads.sort_by(|left, right| left.stream_ref.cmp(&right.stream_ref));
            if stored_heads != final_stream_heads {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: handoff final stream heads do not match durable stream tails".into(),
                )
                .into());
            }
            let realm_head = final_stream_heads.iter().find(|head| {
                head.stream_ref
                    == arkret_wire::StreamRef::Realm {
                        realm_id: handoff.realm_id.clone(),
                    }
            });
            if realm_head.map(|head| &head.commit_id) != Some(&handoff.change_commit_id) {
                return Err(invalid("handoff change commit is not the final Realm stream head").into());
            }

            // The endpoint activates a pre-imported frozen state. A readable
            // member suffix or an inline current-only snapshot is insufficient.
            let originals = handoff_originals_in_connection(conn, &handoff.realm_id).await?;

            let change = originals.iter().find(|full| full.commit.commit_id == handoff.change_commit_id)
                .ok_or_else(|| invalid("handoff change original is not held"))?;
            if change.event.event_id != handoff.change_event_ref
                || change.event.kind != arkret_wire::EventKind::RealmGovernanceStationChange
                || change.commit.governance_generation != handoff.from_generation {
                return Err(invalid("handoff does not bind the outgoing committed change Event").into());
            }
            let payload: arkret_models_kernel::events_payloads::realm::RealmGovernanceStationChangePayload =
                serde_json::from_value(serde_json::to_value(&change.event.payload).map_err(PersistenceError::database)?).map_err(invalid)?;
            if payload.expected_governance_generation != handoff.from_generation
                || payload.new_governance_station_id != handoff.to_service_id
                || Some(&payload.expected_realm_stream_commit_id) != change.commit.previous_commit_ref.as_ref() {
                return Err(invalid("handoff differs from the accepted change CAS").into());
            }
            let mut watch_cells = std::collections::BTreeSet::new();
            for full in &originals {
                if full.event.kind == arkret_wire::EventKind::StrandWatchSet {
                    let payload: arkret_models_collaboration::events_payloads::strand::StrandWatchSetPayload = serde_json::from_value(
                        serde_json::to_value(&full.event.payload).map_err(PersistenceError::database)?
                    ).map_err(PersistenceError::database)?;
                    watch_cells.insert((full.commit.stream_ref.clone(), payload.strand_id, full.event.actor_id.clone()));
                }
            }
            for row in &snapshot.current_state_entries {
                let arkret_wire::CurrentState::Value { selector, .. } = row;
                if let arkret_wire::CurrentSelector::StrandWatch { strand_id, watcher_actor_id } = selector
                    && let Some(head) = final_stream_heads.iter().find(|head| {
                        matches!(head.stream_ref, arkret_wire::StreamRef::Realm { ref realm_id } if realm_id == &handoff.realm_id)
                    })
                {
                    watch_cells.insert((head.stream_ref.clone(), strand_id.clone(), watcher_actor_id.clone()));
                }
            }
            for (stream, strand, actor) in watch_cells {
                let head = final_stream_heads.iter().find(|head| head.stream_ref == stream)
                    .ok_or_else(|| invalid("handoff Watch namespace has no final head"))?;
                crate::strand_watch_current_states::require_current_basis_in_connection(
                    conn, &handoff.realm_id, head, &strand, &actor, ""
                ).await?;
            }
            let inventory = handoff_inventory_in_connection(conn, &originals).await?;
            arkret_models_kernel::authority_commit::validate_historical_signer_fact_inventory(&inventory, &originals).map_err(invalid)?;
            let material = handoff_current::frozen_material(conn, handoff, &originals).await?
                .ok_or_else(|| invalid("handoff typed current is not imported"))?;
            if !coland_storage::signed_snapshot_matches_material(snapshot, &material) {
                return Err(invalid("handoff Snapshot differs from the complete imported current and floors").into());
            }

            sql_query(
                "INSERT INTO realm_state_snapshots \
                 (snapshot_id, realm_id, governance_generation, snapshot_json, created_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (snapshot_id) DO NOTHING",
            )
            .bind::<Text, _>(snapshot.snapshot_id.as_str())
            .bind::<Text, _>(snapshot.realm_id.as_str())
            .bind::<BigInt, _>(to_i64(snapshot.governance_generation, "snapshot governance generation")?)
            .bind::<Jsonb, _>(&snapshot_json)
            .bind::<Timestamptz, _>(snapshot.created_at)
            .execute(&mut *conn)
            .await?;
            crate::issued_realm_snapshots::store_pages(conn,snapshot).await?;
            sql_query(
                "INSERT INTO realm_authority_handoffs \
                 (handoff_id, realm_id, from_generation, to_generation, from_service_id, to_service_id, handoff_json) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind::<Text, _>(handoff.handoff_id.as_str())
            .bind::<Text, _>(handoff.realm_id.as_str())
            .bind::<BigInt, _>(to_i64(handoff.from_generation, "handoff from_generation")?)
            .bind::<BigInt, _>(to_i64(handoff.to_generation, "handoff to_generation")?)
            .bind::<Text, _>(handoff.from_service_id.as_str())
            .bind::<Text, _>(handoff.to_service_id.as_str())
            .bind::<Jsonb, _>(&handoff_json)
            .execute(&mut *conn)
            .await?;
            handoff_replica::retain_outgoing_cut(conn, handoff, snapshot).await?;
            sql_query("INSERT INTO management_private_handoff_imports(handoff_id,realm_id,manifest) VALUES($1,$2,$3)")
                .bind::<Text,_>(handoff.handoff_id.as_str()).bind::<Text,_>(handoff.realm_id.as_str())
                .bind::<Jsonb,_>(serde_json::to_value(management).map_err(invalid)?).execute(&mut *conn).await?;
            // Preserve the transferred review ledger. Every decision and consume
            // rechecks its exact authority, policy, source and approver pins;
            // only a changed binding supersedes an unconsumed approval.
            sql_query(
                "UPDATE realm_authorities SET generation = $2, service_id = $3, \
                 authority_ref = $4, last_handoff_ref = $5, updated_at = now() WHERE realm_id = $1",
            )
            .bind::<Text, _>(handoff.realm_id.as_str())
            .bind::<BigInt, _>(to_i64(handoff.to_generation, "handoff to_generation")?)
            .bind::<Text, _>(handoff.to_service_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(arkret_wire::StreamCommitAuthorityRef::Handoff(handoff.handoff_id.clone())).map_err(PersistenceError::database)?)
            .bind::<Text, _>(handoff.handoff_id.as_str())
            .execute(&mut *conn)
            .await?;
            Ok(())
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

/// The Service producer, grant, approvals and candidate have been checked at the locked Realm cut.
pub(crate) async fn commit_realm_actor_creation_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if transaction.event.kind != arkret_wire::EventKind::RealmActorCreate {
        return Err(invalid("Realm actor creation unit requires its exact Event kind").into());
    }
    let outcome = commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorCreation,
        prepared,
    )
    .await?;
    if matches!(outcome, AuthorityCommitWriteOutcome::Committed) {
        crate::realm_actor_control::commit_creation(conn, &transaction.event, &transaction.commit)
            .await?;
    }
    Ok(outcome)
}

/// Called after the Applet producer was authorized at the locked Realm cut.
pub(crate) async fn commit_realm_ghost_creation_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    let payload = crate::realm_ghost::creation(&transaction.event)?
        .ok_or_else(|| invalid("Ghost creation unit requires its exact Event kind"))?;
    let outcome = commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmGhostCreation,
        prepared,
    )
    .await?;
    if matches!(outcome, AuthorityCommitWriteOutcome::Committed) {
        crate::realm_ghost::commit_creation(conn, &transaction.event, &transaction.commit, payload)
            .await?;
    }
    Ok(outcome)
}

/// Called only after the Realm Device unit has checked the original control
/// signature, possession proof, full current CAS and scope authorization.
pub(crate) async fn commit_verified_realm_device_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if transaction.event.kind != arkret_wire::EventKind::DeviceAuthorize
        || transaction.event.actor_id.as_realm_actor_id().is_none()
        || !matches!(
            transaction.event.scope_ref,
            arkret_wire::ScopeRef::RealmControl { .. }
        )
    {
        return Err(invalid("Realm Device unit requires its exact private authorization").into());
    }
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorDevice,
        None,
    )
    .await
}

/// The dedicated recovery unit has checked native proof, locked CAS and fences.
pub(crate) async fn commit_verified_realm_recovery_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if !matches!(
        transaction.event.kind,
        arkret_wire::EventKind::RealmActorRecoveryBegin
            | arkret_wire::EventKind::RealmActorControlReset
    ) || !matches!(
        transaction.event.scope_ref,
        arkret_wire::ScopeRef::RealmControl { .. }
    ) {
        return Err(invalid("Realm recovery unit requires its exact private Event").into());
    }
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorRecovery,
        None,
    )
    .await
}

/// Only the owner-control unit can publish these private state transitions.
pub(crate) async fn commit_verified_realm_owner_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if !matches!(
        transaction.event.kind,
        arkret_wire::EventKind::RealmActorStatusSet
            | arkret_wire::EventKind::RealmActorDevicesReset
            | arkret_wire::EventKind::RealmActorControlUpdate
            | arkret_wire::EventKind::RealmActorManagerChange
            | arkret_wire::EventKind::DeviceRevoke
    ) || transaction.event.actor_id.as_realm_actor_id().is_none()
        || !matches!(
            transaction.event.scope_ref,
            arkret_wire::ScopeRef::RealmControl { .. }
        )
    {
        return Err(invalid("owner control unit requires its private command").into());
    }
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorOwner,
        prepared,
    )
    .await
}

/// Only the guarded Account unit may publish private governance effects.
pub(crate) async fn commit_realm_actor_governance_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<AuthorityCommitWriteOutcome, PgTransactionError> {
    if !crate::realm_actor_governance::is_command(&transaction.event)
        || transaction.event.executed_by.is_some()
        || !matches!(
            transaction.event.scope_ref,
            arkret_wire::ScopeRef::RealmControl { .. }
        )
        || transaction
            .producer_signer_fact
            .as_ref()
            .and_then(|f| f.as_account_device())
            .is_none()
    {
        return Err(
            invalid("private governance requires its real Account Device signer fact").into(),
        );
    }
    commit_transaction_in_connection_with_device_guard(
        conn,
        transaction,
        VerifiedPcrUnit::RealmActorGovernance,
        prepared,
    )
    .await
}

#[cfg(test)]
#[path = "authority_commit/native_series_unit_tests.rs"]
mod native_series_unit_tests;

const MIMI_BINDING_CURRENT_SQL: &str = "SELECT b.mimi_room_uri,b.realm_id,b.current_commit_id,b.current_stream_position,b.current_event_id,b.value,c.stream_ref AS source_stream_ref \
             FROM mimi_room_binding_current_states b LEFT JOIN stream_commits c \
             ON c.commit_id=b.current_commit_id AND c.realm_id=b.realm_id \
             AND c.stream_position=b.current_stream_position AND c.commit_json->>'event_id'=b.current_event_id \
             WHERE b.mimi_room_uri=$1";

use arkret_models_kernel::events_payloads::realm::{RealmGenesis, RealmPurpose};

pub(crate) async fn accepted_ordinary_realm_purpose_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<RealmPurpose>> {
    let row = sql_query(
        "SELECT g.value FROM realm_bootstrap_current_states g \
             WHERE g.realm_id=$1 AND g.state_family='realm_genesis' \
               AND (EXISTS(SELECT 1 FROM stream_commits c \
                    WHERE c.commit_id=g.current_commit_id AND c.realm_id=g.realm_id \
                      AND c.stream_position=g.current_stream_position \
                      AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',g.realm_id)) \
                 OR EXISTS(SELECT 1 FROM replica_stream_anchors a \
                    WHERE a.realm_id=g.realm_id AND a.stream_key=$2 \
                      AND a.anchor_stream_position>=g.current_stream_position))",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(stream_key(&arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .get_result::<ProducerCurrentValueRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let genesis: RealmGenesis = decode_json(row.value, "accepted Realm genesis")?;
    genesis.validate().map_err(PersistenceError::database)?;
    Ok(match genesis.purpose {
        purpose @ (RealmPurpose::Collaboration | RealmPurpose::DirectConversation) => Some(purpose),
        _ => None,
    })
}

//! `ak.private.read_cursor.v1`: the account-private causal-first read cursor
//! winner (actor-private-effects.md §3.4, read-receipts.md §6.5).
//!
//! One transaction serializes a `(AccountId, realm_id, read_scope)` key,
//! answers an exact retry from the ledger, rechecks the producer guard,
//! classifies the candidate position against the current winner and writes
//! the winner and the ledger outcome together. Positions are committed Events
//! on the authorized Realm stream only. Never probe other streams.

use arkret_models_collaboration::objects::read_receipts::{
    BoundReadCursor, ReadCursor, ReadCursorMarker, merge_read_cursors,
};
use arkret_wire::{AccountId, ActorId, EndpointId, RealmId, StreamRef};
use coland_storage::{
    ReadCursorAdvance, ReadCursorAdvanceOutcome, ReadCursorAdvanceRefusal, ReadCursorStore,
};

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Binary, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, Timestamptz,
    async_trait, ids, pg_conn, sql_query,
};

#[derive(Clone)]
pub struct PgReadCursorStore {
    pub(crate) pool: PgPool,
}

impl PgReadCursorStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(QueryableByName)]
struct LedgerRow {
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Binary)]
    canonical_event_digest: Vec<u8>,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    outcome: Option<serde_json::Value>,
}

#[derive(QueryableByName)]
struct AnchorCommitRow {
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    anchor_commit_id: Option<String>,
}

#[derive(QueryableByName)]
struct TenureRow {
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(QueryableByName)]
struct JoinFloorRow {
    #[diesel(sql_type = BigInt, column_name = current_stream_position)]
    _position: i64,
}

#[derive(QueryableByName)]
struct PositionRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    stream_key: String,
    #[diesel(sql_type = Jsonb)]
    stream_ref: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
}

#[derive(QueryableByName)]
struct WinnerRow {
    #[diesel(sql_type = Text)]
    winning_event_id: String,
    #[diesel(sql_type = Text)]
    winner_sequence: String,
    #[diesel(sql_type = Jsonb)]
    cursor: serde_json::Value,
    #[diesel(sql_type = Timestamptz)]
    derived_updated_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Text)]
    position_stream_key: String,
    #[diesel(sql_type = BigInt)]
    position_stream_position: i64,
}

// Keep the authenticated endpoint outside the signed payload.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReadCursor {
    schema: String,
    actor_id: ActorId,
    endpoint: EndpointId,
    realm_id: RealmId,
    read_scope: arkret_wire::ReadCursorScope,
    position: arkret_wire::ReadCursorPosition,
}
impl From<&BoundReadCursor> for StoredReadCursor {
    fn from(c: &BoundReadCursor) -> Self {
        Self {
            schema: arkret_wire::SchemaId::READ_CURSOR_V1.into(),
            actor_id: c.actor_id.clone(),
            endpoint: c.endpoint.clone(),
            realm_id: c.realm_id.clone(),
            read_scope: c.read_scope.clone(),
            position: c.position.clone(),
        }
    }
}
fn stored_cursor(row: serde_json::Value) -> PersistenceResult<BoundReadCursor> {
    let c: StoredReadCursor = decode(row, "read cursor winner")?;
    if c.schema != arkret_wire::SchemaId::READ_CURSOR_V1 {
        return Err(PersistenceError::SchemaViolation(
            "invalid stored cursor schema".into(),
        ));
    }
    Ok((
        c.actor_id,
        c.endpoint,
        c.realm_id,
        ReadCursor {
            read_scope: c.read_scope,
            position: c.position,
        },
    )
        .into())
}
fn scope_key(cursor: &ReadCursor) -> PersistenceResult<String> {
    String::from_utf8(
        arkret_canonical::canonical_json_bytes(&cursor.read_scope)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?,
    )
    .map_err(|error| PersistenceError::Internal(error.to_string()))
}

fn marker(
    cursor: &BoundReadCursor,
    updated_at: arkret_canonical::Timestamp,
    winner_sequence: u64,
) -> ReadCursorMarker {
    ReadCursorMarker {
        realm_id: cursor.realm_id.clone(),
        endpoint: cursor.endpoint.clone(),
        read_scope: cursor.read_scope.clone(),
        position: cursor.position.clone(),
        updated_at,
        winner_sequence,
    }
}

fn decode<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
    what: &str,
) -> PersistenceResult<T> {
    serde_json::from_value(value)
        .map_err(|error| PersistenceError::Internal(format!("stored {what} is invalid: {error}")))
}

/// The candidate's commit coordinate once its visibility is proved.
struct ProvedPosition {
    stream_key: String,
    stream_position: i64,
}

/// Prove that `advance.cursor.position` names a committed Event of the Realm
/// that the owner can see, at this transaction's cut.
async fn prove_position(
    conn: &mut AsyncPgConnection,
    advance: &ReadCursorAdvance,
) -> Result<Result<ProvedPosition, ReadCursorAdvanceRefusal>, PgTransactionError> {
    let realm_id = advance.cursor.realm_id.as_str();
    let tenure = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1 FOR SHARE")
        .bind::<Text, _>(realm_id)
        .get_result::<TenureRow>(&mut *conn)
        .await
        .optional()?;
    let Some(tenure) = tenure else {
        return Ok(Err(ReadCursorAdvanceRefusal::Unproved(
            "this Station neither governs nor holds the Realm's committed history",
        )));
    };
    let is_governing_station = tenure.service_id == advance.station_id.as_str();
    let sidecar = crate::sidecar_authority_cut::private_id(conn, &advance.event.scope_ref).await?;
    let caller = ActorId::account(advance.owner.clone());
    let runtime = matches!(&advance.cursor.endpoint, EndpointId::AgentRuntime { .. });
    let mut controller = None;
    let sidecar_floor = if let Some(id) = &sidecar {
        if !is_governing_station {
            return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
        }
        let source = crate::sidecar_authority_cut::source_project(conn, id).await?;
        if runtime {
            let Some(owner) =
                crate::sidecar_access::controller_account_in_connection(conn, &source, id).await?
            else {
                return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
            };
            if owner.station_id != advance.station_id
                || owner == advance.owner
                || crate::sidecar_authority_cut::locked_in_connection(conn, &source, id, &owner)
                    .await?
                    .is_none()
            {
                return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
            }
            crate::pcr_private_authority::require_active_account_owner(conn, &owner).await?;
            controller = Some(ActorId::account(owner));
        }
        let Some(floor) =
            crate::sidecar_authority_cut::caller_floor_in_connection(conn, &source, id, &caller)
                .await?
        else {
            return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
        };
        Some(floor)
    } else {
        if runtime {
            let Some(owner) = crate::realm_authorization_cut::owned_controller_in_connection(
                conn,
                &advance.cursor.realm_id,
                &caller,
                advance.accepted_at,
            )
            .await?
            else {
                return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
            };
            controller = Some(owner);
        }
        let owner = caller.to_string();
        let Some(_membership) = sql_query(
            "SELECT current_stream_position FROM member_state_current_states \
         WHERE realm_id=$1 AND member_id=$2 AND membership='join' \
         AND NOT EXISTS (SELECT 1 FROM sidecars WHERE realm_id=$1) FOR SHARE",
        )
        .bind::<Text, _>(realm_id)
        .bind::<Text, _>(&owner)
        .get_result::<JoinFloorRow>(&mut *conn)
        .await
        .optional()?
        else {
            return Ok(Err(ReadCursorAdvanceRefusal::NotMember));
        };
        None
    };
    let token =
        ids::parse_event_id(advance.cursor.position.event_id.as_str()).ok_or_else(|| {
            PersistenceError::SchemaViolation("read cursor position Event id is invalid".to_owned())
        })?;
    let authorized_key = crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: advance.cursor.realm_id.clone(),
    })?;
    let Some(position) = sql_query(
        "SELECT c.realm_id, c.stream_key, c.stream_ref, c.stream_position FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed' AND c.realm_id=$2 AND c.stream_key=$3 AND c.stream_ref->>'kind'='realm'",
    )
    .bind::<Binary, _>(token.to_vec())
    .bind::<Text, _>(realm_id)
    .bind::<Text, _>(&authorized_key)
    .get_result::<PositionRow>(&mut *conn)
    .await
    .optional()?
    else {
        return Ok(Err(ReadCursorAdvanceRefusal::Unproved("position unavailable in the authorized Realm stream")));
    };
    if position.realm_id != realm_id {
        return Ok(Err(ReadCursorAdvanceRefusal::Unproved(
            "position unavailable in the authorized Realm stream",
        )));
    }
    let stream: StreamRef = decode(position.stream_ref, "read cursor position stream")?;
    if stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != &advance.cursor.realm_id
        || crate::authority_commit::stream_key(&stream)? != position.stream_key
    {
        return Err(PersistenceError::SchemaViolation(
            "read cursor position stream does not bind its accepted coordinate".into(),
        )
        .into());
    }
    let floor = match &stream {
        StreamRef::Realm { .. } if sidecar_floor.is_some() => sidecar_floor,
        StreamRef::Realm { realm_id } => {
            sql_query("SELECT 1 FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings' FOR SHARE")
                .bind::<Text, _>(realm_id.as_str()).execute(&mut *conn).await?;
            if is_governing_station {
                crate::account_stream_scan::caller_realm_floor_in_connection(
                    conn, realm_id, &caller,
                )
                .await?
            } else {
                let anchor_state = sql_query(
                    "SELECT anchor_commit_id FROM replica_stream_anchors \
                     WHERE realm_id=$1 AND stream_key=$2 FOR SHARE",
                )
                .bind::<Text, _>(realm_id.as_str())
                .bind::<Text, _>(&position.stream_key)
                .get_result::<AnchorCommitRow>(&mut *conn)
                .await
                .optional()?;
                match anchor_state {
                    None => {
                        return Ok(Err(ReadCursorAdvanceRefusal::Unproved(
                            "this Station neither governs nor holds an anchored replica of the Realm stream",
                        )));
                    }
                    Some(row) if row.anchor_commit_id.is_none() => {
                        return Ok(Err(ReadCursorAdvanceRefusal::Unproved(
                            "the held Realm stream is pending its bootstrap anchor",
                        )));
                    }
                    Some(_) => {}
                }
                crate::account_stream_scan::snapshot_realm_floor_in_connection(
                    conn, realm_id, &caller,
                )
                .await?
            }
        }
        _ => {
            return Ok(Err(ReadCursorAdvanceRefusal::Unproved(
                "the position stream visibility is not proved at this cut",
            )));
        }
    };
    let Some(floor) = floor else {
        return Ok(Err(ReadCursorAdvanceRefusal::PositionNotReadable));
    };
    if position.stream_position
        < i64::try_from(floor.oldest_position).map_err(PersistenceError::database)?
    {
        return Ok(Err(ReadCursorAdvanceRefusal::PositionNotReadable));
    }
    if let Some(owner) = &controller {
        let owner_floor = if let Some(id) = &sidecar {
            let source = crate::sidecar_authority_cut::source_project(conn, id).await?;
            crate::sidecar_authority_cut::controller_floor_in_connection(conn, &source, id, owner)
                .await?
        } else {
            crate::account_stream_scan::snapshot_realm_floor_in_connection(
                conn,
                &advance.cursor.realm_id,
                owner,
            )
            .await?
        };
        let Some(owner_floor) = owner_floor else {
            return Ok(Err(ReadCursorAdvanceRefusal::PositionNotReadable));
        };
        if position.stream_position
            < i64::try_from(owner_floor.oldest_position).map_err(PersistenceError::database)?
        {
            return Ok(Err(ReadCursorAdvanceRefusal::PositionNotReadable));
        }
    }
    // The target may be anywhere in the Realm stream, but a named track
    // must be registered on a Strand visible to this account at this cut.
    if let Some(track) = advance.cursor.read_scope.track.as_deref() {
        let strand_id = arkret_wire::StrandId::new(
            advance
                .cursor
                .read_scope
                .container_ref
                .as_deref()
                .unwrap_or_default(),
        )
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        for reader in std::iter::once(&caller).chain(controller.iter()) {
            let visible = crate::object_projection_reads::visible_strand_in_connection(
                conn,
                &advance.cursor.realm_id,
                &strand_id,
                reader,
            )
            .await?;
            if !visible.is_some_and(|strand| strand.tracks.contains_key(track)) {
                return Err(PersistenceError::SchemaViolation(
                    "read cursor track is not registered on a visible Strand".into(),
                )
                .into());
            }
        }
    }
    Ok(Ok(ProvedPosition {
        stream_key: position.stream_key,
        stream_position: position.stream_position,
    }))
}

async fn advance_in_connection(
    conn: &mut AsyncPgConnection,
    advance: &ReadCursorAdvance,
) -> Result<ReadCursorAdvanceOutcome, PgTransactionError> {
    crate::pcr_private_authority::require_active_account_owner(conn, &advance.owner).await?;
    let account_key = advance.owner.to_string();
    let realm_id = advance.cursor.realm_id.as_str();
    let read_scope_key = scope_key(&advance.cursor)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!(
            "actor-private-event:{}",
            advance.event.event_id.as_str()
        ))
        .execute(&mut *conn)
        .await?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!(
            "read-cursor:{account_key}:{realm_id}:{read_scope_key}"
        ))
        .execute(&mut *conn)
        .await?;
    if let Some(guard) = &advance.producer_guard {
        crate::authority_commit::check_self_producer_guard_in_connection(
            conn,
            &advance.event,
            guard,
            advance.accepted_at,
        )
        .await?;
    }
    if let Some(row) = sql_query(
        "SELECT kind, canonical_event_digest, outcome FROM actor_private_events \
         WHERE event_id=$1",
    )
    .bind::<Text, _>(advance.event.event_id.as_str())
    .get_result::<LedgerRow>(&mut *conn)
    .await
    .optional()?
    {
        if row.kind != arkret_wire::event_kind_str::READ_CURSOR_ADVANCE
            || row.canonical_event_digest != advance.canonical_event_digest
        {
            return Ok(ReadCursorAdvanceOutcome::Refused(
                ReadCursorAdvanceRefusal::DuplicateConflict,
            ));
        }
        return Ok(ReadCursorAdvanceOutcome::Replayed(decode(
            row.outcome.ok_or_else(|| {
                PersistenceError::Internal("read cursor advance has no outcome".to_owned())
            })?,
            "read cursor advance outcome",
        )?));
    }
    let candidate = match prove_position(conn, advance).await? {
        Ok(position) => position,
        Err(refusal) => return Ok(ReadCursorAdvanceOutcome::Refused(refusal)),
    };
    let current = sql_query(
        "SELECT winning_event_id, winner_sequence, cursor, derived_updated_at, position_stream_key, position_stream_position \
         FROM read_cursor_winners WHERE account_key=$1 AND realm_id=$2 AND read_scope_key=$3 \
         FOR UPDATE",
    )
    .bind::<Text, _>(&account_key)
    .bind::<Text, _>(realm_id)
    .bind::<Text, _>(&read_scope_key)
    .get_result::<WinnerRow>(&mut *conn)
    .await
    .optional()?;
    // Never restart a missing or rolled-back counter at one. The immutable
    // acceptance ledger retains each observed high water mark, including no-ops.
    let recorded = sql_query(
        "SELECT kind, canonical_event_digest, outcome FROM actor_private_events \
         WHERE kind='ak.read_cursor.advance' AND actor_id=$1 AND outcome->>'realm_id'=$2 \
         AND outcome->'read_scope'=$3 ORDER BY (outcome->>'winner_sequence')::numeric DESC LIMIT 1",
    )
    .bind::<Text, _>(advance.event.actor_id.to_string())
    .bind::<Text, _>(realm_id)
    .bind::<Jsonb, _>(
        serde_json::to_value(&advance.cursor.read_scope).map_err(PersistenceError::database)?,
    )
    .get_result::<LedgerRow>(&mut *conn)
    .await
    .optional()?;
    let unavailable = || {
        ReadCursorAdvanceOutcome::Refused(ReadCursorAdvanceRefusal::Unproved(
            "winner continuity unavailable",
        ))
    };
    if current.is_some() != recorded.is_some() {
        return Ok(unavailable());
    }
    let previous = current.as_ref().map(|row| row.winning_event_id.clone());
    let (outcome, candidate_won) = match current {
        None => (marker(&advance.cursor, advance.event.created_at, 1), true),
        Some(row) => {
            let current_cursor = stored_cursor(row.cursor)?;
            let Some(sequence) = row.winner_sequence.parse::<u64>().ok().filter(|v| *v > 0) else {
                return Ok(unavailable());
            };
            let stored = marker(&current_cursor, row.derived_updated_at, sequence);
            if recorded.and_then(|row| row.outcome)
                != Some(serde_json::to_value(&stored).map_err(PersistenceError::database)?)
                || row.position_stream_key != candidate.stream_key
            {
                return Ok(unavailable());
            }
            let current_id = arkret_wire::EventId::new(row.winning_event_id)
                .map_err(PersistenceError::database)?;
            let won = merge_read_cursors(
                (
                    &current_cursor,
                    u64::try_from(row.position_stream_position)
                        .map_err(PersistenceError::database)?,
                    &current_id,
                ),
                (
                    &advance.cursor,
                    u64::try_from(candidate.stream_position).map_err(PersistenceError::database)?,
                    &advance.event.event_id,
                ),
            );
            match won {
                Ok(true) => {
                    let Some(next) = sequence.checked_add(1) else {
                        return Ok(unavailable());
                    };
                    (
                        marker(&advance.cursor, advance.event.created_at, next),
                        true,
                    )
                }
                Ok(false) => (
                    marker(&current_cursor, row.derived_updated_at, sequence),
                    false,
                ),
                Err(_) => return Ok(unavailable()),
            }
        }
    };
    if candidate_won {
        sql_query(
            "INSERT INTO read_cursor_winners \
             (account_key, realm_id, read_scope_key, cursor, winning_event_id, \
              derived_updated_at, position_stream_key, position_stream_position, winner_sequence) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) \
             ON CONFLICT (account_key, realm_id, read_scope_key) DO UPDATE SET \
             cursor=EXCLUDED.cursor, winner_sequence=EXCLUDED.winner_sequence, winning_event_id=EXCLUDED.winning_event_id, \
             derived_updated_at=EXCLUDED.derived_updated_at, \
             position_stream_key=EXCLUDED.position_stream_key, \
             position_stream_position=EXCLUDED.position_stream_position",
        )
        .bind::<Text, _>(&account_key)
        .bind::<Text, _>(realm_id)
        .bind::<Text, _>(&read_scope_key)
        .bind::<Jsonb, _>(
            serde_json::to_value(StoredReadCursor::from(&advance.cursor))
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
        )
        .bind::<Text, _>(advance.event.event_id.as_str())
        .bind::<Timestamptz, _>(advance.event.created_at)
        .bind::<Text, _>(&candidate.stream_key)
        .bind::<BigInt, _>(candidate.stream_position)
        .bind::<Text, _>(outcome.winner_sequence.to_string())
        .execute(&mut *conn)
        .await?;
    }
    sql_query(
        "INSERT INTO actor_private_events \
         (id, event_id, actor_id, kind, canonical_event_digest, envelope, outcome, accepted_at) \
         VALUES ($1,$2,$3,'ak.read_cursor.advance',$4,$5,$6,$7)",
    )
    .bind::<Binary, _>(advance.event.event_id.token_bytes().to_vec())
    .bind::<Text, _>(advance.event.event_id.as_str())
    .bind::<Text, _>(advance.event.actor_id.to_string())
    .bind::<Binary, _>(&advance.canonical_event_digest)
    .bind::<Jsonb, _>(
        serde_json::to_value(&advance.event)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?,
    )
    .bind::<Jsonb, _>(
        serde_json::to_value(&outcome)
            .map_err(|error| PersistenceError::Internal(error.to_string()))?,
    )
    .bind::<Timestamptz, _>(advance.accepted_at)
    .execute(&mut *conn)
    .await?;
    if candidate_won && matches!(advance.cursor.endpoint, EndpointId::Device { .. }) {
        crate::devices::stage_read_cursor_updates(conn, advance, previous.as_deref()).await?;
    }
    Ok(ReadCursorAdvanceOutcome::Accepted {
        marker: outcome,
        candidate_won,
    })
}

#[async_trait]
impl ReadCursorStore for PgReadCursorStore {
    async fn advance(
        &self,
        advance: &ReadCursorAdvance,
    ) -> PersistenceResult<ReadCursorAdvanceOutcome> {
        match (&advance.cursor.endpoint, &advance.producer_guard) {
            (
                EndpointId::AgentRuntime {
                    verification_method,
                },
                Some(coland_storage::SelfProducerCommitGuard::Agent {
                    verification_method: method,
                    ..
                }),
            ) if verification_method == method => {}
            (EndpointId::Device { device_id }, Some(guard))
                if guard
                    .human_device_selector()
                    .is_some_and(|s| s.device_id == device_id.as_str()) => {}
            (EndpointId::Device { .. }, None) => {}
            _ => {
                return Err(PersistenceError::SchemaViolation(
                    "read cursor endpoint differs from authenticated signer".into(),
                ));
            }
        }
        let bound = BoundReadCursor::from_event(&advance.event, advance.cursor.endpoint.clone())
            .map_err(PersistenceError::wire_validation)?;
        if serde_json::to_value(&bound.cursor).map_err(PersistenceError::database)?
            != serde_json::to_value(&advance.cursor.cursor).map_err(PersistenceError::database)?
            || advance.cursor.actor_id != ActorId::account(advance.owner.clone())
            || advance.event.actor_id != advance.cursor.actor_id
            || advance
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != advance.cursor.realm_id
            || advance.event.kind != arkret_wire::EventKind::ReadCursorAdvance
        {
            return Err(PersistenceError::SchemaViolation(
                "read cursor advance owner, actor, Realm or kind is not bound".to_owned(),
            ));
        }
        if advance.canonical_event_digest.len() != 32 {
            return Err(PersistenceError::SchemaViolation(
                "read cursor advance digest must be 32 bytes".to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            advance_in_connection(conn, advance).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn list(
        &self,
        owner: &AccountId,
        realm_id: Option<&RealmId>,
    ) -> PersistenceResult<Vec<ReadCursorMarker>> {
        let mut conn = pg_conn(&self.pool).await?;
        let rows = sql_query(
            "SELECT winning_event_id, winner_sequence, cursor, derived_updated_at, position_stream_key, position_stream_position \
             FROM read_cursor_winners WHERE account_key=$1 AND ($2 = '' OR realm_id=$2) \
             ORDER BY realm_id COLLATE \"C\", read_scope_key COLLATE \"C\"",
        )
        .bind::<Text, _>(owner.to_string())
        .bind::<Text, _>(realm_id.map_or("", RealmId::as_str))
        .load::<WinnerRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| {
                let cursor = stored_cursor(row.cursor)?;
                Ok(marker(
                    &cursor,
                    row.derived_updated_at,
                    row.winner_sequence
                        .parse()
                        .map_err(PersistenceError::database)?,
                ))
            })
            .collect()
    }
}

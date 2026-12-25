//! Authorized plaintext-scope read-only server search over a single Realm
//! (`ak.self.realm.content.read.search.v1`, `privacy-preserving-search.md` §4.1).
//!
//! No plaintext search index is maintained for E2EE or unauthorized scopes.
//! Every call (including every cursor continuation) re-evaluates caller
//! membership, `search_policy`, `plaintext_visible_services`, MLS activation,
//! `history_access` floor, `object_redaction`, and `moderation_state` inside a
//! single `REPEATABLE READ` transaction.

use arkret_canonical::Timestamp;
use arkret_models_collaboration::objects::productivity::{
    SearchDataClass, SearchPolicy, SearchProfileRef,
};
use arkret_models_collaboration::objects::queries::{
    SearchMatchView, SearchObjectKind, SearchObjectState, SearchRequestBody, SearchResponseBody,
};
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextVisibleService, PlaintextVisibleServiceKind,
};
use arkret_wire::{
    CommittedEventFullView, CommittedEventView, DidCoreId, Event, EventId, PlaintextDataClassKind,
    RealmId, ReasonCode, ScopeRef, StreamCommit, StreamCommitId,
};
use base64::Engine as _;
use diesel::sql_types::{Array, BigInt, Bool, Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use crate::{
    AsyncPgConnection, PersistenceError, PersistenceResult, PgPool, PgTransactionError, pg_conn,
};

const DEFAULT_LIMIT: i64 = 25;
const MAX_LIMIT: i64 = 100;
const MAX_SNIPPET_CHARS: usize = 512;

fn forbidden(detail: impl AsRef<str>) -> PgTransactionError {
    PersistenceError::Conflict(format!(
        "{}: {}",
        ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN,
        detail.as_ref()
    ))
    .into()
}

#[derive(QueryableByName)]
struct RealmSettingsRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct ExistsRow {
    #[diesel(sql_type = Bool)]
    exists: bool,
}

#[derive(QueryableByName)]
struct JoinFloorRow {
    #[diesel(sql_type = Nullable<BigInt>)]
    floor_position: Option<i64>,
}

#[derive(QueryableByName)]
struct MaxPositionRow {
    #[diesel(sql_type = Nullable<BigInt>)]
    max_position: Option<i64>,
}

#[derive(QueryableByName)]
struct SearchCandidateRow {
    #[diesel(sql_type = Text)]
    object_ref: String,
    #[diesel(sql_type = Jsonb)]
    scope_ref: Value,
    #[diesel(sql_type = Text)]
    event_id: String,
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Nullable<Text>)]
    text_source: Option<String>,
    #[diesel(sql_type = BigInt)]
    created_at_ms: i64,
    #[diesel(sql_type = Nullable<Jsonb>)]
    event_envelope: Option<Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    commit_json: Option<Value>,
}

struct SearchAuthz {
    allow_snippet: bool,
}

#[derive(Debug, Clone)]
struct SearchCursor {
    cut_position: i64,
    last_position: i64,
    last_commit_id: String,
}

impl SearchCursor {
    fn encode(&self) -> String {
        let raw = format!(
            "{}:{}:{}",
            self.cut_position, self.last_position, self.last_commit_id
        );
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
        format!("ak:cursor:{encoded}")
    }

    fn decode(value: &str) -> PersistenceResult<Self> {
        arkret_wire::cursor::validate_stream_cursor(value, "search cursor")
            .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
        let suffix = value.strip_prefix("ak:cursor:").unwrap_or_default();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(suffix.as_bytes())
            .map_err(|_| {
                PersistenceError::SchemaViolation("invalid search cursor encoding".into())
            })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| PersistenceError::SchemaViolation("invalid search cursor utf8".into()))?;
        let mut parts = text.splitn(3, ':');
        let cut_position = parts
            .next()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .ok_or_else(|| PersistenceError::SchemaViolation("invalid search cursor cut".into()))?;
        let last_position = parts
            .next()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("invalid search cursor position".into())
            })?;
        let last_commit_id = parts
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("invalid search cursor commit".into())
            })?
            .to_owned();
        Ok(Self {
            cut_position,
            last_position,
            last_commit_id,
        })
    }
}

fn requested_kinds(request: &SearchRequestBody) -> (bool, bool, bool) {
    match request.object_kinds.as_deref() {
        None | Some([]) => (true, true, true),
        Some(kinds) => (
            kinds.contains(&SearchObjectKind::Space),
            kinds.contains(&SearchObjectKind::Strand),
            kinds.contains(&SearchObjectKind::Message),
        ),
    }
}

fn entry_is_active_station_grant(
    entry: &PlaintextVisibleService,
    station_service_id: &DidCoreId,
    evaluation_time: Timestamp,
) -> bool {
    if entry.service_id != *station_service_id
        || entry.service_kind != PlaintextVisibleServiceKind::Station
    {
        return false;
    }
    entry
        .expires_at
        .is_none_or(|expires_at| expires_at > evaluation_time)
}

fn authorize_search(
    settings_value: Option<&Value>,
    mls_active: bool,
    station_service_id: &DidCoreId,
    want_space: bool,
    want_strand: bool,
    want_message: bool,
    evaluation_time: Timestamp,
) -> Result<SearchAuthz, PgTransactionError> {
    let settings = settings_value.ok_or_else(|| {
        forbidden("realm_settings missing; authorized plaintext search is disabled")
    })?;

    let search_policy_val = settings.get("search_policy").ok_or_else(|| {
        forbidden("realm_settings.search_policy missing; authorized plaintext search is disabled")
    })?;
    let search_policy: SearchPolicy = serde_json::from_value(search_policy_val.clone())
        .map_err(|err| forbidden(format!("invalid search_policy: {err}")))?;
    search_policy
        .validate()
        .map_err(|err| forbidden(format!("invalid search_policy: {err}")))?;

    if !search_policy
        .enabled_profile_refs
        .contains(&SearchProfileRef::AuthorizedPlaintext)
    {
        return Err(forbidden(
            "ak.profile.search.authorized_plaintext.v1 is not enabled in search_policy",
        ));
    }

    let pvs: Vec<PlaintextVisibleService> = settings
        .get("plaintext_visible_services")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|err| forbidden(format!("invalid plaintext_visible_services: {err}")))?
        .unwrap_or_default();

    let matching_entries: Vec<&PlaintextVisibleService> = pvs
        .iter()
        .filter(|entry| entry_is_active_station_grant(entry, station_service_id, evaluation_time))
        .collect();

    if mls_active {
        if !search_policy
            .allowed_service_ids
            .contains(station_service_id)
        {
            return Err(forbidden(
                "station service_id is not listed in search_policy.allowed_service_ids",
            ));
        }
        let has_required_grant = matching_entries.iter().any(|entry| {
            let classes = &entry.data_classes;
            let has_index = classes.contains(&PlaintextDataClassKind::FullTextIndex);
            let has_message =
                !want_message || classes.contains(&PlaintextDataClassKind::MessageContent);
            let has_strand = !(want_space || want_strand)
                || classes.contains(&PlaintextDataClassKind::StrandContent);
            has_index && has_message && has_strand
        });
        if !has_required_grant {
            return Err(forbidden(
                "station lacks unexpired full_text_index and content-class authorization in plaintext_visible_services",
            ));
        }
    }

    let policy_allows_snippet = search_policy
        .data_classes
        .contains(&SearchDataClass::Plaintext)
        || search_policy
            .data_classes
            .contains(&SearchDataClass::ReversibleSummary);
    let allow_snippet = policy_allows_snippet
        && matching_entries.iter().any(|entry| {
            entry
                .data_classes
                .contains(&PlaintextDataClassKind::SearchSnippet)
        });

    Ok(SearchAuthz { allow_snippet })
}

async fn realm_history_floor(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &arkret_wire::ActorId,
    settings_value: &Value,
) -> Result<i64, PgTransactionError> {
    let history_access = settings_value
        .get("history_access")
        .and_then(Value::as_str)
        .unwrap_or("since_join");
    if history_access != "since_join" {
        return Ok(0);
    }
    let actor_json = serde_json::to_value(actor).map_err(PersistenceError::database)?;
    let row = sql_query(
        "SELECT MIN(c.stream_position) AS floor_position \
         FROM stream_commits c \
         JOIN canonical_events e ON e.pk = c.event_pk \
         WHERE c.realm_id = $1 \
           AND c.stream_ref->>'kind' = 'realm' \
           AND e.kind = 'ak.realm.member.join' \
           AND e.envelope->'actor_id' = $2",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Jsonb, _>(actor_json)
    .get_result::<JoinFloorRow>(&mut *conn)
    .await
    .optional()?;
    Ok(row.and_then(|r| r.floor_position).unwrap_or(0))
}

fn build_snippet(source: &str, query: &str) -> Option<String> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return None;
    }
    let needle = query.trim().to_lowercase();
    let lower = trimmed.to_lowercase();
    let char_offset = if let Some(byte_pos) = lower.find(&needle) {
        trimmed[..byte_pos].chars().count().saturating_sub(48)
    } else {
        0
    };
    let snippet: String = trimmed
        .chars()
        .skip(char_offset)
        .take(MAX_SNIPPET_CHARS)
        .collect();
    let snippet = snippet.trim().to_owned();
    (!snippet.is_empty()).then_some(snippet)
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('%');
    out
}

pub(crate) async fn execute(
    pool: &PgPool,
    realm: &RealmId,
    actor: &arkret_wire::ActorId,
    station_service_id: &DidCoreId,
    request: &SearchRequestBody,
    evaluation_time: Timestamp,
) -> PersistenceResult<Option<SearchResponseBody>> {
    request
        .validate()
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;

    let cursor = request
        .cursor
        .as_deref()
        .map(SearchCursor::decode)
        .transpose()?;

    let limit = request
        .limit
        .map(i64::from)
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, MAX_LIMIT);
    let fetch_limit = limit + 1;
    let (want_space, want_strand, want_message) = requested_kinds(request);
    let include_committed_events = request.include_committed_events.unwrap_or(false);
    let pattern = escape_like_pattern(&request.query);

    let time_not_before_ms = request
        .time_range
        .as_ref()
        .and_then(|r| r.not_before)
        .map(Timestamp::as_millisecond);
    let time_expires_at_ms = request
        .time_range
        .as_ref()
        .and_then(|r| r.expires_at)
        .map(Timestamp::as_millisecond);

    let state_filter: Option<Vec<String>> = request.states.as_ref().map(|states| {
        states
            .iter()
            .map(|s| match s {
                SearchObjectState::Active => "active".to_owned(),
                SearchObjectState::Archived => "archived".to_owned(),
            })
            .collect()
    });
    let stage_filter: Option<Vec<String>> = request.stages.as_ref().map(|stages| {
        stages
            .iter()
            .map(|s| {
                serde_json::to_value(s)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            })
            .collect()
    });
    let space_filter: Option<Vec<String>> = request
        .space_ids
        .as_ref()
        .map(|ids| ids.iter().map(|id| id.as_str().to_owned()).collect());
    let strand_filter: Option<Vec<String>> = request
        .strand_ids
        .as_ref()
        .map(|ids| ids.iter().map(|id| id.as_str().to_owned()).collect());

    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;

        // 1. Live caller read gate (404 when unauthorized so Realm existence is not leaked).
        if !crate::authority_commit::accepted_realm_reader_in_connection(conn, realm, actor).await?
        {
            return Ok(None);
        }

        // 2. Load current realm_settings and MLS activation state.
        let settings_row = sql_query(
            "SELECT b.value AS value FROM realm_bootstrap_current_states b \
             WHERE b.realm_id = $1 AND b.state_family = 'realm_settings'",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<RealmSettingsRow>(&mut *conn)
        .await
        .optional()?;

        let mls_row = sql_query(
            "SELECT EXISTS (SELECT 1 FROM mls_group_current_states WHERE realm_id = $1) AS exists",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<ExistsRow>(&mut *conn)
        .await?;

        // 3. Enforce authorized_plaintext_search gate FIRST before touching any content table.
        let authz = authorize_search(
            settings_row.as_ref().map(|r| &r.value),
            mls_row.exists,
            station_service_id,
            want_space,
            want_strand,
            want_message,
            evaluation_time,
        )?;

        let settings_value = settings_row
            .as_ref()
            .map(|r| &r.value)
            .expect("checked above");
        let history_floor = realm_history_floor(conn, realm, actor, settings_value).await?;

        let cut_position = match &cursor {
            Some(c) => c.cut_position,
            None => sql_query(
                "SELECT MAX(stream_position) AS max_position FROM stream_commits \
                 WHERE realm_id = $1 AND stream_ref->>'kind' = 'realm'",
            )
            .bind::<Text, _>(realm.as_str())
            .get_result::<MaxPositionRow>(&mut *conn)
            .await?
            .max_position
            .unwrap_or(0),
        };
        let last_position = cursor.as_ref().map(|c| c.last_position);
        let last_commit_id = cursor.as_ref().map(|c| c.last_commit_id.clone());

        // 4. Live filtered query across authorized plaintext objects.
        // Every row is re-checked against live object_redaction_current_states,
        // moderation_state_current_states, history_access floor, and cut_position.
        let mut rows: Vec<SearchCandidateRow> = Vec::new();

        if want_message && state_filter.is_none() && stage_filter.is_none() {
            let msg_rows = sql_query(
                "SELECT \
                    m.message_id AS object_ref, \
                    e.scope_ref AS scope_ref, \
                    m.event_id AS event_id, \
                    c.commit_id AS commit_id, \
                    c.stream_position AS stream_position, \
                    COALESCE(m.content->>'text', m.content->>'body', m.content::text) AS text_source, \
                    (EXTRACT(EPOCH FROM m.created_at) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM messages m \
                 JOIN canonical_events e ON e.envelope->>'event_id' = m.event_id \
                 JOIN stream_commits c ON c.event_pk = e.pk \
                 WHERE m.realm_id = $1 \
                   AND m.encrypted = false \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND COALESCE(m.content->>'text', m.content->>'body', m.content::text) ILIKE $6 ESCAPE '\\' \
                   AND ($7::text[] IS NULL OR m.thread_id = ANY($7::text[])) \
                   AND ($9::bigint IS NULL OR m.created_at >= to_timestamp($9::double precision / 1000.0)) \
                   AND ($10::bigint IS NULL OR m.created_at < to_timestamp($10::double precision / 1000.0)) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM object_redaction_current_states r \
                       WHERE r.realm_id = $1 AND r.target_ref IN (m.message_id, m.event_id) \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM moderation_state_current_states mod \
                       WHERE mod.realm_id = $1 AND mod.target_ref IN (m.message_id, m.event_id) \
                         AND jsonb_array_length(mod.value->'active_decisions') > 0 \
                   ) \
                 ORDER BY c.stream_position DESC, c.commit_id DESC \
                 LIMIT $11",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<BigInt, _>(history_floor)
            .bind::<BigInt, _>(cut_position)
            .bind::<Nullable<BigInt>, _>(last_position)
            .bind::<Nullable<Text>, _>(last_commit_id.clone())
            .bind::<Text, _>(&pattern)
            .bind::<Nullable<Array<Text>>, _>(strand_filter.clone())
            .bind::<Bool, _>(include_committed_events)
            .bind::<Nullable<BigInt>, _>(time_not_before_ms)
            .bind::<Nullable<BigInt>, _>(time_expires_at_ms)
            .bind::<BigInt, _>(fetch_limit)
            .load::<SearchCandidateRow>(&mut *conn)
            .await?;
            rows.extend(msg_rows);
        }

        if want_strand {
            let strand_rows = sql_query(
                "SELECT \
                    s.strand_id AS object_ref, \
                    e.scope_ref AS scope_ref, \
                    e.envelope->>'event_id' AS event_id, \
                    c.commit_id AS commit_id, \
                    c.stream_position AS stream_position, \
                    COALESCE(s.value->>'title', s.value->>'summary', s.value::text) AS text_source, \
                    (EXTRACT(EPOCH FROM s.updated_at) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM strand_current_states s \
                 JOIN stream_commits c ON c.commit_id = s.current_commit_id \
                 JOIN canonical_events e ON e.pk = c.event_pk \
                 WHERE s.realm_id = $1 \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND COALESCE(s.value->>'title', s.value->>'summary', s.value::text) ILIKE $6 ESCAPE '\\' \
                   AND ($7::text[] IS NULL OR s.strand_id = ANY($7::text[])) \
                   AND ($9::text[] IS NULL OR (s.value #>> '{topic,space_id}') = ANY($9::text[])) \
                   AND ($10::text[] IS NULL OR (s.value->>'state') = ANY($10::text[])) \
                   AND ($11::text[] IS NULL OR (s.value->>'stage') = ANY($11::text[])) \
                   AND ($12::bigint IS NULL OR s.updated_at >= to_timestamp($12::double precision / 1000.0)) \
                   AND ($13::bigint IS NULL OR s.updated_at < to_timestamp($13::double precision / 1000.0)) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM object_redaction_current_states r \
                       WHERE r.realm_id = $1 AND r.target_ref IN (s.strand_id, e.envelope->>'event_id') \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM moderation_state_current_states mod \
                       WHERE mod.realm_id = $1 AND mod.target_ref IN (s.strand_id, e.envelope->>'event_id') \
                         AND jsonb_array_length(mod.value->'active_decisions') > 0 \
                   ) \
                 ORDER BY c.stream_position DESC, c.commit_id DESC \
                 LIMIT $14",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<BigInt, _>(history_floor)
            .bind::<BigInt, _>(cut_position)
            .bind::<Nullable<BigInt>, _>(last_position)
            .bind::<Nullable<Text>, _>(last_commit_id.clone())
            .bind::<Text, _>(&pattern)
            .bind::<Nullable<Array<Text>>, _>(strand_filter.clone())
            .bind::<Bool, _>(include_committed_events)
            .bind::<Nullable<Array<Text>>, _>(space_filter.clone())
            .bind::<Nullable<Array<Text>>, _>(state_filter.clone())
            .bind::<Nullable<Array<Text>>, _>(stage_filter.clone())
            .bind::<Nullable<BigInt>, _>(time_not_before_ms)
            .bind::<Nullable<BigInt>, _>(time_expires_at_ms)
            .bind::<BigInt, _>(fetch_limit)
            .load::<SearchCandidateRow>(&mut *conn)
            .await?;
            rows.extend(strand_rows);
        }

        if want_space && strand_filter.is_none() && stage_filter.is_none() {
            let space_rows = sql_query(
                "SELECT \
                    sp.space_id AS object_ref, \
                    e.scope_ref AS scope_ref, \
                    e.envelope->>'event_id' AS event_id, \
                    c.commit_id AS commit_id, \
                    c.stream_position AS stream_position, \
                    COALESCE(sp.value->>'title', sp.value->>'name', sp.value::text) AS text_source, \
                    (EXTRACT(EPOCH FROM sp.updated_at) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM space_current_states sp \
                 JOIN stream_commits c ON c.commit_id = sp.current_commit_id \
                 JOIN canonical_events e ON e.pk = c.event_pk \
                 WHERE sp.realm_id = $1 \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND COALESCE(sp.value->>'title', sp.value->>'name', sp.value::text) ILIKE $6 ESCAPE '\\' \
                   AND ($7::text[] IS NULL OR sp.space_id = ANY($7::text[])) \
                   AND ($9::text[] IS NULL OR (sp.value->>'state') = ANY($9::text[])) \
                   AND ($10::bigint IS NULL OR sp.updated_at >= to_timestamp($10::double precision / 1000.0)) \
                   AND ($11::bigint IS NULL OR sp.updated_at < to_timestamp($11::double precision / 1000.0)) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM object_redaction_current_states r \
                       WHERE r.realm_id = $1 AND r.target_ref IN (sp.space_id, e.envelope->>'event_id') \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM moderation_state_current_states mod \
                       WHERE mod.realm_id = $1 AND mod.target_ref IN (sp.space_id, e.envelope->>'event_id') \
                         AND jsonb_array_length(mod.value->'active_decisions') > 0 \
                   ) \
                 ORDER BY c.stream_position DESC, c.commit_id DESC \
                 LIMIT $12",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<BigInt, _>(history_floor)
            .bind::<BigInt, _>(cut_position)
            .bind::<Nullable<BigInt>, _>(last_position)
            .bind::<Nullable<Text>, _>(last_commit_id)
            .bind::<Text, _>(&pattern)
            .bind::<Nullable<Array<Text>>, _>(space_filter)
            .bind::<Bool, _>(include_committed_events)
            .bind::<Nullable<Array<Text>>, _>(state_filter)
            .bind::<Nullable<BigInt>, _>(time_not_before_ms)
            .bind::<Nullable<BigInt>, _>(time_expires_at_ms)
            .bind::<BigInt, _>(fetch_limit)
            .load::<SearchCandidateRow>(&mut *conn)
            .await?;
            rows.extend(space_rows);
        }

        rows.sort_by(|a, b| {
            b.stream_position
                .cmp(&a.stream_position)
                .then_with(|| b.commit_id.cmp(&a.commit_id))
        });

        let has_more = rows.len() as i64 > limit;
        rows.truncate(limit as usize);

        let next_cursor = if has_more {
            rows.last().map(|last| {
                SearchCursor {
                    cut_position,
                    last_position: last.stream_position,
                    last_commit_id: last.commit_id.clone(),
                }
                .encode()
            })
        } else {
            None
        };

        let mut matches = Vec::with_capacity(rows.len());
        for row in rows {
            let scope_ref: ScopeRef = serde_json::from_value(row.scope_ref).map_err(|err| {
                PersistenceError::SchemaViolation(format!("invalid search match scope_ref: {err}"))
            })?;
            let event_id = EventId::new(row.event_id).map_err(|err| {
                PersistenceError::SchemaViolation(format!("invalid search match event_id: {err}"))
            })?;
            let commit_id = StreamCommitId::new(row.commit_id).map_err(|err| {
                PersistenceError::SchemaViolation(format!("invalid search match commit_id: {err}"))
            })?;
            let stream_position = u64::try_from(row.stream_position).map_err(|_| {
                PersistenceError::SchemaViolation("negative search match stream_position".into())
            })?;
            let created_at = Timestamp::from_millisecond(row.created_at_ms).map_err(|err| {
                PersistenceError::SchemaViolation(format!("invalid search match created_at: {err}"))
            })?;

            let snippet = if authz.allow_snippet {
                row.text_source
                    .as_deref()
                    .and_then(|source| build_snippet(source, &request.query))
            } else {
                None
            };

            let committed_event = if include_committed_events {
                if let (Some(env), Some(cj)) = (row.event_envelope, row.commit_json) {
                    let event: Event = serde_json::from_value(env).map_err(|err| {
                        PersistenceError::SchemaViolation(format!(
                            "invalid search match event envelope: {err}"
                        ))
                    })?;
                    let commit: StreamCommit = serde_json::from_value(cj).map_err(|err| {
                        PersistenceError::SchemaViolation(format!(
                            "invalid search match stream commit: {err}"
                        ))
                    })?;
                    Some(Box::new(CommittedEventView::Full(CommittedEventFullView {
                        event,
                        commit,
                    })))
                } else {
                    None
                }
            } else {
                None
            };

            matches.push(SearchMatchView {
                object_ref: row.object_ref,
                scope_ref,
                event_id,
                commit_id,
                stream_position,
                snippet,
                committed_event,
                created_at,
            });
        }

        let response = SearchResponseBody {
            matches,
            next_cursor,
            has_more,
        };
        response
            .validate()
            .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
        Ok(Some(response))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

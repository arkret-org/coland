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
    ActorId, CommittedEventFullView, CommittedEventView, DidCoreId, Event, EventId,
    PlaintextDataClassKind, RealmId, ReasonCode, ScopeRef, StreamCommit, StreamCommitId,
};
use base64::Engine as _;
use diesel::sql_types::{Array, BigInt, Bool, Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

use crate::{PersistenceError, PersistenceResult, PgPool, PgTransactionError, pg_conn};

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

fn cursor_invalid(detail: impl AsRef<str>) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: {}",
        ReasonCode::CURSOR_INVALID,
        detail.as_ref()
    ))
}

fn cursor_integrity_invalid(detail: impl AsRef<str>) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: {}",
        ReasonCode::CURSOR_INTEGRITY_INVALID,
        detail.as_ref()
    ))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SearchAuthz {
    allow_snippet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchCursor {
    cut_position: i64,
    last_position: i64,
    last_commit_id: String,
    context_digest: String,
}

fn compute_search_cursor_context_digest(
    station_service_id: &DidCoreId,
    realm: &RealmId,
    actor: &ActorId,
    request: &SearchRequestBody,
) -> PersistenceResult<String> {
    let mut normalized = request.clone();
    normalized.cursor = None;
    normalized.limit = None;
    let binding = json!([
        "coland.search.cursor_context.v1",
        station_service_id,
        realm,
        actor,
        normalized,
    ]);
    let jcs = arkret_canonical::canonical_json_bytes(&binding)
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
    Ok(arkret_canonical::sha256_hex(&jcs))
}

impl SearchCursor {
    fn encode(&self) -> String {
        let raw = format!(
            "{}:{}:{}:{}",
            self.cut_position, self.last_position, self.last_commit_id, self.context_digest
        );
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
        format!("ak:cursor:{encoded}")
    }

    fn decode_and_verify(value: &str, expected_context_digest: &str) -> PersistenceResult<Self> {
        arkret_wire::cursor::validate_stream_cursor(value, "search cursor")
            .map_err(|err| cursor_invalid(err.to_string()))?;
        let suffix = value
            .strip_prefix("ak:cursor:")
            .ok_or_else(|| cursor_invalid("missing ak:cursor: prefix"))?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(suffix.as_bytes())
            .map_err(|_| cursor_invalid("invalid search cursor base64url encoding"))?;
        if base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes) != suffix {
            return Err(cursor_invalid(
                "non-canonical search cursor base64url tail bits",
            ));
        }
        let text =
            String::from_utf8(bytes).map_err(|_| cursor_invalid("invalid search cursor utf8"))?;
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() < 4 {
            return Err(cursor_integrity_invalid(
                "search cursor omits context binding digest",
            ));
        }
        let cut_position = parts[0]
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or_else(|| cursor_invalid("invalid search cursor cut"))?;
        let last_position = parts[1]
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or_else(|| cursor_invalid("invalid search cursor position"))?;
        let context_digest = parts[parts.len() - 1];
        if context_digest.len() != 64
            || !context_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(cursor_invalid("invalid search cursor context digest"));
        }
        let last_commit_id = parts[2..parts.len() - 1].join(":");
        if last_commit_id.is_empty() || StreamCommitId::new(&last_commit_id).is_err() {
            return Err(cursor_invalid("invalid search cursor commit id"));
        }
        if last_position > cut_position || context_digest != expected_context_digest {
            return Err(cursor_integrity_invalid(
                "search cursor does not match Realm, caller, or query filter context",
            ));
        }
        Ok(Self {
            cut_position,
            last_position,
            last_commit_id,
            context_digest: context_digest.to_owned(),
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

fn entry_is_active_station_search_grant(
    entry: &PlaintextVisibleService,
    station_service_id: &DidCoreId,
    evaluation_time: Timestamp,
) -> bool {
    entry.service_id == *station_service_id
        && entry.service_kind == PlaintextVisibleServiceKind::Station
        && entry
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

    let policy_allows_snippet = search_policy
        .data_classes
        .contains(&SearchDataClass::SearchSnippet);

    if !mls_active {
        return Ok(SearchAuthz {
            allow_snippet: policy_allows_snippet,
        });
    }

    if !search_policy
        .allowed_service_ids
        .contains(station_service_id)
    {
        return Err(forbidden(
            "station service_id is not listed in search_policy.allowed_service_ids",
        ));
    }

    let pvs: Vec<PlaintextVisibleService> = settings
        .get("plaintext_visible_services")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|err| forbidden(format!("invalid plaintext_visible_services: {err}")))?
        .unwrap_or_default();

    let qualifying_entries: Vec<&PlaintextVisibleService> = pvs
        .iter()
        .filter(|entry| {
            if !entry_is_active_station_search_grant(entry, station_service_id, evaluation_time) {
                return false;
            }
            let classes = &entry.data_classes;
            let has_index = classes.contains(&PlaintextDataClassKind::FullTextIndex);
            let has_message =
                !want_message || classes.contains(&PlaintextDataClassKind::MessageContent);
            let has_strand = !(want_space || want_strand)
                || classes.contains(&PlaintextDataClassKind::StrandContent);
            has_index && has_message && has_strand
        })
        .collect();

    if qualifying_entries.is_empty() {
        return Err(forbidden(
            "station lacks a single unexpired plaintext_visible_services entry covering full_text_index and all queried content classes",
        ));
    }

    let allow_snippet = policy_allows_snippet
        && qualifying_entries.iter().any(|entry| {
            entry
                .data_classes
                .contains(&PlaintextDataClassKind::SearchSnippet)
        });

    Ok(SearchAuthz { allow_snippet })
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
    actor: &ActorId,
    station_service_id: &DidCoreId,
    request: &SearchRequestBody,
    evaluation_time: Timestamp,
) -> PersistenceResult<Option<SearchResponseBody>> {
    request
        .validate()
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;

    let context_digest =
        compute_search_cursor_context_digest(station_service_id, realm, actor, request)?;
    let cursor = request
        .cursor
        .as_deref()
        .map(|raw| SearchCursor::decode_and_verify(raw, &context_digest))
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
    let assigned_filter_json: Option<Value> = request
        .assigned_actor_ids
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;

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

        // 4. Fail-closed current join floor (never fall back to 0 on missing evidence,
        // and never allow leave-and-rejoin to read below the current join commit).
        let Some(floor) =
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm, actor)
                .await?
        else {
            return Ok(None);
        };
        let history_floor = i64::try_from(floor.oldest_position)
            .map_err(|_| PersistenceError::Database("realm history floor overflow".into()))?;

        let current_max_position = sql_query(
            "SELECT MAX(stream_position) AS max_position FROM stream_commits \
             WHERE realm_id = $1 AND stream_ref->>'kind' = 'realm'",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<MaxPositionRow>(&mut *conn)
        .await?
        .max_position
        .unwrap_or(0);

        let cut_position = match &cursor {
            Some(c) => {
                if c.cut_position > current_max_position {
                    return Err(cursor_integrity_invalid(
                        "search cursor cut_position exceeds current Realm stream head",
                    )
                    .into());
                }
                let anchor_exists = sql_query(
                    "SELECT EXISTS ( \
                        SELECT 1 FROM stream_commits \
                        WHERE realm_id = $1 \
                          AND stream_ref->>'kind' = 'realm' \
                          AND stream_position = $2 \
                          AND commit_id = $3 \
                    ) AS exists",
                )
                .bind::<Text, _>(realm.as_str())
                .bind::<BigInt, _>(c.last_position)
                .bind::<Text, _>(&c.last_commit_id)
                .get_result::<ExistsRow>(&mut *conn)
                .await?
                .exists;
                if !anchor_exists {
                    return Err(cursor_integrity_invalid(
                        "search cursor anchor commit does not belong to this Realm stream",
                    )
                    .into());
                }
                c.cut_position
            }
            None => current_max_position,
        };
        let last_position = cursor.as_ref().map(|c| c.last_position);
        let last_commit_id = cursor.as_ref().map(|c| c.last_commit_id.clone());

        let mut rows: Vec<SearchCandidateRow> = Vec::new();

        if want_message
            && state_filter.is_none()
            && stage_filter.is_none()
            && assigned_filter_json.is_none()
        {
            let msg_rows = sql_query(
                "SELECT \
                    mr.message_id AS object_ref, \
                    e.scope_ref AS scope_ref, \
                    e.envelope->>'event_id' AS event_id, \
                    c.commit_id AS commit_id, \
                    c.stream_position AS stream_position, \
                    mr.value #>> '{content,body}' AS text_source, \
                    (EXTRACT(EPOCH FROM COALESCE((ce.envelope->>'created_at')::timestamptz, mr.updated_at)) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM message_revision_current_states mr \
                 JOIN stream_commits c \
                   ON c.realm_id = mr.realm_id \
                  AND c.commit_id = mr.current_commit_id \
                 JOIN canonical_events e ON e.pk = c.event_pk \
                 LEFT JOIN canonical_events ce \
                   ON ce.realm_id = mr.realm_id \
                  AND ce.kind = 'ak.message.create' \
                  AND ce.state = 'committed' \
                  AND ce.envelope->>'event_id' = replace(mr.message_id, 'ak:message:', 'ak:event:') \
                 WHERE mr.realm_id = $1 \
                   AND mr.value IS NOT NULL \
                   AND NOT (mr.value ? 'encrypted_content') \
                   AND NOT (mr.value ? 'encrypted_metadata') \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND (mr.value #>> '{content,body}') IS NOT NULL \
                   AND (mr.value #>> '{content,body}') ILIKE $6 ESCAPE '\\' \
                   AND ($7::text[] IS NULL OR COALESCE(mr.value->>'strand_id', ce.envelope #>> '{payload,strand_id}') = ANY($7::text[])) \
                   AND ($12::text[] IS NULL OR EXISTS ( \
                       SELECT 1 FROM strand_current_states ms \
                       WHERE ms.realm_id = $1 \
                         AND ms.strand_id = COALESCE(mr.value->>'strand_id', ce.envelope #>> '{payload,strand_id}') \
                         AND ( \
                             (ms.value #>> '{topic,space_id}') = ANY($12::text[]) \
                             OR EXISTS ( \
                                 SELECT 1 FROM strand_position_current_states pos \
                                 WHERE pos.realm_id = $1 AND pos.strand_id = ms.strand_id \
                                   AND (pos.board_space_id = ANY($12::text[]) OR (pos.value->>'list_space_id') = ANY($12::text[])) \
                             ) \
                         ) \
                   )) \
                   AND ($9::bigint IS NULL OR COALESCE((ce.envelope->>'created_at')::timestamptz, mr.updated_at) >= to_timestamp($9::double precision / 1000.0)) \
                   AND ($10::bigint IS NULL OR COALESCE((ce.envelope->>'created_at')::timestamptz, mr.updated_at) < to_timestamp($10::double precision / 1000.0)) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM object_redaction_current_states r \
                       WHERE r.realm_id = $1 AND r.target_ref IN (mr.message_id, replace(mr.message_id, 'ak:message:', 'ak:event:'), e.envelope->>'event_id') \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM moderation_state_current_states mod \
                       WHERE mod.realm_id = $1 AND mod.target_ref IN (mr.message_id, replace(mr.message_id, 'ak:message:', 'ak:event:'), e.envelope->>'event_id') \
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
            .bind::<Nullable<Array<Text>>, _>(space_filter.clone())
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
                    NULLIF(CONCAT_WS(E'\\n', \
                        s.value #>> '{metadata,title}', \
                        s.value #>> '{metadata,summary}', \
                        s.value #>> '{content,body}', \
                        s.value #>> '{tracks,synthesis,content,body}' \
                    ), '') AS text_source, \
                    (EXTRACT(EPOCH FROM s.updated_at) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM strand_current_states s \
                 JOIN stream_commits c ON c.commit_id = s.current_commit_id \
                 JOIN canonical_events e ON e.pk = c.event_pk \
                 WHERE s.realm_id = $1 \
                   AND NOT (s.value ? 'encrypted_content') \
                   AND NOT (s.value ? 'encrypted_metadata') \
                   AND NOT (COALESCE(s.value #> '{tracks,synthesis}', '{}'::jsonb) ? 'encrypted_content') \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND NULLIF(CONCAT_WS(E'\\n', \
                        s.value #>> '{metadata,title}', \
                        s.value #>> '{metadata,summary}', \
                        s.value #>> '{content,body}', \
                        s.value #>> '{tracks,synthesis,content,body}' \
                    ), '') ILIKE $6 ESCAPE '\\' \
                   AND ($7::text[] IS NULL OR s.strand_id = ANY($7::text[])) \
                   AND ($9::text[] IS NULL OR (s.value #>> '{topic,space_id}') = ANY($9::text[]) \
                        OR EXISTS ( \
                            SELECT 1 FROM strand_position_current_states pos \
                            WHERE pos.realm_id = $1 AND pos.strand_id = s.strand_id \
                              AND (pos.board_space_id = ANY($9::text[]) OR (pos.value->>'list_space_id') = ANY($9::text[])) \
                        )) \
                   AND ($10::text[] IS NULL OR (s.value->>'state') = ANY($10::text[])) \
                   AND ($11::text[] IS NULL OR (s.value->>'stage') = ANY($11::text[])) \
                   AND ($12::bigint IS NULL OR s.updated_at >= to_timestamp($12::double precision / 1000.0)) \
                   AND ($13::bigint IS NULL OR s.updated_at < to_timestamp($13::double precision / 1000.0)) \
                   AND ($15::jsonb IS NULL OR EXISTS ( \
                       SELECT 1 FROM relation_current_states rel \
                       WHERE rel.realm_id = $1 \
                         AND rel.state = 'active' \
                         AND rel.value->>'relation_kind' = 'assigned_to' \
                         AND rel.value->>'from_ref' = s.strand_id \
                         AND $15::jsonb @> jsonb_build_array(rel.value->'to_ref') \
                   )) \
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
            .bind::<Nullable<Jsonb>, _>(assigned_filter_json.clone())
            .load::<SearchCandidateRow>(&mut *conn)
            .await?;
            rows.extend(strand_rows);
        }

        if want_space
            && strand_filter.is_none()
            && stage_filter.is_none()
            && assigned_filter_json.is_none()
        {
            let space_rows = sql_query(
                "SELECT \
                    sp.space_id AS object_ref, \
                    e.scope_ref AS scope_ref, \
                    e.envelope->>'event_id' AS event_id, \
                    c.commit_id AS commit_id, \
                    c.stream_position AS stream_position, \
                    NULLIF(CONCAT_WS(E'\\n', sp.value->>'title', sp.value->>'summary'), '') AS text_source, \
                    (EXTRACT(EPOCH FROM sp.updated_at) * 1000)::bigint AS created_at_ms, \
                    CASE WHEN $8 THEN e.envelope ELSE NULL END AS event_envelope, \
                    CASE WHEN $8 THEN c.commit_json ELSE NULL END AS commit_json \
                 FROM space_current_states sp \
                 JOIN stream_commits c ON c.commit_id = sp.current_commit_id \
                 JOIN canonical_events e ON e.pk = c.event_pk \
                 WHERE sp.realm_id = $1 \
                   AND NOT (sp.value ? 'encrypted_metadata') \
                   AND c.realm_id = $1 \
                   AND c.stream_ref->>'kind' = 'realm' \
                   AND c.stream_position >= $2 \
                   AND c.stream_position <= $3 \
                   AND ($4::bigint IS NULL OR (c.stream_position, c.commit_id) < ($4::bigint, $5::text)) \
                   AND NULLIF(CONCAT_WS(E'\\n', sp.value->>'title', sp.value->>'summary'), '') ILIKE $6 ESCAPE '\\' \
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
                    context_digest: context_digest.clone(),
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
                    if let coland_storage::MemberCommittedEventRead::Read(disclosed) = Box::pin(
                        crate::account_stream_scan::committed_event_for_member_in_connection(
                            conn,
                            &event_id,
                            actor,
                            station_service_id,
                        ),
                    )
                    .await?
                    {
                        Some(disclosed)
                    } else {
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
                        let _ = (event, commit, CommittedEventFullView::validate_shape);
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let _ = CommittedEventView::commit;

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

#[cfg(test)]
mod tests {
    use arkret_wire::AccountId;

    use super::*;

    fn station_id() -> DidCoreId {
        DidCoreId::new("ak:did_core:web:station.example").unwrap()
    }

    fn settings(policy: Value, pvs: Option<Value>) -> Value {
        let mut obj = json!({
            "history_access": "since_join",
            "search_policy": policy,
        });
        if let Some(pvs) = pvs {
            obj["plaintext_visible_services"] = pvs;
        }
        obj
    }

    #[test]
    fn non_mls_scope_grants_snippet_solely_from_policy_search_snippet() {
        let st = station_id();
        let now = Timestamp::now();

        let no_snippet = settings(
            json!({
                "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
                "allowed_service_ids": [],
                "data_classes": ["plaintext", "reversible_summary"]
            }),
            None,
        );
        let authz = authorize_search(Some(&no_snippet), false, &st, true, true, true, now).unwrap();
        assert!(
            !authz.allow_snippet,
            "plaintext or reversible_summary must never substitute for search_snippet"
        );

        let with_snippet = settings(
            json!({
                "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
                "allowed_service_ids": [],
                "data_classes": ["search_snippet"]
            }),
            None,
        );
        let authz =
            authorize_search(Some(&with_snippet), false, &st, true, true, true, now).unwrap();
        assert!(
            authz.allow_snippet,
            "non-MLS plaintext scope must not require E2EE plaintext_visible_services"
        );
    }

    #[test]
    fn active_mls_scope_requires_single_unexpired_entry_for_base_and_snippet() {
        let st = station_id();
        let now = Timestamp::from_millisecond(1_790_000_000_000).unwrap();
        let future = "2026-12-31T00:00:00.000Z";
        let past = "2026-01-01T00:00:00.000Z";

        let split_entries = settings(
            json!({
                "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
                "allowed_service_ids": [st],
                "data_classes": ["search_snippet"]
            }),
            Some(json!([
                {
                    "service_id": st,
                    "service_kind": "station",
                    "purposes": ["full_text_index", "search_snippet"],
                    "data_classes": ["full_text_index", "message_content"],
                    "visibility": "private_plaintext",
                    "expires_at": future
                },
                {
                    "service_id": st,
                    "service_kind": "station",
                    "purposes": ["full_text_index"],
                    "data_classes": ["strand_content", "search_snippet"],
                    "visibility": "private_plaintext",
                    "expires_at": future
                }
            ])),
        );
        assert!(
            authorize_search(Some(&split_entries), true, &st, false, true, true, now).is_err(),
            "splicing across two plaintext_visible_services entries must fail base search"
        );
        let msg_only =
            authorize_search(Some(&split_entries), true, &st, false, false, true, now).unwrap();
        assert!(
            !msg_only.allow_snippet,
            "purposes or a second non-qualifying entry must never substitute or splice search_snippet"
        );

        let expired_entry = settings(
            json!({
                "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
                "allowed_service_ids": [st],
                "data_classes": ["search_snippet"]
            }),
            Some(json!([
                {
                    "service_id": st,
                    "service_kind": "station",
                    "purposes": ["full_text_index"],
                    "data_classes": ["full_text_index", "message_content", "search_snippet"],
                    "visibility": "private_plaintext",
                    "expires_at": past
                }
            ])),
        );
        assert!(
            authorize_search(Some(&expired_entry), true, &st, false, false, true, now).is_err(),
            "expired station entry must fail closed"
        );

        let same_entry_both = settings(
            json!({
                "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
                "allowed_service_ids": [st],
                "data_classes": ["search_snippet"]
            }),
            Some(json!([
                {
                    "service_id": st,
                    "service_kind": "station",
                    "purposes": ["display_only_label"],
                    "data_classes": ["full_text_index", "message_content", "strand_content", "search_snippet"],
                    "visibility": "private_plaintext",
                    "expires_at": future
                }
            ])),
        );
        let ok =
            authorize_search(Some(&same_entry_both), true, &st, true, true, true, now).unwrap();
        assert!(ok.allow_snippet);
    }

    #[test]
    fn cursor_binds_realm_caller_and_query_filters() {
        let st = station_id();
        let realm_a = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [1; 32],
        ));
        let realm_b = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [2; 32],
        ));
        let alice = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            st.clone(),
        ));
        let bob = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            st.clone(),
        ));
        let req = SearchRequestBody {
            query: "architecture".into(),
            space_ids: None,
            strand_ids: None,
            object_kinds: Some(vec![SearchObjectKind::Strand]),
            stages: None,
            states: None,
            assigned_actor_ids: None,
            time_range: None,
            include_committed_events: Some(false),
            cursor: None,
            limit: Some(10),
        };
        let digest_a = compute_search_cursor_context_digest(&st, &realm_a, &alice, &req).unwrap();
        let cursor = SearchCursor {
            cut_position: 12,
            last_position: 8,
            last_commit_id: StreamCommitId::from_digest([9; 32]).to_string(),
            context_digest: digest_a.clone(),
        }
        .encode();
        assert_eq!(
            SearchCursor::decode_and_verify(&cursor, &digest_a)
                .unwrap()
                .last_position,
            8
        );

        let digest_b = compute_search_cursor_context_digest(&st, &realm_b, &alice, &req).unwrap();
        let err_cross_realm = SearchCursor::decode_and_verify(&cursor, &digest_b).unwrap_err();
        assert!(matches!(
            err_cross_realm,
            PersistenceError::Conflict(ref msg) if msg.starts_with(ReasonCode::CURSOR_INTEGRITY_INVALID)
        ));

        let digest_bob = compute_search_cursor_context_digest(&st, &realm_a, &bob, &req).unwrap();
        let err_cross_caller = SearchCursor::decode_and_verify(&cursor, &digest_bob).unwrap_err();
        assert!(matches!(
            err_cross_caller,
            PersistenceError::Conflict(ref msg) if msg.starts_with(ReasonCode::CURSOR_INTEGRITY_INVALID)
        ));

        let mut tampered_req = req;
        tampered_req.query = "secret".into();
        let digest_tampered =
            compute_search_cursor_context_digest(&st, &realm_a, &alice, &tampered_req).unwrap();
        let err_filter = SearchCursor::decode_and_verify(&cursor, &digest_tampered).unwrap_err();
        assert!(matches!(
            err_filter,
            PersistenceError::Conflict(ref msg) if msg.starts_with(ReasonCode::CURSOR_INTEGRITY_INVALID)
        ));
    }
}

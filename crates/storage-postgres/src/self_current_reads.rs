//! Authenticated, non-enumerating self reads decided at one governing read
//! cut: `ak.self.realm_stream.read.list.v1`,
//! `ak.self.current_state.read.exact.v1`,
//! `ak.self.strand.watch.read.current.v1` and the anchor half of
//! `ak.self.media_service_binding.read.resolve.v1`.
//!
//! Every read opens one repeatable-read transaction that fixes the Realm's
//! governing tenure, the caller's membership and the stream heads together.
//! Original issuers can also read their exact owned Agent grant revisions
//! after membership ends; this exception grants no content visibility.
//! An unknown Realm and a caller that is not a currently joined member share
//! the universal `not_found`. Each selector must prove its own effective scope;
//! unrelated Sidecar streams do not invalidate a confirmed Realm-scope
//! Strand. No `never_written` answer is inferred from a missing row alone.

#[cfg(all(test, feature = "test-support"))]
mod profile_reads;

use arkret_models_applet::exact_current_state::{
    CurrentModerationState, CurrentRelation, ExactCurrentState, ExactCurrentStateReadRequestBody,
    ExactCurrentStateReadResponseBody, ExactCurrentStateSelector,
    ModerationStateExactCurrentSelector, ModerationStateValue,
};
use arkret_models_collaboration::objects::relation::Relation;
use arkret_models_collaboration::strand_watch_operations::{
    CurrentStrandWatch, StrandWatchCurrentSelector, StrandWatchSelectorKind,
};
use arkret_wire::{
    AccountId, ActorId, CommitStreamHead, CurrentRevision, DidCoreId, RealmId, RealmStreamView,
    ScopeRef, StreamRef,
};
use coland_storage::{
    AccountRealmStreamList, MediaServiceAnchorRead, SelfExactCurrentRead, WatchCellKey,
    WatchCellRead,
};
use diesel_async::AsyncPgConnection;

use super::{
    AsyncConnection, BigInt, ExistsRow, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, pg_conn,
    sql_query,
};

#[derive(QueryableByName)]
struct TenureRow {
    #[diesel(sql_type = BigInt)]
    generation: i64,
    #[diesel(sql_type = Text)]
    service_id: String,
}

pub(crate) const RELATION_CURRENT_SQL: &str = "SELECT r.current_commit_id, r.current_stream_position, r.value, c.stream_ref \
             FROM relation_current_states r \
             JOIN stream_commits c ON c.commit_id = r.current_commit_id \
             WHERE r.realm_id=$1 AND r.domain_key=$2 AND c.realm_id=r.realm_id \
               AND c.stream_position=r.current_stream_position";

pub(crate) const MODERATION_CURRENT_SQL: &str = "SELECT s.current_commit_id, s.current_stream_position, s.value, c.stream_ref \
         FROM moderation_state_current_states s \
         JOIN stream_commits c ON c.commit_id = s.current_commit_id \
         WHERE s.realm_id=$1 AND s.target_ref=$2 AND c.realm_id=s.realm_id \
           AND c.stream_position=s.current_stream_position";

// A scalar ordered probe preserves the Realm/member primary-key bound. Plain
// EXISTS may choose a low-startup sequential scan and inspect unrelated rows
// before reaching this member. Test the exact key and join state after LIMIT.
pub(crate) const MEMBER_PRESENT_SQL: &str = "SELECT COALESCE(( \
     SELECT realm_id=$1 AND member_id=$2 AND membership='join' AND member_join_eligible(realm_id,member_id,current_commit_id) \
       FROM member_state_current_states \
      WHERE (realm_id,member_id)>=($1,$2) \
      ORDER BY realm_id,member_id LIMIT 1 \
     ), FALSE) AS present";

pub(crate) const WATCH_CURRENT_SQL: &str = "SELECT w.current_commit_id,w.current_stream_position,w.value,c.stream_ref FROM strand_watch_current_states w JOIN stream_commits c ON c.commit_id=w.current_commit_id WHERE w.realm_id=$1 AND w.strand_id=$2 AND w.watcher_actor_id=$3 AND c.realm_id=w.realm_id AND c.stream_position=w.current_stream_position";

// Probe the first key at or above the exact selector. The ordered, bounded
// probe uses the (realm_id, kind) primary key even when PostgreSQL estimates
// a small table scan as cheaper for a plain EXISTS predicate.
pub(crate) const MEDIA_ANCHOR_SQL: &str = "SELECT EXISTS(SELECT 1 FROM ( \
     SELECT realm_id, kind FROM stream_commit_event_kinds \
     WHERE (realm_id, kind) >= ($1, $2) \
     ORDER BY realm_id, kind LIMIT 1 \
     ) candidate WHERE candidate.realm_id=$1 AND candidate.kind=$2) AS present";

#[derive(QueryableByName)]
struct HeadRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
}

#[derive(QueryableByName)]
struct ScopedHeadRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    stream_ref: serde_json::Value,
}

/// One typed current row with the stream of its covering StreamCommit.
#[derive(QueryableByName)]
struct CurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    stream_ref: serde_json::Value,
}

/// The caller-visible facts every read in this module starts from.
enum MemberCut {
    /// Unknown Realm or not a currently joined member.
    NotVisible,
    /// A joined member of a Realm whose governing tenure is not `issuer`.
    ForeignTenure { generation: u64 },
    Member {
        generation: u64,
        /// Head of the Realm stream; `None` before the genesis Commit.
        realm_head: Option<CommitStreamHead>,
    },
}

fn corrupt(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::Database(detail.into())
}

fn to_u64(value: i64, what: &str) -> PersistenceResult<u64> {
    u64::try_from(value).map_err(|_| corrupt(format!("stored {what} is negative")))
}

async fn begin_read_cut(conn: &mut AsyncPgConnection) -> Result<(), PgTransactionError> {
    sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(conn)
        .await?;
    Ok(())
}

async fn member_cut(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    caller: &ActorId,
    issuer: &DidCoreId,
) -> Result<MemberCut, PgTransactionError> {
    let Some(tenure) =
        sql_query("SELECT generation, service_id FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result::<TenureRow>(&mut *conn)
            .await
            .optional()?
    else {
        return Ok(MemberCut::NotVisible);
    };
    let joined = sql_query(MEMBER_PRESENT_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(caller.to_string())
        .get_result::<ExistsRow>(&mut *conn)
        .await?
        .present;
    if !joined {
        return Ok(MemberCut::NotVisible);
    }
    crate::agent_management_admission::read_controller_in_connection(conn, realm_id, caller)
        .await?;
    if tenure.service_id != issuer.as_str() {
        return Ok(MemberCut::ForeignTenure {
            generation: to_u64(tenure.generation, "governance generation")?,
        });
    }
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let realm_key = crate::authority_commit::stream_key(&realm_stream)?;
    let realm_head = sql_query(
        "SELECT commit_id, stream_position FROM stream_commits \
         WHERE realm_id=$1 AND stream_key=$2 ORDER BY stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(&realm_key)
    .get_result::<HeadRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| {
        Ok::<_, PersistenceError>(CommitStreamHead {
            stream_ref: realm_stream.clone(),
            stream_position: to_u64(row.stream_position, "Realm stream position")?,
            commit_id: row
                .commit_id
                .parse()
                .map_err(|error| corrupt(format!("stored StreamCommit id is invalid: {error}")))?,
        })
    })
    .transpose()?;
    Ok(MemberCut::Member {
        generation: to_u64(tenure.generation, "governance generation")?,
        realm_head,
    })
}

pub(crate) async fn list_realm_streams_for_account(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<AccountRealmStreamList> {
    let caller = ActorId::account(account.clone());
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        list_streams_in_connection(conn, realm_id, &caller, issuer).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[derive(QueryableByName)]
struct HistoryBindingRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

/// Accepted personal registration and current resolution on the issuing home
/// Station. This identifies the host PCR; it grants no stream access by itself.
async fn personal_stream_host(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    issuer: &DidCoreId,
) -> Result<Option<HistoryBindingRow>, PgTransactionError> {
    Ok(sql_query(
        "SELECT jsonb_build_array(r.genesis_event_id,r.current_commit_id,a.generation,a.service_id) AS value \
         FROM pcr_genesis_units g JOIN principal_resolution_current_states r \
           ON (r.pcr_realm_id,r.principal_id,r.station_id)=(g.realm_id,g.principal_id,g.station_id) \
         JOIN realm_authorities a ON a.realm_id=g.realm_id AND a.service_id=g.station_id \
         JOIN stream_commits c ON c.realm_id=g.realm_id AND c.commit_id=r.current_commit_id \
           AND c.stream_position=r.current_stream_position \
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
         WHERE g.realm_id=$1 AND g.station_id=$2 \
           AND NOT EXISTS (SELECT 1 FROM committed_events t WHERE t.realm_id=g.realm_id \
                           AND t.kind='ak.realm.tombstone')",
    ).bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(issuer.as_str())
     .get_result::<HistoryBindingRow>(conn).await.optional()?)
}

pub(crate) async fn current_personal_stream_host(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    issuer: &DidCoreId,
) -> PersistenceResult<bool> {
    Ok(personal_stream_host(conn, realm_id, issuer)
        .await
        .map_err(PgTransactionError::into_persistence)?
        .is_some())
}

/// Heads, caller visibility and policy provenance are frozen by one snapshot.
pub(crate) async fn realm_stream_subscription_cut(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::AccountRealmStreamAuthorizationCut> {
    let caller = ActorId::account(account.clone());
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        let mut listing = list_streams_in_connection(conn, realm_id, &caller, issuer).await?;
        let mut history_digest = None;
        if let AccountRealmStreamList::Listed(streams) = &listing {
            // Direct history is fixed by the founding create. It has no mutable
            // settings row. Bind the digest to its actual source and reject
            // competing policy rows, including a purported Direct widening.
            let realm_policy = sql_query(
                r#"SELECT jsonb_build_array(
                       CASE h.state_family WHEN 'realm_genesis' THEN h.value->'initial_history_access'
                                           ELSE h.value->'history_access' END,
                       h.current_commit_id,h.current_stream_position,m.current_commit_id,
                       m.current_stream_position,a.generation,a.service_id) AS value
                   FROM realm_bootstrap_current_states h
                   LEFT JOIN stream_commits hc ON hc.realm_id=h.realm_id AND hc.commit_id=h.current_commit_id
                     AND hc.stream_position=h.current_stream_position
                     AND hc.stream_ref=jsonb_build_object('kind','realm','realm_id',h.realm_id)
                   JOIN member_state_current_states m ON m.realm_id=h.realm_id AND m.member_id=$2
                     AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)
                   LEFT JOIN stream_commits mc ON mc.realm_id=m.realm_id AND mc.commit_id=m.current_commit_id
                     AND mc.stream_position=m.current_stream_position
                     AND mc.stream_ref=jsonb_build_object('kind','realm','realm_id',m.realm_id)
                   JOIN realm_authorities a ON a.realm_id=h.realm_id
                   WHERE h.realm_id=$1 AND (
                     (h.state_family='realm_settings' AND NOT EXISTS (
                       SELECT 1 FROM realm_bootstrap_current_states g WHERE g.realm_id=h.realm_id
                         AND g.state_family='realm_genesis' AND g.value->>'purpose'='direct_conversation'))
                     OR (h.state_family='realm_genesis' AND h.current_stream_position=0
                         AND h.value->>'purpose'='direct_conversation'
                         AND h.value->>'initial_history_access'='since_join'
                         AND h.value->>'initial_join_rule'='closed'
                         AND h.value->>'initial_discoverability'='invite_only'
                         AND NOT EXISTS (SELECT 1 FROM realm_bootstrap_current_states s
                             WHERE s.realm_id=h.realm_id AND s.state_family='realm_settings')))
                   AND ((hc.commit_id IS NOT NULL AND (h.state_family='realm_settings' OR EXISTS (
                         SELECT 1 FROM canonical_events e WHERE e.pk=hc.event_pk AND e.state='committed'
                           AND e.kind='ak.realm.create' AND e.envelope->'payload'->'object'=h.value)))
                     OR EXISTS (SELECT 1 FROM replica_authorization_rows r WHERE r.realm_id=h.realm_id
                         AND r.selector=jsonb_build_object('kind',h.state_family)
                         AND r.source_stream_ref=jsonb_build_object('kind','realm','realm_id',h.realm_id)
                         AND r.current_commit_id=h.current_commit_id
                         AND r.current_stream_position=h.current_stream_position AND r.value=h.value))
                   AND (mc.commit_id IS NOT NULL OR EXISTS (
                       SELECT 1 FROM replica_authorization_rows r WHERE r.realm_id=m.realm_id
                         AND r.selector=jsonb_build_object('kind','member_state','actor_id',$3::jsonb)
                         AND r.source_stream_ref=jsonb_build_object('kind','realm','realm_id',m.realm_id)
                         AND r.current_commit_id=m.current_commit_id
                         AND r.current_stream_position=m.current_stream_position AND r.value=m.value))"#,
            )
            .bind::<Text, _>(realm_id.as_str())
            .bind::<Text, _>(caller.to_string())
            .bind::<Jsonb, _>(serde_json::to_value(&caller).map_err(PersistenceError::database)?)
            .get_result::<HistoryBindingRow>(&mut *conn)
            .await
            .optional()?;
            if let Some(policy) = realm_policy {
                if streams.iter().all(|row|row.stream_ref(realm_id).realm_id()==Some(realm_id)){
                    let bindings=vec![policy.value];
                    let bytes = arkret_canonical::canonical_json_bytes(&(realm_id, caller, bindings)).map_err(PersistenceError::database)?;
                    history_digest = Some(arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(&bytes)));
                }
            }
            if history_digest.is_none() { listing = AccountRealmStreamList::Unproved("subscription policy provenance is not proved at this cut"); }
        }
        Ok(coland_storage::AccountRealmStreamAuthorizationCut { listing, history_digest })
    }).await.map_err(PgTransactionError::into_persistence)
}
pub(crate) async fn list_streams_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    caller: &ActorId,
    issuer: &DidCoreId,
) -> Result<AccountRealmStreamList, PgTransactionError> {
    {
        let realm_head = match member_cut(conn, realm_id, caller, issuer).await? {
            MemberCut::NotVisible => return Ok(AccountRealmStreamList::NotVisible),
            MemberCut::ForeignTenure { .. } => {
                return Ok(
                    crate::replica_stream_listing::in_connection(conn, realm_id, caller).await?,
                );
            }
            MemberCut::Member { realm_head, .. } => realm_head,
        };
        let Some(head) = realm_head else {
            return Ok(AccountRealmStreamList::Listed(Vec::new()));
        };
        let Some(floor) =
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm_id, caller)
                .await?
        else {
            return Ok(AccountRealmStreamList::Unproved(
                "a per-member join or history floor is not proved at this cut",
            ));
        };
        return Ok(AccountRealmStreamList::Listed(vec![RealmStreamView {
            stream_kind: arkret_wire::RealmStreamKind::Realm,
            head_commit_ref: head.commit_id,
            next_position: head.stream_position.checked_add(1).ok_or_else(|| {
                PersistenceError::Internal("Realm stream position overflows".to_owned())
            })?,
            readable_floor: Some(floor),
        }]));
    }
}

pub(crate) async fn list_private_streams(
    conn: &mut AsyncPgConnection,
    reader: &coland_storage::OwnerSidecarHistoryReader,
) -> Result<Vec<(StreamRef, RealmStreamView)>, PgTransactionError> {
    let caller = &ActorId::account(reader.account().clone());
    let session_project = reader
        .agent_credentials()
        .map(crate::sidecar_access::session_project)
        .transpose()?;
    let mut visible = Vec::new();
    let heads = sql_query(
        "SELECT h.commit_id,h.stream_position,h.stream_ref
        FROM sidecar_current_states s JOIN LATERAL (
            SELECT c.commit_id,c.stream_position,c.stream_ref FROM stream_commits c
            WHERE c.realm_id=s.source_stream_ref->>'realm_id' AND c.stream_ref=s.source_stream_ref
            ORDER BY c.stream_position DESC LIMIT 1) h ON TRUE
        WHERE s.controller_account_id=$1",
    )
    .bind::<Jsonb, _>(
        serde_json::to_value(reader.controller()).map_err(PersistenceError::database)?,
    )
    .load::<ScopedHeadRow>(&mut *conn)
    .await?;
    for head in heads {
        let stream: StreamRef =
            serde_json::from_value(head.stream_ref).map_err(PersistenceError::database)?;
        let floor =
            match crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref()).await? {
                Some(ref sidecar_id) => {
                    let source_project =
                        crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
                    if session_project.is_some_and(|project| project != &source_project) {
                        continue;
                    }
                    crate::sidecar_authority_cut::caller_floor_in_connection(
                        conn,
                        &source_project,
                        sidecar_id,
                        caller,
                    )
                    .await?
                }
                _ => None,
            };
        let Some(floor) = floor else {
            continue;
        };
        let stream_kind = match &stream {
            StreamRef::Realm { .. } => arkret_wire::RealmStreamKind::Realm,
            StreamRef::RealmControl { .. } => arkret_wire::RealmStreamKind::RealmControl,
            _ => return Err(corrupt("unrecognized realm stream kind").into()),
        };
        visible.push((
            stream,
            RealmStreamView {
                stream_kind,
                head_commit_ref: head.commit_id.parse().map_err(PersistenceError::database)?,
                next_position: to_u64(head.stream_position, "scoped stream position")?
                    .checked_add(1)
                    .ok_or_else(|| corrupt("scoped stream position overflows"))?,
                readable_floor: Some(floor),
            },
        ));
    }
    let mut keyed = visible
        .into_iter()
        .map(|row| {
            let key = arkret_canonical::canonical_json_bytes(&row.0)
                .map_err(PersistenceError::database)?;
            Ok((key, row))
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    let visible = keyed.into_iter().map(|(_, row)| row).collect();
    Ok(visible)
}

pub(crate) async fn exact_current_state_for_actor(
    pool: &PgPool,
    request: &ExactCurrentStateReadRequestBody,
    actor: &ActorId,
    issuer: &DidCoreId,
) -> PersistenceResult<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        exact_current_state_for_actor_in_connection(conn, request, actor, issuer).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn exact_current_state_for_account(
    pool: &PgPool,
    request: &ExactCurrentStateReadRequestBody,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        exact_current_state_in_connection(conn, request, account, issuer).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn exact_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    request: &ExactCurrentStateReadRequestBody,
    account: &AccountId,
    issuer: &DidCoreId,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    exact_current_state_for_actor_in_connection(
        conn,
        request,
        &ActorId::account(account.clone()),
        issuer,
    )
    .await
}

pub(crate) async fn exact_current_state_for_actor_in_connection(
    conn: &mut AsyncPgConnection,
    request: &ExactCurrentStateReadRequestBody,
    actor: &ActorId,
    issuer: &DidCoreId,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    if let ExactCurrentStateSelector::Sidecar(selector) = &request.selector {
        use arkret_models_applet::exact_current_state::{
            NeverWrittenExactCurrentSelector, SidecarExactCurrentState,
            SidecarExactSelector as Selected, SidecarExactValue,
        };
        use arkret_wire::{CurrentSelector, CurrentState};
        request
            .validate()
            .map_err(PersistenceError::wire_validation)?;
        let Some(ref sidecar_id) =
            crate::sidecar_authority_cut::private_id(conn, &request.stream_ref.scope_ref()).await?
        else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        let Some(account) = actor.as_account_id().filter(|id| &id.station_id == issuer) else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        if crate::sidecar_access::controller_account_in_connection(conn, &project, sidecar_id)
            .await?
            .as_ref()
            != Some(account)
        {
            return Ok(SelfExactCurrentRead::NotFound);
        }
        let Some(floor) = crate::sidecar_authority_cut::caller_floor_in_connection(
            conn, &project, sidecar_id, actor,
        )
        .await?
        else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        let latest = crate::authority_commit::stream_page_in_connection(
            conn,
            &arkret_wire::StreamScanRequestBody {
                stream_ref: request.stream_ref.clone(),
                direction: arkret_wire::StreamScanDirection::Before(None),
                limit: 1,
            },
        )
        .await?;
        let Some(head) = latest.committed_events.first().map(|entry| entry.commit()) else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        let effective_stream_head = CommitStreamHead {
            stream_ref: request.stream_ref.clone(),
            stream_position: head.stream_position,
            commit_id: head.commit_id.clone(),
        };
        let rows = crate::snapshot_disclosure_gate::private_current_rows(
            conn,
            &request.stream_ref,
            floor.oldest_position,
            match selector {
                Selected::SidecarExchangeControls {
                    strand_id,
                    control_event_id,
                } => Some((strand_id.as_str(), control_event_id.as_str())),
                _ => None,
            },
        )
        .await?;
        let mut selected = None;
        for row in rows {
            let CurrentState::Value {
                selector: key,
                revision,
                value,
            } = row;
            let (realm_id, key, value) = match (selector, key) {
                (Selected::Sidecar {}, CurrentSelector::Sidecar { realm_id })
                    if request.stream_ref.realm_id() == Some(&realm_id) =>
                {
                    (
                        realm_id,
                        Selected::Sidecar {},
                        SidecarExactValue::Sidecar(
                            serde_json::from_value(value).map_err(PersistenceError::database)?,
                        ),
                    )
                }
                (
                    Selected::SidecarContext { source_context_ref },
                    CurrentSelector::SidecarContext {
                        realm_id,
                        source_context_ref: context,
                    },
                ) if source_context_ref == &context
                    && request.stream_ref.realm_id() == Some(&realm_id) =>
                {
                    (
                        realm_id,
                        Selected::SidecarContext {
                            source_context_ref: context,
                        },
                        SidecarExactValue::Context(
                            serde_json::from_value(value).map_err(PersistenceError::database)?,
                        ),
                    )
                }
                (
                    Selected::SidecarExchangeControls {
                        strand_id,
                        control_event_id,
                    },
                    CurrentSelector::SidecarExchangeControls {
                        realm_id,
                        strand_id: expected_strand_id,
                        control_event_id: expected_event_id,
                    },
                ) if control_event_id == &expected_event_id
                    && strand_id == &expected_strand_id
                    && request.stream_ref.realm_id() == Some(&realm_id) =>
                {
                    (
                        realm_id,
                        Selected::SidecarExchangeControls {
                            strand_id: expected_strand_id,
                            control_event_id: expected_event_id,
                        },
                        SidecarExactValue::ExchangeControls(
                            serde_json::from_value(value).map_err(PersistenceError::database)?,
                        ),
                    )
                }
                _ => continue,
            };
            selected = Some(ExactCurrentState::Sidecar(SidecarExactCurrentState {
                realm_id,
                selector: key,
                revision,
                value,
            }));
            break;
        }
        let outcome = match selected {
            Some(current_state) => ExactCurrentStateReadResponseBody::Present {
                carrier_event_ref: None,
                attribution: None,
                governance_generation: 0,
                effective_stream_head,
                current_state,
            },
            None if matches!(selector, Selected::SidecarExchangeControls { .. }) => {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            None if floor.oldest_position == 0 && !matches!(selector, Selected::Sidecar {}) => {
                ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation: 0,
                    effective_stream_head,
                    selector: NeverWrittenExactCurrentSelector::Sidecar(selector.clone()),
                }
            }
            None => {
                return Ok(SelfExactCurrentRead::Unresolved(
                    "private current is not established",
                ));
            }
        };
        outcome
            .validate_for_request(request, 0)
            .map_err(PersistenceError::database)?;
        return Ok(SelfExactCurrentRead::Answer(outcome));
    }
    let request_realm_id = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if let ExactCurrentStateSelector::MemberCleanupBasis(selector) = &request.selector {
        return Ok(Box::pin(crate::member_disposition::exact(
            conn,
            &request_realm_id,
            actor,
            selector,
            issuer,
        ))
        .await?);
    }
    let caller = actor.clone();
    if let ExactCurrentStateSelector::CapabilityGrant(selector) = &request.selector {
        let Some(account) = actor.as_account_id() else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        return owned_agent_grant_read(conn, request, selector, account, issuer).await;
    }
    let cut = match member_cut(conn, &request_realm_id, &caller, issuer).await {
        Err(PgTransactionError::Storage(
            PersistenceError::Conflict(_) | PersistenceError::NotFound(_),
        )) if matches!(
            request.selector,
            ExactCurrentStateSelector::ObjectRedaction(_)
        ) =>
        {
            return Ok(SelfExactCurrentRead::NotFound);
        }
        other => other?,
    };
    let (generation, head) = match cut {
        MemberCut::NotVisible => return Ok(SelfExactCurrentRead::NotFound),
        MemberCut::ForeignTenure { .. } => {
            return Ok(SelfExactCurrentRead::Unresolved(
                "this Station does not hold the Realm's governing tenure",
            ));
        }
        MemberCut::Member {
            realm_head: None, ..
        } => {
            return Ok(SelfExactCurrentRead::Unresolved(
                "the Realm stream has no established head",
            ));
        }
        MemberCut::Member {
            generation,
            realm_head: Some(head),
            ..
        } => (generation, head),
    };
    let selector = match &request.selector {
        ExactCurrentStateSelector::MlsGroup(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentMlsGroup, NeverWrittenExactCurrentSelector,
            };
            if crate::authority_commit::accepted_ordinary_realm_purpose_in_connection(
                conn,
                &request_realm_id,
            )
            .await?
            .is_none()
            {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            #[derive(QueryableByName)]
            struct Group {
                #[diesel(sql_type = Text)]
                current_commit_id: String,
                #[diesel(sql_type = BigInt)]
                current_stream_position: i64,
                #[diesel(sql_type = Jsonb)]
                value: serde_json::Value,
            }
            let key = crate::mls_group_current_states::scope_key(&ScopeRef::Realm {
                realm_id: request_realm_id.clone(),
            })?;
            let row = sql_query("SELECT current_commit_id,current_stream_position,value FROM mls_group_current_states WHERE scope_key=$1 AND realm_id=$2")
                .bind::<Text, _>(key)
                .bind::<Text, _>(request_realm_id.as_str())
                .get_result::<Group>(&mut *conn).await.optional()?;
            let response = match row {
                Some(row) => ExactCurrentStateReadResponseBody::Present {
                    carrier_event_ref: None,
                    attribution: None,
                    governance_generation: generation,
                    effective_stream_head: head,
                    current_state: ExactCurrentState::MlsGroup(CurrentMlsGroup {
                        selector: selector.clone(),
                        revision: CurrentRevision {
                            commit_id: row
                                .current_commit_id
                                .parse()
                                .map_err(PersistenceError::database)?,
                            stream_position: to_u64(
                                row.current_stream_position,
                                "MLS group position",
                            )?,
                        },
                        value: serde_json::from_value(row.value)
                            .map_err(PersistenceError::database)?,
                    }),
                },
                None => ExactCurrentStateReadResponseBody::NeverWritten {
                    selector: NeverWrittenExactCurrentSelector::MlsGroup(selector.clone()),
                    governance_generation: generation,
                    effective_stream_head: head,
                },
            };
            response
                .validate_for_request(request, generation)
                .map_err(PersistenceError::database)?;
            return Ok(SelfExactCurrentRead::Answer(response));
        }
        ExactCurrentStateSelector::ActorProfileRealmOverride(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentActorProfileRealmOverride, NeverWrittenExactCurrentSelector,
            };
            let realm = request_realm_id.as_str();
            let profile = selector.actor_profile_id.as_str();
            let unresolved =
                || SelfExactCurrentRead::Unresolved("profile override history is incomplete");
            let Some(owner) = sql_query("SELECT actor_id AS payload FROM actor_profile_current_states WHERE actor_profile_id=$1")
                .bind::<Text,_>(profile).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()? else {
                return Ok(SelfExactCurrentRead::NotFound);
            };
            let owner: arkret_wire::ActorId =
                serde_json::from_value(owner.payload).map_err(PersistenceError::database)?;
            if head.stream_ref != request.stream_ref
                || !sql_query(MEMBER_PRESENT_SQL)
                    .bind::<Text, _>(realm)
                    .bind::<Text, _>(owner.to_string())
                    .get_result::<ExistsRow>(&mut *conn)
                    .await?
                    .present
            {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            // Neither a snapshot omission nor a partial replica proves absence.
            if !sql_query("SELECT COALESCE(COUNT(DISTINCT c.stream_position)=$2+1 AND MIN(c.stream_position)=0 AND MAX(c.stream_position)=$2,false) AS present
                FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
                WHERE c.realm_id=$1 AND c.stream_ref=$3")
                .bind::<Text,_>(realm).bind::<BigInt,_>(i64::try_from(head.stream_position).map_err(PersistenceError::database)?)
                .bind::<Jsonb,_>(serde_json::json!(request.stream_ref))
                .get_result::<ExistsRow>(&mut *conn).await?.present {
                return Ok(unresolved());
            }
            let history = sql_query("SELECT COALESCE(c.commit_json,'null'::jsonb) AS payload FROM canonical_events e
                LEFT JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=$1 AND c.stream_ref=$3
                WHERE e.realm_id=$1 AND e.state='committed' AND e.kind='ak.actor_profile.realm_override'
                AND e.envelope->'payload'->>'actor_profile_id'=$2 ORDER BY c.stream_position DESC LIMIT 1")
                .bind::<Text,_>(realm).bind::<Text,_>(profile).bind::<Jsonb,_>(serde_json::json!(request.stream_ref))
                .load::<crate::JsonPayloadRow>(&mut *conn).await?;
            let row = sql_query("SELECT current_commit_id,current_stream_position,value,$3 AS stream_ref
                FROM actor_profile_realm_override_current_states WHERE realm_id=$1 AND actor_profile_id=$2")
                .bind::<Text,_>(realm).bind::<Text,_>(profile).bind::<Jsonb,_>(serde_json::json!(request.stream_ref))
                .get_result::<CurrentRow>(&mut *conn).await.optional()?;
            let outcome = match row {
                None if history.is_empty() => ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation: generation,
                    effective_stream_head: head,
                    selector: NeverWrittenExactCurrentSelector::ActorProfileRealmOverride(
                        selector.clone(),
                    ),
                },
                None => return Ok(unresolved()),
                Some(row) => {
                    let Some(item) = history.last() else {
                        return Ok(unresolved());
                    };
                    let Ok(commit) =
                        serde_json::from_value::<arkret_wire::StreamCommit>(item.payload.clone())
                    else {
                        return Ok(unresolved());
                    };
                    let revision = CurrentRevision {
                        commit_id: commit.commit_id,
                        stream_position: commit.stream_position,
                    };
                    if revision.commit_id.as_str()!=row.current_commit_id || revision.stream_position!=to_u64(row.current_stream_position,"profile override position")?
                        || commit.stream_ref != request.stream_ref
                        || crate::realm_metadata_current_states::validate_profile_realm_override_value(&row.value,&request_realm_id,&selector.actor_profile_id).is_err() {
                        return Ok(unresolved());
                    }
                    ExactCurrentStateReadResponseBody::Present {
                        governance_generation: generation,
                        effective_stream_head: head,
                        carrier_event_ref: None,
                        attribution: None,
                        current_state: ExactCurrentState::ActorProfileRealmOverride(
                            CurrentActorProfileRealmOverride {
                                selector: selector.clone(),
                                revision,
                                value: serde_json::from_value(row.value)
                                    .map_err(PersistenceError::database)?,
                            },
                        ),
                    }
                }
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| corrupt(error.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::ObjectRedaction(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentObjectRedaction, ObjectRedactionSelector,
            };
            let ObjectRedactionSelector::ObjectRedaction { target_ref } = selector;
            // The member/controller cut above is shared by self, peer and
            // managed-device reads. Only probe the exact current assertion,
            // never the original object or its (possibly withheld) Event.
            if head.stream_ref != request.stream_ref {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            let Some(row) = sql_query(
                "SELECT r.current_commit_id, r.current_stream_position, r.value, c.stream_ref \
                 FROM object_redaction_current_states r \
                 JOIN stream_commits c ON c.commit_id = r.current_commit_id \
                 WHERE r.realm_id=$1 AND r.target_ref=$2 AND c.realm_id=r.realm_id \
                   AND c.stream_position=r.current_stream_position AND c.stream_ref=$3",
            )
            .bind::<Text, _>(request_realm_id.as_str())
            .bind::<Text, _>(target_ref)
            .bind::<Jsonb, _>(
                serde_json::to_value(&request.stream_ref).map_err(PersistenceError::database)?,
            )
            .get_result::<CurrentRow>(&mut *conn)
            .await
            .optional()?
            else {
                return Ok(SelfExactCurrentRead::NotFound);
            };
            let revision = CurrentRevision {
                commit_id: row
                    .current_commit_id
                    .parse()
                    .map_err(PersistenceError::database)?,
                stream_position: to_u64(row.current_stream_position, "redaction position")?,
            };
            let value: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            value
                .validate_at_revision(target_ref, &revision)
                .map_err(PersistenceError::database)?;
            value
                .validate_realm(&request_realm_id)
                .map_err(PersistenceError::database)?;
            let outcome = ExactCurrentStateReadResponseBody::Present {
                governance_generation: generation,
                effective_stream_head: head,
                attribution: None,
                carrier_event_ref: None,
                current_state: ExactCurrentState::ObjectRedaction(CurrentObjectRedaction {
                    selector: selector.clone(),
                    value,
                    revision,
                }),
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|e| corrupt(e.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::MessageRevision(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentMessageRevision, MessageRevisionSelector,
            };
            use coland_storage::MemberCommittedEventRead as Read;
            let MessageRevisionSelector::MessageRevision { message_id } = selector;
            let hidden = || SelfExactCurrentRead::NotFound;
            if head.stream_ref != request.stream_ref
                || crate::message_revision_current_states::message_is_redacted(
                    conn,
                    &request_realm_id,
                    message_id,
                )
                .await?
            {
                return Ok(hidden());
            }
            let Some(current)=sql_query("SELECT c.commit_json AS payload FROM message_revision_current_states m
                JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id AND c.stream_position=m.current_stream_position
                WHERE m.realm_id=$1 AND m.message_id=$2")
                .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(message_id.as_str())
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()? else {return Ok(hidden());};
            let commit: arkret_wire::StreamCommit =
                serde_json::from_value(current.payload).map_err(PersistenceError::database)?;
            let read = crate::account_stream_scan::committed_event_for_member_in_connection;
            // E0 establishes the accepted scope, not the caller's right to
            // retrieve E0. Only the actual carrier must clear the read floor.
            if crate::snapshot_disclosure_gate::message_creation_stream(
                conn,
                &request_realm_id,
                message_id,
            )
            .await?
                != request.stream_ref
            {
                return Ok(hidden());
            }
            let Read::Read(current) =
                Box::pin(read(conn, &commit.event_ref, actor, issuer)).await?
            else {
                return Ok(hidden());
            };
            let arkret_wire::CommittedEventView::Full(full) = *current else {
                return Ok(hidden());
            };
            if full.commit != commit || commit.stream_ref != request.stream_ref {
                return Ok(hidden());
            }
            let value = serde_json::from_value(
                serde_json::to_value(&full.event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?;
            let outcome = ExactCurrentStateReadResponseBody::Present {
                governance_generation: generation,
                effective_stream_head: head,
                attribution: None,
                current_state: ExactCurrentState::MessageRevision(CurrentMessageRevision {
                    selector: selector.clone(),
                    value,
                    revision: CurrentRevision {
                        commit_id: commit.commit_id.clone(),
                        stream_position: commit.stream_position,
                    },
                }),
                carrier_event_ref: Some(arkret_wire::CommittedEventRef {
                    event_id: commit.event_ref,
                    commit_id: commit.commit_id,
                    stream_ref: commit.stream_ref,
                    stream_position: commit.stream_position,
                }),
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|e| corrupt(e.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::MemberJoinOrigin(selector) => {
            return Ok(Box::pin(crate::member_join_origin::exact(
                conn,
                &request_realm_id,
                &caller,
                selector,
                generation,
                head,
            ))
            .await?);
        }
        ExactCurrentStateSelector::MemberCleanupBasis(_) => {
            unreachable!("handled before requiring membership")
        }
        ExactCurrentStateSelector::AppletPublicBotSurface(selector) => {
            return Ok(Box::pin(crate::applet_public_bot_surface::exact(
                conn,
                &request_realm_id,
                &caller,
                selector,
                generation,
                head,
            ))
            .await?);
        }
        ExactCurrentStateSelector::Sidecar(_) => return Ok(SelfExactCurrentRead::NotFound),
        ExactCurrentStateSelector::AppletRegistration(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentAppletRegistration, NeverWrittenExactCurrentSelector,
            };
            if caller.as_account_id().is_none() {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
                conn,
                &request_realm_id,
                &caller,
            )
            .await?;
            if !cut.permits_unreserved_current_actions(
                &[arkret_wire::CapabilityActionId::REALM_ADMIN],
                &arkret_wire::WireResourceSelector::realm(request_realm_id.clone()),
                arkret_canonical::Timestamp::now(),
            ) {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            if let Some(account) = caller.as_account_id()
                && crate::realm_authorization_cut::is_owned_agent_in_connection(
                    conn,
                    &request_realm_id,
                    account,
                )
                .await?
            {
                if !crate::realm_authorization_cut::owned_agent_current_read_allowed(
                    conn,
                    &caller,
                    arkret_wire::CapabilityActionId::RealmAdmin,
                    &arkret_wire::WireResourceSelector::realm(request_realm_id.clone()),
                )
                .await?
                {
                    return Ok(SelfExactCurrentRead::NotFound);
                }
            }
            #[derive(QueryableByName)]
            struct RegistrationRow {
                #[diesel(sql_type = Text)]
                current_commit_id: String,
                #[diesel(sql_type = BigInt)]
                current_stream_position: i64,
                #[diesel(sql_type = Jsonb)]
                value: serde_json::Value,
            }
            let row = sql_query("SELECT r.current_commit_id,r.current_stream_position,r.value FROM applet_registration_current_states r JOIN stream_commits c ON c.commit_id=r.current_commit_id AND c.realm_id=r.realm_id AND c.stream_position=r.current_stream_position WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND c.stream_ref->>'kind'='realm'")
                .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(selector.applet_id.as_str()).bind::<Text,_>(selector.service_id.as_str())
                .get_result::<RegistrationRow>(&mut *conn).await.optional()?;
            let outcome = if let Some(row) = row {
                let payload: arkret_models_applet::AppletRegistrationPayload =
                    serde_json::from_value(row.value.clone())
                        .map_err(PersistenceError::database)?;
                if payload.applet_id != selector.applet_id
                    || payload.service_id != selector.service_id
                {
                    return Err(PersistenceError::SchemaViolation(
                        "registration selector differs from accepted payload".into(),
                    )
                    .into());
                }
                ExactCurrentStateReadResponseBody::Present {
                    carrier_event_ref: None,
                    attribution: None,
                    governance_generation: generation,
                    effective_stream_head: head.clone(),
                    current_state: ExactCurrentState::AppletRegistration(
                        CurrentAppletRegistration {
                            selector: selector.clone(),
                            revision: CurrentRevision {
                                commit_id: row
                                    .current_commit_id
                                    .parse()
                                    .map_err(PersistenceError::database)?,
                                stream_position: to_u64(
                                    row.current_stream_position,
                                    "Applet registration current",
                                )?,
                            },
                            value: Box::new(payload),
                        },
                    ),
                }
            } else {
                ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation: generation,
                    effective_stream_head: head,
                    selector: NeverWrittenExactCurrentSelector::AppletRegistration(
                        selector.clone(),
                    ),
                }
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(PersistenceError::database)?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::Policy(selector) => {
            return policy_exact_read(conn, request, selector, &caller, generation, head).await;
        }
        ExactCurrentStateSelector::CalendarScheduleSource(selector) => {
            use arkret_models_applet::exact_current_state::CurrentCalendarScheduleSource;
            #[derive(QueryableByName)]
            struct CalendarRow {
                #[diesel(sql_type = Text)]
                current_commit_id: String,
                #[diesel(sql_type = BigInt)]
                current_stream_position: i64,
                #[diesel(sql_type = Jsonb)]
                value: serde_json::Value,
                #[diesel(sql_type = Jsonb)]
                stream_ref: serde_json::Value,
            }
            let row = sql_query("SELECT s.current_commit_id,s.current_stream_position,s.calendar_schedule_source_value AS value,c.commit_json->'stream_ref' AS stream_ref FROM strand_current_states s JOIN stream_commits c ON c.realm_id=s.realm_id AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position WHERE s.realm_id=$1 AND s.strand_id=$2 AND s.calendar_schedule_source_value IS NOT NULL")
                .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(selector.strand_id.as_str())
                .get_result::<CalendarRow>(&mut *conn).await.optional()?;
            let Some(row) = row else {
                return Ok(SelfExactCurrentRead::Unresolved(
                    "Calendar current source is not available at this cut",
                ));
            };
            let value: arkret_wire::CalendarScheduleSourceValue =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            match crate::scope_access::ensure_scope_member_snapshot(
                conn,
                &request_realm_id,
                &value.effective_scope,
                &caller,
            )
            .await
            {
                Ok(()) => {}
                Err(PersistenceError::NotFound(_)) => return Ok(SelfExactCurrentRead::NotFound),
                Err(error) => return Err(error.into()),
            }
            let stream: StreamRef =
                serde_json::from_value(row.stream_ref).map_err(PersistenceError::database)?;
            let stream_key = crate::authority_commit::stream_key(&stream)?;
            let Some(stream_head) = sql_query("SELECT commit_id,stream_position FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 ORDER BY stream_position DESC LIMIT 1")
                .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(stream_key).get_result::<HeadRow>(&mut *conn).await.optional()? else {
                return Ok(SelfExactCurrentRead::Unresolved("Calendar scope head is unavailable"));
            };
            let revision = CurrentRevision {
                commit_id: row
                    .current_commit_id
                    .parse()
                    .map_err(PersistenceError::database)?,
                stream_position: to_u64(row.current_stream_position, "Calendar current position")?,
            };
            value
                .validate_for_current(&request_realm_id, &stream, &revision)
                .map_err(PersistenceError::database)?;
            return Ok(SelfExactCurrentRead::Answer(
                ExactCurrentStateReadResponseBody::Present {
                    carrier_event_ref: None,
                    attribution: None,
                    governance_generation: generation,
                    effective_stream_head: CommitStreamHead {
                        stream_ref: stream.clone(),
                        commit_id: stream_head
                            .commit_id
                            .parse()
                            .map_err(PersistenceError::database)?,
                        stream_position: to_u64(
                            stream_head.stream_position,
                            "Calendar scope head",
                        )?,
                    },
                    current_state: ExactCurrentState::CalendarScheduleSource(
                        CurrentCalendarScheduleSource {
                            selector: selector.clone(),
                            revision,
                            value,
                        },
                    ),
                },
            ));
        }
        ExactCurrentStateSelector::CapabilityGrant(_) => {
            unreachable!("handled before membership gate")
        }
        ExactCurrentStateSelector::AgentActionRequestDecision(selector) => {
            use arkret_models_applet::exact_current_state::{
                CurrentAgentActionRequestDecision, NeverWrittenExactCurrentSelector,
            };
            if &selector.controller_actor_id != actor || selector.realm_id != request_realm_id {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            // An activated tenure without a verified complete private ledger cannot prove absence.
            if crate::realm_management_archive::is_frozen(conn, &request_realm_id).await? {
                return Ok(SelfExactCurrentRead::Unresolved(
                    "Agent ledger is frozen for handoff",
                ));
            }
            if generation != 0 {
                // Installation verifies the complete private snapshot digest in the same
                // transaction as activation. Match its marker to the active tenure.
                let imported = sql_query("SELECT EXISTS(
                    SELECT 1 FROM realm_authorities a
                    JOIN management_private_handoff_imports m ON m.handoff_id=a.last_handoff_ref AND m.realm_id=a.realm_id
                    JOIN realm_authority_handoffs h ON h.handoff_id=a.last_handoff_ref AND h.realm_id=a.realm_id
                    WHERE a.realm_id=$1 AND a.generation=$2 AND h.to_generation=a.generation AND h.to_service_id=a.service_id
                ) AS present").bind::<Text,_>(request_realm_id.as_str())
                    .bind::<BigInt,_>(generation as i64).get_result::<ExistsRow>(&mut *conn).await?.present;
                if !imported {
                    return Ok(SelfExactCurrentRead::Unresolved(
                        "Agent private ledger import unavailable",
                    ));
                }
            }
            #[derive(QueryableByName)]
            struct DecisionRow {
                #[diesel(sql_type = Jsonb)]
                decision: serde_json::Value,
                #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
                commit_id: Option<String>,
                #[diesel(sql_type = diesel::sql_types::Nullable<BigInt>)]
                stream_position: Option<i64>,
            }
            let row = sql_query(
                "SELECT decision, commit_id, stream_position FROM agent_action_request_terminals
                WHERE realm_id=$1 AND controller_actor_key=$2 AND request_event_id=$3",
            )
            .bind::<Text, _>(request_realm_id.as_str())
            .bind::<Text, _>(actor.to_string())
            .bind::<Text, _>(selector.request_event_id.as_str())
            .get_result::<DecisionRow>(&mut *conn)
            .await
            .optional()?;
            let outcome = match row {
                Some(row) => {
                    let revision = match (row.commit_id, row.stream_position) {
                        (Some(commit_id), Some(pos)) => Some(CurrentRevision {
                            commit_id: arkret_wire::StreamCommitId::new(commit_id)
                                .map_err(|e| corrupt(e.to_string()))?,
                            stream_position: to_u64(pos, "approval stream position")?,
                        }),
                        (None, None) => None,
                        _ => return Err(corrupt("invalid request revision".to_string()).into()),
                    };
                    ExactCurrentStateReadResponseBody::Present {
                        carrier_event_ref: None,
                        attribution: None,
                        governance_generation: generation,
                        effective_stream_head: head,
                        current_state: ExactCurrentState::AgentActionRequestDecision(
                            CurrentAgentActionRequestDecision {
                                selector: selector.clone(),
                                revision,
                                value: serde_json::from_value(row.decision)
                                    .map_err(|e| corrupt(e.to_string()))?,
                            },
                        ),
                    }
                }
                None => ExactCurrentStateReadResponseBody::NeverWritten {
                    governance_generation: generation,
                    effective_stream_head: head,
                    selector: NeverWrittenExactCurrentSelector::AgentActionRequestDecision(
                        selector.clone(),
                    ),
                },
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|e| corrupt(e.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::AgentInteraction(selector) => {
            use arkret_models_applet::exact_current_state::NeverWrittenExactCurrentSelector;
            use arkret_models_collaboration::agent_interaction::CurrentAgentInteraction;
            if !sql_query("SELECT EXISTS(SELECT 1 FROM member_state_current_states m JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id AND c.stream_position=m.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id) AND e.envelope->'payload' ? 'agent_controller_binding') AS present")
                .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(ActorId::account(selector.agent_account_id.clone()).to_string()).get_result::<ExistsRow>(&mut *conn).await?.present { return Ok(SelfExactCurrentRead::NotFound); }
            let result = crate::agent_interaction_current_states::read_in_connection(
                conn,
                &request_realm_id,
                &selector.agent_account_id,
            )
            .await?;
            let outcome = match result {
                Some(row) => ExactCurrentStateReadResponseBody::Present {
                    carrier_event_ref: None,
                    attribution: None,
                    governance_generation: generation,
                    effective_stream_head: head.clone(),
                    current_state: ExactCurrentState::AgentInteraction(CurrentAgentInteraction {
                        selector: selector.clone(),
                        revision: CurrentRevision {
                            commit_id: arkret_wire::StreamCommitId::new(row.current_commit_id)
                                .map_err(|error| corrupt(error.to_string()))?,
                            stream_position: to_u64(
                                row.current_stream_position,
                                "Agent interaction position",
                            )?,
                        },
                        value: serde_json::from_value(row.value)
                            .map_err(|error| corrupt(error.to_string()))?,
                    }),
                },
                None if crate::agent_interaction_current_states::known_never_written(
                    conn,
                    &request_realm_id,
                    &selector.agent_account_id,
                    head.stream_position,
                )
                .await? =>
                {
                    ExactCurrentStateReadResponseBody::NeverWritten {
                        governance_generation: generation,
                        effective_stream_head: head,
                        selector: NeverWrittenExactCurrentSelector::AgentInteraction(
                            selector.clone(),
                        ),
                    }
                }
                None => {
                    return Ok(SelfExactCurrentRead::Unresolved(
                        "Agent interaction absence is not confirmed",
                    ));
                }
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| corrupt(error.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::StrandWatch(selector) => {
            let Some(account) = actor.as_account_id() else {
                return Ok(SelfExactCurrentRead::NotFound);
            };
            let watch = WatchCellKey {
                realm_id: request_realm_id.clone(),
                strand_id: selector.strand_id.clone(),
                watcher_actor_id: selector.watcher_actor_id.clone(),
            };
            let outcome=match strand_watch_observation_in_connection(conn,&watch,account,issuer).await? {
                SelfExactCurrentRead::NotFound=>return Ok(SelfExactCurrentRead::NotFound),
                SelfExactCurrentRead::Unresolved(reason)=>return Ok(SelfExactCurrentRead::Unresolved(reason)),
                SelfExactCurrentRead::Answer(WatchCellRead::NeverWritten{selector,governance_generation,stream_head,..})=>ExactCurrentStateReadResponseBody::NeverWritten{selector:arkret_models_applet::exact_current_state::NeverWrittenExactCurrentSelector::StrandWatch(selector),governance_generation,effective_stream_head:stream_head},
                SelfExactCurrentRead::Answer(WatchCellRead::Current{current_state,governance_generation,stream_head,..})=>ExactCurrentStateReadResponseBody::Present {carrier_event_ref:None,current_state:ExactCurrentState::StrandWatch(current_state),governance_generation,effective_stream_head:stream_head,attribution:None},
            };
            outcome
                .validate_for_request(request, generation)
                .map_err(|error| corrupt(error.to_string()))?;
            return Ok(SelfExactCurrentRead::Answer(outcome));
        }
        ExactCurrentStateSelector::Relation(selector) => selector,
        ExactCurrentStateSelector::ModerationState(selector) => {
            return moderation_state_read(conn, &request_realm_id, generation, head, selector)
                .await;
        }
    };
    let domain_key = arkret_canonical::canonical_json_string(&selector.primary_conflict_domain)
        .map_err(|error| {
            PersistenceError::Internal(format!(
                "Relation primary conflict domain canonicalization failed: {error}"
            ))
        })?;
    let Some(row) = sql_query(RELATION_CURRENT_SQL)
        .bind::<Text, _>(request_realm_id.as_str())
        .bind::<Text, _>(&domain_key)
        .get_result::<CurrentRow>(&mut *conn)
        .await
        .optional()?
    else {
        let Some(scope) = crate::relation_disclosure::domain_scope_in_connection(
            conn,
            &request_realm_id,
            &selector.primary_conflict_domain,
            &caller,
        )
        .await?
        else {
            return Ok(SelfExactCurrentRead::NotFound);
        };
        #[derive(QueryableByName)]
        struct RawRelation {
            #[diesel(sql_type = Jsonb)]
            value: serde_json::Value,
        }
        let orphan = sql_query(
            "SELECT value FROM relation_current_states WHERE realm_id=$1 AND domain_key=$2",
        )
        .bind::<Text, _>(request_realm_id.as_str())
        .bind::<Text, _>(&domain_key)
        .get_result::<RawRelation>(&mut *conn)
        .await
        .optional()?;
        if let Some(orphan) = orphan {
            let Ok(value) = serde_json::from_value::<Relation>(orphan.value) else {
                return Ok(SelfExactCurrentRead::NotFound);
            };
            if value
                .validate_current_for_domain(&request_realm_id, &selector.primary_conflict_domain)
                .is_err()
                || !crate::relation_disclosure::relation_visible_in_connection(
                    conn, &value, &caller,
                )
                .await?
            {
                return Ok(SelfExactCurrentRead::NotFound);
            }
            return Ok(SelfExactCurrentRead::Unresolved(
                "Relation covering Commit is unavailable",
            ));
        }
        let Some(head) = relation_scope_head(conn, &scope, &head).await? else {
            return Ok(SelfExactCurrentRead::Unresolved(
                "Relation scope head is unavailable",
            ));
        };
        let outcome = ExactCurrentStateReadResponseBody::NeverWritten {

            governance_generation: generation,
            effective_stream_head: head,
            selector: arkret_models_applet::exact_current_state::NeverWrittenExactCurrentSelector::Relation(selector.clone()),
        };
        outcome
            .validate_for_request(request, generation)
            .map_err(|error| corrupt(error.to_string()))?;
        return Ok(SelfExactCurrentRead::Answer(outcome));
    };
    // An unavailable or damaged private carrier cannot disclose its existence
    // through an integrity error before its actual stream is visible.
    let Ok(source_stream_ref) = serde_json::from_value::<StreamRef>(row.stream_ref) else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    if source_stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != &request_realm_id
        || !crate::relation_disclosure::scope_visible(conn, &source_stream_ref.scope_ref(), &caller)
            .await?
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let value = serde_json::from_value::<Relation>(row.value)
        .map_err(|error| corrupt(format!("stored Relation current value is invalid: {error}")))?;
    if !crate::relation_disclosure::relation_visible_in_connection(conn, &value, &caller).await? {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    value
        .validate_current_for_domain(&request_realm_id, &selector.primary_conflict_domain)
        .map_err(|error| corrupt(error.to_string()))?;
    let scope = ScopeRef::Realm {
        realm_id: request_realm_id.clone(),
    };
    let Some(head) = relation_scope_head(conn, &scope, &head).await? else {
        return Ok(SelfExactCurrentRead::Unresolved(
            "Relation scope head is unavailable",
        ));
    };
    if source_stream_ref != head.stream_ref {
        return Ok(SelfExactCurrentRead::Unresolved(
            "Relation scope differs from its covering Commit",
        ));
    }
    let revision = CurrentRevision {
        commit_id: row
            .current_commit_id
            .parse()
            .map_err(|error| corrupt(format!("stored Relation Commit id is invalid: {error}")))?,
        stream_position: to_u64(row.current_stream_position, "Relation stream position")?,
    };
    let _ = source_stream_ref;
    let outcome = ExactCurrentStateReadResponseBody::Present {
        carrier_event_ref: None,
        attribution: None,
        governance_generation: generation,
        effective_stream_head: head,
        current_state: ExactCurrentState::Relation(CurrentRelation {
            selector: selector.clone(),
            revision,
            value: value
                .current_projection(&request_realm_id, &selector.primary_conflict_domain)
                .map_err(|err| corrupt(err.to_string()))?,
        }),
    };
    outcome
        .validate_for_request(request, generation)
        .map_err(|error| corrupt(error.to_string()))?;
    Ok(SelfExactCurrentRead::Answer(outcome))
}

async fn relation_scope_head(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    realm_head: &CommitStreamHead,
) -> Result<Option<CommitStreamHead>, PgTransactionError> {
    let stream = StreamRef::from_scope(scope, None).map_err(|error| corrupt(error.to_string()))?;
    if stream == realm_head.stream_ref {
        return Ok(Some(realm_head.clone()));
    }
    let key = crate::authority_commit::stream_key(&stream)?;
    let row = sql_query("SELECT commit_id,stream_position FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text, _>(scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text, _>(key)
        .get_result::<HeadRow>(&mut *conn).await.optional()?;
    row.map(|row| {
        Ok(CommitStreamHead {
            stream_ref: stream,
            commit_id: row
                .commit_id
                .parse()
                .map_err(|error| corrupt(format!("invalid Relation scope head: {error}")))?,
            stream_position: to_u64(row.stream_position, "Relation scope head")?,
        })
    })
    .transpose()
}

async fn policy_exact_read(
    conn: &mut AsyncPgConnection,
    request: &ExactCurrentStateReadRequestBody,
    selector: &arkret_models_applet::exact_current_state::PolicyExactCurrentSelector,
    caller: &ActorId,
    generation: u64,
    realm_head: CommitStreamHead,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    let request_realm_id = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    use arkret_models_applet::exact_current_state::{
        CurrentPolicy, NeverWrittenExactCurrentSelector,
    };

    use crate::policy_current_states::ManagementPolicyCurrentRead;
    let current = match crate::policy_current_states::read_management_policy_exact_in_connection(
        conn,
        &request_realm_id,
        &selector.policy_id,
    )
    .await
    {
        Ok(value) => value,
        Err(error)
            if error.conflict_code() == Some(coland_storage::ConflictCode::FailedPrecondition) =>
        {
            return Ok(SelfExactCurrentRead::Unresolved(
                "Policy accepted current proof is unavailable",
            ));
        }
        Err(error) => return Err(error.into()),
    };
    let source = match &current {
        ManagementPolicyCurrentRead::NotFound => return Ok(SelfExactCurrentRead::NotFound),
        ManagementPolicyCurrentRead::NeverWritten => &realm_head.stream_ref,
        ManagementPolicyCurrentRead::Present { source, .. } => source,
    };
    let target =
        crate::policy_current_states::management_policy_scope_target(&request_realm_id, source)?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &request_realm_id,
        caller,
    )
    .await?;
    let actions = arkret_schema::capability_actions_for_event_kind(
        arkret_wire::EventKind::PolicySet.as_str(),
    )
    .filter(|action| action.required_evaluator_checks.is_empty())
    .map(|action| action.action.as_str())
    .collect::<Vec<_>>();
    let facts = coland_storage::OperationFacts::default();
    let evaluation = cut.evaluate(
        &actions,
        &target,
        &facts,
        arkret_canonical::Timestamp::now(),
    );
    if evaluation.is_refusal()
        || (!cut.actor_is_root_controller() && evaluation.unreserved().is_empty())
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    if let Some(account) = caller.as_account_id()
        && crate::realm_authorization_cut::is_owned_agent_in_connection(
            conn,
            &request_realm_id,
            account,
        )
        .await?
    {
        // An ordinary grant to the Agent cannot bypass its owner's current
        // upper bound merely because this read does not author an Event.
        if !crate::realm_authorization_cut::owned_agent_current_read_allowed(
            conn,
            caller,
            arkret_wire::CapabilityActionId::PolicySet,
            &target,
        )
        .await?
        {
            return Ok(SelfExactCurrentRead::NotFound);
        }
    }
    let outcome = match current {
        ManagementPolicyCurrentRead::NeverWritten => {
            ExactCurrentStateReadResponseBody::NeverWritten {
                governance_generation: generation,
                effective_stream_head: realm_head,
                selector: NeverWrittenExactCurrentSelector::Policy(selector.clone()),
            }
        }
        ManagementPolicyCurrentRead::Present {
            source,
            revision,
            payload,
            head,
        } => {
            let _ = source;
            ExactCurrentStateReadResponseBody::Present {
                carrier_event_ref: None,
                attribution: None,
                governance_generation: generation,
                effective_stream_head: *head,
                current_state: ExactCurrentState::Policy(CurrentPolicy {
                    selector: selector.clone(),
                    revision,
                    value: payload.value,
                }),
            }
        }
        ManagementPolicyCurrentRead::NotFound => {
            unreachable!("non-visible policies return before authorization")
        }
    };
    outcome
        .validate_for_request(request, generation)
        .map_err(PersistenceError::database)?;
    Ok(SelfExactCurrentRead::Answer(outcome))
}
async fn owned_agent_grant_read(
    conn: &mut AsyncPgConnection,
    request: &ExactCurrentStateReadRequestBody,
    selector: &arkret_models_applet::exact_current_state::CapabilityGrantExactCurrentSelector,
    account: &AccountId,
    issuer: &DidCoreId,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    let request_realm_id = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    use arkret_models_applet::exact_current_state::CurrentCapabilityGrant;

    use crate::capability_grant_current_states::{CapabilityGrantCurrentStateReadRow, decode_row};
    let owner = serde_json::to_value(ActorId::account(account.clone()))
        .map_err(PersistenceError::database)?;
    let current = sql_query("SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value FROM capability_grant_current_states WHERE realm_id=$1 AND grant_id=$2 AND value->'issuer_actor_id'=$3 AND value->'issuer_authority_refs'->0->>'kind'='owned_agent'")
        .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(selector.grant_id.as_str())
        .bind::<Jsonb,_>(owner)
        .get_result::<CapabilityGrantCurrentStateReadRow>(&mut *conn).await.optional()?.map(decode_row).transpose()?;
    let Some(current) = current.filter(|row| row.value.owned_agent_issuer() == Some(account))
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    let Some(tenure) =
        sql_query("SELECT generation,service_id FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(request_realm_id.as_str())
            .get_result::<TenureRow>(&mut *conn)
            .await
            .optional()?
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    if tenure.service_id != issuer.as_str() {
        return Ok(SelfExactCurrentRead::Unresolved(
            "this Station does not hold the Realm's governing tenure",
        ));
    }
    let stream = StreamRef::Realm {
        realm_id: request_realm_id.clone(),
    };
    let key = crate::authority_commit::stream_key(&stream)?;
    let Some(head) = sql_query("SELECT commit_id,stream_position FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(request_realm_id.as_str()).bind::<Text,_>(&key).get_result::<HeadRow>(&mut *conn).await.optional()? else {
        return Ok(SelfExactCurrentRead::Unresolved("the Realm stream has no established head"));
    };
    let generation = to_u64(tenure.generation, "governance generation")?;
    let outcome = ExactCurrentStateReadResponseBody::Present {
        carrier_event_ref: None,
        attribution: None,
        governance_generation: generation,
        effective_stream_head: CommitStreamHead {
            stream_ref: stream,
            commit_id: head.commit_id.parse().map_err(PersistenceError::database)?,
            stream_position: to_u64(head.stream_position, "Realm stream position")?,
        },
        current_state: ExactCurrentState::CapabilityGrant(CurrentCapabilityGrant {
            selector: selector.clone(),
            revision: current.revision,
            value: current.value,
        }),
    };
    outcome
        .validate_for_request(request, generation)
        .map_err(|error| corrupt(error.to_string()))?;
    Ok(SelfExactCurrentRead::Answer(outcome))
}

/// A `moderation_state` selector on the provable cut: the durable row keyed
/// by the moderated target. A target no decision ever named has nothing a
/// lift could consume, so it is the same `not_found` as an unknown target;
/// `never_written` is structurally Relation-only.
async fn moderation_state_read(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    generation: u64,
    head: CommitStreamHead,
    selector: &ModerationStateExactCurrentSelector,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    let Some(row) = sql_query(MODERATION_CURRENT_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(selector.target_ref.as_str())
        .get_result::<CurrentRow>(&mut *conn)
        .await
        .optional()?
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    let value = serde_json::from_value::<ModerationStateValue>(row.value).map_err(|error| {
        corrupt(format!(
            "stored moderation_state current value is invalid: {error}"
        ))
    })?;
    let source_stream_ref = serde_json::from_value::<StreamRef>(row.stream_ref)
        .map_err(|error| corrupt(format!("stored StreamCommit stream is invalid: {error}")))?;
    let head = match &source_stream_ref {
        StreamRef::Realm {
            realm_id: source_realm,
        } if source_realm == realm_id => head,
        _ => {
            return Ok(SelfExactCurrentRead::Unresolved(
                "the moderated target's scope visibility is not proved at this cut",
            ));
        }
    };
    if to_u64(
        row.current_stream_position,
        "moderation_state stream position",
    )? > head.stream_position
    {
        return Err(corrupt("moderation_state revision exceeds its exact source head").into());
    }
    let revision = CurrentRevision {
        commit_id: row.current_commit_id.parse().map_err(|error| {
            corrupt(format!(
                "stored moderation_state Commit id is invalid: {error}"
            ))
        })?,
        stream_position: to_u64(
            row.current_stream_position,
            "moderation_state stream position",
        )?,
    };
    Ok(SelfExactCurrentRead::Answer(
        ExactCurrentStateReadResponseBody::Present {
            carrier_event_ref: None,
            attribution: None,
            governance_generation: generation,
            effective_stream_head: head,
            current_state: ExactCurrentState::ModerationState(CurrentModerationState {
                selector: selector.clone(),
                revision,
                value,
            }),
        },
    ))
}

pub(crate) async fn strand_watch_current_for_account(
    pool: &PgPool,
    request: &WatchCellKey,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<SelfExactCurrentRead<WatchCellRead>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        strand_watch_current_in_connection(conn, request, account, issuer).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn strand_watch_current_in_connection(
    conn: &mut AsyncPgConnection,
    request: &WatchCellKey,
    account: &AccountId,
    issuer: &DidCoreId,
) -> Result<SelfExactCurrentRead<WatchCellRead>, PgTransactionError> {
    strand_watch_observation_in_connection(conn, request, account, issuer).await
}

pub(crate) async fn media_service_anchor_for_account(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<MediaServiceAnchorRead> {
    let caller = ActorId::account(account.clone());
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        begin_read_cut(conn).await?;
        let unavailable = || PersistenceError::Conflict(
            "temporarily_unavailable: accepted media binding basis is incomplete".into(),
        );
        let (generation, realm_head) = match member_cut(conn, realm_id, &caller, issuer).await? {
            MemberCut::NotVisible => return Ok(MediaServiceAnchorRead::NotFound),
            MemberCut::ForeignTenure { generation } => {
                let stream = StreamRef::Realm { realm_id: realm_id.clone() };
                let selectors = [
                    arkret_wire::CurrentSelector::MemberState { actor_id: caller.clone() },
                    arkret_wire::CurrentSelector::RealmSettings,
                ];
                let (head, rows) = crate::replica_authorization::exact_current_evidence(conn, &stream, &selectors)
                    .await?.ok_or_else(unavailable)?;
                let [membership, arkret_wire::CurrentState::Value { revision, value, .. }] = rows.as_slice() else {
                    return Err(unavailable().into());
                };
                if membership.active_realm_member_revision(realm_id, &caller).is_none() {
                    return Ok(MediaServiceAnchorRead::NotFound);
                }
                if value["media_service"].is_null() { return Ok(MediaServiceAnchorRead::NotFound); }
                let value: arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue =
                    serde_json::from_value(value["media_service"].clone()).map_err(PersistenceError::database)?;
                value.validate().map_err(PersistenceError::database)?;
                return Ok(MediaServiceAnchorRead::Anchored {
                    value, revision: revision.clone(), generation, realm_head: Box::new(head),
                });
            }
            MemberCut::Member { generation, realm_head } => (generation, realm_head.ok_or_else(unavailable)?),
        };
        let anchored = sql_query(MEDIA_ANCHOR_SQL)
            .bind::<Text, _>(realm_id.as_str())
            .bind::<Text, _>(arkret_wire::EventKind::RealmSettingsUpdate.as_str())
            .get_result::<ExistsRow>(&mut *conn)
            .await?
            .present;
        if !anchored {
            return Ok(MediaServiceAnchorRead::NotFound);
        }
        let row = sql_query(
            "SELECT value,current_commit_id,current_stream_position,source_stream_ref AS stream_ref \
             FROM realm_media_service_current_states WHERE realm_id=$1"
        )
            .bind::<Text,_>(realm_id.as_str())
            .get_result::<CurrentRow>(&mut *conn).await.optional()?.ok_or_else(unavailable)?;
        let stream: StreamRef = serde_json::from_value(row.stream_ref).map_err(PersistenceError::database)?;
        let revision = CurrentRevision {
            commit_id: row.current_commit_id.parse().map_err(PersistenceError::database)?,
            stream_position: to_u64(row.current_stream_position, "media service revision")?,
        };
        if stream != realm_head.stream_ref || revision.stream_position > realm_head.stream_position
            || (revision.stream_position == realm_head.stream_position && revision.commit_id != realm_head.commit_id) {
            return Err(unavailable().into());
        }
        let value: arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue =
            serde_json::from_value(row.value).map_err(PersistenceError::database)?;
        value.validate().map_err(PersistenceError::database)?;
        Ok(MediaServiceAnchorRead::Anchored { value,revision,generation,realm_head: Box::new(realm_head) })

    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn strand_watch_observation_in_connection(
    conn: &mut AsyncPgConnection,
    request: &WatchCellKey,
    account: &AccountId,
    issuer: &DidCoreId,
) -> Result<SelfExactCurrentRead<WatchCellRead>, PgTransactionError> {
    let caller = ActorId::account(account.clone());
    if request.watcher_actor_id != caller {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let (generation, head) = match member_cut(conn, &request.realm_id, &caller, issuer).await? {
        MemberCut::NotVisible => return Ok(SelfExactCurrentRead::NotFound),
        MemberCut::ForeignTenure { .. } => {
            return Ok(SelfExactCurrentRead::Unresolved(
                "this Station does not hold the Realm's governing tenure",
            ));
        }
        MemberCut::Member {
            generation,
            realm_head: Some(head),
            ..
        } => (generation, head),
        MemberCut::Member { .. } => {
            return Ok(SelfExactCurrentRead::Unresolved(
                "watch current stream head is unavailable",
            ));
        }
    };
    let Some(strand) = sql_query("SELECT s.current_commit_id,s.current_stream_position,s.value,c.stream_ref FROM strand_current_states s JOIN stream_commits c ON c.commit_id=s.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE s.realm_id=$1 AND s.strand_id=$2 AND c.realm_id=s.realm_id AND c.stream_position=s.current_stream_position")
        .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(request.strand_id.as_str())
        .get_result::<CurrentRow>(&mut *conn).await.optional()? else {
            let orphan = sql_query("SELECT EXISTS(SELECT 1 FROM strand_current_states WHERE realm_id=$1 AND strand_id=$2) AS present")
                .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(request.strand_id.as_str())
                .get_result::<ExistsRow>(&mut *conn).await?.present;
            return Ok(if orphan { SelfExactCurrentRead::Unresolved("Strand covering Commit is unavailable") } else { SelfExactCurrentRead::NotFound });
        };
    if strand
        .value
        .get("state")
        .and_then(serde_json::Value::as_str)
        != Some("active")
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let object: arkret_models_collaboration::objects::strand::Strand =
        serde_json::from_value(strand.value.clone()).map_err(PersistenceError::database)?;
    if object.realm_id != request.realm_id || object.id.as_ref() != Some(&request.strand_id) {
        return Ok(SelfExactCurrentRead::Unresolved(
            "Strand identity differs from its current",
        ));
    }
    let scope = ScopeRef::Realm {
        realm_id: request.realm_id.clone(),
    };
    let stream = StreamRef::from_scope(&scope, None).map_err(PersistenceError::database)?;
    if strand.stream_ref != serde_json::to_value(&stream).map_err(PersistenceError::database)? {
        return Ok(SelfExactCurrentRead::Unresolved(
            "Strand source differs from its effective namespace",
        ));
    }
    if to_u64(strand.current_stream_position, "Strand current position")? > head.stream_position
        || (to_u64(strand.current_stream_position, "Strand current position")?
            == head.stream_position
            && strand.current_commit_id != head.commit_id.as_str())
    {
        return Ok(SelfExactCurrentRead::Unresolved(
            "Strand current is outside the effective stream prefix",
        ));
    }
    crate::agent_management_admission::read_controller_in_connection(
        conn,
        &request.realm_id,
        &caller,
    )
    .await?;
    if let Err(error) = crate::strand_watch_current_states::require_current_basis_in_connection(
        conn,
        &request.realm_id,
        &head,
        &request.strand_id,
        &request.watcher_actor_id,
        "",
    )
    .await
    {
        return match error {
            PersistenceError::Conflict(_) => Ok(SelfExactCurrentRead::Unresolved(
                "watch accepted sources or durable current are incomplete",
            )),
            error => Err(error.into()),
        };
    }
    let source = crate::account_content_delivery::current_source_in_connection(
        conn,
        &request.realm_id,
        &head.stream_ref,
        &CurrentRevision {
            commit_id: strand
                .current_commit_id
                .parse()
                .map_err(PersistenceError::database)?,
            stream_position: to_u64(strand.current_stream_position, "Strand current position")?,
        },
    )
    .await?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &request.realm_id,
        &caller,
    )
    .await?;
    let owned = crate::realm_authorization_cut::owned_source_in_connection(
        conn,
        &request.realm_id,
        &caller,
        arkret_canonical::Timestamp::now(),
        false,
    )
    .await?;
    if let Err(error) = cut.require_content_read_constraints_with_approvals(
        &source,
        arkret_canonical::Timestamp::now(),
        owned,
        arkret_wire::CapabilityActionId::ObjectRead,
        &[],
    ) {
        tracing::debug!(error = %error, "Strand Watch disclosure refused at the accepting cut");
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let selector = StrandWatchCurrentSelector {
        kind: StrandWatchSelectorKind::StrandWatch,
        strand_id: request.strand_id.clone(),
        watcher_actor_id: request.watcher_actor_id.clone(),
    };
    let row = sql_query(WATCH_CURRENT_SQL)
        .bind::<Text, _>(request.realm_id.as_str())
        .bind::<Text, _>(request.strand_id.as_str())
        .bind::<Text, _>(request.watcher_actor_id.to_string())
        .get_result::<CurrentRow>(&mut *conn)
        .await
        .optional()?;
    let outcome = if let Some(row) = row {
        let source_stream_ref: StreamRef =
            serde_json::from_value(row.stream_ref).map_err(PersistenceError::database)?;
        let revision = CurrentRevision {
            commit_id: row
                .current_commit_id
                .parse()
                .map_err(PersistenceError::database)?,
            stream_position: to_u64(row.current_stream_position, "watch current position")?,
        };
        if source_stream_ref != head.stream_ref
            || revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
        {
            return Ok(SelfExactCurrentRead::Unresolved(
                "watch current does not belong to the confirmed stream prefix",
            ));
        }
        WatchCellRead::Current {
            realm_id: request.realm_id.clone(),
            governance_generation: generation,
            stream_head: head,
            current_state: CurrentStrandWatch {
                selector,
                revision,
                value: serde_json::from_value(row.value).map_err(PersistenceError::database)?,
            },
        }
    } else {
        let previously_written = sql_query(crate::strand_watch_current_states::WATCH_HISTORY_SQL)
            .bind::<Text, _>(request.realm_id.as_str())
            .bind::<Text, _>(request.strand_id.as_str())
            .bind::<Jsonb, _>(
                serde_json::to_value(&request.watcher_actor_id)
                    .map_err(PersistenceError::database)?,
            )
            .bind::<Text, _>("")
            .get_result::<ExistsRow>(&mut *conn)
            .await?
            .present;
        let orphan_current = sql_query("SELECT EXISTS(SELECT 1 FROM strand_watch_current_states WHERE realm_id=$1 AND strand_id=$2 AND watcher_actor_id=$3) AS present")
            .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(request.strand_id.as_str()).bind::<Text,_>(request.watcher_actor_id.to_string()).get_result::<ExistsRow>(&mut *conn).await?.present;
        if previously_written || orphan_current {
            return Ok(SelfExactCurrentRead::Unresolved(
                "written watch current or tenure import is unavailable",
            ));
        }
        WatchCellRead::NeverWritten {
            realm_id: request.realm_id.clone(),
            governance_generation: generation,
            stream_head: head,
            selector,
        }
    };
    Ok(SelfExactCurrentRead::Answer(outcome))
}

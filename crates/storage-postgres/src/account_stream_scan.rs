//! Caller-scoped `ak.self.committed_event.read.scan.v1` and
//! `ak.peer.committed_event.read.scan.v1` at one read cut.
//!
//! The caller's readable interval is a protocol decision of the current
//! governing Station: membership join floor, history-access policy, retention
//! and per-Event disclosure all bound it. This Station proves the Realm
//! stream interval of a currently joined member from its join Commit or the
//! genesis Commit ([`caller_realm_floor_in_connection`]). Within it each row
//! is served in full or, when the member committed-event disclosure decision
//! withholds its Event, as the withheld branch on the same Commit. Any other
//! shape fails closed as unproved rather than serving a physical page.
//!
//! A member Station serves its own hosted members from the Realm stream it
//! holds as an anchored replica (`federation.md` §4.1.1): the interval starts
//! at the member's own join under `since_join`. With all-history access the
//! installed, reader-bound bootstrap floor can prove a suffix without
//! granting replication rights before the opening join.
//!
//! A peer Station's replication right on a stream derives from the members
//! routed to it (`federation.md` §4.1.1): from each currently joined member's
//! readable floor to the head, and for a member whose leave or ban ended its
//! joined state, from its readable floor through that terminating Commit.
//! A page stops before the first position outside every interval. Within
//! them each row is served in full only when that Station may hold the
//! Event's complete canonical bytes; a row withheld from that Station keeps
//! only its Commit, so the page stays one verifiable chain.

pub(crate) mod owned_agent;

use arkret_wire::{
    AccountId, ActorId, CommittedEventView, DidCoreId, ReadableFloor, ReadableFloorReason,
    StreamRef, StreamScanRequestBody, StreamScanResponseBody,
};
use coland_storage::AccountStreamScan;

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Bool, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, pg_conn,
    sql_query,
};

#[derive(QueryableByName)]
struct TenureRow {
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(QueryableByName)]
struct MemberRow {
    #[diesel(sql_type = Text)]
    member_id: String,
    #[diesel(sql_type = Text)]
    membership: String,
}

pub(crate) async fn scan_stream_for_actor(
    pool: &PgPool,
    request: &StreamScanRequestBody,
    actor: &ActorId,
    issuer: &DidCoreId,
) -> PersistenceResult<AccountStreamScan> {
    request
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        crate::boxed_future(|| scan_stream_for_actor_in_connection(conn, request, actor, issuer))
            .await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn scan_stream_for_account(
    pool: &PgPool,
    request: &StreamScanRequestBody,
    account: &AccountId,
    issuer: &DidCoreId,
) -> PersistenceResult<AccountStreamScan> {
    request
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        scan_stream_for_account_in_connection(conn, request, account, issuer).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn scan_stream_for_account_in_connection(
    conn: &mut AsyncPgConnection,
    request: &StreamScanRequestBody,
    account: &AccountId,
    issuer: &DidCoreId,
) -> Result<AccountStreamScan, PgTransactionError> {
    let actor = ActorId::account(account.clone());
    crate::boxed_future(|| scan_stream_for_actor_in_connection(conn, request, &actor, issuer)).await
}

pub(crate) async fn scan_stream_for_actor_in_connection(
    conn: &mut AsyncPgConnection,
    request: &StreamScanRequestBody,
    actor: &ActorId,
    issuer: &DidCoreId,
) -> Result<AccountStreamScan, PgTransactionError> {
    request
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let caller_actor = actor.clone();
    let private =
        crate::sidecar_authority_cut::private_id(conn, &request.stream_ref.scope_ref()).await?;
    let floor = match (&request.stream_ref, &private) {
        (_, Some(sidecar_id)) => {
            if actor
                .as_account_id()
                .is_none_or(|a| &a.station_id != issuer)
            {
                return Ok(AccountStreamScan::NotAuthorized);
            }
            let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            crate::sidecar_authority_cut::caller_floor_in_connection(
                conn, &project, sidecar_id, actor,
            )
            .await?
        }
        (StreamRef::Realm { realm_id }, None) => {
            let Some(tenure) =
                sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
                    .bind::<Text, _>(realm_id.as_str())
                    .get_result::<TenureRow>(&mut *conn)
                    .await
                    .optional()?
            else {
                return Ok(AccountStreamScan::NotAuthorized);
            };
            if actor.as_realm_actor_id().is_some_and(|subject| {
                &subject.realm_id != realm_id || tenure.service_id != issuer.as_str()
            }) {
                return Ok(AccountStreamScan::NotAuthorized);
            }
            let members=sql_query("SELECT member_id,membership FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND member_join_eligible(realm_id,member_id,current_commit_id)")
                .bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(actor.to_string()).load::<MemberRow>(&mut *conn).await?;
            if !members
                .iter()
                .any(|m| m.member_id == actor.to_string() && m.membership == "join")
            {
                return Ok(AccountStreamScan::NotAuthorized);
            }
            if tenure.service_id == issuer.as_str() {
                caller_realm_floor_in_connection(conn, realm_id, actor).await?
            } else {
                match replica_realm_floor_in_connection(conn, realm_id, actor).await? {
                    Ok(floor) => Some(floor),
                    Err(reason) => return Ok(AccountStreamScan::Unproved(reason)),
                }
            }
        }
        _ => return Ok(AccountStreamScan::NotAuthorized),
    };
    let Some(floor) = floor else {
        if private.is_some() {
            return Ok(AccountStreamScan::NotAuthorized);
        }
        return Ok(AccountStreamScan::Unproved(
            "the caller's join or history floor is not proved at this cut",
        ));
    };
    // Establish target readability before checking its private chain state.
    // An unauthorized selector must not distinguish a quarantined stream
    // from an absent or hidden stream.
    crate::authority_commit::replica::require_stream_not_quarantined_in_connection(
        conn,
        &request.stream_ref,
    )
    .await?;
    let page = crate::boxed_future(|| {
        crate::authority_commit::stream_page_above_floor_in_connection(conn, request, Some(floor))
    })
    .await?;
    // Per-Event disclosure applies on top of the interval: a withheld row
    // keeps its Commit so the page stays one verifiable chain.
    let committed_events =
        crate::boxed_future(|| disclose_page_to_member(conn, page.committed_events, &caller_actor))
            .await?;
    Ok(AccountStreamScan::Page(StreamScanResponseBody {
        endpoint_auth_bundles: crate::endpoint_authority::stream_bundles(conn, &committed_events)
            .await?,
        committed_events,
        ..page
    }))
}

#[derive(QueryableByName)]
struct JoinRow {
    #[diesel(sql_type = Text)]
    membership: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

#[derive(QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(QueryableByName)]
struct PresentRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}

/// Apply the member committed-event disclosure decision to the full rows of
/// one page, keeping every Commit and the page order.
async fn disclose_page_to_member(
    conn: &mut AsyncPgConnection,
    items: Vec<CommittedEventView>,
    caller: &ActorId,
) -> PersistenceResult<Vec<CommittedEventView>> {
    let full = items
        .iter()
        .filter_map(|item| match item {
            CommittedEventView::Full(view) => Some(view.clone()),
            CommittedEventView::Withheld(_) => None,
        })
        .collect::<Vec<_>>();
    let mut disclosed =
        crate::committed_disclosure::disclose_to_member_in_connection(conn, full, caller)
            .await?
            .into_iter();
    items
        .into_iter()
        .map(|item| match item {
            CommittedEventView::Full(_) => disclosed.next().ok_or_else(|| {
                PersistenceError::Internal("member disclosure dropped a row".to_owned())
            }),
            withheld @ CommittedEventView::Withheld(_) => Ok(withheld),
        })
        .collect()
}

async fn realm_history_access(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<String>> {
    Ok(sql_query(
        "SELECT CASE WHEN state_family='realm_genesis' THEN value->'initial_history_access'
                     ELSE value->'history_access' END AS value
         FROM realm_bootstrap_current_states WHERE realm_id=$1 AND
           (state_family='realm_settings' OR (state_family='realm_genesis'
            AND value->>'purpose'='direct_conversation' AND value->>'initial_history_access'='since_join'))
         ORDER BY state_family LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .and_then(|row| row.value.as_str().map(ToOwned::to_owned)))
}

pub(crate) async fn realm_purpose(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<arkret_models_kernel::events_payloads::realm::RealmPurpose>> {
    let row = sql_query(
        "SELECT value->'purpose' AS value FROM realm_bootstrap_current_states \
         WHERE realm_id=$1 AND state_family='realm_genesis'",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|row| {
        serde_json::from_value(row.value).map_err(|error| {
            PersistenceError::Internal(format!("stored Realm purpose is invalid: {error}"))
        })
    })
    .transpose()
}

/// Determine the floor from the exact position-zero Commit, without building
/// a disclosure page for an Event the member may not be entitled to read.
/// A replica may legitimately hold only a since-join suffix. Probe its exact
/// position zero without requiring that suffix to be a complete physical stream.
async fn held_genesis_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<ReadableFloor>> {
    let stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let row = sql_query(
        "SELECT commit_json FROM stream_commits \
         WHERE realm_id=$1 AND stream_key=$2 AND stream_position=0",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&stream)?)
    .get_result::<ChainNodeRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|row| {
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(|error| {
                PersistenceError::Internal(format!("stored genesis Commit is invalid: {error}"))
            })?;
        if *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *realm_id
            || commit.stream_ref != stream
            || commit.stream_position != 0
            || commit.previous_commit_ref.is_some()
        {
            return Err(PersistenceError::SchemaViolation(
                "held genesis Commit differs from its exact Realm stream start".into(),
            ));
        }
        Ok(ReadableFloor {
            oldest_position: 0,
            floor_commit_id: commit.commit_id,
            floor_reason: ReadableFloorReason::StreamStart,
        })
    })
    .transpose()
}

/// The readable floor a member joined by the Commit `join_commit_id` at
/// `join_position` has on the Realm stream (`history-visibility.md` §3.1), or `None` when it is not
/// provable here.
///
/// Under `all_history_for_current_members` a joined member reads from the
/// genesis Commit. Under `since_join` the floor is the join Commit itself
/// (`membership_join`), unless that join was accepted in the same atomic
/// bootstrap or Direct Conversation founding unit as position 0, whose floor is
/// the genesis Commit (`stream_start`).
async fn join_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    genesis_floor: &ReadableFloor,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<Option<ReadableFloor>> {
    match realm_history_access(conn, realm_id).await?.as_deref() {
        Some("all_history_for_current_members") => return Ok(Some(genesis_floor.clone())),
        Some("since_join") => {}
        _ => return Ok(None),
    }
    let founding = sql_query(
        "SELECT EXISTS (SELECT 1 FROM ordinary_realm_bootstrap_units u \
         CROSS JOIN LATERAL jsonb_array_elements(u.commits_json) c \
         WHERE u.realm_id=$1 AND c->>'commit_id'=$2) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(join_commit_id)
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if founding.present {
        return Ok(Some(genesis_floor.clone()));
    }
    if direct_founding_join_in_connection(
        conn,
        realm_id,
        genesis_floor,
        join_commit_id,
        join_position,
    )
    .await?
    {
        return Ok(Some(genesis_floor.clone()));
    }
    held_join_floor(conn, realm_id, join_commit_id, join_position).await
}

async fn direct_founding_join_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    genesis_floor: &ReadableFloor,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<bool> {
    // Both members of the registered five-Event Direct founding unit joined
    // atomically with genesis. Match the current membership's exact Commit,
    // rather than treating a later rejoin (or merely this Realm's purpose) as
    // founding history access.
    let direct_founding = sql_query(
        "SELECT EXISTS (SELECT 1 FROM direct_conversation_founding_slots f \
         WHERE f.realm_id=$1 AND jsonb_array_length(f.commits_json)=5 \
         AND f.commits_json->0->>'commit_id'=$3 \
         AND EXISTS (SELECT 1 FROM jsonb_array_elements(f.commits_json) \
             WITH ORDINALITY AS c(value,ordinality) \
             WHERE c.ordinality IN (2,3) AND c.value->>'commit_id'=$2 \
             AND (c.ordinality-1)=$4) \
         AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(f.commits_json) \
             WITH ORDINALITY AS c(value,ordinality) \
             WHERE c.value->'stream_ref' IS DISTINCT FROM $5 \
             OR c.value->>'stream_position' IS DISTINCT FROM (c.ordinality-1)::text \
             OR NOT EXISTS (SELECT 1 FROM stream_commits r \
                 WHERE r.commit_id=c.value->>'commit_id' AND r.realm_id=$1 \
                 AND r.commit_json=c.value \
                 AND r.stream_key=$6 AND r.stream_position=c.ordinality-1 \
                 AND r.previous_commit_ref IS NOT DISTINCT FROM \
                     CASE WHEN c.ordinality=1 THEN NULL \
                     ELSE f.commits_json->((c.ordinality-2)::int)->>'commit_id' END)) \
         ) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(join_commit_id)
    .bind::<Text, _>(genesis_floor.floor_commit_id.as_str())
    .bind::<BigInt, _>(join_position)
    .bind::<Jsonb, _>(
        serde_json::to_value(StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
        .map_err(PersistenceError::database)?,
    )
    .bind::<Text, _>(crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(direct_founding.present)
}

/// Bootstrap narrows an ordinary opening join to its own position. An exact
/// registered atomic unit is the exception: its current opening join and
/// position zero were accepted together, so the canonical floor remains zero.
/// This is not the all-history policy shortcut used by ordinary scan reads.
pub(crate) async fn bootstrap_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    stream: &StreamRef,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<u64> {
    let position = u64::try_from(join_position)
        .map_err(|_| PersistenceError::Internal("stored join position is negative".into()))?;
    if registered_atomic_join_in_connection(conn, realm_id, stream, join_commit_id, join_position)
        .await?
    {
        return Ok(0);
    }
    Ok(position)
}

/// Prove that this exact current join belongs to a complete accepted founding
/// unit, including its held genesis and continuous physical Commit prefix.
/// A retained slot, Realm purpose, low position or former join is insufficient.
pub(crate) async fn registered_atomic_join_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    stream: &StreamRef,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<bool> {
    if !matches!(stream, StreamRef::Realm { realm_id: held } if held == realm_id) {
        return Ok(false);
    }
    let Some(genesis) = held_genesis_floor_in_connection(conn, realm_id).await? else {
        return Ok(false);
    };
    let ordinary = sql_query(
        "SELECT EXISTS (SELECT 1 FROM ordinary_realm_bootstrap_units u \
         WHERE u.realm_id=$1 AND u.commits_json->0->>'commit_id'=$3 \
         AND EXISTS (SELECT 1 FROM jsonb_array_elements(u.commits_json) \
             WITH ORDINALITY AS c(value,ordinality) \
             WHERE c.value->>'commit_id'=$2 AND (c.ordinality-1)=$4) \
         AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(u.commits_json) \
             WITH ORDINALITY AS c(value,ordinality) \
             WHERE c.value->'stream_ref' IS DISTINCT FROM $5 \
             OR c.value->>'stream_position' IS DISTINCT FROM (c.ordinality-1)::text \
             OR NOT EXISTS (SELECT 1 FROM stream_commits r \
                 WHERE r.commit_id=c.value->>'commit_id' AND r.realm_id=$1 \
                 AND r.commit_json=c.value \
                 AND r.stream_key=$6 AND r.stream_position=c.ordinality-1 \
                 AND r.previous_commit_ref IS NOT DISTINCT FROM \
                     CASE WHEN c.ordinality=1 THEN NULL \
                     ELSE u.commits_json->((c.ordinality-2)::int)->>'commit_id' END)) \
         ) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(join_commit_id)
    .bind::<Text, _>(genesis.floor_commit_id.as_str())
    .bind::<BigInt, _>(join_position)
    .bind::<Jsonb, _>(serde_json::to_value(stream).map_err(PersistenceError::database)?)
    .bind::<Text, _>(crate::authority_commit::stream_key(stream)?)
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(ordinary.present
        || direct_founding_join_in_connection(
            conn,
            realm_id,
            &genesis,
            join_commit_id,
            join_position,
        )
        .await?)
}

/// The `membership_join` floor at a join Commit this Station holds on the
/// Realm stream.
async fn held_join_floor(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<Option<ReadableFloor>> {
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let on_stream = sql_query(
        "SELECT EXISTS (SELECT 1 FROM stream_commits \
         WHERE commit_id=$1 AND stream_key=$2 AND stream_position=$3) AS present",
    )
    .bind::<Text, _>(join_commit_id)
    .bind::<Text, _>(crate::authority_commit::stream_key(&realm_stream)?)
    .bind::<BigInt, _>(join_position)
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if !on_stream.present {
        return Ok(None);
    }
    Ok(Some(ReadableFloor {
        oldest_position: u64::try_from(join_position).map_err(|_| {
            PersistenceError::Internal("stored join position is negative".to_owned())
        })?,
        floor_commit_id: join_commit_id.parse().map_err(|error| {
            PersistenceError::Internal(format!("stored join Commit id is invalid: {error}"))
        })?,
        floor_reason: ReadableFloorReason::MembershipJoin,
    }))
}

async fn current_join(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    member: &ActorId,
) -> PersistenceResult<Option<JoinRow>> {
    Ok(sql_query(
        "SELECT membership, current_commit_id, current_stream_position \
         FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND member_join_eligible(realm_id,member_id,current_commit_id)",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(member.to_string())
    .get_result::<JoinRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .filter(|row| row.membership == "join"))
}

/// The caller's readable floor on the Realm stream at this governing read
/// cut, or `None` when it is not provable here. A member that left and
/// rejoined reads only from its current join.
pub(crate) async fn caller_realm_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<ReadableFloor>> {
    let controller =
        crate::agent_management_admission::read_controller_in_connection(conn, realm_id, caller)
            .await?;
    let Some(mut floor) = member_realm_floor_in_connection(conn, realm_id, caller).await? else {
        return Ok(None);
    };
    if let Some(controller) = controller {
        let Some(controller_floor) =
            member_realm_floor_in_connection(conn, realm_id, &controller).await?
        else {
            return Ok(None);
        };
        if controller_floor.oldest_position > floor.oldest_position {
            floor = controller_floor;
        }
    }
    Ok(Some(floor))
}

pub(crate) async fn member_realm_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<ReadableFloor>> {
    let Some(genesis_floor) = held_genesis_floor_in_connection(conn, realm_id).await? else {
        return Ok(None);
    };
    let Some(join) = current_join(conn, realm_id, caller).await? else {
        return Ok(None);
    };
    join_floor_in_connection(
        conn,
        realm_id,
        &genesis_floor,
        &join.current_commit_id,
        join.current_stream_position,
    )
    .await
}

/// Snapshot disclosure uses the same proven interval as the Account scan.
/// A since-join replica need not hold the prefix preceding its opening join.
/// The two local membership originals bound the hosted read. Only the project
/// governor evaluates its management policies when disclosing the signed floor.
pub(crate) async fn hosted_project_member_floor(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
) -> PersistenceResult<Option<ReadableFloor>> {
    if held_genesis_floor_in_connection(conn, realm)
        .await?
        .is_some()
    {
        member_realm_floor_in_connection(conn, realm, actor).await
    } else {
        Ok(replica_realm_floor_in_connection(conn, realm, actor)
            .await?
            .ok())
    }
}

pub(crate) async fn snapshot_realm_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<ReadableFloor>> {
    let stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    // The member retains position zero as authority evidence. Its presence
    // does not turn a hosted suffix into a governing Station's full chain.
    // Use the very same anchor and reader proof as stream discovery and scan.
    let replica = sql_query(
        "SELECT EXISTS (SELECT 1 FROM replica_stream_anchors a
         JOIN realm_authorities g ON g.realm_id=a.realm_id
         WHERE a.stream_key=$1 AND a.realm_id=$2
         AND g.service_id IS DISTINCT FROM current_device_inventory_station()) AS present",
    )
    .bind::<Text, _>(crate::authority_commit::stream_key(&stream)?)
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if !replica.present {
        return caller_realm_floor_in_connection(conn, realm_id, caller).await;
    }
    match replica_realm_floor_in_connection(conn, realm_id, caller).await? {
        Ok(floor) => Ok(Some(floor)),
        Err(_) => Ok(None),
    }
}

#[derive(QueryableByName)]
struct ReplicaAnchorRow {
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    anchor_commit_id: Option<String>,
    #[diesel(sql_type = BigInt)]
    join_position: i64,
}

/// The caller's readable floor on a Realm stream this member Station holds
/// as an anchored replica: under `since_join` its own held join Commit, at
/// or after the join that opened the held stream. An atomic founding replica
/// also holds position zero, so its founding members use the same unit floor
/// as the governing Station. An absent earlier prefix remains unproved.
pub(crate) async fn replica_realm_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    caller: &ActorId,
) -> PersistenceResult<Result<ReadableFloor, &'static str>> {
    let Some(anchor) = sql_query(
        "SELECT a.anchor_commit_id, c.stream_position AS join_position \
         FROM replica_stream_anchors a JOIN stream_commits c ON c.commit_id=a.join_commit_id \
         WHERE a.realm_id=$1 AND a.stream_key=$2 AND c.stream_key=a.stream_key",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .get_result::<ReplicaAnchorRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(Err(
            "this Station neither governs nor holds the Realm stream",
        ));
    };
    if anchor.anchor_commit_id.is_none() {
        return Ok(Err("the held Realm stream is pending its bootstrap anchor"));
    }
    let Some(join) = current_join(conn, realm_id, caller).await? else {
        return Ok(Err("the caller has no held join"));
    };
    if join.current_stream_position < anchor.join_position {
        return Ok(Err(
            "the caller's join precedes the Realm stream this Station holds",
        ));
    }
    let history = realm_history_access(conn, realm_id).await?;
    if history.as_deref() == Some("all_history_for_current_members") {
        if !installed_opening_floor(conn, realm_id, caller, &join).await? {
            return Ok(Err(
                "the signed bootstrap floor for this reader is not proved",
            ));
        }
    } else if history.as_deref() != Some("since_join") {
        return Ok(Err("the held history policy is not proved"));
    } else if let Some(genesis_floor) = held_genesis_floor_in_connection(conn, realm_id).await? {
        return Ok(join_floor_in_connection(
            conn,
            realm_id,
            &genesis_floor,
            &join.current_commit_id,
            join.current_stream_position,
        )
        .await?
        .ok_or("the caller's held unit floor is not proved"));
    }
    Ok(held_join_floor(
        conn,
        realm_id,
        &join.current_commit_id,
        join.current_stream_position,
    )
    .await?
    .ok_or("the caller's join Commit is not held"))
}

/// A single-item opening bootstrap certifies the join itself as the lower
/// bound, including under all-history (federation §4.1.1). The retained
/// disclosure cut identifies the exact verified snapshot installed with
/// this anchor. Match its issuance and signed manifest in the same read
/// transaction. Neither a local gap nor a different reader proves a floor.
async fn installed_opening_floor(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    caller: &ActorId,
    join: &JoinRow,
) -> PersistenceResult<bool> {
    let Some(reader) = caller.as_account_id() else {
        return Ok(false);
    };
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let proof = sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM replica_stream_anchors a
            JOIN realm_authorities g ON g.realm_id=a.realm_id
            JOIN realm_state_snapshots s ON s.snapshot_id=a.pin_snapshot_disclosure->>'snapshot_id'
                AND s.realm_id=g.realm_id AND s.governance_generation=g.generation
            JOIN realm_state_snapshot_issuances i ON i.snapshot_id=s.snapshot_id AND i.account_id=$7
            WHERE a.realm_id=$1 AND a.stream_key=$2 AND a.join_commit_id=$3
              AND a.member_account_id=$4 AND a.pin_snapshot_disclosure->'reader'=$4
              AND a.pin_snapshot_disclosure->>'realm'=$1
              AND a.pin_snapshot_disclosure->>'generation'=g.generation::text
              AND current_device_inventory_station()=$8 AND g.service_id<>$8
              AND a.anchor_stream_position >= $5 AND a.anchor_commit_id IS NOT NULL
              AND s.snapshot_json->>'snapshot_id'=s.snapshot_id
              AND s.snapshot_json->>'realm_id'=$1

              AND s.snapshot_json->>'governance_generation'=g.generation::text
              AND s.snapshot_json#>>'{retention_and_history_floor,history_access}'='all_history_for_current_members'
              AND s.snapshot_json#>'{retention_and_history_floor,stream_floors}' @>
                  jsonb_build_array(jsonb_build_object('stream_ref',$6::jsonb,'oldest_position',$5::bigint))
              AND s.snapshot_json->'visible_stream_heads' @>
                  jsonb_build_array(jsonb_build_object('stream_ref',$6::jsonb,
                      'stream_position',a.anchor_stream_position,'commit_id',a.anchor_commit_id))
        ) AS present",
    )
    .bind::<Text,_>(realm.as_str())
    .bind::<Text,_>(crate::authority_commit::stream_key(&stream)?)
    .bind::<Text,_>(&join.current_commit_id)
    .bind::<Jsonb,_>(serde_json::to_value(reader).map_err(PersistenceError::database)?)
    .bind::<BigInt,_>(join.current_stream_position)
    .bind::<Jsonb,_>(serde_json::to_value(&stream).map_err(PersistenceError::database)?)
    .bind::<Text,_>(arkret_canonical::canonical_json_string(reader).map_err(PersistenceError::database)?)
    .bind::<Text,_>(reader.station_id.as_str())
    .get_result::<PresentRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(proof.present)
}

#[derive(QueryableByName)]
struct PriorJoinRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = BigInt)]
    last_position: i64,
}

#[derive(QueryableByName)]
struct HostedMemberRow {
    #[diesel(sql_type = Text)]
    member_id: String,
    #[diesel(sql_type = Text)]
    membership: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
}

/// One interval of a peer Station's replication right on the Realm stream:
/// from `floor` through `last` (to the head when `None`).
struct PeerInterval {
    floor: ReadableFloor,
    last: Option<u64>,
}

impl PeerInterval {
    fn covers(&self, position: u64) -> bool {
        position >= self.floor.oldest_position && self.last.is_none_or(|last| position <= last)
    }
}

/// The last joined interval ends at the first leave or ban after its opening.
/// Later non-joined transitions neither extend nor erase that interval.
async fn prior_join(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    member: &str,
    terminal_position: i64,
) -> PersistenceResult<Option<PriorJoinRow>> {
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    sql_query(
        "WITH opening AS (
           SELECT c.commit_id,c.stream_position FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
           WHERE c.stream_key=$1 AND c.stream_position<$2 AND e.state='committed' AND (
             (e.kind='ak.member.state' AND e.envelope->'payload'->'member_actor_id'=$3::jsonb AND e.envelope->'payload'->>'membership'='join')
             OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$3::jsonb))
           ORDER BY c.stream_position DESC LIMIT 1)
         SELECT j.commit_id,j.stream_position,c.stream_position AS last_position FROM opening j
           JOIN stream_commits c ON c.stream_key=$1 AND c.stream_position>j.stream_position AND c.stream_position<=$2
           JOIN canonical_events e ON e.pk=c.event_pk
         WHERE e.state='committed' AND e.kind='ak.member.state' AND e.envelope->'payload'->'member_actor_id'=$3::jsonb
           AND e.envelope->'payload'->>'membership' IN ('leave','ban')
           AND member_join_eligible(c.realm_id,$3,j.commit_id)
         ORDER BY c.stream_position LIMIT 1",
    )
    .bind::<Text, _>(crate::authority_commit::stream_key(&realm_stream)?)
    .bind::<BigInt, _>(terminal_position)
    .bind::<Text, _>(member)
    .get_result::<PriorJoinRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)
}

/// Prove a peer interval from a full governing prefix or a verified held
/// since-join suffix. A replica need not possess position zero; its durable
/// bootstrap anchor and exact held join bound its retained interval instead.
async fn peer_realm_join_floor(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    genesis_floor: Option<&ReadableFloor>,
    join_commit_id: &str,
    join_position: i64,
) -> PersistenceResult<Option<ReadableFloor>> {
    if let Some(genesis_floor) = genesis_floor {
        return join_floor_in_connection(
            conn,
            realm_id,
            genesis_floor,
            join_commit_id,
            join_position,
        )
        .await;
    }
    if realm_history_access(conn, realm_id).await?.as_deref() != Some("since_join") {
        return Ok(None);
    }
    let anchor = sql_query(
        "SELECT a.anchor_commit_id,c.stream_position AS join_position \
         FROM replica_stream_anchors a JOIN stream_commits c ON c.commit_id=a.join_commit_id \
         WHERE a.realm_id=$1 AND a.stream_key=$2 AND c.stream_key=a.stream_key",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&StreamRef::Realm {
        realm_id: realm_id.clone(),
    })?)
    .get_result::<ReplicaAnchorRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if anchor.is_none_or(|anchor| {
        anchor.anchor_commit_id.is_none() || join_position < anchor.join_position
    }) {
        return Ok(None);
    }
    held_join_floor(conn, realm_id, join_commit_id, join_position).await
}

/// Every interval of `peer`'s replication right on the Realm stream at this
/// governing cut, with the members routed to it.
async fn peer_intervals(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    peer: &DidCoreId,
    pending_opening: Option<&str>,
) -> PersistenceResult<(Vec<PeerInterval>, Vec<ActorId>)> {
    let rows = sql_query(
        "SELECT member_id, membership, current_commit_id, current_stream_position \
         FROM member_state_current_states WHERE realm_id=$1 AND current_commit_id IS DISTINCT FROM $2 AND member_join_eligible(realm_id,member_id,current_commit_id) ORDER BY member_id",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<diesel::sql_types::Nullable<Text>, _>(pending_opening)
    .load::<HostedMemberRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut hosted = Vec::new();
    for row in rows {
        let member: ActorId = serde_json::from_str(&row.member_id).map_err(|error| {
            PersistenceError::Internal(format!("stored member ActorId is invalid: {error}"))
        })?;
        if member.fixed_route_service_id() == Some(peer) {
            hosted.push((member, row));
        }
    }
    let mut intervals = Vec::new();
    let mut joined = Vec::new();
    if hosted.is_empty() {
        return Ok((intervals, joined));
    }
    let genesis_floor = held_genesis_floor_in_connection(conn, realm_id).await?;
    for (member, row) in hosted {
        match row.membership.as_str() {
            "join" => {
                if let Some(floor) = peer_realm_join_floor(
                    conn,
                    realm_id,
                    genesis_floor.as_ref(),
                    &row.current_commit_id,
                    row.current_stream_position,
                )
                .await?
                {
                    intervals.push(PeerInterval { floor, last: None });
                }
                joined.push(member);
            }
            // A leave or ban that ended the member's joined state keeps the
            // right through that terminating Commit (`federation.md` §4.1.1).
            "leave" | "ban" | "knock" | "invite" => {
                let Some(join) =
                    prior_join(conn, realm_id, &row.member_id, row.current_stream_position).await?
                else {
                    continue;
                };
                if let Some(floor) = peer_realm_join_floor(
                    conn,
                    realm_id,
                    genesis_floor.as_ref(),
                    &join.commit_id,
                    join.stream_position,
                )
                .await?
                {
                    intervals.push(PeerInterval {
                        floor,
                        last: Some(u64::try_from(join.last_position).map_err(|_| {
                            PersistenceError::Internal(
                                "stored membership position is negative".to_owned(),
                            )
                        })?),
                    });
                }
            }
            _ => {}
        }
    }
    Ok((intervals, joined))
}

async fn peer_stream_intervals(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    peer: &DidCoreId,
) -> PersistenceResult<(Vec<PeerInterval>, Vec<ActorId>)> {
    match stream {
        StreamRef::RealmControl { .. } => Ok((Vec::new(), Vec::new())),
        StreamRef::Realm { realm_id } => peer_intervals(conn, realm_id, peer, None).await,
        _ => Ok((Vec::new(), Vec::new())),
    }
}

/// The authenticated source Station's replication interval at one already
/// selected accepted Commit, inside the caller's governing RR read cut.
pub(crate) async fn peer_replication_right_at_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    peer: &DidCoreId,
    position: u64,
) -> PersistenceResult<bool> {
    let (intervals, _) = peer_stream_intervals(conn, stream, peer).await?;
    Ok(intervals.iter().any(|interval| interval.covers(position)))
}

/// A pending opening does not create an independently anchored interval.
pub(crate) async fn peer_has_independent_interval(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    peer: &DidCoreId,
    position: u64,
    pending_opening: Option<&str>,
) -> PersistenceResult<bool> {
    let (intervals, _) = peer_intervals(conn, realm, peer, pending_opening).await?;
    Ok(intervals.iter().any(|interval| interval.covers(position)))
}

/// Whether `peer` may hold the complete canonical bytes of `event` at this
/// cut: the same content rule the fanout target set applies.
async fn peer_holds_full_event(
    conn: &mut AsyncPgConnection,
    row: &arkret_wire::CommittedEventFullView,
    peer: &DidCoreId,
    joined: &[ActorId],
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    let event = &row.event;
    if crate::realm_fanout::plaintext_message(event) {
        let services = sql_query(
            "SELECT value->'plaintext_visible_services' AS value FROM realm_bootstrap_current_states \
             WHERE realm_id=$1 AND state_family='realm_settings'",
        )
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .get_result::<ValueRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|value_row| {
            crate::realm_fanout::plaintext_message_service_ids(
                &value_row.value,
                row.commit.committed_at,
            )
        })
        .unwrap_or_default();
        if !services.iter().any(|service| service == peer.as_str()) {
            return Ok(false);
        }
    }
    // The interval already proves this peer's right through a leave/ban.
    // Its terminating membership fact must remain consumable after the
    // member ceases to be current; no content right follows from it.
    if matches!(event.kind, arkret_wire::EventKind::MemberState)
        && matches!(
            event
                .payload
                .get("membership")
                .and_then(serde_json::Value::as_str),
            Some("leave" | "ban")
        )
        && let Some(target) = event.payload.get("member_actor_id")
    {
        let member: ActorId =
            serde_json::from_value(target.clone()).map_err(PersistenceError::database)?;
        if member.fixed_route_service_id() == Some(peer) {
            return Ok(true);
        }
    }
    if matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        && crate::snapshot_disclosure_gate::member_shared_event_kind(&event.kind)
    {
        return Ok(true);
    }
    for member in joined {
        if crate::committed_disclosure::full_event_for_member_in_connection(conn, row, member, at)
            .await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(QueryableByName)]
struct CommittedRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    envelope: serde_json::Value,
}

/// The committed Event `event_id` when `peer` may read it at this governing
/// cut: its Realm-stream Commit lies in one of the peer's replication
/// intervals and the peer may hold its complete canonical bytes.
pub(crate) async fn committed_event_for_peer(
    pool: &PgPool,
    event_id: &arkret_wire::EventId,
    peer: &DidCoreId,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<arkret_wire::CommittedEventFullView>> {
    let token = crate::ids::parse_event_id(event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("Event id is not canonical".to_owned()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let Some(row) = sql_query(
            "SELECT c.commit_json, e.envelope FROM canonical_events e \
             JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed'",
        )
        .bind::<diesel::sql_types::Binary, _>(token.to_vec())
        .get_result::<CommittedRow>(&mut *conn)
        .await
        .optional()?
        else {
            return Ok(None);
        };
        let invalid = |what: &str, error: serde_json::Error| {
            PgTransactionError::from(PersistenceError::Internal(format!(
                "stored committed {what} is invalid: {error}"
            )))
        };
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(|error| invalid("Commit", error))?;
        let event: arkret_wire::Event =
            serde_json::from_value(row.envelope).map_err(|error| invalid("Event", error))?;
        let governs = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
            )
            .get_result::<TenureRow>(&mut *conn)
            .await
            .optional()?
            .is_some_and(|tenure| tenure.service_id == issuer.as_str());
        if !governs
            || commit
                .stream_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
        {
            return Ok(None);
        }
        let (intervals, joined) = peer_stream_intervals(conn, &commit.stream_ref, peer).await?;
        let full = arkret_wire::CommittedEventFullView { commit, event };
        if !intervals
            .iter()
            .any(|interval| interval.covers(full.commit.stream_position))
            || !peer_holds_full_event(
                conn,
                &full,
                peer,
                &joined,
                arkret_canonical::Timestamp::now(),
            )
            .await?
        {
            return Ok(None);
        }
        Ok(Some(full))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[derive(QueryableByName)]
struct ChainNodeRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
}

#[derive(QueryableByName)]
struct AnchorStateRow {
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    anchor_commit_id: Option<String>,
}

/// The single disclosed row of a one-row disclosure.
fn single_row(mut rows: Vec<CommittedEventView>) -> PersistenceResult<CommittedEventView> {
    match (rows.pop(), rows.is_empty()) {
        (Some(row), true) => Ok(row),
        _ => Err(PersistenceError::Internal(
            "disclosure of one committed row returned another count".to_owned(),
        )),
    }
}

/// `ak.self.committed_event.resource.get.v1` for `caller` on an ordinary
/// Realm's Realm stream at one read cut of this Station, governing or holding
/// the stream as an anchored replica. The readable floor is the one the self
/// scan proves (`history-visibility.md` §3.1); on a member Station the
/// caller's current join row -- a held Commit or a row the anchored snapshot
/// covers -- gives it under `since_join`, and every held position is inside
/// it under `all_history_for_current_members`.
pub(crate) async fn committed_event_for_member(
    pool: &PgPool,
    event_id: &arkret_wire::EventId,
    caller: &ActorId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::MemberCommittedEventRead> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        crate::boxed_future(|| {
            committed_event_for_member_in_connection(conn, event_id, caller, issuer)
        })
        .await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn committed_event_for_member_in_connection(
    conn: &mut AsyncPgConnection,
    event_id: &arkret_wire::EventId,
    caller: &ActorId,
    issuer: &DidCoreId,
) -> Result<coland_storage::MemberCommittedEventRead, PgTransactionError> {
    use coland_storage::MemberCommittedEventRead as Read;
    let Some(token) = crate::ids::parse_event_id(event_id.as_str()) else {
        return Ok(Read::NotVisible);
    };
    let invalid = |what: &str, error: serde_json::Error| {
        PgTransactionError::from(PersistenceError::Internal(format!(
            "stored committed {what} is invalid: {error}"
        )))
    };
    let (commit, event) = if let Some(row) = sql_query(
        "SELECT c.commit_json, e.envelope FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed'",
    )
    .bind::<diesel::sql_types::Binary, _>(token.to_vec())
    .get_result::<CommittedRow>(&mut *conn)
    .await
    .optional()?
    {
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(|error| invalid("Commit", error))?;
        let event: arkret_wire::Event =
            serde_json::from_value(row.envelope).map_err(|error| invalid("Event", error))?;
        (commit, Some(event))
    } else if let Some(row) = sql_query(
        "SELECT commit_json FROM stream_commits \
         WHERE event_pk IS NULL AND commit_json->>'event_id'=$1",
    )
    .bind::<Text, _>(event_id.as_str())
    .get_result::<ChainNodeRow>(&mut *conn)
    .await
    .optional()?
    {
        let commit: arkret_wire::StreamCommit = serde_json::from_value(row.commit_json)
            .map_err(|error| invalid("chain node Commit", error))?;
        (commit, None)
    } else {
        return Ok(Read::NotVisible);
    };
    if matches!(commit.stream_ref, StreamRef::RealmControl { .. }) {
        return Ok(Read::NotVisible);
    }
    if let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &commit.stream_ref.scope_ref()).await?
    {
        if caller
            .as_account_id()
            .is_none_or(|a| &a.station_id != issuer)
        {
            return Ok(Read::NotVisible);
        }
        let realm_id = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        let floor = match crate::sidecar_authority_cut::caller_floor_in_connection(
            conn, &realm_id, sidecar_id, caller,
        )
        .await?
        {
            Some(floor) => Some(floor),
            None => {
                let handshake_floor = crate::sidecar_authority_cut::handshake_floor_in_connection(
                    conn, &realm_id, sidecar_id, caller,
                )
                .await?;
                if handshake_floor
                    .as_ref()
                    .is_some_and(|f| commit.stream_position >= f.oldest_position)
                {
                    let handshake = match &event {
                        Some(event) => {
                            crate::sidecar_access::handshake_event_in_connection(
                                conn, event, caller,
                            )
                            .await?
                        }
                        None => false,
                    };
                    if !handshake {
                        // Before consume, only the endpoint's handshake is visible.
                        // A hidden business Event must not reveal its existence.
                        return Ok(Read::NotVisible);
                    }
                }
                handshake_floor
            }
        };
        if floor.is_none_or(|floor| commit.stream_position < floor.oldest_position) {
            return Ok(Read::NotVisible);
        }
        return Ok(Read::Read(Box::new(match event {
            Some(event) => single_row(
                crate::committed_disclosure::disclose_to_member_in_connection(
                    conn,
                    vec![arkret_wire::CommittedEventFullView { commit, event }],
                    caller,
                )
                .await?,
            )?,
            None => CommittedEventView::Withheld(arkret_wire::CommittedEventWithheldView {
                commit,
                event_disclosure: arkret_wire::EventDisclosure {
                    status: arkret_wire::EventDisclosureStatus::Withheld,
                },
            }),
        })));
    }
    let realm_id = commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    let anchor = sql_query(
        "SELECT anchor_commit_id FROM replica_stream_anchors WHERE realm_id=$1 AND stream_key=$2",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&commit.stream_ref)?)
    .get_result::<AnchorStateRow>(&mut *conn)
    .await
    .optional()?;
    if anchor
        .as_ref()
        .is_some_and(|row| row.anchor_commit_id.is_none())
    {
        return Ok(Read::PendingAnchor);
    }

    if commit.stream_ref
        != (StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
    {
        return Ok(Read::OutsideOrdinaryRealmStream);
    }
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;
    // Authoring an event never substitutes for a verified member Realm.
    if !realm_purpose(conn, &realm_id)
        .await?
        .is_some_and(RealmPurpose::is_member_realm)
    {
        return Ok(Read::OutsideOrdinaryRealmStream);
    }
    let Some(history) = realm_history_access(conn, &realm_id).await? else {
        return Ok(Read::OutsideOrdinaryRealmStream);
    };
    if let Some(event) = &event
        && &event.actor_id == caller
        && event.kind != arkret_wire::EventKind::RealmCreate
    {
        let full = arkret_wire::CommittedEventFullView {
            commit,
            event: event.clone(),
        };
        return Ok(Read::Read(Box::new(single_row(
            crate::committed_disclosure::disclose_to_member_in_connection(conn, vec![full], caller)
                .await?,
        )?)));
    }
    let Some(tenure) = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<TenureRow>(&mut *conn)
        .await
        .optional()?
    else {
        return Ok(Read::NotVisible);
    };
    let governs = tenure.service_id == issuer.as_str();
    if (!governs && anchor.is_none())
        || !crate::authority_commit::accepted_current_member_joined_in_connection(
            conn, &realm_id, caller,
        )
        .await?
    {
        return Ok(Read::NotVisible);
    }
    // The genesis is a member of the Realm's authority bundle: every
    // current member resolves it.
    let genesis = commit.stream_position == 0
        && event
            .as_ref()
            .is_some_and(|event| event.kind == arkret_wire::EventKind::RealmCreate);
    if !genesis {
        let floor = if governs {
            match caller_realm_floor_in_connection(conn, &realm_id, caller).await? {
                Some(floor) => floor.oldest_position,
                None => return Ok(Read::NotVisible),
            }
        } else {
            match history.as_str() {
                "all_history_for_current_members" => 0,
                "since_join" => {
                    match replica_realm_floor_in_connection(conn, &realm_id, caller).await? {
                        Ok(floor) => floor.oldest_position,
                        Err(_) => return Ok(Read::NotVisible),
                    }
                }
                _ => return Ok(Read::NotVisible),
            }
        };
        if commit.stream_position < floor {
            return Ok(Read::NotVisible);
        }
    }
    let Some(event) = event else {
        return Ok(Read::Read(Box::new(CommittedEventView::Withheld(
            arkret_wire::CommittedEventWithheldView {
                commit,
                event_disclosure: arkret_wire::EventDisclosure {
                    status: arkret_wire::EventDisclosureStatus::Withheld,
                },
            },
        ))));
    };
    Ok(Read::Read(Box::new(single_row(
        crate::committed_disclosure::disclose_to_member_in_connection(
            conn,
            vec![arkret_wire::CommittedEventFullView { commit, event }],
            caller,
        )
        .await?,
    )?)))
}

pub(crate) async fn scan_stream_for_peer(
    pool: &PgPool,
    request: &StreamScanRequestBody,
    peer: &DidCoreId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::PeerStreamScan> {
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        crate::authority_commit::replica::require_stream_not_quarantined_in_connection(
            conn,
            &request.stream_ref,
        )
        .await?;
        let Some(realm) = request.stream_ref.realm_id() else {
            return Ok(coland_storage::PeerStreamScan::NotAuthorized);
        };
        if crate::sidecar_authority_cut::private_id(conn, &request.stream_ref.scope_ref())
            .await?
            .is_some()
        {
            return Ok(coland_storage::PeerStreamScan::NotAuthorized);
        }
        let Some(tenure) = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(realm.as_str())
            .get_result::<TenureRow>(&mut *conn)
            .await
            .optional()?
        else {
            return Ok(coland_storage::PeerStreamScan::NotAuthorized);
        };
        if tenure.service_id != issuer.as_str() {
            return Ok(coland_storage::PeerStreamScan::Unproved(
                "this Station does not hold the Realm's governing tenure",
            ));
        }
        let (intervals, joined) = peer_stream_intervals(conn, &request.stream_ref, peer).await?;
        let Some(lowest) = intervals
            .iter()
            .min_by_key(|interval| interval.floor.oldest_position)
        else {
            return Ok(coland_storage::PeerStreamScan::NotAuthorized);
        };
        let floor = lowest.floor.clone();
        let last = if intervals.iter().any(|interval| interval.last.is_none()) {
            None
        } else {
            intervals.iter().filter_map(|interval| interval.last).max()
        };
        // A right that ends at a terminating Commit reads nothing after it.
        let mut bounded = request.clone();
        if let (Some(last), arkret_wire::StreamScanDirection::Before(before)) =
            (last, request.direction)
        {
            let cap = last.saturating_add(1);
            bounded.direction =
                arkret_wire::StreamScanDirection::Before(Some(before.map_or(cap, |p| p.min(cap))));
        }
        let mut page = crate::authority_commit::stream_page_above_floor_in_connection(
            conn,
            &bounded,
            Some(floor),
        )
        .await?;
        // Ascending scans end at the terminal Commit. A bounded reverse scan
        // can still have authorized older rows beyond this page's limit.
        if let Some(last) = last
            && matches!(
                request.direction,
                arkret_wire::StreamScanDirection::After(_)
            )
            && page
                .committed_events
                .iter()
                .any(|item| item.commit().stream_position >= last)
        {
            page.committed_events
                .retain(|item| item.commit().stream_position <= last);
            page.truncated = false;
        }
        // A position outside every interval is not this peer's to read, not
        // even as a Commit: the page stops before it.
        if let Some(cut) = page.committed_events.iter().position(|item| {
            !intervals
                .iter()
                .any(|interval| interval.covers(item.commit().stream_position))
        }) {
            page.committed_events.truncate(cut);
            page.truncated = false;
        }
        let at = arkret_canonical::Timestamp::now();
        let mut full = Vec::new();
        let mut withheld = std::collections::BTreeSet::new();
        for item in &page.committed_events {
            let CommittedEventView::Full(view) = item else {
                return Err(PgTransactionError::from(PersistenceError::Internal(
                    "a governing stream page holds only full rows".to_owned(),
                )));
            };
            if !peer_holds_full_event(conn, view, peer, &joined, at).await? {
                withheld.insert(view.commit.commit_id.clone());
            }
            full.push(view.clone());
        }
        let committed_events = crate::committed_disclosure::disclose_in_connection(conn, full)
            .await?
            .into_iter()
            .map(|item| match item {
                CommittedEventView::Full(view) if withheld.contains(&view.commit.commit_id) => {
                    CommittedEventView::Withheld(arkret_wire::CommittedEventWithheldView {
                        commit: view.commit,
                        event_disclosure: arkret_wire::EventDisclosure {
                            status: arkret_wire::EventDisclosureStatus::Withheld,
                        },
                    })
                }
                other => other,
            })
            .collect::<Vec<_>>();
        let mut producer_signer_facts = Vec::new();
        for row in &committed_events {
            if let CommittedEventView::Full(full) = row
                && let Some(fact) =
                    crate::producer_signer_keys::producer_source_for_commit_in_connection(
                        conn,
                        &full.event,
                        &full.commit,
                    )
                    .await?
            {
                producer_signer_facts.push(fact);
            }
        }
        let outcome = arkret_models_kernel::authority_commit::PeerStreamScanResponseBody {
            endpoint_auth_bundles: crate::endpoint_authority::stream_bundles(
                conn,
                &committed_events,
            )
            .await?,
            committed_events,
            readable_floor: page.readable_floor,
            truncated: page.truncated,
            producer_signer_facts,
        };
        outcome
            .validate_for_request(request)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        Ok(coland_storage::PeerStreamScan::Page(outcome))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Evaluate a fixed peer batch without exposing any event or old interval.
/// Only an open replication interval authorizes the present project head.
pub(crate) async fn project_heads(
    pool: &PgPool,
    realms: &[arkret_wire::RealmId],
    peer: &DidCoreId,
    issuer: &DidCoreId,
) -> PersistenceResult<Vec<Option<(u64, arkret_wire::CommitStreamHead)>>> {
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;
    #[derive(QueryableByName)]
    struct Head {
        #[diesel(sql_type=BigInt)]
        generation: i64,
        #[diesel(sql_type=Jsonb)]
        commit_json: serde_json::Value,
    }
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let mut heads = Vec::with_capacity(realms.len());
        for realm in realms {
            let stream = StreamRef::Realm {
                realm_id: realm.clone(),
            };
            let row = sql_query(
                "SELECT a.generation,c.commit_json FROM realm_authorities a
                   JOIN stream_commits c ON c.realm_id=a.realm_id
                   WHERE a.realm_id=$1 AND a.service_id=$2 AND c.stream_key=$3
                   ORDER BY c.stream_position DESC LIMIT 1",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(issuer.as_str())
            .bind::<Text, _>(crate::authority_commit::stream_key(&stream)?)
            .get_result::<Head>(conn)
            .await
            .optional()?;
            let Some(row) = row else {
                heads.push(None);
                continue;
            };
            if realm_purpose(conn, realm).await? != Some(RealmPurpose::Collaboration)
                || crate::realm_management_archive::is_frozen(conn, realm).await?
                || !peer_stream_intervals(conn, &stream, peer)
                    .await?
                    .0
                    .iter()
                    .any(|i| i.last.is_none())
            {
                heads.push(None);
                continue;
            }
            let commit: arkret_wire::StreamCommit =
                serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?;
            let generation = u64::try_from(row.generation).map_err(PersistenceError::database)?;
            heads.push(
                (commit.stream_ref == stream && commit.governance_generation <= generation)
                    .then_some((
                        generation,
                        arkret_wire::CommitStreamHead {
                            stream_ref: stream,
                            stream_position: commit.stream_position,
                            commit_id: commit.commit_id,
                        },
                    )),
            );
        }
        Ok(heads)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

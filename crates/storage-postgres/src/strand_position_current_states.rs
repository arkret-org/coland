//! Registered typed-pair Strand position current storage. The value and
//! selector types come from the SDK, including the whole JSON-null value.

mod rebalance;

use arkret_models_collaboration::objects::strand::StrandPositionCurrent;
use arkret_wire::{CurrentRevision, RealmId, SpaceId, StrandId};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName)]
struct ObjectRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct SpacePlacementRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    space_commit_id: String,
    #[diesel(sql_type = BigInt)]
    space_position: i64,
    #[diesel(sql_type = Jsonb)]
    space: Value,
    #[diesel(sql_type = BigInt)]
    parent_position: i64,
    #[diesel(sql_type = Jsonb)]
    parent: Value,
}

const SPACE_PLACEMENT_SQL: &str = "SELECT s.realm_id,s.current_commit_id AS space_commit_id, \
    s.current_stream_position AS space_position,s.value AS space, \
    p.current_stream_position AS parent_position,p.value AS parent \
    FROM space_current_states s \
    JOIN space_parent_current_states p ON p.space_id=s.space_id AND p.realm_id=s.realm_id \
    JOIN stream_commits rc ON rc.commit_id=s.current_commit_id AND rc.realm_id=s.realm_id \
        AND rc.stream_position=s.current_stream_position \
    JOIN stream_commits pc ON pc.commit_id=p.current_commit_id AND pc.realm_id=p.realm_id \
        AND pc.stream_position=p.current_stream_position AND pc.stream_ref=rc.stream_ref \
    WHERE s.space_id=$1 AND rc.stream_ref->>'kind'='realm' \
        AND rc.stream_ref->>'realm_id'=s.realm_id FOR SHARE OF s,p";

#[derive(diesel::QueryableByName)]
struct PositionRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Bool)]
    covered: bool,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct CountRow {
    #[diesel(sql_type = BigInt)]
    count: i64,
    #[diesel(sql_type = BigInt)]
    invalid_count: i64,
}

fn refused(reason: &str) -> PersistenceError {
    let code = match reason {
        arkret_wire::ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT => {
            coland_storage::ConflictCode::RankRebalanceStaleSnapshot
        }
        arkret_wire::ReasonCode::SPACE_NOT_ACTIVE => coland_storage::ConflictCode::SpaceNotActive,
        arkret_wire::ReasonCode::SPACE_REALM_MISMATCH => {
            coland_storage::ConflictCode::SpaceRealmMismatch
        }
        arkret_wire::ReasonCode::STRAND_NOT_ACTIVE => coland_storage::ConflictCode::StrandNotActive,
        _ => coland_storage::ConflictCode::FailedPrecondition,
    };
    PersistenceError::Conflict(format!("{}: {reason}", code.as_str()))
}

/// Admit a placement against the same locked Realm cut as its covering Commit.
/// The generic replica installer below only folds an already accepted value.
pub(crate) async fn commit_authority_position_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    event_approvals: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.kind == arkret_wire::EventKind::SpaceRebalanceRanks {
        return Box::pin(rebalance::apply(conn, event, commit, true)).await;
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_collaboration::events_payloads::strand::{
        StrandMovePayload, StrandReorderPayload,
    };
    let mut accepted_approvals = Vec::new();
    let (board, strand, destination, rank, from, expected, reorder) = match event.kind {
        arkret_wire::EventKind::StrandCreate => {
            let Some(value) = event.payload.get("initial_placement") else {
                return Ok(());
            };
            let p: arkret_models_collaboration::events_payloads::strand::InitialPlacement =
                serde_json::from_value(value.clone())
                    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            (
                p.board_space_id,
                StrandId::from_event_id(&event.event_id),
                Some(p.target_space_id),
                Some(p.rank),
                None,
                Some(None),
                false,
            )
        }
        arkret_wire::EventKind::StrandMove => {
            let body: StrandMovePayload = serde_json::from_value(json!(&event.payload))
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            (
                body.board_space_id,
                body.strand_id,
                body.target_space_id,
                body.rank,
                body.from_space_id,
                body.expected_position,
                false,
            )
        }
        arkret_wire::EventKind::StrandReorder => {
            let body: StrandReorderPayload = serde_json::from_value(json!(&event.payload))
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            (
                body.board_space_id,
                body.strand_id,
                Some(body.space_id),
                Some(body.rank),
                None,
                body.expected_position.map(Some),
                true,
            )
        }
        _ => return Ok(()),
    };
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != event_realm_id
        || commit.event_ref != event.event_id
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(PersistenceError::SchemaViolation(
            "position requires its exact StreamCommit".to_owned(),
        ));
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let position =
        i64::try_from(commit.stream_position).map_err(|_| refused("position exceeds BIGINT"))?;
    let strand_row = diesel::sql_query("SELECT s.realm_id,s.current_stream_position,s.value FROM strand_current_states s JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.realm_id=s.realm_id AND c.stream_position=s.current_stream_position WHERE s.strand_id=$1 AND c.stream_ref->>'kind'='realm' AND c.stream_ref->>'realm_id'=s.realm_id FOR SHARE OF s")
        .bind::<Text,_>(strand.as_str()).get_result::<ObjectRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| refused("placement Strand is absent"))?;
    if strand_row.realm_id != event_realm_id.as_str() {
        return Err(refused("space_realm_mismatch"));
    }
    if (if event.kind == arkret_wire::EventKind::StrandCreate {
        strand_row.current_stream_position != position
    } else {
        strand_row.current_stream_position >= position
    }) || strand_row.value.get("state") != Some(&json!("active"))
    {
        return Err(refused("strand_not_active"));
    }
    let board_row = diesel::sql_query(SPACE_PLACEMENT_SQL)
        .bind::<Text, _>(board.as_str())
        .get_result::<SpacePlacementRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| refused("placement Board is absent or incomplete"))?;
    if board_row.realm_id != event_realm_id.as_str() {
        return Err(refused("space_realm_mismatch"));
    }
    if board_row.space_position >= position
        || board_row.space.get("kind") != Some(&json!("board"))
        || board_row.space.get("state") != Some(&json!("active"))
    {
        return Err(refused("space_not_active"));
    }
    // Metadata and parent have independent registered writers.
    // Read them at this locked cut and prove each family's own source Commit;
    // a legal reparent need not rewrite metadata at its new revision.
    let previous = diesel::sql_query("SELECT p.realm_id,p.current_stream_position,p.value,(c.commit_id IS NOT NULL) AS covered FROM strand_position_current_states p LEFT JOIN stream_commits c ON c.commit_id=p.current_commit_id AND c.realm_id=p.realm_id AND c.stream_position=p.current_stream_position AND c.stream_ref->>'kind'='realm' AND c.stream_ref->>'realm_id'=p.realm_id WHERE p.board_space_id=$1 AND p.strand_id=$2 FOR UPDATE OF p")
        .bind::<Text,_>(board.as_str()).bind::<Text,_>(strand.as_str())
        .get_result::<PositionRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if (event.kind == arkret_wire::EventKind::StrandCreate && previous.is_some())
        || previous.as_ref().is_some_and(|row| {
            !row.covered
                || row.realm_id != event_realm_id.as_str()
                || row.current_stream_position >= position
        })
    {
        return Err(refused("space_realm_mismatch"));
    }
    let current: Option<StrandPositionCurrent> = previous
        .as_ref()
        .map(|row| {
            serde_json::from_value(row.value.clone()).map_err(|error| {
                PersistenceError::Internal(format!("stored Strand position is invalid: {error}"))
            })
        })
        .transpose()?
        .flatten();
    if expected
        .as_ref()
        .is_some_and(|guard| guard.as_ref() != current.as_ref())
    {
        return Err(refused("strand position expected_position mismatch"));
    }
    if from
        .as_ref()
        .is_some_and(|source| current.as_ref().map(|v| &v.list_space_id) != Some(source))
    {
        return Err(refused("source List differs from current position"));
    }
    if reorder
        && current
            .as_ref()
            .is_none_or(|value| Some(&value.list_space_id) != destination.as_ref())
    {
        return Err(refused("reorder requires the current List"));
    }
    if let Some(source) = current.as_ref().map(|value| &value.list_space_id) {
        // A tombstoned source can be repaired by moving out, but the source
        // must still be an actual List within this Board and Realm.
        let source_row = diesel::sql_query(SPACE_PLACEMENT_SQL)
            .bind::<Text, _>(source.as_str())
            .get_result::<SpacePlacementRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| refused("source List is absent or incomplete"))?;
        if source_row.realm_id != event_realm_id.as_str()
            || source_row.space_position >= position
            || source_row.parent_position >= position
            || source_row.space.get("kind") != Some(&json!("list"))
            || source_row.parent != json!({"parent_space_id":board})
        {
            return Err(refused("source List is not in the Board"));
        }
    }
    let (wip_override, general_approvals) =
        crate::realm_authorization_cut::authorize_strand_position_in_connection(
            conn,
            event,
            current.as_ref().map(|value| &value.list_space_id),
            destination.as_ref(),
            commit,
            event_approvals,
        )
        .await?;
    accepted_approvals.extend(general_approvals);
    let Some(destination) = destination else {
        let Some(Some(before)) = expected else {
            return Err(refused(
                "clearing a position requires its full previous value",
            ));
        };
        if rank.is_some() {
            return Err(refused("a cleared position has no rank"));
        }
        install_in_connection(
            conn,
            &event_realm_id,
            &board,
            &strand,
            &CurrentRevision {
                commit_id: commit.commit_id.clone(),
                stream_position: commit.stream_position,
            },
            &None,
            commit.committed_at,
        )
        .await?;
        return crate::approval_admission::consume_and_audit(
            conn,
            event,
            commit,
            &accepted_approvals,
            &json!({"from_space_id":before.list_space_id, "list_space_id":null}),
        )
        .await;
    };
    let rank = rank.ok_or_else(|| refused("a placed Strand requires a rank"))?;
    let list = diesel::sql_query(SPACE_PLACEMENT_SQL)
        .bind::<Text, _>(destination.as_str())
        .get_result::<SpacePlacementRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| refused("placement List is absent or incomplete"))?;
    if list.realm_id != event_realm_id.as_str() {
        return Err(refused("space_realm_mismatch"));
    }
    if list.space_position >= position
        || list.parent_position >= position
        || list.space.get("kind") != Some(&json!("list"))
        || list.space.get("state") != Some(&json!("active"))
        || list.parent != json!({"parent_space_id":board})
    {
        return Err(refused("space_not_active"));
    }
    if !reorder {
        let fields = &list.space["fields"];
        if let Some(limit) = fields
            .get("max_active_strand_count")
            .and_then(Value::as_i64)
        {
            let counts = diesel::sql_query("SELECT COUNT(DISTINCT p.strand_id) FILTER (WHERE s.value->>'state' IN ('active','archived')) AS count, COUNT(*) FILTER (WHERE s.value->>'state' IS NULL OR s.value->>'state' NOT IN ('active','archived','redacted','tombstoned')) AS invalid_count FROM strand_position_current_states p LEFT JOIN strand_current_states s ON s.strand_id=p.strand_id AND s.realm_id=p.realm_id WHERE p.realm_id=$1 AND p.board_space_id=$2 AND p.value->>'list_space_id'=$3")
                .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(board.as_str())
                .bind::<Text,_>(destination.as_str()).get_result::<CountRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            if counts.invalid_count != 0 {
                return Err(refused("List WIP basis contains an unknown Strand state"));
            }
            let additional = i64::from(
                current
                    .as_ref()
                    .is_none_or(|value| value.list_space_id != destination),
            );
            if counts.count + additional > limit && !wip_override {
                match fields
                    .get("active_strand_count_enforcement")
                    .and_then(Value::as_str)
                {
                    Some("warn") => {
                        tracing::warn!(
                            diagnostic_key = "list_wip_limit_exceeded",
                            realm_id = %event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?,
                            event_id = %event.event_id,
                            board_space_id = %board,
                            list_space_id = %destination,
                            strand_id = %strand,
                            max_active_strand_count = limit,
                            count_after = counts.count + additional,
                            list_policy_commit_id = %list.space_commit_id,
                            list_policy_stream_position = list.space_position,
                            "Strand placement attempts to exceed List WIP limit"
                        )
                    }
                    Some("reject") => {
                        return Err(refused("target List WIP limit exceeded"));
                    }
                    Some("require_review") => {
                        accepted_approvals.extend(
                            crate::approval_admission::require_list_wip(
                                conn,
                                event,
                                commit,
                                event_approvals,
                                &destination,
                                &CurrentRevision {
                                    commit_id: arkret_wire::StreamCommitId::new(
                                        &list.space_commit_id,
                                    )
                                    .map_err(|error| {
                                        PersistenceError::Internal(error.to_string())
                                    })?,
                                    stream_position: list.space_position as u64,
                                },
                            )
                            .await?,
                        );
                    }
                    _ => return Err(refused("target List WIP policy is unresolved")),
                }
            }
        }
    }
    let list_id_for_audit = destination.clone();
    install_in_connection(
        conn,
        &event_realm_id,
        &board,
        &strand,
        &CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        },
        &Some(StrandPositionCurrent {
            list_space_id: destination,
            rank,
        }),
        commit.committed_at,
    )
    .await?;
    crate::approval_admission::consume_and_audit(
        conn,
        event,
        commit,
        &accepted_approvals,
        &json!({"list_space_id":list_id_for_audit, "list_policy_revision": {
            "commit_id":list.space_commit_id,"stream_position":list.space_position},
            "wip_override":wip_override}),
    )
    .await
}

/// Install the value of a verified snapshot or project an accepted Commit.
/// Admission checks belong to the authority writer, never this replica sink.
pub(crate) async fn install_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    board_space_id: &SpaceId,
    strand_id: &StrandId,
    revision: &CurrentRevision,
    current: &Option<StrandPositionCurrent>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let position = i64::try_from(revision.stream_position).map_err(|_| {
        PersistenceError::SchemaViolation("position revision exceeds BIGINT".to_owned())
    })?;
    let value = serde_json::to_value(current).map_err(PersistenceError::database)?;
    let changed = diesel::sql_query(
        "INSERT INTO strand_position_current_states \
         (realm_id,board_space_id,strand_id,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7) \
         ON CONFLICT(board_space_id,strand_id) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE strand_position_current_states.realm_id=EXCLUDED.realm_id \
           AND (strand_position_current_states.current_stream_position<EXCLUDED.current_stream_position \
             OR (strand_position_current_states.current_stream_position=EXCLUDED.current_stream_position \
               AND strand_position_current_states.current_commit_id=EXCLUDED.current_commit_id \
               AND strand_position_current_states.value=EXCLUDED.value))",
    )
    .bind::<Text,_>(realm_id.as_str())
    .bind::<Text,_>(board_space_id.as_str())
    .bind::<Text,_>(strand_id.as_str())
    .bind::<Text,_>(revision.commit_id.as_str())
    .bind::<BigInt,_>(position)
    .bind::<Jsonb,_>(value)
    .bind::<Timestamptz,_>(at)
    .execute(conn).await.map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(
            "failed_precondition: position identity belongs to another Realm or a later revision"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Fold a producer Event already covered by a verified StreamCommit. The
/// governing Station decided authorization, optional CAS and WIP; a replica
/// derives the registered value and never issues a second admission verdict.
pub(crate) async fn project_verified_event_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    if event.kind == arkret_wire::EventKind::SpaceRebalanceRanks {
        return Box::pin(rebalance::apply(conn, event, commit, false)).await;
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_collaboration::events_payloads::strand::{
        StrandMovePayload, StrandReorderPayload,
    };
    let payload = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let (board, strand, current) = match event.kind {
        arkret_wire::EventKind::StrandCreate => {
            let Some(value) = event.payload.get("initial_placement") else {
                return Ok(());
            };
            let p: arkret_models_collaboration::events_payloads::strand::InitialPlacement =
                serde_json::from_value(value.clone())
                    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            (
                p.board_space_id,
                StrandId::from_event_id(&event.event_id),
                Some(StrandPositionCurrent {
                    list_space_id: p.target_space_id,
                    rank: p.rank,
                }),
            )
        }
        arkret_wire::EventKind::StrandMove => {
            let body: StrandMovePayload = serde_json::from_value(payload)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            (
                body.board_space_id,
                body.strand_id,
                match (body.target_space_id, body.rank) {
                    (Some(list_space_id), Some(rank)) => Some(StrandPositionCurrent {
                        list_space_id,
                        rank,
                    }),
                    (None, None) if matches!(body.expected_position, Some(Some(_))) => None,
                    _ => {
                        return Err(refused(
                            "invalid placement target, previous position or rank",
                        ));
                    }
                },
            )
        }
        arkret_wire::EventKind::StrandReorder => {
            let body: StrandReorderPayload = serde_json::from_value(payload)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            (
                body.board_space_id,
                body.strand_id,
                Some(StrandPositionCurrent {
                    list_space_id: body.space_id,
                    rank: body.rank,
                }),
            )
        }
        _ => return Ok(()),
    };
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != event_realm_id
        || commit.event_ref != event.event_id
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(PersistenceError::SchemaViolation(
            "position replica has a mismatched StreamCommit".to_owned(),
        ));
    }
    install_in_connection(
        conn,
        &event_realm_id,
        &board,
        &strand,
        &CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        },
        &current,
        commit.committed_at,
    )
    .await
}

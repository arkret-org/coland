//! Expand a single confirmed List snapshot into its exact per-card revisions.
use arkret_models_collaboration::events_payloads::SpaceRebalanceRanksPayload;
use arkret_wire::{
    CapabilityActionId as Action, Event, StreamCommit, WireResourceSelector as Selector,
};
use diesel::sql_types::Timestamptz;

use super::*;
use crate::realm_authorization_cut::{RealmAuthorizationCut, lock_realm_authorization_cut};

#[derive(diesel::QueryableByName)]
struct Card {
    #[diesel(sql_type=Text)]
    strand_id: String,
    #[diesel(sql_type=Text)]
    rank: String,
    #[diesel(sql_type=Bool)]
    covered: bool,
}

async fn authorize(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    realm: &RealmId,
    body: &SpaceRebalanceRanksPayload,
) -> PersistenceResult<()> {
    let cut = RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_open_lifecycle(event)?;
    cut.require_governed_member(&event.kind)?;
    let at = commit.committed_at;
    let list = Selector::space(realm.clone(), body.list_space_id.clone());
    let board = Selector::space(realm.clone(), body.board_space_id.clone());
    let denied = || {
        PersistenceError::Conflict(
            "capability_denied: List rebalance requires Strand visibility and placement authority"
                .into(),
        )
    };
    if !cut.permits_unreserved_current_actions(&[Action::STRAND_READ], &list, at) {
        return Err(denied());
    }
    if [&list, &board].iter().any(|target| {
        cut.permits_unreserved_current_actions(&[Action::SPACE_REBALANCE_RANKS], target, at)
    }) {
        return Ok(());
    }
    // The alternative grant may cover an active Strand elsewhere in the Realm.
    let active=diesel::sql_query("SELECT to_jsonb(s.strand_id) AS payload FROM strand_current_states s JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position AND c.realm_id=s.realm_id WHERE s.realm_id=$1 AND s.value->>'state'='active' AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$1::text)")
        .bind::<Text,_>(realm.as_str()).load::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in active {
        let strand = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let target = Selector::strand(realm.clone(), strand);
        if [Action::STRAND_MOVE, Action::STRAND_REORDER]
            .iter()
            .any(|action| cut.permits_unreserved_current_actions(&[action], &target, at))
        {
            return Ok(());
        }
    }
    Err(denied())
}

pub(super) async fn apply(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    authority: bool,
) -> PersistenceResult<()> {
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    if commit.event_ref != event.event_id
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            })
    {
        return Err(refused("space_realm_mismatch"));
    }
    let body: SpaceRebalanceRanksPayload = serde_json::from_value(json!(event.payload))
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let position =
        i64::try_from(commit.stream_position).map_err(|_| refused("position exceeds BIGINT"))?;
    if authority {
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        lock_realm_authorization_cut(conn, &realm).await?;
        for (kind, id) in [
            ("board", &body.board_space_id),
            ("list", &body.list_space_id),
        ] {
            let row = diesel::sql_query(SPACE_PLACEMENT_SQL)
                .bind::<Text, _>(id.as_str())
                .get_result::<SpacePlacementRow>(&mut *conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?
                .ok_or_else(|| refused("space_not_active"))?;
            if row.realm_id != realm.as_str() {
                return Err(refused("space_realm_mismatch"));
            }
            if row.space_position >= position
                || row.parent_position >= position
                || row.space["kind"] != kind
                || row.space["state"] != "active"
                || !row.space["scope_circle_id"].is_null()
                || (kind == "list" && row.parent != json!({"parent_space_id":body.board_space_id}))
            {
                return Err(refused("space_not_active"));
            }
        }
        authorize(conn, event, commit, &realm, &body).await?;
    }
    let rows=diesel::sql_query("SELECT p.strand_id,p.value->>'rank' AS rank,
            (c.commit_id IS NOT NULL AND p.current_stream_position<$4) AS covered
        FROM strand_position_current_states p
        LEFT JOIN stream_commits c ON c.commit_id=p.current_commit_id AND c.realm_id=p.realm_id
            AND c.stream_position=p.current_stream_position AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$1::text)
        WHERE p.realm_id=$1 AND p.board_space_id=$2 AND p.value->>'list_space_id'=$3
        FOR UPDATE OF p")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(body.board_space_id.as_str()).bind::<Text,_>(body.list_space_id.as_str()).bind::<BigInt,_>(position)
        .load::<Card>(&mut *conn).await.map_err(PersistenceError::database)?;
    if rows.iter().any(|row| !row.covered) {
        return Err(refused(
            arkret_wire::ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT,
        ));
    }
    let snapshot = rows
        .into_iter()
        .map(|row| {
            Ok((
                StrandId::new(row.strand_id).map_err(PersistenceError::database)?,
                row.rank,
            ))
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    let ordered =
        arkret_event_draft::apply_rank_rebalance(&body, snapshot).map_err(|e| match e {
            arkret_event_draft::EventDraftError::Protocol(reason) => refused(&reason),
            _ => PersistenceError::SchemaViolation(e.to_string()),
        })?;
    // Use a set update so the registered million-card case does not imply
    // one database round trip per card. The caller owns the entire transaction.
    let changes = ordered
        .iter()
        .map(|(id, rank)| json!({"strand_id":id,"rank":rank}))
        .collect::<Vec<_>>();
    let written=diesel::sql_query("UPDATE strand_position_current_states p SET current_commit_id=$4,current_stream_position=$5,updated_at=$6,
        value=jsonb_set(p.value,'{rank}',to_jsonb(d.rank)) FROM jsonb_to_recordset($7) AS d(strand_id text,rank text)
        WHERE p.realm_id=$1 AND p.board_space_id=$2 AND p.value->>'list_space_id'=$3 AND p.strand_id=d.strand_id AND p.current_stream_position<$5")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(body.board_space_id.as_str()).bind::<Text,_>(body.list_space_id.as_str())
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position).bind::<Timestamptz,_>(commit.committed_at)
        .bind::<Jsonb,_>(Value::Array(changes)).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if written != ordered.len() {
        return Err(refused(
            arkret_wire::ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT,
        ));
    }
    Ok(())
}

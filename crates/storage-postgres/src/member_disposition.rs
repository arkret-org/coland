//! Durable eligibility distinct from signed membership history.
use arkret_models_collaboration::account_status::AccountStatusRecord;
use arkret_models_collaboration::objects::account_status::AccountStatus;
use arkret_wire::{ActorId, RealmId};
use diesel::sql_types::{BigInt, Jsonb, Text};

use super::{
    AsyncPgConnection, OptionalExtension, PersistenceError, PersistenceResult, RunQueryDsl,
    sql_query,
};

pub(crate) async fn apply_account_status(
    conn: &mut AsyncPgConnection,
    record: &AccountStatusRecord,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::realm::{
        AccountDeactivationMemberAction as Action, RealmPolicyBundlePayload,
    };
    if !matches!(
        record.status,
        AccountStatus::Active | AccountStatus::Deactivated | AccountStatus::ErasurePending
    ) {
        return Ok(());
    }
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type=Text)]
        realm_id: String,
    }
    let member = ActorId::account(record.account_id.clone()).to_string();
    let realms=sql_query("SELECT a.realm_id FROM realm_authorities a
        JOIN member_state_current_states m ON m.realm_id=a.realm_id
        JOIN realm_bootstrap_current_states b ON b.realm_id=a.realm_id AND b.state_family='realm_genesis'
        WHERE m.member_id=$1 AND m.membership='join' AND b.value->>'purpose'='collaboration'
        ORDER BY a.realm_id FOR UPDATE OF a")
        .bind::<Text,_>(&member).load::<Row>(conn).await.map_err(PersistenceError::database)?;
    let sequence = i64::try_from(record.status_sequence).map_err(PersistenceError::database)?;
    for realm in realms {
        let id = record.account_status_record_id.as_str();
        if record.status == AccountStatus::Active {
            sql_query("UPDATE member_join_dispositions d SET resumed_by=$1
                FROM member_state_current_states m
                WHERE d.realm_id=$2 AND d.member_id=$3 AND d.status_sequence<$4
                AND NOT d.permanent AND d.resumed_by IS NULL AND m.realm_id=d.realm_id
                AND m.member_id=d.member_id AND m.membership='join' AND d.join_commit_id=m.current_commit_id")
                 .bind::<Text,_>(id).bind::<Text,_>(&realm.realm_id).bind::<Text,_>(&member)
                 .bind::<BigInt,_>(sequence).execute(conn).await.map_err(PersistenceError::database)?;
            continue;
        }
        let policy=sql_query("SELECT value AS payload FROM realm_policy_bundle_current_states WHERE realm_id=$1 FOR SHARE")
            .bind::<Text,_>(&realm.realm_id).get_result::<crate::query_rows::JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?
            .map(|r|serde_json::from_value::<RealmPolicyBundlePayload>(r.payload)).transpose().map_err(|e|PersistenceError::SchemaViolation(e.to_string()))?;
        let permanent = record.status == AccountStatus::ErasurePending
            || policy
                .and_then(|p| p.account_deactivation)
                .is_none_or(|p| p.member_action == Action::LeaveAll);
        if permanent {
            // An erasure can supersede a suspension, never a permanent basis.
            sql_query("UPDATE member_join_dispositions SET resumed_by=$1 WHERE realm_id=$2 AND member_id=$3
               AND status_sequence<$4 AND NOT permanent AND resumed_by IS NULL")
               .bind::<Text,_>(id).bind::<Text,_>(&realm.realm_id).bind::<Text,_>(&member)
               .bind::<BigInt,_>(sequence).execute(conn).await.map_err(PersistenceError::database)?;
        }
        sql_query("INSERT INTO member_join_dispositions
            (realm_id,member_id,join_commit_id,status_record_id,status_sequence,permanent,policy_commit_id,policy_component)
            SELECT m.realm_id,m.member_id,m.current_commit_id,$3,$4,$5,p.current_commit_id,p.value->'account_deactivation'
            FROM member_state_current_states m LEFT JOIN realm_policy_bundle_current_states p ON p.realm_id=m.realm_id
            JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id
            WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND c.committed_at<=$6
            ON CONFLICT DO NOTHING")
            .bind::<Text,_>(&realm.realm_id).bind::<Text,_>(&member).bind::<Text,_>(id)
            .bind::<BigInt,_>(sequence).bind::<diesel::sql_types::Bool,_>(permanent)
            .bind::<diesel::sql_types::Timestamptz,_>(record.issued_at)
            .execute(conn).await.map_err(PersistenceError::database)?;
    }
    Ok(())
}

use arkret_models_collaboration::exact_current_state::{
    ExactCurrentStateReadResponseBody as Outcome, MemberCleanupBasisSelector,
};
use arkret_wire::{
    CapabilityActionId, CommittedEventFullView, DidCoreId, Event, StreamCommit, StreamCommitId,
    WireResourceSelector,
};
use coland_storage::SelfExactCurrentRead;

use crate::realm_authorization_cut::RealmAuthorizationCut;

fn unavailable() -> PersistenceError {
    PersistenceError::Conflict("revision_unavailable: incomplete membership evidence".into())
}
fn hidden() -> PersistenceError {
    PersistenceError::NotFound("member cleanup".into())
}
#[derive(diesel::QueryableByName)]
struct Candidate {
    #[diesel(sql_type=Text)]
    join_commit_id: String,
    #[diesel(sql_type=BigInt)]
    generation: i64,
    #[diesel(sql_type=Text)]
    service_id: String,
    #[diesel(sql_type=BigInt)]
    status_sequence: i64,
    #[diesel(sql_type=BigInt)]
    latest_sequence: i64,
    #[diesel(sql_type=Text)]
    status: String,
    #[diesel(sql_type=Jsonb)]
    envelope: serde_json::Value,
    #[diesel(sql_type=Jsonb)]
    commit_json: serde_json::Value,
}

struct Basis {
    generation: u64,
    join: StreamCommitId,
    admin: bool,
}

// Fallback requires a complete governing roster. In particular, a missing
// source commit or grant chain is never proof that a manager no longer exists.
async fn no_manager(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<bool> {
    #[derive(diesel::QueryableByName)]
    struct Member {
        #[diesel(sql_type=Text)]
        member_id: String,
        #[diesel(sql_type=diesel::sql_types::Bool)]
        proved: bool,
    }
    let roster=sql_query("SELECT m.member_id, (a.realm_id IS NOT NULL AND e.pk IS NOT NULL
        AND c.stream_position=m.current_stream_position AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',m.realm_id)
        AND c.commit_json->>'event_ref'=e.envelope->>'event_id') IS TRUE AS proved
        FROM member_state_current_states m
        LEFT JOIN realm_authority_root_current_states a ON a.realm_id=m.realm_id
        LEFT JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
        LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE m.realm_id=$1 AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)")
        .bind::<Text,_>(realm.as_str()).load::<Member>(conn).await.map_err(PersistenceError::database)?;
    if roster.is_empty() {
        return Ok(false);
    }
    for row in roster {
        if !row.proved {
            return Ok(false);
        }
        let actor: ActorId = serde_json::from_str(&row.member_id).map_err(|_| unavailable())?;
        let cut = RealmAuthorizationCut::read(conn, realm, &actor).await?;
        if !cut.actor_is_joined() || !cut.excludes_member_management(at) {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn basis(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &ActorId,
    target: &ActorId,
    issuer: Option<&DidCoreId>,
    at: chrono::DateTime<chrono::Utc>,
) -> PersistenceResult<Option<Basis>> {
    let (Some(caller), Some(account)) = (actor.as_account_id(), target.as_account_id()) else {
        return Ok(None);
    };
    if crate::realm_authorization_cut::is_owned_agent_in_connection(conn, realm, caller).await? {
        return Ok(None);
    }
    let row=sql_query("SELECT d.join_commit_id,d.status_sequence,a.generation,a.service_id,e.envelope,c.commit_json,
         t.status_sequence AS latest_sequence,t.record->>'status' AS status
         FROM member_state_current_states m
         JOIN member_join_dispositions d ON d.realm_id=m.realm_id AND d.member_id=m.member_id
            AND d.join_commit_id=m.current_commit_id AND d.permanent AND d.cleanup_commit_id IS NULL
         JOIN realm_authorities a ON a.realm_id=m.realm_id
         JOIN realm_bootstrap_current_states b ON b.realm_id=m.realm_id AND b.state_family='realm_genesis'
         JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id AND c.stream_position=m.current_stream_position
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
         JOIN account_status_replica_records s ON s.record_id=d.status_record_id AND s.status_sequence=d.status_sequence AND s.account_id=$3
         JOIN LATERAL (SELECT record,status_sequence FROM account_status_replica_records
            WHERE account_id=s.account_id AND account_authority_id=s.account_authority_id ORDER BY status_sequence DESC LIMIT 1) t ON TRUE
         WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND b.value->>'purpose'='collaboration'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(target.to_string()).bind::<Jsonb,_>(serde_json::json!(account))
        .get_result::<Candidate>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let own = actor == target;
    if own && (row.status != "active" || row.latest_sequence <= row.status_sequence)
        || !own && row.status == "erasure_pending"
    {
        return Ok(None);
    }
    let original = CommittedEventFullView {
        event: serde_json::from_value(row.envelope).map_err(|_| unavailable())?,
        commit: serde_json::from_value(row.commit_json).map_err(|_| unavailable())?,
    };
    let mut admin = false;
    if !own {
        let cut = RealmAuthorizationCut::read(conn, realm, actor).await?;
        if !cut.actor_is_joined()
            || cut.require_open_content_read().is_err()
            || !crate::committed_disclosure::full_event_for_member_in_connection(
                conn, &original, actor, at,
            )
            .await?
            || cut
                .require_membership_read_constraints_in_connection(conn, &original.event, at)
                .await
                .is_err()
        {
            return Ok(None);
        }
        admin = cut.permits_unreserved_current_actions(
            &[CapabilityActionId::REALM_ADMIN],
            &WireResourceSelector::realm(realm.clone()),
            at,
        );
        if !admin && !no_manager(conn, realm, at).await? {
            return Ok(None);
        }
    }
    if issuer.is_some_and(|id| id.as_str() != row.service_id)
        || original.commit.commit_id.as_str() != row.join_commit_id
        || original.commit.event_ref != original.event.event_id
        || original.commit.realm_id() != Some(realm)
    {
        return Err(unavailable());
    }
    Ok(Some(Basis {
        generation: u64::try_from(row.generation).map_err(|_| unavailable())?,
        join: original.commit.commit_id,
        admin,
    }))
}

pub(crate) async fn exact(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &ActorId,
    selector: &MemberCleanupBasisSelector,
    issuer: &DidCoreId,
) -> PersistenceResult<SelfExactCurrentRead<Outcome>> {
    let Some(b) = basis(
        conn,
        realm,
        actor,
        &selector.actor_id,
        Some(issuer),
        chrono::Utc::now(),
    )
    .await?
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    Ok(SelfExactCurrentRead::Answer(Outcome::MemberCleanupBasis {
        realm_id: realm.clone(),
        selector: selector.clone(),
        governance_generation: b.generation,
        join_commit_id: b.join,
    }))
}

pub(crate) async fn admit(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    event: &Event,
    commit: &StreamCommit,
    target: &ActorId,
    expected: &StreamCommitId,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.external_ref.is_some()
        || event.payload.len() != 3
        || event
            .payload
            .get("membership")
            .and_then(serde_json::Value::as_str)
            != Some("leave")
    {
        return Err(PersistenceError::SchemaViolation(
            "cleanup requires an exact self-signed leave".into(),
        ));
    }
    if crate::member_state_admission::locked_membership(conn, realm, target).await? != "join" {
        return Err(hidden());
    }
    let b = basis(
        conn,
        realm,
        &event.actor_id,
        target,
        None,
        commit.committed_at,
    )
    .await?
    .ok_or_else(hidden)?;
    if b.generation != commit.governance_generation {
        return Err(unavailable());
    }
    if b.admin {
        crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
            conn, event, commit, prepared,
        )
        .await?;
    } else if event.authorization_ref.is_some() || prepared.is_some() {
        return Err(hidden());
    }
    if &b.join != expected {
        return Err(PersistenceError::Conflict(
            "failed_precondition: cleanup targets a different join".into(),
        ));
    }
    let n=sql_query("UPDATE member_join_dispositions SET cleanup_commit_id=$4 WHERE realm_id=$1 AND member_id=$2 AND join_commit_id=$3 AND permanent AND cleanup_commit_id IS NULL")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(target.to_string()).bind::<Text,_>(expected.as_str()).bind::<Text,_>(commit.commit_id.as_str())
        .execute(conn).await.map_err(PersistenceError::database)?;
    if n != 1 {
        return Err(hidden());
    }
    Ok(())
}

pub(crate) async fn require_ordinary_target(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    target: &ActorId,
) -> PersistenceResult<()> {
    let blocked=sql_query("SELECT EXISTS(SELECT FROM member_state_current_states m WHERE realm_id=$1 AND member_id=$2 AND membership='join'
        AND NOT member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(target.to_string())
        .get_result::<crate::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
    if blocked {
        return Err(hidden());
    }
    Ok(())
}

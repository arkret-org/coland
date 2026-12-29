//! H-owned participant inputs from native state and its accepted Realm member view.

pub use arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut;
use arkret_wire::{AccountId, ActorId, CommitStreamHead, DidCoreId, EventId, RealmId, StreamRef};
use serde_json::Value;

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, pg_conn,
    sql_query,
};

#[derive(QueryableByName)]
struct OwnerRow {
    #[diesel(sql_type = Jsonb)]
    controller_account_id: Value,
    #[diesel(sql_type = Text)]
    create_event_id: String,
}

#[derive(QueryableByName)]
pub(crate) struct FactRow {
    #[diesel(sql_type = Text)]
    pub(crate) event_id: String,
    #[diesel(sql_type = Text)]
    pub(crate) commit_id: String,
    #[diesel(sql_type = BigInt)]
    pub(crate) stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    pub(crate) stream_ref: Value,
    #[diesel(sql_type = Jsonb)]
    pub(crate) value: Value,
}

// Keep selector columns outside the closed authorization witness.
#[derive(QueryableByName)]
struct AgentKeyRow {
    #[diesel(sql_type = Text)]
    agent_key_id: String,
    #[diesel(embed)]
    fact: FactRow,
}

#[derive(QueryableByName)]
struct AgentRow {
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Text)]
    principal_control_realm_id: String,
    #[diesel(sql_type = Text)]
    event_id: String,
    #[diesel(sql_type = Text)]
    commit_id: String,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    stream_ref: Value,
}

fn invalid(message: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(message.into())
}

fn remember(fact: &FactRow, streams: &mut Vec<StreamRef>) -> PersistenceResult<()> {
    let _ = EventId::new(&fact.event_id).map_err(PersistenceError::database)?;
    let stream: StreamRef =
        serde_json::from_value(fact.stream_ref.clone()).map_err(PersistenceError::database)?;
    let _ =
        arkret_wire::StreamCommitId::new(&fact.commit_id).map_err(PersistenceError::database)?;
    u64::try_from(fact.stream_position)
        .map_err(|_| invalid("negative Sidecar authority coordinate"))?;
    streams.push(stream);
    Ok(())
}

/// H resolves a private ID locally. This locator only identifies the source of
/// project policy, never the stream on which a private operation is committed.
pub(crate) async fn source_project(
    conn: &mut AsyncPgConnection,
    sidecar: &RealmId,
) -> PersistenceResult<RealmId> {
    #[derive(QueryableByName)]
    struct Source {
        #[diesel(sql_type = Text)]
        source_realm_id: String,
    }
    let row = sql_query("SELECT source_realm_id FROM sidecar_current_states WHERE sidecar_id=$1")
        .bind::<Text, _>(sidecar.as_str())
        .get_result::<Source>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| PersistenceError::NotFound("Sidecar not found".into()))?;
    RealmId::new(row.source_realm_id).map_err(PersistenceError::database)
}

/// Realm IDs are shared with ordinary projects. Only an accepted private
/// genesis can turn a Realm coordinate into an internal Sidecar key.
pub(crate) async fn private_id(
    conn: &mut AsyncPgConnection,
    scope: &arkret_wire::ScopeRef,
) -> PersistenceResult<Option<RealmId>> {
    let effective_scope = match scope {
        arkret_wire::ScopeRef::Call { parent_scope, .. } => parent_scope.as_ref(),
        other => other,
    };
    let arkret_wire::ScopeRef::Realm { realm_id } = effective_scope else {
        return Ok(None);
    };
    let row = sql_query(
        "SELECT EXISTS(SELECT 1 FROM sidecar_current_states s
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.stream_position=0
        JOIN canonical_events e ON e.pk=c.event_pk AND e.envelope->>'event_id'=s.create_event_id
        WHERE s.sidecar_id=$1 AND s.source_stream_ref=$2 AND s.create_event_id=$3
        AND e.state='committed' AND e.kind='ak.realm.create'
        AND e.envelope#>>'{payload,object,purpose}'='sidecar') AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(effective_scope))
    .bind::<Text, _>(realm_id.event_id().as_str())
    .get_result::<crate::query_rows::ExistsRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(row.present.then(|| realm_id.clone()))
}

/// Return the current, originally signed project join for one complete account.
pub(crate) async fn enrollment(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    account: &AccountId,
) -> PersistenceResult<Option<FactRow>> {
    sql_query("SELECT e.envelope->>'event_id' AS event_id,c.commit_id,c.stream_position,c.stream_ref,
        CASE WHEN e.kind='ak.member.state' THEN e.envelope->'payload' ELSE jsonb_build_object('membership','join','member_actor_id',e.envelope->'actor_id') END AS value FROM member_state_current_states m
        JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
            AND c.stream_position=m.current_stream_position AND c.stream_ref->>'kind'='realm'
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        JOIN sidecar_current_states s ON s.sidecar_id=$2 AND s.source_realm_id=m.realm_id
        WHERE m.realm_id=$1 AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id) AND (
            (e.kind='ak.member.state' AND e.envelope->'payload'->>'membership'='join' AND e.envelope->'payload'->'member_actor_id'=$3)
            OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$3))")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(sidecar.as_str())
        .bind::<Jsonb,_>(serde_json::json!(ActorId::account(account.clone())))
        .get_result(conn).await.optional().map_err(PersistenceError::database)
}

/// Resolve project membership and current account, ownership and endpoint facts at H.
pub(crate) async fn in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
    crate::project_head::require_current(conn, realm, &controller.station_id).await?;
    in_connection_for_state(
        conn,
        realm,
        sidecar,
        controller,
        true,
        arkret_canonical::Timestamp::now(),
    )
    .await
}

/// This gate governs membership of the project-wide audience. It grants no
/// right to read a private original or an endpoint's Welcome.
pub(crate) fn project_management_allows(
    policies: &[arkret_models_kernel::governance::operation_wire::Policy],
    realm: &RealmId,
    controller: &AccountId,
    agent: &AccountId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    use arkret_models_kernel::governance::operation_wire::AgentPolicyOperation;
    use arkret_policy::agent_management::{AgentManagementContext, evaluate_agent_management};
    let resources = crate::agent_management_admission::selector_content_resources(
        realm,
        &arkret_wire::WireResourceSelector::realm(realm.clone()),
    )?;
    for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
        let effect = evaluate_agent_management(
            Some(policies),
            &AgentManagementContext {
                realm_id: realm,
                ownership: Some((controller, agent)),
                operation,
                content_action: Some(arkret_wire::CapabilityActionId::EventRead),
                resources: Some(&resources),
                at,
            },
        )
        .map_err(|e| PersistenceError::Conflict(format!("revision_unavailable: {e}")))?;
        if effect != arkret_wire::PolicyEffect::Allow {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A restrictive project Policy ends the current admission even when it
/// expired or was replaced while H was offline. Read and deliver both have
/// to allow. Merge overlapping restrictions before counting losses.
fn policy_interruptions(
    history: &[crate::policy_current_states::ProjectPolicyRevision],
    realm: &RealmId,
    controller: &AccountId,
    agent: &AccountId,
    confirmed_position: i64,
    confirmed_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> PersistenceResult<u64> {
    if now < confirmed_at {
        return Err(invalid("project policy clock precedes confirmation"));
    }
    // Use project order to distinguish writes accepted at the same instant.
    // A scheduled boundary precedes writes at that instant.
    let mut writes = Vec::new();
    let mut previous = confirmed_at;
    for entry in history {
        if entry.position > confirmed_position {
            previous = previous.max(entry.committed_at.min(now));
        }
        writes.push((previous, entry.position));
    }
    let mut next = std::collections::BTreeMap::new();
    let mut denied = Vec::new();
    for (entry, start) in history.iter().zip(writes).rev() {
        let policy = &entry.policy;
        let end = next
            .insert(policy.id.as_str(), start)
            .unwrap_or((now, i64::MAX));
        if end <= (confirmed_at, confirmed_position) {
            continue;
        }
        let start = start
            .max((confirmed_at, confirmed_position))
            .max((policy.not_before.unwrap_or(confirmed_at), i64::MIN));
        let end = policy
            .expires_at
            .map_or(end, |expiry| end.min((expiry, i64::MIN)));
        if start < end
            && !project_management_allows(
                std::slice::from_ref(policy),
                realm,
                controller,
                agent,
                start.0,
            )?
        {
            denied.push((start, end));
        }
    }
    denied.sort_unstable();
    let mut until = None;
    let mut losses = 0;
    for (start, end) in denied {
        if until.is_none_or(|prior| prior < start) {
            losses += 1;
        }
        until = Some(until.map_or(end, |prior| end.max(prior)));
    }
    Ok(losses)
}

async fn in_connection_for_state(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
    require_active: bool,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
    let owner = sql_query("SELECT s.controller_account_id,s.create_event_id FROM sidecar_current_states s \
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.commit_id=s.current_commit_id \
          AND c.stream_position=s.current_stream_position AND c.stream_ref=s.source_stream_ref \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.realm.create' AND e.envelope#>>'{payload,object,purpose}'='sidecar' \
        WHERE s.source_realm_id=$1 AND s.sidecar_id=$2 AND (NOT $3 OR s.value->>'state'='active')")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(sidecar.as_str()).bind::<diesel::sql_types::Bool,_>(require_active)
        .get_result::<OwnerRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(owner) = owner else {
        return Ok(None);
    };
    if serde_json::from_value::<AccountId>(owner.controller_account_id)
        .map_err(PersistenceError::database)?
        != *controller
    {
        return Ok(None);
    }
    if RealmId::from_event_id(
        &EventId::new(owner.create_event_id).map_err(PersistenceError::database)?,
    ) != *sidecar
    {
        return Err(invalid(
            "Sidecar Create source differs from its immutable ID",
        ));
    }
    let mut streams = vec![StreamRef::Realm {
        realm_id: realm.clone(),
    }];

    #[derive(QueryableByName)]
    struct ControllerPcr {
        #[diesel(sql_type = Text)]
        realm_id: String,
    }
    let controller_pcr =
        sql_query("SELECT realm_id FROM pcr_genesis_units WHERE principal_id=$1 AND station_id=$2")
            .bind::<Text, _>(controller.principal_id.as_str())
            .bind::<Text, _>(controller.station_id.as_str())
            .get_result::<ControllerPcr>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    let Some(controller_pcr) = controller_pcr else {
        return Err(invalid(
            "Sidecar controller PCR ownership cut is not held here",
        ));
    };
    // The accepted controller PCR genesis fixes the complete Account identity;
    // a matching principal string in another Station's PCR is insufficient.
    let Some(join) = enrollment(conn, realm, sidecar, controller).await? else {
        return Ok(None);
    };
    remember(&join, &mut streams)?;
    let controller_join_event_ref =
        EventId::new(join.event_id).map_err(PersistenceError::database)?;
    let agents = sql_query("SELECT p.agent_id,p.value->>'principal_control_realm_id' AS principal_control_realm_id, \
        e.envelope->>'event_id' AS event_id,c.commit_id,c.stream_position,c.stream_ref \
        FROM agent_provisioning_current_states p JOIN pcr_genesis_units g ON g.realm_id=p.realm_id \
        JOIN stream_commits c ON c.realm_id=p.realm_id AND c.commit_id=p.current_commit_id AND c.stream_position=p.current_stream_position \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
        WHERE g.principal_id=$1 AND g.station_id=$2 AND p.value->>'controller_principal_id'=$1 AND p.realm_id=$3 \
        ORDER BY p.agent_id")
        .bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
        .bind::<Text,_>(&controller_pcr.realm_id)
        .load::<AgentRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    // A controller may use a Sidecar alone. Agent read/deliver history
    // applies to eligible Agents, independently of the project head and
    // controller membership checks. Never substitute an empty policy set.
    let mut policy_cut = None;
    let mut desired = Vec::new();
    for agent in agents {
        let agent_id = DidCoreId::new(&agent.agent_id).map_err(PersistenceError::database)?;
        let actor = ActorId::account(AccountId::new(
            agent_id.clone(),
            controller.station_id.clone(),
        ));
        let Some(member) = enrollment(
            conn,
            realm,
            sidecar,
            actor
                .as_account_id()
                .ok_or_else(|| invalid("Agent Account required"))?,
        )
        .await?
        else {
            continue;
        };
        let binding = &member.value["agent_controller_binding"];
        if binding["controller_account_id"] != serde_json::json!(controller)
            || binding["controller_membership_generation_event_id"]
                != serde_json::json!(controller_join_event_ref)
        {
            continue;
        }
        let pcr =
            RealmId::new(&agent.principal_control_realm_id).map_err(PersistenceError::database)?;
        remember(&member, &mut streams)?;
        let ownership = FactRow {
            event_id: agent.event_id,
            commit_id: agent.commit_id,
            stream_position: agent.stream_position,
            stream_ref: agent.stream_ref,
            value: Value::Null,
        };
        remember(&ownership, &mut streams)?;
        let status = sql_query("SELECT e.envelope->>'event_id' AS event_id,c.commit_id,c.stream_position,c.stream_ref, \
            jsonb_build_object('state',s.value,'actor_id',s.actor_id) AS value \
            FROM agent_status_current_states s JOIN stream_commits c \
              ON c.realm_id=s.realm_id AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position \
            JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
            WHERE s.realm_id=$1 AND s.agent_id=$2")
            .bind::<Text,_>(pcr.as_str()).bind::<Text,_>(agent_id.as_str())
            .get_result::<FactRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let Some(status) = status else {
            return Err(invalid(
                "owned joined Agent lacks accepted lifecycle current",
            ));
        };
        remember(&status, &mut streams)?;
        let status_actor: ActorId = serde_json::from_value(status.value["actor_id"].clone())
            .map_err(PersistenceError::database)?;
        if status_actor != actor {
            return Err(invalid(
                "Agent lifecycle current names another complete Account",
            ));
        }
        let keys = sql_query("SELECT e.envelope->>'event_id' AS event_id,c.commit_id,c.stream_position,c.stream_ref, \
            k.agent_key_id,k.value \
            FROM agent_key_current_states k JOIN stream_commits c \
              ON c.realm_id=k.realm_id AND c.commit_id=k.current_commit_id AND c.stream_position=k.current_stream_position \
            JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
            WHERE k.realm_id=$1 AND k.agent_id=$2 ORDER BY k.agent_key_id")
            .bind::<Text,_>(pcr.as_str()).bind::<Text,_>(agent_id.as_str())
            .load::<AgentKeyRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let mut authorized = false;
        for AgentKeyRow {
            agent_key_id,
            fact: key,
        } in keys
        {
            remember(&key, &mut streams)?;
            let entries = arkret_models_identity::agent_key_witnesses(&key.value)
                .ok_or_else(|| invalid("Agent authorization current lacks its closed dot set"))?;
            for entry in entries {
                if entry
                    .get("value")
                    .and_then(|value| value.get("public_key")?.get("verification_method"))
                    .and_then(Value::as_str)
                    .is_none()
                {
                    continue;
                }
                let payload: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
                    serde_json::from_value(entry["value"].clone()).map_err(PersistenceError::database)?;
                if payload.agent_id != agent_id || payload.key_id.as_str() != agent_key_id {
                    return Err(invalid(
                        "Agent authorization payload differs from its current selector",
                    ));
                }
                arkret_signatures::agent::validate_agent_runtime_public_key(
                    &payload.public_key,
                    &payload.public_key.verification_method,
                )
                .map_err(PersistenceError::database)?;
                let dot = entry
                    .get("tag_id")
                    .and_then(Value::as_str)
                    .and_then(|tag| tag.strip_suffix(":1"))
                    .ok_or_else(|| invalid("invalid Agent authorization dot"))?;
                let _ = EventId::new(dot).map_err(PersistenceError::database)?;
                if !payload.expires_at.is_some_and(|expiry| expiry <= at) {
                    authorized = true;
                }
            }
        }
        if status.value.get("state").and_then(Value::as_str) == Some("active") && authorized {
            let agent_account_id = AccountId::new(agent_id, controller.station_id.clone());
            let (policies, history) = match &policy_cut {
                Some(cut) => cut,
                None => policy_cut.insert(
                    crate::policy_current_states::sidecar_policy_history(conn, realm, controller)
                        .await?,
                ),
            };
            if !project_management_allows(policies, realm, controller, &agent_account_id, at)? {
                continue;
            }
            #[derive(QueryableByName)]
            struct Generation {
                #[diesel(sql_type=BigInt)]
                generation: i64,
                #[diesel(sql_type=diesel::sql_types::Nullable<BigInt>)]
                confirmed_project_position: Option<i64>,
                #[diesel(sql_type=diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>)]
                confirmed_at: Option<arkret_canonical::Timestamp>,
            }
            let held=sql_query("SELECT generation,confirmed_project_position,confirmed_at FROM sidecar_admission_generations WHERE sidecar_id=$1 AND agent_account_id=$2")
                .bind::<Text,_>(sidecar.as_str()).bind::<Jsonb,_>(serde_json::json!(agent_account_id))
                .get_result::<Generation>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let mut admission_generation = 1;
            if let Some(held) = held {
                admission_generation =
                    u64::try_from(held.generation).map_err(PersistenceError::database)?;
                if let Some((position, time)) =
                    held.confirmed_project_position.zip(held.confirmed_at)
                {
                    let losses = policy_interruptions(
                        history,
                        realm,
                        controller,
                        &agent_account_id,
                        position,
                        time,
                        at,
                    )?;
                    admission_generation = admission_generation
                        .checked_add(losses)
                        .ok_or_else(|| invalid("admission generation exhausted"))?;
                }
            }
            desired.push(
                arkret_models_collaboration::sidecar::SidecarParticipantAuthorityAgent {
                    agent_account_id,
                    agent_join_event_ref: EventId::new(member.event_id)
                        .map_err(PersistenceError::database)?,
                    admission_generation,
                },
            );
        }
    }
    // All candidates share H's station. Ordering by their unique DID Core IDs
    // therefore gives the canonical AccountId order independently of DB collation.
    desired.sort_by(|a, b| {
        a.agent_account_id
            .principal_id
            .as_str()
            .cmp(b.agent_account_id.principal_id.as_str())
    });
    streams.sort();
    streams.dedup();
    let mut heads = Vec::new();
    for stream in streams {
        let page = crate::authority_commit::stream_page_in_connection(
            conn,
            &arkret_wire::StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::Before(None),
                limit: 1,
            },
        )
        .await?;
        let item = page
            .committed_events
            .as_slice()
            .first()
            .ok_or_else(|| invalid("Sidecar authority stream lacks its accepted head"))?;
        heads.push(CommitStreamHead {
            stream_ref: stream,
            commit_id: item.commit().commit_id.clone(),
            stream_position: item.commit().stream_position,
        });
    }
    Ok(Some(SidecarParticipantAuthorityCut {
        source_realm_id: realm.clone(),
        controller_join_event_ref,
        realm_id: sidecar.clone(),
        controller_account_id: controller.clone(),
        desired_agents: desired,
        visible_stream_heads: heads,
    }))
}

pub async fn read(
    pool: &PgPool,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        in_connection(conn, realm, sidecar, controller)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub async fn read_access(
    pool: &PgPool,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
    device: &arkret_wire::DeviceId,
) -> PersistenceResult<
    Option<(
        SidecarParticipantAuthorityCut,
        Vec<DidCoreId>,
        Option<arkret_wire::MlsGroupValue>,
        bool,
    )>,
> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let Some(cut) = in_connection(conn, realm, sidecar, controller).await? else {
            return Ok(None);
        };
        let (cut, effective, group, status) =
            access_for_cut(conn, realm, sidecar, device, cut, true).await?;
        Ok(Some((cut, effective, group, status.device && status.tree)))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Resolve the private controller stream floor for the complete owner Account at H.
pub(crate) async fn controller_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<arkret_wire::ReadableFloor>> {
    let Some(account) = caller.as_account_id() else {
        return Ok(None);
    };
    let owner = sql_query("SELECT s.controller_account_id,s.create_event_id FROM sidecar_current_states s \
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.commit_id=s.current_commit_id \
        AND c.stream_position=s.current_stream_position AND c.stream_ref=s.source_stream_ref \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.realm.create' AND e.envelope#>>'{payload,object,purpose}'='sidecar' \
        WHERE s.source_realm_id=$1 AND s.sidecar_id=$2 AND s.value->>'state'='active'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(sidecar.as_str())
        .get_result::<OwnerRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(owner) = owner else { return Ok(None) };
    if serde_json::from_value::<AccountId>(owner.controller_account_id)
        .map_err(PersistenceError::database)?
        != *account
    {
        return Ok(None);
    }
    if !crate::sidecar_access::is_owning_station_in_connection(conn, account).await? {
        return Ok(None);
    }
    let stream = StreamRef::Realm {
        realm_id: sidecar.clone(),
    };
    let first = crate::authority_commit::stream_page_in_connection(
        conn,
        &arkret_wire::StreamScanRequestBody {
            stream_ref: stream,
            direction: arkret_wire::StreamScanDirection::After(None),
            limit: 1,
        },
    )
    .await?;
    Ok(first
        .committed_events
        .as_slice()
        .first()
        .map(|first| arkret_wire::ReadableFloor {
            oldest_position: first.commit().stream_position,
            floor_commit_id: first.commit().commit_id.clone(),
            floor_reason: if first.commit().stream_position == 0 {
                arkret_wire::ReadableFloorReason::StreamStart
            } else {
                arkret_wire::ReadableFloorReason::HistoryAccessPolicy
            },
        }))
}

/// Hold the controller ownership stream before discovering its Agent PCRs.
pub(crate) async fn caller_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<arkret_wire::ReadableFloor>> {
    if let Some(floor) = controller_floor_in_connection(conn, realm, sidecar, caller).await? {
        return Ok(Some(floor));
    }
    let Some(account) = caller.as_account_id() else {
        return Ok(None);
    };
    let Some(cut) = crate::sidecar_access::cut_in_connection(conn, realm, sidecar).await? else {
        return Ok(None);
    };
    if account.station_id != cut.controller_account_id.station_id
        || !crate::sidecar_effective_access::effective_agents_in_connection(conn, &cut)
            .await?
            .contains(&account.principal_id)
    {
        return Ok(None);
    }
    crate::sidecar_membership_provenance::agent_floor_in_connection(conn, realm, sidecar, caller)
        .await
}

/// Preserve the ordinary effective interval, or prove the restricted public
/// material interval for a still pending desired recipient.
pub(crate) async fn public_material_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<arkret_wire::ReadableFloor>> {
    match caller_floor_in_connection(conn, realm, sidecar, caller).await? {
        Some(floor) => Ok(Some(floor)),
        None => handshake_floor_in_connection(conn, realm, sidecar, caller).await,
    }
}

/// A desired recipient must verify its accepted Add before it can consume
/// the Welcome. Only handshakes bound to this exact current authority cut
/// open this interval; ordinary content floors stay unchanged. Snapshot callers
/// may use it only for the public MLS current needed to verify the roster.
pub(crate) async fn handshake_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    caller: &ActorId,
) -> PersistenceResult<Option<arkret_wire::ReadableFloor>> {
    if let Some(floor) = controller_floor_in_connection(conn, realm, sidecar, caller).await? {
        return Ok(Some(floor));
    }
    let Some(cut) = crate::sidecar_access::cut_in_connection(conn, realm, sidecar).await? else {
        return Ok(None);
    };
    if !crate::sidecar_access::desired_participant(&cut, caller) {
        return Ok(None);
    }
    // Desired metadata is not a promise that this Agent has ever occupied a
    // Sidecar leaf. Do not require a remote G-issued floor for that known
    // absence, or block its otherwise valid parent Realm Snapshot.
    if !crate::sidecar_effective_access::accepted_tree_contains_actor_in_connection(
        conn, realm, sidecar, caller,
    )
    .await?
    {
        return Ok(None);
    }
    crate::sidecar_membership_provenance::agent_floor_in_connection(conn, realm, sidecar, caller)
        .await
}

/// Agent backup writers take the holder PCR before the producer advisory
/// lock. A private reply must use that order too, even though its full
/// participant cut is checked later. Ordinary Realms match no row.
pub(crate) async fn lock_reply_controller(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<()> {
    sql_query(
        "SELECT a.realm_id FROM sidecar_current_states s
         JOIN pcr_genesis_units g ON g.principal_id=s.controller_account_id->>'principal_id'
             AND g.station_id=s.controller_account_id->>'station_id'
         JOIN realm_authorities a ON a.realm_id=g.realm_id
         WHERE s.sidecar_id=$1 FOR SHARE OF a",
    )
    .bind::<Text, _>(realm.as_str())
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

/// H holds the controller ownership stream before discovering relevant Agent
/// PCRs. Only joined Agents are locked; unrelated provisioning does not become
/// a Sidecar dependency. Authority mutations hold these same source rows, so
/// the relevant inputs remain held through the enclosing Event transaction.
pub(crate) async fn locked_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
    Ok(locked_cut_with_time(conn, realm, sidecar, controller)
        .await?
        .0)
}

pub(crate) async fn locked_cut_with_time(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
) -> PersistenceResult<(
    Option<SidecarParticipantAuthorityCut>,
    arkret_canonical::Timestamp,
)> {
    locked_project(conn, realm, sidecar, controller).await
}

pub(crate) async fn locked_project(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    controller: &AccountId,
) -> PersistenceResult<(
    Option<SidecarParticipantAuthorityCut>,
    arkret_canonical::Timestamp,
)> {
    #[derive(QueryableByName)]
    struct RealmRow {
        #[diesel(sql_type = Text)]
        realm_id: String,
    }
    let pcr = sql_query("SELECT a.realm_id FROM realm_authorities a JOIN pcr_genesis_units g ON g.realm_id=a.realm_id \
        WHERE g.principal_id=$1 AND g.station_id=$2 FOR SHARE OF a")
        .bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
        .get_result::<RealmRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(pcr) = pcr else {
        return Err(invalid(
            "Sidecar controller ownership authority is not held here",
        ));
    };
    // Human membership writers lock the project and PCR in RealmId order.
    // Private delivery can enter with the PCR already held. Never wait in
    // reverse order: fail the whole cut and let the reader retry it.
    let holder = RealmId::new(pcr.realm_id.clone()).map_err(PersistenceError::database)?;
    let project_lock = if realm < &holder {
        "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR SHARE NOWAIT"
    } else {
        "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR SHARE"
    };
    sql_query(project_lock)
        .bind::<Text, _>(realm.as_str())
        .load::<RealmRow>(&mut *conn)
        .await
        .map_err(|error| {
            PersistenceError::Conflict(format!(
                "temporarily_unavailable: Sidecar project authority lock unavailable: {error}"
            ))
        })?;
    // A concurrent allocation can already hold the target Agent PCR while
    // acquiring the controller cut. Never retain a partial set of readers.
    sql_query("SELECT a.realm_id FROM realm_authorities a JOIN agent_provisioning_current_states p
        ON a.realm_id=p.value->>'principal_control_realm_id'
        JOIN member_state_current_states m ON m.realm_id=$2 AND m.membership='join'
            JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.member.state'
            AND e.envelope->'payload'->'member_actor_id'->'account_id'=jsonb_build_object('principal_id',p.agent_id,'station_id',$3::text)
        WHERE p.realm_id=$1 ORDER BY a.realm_id FOR SHARE OF a NOWAIT")
        .bind::<Text, _>(&pcr.realm_id)
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(controller.station_id.as_str())
        .load::<RealmRow>(&mut *conn).await.map_err(|error| PersistenceError::Conflict(format!(
            "temporarily_unavailable: Sidecar Agent authority lock unavailable: {error}"
        )))?;
    crate::project_head::require_current(conn, realm, &controller.station_id).await?;
    let at = arkret_canonical::Timestamp::now();
    let cut = in_connection_for_state(conn, realm, sidecar, controller, true, at).await?;
    Ok((cut, at))
}

/// Recheck native Sidecar membership at the locked Home Station cut.
pub(crate) async fn validate_mls_binding_in_connection(
    conn: &mut AsyncPgConnection,
    binding: &arkret_models_crypto::MlsGovernanceBindingPayload,
    controller: &AccountId,
) -> PersistenceResult<SidecarParticipantAuthorityCut> {
    let private_id =
        crate::sidecar_authority_cut::private_id(conn, binding.effective_scope()).await?;
    let Some(sidecar_id) = private_id.as_ref() else {
        return Err(invalid(
            "Sidecar authority verifier requires a native Sidecar scope",
        ));
    };
    let realm_id = &source_project(conn, sidecar_id).await?;
    let cut = locked_in_connection(conn, realm_id, sidecar_id, controller)
        .await?
        .ok_or_else(|| {
            PersistenceError::Conflict(format!(
                "{}: Sidecar controller authority is not current",
                coland_storage::ConflictCode::CapabilityDenied
            ))
        })?;
    binding.validate().map_err(PersistenceError::database)?;
    Ok(cut)
}

/// H validates the selected private endpoints and their original claims before accepting the native
/// transition.
pub(crate) async fn mls_authoring_is_current(
    pool: &PgPool,
    event: &arkret_wire::Event,
    actors: &std::collections::BTreeSet<ActorId>,
    endpoints: &[(AccountId, arkret_wire::EndpointId, EventId)],
) -> PersistenceResult<bool> {
    use arkret_event_draft::EventPayloadExt as _;

    if actors.is_empty() {
        return Ok(false);
    }
    let binding = match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            event
                .as_mls_genesis()
                .map_err(PersistenceError::database)?
                .governance_binding
        }
        arkret_wire::EventKind::MlsCommit => event
            .as_mls_commit()
            .map_err(PersistenceError::database)?
            .governance_binding()
            .clone(),
        _ => return Ok(false),
    };
    if binding.effective_scope() != &event.scope_ref {
        return Ok(false);
    }
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let Some(ref sidecar_id) = private_id(conn, &event.scope_ref).await? else {
            return Ok(false);
        };
        let realm_id = &source_project(conn, sidecar_id).await?;
        let Some(controller) =
            crate::sidecar_access::controller_account_in_connection(conn, realm_id, sidecar_id)
                .await?
        else {
            return Ok(false);
        };
        if !crate::sidecar_access::is_owning_station_in_connection(conn, &controller).await? {
            return Ok(false);
        }
        let cut = if actors.len() == 1
            && actors.contains(&ActorId::account(controller.clone()))
            && event.kind == arkret_wire::EventKind::MlsCommit
            && event.actor_id.as_account_id() == Some(&controller)
        {
            crate::sidecar_membership_provenance::owner_only_snapshot(
                conn,
                realm_id,
                sidecar_id,
                &controller,
            )
            .await?
        } else {
            let Some(cut) = in_connection(conn, realm_id, sidecar_id, &controller).await? else {
                return Ok(false);
            };
            cut
        };
        if !crate::sidecar_access::desired_participant(&cut, &event.actor_id)
            || actors
                .iter()
                .any(|actor| !crate::sidecar_access::desired_participant(&cut, actor))
        {
            return Ok(false);
        }
        for (account, endpoint, authorization) in endpoints {
            let actor = ActorId::account(account.clone());
            if !actors.contains(&actor) || !crate::sidecar_access::desired_participant(&cut, &actor)
            {
                return Ok(false);
            }
            if !crate::sidecar_mls_readiness::endpoint_current_in_connection(
                conn,
                account,
                endpoint,
                authorization,
            )
            .await?
            {
                // An owner adding another device has already presented the
                // exact claim. Losing that device's authority is a refusal,
                // distinct from a stale group head or participant set.
                if event.kind == arkret_wire::EventKind::MlsCommit
                    && event.actor_id.as_account_id() == Some(&controller)
                    && account == &controller
                    && matches!(endpoint, arkret_wire::EndpointId::Device { .. })
                {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: Sidecar device authorization changed",
                        coland_storage::ConflictCode::CapabilityDenied
                    ))
                    .into());
                }
                return Ok(false);
            }
        }
        Ok(true)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

async fn access_for_cut(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    device: &arkret_wire::DeviceId,
    cut: SidecarParticipantAuthorityCut,
    active: bool,
) -> PersistenceResult<(
    SidecarParticipantAuthorityCut,
    Vec<DidCoreId>,
    Option<arkret_wire::MlsGroupValue>,
    crate::sidecar_mls_readiness::ControllerReadiness,
)> {
    if &cut.source_realm_id != realm || &cut.realm_id != sidecar {
        return Err(PersistenceError::Conflict(
            "capability_denied: private access cut changed".into(),
        ));
    }
    let effective = if active {
        crate::sidecar_effective_access::effective_agents_in_connection(conn, &cut).await?
    } else {
        Vec::new()
    };
    #[derive(QueryableByName)]
    struct GroupValue {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
    };
    let key = crate::mls_group_current_states::scope_key(&scope)?;
    let group = sql_query("SELECT g.value FROM mls_group_current_states g JOIN stream_commits c ON c.stream_ref=g.value->'effective_scope' \
            AND c.commit_id=g.current_commit_id AND c.stream_position=g.current_stream_position \
            JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE g.scope_key=$1")
            .bind::<Text,_>(key).get_result::<GroupValue>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .map(|row| serde_json::from_value(row.value).map_err(PersistenceError::database)).transpose()?;
    let readiness = match &group {
        Some(group) => {
            crate::sidecar_mls_readiness::controller_readiness(conn, &cut, group, device).await?
        }
        None => Default::default(),
    };
    Ok((cut, effective, group, readiness))
}

async fn binding_is_current(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    group: &arkret_wire::MlsGroupValue,
) -> PersistenceResult<bool> {
    let row = sql_query(
        "SELECT e.envelope->'payload'->'governance_binding' AS payload FROM canonical_events e
            JOIN stream_commits c ON c.event_pk=e.pk
            WHERE e.id=$1 AND c.stream_ref=$2 AND e.state='committed'",
    )
    .bind::<diesel::sql_types::Binary, _>(group.current_mls_commit_event_ref.token_bytes().to_vec())
    .bind::<Jsonb, _>(serde_json::json!(StreamRef::Realm {
        realm_id: cut.realm_id.clone()
    }))
    .get_result::<crate::JsonPayloadRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let binding: arkret_models_crypto::MlsGovernanceBindingPayload =
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    Ok(binding.effective_scope() == &group.effective_scope
        && binding.key_access_revision() == group.covered_key_access_revision
        && group.current_key_access_revision == group.covered_key_access_revision)
}

/// Use the same snapshot as the controller's participant cut. A missing
/// committed body must never turn an unknown permission into a first write.
async fn current_permissions(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
) -> PersistenceResult<Option<Vec<arkret_models_collaboration::sidecar::SidecarCurrentPermission>>>
{
    use arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload;
    use arkret_models_collaboration::sidecar::SidecarCurrentPermission;
    #[derive(QueryableByName)]
    struct PermissionRow {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let stream = StreamRef::Realm {
        realm_id: cut.realm_id.clone(),
    };
    let admissions = cut
        .desired_agents
        .iter()
        .map(|agent| {
            serde_json::json!({
                "agent_account_id":agent.agent_account_id,
                "controller_join_event_id":cut.controller_join_event_ref,
                "agent_join_event_id":agent.agent_join_event_ref,
                "admission_generation":agent.admission_generation.to_string()
            })
        })
        .collect::<Vec<_>>();
    let row = sql_query(
        "SELECT COALESCE(jsonb_agg(latest.permission),'[]'::jsonb) AS value
         FROM jsonb_array_elements($2) AS admission(coordinates)
         CROSS JOIN LATERAL (
             SELECT jsonb_build_object('commit_id',c.commit_id,'payload',e.envelope->'payload',
                                       'actor_id',e.envelope->'actor_id') AS permission
             FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
             WHERE c.stream_ref=$1 AND e.kind='ak.sidecar.permission.set'
               AND e.envelope->'payload' @> admission.coordinates
             ORDER BY c.stream_position DESC LIMIT 1
         ) latest
         HAVING (SELECT COUNT(*) = MAX(c.stream_position)+1 AND
                        COUNT(*) = COUNT(*) FILTER (WHERE e.state='committed')
                 FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
                 WHERE c.stream_ref=$1)",
    )
    .bind::<Jsonb, _>(serde_json::json!(stream))
    .bind::<Jsonb, _>(Value::Array(admissions))
    .get_result::<PermissionRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let mut entries = Vec::new();
    let owner = serde_json::json!(ActorId::account(cut.controller_account_id.clone()));
    for value in row
        .value
        .as_array()
        .ok_or_else(|| invalid("invalid permission projection"))?
    {
        let Ok(payload) =
            serde_json::from_value::<SidecarPermissionSetPayload>(value["payload"].clone())
        else {
            return Ok(None);
        };
        let Ok(permission_commit_id) =
            serde_json::from_value::<arkret_wire::StreamCommitId>(value["commit_id"].clone())
        else {
            return Ok(None);
        };
        if value["actor_id"] != owner || payload.validate().is_err() {
            return Ok(None);
        }
        let key = arkret_canonical::canonical_json_bytes(&payload.agent_account_id)
            .map_err(PersistenceError::database)?;
        entries.push((
            (key, payload.admission_generation),
            SidecarCurrentPermission {
                agent_account_id: payload.agent_account_id,
                controller_join_event_id: payload.controller_join_event_id,
                agent_join_event_id: payload.agent_join_event_id,
                admission_generation: payload.admission_generation,
                permission_commit_id: Some(permission_commit_id),
                reply_allowed: payload.reply_allowed,
                call_initiate_allowed: payload.call_initiate_allowed,
                allowed_call_media: payload.allowed_call_media,
                recording_allowed: payload.recording_allowed,
                transcription_allowed: payload.transcription_allowed,
            },
        ));
    }
    for agent in &cut.desired_agents {
        if entries.iter().any(|(_, row)| {
            row.agent_account_id == agent.agent_account_id
                && row.admission_generation == agent.admission_generation
        }) {
            continue;
        }
        let controller_join_event_id = cut.controller_join_event_ref.clone();
        let key = arkret_canonical::canonical_json_bytes(&agent.agent_account_id)
            .map_err(PersistenceError::database)?;
        entries.push((
            (key, agent.admission_generation),
            SidecarCurrentPermission {
                agent_account_id: agent.agent_account_id.clone(),
                controller_join_event_id,
                agent_join_event_id: agent.agent_join_event_ref.clone(),
                admission_generation: agent.admission_generation,
                permission_commit_id: None,
                reply_allowed: false,
                call_initiate_allowed: false,
                allowed_call_media:
                    arkret_models_collaboration::call_invitation::CallInvitationMedia {
                        audio: false,
                        video: false,
                        screen: false,
                    },
                recording_allowed: false,
                transcription_allowed: false,
            },
        ));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(entries.into_iter().map(|(_, entry)| entry).collect()))
}

/// Freeze every displayed list member and its accepted readiness in one MVCC cut.
pub(crate) async fn list_views(
    pool: &PgPool,
    controller: &AccountId,
    realm: Option<&RealmId>,
    device: &arkret_wire::DeviceId,
) -> PersistenceResult<Vec<arkret_models_collaboration::agent_operations::SidecarView>> {
    use arkret_models_collaboration::agent_operations::SidecarView;
    use arkret_models_collaboration::sidecar::*;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *conn).await?;
        #[derive(QueryableByName)]
        struct Row { #[diesel(sql_type = Jsonb)] value: Value }
        let rows = sql_query("SELECT jsonb_build_object('sidecar',s.value,'main',m.envelope->'event_id') AS value FROM sidecar_current_states s JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position AND c.stream_ref=s.source_stream_ref JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' JOIN stream_commits mc ON mc.stream_ref=s.source_stream_ref AND mc.stream_position=1 JOIN canonical_events m ON m.pk=mc.event_pk AND m.state='committed' AND m.kind='ak.strand.create' WHERE s.controller_account_id=$1 AND ($2 IS NULL OR s.source_realm_id=$2) ORDER BY s.sidecar_id COLLATE \"C\"")
            .bind::<Jsonb,_>(serde_json::json!(controller)).bind::<diesel::sql_types::Nullable<Text>,_>(realm.map(RealmId::as_str)).load::<Row>(&mut *conn).await?;
        let mut views = Vec::with_capacity(rows.len());
        for row in rows {
            let sidecar: Sidecar = serde_json::from_value(row.value["sidecar"].clone()).map_err(PersistenceError::database)?;
            let at = arkret_canonical::Timestamp::now();
            let project_cut=in_connection_for_state(conn,&sidecar.source_realm_id,&sidecar.id,controller,false,at).await?;
            let joined=project_cut.is_some();
            let cut=match project_cut {
                Some(cut)=>cut,
                None=>crate::sidecar_membership_provenance::owner_only_snapshot(conn,&sidecar.source_realm_id,&sidecar.id,controller).await?,
            };
            let fresh=joined && match crate::project_head::require_current(conn,&sidecar.source_realm_id,&controller.station_id).await {
                Ok(())=>true,Err(PersistenceError::Conflict(_))=>false,Err(error)=>return Err(error.into()),
            };
            let active=sidecar.state==SidecarState::Active;
            let (cut, _, group, status) = access_for_cut(conn,&sidecar.source_realm_id,&sidecar.id,device,cut,fresh && active).await?;
            let ready = status.device;
            let group=group.ok_or_else(||invalid("missing private MLS genesis"))?;
            let current=status.tree && binding_is_current(conn,&cut,&group).await?;
            let effective_endpoints=if fresh && active && current {
                crate::sidecar_effective_access::controller_send_endpoints(conn,&cut).await?
            } else {Vec::new()};
            let access_readiness=if !active {SidecarAccessReadiness::Failed}
                else if !current || !fresh { SidecarAccessReadiness::EpochUpdateRequired }
                else if !ready {SidecarAccessReadiness::KeyMaterialPending}
                else {SidecarAccessReadiness::Ready};
            let mls_context=SidecarMlsContext {
                mls_group_id:group.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?,
                epoch:group.epoch,genesis_event_ref:group.genesis_event_ref,
                current_controller_device_ready:ready,
            };
            let main:arkret_wire::EventId=serde_json::from_value(row.value["main"].clone()).map_err(PersistenceError::database)?;
            let current_permissions = if fresh && sidecar.state == SidecarState::Active {
                current_permissions(conn, &cut).await?
            } else { None };
            let view=SidecarView {
                current_permissions,
                main_strand_id: arkret_wire::StrandId::from_event_id(&main),
                sidecar, access_readiness, mls_context,
                effective_endpoints,
            };
            view.validate().map_err(PersistenceError::database)?;
            views.push(view);
        }
        Ok(views)
    }).await.map_err(PgTransactionError::into_persistence)
}

//! Publication guard for the optional own-Agent membership projection.
use super::*;

struct MembershipGuard {
    held: Box<DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
    actor: ActorId,
    targets: Vec<arkret_wire::WireResourceSelector>,
    constraints: Vec<arkret_models_kernel::governance::grant_constraint::GrantConstraint>,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for MembershipGuard {
    fn permits_handoff(&self) -> bool {
        let at = arkret_canonical::Timestamp::now();
        at < self.expires_at
            && self.targets.iter().all(|target| {
                let op = coland_storage::AuthorizationOperation {
                    actor: &self.actor,
                    target,
                    facts: &coland_storage::OperationFacts::default(),
                    at,
                    actions: &[arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1],
                };
                matches!(
                    arkret_policy::grant_evaluation::evaluate_constraint_ceiling(
                        &op,
                        &self.constraints
                    ),
                    arkret_policy::grant_evaluation::GrantEvaluation::Allowed(_)
                )
            })
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

pub(super) async fn acquire(
    mut held: Box<DeliveryGuard>,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
    items: &[arkret_models_collaboration::sync_frames::demand_sync::AccountRealmView],
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    use arkret_models_collaboration::events_payloads::agent::{
        AgentKeyAuthorizePayload, AgentKeyScopeResourceKind,
    };
    const OP: &str = arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1;
    let denied = || unavailable("Agent membership subscription is unavailable");
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let evidence = input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(denied)?;
    let (scopes, details) = input.agent_session_scope.as_ref().ok_or_else(denied)?;
    if &account.station_id != station
        || account.principal_id != endpoint.agent_id
        || details.agent_key_authorization_ref != endpoint.authorization_ref.event_id
        || details.controller_principal_id
            != evidence.accepted_binding().controller_account.principal_id
        || !scopes.iter().any(|scope| scope == OP)
    {
        return Err(denied());
    }
    let actor = ActorId::account(account.clone());
    for hint in &input.sidecar_admissions {
        if crate::sidecar_access::admission(held.connection(), account, &hint.realm_id, true)
            .await?
            .as_ref()
            != Some(hint)
        {
            return Err(denied());
        }
    }
    let mut targets = lock_membership_targets(
        held.connection(),
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
        &actor,
        items,
    )
    .await?;
    if targets.is_empty() || !input.sidecar_admissions.is_empty() {
        targets.push(
            serde_json::from_value(serde_json::json!({"kind":"actor","actor_id":actor}))
                .map_err(PersistenceError::database)?,
        );
    }
    Box::pin(
        crate::authority_commit::check_agent_endpoint_current_in_connection(
            held.connection(),
            &endpoint.pcr_realm_id,
            &endpoint.agent_id,
            &endpoint.authorization_ref,
            &endpoint.verification_method,
            arkret_canonical::Timestamp::now(),
        ),
    )
    .await?;
    let source = crate::committed_disclosure::accepted_full_event_in_connection(
        held.connection(),
        &endpoint.authorization_ref.event_id,
    )
    .await?
    .ok_or_else(denied)?;
    let key: AgentKeyAuthorizePayload = serde_json::from_value(
        serde_json::to_value(&source.event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let provision = Box::pin(authorizing_key_scope_in_connection(
        held.connection(),
        endpoint,
        evidence,
        station,
    ))
    .await?;
    let mut constraints = Vec::new();
    for ceiling in [&provision, &key.agent_key_scope] {
        if !ceiling.actions.iter().any(|a| a == OP)
            || !ceiling.resources.iter().any(|r| {
                r.service_id.as_ref().is_none_or(|id| id == station)
                    && match r.kind {
                        AgentKeyScopeResourceKind::Operation => r.operation.as_deref() == Some(OP),
                        AgentKeyScopeResourceKind::Service => {
                            r.service_id.as_ref() == Some(station)
                                && r.operation
                                    .as_deref()
                                    .is_none_or(|operation| operation == OP)
                        }
                        _ => false,
                    }
                    && r.realm_id.is_none()
                    && r.schema_ref.is_none()
                    && r.resource_ref.is_none()
            })
        {
            return Err(denied());
        }
        constraints.extend(ceiling.constraints.iter().cloned());
    }
    let credential_expiry = input.credential_expires_at.ok_or_else(denied)?;
    let guard = MembershipGuard {
        held,
        expires_at: key
            .expires_at
            .map_or(credential_expiry, |end| end.min(credential_expiry)),
        actor,
        targets,
        constraints,
    };
    if !guard.permits_handoff() {
        return Err(denied());
    }
    Ok(Some(Box::new(guard)))
}

/// The message writer holds the Agent producer lock before checking membership
/// FOR UPDATE. Take that same lock before either projection row, including for
/// an empty list. Hold the entire cut through endpoint validation and handoff.
async fn lock_membership_targets(
    conn: &mut AsyncPgConnection,
    pcr: &arkret_wire::RealmId,
    agent: &DidCoreId,
    actor: &ActorId,
    items: &[arkret_models_collaboration::sync_frames::demand_sync::AccountRealmView],
) -> PersistenceResult<Vec<arkret_wire::WireResourceSelector>> {
    use arkret_models_collaboration::sync_frames::demand_sync::RealmListMembership;
    let denied = || unavailable("Agent membership subscription is unavailable");
    Box::pin(crate::agent_current_states::lock_agent_producer_current(
        conn, pcr, agent,
    ))
    .await?;
    let actor_key = actor.canonical_key().map_err(PersistenceError::database)?;
    let mut targets = Vec::new();
    for item in items {
        if item.membership != RealmListMembership::Join
            || item.title.is_some()
            || item.default_strand_id.is_some()
            || item.revision != item.activity_position
        {
            return Err(denied());
        }
        // Both accepted current and its exact projected revision must survive
        // until the HTTP/WS writer releases this transaction at handoff.
        let live = sql_query("SELECT TRUE AS present FROM account_summary_current c
            JOIN account_summary_versions v ON v.actor_key=c.actor_key AND v.realm_id=c.realm_id AND v.revision=c.revision
            JOIN member_state_current_states m ON m.member_id=c.actor_key AND m.realm_id=c.realm_id
            WHERE c.actor_key=$1 AND c.realm_id=$2 AND c.agent_membership_only AND c.available
              AND c.membership='join' AND m.membership='join' AND v.activity_position=$3 FOR SHARE OF m,c")
            .bind::<Text,_>(&actor_key).bind::<Text,_>(item.realm_id.as_str())
            .bind::<diesel::sql_types::BigInt,_>(i64::try_from(item.revision).map_err(PersistenceError::database)?)
            .get_result::<crate::ExistsRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        if live.is_none() {
            return Err(denied());
        }
        targets.push(arkret_wire::WireResourceSelector::realm(
            item.realm_id.clone(),
        ));
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::sync_frames::demand_sync::{
        AccountRealmView, RealmListMembership,
    };
    use arkret_wire::{EventId, RealmId};
    use diesel::sql_types::{Bool, Integer};

    use super::*;

    #[derive(QueryableByName)]
    struct Backend {
        #[diesel(sql_type = Integer)]
        pid: i32,
    }

    #[derive(QueryableByName)]
    struct Waiting {
        #[diesel(sql_type = Bool)]
        on_producer: bool,
        #[diesel(sql_type = Bool)]
        has_rows: bool,
    }

    #[tokio::test]
    async fn membership_delivery_waits_for_producer_before_locking_projection_rows() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = crate::db::build_pool(
            database.url(),
            crate::db::PoolTuning {
                max_size: Some(4),
                delivery_max_concurrent: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        let mut writer = DeliveryGuard::begin(&pool).await.unwrap();
        let mut reader = DeliveryGuard::begin(&pool).await.unwrap();
        let agent = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let actor = ActorId::account(AccountId::new(agent.clone(), station));
        let realm = |byte| {
            RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [byte; 32],
            ))
        };
        let pcr = realm(1);
        let items = [AccountRealmView {
            realm_id: realm(2),
            revision: 1,
            activity_position: 1,
            membership: RealmListMembership::Join,
            title: None,
            default_strand_id: None,
        }];
        crate::agent_current_states::lock_agent_producer_current(writer.connection(), &pcr, &agent)
            .await
            .unwrap();
        let pid = sql_query("SELECT pg_backend_pid() AS pid")
            .get_result::<Backend>(reader.connection())
            .await
            .unwrap()
            .pid;

        let watch = async {
            loop {
                let state = sql_query("SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS on_producer,
                    EXISTS (SELECT FROM pg_locks WHERE pid=$1 AND granted AND relation IN
                    ('member_state_current_states'::regclass, 'account_summary_current'::regclass)) AS has_rows")
                    .bind::<Integer,_>(pid).get_result::<Waiting>(writer.connection()).await.unwrap();
                assert!(
                    !state.has_rows,
                    "membership was locked ahead of the producer"
                );
                if state.on_producer {
                    break;
                }
                tokio::task::yield_now().await;
            }
            writer.finish().await.unwrap();
        };
        let read = lock_membership_targets(reader.connection(), &pcr, &agent, &actor, &items);
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(read, watch)
        })
        .await
        .expect("the reader must wait on the writer and resume after release");
        // After the writer releases its lock the missing projection still fails closed.
        assert!(matches!(result, Err(PersistenceError::Conflict(reason))
            if reason.contains("Agent membership subscription is unavailable")));
        reader.finish().await.unwrap();
    }
}

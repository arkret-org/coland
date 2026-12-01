//! A credential-bound runtime can observe only its own replacement episode.
use arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResourceKind;
use arkret_models_collaboration::governance::grant_constraint::GrantConstraint;
use arkret_models_crypto::ContentRecoveryPreparation;
use arkret_wire::{ActorId, BlobRef, EventId, ServiceOperationId, WireResourceSelector};
use chrono::{DateTime, Utc};
use coland_storage::{
    AccountContentDeliveryGuard, AccountContentDeliveryInput, HumanPcrHistoryRead,
    PersistenceResult,
};

use super::super::{content_recovery_preparation as episodes, recovery_inventory};
use super::{endpoint, receipt, unavailable};
use crate::account_content_delivery::DeliveryGuard;

struct Scope {
    actor: ActorId,
    target: WireResourceSelector,
    operation: &'static str,
    constraints: Vec<GrantConstraint>,
}
impl Scope {
    fn permits(&self, now: DateTime<Utc>) -> bool {
        let facts = coland_storage::OperationFacts::default();
        let operation = coland_storage::AuthorizationOperation {
            actor: &self.actor,
            target: &self.target,
            facts: &facts,
            at: now,
            actions: &[self.operation],
        };
        matches!(
            arkret_policy::grant_evaluation::evaluate_constraint_ceiling(
                &operation,
                &self.constraints
            ),
            arkret_policy::grant_evaluation::GrantEvaluation::Allowed(_)
        )
    }
    fn guard<T>(self, read: HumanPcrHistoryRead<T>) -> HumanPcrHistoryRead<T> {
        match read {
            HumanPcrHistoryRead::Ready { value, guard } => HumanPcrHistoryRead::Ready {
                value,
                guard: Box::new(RuntimeGuard { guard, scope: self }),
            },
            other => other,
        }
    }
}
struct RuntimeGuard {
    guard: Box<dyn AccountContentDeliveryGuard>,
    scope: Scope,
}
#[async_trait::async_trait]
impl AccountContentDeliveryGuard for RuntimeGuard {
    fn permits_handoff(&self) -> bool {
        self.guard.permits_handoff() && self.scope.permits(Utc::now())
    }
    async fn prepare_handoff(&mut self) -> bool {
        self.guard.prepare_handoff().await && self.scope.permits(Utc::now())
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.guard.finish().await
    }
}

struct QualifiedRuntime {
    held: Box<DeliveryGuard>,
    expires: DateTime<Utc>,
    endpoint: arkret_models_crypto::ContentEndpoint,
    scope: Scope,
}

async fn qualify_runtime(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    authorization: &EventId,
    operation: &'static str,
) -> PersistenceResult<Option<QualifiedRuntime>> {
    let (Some(runtime), Some(evidence), Some((actions, details)), Some(expiry)) = (
        &input.agent_endpoint,
        &input.qualified_agent_scope_evidence,
        &input.agent_session_scope,
        input.credential_expires_at,
    ) else {
        tracing::debug!("Agent recovery read lacks bound runtime evidence");
        return Ok(None);
    };
    let owner = &evidence.accepted_binding().controller_account;
    let now = Utc::now();
    if &runtime.authorization_ref.event_id != authorization
        || details.agent_key_authorization_ref != *authorization
        || expiry <= now
        || owner.principal_id != details.controller_principal_id
        || owner.principal_id == runtime.agent_id
        || !actions.iter().any(|op| op == operation)
        || [&details.realm_ids, &details.resources.realm_ids]
            .iter()
            .any(|ids| !ids.is_empty() && !ids.contains(&runtime.pcr_realm_id))
        || !details.strand_ids.is_empty()
        || !details.resources.strand_ids.is_empty()
        || details
            .constraints
            .allowed_strand_ids
            .as_ref()
            .is_some_and(|ids| !ids.is_empty())
        || !details.constraints.allowed_tracks.is_empty()
        || !details.constraints.allowed_data_labels.is_empty()
        || (!details.constraints.allowed_endpoints.is_empty()
            && !details
                .constraints
                .allowed_endpoints
                .iter()
                .any(|op| op == operation))
    {
        tracing::debug!("Agent recovery read outside the current session scope");
        return Ok(None);
    }
    let mut held = DeliveryGuard::begin(pool).await?;
    let conn = held.connection();
    if !crate::sidecar_access::is_owning_station_in_connection(conn, owner).await?
        || !crate::pcr_private_authority::is_active_human_account(conn, owner).await?
    {
        tracing::debug!("Agent recovery controller unavailable at this Station");
        held.finish().await?;
        return Ok(None);
    }
    crate::agent_current_states::lock_agent_producer_current(
        conn,
        &runtime.pcr_realm_id,
        &runtime.agent_id,
    )
    .await?;
    let cut = &runtime.authorization_ref;
    let (event, commit) =
        super::super::content_recovery_source::original(conn, authorization, &runtime.pcr_realm_id)
            .await?;
    let (replacement, _) = endpoint(&event)?;
    let key =
        arkret_event_draft::EventPayloadExt::as_agent_key_authorize(&event).map_err(unavailable)?;
    if key.agent_id != runtime.agent_id
        || key.accountable_principal_id != owner.principal_id
        || key.verification_method != runtime.verification_method
        || cut.commit_id != commit.commit_id
        || cut.stream_ref != commit.stream_ref
        || cut.stream_position != commit.stream_position
        || replacement
            .actor_id
            .as_account_id()
            .is_none_or(|a| a.station_id != owner.station_id)
    {
        return Err(unavailable(
            "credential differs from accepted pairing authorization",
        ));
    }
    if receipt(conn, &event).await?.as_deref() != Some("active")
        || !super::live(conn, &event).await?
    {
        tracing::debug!("Agent recovery authorization is no longer active");
        held.finish().await?;
        return Ok(None);
    }
    crate::authority_commit::check_agent_endpoint_current_in_connection(
        conn,
        &runtime.pcr_realm_id,
        &runtime.agent_id,
        cut,
        &runtime.verification_method,
        now,
    )
    .await?;
    let provision = crate::account_content_delivery::provision_scope_in_connection(
        conn,
        runtime,
        evidence,
        &owner.station_id,
    )
    .await?;
    let mut scope = Scope {
        actor: replacement.actor_id.clone(),
        target: WireResourceSelector::realm(runtime.pcr_realm_id.clone()),
        operation,
        constraints: Vec::new(),
    };
    for ceiling in [&key.agent_key_scope, &provision] {
        if !ceiling.actions.iter().any(|op| op == operation)
            || !ceiling.resources.iter().any(|r| {
                r.service_id
                    .as_ref()
                    .is_none_or(|id| id == &owner.station_id)
                    && r.realm_id
                        .as_ref()
                        .is_none_or(|id| id == &runtime.pcr_realm_id)
                    && r.schema_ref.is_none()
                    && r.resource_ref.is_none()
                    && match r.kind {
                        AgentKeyScopeResourceKind::Operation => {
                            r.operation.as_deref() == Some(operation)
                        }
                        AgentKeyScopeResourceKind::Service => {
                            r.service_id.as_ref() == Some(&owner.station_id)
                                && r.operation.as_deref().is_none_or(|op| op == operation)
                        }
                        _ => false,
                    }
            })
        {
            tracing::debug!("Agent recovery read outside the accepted operation or resource scope");
            held.finish().await?;
            return Ok(None);
        }
        scope
            .constraints
            .extend(ceiling.constraints.iter().cloned());
    }
    if !scope.permits(now) {
        tracing::debug!("Agent recovery read refused by a scope constraint");
        held.finish().await?;
        return Ok(None);
    }
    Ok(Some(QualifiedRuntime {
        held,
        expires: key.expires_at.map_or(expiry, |e| e.min(expiry)),
        endpoint: replacement,
        scope,
    }))
}

async fn qualify(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    authorization: &EventId,
    operation: &'static str,
) -> PersistenceResult<Option<(episodes::EpisodeRead, Scope)>> {
    let Some(runtime) = qualify_runtime(pool, input, authorization, operation).await? else {
        return Ok(None);
    };
    let cut = &input
        .agent_endpoint
        .as_ref()
        .ok_or_else(|| unavailable("missing endpoint"))?
        .authorization_ref;
    let read = episodes::read_bound(
        runtime.held,
        runtime.expires,
        authorization,
        &runtime.endpoint,
        cut,
        true,
    )
    .await?;
    Ok(Some((read, runtime.scope)))
}

pub(crate) async fn runtime_backup_catalog(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    agent: &arkret_wire::AccountId,
    query: &coland_storage::KeyBackupListQuery,
) -> PersistenceResult<coland_storage::AgentKeyBackupListPage> {
    let denied = || unavailable("Agent backup catalog unavailable");
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let binding = input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(denied)?
        .accepted_binding();
    let owner = &binding.controller_account;
    if agent.principal_id != endpoint.agent_id || agent.station_id != owner.station_id {
        return Err(denied());
    }
    let mut runtime = qualify_runtime(
        pool,
        input,
        &endpoint.authorization_ref.event_id,
        ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
    )
    .await?
    .ok_or_else(denied)?;
    let custody = crate::pcr_history_read::custody::resolve(
        runtime.held.connection(),
        owner,
        &endpoint.pcr_realm_id,
    )
    .await?
    .filter(|c| &c.agent == agent && c.provision == binding.provision_ref.event_id)
    .ok_or_else(denied)?;
    let mut page = crate::key_backup::agent_catalog_page(
        runtime.held,
        agent,
        &endpoint.pcr_realm_id,
        &custody.provision,
        runtime.expires.min(custody.expires),
        query,
    )
    .await?;
    page.guard = Box::new(RuntimeGuard {
        guard: page.guard,
        scope: runtime.scope,
    });
    Ok(page)
}

pub(in super::super) async fn preparation(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    authorization: &EventId,
) -> PersistenceResult<HumanPcrHistoryRead<ContentRecoveryPreparation>> {
    let Some((read, scope)) = qualify(
        pool,
        input,
        authorization,
        ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
    )
    .await?
    else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    Ok(scope.guard(episodes::preparation_result(read)))
}
pub(in super::super) async fn inventory(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    authorization: &EventId,
    reference: &BlobRef,
    head: bool,
) -> PersistenceResult<HumanPcrHistoryRead<Vec<u8>>> {
    let operation = if head {
        ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1
    } else {
        ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1
    };
    let Some((read, scope)) = qualify(pool, input, authorization, operation).await? else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    Ok(scope.guard(recovery_inventory::read_qualified(read, authorization, reference).await?))
}

/// The newly paired runtime has no leaf yet. Only the public MLS state at the
/// exact predecessor in its own verified private inventory may be delivered.
pub(in super::super) async fn group_material(
    pool: &crate::PgPool,
    input: &AccountContentDeliveryInput,
    request: &arkret_models_collaboration::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
) -> PersistenceResult<HumanPcrHistoryRead<coland_storage::MlsMemberGroupStateMaterialRead>> {
    use coland_storage::MlsMemberGroupStateMaterialRead as Material;
    let Some(endpoint) = input.agent_endpoint.as_ref() else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if request.effective_scope != arkret_wire::ScopeRef::realm(endpoint.pcr_realm_id.clone())
        || request.realm_id != endpoint.pcr_realm_id
    {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    let authorization = &endpoint.authorization_ref.event_id;
    let Some((episodes::EpisodeRead::Qualified(mut episode), scope)) = qualify(
        pool,
        input,
        authorization,
        ServiceOperationId::SELF_MLS_READ_GROUP_STATE_MATERIAL_V1,
    )
    .await?
    else {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let value =
        match recovery_inventory::verified_episode_inventory(&mut episode, authorization).await? {
            Some((_, inv, _))
                if inv.actor_id == request.caller_actor_id
                    && inv.entries.iter().any(|entry| {
                        entry.effective_scope == request.effective_scope
                            && entry.epoch == request.target_epoch
                            && entry.epoch == request.epoch
                            && entry.base_group_state_ref == request.target_commit_event_ref
                            && entry.base_group_state_ref == request.group_state_event_id
                            && entry.old_leaves.iter().any(|leaf| {
                                leaf.endpoint.actor_id == inv.actor_id
                                    && leaf.endpoint.authorization_event_ref != *authorization
                            })
                    }) =>
            {
                let key = crate::mls_group_current_states::scope_key(&request.effective_scope)?;
                let group =
                    crate::mls_group_current_states::locked_group(episode.held.connection(), &key)
                        .await?;
                if group.is_some_and(|g| {
                    g.value.epoch == request.epoch
                        && g.value.current_mls_commit_event_ref == request.group_state_event_id
                        && g.value.effective_scope == request.effective_scope
                        && inv.entries.iter().any(|e| {
                            e.effective_scope == request.effective_scope
                                && e.genesis_event_ref == g.value.genesis_event_ref
                        })
                }) {
                    crate::committed_disclosure::accepted_full_event_in_connection(
                        episode.held.connection(),
                        &request.group_state_event_id,
                    )
                    .await?
                    .map_or(Material::RevisionUnavailable, |original| {
                        Material::Authorized {
                            group_state_event: Some(Box::new(original)),
                        }
                    })
                } else {
                    Material::NotFound
                }
            }
            _ => Material::NotFound,
        };
    episode.held.probe().await?;
    Ok(scope.guard(crate::pcr_history_read::guarded(
        episode.held,
        episode.expires_at,
        value,
    )))
}

mod history;
pub(in super::super) use history::{history_event, history_page};

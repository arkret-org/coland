//! Current governing cut held through an Account content handoff.
pub(crate) mod hosted_project;
mod personal_sidecar;
mod remote_exact;

use arkret_models_kernel::governance::operation_wire::AgentPolicyOperation;
use arkret_wire::{AccountId, ActorId, CapabilityActionId, CommittedEventView, DidCoreId};
use coland_storage::{AccountContentDeliveryGuard, PersistenceError, PersistenceResult};
use diesel::sql_types::Text;
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};

pub(crate) async fn realm_delivery_floor_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    actor: &ActorId,
    governs: bool,
) -> PersistenceResult<Option<u64>> {
    use arkret_wire::StreamRef;
    let is_sidecar = crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref()).await?;
    let floor = match (stream, is_sidecar) {
        (StreamRef::Realm { .. }, Some(ref sidecar_id)) if governs => {
            let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            crate::sidecar_authority_cut::caller_floor_in_connection(
                conn, &project, sidecar_id, actor,
            )
            .await?
        }
        (StreamRef::Realm { .. }, Some(_)) => None,
        (StreamRef::Realm { realm_id: realm }, None) if governs => {
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm, actor).await?
        }
        (StreamRef::Realm { realm_id: realm }, None) => {
            crate::account_stream_scan::replica_realm_floor_in_connection(conn, realm, actor)
                .await?
                .ok()
        }
        _ => {
            return Err(unavailable(
                "Realm export stream has no registered visibility proof",
            ));
        }
    };
    Ok(floor.map(|floor| floor.oldest_position))
}

pub(crate) struct DeliveryGuard {
    lease: Option<crate::db::DeliveryLease>,
    clock: Option<DeliveryClockProof>,
}

pub(crate) struct DeliveryClockProof {
    checked_at: arkret_canonical::Timestamp,
    key_expiry: Option<arkret_canonical::Timestamp>,
    credential_expiry: Option<arkret_canonical::Timestamp>,
    key_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    session_scope: Option<(Vec<String>, arkret_models_identity::SessionGrantScope)>,
    scope_operations: Vec<(
        ActorId,
        arkret_wire::WireResourceSelector,
        coland_storage::OperationFacts,
        CapabilityActionId,
    )>,
    accountability:
        Vec<Vec<arkret_models_kernel::governance::accountability::AccountabilityProjection>>,
    policies: Vec<arkret_models_kernel::governance::operation_wire::Policy>,
    positive_actions: Vec<(
        crate::realm_authorization_cut::RealmAuthorizationCut,
        arkret_wire::WireResourceSelector,
        Vec<&'static str>,
    )>,
    native_reply: Option<NativeReplyTimeProof>,
    reads: Vec<ContentReadTimeProof>,
}

type ContentReadTimeProof = (
    crate::realm_authorization_cut::RealmAuthorizationCut,
    Option<arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef>,
    Vec<arkret_wire::Event>,
    Vec<(arkret_wire::Event, CapabilityActionId)>,
);

struct NativeReplyTimeProof {
    checked_at: arkret_canonical::Timestamp,
    agent: AccountId,
    controller: AccountId,
    agent_cut: crate::realm_authorization_cut::RealmAuthorizationCut,
    controller_cut: crate::realm_authorization_cut::RealmAuthorizationCut,
    source: arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef,
    target: arkret_wire::WireResourceSelector,
    facts: coland_storage::OperationFacts,
    policies: Vec<arkret_models_kernel::governance::operation_wire::Policy>,
    input_resources: Vec<(
        Vec<arkret_models_kernel::governance::operation_wire::PolicyResourceSelector>,
        CapabilityActionId,
    )>,
    body_events: Vec<arkret_wire::Event>,
}
impl NativeReplyTimeProof {
    fn permits_at(&self, at: arkret_canonical::Timestamp) -> bool {
        if at < self.checked_at
            || !self.agent_cut.time_sources_unchanged(self.checked_at, at)
            || !self
                .controller_cut
                .time_sources_unchanged(self.checked_at, at)
            || self
                .agent_cut
                .require_unreserved_native_message_reply(
                    &self.controller_cut,
                    &self.target,
                    &self.facts,
                    &self.source,
                    at,
                )
                .is_err()
            || crate::agent_management_admission::require_native_message_reply_policy(
                &self.policies,
                self.target.realm_id.as_ref().expect("confirmed Realm"),
                &self.controller,
                &self.agent,
                &self.target,
                at,
            )
            .is_err()
        {
            return false;
        }
        // Reevaluate Read and Deliver policy recurrence at physical provider
        // handoff too; a unchanged policy row is not a timeless permission.
        if self.body_events.iter().any(|event| {
            self.agent_cut
                .require_unreserved_native_message_body(
                    &self.controller_cut,
                    event,
                    &self.source,
                    at,
                )
                .is_err()
        }) {
            return false;
        }
        for (resources, action) in &self.input_resources {
            for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
                if arkret_policy::agent_management::evaluate_agent_management(
                    Some(&self.policies),
                    &arkret_policy::agent_management::AgentManagementContext {
                        realm_id: self.target.realm_id.as_ref().expect("confirmed Realm"),
                        ownership: Some((&self.controller, &self.agent)),
                        operation,
                        content_action: Some(*action),
                        resources: Some(resources),
                        at,
                    },
                )
                .ok()
                    != Some(arkret_wire::PolicyEffect::Allow)
                {
                    return false;
                }
            }
        }
        true
    }
}

struct NativeReplyContext<'a> {
    controller: &'a AccountId,
    caller: &'a AccountId,
    source: &'a arkret_wire::CommittedEventFullView,
    strand: &'a arkret_wire::StrandId,
    deployment: arkret_models_kernel::governance::agent_participation::ParticipationBits,
}

impl DeliveryClockProof {
    pub(crate) fn permits_at(&self, now: arkret_canonical::Timestamp) -> bool {
        if self
            .native_reply
            .as_ref()
            .is_some_and(|proof| !proof.permits_at(now))
            || now < self.checked_at
            || self.key_expiry.is_some_and(|expiry| now >= expiry)
            || self.credential_expiry.is_some_and(|expiry| now >= expiry)
        {
            tracing::warn!(
                diagnostic = "native_reply_or_expiry",
                "owned content handoff clock refused"
            );
            return false;
        }
        if self
            .accountability
            .iter()
            .any(|values| !values.iter().any(|value| value.verifies_at(now)))
        {
            tracing::warn!(
                diagnostic = "accountability",
                "owned content handoff clock refused"
            );
            return false;
        }
        if !self
            .scope_operations
            .iter()
            .all(|(actor, target, facts, action)| {
                let operation = coland_storage::AuthorizationOperation {
                    actor,
                    target,
                    facts,
                    at: now,
                    actions: &[action.as_str()],
                };
                crate::agent_management_admission::require_key_scope_content_ceiling(&self.key_scope, &operation).is_ok()
                    && self
                        .session_scope
                        .as_ref()
                        .is_none_or(|(actions, details)| {
                            let allowed = crate::agent_management_admission::require_session_content_ceiling(
                                actions, details, &operation,
                            )
                            .is_ok();
                            if !allowed {
                                tracing::warn!(diagnostic = "session_scope", action = action.as_str(), target_kind = ?target.kind,
                                    "owned content handoff clock refused");
                            }
                            allowed
                        })
            })
        {
            return false;
        }
        let active = |policy: &arkret_models_kernel::governance::operation_wire::Policy, at| {
            policy.not_before.is_none_or(|start| at >= start)
                && policy.expires_at.is_none_or(|end| at < end)
        };
        let policies = self
            .policies
            .iter()
            .all(|policy| active(policy, self.checked_at) == active(policy, now));
        if !policies {
            tracing::warn!(
                diagnostic = "policy_time",
                "owned content handoff clock refused"
            );
            return false;
        }
        if !self.positive_actions.iter().all(|(cut, target, actions)| {
            cut.permits_unreserved_current_actions(actions, target, now)
        }) {
            tracing::warn!(
                diagnostic = "positive_actions",
                "owned content handoff clock refused"
            );
            return false;
        }
        self.reads.iter().all(|(cut, source, events, objects)| {
            if !cut.time_sources_unchanged(self.checked_at, now) {
                tracing::warn!(
                    diagnostic = "read_time_sources",
                    "owned content handoff clock refused"
                );
                return false;
            }
            if !events.iter().all(|event| {
                cut.require_membership_read_constraints(event, now, source.clone())
                    .is_ok()
            }) {
                tracing::warn!(
                    diagnostic = "membership_read",
                    "owned content handoff clock refused"
                );
                return false;
            }
            let allowed = objects.iter().all(|(event, action)| {
                cut.require_content_read_constraints(event, now, source.clone(), *action)
                    .is_ok()
            });
            if !allowed {
                tracing::warn!(
                    diagnostic = "object_read",
                    "owned content handoff clock refused"
                );
            }
            allowed
        })
    }
}
impl DeliveryGuard {
    pub(crate) async fn begin(pool: &crate::PgPool) -> PersistenceResult<Box<Self>> {
        Self::begin_with_sql(pool, "BEGIN").await
    }
    pub(crate) async fn begin_with_sql(
        pool: &crate::PgPool,
        begin_sql: &str,
    ) -> PersistenceResult<Box<Self>> {
        let mut guard = Box::new(Self {
            lease: Some(crate::db::DeliveryLease::acquire(pool, "delivery").await?),
            clock: None,
        });
        sql_query(begin_sql)
            .execute(guard.connection())
            .await
            .map_err(PersistenceError::database)?;
        Ok(guard)
    }
    /// Probe this same held transaction; never reacquire a new connection or
    /// authorization cut after a backend lost the locks protecting its bytes.
    pub(crate) async fn probe(&mut self) -> PersistenceResult<()> {
        sql_query("SELECT 1")
            .execute(self.connection())
            .await
            .map_err(PersistenceError::database)?;
        Ok(())
    }
    /// A native queue page commits its private allocations only after the
    /// guarded response frame crossed the same held authorization cut.
    pub(crate) async fn commit(mut self: Box<Self>) -> PersistenceResult<()> {
        sql_query("COMMIT")
            .execute(self.connection())
            .await
            .map_err(PersistenceError::database)?;
        if let Some(lease) = self.lease.take() {
            lease.release_transaction("committed");
        }
        Ok(())
    }
    pub(crate) fn set_private_clock(&mut self, clock: Option<DeliveryClockProof>) {
        self.clock = clock;
    }
    pub(crate) fn private_clock_permits(&self) -> bool {
        self.clock
            .as_ref()
            .is_none_or(|proof| proof.permits_at(arkret_canonical::Timestamp::now()))
    }
    pub(crate) fn connection(&mut self) -> &mut AsyncPgConnection {
        self.lease
            .as_mut()
            .expect("content cut is held")
            .connection_mut()
    }
}
#[async_trait::async_trait]
impl AccountContentDeliveryGuard for DeliveryGuard {
    fn permits_handoff(&self) -> bool {
        self.clock
            .as_ref()
            .is_some_and(|proof| proof.permits_at(arkret_canonical::Timestamp::now()))
    }
    async fn finish(mut self: Box<Self>) -> PersistenceResult<()> {
        sql_query("ROLLBACK")
            .execute(self.connection())
            .await
            .map_err(PersistenceError::database)?;
        if let Some(lease) = self.lease.take() {
            lease.release_transaction("finished");
        }
        Ok(())
    }
}
#[track_caller]
fn unavailable(detail: &str) -> PersistenceError {
    tracing::warn!(
        source_line = std::panic::Location::caller().line(),
        "owned content delivery refused at source boundary"
    );
    PersistenceError::Conflict(format!("revision_unavailable: {detail}"))
}
#[derive(QueryableByName)]
struct Governor {
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = diesel::sql_types::Jsonb)]
    value: serde_json::Value,
}

#[derive(QueryableByName)]
struct SourceEventRow {
    #[diesel(sql_type = Text)]
    event_id: String,
}

/// A private receipt can be erased under its controller Account UPDATE.
/// Take its exact storage-owner SHARE before any Realm/Agent/private row.
/// This binds no new caller or Agent authority; all original gates follow.
pub(crate) async fn lock_scope_evidence_owner(
    conn: &mut AsyncPgConnection,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<()> {
    if let (Some(endpoint), Some(evidence)) =
        (&input.agent_endpoint, &input.qualified_agent_scope_evidence)
    {
        if evidence.agent_id() != &endpoint.agent_id {
            return Err(unavailable(
                "Agent private scope belongs to another endpoint",
            ));
        }
        if !crate::pcr_private_authority::is_active_human_account(
            conn,
            &evidence.accepted_binding().controller_account,
        )
        .await?
        {
            // The requesting Agent is not the controller Account whose state
            // closed this private evidence. Keep that refusal opaque.
            return Err(PersistenceError::Conflict(format!(
                "{}: qualified private scope is unavailable",
                coland_storage::ConflictCode::CapabilityDenied
            )));
        }
    }
    Ok(())
}

pub(crate) async fn authorizing_key_scope_in_connection(
    conn: &mut AsyncPgConnection,
    endpoint: &coland_storage::AgentEndpointGuard,
    evidence: &coland_storage::VerifiedAgentScopeEvidence,
    station: &DidCoreId,
) -> PersistenceResult<arkret_models_collaboration::events_payloads::agent::AgentKeyScope> {
    let (realm, payload, reference) =
        crate::agent_provisioning::declared_agent_provision_in_connection(
            conn,
            &endpoint.pcr_realm_id,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| unavailable("delivery provision source is unavailable"))?;
    if payload.agent_id != endpoint.agent_id {
        return Err(unavailable("delivery provision belongs to another Agent"));
    }
    let full =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &reference.event_id)
            .await?
            .ok_or_else(|| unavailable("delivery provision has no accepted canonical source"))?;
    payload
        .validate_envelope(&full.event)
        .map_err(PersistenceError::database)?;
    let value = sql_query("SELECT value FROM agent_provisioning_current_states WHERE realm_id=$1 AND agent_id=$2 AND current_commit_id=$3 AND current_stream_position=$4 FOR SHARE")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(endpoint.agent_id.as_str())
        .bind::<Text,_>(reference.commit_id.as_str())
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(reference.stream_position).map_err(PersistenceError::database)?)
        .get_result::<ValueRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("delivery provision is not the current accepted revision"))?;
    if serde_json::from_value::<
        arkret_models_collaboration::events_payloads::agent::AgentProvisioningValue,
    >(value.value)
    .map_err(PersistenceError::database)?
        != payload.provisioning_value()
    {
        return Err(unavailable(
            "delivery provision current differs from its accepted source",
        ));
    }
    let binding = evidence.accepted_binding();
    if reference != binding.provision_ref
        || !matches_source(&full, &binding.provision_ref)
        || full.event.actual_signer().as_account_id() != Some(&binding.controller_account)
        || binding.controller_account.principal_id != payload.controller_principal_id
        || binding.controller_account.station_id != *station
        || evidence.agent_id() != &endpoint.agent_id
        || binding.requested_scope_digest != payload.requested_scope_digest
        || binding.initial_resolution != binding.binding_resolution
        || arkret_wire::project_did_to_core_id(&binding.initial_resolution.did)
            .map_err(PersistenceError::database)?
            != endpoint.agent_id
    {
        return Err(unavailable(
            "delivery Agent birth differs from its accepted binding",
        ));
    }
    // The presentation window was checked by its fact owner when received.
    // Loading integrity-protected custody is not a new presentation and does
    // not expire a non-expiring key when that original window has elapsed.
    let genesis = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &binding.pcr_genesis_ref.event_id,
    )
    .await?
    .ok_or_else(|| unavailable("qualified Agent genesis source is unavailable"))?;
    let genesis_payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(
            serde_json::to_value(&genesis.event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
    if arkret_signatures::agent::verify_agent_genesis_birth(&genesis.event).is_err()
        || genesis_payload
            .birth_anchor_assertion
            .as_ref()
            .is_none_or(|proof| proof.requested_scope_digest != binding.requested_scope_digest)
        || !matches_source(&genesis, &binding.pcr_genesis_ref)
        || genesis
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != endpoint.pcr_realm_id
        || arkret_wire::RealmId::from_event_id(&genesis.event.event_id) != endpoint.pcr_realm_id
        || genesis
            .event
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.principal_id != endpoint.agent_id)
        || genesis
            .event
            .executed_by
            .as_ref()
            .and_then(ActorId::as_account_id)
            != Some(&binding.controller_account)
        || genesis
            .event
            .authorization_ref
            .as_ref()
            .map(|reference| reference.as_str())
            != Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
        || genesis_payload.object.initial_resolution.as_ref() != Some(&binding.initial_resolution)
        || genesis.commit.committed_at > binding.verified_at
    {
        return Err(unavailable(
            "qualified Agent genesis differs from its exact accepted source",
        ));
    }
    let Some(legacy) = evidence.legacy() else {
        crate::authority_commit::check_agent_endpoint_current_in_connection(
            conn,
            &endpoint.pcr_realm_id,
            &endpoint.agent_id,
            &endpoint.authorization_ref,
            &endpoint.verification_method,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
        let current = crate::committed_disclosure::accepted_full_event_in_connection(
            conn,
            &endpoint.authorization_ref.event_id,
        )
        .await?
        .ok_or_else(|| unavailable("current Agent direct key original is unavailable"))?;
        let key = arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(&current.event)
            .map_err(PersistenceError::database)?;
        if !matches_source(&current, &endpoint.authorization_ref)
            || evidence.accepted_authorization_ref() != &endpoint.authorization_ref
            || &current.event != evidence.authorization_event()
            || current.event.actual_signer().as_account_id() != Some(&binding.controller_account)
            || key.agent_id != endpoint.agent_id
            || key.accountable_principal_id != binding.controller_account.principal_id
            || key.verification_method != endpoint.verification_method
        {
            return Err(unavailable(
                "current Agent direct key differs from its exact endpoint",
            ));
        }
        return Ok(key.agent_key_scope);
    };
    let command = &legacy.command;
    let disclosure = &command.requested_scope_disclosure;
    if disclosure.agent_id != endpoint.agent_id
        || disclosure.controller_principal_id != payload.controller_principal_id
        || disclosure.verifier_id != *station
        || disclosure.audience.as_str() != "ak.gate.account.command.pair_agent_key.v1"
        || disclosure.validate_at(binding.verified_at).is_err()
        || disclosure.challenge.as_str() != command.pairing_request_id.as_str()
        || command
            .pairing_request_id
            .as_str()
            .strip_prefix("agent_pairing_request:")
            .is_none_or(|uuid| disclosure.request_id.as_str() != format!("ak:request:{uuid}"))
    {
        return Err(unavailable(
            "delivery private scope qualification differs from its accepted binding",
        ));
    }
    let accepted_authorization = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &evidence.accepted_authorization_ref().event_id,
    )
    .await?
    .ok_or_else(|| unavailable("qualified pairing authorization is unavailable"))?;
    if !matches_source(
        &accepted_authorization,
        evidence.accepted_authorization_ref(),
    ) || accepted_authorization.event != command.authorize_event.event
        || accepted_authorization
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != endpoint.pcr_realm_id
        || accepted_authorization
            .event
            .executed_by
            .as_ref()
            .and_then(ActorId::as_account_id)
            != Some(&binding.controller_account)
    {
        return Err(unavailable(
            "private scope custody belongs to a different accepted command",
        ));
    }
    let receipt = crate::agents::pairing_scope_receipt_in_connection(
        conn,
        evidence.accepted_authorization_ref().event_id.as_str(),
    )
    .await?
    .ok_or_else(|| unavailable("qualified pairing receipt is unavailable"))?;
    if receipt.outcome.activation_state
        != arkret_models_collaboration::agent_operations::AgentKeyPairActivationState::Active
        || receipt.agent_id != endpoint.agent_id.as_str()
        || receipt.controller_principal_id != payload.controller_principal_id.as_str()
        || receipt.authorize_event_ref != evidence.accepted_authorization_ref().event_id.as_str()
        || receipt.request_digest != legacy.request_digest.as_str()
        || receipt.scope_custody_ref.as_ref() != Some(&legacy.custody_ref)
        || receipt.encrypted_scope_custody.is_none()
        || receipt.pairing_request_id != command.pairing_request_id
        || receipt.approval_request_id != command.approval_request_id
        || receipt.runtime_key_binding_digest != legacy.runtime_key_binding_digest.as_str()
    {
        return Err(unavailable(
            "private scope custody differs from its durable active receipt",
        ));
    }
    let paired_key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &accepted_authorization.event,
        )
        .map_err(PersistenceError::database)?;
    let runtime_binding = coland_storage::legacy_agent_pairing::agent_runtime_key_binding_digest(
        &paired_key.agent_id,
        &command.pairing_request_id,
        &paired_key.verification_method,
        &paired_key.public_key,
        paired_key.runtime_attestation.as_ref(),
    )
    .map_err(PersistenceError::database)?;
    if paired_key.agent_id != endpoint.agent_id
        || paired_key.accountable_principal_id != payload.controller_principal_id
        || runtime_binding.as_str() != legacy.runtime_key_binding_digest.as_str()
        || disclosure.challenge.as_str() != command.pairing_request_id.as_str()
        || command
            .pairing_request_id
            .as_str()
            .strip_prefix("agent_pairing_request:")
            .is_none_or(|id| disclosure.request_id.as_str() != format!("ak:request:{id}"))
    {
        return Err(unavailable(
            "qualified scope command or runtime binding differs",
        ));
    }
    let scope = disclosure.requested_scope.clone();
    if arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
        &endpoint.agent_id,
        &payload.controller_principal_id,
        &scope,
    )
    .map_err(PersistenceError::database)?
        != payload.requested_scope_digest
    {
        return Err(unavailable(
            "private disclosed scope differs from the immutable DID commitment",
        ));
    }
    crate::authority_commit::check_agent_endpoint_current_in_connection(
        conn,
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
        &endpoint.authorization_ref,
        &endpoint.verification_method,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    let current = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &endpoint.authorization_ref.event_id,
    )
    .await?
    .ok_or_else(|| unavailable("current Agent key original is unavailable"))?;
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &current.event,
        )
        .map_err(PersistenceError::database)?;
    if !matches_source(&current, &endpoint.authorization_ref)
        || key.agent_id != endpoint.agent_id
        || key.verification_method != endpoint.verification_method
    {
        return Err(unavailable(
            "current Agent key differs from its exact endpoint",
        ));
    }
    Ok(key.agent_key_scope)
}

fn matches_source(
    full: &arkret_wire::CommittedEventFullView,
    reference: &arkret_wire::CommittedEventRef,
) -> bool {
    full.event.event_id == reference.event_id
        && full.commit.event_ref == reference.event_id
        && full.commit.commit_id == reference.commit_id
        && full.commit.stream_ref == reference.stream_ref
        && full.commit.stream_position == reference.stream_position
}

pub(crate) async fn current_source_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    stream: &arkret_wire::StreamRef,
    revision: &arkret_wire::CurrentRevision,
) -> PersistenceResult<arkret_wire::Event> {
    if stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm
    {
        return Err(unavailable(
            "current source stream belongs to another Realm",
        ));
    }
    let row = sql_query("SELECT commit_json->>'event_id' AS event_id FROM stream_commits WHERE realm_id=$1 AND commit_id=$2 AND stream_position=$3 AND stream_ref=$4")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(revision.commit_id.as_str())
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(revision.stream_position).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(stream).map_err(PersistenceError::database)?)
        .get_result::<SourceEventRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("current has no exact accepted covering Commit"))?;
    let id = arkret_wire::EventId::new(row.event_id).map_err(PersistenceError::database)?;
    let full = crate::committed_disclosure::accepted_full_event_in_connection(conn, &id)
        .await?
        .ok_or_else(|| unavailable("current has no accepted canonical source"))?;
    if full.commit.commit_id != revision.commit_id
        || full.commit.stream_position != revision.stream_position
        || full.commit.stream_ref != *stream
    {
        return Err(unavailable(
            "current source differs from its covering Commit",
        ));
    }
    Ok(full.event)
}

pub(crate) async fn current_source_by_revision_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    revision: &arkret_wire::CurrentRevision,
) -> PersistenceResult<arkret_wire::Event> {
    let row = sql_query("SELECT commit_json->>'event_id' AS event_id FROM stream_commits WHERE realm_id=$1 AND commit_id=$2 AND stream_position=$3")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(revision.commit_id.as_str())
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(revision.stream_position).map_err(PersistenceError::database)?)
        .get_result::<SourceEventRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("current has no exact accepted covering Commit"))?;
    let id = arkret_wire::EventId::new(row.event_id).map_err(PersistenceError::database)?;
    let full = crate::committed_disclosure::accepted_full_event_in_connection(conn, &id)
        .await?
        .ok_or_else(|| unavailable("current has no accepted canonical source"))?;
    if full.commit.commit_id != revision.commit_id
        || full.commit.stream_position != revision.stream_position
    {
        return Err(unavailable(
            "current source differs from its covering Commit",
        ));
    }
    Ok(full.event)
}

async fn direct_delivery_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<bool> {
    Ok(
        crate::account_stream_scan::realm_purpose(conn, realm).await?
            == Some(arkret_models_kernel::events_payloads::realm::RealmPurpose::DirectConversation),
    )
}

async fn delivery_reader_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<ActorId>> {
    if direct_delivery_in_connection(conn, realm).await? {
        return Ok(Some(actor.clone()));
    }
    crate::realm_authorization_cut::owned_controller_in_connection(conn, realm, actor, at).await
}

async fn delivery_source_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
    at: arkret_canonical::Timestamp,
    lock: bool,
) -> PersistenceResult<Option<arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef>>
{
    if direct_delivery_in_connection(conn, realm).await? {
        return Ok(None);
    }
    if !lock
        && let Some(pair) =
            crate::realm_authorization_cut::foreign_project_read_pair(conn, realm, actor, at)
                .await?
    {
        return Ok(Some(
            arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::OwnedAgent {
                realm_id: realm.clone(),
                controller_account_id: pair.controller,
                controller_join_event_id: pair.controller_commit.event_ref,
                agent_join_event_id: pair.agent_commit.event_ref,
            },
        ));
    }
    crate::realm_authorization_cut::owned_source_in_connection(conn, realm, actor, at, lock).await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Policy evaluation binds the complete delivery authority, operation and resource cut."
)]
async fn require_delivery_policy_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    controller: &AccountId,
    agent: &AccountId,
    operation: AgentPolicyOperation,
    action: CapabilityActionId,
    resources: &[arkret_models_kernel::governance::operation_wire::PolicyResourceSelector],
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if direct_delivery_in_connection(conn, realm).await? {
        return Ok(());
    }
    crate::agent_management_admission::require_content_snapshot_in_connection(
        conn, realm, controller, agent, operation, action, resources, at,
    )
    .await
}

pub(crate) async fn require_owned_current_source_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    owner: &AccountId,
    account: &AccountId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    require_owned_content_source_in_connection(
        conn,
        event,
        owner,
        account,
        at,
        CapabilityActionId::ObjectRead,
    )
    .await
}

async fn require_owned_content_source_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    owner: &AccountId,
    account: &AccountId,
    at: arkret_canonical::Timestamp,
    action: CapabilityActionId,
) -> PersistenceResult<()> {
    require_owned_content_sources_in_connection(
        conn,
        std::slice::from_ref(event),
        owner,
        account,
        at,
        action,
    )
    .await
}

/// Reuse authority facts only within the caller's held transaction cut. Every
/// original source still evaluates its own targets, constraints and policies.
pub(crate) async fn require_owned_content_sources_in_connection(
    conn: &mut AsyncPgConnection,
    events: &[arkret_wire::Event],
    owner: &AccountId,
    account: &AccountId,
    at: arkret_canonical::Timestamp,
    action: CapabilityActionId,
) -> PersistenceResult<()> {
    let Some(first) = events.first() else {
        return Ok(());
    };
    if events
        .iter()
        .any(|event| event.realm_id() != first.realm_id())
    {
        return Err(unavailable("content sources cross Realm cuts"));
    }
    for recipient in [account, owner] {
        let actor = ActorId::account(recipient.clone());
        let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
            conn,
            &first
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &actor,
        )
        .await?;
        let source = delivery_source_in_connection(
            conn,
            &first
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &actor,
            at,
            false,
        )
        .await?;
        for event in events {
            cut.require_content_read_constraints(event, at, source.clone(), action)?;
        }
    }
    if direct_delivery_in_connection(
        conn,
        &first
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?
    {
        return Ok(());
    }
    let policies =
        crate::policy_current_states::read_scoped_agent_management_policy_snapshot_in_connection(
            conn,
            &first
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    for event in events {
        let resources = crate::agent_management_admission::event_content_resources(event)?;
        for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
            crate::agent_management_admission::require_content_policy(
                &policies,
                &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                owner,
                account,
                operation,
                action,
                &resources,
                at,
            )?;
        }
    }
    Ok(())
}

/// A peer read linearizes Realm authorization remotely. This lease holds only
/// the local Account/endpoint and already observed conflicting evidence.
struct RemoteWatchGuard {
    held: Box<DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for RemoteWatchGuard {
    fn permits_handoff(&self) -> bool {
        arkret_canonical::Timestamp::now() < self.expires_at
            && self
                .held
                .clock
                .as_ref()
                .is_none_or(|clock| clock.permits_at(arkret_canonical::Timestamp::now()))
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

struct RealmActorMaterialGuard {
    held: Box<DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
    local_cut: Option<crate::realm_authorization_cut::RealmAuthorizationCut>,
    target: arkret_wire::WireResourceSelector,
    action: CapabilityActionId,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for RealmActorMaterialGuard {
    fn permits_handoff(&self) -> bool {
        let now = arkret_canonical::Timestamp::now();
        now < self.expires_at
            && self
                .held
                .clock
                .as_ref()
                .is_none_or(|clock| clock.permits_at(now))
            && self.local_cut.as_ref().is_none_or(|cut| {
                !cut.evaluate(
                    &[self.action.as_str()],
                    &self.target,
                    &coland_storage::OperationFacts::default(),
                    now,
                )
                .unreserved()
                .is_empty()
            })
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

async fn acquire_realm_actor_material(
    pool: &crate::PgPool,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    use diesel::sql_types::{BigInt, Jsonb};
    let (request, outcome, authority) = input
        .realm_actor_material
        .as_deref()
        .ok_or_else(|| unavailable("missing material witness"))?;
    let actor = ActorId::account(account.clone());
    outcome
        .validate_for_request(request, &actor, arkret_canonical::Timestamp::now())
        .map_err(|_| unavailable("invalid material witness"))?;
    let (realm_id, generation, authority_ref) = outcome.realm_authority_cut();
    let (issued_at, expires_at) = outcome.validity_window();
    if account.station_id != *station
        || realm_id != &authority.realm_id
        || generation != authority.generation
        || authority_ref != &authority.authority_ref
        || input.applet_endpoint.is_some()
        || input.remote_watch_read.is_some()
        || input.governed_exact_read.is_some()
        || !input.realms.is_empty()
        || !input.committed_events.is_empty()
        || !input.current_views.is_empty()
        || !input.projection_lists.is_empty()
        || !input.snapshots.is_empty()
        || !input.future_materials.is_empty()
        || !input.notifications.is_empty()
        || !input.exact_reads.is_empty()
        || !input.watch_reads.is_empty()
        || !input.blobs.is_empty()
        || !input.unresolved_content_realms.is_empty()
        || !input.stream_scans.is_empty()
        || !input.keypackage_claims.is_empty()
        || !input.mls_group_material_reads.is_empty()
        || !input.mls_roster_reads.is_empty()
    {
        return Err(unavailable("material delivery is not one exact response"));
    }
    let credential_expiry = input
        .credential_expires_at
        .ok_or_else(|| unavailable("material credential has no expiry"))?;
    let mut held = DeliveryGuard::begin(pool).await?;
    lock_scope_evidence_owner(held.connection(), input).await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        held.connection(),
        &authority.realm_id,
    )
    .await?;
    #[derive(QueryableByName)]
    struct Observed {
        #[diesel(sql_type=BigInt)]
        generation: i64,
        #[diesel(sql_type=Text)]
        service_id: String,
        #[diesel(sql_type=Jsonb)]
        authority_ref: serde_json::Value,
    }
    let observed = sql_query("SELECT generation,service_id,authority_ref FROM realm_authorities WHERE realm_id=$1 FOR SHARE")
        .bind::<Text,_>(authority.realm_id.as_str()).get_result::<Observed>(held.connection()).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("material authority observation is absent"))?;
    if u64::try_from(observed.generation).ok() != Some(authority.generation)
        || observed.service_id != authority.service_id.as_str()
        || observed.authority_ref != serde_json::json!(authority.authority_ref)
    {
        return Err(unavailable("material authority changed before delivery"));
    }
    let (action, target) = request.audit_target().map_err(PersistenceError::database)?;
    let local_cut = if authority.service_id == *station {
        match request {
            arkret_models_applet::AccountRealmMaterialRequest::Actor(request) => {
                crate::realm_actor_material::require_account_audit(
                    held.connection(),
                    request.actor_id(),
                    &actor,
                    arkret_canonical::Timestamp::now(),
                )
                .await?;
            }
            arkret_models_applet::AccountRealmMaterialRequest::Ghost(request) => {
                crate::realm_ghost::require_account_audit(
                    held.connection(),
                    request.realm_ghost_id(),
                    &actor,
                    arkret_canonical::Timestamp::now(),
                )
                .await?;
            }
        }
        Some(
            crate::realm_authorization_cut::RealmAuthorizationCut::read(
                held.connection(),
                &authority.realm_id,
                &actor,
            )
            .await?,
        )
    } else {
        let revoked = sql_query("SELECT EXISTS(SELECT 1 FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND membership<>'join' AND updated_at >= $3) AS present")
            .bind::<Text,_>(authority.realm_id.as_str()).bind::<Text,_>(actor.to_string())
            .bind::<diesel::sql_types::Timestamptz,_>(issued_at)
            .get_result::<crate::ExistsRow>(held.connection()).await.map_err(PersistenceError::database)?.present;
        if revoked {
            return Err(PersistenceError::NotFound(
                "material requester withdrawal observed".into(),
            ));
        }
        let mut cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
            held.connection(),
            &authority.realm_id,
            &actor,
        )
        .await?;
        cut.require_no_observed_audit_revocation(held.connection(), &target, issued_at)
            .await?;
        None
    };
    validate_private_delivery_credentials(
        &mut held,
        account,
        station,
        input,
        PrivateDeliveryOperation {
            target: target.clone(),
            facts: coland_storage::OperationFacts::default(),
            action,
        },
        credential_expiry,
    )
    .await?;
    let guard = Box::new(RealmActorMaterialGuard {
        held,
        expires_at: std::cmp::min(credential_expiry, expires_at),
        local_cut,
        target,
        action,
    });
    if !guard.permits_handoff() {
        return Err(unavailable("material expired before delivery"));
    }
    Ok(Some(guard))
}

#[allow(
    clippy::too_many_arguments,
    reason = "Private delivery credentials bind the original target, operation and expiration."
)]
pub(crate) async fn private_agent_clock(
    conn: &mut AsyncPgConnection,
    endpoint: &coland_storage::AgentEndpointGuard,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
    target: arkret_wire::WireResourceSelector,
    facts: coland_storage::OperationFacts,
    action: CapabilityActionId,
    expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<DeliveryClockProof> {
    if endpoint.agent_id != account.principal_id || input.watch_delivery_device.is_some() {
        return Err(unavailable(
            "remote Watch endpoint differs from its Agent credential",
        ));
    }
    let evidence = input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(|| unavailable("remote Watch lacks qualified Agent scope"))?;
    let (_, details) = input
        .agent_session_scope
        .as_ref()
        .ok_or_else(|| unavailable("remote Watch lacks the Agent session content ceiling"))?;
    if details.controller_principal_id
        != evidence.accepted_binding().controller_account.principal_id
        || details.agent_key_authorization_ref != endpoint.authorization_ref.event_id
    {
        return Err(unavailable(
            "remote Watch session controller or key differs",
        ));
    }
    Box::pin(crate::agent_current_states::lock_agent_producer_current(
        conn,
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
    ))
    .await?;
    let at = arkret_canonical::Timestamp::now();
    Box::pin(
        crate::authority_commit::check_agent_endpoint_current_in_connection(
            conn,
            &endpoint.pcr_realm_id,
            &endpoint.agent_id,
            &endpoint.authorization_ref,
            &endpoint.verification_method,
            at,
        ),
    )
    .await?;
    let source = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &endpoint.authorization_ref.event_id,
    )
    .await?
    .ok_or_else(|| unavailable("remote Watch Agent key original is unavailable"))?;
    let key: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
        serde_json::from_value(
            serde_json::to_value(&source.event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
    let authorizing_scope = Box::pin(authorizing_key_scope_in_connection(
        conn, endpoint, evidence, station,
    ))
    .await?;
    Ok(DeliveryClockProof {
        checked_at: at,
        key_expiry: key.expires_at,
        credential_expiry: Some(expires_at),
        key_scope: authorizing_scope,
        session_scope: input.agent_session_scope.clone(),
        scope_operations: vec![(ActorId::account(account.clone()), target, facts, action)],
        accountability: Vec::new(),
        policies: Vec::new(),
        positive_actions: Vec::new(),
        native_reply: None,
        reads: Vec::new(),
    })
}

pub(crate) struct PrivateDeliveryOperation {
    target: arkret_wire::WireResourceSelector,
    facts: coland_storage::OperationFacts,
    action: CapabilityActionId,
}

pub(crate) async fn validate_private_delivery_credentials(
    held: &mut DeliveryGuard,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
    operation: PrivateDeliveryOperation,
    expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let PrivateDeliveryOperation {
        target,
        facts,
        action,
    } = operation;
    use diesel::sql_types::BigInt;
    if let Some(endpoint) = &input.agent_endpoint {
        held.clock = Some(
            private_agent_clock(
                held.connection(),
                endpoint,
                account,
                station,
                input,
                target,
                facts,
                action,
                expires_at,
            )
            .await?,
        );
    } else {
        if input.agent_session_scope.is_some() || input.qualified_agent_scope_evidence.is_some() {
            return Err(unavailable(
                "remote Watch Agent cannot use a Human endpoint",
            ));
        }
        let device = input
            .watch_delivery_device
            .as_ref()
            .ok_or_else(|| unavailable("remote Watch has no bound device"))?;
        if device.principal_id != account.principal_id || device.station_id != account.station_id {
            return Err(unavailable("remote Watch Device binds another Account"));
        }
        crate::device_revocations::lock_artifact_devices_in_transaction(
            held.connection(),
            &[device],
        )
        .await?;
        crate::ensure_gate_allowed_in_transaction(held.connection(), device).await?;
    }
    if let Some((token, account_pk)) = &input.watch_local_session {
        #[derive(QueryableByName)]
        struct LiveSession {
            #[diesel(sql_type=diesel::sql_types::Timestamptz)]
            expires_at: arkret_canonical::Timestamp,
        }
        let device = input
            .watch_delivery_device
            .as_ref()
            .ok_or_else(|| unavailable("local Watch session has no Device binding"))?;
        let session = sql_query("SELECT s.expires_at FROM sessions s JOIN accounts a ON a.pk=s.account_pk WHERE s.id=$1 AND s.account_pk=$2 AND s.actor_id=$3 AND s.audience=$4 AND s.device_id=$5 AND s.revoked_at IS NULL AND a.principal_id=$3 AND a.station_id=$4 AND a.disabled_at IS NULL FOR SHARE OF s,a")
            .bind::<Text,_>(token).bind::<BigInt,_>(account_pk.0).bind::<Text,_>(account.principal_id.as_str())
            .bind::<Text,_>(account.station_id.as_str()).bind::<Text,_>(&device.device_id)
            .get_result::<LiveSession>(held.connection()).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| PersistenceError::NotFound("local Watch session was withdrawn or changed".to_owned()))?;
        if session.expires_at != expires_at
            || session.expires_at <= arkret_canonical::Timestamp::now()
        {
            return Err(unavailable("local Watch session expiry changed"));
        }
    }
    Ok(())
}

async fn acquire_remote_watch_delivery(
    pool: &crate::PgPool,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    use diesel::sql_types::{BigInt, Jsonb};
    let (request, outcome, authority) = input
        .remote_watch_read
        .as_ref()
        .ok_or_else(|| unavailable("one exact self Watch witness is required"))?;
    let expires_at = input
        .credential_expires_at
        .ok_or_else(|| unavailable("remote Watch credential has no expiry"))?;
    if (request.watcher_actor_id.as_account_id() != Some(account))
        || &account.station_id != station
        || (authority.service_id == *station)
        || authority.realm_id != request.realm_id
        || !input.realms.is_empty()
        || !input.watch_reads.is_empty()
        || !input.committed_events.is_empty()
        || !input.current_views.is_empty()
        || !input.projection_lists.is_empty()
        || !input.realm_link_reads.is_empty()
        || !input.snapshots.is_empty()
        || !input.future_materials.is_empty()
        || !input.notifications.is_empty()
        || !input.exact_reads.is_empty()
        || !input.blobs.is_empty()
        || !input.unresolved_content_realms.is_empty()
    {
        return Err(unavailable(
            "remote Watch delivery is not one exact self response",
        ));
    }
    outcome
        .validate_for_generation(request, authority.generation)
        .map_err(|error| unavailable(error))?;
    let mut held = DeliveryGuard::begin(pool).await?;
    lock_scope_evidence_owner(held.connection(), input).await?;
    #[derive(QueryableByName)]
    struct ObservedAuthority {
        #[diesel(sql_type=BigInt)]
        generation: i64,
        #[diesel(sql_type=Text)]
        service_id: String,
        #[diesel(sql_type=Jsonb)]
        authority_ref: serde_json::Value,
    }
    let observed = sql_query("SELECT generation,service_id,authority_ref FROM realm_authorities WHERE realm_id=$1 FOR SHARE")
        .bind::<Text,_>(request.realm_id.as_str()).get_result::<ObservedAuthority>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    if let Some(observed) = observed {
        let generation = u64::try_from(observed.generation).map_err(PersistenceError::database)?;
        if generation > authority.generation
            || (generation == authority.generation
                && (observed.service_id != authority.service_id.as_str()
                    || observed.authority_ref
                        != serde_json::to_value(&authority.authority_ref)
                            .map_err(PersistenceError::database)?))
        {
            return Err(unavailable(
                "remote Watch authority was superseded or conflicts",
            ));
        }
    }

    let actor = ActorId::account(account.clone());
    #[derive(QueryableByName)]
    struct LocalCurrent {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type=BigInt)]
        current_stream_position: i64,
        #[diesel(sql_type=Text)]
        current_commit_id: String,
        #[diesel(sql_type=diesel::sql_types::Nullable<Jsonb>)]
        source_stream_ref: Option<serde_json::Value>,
    }
    let (head, result) = match outcome {
        coland_storage::WatchCellRead::Current {
            stream_head,
            current_state: result,
            ..
        } => (stream_head, Some(result)),
        coland_storage::WatchCellRead::NeverWritten { stream_head, .. } => (stream_head, None),
    };
    let revoked = sql_query("SELECT EXISTS(SELECT 1 FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2 AND membership<>'join') AS present")
        .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(actor.to_string())
        .get_result::<crate::ExistsRow>(held.connection()).await.map_err(PersistenceError::database)?.present;
    if revoked {
        return Err(PersistenceError::NotFound(
            "remote Watch member withdrawal has been observed".to_owned(),
        ));
    }
    let strand_source = crate::object_projection_reads::current_source_sql(
        "s",
        "jsonb_build_object('kind','strand','strand_id',s.strand_id)",
    );
    let strand = sql_query(format!("SELECT s.value,s.current_commit_id,s.current_stream_position,{strand_source} AS source_stream_ref FROM strand_current_states s WHERE s.realm_id=$1 AND s.strand_id=$2 FOR SHARE OF s"))
        .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(request.strand_id.as_str())
        .get_result::<LocalCurrent>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    // Only retained accepted provenance can contradict the verified governor.
    // An unproved hydration/cache row is not a second current authority cut.
    if let Some(strand) = strand.filter(|row| row.source_stream_ref.is_some()) {
        if strand
            .value
            .get("state")
            .and_then(serde_json::Value::as_str)
            != Some("active")
        {
            return Err(PersistenceError::NotFound(
                "remote Watch Strand is no longer active".to_owned(),
            ));
        }
        if strand.source_stream_ref.as_ref()
            != Some(&serde_json::to_value(&head.stream_ref).map_err(PersistenceError::database)?)
        {
            return Err(unavailable(
                "remote Watch Strand scope or lifecycle conflicts with observed current",
            ));
        }
    }

    let watch_source = crate::object_projection_reads::current_source_sql(
        "w",
        "jsonb_build_object('kind','strand_watch','strand_id',w.strand_id,'watcher_actor_id',w.watcher_actor_id::jsonb)",
    );
    let current = sql_query(format!("SELECT w.value,w.current_commit_id,w.current_stream_position,{watch_source} AS source_stream_ref FROM strand_watch_current_states w WHERE w.realm_id=$1 AND w.strand_id=$2 AND w.watcher_actor_id=$3 FOR SHARE OF w"))
        .bind::<Text,_>(request.realm_id.as_str()).bind::<Text,_>(request.strand_id.as_str()).bind::<Text,_>(request.watcher_actor_id.to_string())
        .get_result::<LocalCurrent>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    if let Some(current) = current {
        if current.source_stream_ref.as_ref()
            != Some(&serde_json::to_value(&head.stream_ref).map_err(PersistenceError::database)?)
        {
            return Err(unavailable(
                "observed Watch current belongs to another or unproved stream",
            ));
        }
        let Some(result) = result else {
            return Err(unavailable(
                "accepted local Watch excludes remote never-written",
            ));
        };
        let position =
            u64::try_from(current.current_stream_position).map_err(PersistenceError::database)?;
        if position > result.revision.stream_position
            || (position == result.revision.stream_position
                && (current.current_commit_id != result.revision.commit_id.as_str()
                    || current.value
                        != serde_json::to_value(result.value)
                            .map_err(PersistenceError::database)?))
        {
            return Err(unavailable(
                "remote Watch current is older than or conflicts with observed current",
            ));
        }
    }
    let facts = coland_storage::OperationFacts {
        strand_id: Some(request.strand_id.to_string()),
        object_kind: Some("strand".to_owned()),
        ..Default::default()
    };

    validate_private_delivery_credentials(
        &mut held,
        account,
        station,
        input,
        PrivateDeliveryOperation {
            target: arkret_wire::WireResourceSelector::strand(
                request.realm_id.clone(),
                request.strand_id.clone(),
            ),
            facts,
            action: CapabilityActionId::ObjectRead,
        },
        expires_at,
    )
    .await?;
    let guard = Box::new(RemoteWatchGuard { held, expires_at });
    if !guard.permits_handoff() {
        return Err(unavailable(
            "remote Watch credential or content ceiling expired",
        ));
    }
    Ok(Some(guard))
}

pub(crate) async fn acquire(
    pool: &crate::PgPool,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    if input.realm_actor_material.is_some() {
        return Box::pin(acquire_realm_actor_material(pool, account, station, input)).await;
    }
    if input.applet_endpoint.is_some() {
        return Err(unavailable(
            "Realm actor delivery requires its native Actor endpoint",
        ));
    }
    if !input.stream_scans.is_empty() && input.agent_endpoint.is_some() {
        let mut guard = DeliveryGuard::begin(pool).await?;
        if personal_sidecar::requested(guard.connection(), input).await? {
            lock_scope_evidence_owner(guard.connection(), input).await?;
            return Box::pin(personal_sidecar::acquire(guard, account, station, input)).await;
        }
        guard.finish().await?;
    }
    if (!input.stream_scans.is_empty() && input.agent_endpoint.is_none())
        || !input.keypackage_claims.is_empty()
        || !input.mls_group_material_reads.is_empty()
        || !input.mls_roster_reads.is_empty()
    {
        return Err(PersistenceError::Conflict(
            "capability_denied: stream delivery requires its exact native consumer".into(),
        ));
    }
    if input.governed_exact_read.is_some() {
        return Box::pin(remote_exact::acquire(pool, account, station, input)).await;
    }
    if input.remote_watch_read.is_some() {
        return Box::pin(acquire_remote_watch_delivery(pool, account, station, input)).await;
    }
    // Bound the nested admission future without changing the caller stack budget.
    Box::pin(acquire_with_native_reply(
        pool, account, station, input, None,
    ))
    .await
}

pub(crate) async fn acquire_native_message_reply_preparation(
    pool: &crate::PgPool,
    request: coland_storage::NativeMessageReplyPreparation<'_>,
) -> PersistenceResult<Box<dyn AccountContentDeliveryGuard>> {
    let coland_storage::NativeMessageReplyPreparation {
        agent,
        controller,
        caller,
        station,
        source,
        strand,
        input,
        deployment,
    } = request;
    source
        .validate_shape()
        .map_err(PersistenceError::database)?;
    let payload: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
        serde_json::from_value(serde_json::json!(source.event.payload))
            .map_err(PersistenceError::database)?;
    if source.event.kind != arkret_wire::EventKind::MessageCreate
        || source.event.actor_id.as_account_id() != Some(caller)
        || caller == agent
        || caller == controller
        || &payload.strand_id != strand
        || payload.track_name != "discussion"
        || source
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *source
                .commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || !matches!(source.event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        || input.credential_expires_at.is_none()
        || input.agent_session_scope.is_none()
        || input.agent_endpoint.is_none()
        || input.qualified_agent_scope_evidence.is_none()
        || !input.current_views.is_empty()
        || !input.projection_lists.is_empty()
        || !input.realm_link_reads.is_empty()
        || !input.snapshots.is_empty()
        || !input.future_materials.is_empty()
        || !input.notifications.is_empty()
        || !input.exact_reads.is_empty()
        || !input.watch_reads.is_empty()
        || input.remote_watch_read.is_some()
        || input.governed_exact_read.is_some()
        || !input.blobs.is_empty()
        || !input.unresolved_content_realms.is_empty()
        || !input
            .committed_events
            .iter()
            .any(|row| row == &CommittedEventView::Full(source.clone()))
        || input
            .realms
            .iter()
            .any(|realm| source.event.realm_id().as_ref() != Some(realm))
        || input.committed_events.iter().any(|row| match row {
            CommittedEventView::Full(full) => {
                let payload = serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::message::MessageCreatePayload,
                >(serde_json::json!(full.event.payload));
                full.event.kind != arkret_wire::EventKind::MessageCreate
                    || full.event.scope_ref != source.event.scope_ref
                    || payload.as_ref().map_or(true, |payload| {
                        &payload.strand_id != strand || payload.track_name != "discussion"
                    })
            }
            CommittedEventView::Withheld(_) => true,
        })
    {
        return Err(unavailable(
            "native reply has no exact accepted third-party source or trusted credential",
        ));
    }
    Box::pin(acquire_with_native_reply(
        pool,
        agent,
        station,
        input,
        Some(NativeReplyContext {
            controller,
            caller,
            source,
            strand,
            deployment,
        }),
    ))
    .await?
    .ok_or_else(|| unavailable("native reply has no current owned governing cut"))
}

// Revalidate original queued Events on the same locked transaction cut.
async fn revalidate_committed_events_in_connection(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    actor: ActorId,
    realms: &std::collections::BTreeSet<arkret_wire::RealmId>,
    input: &coland_storage::AccountContentDeliveryInput,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    for row in &input.committed_events {
        let realm = row
            .commit()
            .stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if !realms.contains(realm) {
            continue;
        }
        let controller = Box::pin(delivery_reader_in_connection(&mut *conn, realm, &actor, at))
            .await?
            .ok_or_else(|| unavailable("current controller is unavailable"))?;
        let controller_account = controller
            .as_account_id()
            .ok_or_else(|| unavailable("controller is not an Account"))?;
        let accepted = Box::pin(
            crate::committed_disclosure::accepted_full_event_in_connection(
                &mut *conn,
                &row.commit().event_ref,
            ),
        )
        .await?
        .ok_or_else(|| unavailable("delivery has no accepted canonical pair"))?;
        if accepted.commit != *row.commit() {
            return Err(unavailable("queued Commit differs from accepted content"));
        }
        let recovery_reader = crate::policy_current_states::recovery_snapshot_reader(
            conn,
            &accepted.event,
            controller_account,
            account,
        )
        .await?;
        let recovery_policies = if let Some(reader) = recovery_reader {
            let policies = crate::policy_current_states::read_replicated_mls_management_policies(
                conn, realm, &reader,
            )
            .await?;
            crate::agent_management_admission::require_member_event_read(
                &policies,
                realm,
                controller_account,
                account,
                at,
            )?;
            Some(policies)
        } else {
            None
        };
        for recipient in [&actor, &controller] {
            let sidecar_id = Box::pin(crate::sidecar_authority_cut::private_id(
                &mut *conn,
                &row.commit().stream_ref.scope_ref(),
            ))
            .await?;
            let floor = match (&row.commit().stream_ref, sidecar_id.as_ref()) {
                (arkret_wire::StreamRef::Realm { .. }, Some(sidecar_id)) => {
                    if !Box::pin(crate::sidecar_access::participant_in_connection(
                        &mut *conn, realm, sidecar_id, recipient,
                    ))
                    .await?
                    {
                        return Err(unavailable("current Sidecar delivery recipient changed"));
                    }
                    // The complete current snapshot also proves the private
                    // Sidecar's exact readable floor on this governing cut.
                    let recipient = recipient
                        .as_account_id()
                        .ok_or_else(|| unavailable("delivery recipient is not an Account"))?;
                    let material = Box::pin(
                        crate::snapshot_disclosure_gate::account_snapshot_material_in_connection(
                            &mut *conn, realm, recipient,
                        ),
                    )
                    .await?
                    .ok_or_else(|| unavailable("Sidecar delivery floor is unavailable"))?;
                    let floor = material
                        .retention_and_history_floor
                        .stream_floors
                        .into_iter()
                        .find(|floor| floor.stream_ref == row.commit().stream_ref)
                        .ok_or_else(|| unavailable("Sidecar delivery floor is unavailable"))?;
                    if row.commit().stream_position < floor.oldest_position {
                        return Err(unavailable("Sidecar queued position is no longer readable"));
                    }
                    None
                }
                (arkret_wire::StreamRef::Realm { .. }, None) if recovery_policies.is_some() => {
                    crate::account_stream_scan::hosted_project_member_floor(conn, realm, recipient)
                        .await?
                }
                (arkret_wire::StreamRef::Realm { .. }, None) => {
                    Box::pin(
                        crate::account_stream_scan::caller_realm_floor_in_connection(
                            &mut *conn, realm, recipient,
                        ),
                    )
                    .await?
                }
                _ => {
                    return Err(unavailable(
                        "delivery stream has no registered current proof",
                    ));
                }
            };
            if sidecar_id.is_none()
                && floor.as_ref().is_none_or(|floor| {
                    row.commit().stream_position < floor.oldest_position
                        && !crate::committed_disclosure::is_shared_realm_genesis(&accepted)
                })
            {
                return Err(unavailable(
                    "queued position is no longer readable by the recipient",
                ));
            }
        }
        match row {
            CommittedEventView::Full(full) => {
                if full != &accepted
                    || !Box::pin(
                        crate::committed_disclosure::withheld_commit_ids_in_connection(
                            &mut *conn,
                            &[full.commit.commit_id.to_string()],
                        ),
                    )
                    .await?
                    .is_empty()
                {
                    return Err(unavailable(
                        "queued full content is no longer the accepted disclosure",
                    ));
                }
                if !Box::pin(
                    crate::committed_disclosure::full_event_for_member_in_connection(
                        &mut *conn, full, &actor, at,
                    ),
                )
                .await?
                {
                    return Err(PersistenceError::Conflict(
                        "capability_denied: current content is withheld".into(),
                    ));
                }
                let resources =
                    crate::agent_management_admission::event_content_resources(&full.event)?;

                if let Some(policies) = &recovery_policies {
                    crate::agent_management_admission::require_content_policy(
                        policies,
                        realm,
                        controller_account,
                        account,
                        AgentPolicyOperation::Deliver,
                        CapabilityActionId::EventRead,
                        &resources,
                        at,
                    )?;
                } else {
                    Box::pin(require_delivery_policy_in_connection(
                        &mut *conn,
                        realm,
                        controller_account,
                        account,
                        AgentPolicyOperation::Deliver,
                        CapabilityActionId::EventRead,
                        &resources,
                        at,
                    ))
                    .await?;
                }
            }
            CommittedEventView::Withheld(_) => {
                let resources =
                    crate::agent_management_admission::event_content_resources(&accepted.event)?;

                for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
                    Box::pin(require_delivery_policy_in_connection(
                        &mut *conn,
                        realm,
                        controller_account,
                        account,
                        operation,
                        CapabilityActionId::EventRead,
                        &resources,
                        at,
                    ))
                    .await?;
                }
            }
        }
    }
    Ok(())
}

struct DeliveryAuthority<'a> {
    account: &'a AccountId,
    station: &'a DidCoreId,
    actor: ActorId,
}

// Build the physical native reply time proof under the original held cut.
async fn native_reply_time_proof_in_connection(
    conn: &mut AsyncPgConnection,
    authority: DeliveryAuthority<'_>,
    input: &coland_storage::AccountContentDeliveryInput,
    realms: &std::collections::BTreeSet<arkret_wire::RealmId>,
    native_human_pcrs: &std::collections::BTreeMap<AccountId, arkret_wire::RealmId>,
    reply: NativeReplyContext<'_>,
) -> PersistenceResult<NativeReplyTimeProof> {
    let DeliveryAuthority {
        account,
        station,
        actor,
    } = authority;
    let realm = &reply
        .source
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if realms.len() != 1
        || !realms.contains(realm)
        || input
            .qualified_agent_scope_evidence
            .as_ref()
            .map(|e| &e.accepted_binding().controller_account)
            != Some(reply.controller)
    {
        return Err(unavailable(
            "native reply controller or governing Realm differs",
        ));
    }
    // Authentication refresh happens before acquire. These original native
    // observations bind exact AA heads under the held current cut, never a
    // fabricated active default or a product account projection.
    for (human, pcr) in native_human_pcrs {
        let observation = input
            .account_status_observations
            .iter()
            .find(|observation| observation.record().account_id == *human);
        Box::pin(
            crate::human_account_identity::require_accepted_human_identity(
                &mut *conn,
                human,
                pcr,
                station,
                observation,
            ),
        )
        .await?;
    }
    let source = Box::pin(crate::realm_authorization_cut::owned_source_in_connection(
        &mut *conn,
        realm,
        &actor,
        arkret_canonical::Timestamp::now(),
        true,
    ))
    .await?
    .ok_or_else(|| unavailable("native reply has no accepted owned source"))?;
    let owner_actor = ActorId::account(reply.controller.clone());
    let agent_cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
        &mut *conn, realm, &actor,
    ))
    .await?;
    let controller_cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
        &mut *conn,
        realm,
        &owner_actor,
    ))
    .await?;
    let (target, facts) = Box::pin(agent_cut.native_message_reply_target_in_connection(
        &mut *conn,
        &reply.source.event.scope_ref,
        reply.strand,
        &controller_cut,
        &ActorId::account(reply.caller.clone()),
    ))
    .await?;
    Box::pin(
        crate::agent_interaction_current_states::require_current_public_in_connection(
            &mut *conn,
            realm,
            reply.controller,
            account,
        ),
    )
    .await?;
    Box::pin(
        crate::agent_participation_admission::require_native_reply_current(
            &mut *conn,
            account,
            &reply.source.event.scope_ref,
            reply.strand,
            station,
            reply.deployment,
        ),
    )
    .await?;
    let policies = Box::pin(
        crate::policy_current_states::read_scoped_agent_management_policies_in_connection(
            &mut *conn, realm,
        ),
    )
    .await?;
    let mut input_resources = Vec::new();
    let mut body_events = Vec::new();
    for row in &input.committed_events {
        let CommittedEventView::Full(full) = row else {
            return Err(unavailable(
                "native reply model input cannot use withheld bytes",
            ));
        };
        agent_cut.require_unreserved_native_message_body(
            &controller_cut,
            &full.event,
            &source,
            arkret_canonical::Timestamp::now(),
        )?;
        let resources = crate::agent_management_admission::event_content_resources(&full.event)?;
        for action in [
            CapabilityActionId::EventRead,
            CapabilityActionId::ObjectReadContent,
        ] {
            input_resources.push((resources.clone(), action));
        }
        body_events.push(full.event.clone());
    }
    let proof = NativeReplyTimeProof {
        checked_at: arkret_canonical::Timestamp::now(),
        agent: account.clone(),
        controller: reply.controller.clone(),
        agent_cut,
        controller_cut,
        source,
        target: target.clone(),
        facts: facts.clone(),
        policies,
        input_resources,
        body_events,
    };
    Ok(proof)
}

#[derive(Default)]
struct QueuedContentFacts {
    object_sources: std::collections::BTreeMap<
        arkret_wire::RealmId,
        Vec<(arkret_wire::Event, CapabilityActionId)>,
    >,
    positive_actions: Vec<(
        crate::realm_authorization_cut::RealmAuthorizationCut,
        arkret_wire::WireResourceSelector,
        Vec<&'static str>,
    )>,
    blob_scope_operations: Vec<(
        ActorId,
        arkret_wire::WireResourceSelector,
        coland_storage::OperationFacts,
        CapabilityActionId,
    )>,
    blob_source_actions: std::collections::BTreeSet<(arkret_wire::EventId, &'static str)>,
}

// Preserve queued material checks on the caller's existing transaction cut.
async fn revalidate_projection_inputs_in_connection(
    conn: &mut AsyncPgConnection,
    authority: DeliveryAuthority<'_>,
    realms: &std::collections::BTreeSet<arkret_wire::RealmId>,
    input: &mut coland_storage::AccountContentDeliveryInput,
    facts: &mut QueuedContentFacts,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let DeliveryAuthority {
        account,
        station,
        actor,
    } = authority;
    let QueuedContentFacts {
        object_sources,
        positive_actions,
        blob_scope_operations: _,
        blob_source_actions: _,
    } = facts;
    if !input.realm_link_reads.is_empty() {
        let sources = Box::pin(crate::realm_reads::revalidate_in_connection(
            conn, &actor, station, input,
        ))
        .await?;
        for full in sources {
            let source = CommittedEventView::Full(full);
            if !input.committed_events.contains(&source) {
                input.committed_events.push(source);
            }
        }
        for realm in input
            .realm_link_reads
            .iter()
            .map(|(list, _)| &list.realm_id)
        {
            let controller = delivery_reader_in_connection(conn, realm, &actor, at)
                .await?
                .ok_or_else(|| unavailable("Realm read controller is unavailable"))?;
            let owner = controller
                .as_account_id()
                .ok_or_else(|| unavailable("Realm read controller is not an Account"))?;
            let resources = [
                arkret_models_kernel::governance::operation_wire::PolicyResourceSelector {
                    kind:
                        arkret_models_kernel::governance::operation_wire::PolicyResourceKind::Realm,
                    realm_id: Some(realm.clone()),
                    resource_ref: Some(realm.to_string()),
                },
            ];
            for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
                Box::pin(require_delivery_policy_in_connection(
                    conn,
                    realm,
                    owner,
                    account,
                    operation,
                    CapabilityActionId::EventRead,
                    &resources,
                    at,
                ))
                .await?;
            }
        }
    }
    for (realm, include_terminal, spaces, strands) in &input.projection_lists {
        if !realms.contains(realm) {
            continue;
        }
        let controller = delivery_reader_in_connection(&mut *conn, realm, &actor, at)
            .await?
            .ok_or_else(|| unavailable("projection controller is unavailable"))?;
        let owner = controller
            .as_account_id()
            .ok_or_else(|| unavailable("projection controller is not an Account"))?;
        if !crate::object_projection_reads::projection_lists_match_in_connection(
            &mut *conn,
            realm,
            &actor,
            *include_terminal,
            spaces,
            strands,
            owner,
        )
        .await?
        {
            return Err(unavailable(
                "queued projection list differs from the current complete cut",
            ));
        }
    }
    for (request, outcome) in &input.exact_reads {
        if crate::sidecar_authority_cut::private_id(conn, &request.stream_ref.scope_ref())
            .await?
            .is_some()
        {
            let coland_storage::SelfExactCurrentRead::Answer(fresh) = Box::pin(
                crate::self_current_reads::exact_current_state_in_connection(
                    conn, request, account, station,
                ),
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
            else {
                return Err(unavailable("private current is unavailable"));
            };
            if arkret_canonical::canonical_json_bytes(&fresh).map_err(PersistenceError::database)?
                != arkret_canonical::canonical_json_bytes(outcome)
                    .map_err(PersistenceError::database)?
            {
                return Err(unavailable("private current changed"));
            }
            continue;
        }
        if !realms.contains(
            request
                .stream_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        ) {
            continue;
        }
        let owner = delivery_reader_in_connection(
            &mut *conn,
            request
                .stream_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &actor,
            at,
        )
        .await?
        .ok_or_else(|| unavailable("exact current controller is unavailable"))?;
        let owner = owner
            .as_account_id()
            .ok_or_else(|| unavailable("current controller is not an Account"))?;
        for recipient in [account, owner] {
            let fresh = Box::pin(
                crate::self_current_reads::exact_current_state_in_connection(
                    &mut *conn, request, recipient, station,
                ),
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
            let coland_storage::SelfExactCurrentRead::Answer(fresh) = fresh else {
                return Err(unavailable(
                    "exact current is not currently disclosed to both recipients",
                ));
            };
            if arkret_canonical::canonical_json_bytes(&fresh).map_err(PersistenceError::database)?
                != arkret_canonical::canonical_json_bytes(outcome)
                    .map_err(PersistenceError::database)?
            {
                return Err(unavailable(
                    "queued exact current differs from the held cut",
                ));
            }
        }
        use arkret_models_applet::exact_current_state::{
            ExactCurrentState as Entry, ExactCurrentStateReadResponseBody as Outcome,
        };
        let Outcome::Present {
            current_state: entry,
            ..
        } = outcome
        else {
            return Err(unavailable(
                "owned absence disclosure has no complete target proof",
            ));
        };
        let (stream, revision) = match entry {
            Entry::MessageRevision(row) => (&request.stream_ref, &row.revision),
            Entry::Relation(row) => (&request.stream_ref, &row.revision),
            Entry::StrandWatch(row) => (&request.stream_ref, &row.revision),
            Entry::MemberJoinOrigin(row) => (&request.stream_ref, &row.revision),
            Entry::Sidecar(row) => (&request.stream_ref, &row.revision),
            Entry::ModerationState(row) => (&request.stream_ref, &row.revision),
            Entry::AgentInteraction(row) => (&request.stream_ref, &row.revision),
            Entry::CapabilityGrant(row) => (&request.stream_ref, &row.revision),
            Entry::Policy(row) => (&request.stream_ref, &row.revision),
            Entry::AppletRegistration(row) => (&request.stream_ref, &row.revision),
            Entry::CalendarScheduleSource(row) => (&request.stream_ref, &row.revision),
        };
        if matches!(entry, Entry::Policy(_)) {
            let target = crate::policy_current_states::management_policy_scope_target(
                request
                    .stream_ref
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                stream,
            )?;
            let actions = arkret_schema::capability_actions_for_event_kind(
                arkret_wire::EventKind::PolicySet.as_str(),
            )
            .filter(|action| action.required_evaluator_checks.is_empty())
            .map(|action| action.action.as_str())
            .collect::<Vec<_>>();
            for recipient in [account, owner] {
                let cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
                    &mut *conn,
                    request
                        .stream_ref
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                    &ActorId::account(recipient.clone()),
                ))
                .await?;
                if !cut.permits_unreserved_current_actions(&actions, &target, at) {
                    return Err(unavailable("Policy current action coverage changed"));
                }
                positive_actions.push((cut, target.clone(), actions.clone()));
            }
        }
        let event = current_source_in_connection(
            &mut *conn,
            request
                .stream_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            stream,
            revision,
        )
        .await?;
        Box::pin(require_owned_current_source_in_connection(
            &mut *conn, &event, owner, account, at,
        ))
        .await?;
        object_sources
            .entry(
                request
                    .stream_ref
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .clone(),
            )
            .or_default()
            .push((event, CapabilityActionId::ObjectRead));
    }
    for (request, outcome) in &input.watch_reads {
        if !realms.contains(&request.realm_id) {
            continue;
        }
        let fresh = Box::pin(
            crate::self_current_reads::strand_watch_current_in_connection(
                &mut *conn, request, account, station,
            ),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        let coland_storage::SelfExactCurrentRead::Answer(fresh) = fresh else {
            return Err(unavailable("watch current is unavailable at the held cut"));
        };
        if arkret_canonical::canonical_json_bytes(&fresh).map_err(PersistenceError::database)?
            != arkret_canonical::canonical_json_bytes(outcome)
                .map_err(PersistenceError::database)?
        {
            return Err(unavailable(
                "queued watch current differs from the held cut",
            ));
        }
        let owner = delivery_reader_in_connection(&mut *conn, &request.realm_id, &actor, at)
            .await?
            .ok_or_else(|| unavailable("watch current controller is unavailable"))?;
        let owner = owner
            .as_account_id()
            .ok_or_else(|| unavailable("current controller is not an Account"))?;
        // The self-only watch cell is confirmed above, including native
        // never-written proof. Its content boundary is the actual Strand;
        // another recipient's watch cell is never a substitute read source.
        let material = Box::pin(
            crate::authority_commit::realm_state_snapshot_material_in_connection(
                &mut *conn,
                &request.realm_id,
            ),
        )
        .await?
        .ok_or_else(|| unavailable("watch target current material is unavailable"))?;
        let (generation, head) = match outcome {
            coland_storage::WatchCellRead::Current {
                governance_generation,
                stream_head,
                ..
            }
            | coland_storage::WatchCellRead::NeverWritten {
                governance_generation,
                stream_head,
                ..
            } => (*governance_generation, stream_head),
        };
        if material.governance_generation != generation
            || !material.visible_stream_heads.contains(head)
        {
            return Err(unavailable(
                "watch target differs from its confirmed current cut",
            ));
        }
        let row = material
            .current_state_entries
            .iter()
            .find(|row| {
                let arkret_wire::CurrentState::Value { selector, .. } = row;
                matches!(selector, arkret_wire::CurrentSelector::Strand { strand_id }
                if strand_id == &request.strand_id)
            })
            .ok_or_else(|| unavailable("watch target Strand current is unavailable"))?;
        let arkret_wire::CurrentState::Value { revision, .. } = row;
        if revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
        {
            return Err(unavailable(
                "watch target Strand is outside its confirmed prefix",
            ));
        }
        let event =
            current_source_in_connection(&mut *conn, &request.realm_id, &head.stream_ref, revision)
                .await?;
        Box::pin(require_owned_content_source_in_connection(
            &mut *conn,
            &event,
            owner,
            account,
            at,
            CapabilityActionId::StrandRead,
        ))
        .await?;
        object_sources
            .entry(request.realm_id.clone())
            .or_default()
            .push((event, CapabilityActionId::StrandRead));
    }
    Ok(())
}

// Preserve queued material checks on the caller's existing transaction cut.
async fn revalidate_content_inputs_in_connection(
    conn: &mut AsyncPgConnection,
    authority: DeliveryAuthority<'_>,
    realms: &std::collections::BTreeSet<arkret_wire::RealmId>,
    input: &mut coland_storage::AccountContentDeliveryInput,
    facts: &mut QueuedContentFacts,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let DeliveryAuthority {
        account,
        station,
        actor,
    } = authority;
    let QueuedContentFacts {
        object_sources,
        positive_actions: _,
        blob_scope_operations,
        blob_source_actions,
    } = facts;
    for realm in realms {
        if direct_delivery_in_connection(conn, realm).await? {
            continue;
        }
        Box::pin(delivery_source_in_connection(
            &mut *conn, realm, &actor, at, true,
        ))
        .await?
        .ok_or_else(|| unavailable("current owned Agent source is unavailable"))?;
    }
    for delta in &input.notifications {
        let Some(content) = delta.ordinary_projection() else {
            continue;
        };
        if !realms.contains(
            content
                .scope_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        ) {
            continue;
        }
        let arkret_models_collaboration::objects::read_receipts::NotificationIdentity::Projection(
            id,
        ) = &delta.id;
        content
            .verify_id(account, id)
            .map_err(|_| unavailable("ordinary notification recipient differs"))?;
        let stored = sql_query("SELECT projection_data AS value FROM notifications WHERE projection_id=$1 AND recipient_actor_id=$2 AND realm_id=$3 AND source_event_id=$4 AND projection_action='upsert' FOR SHARE")
            .bind::<Text,_>(id.as_str())
            .bind::<Text,_>(actor.to_string())
            .bind::<Text,_>(content.scope_ref.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
            .bind::<Text,_>(content.source_event_id.as_str())
            .get_result::<ValueRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| unavailable("ordinary notification current source changed"))?;
        let mut original: arkret_models_collaboration::objects::read_receipts::OrdinaryProjectionContent = serde_json::from_value(stored.value).map_err(PersistenceError::database)?;
        original
            .verify_id(account, id)
            .map_err(|_| unavailable("stored notification recipient differs"))?;
        // The original channel budget may omit a preview, never replace it.
        if content.preview.is_none() {
            original.preview = None;
        }
        if &original != content {
            return Err(unavailable(
                "queued notification differs from its current source",
            ));
        }
        let full = crate::committed_disclosure::accepted_full_event_in_connection(
            &mut *conn,
            &content.source_event_id,
        )
        .await?
        .ok_or_else(|| unavailable("ordinary notification has no accepted source"))?;
        if full
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *content
                .scope_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        {
            return Err(unavailable("ordinary notification source Realm differs"));
        }
        let view = CommittedEventView::Full(full);
        if !input.committed_events.contains(&view) {
            input.committed_events.push(view);
        }
    }
    for (blob_ref, original, action) in &input.blobs {
        if !matches!(
            action,
            CapabilityActionId::ObjectReadContent | CapabilityActionId::ObjectReadMetadata
        ) {
            return Err(unavailable(
                "attachment has no registered content surface action",
            ));
        }
        let realm = original
            .realm_id()
            .map(arkret_wire::RealmId::new)
            .transpose()
            .map_err(PersistenceError::database)?;
        let Some(realm) = realm.filter(|realm| realms.contains(realm)) else {
            continue;
        };
        let held = crate::blobs::blob_for_delivery_in_connection(&mut *conn, blob_ref)
            .await?
            .ok_or_else(|| unavailable("attachment current metadata is unavailable"))?;
        if &held != original || held.redacted || held.legal_hold {
            return Err(unavailable("attachment current source changed"));
        }
        let sources = sql_query("SELECT e.envelope->>'event_id' AS event_id FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=$1 AND e.state='committed' AND e.kind='ak.message.create' AND e.envelope->'payload'->'blob_refs' ? $2 ORDER BY e.envelope->>'event_id'")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(blob_ref.as_str()).load::<SourceEventRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let owner = delivery_reader_in_connection(&mut *conn, &realm, &actor, at)
            .await?
            .ok_or_else(|| unavailable("attachment controller is unavailable"))?;
        let owner = owner
            .as_account_id()
            .ok_or_else(|| unavailable("attachment controller is not an Account"))?;
        let mut selected = None;
        for source in sources {
            let id =
                arkret_wire::EventId::new(source.event_id).map_err(PersistenceError::database)?;
            let full =
                crate::committed_disclosure::accepted_full_event_in_connection(&mut *conn, &id)
                    .await?
                    .ok_or_else(|| unavailable("attachment has no accepted producer"))?;
            let body: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
                serde_json::from_value(
                    serde_json::to_value(&full.event.payload)
                        .map_err(PersistenceError::database)?,
                )
                .map_err(PersistenceError::database)?;
            if !body
                .blob_refs
                .iter()
                .any(|value| value == blob_ref.as_str())
                || full
                    .event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    != realm
            {
                return Err(unavailable("attachment original signed binding differs"));
            }
            if !crate::committed_disclosure::withheld_commit_ids_in_connection(
                &mut *conn,
                &[full.commit.commit_id.to_string()],
            )
            .await?
            .is_empty()
                || !crate::committed_disclosure::full_event_for_member_in_connection(
                    &mut *conn, &full, &actor, at,
                )
                .await?
            {
                continue;
            }
            let authorized: PersistenceResult<()> = async {
        let mut resources =
            crate::agent_management_admission::event_content_resources(&full.event)?;
        let resource = arkret_models_kernel::governance::operation_wire::PolicyResourceSelector {
            kind: arkret_models_kernel::governance::operation_wire::PolicyResourceKind::Object,
            realm_id: Some(realm.clone()),
            resource_ref: Some(blob_ref.as_str().to_owned()),
        };
        if !resources.contains(&resource) {
            resources.push(resource);
        }

        for operation in [AgentPolicyOperation::Read, AgentPolicyOperation::Deliver] {
            Box::pin(require_delivery_policy_in_connection(
                &mut *conn,
                &realm,
                owner,
                account,
                operation,
                *action,
                &resources,
                at,
            ))
            .await?;
        }
                for recipient in [account, owner] {
                    let recipient_actor = ActorId::account(recipient.clone());
                    let cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
                        &mut *conn, &realm, &recipient_actor,
                    )).await?;
                    let source = Box::pin(delivery_source_in_connection(
                        &mut *conn, &realm, &recipient_actor, at, false,
                    )).await?;
                    cut.require_content_read_constraints(
                        &full.event, at, source, *action,
                    )?;
                }
                Ok(())
            }.await;
            match authorized {
                Ok(()) => {
                    selected = Some(full);
                    break;
                }
                Err(error)
                    if error.conflict_code()
                        == Some(coland_storage::ConflictCode::CapabilityDenied) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let full = selected
            .ok_or_else(|| unavailable("attachment has no currently readable signed source"))?;
        let cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
            &mut *conn, &realm, &actor,
        ))
        .await?;
        let (_, facts) = cut.content_scope_facts(&full.event, *action)?;
        let mut target = arkret_wire::WireResourceSelector::realm(realm.clone());
        target.kind = arkret_wire::ResourceSelectorKind::Blob;
        target.blob_ref = Some(blob_ref.clone());
        blob_scope_operations.push((actor.clone(), target, facts, *action));
        blob_source_actions.insert((full.event.event_id.clone(), action.as_str()));
        object_sources
            .entry(realm)
            .or_default()
            .push((full.event.clone(), *action));
    }
    for realm in realms {
        if input.unresolved_content_realms.contains(realm) {
            return Err(unavailable(
                "the content carrier has no current target proof",
            ));
        }
        let views = input
            .current_views
            .iter()
            .filter(|view| &view.realm_id == realm);
        let snapshots = input
            .snapshots
            .iter()
            .filter(|snapshot| &snapshot.realm_id == realm);
        if input
            .current_views
            .iter()
            .any(|view| &view.realm_id == realm)
            || input
                .snapshots
                .iter()
                .any(|snapshot| &snapshot.realm_id == realm)
        {
            let current = if input
                .current_views
                .iter()
                .any(|view| &view.realm_id == realm)
            {
                Some(
                    Box::pin(
                        crate::snapshot_disclosure_gate::account_snapshot_material_in_connection(
                            &mut *conn, realm, account,
                        ),
                    )
                    .await?
                    .ok_or_else(|| unavailable("current disclosure material is unavailable"))?,
                )
            } else {
                None
            };
            for row in input
                .current_views
                .iter()
                .filter(|view| &view.realm_id == realm)
                .flat_map(|view| &view.entries)
                .chain(
                    input
                        .snapshots
                        .iter()
                        .filter(|snapshot| &snapshot.realm_id == realm)
                        .flat_map(|snapshot| &snapshot.current_state_entries),
                )
            {
                let arkret_wire::CurrentState::Value { revision, .. } = row;
                object_sources.entry(realm.clone()).or_default().push((
                    current_source_by_revision_in_connection(&mut *conn, realm, revision).await?,
                    CapabilityActionId::ObjectRead,
                ));
            }
            for view in views {
                let current = current
                    .as_ref()
                    .expect("current views have a disclosure cut");
                view.validate()
                    .map_err(|error| unavailable(&error.to_string()))?;
                if view.governance_generation != current.governance_generation
                    || view
                        .entries
                        .iter()
                        .any(|row| !current.current_state_entries.contains(row))
                    || view
                        .stream_heads
                        .iter()
                        .any(|head| !current.visible_stream_heads.contains(head))
                {
                    return Err(unavailable(
                        "queued current bytes no longer match the current disclosure cut",
                    ));
                }
            }
            for snapshot in snapshots {
                // Recheck the original signed slice at this held permission cut.
                // Advancing current values or heads does not rewrite its bytes.
                Box::pin(
                    crate::issued_realm_snapshots::recheck_disclosure_in_connection(
                        &mut *conn, account, station, snapshot,
                    ),
                )
                .await?;
            }
        }
    }
    for welcome in &input.future_materials {
        // Native Sidecar deliveries use their dedicated guard.
        let Some(realm) = welcome.effective_scope.realm_id() else {
            continue;
        };
        if !realms.contains(realm) {
            continue;
        }
        welcome
            .validate_shape()
            .map_err(|error| unavailable(&error.to_string()))?;
        if welcome.recipient_actor_id != actor {
            return Err(unavailable("future material recipient differs"));
        }
        let full = crate::committed_disclosure::accepted_full_event_in_connection(
            &mut *conn,
            &welcome.commit_event_ref,
        )
        .await?
        .ok_or_else(|| unavailable("future material has no accepted producer"))?;
        if full.event.scope_ref != welcome.effective_scope
            || !crate::committed_disclosure::full_welcome_event_for_member_in_connection(
                &mut *conn, &full, &actor, at,
            )
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    stage = "future_material_disclosure_error",
                    "owned future material delivery is unavailable"
                );
            })?
        {
            tracing::warn!(
                stage = "future_material_disclosure",
                "owned future material delivery is unavailable"
            );
            return Err(unavailable(
                "future material has no current disclosure proof",
            ));
        }
        let queued = sql_query("SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries WHERE welcome_id=$1 AND state='queued' AND delivery_json=$2) AS present")
            .bind::<Text,_>(welcome.welcome_id.as_str())
            .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(welcome).map_err(PersistenceError::database)?)
            .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        if !queued {
            return Err(unavailable("future material queue source changed"));
        }
        require_welcome_delivery_policy(conn, realm, &actor, account, &full, at).await?;
    }
    Box::pin(revalidate_committed_events_in_connection(
        &mut *conn,
        account,
        actor.clone(),
        realms,
        input,
        at,
    ))
    .await?;
    Ok(())
}

mod agent_membership;

async fn require_welcome_delivery_policy(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    actor: &ActorId,
    account: &AccountId,
    full: &arkret_wire::CommittedEventFullView,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let controller = delivery_reader_in_connection(&mut *conn, realm, actor, at)
        .await?
        .ok_or_else(|| unavailable("future material controller is unavailable"))?;
    let owner = controller
        .as_account_id()
        .ok_or_else(|| unavailable("controller is not an Account"))?;
    let resources = crate::agent_management_admission::event_content_resources(&full.event)?;

    if !direct_delivery_in_connection(conn, realm).await? {
        if !crate::authority_commit::accepted_current_member_joined_in_connection(
            conn,
            realm,
            &controller,
        )
        .await?
        {
            return Err(unavailable("the current controller is not joined"));
        }
        let current = sql_query(
            "SELECT EXISTS(SELECT 1 FROM member_state_current_states
             WHERE realm_id=$1 AND member_id=$2 AND current_stream_position<=$3) AS present",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(controller.to_string())
        .bind::<diesel::sql_types::BigInt, _>(full.commit.stream_position as i64)
        .get_result::<crate::query_rows::ExistsRow>(conn)
        .await
        .map_err(PersistenceError::database)?;
        if !current.present {
            return Err(unavailable("Welcome predates controller membership"));
        }

        let policies = crate::policy_current_states::read_replicated_mls_management_policies(
            conn, realm, owner,
        )
        .await?;
        crate::agent_management_admission::require_content_policy(
            &policies,
            realm,
            owner,
            account,
            AgentPolicyOperation::Deliver,
            CapabilityActionId::EventRead,
            &resources,
            at,
        )?;
    }
    Ok(())
}

/// Shared by page selection and the final handoff. Only local verified
/// evidence is consulted. A missing proof can recover without a new Welcome.
pub(crate) async fn welcome_eligible(
    conn: &mut AsyncPgConnection,
    welcome: &arkret_wire::MlsWelcomeDelivery,
) -> PersistenceResult<bool> {
    let actor = &welcome.recipient_actor_id;
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    let Some(realm) = welcome.effective_scope.realm_id() else {
        return Ok(false);
    };
    let Some(full) = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &welcome.commit_event_ref,
    )
    .await?
    else {
        return Ok(false);
    };
    if full.event.scope_ref != welcome.effective_scope
        || full.event.kind != arkret_wire::EventKind::MlsCommit
    {
        return Ok(false);
    }
    if crate::sidecar_authority_cut::private_id(conn, &welcome.effective_scope)
        .await?
        .is_some()
    {
        return crate::sidecar_access::handshake_event_in_connection(conn, &full.event, actor)
            .await;
    }
    if !crate::authority_commit::accepted_current_member_joined_in_connection(conn, realm, actor)
        .await?
    {
        return Ok(false);
    }
    let digest = welcome
        .durable_receipt_digest()
        .map_err(PersistenceError::database)?;
    let member = sql_query(
        "SELECT EXISTS(
           SELECT 1 FROM member_state_current_states m
           JOIN keypackage_claim_welcome_bindings b ON b.claim_id=$4 AND b.welcome_id=$5
             AND b.commit_event_ref=$6 AND b.welcome_digest=$7
           JOIN peer_keypackage_claims l USING(source_id,claim_request_token)
           LEFT JOIN realm_claim_issuer_histories h USING(source_id,claim_request_token)
           CROSS JOIN LATERAL jsonb_array_elements(COALESCE(l.outcome,h.closed_claim_outcome)->'claims') c
           WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join'
             AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)
             AND m.current_stream_position<=$3 AND c->>'claim_id'=$4
             AND (c#>>'{claim_attestation,target_membership_commit_id}' IS NULL
               OR c#>>'{claim_attestation,target_membership_commit_id}'=m.current_commit_id)
             AND NOT EXISTS(SELECT 1 FROM replica_stream_anchors a
               WHERE a.realm_id=m.realm_id AND a.anchor_commit_id IS NULL)
         ) AS present",
    )
    .bind::<Text,_>(realm.as_str())
    .bind::<Text,_>(actor.to_string())
    .bind::<diesel::sql_types::BigInt,_>(full.commit.stream_position as i64)
    .bind::<Text,_>(welcome.keypackage_claim_ref.as_str())
    .bind::<Text,_>(welcome.welcome_id.as_str())
    .bind::<Text,_>(welcome.commit_event_ref.as_str())
    .bind::<Text,_>(digest.to_string())
    .get_result::<crate::query_rows::ExistsRow>(conn)
    .await.map_err(PersistenceError::database)?;
    if !member.present {
        return Ok(false);
    }
    let at = arkret_canonical::Timestamp::now();
    if !Box::pin(
        crate::committed_disclosure::full_welcome_event_for_member_in_connection(
            conn, &full, actor, at,
        ),
    )
    .await?
    {
        return Ok(false);
    }
    if matches!(
        welcome.recipient_endpoint,
        arkret_wire::EndpointId::AgentRuntime { .. }
    ) {
        require_welcome_delivery_policy(conn, realm, actor, account, &full, at).await?;
    }
    Ok(true)
}

pub(crate) async fn lock_queued_welcomes(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<()> {
    for welcome in &input.future_materials {
        let queued = sql_query("SELECT true AS present FROM mls_welcome_deliveries WHERE welcome_id=$1 AND state='queued' AND delivery_json=$2 FOR SHARE")
        .bind::<Text,_>(welcome.welcome_id.as_str()).bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(welcome))
        .get_result::<crate::query_rows::ExistsRow>(conn).await.optional().map_err(PersistenceError::database)?;
        if queued.is_none()
            || welcome.recipient_actor_id.as_account_id() != Some(account)
            || !Box::pin(welcome_eligible(conn, welcome)).await?
        {
            return Err(unavailable("Welcome is not currently deliverable"));
        }
    }
    Ok(())
}

async fn acquire_with_native_reply(
    pool: &crate::PgPool,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
    reply: Option<NativeReplyContext<'_>>,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    let input = input.clone();
    let mut guard = DeliveryGuard::begin(pool).await?;
    lock_scope_evidence_owner(guard.connection(), &input).await?;
    if input.agent_endpoint.is_some() {
        Box::pin(lock_queued_welcomes(guard.connection(), account, &input)).await?;
    }
    if let Some(items) = input.agent_membership_list.as_deref() {
        return Box::pin(agent_membership::acquire(
            guard, account, station, &input, items,
        ))
        .await;
    }
    let mut realms = std::collections::BTreeSet::new();
    let candidates = input
        .realms
        .iter()
        .chain(
            input
                .committed_events
                .iter()
                .filter_map(|row| row.commit().realm_id()),
        )
        .chain(
            input
                .realm_link_reads
                .iter()
                .map(|(list, _)| &list.realm_id),
        )
        .chain(input.current_views.iter().map(|view| &view.realm_id))
        .chain(
            input
                .snapshots
                .iter()
                .filter_map(|snapshot| Some(&snapshot.realm_id)),
        )
        .chain(
            input
                .future_materials
                .iter()
                .filter_map(|welcome| welcome.effective_scope.realm_id()),
        )
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let private_delivery = input.agent_endpoint.is_some()
        && personal_sidecar::requested(guard.connection(), &input).await?;
    for realm in &candidates {
        // A private Realm has its own stream. It is not an additional project
        // delivery merely because its recipient is also an owned Agent.
        if private_delivery
            && crate::sidecar_authority_cut::private_id(
                guard.connection(),
                &arkret_wire::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
            )
            .await?
            .is_some()
        {
            continue;
        }
        let purpose = crate::account_stream_scan::realm_purpose(guard.connection(), realm).await?;
        use arkret_models_kernel::events_payloads::realm::RealmPurpose;
        if purpose == Some(RealmPurpose::Sidecar) {
            return Err(unavailable(
                "no authenticated current governing delivery barrier",
            ));
        }
        let direct = purpose == Some(RealmPurpose::DirectConversation);
        let agent_profile = input.agent_endpoint.is_some()
            || input.agent_session_scope.is_some()
            || input.qualified_agent_scope_evidence.is_some()
            || (direct
                && crate::realm_authorization_cut::is_owned_agent_in_connection(
                    guard.connection(),
                    realm,
                    account,
                )
                .await?);
        if direct && agent_profile {
            if reply.is_some() {
                return Err(unavailable(
                    "native public reply requires an ordinary governing scope",
                ));
            }
            realms.insert(realm.clone());
        } else if crate::committed_disclosure::ordinary_agent_read_ceiling(purpose)
            && crate::realm_authorization_cut::is_owned_agent_in_connection(
                guard.connection(),
                realm,
                account,
            )
            .await?
        {
            realms.insert(realm.clone());
        }
    }
    if private_delivery {
        if !realms.is_empty() || reply.is_some() {
            return Err(unavailable(
                "mixed project and private delivery requires independent authority cuts",
            ));
        }
        return Box::pin(personal_sidecar::acquire(guard, account, station, &input)).await;
    }
    if !input.stream_scans.is_empty() && realms.is_empty() {
        return Err(PersistenceError::Conflict(
            "capability_denied: no current Agent history authority".into(),
        ));
    }
    if realms.is_empty() && reply.is_some() {
        return Err(unavailable(
            "native reply is not at its current governing owned cut",
        ));
    }
    if realms.is_empty() {
        guard.finish().await?;
        return Box::pin(crate::realm_reads::ordinary_delivery_guard(
            pool, account, station, &input,
        ))
        .await;
    }
    // Keep the ordinary branch out of the owned-content state machine. Both
    // branches preserve the same transaction and handoff ownership rules.
    Box::pin(acquire_owned_delivery_guard(
        guard, account, station, input, realms, reply,
    ))
    .await
}

/// Verify an addressed Welcome or the runtime's own exact recovery original
/// against the current governing replica cut before holding its local handoff.
fn require_replicated_mls_delivery_cut<'a>(
    conn: &'a mut AsyncPgConnection,
    account: &'a AccountId,
    station: &'a DidCoreId,
    realm: &'a arkret_wire::RealmId,
    input: &'a coland_storage::AccountContentDeliveryInput,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    Box::pin(async move {
        use arkret_models_kernel::events_payloads::realm::RealmPurpose;
        use arkret_wire::{EndpointId, ScopeRef, StreamRef};
        let denied = || unavailable("no authenticated current governing delivery barrier");
        if (!input.agent_welcome_queue_page && input.exact_event_read.is_none())
            || &account.station_id != station
            || crate::account_stream_scan::realm_purpose(conn, realm).await?
                != Some(RealmPurpose::Collaboration)
        {
            return Err(denied());
        }
        let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
        let physical = EndpointId::AgentRuntime {
            verification_method: endpoint.verification_method.clone(),
        };
        let actor = ActorId::account(account.clone());
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let verified_position = crate::replica_authorization::verified_head(conn, &stream)
            .await?
            .ok_or_else(denied)?
            .stream_position;
        let controller =
            delivery_reader_in_connection(conn, realm, &actor, arkret_canonical::Timestamp::now())
                .await?
                .ok_or_else(denied)?;
        let mut membership_floor = 0;
        for member in [actor.clone(), controller] {
            let join =
                crate::replica_authorization::current_actor_join_commit(conn, realm, &member)
                    .await?
                    .ok_or_else(denied)?;
            membership_floor = membership_floor.max(join.stream_position);
        }
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        if let Some(id) = &input.exact_event_read {
            use arkret_event_draft::EventPayloadExt as _;
            let [CommittedEventView::Full(full)] = input.committed_events.as_slice() else {
                return Err(denied());
            };
            if &full.event.event_id != id
                || full.commit.event_ref != *id
                || full.event.kind != arkret_wire::EventKind::MlsCommit
                || full.event.scope_ref != scope
                || full.commit.stream_ref != stream
                || full.event.actor_id != actor
                || !(membership_floor..=verified_position).contains(&full.commit.stream_position)
                || !full
                    .event
                    .producer_proof
                    .as_ref()
                    .is_some_and(|proof| proof.verification_method == endpoint.verification_method)
            {
                return Err(denied());
            }
            let payload = full.event.as_mls_commit().map_err(|_| denied())?;
            let binding = payload.recovery_binding().ok_or_else(denied)?;
            if binding.replacement.actor_id != actor
                || binding.replacement.endpoint != physical
                || binding.authorization_event_ref != endpoint.authorization_ref.event_id
            {
                return Err(denied());
            }
            // The canonical pair, policy history and Read/Deliver decisions are
            // independently revalidated below, under this same locked transaction.
            return Ok(());
        }
        let matching_positions: Vec<usize> = input
            .future_materials
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                (item.effective_scope.realm_id() == Some(realm)).then_some(index)
            })
            .collect();
        if matching_positions.is_empty() {
            return Err(denied());
        }
        for index in matching_positions {
            let welcome = &input.future_materials[index];
            if welcome.recipient_actor_id != actor
                || welcome.recipient_endpoint != physical
                || welcome.effective_scope != scope
            {
                return Err(denied());
            }
            let queued = sql_query(
                "SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries WHERE welcome_id=$1 \
                 AND state='queued' AND delivery_json=$2 AND recipient_endpoint_kind='agent_runtime' \
                 AND recipient_verification_method=$3 AND recipient_authorization_event_ref=$4) AS present",
            )
            .bind::<Text, _>(welcome.welcome_id.as_str())
            .bind::<diesel::sql_types::Jsonb, _>(serde_json::json!(welcome))
            .bind::<Text, _>(endpoint.verification_method.as_str())
            .bind::<Text, _>(endpoint.authorization_ref.event_id.as_str())
            .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?.present;
            if !queued {
                return Err(denied());
            }
            let full = crate::committed_disclosure::accepted_full_event_in_connection(
                conn,
                &welcome.commit_event_ref,
            )
            .await?
            .ok_or_else(denied)?;
            if full.commit.stream_ref != stream
                || full.event.scope_ref != scope
                || full.event.kind != arkret_wire::EventKind::MlsCommit
                || !(membership_floor..=verified_position).contains(&full.commit.stream_position)
            {
                return Err(denied());
            }
        }
        Ok(())
    })
}

async fn acquire_owned_delivery_guard(
    mut guard: Box<DeliveryGuard>,
    account: &AccountId,
    station: &DidCoreId,
    mut input: coland_storage::AccountContentDeliveryInput,
    realms: std::collections::BTreeSet<arkret_wire::RealmId>,
    reply: Option<NativeReplyContext<'_>>,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    // Discover immutable PCR bindings without taking subordinate row locks.
    // Keep the original business-then-Agent-then-Human hierarchy. Original
    // Other readers may hold the business and PCR cuts together, so added PCR
    // acquisitions must never wait while this business cut is already held.
    let mut native_human_pcrs = std::collections::BTreeMap::new();
    if let Some(reply) = reply.as_ref() {
        let humans = [reply.controller.clone(), reply.caller.clone()]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        for human in humans {
            let pcr = crate::human_account_identity::human_realm_in_connection(
                guard.connection(),
                &human,
            )
            .await?;
            native_human_pcrs.insert(human, pcr);
        }
    }
    for realm in &realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(guard.connection(), realm)
            .await?;
        let governor = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
            .bind::<Text, _>(realm.as_str())
            .get_result::<Governor>(guard.connection())
            .await
            .map_err(PersistenceError::database)?;
        if governor.service_id != station.as_str() {
            if reply.is_some() {
                return Err(unavailable(
                    "no authenticated current governing delivery barrier",
                ));
            }
            require_replicated_mls_delivery_cut(
                guard.connection(),
                account,
                station,
                realm,
                &input,
            )
            .await?;
        }
    }
    let actor = ActorId::account(account.clone());
    let endpoint = input
        .agent_endpoint
        .as_ref()
        .ok_or_else(|| unavailable("Agent delivery has no current endpoint binding"))?
        .clone();
    if endpoint.agent_id != account.principal_id {
        return Err(unavailable(
            "Agent delivery endpoint differs from recipient",
        ));
    }
    if reply.is_some() {
        // Agent-control writers lock Agent PCR before controller PCR. Preserve
        // that hierarchy; sort all additional Human PCRs within their class.
        // NOWAIT prevents a cycle with a reader holding the opposite cut order.
        // A refusal drops this guard and its entire transaction, never granting
        // authority without the complete cut or retrying a provider request.
        let mut pcrs = vec![endpoint.pcr_realm_id.clone()];
        pcrs.extend(
            native_human_pcrs
                .values()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
        );
        for pcr in pcrs {
            sql_query(
                "SELECT service_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE NOWAIT",
            )
            .bind::<Text, _>(pcr.as_str())
            .get_result::<Governor>(guard.connection())
            .await
            .map_err(|_| unavailable("native reply PCR cut is changing or unavailable"))?;
        }
    }
    // Take the producer lock before reading the clock. The same lock is held
    // by native status/key writers; a waiter cannot reuse pre-wait liveness.
    Box::pin(crate::agent_current_states::lock_agent_producer_current(
        guard.connection(),
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
    ))
    .await?;
    // Acquire every membership, provisioning, accountability and lifecycle
    // dependency before fixing the content evaluation time.
    for realm in &realms {
        if direct_delivery_in_connection(guard.connection(), realm).await? {
            continue;
        }
        Box::pin(crate::realm_authorization_cut::owned_source_in_connection(
            guard.connection(),
            realm,
            &actor,
            arkret_canonical::Timestamp::now(),
            true,
        ))
        .await
        .inspect_err(|_| {
            if !input.future_materials.is_empty() {
                tracing::warn!(
                    stage = "future_material_owned_source",
                    "owned future material delivery is unavailable"
                );
            }
        })?
        .ok_or_else(|| {
            if !input.future_materials.is_empty() {
                tracing::warn!(
                    stage = "future_material_owned_source_absent",
                    "owned future material delivery is unavailable"
                );
            }
            unavailable("current owned Agent source is unavailable")
        })?;
    }
    let at = arkret_canonical::Timestamp::now();
    Box::pin(
        crate::authority_commit::check_agent_endpoint_current_in_connection(
            guard.connection(),
            &endpoint.pcr_realm_id,
            &endpoint.agent_id,
            &endpoint.authorization_ref,
            &endpoint.verification_method,
            at,
        ),
    )
    .await?;
    // Rebuild the exact page under the held authorization cuts, including
    // empty pages, before evaluating every disclosed original's content scope.
    for (scan, page) in &input.stream_scans {
        let denied = || {
            PersistenceError::Conflict(
                "capability_denied: Agent history page is no longer readable".into(),
            )
        };
        if !scan
            .stream_ref
            .realm_id()
            .is_some_and(|id| realms.contains(id))
        {
            return Err(denied());
        }
        let current = Box::pin(
            crate::account_stream_scan::scan_stream_for_account_in_connection(
                guard.connection(),
                scan,
                account,
                station,
            ),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        if !matches!(current, coland_storage::AccountStreamScan::Page(ref live) if live == page) {
            return Err(denied());
        }
        input
            .committed_events
            .extend(page.committed_events.iter().cloned());
    }
    let mut queued = QueuedContentFacts::default();
    Box::pin(revalidate_projection_inputs_in_connection(
        guard.connection(),
        DeliveryAuthority {
            account,
            station,
            actor: actor.clone(),
        },
        &realms,
        &mut input,
        &mut queued,
        at,
    ))
    .await
    .inspect_err(|_| {
        tracing::warn!(
            stage = "projection_inputs",
            "owned content delivery refused"
        );
    })?;
    Box::pin(revalidate_content_inputs_in_connection(
        guard.connection(),
        DeliveryAuthority {
            account,
            station,
            actor: actor.clone(),
        },
        &realms,
        &mut input,
        &mut queued,
        at,
    ))
    .await
    .inspect_err(|_| {
        tracing::warn!(stage = "content_inputs", "owned content delivery refused");
        if !input.future_materials.is_empty() {
            tracing::warn!(
                stage = "future_material_content_inputs",
                "owned future material delivery is unavailable"
            );
        }
    })?;
    let QueuedContentFacts {
        mut object_sources,
        positive_actions,
        blob_scope_operations,
        blob_source_actions,
    } = queued;
    if let Some(reply) = &reply {
        for row in &input.committed_events {
            let CommittedEventView::Full(full) = row else {
                return Err(unavailable("native reply body source is withheld"));
            };
            let message_id = arkret_wire::MessageId::from_event_id(&full.event.event_id);
            let current = crate::message_revision_current_states::locked_message_target(
                guard.connection(),
                &full
                    .event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                &message_id,
            )
            .await
            .map_err(|error| match error {
                PersistenceError::NotFound(_) => {
                    unavailable("native reply Message current is unavailable")
                }
                error => error,
            })?;
            if current.current_commit_id != full.commit.commit_id.to_string()
                || current.author != full.event.actor_id
                || current.created_at != full.event.created_at
                || current.scope_ref != full.event.scope_ref
                || current.strand_id != reply.strand.clone()
                || crate::message_revision_current_states::message_is_redacted(
                    guard.connection(),
                    &full
                        .event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                    &message_id,
                )
                .await?
            {
                return Err(unavailable(
                    "native reply body is not its exact current Message revision",
                ));
            }
            Box::pin(require_owned_content_source_in_connection(
                guard.connection(),
                &full.event,
                reply.controller,
                account,
                at,
                CapabilityActionId::ObjectReadContent,
            ))
            .await?;
            object_sources
                .entry(
                    full.event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                )
                .or_default()
                .push((full.event.clone(), CapabilityActionId::ObjectReadContent));
        }
    }
    let key_source = crate::committed_disclosure::accepted_full_event_in_connection(
        guard.connection(),
        &endpoint.authorization_ref.event_id,
    )
    .await?
    .ok_or_else(|| unavailable("delivery key source is unavailable"))?;
    let key: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
        serde_json::from_value(
            serde_json::to_value(&key_source.event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
    if input.credential_expires_at.is_some() && input.agent_session_scope.is_none() {
        return Err(unavailable(
            "Agent credential delivery has no issuer-ledger scope",
        ));
    }
    let evidence = input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(|| unavailable("Agent delivery has no qualified private scope custody"))?;
    let authorizing_scope = Box::pin(authorizing_key_scope_in_connection(
        guard.connection(),
        &endpoint,
        evidence,
        station,
    ))
    .await?;
    if let Some((_, details)) = &input.agent_session_scope
        && (details.controller_principal_id
            != evidence.accepted_binding().controller_account.principal_id
            || details.agent_key_authorization_ref != endpoint.authorization_ref.event_id)
    {
        return Err(unavailable(
            "session scope differs from the current controller or key",
        ));
    }
    let mut clock = DeliveryClockProof {
        checked_at: at,
        key_expiry: key.expires_at,
        credential_expiry: input.credential_expires_at,
        key_scope: authorizing_scope,
        session_scope: input.agent_session_scope.clone(),
        scope_operations: blob_scope_operations,
        accountability: Vec::new(),
        policies: Vec::new(),
        positive_actions,
        native_reply: None,
        reads: Vec::new(),
    };
    for realm in &realms {
        if input.stream_scans.iter().any(|(scan, page)| {
            scan.stream_ref.realm_id() == Some(realm) && page.committed_events.is_empty()
        }) {
            clock.scope_operations.push((
                actor.clone(),
                arkret_wire::WireResourceSelector::realm(realm.clone()),
                coland_storage::OperationFacts::default(),
                CapabilityActionId::EventRead,
            ));
        }
        if direct_delivery_in_connection(guard.connection(), realm).await? {
            let cut = Box::pin(crate::realm_authorization_cut::RealmAuthorizationCut::read(
                guard.connection(),
                realm,
                &actor,
            ))
            .await?;
            if !cut.actor_is_joined() {
                return Err(unavailable(
                    "Direct delivery participant is no longer joined",
                ));
            }
            let mut events = Vec::new();
            for event_id in input
                .committed_events
                .iter()
                .filter(|row| row.commit().realm_id() == Some(realm))
                .map(|row| &row.commit().event_ref)
                .chain(
                    input
                        .future_materials
                        .iter()
                        .filter(|welcome| welcome.effective_scope.realm_id() == Some(realm))
                        .map(|welcome| &welcome.commit_event_ref),
                )
            {
                let full = crate::committed_disclosure::accepted_full_event_in_connection(
                    guard.connection(),
                    event_id,
                )
                .await?
                .ok_or_else(|| unavailable("Direct delivery has no accepted original"))?;
                events.push(full.event);
            }
            if input
                .realm_link_reads
                .iter()
                .any(|(list, _)| &list.realm_id == realm)
            {
                clock.scope_operations.push((
                    actor.clone(),
                    arkret_wire::WireResourceSelector::realm(realm.clone()),
                    coland_storage::OperationFacts::default(),
                    CapabilityActionId::EventRead,
                ));
            }
            if input.projection_lists.iter().any(|(id, ..)| id == realm)
                || input
                    .current_views
                    .iter()
                    .any(|view| &view.realm_id == realm && view.entries.is_empty())
                || input.snapshots.iter().any(|snapshot| {
                    &snapshot.realm_id == realm && snapshot.current_state_entries.is_empty()
                })
            {
                clock.scope_operations.push((
                    actor.clone(),
                    arkret_wire::WireResourceSelector::realm(realm.clone()),
                    coland_storage::OperationFacts::default(),
                    CapabilityActionId::ObjectRead,
                ));
            }
            for (event, action) in events
                .iter()
                .map(|event| (event, CapabilityActionId::EventRead))
                .chain(
                    object_sources
                        .get(realm)
                        .into_iter()
                        .flatten()
                        .filter(|(event, action)| {
                            !blob_source_actions
                                .contains(&(event.event_id.clone(), action.as_str()))
                        })
                        .map(|(event, action)| (event, *action)),
                )
            {
                let (target, facts) = cut.content_scope_facts(event, action)?;
                clock
                    .scope_operations
                    .push((actor.clone(), target, facts, action));
            }
            clock.reads.push((
                cut,
                None,
                events,
                object_sources.get(realm).cloned().unwrap_or_default(),
            ));
            continue;
        }
        let source = Box::pin(crate::realm_authorization_cut::owned_source_in_connection(
            guard.connection(),
            realm,
            &actor,
            arkret_canonical::Timestamp::now(),
            true,
        ))
        .await?
        .ok_or_else(|| unavailable("current owned Agent source is unavailable"))?;
        let arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::OwnedAgent {
            controller_account_id,
            ..
        } = &source
        else {
            return Err(unavailable("delivery source is not owned Agent authority"));
        };
        let controller_account_id = controller_account_id.clone();
        if controller_account_id != evidence.accepted_binding().controller_account {
            return Err(unavailable(
                "current owned controller differs from private scope custody",
            ));
        }
        if let Some((_, details)) = &clock.session_scope
            && (details.controller_principal_id != controller_account_id.principal_id
                || details.agent_key_authorization_ref != endpoint.authorization_ref.event_id)
        {
            return Err(unavailable(
                "session scope differs from the current controller or key",
            ));
        }
        let accountability = sql_query("SELECT value FROM identity_accountability_current_states WHERE subject_id=$1 AND issuer_id=$2 ORDER BY realm_id,scope_set_digest FOR SHARE")
            .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(controller_account_id.principal_id.as_str())
            .load::<ValueRow>(guard.connection()).await.map_err(PersistenceError::database)?;
        let values = accountability
            .into_iter()
            .map(|row| {
                serde_json::from_value::<
                    arkret_models_kernel::governance::accountability::AccountabilityProjection,
                >(row.value)
                .map_err(PersistenceError::database)
            })
            .collect::<PersistenceResult<Vec<_>>>()?
            .into_iter()
            .filter(|value| {
                value
                    .accountability_scope
                    .scopes()
                    .contains(&arkret_wire::AccountabilityScopeKind::AgentOperator)
            })
            .collect::<Vec<_>>();
        clock.accountability.push(values);
        let policies = sql_query("SELECT value FROM policy_current_states WHERE value->>'policy_kind'='agent' AND value->>'realm_id'=$1 ORDER BY policy_id")
            .bind::<Text,_>(realm.as_str()).load::<ValueRow>(guard.connection()).await.map_err(PersistenceError::database)?;
        for row in policies {
            let policy: arkret_models_kernel::governance::operation_wire::Policy =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            policy.validate().map_err(PersistenceError::database)?;
            clock.policies.push(policy);
        }
        let mut events = Vec::new();
        for event_id in input
            .committed_events
            .iter()
            .filter(|row| row.commit().realm_id() == Some(realm))
            .map(|row| &row.commit().event_ref)
            .chain(
                input
                    .future_materials
                    .iter()
                    .filter(|welcome| welcome.effective_scope.realm_id() == Some(realm))
                    .map(|welcome| &welcome.commit_event_ref),
            )
        {
            let accepted = crate::committed_disclosure::accepted_full_event_in_connection(
                guard.connection(),
                event_id,
            )
            .await?
            .ok_or_else(|| unavailable("delivery time proof has no accepted producer"))?;
            events.push(accepted.event);
        }
        for (recipient, source) in [
            (actor.clone(), Some(source)),
            (ActorId::account(controller_account_id.clone()), None),
        ] {
            let cut = Box::pin(
                crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
                    guard.connection(),
                    realm,
                    &recipient,
                ),
            )
            .await?;
            if recipient == actor {
                if input
                    .realm_link_reads
                    .iter()
                    .any(|(list, _)| &list.realm_id == realm)
                {
                    clock.scope_operations.push((
                        actor.clone(),
                        arkret_wire::WireResourceSelector::realm(realm.clone()),
                        coland_storage::OperationFacts::default(),
                        CapabilityActionId::EventRead,
                    ));
                }
                if input.projection_lists.iter().any(|(id, ..)| id == realm)
                    || input
                        .current_views
                        .iter()
                        .any(|view| &view.realm_id == realm && view.entries.is_empty())
                    || input.snapshots.iter().any(|snapshot| {
                        &snapshot.realm_id == realm && snapshot.current_state_entries.is_empty()
                    })
                {
                    clock.scope_operations.push((
                        actor.clone(),
                        arkret_wire::WireResourceSelector::realm(realm.clone()),
                        coland_storage::OperationFacts::default(),
                        CapabilityActionId::ObjectRead,
                    ));
                }
                for (event, action) in events
                    .iter()
                    .map(|event| (event, CapabilityActionId::EventRead))
                    .chain(
                        object_sources
                            .get(realm)
                            .into_iter()
                            .flatten()
                            .filter(|(event, action)| {
                                !blob_source_actions
                                    .contains(&(event.event_id.clone(), action.as_str()))
                            })
                            .map(|(event, action)| (event, *action)),
                    )
                {
                    let (target, facts) = cut.content_scope_facts(event, action)?;
                    clock
                        .scope_operations
                        .push((actor.clone(), target, facts, action));
                }
            }
            clock.reads.push((
                cut,
                source,
                events.clone(),
                object_sources.get(realm).cloned().unwrap_or_default(),
            ));
        }
    }
    if let Some(reply) = reply {
        let proof = Box::pin(native_reply_time_proof_in_connection(
            guard.connection(),
            DeliveryAuthority {
                account,
                station,
                actor: actor.clone(),
            },
            &input,
            &realms,
            &native_human_pcrs,
            reply,
        ))
        .await?;
        // MessageCreate remains additional to every model input Read/Deliver ceiling.
        clock.scope_operations.push((
            actor.clone(),
            proof.target.clone(),
            proof.facts.clone(),
            CapabilityActionId::MessageCreate,
        ));
        clock.native_reply = Some(proof);
    }
    guard.clock = Some(clock);
    if !guard.permits_handoff() {
        return Err(unavailable(
            "delivery time authority changed before handoff",
        ));
    }
    Ok(Some(guard))
}

#[cfg(test)]
mod delivery_budget_tests {
    use std::time::{Duration, Instant};

    use coland_storage::{AccountContentDeliveryGuard, ConflictCode};
    use diesel::sql_types::Integer;
    use diesel::{QueryableByName, sql_query};
    use horme::RunQueryDsl;

    use super::{DeliveryClockProof, DeliveryGuard};
    use crate::db::{PoolTuning, build_pool, delivery_pool_snapshot};
    use crate::test_database::TestDatabase;

    #[derive(QueryableByName)]
    struct PidRow {
        #[diesel(sql_type = Integer)]
        pid: i32,
    }

    #[derive(QueryableByName)]
    struct ActiveRow {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        active: bool,
    }

    #[tokio::test]
    async fn slow_read_baseline_vs_budget_protects_foreground_queries() {
        let database = TestDatabase::lease().await;

        // Baseline without delivery budget: holding all 4 raw pool connections exhausts foreground
        // capacity.
        let baseline_pool = build_pool(
            database.url(),
            PoolTuning {
                max_size: Some(4),
                acquire_timeout_seconds: Some(1),
                delivery_max_concurrent: Some(4),
                delivery_acquire_timeout_ms: Some(150),
            },
        )
        .unwrap();
        assert_eq!(
            delivery_pool_snapshot(&baseline_pool).delivery_max_concurrent,
            3,
            "requested delivery_max_concurrent == pool_max_size must clamp below max_size"
        );
        let mut raw_slow_reads = Vec::new();
        for _ in 0..4 {
            raw_slow_reads.push(crate::pg_conn(&baseline_pool).await.unwrap());
        }
        assert!(
            crate::pg_conn(&baseline_pool).await.is_err(),
            "baseline unbudgeted slow reads exhaust foreground pool capacity"
        );
        drop(raw_slow_reads);

        // Budgeted pool reserves foreground capacity and bounds excess delivery waits.
        let budgeted_pool = build_pool(
            database.url(),
            PoolTuning {
                max_size: Some(4),
                acquire_timeout_seconds: Some(1),
                delivery_max_concurrent: None,
                delivery_acquire_timeout_ms: Some(150),
            },
        )
        .unwrap();
        let snap = delivery_pool_snapshot(&budgeted_pool);
        assert_eq!(snap.pool_max_size, 4);
        assert_eq!(snap.delivery_max_concurrent, 2);

        let g1 = DeliveryGuard::begin(&budgeted_pool).await.unwrap();
        let g2 = DeliveryGuard::begin(&budgeted_pool).await.unwrap();
        let during = delivery_pool_snapshot(&budgeted_pool);
        assert_eq!(during.delivery_inflight, 2);
        assert_eq!(during.delivery_available_permits, 0);
        assert_eq!(during.pool_in_use, 2);

        // Excess slow delivery fails in bounded wait with TemporarilyUnavailable.
        let started = Instant::now();
        let rejected = match DeliveryGuard::begin(&budgeted_pool).await {
            Ok(_) => panic!("third concurrent delivery must hit concurrency budget"),
            Err(err) => err,
        };
        assert_eq!(
            rejected.conflict_code(),
            Some(ConflictCode::TemporarilyUnavailable)
        );
        assert!(started.elapsed() < Duration::from_secs(1));

        // Ordinary foreground connections continue succeeding immediately.
        let fg1 = crate::pg_conn(&budgeted_pool).await.unwrap();
        let fg2 = crate::pg_conn(&budgeted_pool).await.unwrap();
        drop((fg1, fg2));

        g1.finish().await.unwrap();
        g2.finish().await.unwrap();
        let after = delivery_pool_snapshot(&budgeted_pool);
        assert_eq!(after.delivery_inflight, 0);
        assert_eq!(after.delivery_available_permits, 2);
        assert_eq!(after.pool_in_use, 0);
    }

    #[derive(QueryableByName)]
    struct LockRow {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        acquired: bool,
    }

    #[tokio::test]
    async fn cancelled_delivery_guard_returns_capacity_and_releases_db_locks_within_bound() {
        let database = TestDatabase::lease().await;
        let pool = build_pool(
            database.url(),
            PoolTuning {
                max_size: Some(4),
                acquire_timeout_seconds: Some(1),
                delivery_max_concurrent: Some(2),
                delivery_acquire_timeout_ms: Some(150),
            },
        )
        .unwrap();

        let mut observer = crate::pg_conn(&pool).await.unwrap();

        let mut guard = DeliveryGuard::begin(&pool).await.unwrap();
        let backend_pid = sql_query("SELECT pg_backend_pid() AS pid")
            .get_result::<PidRow>(guard.connection())
            .await
            .unwrap()
            .pid;
        sql_query("SELECT pg_advisory_xact_lock(99887766)")
            .execute(guard.connection())
            .await
            .unwrap();

        // While the guard is held, another session cannot acquire the same advisory lock.
        let locked = sql_query("SELECT pg_try_advisory_lock(99887766) AS acquired")
            .get_result::<LockRow>(&mut *observer)
            .await
            .unwrap()
            .acquired;
        assert!(
            !locked,
            "xact advisory lock must stay held until delivery ends"
        );

        // Simulate abrupt client disconnect before finish().
        let drop_started = Instant::now();
        drop(guard);

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let snap = delivery_pool_snapshot(&pool);
            let still_active = sql_query(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND state <> 'idle') AS active",
            )
            .bind::<Integer, _>(backend_pid)
            .get_result::<ActiveRow>(&mut *observer)
            .await
            .unwrap()
            .active;
            if snap.delivery_available_permits == 2 && snap.delivery_inflight == 0 && !still_active
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cancelled delivery did not reclaim capacity and end DB transaction in time: {snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(drop_started.elapsed() < Duration::from_secs(3));

        // Advisory lock succeeds once the disconnected backend rolled back.
        let reacquired = sql_query("SELECT pg_try_advisory_lock(99887766) AS acquired")
            .get_result::<LockRow>(&mut *observer)
            .await
            .unwrap()
            .acquired;
        assert!(
            reacquired,
            "xact lock must be released after delivery cancellation"
        );
        sql_query("SELECT pg_advisory_unlock(99887766)")
            .execute(&mut *observer)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn delivery_guard_clock_expiry_stops_handoff_before_exposure() {
        let database = TestDatabase::lease().await;
        let pool = build_pool(database.url(), PoolTuning::default()).unwrap();
        let mut guard = DeliveryGuard::begin(&pool).await.unwrap();
        let now = arkret_canonical::Timestamp::now();
        guard.set_private_clock(Some(DeliveryClockProof {
            checked_at: now - jiff::SignedDuration::from_secs(1),
            key_expiry: None,
            credential_expiry: Some(now + jiff::SignedDuration::from_millis(120)),
            key_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope {
                actions: Vec::new(),
                resources: Vec::new(),
                constraints: Default::default(),
            },
            session_scope: None,
            scope_operations: Vec::new(),
            accountability: Vec::new(),
            policies: Vec::new(),
            positive_actions: Vec::new(),
            native_reply: None,
            reads: Vec::new(),
        }));
        assert!(guard.permits_handoff());
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(!guard.permits_handoff());
        drop(guard);
    }
}

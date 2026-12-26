//! `ak.self.actor_private_events.command.submit.v1` storage
//! (actor-private-effects.md §2.1): the three caller-signed actor-private
//! kinds without a dedicated operation are admitted into their owner's
//! account-private store in one private transaction. No StreamCommit covers
//! them and nothing here reads or writes a Realm stream.

use std::sync::{Arc, Mutex};

use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::agent::{
    AgentActionRejectPayload, AgentActionRequestPayload, AgentParticipationSetPayload,
};
use arkret_models_identity::device_push_route::DevicePushRoutePayload;
use arkret_wire::{
    AccountId, ActorId, ActorPrivateEventSubmitResponseBody, AgentActionRequestDecision, DidCoreId,
    Event, EventId, EventKind, HomeRequestAttestation, ScopeRef,
};
use async_trait::async_trait;

use crate::{PersistenceError, PersistenceResult, SelfProducerCommitGuard};

/// Controller-private `agent_action_requests` row read on the controller's
/// home Station (`H`), paired with its cached `H` attestation and optional
/// `G`-verified terminal decision (`0804` §2.2).
#[derive(Clone, Debug)]
pub struct HomeAgentActionRequestRecord {
    pub controller_account_id: AccountId,
    pub agent_id: DidCoreId,
    pub request_id: String,
    pub accepted_event_id: EventId,
    pub accepted_at: Timestamp,
    pub request: AgentActionRequestPayload,
    pub workflow_state: String,
    pub attestation: HomeRequestAttestation,
    pub workflow_revision: i64,
    pub terminal_decision: Option<AgentActionRequestDecision>,
}

/// Internal storage operation carrier routed through `ActorPrivateEventStore`
/// for `0804` action-request listing, attestation staging/caching, and `G`
/// settlement without expanding public cross-crate service traits.
#[derive(Clone, Debug)]
pub enum AgentActionRequestControlCommand {
    StageVerifiedRequestAttestation {
        approve_event_id: EventId,
        descriptor: Box<arkret_wire::HomeRequestDescriptor>,
        attestation: Box<HomeRequestAttestation>,
    },
    ListHomeAgentActionRequests {
        through_accepted_at: Timestamp,
        after: Option<(Timestamp, EventId)>,
        limit: usize,
    },
    GetHomeAgentActionRequest {
        agent_id: DidCoreId,
        request_id: String,
    },
    RecordHomeRequestTerminalDecision {
        workflow_revision: i64,
        request_event_id: EventId,
        decision: AgentActionRequestDecision,
    },
    SettleGovernedAgentActionRequest {
        governor_service_id: DidCoreId,
        attestation: Box<HomeRequestAttestation>,
    },
}

#[derive(Clone, Debug)]
pub enum AgentActionRequestControlResponse {
    Unit,
    Listed(Vec<HomeAgentActionRequestRecord>),
    Found(Option<Box<HomeAgentActionRequestRecord>>),
    Settled(AgentActionRequestDecision),
}

#[derive(Clone, Debug)]
pub struct AgentActionRequestControlOperation {
    pub command: AgentActionRequestControlCommand,
    pub response_slot: Arc<Mutex<Option<AgentActionRequestControlResponse>>>,
}

impl AgentActionRequestControlOperation {
    #[must_use]
    pub fn new(command: AgentActionRequestControlCommand) -> Self {
        Self {
            command,
            response_slot: Arc::new(Mutex::new(None)),
        }
    }

    pub fn put_response(
        &self,
        response: AgentActionRequestControlResponse,
    ) -> PersistenceResult<()> {
        let mut guard = self
            .response_slot
            .lock()
            .map_err(|_| PersistenceError::Internal("control response lock poisoned".into()))?;
        *guard = Some(response);
        Ok(())
    }

    pub fn take_response(&self) -> PersistenceResult<AgentActionRequestControlResponse> {
        let mut guard = self
            .response_slot
            .lock()
            .map_err(|_| PersistenceError::Internal("control response lock poisoned".into()))?;
        guard.take().ok_or_else(|| {
            PersistenceError::Internal("control operation produced no typed response".into())
        })
    }
}

/// The registered private effect of one submitted Event, already decoded
/// from its signed payload and bound to the owner selected by the kind's
/// `storage_owner.account_id_source`.
#[derive(Clone, Debug)]
pub enum ActorPrivateEventEffect {
    /// `ak.private.device.push_route.v1`: `server_revision_cas` whole value.
    DevicePushRoute(DevicePushRoutePayload),
    /// `ak.private.agent.action_request.v1`: create-once pending request.
    AgentActionRequest(AgentActionRequestPayload, Box<HomeRequestAttestation>),
    /// `ak.private.agent.rejection.v1`: create-once rejection that terminates
    /// the one named action request of the same controller and Agent.
    AgentActionReject {
        payload: AgentActionRejectPayload,
        request_id: String,
    },
    /// `ak.agent.participation.set`: `expected_server_revision` CAS replacement
    /// of one `(agent_id, target_scope)` selection.
    AgentParticipationSet(AgentParticipationSetPayload),
    /// Internal `0804` action-request list, attestation staging, and settlement.
    AgentActionRequestControl(AgentActionRequestControlOperation),
}

/// One producer-verified actor-private Event ready for its private
/// transaction.
#[derive(Clone, Debug)]
pub struct ActorPrivateEventSubmission {
    /// The exact signed Event, stored in the actor-private ledger.
    pub event: Event,
    /// SHA-256 of the complete canonical Event bytes; with the Event id, the
    /// exact-retry identity.
    pub canonical_event_digest: Vec<u8>,
    /// The Account selected by the kind's `storage_owner.account_id_source`,
    /// already proved to belong to this Station.
    pub owner: AccountId,
    pub effect: ActorPrivateEventEffect,
    /// The producer authorization pinned by the preflight and rechecked in the
    /// private transaction. Only a storage fixture without a PCR device omits
    /// it.
    pub producer_guard: Option<SelfProducerCommitGuard>,
    /// Station protocol time of this admission; expiry is judged against it.
    pub accepted_at: Timestamp,
}

/// The first saved outcome of a submission, or why it wrote nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActorPrivateEventSubmitResult {
    Accepted(ActorPrivateEventSubmitResponseBody),
    /// The byte-identical Event was already accepted; its first outcome is
    /// returned without another write.
    Replayed(ActorPrivateEventSubmitResponseBody),
    Refused(ActorPrivateEventRefusal),
}

/// The write-before `rejection.conditions` decided inside the transaction.
/// Every refusal writes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActorPrivateEventRefusal {
    /// The Event identity or an occupied create-once key carries other bytes.
    DuplicateConflict(&'static str),
    /// Selection observed at the same locked cut as the rejected revision.
    ParticipationConflict {
        revision: u64,
        selection: Option<arkret_models_identity::ParticipationBits>,
    },
    /// Only disclosed to the controller of the locked rejection target.
    WorkflowConflict {
        revision: u64,
        state: &'static str,
    },
    /// Current revision under the same route lock that rejected this write.
    PushRevisionConflict(u64),
    PushRouteLimitExceeded,
    PushRouteRegistrationRateLimited,
    /// A rejection target is missing, terminal or not rejectable, or a
    /// proposal or request is already expired.
    FailedPrecondition(&'static str),
}

impl ActorPrivateEventSubmission {
    /// Build an internal `0804` control submission routed directly to
    /// [`ActorPrivateEventStore`] without writing an actor-private Event row.
    #[must_use]
    pub fn for_agent_action_request_control(
        owner: AccountId,
        command: AgentActionRequestControlCommand,
    ) -> (Self, AgentActionRequestControlOperation) {
        let operation = AgentActionRequestControlOperation::new(command);
        let placeholder_event_id =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0u8; 32]);
        let placeholder_event = Event {
            event_id: placeholder_event_id,
            kind: EventKind::AgentActionRequest,
            scope_ref: ScopeRef::RealmGenesis,
            actor_id: ActorId::account(owner.clone()),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: Timestamp::UNIX_EPOCH,
            semantic_refs: Vec::new(),
            payload: std::collections::BTreeMap::new(),
            producer_proof: None,
        };
        let submission = Self {
            event: placeholder_event,
            canonical_event_digest: vec![0u8; 32],
            owner,
            effect: ActorPrivateEventEffect::AgentActionRequestControl(operation.clone()),
            producer_guard: None,
            accepted_at: Timestamp::UNIX_EPOCH,
        };
        (submission, operation)
    }
}

/// Account-private effects of the generic actor-private submit operation and
/// their exact-retry ledger.
#[async_trait]
pub trait ActorPrivateEventStore: Send + Sync {
    /// Check the immutable ledger without authorizing a first route write.
    async fn replay(
        &self,
        submission: &ActorPrivateEventSubmission,
    ) -> PersistenceResult<ActorPrivateEventSubmitResult>;
    async fn submit(
        &self,
        submission: &ActorPrivateEventSubmission,
    ) -> PersistenceResult<ActorPrivateEventSubmitResult>;
}

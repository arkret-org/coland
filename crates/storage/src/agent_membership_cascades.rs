use arkret_canonical::Timestamp;
pub use arkret_models_kernel::governance::agent_membership_cascade::{
    AgentCleanupRecord, MAX_AGENT_MEMBERSHIP_CASCADE_TRANSITIONS,
};
use arkret_wire::{EventId, Hash};
use async_trait::async_trait;

use crate::PersistenceResult;

#[derive(Clone, Debug)]
pub enum AgentMembershipCascadeCommit {
    AtomicSelfLeave {
        controller_transition_event_id: EventId,
        agent_transition_event_ids: Vec<EventId>,
        expected_agent_ids: Vec<arkret_wire::ActorId>,
    },
    EmergencyTerminal {
        record: Box<AgentCleanupRecord>,
    },
    EmergencyCleanup {
        cleanup_intent_digest: Hash,
        controller_terminal_event_id: EventId,
        agent_transition_event_ids: Vec<EventId>,
        completed_at: Timestamp,
    },
}

#[async_trait]
pub trait AgentMembershipCascadeStore: Send + Sync {
    async fn agent_cleanup_intent(
        &self,
        cleanup_intent_digest: &Hash,
    ) -> PersistenceResult<Option<AgentCleanupRecord>>;

    async fn agent_cleanup_intent_for_terminal_event(
        &self,
        controller_terminal_event_id: &EventId,
    ) -> PersistenceResult<Option<AgentCleanupRecord>>;

    async fn incomplete_agent_cleanup_intents(
        &self,
        now: Timestamp,
        limit: usize,
    ) -> PersistenceResult<Vec<AgentCleanupRecord>>;
}

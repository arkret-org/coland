use super::{PersistenceResult, Value, async_trait};

/// Projection subject key for the member-identity registry. Mirrors the composite
/// `(payload.realm_id, payload.member_id, payload.segment)` subject from
/// `event-kind-registry.json`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberIdentitySubjectKey {
    pub realm_id: String,
    pub actor_id: String,
    pub segment: String,
}

/// One stored `ak.member.identity.update` event.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberIdentityEventRecord {
    pub event_id: String,
    pub subject: MemberIdentitySubjectKey,
    pub payload_digest: String,
    /// Original Event envelope as received. MID-5: coland MUST store the
    /// envelope verbatim; no query-time re-encryption, no projection
    /// rewrite.
    pub raw_event: Value,
}

/// Accepted identity Event/Commit hydration.
/// Identity assertions are written only by the accepting Event unit of work.
#[async_trait]
pub trait MemberIdentityStore: Send + Sync {
    /// Current event snapshot for startup hydration.
    async fn snapshot_events(&self) -> PersistenceResult<Vec<MemberIdentityEventRecord>>;
}

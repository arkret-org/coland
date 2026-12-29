pub const INTERNAL_IDEMPOTENCY_OPERATION: &str = "coland://internal/idempotency";

use super::{PersistenceResult, Value, async_trait};
/// A persisted generic `Idempotency-Key` mapping (api-conventions.md §6).
///
/// One row per `(authenticated_actor, operation, idempotency_key)`: the first request under a
/// key records its canonical request hash plus the full first response (status +
/// body). A replay carrying the same key MUST return this cached first response
/// when its canonical request body hashes to `request_hash`, and MUST be
/// rejected with `duplicate_conflict` when the same key arrives with a
/// different canonical body. Durable so the mapping survives a restart at least
/// until `expires_at`, per §6 ("server SHOULD record the idempotency mapping at
/// least until the related Event is fully synced or expired").
#[derive(Clone, Debug, PartialEq)]
pub struct IdempotencyRecord {
    pub authenticated_actor: arkret_wire::ActorId,
    pub operation: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub response_status: i32,
    pub response_body: Value,
    pub created_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
}

/// Rechecked under the same authority lock as planned handoff and receipt admission.
pub struct ErasureReceiptTenure {
    pub current: crate::CurrentRealmAuthority,
    pub local: arkret_wire::DidCoreId,
    pub issuer: arkret_wire::DidCoreId,
    /// Candidate for an exact pre-handoff replay, never for new admission.
    pub replay: Option<IdempotencyRecord>,
}

/// Durable `(authenticated actor, operation, key) -> first response` table.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    async fn prune_replay_ledgers(
        &self,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize>;
    /// Read the cached record for a key, if any (used to decide Fresh / Replay /
    /// Conflict against the request hash at the call site).
    async fn get(
        &self,
        authenticated_actor: &arkret_wire::ActorId,
        operation: &str,
        idempotency_key: &str,
    ) -> PersistenceResult<Option<IdempotencyRecord>>;
    /// Persist the FIRST response under a key. `ON CONFLICT DO NOTHING`: a
    /// concurrent first-writer race keeps the earliest landed row, so a later
    /// racer reads it back as a `Replay` instead of clobbering it.
    async fn record(&self, record: &IdempotencyRecord) -> PersistenceResult<()>;
    /// Admit one private preparation and its optional corresponding context
    /// row atomically. An existing same-hash primary returns its original
    /// response without adding the racer's newly generated handle/context.
    async fn record_preparation(
        &self,
        primary: &IdempotencyRecord,
        context: Option<&IdempotencyRecord>,
    ) -> PersistenceResult<IdempotencyRecord>;
    /// Freeze the first erasure response. Unauthorized requests have no lookup.
    /// Only a successful first submission creates an immutable resource row.
    async fn record_erasure_submission(
        &self,
        response: &IdempotencyRecord,
        lookup: Option<&IdempotencyRecord>,
    ) -> PersistenceResult<IdempotencyRecord> {
        self.record_erasure_submission_at_cut(response, lookup, None)
            .await
    }
    async fn record_erasure_submission_at_cut(
        &self,
        response: &IdempotencyRecord,
        lookup: Option<&IdempotencyRecord>,
        tenure: Option<&ErasureReceiptTenure>,
    ) -> PersistenceResult<IdempotencyRecord>;
    /// Atomically replace an exact first-writer reservation with its terminal
    /// response. The compare includes the entire expected row, so a worker can
    /// complete only the reservation token it acquired; a stale or competing
    /// worker cannot overwrite the landed outcome.
    async fn complete_reservation(
        &self,
        expected: &IdempotencyRecord,
        completed: &IdempotencyRecord,
    ) -> PersistenceResult<bool>;
    /// TTL sweep: drop every row whose `expires_at` is at or before `now`.
    /// Commit a private Invite delivery task together with its exact replay result.
    async fn complete_invite_dispatch(
        &self,
        expected: &IdempotencyRecord,
        completed: &IdempotencyRecord,
        delivery: &crate::FederationOutboxRecord,
    ) -> PersistenceResult<bool>;
    async fn prune_expired(&self, now: arkret_canonical::Timestamp) -> PersistenceResult<usize>;
}

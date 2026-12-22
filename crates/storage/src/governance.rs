use super::{
    PersistenceResult, RealmOrganizationStatementRecord, RetentionTombstoneRecord, async_trait,
};
#[async_trait]
pub trait HandleReleaseStore: Send + Sync {
    async fn put(
        &self,
        localpart: &str,
        released_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<(String, arkret_canonical::Timestamp)>>;
}
#[async_trait]
pub trait RetentionTombstoneStore: Send + Sync {
    async fn get(&self, event_id: &str) -> PersistenceResult<Option<RetentionTombstoneRecord>>;
    async fn put(&self, record: &RetentionTombstoneRecord) -> PersistenceResult<()>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<RetentionTombstoneRecord>>;
}
/// SOL-ORG-04 — verified `ak.realm.organization` relationship statements.
/// Backed by the `realm_organizations` table, keyed by
/// `(realm_id, organization_id, relationship)`.
#[async_trait]
pub trait RealmOrganizationStatementStore: Send + Sync {
    async fn accepted_relationships(
        &self,
        realm_id: &arkret_wire::RealmId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Vec<arkret_models_kernel::governance::realm_governance::RealmOrganizationRelationshipView>,
    >;
    /// Refuse a sensitive dependency on the unavailable cross-Realm policy
    /// authority from accepted relationships at one locked Realm cut.
    async fn require_moderation_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()>;
    async fn put(&self, record: &RealmOrganizationStatementRecord) -> PersistenceResult<()>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<RealmOrganizationStatementRecord>>;
}

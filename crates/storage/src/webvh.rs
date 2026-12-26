use super::{PersistenceResult, WebvhDocumentRecord, WebvhLogRecord, async_trait};
/// DID documents + their key-log events. The two are coupled: every accepted
/// local operation writes a document and appends a log entry.
#[async_trait]
pub trait WebvhStore: Send + Sync {
    async fn hosted_registration(
        &self,
        did: &str,
    ) -> PersistenceResult<
        Option<(
            arkret_models_identity::PrincipalRegistrationAnchor,
            arkret_canonical::Timestamp,
        )>,
    >;
    async fn get_document(&self, did: &str) -> PersistenceResult<Option<WebvhDocumentRecord>>;
    async fn get_witness_bytes(&self, did: &str) -> PersistenceResult<Option<Vec<u8>>>;
    async fn get_embedded_webvh_document_by_local_id(
        &self,
        local_id: &str,
        expected_log_url: &str,
    ) -> PersistenceResult<Option<WebvhDocumentRecord>>;
    async fn put_document(&self, record: WebvhDocumentRecord) -> PersistenceResult<()>;
    async fn append_log_event(&self, event: WebvhLogRecord) -> PersistenceResult<()>;
    /// Atomically retain a freshly resolved, complete native history and its
    /// current document. The expected head prevents concurrent rollback.
    async fn ingest_verified_history(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
    ) -> PersistenceResult<WebvhLogCommitOutcome>;
    async fn list_log_events(&self, did: &str) -> PersistenceResult<Vec<WebvhLogRecord>>;
    /// Keyset continuation bounded by the largest accepted sequence of the first page.
    async fn page_log_events(
        &self,
        did: &str,
        after: Option<(u64, &str)>,
        through: Option<u64>,
        limit: u16,
    ) -> PersistenceResult<(u64, Vec<WebvhLogRecord>)>;
    async fn commit_log_operation(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
        event: WebvhLogRecord,
        service_identity: Option<ServiceIdentitySuccessor>,
    ) -> PersistenceResult<WebvhLogCommitOutcome>;
}

/// The deployment's own service DID successor, committed with its public
/// WebVH log and document. Secrets remain in KeyStore under these opaque refs.
#[derive(Clone, Debug)]
pub struct ServiceIdentitySuccessor {
    /// None requires an empty singleton and a native sequence-one inception.
    pub expected: Option<arkret_identity::service_identity::StoredDidCoreIdentity>,
    pub next: arkret_identity::service_identity::StoredDidCoreIdentity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebvhLogCommitOutcome {
    Accepted,
    Duplicate,
    Conflict,
}

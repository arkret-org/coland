use arkret_models_collaboration::objects::capture_blob::CaptureBlobArtifact;
use arkret_wire::{DidCoreId, StreamCommitId};

use super::{BlobRecord, PersistenceResult, async_trait};

/// Maximum lifetime of a private RTC subscriber ticket, including setup and cleanup.
/// The protocol Start and DEK delivery windows are checked independently.
pub const RECORDING_SUBSCRIBER_LEASE_SECS: i64 = 45;

/// Local inputs selected by the authenticated edge, never a public JSON DTO.
pub struct CaptureIntent<'a> {
    pub artifact: &'a CaptureBlobArtifact,
    pub stop: &'a StreamCommitId,
    pub source: &'a DidCoreId,
    pub governor: &'a DidCoreId,
    pub governor_did: &'a str,
    pub key: &'a str,
    pub quota: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureAttempt {
    Reserved(uuid::Uuid),
    Replay,
}

#[derive(Debug, Default)]
pub struct MediaUsage {
    pub total: MediaTotals,
    pub encrypted: u64,
    pub by_actor: Vec<(String, Option<String>, MediaTotals)>,
    pub by_realm: Vec<(String, MediaTotals)>,
    pub by_media_type: Vec<(String, MediaTotals)>,
}

#[derive(Debug, Default)]
pub struct MediaTotals {
    pub count: u64,
    pub bytes: u64,
}

/// Trait for blob storage operations.
#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn media_usage(
        &self,
        station: &DidCoreId,
        actors_only: bool,
    ) -> PersistenceResult<MediaUsage>;
    /// Mint only while the original Start, grant, assignment and MLS cut are locked.
    async fn recording_lease(
        &self,
        start: &arkret_wire::EventId,
        cut: &StreamCommitId,
        governor: &DidCoreId,
        service: &DidCoreId,
        focus: &str,
        issue: &(dyn Fn(String, arkret_canonical::Timestamp) -> Vec<u8> + Send + Sync),
    ) -> PersistenceResult<Vec<u8>>;
    async fn reserve_capture(
        &self,
        intent: &CaptureIntent<'_>,
    ) -> PersistenceResult<CaptureAttempt>;
    async fn finish_capture(
        &self,
        intent: &CaptureIntent<'_>,
        attempt: CaptureAttempt,
        content: &[u8],
    ) -> PersistenceResult<()>;
    async fn cancel_capture(&self, attempt: uuid::Uuid) -> PersistenceResult<()>;
    async fn confirmed_blob_uploader(
        &self,
        reference: &arkret_wire::BlobRef,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool>;
    async fn commit_blob_upload(
        &self,
        reference: &arkret_wire::BlobRef,
        blob: BlobRecord,
        account_limit: u64,
        scope_limit: u64,
        creation: (&str, &str, &arkret_wire::ActorId),
    ) -> PersistenceResult<BlobRecord>;
    async fn confirm_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        identity: &str,
    ) -> PersistenceResult<()>;
    #[expect(
        clippy::too_many_arguments,
        reason = "Keep the upload limits and ownership checks explicit across the storage and service ports."
    )]
    async fn reserve_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        realm: Option<&str>,
        bytes: u64,
        expires: arkret_canonical::Timestamp,
        account_limit: u64,
        scope_limit: u64,
    ) -> PersistenceResult<()>;
    async fn release_resumable_upload(
        &self,
        id: &str,
        actor: &arkret_wire::ActorId,
        unpublished: bool,
    ) -> PersistenceResult<()>;
    #[expect(
        clippy::too_many_arguments,
        reason = "Keep the upload limits and ownership checks explicit across the storage and service ports."
    )]
    async fn complete_resumable_blob_upload(
        &self,
        upload_id: &str,
        expires_at: arkret_canonical::Timestamp,
        creator: &arkret_wire::ActorId,
        blob: BlobRecord,
        account_limit: u64,
        scope_limit: u64,
        outcome: arkret_models_collaboration::objects::blob::BlobUploadResponseBody,
    ) -> PersistenceResult<arkret_models_collaboration::objects::blob::BlobUploadResponseBody>;
    async fn resumable_blob_upload_result(
        &self,
        upload_id: &str,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_models_collaboration::objects::blob::BlobUploadResponseBody>>;
    async fn capture_bytes(&self, reference: &str) -> PersistenceResult<Option<Vec<u8>>>;
    async fn mls_public_bytes(&self, blob_ref: &str) -> PersistenceResult<Option<Vec<u8>>>;
    async fn get(&self, blob_ref: &str) -> PersistenceResult<Option<BlobRecord>>;
    async fn put(&self, blob_ref: &str, record: &BlobRecord) -> PersistenceResult<()>;
    /// Cache immutable public material without changing any existing Blob row.
    async fn put_if_absent(&self, blob_ref: &str, record: &BlobRecord) -> PersistenceResult<bool>;
    async fn delete(&self, blob_ref: &str) -> PersistenceResult<()>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<BlobRecord>>;
}

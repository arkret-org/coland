use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::invite_addressing::PrincipalLocatorDisplayHint;
use serde::{Deserialize, Serialize};

use super::{PersistenceResult, async_trait};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteLocatorRecord {
    pub locator_id: String,
    pub token_digest: String,
    pub subject_id: String,
    pub recipient_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_resolution: Option<arkret_models_identity::ServiceResolutionCarrier>,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub one_time_use: bool,
    pub display_hint: Option<PrincipalLocatorDisplayHint>,
    pub revoked_at: Option<Timestamp>,
    pub consumed_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteLocatorRotateMutation {
    pub locator_id: String,
    pub token_digest: String,
    pub issued_at: Timestamp,
    pub ttl_ms: Option<u64>,
    pub one_time_use: Option<bool>,
    pub display_hint: Option<Option<PrincipalLocatorDisplayHint>>,
}

impl InviteLocatorRotateMutation {
    pub fn apply_to(&self, old: &InviteLocatorRecord) -> InviteLocatorRecord {
        let granted_lifetime = old.expires_at - old.issued_at;
        let lifetime = self
            .ttl_ms
            .map(|ms| jiff::SignedDuration::from_millis(i64::try_from(ms).unwrap_or(i64::MAX)))
            .unwrap_or(granted_lifetime);
        InviteLocatorRecord {
            locator_id: self.locator_id.clone(),
            token_digest: self.token_digest.clone(),
            subject_id: old.subject_id.clone(),
            recipient_id: old.recipient_id.clone(),
            service_resolution: old.service_resolution.clone(),
            issued_at: self.issued_at,
            expires_at: self.issued_at + lifetime,
            one_time_use: self.one_time_use.unwrap_or(old.one_time_use),
            display_hint: self
                .display_hint
                .clone()
                .unwrap_or_else(|| old.display_hint.clone()),
            revoked_at: None,
            consumed_at: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteLocatorInsertOutcome {
    Inserted,
    ActiveLimitReached,
}

pub struct InviteLocatorIssue<'a> {
    pub proposed: &'a InviteLocatorRecord,
    pub replacement: Option<(&'a str, InviteLocatorRotateMutation)>,
    pub key_digest: &'a str,
    pub request_hash: &'a str,
    pub token_ciphertext: &'a str,
    pub active_limit: usize,
}
#[derive(Clone, Copy)]
pub struct InviteTransportAttempt<'a> {
    pub key_digest: &'a arkret_wire::Hash,
    pub request_digest: &'a arkret_wire::Hash,
}
pub enum IssuedLocator {
    Available(Box<InviteLocatorRecord>, String),
    Unavailable,
    Conflict,
    ActiveLimitReached,
}
#[async_trait]
pub trait InviteLocatorStore: Send + Sync {
    /// Live metadata in wire order, including at most one lookahead entry.
    async fn manageable_page(
        &self,
        owner: &arkret_wire::AccountId,
        after: Option<(Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<
        Vec<arkret_models_kernel::governance::invite_addressing::InviteLocatorListEntry>,
    >;

    async fn issue_or_replay(
        &self,
        issue: InviteLocatorIssue<'_>,
    ) -> PersistenceResult<IssuedLocator>;
    async fn insert(
        &self,
        record: &InviteLocatorRecord,
        active_limit: usize,
        now: Timestamp,
    ) -> PersistenceResult<InviteLocatorInsertOutcome>;
    async fn pending_resolution(
        &self,
        token_digest: &str,
        now: Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>>;
    /// Commit the digest of an already signed response and consume a single-use
    /// token only if the read snapshot is still live and unclaimed.
    async fn register_resolution(
        &self,
        original: &InviteLocatorRecord,
        delivery_reference: &arkret_wire::Hash,
        now: Timestamp,
    ) -> PersistenceResult<bool>;
    /// Called only after authenticated transport and original Event verification.
    async fn bind_delivery(
        &self,
        holder: &arkret_wire::AccountId,
        reference: &arkret_wire::Hash,
        intent: &arkret_wire::Hash,
        attempt: InviteTransportAttempt<'_>,
        invite_expires: Timestamp,
        now: Timestamp,
    ) -> PersistenceResult<Option<Timestamp>>;
    async fn rotate(
        &self,
        account_id: &arkret_wire::AccountId,
        old_locator_id: &str,
        mutation: &InviteLocatorRotateMutation,
        now: Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>>;
    async fn revoke(
        &self,
        account_id: &arkret_wire::AccountId,
        locator_id: &str,
        now: Timestamp,
    ) -> PersistenceResult<Option<InviteLocatorRecord>>;
}

/// Business identity is independent of the transport key, proxy nonce and
/// routing hints. Both the originating and accepting authority recompute it.
pub fn invite_delivery_intent(
    source: &arkret_wire::DidCoreId,
    delivery: &arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody,
) -> PersistenceResult<arkret_wire::Hash> {
    let digest = arkret_canonical::canonical_sha256(&(
        source,
        &delivery.invite_event.actor_id,
        &delivery.invite_address.account_id,
        &delivery.invite_event.event_id,
        &delivery.introduction_evidence,
    ))
    .map_err(crate::PersistenceError::database)?;
    arkret_wire::Hash::new(digest).map_err(crate::PersistenceError::database)
}

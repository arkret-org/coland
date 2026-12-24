use super::{PersistenceResult, async_trait};

/// One directed Invite completed from its committed create Event and typed current at one cut.
#[derive(Clone, Debug)]
pub struct InviteCurrent {
    pub realm_id: arkret_wire::RealmId,
    pub invite_id: arkret_wire::InviteId,
    pub state: arkret_wire::InviteState,
    pub state_updated_at: arkret_canonical::Timestamp,
    pub inviter: arkret_wire::ActorId,
    pub invitee_account_id: arkret_wire::AccountId,
    pub introduction_evidence_digest: arkret_wire::Hash,
    pub expires_at: arkret_canonical::Timestamp,
    pub created_at: arkret_canonical::Timestamp,
}

/// Read-only evidence at one governance snapshot. No membership record
/// leaves the station and only the public projection is serialized.
pub struct RealmJoinPreviewCut {
    pub material: crate::RealmStateSnapshotMaterial,
    pub membership: String,
    pub cooldown: bool,
    pub mls_activated: bool,
}

#[async_trait]
pub trait InviteCurrentStateStore: Send + Sync {
    async fn join_policy(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<serde_json::Value>>;

    async fn realm_join_preview_cut(
        &self,
        request: &arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinPreviewRequestBody,
        governor: &arkret_wire::DidCoreId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<RealmJoinPreviewCut>;

    async fn invites_in_realm(
        &self,
        realm_id: Option<&arkret_wire::RealmId>,
    ) -> PersistenceResult<Vec<InviteCurrent>>;
    async fn open_directed_invites_for_invitee(
        &self,
        invitee: &arkret_wire::AccountId,
        realm_id: Option<&arkret_wire::RealmId>,
    ) -> PersistenceResult<Vec<InviteCurrent>>;
}

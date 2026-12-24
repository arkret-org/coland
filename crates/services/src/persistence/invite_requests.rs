use super::*;

pub struct InviteRequests<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

use arkret_models_collaboration::call_invitation::CallInvitationSendRequestBody;
impl InviteRequests<'_> {
    pub async fn retain_call(
        &self,
        request: &CallInvitationSendRequestBody,
    ) -> PersistenceResult<bool> {
        self.persistence
            .signal_relay()
            .retain_invitation(request)
            .await
    }

    pub async fn pending_call(
        &self,
        holder: &arkret_wire::AccountId,
        key: coland_storage::InvitationLookup<'_>,
    ) -> PersistenceResult<Option<CallInvitationSendRequestBody>> {
        self.persistence
            .signal_relay()
            .invitation(holder, key)
            .await
    }

    pub async fn manageable_locators(
        &self,
        owner: &arkret_wire::AccountId,
        after: Option<(arkret_canonical::Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<
        Vec<arkret_models_kernel::governance::invite_addressing::InviteLocatorListEntry>,
    > {
        self.persistence
            .invite_locators()
            .manageable_page(owner, after, limit)
            .await
    }

    pub async fn locator_issue_or_replay(
        &self,
        issue: coland_storage::InviteLocatorIssue<'_>,
    ) -> PersistenceResult<coland_storage::IssuedLocator> {
        self.persistence
            .invite_locators()
            .issue_or_replay(issue)
            .await
    }

    pub async fn locator_register_resolution(
        &self,
        original: &coland_storage::InviteLocatorRecord,
        delivery_reference: &arkret_wire::Hash,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        self.persistence
            .invite_locators()
            .register_resolution(original, delivery_reference, now)
            .await
    }

    pub async fn locator_bind_delivery(
        &self,
        holder: &arkret_wire::AccountId,
        reference: &arkret_wire::Hash,
        intent: &arkret_wire::Hash,
        attempt: coland_storage::InviteTransportAttempt<'_>,
        invite_expires: arkret_canonical::Timestamp,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_canonical::Timestamp>> {
        self.persistence
            .invite_locators()
            .bind_delivery(holder, reference, intent, attempt, invite_expires, now)
            .await
    }

    /// Every open directed Invite addressed to exactly `invitee`, read from
    /// the Invite typed current results at one cut.
    pub async fn open_directed_invites_for_invitee(
        &self,
        invitee: &arkret_wire::AccountId,
        realm_id: Option<&arkret_wire::RealmId>,
    ) -> PersistenceResult<Vec<coland_storage::InviteCurrent>> {
        self.persistence
            .invite_current_states()
            .open_directed_invites_for_invitee(invitee, realm_id)
            .await
    }

    pub async fn realm_join_preview_cut(
        &self,
        request: &arkret_models_kernel::governance::realm_join_intake::PeerRealmJoinPreviewRequestBody,
        governor: &arkret_wire::DidCoreId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::RealmJoinPreviewCut> {
        self.persistence
            .invite_current_states()
            .realm_join_preview_cut(request, governor, at)
            .await
    }

    pub async fn invites_in_realm(
        &self,
        realm_id: Option<&arkret_wire::RealmId>,
    ) -> PersistenceResult<Vec<coland_storage::InviteCurrent>> {
        self.persistence
            .invite_current_states()
            .invites_in_realm(realm_id)
            .await
    }

    pub async fn complete_invite_dispatch(
        &self,
        expected: &coland_storage::IdempotencyRecord,
        completed: &coland_storage::IdempotencyRecord,
        delivery: &coland_storage::FederationOutboxRecord,
    ) -> crate::ServiceResult<bool> {
        Ok(self
            .persistence
            .idempotency_keys()
            .complete_invite_dispatch(expected, completed, delivery)
            .await?)
    }
}

use super::*;

pub struct PushHandoffs<'store> {
    pub(super) persistence: &'store dyn PersistenceStore,
}

impl PushHandoffs<'_> {
    pub async fn frozen_push_registration(
        &self,
        source: &arkret_wire::DidCoreId,
        id: &arkret_push::PushRegistrationId,
        digest: &arkret_wire::Hash,
    ) -> crate::ServiceResult<
        Option<(
            arkret_identifiers::PushTargetId,
            Option<arkret_canonical::Timestamp>,
        )>,
    > {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .frozen_registration(source, id, digest)
            .await?)
    }

    pub async fn push_registration_by_id(
        &self,
        source: &arkret_wire::DidCoreId,
        id: &arkret_push::PushRegistrationId,
    ) -> crate::ServiceResult<Option<coland_storage::PushRegistrationHandoffIntentRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .get_intent(source, id)
            .await?)
    }

    pub async fn push_registration_handoff_for_local_route(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        local_route: &coland_storage::PushRegistrationHandoffRouteLocator,
    ) -> crate::ServiceResult<Option<coland_storage::PushRegistrationHandoffIntentRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .lookup_local_route_intent(source_station_id, local_route)
            .await?)
    }

    pub async fn reserve_push_hard_logout_journal(
        &self,
        record: &coland_storage::PushHardLogoutJournalRecord,
    ) -> crate::ServiceResult<coland_storage::PushHardLogoutJournalRecord> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .reserve_hard_logout_journal(record)
            .await?)
    }

    pub async fn push_hard_logout_journal(
        &self,
        grant_token_digest: &str,
    ) -> crate::ServiceResult<Option<coland_storage::PushHardLogoutJournalRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .hard_logout_journal(grant_token_digest)
            .await?)
    }

    pub async fn pending_confirmed_push_hard_logouts(
        &self,
        after_digest: Option<&str>,
        limit: usize,
    ) -> crate::ServiceResult<Vec<coland_storage::PushHardLogoutJournalRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .pending_confirmed_hard_logouts(after_digest, limit)
            .await?)
    }

    pub async fn mark_push_hard_logout_auth_confirmed(
        &self,
        grant_token_digest: &str,
    ) -> crate::ServiceResult<()> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .mark_hard_logout_auth_confirmed(grant_token_digest)
            .await?)
    }

    pub async fn mark_push_hard_logout_completed(
        &self,
        grant_token_digest: &str,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<()> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .mark_hard_logout_completed(grant_token_digest, now)
            .await?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "An atomic handoff binds both routes, source authority, replay proof and current time."
    )]
    pub async fn ensure_push_registration_handoff_intent(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        local_route: &coland_storage::PushRegistrationHandoffRouteLocator,
        device_authorization: &coland_storage::DeviceRevocationGateSelector,
        client_input_digest: &arkret_wire::Hash,
        submission: &coland_storage::ActorPrivateEventSubmission,
        request: &arkret_push::PushRegistrationHandoffRequestBody,
        session_revocation_ref: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<coland_storage::PushRegistrationHandoffIntentWrite> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .ensure_bound_intent(
                Some(submission),
                source_station_id,
                local_route,
                device_authorization,
                client_input_digest,
                request,
                session_revocation_ref,
                now,
            )
            .await?)
    }

    pub async fn begin_public_push_unregistration(
        &self,
        account_id: &arkret_wire::AccountId,
        device_id: &arkret_wire::DeviceId,
        installation: Option<&str>,
        submission: Option<&coland_storage::ActorPrivateEventSubmission>,
        cutoff: Option<arkret_canonical::Timestamp>,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<Vec<coland_storage::PushRegistrationHandoffIntentRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .begin_bound_unregistration(
                submission,
                account_id,
                device_id,
                installation,
                cutoff,
                now,
            )
            .await?)
    }

    pub async fn retire_public_push_registration(
        &self,
        snapshot: &coland_storage::PushRegistrationHandoffIntentRecord,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<coland_storage::PushRegistrationHandoffIntentRecord> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .retire_public_push_registration(snapshot, now)
            .await?)
    }

    pub async fn begin_public_push_account_deactivation(
        &self,
        account_id: &arkret_wire::AccountId,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<usize> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .begin_public_push_account_deactivation(account_id, now)
            .await?)
    }

    pub async fn reserve_revocation_retry(
        &self,
        intent: &coland_storage::PushRegistrationHandoffIntentRecord,
    ) -> crate::ServiceResult<bool> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .reserve_revocation_retry(intent)
            .await?)
    }

    pub async fn awaiting_public_push_revocations(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        after: Option<&coland_storage::PushRegistrationHandoffRetryCursor>,
        limit: usize,
    ) -> crate::ServiceResult<Vec<coland_storage::PushRegistrationHandoffIntentRecord>> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .list_awaiting_revoked_intents(source_station_id, after, limit)
            .await?)
    }

    pub async fn expire_public_push_registrations(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        now: arkret_canonical::Timestamp,
        after: Option<&coland_storage::PushRegistrationHandoffExpiryCursor>,
        limit: usize,
    ) -> crate::ServiceResult<coland_storage::PushRegistrationHandoffExpiryPage> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .expire_public_push_registrations(source_station_id, now, after, limit)
            .await?)
    }

    pub async fn commit_verified_push_registration_handoff_receipt(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        push_registration_handle: &arkret_push::PushRegistrationId,
        expected_request_digest: &arkret_wire::Hash,
        receipt: &arkret_push::PushRegistrationInstallationReceipt,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<coland_storage::PushRegistrationHandoffReceiptWrite> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .commit_verified_receipt(
                source_station_id,
                push_registration_handle,
                expected_request_digest,
                receipt,
                now,
            )
            .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_verified_push_registration_handoff(
        &self,
        source_station_id: &arkret_wire::DidCoreId,
        local_route: &coland_storage::PushRegistrationHandoffRouteLocator,
        push_registration_handle: &arkret_push::PushRegistrationId,
        expected_request_digest: &arkret_wire::Hash,
        receipt: &arkret_push::PushRegistrationInstallationReceipt,
        authorization: &coland_storage::DeviceRevocationGateSelector,
        registration: &arkret_push::PushRegistrationRecord,
        session_revocation_ref: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> crate::ServiceResult<coland_storage::PushRegistrationHandoffReceiptWrite> {
        Ok(self
            .persistence
            .push_registration_handoffs()
            .commit_verified_active_receipt_and_push_route(
                source_station_id,
                local_route,
                push_registration_handle,
                expected_request_digest,
                receipt,
                authorization,
                registration,
                session_revocation_ref,
                now,
            )
            .await?)
    }
}

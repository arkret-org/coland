//! Read-side PCR device lifecycle fold. The caller must supply a complete,
//! verified same-snapshot input set; this module never reads an empty cache as
//! evidence of no revocation.

use arkret_canonical::Timestamp;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RevokeCommandDecision {
    Pending,
    Rejected,
    Accepted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PcrDeviceLifecycle {
    Revoked,
    GenerationFenced,
    RevocationPending,
    Expired,
    Active,
    NotYetEffective,
}

/// This folds already confirmed inputs only. SQL provenance, authoritative
/// terminal binding and same-head completeness are verified before call.
pub(crate) fn fold_confirmed_device_status(
    authorization: &DeviceAuthorizePayload,
    current_generation: u64,
    proposals: &[RevokeCommandDecision],
    now: Timestamp,
) -> PcrDeviceLifecycle {
    if proposals.contains(&RevokeCommandDecision::Accepted) {
        return PcrDeviceLifecycle::Revoked;
    }
    if authorization.authorized_device_generation != current_generation {
        return PcrDeviceLifecycle::GenerationFenced;
    }
    if proposals.contains(&RevokeCommandDecision::Pending) {
        return PcrDeviceLifecycle::RevocationPending;
    }
    if authorization
        .expires_at
        .as_ref()
        .is_some_and(|expiry| &now >= expiry)
    {
        return PcrDeviceLifecycle::Expired;
    }
    if !coland_storage::confirmed_device_authorization_effective_at(authorization, now) {
        return PcrDeviceLifecycle::NotYetEffective;
    }
    PcrDeviceLifecycle::Active
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::events_payloads::{
        DeviceAuthorizationBindingKind, DeviceOrPrincipalRef,
    };
    use arkret_wire::AccountId;

    use super::*;
    use crate::test_fixtures::device_authorization_history::{
        DeviceAuthorizationSpec, possession_with,
    };

    fn authorization() -> DeviceAuthorizePayload {
        let account = AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        );
        let payload = possession_with(
            &account,
            DeviceAuthorizationSpec {
                device_id: "ak:device:01964137-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
                signing_seed: [81; 32],
                hpke_seed: [1; 32],
                authorized_by: DeviceOrPrincipalRef::Principal(account.principal_id.clone()),
                not_before: "2026-09-16T00:00:00.000Z".parse().unwrap(),
                expires_at: None,
                binding: DeviceAuthorizationBindingKind::RegistrationAnchor,
                authorized_device_generation: 1,
                applet_id: None,
            },
        );
        serde_json::from_value(serde_json::to_value(payload).unwrap()).unwrap()
    }

    #[test]
    fn confirmed_anchor_skew_preserves_expiry_and_scheduled_start() {
        let mut payload = authorization();
        let start = payload.not_before;
        let cut = start - jiff::SignedDuration::from_secs(4);
        let status = |p: &DeviceAuthorizePayload| fold_confirmed_device_status(p, 1, &[], cut);
        assert_eq!(status(&payload), PcrDeviceLifecycle::Active);
        payload.not_before = start + jiff::SignedDuration::from_millis(1);
        assert_eq!(status(&payload), PcrDeviceLifecycle::NotYetEffective);
        payload.not_before = start;
        payload.expires_at = Some(start + jiff::SignedDuration::from_secs(1));
        assert_eq!(
            fold_confirmed_device_status(&payload, 1, &[], payload.expires_at.unwrap()),
            PcrDeviceLifecycle::Expired
        );
    }

    #[test]
    fn accepted_revoke_wins_even_with_another_pending_dot() {
        let now = "2026-09-24T00:00:00Z".parse().unwrap();
        assert_eq!(
            fold_confirmed_device_status(
                &authorization(),
                2,
                &[
                    RevokeCommandDecision::Rejected,
                    RevokeCommandDecision::Pending,
                    RevokeCommandDecision::Accepted,
                ],
                now,
            ),
            PcrDeviceLifecycle::Revoked
        );
    }

    #[test]
    fn rejected_dot_does_not_clear_another_pending_dot() {
        let now = "2026-09-24T00:00:00Z".parse().unwrap();
        let authorization = authorization();
        assert_eq!(
            fold_confirmed_device_status(
                &authorization,
                1,
                &[
                    RevokeCommandDecision::Rejected,
                    RevokeCommandDecision::Pending,
                ],
                now,
            ),
            PcrDeviceLifecycle::RevocationPending
        );
        assert_eq!(
            fold_confirmed_device_status(
                &authorization,
                1,
                &[RevokeCommandDecision::Rejected],
                now,
            ),
            PcrDeviceLifecycle::Active
        );
    }
}

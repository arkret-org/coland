use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::call_invitation::CallInvitationMedia;
use arkret_wire::{
    AccountId, ActorId, CallId, DeviceId, DidCoreId, EndpointId, EventId, RealmId, ScopeRef,
    StreamCommitId,
};
use coland_storage::call_lease::validate_lease_handoff;
use jiff::SignedDuration;

#[test]
fn validated_lease_handoff_extracts_normalized_bounds_and_rejects_expired() {
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
    let join = StreamCommitId::from_digest([4; 32]);
    let issued_at = now - SignedDuration::from_secs(5);
    let valid_frame: SignalStreamFrame = serde_json::from_value(
        serde_json::to_value(SignalStreamFrame::CallMediaLease {
            scope_ref: ScopeRef::Realm {
                realm_id: RealmId::from_event_id(&id(1)),
            },
            call_id: CallId::from_event_id(&id(2)),
            actor_id: ActorId::account(AccountId::new(
                DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
                DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            )),
            endpoint: EndpointId::Device {
                device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap(),
            },
            roster_join_commit_id: join.clone(),
            authorization_event_ref: id(3),
            call_key_access_revision: 1,
            granted_media: CallInvitationMedia {
                audio: true,
                video: false,
                screen: false,
            },
            issued_at,
            authority_valid_until: issued_at + SignedDuration::from_secs(60),
        })
        .unwrap(),
    )
    .unwrap();
    let parsed = validate_lease_handoff(&valid_frame, now).expect("valid unexpired lease");
    assert_eq!(parsed.roster_join_commit_id, join);
    assert_eq!(parsed.call_key_access_revision, 1);
    assert!(validate_lease_handoff(&valid_frame, now + SignedDuration::from_secs(120)).is_none());
}

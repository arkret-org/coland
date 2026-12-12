use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::call_invitation::CallInvitationMedia;
use arkret_wire::{
    AccountId, ActorId, CallId, DeviceId, DidCoreId, EndpointId, EventId, RealmId, ScopeRef,
    StreamCommitId,
};
use chrono::{Duration, Utc};
use coland_storage::call_lease::{covers, handoff};

#[test]
fn delivered_join_renews_after_covered_revision() {
    let now = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
    let join = StreamCommitId::from_digest([4; 32]);
    for (revision, age) in [(0, 30), (1, 5)] {
        let issued_at = now - Duration::seconds(age);
        let frame = SignalStreamFrame::CallMediaLease {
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
            call_key_access_revision: revision,
            granted_media: CallInvitationMedia {
                audio: true,
                video: revision == 0,
                screen: false,
            },
            issued_at,
            authority_valid_until: issued_at + Duration::seconds(60),
        };
        let frame = serde_json::from_value(serde_json::to_value(frame).unwrap()).unwrap();
        assert!(handoff(&frame));
        assert!(covers(&join, revision, now));
    }
}

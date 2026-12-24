use std::collections::BTreeMap;

pub use coland_storage::{MemberIdentityEventRecord, MemberIdentitySubjectKey};
#[cfg(test)]
use serde_json::Value;

/// Disposable projection of the current accepted segment per subject.
#[derive(Clone, Debug, Default)]
pub struct MemberIdentityRegistry {
    current: BTreeMap<MemberIdentitySubjectKey, MemberIdentityEventRecord>,
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
struct MemberIdentitySnapshot {
    effective: Vec<(arkret_identifiers::EventId, Value)>,
}

impl MemberIdentityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert an accepted event. Replaces any prior entry under the same
    /// `event_id` (idempotent re-projection on replay).
    pub fn insert(&mut self, record: MemberIdentityEventRecord) {
        self.current.insert(record.subject.clone(), record);
    }

    #[cfg(test)]
    fn snapshot_for_actor(&self, realm_id: &str, actor_id: &str) -> Option<MemberIdentitySnapshot> {
        let effective = self
            .current
            .values()
            .filter(|r| r.subject.realm_id == realm_id && r.subject.actor_id == actor_id)
            .collect::<Vec<_>>();
        if effective.is_empty() {
            return None;
        }
        let effective = effective
            .iter()
            .filter_map(|record| {
                let event_id = match arkret_identifiers::EventId::new(record.event_id.clone()) {
                    Ok(event_id) => event_id,
                    Err(error) => {
                        tracing::warn!(
                            event_id = %record.event_id,
                            %error,
                            "skipping corrupt member-identity record with invalid event id"
                        );
                        return None;
                    }
                };
                let Some(payload) = record.raw_event.get("payload") else {
                    tracing::warn!(
                        event_id = %record.event_id,
                        "skipping corrupt member-identity record without its signed payload"
                    );
                    return None;
                };
                Some((event_id, payload.clone()))
            })
            .collect();

        Some(MemberIdentitySnapshot { effective })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn account_actor(station: &str) -> arkret_wire::ActorId {
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new(station).unwrap(),
        ))
    }

    #[test]
    fn corrupt_record_is_skipped_without_hiding_valid_snapshot_entries() {
        let subject = MemberIdentitySubjectKey {
            realm_id: "ak:realm:Abeq9pC3fxOERl1X0ivHa5cJCBy41KfYu5LKvGfPFq5K".to_owned(),
            actor_id: account_actor("ak:did_core:web:station-a.example").to_string(),
            segment: "member_identity".to_owned(),
        };
        let mut registry = MemberIdentityRegistry::new();
        for (event_id, payload_digest) in [
            (
                "not-an-event-id",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        ] {
            registry.insert(MemberIdentityEventRecord {
                event_id: event_id.to_owned(),
                subject: subject.clone(),
                payload_digest: payload_digest.to_owned(),
                raw_event: json!({
                    "payload": {
                        "identity_payload": {
                            "member_identity": {
                                "subject_actor_id": account_actor("ak:did_core:web:station-a.example")
                            }
                        }
                    }
                }),
            });
        }

        let snapshot = registry
            .snapshot_for_actor(&subject.realm_id, &subject.actor_id)
            .expect("the valid record should still produce a snapshot");
        assert_eq!(snapshot.effective.len(), 1);
        assert_eq!(
            snapshot.effective[0].0.as_str(),
            "ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1"
        );
        assert!(
            registry
                .snapshot_for_actor(
                    &subject.realm_id,
                    &account_actor("ak:did_core:web:station-b.example").to_string()
                )
                .is_none()
        );
        assert!(
            registry
                .snapshot_for_actor(&subject.realm_id, "ak:did_core:web:alice.example")
                .is_none()
        );
    }
}

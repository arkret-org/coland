//! Projection writers + read-side helpers.
//!
//! This module owns read-side helpers, projection event views, and local
//! reducer context helpers. Accepted Event/StreamCommit effects are installed
//! through the authority transaction and durable hydration paths.
//!
//! Event-query and account-subscribe handlers consume committed projection
//! rows and typed SDK response models.

pub(super) use super::{
    discussion_track_for_projection_event, message_id_from_event_id, now,
    strand_id_for_projection_event,
};

#[cfg(test)]
mod account_data;
#[cfg(test)]
mod apply;
mod event_json;
mod timeline;

pub use event_json::*;
pub use timeline::*;

#[cfg(test)]
pub fn retention_tombstone_for_event(
    state: &crate::state::AppState,
    event_id: &str,
) -> Option<coland_services::governance::RetentionTombstoneRecord> {
    state.governance().cached_retention_tombstone(event_id)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const REALM_ID: &str = "ak:realm:Abeq9pC3fxOERl1X0ivHa5cJCBy41KfYu5LKvGfPFq5K";
    const OPERATION_ID: &str = "01904100-0000-7000-8000-000000000002";

    #[test]
    fn projection_event_json_emits_canonical_actor_fields() {
        let created_at = "2026-06-24T10:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let event = coland_services::events::ProjectedEvent {
            event_id: "ak:event:AUAf2-oZl31wupPqnQLO-zloaqgMoX5xk2tpVSbi8zjD".to_owned(),
            realm_id: REALM_ID.to_owned(),
            event_kind: arkret_wire::EventKind::StrandUpdate,
            operation_kind: "state".to_owned(),
            operation_id: Some(OPERATION_ID.to_owned()),
            sender: Some("did:web:bob.example".to_owned()),
            payload: json!({
                "strand_id": "ak:strand:ATz4yMg8D3eSMJ7kiPNr0BF70hg3o_DBZklFZd5GZSuJ",
                "patch": {"synthesis": {"$op": "set", "value": "bob update"}}
            }),
            created_at,
            received_at: created_at,
        };

        let json = projection_event_json(&event);

        assert_eq!(json["actor_id"], "did:web:bob.example");
        assert_eq!(json["sender_actor_id"], "did:web:bob.example");
        assert_eq!(json["sender"], "did:web:bob.example");
    }
}

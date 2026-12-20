//! Event evidence is borrowed from this transaction's submission.
use arkret_wire::{ActorId, Event, ManagementOperation, ScopeRef, event_kind_str};

pub(super) struct ManagementCandidate<'a> {
    pub(super) effective_scope: ScopeRef,
    pub(super) management_operation: ManagementOperation,
    pub(super) requester_actor_id: ActorId,
    pub(super) event: &'a Event,
}
impl ManagementCandidate<'_> {
    pub(super) fn validate(&self) -> arkret_wire::Result<()> {
        let event = self.event;
        let valid = match self.management_operation {
            ManagementOperation::CreateBot => serde_json::from_value::<
                arkret_models_applet::RealmActorCreatePayload,
            >(serde_json::json!(&event.payload))
            .is_ok_and(|candidate| {
                candidate.validate().is_ok()
                    && event.kind == arkret_wire::EventKind::RealmActorCreate
                    && event.actor_id == ActorId::service(candidate.service_id.clone())
                    && candidate
                        .actor_id
                        .as_realm_actor_id()
                        .is_some_and(|actor| Some(&actor.realm_id) == event.scope_ref.realm_id())
                    && matches!(event.scope_ref, ScopeRef::RealmControl { .. })
                    && event.executed_by.is_none()
                    && event.applet_id.as_ref() == Some(&candidate.applet_id)
                    && event.authorization_ref.as_deref()
                        == Some(candidate.creation_authorization_ref.as_str())
                    && self.requester_actor_id == event.actor_id
                    && candidate.creation_scope == self.effective_scope
                    && matches!(
                        candidate.actor_role,
                        arkret_models_applet::RealmActorCreatePayloadActorRole::Bot
                    )
            }),
            ManagementOperation::MapGhost => {
                event.kind == arkret_wire::EventKind::RealmGhostCreate
                    && matches!(event.actor_id, ActorId::Service { .. })
                    && event.actor_id == self.requester_actor_id
                    && event.executed_by.is_none()
                    && matches!(event.scope_ref, ScopeRef::RealmControl { .. })
                    && event.scope_ref.realm_id() == self.effective_scope.realm_id()
                    && event.producer_proof.is_some()
                    && serde_json::from_value::<
                        arkret_models_kernel::events_payloads::realm::RealmGhostCreatePayload,
                    >(serde_json::json!(&event.payload))
                    .is_ok_and(|payload| {
                        payload.validate().is_ok()
                            && event.applet_id.as_ref() == Some(&payload.applet_id)
                            && event.authorization_ref.as_deref()
                                == Some(payload.authorization_ref.as_str())
                    })
            }
            ManagementOperation::Join => event.kind.as_str() == event_kind_str::MEMBER_STATE,
            ManagementOperation::Publish => matches!(
                event.kind.as_str(),
                event_kind_str::AGENT_INTERACTION_SET
                    | event_kind_str::ACTOR_PROFILE_CREATE
                    | event_kind_str::ACTOR_PROFILE_UPDATE
            ),
        };
        let event_binding = {
            matches!(
                event.kind,
                arkret_wire::EventKind::RealmActorCreate | arkret_wire::EventKind::RealmGhostCreate
            ) || (self.management_operation == ManagementOperation::Publish
                && matches!(
                    event.kind,
                    arkret_wire::EventKind::ActorProfileCreate
                        | arkret_wire::EventKind::ActorProfileUpdate
                )
                && event
                    .actor_id
                    .as_realm_actor_id()
                    .is_some_and(|actor| Some(&actor.realm_id) == event.scope_ref.realm_id())
                && matches!(event.scope_ref, ScopeRef::RealmControl { .. })
                && event.scope_ref.realm_id() == self.effective_scope.realm_id()
                && event.applet_id.is_some()
                && event.executed_by.is_none()
                && event.authorization_ref.is_none()
                && matches!(self.requester_actor_id, ActorId::Service { .. }))
                || event.scope_ref == self.effective_scope
        };
        if !valid || !event_binding || !matches!(self.effective_scope, ScopeRef::Realm { .. }) {
            return Err(arkret_wire::WireError::Protocol(
                "invalid management review target".into(),
            ));
        }
        Ok(())
    }
}

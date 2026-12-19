//! Native Realm Device source carried through the accepting transaction.
use arkret_wire::{ActorId, AppletId, Event};
use coland_storage::{AppletManagedDeviceScopeGuard, PersistenceError, PersistenceResult};
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Local(&'a AppletManagedDeviceScopeGuard),
}
impl<'a> From<coland_storage::ManagedMlsRefusalSource<'a>> for Source<'a> {
    fn from(value: coland_storage::ManagedMlsRefusalSource<'a>) -> Self {
        match value {
            coland_storage::ManagedMlsRefusalSource::Local(guard) => Self::Local(guard),
        }
    }
}
impl<'a> Source<'a> {
    pub(crate) fn guard(self) -> &'a AppletManagedDeviceScopeGuard {
        let Self::Local(guard) = self;
        guard
    }
    pub(crate) fn actor(self) -> &'a ActorId {
        &self.guard().authority.actor_id
    }
    pub(crate) fn applet(self) -> &'a AppletId {
        &self.guard().authority.applet_id
    }

    pub(crate) fn ensure_event(
        self,
        event: &Event,
        _at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let guard = self.guard();
        if event.actual_signer() != self.actor()
            || event
                .actual_signer()
                .as_realm_actor_id()
                .is_none_or(|actor| actor.realm_id != event_realm_id)
            || (event.executed_by.is_some() && event.ghost_gateway().is_none())
            || event.applet_id.as_ref() != Some(self.applet())
            || event.scope_ref != guard.effective_scope
            || !guard.authority.scopes.permits(
                &event.scope_ref,
                &crate::applet_device_admission::device_actions(event)?,
            )
        {
            return Err(PersistenceError::Conflict(
                "device_unauthorized: Event differs from its original Realm Device and exact scope"
                    .into(),
            ));
        }
        Ok(())
    }
}

// The ordinary writer evaluates the same operation again after the native
// Device gate. Carry only that accepted business operation across this call.
pub(crate) struct VerifiedSessionlessBusiness {
    event: arkret_wire::EventId,
    actor: ActorId,
    action: arkret_wire::CapabilityActionId,
}
tokio::task_local! {
    static BUSINESS: VerifiedSessionlessBusiness;
}
impl VerifiedSessionlessBusiness {
    pub(crate) fn for_source(source: Source<'_>, event: &Event) -> PersistenceResult<Self> {
        Ok(Self {
            event: event.event_id.clone(),
            actor: source.actor().clone(),
            action: crate::applet_device_admission::business_action(event)?,
        })
    }
    pub(crate) async fn scope<F: Future>(self, future: F) -> F::Output {
        BUSINESS.scope(self, future).await
    }
    pub(crate) fn action(event: &Event) -> Option<arkret_wire::CapabilityActionId> {
        BUSINESS
            .try_with(|proof| {
                (proof.event == event.event_id
                    && &proof.actor == event.actual_signer()
                    && (event.executed_by.is_none() || event.ghost_gateway().is_some()))
                .then_some(proof.action)
            })
            .ok()
            .flatten()
    }
}

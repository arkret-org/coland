//! `ProjectionState::apply_applet_*` / `apply_agent_*` reducers. Inherent-impl
//! block on `ProjectionState`; methods resolve by type, so cross-family
//! `self.apply_*` / `self.check_*` calls are unaffected.

use super::*;

impl ProjectionState {
    /// Apply `ak.applet.registration`. Upserts the
    /// AppletProjection keyed by `applet_id`. Re-registration with
    /// the same Applet id is allowed (replace capabilities + bump
    /// updated_at), matching the spec convention that registration is
    /// idempotent for the same identity.
    pub(crate) fn apply_applet_registration(
        &mut self,
        operation: &Operation,
        now: chrono::DateTime<chrono::Utc>,
    ) -> ProjectionEffect {
        let Some(service_id) = operation
            .payload
            .get("service_id")
            .and_then(|v| v.as_str())
            .and_then(|value| arkret_identifiers::DidCoreId::new(value.to_owned()).ok())
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_registration_missing_service_id".to_owned(),
            };
        };
        let Some(applet_id) = operation
            .payload
            .get("applet_id")
            .and_then(|value| value.as_str())
            .and_then(|value| arkret_wire::AppletId::new(value.to_owned()).ok())
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_registration_missing_applet_id".to_owned(),
            };
        };
        let Some(registration_epoch) = operation
            .payload
            .get("registration_epoch")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned)
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_registration_missing_registration_epoch".to_owned(),
            };
        };
        let Some(claimed_profiles) = operation
            .payload
            .get("claimed_profiles")
            .and_then(|value| value.as_array())
            .map(|values| {
                values
                    .iter()
                    .filter_map(|value| value.as_str().map(ToOwned::to_owned))
                    .collect::<Vec<_>>()
            })
            .filter(|values| !values.is_empty())
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_registration_missing_claimed_profiles".to_owned(),
            };
        };
        let registration_scope_ref =
            serde_json::to_value(&operation.context.accepted_scope_ref).ok();
        let capabilities = operation.payload.get("requested_scopes").cloned();
        let registered_at = self
            .applets
            .get(&applet_id)
            .map(|p| p.registered_at)
            .unwrap_or(now);
        let projection = AppletProjection {
            applet_id: applet_id.clone(),
            service_id: service_id.clone(),
            capabilities,
            claimed_profiles,
            registration_epoch,
            registration_scope_ref,
            registered_at,
            updated_at: now,
        };
        self.applets.insert(applet_id.clone(), projection);
        ProjectionEffect::AppletProjectionUpdated { applet_id }
    }

    /// Apply `ak.applet.discovery` to an existing exact Applet projection.
    /// Discovery never creates a service-keyed or empty-id placeholder.
    pub(crate) fn apply_applet_discovery(
        &mut self,
        operation: &Operation,
        now: chrono::DateTime<chrono::Utc>,
    ) -> ProjectionEffect {
        let Some(applet_id) = operation
            .payload
            .get("resource_id")
            .and_then(|v| v.as_str())
            .and_then(|value| arkret_wire::AppletId::new(value.to_owned()).ok())
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_discovery_missing_applet_id".to_owned(),
            };
        };
        let Some(_discovery_value) = operation
            .payload
            .get("value")
            .filter(|value| {
                value
                    .get("resource_kind")
                    .and_then(serde_json::Value::as_str)
                    == Some("applet")
            })
            .cloned()
        else {
            return ProjectionEffect::Rejected {
                reason: "applet_discovery_resource_kind_mismatch".to_owned(),
            };
        };
        let Some(entry) = self.applets.get_mut(&applet_id) else {
            return ProjectionEffect::Rejected {
                reason: "applet_discovery_unknown_applet_id".to_owned(),
            };
        };
        entry.updated_at = now;
        ProjectionEffect::AppletProjectionUpdated { applet_id }
    }

    /// REDU-1 (R3 spec-sync 2026-05-27, arkret b47ff6ec) — apply
    /// an `ak.agent.{pause,resume,deactivate}` transition transition. The
    /// state model is `transition` with `bottom=reject`; allowed transitions are:
    ///   - Active → Paused                 via `ak.self.agent.pause`
    ///   - Paused → Active                 via `ak.self.agent.resume`
    ///   - {Active,Paused} → Deactivated   via `ak.self.agent.deactivate`
    ///
    /// `Deactivated` is terminal — any further transition (including a
    /// resume) is rejected.
    pub fn apply_agent_lifecycle(
        &mut self,
        operation: &Operation,
        target: AgentLifecycleState,
    ) -> ProjectionEffect {
        let Some(agent_account) = operation.context.sender.as_account_id() else {
            return ProjectionEffect::Rejected {
                reason: "agent_lifecycle_actor_not_account".to_owned(),
            };
        };
        let agent_id = agent_account.principal_id.to_string();
        let Ok(agent_actor_id) = operation.context.sender.canonical_key() else {
            return ProjectionEffect::Rejected {
                reason: "agent_lifecycle_actor_invalid".to_owned(),
            };
        };
        let current = self
            .agent_lifecycles
            .get(&agent_actor_id)
            .copied()
            .unwrap_or_default();
        // transition guard. Terminal `Deactivated` rejects any transition.
        let allowed = match (current, target) {
            (AgentLifecycleState::Active, AgentLifecycleState::Paused)
            | (AgentLifecycleState::Paused, AgentLifecycleState::Active)
            | (AgentLifecycleState::Active, AgentLifecycleState::Deactivated)
            | (AgentLifecycleState::Paused, AgentLifecycleState::Deactivated) => true,
            // Idempotent identity transitions are accepted as no-op
            // (the transition state model deduplicates redundant pause/resume).
            (a, b) if a == b => true,
            // Bottom=reject; specifically deactivate is terminal so
            // any resume/pause after deactivate is rejected with the
            // spec-canonical `agent_deactivated` reason code.
            _ => false,
        };
        if !allowed {
            let reason = if current == AgentLifecycleState::Deactivated {
                "agent_deactivated"
            } else {
                "invalid_agent_lifecycle_transition"
            };
            return ProjectionEffect::Rejected {
                reason: reason.to_owned(),
            };
        }
        self.agent_lifecycles.insert(agent_actor_id, target);
        ProjectionEffect::AgentLifecycleProjected {
            agent_id,
            new_state: target,
        }
    }
}

//! Decisions over authoritative media cut facts. Callers retain their locks
//! through admission, and re-evaluate on release; a token is never a frame key.
use arkret_models_collaboration::events_payloads::call::CallLifecycleState;
use arkret_wire::{ErrorCode, ReasonCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentMls {
    NeverActivatedPlaintextAllowed,
    Covered,
    Lagging,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallMls {
    Uncreated,
    Covered,
    Lagging,
    Indeterminate,
}

#[derive(Debug, Clone, Copy)]
pub enum Purpose {
    Admission { first_leg: bool },
    Release,
    Capture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    BootstrapOnly,
    Covered,
}

pub fn first_leg(
    state: CallLifecycleState,
    never_admitted: bool,
    creator: bool,
    originating_endpoint: bool,
    voluntary: bool,
) -> bool {
    state == CallLifecycleState::Ringing
        && never_admitted
        && creator
        && originating_endpoint
        && voluntary
}

/// A refresh may retain or reduce the media of its exact live binding.
pub fn token_preconditions(
    state: CallLifecycleState,
    refresh: Option<(bool, bool)>,
) -> Result<(), &'static str> {
    if !matches!(
        state,
        CallLifecycleState::Ringing | CallLifecycleState::Connecting | CallLifecycleState::Active
    ) || refresh.is_some_and(|(active, escalated)| !active || escalated)
    {
        return Err(ErrorCode::FAILED_PRECONDITION);
    }
    Ok(())
}

pub fn check_parent(parent: ParentMls) -> Result<(), &'static str> {
    match parent {
        ParentMls::NeverActivatedPlaintextAllowed | ParentMls::Covered => Ok(()),
        ParentMls::Lagging => Err(ReasonCode::MLS_GOVERNANCE_BINDING_STALE),
        ParentMls::Indeterminate => Err(ReasonCode::REVISION_UNAVAILABLE),
    }
}

pub fn check_call(call: CallMls, purpose: Purpose) -> Result<Permission, &'static str> {
    match (call, purpose) {
        (CallMls::Covered, _) => Ok(Permission::Covered),
        (CallMls::Indeterminate, _) => Err(ReasonCode::REVISION_UNAVAILABLE),
        (CallMls::Uncreated, Purpose::Admission { first_leg: true }) => {
            Ok(Permission::BootstrapOnly)
        }
        (CallMls::Uncreated, Purpose::Capture) => Err(ErrorCode::FAILED_PRECONDITION),
        _ => Err(ReasonCode::MLS_GOVERNANCE_BINDING_STALE),
    }
}

/// The key must name the winning state of this exact Call, not merely
/// another group with a matching revision or epoch.
pub fn require_capture_key(
    call: &arkret_wire::ScopeRef,
    group: &arkret_wire::ScopeRef,
    selected: &arkret_wire::EventId,
    current: &arkret_wire::EventId,
) -> Result<(), &'static str> {
    if !matches!(call, arkret_wire::ScopeRef::Call { .. }) || call != group || selected != current {
        return Err(ErrorCode::FAILED_PRECONDITION);
    }
    Ok(())
}

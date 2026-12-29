use super::*;

pub(super) fn validate_realm_lifecycle_write_gate(
    state: &AppState,
    operation: &Operation,
    operations: &[Operation],
) -> Result<(), &'static str> {
    let operation_realm_id = operation.require_realm_id().map_err(|_| "realm_required")?;
    let kind = kinds::canonical_kind(operation);
    let realm_id = operation_realm_id.as_str();
    // A new Realm's closed founding batch has no durable projection yet.
    // Its genesis and registered follow-ups use initial facets, while actual
    // archive/freeze cells are always enforced. Batch validation still owns
    // the complete founding shape and authority checks.
    let is_registered_bootstrap_kind = arkret_schema::REALM_BOOTSTRAP_PROFILES
        .iter()
        .flat_map(|profile| profile.ordered_slots)
        .any(|slot| slot.event_kind == kind.as_str());
    let staged_creation = is_registered_bootstrap_kind
        && operations.iter().any(|candidate| {
            kinds::canonical_kind_for_operation(candidate)
                == Some(arkret_wire::EventKind::RealmCreate)
                && candidate.require_realm_id().as_ref().ok() == Some(&operation_realm_id)
        });
    let (terminal, blocked) = state.projections().read(|projection| {
        (
            projection.realm_is_in_terminal_state(realm_id),
            projection.realm_is_archived(realm_id)
                || projection.realm_is_frozen(realm_id)
                || (!staged_creation && projection.realm_ordinary_writes_blocked(realm_id)),
        )
    });
    if terminal && !arkret_wire::events::kinds::is_audit_kind(&kind) {
        return Err("failed_precondition");
    }
    if blocked && !arkret_wire::events::kinds::realm_write_gate_exempt(&kind, &operation.payload) {
        return Err(arkret_wire::ReasonCode::REALM_FROZEN);
    }
    Ok(())
}

/// Policy-layer acting-principal accessor.
///
/// The executing principal is an accepted envelope fact. Payload `actor_id`
/// fields name targets and must never participate in authorization.
#[cfg(test)]
pub(super) fn policy_operation_sender(operation: &Operation) -> Option<&arkret_wire::ActorId> {
    Some(&operation.context.sender)
}

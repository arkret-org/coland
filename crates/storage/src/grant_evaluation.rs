//! Shared SDK constraint evaluation over authority-qualified grants.

use arkret_policy::agent_content_ceiling::concrete_content_target;
pub use arkret_policy::grant_evaluation::*;
use arkret_wire::{Event, ServiceOperationId, StrandId, WireResourceSelector};

use crate::{PersistenceError, PersistenceResult};

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}"))
}

/// Build the exact target and facts used by both local and forwarded Agent messages.
pub fn agent_message_content_target(
    event: &Event,
) -> PersistenceResult<(WireResourceSelector, OperationFacts)> {
    let strand: StrandId = event
        .payload
        .get("strand_id")
        .and_then(|value| value.as_str())
        .ok_or_else(|| unavailable("missing message Strand"))?
        .parse()
        .map_err(unavailable)?;
    let facts = OperationFacts {
        strand_id: Some(strand.to_string()),
        track: event
            .payload
            .get("track_name")
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        object_kind: Some("message".to_owned()),
        ..Default::default()
    };
    Ok((
        WireResourceSelector::strand(
            event
                .require_realm_id()
                .map_err(crate::PersistenceError::wire_validation)?,
            strand,
        ),
        facts,
    ))
}

/// Consume the exact issuer-introspected scope details already authenticated
/// and holder-bound by the SDK. No local JWT claim or caller echo is accepted.
/// This adds ceilings only; current key, participation and ordinary grants
/// remain independent gates owned by the caller's held transaction cut.
pub fn require_session_content_ceiling(
    scopes: &[String],
    details: &arkret_models_identity::SessionGrantScope,
    operation: &AuthorizationOperation<'_>,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::governance::grant_constraint::{
        GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    };
    details.validate().map_err(unavailable)?;
    if scopes.is_empty()
        || scopes.iter().any(|action| {
            arkret_schema::capability_action(action).is_none()
                && ServiceOperationId::from_wire(action).is_none()
        })
        || operation.actions.is_empty()
        || operation.actions.iter().any(|action| {
            arkret_schema::capability_action(action)
                .is_none_or(|descriptor| descriptor.event_mapping_kind == "aggregate_admin")
                || ServiceOperationId::from_wire(action).is_some()
                || !scopes.iter().any(|scope| scope == action)
        })
        || !concrete_content_target(operation.target)
    {
        return Err(unavailable(
            "Agent session content ceiling is incomplete or unknown",
        ));
    }
    let realms = &details.realm_ids;
    let strands = &details.strand_ids;
    if !realms.is_empty()
        && !operation
            .target
            .realm_id
            .as_ref()
            .is_some_and(|realm| realms.contains(realm))
    {
        return Err(PersistenceError::Conflict(
            "capability_denied: Agent session Realm ceiling differs".into(),
        ));
    }
    if !strands.is_empty() {
        let actual = operation
            .facts
            .strand_id
            .as_deref()
            .map(str::parse::<arkret_wire::StrandId>)
            .transpose()
            .map_err(unavailable)?;
        if operation
            .target
            .strand_id
            .as_ref()
            .zip(actual.as_ref())
            .is_some_and(|(a, b)| a != b)
            || !operation
                .target
                .strand_id
                .as_ref()
                .or(actual.as_ref())
                .is_some_and(|strand| strands.contains(strand))
        {
            return Err(PersistenceError::Conflict(
                "capability_denied: Agent session Strand ceiling is unknown or differs".into(),
            ));
        }
    }
    let mut ceiling = GrantConstraint::new(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    ceiling.allowed_tracks = details.constraints.allowed_tracks.clone();
    ceiling.allowed_data_labels = details.constraints.allowed_data_labels.clone();
    ceiling.allowed_endpoints = details.constraints.allowed_endpoints.clone();
    if let Some(ids) = &details.constraints.allowed_strand_ids {
        ceiling.allowed_strand_ids = ids.iter().map(ToString::to_string).collect();
    }
    match evaluate_constraint_ceiling(operation, &[ceiling]) {
        GrantEvaluation::Allowed(_) => Ok(()),
        _ => Err(PersistenceError::Conflict(
            "capability_denied: Agent session constraints are unresolved or refuse content".into(),
        )),
    }
}

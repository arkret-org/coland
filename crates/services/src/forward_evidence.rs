//! Verify public MLS material before committing replay or forwarding evidence.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::authority_commit::MlsGroupStateMaterial;
use arkret_wire::{ErrorCode, Event};

use crate::{ServiceError, ServiceResult};

pub fn wire_refusal(error: arkret_wire::WireError) -> ServiceError {
    ServiceError::protocol(
        error.error_code().unwrap_or(ErrorCode::SchemaViolation),
        error,
    )
}

/// The accepted signed refs commit to both exact byte strings.
pub fn verify_genesis_replay(
    event: &Event,
    material: Option<&MlsGroupStateMaterial>,
) -> ServiceResult<()> {
    if event.kind == arkret_wire::EventKind::MlsGenesis {
        let material = material.ok_or_else(|| {
            ServiceError::SchemaViolation("Genesis requires inline public material".into())
        })?;
        material.decode_for_event(event).map_err(|error| match error.error_code() {
            Some(ErrorCode::SchemaViolation) => ServiceError::Conflict("duplicate_conflict: Genesis public material differs from the accepted original".into()),
            _ => wire_refusal(error),
        })?;
    }
    Ok(())
}

/// Verify the producer's inline publication before freezing the forward intent.
pub fn verify_mls_public_material(
    event: &Event,
    material: &MlsGroupStateMaterial,
) -> ServiceResult<()> {
    let (info, tree) = material.decode_for_event(event).map_err(wire_refusal)?;
    let binding = if event.kind == arkret_wire::EventKind::MlsGenesis {
        event
            .as_mls_genesis()
            .map_err(wire_refusal)?
            .governance_binding
    } else {
        event
            .as_mls_commit()
            .map_err(wire_refusal)?
            .governance_binding()
            .clone()
    };
    let group_id = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(wire_refusal)?;
    let public = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        group_id.as_str(),
        binding.next_epoch(),
    )
    .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
    if binding.effective_scope() != &event.scope_ref
        || public
            .governance_binding()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?
            != binding
    {
        return Err(ServiceError::SchemaViolation(
            "signed and published MLS governance bindings differ".into(),
        ));
    }
    public
        .verify_publication(&info, &tree)
        .map_err(|error| ServiceError::SchemaViolation(error.to_string()))
}

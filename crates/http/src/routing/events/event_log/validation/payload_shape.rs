use super::super::*;

// Wire-shape validators applied on the event ingest path.
//
// Each maps a [`coland_http::wire_validators::WireRejection`] to a
// `schema_violation`-class [`EventValidationError`] carrying the precise
// reason code.

pub(super) fn validate_pre_schema_wire_shape(
    kind: &str,
    payload: &Value,
) -> Result<(), EventValidationError> {
    reject_carried_event_derived_object_id(kind, payload)?;
    let strand_reason = match kind {
        arkret_wire::event_kind_str::STRAND_STAGE_SET
        | arkret_wire::event_kind_str::STRAND_UPDATE
            if payload.get("stage_changed_at").is_some() =>
        {
            Some(arkret_wire::ReasonCode::UNKNOWN_FIELD)
        }
        arkret_wire::event_kind_str::STRAND_UPDATE => payload
            .get("patch")
            .and_then(arkret_wire::patch::strand_update_patch_rejection_reason),
        _ => None,
    };
    if let Some(reason) = strand_reason {
        let mut error = event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            "Strand payload violates its registered write contract",
        );
        error.reason_code = Some(reason);
        return Err(error);
    }
    if kind == arkret_wire::event_kind_str::MEMBER_IDENTITY_UPDATE {
        coland_http::wire_validators::member_identity::validate_member_identity_update_payload(
            payload,
        )
        .map_err(wire_rejection_to_validation_error)?;
    }
    Ok(())
}

fn reject_carried_event_derived_object_id(
    event_kind: &str,
    payload: &Value,
) -> Result<(), EventValidationError> {
    let derived_id_kinds = arkret_schema::event_derived_id_kinds_for_kind(event_kind);
    if derived_id_kinds.is_empty() {
        return Ok(());
    }
    let forbidden: Vec<(String, String)> = derived_id_kinds
        .iter()
        .map(|id_kind| (format!("{id_kind}_id"), format!("ak:{id_kind}:")))
        .collect();

    fn carried_id(
        object: &serde_json::Map<String, Value>,
        forbidden: &[(String, String)],
    ) -> Option<String> {
        object.iter().find_map(|(key, value)| {
            value.as_str().and_then(|text| {
                forbidden
                    .iter()
                    .any(|(field, prefix)| {
                        (key == field || key == "id") && text.starts_with(prefix)
                    })
                    .then(|| key.clone())
            })
        })
    }

    // A create object is either the payload itself or one direct closed-object
    // wrapper such as `object` / `grant`. References nested inside that object
    // may legitimately use the same typed id (for example
    // `issuer_authority_refs[].grant_id`) and are not identities for the
    // object being created.
    let carried_field = payload.as_object().and_then(|payload| {
        carried_id(payload, &forbidden).or_else(|| {
            payload
                .values()
                .filter_map(Value::as_object)
                .find_map(|object| carried_id(object, &forbidden))
        })
    });

    if let Some(field) = carried_field {
        let mut error = event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            format!(
                "{field} must be omitted for {event_kind}; the object id is derived from the create Event"
            ),
        );
        error.reason_code = Some(arkret_wire::ReasonCode::OBJECT_ID_NOT_EVENT_DERIVED);
        return Err(error);
    }
    Ok(())
}

fn wire_rejection_to_validation_error(
    rejection: coland_http::wire_validators::WireRejection,
) -> EventValidationError {
    event_validation_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        rejection.message,
    )
}

pub(super) fn validate_space_container_lifecycle_payload(
    payload: &Value,
) -> Result<(), EventValidationError> {
    let Some(object) = payload.as_object() else {
        return Err(event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "space lifecycle payload must be an object",
        ));
    };
    let target = object
        .get("space_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            event_validation_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                "space lifecycle payload requires space_id",
            )
        })?;
    if validate_space_id(target).is_err() {
        return Err(event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "space lifecycle payload space_id must use ak:space:",
        ));
    }
    if object.get("target_ref").is_some() {
        return Err(event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            "space lifecycle payload must use space_id, not target_ref",
        ));
    }
    Ok(())
}

pub(super) fn validate_event_audience_fields(
    object: &serde_json::Map<String, Value>,
    state: &AppState,
    session: &SessionRecord,
) -> Result<(), EventValidationError> {
    if let Some(audience) = event_string_field(object, &["audience"])
        && audience != *state.service_id()
    {
        return Err(event_validation_error(
            StatusCode::BAD_REQUEST,
            "audience_mismatch",
            "event audience must bind to this service DID",
        ));
    }
    if let Some(domain) = event_string_field(object, &["domain"])
        && domain != *state.service_id()
    {
        return Err(event_validation_error(
            StatusCode::FORBIDDEN,
            "capability_denied",
            "event domain must bind to this service DID",
        ));
    }
    if let Some(device_id) = event_string_field(object, &["device_id"])
        && device_id.as_str() != session.require_human_device_id()
    {
        return Err(event_validation_error(
            StatusCode::FORBIDDEN,
            "capability_denied",
            "event device_id must match the bearer session device",
        ));
    }
    Ok(())
}

mod tests {
    use super::*;

    #[test]
    fn strand_stage_errors_preserve_the_owning_surface() {
        use arkret_wire::ReasonCode;
        use arkret_wire::event_kind_str::{STRAND_CREATE, STRAND_STAGE_SET, STRAND_UPDATE};
        validate_pre_schema_wire_shape(STRAND_CREATE, &json!({"object":{"stage_changed_at":"x"}}))
            .expect("nested create fields belong to Strand object validation");
        for (kind, payload, reason) in [
            (
                STRAND_STAGE_SET,
                json!({"stage_changed_at":"x"}),
                ReasonCode::UNKNOWN_FIELD,
            ),
            (
                STRAND_UPDATE,
                json!({"stage_changed_at":"x","patch":{"stage":"x"}}),
                ReasonCode::UNKNOWN_FIELD,
            ),
            (
                STRAND_UPDATE,
                json!({"patch":{"stage":"x"}}),
                ReasonCode::PATCH_PATH_REDUCER_MANAGED,
            ),
            (
                STRAND_UPDATE,
                json!({"patch":{"encrypted_content":{"$op":"unset"}}}),
                ReasonCode::PATCH_UNSET_REDACTABLE_FIELD,
            ),
        ] {
            let error = validate_pre_schema_wire_shape(kind, &payload).unwrap_err();
            assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(error.code, arkret_wire::ErrorCode::SCHEMA_VIOLATION);
            assert_eq!(error.reason_code, Some(reason));
        }
    }

    #[test]
    fn registry_declared_create_rejects_carried_object_id_with_stable_reason() {
        for (kind, payload) in [
            (
                "ak.strand.create",
                json!({"object": {"id": "ak:strand:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"}}),
            ),
            (
                "ak.message.create",
                json!({"message_id": "ak:message:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"}),
            ),
        ] {
            let error = validate_pre_schema_wire_shape(kind, &payload)
                .expect_err("a create payload cannot carry its derived object id");
            assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(error.code, "schema_violation");
            assert_eq!(
                error.reason_code,
                Some(arkret_wire::ReasonCode::OBJECT_ID_NOT_EVENT_DERIVED)
            );
        }
    }

    #[test]
    fn non_create_reference_to_an_event_derived_id_is_not_rejected() {
        validate_pre_schema_wire_shape(
            "ak.message.update",
            &json!({
                "message_id": "ak:message:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"
            }),
        )
        .expect("only registry-declared create ids are producer-forbidden");
    }

    #[test]
    fn capability_create_allows_nested_parent_grant_reference() {
        validate_pre_schema_wire_shape(
            "ak.capability.grant",
            &json!({
                "grant": {
                    "issuer_authority_refs": [{
                        "kind": "grant",
                        "grant_id": "ak:grant:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"
                    }]
                }
            }),
        )
        .expect("a parent grant reference is not the id of the grant being created");

        let error = validate_pre_schema_wire_shape(
            "ak.capability.grant",
            &json!({
                "grant": {
                    "id": "ak:grant:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"
                }
            }),
        )
        .expect_err("the newly created grant cannot carry its own id");
        assert_eq!(
            error.reason_code,
            Some(arkret_wire::ReasonCode::OBJECT_ID_NOT_EVENT_DERIVED)
        );
    }
}

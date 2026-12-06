use arkret_models_collaboration::events_payloads::audit::AuditAccessedPayload;

use super::super::*;

pub(crate) fn is_encrypted_message(parsed: &ValidatedEventEnvelope, envelope: &Value) -> bool {
    if parsed.kind != arkret_wire::EventKind::MessageCreate.as_str() {
        return false;
    }
    envelope
        .pointer("/payload/encrypted_content")
        .is_some_and(Value::is_object)
}

/// The one `ak.audit.accessed` rule that is not stateable in the payload
/// schema: the declared writer is this Event's own actor.
///
/// Everything else about the payload — the closed field set, the `access_kind`
/// enum, DID / object-ref / timestamp shapes, and the closed field set are
/// enforced against
/// `event-payload.schema.json#/$defs/audit_accessed_payload` by the SDK
/// payload validator catalog in `validate_event_schema_and_payload`, which runs
/// earlier in this same admission pass. A hand-written second copy of those
/// rules used to live here, and it is exactly how a `writer_did` field name
/// survived after the schema settled on `writer_actor_id`: the duplicate was
/// the only thing rejecting conformant payloads. Parse through the SDK type
/// instead, so a schema change breaks the build rather than the wire.
pub(super) fn validate_audit_accessed_payload(
    kind: &str,
    object: &serde_json::Map<String, Value>,
) -> Result<(), EventValidationError> {
    if kind != arkret_wire::event_kind_str::AUDIT_ACCESSED {
        return Ok(());
    }
    let payload = audit_accessed_payload(object)?;
    let writer = object
        .get("actor_id")
        .cloned()
        .and_then(|value| serde_json::from_value::<arkret_wire::ActorId>(value).ok());
    if writer.as_ref() != Some(&payload.writer_actor_id) {
        return Err(event_validation_error(
            StatusCode::FORBIDDEN,
            "capability_denied",
            "ak.audit.accessed writer_actor_id must match actor_id",
        ));
    }
    Ok(())
}

fn audit_accessed_payload(
    object: &serde_json::Map<String, Value>,
) -> Result<AuditAccessedPayload, EventValidationError> {
    typed_payload(object, arkret_wire::event_kind_str::AUDIT_ACCESSED)
}

fn typed_payload<T: serde::de::DeserializeOwned>(
    object: &serde_json::Map<String, Value>,
    kind: &str,
) -> Result<T, EventValidationError> {
    let payload = object.get("payload").cloned().unwrap_or(Value::Null);
    serde_json::from_value(payload).map_err(|error| {
        event_validation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            format!("{kind} payload does not match its registered wire type: {error}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(kind: &str) -> ValidatedEventEnvelope {
        ValidatedEventEnvelope {
            event_id: EventId::new(
                "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
            )
            .unwrap(),
            actor: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
                DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
            )),
            actor_id: DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            device_id: Some(
                DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002".to_owned()).unwrap(),
            ),
            realm_id: RealmId::new(
                "ak:realm:AdA2LFMgPUC2EAmzvOPY69_DX8_NLEXKyCwX9zR989nv".to_owned(),
            )
            .unwrap(),
            kind: kind.to_owned(),
            schema_id: arkret_wire::SchemaId::EVENT_V1.to_owned(),
            digest_suite: arkret_canonical::DigestSuite::Sha256,
            canonical_digest:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            canonical_bytes: Vec::new(),
            producer_signing_key: None,
        }
    }

    #[test]
    fn an_audit_writer_must_be_the_original_events_actor() {
        let writer = parsed(arkret_wire::EventKind::AuditAccessed.as_str()).actor;
        let mut event = json!({"actor_id":writer,"payload":{
            "access_kind":"other","writer_actor_id":writer,
            "target_ref":"ak:event:AcLYVbj_1rgVJeGiPPDHp4GUgpcNGjkVCg8NW-2p21m6",
            "purpose":"native audit record","accessed_at":"2026-09-22T00:00:00.000Z"}});
        validate_audit_accessed_payload(
            arkret_wire::EventKind::AuditAccessed.as_str(),
            event.as_object().unwrap(),
        )
        .unwrap();
        event["actor_id"]["account_id"]["station_id"] =
            json!("ak:did_core:web:other-station.example");
        let error = validate_audit_accessed_payload(
            arkret_wire::EventKind::AuditAccessed.as_str(),
            event.as_object().unwrap(),
        )
        .unwrap_err();
        assert_eq!(error.code, arkret_wire::ErrorCode::CAPABILITY_DENIED);
    }

    #[test]
    fn encrypted_message_is_detected() {
        assert!(is_encrypted_message(
            &parsed(arkret_wire::EventKind::MessageCreate.as_str()),
            &json!({
                "payload": {
                    "encrypted_content": {
                        "version": 1,
                        "content_type": "application/octet-stream",
                        "encryption_context": "message",
                        "ciphertext": "ciphertext"
                    }
                }
            }),
        ));
    }

    #[test]
    fn plaintext_message_is_not_encrypted() {
        assert!(!is_encrypted_message(
            &parsed(arkret_wire::EventKind::MessageCreate.as_str()),
            &json!({"payload": {"content": {"body": "hello"}}}),
        ));
    }
}

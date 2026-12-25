use super::*;

const REALM_ID: &str = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
const STRAND_ID: &str = "ak:strand:AWZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm";

fn encrypted_payload() -> Value {
    // Projection-only envelope shape. Original Event/AEAD binding belongs
    // to admission and end-to-end verification, not this discardable cache.
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
    ))
    .unwrap();
    fixture["kat"]["envelope"].clone()
}

fn seed_pin_target(state: &mut ProjectionState, hlc: &ServerHlc) {
    let now = arkret_canonical::Timestamp::now();
    state.realm_states.insert(
        REALM_ID.to_owned(),
        ColandRealmState {
            realm_id: REALM_ID.to_owned(),
            owner: Some("ak:did_core:web:alice.example".to_owned()),
            title: Some("Product".to_owned()),
            deleted: false,

            created_at: now,
            updated_at: now,
            trust_domain: None,
            terminal_state: None,
            successor_realm_id: None,
            default_strand_id: None,
            default_strand_written: false,
        },
    );
    state.set_realm_facet(
        REALM_ID,
        facet::REALM_GENESIS,
        serde_json::json!({"encryption_profile": "mls_rfc9420"}),
    );
    let mut create = make_operation(
        arkret_wire::EventKind::StrandCreate,
        REALM_ID,
        serde_json::json!({
            "object": {
                "id": STRAND_ID,
                "realm_id": REALM_ID,
                "schema_refs": ["ak.schema.calendar_event.v1"],
                "metadata": {
                    "title": "Planning",
                    "fields": {
                        "calendar": {
                            "start": "2026-06-22T09:00:00",
                            "end": "2026-06-22T10:00:00",
                            "timezone": "America/Los_Angeles",
                            "tzdb_version": "2025a",
                            "all_day": false,
                            "status": "confirmed",
                            "recurrence": {"frequency": "weekly"}
                        }
                    }
                },
                "created_by": "ak:did_core:web:alice.example"
            }
        }),
    );
    // The schedule revision the RSVP entry names is this exact Event ID.
    set_event_identity(&mut create, SCHEDULE_BASIS_DIGEST);
    let strand = state.apply(&create, hlc);
    assert!(
        !matches!(strand, ProjectionEffect::Rejected { .. }),
        "strand fixture failed: {strand:?}"
    );
}

fn pin_payload(note: Value) -> Value {
    serde_json::json!({
        "pin_scope": {"kind": "realm", "id": REALM_ID},
        "target_ref": STRAND_ID,
        "rank": "a0",
        "encrypted_note": note
    })
}

const SCHEDULE_BASIS_DIGEST: &str =
    "sha256:6666666666666666666666666666666666666666666666666666666666666666";
const RSVP_EVENT_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// The exact Event ID of the calendar revision the responder observed.
/// This is the same Event identity `seed_pin_target` stamps on Strand create.
fn schedule_basis_ref() -> Value {
    let digest = arkret_identifiers::Hash::new(SCHEDULE_BASIS_DIGEST).expect("basis digest parses");
    let event_id = arkret_identifiers::EventId::from_event_digest(&digest)
        .expect("basis digest is an EventId");
    serde_json::to_value(event_id).expect("event id serializes")
}

fn rsvp_payload(encrypted_response: Value) -> Value {
    rsvp_payload_for("accepted", Value::Null, encrypted_response)
}

/// `entry` is the whole state model value, so the basis and the response travel
/// together and every head can be interpreted on its own.
fn rsvp_payload_for(status: &str, occurrence: Value, _unused: Value) -> Value {
    serde_json::json!({
        "event_strand_id": STRAND_ID,
        "occurrence": occurrence,
        "sender": "ak:did_core:web:alice.example",
        "entry": {
            "schedule_basis_event_ids": [schedule_basis_ref()],
            "response": {"status": status}
        }
    })
}

fn set_event_identity(operation: &mut arkret_event_draft::ProjectedEventOperation, digest: &str) {
    let digest = arkret_identifiers::Hash::new(digest).expect("event digest parses");
    let event_id = arkret_identifiers::EventId::from_event_digest(&digest)
        .expect("event digest forms an EventId");
    operation.context.canonical_event_digest = digest;
    operation.context.event_id = event_id.clone();
    operation.context.accepted_event_id = event_id;
}

/// An accepted RSVP Operation.
///
/// `apply_rsvp_set` re-derives the Event identity from the canonical Event
/// digest and refuses the pair when they disagree, so a fixture has to carry a
/// consistent `(digest, event_id)` the way an accepted envelope does.
fn rsvp_operation(payload: Value) -> arkret_event_draft::ProjectedEventOperation {
    let mut operation = make_operation(arkret_wire::EventKind::RsvpSet, REALM_ID, payload);
    set_event_identity(&mut operation, RSVP_EVENT_DIGEST);
    operation
}

#[test]
fn pin_note_rejects_plaintext_projection_payload() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);

    let effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::PinAdd,
            REALM_ID,
            pin_payload(serde_json::json!("visible note")),
        ),
        &hlc,
    );

    assert!(matches!(
        effect,
        ProjectionEffect::Rejected { ref reason }
            if reason == "pin_note_encrypted_payload_required"
    ));
    assert!(state.pins.is_empty());
}

pub(super) fn committed_pin(operation: Operation, position: u64) -> Operation {
    let source = arkret_wire::CommittedEventRef {
        event_id: operation.context.accepted_event_id.clone(),
        commit_id: arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("pin:{position}").as_bytes(),
        )),
        stream_ref: arkret_wire::StreamRef::from_scope(
            &operation.context.accepted_scope_ref,
            Some(operation.require_realm_id().unwrap().clone()),
        )
        .unwrap(),
        stream_position: position,
    };
    operation.with_committed_ref(source).unwrap()
}

#[test]
fn pin_note_accepts_encrypted_projection_payload() {
    use arkret_wire::EventKind::{PinAdd, PinRemove, PinReorder};
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);
    let mut note = encrypted_payload();
    note["content_type"] = serde_json::json!("text/plain");
    let operation = make_operation(PinAdd, REALM_ID, pin_payload(note));
    assert!(matches!(
        state.apply_pin(&operation, operation.created_at),
        ProjectionEffect::Rejected { .. }
    ));
    let add = committed_pin(operation, 1);
    assert!(matches!(
        state.apply(&add, &hlc),
        ProjectionEffect::PinProjected { active: true, .. }
    ));
    let source = add.context.committed_ref.clone();
    let mut body = add.payload.clone();
    body.as_object_mut().unwrap().remove("encrypted_note");
    body["rank"] = serde_json::json!("b1");
    let change = |kind: arkret_wire::EventKind, payload, position| {
        committed_pin(make_operation(kind, REALM_ID, payload), position)
    };
    let reorder = change(PinReorder, body.clone(), 2);
    assert!(matches!(
        state.apply(&reorder, &hlc),
        ProjectionEffect::PinProjected { active: true, .. }
    ));
    let pin = state.pins.values().next().unwrap();
    assert_eq!(pin.note_source, source);
    assert_eq!(pin.rank, "b1");
    let mut stale = body.clone();
    stale["expected_rank"] = serde_json::json!("a0");
    assert!(matches!(
        state.apply(&change(PinReorder, stale, 3), &hlc),
        ProjectionEffect::Rejected { .. }
    ));
    assert_eq!(state.pins.values().next().unwrap().note_source, source);
    assert!(matches!(
        state.apply(&change(PinAdd, body.clone(), 4), &hlc),
        ProjectionEffect::PinProjected { active: true, .. }
    ));
    assert!(state.pins.values().next().unwrap().note_source.is_none());
    let mut remove = body.clone();
    remove.as_object_mut().unwrap().remove("rank");
    assert!(matches!(
        state.apply(&change(PinRemove, remove, 5), &hlc),
        ProjectionEffect::PinProjected { active: false, .. }
    ));
    body["rank"] = serde_json::json!("c2");
    assert!(
        matches!(state.apply(&change(PinReorder, body, 6), &hlc), ProjectionEffect::Rejected { reason } if reason == "pin_target_not_pinned")
    );
    assert!(state.pins.is_empty());
}

#[test]
fn pin_projection_accepts_encrypted_note_without_backup_receipt() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);
    let mut note = encrypted_payload();
    note["content_type"] = serde_json::json!("text/plain");

    let effect = state.apply(
        &committed_pin(
            make_operation(arkret_wire::EventKind::PinAdd, REALM_ID, pin_payload(note)),
            1,
        ),
        &hlc,
    );

    assert!(matches!(
        effect,
        ProjectionEffect::PinProjected { active: true, .. }
    ));
}

#[test]
fn pin_note_rejects_unregistered_encryption_scheme() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);
    let mut note = encrypted_payload();
    note["content_type"] = serde_json::json!("text/plain");
    note["encryption_profile"] = serde_json::json!("ak.encryption.unregistered.v1");

    let effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::PinAdd,
            REALM_ID,
            pin_payload(note.clone()),
        ),
        &hlc,
    );

    assert!(matches!(
        effect,
        ProjectionEffect::Rejected { ref reason }
            if reason == "pin_note_encrypted_payload_required"
    ));
    assert!(state.pins.is_empty());
}

#[test]
fn rsvp_target_must_be_an_active_calendar_in_the_same_realm() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);
    let operation = rsvp_operation(rsvp_payload(Value::Null));

    state
        .strands
        .get_mut(STRAND_ID)
        .expect("strand")
        .schema_refs
        .clear();
    let effect = state.apply(&operation, &hlc);
    assert!(
        matches!(
            effect,
            ProjectionEffect::Rejected { ref reason } if reason == "rsvp_event_not_calendar"
        ),
        "a Strand without the calendar schema ref cannot take an RSVP: {effect:?}"
    );

    state
        .strands
        .get_mut(STRAND_ID)
        .expect("strand")
        .schema_refs
        .push("ak.schema.calendar_event.v1".to_owned());
    state.strands.get_mut(STRAND_ID).expect("strand").realm_id =
        "ak:realm:Ab-zkG-9qydcyuk0bIAwMd1Op6VQjpOjQ1PbK_fCMMmz".to_owned();
    let effect = state.apply(&operation, &hlc);
    assert!(
        matches!(
            effect,
            ProjectionEffect::Rejected { ref reason } if reason == "rsvp_event_cross_realm"
        ),
        "an RSVP must not cross into another Realm's calendar: {effect:?}"
    );
}

#[test]
fn calendar_schedule_source_tracks_only_calendar_writes() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);
    assert_eq!(
        state.strands[STRAND_ID].schedule_revision_source.as_deref(),
        Some(SCHEDULE_BASIS_DIGEST)
    );

    let title_update = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        REALM_ID,
        serde_json::json!({
            "strand_id": STRAND_ID,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": {"metadata.title": {"$op": "set", "value": "Renamed"}}
        }),
    );
    assert!(matches!(
        state.apply(&title_update, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(
        state.strands[STRAND_ID].schedule_revision_source.as_deref(),
        Some(SCHEDULE_BASIS_DIGEST)
    );

    let next_digest = "sha256:7777777777777777777777777777777777777777777777777777777777777777";
    let mut schedule_update = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        REALM_ID,
        serde_json::json!({
            "strand_id": STRAND_ID,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([2; 32]),
            "patch": {"metadata.fields.calendar": {"$op": "unset"}}
        }),
    );
    set_event_identity(&mut schedule_update, next_digest);
    assert!(matches!(
        state.apply(&schedule_update, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(
        state.strands[STRAND_ID].schedule_revision_source.as_deref(),
        Some(next_digest)
    );
}

#[test]
fn rsvp_projects_the_complete_entry_as_the_settled_value() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);

    let effect = state.apply(&rsvp_operation(rsvp_payload(Value::Null)), &hlc);
    assert!(
        matches!(effect, ProjectionEffect::RsvpProjected { .. }),
        "series rsvp should project: {effect:?}"
    );
    assert_eq!(state.rsvps.len(), 1);
    let rsvp = state.rsvps.values().next().expect("rsvp should project");
    // The whole signed entry is the state model value: the response and the
    // basis it was given against travel together.
    assert_eq!(rsvp.entry["response"]["status"], "accepted");
    assert!(rsvp.entry.get("schedule_basis_event_ids").is_some());
    // Series RSVP keeps the signed JSON null rather than a sentinel string.
    assert_eq!(rsvp.occurrence, None);
}

#[test]
fn rsvp_schedule_basis_requires_one_exact_event_id() {
    for invalid_basis in [
        serde_json::json!([]),
        serde_json::json!([schedule_basis_ref(), schedule_basis_ref()]),
        serde_json::json!([SCHEDULE_BASIS_DIGEST]),
        serde_json::json!(["ak:event:not-an-event-id"]),
    ] {
        let mut state = ProjectionState::new();
        let hlc =
            ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
        seed_pin_target(&mut state, &hlc);
        let mut payload = rsvp_payload(Value::Null);
        payload["entry"]["schedule_basis_event_ids"] = invalid_basis.clone();

        let effect = state.apply(&rsvp_operation(payload), &hlc);
        assert!(
            matches!(
                effect,
                ProjectionEffect::Rejected { ref reason } if reason == "rsvp_entry_invalid"
            ),
            "invalid schedule basis must fail closed: {invalid_basis}: {effect:?}"
        );
        assert!(state.rsvps.is_empty());
    }
}

#[test]
fn rsvp_occurrence_must_be_canonical_and_is_never_rewritten() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);

    // A UTC instant is not a canonical instance key. The cell subject derives
    // from the signed value, so the receiver rejects instead of repairing it.
    let effect = state.apply(
        &rsvp_operation(rsvp_payload_for(
            "accepted",
            serde_json::json!("2026-06-22T16:00:00.000Z"),
            Value::Null,
        )),
        &hlc,
    );
    assert!(
        matches!(
            effect,
            ProjectionEffect::Rejected { ref reason } if reason == "rsvp_occurrence_not_canonical"
        ),
        "a UTC instant is not a canonical instance key: {effect:?}"
    );

    let effect = state.apply(
        &rsvp_operation(rsvp_payload_for(
            "accepted",
            serde_json::json!("2026-06-22T09:00:00[America/Los_Angeles]"),
            Value::Null,
        )),
        &hlc,
    );
    assert!(
        matches!(effect, ProjectionEffect::RsvpProjected { .. }),
        "a canonical instance key should project: {effect:?}"
    );
    let rsvp = state
        .rsvps
        .values()
        .find(|cell| cell.occurrence.is_some())
        .expect("instance rsvp should project");
    assert_eq!(
        rsvp.occurrence.as_deref(),
        Some("2026-06-22T09:00:00[America/Los_Angeles]")
    );
}

#[test]
fn replaying_the_same_rsvp_event_changes_nothing() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    seed_pin_target(&mut state, &hlc);

    let operation = rsvp_operation(rsvp_payload(Value::Null));
    let first = state.apply(&operation, &hlc);
    assert!(
        matches!(first, ProjectionEffect::RsvpProjected { .. }),
        "the first rsvp should project: {first:?}"
    );
    let before = state
        .rsvps
        .values()
        .next()
        .map(|rsvp| (rsvp.entry.clone(), rsvp.source_event_id.clone()))
        .expect("rsvp should project");

    state.apply(&operation, &hlc);
    // One Event identity addresses one subject, so a replay settles the same
    // value on the same key instead of accumulating a second entry.
    assert_eq!(state.rsvps.len(), 1);
    let after = state
        .rsvps
        .values()
        .next()
        .map(|rsvp| (rsvp.entry.clone(), rsvp.source_event_id.clone()))
        .expect("rsvp should still project");
    assert_eq!(after, before);
}

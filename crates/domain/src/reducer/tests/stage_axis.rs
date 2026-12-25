use super::*;

// ── Business-progression stage axis (`common-fields.md` §5.3) ──
//
// v1 registers no per-Realm workflow-profile carrier (§5.3.4), so the core
// reducer enforces exactly six hard invariants and imposes no direction
// between the eight stage values. These tests pin all of that down.

const REALM: &str = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";

fn strand_create(strand_id: &str) -> Operation {
    let object = serde_json::json!({
        "id": strand_id,
        "realm_id": REALM,
        "metadata": { "title": "Implement login" },
        "created_by": account_actor("ak:did_core:web:alice.example"),
    });
    make_operation(
        arkret_wire::EventKind::StrandCreate,
        REALM,
        serde_json::json!({ "object": object }),
    )
}

// Only accepted Events enter projection. The current writer checks the exact
// Strand revision before admission, including same-value transitions.
fn strand_stage_set(strand_id: &str, stage: &str) -> Operation {
    make_operation(
        arkret_wire::EventKind::StrandStageSet,
        REALM,
        serde_json::json!({ "strand_id": strand_id, "stage": stage, "expected_commit_id":arkret_wire::StreamCommitId::from_digest([1;32]) }),
    )
}

#[test]
fn strand_stage_set_writes_stage_and_reducer_derived_timestamp() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:ARkwFWDTPrObvpqVAL9kBsWkK8GrMr5FDO--3PcMFEwU";

    state.apply(&strand_create(strand_id), &hlc);
    let initial = strand_stage_set(strand_id, "planned");
    state.apply(&initial, &hlc);
    assert_eq!(
        state.strands[strand_id].stage,
        Some(arkret_wire::ObjectStage::Planned)
    );
    assert_eq!(
        state.strands[strand_id].stage_changed_at,
        Some(initial.created_at)
    );

    let advance = strand_stage_set(strand_id, "done");
    let event_created_at = advance.created_at;
    let effect = state.apply(&advance, &hlc);
    assert!(matches!(
        effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(
        state.strands[strand_id].stage,
        Some(arkret_wire::ObjectStage::Done)
    );
    assert_eq!(
        state.strands[strand_id].stage_changed_at,
        Some(event_created_at)
    );
    // Stage is orthogonal to the physical lifecycle: `done` does not archive.
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);
}

#[test]
fn strand_create_rejects_stage_members_before_projection() {
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    for (field, value) in [
        ("stage", "draft"),
        ("stage_changed_at", "2020-01-01T00:00:00.000Z"),
    ] {
        let mut state = ProjectionState::new();
        let mut create = strand_create("ak:strand:AUzgWk6FQOO5CNGEhXKtRw7FKYOAXGqzSVCLuwh5qmkk");
        create.payload["object"][field] = serde_json::json!(value);
        assert!(
            matches!(state.apply(&create,&hlc),ProjectionEffect::Rejected{reason} if reason=="schema_violation")
        );
        assert!(state.strands.is_empty());
    }
}

#[test]
fn strand_stage_set_imposes_no_direction_rule() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:AeC6BSRzEkVPtZvqxpxC9cZzx8LzgKlSdyzxddWkHy9a";

    state.apply(&strand_create(strand_id), &hlc);
    let initial = strand_stage_set(strand_id, "planned");
    state.apply(&initial, &hlc);
    for (stage, expected) in [
        // Skips `in_progress` entirely.
        ("done", arkret_wire::ObjectStage::Done),
        // Reopens a closed item.
        ("in_progress", arkret_wire::ObjectStage::InProgress),
        ("cancelled", arkret_wire::ObjectStage::Cancelled),
        // Revives a cancelled item.
        ("planned", arkret_wire::ObjectStage::Planned),
        ("superseded", arkret_wire::ObjectStage::Superseded),
        ("blocked", arkret_wire::ObjectStage::Blocked),
        ("proposed", arkret_wire::ObjectStage::Proposed),
        ("draft", arkret_wire::ObjectStage::Draft),
    ] {
        let effect = state.apply(&strand_stage_set(strand_id, stage), &hlc);
        assert!(
            matches!(effect, ProjectionEffect::StrandLifecycle { .. }),
            "core reducer must accept {stage} from any predecessor"
        );
        assert_eq!(state.strands[strand_id].stage, Some(expected));
    }
}

/// §5.3.3 rule 4: a same-value self-transition is accepted as a new Event:
/// `stage_changed_at` MUST NOT move, while `updated_by` and `updated_at`
/// advance to the newly accepted Event.
#[test]
fn strand_stage_set_same_value_leaves_stage_changed_at_untouched() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:AVn2mHTCEEyoAj8Wj-8IWs0zGDuqCoUwT1WrDMOa5MSt";

    state.apply(&strand_create(strand_id), &hlc);
    let initial = strand_stage_set(strand_id, "draft");
    state.apply(&initial, &hlc);
    state.apply(&strand_stage_set(strand_id, "in_progress"), &hlc);
    let changed_at = state.strands[strand_id].stage_changed_at;
    let first_updated_at = state.strands[strand_id].updated_at;
    assert!(changed_at.is_some());

    let mut missing = strand_stage_set(strand_id, "in_progress");
    missing
        .payload
        .as_object_mut()
        .unwrap()
        .remove("expected_commit_id");
    assert!(matches!(
        state.apply(&missing, &hlc),
        ProjectionEffect::Rejected { .. }
    ));
    let mut same_op = strand_stage_set(strand_id, "in_progress");
    same_op.created_at += jiff::SignedDuration::from_secs(5);
    same_op.context.sender = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station-a.example").unwrap(),
    ));
    let expected_sender = same_op.context.sender.to_string();
    let effect = state.apply(&same_op, &hlc);
    assert!(matches!(effect, ProjectionEffect::StrandLifecycle { .. }));
    assert_eq!(
        state.strands[strand_id].stage,
        Some(arkret_wire::ObjectStage::InProgress)
    );
    assert_eq!(state.strands[strand_id].stage_changed_at, changed_at);
    assert_eq!(
        state.strands[strand_id].updated_at,
        Some(same_op.created_at)
    );
    assert_ne!(state.strands[strand_id].updated_at, first_updated_at);
    assert_eq!(
        state.strands[strand_id].updated_by.as_deref(),
        Some(expected_sender.as_str())
    );
}

/// §5.3.3 rules 1-2, enforced both in the read-only admission preflight and
/// again in the reducer so an event that bypasses admission cannot land.
#[test]
fn strand_stage_set_is_refused_on_archived_and_terminal_objects() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:AWk3Cy1sxOaFJhOF5oy5vQb7ULTYr3bJyEA1sxRB1w9L";

    state.apply(&strand_create(strand_id), &hlc);
    let initial = strand_stage_set(strand_id, "planned");
    state.apply(&initial, &hlc);
    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandArchive,
            REALM,
            serde_json::json!({
                "strand_id": strand_id,
                "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32])
            }),
        ),
        &hlc,
    );

    let archived = strand_stage_set(strand_id, "done");
    assert!(matches!(
        state.apply(&archived, &hlc),
        ProjectionEffect::Rejected { ref reason } if reason == "strand_not_active"
    ));
    assert_eq!(
        state.strands[strand_id].stage,
        Some(arkret_wire::ObjectStage::Planned)
    );

    state.strands.get_mut(strand_id).expect("strand").state = ObjectLifecycleState::Redacted;
    let terminal = strand_stage_set(strand_id, "done");
    assert!(matches!(
        state.apply(&terminal, &hlc),
        ProjectionEffect::Rejected { ref reason } if reason == "strand_already_terminal"
    ));
}

/// An unknown target is causal / backfill, not an error: the stage event is
/// queued for replay like every other Strand mutation.
#[test]
fn strand_stage_set_on_unknown_strand_queues_pending_replay() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:AYRc8fL0uJ6bQeqf3XvXwLyRLROGvBjZL5mCq6Uu3Kdi";

    let op = strand_stage_set(strand_id, "blocked");
    assert!(matches!(
        state.apply(&op, &hlc),
        ProjectionEffect::PendingReplayQueued { ref reason, .. } if reason == "strand_unknown"
    ));
}

/// §5.3.3 rule 6 — `stage` / `stage_changed_at` are single-sourced on
/// `ak.<kind>.stage.set`; an `ak.strand.update` patch on either path is
/// refused and leaves the projected axis alone.
#[test]
fn strand_update_patch_on_the_stage_axis_is_refused() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let strand_id = "ak:strand:AZAoOSCcHrDG3pmMYFTAOZ6xVFhGeCEXP6WFXeaAy0Ta";

    state.apply(&strand_create(strand_id), &hlc);
    let initial = strand_stage_set(strand_id, "planned");
    state.apply(&initial, &hlc);
    for patch in [
        serde_json::json!({ "stage": "done" }),
        serde_json::json!({ "stage_changed_at": "2030-01-01T00:00:00.000Z" }),
    ] {
        arkret_event_draft::validate_event_payload(
            &arkret_wire::EventKind::StrandUpdate,
            &serde_json::json!({ "strand_id": strand_id, "patch": patch }),
        )
        .expect_err("stage-axis patches must be rejected before operation projection");
    }
    assert_eq!(
        state.strands[strand_id].stage,
        Some(arkret_wire::ObjectStage::Planned)
    );
    assert_eq!(
        state.strands[strand_id].stage_changed_at,
        Some(initial.created_at)
    );
}

/// The projected stage round-trips through the SDK enum's own serde mapping;
/// coland never re-declares the protocol enumeration and rejects any spelling
/// outside it.
#[test]
fn stage_wire_values_round_trip_through_the_sdk_enum() {
    for value in [
        "draft",
        "proposed",
        "planned",
        "in_progress",
        "blocked",
        "done",
        "cancelled",
        "superseded",
    ] {
        let stage = object_stage_from_wire_value(value).expect("registered stage value");
        assert_eq!(object_stage_wire_value(&stage), value);
    }
    assert!(object_stage_from_wire_value("needs_review").is_none());
    assert!(object_stage_from_wire_value("todo").is_none());
}

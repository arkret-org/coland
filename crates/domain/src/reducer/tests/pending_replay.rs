use super::*;

const REALM: &str = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
const SPACE: &str = "ak:space:ATu1E_hCvaxzpXDswPMlN3ypwETWAa7O994Etg387rA6";
const STRAND: &str = "ak:strand:ATw_yJRaz2EEXAz-44u3FE2jGCVrpM3MQQZhKmxheDqW";
const RELATION_TARGET: &str = "ak:realm:AaI4Pi7YjaMfo9_Oldm1_7Gl7z-mO6uU0oL8ZWvRl8uZ";
const RELATION: &str = "ak:relation:AdGtCyltkLGkKlrj8jazJOSalIEWRmqDqr2ikq7IOWcL";
const EVENT: &str = "ak:event:AUiaY2u0jL7j0v1YowBxmn8e4QEpBDWA7QtOlNdhtZ1N";
// `ak.message.revise` addresses the Message through its single registered
// carrier `payload.message_id`, which retypes the same create-Event token.
const MESSAGE: &str = "ak:message:AUiaY2u0jL7j0v1YowBxmn8e4QEpBDWA7QtOlNdhtZ1N";

fn space_create() -> Operation {
    make_operation(
        arkret_wire::EventKind::SpaceCreate,
        REALM,
        serde_json::json!({
            "object": {
                "id": SPACE,
                "realm_id": REALM,
                "kind": "list",
                "title": "Inbox",
                "created_by": "ak:did_core:web:alice.example"
            }
        }),
    )
}

fn strand_create() -> Operation {
    make_operation(
        arkret_wire::EventKind::StrandCreate,
        REALM,
        serde_json::json!({
            "object": {
                "id": STRAND,
                "realm_id": REALM,
                "metadata": { "title": "Original" },
                "created_by": "ak:did_core:web:alice.example"
            }
        }),
    )
}

#[test]
fn space_lifecycle_pending_replays_after_create() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let archive = make_operation(
        arkret_wire::EventKind::SpaceArchive,
        REALM,
        serde_json::json!({
            "space_id": SPACE,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32])
        }),
    );

    let effect = state.apply(&archive, &hlc);
    assert!(matches!(
        effect,
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == SPACE
    ));
    assert_eq!(state.pending_replay.get(SPACE).map(Vec::len), Some(1));

    state.apply(&space_create(), &hlc);

    assert_eq!(state.pending_replay.get(SPACE).map(Vec::len), None);
    assert_eq!(
        state.space_containers[SPACE].state,
        SpaceContainerLifecycleState::Archived
    );
}

#[test]
fn strand_update_pending_replays_after_create() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let update = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        REALM,
        serde_json::json!({
            "strand_id": STRAND,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": { "metadata.title": "Backfilled title" }
        }),
    );

    assert!(matches!(
        state.apply(&update, &hlc),
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == STRAND
    ));

    state.apply(&strand_create(), &hlc);

    assert!(!state.pending_replay.contains_key(STRAND));
    assert_eq!(state.strands[STRAND].title, "Backfilled title");
}

#[test]
fn relation_create_waits_for_unknown_endpoint() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let relation = make_operation(
        arkret_wire::EventKind::RelationCreate,
        REALM,
        serde_json::json!({
            "primary_conflict_domain": {
                "domain_kind": "tuple",
                "relation_kind": "references",
                "from_ref": STRAND,
                "to_ref": RELATION_TARGET
            },
            "expected_commit_id": null,
            "relation": {
                "relation_kind": "references",
                "from_ref": STRAND,
                "to_ref": RELATION_TARGET
            }
        }),
    );
    let relation_id =
        arkret_identifiers::RelationId::from_event_id(&relation.context.event_id).to_string();
    serde_json::from_value::<
        arkret_models_collaboration::events_payloads::relation::RelationCreatePayload,
    >(relation.payload.clone())
    .expect("current relation create fixture must reach endpoint lookup");

    assert!(matches!(
        state.apply(&relation, &hlc),
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == STRAND
    ));
    assert!(!state.relations.contains_key(&relation_id));

    state.apply(&strand_create(), &hlc);

    assert!(!state.pending_replay.contains_key(STRAND));
    assert!(state.relations.contains_key(&relation_id));
}

#[test]
fn relation_update_for_missing_current_value_is_not_queued_for_replay() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let update = make_operation(
        arkret_wire::EventKind::RelationUpdate,
        REALM,
        serde_json::json!({
            "primary_conflict_domain": {
                "domain_kind": "tuple",
                "relation_kind": "references",
                "from_ref": STRAND,
                "to_ref": RELATION_TARGET
            },
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "relation_id": RELATION,
            "patch": { "fields.label": "m" }
        }),
    );
    serde_json::from_value::<
        arkret_models_collaboration::events_payloads::relation::RelationUpdatePayload,
    >(update.payload.clone())
    .expect("current relation update fixture must reach current-value lookup");

    assert!(matches!(
        state.apply(&update, &hlc),
        ProjectionEffect::Rejected { ref reason }
            if reason == arkret_wire::ErrorCode::FAILED_PRECONDITION
    ));
    assert!(state.pending_replay.is_empty());
    assert!(state.relations.is_empty());
}

#[test]
fn message_revision_pending_replays_after_original_event() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let revise = make_operation(
        arkret_wire::EventKind::MessageRevise,
        REALM,
        serde_json::json!({
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "creation_context":{"strand_id":"ak:strand:ATw_yJRaz2EEXAz-44u3FE2jGCVrpM3MQQZhKmxheDqW","created_by":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:alice.example"}},"created_at":"2026-01-01T00:00:00.000Z"},"message_id": MESSAGE,
            "content": { "kind": "ak.content.text", "body": "revised" }
        }),
    );
    let revision_id = revise.context.event_id.to_string();

    assert!(matches!(
        state.apply(&revise, &hlc),
        // The pending key is the payload's registered carrier, i.e. the typed
        // Message id, not the create Event id.
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == MESSAGE
    ));

    let create = make_operation(
        arkret_wire::EventKind::MessageCreate,
        REALM,
        serde_json::json!({
            "event_id": EVENT,
            "sender": "ak:did_core:web:alice.example",
            "strand_id": STRAND,
            "content": { "kind": "ak.content.text", "body": "original" }
        }),
    );
    state.apply(&create, &hlc);

    assert!(!state.pending_replay.contains_key(EVENT));
    assert_eq!(
        state.messages[&revision_id].revision_of.as_deref(),
        Some(EVENT)
    );
    assert_eq!(state.messages[&revision_id].content["body"], "revised");
}

#[test]
fn object_redaction_pending_replays_after_object_create() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let redaction = make_operation(
        arkret_wire::EventKind::Redaction,
        REALM,
        serde_json::json!({
            "target_ref": STRAND,
            "sender": "ak:did_core:web:alice.example"
        }),
    );

    assert!(matches!(
        state.apply(&redaction, &hlc),
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == STRAND
    ));

    state.apply(&strand_create(), &hlc);

    assert!(!state.pending_replay.contains_key(STRAND));
    assert_eq!(state.strands[STRAND].state, ObjectLifecycleState::Redacted);
}

#[test]
fn redaction_requires_same_realm_schema_and_strictly_decreasing_paths() {
    use arkret_wire::EventKind;
    use serde_json::json;
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let define = |realm: &str| {
        make_operation(
            EventKind::SchemaDefine,
            realm,
            json!({"value":{
                "$id":"ak.schema.one.v1","$schema":"https://json-schema.org/draft/2020-12/schema",
                "properties":{"metadata":{"properties":{"fields":{"properties":{"note":{"preservable_on_redaction":true}}}}}}
            }}),
        )
    };
    let mut create = strand_create();
    create.payload["object"]["schema_refs"] = json!(["ak.schema.one.v1"]);
    create.payload["object"]["metadata"]["fields"] = json!({"note":"public","secret":"private"});
    state.apply(&define(RELATION_TARGET), &hlc);
    assert!(matches!(
        state.apply(&create, &hlc),
        ProjectionEffect::PendingReplayQueued { .. }
    ));
    assert!(!state.strands.contains_key(STRAND));
    state.apply(&define(REALM), &hlc);
    assert!(state.strands.contains_key(STRAND));
    let redact = |paths: Value| {
        make_operation(
            EventKind::Redaction,
            REALM,
            json!({"target_ref":STRAND,"preserve":paths}),
        )
    };
    assert!(matches!(
        state.apply(&redact(json!(["metadata.fields.secret"])), &hlc),
        ProjectionEffect::Rejected { .. }
    ));
    assert!(!state.redaction_cells.contains_key(STRAND));
    state.apply(&redact(json!(["created_by", "metadata.fields.note"])), &hlc);
    let first = state.redaction_cells[STRAND].clone();
    assert_eq!(state.strands[STRAND].fields.len(), 1);
    assert_eq!(state.strands[STRAND].fields["note"], "public");
    state.apply(&redact(json!(["created_by"])), &hlc);
    assert!(state.strands[STRAND].fields.is_empty());
    assert_eq!(
        state.redaction_cells[STRAND].redaction_event_id,
        first.redaction_event_id
    );
    assert_eq!(state.redaction_cells[STRAND].redacted_at, first.redacted_at);
    for invalid in [
        json!(["created_by"]),
        json!(["metadata.fields.note"]),
        json!(["created_by", "metadata.fields.note"]),
    ] {
        assert_eq!(
            state.check_redaction_target_transition(&redact(invalid)),
            Err("redaction_preserve_not_strict_subset")
        );
    }
    state.apply(&redact(json!([])), &hlc);
    assert!(state.strands[STRAND].created_by.is_empty());
    assert!(state.redaction_cells[STRAND].preserve.is_empty());
}

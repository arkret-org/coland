use super::*;

fn realm_settings_fixture() -> serde_json::Value {
    serde_json::json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}})
}

#[test]
fn settings_require_explicit_revision_and_default_strand_even_when_null() {
    use arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload;
    let settings = realm_settings_fixture();
    let mut event = serde_json::json!({"settings":settings});
    assert!(serde_json::from_value::<RealmSettingsUpdatePayload>(event.clone()).is_err());
    event["expected_commit_id"] = serde_json::Value::Null;
    let initial = serde_json::from_value::<RealmSettingsUpdatePayload>(event.clone()).unwrap();
    assert!(initial.expected_commit_id.is_none());
    assert!(initial.settings.default_strand_id.is_none());
    event["settings"]
        .as_object_mut()
        .unwrap()
        .remove("default_strand_id");
    assert!(serde_json::from_value::<RealmSettingsUpdatePayload>(event).is_err());
}

#[test]
fn accepted_topic_set_and_unset_preserve_narrative_and_allow_independent_description_update() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(
        &"ak:did_core:web:topic-narrative.example".parse().unwrap(),
        &[1; 32],
    )
    .unwrap();
    let realm = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand = "ak:strand:AbMObYvbipIn0nz_nVS0khLjwBPnTUlKZMk5TJ0w4k6A";
    let content = |body: &str| serde_json::json!({"kind":"ak.content.text", "body":body});
    let create = make_operation(
        arkret_wire::EventKind::StrandCreate,
        realm,
        serde_json::json!({"object":{
            "id":strand, "realm_id":realm,
            "metadata":{"title":"Original Chat"},
            "content":content("Original Description"),
            "created_by":account_actor("ak:did_core:web:alice.example"),
        }}),
    );
    assert!(matches!(
        state.apply(&create, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    let tracks = state.strands[strand].tracks.clone();
    // Only accepted updates enter this cache. Admission owns the exact
    // whole-value CAS and target validation in the native current writer.
    for topic in [
        serde_json::json!({"$op":"set", "value":{
            "space_id":"ak:space:ARkwFWDTPrObvpqVAL9kBsWkK8GrMr5FDO--3PcMFEwU", "rank":"a0"
        }}),
        serde_json::json!({"$op":"unset"}),
    ] {
        let update = make_operation(
            arkret_wire::EventKind::StrandUpdate,
            realm,
            serde_json::json!({"strand_id":strand,
            "expected_commit_id":arkret_wire::StreamCommitId::from_digest([1;32]),
                "patch":{"topic":topic},
            }),
        );
        assert!(matches!(
            state.apply(&update, &hlc),
            ProjectionEffect::StrandLifecycle { .. }
        ));
        assert_eq!(state.strands[strand].title, "Original Chat");
        assert_eq!(
            state.strands[strand].content,
            Some(content("Original Description"))
        );
        assert_eq!(state.strands[strand].tracks, tracks);
    }
    let mixed = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        realm,
        serde_json::json!({"strand_id":strand,
        "expected_commit_id":arkret_wire::StreamCommitId::from_digest([2;32]),
            "patch":{"topic":{"$op":"set", "value":{
                    "space_id":"ak:space:ARkwFWDTPrObvpqVAL9kBsWkK8GrMr5FDO--3PcMFEwU", "rank":"b0"}},
                "content":{"$op":"set", "value":content("Updated Description")}},
        }),
    );
    assert!(matches!(
        state.apply(&mixed, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(
        state.strands[strand].content,
        Some(content("Updated Description"))
    );
    assert_eq!(state.strands[strand].tracks, tracks);
}

// ── Strand lifecycle state-machine tests ──

/// End-to-end Strand lifecycle through the dispatcher: create → archive →
/// restore (no tombstone for Strand per spec). Verifies projection state
/// transitions correctly and effects carry the new state.
#[test]
fn strand_lifecycle_round_trip() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:ARkwFWDTPrObvpqVAL9kBsWkK8GrMr5FDO--3PcMFEwU";

    let create_effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": { "title": "Payment refactor" },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        create_effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);

    let dummy_commit = arkret_wire::StreamCommitId::from_digest([1; 32]);
    let archive_effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandArchive,
            realm_id,
            serde_json::json!({ "strand_id": strand_id, "expected_commit_id": dummy_commit }),
        ),
        &hlc,
    );
    assert!(matches!(
        archive_effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Archived,
            ..
        }
    ));
    assert_eq!(
        state.strands[strand_id].state,
        ObjectLifecycleState::Archived
    );

    let restore_effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandRestore,
            realm_id,
            serde_json::json!({ "strand_id": strand_id, "expected_commit_id": dummy_commit }),
        ),
        &hlc,
    );
    assert!(matches!(
        restore_effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);
}

#[test]
fn strand_description_and_synthesis_are_projected_and_updated_independently() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:AbMObYvbipIn0nz_nVS0khLjwBPnTUlKZMk5TJ0w4k6A";

    let content = |body: &str| {
        serde_json::json!({
            "kind": "ak.content.text",
            "body": body,
        })
    };
    let create = make_operation(
        arkret_wire::EventKind::StrandCreate,
        realm_id,
        serde_json::json!({
            "object": {
                "id": strand_id,
                "realm_id": realm_id,
                "metadata": {
                    "title": "Independent narrative surfaces",
                    "summary": "remove me"
                },
                "content": content("Description v1"),
                "tracks": {
                    "synthesis": {
                        "content": content("Synthesis v1")
                    },
                    "discussion": {
                        "profile": "discussion"
                    }
                },
                "created_by": account_actor("ak:did_core:web:alice.example")
            }
        }),
    );
    assert!(matches!(
        state.apply(&create, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(
        state.strands[strand_id].content,
        Some(content("Description v1"))
    );
    assert_eq!(
        serde_json::to_value(
            state.strands[strand_id].tracks["synthesis"]
                .content
                .as_ref()
                .unwrap()
        )
        .unwrap(),
        content("Synthesis v1")
    );

    let update_description = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        realm_id,
        serde_json::json!({
            "strand_id": strand_id,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": {
                "content": {"$op": "set", "value": content("Description v2")},
                "metadata.summary": {"$op": "unset"}
            }
        }),
    );
    assert!(matches!(
        state.apply(&update_description, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(state.strands[strand_id].summary, None);
    assert_eq!(
        state.strands[strand_id].content,
        Some(content("Description v2"))
    );
    assert_eq!(
        serde_json::to_value(
            state.strands[strand_id].tracks["synthesis"]
                .content
                .as_ref()
                .unwrap()
        )
        .unwrap(),
        content("Synthesis v1")
    );

    let update_synthesis = make_operation(
        arkret_wire::EventKind::StrandUpdate,
        realm_id,
        serde_json::json!({
            "strand_id": strand_id,
            "expected_synthesis_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": {
                "tracks.synthesis.content": {
                    "$op": "set",
                    "value": content("Synthesis v2")
                }
            }
        }),
    );
    assert!(matches!(
        state.apply(&update_synthesis, &hlc),
        ProjectionEffect::StrandLifecycle { .. }
    ));
    assert_eq!(
        state.strands[strand_id].content,
        Some(content("Description v2"))
    );
    assert_eq!(
        serde_json::to_value(
            state.strands[strand_id].tracks["synthesis"]
                .content
                .as_ref()
                .unwrap()
        )
        .unwrap(),
        content("Synthesis v2")
    );
}

// ── Strand position events (move / reorder) ──

fn create_position_spaces(state: &mut ProjectionState, hlc: &ServerHlc, realm_id: &str) {
    let board_id = "ak:space:AWxSgbLLtif391fvK_KYoPG0O0dFZnh9BWozK_Z3AoCj";
    for (id, kind, parent) in [
        (board_id, "board", None),
        (
            "ak:space:AcYTKs4ZiqRv25YJCWQZHLEXQk6KYMtujf2hpo1tUy99",
            "list",
            Some(board_id),
        ),
    ] {
        let effect = state.apply(
            &make_operation(
                arkret_wire::EventKind::SpaceCreate,
                realm_id,
                serde_json::json!({"object": {
                    "id": id,
                    "realm_id": realm_id,
                    "kind": kind,
                    "title": kind,
                    "parent_space_id": parent,
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }}),
            ),
            hlc,
        );
        assert!(
            !matches!(effect, ProjectionEffect::Rejected { .. }),
            "{effect:?}"
        );
    }
}

/// `ak.strand.move` / `ak.strand.reorder` touch the Strand projection's
/// `updated_at` / `updated_by` but do NOT change state. Position current
/// is installed by the Commit projection (out of scope here).
#[test]
fn strand_position_events_touch_projection_without_changing_state() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    create_position_spaces(&mut state, &hlc, realm_id);
    let strand_id = "ak:strand:AU_4I9g0iCGP2wBQxEHHsqgKsyHl7hlCZ78tlwZ4LaoG";
    let board_space_id = "ak:space:AWxSgbLLtif391fvK_KYoPG0O0dFZnh9BWozK_Z3AoCj";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": { "title": "Launch" },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );
    let created_state = state.strands[strand_id].state;
    let created_updated_at = state.strands[strand_id].updated_at;
    assert_eq!(created_state, ObjectLifecycleState::Active);
    assert!(
        created_updated_at.is_none(),
        "create does not set updated_at"
    );

    // ak.strand.move — state unchanged, updated_at advances.
    let move_effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandMove,
            realm_id,
            serde_json::json!({
                "strand_id": strand_id,
                "board_space_id": board_space_id,
                "target_space_id": "ak:space:AcYTKs4ZiqRv25YJCWQZHLEXQk6KYMtujf2hpo1tUy99",
                "rank": "a1",
                "sender": "ak:did_core:web:alice.example",
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        move_effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);
    assert!(
        state.strands[strand_id].updated_at.is_some(),
        "move bumps updated_at"
    );
    assert_eq!(
        state.strands[strand_id].updated_by.as_deref(),
        Some(account_actor_string("ak:did_core:web:alice.example").as_str())
    );

    // ak.strand.reorder — same family, same effect.
    let reorder_effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandReorder,
            realm_id,
            serde_json::json!({
                "strand_id": strand_id,
                "board_space_id": board_space_id,
                "space_id": "ak:space:AcYTKs4ZiqRv25YJCWQZHLEXQk6KYMtujf2hpo1tUy99",
                "rank": "a2",
                "sender": "ak:did_core:web:alice.example",
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        reorder_effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);
}

/// Unknown Strand position events are queued and replayed after backfill.
#[test]
fn strand_position_events_queue_unknown_strand() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    create_position_spaces(&mut state, &hlc, realm_id);
    let strand_id = "ak:strand:AfPOoNzailKc-Iv8HrKJc7cV-a6XBnZOJ6gkRV2XI7xm";
    let effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandMove,
            realm_id,
            serde_json::json!({
                "strand_id": strand_id,
                "board_space_id": "ak:space:AWxSgbLLtif391fvK_KYoPG0O0dFZnh9BWozK_Z3AoCj",
                "target_space_id": "ak:space:AcYTKs4ZiqRv25YJCWQZHLEXQk6KYMtujf2hpo1tUy99",
                "rank": "a1",
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        effect,
        ProjectionEffect::PendingReplayQueued { ref target_ref, .. } if target_ref == strand_id
    ));
    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": { "title": "Backfill target" },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );
    assert!(!state.pending_replay.contains_key(strand_id));
    assert!(state.strands[strand_id].updated_at.is_some());
}

// ── ak.redaction -> Strand terminal-state push ──

/// `ak.redaction` carrying `target_ref: ak:strand:...` flips the
/// StrandProjection state to Redacted (terminal) per spec
/// common-fields.md §5.1.
/// `common-fields.md` §5.2: an active Strand carries exactly one content slot,
/// and `state=redacted` MUST clear both in the same transition. Materializing
/// the slot is what makes that verifiable from the projection alone; before
/// this the slot was never written, so the invariant held only vacuously.
#[test]
fn strand_content_slot_is_materialized_and_cleared_by_redaction() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "realm_id": realm_id,
                    "metadata": { "title": "Synthesis with a body" },
                    "content": {"kind": "ak.content.text", "body": "the synthesis body"},
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );

    // The Strand id is derived from the create Event, so read it back rather
    // than assuming the payload-supplied value.
    let strand_id = state
        .strands
        .keys()
        .next()
        .expect("create materialized a Strand")
        .clone();
    let created = &state.strands[&strand_id];
    assert_eq!(created.state, ObjectLifecycleState::Active);
    assert_eq!(
        created.content.as_ref().and_then(|c| c.get("body")),
        Some(&serde_json::json!("the synthesis body")),
        "an active Strand MUST materialize the plaintext content slot"
    );
    assert!(
        created.encrypted_content.is_none(),
        "the two content slots are mutually exclusive"
    );

    state.apply(
        &make_operation(
            arkret_wire::EventKind::Redaction,
            realm_id,
            serde_json::json!({
                "target_ref": strand_id,
                "sender": "ak:did_core:web:alice.example",
                "reason": "policy violation",
            }),
        ),
        &hlc,
    );

    let redacted = &state.strands[&strand_id];
    assert_eq!(redacted.state, ObjectLifecycleState::Redacted);
    assert!(
        redacted.content.is_none() && redacted.encrypted_content.is_none(),
        "state=redacted MUST clear both content slots in the same transition"
    );
}

#[test]
fn redaction_with_strand_target_ref_flips_to_redacted() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let (created_realm, _) = super::cells_realm::apply_projected_create(
        &mut state,
        realm_id,
        serde_json::json!({
            "sender": "ak:did_core:web:reducer-test.example",
            "object": {
                "schema": "ak.schema.realm_genesis.v1",
                "purpose": "collaboration",
                "genesis_salt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "trust_domain": "ak:trust_domain:example.net",
                "digest_algorithm": "sha256",
                "security_class": "standard",
                "governance_station_id": FIXTURE_GOVERNANCE_STATION,
                "initial_join_rule": "invite",
                "initial_history_access": "since_join",
                "initial_discoverability": "invite_only",
            }
        }),
        &hlc,
    );
    let realm_id = created_realm.as_str();
    let strand_id = "ak:strand:AXyMATIk6ItFEFuxUFYiQILj_V_BJrSnUrD_z8WqOcYU";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": {"title": "Sensitive strand"},
                    "content": {"kind": "ak.content.text", "body": "Description"},
                    "tracks": {
                        "synthesis": {
                            "content": {"kind": "ak.content.text", "body": "Synthesis"}
                        }
                    },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);

    let select = make_operation(arkret_wire::EventKind::RealmSettingsUpdate, realm_id, {
        let mut settings = realm_settings_fixture();
        settings["default_strand_id"] = serde_json::json!(strand_id);
        serde_json::json!({"expected_commit_id":null,"settings":settings})
    });
    assert!(matches!(
        state.apply(&select, &hlc),
        ProjectionEffect::RealmBootstrapFacetProjected { .. }
    ));
    assert_eq!(
        state.realm_states[realm_id].default_strand_id.as_deref(),
        Some(strand_id)
    );
    let effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::Redaction,
            realm_id,
            serde_json::json!({
                "target_ref": strand_id,
                "sender": "ak:did_core:web:alice.example",
                "reason": "policy violation",
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Redacted,
            ..
        }
    ));
    assert_eq!(
        state.strands[strand_id].state,
        ObjectLifecycleState::Redacted
    );
    assert_eq!(state.strands[strand_id].content, None);
    assert_eq!(state.strands[strand_id].encrypted_content, None);
    assert_eq!(state.strands[strand_id].tracks["synthesis"].content, None);
    assert_eq!(
        state.strands[strand_id].tracks["synthesis"].encrypted_content,
        None
    );
    assert!(state.realm_states[realm_id].default_strand_written);
    assert!(state.realm_states[realm_id].default_strand_id.is_none());
    assert!(state.strands[strand_id].state.is_terminal());
}

#[test]
fn redaction_preflight_requires_strict_tightening() {
    for explicit in [false, true] {
        let mut state = ProjectionState::new();
        let hlc =
            ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
        let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
        let strand_id = "ak:strand:Af26wSYmVuaAU2oycakc40XzzWvvIBtczB9u8WHCju7C";

        // Both terminal encodings close the same target.
        state.apply(
            &make_operation(
                arkret_wire::EventKind::StrandCreate,
                realm_id,
                serde_json::json!({
                    "object": {
                        "id": strand_id,
                        "realm_id": realm_id,
                        "metadata": { "title": "Strand" },
                        "created_by": account_actor("ak:did_core:web:alice.example"),
                    }
                }),
            ),
            &hlc,
        );
        let omitted = serde_json::json!({"target_ref":strand_id});
        let empty = serde_json::json!({"target_ref":strand_id,"preserve":[]});
        let redact = |payload| make_operation(arkret_wire::EventKind::Redaction, realm_id, payload);
        state.apply(
            &redact(if explicit {
                empty.clone()
            } else {
                omitted.clone()
            }),
            &hlc,
        );
        assert_eq!(
            state.strands[strand_id].state,
            ObjectLifecycleState::Redacted
        );
        for next in [
            omitted,
            empty,
            serde_json::json!({"target_ref":strand_id,"preserve":["created_at"]}),
        ] {
            assert_eq!(
                state.check_redaction_target_transition(&redact(next)),
                Err("redaction_preserve_not_strict_subset")
            );
        }
    }
}

// ── Strand tracks update ──

/// `ak.strand.tracks.update` touches Strand.updated_at but never flips
/// lifecycle state. Parent Strand must be Active or the touch is
/// rejected with `strand_not_active` (defence-in-depth in the reducer,
/// mirroring the admission preflight).
#[test]
fn strand_tracks_update_touches_active_strand_only() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:Ab7vkkGszG32SQl5XNFwIalW1i5pxeEJuYWaOB_jG07M";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": { "title": "Launch" },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );

    let effect = state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandTracksUpdate,
            realm_id,
            serde_json::json!({
                "strand_id": strand_id,
                "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
                "patch": {
                    "tracks.synthesis.profile": {"$op": "set", "value": "synthesis"}
                },
            }),
        ),
        &hlc,
    );
    assert!(matches!(
        effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(state.strands[strand_id].state, ObjectLifecycleState::Active);
    assert!(state.strands[strand_id].updated_at.is_some());
}

#[test]
fn strand_tracks_update_projects_discussion_enabled_state() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:Aa5iB1RxjJQGRA3dEWqQw_NLIlApcNM43DChfY6e3zSS";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                    "tracks": {
                        "discussion": {
                            "primary": true,
                            "profile": "discussion"
                        }
                    }
                }
            }),
        ),
        &hlc,
    );

    let tracks_op = make_operation(
        arkret_wire::EventKind::StrandTracksUpdate,
        realm_id,
        serde_json::json!({
            "strand_id": strand_id,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            // `strand-and-message.md` §4.6/§4.8 — closing the current primary
            // track MUST hand primary to another active track in the SAME
            // patch, so this disables `discussion` while promoting `synthesis`.
            "patch": {
                "tracks.discussion.enabled": {"$op": "set", "value": false},
                "tracks.discussion.primary": {"$op": "set", "value": false},
                "tracks.synthesis.enabled": {"$op": "set", "value": true},
                "tracks.synthesis.primary": {"$op": "set", "value": true}
            },
        }),
    );
    assert_eq!(state.check_strand_tracks_transition(&tracks_op), Ok(()));
    let effect = state.apply(&tracks_op, &hlc);

    assert!(matches!(
        effect,
        ProjectionEffect::StrandLifecycle {
            new_state: ObjectLifecycleState::Active,
            ..
        }
    ));
    assert_eq!(
        state.strands[strand_id]
            .tracks
            .get(arkret_models_collaboration::objects::profiles::STRAND_TRACK_NAME_DISCUSSION)
            .and_then(|track| track.enabled),
        Some(false)
    );
}

#[test]
fn strand_tracks_update_cannot_change_synthesis_content() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:AQgceAHiTo7wM8zIQpQoEaHte0KDL0zzIWHJWEJPsLth";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": {"title": "Protected Synthesis"},
                    "tracks": {
                        "synthesis": {
                            "content": {"kind": "ak.content.text", "body": "Before"}
                        }
                    },
                    "created_by": account_actor("ak:did_core:web:alice.example")
                }
            }),
        ),
        &hlc,
    );

    let tracks_update = make_operation(
        arkret_wire::EventKind::StrandTracksUpdate,
        realm_id,
        serde_json::json!({
            "strand_id": strand_id,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": {
                "tracks.synthesis.content": {
                    "$op": "set",
                    "value": {"kind": "ak.content.text", "body": "After"}
                }
            }
        }),
    );
    assert_eq!(
        state.check_strand_tracks_transition(&tracks_update),
        Err("strand_tracks_content_forbidden")
    );
    assert!(matches!(
        state.apply(&tracks_update, &hlc),
        ProjectionEffect::Rejected { reason }
            if reason == "strand_tracks_content_forbidden"
    ));
    assert_eq!(
        state.strands[strand_id].tracks["synthesis"]
            .content
            .as_ref()
            .unwrap()
            .body,
        "Before"
    );
}

/// Preflight returns `strand_not_active` when parent Strand is archived
/// (or any non-Active state). Reducer-level enforcement is also
/// present as defence-in-depth — both verified here.
#[test]
fn strand_tracks_preflight_rejects_when_strand_archived() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    let strand_id = "ak:strand:AcCWYj-xM3efHJWNJUyHf3deWiGljyO_OxLC6SxHaa1q";

    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandCreate,
            realm_id,
            serde_json::json!({
                "object": {
                    "id": strand_id,
                    "realm_id": realm_id,
                    "metadata": { "title": "Refactor" },
                    "created_by": account_actor("ak:did_core:web:alice.example"),
                }
            }),
        ),
        &hlc,
    );
    state.apply(
        &make_operation(
            arkret_wire::EventKind::StrandArchive,
            realm_id,
            serde_json::json!({
                "strand_id": strand_id,
                "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32])
            }),
        ),
        &hlc,
    );
    assert_eq!(
        state.strands[strand_id].state,
        ObjectLifecycleState::Archived
    );

    let tracks_op = make_operation(
        arkret_wire::EventKind::StrandTracksUpdate,
        realm_id,
        serde_json::json!({
            "strand_id": strand_id,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([2; 32]),
            "patch": {"tracks.synthesis.profile": {"$op": "set", "value": "synthesis"}}
        }),
    );
    assert_eq!(
        state.check_strand_tracks_transition(&tracks_op),
        Err("strand_not_active")
    );

    // Reducer-level defence: also rejects directly.
    let effect = state.apply(&tracks_op, &hlc);
    assert!(matches!(
        effect,
        ProjectionEffect::Rejected { ref reason } if reason == "strand_not_active"
    ));
}

/// Unknown Strand tolerated at the preflight (causal / backfill).
#[test]
fn strand_tracks_preflight_tolerates_unknown_strand() {
    let state = ProjectionState::new();
    let tracks_op = make_operation(
        arkret_wire::EventKind::StrandTracksUpdate,
        "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb",
        serde_json::json!({
            "strand_id": "ak:strand:nope-not-here",
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([1; 32]),
            "patch": {"tracks.synthesis.profile": {"$op": "set", "value": "synthesis"}}
        }),
    );
    assert_eq!(state.check_strand_tracks_transition(&tracks_op), Ok(()));
}

/// Preflight tolerates redactions against unknown objects (causal /
/// backfill window) and against missing `target_ref` (message
/// redaction path).
#[test]
fn redaction_preflight_tolerates_unknown_object_or_message_path() {
    let state = ProjectionState::new();
    let realm_id = "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb";
    // Unknown target_ref.
    let unknown = make_operation(
        arkret_wire::EventKind::Redaction,
        realm_id,
        serde_json::json!({
            "target_ref": "ak:strand:nope-not-here",
        }),
    );
    assert_eq!(state.check_redaction_target_transition(&unknown), Ok(()));
    // Message redaction path: ak.message.redact carries message_id, never target_ref.
    let message_redact = make_operation(
        arkret_wire::EventKind::MessageRedact,
        realm_id,
        serde_json::json!({
            "message_id": "ak:message:Ac0LRpyxnIykXaDwQskZnvwSYer8TAeFhe0YNbbfj1Ec",
        }),
    );
    assert_eq!(
        state.check_redaction_target_transition(&message_redact),
        Ok(())
    );
}

use super::*;

// ── P2 moderation control-plane projection (apply_moderation.rs) ──────
//
// The live facet excludes lifted, expired and resolved decisions.

const MOD_REALM: &str = "ak:realm:AUFiO2if_pcrsCPNPTKGbSLg0Q25_sBaNHxyQyo5pn7z";
const MOD_DECISION_ID: &str = "ak:event:AaE8e4n3nA8AyIlk8Sh9_DhbS-5fInpC8DrDoA81pxI-";
const OTHER_DECISION_ID: &str = "ak:event:AaE8e4n3nA8AyIlk8Sh9_DhbS-5fInpC8DrDoA81pxJ-";
const MOD_TARGET_REF: &str = "ak:message:AUDcGyskAu9_TgDdHy4-tLmIbJp1s_rpjKSw3apHadK8";
const MOD_REQUEST_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_REQUEST_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The facet a decision on `MOD_TARGET_REF` settles on.
fn mod_decision_facet() -> FacetRef {
    FacetRef::new(facet::MODERATION_STATE, MOD_TARGET_REF)
}

fn moderation_decision_operation(
    decision_id: &str,
    issuer: &str,
    request_digest: &str,
) -> Operation {
    let mut operation = make_operation(
        arkret_wire::EventKind::ModerationDecision,
        MOD_REALM,
        serde_json::json!({
            "issuer_id": issuer,
            "target_ref": MOD_TARGET_REF,
            "decision": "quarantine",
            "action": "quarantine_message",
            "request_canonical_digest": request_digest,
        }),
    );
    let event_id = arkret_identifiers::EventId::new(decision_id).unwrap();
    operation.context.event_id = event_id.clone();
    operation.context.accepted_event_id = event_id;
    operation
}

fn seed_decision(state: &mut ProjectionState, hlc: &ServerHlc, issuer: &str) {
    let op = moderation_decision_operation(MOD_DECISION_ID, issuer, MOD_REQUEST_DIGEST);
    let effect = state.apply(&op, hlc);
    assert!(
        matches!(effect, ProjectionEffect::ModerationDecisionProjected { .. }),
        "decision should project, got {effect:?}"
    );
}

fn lift_operation(decision_id: &str, expected_commit_id: Value) -> Operation {
    make_operation(
        arkret_wire::EventKind::ModerationDecisionLift,
        MOD_REALM,
        serde_json::json!({
            "decision_event_id": decision_id,
            "expected_commit_id": expected_commit_id,
            "target_ref": MOD_TARGET_REF,
        }),
    )
}

/// The one exact source Commit identity a lift names.
fn accepted_commit_id() -> Value {
    serde_json::json!("ak:stream_commit:AaE8e4n3nA8AyIlk8Sh9_DhbS-5fInpC8DrDoA81pxI-")
}

#[test]
fn moderation_decision_identity_uses_accepted_event_context() {
    let operation = moderation_decision_operation(
        MOD_DECISION_ID,
        "ak:did_core:web:mod.example",
        MOD_REQUEST_DIGEST,
    );
    assert!(operation.payload.get("decision_id").is_none());
    assert!(operation.payload.get("event_id").is_none());
    let mut replay = operation.clone();
    replay.operation_id =
        arkret_identifiers::LocalOperationId::new(uuid::Uuid::now_v7().to_string()).unwrap();
    assert_ne!(operation.operation_id, replay.operation_id);
    let hlc = ServerHlc::new(&"ak:did_core:web:test.coland".parse().unwrap(), &[1; 32]).unwrap();
    let mut original_state = ProjectionState::new();
    let mut replay_state = ProjectionState::new();
    for (state, input) in [
        (&mut original_state, &operation),
        (&mut replay_state, &replay),
    ] {
        assert!(matches!(
            state.apply(input, &hlc),
            ProjectionEffect::ModerationDecisionProjected { decision_id, .. }
                if decision_id == MOD_DECISION_ID
        ));
        assert!(state.moderation_decision_is_live(MOD_DECISION_ID));
    }
    assert_eq!(
        original_state.facet_value(MOD_REALM, &mod_decision_facet()),
        replay_state.facet_value(MOD_REALM, &mod_decision_facet())
    );
}

#[test]
fn moderation_decision_then_lift_converges_on_the_target_facet() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.coland".parse().unwrap(), &[1; 32]).unwrap();
    seed_decision(&mut state, &hlc, "ak:did_core:web:mod.example");
    assert!(state.moderation_decision_is_live(MOD_DECISION_ID));
    assert!(!state.moderation_decision_is_lifted(MOD_DECISION_ID));
    assert_eq!(
        state.moderation_decision_issuer(MOD_DECISION_ID).as_deref(),
        Some("ak:did_core:web:mod.example")
    );
    let items = match state.facet_value(MOD_REALM, &mod_decision_facet()) {
        Some(Value::Array(items)) => items.clone(),
        other => panic!("moderation target facet should hold active decisions, got {other:?}"),
    };
    assert_eq!(items[0]["decision_event_id"], MOD_DECISION_ID);

    // A lift carries one exact source Commit identity; a counter or a retired
    // revision pair cannot replace that identity.
    let untyped = lift_operation(MOD_DECISION_ID, serde_json::json!(1));
    assert!(matches!(
        state.apply(&untyped, &hlc),
        ProjectionEffect::Rejected { ref reason }
            if reason.as_str() == "moderation_lift_expected_revision_missing"
    ));
    assert!(state.moderation_decision_is_live(MOD_DECISION_ID));

    let lift = lift_operation(MOD_DECISION_ID, accepted_commit_id());
    let effect = state.apply(&lift, &hlc);
    assert!(matches!(
        effect,
        ProjectionEffect::ModerationDecisionLifted { .. }
    ));
    assert!(state.moderation_decision_is_lifted(MOD_DECISION_ID));
    assert!(!state.moderation_decision_is_live(MOD_DECISION_ID));
}

#[test]
fn lifting_one_decision_retains_only_the_other_decision() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.coland".parse().unwrap(), &[1; 32]).unwrap();
    seed_decision(&mut state, &hlc, "ak:did_core:web:mod.example");
    let other = moderation_decision_operation(
        OTHER_DECISION_ID,
        "ak:did_core:web:other-mod.example",
        OTHER_REQUEST_DIGEST,
    );
    assert!(matches!(
        state.apply(&other, &hlc),
        ProjectionEffect::ModerationDecisionProjected { .. }
    ));
    assert!(state.moderation_decision_is_live(MOD_DECISION_ID));
    assert!(state.moderation_decision_is_live(OTHER_DECISION_ID));

    let lift = lift_operation(MOD_DECISION_ID, accepted_commit_id());
    assert!(matches!(
        state.apply(&lift, &hlc),
        ProjectionEffect::ModerationDecisionLifted { .. }
    ));
    assert!(state.moderation_decision_is_lifted(MOD_DECISION_ID));
    assert!(state.moderation_decision_is_live(OTHER_DECISION_ID));
    // The surviving decision still drives the effective verdict.
    assert_eq!(
        state.effective_moderation_verdict(MOD_TARGET_REF),
        "quarantine"
    );
    let items = match state.facet_value(MOD_REALM, &mod_decision_facet()) {
        Some(Value::Array(items)) => items.clone(),
        other => panic!("moderation target facet should hold active decisions, got {other:?}"),
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["decision_event_id"], OTHER_DECISION_ID);
}

#[test]
fn review_resolution_replaces_all_matching_pending_assertions_in_one_step() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.coland".parse().unwrap(), &[1; 32]).unwrap();
    for id in [MOD_DECISION_ID, OTHER_DECISION_ID] {
        let mut op =
            moderation_decision_operation(id, "ak:did_core:web:mod.example", MOD_REQUEST_DIGEST);
        op.payload["decision"] = serde_json::json!("require_review");
        op.payload.as_object_mut().unwrap().remove("action");
        assert!(matches!(
            state.apply(&op, &hlc),
            ProjectionEffect::ModerationDecisionProjected { .. }
        ));
    }
    assert_eq!(
        state.effective_moderation_verdict(MOD_TARGET_REF),
        "require_review"
    );
    let resolve = make_operation(
        arkret_wire::EventKind::ModerationReviewResolve,
        MOD_REALM,
        serde_json::json!({
            "issuer_id":"ak:did_core:web:mod.example","target_ref":MOD_TARGET_REF,
            "decision_event_ids":[MOD_DECISION_ID,OTHER_DECISION_ID],
            "expected_commit_id":accepted_commit_id(),"request_canonical_digest":MOD_REQUEST_DIGEST,
            "resolution":"quarantine",
        }),
    );
    assert!(matches!(
        state.apply(&resolve, &hlc),
        ProjectionEffect::ModerationDecisionProjected { .. }
    ));
    assert_eq!(
        state.effective_moderation_verdict(MOD_TARGET_REF),
        "quarantine"
    );
    let lift = lift_operation(resolve.context.event_id.as_str(), accepted_commit_id());
    assert!(matches!(
        state.apply(&lift, &hlc),
        ProjectionEffect::ModerationDecisionLifted { .. }
    ));
    assert_eq!(state.effective_moderation_verdict(MOD_TARGET_REF), "none");
    assert_eq!(
        state
            .facet_value(MOD_REALM, &mod_decision_facet())
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn moderation_expiry_uses_the_accepting_commit_clock() {
    let mut state = ProjectionState::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:test.coland".parse().unwrap(), &[1; 32]).unwrap();
    let mut op = moderation_decision_operation(
        MOD_DECISION_ID,
        "ak:did_core:web:mod.example",
        MOD_REQUEST_DIGEST,
    );
    op.created_at = arkret_canonical::Timestamp::from_utc_calendar(2026, 12, 24, 0, 0, 0).unwrap();
    op.payload["expires_at"] = serde_json::json!("2026-12-24T00:00:01.000Z");
    op.context.committed_at =
        Some(arkret_canonical::Timestamp::from_utc_calendar(2026, 12, 24, 0, 0, 1).unwrap());
    assert!(matches!(
        state.apply(&op, &hlc),
        ProjectionEffect::Rejected { .. }
    ));
    assert!(
        state
            .facet_value(MOD_REALM, &mod_decision_facet())
            .is_none()
    );
}

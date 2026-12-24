//! `security_class=high_assurance` federation-policy enforcement.

use arkret_event_draft::ProjectedEventOperation as Operation;
use coland_domain::hlc::ServerHlc;
use coland_domain::reducer::{ProjectionEffect, ProjectionState};
use serde_json::json;

const REALM: &str = "ak:realm:ATYL-87CDhaLQem29G2JQCXbZ_8zuu7khej2MbrsGLK6";

fn settings_payload(components: serde_json::Value) -> serde_json::Value {
    let mut settings = json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}});
    settings["policy_components"] = components;
    json!({"expected_commit_id":null,"settings":settings})
}
fn policy_operation(policy_revision: u64, federation_policy: &str) -> Operation {
    arkret_event_draft::test_support::raw_projected_operation(
        arkret_identifiers::LocalOperationId::new(uuid::Uuid::now_v7().to_string()).unwrap(),
        arkret_identifiers::RealmId::new(REALM).unwrap(),
        arkret_wire::EventKind::RealmSettingsUpdate.as_str(),
        settings_payload(json!({
            "policy_revision": policy_revision,
            "federation_policy": federation_policy,
        })),
    )
}

fn state_with_security_class(security_class: &str) -> ProjectionState {
    let mut state = ProjectionState::new();
    state.set_realm_facet(
        REALM,
        coland_domain::reducer::facet::REALM_GENESIS,
        json!({"security_class": security_class}),
    );
    state
}

#[test]
fn high_assurance_rejects_open_or_omitted_federation_policy() {
    let mut state = state_with_security_class("high_assurance");
    let effect = state.apply(
        &policy_operation(1, "open"),
        &ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap(),
    );
    assert!(matches!(
        effect,
        ProjectionEffect::Rejected { reason }
            if reason == "high_assurance_federation_policy_invalid"
    ));

    let omitted = arkret_event_draft::test_support::raw_projected_operation(
        arkret_identifiers::LocalOperationId::new(uuid::Uuid::now_v7().to_string()).unwrap(),
        arkret_identifiers::RealmId::new(REALM).unwrap(),
        arkret_wire::EventKind::RealmSettingsUpdate.as_str(),
        settings_payload(
            json!({"policy_revision": 1, "content_encryption_floor": "e2ee_required"}),
        ),
    );
    let effect = state.apply(
        &omitted,
        &ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap(),
    );
    assert!(matches!(
        effect,
        ProjectionEffect::Rejected { reason }
            if reason == "schema_violation"
    ));
}

#[test]
fn high_assurance_accepts_closed_restricted_and_quarantine() {
    for policy in ["closed", "restricted", "quarantine"] {
        let mut state = state_with_security_class("high_assurance");
        let effect = state.apply(
            &policy_operation(1, policy),
            &ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap(),
        );
        assert!(matches!(
            effect,
            ProjectionEffect::RealmBootstrapFacetProjected { .. }
        ));
        assert_eq!(
            state.realm_federation_policy(REALM).as_deref(),
            Some(policy)
        );
    }
}

#[test]
fn standard_realm_accepts_open_federation_policy() {
    let mut state = state_with_security_class("standard");
    let effect = state.apply(
        &policy_operation(1, "open"),
        &ServerHlc::new(&"ak:did_core:web:test.example".parse().unwrap(), &[1; 32]).unwrap(),
    );
    assert!(matches!(
        effect,
        ProjectionEffect::RealmBootstrapFacetProjected { .. }
    ));
}

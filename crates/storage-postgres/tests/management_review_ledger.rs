//! The private ledger retains the complete original Service creation.
use coland_storage::management_review::{ManagementReviewRequestBody, ManagementReviewTarget};

#[test]
fn map_ghost_keeps_the_bridge_original_and_business_scope() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/lightweight-ghost-admission-audit-fixture.json",
    )
    .unwrap();
    let original = &fixture["management_review"];
    let request: ManagementReviewRequestBody = serde_json::from_value(original.clone()).unwrap();
    request.validate().unwrap();
    let ManagementReviewTarget::Event { event } = &request.target;
    assert_eq!(
        event.scope_ref.realm_id(),
        request.effective_scope.realm_id()
    );
    assert_eq!(serde_json::to_value(&request).unwrap(), *original);
}

#[test]
fn management_review_is_bound_to_the_exact_service_candidate_and_business_scope() {
    use arkret_canonical::DigestSuite;
    use arkret_wire::{EventId, GrantId, Hash};
    use coland_storage::management_review::AppletConfigurationRef;
    use serde_json::json;
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/lightweight-ghost-admission-audit-fixture.json",
    )
    .unwrap();
    let request: ManagementReviewRequestBody =
        serde_json::from_value(fixture["management_review"].clone()).unwrap();
    request.validate().unwrap();
    let mut review = request;
    let without_configuration = review.canonical_intent_digest().unwrap();
    review.configuration_ref = Some(AppletConfigurationRef {
        request_id: "ak:request:01904100-0000-7000-8000-bbbbbbbbbbbb"
            .parse()
            .unwrap(),
        intent_digest: Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap(),
    });
    assert_ne!(
        without_configuration,
        review.canonical_intent_digest().unwrap()
    );
    let bound = review.canonical_intent_digest().unwrap();
    let mut wire = serde_json::to_value(&review).unwrap();
    assert_eq!(
        serde_json::from_value::<ManagementReviewRequestBody>(wire.clone())
            .unwrap()
            .canonical_intent_digest()
            .unwrap(),
        bound
    );
    wire["configuration_ref"]["login_token"] = json!("forbidden");
    assert!(serde_json::from_value::<ManagementReviewRequestBody>(wire).is_err());
    let mut wire = serde_json::to_value(&review).unwrap();
    wire["configuration_ref"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ManagementReviewRequestBody>(wire).is_err());
    let original = review.target.canonical_target_digest().unwrap();
    let ManagementReviewTarget::Event { event } = &mut review.target;
    event.authorization_ref =
        Some(GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [90; 32])).into());
    assert!(review.validate().is_err());
    assert_ne!(original, review.target.canonical_target_digest().unwrap());
}

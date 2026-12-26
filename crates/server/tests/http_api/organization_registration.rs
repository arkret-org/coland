use std::sync::Arc;

use arkret_models_identity::{
    OrganizationRegistrationChallenge, OrganizationRegistrationEnsureRequestBody,
    OrganizationRegistrationResponseBody, OrganizationRegistrationRevokeRequestBody,
    OrganizationRegistrationScope, OrganizationRegistrationStatus,
};
use coland_services::organization_registration::OrganizationRegistrationService;
use parking_lot::RwLock;
use salvo::test::ResponseExt;

use super::common::*;
#[path = "../support/organization_registration.rs"]
mod registration_fixture;
use registration_fixture::*;

#[test]
fn organization_registration_http_round_trip_and_get_are_non_enumerable() {
    run_on_test_runtime(
        "organization_registration_http_round_trip_and_get_are_non_enumerable",
        organization_registration_http_round_trip_and_get_are_non_enumerable_body,
    );
}

async fn organization_registration_http_round_trip_and_get_are_non_enumerable_body() {
    let mut state = coland_test_support::app_state(test_config());
    let persistence = state.test_persistence();
    let (organization_id, did, admin_id, pinned, control_signer) = organization_fixture();
    state.test_set_organization_registration_service(
        OrganizationRegistrationService::with_resolver(
            persistence,
            Arc::new(StaticOrganizationResolver {
                state: RwLock::new(pinned.clone()),
            }),
        ),
    );
    let manager = state.service_core_id();
    assert_ne!(manager, admin_id);
    let mut settings = (*state.settings()).clone();
    settings.admin_principal_ids = vec![manager];
    state.replace_settings(settings);
    let app = app_from_state(state.clone());

    #[cfg(feature = "openapi")]
    {
        let openapi: serde_json::Value =
            TestClient::get("http://server/.well-known/arkret/openapi.json")
                .send(&app)
                .await
                .take_json()
                .await
                .unwrap();
        for (path, method, operation_id) in [
            (
                "/_arkret/root/identity/organization-registrations/prepare",
                "post",
                "ak.root.identity.organization_registration.command.prepare.v1",
            ),
            (
                "/_arkret/root/identity/organization-registrations/ensure",
                "post",
                "ak.root.identity.organization_registration.command.ensure.v1",
            ),
            (
                "/_arkret/root/identity/organization-registrations/{organization_id}",
                "get",
                "ak.root.identity.organization_registration.resource.get.v1",
            ),
            (
                "/_arkret/root/identity/organization-registrations/revoke",
                "post",
                "ak.root.identity.organization_registration.command.revoke.v1",
            ),
        ] {
            assert_eq!(
                openapi["paths"][path][method]["operationId"],
                serde_json::Value::String(operation_id.to_owned())
            );
        }
    }

    let mut unsupported_scope = signed_registration(
        &state,
        "prepare",
        Some(canonical_body(&serde_json::json!({
            "organization_id": organization_id,
            "organization_did": did,
            "local_admin_subject_id": admin_id,
            "requested_scopes": ["organization_unregistered_scope"],
        }))),
    )
    .await
    .send(&app)
    .await;
    let unsupported_scope_body: serde_json::Value = unsupported_scope.take_json().await.unwrap();
    assert_eq!(
        unsupported_scope_body["status"], 422,
        "{unsupported_scope_body}"
    );
    assert_eq!(
        unsupported_scope_body["type"],
        "https://arkret.org/problems/unsupported"
    );
    assert_eq!(
        unsupported_scope_body["reason_code"],
        "unsupported_organization_registration_scope"
    );

    let mut challenge_response = signed_registration(
        &state,
        "prepare",
        Some(canonical_body(&serde_json::json!({
            "organization_id": organization_id,
            "organization_did": did,
            "local_admin_subject_id": admin_id,
            "requested_scopes": ["organization_profile_manage"],
        }))),
    )
    .await
    .send(&app)
    .await;
    let challenge_status = challenge_response.status_code;
    let challenge_body: serde_json::Value = challenge_response.take_json().await.unwrap();
    let challenge: OrganizationRegistrationChallenge =
        serde_json::from_value(challenge_body.clone()).unwrap_or_else(|error| {
            panic!("challenge status {challenge_status:?}: {challenge_body}: {error}")
        });
    let ensure = OrganizationRegistrationEnsureRequestBody {
        organization_id: organization_id.clone(),
        organization_did: did.clone(),
        challenge_id: challenge.challenge_id.clone(),
        version_id: pinned.version_id.clone(),
        log_head_digest: pinned.log_head_digest.clone(),
        control_proof: signed_control_proof(&challenge, &pinned, &control_signer),
        local_admin_subject_id: admin_id.clone(),
        requested_scopes: vec![OrganizationRegistrationScope::OrganizationProfileManage],
        handle_attestation: None,
    };
    let outcome: OrganizationRegistrationResponseBody =
        signed_registration(&state, "ensure", Some(canonical_body(&ensure)))
            .await
            .send(&app)
            .await
            .take_json()
            .await
            .unwrap();
    assert!(outcome.created);
    assert_eq!(outcome.registration_generation(), 1);
    outcome.validate().unwrap();

    let visible: OrganizationRegistrationResponseBody =
        signed_registration(&state, organization_id.as_str(), None)
            .await
            .send(&app)
            .await
            .take_json()
            .await
            .unwrap();
    assert!(!visible.created);
    assert_eq!(
        visible.registration_receipt.local_admin_subject_id,
        admin_id
    );

    let retired = signed_registration(&state, "refresh", Some(canonical_body(&ensure)))
        .await
        .send(&app)
        .await;
    assert!(!retired.status_code.unwrap().is_success());
    let revoked: OrganizationRegistrationResponseBody = signed_registration(
        &state,
        "revoke",
        Some(canonical_body(&OrganizationRegistrationRevokeRequestBody {
            organization_id: organization_id.clone(),
            reason_code: None,
        })),
    )
    .await
    .send(&app)
    .await
    .take_json()
    .await
    .unwrap();
    assert_eq!(revoked.registration_generation(), 1);
    assert_eq!(
        revoked.registration_receipt.status,
        OrganizationRegistrationStatus::Revoked
    );

    // Keep the service and signing key unchanged while withdrawing its local permission.
    let mut settings = (*state.settings()).clone();
    settings.admin_principal_ids.clear();
    state.replace_settings(settings);
    let mut unauthorized = signed_registration(&state, organization_id.as_str(), None)
        .await
        .send(&app)
        .await;
    assert_eq!(unauthorized.status_code.unwrap(), StatusCode::NOT_FOUND);
    let unauthorized_body: serde_json::Value = unauthorized.take_json().await.unwrap();

    let mut absent =
        signed_registration(&state, "ak:did_core:webvh:z6mkfixtureabsentexample", None)
            .await
            .send(&app)
            .await;
    assert_eq!(absent.status_code.unwrap(), StatusCode::NOT_FOUND);
    let absent_body: serde_json::Value = absent.take_json().await.unwrap();
    assert_eq!(
        unauthorized_body["type"],
        "https://arkret.org/problems/not_found"
    );
    assert_eq!(unauthorized_body["reason_code"], "did_not_found");
    assert_eq!(unauthorized_body["reason_code"], absent_body["reason_code"]);
    assert_eq!(unauthorized_body["type"], absent_body["type"]);
    assert_eq!(unauthorized_body["detail"], absent_body["detail"]);
}

fn canonical_body(value: &impl serde::Serialize) -> Vec<u8> {
    arkret_canonical::canonical_json_bytes(value).unwrap()
}

async fn signed_registration(
    state: &AppState,
    action: &str,
    body: Option<Vec<u8>>,
) -> salvo::test::RequestBuilder {
    use arkret_signatures::http_signature::{
        ContentDigest, ContentDigestAlgorithm, HttpSignatureScenario, SignedRequestParts,
        sign_http_message_for_scenario,
    };
    let target = format!(
        "{}/_arkret/root/identity/organization-registrations/{action}",
        state.config().public_base_url.trim_end_matches('/')
    );
    let uri: salvo::http::uri::Uri = target.parse().unwrap();
    let mut headers = vec![
        ("source-service-id".to_owned(), state.service_id().clone()),
        (
            "destination-service-id".to_owned(),
            state.service_id().clone(),
        ),
    ];
    let digest = body
        .as_ref()
        .map(|bytes| ContentDigest::compute(bytes, ContentDigestAlgorithm::Sha256).wire_value);
    if let Some(value) = &digest {
        headers.push(("content-digest".to_owned(), value.clone()));
    }
    let (_, method) = state.current_service_receipt_binding().await.unwrap();
    let signature = sign_http_message_for_scenario(
        &SignedRequestParts {
            method: if body.is_some() { "POST" } else { "GET" }.to_owned(),
            target_uri: target.clone(),
            authority: uri.authority().unwrap().as_str().to_owned(),
            path: uri.path().to_owned(),
            headers: headers.clone(),
            body_digest: digest,
        },
        HttpSignatureScenario::ServiceToServiceV1,
        if body.is_some() {
            &["content-digest"]
        } else {
            &[]
        },
        "sig1",
        method.as_str(),
        arkret_canonical::Timestamp::now().as_second(),
        &state.station_signing_key(),
    )
    .unwrap();
    let mut request = match body {
        Some(bytes) => TestClient::post(target)
            .add_header("content-type", "application/json", true)
            .body(bytes),
        None => TestClient::get(target),
    };
    for (name, value) in headers {
        request = request.add_header(
            name.parse::<salvo::http::header::HeaderName>().unwrap(),
            value,
            true,
        );
    }
    request
        .add_header("signature-input", signature.signature_input_header, true)
        .add_header("signature", signature.signature_header, true)
}

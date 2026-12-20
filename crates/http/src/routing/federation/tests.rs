use coland_http::error::AppError;

use super::*;

const FEDERATION_AUTH_FAILURE_MESSAGE_FOR_TEST: &str = "federation request authentication failed";

fn trust_domain(value: &str) -> arkret_identifiers::TrustDomainId {
    arkret_identifiers::TrustDomainId::new(value.to_owned()).unwrap()
}

fn federation_headers() -> FederationTrustHeaders {
    FederationTrustHeaders {
        source_trust_domain: trust_domain("ak:trust_domain:peer.example"),
        destination_trust_domain: trust_domain("ak:trust_domain:coland.local"),
    }
}

#[test]
fn federation_headers_bind_both_verified_domains() {
    let headers = federation_headers();
    let peer = &headers.source_trust_domain;
    let local = &headers.destination_trust_domain;
    let other = trust_domain("ak:trust_domain:other.example");
    validate_federation_headers(Some(&headers), peer, local).unwrap();
    validate_federation_headers(None, local, local).unwrap();
    for (submitted, source, destination) in [
        (Some(&headers), peer, &other),
        (Some(&headers), &other, local),
        (None, peer, local),
        (Some(&headers), local, local),
    ] {
        assert_auth_rejection_is_minimal(
            validate_federation_headers(submitted, source, destination).unwrap_err(),
        );
    }
}

#[test]
fn federation_domain_headers_are_absent_or_a_unique_pair() {
    let mut req = salvo::http::Request::new();
    assert!(
        FederationTrustHeaders::from_salvo_request(&req)
            .unwrap()
            .is_none()
    );
    req.headers_mut().insert(
        "source-trust-domain",
        "ak:trust_domain:peer.example".parse().unwrap(),
    );
    assert!(FederationTrustHeaders::from_salvo_request(&req).is_err());
    req.headers_mut().insert(
        "destination-trust-domain",
        "ak:trust_domain:coland.local".parse().unwrap(),
    );
    assert!(
        FederationTrustHeaders::from_salvo_request(&req)
            .unwrap()
            .is_some()
    );
    req.headers_mut().append(
        "source-trust-domain",
        "ak:trust_domain:peer.example".parse().unwrap(),
    );
    assert!(FederationTrustHeaders::from_salvo_request(&req).is_err());
}

const SIG_TEST_DID: &str = "did:webvh:z6mkfixture:test.local";
const SIG_TEST_CORE_ID: &str = "ak:did_core:webvh:z6mkfixture";

fn signature_input(
    service_did: &str,
    fragment: &str,
) -> arkret_signatures::http_signature::SignatureInput {
    let now = arkret_canonical::Timestamp::now().as_second();
    let header = format!(
        "sig1=(\"@method\");created={now};expires={};nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"{service_did}#{fragment}\";alg=\"ed25519\"",
        now + 120
    );
    arkret_signatures::http_signature::parse_signature_input(&header).unwrap()
}

#[test]
fn signature_input_accepts_expected_federation_key() {
    validate_signature_input(
        &signature_input(SIG_TEST_DID, "federation-fanout-key"),
        SIG_TEST_CORE_ID,
        "test",
    )
    .expect("matching federation key must pass deployment binding");
}

#[test]
fn signature_input_accepts_other_controller_owned_service_key() {
    validate_signature_input(
        &signature_input(SIG_TEST_DID, "service-key"),
        SIG_TEST_CORE_ID,
        "test",
    )
    .expect("a controller-owned service verification method must be accepted");
}

#[test]
fn signature_input_rejects_mismatched_federation_key() {
    let error = validate_signature_input(
        &signature_input("did:webvh:z6mkother:other.local", "service-key"),
        SIG_TEST_CORE_ID,
        "test",
    )
    .expect_err("mismatched federation key must fail closed");
    assert_eq!(error.code, arkret_wire::ErrorCode::HttpSignatureInvalid);
    assert_eq!(error.http_status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        error.message.as_ref(),
        FEDERATION_AUTH_FAILURE_MESSAGE_FOR_TEST
    );
}

fn assert_auth_rejection_is_minimal(error: AppError) {
    assert_eq!(error.code, coland_http::error::ErrorCode::Unauthenticated);
    assert_eq!(error.wire_code(), "unauthenticated");
    assert_eq!(error.http_status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        error.message.as_ref(),
        FEDERATION_AUTH_FAILURE_MESSAGE_FOR_TEST
    );
}

#[tokio::test]
async fn mimi_native_claim_binds_room_and_provider_once_without_same_domain_headers() {
    use arkret_signatures::http_signature::{
        HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
    };
    let state = crate::routing::webvh_test_station();
    let path = "/_arkret/peer/mimi/key-material/request";
    let target = format!(
        "{}{path}",
        state.config().public_base_url.trim_end_matches('/')
    );
    let uri: salvo::http::uri::Uri = target.parse().unwrap();
    let source = state.service_id();
    let body = b"{}".to_vec();
    let digest = crate::http_signature::rfc9530_content_digest(&body);
    let parts = SignedRequestParts {
        method: "POST".into(),
        target_uri: target.clone(),
        authority: uri.authority().unwrap().as_str().to_owned(),
        path: path.to_owned(),
        body_digest: Some(digest.clone()),
        headers: [
            ("content-type", "application/json"),
            ("content-digest", digest.as_str()),
            ("source-service-id", source),
            ("destination-service-id", source),
            ("provider-id", source),
            ("idempotency-key", "mimi-test-00000001"),
            ("mimi-room-uri", "mimi://receiver.example/rooms/room"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect(),
    };
    let signed = sign_http_message_for_scenario(
        &parts,
        HttpSignatureScenario::ServiceToServiceV1,
        &[
            "content-digest",
            "provider-id",
            "mimi-room-uri",
            "idempotency-key",
        ],
        "sig1",
        state
            .service_verification_method("station-signing")
            .unwrap()
            .as_str(),
        arkret_canonical::Timestamp::now().as_second(),
        state.station_signing_key().as_ref(),
    )
    .unwrap();
    let request = |omit: &str| {
        let mut builder = salvo::test::TestClient::post(target.clone()).body(body.clone());
        for (name, value) in &parts.headers {
            if name != omit {
                let header = reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap();
                builder = builder.add_header(header, value.as_str(), true);
            }
        }
        builder
            .add_header(
                "signature-input",
                signed.signature_input_header.as_str(),
                true,
            )
            .add_header("signature", signed.signature_header.as_str(), true)
            .build()
    };
    for missing in ["mimi-room-uri", "provider-id", "idempotency-key"] {
        let error = verify_inbound_peer_http_signature(&state, &mut request(missing), true)
            .await
            .unwrap_err();
        assert_eq!(error.code, arkret_wire::ErrorCode::HttpSignatureInvalid);
    }
    verify_inbound_peer_http_signature(&state, &mut request(""), true)
        .await
        .unwrap();
    let replay = verify_inbound_peer_http_signature(&state, &mut request(""), true)
        .await
        .unwrap_err();
    assert_eq!(replay.code, arkret_wire::ErrorCode::HttpSignatureInvalid);
}

//! Signed claim and Add history for the Sidecar readiness storage fixture.

#[allow(clippy::too_many_arguments)]
pub(super) fn claim_outcome(
    station_did: &arkret_wire::Did,
    package: &arkret_models_crypto::MlsKeyPackageRecord,
    claim_id: &arkret_wire::KeypackageClaimId,
    request_id: &arkret_wire::Base64UrlString,
    controller: &arkret_wire::AccountId,
    agent: &arkret_wire::AccountId,
    method: &arkret_wire::DidUrl,
    authorization: &arkret_wire::EventId,
    scope: &arkret_wire::ScopeRef,
    at: arkret_canonical::Timestamp,
    signed_request: Option<&arkret_models_crypto::KeyPackagesClaimRequestBody>,
) -> arkret_models_crypto::KeyPackagesClaimResponseBody {
    use arkret_models_crypto::{
        KeyPackageClaimRecord, KeyPackagesClaimResponseBody, PeerKeyPackageClaimReceipt,
        PeerKeyPackagesClaimFields,
    };
    let expires_at = signed_request.map_or(at + jiff::SignedDuration::from_mins(50), |request| {
        request.expires_at
    });
    let kid = format!("{station_did}#authority");
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(
        &arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
        0,
    )
    .unwrap();
    let request: PeerKeyPackagesClaimFields = signed_request.map_or_else(|| serde_json::from_value(serde_json::json!({
        "claim_request_token":request_id,"requester_account_id":controller,"intended_scope":scope,
        "mls_group_id":scope.canonical_mls_group_id().unwrap(),"claim_kind":"realm_membership",
        "required_capabilities":package.capabilities,"expires_at":arkret_canonical::format_timestamp_canonical(expires_at),
        "target_agent_account_id":agent,"target_agent_verification_method":method,"target_agent_key_authorize_event_id":authorization,
    })).unwrap(), |request| request.unsigned_request());
    let request_digest = arkret_wire::Hash::new(match signed_request {
        Some(command) => arkret_canonical::canonical_sha256(command).unwrap(),
        None => arkret_canonical::canonical_sha256(&request).unwrap(),
    })
    .unwrap();
    let record = {
        let claim_attestation = coland_test_support::signed_claim::issue(
            arkret_mls::endpoint_bundle_ref_from_key_package_bytes(
                &arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
            )
            .unwrap(),
            scope,
            &arkret_wire::ActorId::account(controller.clone()),
            &arkret_wire::ActorId::account(agent.clone()),
            match request.target_device_ids.as_slice() {
                [device_id] => arkret_wire::EndpointId::Device {
                    device_id: device_id.clone(),
                },
                [] => arkret_wire::EndpointId::AgentRuntime {
                    verification_method: method.clone(),
                },
                _ => panic!("a Sidecar claim names one endpoint"),
            },
            authorization,
            request_id,
            request_digest.clone(),
            claim_id,
            package.keypackage_ref.as_str(),
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                leaf.signature_key,
            ))
            .unwrap(),
            at,
            expires_at,
            &kid,
            &[83; 32],
        );
        KeyPackageClaimRecord {
            endpoint: claim_attestation.endpoint.clone(),
            authorization_event_id: claim_attestation.authorization_event_ref.clone(),
            claim_attestation,
            claim_id: claim_id.to_string(),
            keypackage_ref: package.keypackage_ref.to_string(),
            actor_id: arkret_wire::ActorId::account(agent.clone()),
            keypackage: package.keypackage.clone(),
            capabilities: package.capabilities.clone(),
            expires_at,
            revocation_status: None,
            last_resort: None,
        }
    };
    record.validate_shape().unwrap();
    let mut receipt = PeerKeyPackageClaimReceipt {
        claim_request_token: request_id.clone(),
        request_digest,
        claims_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&[&record]).unwrap(),
        )
        .unwrap(),
        source_id: controller.station_id.clone(),
        destination_id: agent.station_id.clone(),
        claim_authority_ref: None,
        claimed_at: at,
        expires_at,
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(kid.clone()).unwrap(),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[83; 32],
        &kid,
        &arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(&receipt).unwrap(),
    )
    .unwrap();
    let outcome = KeyPackagesClaimResponseBody {
        endpoint_auth_bundles: Vec::new(),
        claims: vec![record],
        claim_receipt: receipt,
    };
    outcome.validate_shape().unwrap();
    outcome
}

pub(super) fn claim_source(
    outcome: arkret_models_crypto::KeyPackagesClaimResponseBody,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    leaf_key: arkret_wire::Base64UrlString,
    resolution: arkret_models_identity::AuthenticatedServiceResolution,
) -> arkret_models_kernel::authority_commit::MlsAddClaimSource {
    arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
        &outcome,
        &resolution,
    )
    .unwrap();
    let proof = &outcome
        .claims
        .iter()
        .find(|entry| entry.claim_id == delivery.keypackage_claim_ref.as_str())
        .unwrap()
        .claim_attestation;
    assert_eq!(proof.leaf_signature_key_base64url, leaf_key);
    arkret_models_kernel::authority_commit::MlsAddClaimSource {
        claim_attestation: proof.clone(),
        claim_issuer_resolution: resolution,
        leaf_allocation: None,
    }
}

use arkret_models_crypto::*;
use coland_storage::MlsClaimRemoteDeviceEvidence;
use coland_test_support::signed_claim;
use ed25519_dalek::SigningKey;

use super::*;

fn fixture() -> (
    KeyPackageClaimRecord,
    MlsClaimRemoteDeviceEvidence,
    arkret_wire::EndpointAuthBundleEntry,
) {
    let key = SigningKey::from_bytes(&[118; 32]);
    let fixture = arkret_test_kit::service_identity::ServiceIdentityFixture::station(118);
    let station = fixture.service_id;
    let resolution = fixture.resolution;
    let device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let originals = arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture::webvh(
        arkret_test_kit::pcr_genesis::HumanPcrFixtureInput {
            station_id: &station,
            endpoint: &"https://claim.example/".parse().unwrap(),
            root_seed: [113; 32],
            next_root_seed: [114; 32],
            device_seed: [119; 32],
            device_hpke_private_key: [116; 32],
            device_id: device.clone(),
            genesis_salt: arkret_wire::GenesisSalt::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .unwrap(),
            created_at: at - jiff::SignedDuration::from_hours(1),
        },
    )
    .unwrap();
    let account = originals.account;
    let bundle = originals.endpoint_auth_bundle;
    let bundle_id = bundle.endpoint_bundle_ref.clone();
    let anchor_algorithms = bundle.bundle.generation_entries[0]
        .certificate
        .anchor_algorithms
        .iter()
        .map(|alg| arkret_wire::NonEmptyString::new(alg.clone()).unwrap())
        .collect::<Vec<_>>();
    let device_key = SigningKey::from_bytes(&[119; 32]);
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        ActorId::account(account.clone()),
        device.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(device_key.clone()),
    )
    .unwrap();
    let package = identity
        .with_endpoint_auth_bundle(bundle.clone())
        .unwrap()
        .key_package_record()
        .unwrap();
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [121; 32]);
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        bundle_id.clone(),
        event.clone(),
        at + jiff::SignedDuration::from_secs(5),
        at + jiff::SignedDuration::from_secs(35),
        None,
        None,
        fixture.verification_method.clone(),
        &key,
    )
    .unwrap();
    let evidence = MlsClaimRemoteDeviceEvidence {
        account_id: account.clone(),
        device_id: device.clone(),
        generation: AccountDeviceGenerationEntry {
            account_id: account.clone(),
            generation_state: keys::DeviceGenerationState {
                current_device_generation: 1,
            },
        },
        record: PeerDeviceKeyView {
            signer_evidence_ref: arkret_wire::SignerEvidenceRef::new({
                let mut token = [0xaa_u8; 33];
                token[0] = 1;
                arkret_identifiers::encode_digest_token("ak:signer_evidence:", token)
            })
            .unwrap(),
            trust_algorithms: anchor_algorithms,
            endpoint_liveness_attestation: attestation,
        },
        issuer_resolution: resolution,
    };
    let claim_id = arkret_wire::KeypackageClaimId::new(format!(
        "ak:keypackage_claim:{}",
        uuid::Uuid::now_v7()
    ))
    .unwrap();
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::new(format!(
            "ak:realm:{}",
            arkret_canonical::base64url_encode([1u8; 33])
        ))
        .unwrap(),
    };
    let claim = {
        let claim_attestation = signed_claim::issue(
            Some(bundle_id.clone()),
            &scope,
            &ActorId::account(account.clone()),
            &ActorId::account(account.clone()),
            arkret_wire::EndpointId::Device {
                device_id: device.clone(),
            },
            &event,
            &arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([13; 32]))
                .unwrap(),
            arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"request")).unwrap(),
            &claim_id,
            package.keypackage_ref.as_str(),
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                device_key.verifying_key().as_bytes(),
            ))
            .unwrap(),
            at,
            at + jiff::SignedDuration::from_mins(2),
            fixture.verification_method.as_str(),
            &[118; 32],
        );
        KeyPackageClaimRecord {
            endpoint: claim_attestation.endpoint.clone(),
            authorization_event_id: claim_attestation.authorization_event_ref.clone(),
            claim_attestation,
            claim_id: claim_id.to_string(),
            keypackage_ref: package.keypackage_ref.to_string(),
            actor_id: ActorId::account(account.clone()),
            keypackage: package.keypackage,
            capabilities: package.capabilities,
            expires_at: at + jiff::SignedDuration::from_mins(2),
            revocation_status: None,
            last_resort: None,
        }
    };
    (claim, evidence, bundle)
}

#[test]
fn remote_device_delivery_requires_original_signature_generation_and_real_leaf() {
    let (claim, evidence, bundle) = fixture();
    let bundles = std::slice::from_ref(&bundle);
    let accepted =
        remote_device_window_with_bundles(&claim, std::slice::from_ref(&evidence), bundles)
            .unwrap();
    let proof = &evidence.record.endpoint_liveness_attestation;
    for window in [
        &accepted,
        &remote_device_window(&claim, std::slice::from_ref(&evidence)).unwrap(),
    ] {
        assert!(window.permits_at(proof.attested_at - jiff::SignedDuration::from_secs(30)));
        assert!(!window.permits_at(proof.attested_at - jiff::SignedDuration::from_millis(30001)));
        assert!(!window.permits_at(proof.expires_at));
    }
    assert!(accepted.permits_at(arkret_canonical::Timestamp::now()));
    assert!(
        !accepted
            .permits_at(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(1))
    );
    let mut historical = claim.clone();
    historical.expires_at = arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    // Device proof remains current; the separate locked ledger decides whether
    // this is a consumed recovery or unavailable expired material.
    assert!(
        remote_device_window_with_bundles(&historical, std::slice::from_ref(&evidence), bundles)
            .is_ok()
    );
    assert!(remote_device_window_with_bundles(&claim, &[], bundles).is_err());
    assert!(
        remote_device_window_with_bundles(&claim, &[evidence.clone(), evidence.clone()], bundles)
            .is_err()
    );
    let mut changed = evidence.clone();
    changed
        .generation
        .generation_state
        .current_device_generation += 1;
    assert!(remote_device_window_with_bundles(&claim, &[changed], bundles).is_err());
    let mut changed = evidence.clone();
    changed.record.endpoint_liveness_attestation.expires_at -= jiff::SignedDuration::from_secs(1);
    assert!(remote_device_window_with_bundles(&claim, &[changed], bundles).is_err());
    let mut changed = evidence.clone();
    let mut document = changed
        .issuer_resolution
        .normalized_did_document
        .to_w3c()
        .unwrap();
    document
        .raw_properties
        .insert("assertionMethod".into(), serde_json::json!([]));
    changed.issuer_resolution.normalized_did_document = document.try_into().unwrap();
    assert!(remote_device_window_with_bundles(&claim, &[changed], bundles).is_err());
    let mut changed = claim.clone();
    changed.authorization_event_id =
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [122; 32]);
    assert!(
        remote_device_window_with_bundles(&changed, std::slice::from_ref(&evidence), bundles)
            .is_err()
    );
    let other_originals = arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture::webvh(
        arkret_test_kit::pcr_genesis::HumanPcrFixtureInput {
            station_id: &evidence.account_id.station_id,
            endpoint: &"https://claim.example/".parse().unwrap(),
            root_seed: [113; 32],
            next_root_seed: [114; 32],
            device_seed: [120; 32],
            device_hpke_private_key: [117; 32],
            device_id: claim.endpoint.device_id().unwrap().clone(),
            genesis_salt: arkret_wire::GenesisSalt::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .unwrap(),
            // Keep the DID inception fixed when substituting the device key.
            created_at: bundle.bundle.generation_entries[0].certificate.issued_at,
        },
    )
    .unwrap();
    let other = arkret_mls::ArkretMlsIdentity::new_human_device(
        claim.actor_id.clone(),
        claim.endpoint.device_id().unwrap().clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&[120; 32])),
    )
    .unwrap()
    .with_endpoint_auth_bundle(other_originals.endpoint_auth_bundle)
    .unwrap()
    .key_package_record()
    .unwrap();
    let mut unbound = claim.clone();
    unbound.claim_attestation.endpoint_bundle_ref = None;
    assert!(
        remote_device_window_with_bundles(&unbound, std::slice::from_ref(&evidence), bundles)
            .is_err()
    );
    changed = claim;
    changed.keypackage = other.keypackage;
    changed.keypackage_ref = other.keypackage_ref.to_string();
    assert!(remote_device_window_with_bundles(&changed, &[evidence], bundles).is_err());
}

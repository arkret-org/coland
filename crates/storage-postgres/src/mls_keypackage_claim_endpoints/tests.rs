use arkret_identity::{DidKeyResolver, DidResolver};
use arkret_models_crypto::*;
use arkret_models_identity::*;
use coland_storage::MlsClaimRemoteDeviceEvidence;
use coland_test_support::signed_claim;
use ed25519_dalek::SigningKey;

use super::*;

fn fixture() -> (KeyPackageClaimRecord, MlsClaimRemoteDeviceEvidence) {
    let key = SigningKey::from_bytes(&[118; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    let did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let station = arkret_wire::project_did_to_core_id(&did).unwrap();
    let document = DidKeyResolver::new().resolve_did(&did).unwrap().document;
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    let resolution = AuthenticatedServiceResolution {
        service_id: station.clone(),
        service_kind: "station".into(),
        method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                to_method_history_head: head,
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "key".into(),
                document_digest: normalized_did_document_digest(&document).unwrap(),
                method_proofs: vec![],
            },
        },
        normalized_did_document: document.try_into().unwrap(),
    };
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
    let bundle_id = bundle.endpoint_auth_bundle_id.clone();
    let hpke = &bundle.bundle.generation_entries[0]
        .certificate
        .anchor_hpke_key;
    let hpke_key = arkret_canonical::encode_multibase_base58btc(
        [
            &[0xec, 1][..],
            &arkret_canonical::base64url_decode(hpke.as_str()).unwrap(),
        ]
        .concat(),
    );
    let device_key = SigningKey::from_bytes(&[119; 32]);
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        ActorId::account(account.clone()),
        device.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(device_key.clone()),
    )
    .unwrap();
    let package = identity
        .with_endpoint_auth_bundle(bundle)
        .unwrap()
        .key_package_record()
        .unwrap();
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [121; 32]);
    let core = DeviceProjectionAttestationCore {
        endpoint_auth_bundle_id: bundle_id.clone(),
        account_id: account.clone(),
        device_id: device.clone(),
        device_signing_key_did: arkret_wire::DidKey::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                device_key.verifying_key().as_bytes()
            )
        ))
        .unwrap(),
        hpke_key: arkret_wire::NonEmptyString::new(hpke_key).unwrap(),
        device_authorize_event_id: event.clone(),
        authorized_generation_ref: 1,
        device_status: DeviceStatus::Active,
        attested_at: at,
        expires_at: at + jiff::SignedDuration::from_secs(60),
        authorization_window: DeviceAuthorizationWindow {
            not_before: at,
            expires_at: None,
        },

        owner_transfer_acceptance_intent_digest: None,
    };
    let attestation = arkret_signatures::device_projection::sign_device_projection_attestation(
        core,
        DidUrl::new(format!("{did}#{multibase}")).unwrap(),
        &key,
    )
    .unwrap();
    let evidence = MlsClaimRemoteDeviceEvidence {
        account_id: account.clone(),
        device_id: device.clone(),
        generation: AccountDeviceGenerationEntry {
            account_id: account.clone(),
            generation_state: keys::DeviceGenerationState {
                current_device_generation_ref: 1,
            },
        },
        record: PeerDeviceKeyView {
            endpoint_auth_bundle_id: bundle_id.clone(),
            signer_evidence_ref: arkret_wire::SignerEvidenceRef::new(format!(
                "ak:signer_evidence:sha256:{}",
                "a".repeat(64)
            ))
            .unwrap(),
            trust_algorithms: vec![],
            device_projection_attestation: attestation,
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
    let claim = KeyPackageClaimRecord {
        claim_attestation: signed_claim::issue(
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
            &format!("did:key:{multibase}#{multibase}"),
            &[118; 32],
        ),
        claim_id: claim_id.to_string(),
        keypackage_ref: package.keypackage_ref.to_string(),
        actor_id: ActorId::account(account.clone()),
        principal_id: account.principal_id,
        device_id: Some(device),
        agent_id: None,
        agent_verification_method: None,
        keypackage: package.keypackage,
        capabilities: package.capabilities,
        device_authorize_event_id: Some(event),
        agent_key_authorize_event_id: None,
        expires_at: at + jiff::SignedDuration::from_mins(2),
        revocation_status: None,
        last_resort: None,
    };
    (claim, evidence)
}

#[test]
fn remote_device_delivery_requires_original_signature_generation_and_real_leaf() {
    let (claim, evidence) = fixture();
    let accepted = remote_device_window(&claim, std::slice::from_ref(&evidence)).unwrap();
    assert!(accepted.permits_at(arkret_canonical::Timestamp::now()));
    assert!(
        !accepted
            .permits_at(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(1))
    );
    let mut historical = claim.clone();
    historical.expires_at = arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    // Device proof remains current; the separate locked ledger decides whether
    // this is a consumed recovery or unavailable expired material.
    assert!(remote_device_window(&historical, std::slice::from_ref(&evidence)).is_ok());
    assert!(remote_device_window(&claim, &[]).is_err());
    assert!(remote_device_window(&claim, &[evidence.clone(), evidence.clone()]).is_err());
    let mut changed = evidence.clone();
    changed
        .generation
        .generation_state
        .current_device_generation_ref += 1;
    assert!(remote_device_window(&claim, &[changed]).is_err());
    let mut changed = evidence.clone();
    changed
        .record
        .device_projection_attestation
        .attestation
        .expires_at += jiff::SignedDuration::from_secs(1);
    assert!(remote_device_window(&claim, &[changed]).is_err());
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
    assert!(remote_device_window(&claim, &[changed]).is_err());
    let mut changed = claim.clone();
    changed.device_authorize_event_id = Some(EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [122; 32],
    ));
    assert!(remote_device_window(&changed, std::slice::from_ref(&evidence)).is_err());
    let other = arkret_mls::ArkretMlsIdentity::new_human_device(
        claim.actor_id.clone(),
        claim.device_id.clone().unwrap(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&[120; 32])),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        arkret_test_kit::endpoint_auth::codec_only_anchor(
            claim.actor_id.as_account_id().unwrap().clone(),
            claim.device_id.clone().unwrap(),
            [120; 32],
        )
        .unwrap(),
    )
    .unwrap()
    .key_package_record()
    .unwrap();
    let mut unbound = claim.clone();
    unbound.claim_attestation.endpoint_auth_bundle_id = None;
    assert!(remote_device_window(&unbound, std::slice::from_ref(&evidence)).is_err());
    changed = claim;
    changed.keypackage = other.keypackage;
    changed.keypackage_ref = other.keypackage_ref.to_string();
    assert!(remote_device_window(&changed, &[evidence]).is_err());
}

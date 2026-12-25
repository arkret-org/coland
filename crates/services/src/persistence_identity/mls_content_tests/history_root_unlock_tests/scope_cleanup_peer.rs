//! A live Human PCR session signs only after stable reservation. Its owning
//! Station verifies that source and retains the deterministic first rejection.
use std::sync::atomic::{AtomicUsize, Ordering};

use arkret_models_crypto::{
    ContentRecoveryInventory, ContentRecoveryScopeCleanupAuthorization as Authorization,
    ContentRecoveryScopeCleanupAuthorizationUnsigned as Unsigned,
    ContentRecoveryScopeCleanupRequestBody,
};
use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
use arkret_signatures::webvh::{
    ServiceRegistrationInceptionInput, prepare_service_registration_inception,
};
use coland_storage::RecoveryScopeCleanupReader::Human;
use coland_storage::{
    ConflictCode, DeliveryPolicyStoreRegistry as _, HumanPcrHistoryRead, PersistenceStore as _,
    RecoveryScopeCleanupAdmission as Admission, RecoveryScopeCleanupGovernor,
    RecoveryScopeCleanupReservation, RecoveryScopeCleanupSource as Source,
};
use coland_storage_postgres::{PgPersistenceStore, TestDatabase};
use ed25519_dalek::Signer as _;

use super::{RootFixture, identity_recovery, pcr_history_tests};

#[tokio::test]
async fn cleanup_origin_retries_reuse_original_signature_and_governor_retains_qualified_refusal() {
    let registration = ServiceRegistrationKey::new(
        arkret_wire::ServiceKind::Station,
        CanonicalServiceUrl::new("https://recovery-holder.example/").unwrap(),
    )
    .unwrap();
    let inception = prepare_service_registration_inception(
        &mut rand::rng(),
        &ServiceRegistrationInceptionInput {
            provider_endpoint: &"https://history.example/".parse().unwrap(),
            registration_key: &registration,
            also_known_as: &[],
            version_created_at: "2026-09-01T00:00:00Z".parse().unwrap(),
            did_key_fragment: None,
        },
    )
    .unwrap();
    let did = arkret_wire::Did::new(inception.did.clone()).unwrap();
    let home = arkret_wire::project_did_to_core_id(&did).unwrap();
    let db = TestDatabase::lease().await;
    db.bind_device_inventory_station(home.as_str());
    let pool = db.pool();
    let words = arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic().unwrap();
    let mut fixture = Box::pin(RootFixture::with_station(pool.clone(), Some(words), did)).await;
    let _ = Box::pin(super::super::owner_recovery_group(&pool, &mut fixture)).await;
    let status = Box::pin(pcr_history_tests::status(&pool, &fixture, None)).await;
    let mut reader = pcr_history_tests::reader(&fixture, Some(status));
    let (device, auth, ..) = Box::pin(identity_recovery::recover(&pool, &mut fixture)).await;
    reader.device_id = device.clone();
    reader.credential_device_binding = Some(
        arkret_models_identity::session_credential::SessionGrantDeviceBinding {
            device_id: device,
            authorization_event_id: auth.clone(),
            device_generation: 2,
        },
    );
    let persistence = PgPersistenceStore::new(pool.clone());
    let store = persistence.security_transactions();
    assert_eq!(store.prepare_content_recoveries(&home).await.unwrap(), 1);
    let HumanPcrHistoryRead::Ready { value, guard } = store
        .human_content_recovery_preparation(&reader, &auth)
        .await
        .unwrap()
    else {
        panic!("missing native preparation")
    };
    guard.finish().await.unwrap();
    let HumanPcrHistoryRead::Ready {
        value: bytes,
        guard,
    } = store
        .read_content_inventory(&reader, &auth, &value.inventory_blob_ref.unwrap())
        .await
        .unwrap()
    else {
        panic!("missing private inventory")
    };
    guard.finish().await.unwrap();
    let inv: ContentRecoveryInventory = serde_json::from_slice(&bytes).unwrap();
    let entry = &inv.entries[0];
    let request = ContentRecoveryScopeCleanupRequestBody {
        authorization_event_ref: auth,
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(&inv).unwrap(),
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: arkret_canonical::base64url_encode([21; 32]),
    };
    let delivery_challenge_base64url = arkret_canonical::base64url_encode([22; 32]);
    let method = arkret_wire::DidUrl::new(inception.did_key_id.clone()).unwrap();
    let history = arkret_identity::build_authenticated_webvh_service_resolution(
        home.clone(),
        "station".into(),
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap(),
        vec![inception.log_entry.clone()],
        vec![],
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    let calls = AtomicUsize::new(0);
    let key = ed25519_dalek::SigningKey::from_bytes(&inception.did_key_seed);
    let issue = |r: &RecoveryScopeCleanupReservation| {
        calls.fetch_add(1, Ordering::SeqCst);
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let expires = at + jiff::SignedDuration::from_secs(240);
        let census_commitment = arkret_models_crypto::ContentRecoveryCensusCommitment::from_arrays(
            &r.predecessor_authorization_event_refs,
            &r.superseded_endpoints,
        )
        .unwrap();
        let fields = Unsigned {
            replacement: &r.replacement,
            inventory_digest: &request.inventory_digest,
            inventory_entry: &r.inventory_entry,
            destination_service_id: &home,
            census_commitment: &census_commitment,
            nonce_base64url: &request.nonce_base64url,
            delivery_challenge_base64url: &delivery_challenge_base64url,
            verification_method: &method,
            attested_at: at,
            expires_at: expires,
        };
        let bytes = Authorization::signing_bytes_for(&fields).unwrap();
        let signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
            method.as_str(),
            &key.sign(&bytes).to_bytes(),
        )
        .unwrap()
        .signature;
        Ok(Source {
            predecessor_authorization_event_refs: r.predecessor_authorization_event_refs.clone(),
            superseded_endpoints: r.superseded_endpoints.clone(),
            attestation: Authorization {
                replacement: r.replacement.clone(),
                inventory_digest: request.inventory_digest.clone(),
                inventory_entry: r.inventory_entry.clone(),
                destination_service_id: home.clone(),
                census_commitment,
                nonce_base64url: request.nonce_base64url.clone(),
                delivery_challenge_base64url: delivery_challenge_base64url.clone(),
                verification_method: method.clone(),
                attested_at: at,
                expires_at: expires,
                signature,
            },
            origin_resolution: history.clone(),
        })
    };
    assert!(matches!(
        store
            .reserve_recovery_scope_cleanup(Human(&reader), &request, Some(&issue))
            .await
            .unwrap(),
        Admission::Reserved(_)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let Admission::Issued(first) = store
        .reserve_recovery_scope_cleanup(Human(&reader), &request, Some(&issue))
        .await
        .unwrap()
    else {
        panic!("no source")
    };
    let Admission::Issued(retry) = store
        .reserve_recovery_scope_cleanup(Human(&reader), &request, Some(&issue))
        .await
        .unwrap()
    else {
        panic!("no retry")
    };
    assert_eq!(first, retry);
    assert!(!first.superseded_endpoints.is_empty());
    assert!(first.superseded_endpoints.iter().all(|old| {
        old.authorization_event_ref != first.attestation.replacement.authorization_event_ref
    }));
    // Each attempt resolves the current destination through the issuer.
    // Only the first signed source may be returned for an unchanged destination.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let signer = |bytes: &[u8]| key.sign(bytes).to_bytes();
    let governor = RecoveryScopeCleanupGovernor {
        service: &home,
        generation: persistence
            .authority_commits()
            .current_authority(
                request
                    .effective_scope
                    .require_realm_id()
                    .expect("Realm fixture"),
            )
            .await
            .unwrap()
            .unwrap()
            .generation,
        method: &method,
        resolution: &history,
        assertion_expires_at: arkret_canonical::Timestamp::now()
            + jiff::SignedDuration::from_secs(240),
        sign: &signer,
    };
    for source in [&first, &retry] {
        let error = store
            .reconcile_peer_recovery_scope(
                &arkret_models_kernel::content_history::ContentRecoveryScopeCleanupSource::Inline(
                    source.as_ref().clone(),
                ),
                &home,
                &governor,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(ConflictCode::FailedPrecondition),
            "{error}"
        );
    }
}

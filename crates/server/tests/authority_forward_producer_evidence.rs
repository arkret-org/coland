//! `authority_forward` producer device evidence (device-lifecycle §8.2.2) on
//! real Stations over PostgreSQL, following
//! `ak.vector.federation.authority_forward_producer_device_evidence.v1`.
//!
//! The governance Station runs its whole check sequence through the same
//! admission function its peer ingress calls, with the service clock instant
//! passed explicitly. The forwarding Station signs and retains evidence from
//! an accepted PCR genesis.

use arkret_canonical::Timestamp;
use arkret_models_crypto::EndpointLivenessAttestation;
use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
use arkret_models_identity::{
    AccountDeviceEventAuthorization, AuthenticatedServiceResolution,
    ForwardAccountDeviceSignerEvidence,
};
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, MlsGroupStateMaterial, PeerAuthorityForwardEventRequestBody,
};
use arkret_signatures::webvh::{
    ServiceRegistrationInceptionInput, prepare_service_registration_inception,
};
use arkret_wire::{
    AccountId, AuthorityCommitStatus, AuthoritySubmitResponseBody, Base64UrlString, DeviceId, Did,
    DidCoreId, DidUrl, EndpointAuthBundleEntry, EndpointCapabilityCert, EndpointSubject, Event,
    EventAdmissionSubmission, EventId, EventKind, Hash, NonEmptyString, RealmId, ScopeRef,
    ServiceKind,
};
use coland_http::state::AppState;
use coland_services::ServiceError;
use coland_services::authority_commit::AuthenticatedPeerContext;
use coland_storage::CurrentRealmAuthority;
use coland_storage_postgres::test_fixtures::historical_human;
use coland_test_support::AppStateTestExt as _;
use coland_test_support::device_authorization_history::{
    DeviceHistoryFixture, DeviceHistoryFixtureOptions, sign_event,
};
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use ed25519_dalek::{Signer as _, SigningKey};
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

const ANCHOR_DEVICE: &str = "ak:device:0196419b-0000-7000-8000-00000000f0a0";
const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-00000000f0a1";
const OTHER_DEVICE: &str = "ak:device:0196419b-0000-7000-8000-00000000f0a2";
const ANCHOR_SEED: [u8; 32] = [0x50; 32];
const DEVICE_SEED: [u8; 32] = [0x51; 32];

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn now() -> Timestamp {
    arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap()
}

/// A registered Station that is *not* the governance Station: its WebVH
/// inception and the key its attestations are signed with.
struct Station {
    service_id: DidCoreId,
    method: DidUrl,
    signing_key: SigningKey,
    log_entry: serde_json::Value,
    registered_at: Timestamp,
    holder: DeviceHistoryFixture,
}

impl Station {
    fn new(seed: u8, host: &str, registered_at: Timestamp) -> Self {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let registration = ServiceRegistrationKey::new(
            ServiceKind::Station,
            CanonicalServiceUrl::new(format!("https://{host}/")).unwrap(),
        )
        .unwrap();
        let inception = prepare_service_registration_inception(
            &mut rng,
            &ServiceRegistrationInceptionInput {
                provider_endpoint: &"https://identity.example/".parse().unwrap(),
                registration_key: &registration,
                also_known_as: &[],
                version_created_at: registered_at,
                did_key_fragment: None,
            },
        )
        .unwrap();
        let did = Did::new(inception.did.clone()).unwrap();
        let anchor_issued_at = registered_at - SignedDuration::from_hours(30 * 24);
        let holder = DeviceHistoryFixture::new_with(
            did.clone(),
            DeviceHistoryFixtureOptions {
                local_id: format!("forwarded-alice-{seed:02x}"),
                founding_device_id: DeviceId::new(ANCHOR_DEVICE).unwrap(),
                founding_device_signing_seed: ANCHOR_SEED,
                created_at: anchor_issued_at,
                founding_not_before: anchor_issued_at,
                ..Default::default()
            },
        );
        Self {
            service_id: arkret_wire::project_did_to_core_id(&did).unwrap(),
            method: DidUrl::new(inception.did_key_id.clone()).unwrap(),
            signing_key: SigningKey::from_bytes(&inception.did_key_seed),
            log_entry: inception.log_entry.clone(),
            registered_at,
            holder,
        }
    }

    fn resolution(&self, at: Timestamp) -> AuthenticatedServiceResolution {
        arkret_identity::build_authenticated_webvh_service_resolution(
            self.service_id.clone(),
            "station".into(),
            serde_json::from_value(self.log_entry["state"].clone()).unwrap(),
            vec![self.log_entry.clone()],
            vec![],
            at,
        )
        .unwrap()
    }

    fn account(&self) -> AccountId {
        self.holder.account.clone()
    }

    fn principal_did(&self) -> &str {
        self.holder.did.as_str()
    }

    fn anchor_issued_at(&self) -> Timestamp {
        self.registered_at - SignedDuration::from_hours(30 * 24)
    }

    fn bundle_for(
        &self,
        device: &str,
        device_seed: [u8; 32],
        not_before: Timestamp,
        expires_at: Timestamp,
    ) -> EndpointAuthBundleEntry {
        let mut entry = self.holder.founding_endpoint();
        let anchor_hpke_key = entry.bundle.generation_entries[0]
            .certificate
            .anchor_hpke_key
            .clone();
        let signing_key = Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&device_seed)
                .verifying_key()
                .as_bytes(),
        ))
        .unwrap();
        let placeholder_sig =
            Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64])).unwrap();
        let mut leaf = EndpointCapabilityCert {
            account_id: self.holder.account.clone(),
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: DeviceId::new(ANCHOR_DEVICE).unwrap(),
            endpoint_subject: EndpointSubject::HumanDevice {
                device_id: DeviceId::new(device).unwrap(),
                signing_key,
                hpke_key: anchor_hpke_key,
                algorithms: vec![
                    "Ed25519".to_owned(),
                    "HPKE-X25519-HKDF-SHA256-AES128GCM".to_owned(),
                ],
            },
            candidate_issued_at: not_before,
            not_before,
            expires_at,
            candidate_pop_signature: placeholder_sig.clone(),
            issuer_signature: placeholder_sig,
        };
        leaf.candidate_pop_signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
            &arkret_signatures::endpoint_auth::capability_candidate_pop_input(&leaf).unwrap(),
            &device_seed,
        )
        .unwrap();
        arkret_signatures::endpoint_auth::countersign_endpoint_capability(&mut leaf, &ANCHOR_SEED)
            .unwrap();
        entry.bundle.capability_certificates = vec![leaf];
        entry.endpoint_bundle_ref = entry.bundle.content_ref().unwrap();
        entry
    }
}

#[derive(Clone)]
struct FixtureForwardCore {
    bundle: EndpointAuthBundleEntry,
    device_authorize_event_id: EventId,
    attested_at: Timestamp,
    expires_at: Timestamp,
    owner_transfer_acceptance_intent_digest: Option<Hash>,
    event_authorization: AccountDeviceEventAuthorization,
}

/// The liveness inputs and bundle a healthy forwarding Station signs at `now`.
fn core(station: &Station, now: Timestamp) -> FixtureForwardCore {
    let attested_at = now - SignedDuration::from_secs(15);
    let cert_expires_at = now + SignedDuration::from_hours(30 * 24);
    let bundle = station.bundle_for(
        DEVICE,
        DEVICE_SEED,
        station.anchor_issued_at(),
        cert_expires_at,
    );
    let auth_event_id =
        EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e").unwrap();
    FixtureForwardCore {
        bundle,
        device_authorize_event_id: auth_event_id.clone(),
        attested_at,
        expires_at: attested_at + SignedDuration::from_secs(30),
        owner_transfer_acceptance_intent_digest: None,
        // Signed source coordinates are negative-test claims, not an accepted
        // PCR fixture. The production Origin regression below uses real PCR rows.
        event_authorization: AccountDeviceEventAuthorization {
            event_id: auth_event_id.clone(),
            verification_method: DidUrl::new(format!("{}#{DEVICE}", station.principal_did()))
                .unwrap(),
            destination_service_id: station.service_id.clone(),
            forward_body_digest: Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            authorization_ref: arkret_wire::CommittedEventRef {
                event_id: auth_event_id,
                commit_id: arkret_wire::StreamCommitId::from_digest([0x31; 32]),
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [0x32; 32],
                    )),
                },
                stream_position: 1,
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::from_digest([0x31; 32]),
                stream_position: 1,
            },
            governance_generation: 0,
            accepted_at: now - SignedDuration::from_hours(24),
        },
    }
}

/// Sign any attestation directly with any Station key, bypassing local issuance
/// clamps the way a buggy or compromised origin could, so the governance
/// Station's checks are exercised independently.
fn sign_raw(
    core: &FixtureForwardCore,
    method: &DidUrl,
    key: &SigningKey,
) -> EndpointLivenessAttestation {
    let mut attestation = EndpointLivenessAttestation {
        endpoint_bundle_ref: core.bundle.endpoint_bundle_ref.clone(),
        device_authorize_event_id: core.device_authorize_event_id.clone(),
        attested_at: core.attested_at,
        expires_at: core.expires_at,
        owner_transfer_acceptance_intent_digest: core
            .owner_transfer_acceptance_intent_digest
            .clone(),
        verification_method: method.clone(),
        signature: Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64])).unwrap(),
    };
    let sig = key.sign(&attestation.signing_bytes().unwrap());
    attestation.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes())).unwrap();
    attestation
}

type FixtureEvidence = (
    EndpointAuthBundleEntry,
    ForwardAccountDeviceSignerEvidence,
    AuthenticatedServiceResolution,
);
fn evidence(
    station: &Station,
    core: FixtureForwardCore,
    resolved_at: Timestamp,
) -> FixtureEvidence {
    let attestation = sign_raw(&core, &station.method, &station.signing_key);
    (
        core.bundle,
        ForwardAccountDeviceSignerEvidence {
            endpoint_liveness_attestation: attestation,
            event_authorization: core.event_authorization,
        },
        station.resolution(resolved_at),
    )
}

/// A Control Event (`ak.realm.profile`) produced on `station` by the human
/// device named by `fragment`.
fn producer_event(
    station: &Station,
    realm_id: &RealmId,
    fragment: &str,
    created_at: Timestamp,
    name: &str,
) -> Event {
    let account = station.account();
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::RealmProfile.as_str(),
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        account.principal_id,
        account.station_id,
        arkret_models_kernel::events_payloads::realm::RealmProfilePayload::new(
            None,
            arkret_models_kernel::events_payloads::realm::RealmProfile::new(name).unwrap(),
        )
        .to_value()
        .unwrap(),
        created_at,
    )
    .unwrap();
    sign_event(
        event,
        DidUrl::new(format!("{}#{fragment}", station.principal_did())).unwrap(),
        DEVICE_SEED,
    )
}

fn forward(
    event: Event,
    evidence: Option<FixtureEvidence>,
    destination: &DidCoreId,
    signers: &[&Station],
) -> PeerAuthorityForwardEventRequestBody {
    forward_with_material(event, evidence, destination, signers, None)
}

fn forward_with_material(
    event: Event,
    evidence: Option<FixtureEvidence>,
    destination: &DidCoreId,
    signers: &[&Station],
    material: Option<MlsGroupStateMaterial>,
) -> PeerAuthorityForwardEventRequestBody {
    let mut request = PeerAuthorityForwardEventRequestBody {
        session_anchor_at: None,
        endpoint_auth_bundles: Vec::new(),
        branch: AuthorityForwardBranch::AuthorityForward,
        event_submission: EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: material,
        producer_service_resolution: None,
        producer_device_evidence: None,
        producer_agent_evidence: None,
        successor_device_evidence: None,
    };
    if let Some((bundle, mut evidence, resolution)) = evidence {
        request.endpoint_auth_bundles = vec![bundle.clone()];
        request.producer_service_resolution = Some(resolution);
        let method = evidence
            .endpoint_liveness_attestation
            .verification_method
            .clone();
        let signer = signers
            .iter()
            .find(|station| station.method == method)
            .expect("actual fixture signing key");
        evidence.event_authorization.event_id = event.event_id.clone();
        evidence.event_authorization.verification_method = event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone();
        evidence.event_authorization.destination_service_id = destination.clone();
        evidence.event_authorization.forward_body_digest =
            arkret_models_kernel::authority_commit::authority_forward_body_digest(&request)
                .unwrap();
        let rebuilt = FixtureForwardCore {
            bundle,
            device_authorize_event_id: evidence
                .endpoint_liveness_attestation
                .device_authorize_event_id
                .clone(),
            attested_at: evidence.endpoint_liveness_attestation.attested_at,
            expires_at: evidence.endpoint_liveness_attestation.expires_at,
            owner_transfer_acceptance_intent_digest: evidence
                .endpoint_liveness_attestation
                .owner_transfer_acceptance_intent_digest
                .clone(),
            event_authorization: evidence.event_authorization.clone(),
        };
        evidence.endpoint_liveness_attestation = sign_raw(&rebuilt, &method, &signer.signing_key);
        request.producer_device_evidence = Some(evidence);
    }
    request
}

fn peer(source: &DidCoreId) -> AuthenticatedPeerContext {
    AuthenticatedPeerContext {
        source_service_id: source.clone(),
        replay_receipt: None,
    }
}

/// The vector names a diagnostic reason or a base code. This admission API
/// returns ServiceError before HTTP rendering, so pin both the registered
/// category and the failing check when several reasons share a category.
fn assert_refusal(
    name: &str,
    result: Result<AuthoritySubmitResponseBody, ServiceError>,
    selector: &str,
    check: Option<&str>,
) {
    let (expected, ..) = arkret_wire::problem_projection(selector).expect("registered outcome");
    let error = result.expect_err("the forward must be refused");
    let actual = match &error {
        ServiceError::SchemaViolation(_) => arkret_wire::ErrorCode::SchemaViolation,
        ServiceError::Conflict(detail) => detail
            .split_once(": ")
            .and_then(|(code, _)| arkret_wire::ErrorCode::from_wire(code))
            .unwrap_or_else(|| panic!("unregistered refusal for {name}: {error:?}")),
        _ => panic!("unexpected refusal for {name}: {error:?}"),
    };
    assert_eq!(actual, expected, "variant {name}: {error:?}");
    if let Some(check) = check {
        assert!(error.detail().contains(check), "variant {name}: {error:?}");
    }
}

/// A governance Station over its own leased database, governing one Realm.
async fn governance_station() -> (AppState, RealmId) {
    let state =
        coland_test_support::app_state_with_postgres_governance(coland_test_support::app_config());
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(uuid::Uuid::now_v7().as_bytes()),
    ));
    state
        .test_persistence()
        .authority_commits()
        .install_genesis_authority(&CurrentRealmAuthority {
            realm_id: realm_id.clone(),
            generation: 0,
            service_id: state.service_core_id(),
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                realm_id.event_id(),
            ),
            last_handoff_ref: None,
        })
        .await
        .unwrap();
    (state, realm_id)
}

async fn assert_nothing_written(state: &AppState, event: &Event) {
    let store = state.test_persistence();
    assert!(
        store
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .authority_commits()
            .queued_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn governance_station_refuses_every_evidence_negative_with_zero_writes() {
    runtime().block_on(async {
        let (state, realm_id) = governance_station().await;
        let at = now();
        let a = Station::new(0x61, "forwarder.example", at - SignedDuration::from_hours(1));
        let c = Station::new(0x62, "elsewhere.example", at - SignedDuration::from_hours(1));
        let created_at = at - SignedDuration::from_secs(60);
        let human = |name: &str| producer_event(&a, &realm_id, DEVICE, created_at, name);
        let source = peer(&a.service_id);

        type RejectionCase<'a> = (
            &'a str,
            Event,
            Option<FixtureEvidence>,
            AuthenticatedPeerContext,
            Timestamp,
            &'a str,
        );
        let cases: Vec<RejectionCase<'_>> = vec![
            (
                "human_producer_without_evidence",
                human("no evidence"),
                None,
                source.clone(),
                at,
                "schema_violation",
            ),
            (
                "service_producer_carries_evidence",
                {
                    let mut service = human("service");
                    service.actor_id = arkret_wire::ActorId::service(a.service_id.clone());
                    sign_event(service, a.method.clone(), a.signing_key.to_bytes())
                },
                Some(evidence(&a, core(&a, at), at)),
                source.clone(),
                at,
                "schema_violation",
            ),
            (
                "source_station_differs_from_attested_account_station",
                human("wrong source"),
                Some(evidence(&a, core(&a, at), at)),
                peer(&c.service_id),
                at,
                "signature_invalid",
            ),
            (
                "attestation_signed_by_non_account_station_key",
                human("foreign key"),
                Some({
                    let foreign_core = core(&a, at);
                    let attestation = sign_raw(&foreign_core, &c.method, &c.signing_key);
                    (
                        foreign_core.bundle,
                        ForwardAccountDeviceSignerEvidence {
                            endpoint_liveness_attestation: attestation,
                            event_authorization: foreign_core.event_authorization,
                        },
                        a.resolution(at),
                    )
                }),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "service_history_lacks_method_at_attested_at",
                human("before registration"),
                Some({
                    let before_reg = a.registered_at - SignedDuration::from_mins(10);
                    evidence(
                        &a,
                        FixtureForwardCore {
                            attested_at: before_reg,
                            expires_at: before_reg + SignedDuration::from_secs(30),
                            ..core(&a, at)
                        },
                        at,
                    )
                }),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "proof_fragment_differs_from_attested_device",
                human("other device"),
                Some(evidence(
                    &a,
                    FixtureForwardCore {
                        bundle: a.bundle_for(
                            OTHER_DEVICE,
                            DEVICE_SEED,
                            a.anchor_issued_at(),
                            at + SignedDuration::from_hours(30 * 24),
                        ),
                        ..core(&a, at)
                    },
                    at,
                )),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "attested_key_does_not_verify_producer_proof",
                human("other key"),
                Some(evidence(
                    &a,
                    FixtureForwardCore {
                        bundle: a.bundle_for(
                            DEVICE,
                            [0x52; 32],
                            a.anchor_issued_at(),
                            at + SignedDuration::from_hours(30 * 24),
                        ),
                        ..core(&a, at)
                    },
                    at,
                )),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "evidence_expired",
                human("expired"),
                Some(evidence(&a, core(&a, at), at)),
                source.clone(),
                core(&a, at).expires_at,
                "device_unauthorized",
            ),
            (
                "authorization_window_not_yet_valid",
                human("not yet"),
                Some(evidence(
                    &a,
                    FixtureForwardCore {
                        bundle: a.bundle_for(
                            DEVICE,
                            DEVICE_SEED,
                            created_at + SignedDuration::from_secs(1),
                            at + SignedDuration::from_hours(30 * 24),
                        ),
                        ..core(&a, at)
                    },
                    at,
                )),
                source.clone(),
                at,
                "device_unauthorized",
            ),
            (
                "authorization_window_expired_before_now",
                human("window over"),
                Some({
                    let window_end = at - SignedDuration::from_secs(1);
                    let attested_at = at - SignedDuration::from_secs(25);
                    evidence(
                        &a,
                        FixtureForwardCore {
                            bundle: a.bundle_for(
                                DEVICE,
                                DEVICE_SEED,
                                a.anchor_issued_at(),
                                window_end,
                            ),
                            attested_at,
                            expires_at: window_end,
                            ..core(&a, at)
                        },
                        at,
                    )
                }),
                source.clone(),
                at,
                "device_unauthorized",
            ),
            (
                "liveness_ttl_exceeds_30s",
                human("over 30s ttl"),
                Some({
                    let base = core(&a, at);
                    evidence(
                        &a,
                        FixtureForwardCore {
                            expires_at: base.attested_at + SignedDuration::from_secs(31),
                            ..base
                        },
                        at,
                    )
                }),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "liveness_expires_at_exceeds_min_chain_cert_expires_at",
                human("exceeds cert ceiling"),
                Some({
                    let base = core(&a, at);
                    let earlier_cap = base.attested_at + SignedDuration::from_secs(20);
                    evidence(
                        &a,
                        FixtureForwardCore {
                            bundle: a.bundle_for(
                                DEVICE,
                                DEVICE_SEED,
                                a.anchor_issued_at(),
                                earlier_cap,
                            ),
                            expires_at: base.attested_at + SignedDuration::from_secs(30),
                            ..base
                        },
                        at,
                    )
                }),
                source.clone(),
                at,
                "signature_invalid",
            ),
            (
                "forward_forbids_owner_transfer_acceptance_intent_digest",
                human("owner transfer digest forbidden on forward"),
                Some(evidence(
                    &a,
                    FixtureForwardCore {
                        owner_transfer_acceptance_intent_digest: Some(
                            Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
                        ),
                        ..core(&a, at)
                    },
                    at,
                )),
                source.clone(),
                at,
                "schema_violation",
            ),
        ];
        for (name, event, carried, peer, instant, expected) in cases {
            let result = coland_http::test_admit_authority_forward(
                &state,
                &peer,
                forward(event.clone(), carried, &state.service_core_id(), &[&a, &c]),
                instant,
            )
            .await;
            let check = match name {
                "human_producer_without_evidence" => Some("requires producer_device_evidence"),
                "service_producer_carries_evidence" => Some("producer_device_evidence is forbidden"),
                // The liveness TTL cannot extend past the certificate. A
                // certificate already expired at admission fails freshness first.
                "evidence_expired" | "authorization_window_expired_before_now" => {
                    Some("producer device liveness attestation is outside the admission clock window")
                }
                "authorization_window_not_yet_valid" => {
                    Some("device authorization window does not cover the Event created_at")
                }
                "liveness_ttl_exceeds_30s" => Some("0 < expires_at - attested_at <= 30000ms"),
                "liveness_expires_at_exceeds_min_chain_cert_expires_at" => {
                    Some("expires_at exceeds min_chain_cert_expires_at")
                }
                "forward_forbids_owner_transfer_acceptance_intent_digest" => {
                    Some("forbids owner_transfer_acceptance_intent_digest")
                }
                _ => None,
            };
            assert_refusal(name, result, expected, check);
            assert_nothing_written(&state, &event).await;
        }

        // Valid fresh evidence passes every §8.2.2 check; the Event then
        // reaches ordinary admission. This fixture installed only Station
        // tenure, so the missing durable Realm authority root refuses it.
        let valid = human("valid");
        let result = coland_http::test_admit_authority_forward(
            &state,
            &source,
            forward(valid.clone(), Some(evidence(&a, core(&a, at), at)), &state.service_core_id(), &[&a, &c]),
            at,
        )
        .await;
        assert!(
            matches!(&result, Err(ServiceError::Conflict(detail)) if detail == "failed_precondition: the Realm has no authority root at this cut"),
            "valid producer evidence reaches Realm authorization: {result:?}"
        );
        assert_nothing_written(&state, &valid).await;
    });
}

#[test]
fn exact_replay_returns_the_original_outcome_before_evidence_freshness() {
    runtime().block_on(async {
        let (state, pool) =
            coland_test_support::app_state_with_pool(coland_test_support::app_config());
        let fixture = historical_human::HumanFixture::new(&pool, state.service_did()).await;
        fixture.admit(&pool).await;
        let accepted = fixture.unit.transactions.last().unwrap();
        let event = accepted.event.clone();
        let commit = accepted.commit.clone();
        let at = commit.committed_at;
        let a = Station::new(0x63, "replayer.example", at - SignedDuration::from_hours(1));
        let store = state.test_persistence();
        let stream_ref = commit.stream_ref.clone();
        let original = AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Duplicate,
            commit: commit.clone(),
        };

        // The original Event/Commit are a real atomic PG bootstrap acceptance.
        // Replay is checked before evidence or current-source admission; the
        // attached signed negative-test claim is deliberately not a new
        // authorizing source for this already accepted Event.
        let late = at + SignedDuration::from_hours(1);
        let replay = coland_http::test_admit_authority_forward(
            &state,
            &peer(&a.service_id),
            forward(
                event.clone(),
                Some(evidence(&a, core(&a, at), at)),
                &state.service_core_id(),
                &[&a],
            ),
            late,
        )
        .await
        .unwrap();
        assert_eq!(replay, original);

        // A new attempt with freshly signed evidence gets the same outcome.
        let fresh = coland_http::test_admit_authority_forward(
            &state,
            &peer(&a.service_id),
            forward(
                event.clone(),
                Some(evidence(&a, core(&a, late), late)),
                &state.service_core_id(),
                &[&a],
            ),
            late,
        )
        .await
        .unwrap();
        assert_eq!(fresh, original);
        let head = store
            .authority_commits()
            .stream_head(&stream_ref)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.commit_id, commit.commit_id, "no second StreamCommit");
    });
}

#[test]
fn forwarding_station_signs_fresh_retained_evidence_the_governance_station_verifies() {
    runtime().block_on(async {
        let forwarder = coland_test_support::app_state_with_postgres_governance(
            coland_test_support::app_config(),
        );
        let fixture = PcrGenesisFixture::new(forwarder.service_did());
        fixture.register_private_owner(forwarder.test_persistence().as_ref()).await.unwrap();
        fixture
            .admit_into(coland_test_support::AppStateTestExt::test_persistence(&forwarder).as_ref())
            .await
            .expect("accepted PCR genesis");
        let account = fixture.history.account.clone();
        let device = fixture.history.founding_device_id.clone();
        let (governance, realm_id) = governance_station().await;
        let signed = |name: &str, method: DidUrl| {
            let event = arkret_wire::test_support::raw_event_at(
                EventKind::RealmProfile.as_str(),
                ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
                account.principal_id.clone(),
                account.station_id.clone(),
                arkret_models_kernel::events_payloads::realm::RealmProfilePayload::new(
                    None,
                    arkret_models_kernel::events_payloads::realm::RealmProfile::new(name).unwrap(),
                )
                .to_value()
                .unwrap(),
                now() - SignedDuration::from_secs(1),
            )
            .unwrap();
            sign_event(event, method, fixture.history.founding_device_signing_seed)
        };
        let event = signed(
            "forwarded Control Event",
            fixture.history.device_verification_method.clone(),
        );

        // Every forwarding attempt signs its own evidence and retains the
        // complete object and ref before anything could be sent.
        let first_request = coland_http::test_fresh_producer_forward_request(&forwarder, &event, &governance.service_core_id())
            .await.unwrap();
let first=first_request.producer_device_evidence.as_ref().expect("a human-device producer carries evidence");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let second_request = coland_http::test_fresh_producer_forward_request(&forwarder, &event, &governance.service_core_id())
            .await.unwrap();
let second=second_request.producer_device_evidence.as_ref().expect("a human-device producer carries evidence");
        assert!(
            second.endpoint_liveness_attestation.attested_at
                > first.endpoint_liveness_attestation.attested_at
        );
        for (issued,table) in [(first,&first_request.producer_service_resolution),(second,&second_request.producer_service_resolution)] {
            let reference = coland_storage::forwarded_producer_device_evidence_ref(issued,table).unwrap();
            let retained = forwarder
                .test_persistence()
                .account_device_signer_evidence()
                .get_forward(&account, &device, &reference)
                .await
                .unwrap()
                .expect("forwarded evidence is retained before sending");
            assert_eq!(&retained, issued);
        }

        // The governance Station accepts exactly that evidence from the
        // producer's Station: every §8.2.2 check passes and the Event reaches
        // ordinary admission. Its deliberately incomplete Realm cut has no
        // authority root; it must still refuse the write after verifying proof.
        let result = coland_http::test_admit_authority_forward(
            &governance,
            &peer(&account.station_id),
            second_request,
            now(),
        )
        .await;
        assert!(
            matches!(&result, Err(ServiceError::Conflict(detail)) if detail == "failed_precondition: the Realm has no authority root at this cut"),
            "valid producer evidence reaches Realm authorization: {result:?}"
        );
        assert_nothing_written(&governance, &event).await;

        // A non-device producer method carries no evidence at all.
        let service_signed = signed(
            "non-device producer",
            DidUrl::new(format!("{}#key-1", fixture.history.did)).unwrap(),
        );
        assert!(
            coland_http::test_fresh_producer_device_evidence(&forwarder, &service_signed, &governance.service_core_id())
                .await
                .unwrap()
                .is_none()
        );

        // A device the forwarding Station has no PCR material for is not
        // forwarded: the Station cannot obtain its evidence.
        let unknown = signed(
            "unknown device",
            DidUrl::new(format!("{}#{OTHER_DEVICE}", fixture.history.did)).unwrap(),
        );
        let refused = coland_http::test_fresh_producer_device_evidence(&forwarder, &unknown, &governance.service_core_id())
            .await
            .unwrap_err();
        assert_eq!(
            refused.conflict_code(),
            Some(coland_storage::ConflictCode::TemporarilyUnavailable),
            "{refused:?}"
        );

    });
}

#[test]
fn forwarding_device_refusal_precedes_the_local_queue_write() {
    runtime().block_on(async {
        let forwarder = coland_test_support::app_state_with_postgres_governance(
            coland_test_support::app_config(),
        );
        let fixture = PcrGenesisFixture::new(forwarder.service_did());
        fixture
            .register_private_owner(forwarder.test_persistence().as_ref())
            .await
            .unwrap();
        fixture
            .admit_into(coland_test_support::AppStateTestExt::test_persistence(&forwarder).as_ref())
            .await
            .expect("accepted PCR genesis");
        let realm_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(uuid::Uuid::now_v7().as_bytes()),
        ));
        let event = arkret_wire::test_support::raw_event_at(
            EventKind::RealmProfile.as_str(),
            ScopeRef::Realm { realm_id },
            fixture.history.account.principal_id.clone(),
            fixture.history.account.station_id.clone(),
            arkret_models_kernel::events_payloads::realm::RealmProfilePayload::new(
                None,
                arkret_models_kernel::events_payloads::realm::RealmProfile::new(
                    "unknown device forward",
                )
                .unwrap(),
            )
            .to_value()
            .unwrap(),
            now() - SignedDuration::from_secs(1),
        )
        .unwrap();
        let event = sign_event(
            event,
            DidUrl::new(format!("{}#{OTHER_DEVICE}", fixture.history.did)).unwrap(),
            fixture.history.founding_device_signing_seed,
        );

        // The route-level forwarding function must run the PCR device gate
        // before it queues the Event. This unknown generation exercises the
        // same preflight boundary used by revoked and fenced devices.
        let refused = coland_http::test_forward_self_event(
            &forwarder,
            &DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
            EventAdmissionSubmission::new(event.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(
            refused.conflict_code(),
            Some(coland_storage::ConflictCode::TemporarilyUnavailable),
            "{refused:?}"
        );
        assert_nothing_written(&forwarder, &event).await;
    });
}

/// An `ak.mls.genesis` of the Realm scope produced on `station` by its human
/// device, naming the two Blobs by their content addresses.
fn genesis_event(
    station: &Station,
    realm_id: &RealmId,
    created_at: Timestamp,
    group_info: &[u8],
    tree: &[u8],
) -> Event {
    let account = station.account();
    let blob_ref_for = |bytes: &[u8]| {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::MlsGenesis.as_str(),
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        account.principal_id,
        account.station_id,
        serde_json::json!({
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref": blob_ref_for(group_info),
            "ratchet_tree_ref": blob_ref_for(tree),
            // Complete signed endpoint shape for negative Blob vectors; this
            // does not claim a successful PCR/MLS source admission.
            "creator_leaf_authority": arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(SigningKey::from_bytes(&DEVICE_SEED).verifying_key().as_bytes())).unwrap(),
                endpoint: arkret_wire::EndpointId::Device { device_id: DeviceId::new(DEVICE).unwrap() },
                authorization_event_ref: core(station, created_at).device_authorize_event_id,
            },
            "governance_binding": arkret_models_crypto::MlsGovernanceBindingPayload::realm(
                realm_id.clone(),
                None,
                0,
                0,
                0,
            )
            .unwrap(),
        }),
        created_at,
    )
    .unwrap();
    sign_event(
        event,
        DidUrl::new(format!("{}#{DEVICE}", station.principal_did())).unwrap(),
        DEVICE_SEED,
    )
}

/// encryption-and-audit.md §5.1.2 and
/// `ak.vector.federation.authority_forward_genesis_material.v1`: the governance
/// Station checks the carried Genesis material before any write -- a Genesis
/// without it or another kind with it is `schema_violation`, bytes that do
/// not address the Genesis refs are `digest_mismatch`, and addressed bytes
/// that are no RFC 9420 epoch-0 public state are `schema_violation` -- and
/// stores neither the Event nor a Blob.
#[test]
fn forwarded_mls_public_material_is_checked_before_any_write() {
    runtime().block_on(async {
        let (state, realm_id) = governance_station().await;
        let at = now();
        let a = Station::new(
            0x64,
            "genesis-forwarder.example",
            at - SignedDuration::from_hours(1),
        );
        let created_at = at - SignedDuration::from_secs(60);
        let source = peer(&a.service_id);
        let group_info = b"forwarded GroupInfo".to_vec();
        let tree = b"forwarded ratchet tree".to_vec();
        let genesis = genesis_event(&a, &realm_id, created_at, &group_info, &tree);
        arkret_event_draft::validate_event_for_submit(&genesis)
            .expect("the signed Genesis must reach public material validation");
        let with_material = |event: &Event, group_info: &[u8], tree: &[u8]| {
            forward_with_material(
                event.clone(),
                Some(evidence(&a, core(&a, at), at)),
                &state.service_core_id(),
                &[&a],
                Some(MlsGroupStateMaterial::from_bytes(group_info, tree)),
            )
        };
        let profile = producer_event(&a, &realm_id, DEVICE, created_at, "no material here");
        let cases = [
            (
                "genesis_without_material",
                genesis.clone(),
                forward(
                    genesis.clone(),
                    Some(evidence(&a, core(&a, at), at)),
                    &state.service_core_id(),
                    &[&a],
                ),
                "schema_violation",
                "authority_forward of ak.mls.genesis requires mls_group_state_material",
            ),
            (
                "other_kind_with_material",
                profile.clone(),
                with_material(&profile, &group_info, &tree),
                "schema_violation",
                "mls_group_state_material is forbidden unless the Event is ak.mls.genesis",
            ),
            (
                "material_does_not_address_the_refs",
                genesis.clone(),
                with_material(&genesis, &group_info, b"another ratchet tree"),
                "digest_mismatch",
                "MLS publication differs from original signed Blob ref",
            ),
            (
                "addressed_material_is_no_public_group_state",
                genesis.clone(),
                with_material(&genesis, &group_info, &tree),
                "schema_violation",
                "MLS Genesis public state is invalid",
            ),
        ];
        for (name, event, request, expected, check) in cases {
            let result =
                coland_http::test_admit_authority_forward(&state, &source, request, at).await;
            assert_refusal(name, result, expected, Some(check));
            assert_nothing_written(&state, &event).await;
        }
        for bytes in [
            group_info.as_slice(),
            tree.as_slice(),
            b"another ratchet tree",
        ] {
            let blob_ref = {
                let mut token = [0_u8; 33];
                token[0] = 1;
                token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
                arkret_identifiers::encode_digest_token("ak:blob:", token)
            };
            assert!(
                state
                    .test_persistence()
                    .blobs()
                    .get(&blob_ref)
                    .await
                    .unwrap()
                    .is_none(),
                "a refused Genesis stores no Blob"
            );
        }
    });
}

async fn agent_origin_cut(pool: &coland_storage_postgres::PgPool) -> serde_json::Value {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Cut {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    let mut connection = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT jsonb_build_object(\
         'evidence',(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)),'[]') FROM agent_origin_forward_evidence t),\
         'events',(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)),'[]') FROM canonical_events t),\
         'commits',(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)),'[]') FROM stream_commits t)\
         ) AS value",
    )
    .get_result::<Cut>(&mut *connection)
    .await
    .unwrap()
    .value
}

async fn serve_controller_gate_stub(
    listener: tokio::net::TcpListener,
    expected_token: &'static str,
    status_override: Option<u16>,
    wrong_binding: bool,
    station_did: Did,
    station_id: DidCoreId,
    aa_key: SigningKey,
) {
    use arkret_models_identity::agent_signer_evidence::{
        AgentAttestationProof, ControllerAccountGateAttestation,
        ControllerAccountGateAttestationIssueResponseBody, ControllerAccountGateBasis,
        ControllerAccountGateIssuanceInput, ControllerAccountStatus,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (mut stream, _) = listener.accept().await.unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    let header_end = loop {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() < 16384);
        if let Some(position) = bytes.windows(4).position(|value| value == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    assert!(headers.starts_with("POST /_coauth/internal/controller-gate-attestations HTTP/1.1"));
    let header = |name: &str| {
        headers
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.trim().to_owned())
            })
            .unwrap()
    };
    let length: usize = header("content-length").parse().unwrap();
    assert!(length < 8192);
    while bytes.len() < header_end + length {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&buffer[..count]);
    }
    let body = String::from_utf8(bytes[header_end..header_end + length].to_vec()).unwrap();
    let input: ControllerAccountGateIssuanceInput = serde_json::from_str(&body).unwrap();
    assert_eq!(
        body.as_bytes(),
        arkret_canonical::canonical_json_bytes(&input).unwrap()
    );

    let (status, response_body) = if header("authorization") != format!("Bearer {expected_token}") {
        (404, "{}".to_owned())
    } else if let Some(status) = status_override {
        (status, "{}".to_owned())
    } else {
        let issued_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let principal_id = if wrong_binding {
            DidCoreId::new("ak:did_core:web:wrong-controller.example").unwrap()
        } else {
            input.principal_id.clone()
        };
        let mut gate = ControllerAccountGateAttestation {
            schema: NonEmptyString::new(
                arkret_wire::SchemaId::CONTROLLER_ACCOUNT_GATE_ATTESTATION_V1.to_owned(),
            )
            .unwrap(),
            principal_id,
            status: ControllerAccountStatus::Active,
            basis: ControllerAccountGateBasis::AccountBindingDefault {
                binding_revision: 1,
                binding_receipt_digest: arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                    b"fixture-binding-receipt",
                ))
                .unwrap(),
            },
            authority_id: station_id,
            verification_method: DidUrl::new(format!("{station_did}#account-authority")).unwrap(),
            issued_at,
            expires_at: issued_at + SignedDuration::from_mins(5),
            proof: AgentAttestationProof {
                signature: NonEmptyString::new("A".repeat(86)).unwrap(),
            },
        };
        arkret_signatures::agent_evidence::sign_controller_account_gate_attestation(
            &mut gate, &aa_key,
        )
        .unwrap();
        let outcome = ControllerAccountGateAttestationIssueResponseBody {
            request_id: input.request_id,
            controller_account_gate_attestation: gate,
        };
        (
            200,
            arkret_canonical::canonical_json_string(&outcome).unwrap(),
        )
    };
    let head = format!(
        "HTTP/1.1 {status} fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(response_body.as_bytes()).await.unwrap();
}

async fn setup_agent_origin_with_gate() -> (
    coland_test_support::agent_origin::OriginFixture,
    url::Url,
    SigningKey,
    Event,
) {
    // The fresh-producer gate uses wall time. Start the controller's signed
    // history just before it so provision (+1s), genesis (+2s), and runtime
    // authorization (+3s) are already committed when we mint the evidence.
    let controller_at = now() - SignedDuration::from_secs(10);
    let endpoint: url::Url = format!(
        "https://agent-origin-{}.example/",
        uuid::Uuid::now_v7().simple()
    )
    .parse()
    .unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x73; 32]);
    let aa_key = SigningKey::from_bytes(&[0x74; 32]);
    let aa_public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(aa_key.verifying_key().as_bytes());
    let registration = ServiceRegistrationKey::new(
        ServiceKind::Station,
        CanonicalServiceUrl::new(endpoint.as_str()).unwrap(),
    )
    .unwrap();
    let inception =
        arkret_signatures::webvh::prepare_service_registration_inception_with_assertion_keys(
            &mut rng,
            &ServiceRegistrationInceptionInput {
                provider_endpoint: &"https://identity.example/".parse().unwrap(),
                registration_key: &registration,
                also_known_as: &[],
                version_created_at: controller_at - SignedDuration::from_hours(1),
                did_key_fragment: Some("station-signing"),
            },
            &[0x52; 32],
            &[("account-authority", aa_public.as_str())],
        )
        .unwrap();
    let fixture = coland_test_support::agent_origin::OriginFixture::with_controller_history(
        inception,
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            created_at: controller_at,
            founding_not_before: controller_at,
            ..Default::default()
        },
    )
    .await;
    fixture.stage(&fixture.provision).await;
    fixture.admit_provision().await;
    fixture.stage(&fixture.genesis).await;
    fixture.admit_genesis().await.unwrap();
    fixture.publish_agent_binding().await;
    let mut agent_record = coland_storage::AgentPrincipalRecord::new(
        fixture.agent.principal_id.to_string(),
        fixture.controller.history.account.principal_id.to_string(),
        fixture
            .genesis
            .event
            .require_realm_id()
            .expect("Realm fixture")
            .to_string(),
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
        fixture.genesis.commit.committed_at,
    );
    agent_record.provision_event_refs = Some(serde_json::json!({
        "provision_event_id": fixture.provision.event.event_id,
        "initial_resolution": fixture.genesis.event.payload["object"]["initial_resolution"],
    }));
    fixture
        .controller
        .register_private_owner(&coland_storage_postgres::PgPersistenceStore::new(
            fixture.pool.clone(),
        ))
        .await
        .unwrap();
    coland_storage::AgentStore::put(
        &coland_storage_postgres::PgAgentStore {
            pool: fixture.pool.clone(),
        },
        agent_record,
    )
    .await
    .unwrap();
    let authorization = fixture.authorize().await;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let certificate: EndpointCapabilityCert = serde_json::from_value(
        authorization.event.payload["endpoint_capability_certificate"].clone(),
    )
    .unwrap();
    assert!(certificate.not_before <= authorization.commit.committed_at);
    assert!(authorization.commit.committed_at <= at && at < certificate.expires_at);
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::RealmProfile.as_str(),
        ScopeRef::Realm {
            realm_id: fixture
                .genesis
                .event
                .require_realm_id()
                .expect("Realm fixture"),
        },
        arkret_wire::ActorId::account(fixture.agent.clone()),
        arkret_models_kernel::events_payloads::realm::RealmProfilePayload::new(
            None,
            arkret_models_kernel::events_payloads::realm::RealmProfile::new(
                "connected Agent producer",
            )
            .unwrap(),
        )
        .to_value()
        .unwrap(),
        at,
    )
    .unwrap();
    let event = sign_event(
        event,
        DidUrl::new(format!("{}#runtime", fixture.agent_did)).unwrap(),
        [0x61; 32],
    );
    (fixture, endpoint, aa_key, event)
}

#[test]
fn origin_fresh_producer_agent_evidence_gate_state_machine_and_same_cut_persistence() {
    runtime().block_on(async {
        const TOKEN: &str = "origin-agent-gate-fixture-token";
        let (fixture, endpoint, aa_key, event) = setup_agent_origin_with_gate().await;
        let initial = agent_origin_cut(&fixture.pool).await;
        let mut evidence = None;
        for (credential, status_override, wrong_binding) in [
            ("wrong-origin-gate-token", None, false),
            (TOKEN, Some(503), false),
            (TOKEN, None, true),
            (TOKEN, None, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut config = coland_http::config::AppConfig {
                seed_demo_data: false,
                development_mode: true,
                public_base_url: endpoint.to_string(),
                account_authority_url: Some(format!("http://{address}")),
                ..coland_http::config::AppConfig::test_default()
            };
            config.register_test_internal_authority_channel(credential);
            let origin = fixture.app_state(config).await;
            let server = tokio::spawn(serve_controller_gate_stub(
                listener,
                TOKEN,
                status_override,
                wrong_binding,
                fixture.station_did.clone(),
                fixture.station.clone(),
                aa_key.clone(),
            ));
            let result = coland_http::test_fresh_producer_agent_evidence(&origin, &event).await;
            tokio::time::timeout(std::time::Duration::from_secs(20), server)
                .await
                .unwrap_or_else(|_| {
                    panic!("Origin did not complete the controller gate call: {result:?}")
                })
                .unwrap();
            if credential != TOKEN || status_override.is_some() || wrong_binding {
                assert!(
                    result.is_err(),
                    "HTTP refusal or mismatched binding cannot mint evidence"
                );
                assert_eq!(agent_origin_cut(&fixture.pool).await, initial);
            } else {
                evidence = Some(
                    result
                        .expect("valid gate response must mint evidence")
                        .expect("Agent producer must emit evidence"),
                );
            }
        }
        let evidence = evidence.unwrap();
        assert_eq!(
            evidence.controller_account_gate_attestation.principal_id,
            fixture.controller.history.account.principal_id
        );
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        arkret_identity::agent_authority_evidence::verify_forwarded_agent_producer(
            &event,
            &evidence,
            &fixture.station,
            at,
        )
        .unwrap();
        let final_cut = agent_origin_cut(&fixture.pool).await;
        let events = final_cut["events"].as_array().unwrap();
        let (queued, unchanged): (Vec<_>, Vec<_>) = events
            .iter()
            .partition(|row| row["envelope"]["event_id"].as_str() == Some(event.event_id.as_str()));
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0]["envelope"], serde_json::to_value(&event).unwrap());
        assert_eq!(queued[0]["state"], "queued");
        assert!(queued[0]["committed_at"].is_null());
        assert_eq!(
            unchanged,
            initial["events"]
                .as_array()
                .unwrap()
                .iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(final_cut["commits"], initial["commits"]);
        assert_eq!(
            final_cut["evidence"].as_array().unwrap().len(),
            initial["evidence"].as_array().unwrap().len() + 1
        );
    });
}

#[test]
fn governance_admit_authority_forward_verifies_producer_agent_evidence_before_realm_authorization()
{
    runtime().block_on(async {
        const TOKEN: &str = "governance-agent-gate-fixture-token";
        let (fixture, endpoint, aa_key, event) = setup_agent_origin_with_gate().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = coland_http::config::AppConfig {
            seed_demo_data: false,
            development_mode: true,
            public_base_url: endpoint.to_string(),
            account_authority_url: Some(format!("http://{address}")),
            ..coland_http::config::AppConfig::test_default()
        };
        config.register_test_internal_authority_channel(TOKEN);
        let origin = fixture.app_state(config).await;
        let server = tokio::spawn(serve_controller_gate_stub(
            listener,
            TOKEN,
            None,
            false,
            fixture.station_did.clone(),
            fixture.station.clone(),
            aa_key,
        ));
        let evidence = coland_http::test_fresh_producer_agent_evidence(&origin, &event)
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();

        let agent_bundle = coland_storage::EndpointAuthorityStore::endpoint_auth_bundle_by_id(
            &*origin.test_persistence(),
            &evidence.endpoint_bundle_ref,
        )
        .await
        .unwrap();
        let (governance, governance_pool) =
            coland_test_support::app_state_with_pool(coland_test_support::app_config());
        let governance_before = agent_origin_cut(&governance_pool).await;
        let peer = peer(&fixture.station);
        let request = PeerAuthorityForwardEventRequestBody {
            session_anchor_at: None,
            endpoint_auth_bundles: vec![agent_bundle],
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission: EventAdmissionSubmission::new(event.clone()),
            mls_group_state_material: None,
            producer_service_resolution: None,
            producer_device_evidence: None,
            producer_agent_evidence: Some(evidence),
            successor_device_evidence: None,
        };
        let mut tampered = request.clone();
        tampered
            .producer_agent_evidence
            .as_mut()
            .unwrap()
            .controller_account_gate_attestation
            .principal_id = governance.service_core_id();
        let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let rejected = Box::pin(coland_http::test_admit_authority_forward(
            &governance,
            &peer,
            tampered,
            at,
        ))
        .await
        .expect_err("tampered controller_account_gate_attestation must fail verification");
        assert!(
            !matches!(
                &rejected,
                ServiceError::Conflict(detail)
                    if detail == "Realm authority is unavailable"
                        || detail == "failed_precondition: the Realm has no authority root at this cut"
            ),
            "tampered evidence failed too late: {rejected:?}"
        );
        assert_eq!(agent_origin_cut(&governance_pool).await, governance_before);

        let result = Box::pin(coland_http::test_admit_authority_forward(
            &governance,
            &peer,
            request,
            at,
        ))
        .await;
        assert!(
            matches!(
                &result,
                Err(ServiceError::Conflict(detail)) if detail == "Realm authority is unavailable"
            ),
            "valid AgentProducerEvidence must reach ordinary Realm authorization: {result:?}"
        );
        assert_eq!(agent_origin_cut(&governance_pool).await, governance_before);
        assert!(
            governance
                .test_persistence()
                .events()
                .get(event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
    });
}

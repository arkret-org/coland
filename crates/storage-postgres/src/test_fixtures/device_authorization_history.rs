//! Signed canonical PCR material for device persistence/recovery tests.
//!
//! Every signature is real: the webvh principal inception, the
//! device-possession signature over the authorize payload, the producer
//! raw Ed25519 signature on each Event, and the governance Station's detached signature
//! on each `StreamCommit` (under the fixture authority key
//! [`STATION_AUTHORITY_SEED`]). Ordering is the authority-commit
//! model -- the current governance Station appends exactly one `StreamCommit`
//! per Event on the Realm's stream -- so a consumer that has to prove a device
//! authorization was accepted cites its `CommittedEventRef`.
//!
//! This material makes no acceptance claim on its own. A device counts as
//! authorized only once a Station admitted it through a registered unit;
//! `pcr_genesis` does that and hands out selectors built from the admission
//! result.

use arkret_canonical::{DigestSuite, Timestamp};
use arkret_models_identity::{PrincipalRegistrationAnchor, ResolutionCommitment, W3cDidDocument};
use arkret_models_kernel::events_payloads::*;
use arkret_wire::*;
use ed25519_dalek::{Signer, SigningKey};

fn founding_recovery_policy(
    account: &AccountId,
    did: &Did,
    method: &DidUrl,
    seed: [u8; 32],
    issued_at: Timestamp,
    configure: impl FnOnce(&mut arkret_models_crypto::RecoveryPolicy),
) -> arkret_models_crypto::RecoveryPolicy {
    let id = arkret_canonical::sha256_hex(account.principal_id.as_str());
    let start = arkret_canonical::format_timestamp_canonical(issued_at);
    let expires_at = arkret_canonical::format_timestamp_canonical(
        issued_at + jiff::SignedDuration::from_hours((3650) * 24),
    );
    // Bind the controller's actual history recipient before signing generation one.
    let material =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&[149; 32], 0).unwrap();
    let mut policy:arkret_models_crypto::RecoveryPolicy=serde_json::from_value(serde_json::json!({
        "schema":"ak.schema.recovery_policy.v1",
        "policy_id": format!("ak:policy:01904100-0000-7000-8000-{}", &id[..12]),
        "account_id": account,"policy_revision":1,"supersedes_id":null,
        "trust_domain":"ak:trust_domain:example.net",
        "issued_at":arkret_canonical::format_timestamp_canonical(issued_at),
        "signature_proof":{"verification_method":method,"signature_algorithm":"Ed25519","signature":"AA"},
        "methods":[{"kind":"did_root"},{"kind":"recovery_unlock","keys":[{
                "verification_method":format!("{did}#recovery-proof-0"),
                "public_key_multibase":material.recovery_proof_public_key_multikey,
                "signature_algorithm":"Ed25519","not_before":start,"expires_at":expires_at,
                "backup_hpke":{"key_agreement_ref":format!("{did}#backup-hpke-0"),
                    "key_agreement_algorithm":"X25519","public_key_multibase":material.backup_hpke_public_key_multikey,
                    "hpke_suites":["ak.hpke_x25519_aead_chacha20poly1305.v1"],"use":"backup_hpke",
                    "not_before":start,"expires_at":expires_at}
            }]}]
    })).unwrap();
    configure(&mut policy);
    policy.signature_proof.signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy).unwrap(),
        &seed,
    )
    .unwrap();
    policy
}

fn hash(label: &str) -> Hash {
    Hash::new(arkret_canonical::sha256_digest(label.as_bytes())).unwrap()
}
/// The governance Station authority key that signs every fixture Commit.
pub const STATION_AUTHORITY_SEED: [u8; 32] = [83; 32];

pub fn device(index: u8) -> DeviceId {
    DeviceId::new(format!("ak:device:01904100-0000-7000-8000-{index:012}")).unwrap()
}
fn at() -> Timestamp {
    "2026-09-12T00:00:00Z".parse().unwrap()
}
/// The `did:web` Station DID a `did:web` core id was projected from.
///
/// Only `did:web` projects reversibly; a `did:webvh` core id drops the host,
/// so callers holding such a Station pass its DID directly.
pub fn did_web_station(core_id: &DidCoreId) -> Did {
    let host = core_id
        .as_str()
        .strip_prefix("ak:did_core:web:")
        .expect("only a did:web Station core id projects back to its DID");
    Did::new(format!("did:web:{host}")).expect("did:web Station DID")
}
#[derive(Clone)]
pub struct DeviceAuthorizationSpec {
    pub device_id: DeviceId,
    pub signing_seed: [u8; 32],
    pub hpke_seed: [u8; 32],
    pub authorized_by: DeviceOrPrincipalRef,
    pub not_before: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub binding: DeviceAuthorizationBindingKind,
    pub authorized_device_generation: u64,
    /// Present on exactly `applet_managed_delegation`
    /// (`device-lifecycle.md` 5.2.3); every other branch forbids it.
    pub applet_id: Option<AppletId>,
}

pub fn possession_with(
    account: &AccountId,
    spec: DeviceAuthorizationSpec,
) -> DeviceAuthorizePayload {
    let default = DeviceHistoryFixtureOptions::default();
    possession_with_authority(
        account,
        spec,
        default.root_seed,
        default.founding_device_signing_seed,
    )
}

pub(super) fn possession_with_authority(
    account: &AccountId,
    spec: DeviceAuthorizationSpec,
    root_seed: [u8; 32],
    issuer_seed: [u8; 32],
) -> DeviceAuthorizePayload {
    use arkret_models_kernel::device_pairing::{DevicePairingNonce, PairingProofContext};
    use arkret_signatures::endpoint_auth::{
        capability_candidate_pop_input, countersign_endpoint_capability,
        generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
    };
    let key = SigningKey::from_bytes(&spec.signing_seed);
    let public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key.verifying_key().to_bytes());
    let mut hpke = vec![0xec, 0x01];
    hpke.extend(spec.hpke_seed);
    let algorithms = vec!["ak.hpke_x25519_aead_chacha20poly1305.v1".to_owned()];
    let account_generation_certificate = matches!(
        spec.binding,
        DeviceAuthorizationBindingKind::RegistrationAnchor
            | DeviceAuthorizationBindingKind::PcrRecovery
    )
    .then(|| {
        let root = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .as_bytes(),
        );
        let mut cert = arkret_crypto::test_support::generation_cert_with_hpke(
            account.clone(),
            spec.device_id.clone(),
            DidUrl::new(format!("did:key:{root}#{root}")).unwrap(),
            root_seed,
            spec.signing_seed,
            spec.not_before,
            spec.hpke_seed,
        )
        .unwrap();
        cert.anchor_algorithms = algorithms.clone();
        cert.device_generation = spec.authorized_device_generation;
        sign_generation_anchor_pop(&mut cert, &spec.signing_seed).unwrap();
        cert.authority_proof.signatures = vec![
            sign_endpoint_input(&generation_certificate_input(&cert).unwrap(), &root_seed).unwrap(),
        ];
        cert
    });
    let endpoint_capability_certificate =
        (spec.binding == DeviceAuthorizationBindingKind::AcceptedDevice).then(|| {
            let DeviceOrPrincipalRef::DeviceId(issuer_device_id) = &spec.authorized_by else {
                panic!("accepted device issuer")
            };
            let b64 =
                |raw: &[u8]| Base64UrlString::new(arkret_canonical::base64url_encode(raw)).unwrap();
            let mut cert = EndpointCapabilityCert {
                account_id: account.clone(),
                device_generation: spec.authorized_device_generation,
                issuer_device_id: issuer_device_id.clone(),
                delegation_depth: 1,
                endpoint_subject: EndpointSubject::HumanDevice {
                    device_id: spec.device_id.clone(),
                    signing_key: b64(key.verifying_key().as_bytes()),
                    hpke_key: b64(&spec.hpke_seed),
                    algorithms,
                },
                candidate_issued_at: spec.not_before,
                not_before: spec.not_before,
                expires_at: spec
                    .expires_at
                    .unwrap_or(spec.not_before + jiff::SignedDuration::from_hours((90) * 24))
                    .min(spec.not_before + jiff::SignedDuration::from_hours((90) * 24)),
                candidate_pop_signature: b64(&[0; 64]),
                issuer_signature: b64(&[0; 64]),
            };
            cert.candidate_pop_signature = sign_endpoint_input(
                &capability_candidate_pop_input(&cert).unwrap(),
                &spec.signing_seed,
            )
            .unwrap();
            countersign_endpoint_capability(&mut cert, &issuer_seed).unwrap();
            cert
        });
    let expires_at = endpoint_capability_certificate
        .as_ref()
        .map(|c| c.expires_at)
        .or(spec.expires_at);
    let mut payload = DeviceAuthorizePayload {
        pairing_proof_context: endpoint_capability_certificate.as_ref().map(|_| {
            PairingProofContext {
                gate_audience_uri: "https://gate.example.net".into(),
                client_nonce: DevicePairingNonce::new(arkret_canonical::base64url_encode([22; 32]))
                    .unwrap(),
                issued_at: spec.not_before,
            }
        }),
        account_generation_certificate,
        endpoint_capability_certificate,
        device_id: spec.device_id,
        device_public_key_did: arkret_wire::DidKey::new(format!("did:key:{public}")).unwrap(),
        hpke_key: NonEmptyString::new(arkret_canonical::encode_multibase_base58btc(hpke)).unwrap(),
        algorithms: vec![NonEmptyString::new("ak.hpke_x25519_aead_chacha20poly1305.v1").unwrap()],
        device_key_algorithm: NonEmptyString::new("Ed25519").unwrap(),
        authorized_by: spec.authorized_by,
        scopes: None,
        not_before: spec.not_before,
        expires_at,
        authorization_binding_kind: spec.binding,
        authorized_device_generation: spec.authorized_device_generation,
        // The possession transcript excludes this field, so the placeholder is
        // replaced below by the real signature over that transcript.
        device_signature: SignatureMaterial::NonEmptyString(
            NonEmptyString::new("unsigned").unwrap(),
        ),
        recovery_session_id: (spec.binding == DeviceAuthorizationBindingKind::PcrRecovery).then(
            || {
                RecoverySessionId::new("ak:recovery_session:01904100-0000-7000-8000-000000000002")
                    .unwrap()
            },
        ),
        pairing_challenge_transcript_digest: (spec.binding
            == DeviceAuthorizationBindingKind::AcceptedDevice)
            .then(|| hash("pairing")),
        applet_id: spec.applet_id,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
    };
    let bytes = payload.device_possession_signature_input(account).unwrap();
    payload.device_signature = SignatureMaterial::NonEmptyString(
        NonEmptyString::new(arkret_canonical::base64url_encode(
            key.sign(&bytes).to_bytes(),
        ))
        .unwrap(),
    );
    payload
}

#[derive(Clone)]
pub struct DeviceHistoryFixtureOptions {
    pub local_id: String,
    pub root_seed: [u8; 32],
    pub next_root_seed: [u8; 32],
    pub founding_device_id: DeviceId,
    pub founding_device_signing_seed: [u8; 32],
    pub founding_device_hpke_seed: [u8; 32],
    pub founding_not_before: Timestamp,
    pub founding_expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

impl Default for DeviceHistoryFixtureOptions {
    fn default() -> Self {
        Self {
            local_id: "alice".to_owned(),
            root_seed: [70; 32],
            next_root_seed: [71; 32],
            founding_device_id: device(1),
            founding_device_signing_seed: [81; 32],
            founding_device_hpke_seed: [1; 32],
            founding_not_before: at(),
            founding_expires_at: None,
            created_at: at(),
        }
    }
}
/// Refresh the content-bound identity of `event` and attach the producer's
/// detached JWS proof made by `seed` under `method`.
pub fn sign_event(mut event: Event, method: DidUrl, seed: [u8; 32]) -> Event {
    event.producer_proof = None;
    event
        .refresh_content_bound_identity_with_digest_suite(DigestSuite::Sha256)
        .unwrap();
    let mut proof = ProducerEventProof {
        verification_method: method,
        created_at: event.created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: None,
        jws: None,
    };
    proof.signature = Some(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&seed)
            .sign(
                &proof
                    .canonical_binding_bytes(&event.event_id.event_digest(), &event.actor_id)
                    .unwrap(),
            )
            .to_bytes(),
    ));
    event.producer_proof = Some(proof);
    event
}

pub struct DeviceHistoryFixture {
    pub account: AccountId,
    pub did: Did,
    /// The governance Station DID whose controller signs every fixture commit.
    pub station_did: Did,
    pub inception: arkret_models_identity::DidOperationSubmitRequestBody,
    pub initial_policy: arkret_models_crypto::RecoveryPolicy,
    pub registration_anchor: PrincipalRegistrationAnchor,
    pub events: Vec<Event>,
    /// One accepted `StreamCommit` per Event in `events`, in the same order.
    pub commits: Vec<StreamCommit>,
    pub founding_device_id: DeviceId,
    pub(super) root_seed: [u8; 32],
    pub founding_device_signing_seed: [u8; 32],
    /// The founding device's verification method; every Event the fixture
    /// appends after the PCR create is signed with the founding device key.
    pub device_verification_method: DidUrl,
    created_at: Timestamp,
}
impl DeviceHistoryFixture {
    // Real inception/root/device/producer signatures and a deterministic
    // commit chain. This fixture does not assert HTTP admission, authority
    // signature verification or recovery-session policy.
    pub fn new(station_did: Did) -> Self {
        Self::new_with(station_did, DeviceHistoryFixtureOptions::default())
    }

    pub fn new_with(station_did: Did, options: DeviceHistoryFixtureOptions) -> Self {
        Self::new_with_policy(station_did, options, |_| {})
    }

    /// Select the actual recovery recipient before signing the generation anchor.
    pub fn new_with_policy(
        station_did: Did,
        options: DeviceHistoryFixtureOptions,
        configure: impl FnOnce(&mut arkret_models_crypto::RecoveryPolicy),
    ) -> Self {
        let next_root = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            &SigningKey::from_bytes(&options.next_root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let prepared = arkret_signatures::webvh::prepare_principal_inception(
            &arkret_signatures::webvh::PrincipalInceptionInput {
                provider_endpoint: &"https://principal.example/".parse().unwrap(),
                principal_endpoint: &"https://principal.example/".parse().unwrap(),
                local_id: &options.local_id,
                also_known_as: &[],
                version_created_at: options.created_at,
                root_seed: &options.root_seed,
                next_root_public_key_multibase: &next_root,
                witness_policy: None,
            },
        )
        .unwrap();
        let verified_root =
            arkret_signatures::webvh::validate_principal_inception_operation(&prepared.submit_body)
                .unwrap();
        // The anchor's DID document is normalized on the wire; hold the parsed
        // wire form so it equals every anchor a Station decodes from bytes.
        let registration_anchor: PrincipalRegistrationAnchor = serde_json::from_value(
            serde_json::to_value(PrincipalRegistrationAnchor::WebvhRegistration {
                registration_did_operation: Box::new(prepared.submit_body.clone()),
                log_entries: vec![serde_json::from_value(prepared.log_entry.clone()).unwrap()],
                witness_records: Vec::new(),
                normalized_did_document: serde_json::from_value::<W3cDidDocument>(
                    prepared.log_entry["state"].clone(),
                )
                .unwrap()
                .try_into()
                .unwrap(),
            })
            .unwrap(),
        )
        .unwrap();
        arkret_identity::validate_principal_registration_anchor(&registration_anchor).unwrap();
        let did = Did::new(prepared.did.clone()).unwrap();
        let account = AccountId::new(
            project_did_to_core_id(&did).unwrap(),
            project_did_to_core_id(&station_did).unwrap(),
        );
        let mut payload = possession_with_authority(
            &account,
            DeviceAuthorizationSpec {
                device_id: options.founding_device_id.clone(),
                signing_seed: options.founding_device_signing_seed,
                hpke_seed: options.founding_device_hpke_seed,
                authorized_by: DeviceOrPrincipalRef::Principal(account.principal_id.clone()),
                not_before: options.founding_not_before,
                expires_at: options.founding_expires_at,
                binding: DeviceAuthorizationBindingKind::RegistrationAnchor,
                authorized_device_generation: 1,
                applet_id: None,
            },
            options.root_seed,
            options.founding_device_signing_seed,
        );
        let device_verification_method =
            DidUrl::new(format!("{did}#{}", options.founding_device_id)).unwrap();
        use arkret_signatures::endpoint_auth::{
            generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
        };
        let initial_policy = founding_recovery_policy(
            &account,
            &did,
            &device_verification_method,
            options.founding_device_signing_seed,
            options.founding_not_before,
            configure,
        );
        let cert = payload.account_generation_certificate.as_mut().unwrap();
        initial_policy.validate_shape().unwrap();
        cert.initial_recovery_policy.methods = initial_policy.methods.clone();
        cert.initial_recovery_policy.policy_digest =
            Hash::new(arkret_canonical::canonical_sha256(&initial_policy).unwrap()).unwrap();
        sign_generation_anchor_pop(cert, &options.founding_device_signing_seed).unwrap();
        cert.authority_proof.signatures = vec![
            sign_endpoint_input(
                &generation_certificate_input(cert).unwrap(),
                &options.root_seed,
            )
            .unwrap(),
        ];
        payload.device_signature = SignatureMaterial::NonEmptyString(
            NonEmptyString::new(
                sign_endpoint_input(
                    &payload.device_possession_signature_input(&account).unwrap(),
                    &options.founding_device_signing_seed,
                )
                .unwrap()
                .as_str(),
            )
            .unwrap(),
        );
        let root = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            &SigningKey::from_bytes(&options.root_seed)
                .verifying_key()
                .to_bytes(),
        );
        let create = arkret_event_draft::bootstrap::build_self_principal_pcr_create(
            arkret_event_draft::bootstrap::SelfPrincipalPcrCreateInput {
                principal_id: account.principal_id.clone(),
                governance_station_id: account.station_id.clone(),
                principal_did: did.clone(),
                genesis_salt: GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                    .unwrap(),
                trust_domain: initial_policy.trust_domain.clone(),
                initial_resolution: ResolutionCommitment {
                    did: did.clone(),
                    method_history_head: verified_root.log_head_digest.to_string(),
                    version_id: verified_root.did_version_id.clone(),
                },
                founding_device_descriptor: FoundingDeviceDescriptor {
                    descriptor_version: 1,
                    device_id: payload.device_id.clone(),
                    device_public_key_did: payload.device_public_key_did.clone(),
                    device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
                    device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
                    hpke_key: payload.hpke_key.clone(),
                    hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
                    algorithms: payload.algorithms.clone(),
                    founding_authorize_payload_digest: typed_device_authorize_payload_digest(
                        &payload,
                        DigestSuite::Sha256,
                    )
                    .unwrap(),
                },
                initial_join_rule: JoinRule::Invite,
                initial_history_access: HistoryAccess::SinceJoin,
                initial_discoverability: Discoverability::InviteOnly,
                created_at: options.created_at,
            },
        )
        .unwrap()
        .into_event();
        let create = sign_event(
            create,
            DidUrl::new(format!("did:key:{root}#{root}")).unwrap(),
            options.root_seed,
        );
        let mut fixture = Self {
            account,
            did,
            station_did,
            inception: prepared.submit_body,
            registration_anchor,
            initial_policy,
            events: Vec::new(),
            commits: Vec::new(),
            founding_device_id: options.founding_device_id,
            root_seed: options.root_seed,
            founding_device_signing_seed: options.founding_device_signing_seed,
            device_verification_method,
            created_at: options.created_at,
        };
        let authorize = fixture.raw_event(
            EventKind::DeviceAuthorize,
            serde_json::to_value(payload).unwrap(),
            &create.require_realm_id().expect("Realm fixture"),
        );
        let authorize = sign_event(
            authorize,
            fixture.device_verification_method.clone(),
            fixture.founding_device_signing_seed,
        );
        fixture.append(vec![create, authorize]);
        let policy=fixture.event(EventKind::PolicySet,serde_json::json!({"policy_id":fixture.initial_policy.policy_id,"value":fixture.initial_policy}));
        fixture.append(vec![policy]);
        fixture
    }

    /// Reconstruct the exact original root bundle used by the founding Event.
    pub fn founding_endpoint(&self) -> EndpointAuthBundleEntry {
        let PrincipalRegistrationAnchor::WebvhRegistration {
            normalized_did_document,
            log_entries,
            witness_records,
            ..
        } = &self.registration_anchor;
        let history = arkret_identity::build_webvh_method_history_evidence(
            normalized_did_document,
            log_entries
                .iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<_, _>>()
                .unwrap(),
            witness_records
                .iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<_, _>>()
                .unwrap(),
        )
        .unwrap();
        let payload: DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(&self.events[1].payload).unwrap()).unwrap();
        let bundle = EndpointAuthBundle {
            account_id: self.account.clone(),
            did_webvh_control_proof: history,
            service_resolutions: vec![],
            generation_entries: vec![EndpointGenerationEntry {
                certificate: payload.account_generation_certificate.unwrap(),
                policy_updates: vec![],
            }],
            capability_certificates: vec![],
        };
        EndpointAuthBundleEntry {
            endpoint_bundle_id: bundle.content_id().unwrap(),
            bundle,
        }
    }

    pub fn raw_event(&self, kind: EventKind, payload: serde_json::Value, realm: &RealmId) -> Event {
        test_support::raw_event_at(
            kind.as_str(),
            ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            self.account.principal_id.clone(),
            self.account.station_id.clone(),
            payload,
            self.commits.last().map_or(self.created_at, |commit| {
                self.created_at.max(commit.committed_at)
            }),
        )
        .unwrap()
    }

    pub fn event(&self, kind: EventKind, payload: serde_json::Value) -> Event {
        let event = self.raw_event(
            kind,
            payload,
            &self.events[0].require_realm_id().expect("PCR genesis"),
        );
        sign_event(
            event,
            self.device_verification_method.clone(),
            self.founding_device_signing_seed,
        )
    }

    /// Accept `events` in order: each one takes the next position on the
    /// Realm's commit stream and gets a `StreamCommit` chained to the current
    /// head.
    pub fn append(&mut self, events: Vec<Event>) {
        let genesis_event_ref = self.events.first().unwrap_or(&events[0]).event_id.clone();
        let authority_ref = StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event_ref);
        for event in events {
            // A fixture can resume after real native commits. Its next cut
            // must cover that accepted predecessor instead of backdating it.
            let committed_at = self.created_at.max(event.created_at).max(
                self.commits
                    .last()
                    .map_or(self.created_at, |commit| commit.committed_at),
            );
            let stream_ref = event
                .stream_ref()
                .expect("a fixture Event scope always names one commit stream");
            let stream_position = self.commits.len() as u64;
            let mut commit = StreamCommit {
                producer_signer_fact_digest: None,
                commit_id: StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                    format!("{}:{stream_position}", event.event_id).as_bytes(),
                )),

                stream_ref,
                stream_position,
                previous_commit_ref: self.commits.last().map(|commit| commit.commit_id.clone()),
                event_ref: event.event_id.clone(),
                governance_generation: 0,
                authority_ref: authority_ref.clone(),
                committed_at,
                signature: DetachedObjectSignature {
                    verification_method: self.authority_method(),
                    created_at: committed_at,
                    signature: Base64UrlString::new("AA".to_owned()).unwrap(),
                },
            };
            let identity =
                arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"])
                    .expect("fixture Commit identity");
            commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&identity)
                    .expect("canonical fixture Commit identity"),
            ));
            commit.signature = self.authority_signature(&commit);
            commit
                .validate_content_address()
                .expect("fixture Commit exact content ID");
            commit
                .validate_shape()
                .expect("a fixture StreamCommit is well shaped");
            self.commits.push(commit);
            self.events.push(event);
        }
    }

    /// The governance Station authority method every fixture Commit names.
    pub fn authority_method(&self) -> DidUrl {
        DidUrl::new(format!("{}#authority", self.station_did))
            .expect("a Station DID names a DID URL")
    }

    /// The governance Station's detached signature over `commit`, made with
    /// [`STATION_AUTHORITY_SEED`] under [`Self::authority_method`].
    fn authority_signature(&self, commit: &StreamCommit) -> DetachedObjectSignature {
        let unsigned = arkret_canonical::canonical::unsigned_value(commit, &["signature"])
            .expect("a fixture StreamCommit serializes as an object");
        arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            self.authority_method(),
            commit.committed_at,
            &SigningKey::from_bytes(&STATION_AUTHORITY_SEED),
        )
        .expect("fixture StreamCommit authority signature")
    }
}

//! PCR genesis fixture backed by the formal two-Event/two-Commit authority unit.
//!
//! This builds signed protocol material and a storage transaction. Tests that
//! need an *accepted* PCR must admit it and use the durable result; constructing
//! the fixture alone makes no authority claim. Further devices are accepted
//! only through the registered `accepted_device` unit, approved by the founding
//! device, so every device authorization a test stands on is one the Station
//! decided.

use arkret_models_identity::{
    IdentityBindingPurpose, IdentityCreationControlProofKind, PCR_GENESIS_UNIT_KINDS,
    UnsignedIdentityCreationControlProof, UnsignedIdentityCreationControlProofBody,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceOrPrincipalRef, device_authorize_payload_digest,
};
use arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput;
use arkret_wire::{
    CommittedEventRef, DeviceId, DidUrl, EventKind, Hash, IdempotencyKey, PcrGenesisUnit,
    StreamCommit, StreamCommitAuthorityRef, WebOrigin,
};
use coland_storage::{
    AcceptedDeviceAuthorizationOutcome, AuthorityCommitTransaction, CurrentRealmAuthority,
    DeviceRevocationGateSelector, PcrGenesisCommitOutcome, PcrGenesisCommitUnit, PersistenceResult,
    PersistenceStore, WebvhLogRecord,
};

use super::device_authorization_history::{
    DeviceAuthorizationSpec, DeviceHistoryFixture, DeviceHistoryFixtureOptions,
    possession_with_authority,
};

fn hash(value: &str) -> Hash {
    Hash::new(arkret_canonical::sha256_digest(value.as_bytes())).expect("fixture digest")
}

pub fn fixture_initial_session(
    station: &arkret_wire::DidCoreId,
    device_id: &DeviceId,
) -> arkret_models_identity::InitialSessionGrantIntent {
    arkret_models_identity::InitialSessionGrantIntent {
        audience_id: station.clone(),
        device_id: device_id.clone(),
        session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .unwrap(),
    }
}

/// Signed PCR material with its exact request body and atomic PG command.
pub struct PcrGenesisFixture {
    pub history: DeviceHistoryFixture,
    pub unit: PcrGenesisCommitUnit,
}

/// A non-founding device the Station accepted through the `accepted_device`
/// unit, with the key it signs as.
#[derive(Clone, Debug)]
pub struct AcceptedDevice {
    /// The revocation-gate selector built from the Commit the store returned.
    pub authorization: DeviceRevocationGateSelector,
    pub verification_method: DidUrl,
    pub signing_seed: [u8; 32],
}

/// The gate selector of the device authorization `commit` ordered.
fn accepted_selector(
    principal_id: arkret_wire::DidCoreId,
    station_id: arkret_wire::DidCoreId,
    device_id: &DeviceId,
    commit: &StreamCommit,
) -> DeviceRevocationGateSelector {
    DeviceRevocationGateSelector {
        principal_id,
        station_id,
        device_id: device_id.to_string(),
        authorization_ref: CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        },
    }
}

impl PcrGenesisFixture {
    /// Build unique principal history routed through the supplied governance Station.
    #[must_use]
    pub fn new(station_did: arkret_wire::Did) -> Self {
        Self::new_with(
            station_did,
            DeviceHistoryFixtureOptions {
                local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
                ..Default::default()
            },
        )
    }

    /// Build the principal history `options` describe, routed through the
    /// supplied governance Station. Equal options give an equal principal, so
    /// one principal can hold a PCR at each of several Stations.
    #[must_use]
    pub fn new_with(station_did: arkret_wire::Did, options: DeviceHistoryFixtureOptions) -> Self {
        Self::from_history(DeviceHistoryFixture::new_with(station_did, options))
    }

    #[must_use]
    pub fn from_history(history: DeviceHistoryFixture) -> Self {
        let root_seed = history.root_seed;
        let station = history.account.station_id.clone();
        let at = history.commits[0].committed_at;
        let evidence = arkret_signatures::webvh::sign_registration_did_evidence_draft(
            &history.inception,
            at,
            &root_seed,
        )
        .expect("fixture registration DID evidence")
        .accept(at)
        .expect("fixture registration DID evidence acceptance");
        let create = history.events[0].clone();
        let authorize = history.events[1].clone();
        let authorize_value =
            serde_json::Value::Object(authorize.payload.clone().into_iter().collect());
        let create_digest =
            Hash::new(arkret_canonical::canonical_sha256(&create.payload).unwrap()).unwrap();
        let authorize_digest = device_authorize_payload_digest(
            &authorize_value,
            arkret_canonical::DigestSuite::Sha256,
        )
        .expect("fixture authorize payload digest");
        let initial_session = fixture_initial_session(&station, &history.founding_device_id);
        let registration_request_digest = hash(create.event_id.as_str());
        let proof = arkret_signatures::webvh::sign_identity_creation_control_proof(
            UnsignedIdentityCreationControlProof::new(UnsignedIdentityCreationControlProofBody {
                proof_kind: IdentityCreationControlProofKind::DidWebvhInceptionUpdateKey,
                purpose: IdentityBindingPurpose::AccountBindingAndPcrGenesis,
                account_subject: hash("fixture-account"),
                principal_id: history.account.principal_id.clone(),
                did: history.did.clone(),
                registration_anchor_digest: history
                    .registration_anchor
                    .canonical_digest()
                    .expect("registration anchor digest"),
                did_version_id: evidence.version_id.clone(),
                control_key_digest: evidence.control_key_digest.clone(),
                pcr_realm_id: create.require_realm_id().expect("Realm fixture").clone(),
                realm_create_payload_digest: create_digest,
                founding_authorize_payload_digest: authorize_digest,
                initial_session_request_digest: initial_session.canonical_request_digest().unwrap(),
                genesis_unit_kinds: PCR_GENESIS_UNIT_KINDS,
                identity_creation_lease_id: "fixture-lease".to_owned(),
                lease_fence: 1,
                dpop_jkt: initial_session
                    .session_public_key
                    .thumbprint_sha256()
                    .unwrap(),
                audience_id: station.clone(),
                origin: WebOrigin::new("https://principal.example").unwrap(),
                trust_domain: history.initial_policy.trust_domain.clone(),
                verification_key_multibase: arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                    &ed25519_dalek::SigningKey::from_bytes(&root_seed)
                        .verifying_key()
                        .to_bytes(),
                ),
                signature_algorithm: arkret_wire::DetachedSignatureAlgorithm::Ed25519,
            })
            .expect("identity creation control proof body"),
            &root_seed,
        )
        .expect("identity creation control signature");
        let submission = PcrGenesisAdmissionInput {
            account_authority_id: station.clone(),
            principal_id: history.account.principal_id.clone(),
            did: history.did.clone(),
            pcr_realm_id: create.require_realm_id().expect("Realm fixture").clone(),
            did_version_id: evidence.version_id.clone(),
            control_key_digest: evidence.control_key_digest.clone(),
            idempotency_key: IdempotencyKey::new(format!(
                "pcr-genesis:{registration_request_digest}"
            ))
            .unwrap(),
            registration_request_digest,
            account_subject: proof.account_subject.clone(),
            identity_creation_lease_id: proof.identity_creation_lease_id.clone(),
            lease_fence: proof.lease_fence,
            initial_session,
            principal_registration_anchor: history.registration_anchor.clone(),
            registration_did_evidence: evidence,
            identity_creation_control_proof: Some(proof),
            account_registration_control_proof: None,
            genesis_unit: PcrGenesisUnit::new(
                create.clone(),
                authorize.clone(),
                history.events[2].clone(),
            )
            .expect("closed PCR genesis unit"),
        };
        let authority = CurrentRealmAuthority {
            realm_id: create.require_realm_id().expect("Realm fixture").clone(),
            generation: 0,
            service_id: station,
            authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(create.event_id.clone()),
            last_handoff_ref: None,
        };
        let transactions = [
            (create, history.commits[0].clone()),
            (authorize, history.commits[1].clone()),
            (history.events[2].clone(), history.commits[2].clone()),
        ]
        .map(|(event, commit)| AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        });
        let exact_request_body =
            serde_json::to_vec(&submission).expect("fixture request body bytes");
        let unit = PcrGenesisCommitUnit {
            submission,
            exact_request_body,
            transactions,
        };
        unit.validate().expect("valid formal PCR genesis unit");
        Self { history, unit }
    }

    /// Submit the unit to the same durable AuthorityCommitStore used in
    /// production.
    ///
    /// The principal's DID inception is registered first, as the WebVH
    /// registration provider does before any PCR genesis relay reaches the
    /// Station; account projection re-verifies the genesis against it.
    pub async fn admit_into(
        &self,
        persistence: &dyn PersistenceStore,
    ) -> PersistenceResult<PcrGenesisCommitOutcome> {
        let did = self.history.did.to_string();
        if persistence.webvh().list_log_events(&did).await?.is_empty() {
            let operation = serde_json::to_value(&self.history.inception.operation)
                .expect("fixture DID inception serializes");
            persistence
                .webvh()
                .append_log_event(WebvhLogRecord {
                    event_digest: arkret_canonical::canonical_sha256(&operation)
                        .expect("fixture DID inception digest"),
                    did,
                    sequence: self.history.inception.sequence.unwrap_or(1),
                    operation,
                    created_at: self.history.events[0].created_at,
                })
                .await?;
        }
        persistence
            .authority_commits()
            .admit_pcr_genesis_unit(&self.unit, self.unit.transactions[0].commit.committed_at)
            .await
    }

    /// Model the separately registered Account that owns private recovery rows.
    pub async fn register_private_owner(
        &self,
        persistence: &dyn coland_storage::PersistenceStore,
    ) -> coland_storage::PersistenceResult<()> {
        let account = &self.history.account;
        persistence
            .accounts()
            .put(&coland_storage::AccountRecord {
                pk: coland_storage::AccountPk(0),
                principal_id: account.principal_id.clone(),
                station_id: account.station_id.clone(),
                localpart: format!("recovery-{}", uuid::Uuid::now_v7().simple()),
                display_name: None,
                biography: None,
                avatar_blob_ref: None,
                created_at: self.history.events[0].created_at,
            })
            .await?;
        Ok(())
    }

    /// Admit the genesis and return the founding device's gate selector, taken
    /// from the admission result rather than from the fixture's own material.
    pub async fn admit_founding_device(
        &self,
        persistence: &dyn PersistenceStore,
    ) -> PersistenceResult<DeviceRevocationGateSelector> {
        let (PcrGenesisCommitOutcome::Committed(result)
        | PcrGenesisCommitOutcome::Duplicate(result)) = self.admit_into(persistence).await?;
        Ok(accepted_selector(
            result.principal_id,
            self.unit.submission.account_authority_id.clone(),
            &result.accepted_device_id,
            &result.commits[1],
        ))
    }

    /// Accept one more device of this principal through the registered
    /// `accepted_device` unit (device-lifecycle.md 5.4): the founding device
    /// approves it in the current generation and signs the Event, the target
    /// key signs its possession proof, and the Station admits Event, Commit
    /// and typed device current in one transaction. The genesis must already
    /// be admitted.
    pub async fn admit_accepted_device(
        &mut self,
        persistence: &dyn PersistenceStore,
        signing_seed: [u8; 32],
    ) -> PersistenceResult<AcceptedDevice> {
        let device_id = DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7()))
            .expect("fixture device id");
        let payload = possession_with_authority(
            &self.history.account,
            DeviceAuthorizationSpec {
                device_id: device_id.clone(),
                signing_seed,
                hpke_seed: [signing_seed[0].wrapping_add(1); 32],
                authorized_by: DeviceOrPrincipalRef::DeviceId(
                    self.history.founding_device_id.clone(),
                ),
                not_before: self.history.commits.last().unwrap().committed_at,
                expires_at: None,
                binding: DeviceAuthorizationBindingKind::AcceptedDevice,
                authorized_device_generation: 1,
                applet_id: None,
            },
            self.history.root_seed,
            self.history.founding_device_signing_seed,
        );
        let event = self.history.event(
            EventKind::DeviceAuthorize,
            serde_json::to_value(payload).expect("fixture authorize payload"),
        );
        self.history.append(vec![event.clone()]);
        let commit = self
            .history
            .commits
            .last()
            .expect("the appended Event has its Commit")
            .clone();
        let queued_at = commit.committed_at;
        let transaction = AuthorityCommitTransaction {
            expected_authority: self.unit.transactions[1].expected_authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
        let (AcceptedDeviceAuthorizationOutcome::Committed(accepted)
        | AcceptedDeviceAuthorizationOutcome::Duplicate(accepted)) = persistence
            .authority_commits()
            .admit_accepted_device_authorization(&transaction, queued_at)
            .await?;
        Ok(AcceptedDevice {
            authorization: accepted_selector(
                self.history.account.principal_id.clone(),
                self.unit.submission.account_authority_id.clone(),
                &device_id,
                &accepted,
            ),
            verification_method: DidUrl::new(format!("{}#{device_id}", self.history.did))
                .expect("accepted device verification method"),
            signing_seed,
        })
    }
}

//! Direct Conversation founding unit and profile admission table at the
//! governing Station's transaction cut
//! (`contact-and-direct-conversation.md` sections 5.4 to 6.2 and 8.4).
//!
//! The founder is a genuinely admitted PCR founding device, so every producer
//! guard is rechecked against the Station's device current. The pair's Contact
//! round is this Station's durable `contacts` row: only Contact admission
//! writes it in production, and the founding transaction reads it as the
//! current founding authority.

#[path = "support/terminal_rows.rs"]
mod terminal_rows;
use arkret_models_collaboration::contact_operations::{
    ContactProducerSigner, ContactRoundEvidenceBundle,
};
use arkret_models_kernel::authority_commit::{
    DirectConversationFoundingUnitKind, DirectConversationFoundingUnitSubmission,
};
use arkret_wire::{AccountId, ActorId, DidCoreId, DidUrl, EventKind, Hash, RealmId};
use coland_storage::authority_ports::*;
use coland_storage::{
    AuthorityCommitTransaction, ConflictCode, ContactStore, CurrentRealmAuthority,
    DirectConversationAdmissionCut, DirectConversationFoundingCommitOutcome,
    DirectConversationFoundingCommitUnit, EventCommitUnitOfWork, EventStore, PersistenceError,
    SelfProducerCommitGuard,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::{
    device_authorization_history, ordinary_realm, pcr_genesis,
};
use coland_storage_postgres::{
    FoundingProfileAdmissionSpy, PgAuthorityCommitStore, PgContactStore, PgEventCommitUnitOfWork,
    PgEventStore, PgPersistenceStore, PgPool,
};
use coland_test_support::{historical_control_source, sidecar_agent, signed_claim};
use diesel::sql_types::{BigInt, Text};
use diesel_async::RunQueryDsl;
use sidecar_agent::{runtime_key_authorization, station_genesis_commit, station_successor};
use terminal_rows::terminal_persistent_rows;

#[derive(diesel::QueryableByName)]
struct StationRow {
    #[diesel(sql_type = Text)]
    station_id: String,
}

#[derive(diesel::QueryableByName)]
struct CountRow {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(diesel::QueryableByName)]
struct DeliveryRow {
    #[diesel(sql_type = Text)]
    peer_id: String,
    #[diesel(sql_type = Text)]
    payload_json: String,
}

const TRUST_DOMAIN: &str = "ak:trust_domain:direct-conversation.example";

struct CanonicalHydrationAdapter;

impl coland_services::hydration::HydrationProjectionAdapter for CanonicalHydrationAdapter {
    fn operation_from_canonical_record(
        &self,
        record: &coland_services::events::AcceptedEvent,
    ) -> Option<arkret_event_draft::ProjectedEventOperation> {
        let event = serde_json::from_value::<arkret_wire::Event>(record.envelope.clone()).ok()?;
        let operation_id =
            arkret_wire::LocalOperationId::new(uuid::Uuid::now_v7().to_string()).ok()?;
        let suite = event
            .require_realm_id()
            .expect("Realm fixture")
            .digest_suite_code()
            .digest_suite();
        arkret_event_draft::ProjectedEventOperation::from_accepted_event(
            operation_id,
            arkret_wire::OperationKind::Create,
            None,
            &event,
            suite,
        )
        .ok()
    }
}

/// A founder with an accepted founding device, a same-Station peer and their
/// accepted Contact round, in which the founder is the responder.
struct Pair {
    pool: PgPool,
    station: DidCoreId,
    station_did: arkret_wire::Did,
    founder: AccountId,
    founder_method: DidUrl,
    founder_signing_seed: [u8; 32],
    founder_guard: SelfProducerCommitGuard,
    founder_leaf_authority:
        arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority,
    peer: AccountId,
    peer_method: DidUrl,
    peer_signing_seed: [u8; 32],
    peer_guard: Option<coland_storage::DeviceRevocationGateSelector>,
    contact_round_digest: Hash,
}

impl Pair {
    fn founder_actor(&self) -> ActorId {
        ActorId::account(self.founder.clone())
    }

    fn peer_actor(&self) -> ActorId {
        ActorId::account(self.peer.clone())
    }

    fn guards(&self) -> [SelfProducerCommitGuard; 5] {
        std::array::from_fn(|_| self.founder_guard.clone())
    }

    fn store(&self) -> PgAuthorityCommitStore {
        PgAuthorityCommitStore {
            pool: self.pool.clone(),
        }
    }
}

fn unique_event_id(seed: &str) -> arkret_wire::EventId {
    arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(format!("{seed}:{}", uuid::Uuid::now_v7()).as_bytes()),
    )
}

fn fixture_hash(byte: char) -> Hash {
    Hash::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
}

fn agent_provision_event(
    controller: &AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    agent_id: &DidCoreId,
    agent_pcr_id: &RealmId,
    created_at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::AgentProvision.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        controller.principal_id.clone(),
        controller.station_id.clone(),
        serde_json::json!({
            "schema": "ak.schema.agent_provision.v1",
            "agent_id": agent_id,
            "controller_principal_id": controller.principal_id,
            "principal_control_realm_id": agent_pcr_id,
            "agent_slug": "direct-helper",
            "accountability_scope": "agent_operator",
            "requested_scope_digest": format!("sha256:{}", "b".repeat(64)),
            "selector_visibility": "private",
            "created_at": arkret_canonical::format_timestamp_canonical(created_at)
        }),
        created_at,
    )
    .unwrap();
    device_authorization_history::sign_event(event, method.clone(), seed)
}

fn fixture_signature(
    issuer: &str,
    at: arkret_canonical::Timestamp,
    transcript: &[u8],
) -> arkret_wire::DetachedObjectSignature {
    let key =
        ed25519_dalek::SigningKey::from_bytes(&arkret_canonical::sha256_bytes(issuer.as_bytes()));
    arkret_wire::DetachedObjectSignature {
        verification_method: DidUrl::new(format!("{issuer}#service-key")).unwrap(),
        created_at: at,
        signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            ed25519_dalek::Signer::sign(&key, transcript).to_bytes(),
        ))
        .unwrap(),
    }
}

fn producer_signer(account: &AccountId) -> ContactProducerSigner {
    let did = account
        .principal_id
        .as_str()
        .replace("ak:did_core:", "did:");
    ContactProducerSigner::direct(
        DidUrl::new(format!("{did}#device")).unwrap(),
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([7_u8; 32])).unwrap(),
    )
    .unwrap()
}

/// A normal-branch Contact round: `requester` asked, `responder` accepted.
fn normal_round(
    requester: &AccountId,
    responder: &AccountId,
    request_event_ref: &arkret_wire::EventId,
    response_event_ref: &arkret_wire::EventId,
    at: arkret_canonical::Timestamp,
) -> ContactRoundEvidenceBundle {
    use arkret_models_collaboration::contact_operations::*;
    let domain = arkret_wire::TrustDomainId::new(TRUST_DOMAIN).unwrap();
    let requester_peer = ContactPeer::Human {
        account_id: requester.clone(),
    };
    let responder_peer = ContactPeer::Human {
        account_id: responder.clone(),
    };
    let source_signature = |account: &AccountId, transcript: &[u8]| {
        fixture_signature(
            historical_control_source::did_for_core(&account.station_id).as_str(),
            at,
            transcript,
        )
    };
    let request_receipt = RequestAcceptanceReceipt::sign_with(
        RequestAcceptanceReceiptCore {
            trust_domain_id: domain.clone(),
            holder: requester_peer.clone(),
            peer: responder_peer.clone(),
            revision: 1,
            predecessor_event_ref: None,
            initial_contact_round_digest: None,
            request_event_ref: request_event_ref.clone(),
            producer_signer: producer_signer(requester),
            accepted_at: at,
            issuer_id: requester.station_id.clone(),
        },
        |bytes| Ok(source_signature(requester, bytes)),
    )
    .unwrap();
    let mut pair = [
        ActorId::account(requester.clone()),
        ActorId::account(responder.clone()),
    ];
    pair.sort_by_key(|actor| arkret_canonical::canonical_json_bytes(actor).unwrap());
    let contact_round = ContactRound::Normal {
        sorted_pair_member_ids: pair,
        request_event_ref: request_event_ref.clone(),
        request_acceptance_receipt_digest: request_receipt.computed_receipt_digest().unwrap(),
    };
    let contact_round_digest = contact_round.compute_id().unwrap();
    let original = |account: &AccountId,
                    peer: &ContactPeer,
                    kind: EventKind,
                    id: &arkret_wire::EventId,
                    mut payload: serde_json::Value| {
        payload["trust_domain_id"] = serde_json::json!(domain);
        payload["peer"] = serde_json::json!(peer);
        payload["revision"] = serde_json::json!(1);
        payload["granted_to_peer_scopes"] = serde_json::json!(["direct_message"]);
        let mut event = arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: RealmId::from_event_id(id),
            },
            ActorId::account(account.clone()),
            payload,
            at,
        )
        .unwrap();
        event.event_id = id.clone();
        event.producer_proof = Some(arkret_wire::ProducerEventProof {
            verification_method: producer_signer(account).verification_method().clone(),
            created_at: at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(arkret_wire::test_support::structural_only_event_signature(
                &id.event_digest(),
            )),
        });
        event
    };
    // These storage admission fixtures are structurally bound originals. Live
    // source/holder cryptography is independently covered by SDK and cotest.
    let request = original(
        requester,
        &responder_peer,
        EventKind::ContactRequested,
        request_event_ref,
        serde_json::json!({"introduction_evidence_digest":fixture_hash('1')}),
    );
    let response = original(
        responder,
        &requester_peer,
        EventKind::ContactAccepted,
        response_event_ref,
        serde_json::json!({"contact_round_digest":contact_round_digest,"request_event_id":request_event_ref,"request_acceptance_receipt_digest":request_receipt.computed_receipt_digest().unwrap()}),
    );
    let normal = NormalResponseAcceptanceReceipt::sign_with(
        domain.clone(),
        None,
        1,
        None,
        contact_round_digest.clone(),
        request_receipt.clone(),
        response_event_ref.clone(),
        producer_signer(responder),
        at,
        responder.station_id.clone(),
        |bytes| Ok(source_signature(responder, bytes)),
    )
    .unwrap();
    let operations = [
        ContactOperationEvidence::Request {
            signed_event: request.clone(),
            request_receipt: request_receipt.clone(),
        },
        ContactOperationEvidence::Response {
            signed_event: response.clone(),
            response_receipt: normal.clone(),
        },
    ];
    let basis = ContactRoundBasis {
        contact_round_digest: contact_round_digest.clone(),
        contact_round: contact_round.clone(),
        request_receipts: vec![request_receipt.clone()],
        normal_response_receipt: normal.clone(),
    };
    let proof = |account: &AccountId, peer: ContactPeer, head: &arkret_wire::EventId| {
        ContactCurrentProof::sign_with(
            domain.clone(),
            ContactPeer::Human {
                account_id: account.clone(),
            },
            peer,
            Some(contact_round_digest.clone()),
            Some(contact_round_digest.clone()),
            account.station_id.clone(),
            head.clone(),
            1,
            vec![ContactScopeInstance {
                contact_scope: ContactScope::DirectMessage,
                grant_event_ref: head.clone(),
            }],
            None,
            at,
            at + jiff::SignedDuration::from_mins(15),
            |bytes| Ok(source_signature(account, bytes)),
        )
        .unwrap()
    };
    let evidence = ContactRoundEvidenceBundle {
        contact_round_digest: contact_round_digest.clone(),
        contact_round,
        request_receipts: vec![request_receipt],
        normal_response_receipt: normal,
        current_proofs: vec![
            proof(requester, responder_peer, request_event_ref),
            proof(responder, requester_peer, response_event_ref),
        ],
        initial_identity: ContactInitialIdentity {
            trust_domain_id: domain,
            round: basis,
            events: vec![request.clone(), response.clone()],
        },
        round_events: vec![request, response],
        scope_grants: operations.to_vec(),
        current_operations: operations,
    };
    evidence.validate_shape().unwrap();
    evidence
}

/// Record the pair's accepted Contact the way Contact admission leaves it.
async fn accept_contact(
    pool: &PgPool,
    requester: &AccountId,
    responder: &AccountId,
    status: &str,
) -> Hash {
    let at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap();
    let request_event_ref = unique_event_id("contact-request");
    let response_event_ref = unique_event_id("contact-response");
    let evidence = normal_round(
        requester,
        responder,
        &request_event_ref,
        &response_event_ref,
        at,
    );
    let contact_round_digest = evidence.contact_round_digest.clone();
    let mut current =
        arkret_models_collaboration::contact_operations::ContactPrivateState::default();
    for op in &evidence.current_operations {
        current.apply_confirmed(op.clone()).unwrap();
    }
    current
        .establish(evidence.basis(), evidence.round_events.clone())
        .unwrap();
    for direction in &mut current.directions {
        direction.current_proof = evidence
            .current_proofs
            .iter()
            .find(|p| p.holder == *direction.head_operation.holder())
            .cloned();
    }
    PgContactStore { pool: pool.clone() }
        .put(&coland_storage::ContactRecord {
            requester_id: ActorId::account(requester.clone()),
            target_id: ActorId::account(responder.clone()),
            contact_round_digest: Some(contact_round_digest.clone()),
            granted_to_target_scopes: vec!["direct_message".to_owned()],
            granted_to_requester_scopes: vec!["direct_message".to_owned()],
            status: status.to_owned(),
            pending_incoming_admitted: true,
            request_event_ref: Some(request_event_ref),
            request_slot_states: evidence
                .current_operations
                .iter()
                .map(|op| coland_storage::ContactRequestSlotState {
                    owner_id: op.holder().contact_actor_id(),
                    peer_id: op.peer().contact_actor_id(),
                    version: op.revision(),
                    head_event_ref: op.event().event_id.clone(),
                    operation_digest: Some(
                        Hash::new(arkret_canonical::canonical_sha256(op).unwrap()).unwrap(),
                    ),
                    request_choice: None,
                })
                .collect(),
            request_receipts: evidence.request_receipts.clone(),
            request_mirror_receipts: Vec::new(),
            contact_round_evidence: Some(evidence),
            current_state: current,

            response_event_ref: Some(response_event_ref),
            tombstone_event_ref: None,
            message: None,
            peer_host_id: None,
            peer_service_resolution: None,
            created_at: at,
            updated_at: at,
        })
        .await
        .unwrap();
    contact_round_digest
}

async fn pair(pool: &PgPool) -> Pair {
    pair_with_station(
        pool,
        "did:web:direct-conversation-contract.example"
            .parse()
            .unwrap(),
    )
    .await
}

async fn pair_with_station(pool: &PgPool, station_did: arkret_wire::Did) -> Pair {
    let expected_station = arkret_wire::project_did_to_core_id(&station_did).unwrap();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "INSERT INTO device_inventory_station(singleton,station_id) \
         VALUES(TRUE,$1) \
         ON CONFLICT(singleton) DO NOTHING",
    )
    .bind::<Text, _>(expected_station.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    let station =
        diesel::sql_query("SELECT station_id FROM device_inventory_station WHERE singleton")
            .get_result::<StationRow>(&mut *conn)
            .await
            .unwrap();
    drop(conn);
    let station = DidCoreId::new(station.station_id).unwrap();
    assert_eq!(station, expected_station);
    let pcr = pcr_genesis::PcrGenesisFixture::new(station_did.clone());
    let selector = Box::pin(pcr.admit_founding_device(&PgPersistenceStore::new(pool.clone())))
        .await
        .expect("accepted founder PCR genesis");
    let founder = pcr.history.account.clone();
    ordinary_realm::human_profile::register_fixture_signer(
        &pcr.history.account,
        pcr.history.device_verification_method.clone(),
        pcr.history.founding_device_signing_seed,
    );
    let peer_pcr = pcr_genesis::PcrGenesisFixture::new_with(
        station_did,
        device_authorization_history::DeviceHistoryFixtureOptions {
            local_id: format!("dc-peer-{}", uuid::Uuid::now_v7().simple()),
            founding_device_id: arkret_wire::DeviceId::new(
                "ak:device:01904100-0000-7000-8000-000000000082",
            )
            .unwrap(),
            founding_device_signing_seed: [82; 32],
            ..Default::default()
        },
    );
    let peer_selector =
        Box::pin(peer_pcr.admit_founding_device(&PgPersistenceStore::new(pool.clone())))
            .await
            .expect("accepted independent peer PCR genesis");
    let peer = peer_pcr.history.account.clone();
    ordinary_realm::human_profile::register_fixture_signer(
        &peer,
        peer_pcr.history.device_verification_method.clone(),
        peer_pcr.history.founding_device_signing_seed,
    );
    let contact_round_digest = accept_contact(pool, &peer, &founder, "accepted").await;
    Pair {
        pool: pool.clone(),
        station_did: pcr.history.station_did.clone(),
        station,
        founder,
        founder_method: pcr.history.device_verification_method.clone(),
        founder_signing_seed: pcr.history.founding_device_signing_seed,
        founder_leaf_authority: founder_leaf_authority(&pcr, &selector),
        founder_guard: SelfProducerCommitGuard::HumanDevice(selector),
        peer,
        peer_method: peer_pcr.history.device_verification_method.clone(),
        peer_signing_seed: peer_pcr.history.founding_device_signing_seed,
        peer_guard: Some(peer_selector),
        contact_round_digest,
    }
}

async fn contract_pool() -> (TestDatabase, PgPool) {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    (database, pool)
}

/// One Event genuinely signed by the accepted founding device.
fn authored(
    kind: EventKind,
    scope_ref: arkret_wire::ScopeRef,
    actor: ActorId,
    pair: &Pair,
    payload: serde_json::Value,
    semantic_refs: Vec<arkret_wire::SemanticRef>,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        kind.as_str(),
        scope_ref,
        actor,
        payload,
        at,
    )
    .unwrap();
    event.semantic_refs = semantic_refs;
    if kind == EventKind::MlsGenesis {
        event.authorization_ref =
            Some(arkret_wire::AuthorizationRef::new(BOOTSTRAP_SOURCE).unwrap());
    }
    if event.actor_id == pair.peer_actor() && pair.peer_guard.is_some() {
        return device_authorization_history::sign_event(
            event,
            pair.peer_method.clone(),
            pair.peer_signing_seed,
        );
    }
    device_authorization_history::sign_event(
        event,
        pair.founder_method.clone(),
        pair.founder_signing_seed,
    )
}

/// Knobs a refusal case turns on an otherwise exact founding unit.
#[derive(Clone)]
struct UnitShape {
    author: ActorId,
    other: ActorId,
    salt: String,
    join_rule: &'static str,
    discoverability: &'static str,
    authority_ref: arkret_wire::SemanticRef,
}

impl UnitShape {
    fn exact(pair: &Pair) -> Self {
        Self {
            author: pair.founder_actor(),
            other: pair.peer_actor(),
            salt: salt(),
            join_rule: "closed",
            discoverability: "invite_only",
            authority_ref: arkret_wire::SemanticRef::new(
                pair.contact_round_digest.to_string(),
                "direct_conversation_contact_round",
            ),
        }
    }
}

fn salt() -> String {
    arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
        uuid::Uuid::now_v7().as_bytes(),
    ))
}

async fn founding_unit(
    pair: &Pair,
    shape: &UnitShape,
    idempotency_key: arkret_wire::UuidV7,
    at: arkret_canonical::Timestamp,
) -> DirectConversationFoundingCommitUnit {
    Box::pin(founding_unit_with_group(pair, shape, idempotency_key, at))
        .await
        .0
}

async fn founding_unit_with_group(
    pair: &Pair,
    shape: &UnitShape,
    idempotency_key: arkret_wire::UuidV7,
    at: arkret_canonical::Timestamp,
) -> (
    DirectConversationFoundingCommitUnit,
    arkret_mls::ArkretMlsGroup,
    arkret_mls::MlsPublicGroupTracker,
    arkret_wire::ScopeRef,
) {
    let create = authored(
        EventKind::RealmCreate,
        arkret_wire::ScopeRef::RealmGenesis,
        shape.author.clone(),
        pair,
        serde_json::json!({"object":{
            "schema":"ak.schema.realm_genesis.v1",
            "purpose":"direct_conversation",
            "genesis_salt":shape.salt,
            "trust_domain":TRUST_DOMAIN,
            "security_class":"standard",
            "governance_station_id":pair.station,
            "initial_join_rule":shape.join_rule,
            "initial_history_access":"since_join",
            "initial_encryption_backup_policy":arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
            "initial_discoverability":shape.discoverability
        }}),
        vec![shape.authority_ref.clone()],
        at,
    );
    let realm_id = RealmId::from_event_id(&create.event_id);
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let join = |member: &ActorId, controller_generation_ref: Option<&arkret_wire::EventId>| {
        let mut payload = serde_json::json!({
            "realm_id":realm_id,
            "member_actor_id":member,
            "membership":"join",
            "reason":"direct_conversation_bootstrap"
        });
        if shape.authority_ref.role == "direct_conversation_agent_provision"
            && member == &shape.other
        {
            payload["agent_controller_binding"] = serde_json::json!({
                "controller_account_id": shape.author.as_account_id().unwrap(),
                "controller_membership_generation_event_id": controller_generation_ref.unwrap(),
            });
        }
        authored(
            EventKind::MemberState,
            scope.clone(),
            shape.author.clone(),
            pair,
            payload,
            Vec::new(),
            at,
        )
    };
    let founder_join = join(&shape.author, None);
    let peer_join = join(&shape.other, Some(&founder_join.event_id));
    let strand = authored(
        EventKind::StrandCreate,
        scope.clone(),
        shape.author.clone(),
        pair,
        serde_json::json!({"object":{
            "schema":"ak.schema.strand.v1",
            "realm_id":realm_id,
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Direct conversation"},
            "state":"active",
            "created_by":shape.author,
            "created_at":arkret_canonical::format_timestamp_canonical(at)
        }}),
        Vec::new(),
        at,
    );
    let (founder, device, account, seed) =
        if shape.author == pair.peer_actor() && pair.peer_guard.is_some() {
            (
                pair.peer_actor(),
                pair.peer_guard.as_ref().unwrap(),
                &pair.peer,
                pair.peer_signing_seed,
            )
        } else {
            let SelfProducerCommitGuard::HumanDevice(device) = &pair.founder_guard else {
                unreachable!()
            };
            (
                pair.founder_actor(),
                device,
                &pair.founder,
                pair.founder_signing_seed,
            )
        };
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        founder.clone(),
        arkret_wire::DeviceId::new(device.device_id.clone()).unwrap(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &coland_storage_postgres::PgPersistenceStore::new(pair.pool.clone()),
            account,
            &device.authorization_ref.event_id,
            at,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let binding =
        arkret_models_crypto::MlsGovernanceBindingPayload::realm(realm_id.clone(), None, 0, 0, 0)
            .unwrap();
    let encryption_group = identity
        .create_group_with_governance_binding(&scope, &binding)
        .unwrap();
    let (group_info, ratchet_tree) = encryption_group.public_group_state_bytes().unwrap();
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &group_info,
        &ratchet_tree,
        encryption_group.group_id().as_str(),
        0,
    )
    .unwrap();
    let mut genesis_payload = mls_genesis_payload(pair, &realm_id);
    genesis_payload["group_info_ref"] =
        serde_json::to_value(arkret_wire::BlobRef::from_bytes(&group_info)).unwrap();
    genesis_payload["ratchet_tree_ref"] =
        serde_json::to_value(arkret_wire::BlobRef::from_bytes(&ratchet_tree)).unwrap();
    genesis_payload["creator_leaf_authority"] = serde_json::json!({
        "leaf_signature_key_base64url":arkret_canonical::base64url_encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
        "endpoint":arkret_wire::EndpointId::Device{device_id:arkret_wire::DeviceId::new(device.device_id.clone()).unwrap()},
        "authorization_event_id":device.authorization_ref.event_id,
    });
    let genesis = authored(
        EventKind::MlsGenesis,
        scope.clone(),
        shape.author.clone(),
        pair,
        genesis_payload,
        vec![arkret_wire::SemanticRef::new(
            create.event_id.as_str(),
            "direct_conversation_founding_unit",
        )],
        at,
    );
    let events = [create, founder_join, peer_join, strand, genesis];
    let authority = CurrentRealmAuthority {
        realm_id: realm_id.clone(),
        generation: 0,
        service_id: pair.station.clone(),
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            events[0].event_id.clone(),
        ),
        last_handoff_ref: None,
    };
    let mut previous = None;
    let mut prepared = Vec::new();
    for (index, event) in events.iter().cloned().enumerate() {
        // Either Contact participant may sign the entire unit.
        let fact = if shape.author == pair.founder_actor()
            || (shape.author == pair.peer_actor() && pair.peer_guard.is_some())
        {
            pair.store()
                .prepare_account_device_signer_fact(&event, at)
                .await
                .unwrap()
        } else {
            None
        };
        let mut commit = arkret_wire::StreamCommit {
            producer_signer_fact_digest: fact.as_ref().map(|fact| fact.digest().unwrap()),
            commit_id: arkret_wire::StreamCommitId::from_digest([0; 32]),

            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            stream_position: index as u64,
            previous_commit_ref: previous.clone(),
            event_ref: event.event_id.clone(),
            governance_generation: 0,
            authority_ref: authority.authority_ref.clone(),
            committed_at: at,
            signature: ordinary_realm::signature_for_did(&pair.station_did, at),
        };
        let identity =
            arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"])
                .unwrap();
        commit.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&identity).unwrap(),
            ));
        commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            DidUrl::new(format!("{}#authority", pair.station_did.clone())).unwrap(),
            at,
            &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
        )
        .unwrap();
        previous = Some(commit.commit_id.clone());
        prepared.push(AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: fact.map(Into::into),
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        });
    }
    let mut transactions: [AuthorityCommitTransaction; 5] = prepared.try_into().unwrap();
    transactions[4].mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope.clone(),
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [founder].into_iter().collect(),
        consumed_proposals: Vec::new(),
        public_blobs: vec![public_blob(&group_info), public_blob(&ratchet_tree)],
    });
    let mut events = events.map(arkret_wire::EventAdmissionSubmission::new);
    events[4].mls_group_state_material = Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
        &group_info,
        &ratchet_tree,
    ));
    (
        DirectConversationFoundingCommitUnit {
            submission: DirectConversationFoundingUnitSubmission {
                unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
                idempotency_key,
                events,
            },
            transactions,
        },
        encryption_group,
        tracker,
        scope,
    )
}

fn key() -> arkret_wire::UuidV7 {
    arkret_wire::UuidV7::new(uuid::Uuid::now_v7()).unwrap()
}

fn now() -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str, realm_id: &RealmId) -> i64 {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(sql)
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<CountRow>(&mut *conn)
        .await
        .unwrap()
        .count
}

/// Every durable row a founding unit or a later Event can leave for `realm_id`.
async fn footprint(pool: &PgPool, realm_id: &RealmId) -> [i64; 5] {
    [
        count(
            pool,
            "SELECT COUNT(*) AS count FROM realm_authorities WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM canonical_events WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM stream_commits WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM direct_conversation_founding_slots WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM member_state_current_states WHERE realm_id=$1",
            realm_id,
        )
        .await,
    ]
}

fn refusal_code<T: std::fmt::Debug>(outcome: Result<T, PersistenceError>) -> ConflictCode {
    match outcome {
        Err(PersistenceError::Conflict(detail)) => ConflictCode::from_detail(&detail)
            .unwrap_or_else(|| panic!("unregistered refusal {detail}")),
        other => panic!("expected a registered refusal, got {other:?}"),
    }
}

fn realm_of(unit: &DirectConversationFoundingCommitUnit) -> RealmId {
    unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture")
}

async fn exact_genesis_scan(
    store: &PgAuthorityCommitStore,
    realm: &RealmId,
    account: &AccountId,
    station: &DidCoreId,
) -> arkret_wire::StreamScanResponseBody {
    use coland_storage::AccountStreamScan;
    let scan = store
        .scan_stream_for_account(
            &arkret_wire::StreamScanRequestBody {
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                direction: arkret_wire::StreamScanDirection::Before(Some(1)),
                limit: 1,
            },
            account,
            station,
        )
        .await
        .unwrap();
    let AccountStreamScan::Page(page) = scan else {
        panic!("the actual founding member's held interval must be provable");
    };
    page
}

#[tokio::test]
async fn direct_subscriptions_bind_both_readers_to_the_exact_founding_policy() {
    use coland_storage::AccountRealmStreamList;

    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    let DirectConversationFoundingCommitOutcome::Committed(commits) = store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap()
    else {
        panic!("actual founding must commit");
    };
    let realm = realm_of(&unit);
    let mut digests = std::collections::BTreeSet::new();
    for reader in [&pair.founder, &pair.peer] {
        let cut = store
            .realm_stream_subscription_cut(&realm, reader, &pair.station)
            .await
            .unwrap();
        let AccountRealmStreamList::Listed(streams) = cut.listing else {
            panic!("the founding policy must authorize subscription");
        };
        assert_eq!(streams.len(), 1);
        assert_eq!(
            streams[0].readable_floor.as_ref().unwrap().floor_commit_id,
            commits[0].commit_id
        );
        assert!(digests.insert(cut.history_digest.unwrap()));
    }

    // Fault only the policy projection. A valid membership alone is insufficient.
    for mutation in [
        "value=jsonb_set(value,'{initial_history_access}',to_jsonb('all_history_for_current_members'::text))",
        "value=jsonb_set(value,'{initial_history_access}',to_jsonb('since_join'::text)), current_commit_id='missing'",
    ] {
        let mut conn = pool.get().await.unwrap();
        let affected = diesel::sql_query(format!(
            "UPDATE realm_bootstrap_current_states SET {mutation} WHERE realm_id=$1 AND state_family='realm_genesis'"
        )).bind::<Text, _>(realm.as_str()).execute(&mut *conn).await.unwrap();
        assert_eq!(affected, 1);
        drop(conn);
        let cut = store
            .realm_stream_subscription_cut(&realm, &pair.founder, &pair.station)
            .await
            .unwrap();
        assert!(!matches!(cut.listing, AccountRealmStreamList::Listed(_)));
        assert!(cut.history_digest.is_none());
    }
}

#[tokio::test]
async fn direct_founding_members_read_exact_genesis_and_unmatched_slot_keeps_join_floor() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    let DirectConversationFoundingCommitOutcome::Committed(commits) = store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap()
    else {
        panic!("actual founding must commit");
    };
    let realm = realm_of(&unit);
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let readers = store
        .replica_bootstrap_readers(&stream, &pair.station)
        .await
        .unwrap();
    assert_eq!(readers.len(), 2);
    assert!(readers.contains(&(pair.founder.clone(), commits[1].clone())));
    assert!(readers.contains(&(pair.peer.clone(), commits[2].clone())));
    for account in [&pair.founder, &pair.peer] {
        let page = exact_genesis_scan(&store, &realm, account, &pair.station).await;
        let cut = store
            .realm_stream_subscription_cut(&realm, account, &pair.station)
            .await
            .unwrap();
        let coland_storage::AccountRealmStreamList::Listed(rows) = cut.listing else {
            panic!("a Direct founder must be able to subscribe without a settings Event");
        };
        assert!(cut.history_digest.is_some());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].readable_floor, page.readable_floor);
        let floor = page.readable_floor.unwrap();
        assert_eq!(floor.oldest_position, 0);
        assert_eq!(floor.floor_commit_id, commits[0].commit_id);
        assert_eq!(
            floor.floor_reason,
            arkret_wire::ReadableFloorReason::StreamStart
        );
        assert_eq!(
            page.committed_events,
            vec![arkret_wire::CommittedEventView::Full(
                arkret_wire::CommittedEventFullView {
                    event: unit.transactions[0].event.clone(),
                    commit: commits[0].clone(),
                }
            )]
        );
    }
    // Bootstrap must retain the exact canonical disclosure of both founding
    // members. The old join-position override changes the original snapshot
    // even though every current row and stream head is already complete.
    for (account, join) in [(&pair.founder, &commits[1]), (&pair.peer, &commits[2])] {
        let canonical = coland_storage_postgres::account_snapshot_material(&pool, &realm, account)
            .await
            .unwrap()
            .unwrap();
        let bootstrap = store
            .member_station_bootstrap_material(&realm, account, &join.commit_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bootstrap, canonical);
        assert_eq!(
            store
                .member_station_bootstrap_floor(&realm, account, &join.commit_id)
                .await
                .unwrap(),
            Some(0)
        );
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let method = DidUrl::new(format!("{}#authority", pair.station_did)).unwrap();
        let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
            &bootstrap, method, &key, at,
        )
        .unwrap();
        assert!(coland_storage::signed_snapshot_matches_material(
            &snapshot, &canonical
        ));
        let mut old_bootstrap = bootstrap.clone();
        old_bootstrap.retention_and_history_floor.stream_floors[0].oldest_position =
            join.stream_position;
        assert!(!coland_storage::signed_snapshot_matches_material(
            &snapshot,
            &old_bootstrap
        ));
        assert_eq!(
            store
                .member_station_bootstrap_floor(&realm, account, &commits[4].commit_id)
                .await
                .unwrap(),
            None
        );
    }
    // A stored slot is not enough if its genesis differs from the real held
    // stream start. It must not grant an unrelated join history before itself.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE direct_conversation_founding_slots \
         SET commits_json=jsonb_set(commits_json,'{0,commit_id}',to_jsonb($2::text)) \
         WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(commits[4].commit_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert!(
        store
            .replica_bootstrap_readers(&stream, &pair.station)
            .await
            .is_err()
    );
    for account in [&pair.founder, &pair.peer] {
        let page = exact_genesis_scan(&store, &realm, account, &pair.station).await;
        assert!(page.committed_events.is_empty());
        let floor = page.readable_floor.unwrap();
        let join = if account == &pair.founder {
            &commits[1]
        } else {
            &commits[2]
        };
        assert_eq!(
            store
                .member_station_bootstrap_floor(&realm, account, &join.commit_id)
                .await
                .unwrap(),
            Some(join.stream_position)
        );
        let bootstrap = store
            .member_station_bootstrap_material(&realm, account, &join.commit_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            bootstrap.retention_and_history_floor.stream_floors[0].oldest_position,
            join.stream_position
        );
        assert_eq!(floor.oldest_position, join.stream_position);
        assert_eq!(floor.floor_commit_id, join.commit_id);
        assert_eq!(
            floor.floor_reason,
            arkret_wire::ReadableFloorReason::MembershipJoin
        );
    }
    // Matching genesis/join coordinates are still insufficient when any one
    // of the five slot Commits is not the actual held atomic prefix.
    let mut incomplete = commits.clone();
    incomplete[3].commit_id = arkret_wire::StreamCommitId::from_digest([99; 32]);
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE direct_conversation_founding_slots SET commits_json=$2 WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<diesel::sql_types::Jsonb, _>(serde_json::to_value(incomplete).unwrap())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let page = exact_genesis_scan(&store, &realm, &pair.founder, &pair.station).await;
    assert!(
        store
            .replica_bootstrap_readers(&stream, &pair.station)
            .await
            .is_err()
    );
    assert!(page.committed_events.is_empty());
    let floor = page.readable_floor.unwrap();
    assert_eq!(
        store
            .member_station_bootstrap_floor(&realm, &pair.founder, &commits[1].commit_id)
            .await
            .unwrap(),
        Some(commits[1].stream_position)
    );
    assert_eq!(floor.oldest_position, commits[1].stream_position);
    assert_eq!(floor.floor_commit_id, commits[1].commit_id);
    assert_eq!(
        floor.floor_reason,
        arkret_wire::ReadableFloorReason::MembershipJoin
    );
}

#[tokio::test]
async fn direct_participation_inherits_accepted_fixed_baseline_without_a_policy_event() {
    use coland_storage::AgentParticipationStore;
    use coland_storage_postgres::PgAgentParticipationStore;

    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), now()).await;
    let realm = realm_of(&unit);
    let strand = unit.facts().unwrap().main_strand_id;
    assert!(matches!(
        pair.store()
            .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), now())
            .await
            .unwrap(),
        DirectConversationFoundingCommitOutcome::Committed(_)
    ));
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) AS count FROM realm_policy_bundle_current_states WHERE realm_id=$1",
            &realm
        )
        .await,
        0
    );
    let participation = PgAgentParticipationStore { pool: pool.clone() };
    let scopes = vec![format!("realm:{realm}"), format!("strand:{realm}:{strand}")];
    let rows = participation
        .ceilings_for_scope_keys(&scopes)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (row, scope) in rows.iter().zip(&scopes) {
        assert_eq!(row["scope_key"], *scope);
        assert_eq!(row["message_creation_allowed"], true);
    }
    // A profile label or a slot cannot substitute for a covering current
    // Commit. Corrupting that coordinate must make the same read unresolved.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE realm_bootstrap_current_states SET current_stream_position=current_stream_position+1 WHERE realm_id=$1 AND state_family='realm_genesis'")
        .bind::<Text,_>(realm.as_str()).execute(&mut *conn).await.unwrap();
    assert!(
        participation
            .ceilings_for_scope_keys(&scopes)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn founding_unit_commits_five_consecutive_commits_and_exact_retry_replays_them() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let idempotency_key = key();
    let shape = UnitShape::exact(&pair);
    let at = now();
    let unit = founding_unit(&pair, &shape, idempotency_key, at).await;
    let facts = unit.facts().unwrap();
    let realm_id = realm_of(&unit);

    let mut incomplete = unit.clone();
    incomplete.transactions[4].mls_state = None;
    assert!(
        store
            .admit_self_direct_conversation_founding_unit(&incomplete, &pair.guards(), at)
            .await
            .is_err()
    );
    assert_eq!(footprint(&pool, &realm_id).await, [0; 5]);

    let DirectConversationFoundingCommitOutcome::Committed(commits) = store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap()
    else {
        panic!("the first founding unit commits");
    };
    for transaction in &unit.transactions {
        let SelfProducerCommitGuard::HumanDevice(guard) = &pair.founder_guard else {
            unreachable!()
        };
        let selector = arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                actor: pair.founder_actor(),
                device_id: arkret_wire::DeviceId::new(guard.device_id.clone()).unwrap(),
                verification_method: pair.founder_method.clone(),
                committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                    event_id: transaction.event.event_id.clone(),
                    commit_id: transaction.commit.commit_id.clone(),
                    stream_position: transaction.commit.stream_position,
                },
            },
        };
        let frozen = store
            .historical_producer_signer_key(&realm_id, &selector)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frozen.selector(), &selector);
        assert_eq!(
            frozen.key().unwrap().authorization_ref,
            guard.authorization_ref
        );
        assert_ne!(
            frozen
                .key()
                .unwrap()
                .authorization_ref
                .stream_ref
                .require_realm_id()
                .unwrap(),
            &realm_id
        );
        let authorization = store
            .committed_event(&guard.authorization_ref.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            frozen.accepted_at(),
            Some(authorization.commit.committed_at)
        );
    }
    for (position, commit) in commits.iter().enumerate() {
        assert_eq!(commit.stream_position, position as u64);
        assert_eq!(commit.event_ref, unit.transactions[position].event.event_id);
        assert_eq!(
            commit.previous_commit_ref.as_ref(),
            position
                .checked_sub(1)
                .map(|previous| &commits[previous].commit_id)
        );
        let accepted = store
            .committed_event(&commit.event_ref)
            .await
            .unwrap()
            .expect("every founding Event is committed");
        assert_eq!(accepted.commit, *commit);
    }
    assert_eq!(footprint(&pool, &realm_id).await, [1, 5, 5, 1, 2]);
    assert_eq!(facts.realm_id, realm_id);
    // Both joins belong to the same accepted unit as position zero. The
    // caller scan and snapshot must agree on that original stream-start floor.
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 5,
    };
    for account in [&pair.founder, &pair.peer] {
        let coland_storage::AccountStreamScan::Page(page) = store
            .scan_stream_for_account(&request, account, &pair.station)
            .await
            .unwrap()
        else {
            panic!("founding member must read its accepted unit");
        };
        assert_eq!(
            page.readable_floor,
            Some(arkret_wire::ReadableFloor {
                oldest_position: 0,
                floor_commit_id: commits[0].commit_id.clone(),
                floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
            })
        );
        assert_eq!(page.committed_events.len(), 5);
        for (position, row) in page.committed_events.iter().enumerate() {
            assert_eq!(row.commit(), &commits[position]);
            assert_eq!(
                row.reducer_input(),
                Some(&unit.transactions[position].event)
            );
        }
        let snapshot =
            coland_storage_postgres::account_snapshot_material(&pool, &realm_id, account)
                .await
                .unwrap()
                .expect("founding member snapshot");
        assert_eq!(
            snapshot.retention_and_history_floor.stream_floors,
            vec![arkret_wire::StreamHistoryFloor {
                stream_ref: request.stream_ref.clone(),
                oldest_position: 0,
            }]
        );
    }
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) AS count FROM strand_current_states WHERE realm_id=$1",
            &realm_id,
        )
        .await,
        1,
        "the main Strand current is written with the unit"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) AS count FROM realm_bootstrap_current_states \
             WHERE realm_id=$1 AND state_family='realm_genesis'",
            &realm_id,
        )
        .await,
        1
    );

    // Sections 5.5 and 9.1.1: the self carrier takes neither the founding
    // evidence nor any founding receipt or coordinate, and the outcome
    // carries no receipt.
    let carrier = serde_json::to_value(
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::DirectConversationFounding(
            unit.submission.clone(),
        ),
    )
    .unwrap();
    serde_json::from_value::<
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    >(carrier.clone())
    .expect("the exact carrier parses");
    for (member, value) in [
        (
            "founding_authority_evidence",
            serde_json::json!({"kind":"human"}),
        ),
        ("realm_id", serde_json::to_value(&realm_id).unwrap()),
    ] {
        let mut injected = carrier.clone();
        injected[member] = value;
        assert!(
            serde_json::from_value::<
                arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
            >(injected)
            .is_err(),
            "{member} is not a member of the self founding carrier"
        );
    }
    // An exact retry re-signed later still answers with the original five
    // byte-identical Commits; the fifth committed_at never moves.
    let later = at + jiff::SignedDuration::from_secs(5);
    let mut retry = unit.clone();
    for transaction in &mut retry.transactions {
        transaction.commit.committed_at = later;
        transaction.commit.signature = ordinary_realm::signature(&pair.station, later);
    }
    assert_eq!(retry.facts().unwrap(), facts);
    let DirectConversationFoundingCommitOutcome::Duplicate(replayed) = store
        .admit_self_direct_conversation_founding_unit(&retry, &pair.guards(), later)
        .await
        .unwrap()
    else {
        panic!("an exact retry is a duplicate");
    };
    assert_eq!(
        serde_json::to_vec(&replayed).unwrap(),
        serde_json::to_vec(&commits).unwrap()
    );
    assert_eq!(replayed[4].committed_at, at);

    // The same key with another unit is a duplicate conflict; another key with
    // another unit for the same pair finds the founder's slot closed.
    let other = UnitShape {
        salt: salt(),
        ..shape.clone()
    };
    let conflicting = founding_unit(&pair, &other, idempotency_key, later).await;
    assert_eq!(
        refusal_code(
            store
                .admit_self_direct_conversation_founding_unit(&conflicting, &pair.guards(), later)
                .await
        ),
        ConflictCode::DuplicateConflict
    );
    assert_eq!(footprint(&pool, &realm_of(&conflicting)).await, [0; 5]);
    let second = founding_unit(&pair, &other, key(), later).await;
    assert_eq!(
        refusal_code(
            store
                .admit_self_direct_conversation_founding_unit(&second, &pair.guards(), later)
                .await
        ),
        ConflictCode::DirectConversationSlotAlreadyCommitted
    );
    assert_eq!(footprint(&pool, &realm_of(&second)).await, [0; 5]);
    assert_eq!(footprint(&pool, &realm_id).await, [1, 5, 5, 1, 2]);
}

#[tokio::test]
async fn committed_direct_conversation_founding_rebuilds_resolver_projection_after_restart() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    let realm = realm_of(&unit);
    let live = coland_services::projection::ProjectionService::new(
        &"ak:did_core:web:dm-live-test.example".parse().unwrap(),
        &[1; 32],
    )
    .unwrap();
    let operations = unit
        .transactions
        .iter()
        .map(|transaction| {
            arkret_event_draft::ProjectedEventOperation::from_accepted_event(
                arkret_wire::LocalOperationId::new(uuid::Uuid::now_v7().to_string()).unwrap(),
                arkret_wire::OperationKind::Create,
                None,
                &transaction.event,
                arkret_canonical::DigestSuite::Sha256,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let staged = live.stage_realm_bootstrap(&operations, true).unwrap();
    pair.store()
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap();
    let strand = arkret_wire::StrandId::from_event_id(&unit.transactions[3].event.event_id);
    live.install_staged_realm_bootstrap(staged).unwrap();
    assert!(
        !live
            .snapshot()
            .realm_ordinary_writes_blocked(realm.as_str())
    );
    assert!(
        live.snapshot()
            .member(realm.as_str(), &pair.peer_actor().to_string())
            .is_some()
    );
    for _ in 0..2 {
        let projection = coland_services::projection::ProjectionService::new(
            &"ak:did_core:web:dm-restart-test.example".parse().unwrap(),
            &[1; 32],
        )
        .unwrap();
        let persistence = PgPersistenceStore::new(pool.clone());
        projection
            .hydrate_from_persistence(&persistence, &CanonicalHydrationAdapter, [realm.clone()])
            .await
            .unwrap();
        let state = projection.snapshot();
        assert!(!state.realm_ordinary_writes_blocked(realm.as_str()));
        assert!(
            state
                .member(realm.as_str(), &pair.founder_actor().to_string())
                .is_some()
        );
        assert!(
            state
                .member(realm.as_str(), &pair.peer_actor().to_string())
                .is_some()
        );
        assert!(state.strands.contains_key(strand.as_str()));
    }

    // Keep the signed founding originals but remove the founder join from
    // the stream index. The peer join now skips a readable Commit.
    let mut conn = pool.get().await.unwrap();
    assert_eq!(
        diesel::sql_query(
            "UPDATE stream_commits SET stream_key=stream_key || '-detached' WHERE commit_id=$1"
        )
        .bind::<Text, _>(unit.transactions[1].commit.commit_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap(),
        1
    );
    drop(conn);
    let projection = coland_services::projection::ProjectionService::new(
        &"ak:did_core:web:damaged-dm-restart.example"
            .parse()
            .unwrap(),
        &[1; 32],
    )
    .unwrap();
    let error = projection
        .hydrate_from_persistence(
            &PgPersistenceStore::new(pool),
            &CanonicalHydrationAdapter,
            [realm.clone()],
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("skipped readable position 1"),
        "{error}"
    );
    assert!(!projection.snapshot().strands.contains_key(strand.as_str()));
}

#[tokio::test]
async fn cross_station_founding_commits_one_exact_peer_delivery_atomically() {
    let (_database, pool) = contract_pool().await;
    let mut pair = pair(&pool).await;
    let remote_station = DidCoreId::new(format!(
        "ak:did_core:web:dc-remote-{}.example",
        uuid::Uuid::now_v7().simple()
    ))
    .unwrap();
    pair.peer = AccountId::new(pair.peer.principal_id.clone(), remote_station.clone());
    pair.contact_round_digest = accept_contact(&pool, &pair.peer, &pair.founder, "accepted").await;
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    let commits = match pair
        .store()
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap()
    {
        DirectConversationFoundingCommitOutcome::Committed(commits) => commits,
        _ => panic!("the cross-Station founding unit must commit once"),
    };
    let mut conn = pool.get().await.unwrap();
    let rows = diesel::sql_query(
        "SELECT peer_id,payload_json FROM federation_outbox WHERE idempotency_key=$1",
    )
    .bind::<Text, _>(format!(
        "direct-conversation-founding:{}",
        unit.facts().unwrap().founding_unit_digest
    ))
    .load::<DeliveryRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].peer_id, remote_station.as_str());
    let request: arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody =
        serde_json::from_str(&rows[0].payload_json).unwrap();
    let arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(
        request,
    ) = request
    else {
        panic!("the delivery must use registered_atomic_unit");
    };
    let arkret_models_collaboration::authority_commit::PeerRegisteredAtomicUnit::DirectConversationFounding(
        delivered,
    ) = request.unit;
    for (index, item) in delivered.committed_events.iter().enumerate() {
        let expected =
            arkret_wire::EventAdmissionSubmission::new(unit.transactions[index].event.clone());
        assert_eq!(item.event_submission, expected);
        assert!(item.event_submission.mls_group_state_material.is_none());
        assert_eq!(item.source_commit, commits[index]);
    }
    assert_eq!(footprint(&pool, &realm_of(&unit)).await, [1, 5, 5, 1, 2]);
}

#[tokio::test]
async fn peer_founding_missing_contact_dependency_writes_nothing() {
    let (_source_database, source_pool) = contract_pool().await;
    let mut pair = pair(&source_pool).await;
    let peer_station = DidCoreId::new(format!(
        "ak:did_core:web:dc-missing-peer-{}.example",
        uuid::Uuid::now_v7().simple()
    ))
    .unwrap();
    pair.peer = AccountId::new(pair.peer.principal_id.clone(), peer_station.clone());
    pair.contact_round_digest =
        accept_contact(&source_pool, &pair.peer, &pair.founder, "accepted").await;
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    pair.store()
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .expect("source founding");
    let mut conn = source_pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT peer_id,payload_json FROM federation_outbox WHERE idempotency_key=$1",
    )
    .bind::<Text, _>(format!(
        "direct-conversation-founding:{}",
        unit.facts().unwrap().founding_unit_digest
    ))
    .get_result::<DeliveryRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(row.peer_id, peer_station.as_str());
    let submission: arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody =
        serde_json::from_str(&row.payload_json).unwrap();
    let arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(request) = submission else {
        panic!("expected registered_atomic_unit");
    };
    let arkret_models_collaboration::authority_commit::PeerRegisteredAtomicUnit::DirectConversationFounding(delivered) = request.unit;

    // A separate Station database has none of the Contact round required by
    // this unit. Its refusal cannot persist a partial founding unit.
    let peer_database = TestDatabase::lease().await;
    let peer_pool = peer_database.pool();
    let mut conn = peer_pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
        .bind::<Text, _>(peer_station.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let peer_store = PgAuthorityCommitStore {
        pool: peer_pool.clone(),
    };
    let realm_id = realm_of(&unit);
    let refuse = || {
        peer_store.materialize_peer_direct_conversation_founding_unit(
            &unit,
            &delivered.founding_authority_evidence,
            &request.endpoint_auth_bundles,
            &peer_station,
            at,
        )
    };
    assert_eq!(
        refusal_code(refuse().await),
        ConflictCode::DependencyMissing
    );
    assert_eq!(footprint(&peer_pool, &realm_id).await, [0; 5]);
    for table in [
        "replica_authorization_cuts",
        "replica_authorization_rows",
        "replica_stream_anchors",
    ] {
        assert_eq!(
            count(
                &peer_pool,
                &format!("SELECT COUNT(*) AS count FROM {table} WHERE realm_id=$1"),
                &realm_id,
            )
            .await,
            0,
        );
    }
    assert_eq!(
        refusal_code(refuse().await),
        ConflictCode::DependencyMissing
    );
    assert_eq!(footprint(&peer_pool, &realm_id).await, [0; 5]);
    for table in [
        "replica_authorization_cuts",
        "replica_authorization_rows",
        "replica_stream_anchors",
    ] {
        assert_eq!(
            count(
                &peer_pool,
                &format!("SELECT COUNT(*) AS count FROM {table} WHERE realm_id=$1"),
                &realm_id,
            )
            .await,
            0,
        );
    }

    // Install the same accepted Contact evidence on the peer after the
    // dependency refusal. The peer must now materialize exact source facts
    // while the founder's seven-stage profile admission is armed to fail.
    let source_contact = PgContactStore {
        pool: source_pool.clone(),
    }
    .get(&pair.peer_actor(), &pair.founder_actor())
    .await
    .unwrap()
    .expect("source accepted Contact");
    PgContactStore {
        pool: peer_pool.clone(),
    }
    .put(&source_contact)
    .await
    .unwrap();
    let profile_spy = FoundingProfileAdmissionSpy::watch(&realm_id);
    assert_eq!(
        refuse().await.unwrap(),
        arkret_models_kernel::authority_commit::AggregateAcceptanceStatus::Committed,
    );
    assert_eq!(
        profile_spy.hits(),
        0,
        "peer materialization invoked founder profile admission"
    );
    assert_eq!(footprint(&peer_pool, &realm_id).await, [1, 5, 5, 1, 2]);
    for table in ["mls_group_current_states", "mls_admission_clocks"] {
        assert_eq!(
            count(
                &peer_pool,
                &format!("SELECT COUNT(*) AS count FROM {table} WHERE realm_id=$1"),
                &realm_id
            )
            .await,
            0
        );
    }

    let peer_genesis = exact_genesis_scan(&peer_store, &realm_id, &pair.peer, &peer_station).await;
    assert!(!request.endpoint_auth_bundles.is_empty());
    assert_eq!(
        peer_genesis.endpoint_auth_bundles,
        request.endpoint_auth_bundles
    );
    assert_eq!(
        peer_genesis
            .readable_floor
            .as_ref()
            .unwrap()
            .oldest_position,
        0
    );
    assert_eq!(
        peer_genesis.committed_events,
        vec![arkret_wire::CommittedEventView::Full(
            arkret_wire::CommittedEventFullView {
                event: unit.transactions[0].event.clone(),
                commit: unit.transactions[0].commit.clone(),
            }
        )]
    );

    // A control call to the founder path with the same Realm proves that the
    // tripwire was active during peer materialization.
    let self_attempt = peer_store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await;
    assert!(
        matches!(self_attempt, Err(PersistenceError::Internal(ref detail))
        if detail == "test-only founder profile admission spy tripped")
    );
    assert_eq!(profile_spy.hits(), 1);
    assert_eq!(footprint(&peer_pool, &realm_id).await, [1, 5, 5, 1, 2]);
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 5,
    };
    let coland_storage::AccountStreamScan::Page(page) = peer_store
        .scan_stream_for_account(&request, &pair.peer, &peer_station)
        .await
        .unwrap()
    else {
        panic!("hosted founding peer must read the held unit");
    };
    let floor = page.readable_floor.expect("peer founding floor");
    assert_eq!(floor.oldest_position, 0);
    assert_eq!(
        floor.floor_reason,
        arkret_wire::ReadableFloorReason::StreamStart
    );
    assert_eq!(floor.floor_commit_id, unit.transactions[0].commit.commit_id);
    assert_eq!(page.committed_events.len(), 5);
    for (row, transaction) in page.committed_events.iter().zip(&unit.transactions) {
        assert_eq!(row.commit(), &transaction.commit);
        assert_eq!(row.reducer_input(), Some(&transaction.event));
    }
    // The exact GET and historical signer query must share the proven unit
    // floor: the foreign founder's join at 1 precedes this member's join at 2.
    let founder_join = &unit.transactions[1];
    assert_eq!(founder_join.commit.stream_position, 1);
    assert_eq!(unit.transactions[2].commit.stream_position, 2);
    assert!(founder_join.commit.stream_position < unit.transactions[2].commit.stream_position);
    let coland_storage::MemberCommittedEventRead::Read(view) = peer_store
        .committed_event_for_member(
            &founder_join.event.event_id,
            &pair.peer_actor(),
            &peer_station,
        )
        .await
        .unwrap()
    else {
        panic!("the founding peer must hold the exact foreign founder join below its own join");
    };
    let arkret_wire::CommittedEventView::Full(exact_founder_join) = *view else {
        panic!("the founding peer must hold full disclosure of the foreign founder join");
    };
    assert_eq!(exact_founder_join.event, founder_join.event);
    assert_eq!(exact_founder_join.commit, founder_join.commit);
    let human = founder_join
        .event
        .account_device_producer()
        .unwrap()
        .unwrap();
    let historical_selector = arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
        sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
            actor: founder_join.event.actual_signer().clone(),
            device_id: human.device_id,
            verification_method: founder_join
                .event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                event_id: founder_join.event.event_id.clone(),
                commit_id: founder_join.commit.commit_id.clone(),
                stream_position: founder_join.commit.stream_position,
            },
        },
    };
    let historical = peer_store
        .historical_producer_signer_key(&realm_id, &historical_selector)
        .await
        .unwrap()
        .expect("the same accepted foreign founding original retains its historical signer");
    assert_eq!(historical.selector(), &historical_selector);
    assert!(matches!(
        historical,
        arkret_models_identity::SignerKeyResolution::HistoricalResolved { .. }
    ));
    historical.validate(&realm_id).unwrap();

    let snapshot =
        coland_storage_postgres::account_snapshot_material(&peer_pool, &realm_id, &pair.peer)
            .await
            .unwrap()
            .expect("hosted peer snapshot");
    assert_eq!(
        snapshot.retention_and_history_floor.stream_floors,
        vec![arkret_wire::StreamHistoryFloor {
            stream_ref: request.stream_ref,
            oldest_position: 0
        }]
    );

    let origin_bootstrap = pair
        .store()
        .member_station_bootstrap_material(
            &realm_id,
            &pair.peer,
            &unit.transactions[2].commit.commit_id,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(origin_bootstrap, snapshot);
    assert_eq!(
        peer_store
            .replica_bootstrap_readers(
                &arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                },
                &peer_station,
            )
            .await
            .unwrap(),
        vec![(pair.peer.clone(), unit.transactions[2].commit.clone())]
    );
    assert_eq!(
        peer_store
            .member_station_bootstrap_floor(
                &realm_id,
                &pair.peer,
                &unit.transactions[2].commit.commit_id
            )
            .await
            .unwrap(),
        Some(0)
    );
    let snapshot_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let original = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &origin_bootstrap,
        DidUrl::new(format!("{}#authority", pair.station_did)).unwrap(),
        &snapshot_key,
        at,
    )
    .unwrap();
    // Validate the original governing signature before archiving the snapshot;
    // the accepted founding unit already established the exact current cut.
    arkret_signatures::detached_object::verify_detached_object_signature(
        &original.signature,
        &arkret_canonical::unsigned_value(&original, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: snapshot_key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    assert_eq!(original.visible_stream_heads.len(), 1);
    assert_eq!(
        original.visible_stream_heads[0].commit_id,
        unit.transactions[4].commit.commit_id
    );
    let issued_original = peer_store
        .install_verified_account_snapshot(&pair.peer, &peer_station, &original, &origin_bootstrap)
        .await
        .unwrap();
    assert_eq!(issued_original, original);
    let original_count = count(
        &peer_pool,
        "SELECT COUNT(*) AS count FROM realm_state_snapshots WHERE realm_id=$1",
        &realm_id,
    )
    .await;
    // A fresh peer bootstrap signs a new original even when its material is
    // unchanged. Emit the archived same-cut original selected by the store.
    let refreshed = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &origin_bootstrap,
        original.signature.verification_method.clone(),
        &snapshot_key,
        original.created_at + jiff::SignedDuration::from_millis(1),
    )
    .unwrap();
    assert_ne!(refreshed.snapshot_id, original.snapshot_id);
    assert!(coland_storage::signed_snapshot_matches_material(
        &refreshed,
        &origin_bootstrap
    ));
    arkret_signatures::detached_object::verify_detached_object_signature(
        &refreshed.signature,
        &arkret_canonical::unsigned_value(&refreshed, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: snapshot_key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    let issued_refreshed = peer_store
        .install_verified_account_snapshot(&pair.peer, &peer_station, &refreshed, &origin_bootstrap)
        .await
        .unwrap();
    assert_eq!(issued_refreshed, issued_original);
    let current = peer_store
        .issue_realm_state_snapshot_for_account(&realm_id, &pair.peer, &peer_station, &|_| {
            panic!("verified member snapshot must not be signed locally")
        })
        .await
        .unwrap();
    assert_eq!(current, Some(issued_refreshed.clone()));
    let archived_before = count(
        &peer_pool,
        "SELECT COUNT(*) AS count FROM realm_state_snapshots WHERE realm_id=$1",
        &realm_id,
    )
    .await;
    assert_eq!(
        archived_before, original_count,
        "same-cut reuse adds no object"
    );
    eprintln!(
        "[2133-snapshot-ref] signed_distinct_input=1 archived_same_cut_reused=1 exact_roundtrips=2"
    );
    let mut later_known_head = origin_bootstrap.clone();
    later_known_head.visible_stream_heads[0].stream_position += 1;
    assert!(
        peer_store
            .install_verified_account_snapshot(
                &pair.peer,
                &peer_station,
                &original,
                &later_known_head,
            )
            .await
            .is_err()
    );
    let mut forked_known_head = origin_bootstrap.clone();
    forked_known_head.visible_stream_heads[0].commit_id =
        unit.transactions[0].commit.commit_id.clone();
    assert!(
        peer_store
            .install_verified_account_snapshot(
                &pair.peer,
                &peer_station,
                &original,
                &forked_known_head,
            )
            .await
            .is_err()
    );
    let mut mismatched_material = origin_bootstrap.clone();
    mismatched_material
        .retention_and_history_floor
        .stream_floors[0]
        .oldest_position = 1;
    let changed = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &mismatched_material,
        DidUrl::new(format!("{}#authority", pair.station_did)).unwrap(),
        &snapshot_key,
        at,
    )
    .unwrap();
    assert!(!coland_storage::signed_snapshot_matches_material(
        &changed, &snapshot
    ));
    assert!(
        peer_store
            .install_verified_account_snapshot(
                &pair.peer,
                &peer_station,
                &changed,
                &origin_bootstrap
            )
            .await
            .is_err()
    );
    assert_eq!(
        count(
            &peer_pool,
            "SELECT COUNT(*) AS count FROM realm_state_snapshots WHERE realm_id=$1",
            &realm_id,
        )
        .await,
        archived_before
    );

    boxed_source(|| {
        assert_direct_replica_governance_fixed(
            &pair,
            &peer_pool,
            &peer_station,
            unit.transactions.last().unwrap(),
            &unit.transactions[0].event.event_id,
        )
    })
    .await;

    // A retained founding slot cannot invent a missing physical Genesis.
    // The anchored foreign reader keeps its exact held join interval instead.
    let mut conn = peer_pool.get().await.unwrap();
    // Fault injection removes the exact immutable dependent archive first;
    // the production FK remains strict and no sibling source is touched.
    diesel::sql_query("DELETE FROM producer_signer_keys WHERE commit_id=$1")
        .bind::<Text, _>(unit.transactions[0].commit.commit_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        diesel::sql_query("DELETE FROM stream_commits WHERE realm_id=$1 AND stream_position=0")
            .bind::<Text, _>(realm_id.as_str())
            .execute(&mut *conn)
            .await
            .unwrap(),
        1
    );
    drop(conn);
    let without_genesis =
        exact_genesis_scan(&peer_store, &realm_id, &pair.peer, &peer_station).await;
    assert!(without_genesis.committed_events.is_empty());
    let floor = without_genesis.readable_floor.unwrap();
    assert_eq!(
        floor.oldest_position,
        unit.transactions[2].commit.stream_position
    );
    assert_eq!(floor.floor_commit_id, unit.transactions[2].commit.commit_id);
    assert_eq!(
        floor.floor_reason,
        arkret_wire::ReadableFloorReason::MembershipJoin
    );
    // Missing the actual genesis invalidates the atomic floor exception; a
    // retained slot or historical fact alone must not disclose position 1.
    assert!(matches!(
        peer_store
            .committed_event_for_member(
                &founder_join.event.event_id,
                &pair.peer_actor(),
                &peer_station
            )
            .await
            .unwrap(),
        coland_storage::MemberCommittedEventRead::NotVisible
    ));
    // The same refusal must use the verified anchored genesis when the
    // member no longer retains position 0; a profile tag is not provenance.
    boxed_source(|| {
        assert_direct_replica_governance_fixed(
            &pair,
            &peer_pool,
            &peer_station,
            unit.transactions.last().unwrap(),
            &unit.transactions[0].event.event_id,
        )
    })
    .await;
}

#[tokio::test]
async fn requester_may_win_the_pair_without_moving_the_anchor_station() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let at = now();
    let winning = founding_unit(
        &pair,
        &UnitShape {
            author: pair.peer_actor(),
            other: pair.founder_actor(),
            ..UnitShape::exact(&pair)
        },
        key(),
        at,
    )
    .await;
    let losing = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    let guards = std::array::from_fn(|_| {
        SelfProducerCommitGuard::HumanDevice(pair.peer_guard.clone().unwrap())
    });
    let DirectConversationFoundingCommitOutcome::Committed(original) = store
        .admit_self_direct_conversation_founding_unit(&winning, &guards, at)
        .await
        .unwrap()
    else {
        panic!("first five-event submission must commit")
    };
    let DirectConversationFoundingCommitOutcome::Duplicate(replay) = store
        .admit_self_direct_conversation_founding_unit(&winning, &guards, at)
        .await
        .unwrap()
    else {
        panic!("exact replay must be a duplicate")
    };
    assert_eq!(original, replay);
    assert_eq!(
        refusal_code(
            store
                .admit_self_direct_conversation_founding_unit(&losing, &pair.guards(), at)
                .await
        ),
        ConflictCode::DirectConversationSlotAlreadyCommitted
    );
    assert_eq!(footprint(&pool, &realm_of(&losing)).await, [0; 5]);
}

#[tokio::test]
async fn founding_refusals_decide_authority_at_the_slot_cut_with_zero_writes() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let at = now();
    let refuse = async |shape: UnitShape| {
        let unit = founding_unit(&pair, &shape, key(), at).await;
        let code = refusal_code(
            store
                .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
                .await,
        );
        assert_eq!(footprint(&pool, &realm_of(&unit)).await, [0; 5]);
        code
    };

    // Both participants can author, but one participant's session cannot
    // admit a unit signed by the other participant.
    let other = founding_unit(
        &pair,
        &UnitShape {
            author: pair.peer_actor(),
            other: pair.founder_actor(),
            ..UnitShape::exact(&pair)
        },
        key(),
        at,
    )
    .await;
    assert!(
        matches!(store.admit_self_direct_conversation_founding_unit(&other,&pair.guards(),at).await,
      Err(PersistenceError::Conflict(detail)) if detail=="self Event device guard differs from producer")
    );
    assert_eq!(footprint(&pool, &realm_of(&other)).await, [0; 5]);
    // Material from another round is stale at the founding cut.
    assert_eq!(
        refuse(UnitShape {
            authority_ref: arkret_wire::SemanticRef::new(
                fixture_hash('9').to_string(),
                "direct_conversation_contact_round",
            ),
            ..UnitShape::exact(&pair)
        })
        .await,
        ConflictCode::FailedPrecondition
    );
    // No accepted provision is readable for the controller-Agent branch.
    assert_eq!(
        refuse(UnitShape {
            authority_ref: arkret_wire::SemanticRef::new(
                unique_event_id("agent-provision").to_string(),
                "direct_conversation_agent_provision",
            ),
            ..UnitShape::exact(&pair)
        })
        .await,
        ConflictCode::FailedPrecondition
    );
    // The fixed baseline is create-locked: closed, invite_only, since_join.
    assert_eq!(
        refuse(UnitShape {
            join_rule: "invite",
            ..UnitShape::exact(&pair)
        })
        .await,
        ConflictCode::DirectConversationFoundingUnitInvalid
    );
    assert_eq!(
        refuse(UnitShape {
            discoverability: "unlisted",
            ..UnitShape::exact(&pair)
        })
        .await,
        ConflictCode::DirectConversationFoundingUnitInvalid
    );
    // A pair whose Contact is not accepted has no founding authority.
    let stranger = AccountId::new(
        DidCoreId::new(format!(
            "ak:did_core:web:dc-pending-{}.example",
            uuid::Uuid::now_v7().simple()
        ))
        .unwrap(),
        pair.station.clone(),
    );
    let pending_round = accept_contact(&pool, &stranger, &pair.founder, "pending").await;
    assert_eq!(
        refuse(UnitShape {
            other: ActorId::account(stranger),
            authority_ref: arkret_wire::SemanticRef::new(
                pending_round.to_string(),
                "direct_conversation_contact_round",
            ),
            ..UnitShape::exact(&pair)
        })
        .await,
        ConflictCode::FailedPrecondition
    );

    // The exact unit is still admissible afterwards: no refusal left a slot.
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    assert!(matches!(
        store
            .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
            .await
            .unwrap(),
        DirectConversationFoundingCommitOutcome::Committed(_)
    ));
}

#[tokio::test]
async fn controller_owned_agent_founding_reads_provision_and_runtime_key_at_the_slot_cut() {
    use coland_storage::{
        ActorProfileStore, AgentControlAdmissionOutcome, AgentControlAdmissionWrite,
        AgentPcrGenesisAdmissionWrite, AgentProvisionAdmissionWrite,
    };

    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "direct-agent-controller",
        [83; 32],
    );
    let station = historical_station.core.clone();
    let station_did = historical_station.did.clone();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
        .bind::<Text, _>(station.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    // Use the same validity window as the freshly generated KeyPackage.
    let created_at = now() - jiff::SignedDuration::from_secs(60);
    let controller_fixture = pcr_genesis::PcrGenesisFixture::new_with(
        station_did.clone(),
        device_authorization_history::DeviceHistoryFixtureOptions {
            local_id: format!("dc-controller-{}", uuid::Uuid::now_v7().simple()),
            created_at,
            founding_not_before: created_at,
            ..Default::default()
        },
    );
    let selector = controller_fixture
        .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
        .await
        .unwrap();
    let controller = controller_fixture.history.account.clone();
    historical_control_source::register_device(
        &controller,
        &controller_fixture.history.founding_device_id,
        &controller_fixture.history.events[1].event_id,
    );
    let controller_realm = controller_fixture.unit.transactions[0]
        .commit
        .require_realm_id()
        .expect("Realm fixture")
        .clone();
    let controller_head = controller_fixture.unit.transactions[2].commit.clone();
    let controller_authority = controller_fixture.unit.transactions[2]
        .expected_authority
        .clone();
    let controller_method = controller_fixture
        .history
        .device_verification_method
        .clone();
    let controller_seed = controller_fixture.history.founding_device_signing_seed;
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let store = PgAuthorityCommitStore { pool: pool.clone() };

    let birth_key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth_key.verifying_key().as_bytes());
    let agent_did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let agent = AccountId::new(agent_id.clone(), station.clone());
    let mut content_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_value(serde_json::json!({
            "actions":[arkret_wire::CapabilityActionId::EventRead, arkret_wire::CapabilityActionId::MessageCreate,
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1],
            "resources":[{"kind":"realm"},{"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1}]
        })).unwrap();
    content_scope.actions =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(&content_scope.actions)
            .unwrap();
    let requested_scope_digest =
        arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &agent_id,
            &controller.principal_id,
            &content_scope,
        )
        .unwrap();
    let genesis_salt =
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned())
            .unwrap();
    let method_history_head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
    let mut create_payload = arkret_event_draft::bootstrap::build_agent_pcr_create_payload(
        arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
            agent_id: agent_id.clone(),
            governance_station_id: station.clone(),
            initial_resolution: arkret_models_identity::ResolutionCommitment {
                did: agent_did.clone(),
                method_history_head: method_history_head.clone(),
                version_id: format!("synthetic-did-{method_history_head}"),
            },
            genesis_salt: genesis_salt.clone(),
            trust_domain: arkret_wire::TrustDomainId::new(
                "ak:trust_domain:pcr-contract.example".to_owned(),
            )
            .unwrap(),
            initial_join_rule: arkret_wire::JoinRule::Closed,
            initial_history_access: arkret_wire::HistoryAccess::SinceJoin,
            initial_discoverability: arkret_wire::Discoverability::Secret,
        },
    )
    .unwrap();
    let birth_transcript = serde_json::json!({
        "signature_algorithm": "Ed25519",
        "agent_id": agent_id,
        "controller_account_id": controller,
        "station_id": agent.station_id,
        "genesis_salt": genesis_salt,
        "requested_scope_digest": requested_scope_digest,
    });
    let birth_jcs = arkret_canonical::canonical_json_bytes(&birth_transcript).unwrap();
    let birth_domain = arkret_wire::DomainSeparationId::AGENT_BIRTH_ANCHOR_BINDING_V1;
    let mut birth_signing_bytes = Vec::with_capacity(birth_domain.len() + 1 + birth_jcs.len());
    birth_signing_bytes.extend_from_slice(birth_domain.as_bytes());
    birth_signing_bytes.push(b'\n');
    birth_signing_bytes.extend_from_slice(&birth_jcs);
    let birth_sig = arkret_canonical::base64url_encode(
        ed25519_dalek::Signer::sign(&birth_key, &birth_signing_bytes).to_bytes(),
    );
    create_payload.birth_anchor_assertion = Some(
        arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion {
            requested_scope_digest: requested_scope_digest.clone(),
            signature_algorithm: "Ed25519".to_owned(),
            signature: arkret_wire::Base64UrlString::new(birth_sig).unwrap(),
        },
    );
    let mut genesis_raw = arkret_wire::test_support::raw_event_at(
        EventKind::RealmCreate.as_str(),
        arkret_wire::ScopeRef::RealmGenesis,
        agent.principal_id.clone(),
        agent.station_id.clone(),
        serde_json::to_value(create_payload).unwrap(),
        controller_head.committed_at,
    )
    .unwrap();
    genesis_raw.executed_by = Some(ActorId::account(controller.clone()));
    genesis_raw.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
            .unwrap(),
    );
    genesis_raw
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let genesis = device_authorization_history::sign_event(
        genesis_raw,
        controller_method.clone(),
        controller_seed,
    );
    let agent_pcr = RealmId::from_event_id(&genesis.event_id);
    let mut provision = agent_provision_event(
        &controller,
        &controller_realm,
        &controller_method,
        controller_seed,
        &agent_id,
        &agent_pcr,
        controller_head.committed_at,
    );
    provision.payload.insert(
        "requested_scope_digest".to_owned(),
        serde_json::to_value(&requested_scope_digest).unwrap(),
    );
    let provision = device_authorization_history::sign_event(
        provision,
        controller_method.clone(),
        controller_seed,
    );
    let provision_commit = station_successor(&controller_head, &provision, &station_did, 1);
    let transaction =
        |authority: CurrentRealmAuthority,
         event: arkret_wire::Event,
         commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority,
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
    profiles
        .admit_agent_provision(AgentProvisionAdmissionWrite {
            commit: transaction(
                controller_authority,
                provision.clone(),
                provision_commit.clone(),
            ),
            queued_at: provision_commit.committed_at,
        })
        .await
        .unwrap();
    let genesis_commit = station_genesis_commit(
        &controller_head,
        &genesis,
        &station_did,
        provision_commit.committed_at + jiff::SignedDuration::from_secs(1),
    );
    historical_control_source::admit_genesis(
        &profiles,
        &pool,
        AgentPcrGenesisAdmissionWrite {
            commit: transaction(
                CurrentRealmAuthority {
                    realm_id: agent_pcr.clone(),
                    generation: 0,
                    service_id: station.clone(),
                    authority_ref: genesis_commit.authority_ref.clone(),
                    last_handoff_ref: None,
                },
                genesis.clone(),
                genesis_commit.clone(),
            ),
            queued_at: genesis_commit.committed_at,
        },
    )
    .await
    .unwrap();

    // Native accepted-history supply retains the private scope separately
    // from the shared Provision's digest, as the normal provider does.
    use coland_storage::IdentityStoreRegistry as _;
    coland_storage_postgres::PgPersistenceStore::new(pool.clone())
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: controller.principal_id.clone(),
            station_id: controller.station_id.clone(),
            localpart: String::new(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: genesis_commit.committed_at,
        })
        .await
        .unwrap();
    let mut record = coland_storage::AgentPrincipalRecord::new(
        agent_id.to_string(),
        controller.principal_id.to_string(),
        agent_pcr.to_string(),
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
        genesis_commit.committed_at,
    );
    record.requested_scope = Some(serde_json::to_value(&content_scope).unwrap());
    record.provision_event_refs = Some(serde_json::json!({
        "provision_event_id":provision.event_id,
        "initial_resolution":genesis.payload["object"]["initial_resolution"],
    }));
    coland_storage::AgentStore::put(
        &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
        record,
    )
    .await
    .unwrap();

    let pair = Pair {
        pool: pool.clone(),
        station: station.clone(),
        station_did: station_did.clone(),
        founder: controller.clone(),
        founder_method: controller_method.clone(),
        founder_signing_seed: controller_seed,
        founder_leaf_authority: founder_leaf_authority(&controller_fixture, &selector),
        founder_guard: SelfProducerCommitGuard::HumanDevice(selector),
        peer: agent.clone(),
        // Fixture signing configuration only: the no-key stage must still be
        // refused until the real Agent key-authorize is accepted below.
        peer_method: DidUrl::new(format!("{agent_did}#runtime-1")).unwrap(),
        peer_signing_seed: [0x61; 32],
        peer_guard: None,
        contact_round_digest: fixture_hash('a'),
    };
    let shape = UnitShape {
        author: ActorId::account(controller.clone()),
        other: ActorId::account(agent.clone()),
        authority_ref: arkret_wire::SemanticRef::new(
            provision.event_id.to_string(),
            "direct_conversation_agent_provision",
        ),
        ..UnitShape::exact(&pair)
    };

    // Provision and Agent PCR alone are insufficient: no current runtime key
    // means the controller binding is not live, and the whole unit writes zero.
    let no_key_at = genesis_commit.committed_at + jiff::SignedDuration::from_millis(1);
    let no_key = founding_unit(&pair, &shape, key(), no_key_at).await;
    let no_key_result = store
        .admit_self_direct_conversation_founding_unit(&no_key, &pair.guards(), no_key_at)
        .await;
    let no_key_detail = format!("{no_key_result:?}");
    assert_eq!(
        refusal_code(no_key_result),
        ConflictCode::FailedPrecondition,
        "unexpected no-key refusal: {no_key_detail}"
    );
    assert_eq!(footprint(&pool, &realm_of(&no_key)).await, [0; 5]);

    let key_event = sidecar_agent::agent_control_event(
        &controller_fixture.history,
        &agent,
        &agent_pcr,
        agent_pcr.event_id().as_str(),
        {
            let mut payload = runtime_key_authorization(
                &agent_did,
                &controller,
                &genesis_commit.commit_id,
                genesis_commit.committed_at,
            );
            payload["agent_key_scope"] = serde_json::to_value(&content_scope).unwrap();
            payload
        },
        genesis_commit.committed_at,
    );
    let key_commit = station_successor(&genesis_commit, &key_event, &station_did, 1);
    assert!(matches!(
        historical_control_source::admit_control(
            &profiles,
            &pool,
            AgentControlAdmissionWrite {
                commit: transaction(
                    CurrentRealmAuthority {
                        realm_id: agent_pcr.clone(),
                        generation: 0,
                        service_id: station,
                        authority_ref: genesis_commit.authority_ref.clone(),
                        last_handoff_ref: None,
                    },
                    key_event.clone(),
                    key_commit.clone(),
                ),
                queued_at: key_commit.committed_at,
                agent_runtime_key_claim: Some(sidecar_agent::first_runtime_key_claim(
                    &agent,
                    &controller,
                    &agent_pcr,
                    genesis_commit.committed_at,
                )),
            }
        )
        .await
        .unwrap(),
        AgentControlAdmissionOutcome::Committed(_)
    ));

    let unit_at = key_commit.committed_at + jiff::SignedDuration::from_millis(1);
    let (unit, mut encryption_group, tracker, scope) =
        Box::pin(founding_unit_with_group(&pair, &shape, key(), unit_at)).await;
    assert!(matches!(
        store
            .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), unit_at,)
            .await
            .unwrap(),
        DirectConversationFoundingCommitOutcome::Committed(_)
    ));
    assert_eq!(footprint(&pool, &realm_of(&unit)).await, [1, 5, 5, 1, 2]);

    #[derive(diesel::QueryableByName)]
    struct BasisRow {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        authorization_basis: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let basis = diesel::sql_query(
        "SELECT authorization_basis FROM direct_conversation_founding_slots WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_of(&unit).as_str())
    .get_result::<BasisRow>(&mut *conn)
    .await
    .unwrap();
    let refs = basis.authorization_basis["event_refs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(basis.authorization_basis["kind"], "agent_controller");
    assert_eq!(
        refs,
        [provision.event_id.as_str(), key_event.event_id.as_str()]
            .into_iter()
            .collect()
    );
    drop(conn);
    let durable = PgEventStore {
        pool: pair.pool.clone(),
    }
    .direct_conversation_durable_state(TRUST_DOMAIN, unit.facts().unwrap().pair_key.as_str())
    .await
    .unwrap()
    .expect("accepted Agent founding is durable");
    assert_eq!(
        serde_json::to_value(durable.founding_slot.authorization_basis).unwrap(),
        basis.authorization_basis
    );

    // A known Agent cannot fall back to a Human delivery branch merely by
    // omitting its endpoint and session witnesses on an independent Direct.
    let accepted = store
        .committed_event(&unit.transactions[3].event.event_id)
        .await
        .unwrap()
        .unwrap();
    let input = coland_storage::AccountContentDeliveryInput::committed(&[
        arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
            commit: accepted.commit,
            event: accepted.event,
        }),
    ]);
    let error =
        match Box::pin(store.acquire_committed_content_delivery(&agent, &agent.station_id, &input))
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("Direct Agent delivery omitted its current endpoint witness"),
        };
    assert!(matches!(error, PersistenceError::Conflict(ref detail)
        if detail == "revision_unavailable: Agent delivery has no current endpoint binding"));

    // An owned Agent uses the current controller/provision branch at the cut.
    let realm_id = realm_of(&unit);
    use coland_storage::CapabilityGrantCurrentStateStore;
    let content_request = coland_storage::AgentSessionAuthorityRequest {
        issuance_budget: None,
        approval_evidence_refs: Vec::new(),
        agent_account_id: agent.clone(),
        controller_account_id: controller.clone(),
        agent_key_authorization_ref: key_event.event_id.clone(),
        verification_method: pair.peer_method.clone(),
        intent_digest: fixture_hash('c'),
        requested_scope: vec![arkret_wire::CapabilityActionId::EVENT_READ.to_owned()],
        resource_scope: serde_json::from_value(
            serde_json::json!({"realm_ids":[realm_id],"strand_ids":[],"track_names":[]}),
        )
        .unwrap(),
    };
    let content_store =
        coland_storage_postgres::PgCapabilityGrantCurrentStateStore { pool: pool.clone() };
    let issued = content_store
        .agent_session_authority(&content_request, unit_at)
        .await
        .unwrap();
    assert_eq!(issued.granted_scope, content_request.requested_scope);
    assert!(issued.capability_grant_refs.is_empty());
    assert!(
        issued.policy_refs.is_empty(),
        "independent Direct has no unrelated Realm policy"
    );
    let mut write_request = content_request.clone();
    write_request
        .requested_scope
        .push(arkret_wire::CapabilityActionId::MESSAGE_CREATE.to_owned());
    assert_eq!(
        content_store
            .agent_session_authority(&write_request, unit_at)
            .await
            .unwrap()
            .granted_scope,
        content_request.requested_scope,
        "pending read authority must not manufacture a settled participant write source"
    );

    let founder = pair.founder_actor();
    let facts = unit.facts().unwrap();
    let peer = pair.peer_actor();
    let peer_identity = arkret_mls::ArkretMlsIdentity::new_agent(
        peer.clone(),
        pair.peer_method.clone(),
        key_event.event_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&pair.peer_signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &coland_storage_postgres::PgPersistenceStore::new(pool.clone()),
            &controller,
            &key_event.event_id,
            unit_at,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let peer_package = peer_identity.key_package_record().unwrap();
    let (add, accepted_base) = boxed_source(|| {
        direct_group_add(
            &pair,
            &unit,
            &unit.transactions[4],
            &unit.transactions[4].event.event_id,
            &scope,
            &mut encryption_group,
            tracker,
            peer_package.clone(),
            &historical_station.history,
        )
    })
    .await;
    assert_eq!(
        store
            .direct_conversation_admission(&add.authority_commit.event)
            .await
            .unwrap(),
        coland_storage::DirectConversationAdmissionCut::Passed
    );
    // The same owned-Agent branch must admit encrypted Session Signals in a
    // read-only cut after exact-pair MLS and binding, without a Contact row.
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(add.clone()).await.unwrap();
    encryption_group
        .install_accepted_commit(
            &arkret_wire::CommittedEventFullView {
                event: add.authority_commit.event.clone(),
                commit: add.authority_commit.commit.clone(),
            },
            &accepted_base,
        )
        .unwrap();
    boxed_source(|| {
        consume_owned_agent_welcome(
            &pair,
            &add.authority_commit,
            peer_identity,
            &peer_package,
            &historical_station.history,
        )
    })
    .await;
    let subscription = store
        .realm_stream_subscription_cut(&realm_id, &pair.peer, &pair.station)
        .await
        .unwrap();
    assert!(matches!(
        subscription.listing,
        coland_storage::AccountRealmStreamList::Listed(ref streams) if streams.len() == 1
    ));
    assert!(subscription.history_digest.is_some());
    let add_ref = add.authority_commit.event.event_id.clone();
    let message = sourced_cited(
        &pair,
        &add.authority_commit,
        EventKind::MessageCreate,
        founder.clone(),
        ciphertext(&facts.main_strand_id, 1, &add_ref),
        Cites::Participant(&add_ref),
    )
    .await;
    assert_eq!(
        store
            .direct_conversation_admission(&message.authority_commit.event)
            .await
            .unwrap(),
        coland_storage::DirectConversationAdmissionCut::Passed
    );
    let signal_scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let signal_at = add.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let signal = store
        .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
            sender_endpoint: None,
            recipient: None,
            include_product_authority: false,
            product_agent: None,

            scope: &signal_scope,
            authority_commit_id: &add.authority_commit.commit.commit_id,
            sender: &peer,
            signal_class: arkret_wire::SignalClass::Session,
            sent_at: signal_at,
            at: signal_at,
        })
        .await
        .unwrap()
        .expect("owned-Agent Signal has a complete read-only authority cut without Contact");
    assert_eq!(signal.current_mls.current_mls_commit_event_ref, add_ref);
    assert!(signal.recipient_actors.contains(&founder));
    assert!(signal.recipient_actors.contains(&peer));
    assert_eq!(
        content_store
            .agent_session_authority(&content_request, signal_at)
            .await
            .unwrap()
            .granted_scope,
        content_request.requested_scope
    );
    let can_write = content_store
        .agent_session_authority(&write_request, signal_at)
        .await
        .unwrap();
    assert_eq!(can_write.granted_scope, write_request.requested_scope);
    assert!(
        can_write.capability_grant_refs.is_empty(),
        "Direct writes use the registered participant profile"
    );
    // Accepted founding coordinates do not bypass a current Agent pause.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE agent_status_current_states SET value='\"paused\"'::jsonb WHERE agent_id=$1",
    )
    .bind::<Text, _>(agent_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert!(
        content_store
            .agent_session_authority(&content_request, signal_at)
            .await
            .is_err(),
        "a frozen participant source cannot bypass current Agent pause"
    );
    assert_eq!(
        store
            .direct_conversation_admission(&message.authority_commit.event)
            .await
            .unwrap(),
        coland_storage::DirectConversationAdmissionCut::Refused(
            ConflictCode::DirectConversationParticipantAuthorityDenied
        )
    );
    assert!(
        store
            .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
                sender_endpoint: None,
                recipient: None,
                include_product_authority: false,
                product_agent: None,

                scope: &signal_scope,
                authority_commit_id: &add.authority_commit.commit.commit_id,
                sender: &peer,
                signal_class: arkret_wire::SignalClass::Session,
                sent_at: signal_at,
                at: signal_at,
            })
            .await
            .unwrap()
            .is_none()
    );
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE agent_status_current_states SET value='\"active\"'::jsonb WHERE agent_id=$1",
    )
    .bind::<Text, _>(agent_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    diesel::sql_query("DELETE FROM agent_key_current_states WHERE agent_id=$1")
        .bind::<Text, _>(agent_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(
        store
            .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
                sender_endpoint: None,
                recipient: None,
                include_product_authority: false,
                product_agent: None,

                scope: &signal_scope,
                authority_commit_id: &add.authority_commit.commit.commit_id,
                sender: &peer,
                signal_class: arkret_wire::SignalClass::Session,
                sent_at: signal_at,
                at: signal_at,
            })
            .await
            .unwrap()
            .is_none()
    );
}

/// Exercise the durable activation gate with a shape-valid, doubly signed
/// alleged import. No claim is made that this forbidden Realm exported it.
async fn assert_direct_handoff_refused(
    pool: &PgPool,
    store: &PgAuthorityCommitStore,
    realm: &RealmId,
    station_did: &arkret_wire::Did,
    at: arkret_canonical::Timestamp,
) {
    let material = store
        .realm_state_snapshot_material(realm)
        .await
        .unwrap()
        .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let old_method = DidUrl::new(format!("{station_did}#authority")).unwrap();
    let new_method = DidUrl::new("did:web:other-station.example#authority").unwrap();
    let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &material,
        old_method.clone(),
        &key,
        at,
    )
    .unwrap();
    let heads = snapshot.visible_stream_heads.clone();
    let management = arkret_models_kernel::authority_commit::PrivateHandoffManifest {
        realm_id: realm.clone(),
        governance_generation: 0,
        final_stream_heads_digest: Hash::new(arkret_canonical::canonical_sha256(&heads).unwrap())
            .unwrap(),
        nonce: arkret_canonical::base64url_encode([7u8; 32]),
        state_digest: fixture_hash('5'),
    };
    let old_signature = ordinary_realm::signature(
        &arkret_wire::project_did_to_core_id(station_did).unwrap(),
        at,
    );
    let new_signature = ordinary_realm::signature(
        &"ak:did_core:web:other-station.example".parse().unwrap(),
        at,
    );
    let mut handoff = arkret_wire::RealmAuthorityHandoff {
        handoff_id: arkret_wire::RealmAuthorityHandoffId::from_digest([0x43; 32]),
        realm_id: realm.clone(),
        from_generation: 0,
        to_generation: 1,
        from_service_id: arkret_wire::project_did_to_core_id(station_did).unwrap(),
        to_service_id: "ak:did_core:web:other-station.example".parse().unwrap(),
        change_event_ref: unique_event_id("forbidden-direct-handoff"),
        change_commit_id: arkret_wire::StreamCommitId::from_digest([0x44; 32]),
        final_stream_heads_digest: management.final_stream_heads_digest.clone(),
        snapshot_ref: snapshot.snapshot_id.clone(),
        private_state_digest: management.digest().unwrap().to_string(),
        mls_admission_floor_at: None,
        old_authority_signature: old_signature,
        new_authority_acceptance_signature: new_signature,
    };
    let core = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "handoff_id",
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.handoff_id = arkret_wire::RealmAuthorityHandoffId::from_digest(
        arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&core).unwrap()),
    );
    let unsigned = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.old_authority_signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmAuthorityHandoffOld,
        old_method,
        at,
        &key,
    )
    .unwrap();
    handoff.new_authority_acceptance_signature =
        arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            arkret_wire::DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
            new_method,
            at,
            &key,
        )
        .unwrap();
    handoff.validate_shape().unwrap();
    let before = terminal_persistent_rows(pool).await;
    assert_eq!(
        refusal_code(
            store
                .install_handoff_with_private_state(
                    &handoff,
                    &heads,
                    &snapshot.manifest().unwrap(),
                    &management
                )
                .await
        ),
        ConflictCode::FailedPrecondition
    );
    assert_eq!(terminal_persistent_rows(pool).await, before);
}

#[tokio::test]
async fn profile_admission_table_refuses_in_registered_precedence_with_zero_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let pair = Box::pin(pair(&pool)).await;
    let store = pair.store();
    let at = now();
    let unit = Box::pin(founding_unit(&pair, &UnitShape::exact(&pair), key(), at)).await;
    store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap();
    let realm_id = realm_of(&unit);
    let head = unit.transactions[4].clone();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    // An unrelated, genuinely accepted Human device reaches the profile
    // admission gate; it has no membership in the founding pair.
    let third = Box::pin(ordinary_realm::human_profile::admit_without_profile(
        &pool,
        &pair.station,
        &format!("dc-third-{}", uuid::Uuid::now_v7().simple()),
    ))
    .await;
    let invite = |invitee: &AccountId| {
        serde_json::json!({
            "invitee_account_id":invitee,
            "introduction_evidence_digest":fixture_hash('4'),
            "expires_at":"2099-01-01T00:00:00.000Z"
        })
    };
    let refused = async |kind: EventKind, actor: &AccountId, payload: serde_json::Value| {
        let request = ordinary_realm::next_request(&head, kind, &actor.principal_id, payload, at);
        let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
        let before = store
            .realm_state_snapshot_material(&realm_id)
            .await
            .unwrap()
            .unwrap()
            .current_state_entries;
        let outbox_sql = "SELECT COUNT(*) AS count FROM event_federation_outbox o JOIN canonical_events e ON e.pk=o.event_pk WHERE e.realm_id=$1";
        let outbox_before = count(&pool, outbox_sql, &realm_id).await;
        let persistent_before = terminal_persistent_rows(&pool).await;
        let result = uow.commit_event(request.clone()).await;
        assert!(
            !result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("realm_terminal_state")
        );
        let code = refusal_code(result);
        assert_eq!(terminal_persistent_rows(&pool).await, persistent_before);
        assert_eq!(footprint(&pool, &realm_id).await, [1, 5, 5, 1, 2]);
        assert_eq!(
            store
                .realm_state_snapshot_material(&realm_id)
                .await
                .unwrap()
                .unwrap()
                .current_state_entries,
            before
        );
        assert_eq!(count(&pool, outbox_sql, &realm_id).await, outbox_before);
        assert!(
            store
                .committed_event(&request.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
        code
    };

    // Fixed-governor eligibility wins before all seven profile-table rows,
    // including an outsider that would otherwise fail participant authority.
    for actor in [&pair.founder, &pair.peer, &third] {
        let payload = serde_json::json!({
            "new_governance_station_id":"ak:did_core:web:other-station.example",
            "expected_governance_generation":"0",
            "expected_realm_stream_commit_id":head.commit.commit_id,
        });
        let request = ordinary_realm::next_request(
            &head,
            EventKind::RealmGovernanceStationChange,
            &actor.principal_id,
            payload.clone(),
            at,
        );
        let before = terminal_persistent_rows(&pool).await;
        let result = store
            .direct_conversation_admission(&request.authority_commit.event)
            .await;
        assert_eq!(refusal_code(result), ConflictCode::FailedPrecondition);
        assert_eq!(terminal_persistent_rows(&pool).await, before);
        assert_eq!(
            Box::pin(refused(
                EventKind::RealmGovernanceStationChange,
                actor,
                payload
            ))
            .await,
            ConflictCode::FailedPrecondition
        );
    }
    let before = terminal_persistent_rows(&pool).await;
    assert_eq!(
        refusal_code(store.export_management_private_state(&realm_id).await),
        ConflictCode::FailedPrecondition
    );
    assert_eq!(terminal_persistent_rows(&pool).await, before);

    Box::pin(assert_direct_handoff_refused(
        &pool,
        &store,
        &realm_id,
        &pair.station_did,
        at,
    ))
    .await;

    // A pair-external invite hits both the third-party and the invite guard;
    // the third-party reason wins.
    assert_eq!(
        Box::pin(refused(
            EventKind::InviteCreate,
            &pair.founder,
            invite(&third)
        ))
        .await,
        ConflictCode::DirectConversationThirdPartyMemberForbidden
    );
    assert_eq!(
        Box::pin(refused(
            EventKind::MemberState,
            &third,
            serde_json::json!({"member_actor_id":ActorId::account(third.clone()),"membership":"join"}),
        )).await,
        ConflictCode::DirectConversationThirdPartyMemberForbidden
    );
    assert_eq!(
        Box::pin(refused(
            EventKind::InviteCreate,
            &pair.founder,
            invite(&pair.peer)
        ))
        .await,
        ConflictCode::DirectConversationInviteForbidden
    );
    // Removing the peer would lean on the technical root's owner aggregate.
    assert_eq!(
        Box::pin(refused(
            EventKind::MemberState,
            &pair.founder,
            serde_json::json!({"member_actor_id":pair.peer_actor(),"membership":"ban"}),
        ))
        .await,
        ConflictCode::DirectConversationRootMaskViolation
    );
    let evaluate = async |kind: EventKind, actor: &AccountId, payload: serde_json::Value| {
        let request = ordinary_realm::next_request(&head, kind, &actor.principal_id, payload, at);
        store
            .direct_conversation_admission(&request.authority_commit.event)
            .await
            .unwrap()
    };
    // Neither terminal action may destroy the canonical participant pair.
    for (kind, payload) in [(
        EventKind::RealmTombstone,
        serde_json::json!({
            "expected_lifecycle_commit_id": null,
            "successor_realm_id": "ak:realm:ASR8x2N1qyfyy6I-eob3l-FNhx4FPBTyMJrIfifkksgW",
            "reason":"terminal"
        }),
    )] {
        assert_eq!(
            Box::pin(evaluate(kind.clone(), &pair.founder, payload.clone())).await,
            DirectConversationAdmissionCut::Refused(
                ConflictCode::DirectConversationTerminalForbidden
            )
        );
        assert_eq!(
            Box::pin(refused(kind, &pair.founder, payload)).await,
            ConflictCode::DirectConversationTerminalForbidden
        );
    }
    // A participant who left still counts for the exact-two gate
    // (`contact-and-direct-conversation.md` §8.4): the pair-external invite
    // keeps its third-party reason.  This pre-binding Realm cannot use repair:
    // the registered repair source requires an accepted stable binding.  The
    // complete found -> leave -> rejoin path is exercised below.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE member_state_current_states \
         SET membership='leave', value=jsonb_set(value,'{membership}','\"leave\"') \
         WHERE realm_id=$1 AND member_id=$2",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(pair.peer_actor().to_string())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert_eq!(
        Box::pin(refused(
            EventKind::InviteCreate,
            &pair.founder,
            invite(&third)
        ))
        .await,
        ConflictCode::DirectConversationThirdPartyMemberForbidden
    );
    assert_eq!(
        Box::pin(evaluate(
            EventKind::MemberState,
            &pair.peer,
            serde_json::json!({"member_actor_id":pair.peer_actor(),"membership":"join"}),
        ))
        .await,
        DirectConversationAdmissionCut::Refused(
            ConflictCode::DirectConversationParticipantAuthorityDenied
        )
    );

    // Once the membership projection no longer resolves the exact pair, a
    // new write fails the exact-two gate before any later stage.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM member_state_current_states WHERE realm_id=$1 AND member_id=$2")
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(pair.peer_actor().to_string())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        Box::pin(evaluate(
            EventKind::InviteCreate,
            &pair.founder,
            invite(&third)
        ))
        .await,
        DirectConversationAdmissionCut::Refused(ConflictCode::DirectConversationMemberCountInvalid)
    );
}

const PARTICIPANT_SOURCE: &str = "ak.authority.direct_conversation_participant.v1";
const BOOTSTRAP_SOURCE: &str = "ak.authority.direct_conversation_bootstrap_participant.v1";
const REPAIR_SOURCE: &str = "ak.authority.direct_conversation_repair.v1";

/// The authority source and critical ref one Direct Conversation Event cites.
enum Cites<'a> {
    Nothing,
    Root(&'a arkret_wire::EventId),
    Bootstrap(&'a arkret_wire::EventId),
    Participant(&'a arkret_wire::EventId),
    Repair(&'a arkret_wire::EventId),
}

/// The next structural human-device Realm-stream request citing `cites`.
fn cited(
    previous: &AuthorityCommitTransaction,
    kind: EventKind,
    actor: ActorId,
    payload: serde_json::Value,
    cites: Cites<'_>,
) -> coland_storage::EventCommitRequest {
    let at = previous.commit.committed_at;
    let mut event = ordinary_realm::event_for_actor(
        kind,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        actor,
        payload,
        at,
    );
    ordinary_realm::bind_structural_human_device(&mut event);
    let (source, role, reference) = match cites {
        Cites::Root(reference) => {
            event.authorization_ref =
                Some(arkret_wire::AuthorizationRef::new(reference.to_string()).unwrap());
            ordinary_realm::reseal(&mut event);
            return ordinary_realm::request_for_event(previous, event, at);
        }
        Cites::Nothing => {
            if let Some(fact) = previous
                .producer_signer_fact
                .as_ref()
                .and_then(|fact| fact.as_account_device())
                .filter(|fact| fact.actor == event.actor_id)
            {
                event = device_authorization_history::sign_event(
                    event,
                    fact.verification_method.clone(),
                    [81; 32],
                );
            }
            return ordinary_realm::request_for_event(previous, event, at);
        }
        Cites::Bootstrap(reference) => (
            BOOTSTRAP_SOURCE,
            "direct_conversation_founding_unit",
            reference,
        ),
        Cites::Participant(reference) => {
            (PARTICIPANT_SOURCE, "direct_conversation_binding", reference)
        }
        Cites::Repair(reference) => (REPAIR_SOURCE, "direct_conversation_binding", reference),
    };
    event.authorization_ref = Some(arkret_wire::AuthorizationRef::new(source).unwrap());
    event.semantic_refs = vec![arkret_wire::SemanticRef::new(reference.to_string(), role)];
    ordinary_realm::reseal(&mut event);
    if let Some(fact) = previous
        .producer_signer_fact
        .as_ref()
        .and_then(|fact| fact.as_account_device())
        .filter(|fact| fact.actor == event.actor_id)
    {
        event = device_authorization_history::sign_event(
            event,
            fact.verification_method.clone(),
            [81; 32],
        );
    }
    ordinary_realm::request_for_event(previous, event, at)
}

async fn sourced_cited(
    pair: &Pair,
    previous: &AuthorityCommitTransaction,
    kind: EventKind,
    actor: ActorId,
    payload: serde_json::Value,
    cites: Cites<'_>,
) -> coland_storage::EventCommitRequest {
    sourced_cited_at(
        pair,
        previous,
        kind,
        actor,
        payload,
        cites,
        previous.commit.committed_at,
    )
    .await
}

async fn sourced_cited_at(
    pair: &Pair,
    previous: &AuthorityCommitTransaction,
    kind: EventKind,
    actor: ActorId,
    payload: serde_json::Value,
    cites: Cites<'_>,
    at: arkret_canonical::Timestamp,
) -> coland_storage::EventCommitRequest {
    let mut request = cited(previous, kind, actor.clone(), payload, cites);
    request.authority_commit.event.created_at = at;
    let (method, seed) = if actor == pair.founder_actor() {
        (pair.founder_method.clone(), pair.founder_signing_seed)
    } else {
        assert_eq!(actor, pair.peer_actor());
        (pair.peer_method.clone(), pair.peer_signing_seed)
    };
    let event =
        device_authorization_history::sign_event(request.authority_commit.event, method, seed);
    let mut request = ordinary_realm::request_for_event(previous, event, at);
    request.authority_commit.producer_signer_fact = pair
        .store()
        .prepare_account_device_signer_fact(
            &request.authority_commit.event,
            request.authority_commit.commit.committed_at,
        )
        .await
        .unwrap()
        .map(Into::into);
    if request
        .authority_commit
        .event
        .account_device_producer()
        .unwrap()
        .is_some()
    {
        assert!(request.authority_commit.producer_signer_fact.is_some());
    } else {
        assert!(request.authority_commit.producer_signer_fact.is_none());
    }
    request.authority_commit.commit.producer_signer_fact_digest = request
        .authority_commit
        .producer_signer_fact
        .as_ref()
        .map(|fact| fact.digest().unwrap());
    let commit = &mut request.authority_commit.commit;
    let identity =
        arkret_canonical::canonical::unsigned_value(commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::StreamCommit,
        commit.signature.verification_method.clone(),
        commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit.validate_content_address().unwrap();
    request
}

/// Attach the verified public MLS transition whose roster holds `principals`.
fn with_group(
    mut request: coland_storage::EventCommitRequest,
    base: Option<(&arkret_wire::EventId, u64)>,
    epoch: u64,
    principals: &[&ActorId],
) -> coland_storage::EventCommitRequest {
    let publications = if base.is_some() {
        let signed = &request.authority_commit.event.payload;
        let commit =
            arkret_canonical::base64url_decode(signed["commit_base64url"].as_str().unwrap())
                .unwrap();
        [commit.clone(), commit]
    } else {
        [b"group-info".to_vec(), b"ratchet-tree".to_vec()]
    };
    request.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: request.authority_commit.event.scope_ref.clone(),
        base: base.map(|(reference, epoch)| coland_storage::MlsInstalledBase {
            current_mls_commit_event_ref: reference.clone(),
            epoch,
        }),
        epoch,
        public_state: format!("public-state-{epoch}").into_bytes(),
        member_principals: principals.iter().map(|actor| (*actor).clone()).collect(),
        consumed_proposals: Vec::new(),
        public_blobs: publications
            .into_iter()
            .map(|bytes| coland_storage::MlsPublicBlob {
                blob_ref: arkret_wire::BlobRef::from_bytes(&bytes),
                bytes,
            })
            .collect(),
    });
    request
}

fn founder_leaf_authority(
    fixture: &pcr_genesis::PcrGenesisFixture,
    selector: &coland_storage::DeviceRevocationGateSelector,
) -> arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority {
    arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(
                    &fixture.history.founding_device_signing_seed,
                )
                .verifying_key()
                .as_bytes(),
            ),
        )
        .unwrap(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: fixture.history.founding_device_id.clone(),
        },
        authorization_event_ref: selector.authorization_ref.event_id.clone(),
    }
}

fn mls_genesis_payload(pair: &Pair, realm_id: &RealmId) -> serde_json::Value {
    serde_json::json!({
        "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        "group_info_ref": arkret_wire::BlobRef::from_bytes(b"group-info"),
        "ratchet_tree_ref": arkret_wire::BlobRef::from_bytes(b"ratchet-tree"),
        "creator_leaf_authority": pair.founder_leaf_authority,
        "governance_binding":
            arkret_models_crypto::MlsGovernanceBindingPayload::realm(realm_id.clone(), None, 0, 0, 0)
                .unwrap(),

    })
}

fn fresh_envelope(
    epoch: u64,
    reference: &arkret_wire::EventId,
) -> arkret_models_crypto::EncryptedEnvelope {
    let mut envelope = coland_test_support::mls_content::envelope_shape(epoch, reference);
    let arkret_wire::EncryptedEnvelopeEncryptionContext::EpochContent {
        content_key_salt, ..
    } = &mut envelope.encryption_context;
    *content_key_salt = arkret_crypto::content_history::fresh_content_key_salt().unwrap();
    envelope
}

/// One MLS ciphertext Message body frozen at `epoch` over `group_state_ref`.
fn ciphertext(
    strand_id: &arkret_wire::StrandId,
    epoch: u64,
    group_state_ref: &arkret_wire::EventId,
) -> serde_json::Value {
    serde_json::json!({
        "strand_id": strand_id,
        "track_name": "discussion",
        "encrypted_content": fresh_envelope(epoch,group_state_ref),
    })
}

/// Every row an admitted Direct Conversation Event can leave for `realm_id`.
async fn dc_footprint(pool: &PgPool, realm_id: &RealmId) -> [i64; 8] {
    let [authorities, events, commits, slots, members] = footprint(pool, realm_id).await;
    [
        authorities,
        events,
        commits,
        slots,
        members,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM message_revision_current_states WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM direct_conversation_binding_current_states WHERE realm_id=$1",
            realm_id,
        )
        .await,
        count(
            pool,
            "SELECT COUNT(*) AS count FROM mls_group_current_states WHERE realm_id=$1",
            realm_id,
        )
        .await,
    ]
}

#[derive(diesel::QueryableByName)]
struct GroupStateRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    current_exact_pair: bool,
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    initial_exact_pair_group_state_ref: Option<String>,
}

async fn group_state(pool: &PgPool, realm_id: &RealmId) -> (bool, Option<String>) {
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT current_exact_pair,initial_exact_pair_group_state_ref \
         FROM direct_conversation_group_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<GroupStateRow>(&mut *conn)
    .await
    .unwrap();
    (
        row.current_exact_pair,
        row.initial_exact_pair_group_state_ref,
    )
}

// Capture every durable table in this leased database. This includes queues,
// import ledgers and current/version rows outside the Realm's ordinary stream.
async fn governance_footprint(pool: &PgPool) -> serde_json::Value {
    #[derive(diesel::QueryableByName)]
    struct Table {
        #[diesel(sql_type=Text)]
        name: String,
    }
    #[derive(diesel::QueryableByName)]
    struct Rows {
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let tables = diesel::sql_query(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .load::<Table>(&mut conn)
    .await
    .unwrap();
    let mut result = serde_json::Map::new();
    for table in tables {
        let quoted = table.name.replace('"', "\"\"");
        let sql = format!(
            "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb) AS value FROM public.\"{quoted}\" t"
        );
        let rows = diesel::sql_query(sql)
            .get_result::<Rows>(&mut conn)
            .await
            .unwrap();
        result.insert(table.name, rows.value);
    }
    serde_json::Value::Object(result)
}

fn direct_transfer_refused(error: &PersistenceError) {
    let PersistenceError::Conflict(detail) = error else {
        panic!("wrong Direct transfer error: {error}")
    };
    assert!(detail.starts_with("failed_precondition:"), "{error}");
    assert!(detail.contains("Direct Conversation"), "{error}");
}

async fn assert_direct_replica_governance_fixed(
    pair: &Pair,
    member_pool: &PgPool,
    member_station: &DidCoreId,
    head: &AuthorityCommitTransaction,
    genesis: &arkret_wire::EventId,
) {
    let source = pair.store();
    let realm = &head.event.require_realm_id().expect("Realm fixture");
    let origin = source.committed_event(genesis).await.unwrap().unwrap();
    let authority = source.current_authority(realm).await.unwrap().unwrap();
    assert_eq!(authority.generation, 0);
    arkret_wire::GenesisGovernance::from_genesis(&origin.event)
        .unwrap()
        .validate_current(&authority.service_id, authority.generation)
        .unwrap();
    let change = boxed_source(|| {
        sourced_cited(
            pair,
            head,
            EventKind::RealmGovernanceStationChange,
            pair.founder_actor(),
            serde_json::json!({"expected_governance_generation":"0",
        "expected_realm_stream_commit_id":head.commit.commit_id,
        "new_governance_station_id":"ak:did_core:web:direct-replica-successor.example"}),
            Cites::Root(genesis),
        )
    })
    .await;
    let transaction = &change.authority_commit;
    // Prove the real gen0 governor and original Device signatures first.
    // This is a forbidden candidate, never an SQL-invented accepted change.
    let station_key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: station_key.verifying_key().to_bytes().to_vec(),
    };
    for commit in [&origin.commit, &transaction.commit] {
        assert_eq!(commit.governance_generation, 0);
        assert_eq!(
            commit.signature.verification_method.as_str(),
            format!("{}#authority", pair.station_did)
        );
        commit.validate_content_address().unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &arkret_canonical::unsigned_value(commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &public,
        )
        .unwrap();
    }
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(
        &transaction.event,
        transaction.producer_signer_fact.as_ref().unwrap().as_account_device().unwrap(),
        realm.digest_suite_code().digest_suite(),
    ).unwrap();
    let replica = coland_storage::CommittedReplica {
        scan_redaction: None,
        endpoint_auth_bundle: Some(
            coland_storage::EndpointAuthorityStore::endpoint_auth_bundle_by_id(
                &PgPersistenceStore::new(pair.pool.clone()),
                transaction
                    .producer_signer_fact
                    .as_ref()
                    .unwrap()
                    .user_bundle_ref()
                    .unwrap(),
            )
            .await
            .unwrap(),
        ),
        join_grant: None,
        local_service_id: member_station.clone(),
        authority,
        historical_commit: None,
        event: transaction.event.clone(),
        commit: transaction.commit.clone(),
        producer_signer_fact: transaction.producer_signer_fact.clone(),
        genesis_event_ref: Some(genesis.clone()),
        role: coland_storage::CommittedReplicaRole::HeldStream,
        received_at: transaction.commit.committed_at,
        welcomes: Vec::new(),
    };
    let receipt = coland_storage::IdempotencyRecord {
        authenticated_actor: ActorId::service(pair.station.clone()),
        operation: arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1.into(),
        idempotency_key: format!("direct-change-refused:{}", transaction.event.event_id),
        request_hash: fixture_hash('d').to_string(),
        response_status: 200,
        response_body: serde_json::json!({
            "signature_digest":fixture_hash('e'),"key_state_digest":fixture_hash('f')}),
        created_at: transaction.commit.committed_at,
        expires_at: transaction.commit.committed_at + jiff::SignedDuration::from_mins(1),
    };
    let member = PgAuthorityCommitStore {
        pool: member_pool.clone(),
    };
    let before = governance_footprint(member_pool).await;
    for _ in 0..2 {
        let error = member
            .direct_conversation_admission(&replica.event)
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(member_pool).await, before);
        let error = member
            .install_committed_replica(&replica)
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(member_pool).await, before);
        let error = member
            .install_committed_peer_replica(&replica, Some(&receipt))
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(member_pool).await, before);
        let error = member
            .queue_replicated_welcomes(
                &replica.event,
                &replica.commit,
                replica.genesis_event_ref.as_ref(),
                &[],
                replica.received_at,
            )
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(member_pool).await, before);
    }
    // No authority/origin at all must be a registered refusal, with no
    // speculative remote authority row or internal database-not-found error.
    let (_unknown_db, unknown_pool) = contract_pool().await;
    let unknown = PgAuthorityCommitStore {
        pool: unknown_pool.clone(),
    };
    let absent_before = governance_footprint(&unknown_pool).await;
    let error = unknown
        .direct_conversation_admission(&replica.event)
        .await
        .unwrap_err();
    assert!(
        matches!(error, PersistenceError::Conflict(ref detail) if detail.starts_with("failed_precondition:")),
        "{error}"
    );
    assert_eq!(governance_footprint(&unknown_pool).await, absent_before);
    let error = unknown
        .install_committed_replica(&replica)
        .await
        .unwrap_err();
    assert!(
        matches!(error, PersistenceError::Conflict(ref detail) if detail.starts_with("failed_precondition:")),
        "{error}"
    );
    assert_eq!(governance_footprint(&unknown_pool).await, absent_before);
    assert_eq!(
        source.committed_event(genesis).await.unwrap().unwrap(),
        origin
    );
}

async fn assert_direct_governance_fixed(
    pair: &Pair,
    head: &AuthorityCommitTransaction,
    genesis: &arkret_wire::EventId,
    activation: bool,
) {
    use arkret_models_kernel::authority_commit::PrivateHandoffManifest;
    use arkret_wire::DetachedSignatureContext as Context;
    let store = pair.store();
    let realm = &head.event.require_realm_id().expect("Realm fixture");
    let authority = store.current_authority(realm).await.unwrap().unwrap();
    assert_eq!(authority.generation, 0);
    assert_eq!(authority.service_id, pair.station);
    assert_eq!(authority.last_handoff_ref, None);
    assert!(store.authority_handoffs(realm).await.unwrap().is_empty());
    // This is an actual original read; Direct is neither a Human PCR nor a
    // missing private control Realm, and its founding current remains readable.
    let origin = store.committed_event(genesis).await.unwrap().unwrap();
    let governance = arkret_wire::GenesisGovernance::from_genesis(&origin.event).unwrap();
    assert!(matches!(
        governance,
        arkret_wire::GenesisGovernance::DirectConversation(_)
    ));
    assert!(!governance.is_human());
    assert!(!governance.is_principal_control());
    governance.validate_current(&pair.station, 0).unwrap();
    let material = store
        .realm_state_snapshot_material(realm)
        .await
        .unwrap()
        .unwrap();
    let before = governance_footprint(&pair.pool).await;
    let next_station = DidCoreId::new("ak:did_core:web:direct-successor.example").unwrap();
    let change = boxed_source(|| sourced_cited(pair, head, EventKind::RealmGovernanceStationChange,
        pair.founder_actor(), serde_json::json!({"expected_governance_generation":"0",
        "expected_realm_stream_commit_id":head.commit.commit_id,"new_governance_station_id":next_station}), Cites::Root(genesis))).await;
    assert_eq!(
        change.authority_commit.event.authorization_ref.as_deref(),
        Some(genesis.as_str())
    );
    change
        .authority_commit
        .event
        .verify_producer_proof_self_consistency(realm.digest_suite_code().digest_suite())
        .unwrap();
    let error = commit_participant_request(&pair.pool, change.clone())
        .await
        .unwrap_err();
    direct_transfer_refused(&error);
    assert_eq!(governance_footprint(&pair.pool).await, before);
    let error = store
        .admit_pcr_governance_change(&change.authority_commit)
        .await
        .unwrap_err();
    direct_transfer_refused(&error);
    assert_eq!(governance_footprint(&pair.pool).await, before);
    if activation {
        let error = store
            .export_management_private_state(realm)
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        let bytes = PgAuthorityCommitStore::empty_management_archive_for_test(&realm);
        let heads = material.visible_stream_heads.clone();
        let manifest = PrivateHandoffManifest {
            realm_id: realm.clone(),
            governance_generation: 0,
            final_stream_heads_digest: Hash::new(
                arkret_canonical::canonical_sha256(&heads).unwrap(),
            )
            .unwrap(),
            nonce: arkret_canonical::base64url_encode([0xc7; 32]),
            state_digest: Hash::new(arkret_canonical::sha256_digest(&bytes)).unwrap(),
        };
        manifest.validate().unwrap();
        let error = store
            .import_management_private_state(&manifest, &bytes)
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(&pair.pool).await, before);
        let at = head.commit.committed_at;
        let old_key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
        let new_key = ed25519_dalek::SigningKey::from_bytes(&[0xb2; 32]);
        let old_public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: old_key.verifying_key().to_bytes().to_vec(),
        };
        let new_public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: new_key.verifying_key().to_bytes().to_vec(),
        };
        let old_method = DidUrl::new(format!("{}#authority", pair.station_did)).unwrap();
        let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
            &material,
            old_method.clone(),
            &old_key,
            at,
        )
        .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &arkret_canonical::unsigned_value(&snapshot, &["signature"]).unwrap(),
            Context::RealmSnapshot,
            &old_public,
        )
        .unwrap();
        let mut handoff = arkret_wire::RealmAuthorityHandoff {
            private_state_digest: manifest.digest().unwrap().to_string(),
            mls_admission_floor_at: None,
            handoff_id: arkret_wire::RealmAuthorityHandoffId::from_digest([0xc8; 32]),
            realm_id: realm.clone(),
            from_generation: 0,
            to_generation: 1,
            from_service_id: pair.station.clone(),
            to_service_id: next_station,
            change_event_ref: change.authority_commit.event.event_id.clone(),
            change_commit_id: change.authority_commit.commit.commit_id.clone(),
            final_stream_heads_digest: manifest.final_stream_heads_digest.clone(),
            snapshot_ref: snapshot.snapshot_id.clone(),
            old_authority_signature: snapshot.signature.clone(),
            new_authority_acceptance_signature: snapshot.signature.clone(),
        };
        let core = arkret_canonical::unsigned_value(
            &handoff,
            &[
                "handoff_id",
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        handoff.handoff_id = arkret_wire::RealmAuthorityHandoffId::from_digest(
            arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&core).unwrap()),
        );
        let unsigned = arkret_canonical::unsigned_value(
            &handoff,
            &[
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        handoff.old_authority_signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            Context::RealmAuthorityHandoffOld,
            old_method,
            at,
            &old_key,
        )
        .unwrap();
        handoff.new_authority_acceptance_signature =
            arkret_signatures::detached_object::sign_detached_object(
                &unsigned,
                Context::RealmAuthorityHandoffNewAcceptance,
                DidUrl::new("did:web:direct-successor.example#authority").unwrap(),
                at,
                &new_key,
            )
            .unwrap();
        handoff.validate_shape().unwrap();
        // Both real signatures must verify before testing the governance gate;
        // malformed cryptography cannot stand in for the no-migration rule.
        arkret_signatures::detached_object::verify_detached_object_signature(
            &handoff.old_authority_signature,
            &unsigned,
            Context::RealmAuthorityHandoffOld,
            &old_public,
        )
        .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &handoff.new_authority_acceptance_signature,
            &unsigned,
            Context::RealmAuthorityHandoffNewAcceptance,
            &new_public,
        )
        .unwrap();
        manifest.validate_handoff(&handoff).unwrap();
        let error = store
            .install_handoff_with_private_state(
                &handoff,
                &heads,
                &snapshot.manifest().unwrap(),
                &manifest,
            )
            .await
            .unwrap_err();
        direct_transfer_refused(&error);
        assert_eq!(governance_footprint(&pair.pool).await, before);
        assert!(
            coland_storage_postgres::account_snapshot_material(&pair.pool, realm, &pair.founder)
                .await
                .unwrap()
                .is_some()
        );
        // Corrupt only the editable authority projection, never an accepted
        // change/handoff. Actual disclosed reads must still obey the immutable
        // founding governor, then recover after the exact projection restore.
        for (generation, service) in [
            (1_i64, pair.station.as_str()),
            (0_i64, "ak:did_core:web:direct-successor.example"),
        ] {
            // Keep the projection's SQL shape valid without inserting any
            // accepted handoff or history. The domain guard must reject it.
            let projected_handoff = (generation > 0).then_some(handoff.handoff_id.as_str());
            let projected_ref = if generation > 0 {
                arkret_wire::StreamCommitAuthorityRef::Handoff(handoff.handoff_id.clone())
            } else {
                authority.authority_ref.clone()
            };
            let mut conn = pair.pool.get().await.unwrap();
            assert_eq!(
                diesel::sql_query(
                    "UPDATE realm_authorities SET generation=$2,service_id=$3,last_handoff_ref=$4,authority_ref=$5 WHERE realm_id=$1"
                )
                .bind::<Text, _>(realm.as_str())
                .bind::<BigInt, _>(generation)
                .bind::<Text, _>(service)
                .bind::<diesel::sql_types::Nullable<Text>, _>(projected_handoff)
                .bind::<diesel::sql_types::Jsonb, _>(serde_json::to_value(projected_ref).unwrap())
                .execute(&mut conn)
                .await
                .unwrap(),
                1
            );
            drop(conn);
            let error = coland_storage_postgres::account_snapshot_material(
                &pair.pool,
                realm,
                &pair.founder,
            )
            .await
            .unwrap_err();
            direct_transfer_refused(&error);
            let mut conn = pair.pool.get().await.unwrap();
            assert_eq!(
                diesel::sql_query(
                    "UPDATE realm_authorities SET generation=0,service_id=$2,last_handoff_ref=NULL,authority_ref=$3 WHERE realm_id=$1"
                )
                .bind::<Text, _>(realm.as_str())
                .bind::<Text, _>(pair.station.as_str())
                .bind::<diesel::sql_types::Jsonb, _>(serde_json::to_value(&authority.authority_ref).unwrap())
                .execute(&mut conn)
                .await
                .unwrap(),
                1
            );
            drop(conn);
            assert!(
                coland_storage_postgres::account_snapshot_material(
                    &pair.pool,
                    realm,
                    &pair.founder
                )
                .await
                .unwrap()
                .is_some()
            );
            assert_eq!(governance_footprint(&pair.pool).await, before);
        }
    }
    assert_eq!(
        store.current_authority(realm).await.unwrap().unwrap(),
        authority
    );
    assert_eq!(
        store
            .realm_state_snapshot_material(realm)
            .await
            .unwrap()
            .unwrap(),
        material
    );
    assert_eq!(
        store.committed_event(genesis).await.unwrap().unwrap(),
        origin
    );
}

#[tokio::test]
async fn direct_governance_rejects_change_export_import_and_dual_signed_activation_before_binding()
{
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), now()).await;
    pair.store()
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), now())
        .await
        .unwrap();
    boxed_source(|| {
        assert_direct_governance_fixed(
            &pair,
            unit.transactions.last().unwrap(),
            &unit.transactions[0].event.event_id,
            true,
        )
    })
    .await;
}

/// Read the same complete typed binding row supplied to snapshot/handoff.
/// Its revision, selector, source stream, original Event ref and full payload
/// must survive later membership and projection transitions unchanged.
async fn binding_current_row(pool: &PgPool, realm_id: &RealmId) -> arkret_wire::CurrentState {
    PgAuthorityCommitStore { pool: pool.clone() }
        .realm_state_snapshot_material(realm_id)
        .await
        .unwrap()
        .unwrap()
        .current_state_entries
        .into_iter()
        .find(|entry| {
            matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::DirectConversationBinding { .. },
                    ..
                }
            )
        })
        .expect("the original binding remains in the authoritative current cut")
}

/// `contact-and-direct-conversation.md` Â§7.2, Â§8.3 and Â§8.4 at the accepting
/// cut: the root's materialization mask admits the one group Genesis; the
/// founder adds the peer, and that accepted Commit records the permanent
/// binding used by participant actions at subsequent cuts.
#[tokio::test]
async fn participant_authority_and_read_only_signal_scope_follow_the_group_and_binding_at_the_cut()
{
    boxed_participant_authority_scenario(false).await;
}

#[tokio::test]
async fn bound_direct_conversation_accepts_call_on_its_generation_zero_stream() {
    boxed_participant_authority_scenario(true).await;
}

// Keep signed-source Future construction out of the scenario poll frame.
fn boxed_source<F: std::future::Future>(source: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(source())
}

fn boxed_participant_authority_scenario(
    prove_direct_call: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(participant_authority_scenario(prove_direct_call))
}

async fn participant_authority_scenario(prove_direct_call: bool) {
    let (_database, pool) = contract_pool().await;
    let portable_station = historical_control_source::HistoricalControlStation::new(
        "direct-call-generation-zero",
        device_authorization_history::STATION_AUTHORITY_SEED,
    );
    let pair = Box::pin(pair_with_station(&pool, portable_station.did.clone())).await;
    let store = pair.store();
    let at = now();
    let (unit, mut encryption_group, tracker, scope) = Box::pin(founding_unit_with_group(
        &pair,
        &UnitShape::exact(&pair),
        key(),
        at,
    ))
    .await;
    store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap();
    let realm_id = realm_of(&unit);
    let facts = unit.facts().unwrap();
    let create_ref = unit.transactions[0].event.event_id.clone();
    let founder = pair.founder_actor();
    let peer = pair.peer_actor();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let refused = async |request: &coland_storage::EventCommitRequest| {
        let before = dc_footprint(&pool, &realm_id).await;
        let code = refusal_code(uow.commit_event(request.clone()).await);
        assert_eq!(dc_footprint(&pool, &realm_id).await, before);
        code
    };

    boxed_source(|| {
        assert_direct_governance_fixed(&pair, unit.transactions.last().unwrap(), &create_ref, false)
    })
    .await;

    let (genesis_ref, add, add_ref, _encryption_group, _scope) = boxed_source(|| async {
        // realm-and-space.md §2.5 row 5: the founding create fixed history.
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) AS count FROM realm_bootstrap_current_states \
             WHERE realm_id=$1 AND state_family='realm_genesis' AND value->'initial_history_access'='\"since_join\"'",
                &realm_id,
            )
            .await,
            1
        );

        let genesis_ref = unit.transactions[4].event.event_id.clone();
        boxed_source(|| {
            assert_direct_governance_fixed(&pair, &unit.transactions[4], &create_ref, false)
        })
        .await;
        assert_eq!(group_state(&pool, &realm_id).await, (false, None));

        let head = unit.transactions[4].clone();
        // The founder's Add makes the roster exactly the pair: the first such
        // Commit is the binding's initial group state.
        let peer_device =
            arkret_wire::DeviceId::new(pair.peer_method.as_str().split_once('#').unwrap().1)
                .unwrap();
        let peer_identity = arkret_mls::ArkretMlsIdentity::new_human_device(
            peer.clone(),
            peer_device,
            arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
                ed25519_dalek::SigningKey::from_bytes(&pair.peer_signing_seed),
            ),
        )
        .unwrap()
        .with_endpoint_auth_bundle(
            coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
                &coland_storage_postgres::PgPersistenceStore::new(pair.pool.clone()),
                &pair.peer,
                &pair.peer_guard.as_ref().unwrap().authorization_ref.event_id,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let (add, accepted_base) = boxed_source(|| {
            direct_group_add(
                &pair,
                &unit,
                &head,
                &genesis_ref,
                &scope,
                &mut encryption_group,
                tracker,
                peer_identity.key_package_record().unwrap(),
                &portable_station.history,
            )
        })
        .await;
        uow.commit_event(add.clone()).await.unwrap();
        boxed_source(|| {
            assert_direct_governance_fixed(&pair, &add.authority_commit, &create_ref, true)
        })
        .await;
        encryption_group
            .install_accepted_commit(
                &arkret_wire::CommittedEventFullView {
                    event: add.authority_commit.event.clone(),
                    commit: add.authority_commit.commit.clone(),
                },
                &accepted_base,
            )
            .unwrap();
        assert_eq!(encryption_group.epoch(), 1);
        let add_ref = add.authority_commit.event.event_id.clone();
        assert_eq!(
            group_state(&pool, &realm_id).await,
            (true, Some(add_ref.to_string()))
        );

        (genesis_ref, add, add_ref, encryption_group, scope)
    })
    .await;
    let head = add.authority_commit.clone();
    let binding_ref = add_ref.clone();
    if prove_direct_call {
        boxed_source(|| exercise_bound_direct_call(&pair, &head, &create_ref, &binding_ref)).await;
        return;
    }
    boxed_source(|| assert_direct_governance_fixed(&pair, &head, &create_ref, true)).await;
    let original_binding = binding_current_row(&pool, &realm_id).await;
    let arkret_wire::CurrentState::Value {
        revision, value, ..
    } = &original_binding;
    assert_eq!(revision.commit_id, head.commit.commit_id);
    assert_eq!(revision.stream_position, head.commit.stream_position);
    let original_value: arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingFacts = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        original_value.initial_exact_pair_group_state_ref,
        binding_ref
    );
    boxed_source(|| async {
    for participant in [&pair.founder, &pair.peer] {
        let snapshot =
            coland_storage_postgres::account_snapshot_material(&pool, &realm_id, participant)
                .await
                .unwrap()
                .expect("accepted Direct Conversation participant has a complete Snapshot cut");
        let binding = snapshot
            .current_state_entries
            .iter()
            .find_map(|entry| match entry {
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::DirectConversationBinding { pair_key },
                    value,
                    ..
                } if pair_key == &facts.pair_key => Some(value),
                _ => None,
            })
            .expect("participant Snapshot retains the exact binding current");
        let value: arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingFacts =
            serde_json::from_value(binding.clone()).unwrap();
        assert_eq!(value.initial_exact_pair_group_state_ref,binding_ref);
    }
    let stranger = AccountId::new(
        DidCoreId::new("ak:did_core:web:outsider.example".to_owned()).unwrap(),
        pair.station.clone(),
    );
    assert!(
        matches!(
            coland_storage_postgres::account_snapshot_material(&pool, &realm_id, &stranger).await,
            Err(coland_storage::PersistenceError::SchemaViolation(_))
        ),
        "a nonparticipant must fail closed on Direct Conversation Snapshot disclosure"
    );
    // Session eligibility reads the same accepted pair and Contact heads in
    // a REPEATABLE READ, READ ONLY transaction. A row lock here caused 503.
    let signal_at = head.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let signal_cut = store
        .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {sender_endpoint:None,recipient:None,
 include_product_authority: false, product_agent: None,

            scope: &arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            authority_commit_id: &head.commit.commit_id,
            sender: &founder,
            signal_class: arkret_wire::SignalClass::Session,
            sent_at: signal_at,
            at: signal_at,
        })
        .await
        .unwrap()
        .expect("accepted DM pair has a complete read-only Signal cut");
    assert_eq!(signal_cut.historical_mls_event_ref, add_ref);
    assert_eq!(signal_cut.current_mls.current_mls_commit_event_ref, add_ref);
    assert_eq!(signal_cut.recipient_actors.len(), 2);
    assert!(signal_cut.recipient_actors.contains(&founder));
    assert!(signal_cut.recipient_actors.contains(&peer));
    let durable = PgEventStore { pool: pool.clone() }
        .direct_conversation_durable_state(TRUST_DOMAIN, facts.pair_key.as_str())
        .await
        .unwrap()
        .expect("accepted founding slot is durable");
    assert_eq!(durable.founding_slot.realm_id, realm_id.as_str());
    assert_eq!(durable.group_state_ref.as_ref(), Some(&add_ref));
    assert_eq!(durable.group_current_exact_pair, Some(true));
    assert_eq!(durable.members.len(), 2);
    assert!(
        durable
            .members
            .iter()
            .all(|member| member.membership == "join")
    );
    assert_eq!(
        PgEventStore { pool: pool.clone() }
            .direct_conversation_durable_state_for_realm(realm_id.as_str())
            .await
            .unwrap()
            .expect("accepted direct Realm resolves to its durable cut"),
        durable
    );
    assert_eq!(durable.binding.unwrap().initial_exact_pair_group_state_ref,binding_ref);
    assert_eq!(
        refused(
            &boxed_source(|| sourced_cited(
                &pair,
                &head,
                EventKind::MessageCreate,
                founder.clone(),
                ciphertext(&facts.main_strand_id, 1, &add_ref),
                Cites::Bootstrap(&create_ref),
            ))
            .await
        )
        .await,
        ConflictCode::DirectConversationParticipantAuthorityDenied
    );
    // The participant source needs an accepted original binding as its ref.
    assert_eq!(
        refused(
            &boxed_source(|| sourced_cited(
                &pair,
                &head,
                EventKind::MessageCreate,
                peer.clone(),
                ciphertext(&facts.main_strand_id, 1, &add_ref),
                Cites::Participant(&genesis_ref),
            ))
            .await
        )
        .await,
        ConflictCode::DirectConversationParticipantAuthorityDenied
    );
    // The technical root carries no masked action once found.
    let second_genesis = with_group(
        boxed_source(|| sourced_cited(
            &pair,
            &head,
            EventKind::MlsGenesis,
            founder.clone(),
            mls_genesis_payload(&pair, &realm_id),
            Cites::Nothing,
        ))
        .await,
        None,
        0,
        &[&founder],
    );
    assert_eq!(
        refused(&second_genesis).await,
        ConflictCode::DirectConversationRootMaskViolation
    );

    }).await;
    let head = boxed_source(|| async {
    let head = boxed_source(|| exercise_flat_topics(
        &pair,
        &pool,
        head,
        &binding_ref,
        &add_ref,
        &facts.main_strand_id,
    ))
    .await;

    // Personal watch uses stable participant authority, never the root or bootstrap.
    let mut head = head;
    for actor in [&founder, &peer] {
        let other = if actor == &founder { &peer } else { &founder };
        let payload = |watcher: &ActorId| {
            let mut value = serde_json::to_value(
                arkret_models_collaboration::events_payloads::strand::StrandWatchSetPayload::set(
                    facts.main_strand_id.clone(),
                    arkret_wire::StrandWatchLevel::All, None,
                )
            ).unwrap();
            if watcher != actor {
                // The Event actor owns the cell. A payload cannot override it.
                value["watcher_actor_id"] = serde_json::json!(watcher);
            }
            value
        };
        let rows_before = count(
            &pool,
            "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1",
            &realm_id,
        )
        .await;
        for (watcher, source) in [
            (other, Cites::Participant(&binding_ref)),
            (actor, Cites::Bootstrap(&create_ref)),
        ] {
            assert_eq!(
                refused(
                    &boxed_source(|| sourced_cited(
                        &pair,
                        &head,
                        EventKind::StrandWatchSet,
                        actor.clone(),
                        payload(watcher),
                        source
                    ))
                    .await
                )
                .await,
                ConflictCode::DirectConversationParticipantAuthorityDenied
            );
            assert_eq!(
                count(
                    &pool,
                    "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1",
                    &realm_id
                )
                .await,
                rows_before
            );
        }
        let write = boxed_source(|| sourced_cited(
            &pair,
            &head,
            EventKind::StrandWatchSet,
            actor.clone(),
            payload(actor),
            Cites::Participant(&binding_ref),
        ))
        .await;
        uow.commit_event(write.clone()).await.unwrap();
        head = write.authority_commit;
        assert_eq!(count(&pool, "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1 AND value->>'level'='all'", &realm_id).await, rows_before + 1);
        let mut stale = payload(actor);
        stale["level"] = serde_json::json!("muted");
        assert_eq!(
            refused(
                &boxed_source(|| sourced_cited(
                    &pair,
                    &head,
                    EventKind::StrandWatchSet,
                    actor.clone(),
                    stale,
                    Cites::Participant(&binding_ref)
                ))
                .await
            )
            .await,
            ConflictCode::CommitRevisionMismatch
        );
        assert_eq!(count(&pool, "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1 AND value->>'level'='all'", &realm_id).await, rows_before + 1);
    }

    // Both participants cite the first accepted pair Commit.
    let peer_message = boxed_source(|| sourced_cited(
        &pair,
        &head,
        EventKind::MessageCreate,
        peer.clone(),
        ciphertext(&facts.main_strand_id, 1, &add_ref),
        Cites::Participant(&binding_ref),
    ))
    .await;
    uow.commit_event(peer_message.clone()).await.unwrap();
    let founder_message = boxed_source(|| sourced_cited(
        &pair,
        &peer_message.authority_commit,
        EventKind::MessageCreate,
        founder.clone(),
        ciphertext(&facts.main_strand_id, 1, &add_ref),
        Cites::Participant(&binding_ref),
    ))
    .await;
    uow.commit_event(founder_message.clone()).await.unwrap();

    founder_message.authority_commit.clone()
    }).await;
    boxed_source(|| async {
        // Membership repair stays on the same stable Realm.  A joined
        // participant may leave only through the participant source; while left,
        // participant authority is inactive and only the repair source can carry
        // that same participant's `leave -> join` edge.
        let leave = boxed_source(|| {
            sourced_cited(
                &pair,
                &head,
                EventKind::MemberState,
                peer.clone(),
                serde_json::json!({"member_actor_id":peer,"membership":"leave"}),
                Cites::Participant(&binding_ref),
            )
        })
        .await;
        uow.commit_event(leave.clone()).await.unwrap();
        let signal_before = dc_footprint(&pool, &realm_id).await;
        let signal_at =
            leave.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(1);
        assert!(
            store
                .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
                    sender_endpoint: None,
                    recipient: None,
                    include_product_authority: false,
                    product_agent: None,
                    scope: &arkret_wire::ScopeRef::Realm {
                        realm_id: realm_id.clone(),
                    },
                    // The original declared cut was joined. Its current
                    // accepted successor must still fence the departed peer.
                    authority_commit_id: &head.commit.commit_id,
                    sender: &peer,
                    signal_class: arkret_wire::SignalClass::Session,
                    sent_at: signal_at,
                    at: signal_at,
                })
                .await
                .unwrap()
                .is_none(),
            "an accepted binding cannot bypass current participant leave"
        );
        assert_eq!(dc_footprint(&pool, &realm_id).await, signal_before);
        assert_eq!(
            binding_current_row(&pool, &realm_id).await,
            original_binding,
            "leave retains the original complete binding and revision"
        );
        assert_eq!(
            refused(
                &boxed_source(|| sourced_cited(
                    &pair,
                    &leave.authority_commit,
                    EventKind::MemberState,
                    peer.clone(),
                    serde_json::json!({"realm_id": realm_id, "member_actor_id":peer,"membership":"join"}),
                    Cites::Participant(&binding_ref),
                ))
                .await
            )
            .await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );
        let rejoin = boxed_source(|| {
            sourced_cited(
                &pair,
                &leave.authority_commit,
                EventKind::MemberState,
                peer.clone(),
                serde_json::json!({"realm_id": realm_id, "member_actor_id":peer,"membership":"join"}),
                Cites::Repair(&binding_ref),
            )
        })
        .await;
        uow.commit_event(rejoin.clone()).await.unwrap();
        assert_eq!(
            binding_current_row(&pool, &realm_id).await,
            original_binding,
            "repair retains the original complete binding and revision"
        );
        let head = rejoin.authority_commit.clone();
        let readers = store
            .replica_bootstrap_readers(
                &arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                },
                &pair.station,
            )
            .await
            .unwrap();
        assert!(readers.contains(&(pair.peer.clone(), head.commit.clone())));
        assert!(!readers.contains(&(pair.peer.clone(), unit.transactions[2].commit.clone())));
        let rejoin_history = exact_genesis_scan(&store, &realm_id, &pair.peer, &pair.station).await;
        assert!(rejoin_history.committed_events.is_empty());
        let rejoin_floor = rejoin_history.readable_floor.unwrap();
        assert_eq!(rejoin_floor.oldest_position, head.commit.stream_position);
        assert_eq!(rejoin_floor.floor_commit_id, head.commit.commit_id);
        // Rejoining does not recover the old atomic unit's below-current-join
        // foreign originals through the exact GET path.
        assert!(matches!(
            store
                .committed_event_for_member(
                    &unit.transactions[1].event.event_id,
                    &pair.peer_actor(),
                    &pair.station
                )
                .await
                .unwrap(),
            coland_storage::MemberCommittedEventRead::NotVisible
        ));
        assert_eq!(
            rejoin_floor.floor_reason,
            arkret_wire::ReadableFloorReason::MembershipJoin
        );

        assert_eq!(
            store
                .member_station_bootstrap_floor(&realm_id, &pair.peer, &head.commit.commit_id)
                .await
                .unwrap(),
            Some(head.commit.stream_position)
        );
        assert_eq!(
            store
                .member_station_bootstrap_floor(
                    &realm_id,
                    &pair.peer,
                    &unit.transactions[2].commit.commit_id
                )
                .await
                .unwrap(),
            None
        );

        // A withdrawn directional Contact stops new sends and personal watch writes.
        // Advance the candidate's own creation/commit time together so this is a
        // distinct Event, not a retry of the accepted peer Message above. This
        // storage-role ciphertext fixture does not prove a peer MLS decryption.
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "UPDATE contacts SET tombstone_event_ref=request_event_ref \
         WHERE (requester_id=$1 AND target_id=$2) OR (requester_id=$2 AND target_id=$1)",
        )
        .bind::<Text, _>(founder.to_string())
        .bind::<Text, _>(peer.to_string())
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        assert_eq!(
            refused(
                &boxed_source(|| sourced_cited_at(
                    &pair,
                    &head,
                    EventKind::MessageCreate,
                    peer.clone(),
                    ciphertext(&facts.main_strand_id, 1, &add_ref),
                    Cites::Participant(&binding_ref),
                    head.commit.committed_at + jiff::SignedDuration::from_secs(1),
                ))
                .await
            )
            .await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );
        let watch_rows = count(
            &pool,
            "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1",
            &realm_id,
        )
        .await;
        let watch =
            arkret_models_collaboration::events_payloads::strand::StrandWatchSetPayload::set(
                facts.main_strand_id.clone(),
                arkret_wire::StrandWatchLevel::Muted,
                None,
            );
        assert_eq!(
            refused(
                &boxed_source(|| sourced_cited(
                    &pair,
                    &head,
                    EventKind::StrandWatchSet,
                    peer.clone(),
                    serde_json::to_value(watch).unwrap(),
                    Cites::Participant(&binding_ref),
                ))
                .await
            )
            .await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1",
                &realm_id,
            )
            .await,
            watch_rows
        );
        assert_eq!(
            binding_current_row(&pool, &realm_id).await,
            original_binding,
            "withdrawal refusals retain the original complete binding and revision"
        );
        // The actual structure sequence above includes classification cancellation
        // and lifecycle transitions. Cold hydration must preserve canonical state
        // even though this fixture gives many Commit positions equal timestamps.
        let persistence = PgPersistenceStore::new(pool.clone());
        let canonical =
            coland_storage::EventProjectionStoreRegistry::object_current_snapshot(&persistence)
                .snapshot()
                .await
                .unwrap();
        let projection = coland_services::projection::ProjectionService::new(
            &"ak:did_core:web:topic-watch-restart.example"
                .parse()
                .unwrap(),
            &[1; 32],
        )
        .unwrap();
        projection
            .hydrate_from_persistence(&persistence, &CanonicalHydrationAdapter, [realm_id.clone()])
            .await
            .unwrap();
        let state = projection.snapshot();
        let expected = canonical
            .strands
            .iter()
            .filter(|strand| strand.realm_id == realm_id);
        let mut expected_count = 0;
        for strand in expected {
            expected_count += 1;
            let id = strand.id.as_ref().unwrap();
            let cached = &state.strands[id.as_str()];
            let lifecycle = match strand.state.as_ref().unwrap() {
                arkret_wire::ObjectState::Active => coland_storage::ObjectLifecycleState::Active,
                arkret_wire::ObjectState::Archived => {
                    coland_storage::ObjectLifecycleState::Archived
                }
                arkret_wire::ObjectState::Redacted => {
                    coland_storage::ObjectLifecycleState::Redacted
                }
            };
            assert_eq!(cached.state, lifecycle);
            assert_eq!(cached.tracks, strand.tracks);
            assert_eq!(cached.stage, strand.stage);
            assert_eq!(
                cached.content,
                strand
                    .content
                    .as_ref()
                    .map(|value| serde_json::to_value(value).unwrap())
            );
            assert_eq!(
                cached.encrypted_content,
                strand
                    .encrypted_content
                    .as_ref()
                    .map(|value| serde_json::to_value(value).unwrap())
            );
        }
        assert_eq!(
            state
                .strands
                .values()
                .filter(|strand| strand.realm_id == realm_id.as_str())
                .count(),
            expected_count
        );
        assert_eq!(
            binding_current_row(&pool, &realm_id).await,
            original_binding,
            "cold hydration retains the original complete binding and revision"
        );
    })
    .await;
}

/// Exercise the actual participant policy and accepting writer on a fully
/// established pair. Neither the owner aggregate nor a local cache can admit
/// the Call or change the immutable Direct governing Station.
async fn exercise_bound_direct_call(
    pair: &Pair,
    head: &AuthorityCommitTransaction,
    realm_genesis: &arkret_wire::EventId,
    binding: &arkret_wire::EventId,
) {
    use arkret_models_collaboration::events_payloads::call::CallLifecycleState;
    use arkret_wire::{CallId, ScopeRef, StreamRef};
    use serde_json::json;

    let realm = &head.event.require_realm_id().expect("Realm fixture");
    let store = pair.store();
    let founder = pair.founder_actor();
    let peer = pair.peer_actor();
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };

    let create = boxed_source(|| {
        sourced_cited(
            pair,
            head,
            EventKind::CallCreate,
            founder,
            json!({"initial_state": "ringing"}),
            Cites::Participant(binding),
        )
    })
    .await;
    let original = create.authority_commit.clone();
    assert!(
        commit_participant_request(&pair.pool, create)
            .await
            .unwrap()
            .event_inserted
    );
    let create = original;
    let call_id = CallId::from_event_id(&create.event.event_id);
    assert!(
        store
            .has_accepted_call_creation(realm, &call_id)
            .await
            .unwrap()
    );
    let call = store
        .call_current_cut(realm, &call_id, &peer)
        .await
        .unwrap()
        .expect("the accepted peer can read the Call's exact cut");
    assert_eq!(call.scope_ref, scope);
    assert_eq!(call.head.stream_ref, stream);
    assert_eq!(call.generation, 0);
    assert_eq!(call.lifecycle, CallLifecycleState::Ringing);

    let state = boxed_source(|| {
        sourced_cited(
            pair,
            &create,
            EventKind::CallState,
            peer.clone(),
            json!({"call_id": call_id, "state_transition": {"from": "ringing", "to": "connecting"}}),
            Cites::Participant(binding),
        )
    })
    .await;
    let terminal_source = state.authority_commit.clone();
    assert!(
        commit_participant_request(&pair.pool, state)
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(
        terminal_source.commit.previous_commit_ref.as_ref(),
        Some(&create.commit.commit_id)
    );
    for source in [&create, &terminal_source] {
        let accepted = store
            .committed_event(&source.event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.event, source.event);
        assert_eq!(accepted.event.scope_ref, scope);
        assert_eq!(accepted.commit, source.commit);
        assert_eq!(accepted.commit.stream_ref, stream);
        assert_eq!(accepted.commit.governance_generation, 0);
    }
    let cut = store
        .call_current_cut(realm, &call_id, &peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cut.lifecycle, CallLifecycleState::Connecting);
    assert_eq!(cut.head.commit_id, terminal_source.commit.commit_id);
    assert_eq!(cut.generation, 0);

    // Ordinary scope eligibility still does not grant governance transfer.
    let before = governance_footprint(&pair.pool).await;
    let change = boxed_source(|| {
        sourced_cited(
            pair,
            &terminal_source,
            EventKind::RealmGovernanceStationChange,
            pair.founder_actor(),
            json!({
                "expected_governance_generation": "0",
                "expected_realm_stream_commit_id": terminal_source.commit.commit_id,
                "new_governance_station_id": "ak:did_core:web:direct-successor.example"
            }),
            Cites::Root(realm_genesis),
        )
    })
    .await;
    let error = commit_participant_request(&pair.pool, change)
        .await
        .unwrap_err();
    direct_transfer_refused(&error);
    assert_eq!(governance_footprint(&pair.pool).await, before);
    let authority = store.current_authority(realm).await.unwrap().unwrap();
    assert_eq!(authority.service_id, pair.station);
    assert_eq!(authority.generation, 0);
    assert!(authority.last_handoff_ref.is_none());
    boxed_source(|| exercise_bound_direct_deadline(pair, &terminal_source, binding)).await;
}

/// A missed Call is authored by the actual fixed-governor Service, never by
/// a presumed Direct participant. Use the ordinary persisted clock; no test
/// clock override or prebuilt service event supplies its terminal transition.
async fn exercise_bound_direct_deadline(
    pair: &Pair,
    head: &AuthorityCommitTransaction,
    binding: &arkret_wire::EventId,
) {
    use arkret_models_collaboration::events_payloads::call::CallLifecycleState;
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
    use arkret_wire::{CallId, ScopeRef};
    use serde_json::json;

    let realm = &head.event.require_realm_id().expect("Realm fixture");
    let peer = pair.peer_actor();
    let store = pair.store();
    let ringing = boxed_source(|| {
        sourced_cited(
            pair,
            head,
            EventKind::CallCreate,
            peer.clone(),
            json!({"initial_state": "ringing"}),
            Cites::Participant(binding),
        )
    })
    .await;
    let call_id = CallId::from_event_id(&ringing.authority_commit.event.event_id);
    let anchor = ringing.authority_commit.commit.clone();
    assert!(
        commit_participant_request(&pair.pool, ringing)
            .await
            .unwrap()
            .event_inserted
    );

    let due = anchor.committed_at + jiff::SignedDuration::from_secs(60);
    let just_before = due - jiff::SignedDuration::from_millis(1);
    assert!(
        store
            .due_call_deadlines(&pair.station, just_before)
            .await
            .unwrap()
            .iter()
            .all(|basis| basis.call_id != call_id)
    );
    let basis = store
        .due_call_deadlines(&pair.station, due)
        .await
        .unwrap()
        .into_iter()
        .find(|basis| basis.call_id == call_id)
        .expect("the exact accepted Direct Call has its original 60-second deadline");
    assert_eq!(basis.source_commit, anchor.commit_id);
    assert_eq!(basis.from, CallLifecycleState::Ringing);
    assert_eq!(basis.expires_at, due);
    assert_eq!(basis.generation, 0);
    assert!(basis.roster_commit.is_none());

    let _ = tracing_subscriber::fmt()
        .with_env_filter("coland_http::state::authority_call_deadline=debug")
        .with_test_writer()
        .try_init();
    let station_seed = device_authorization_history::STATION_AUTHORITY_SEED;
    let mut config = coland_test_support::app_config();
    config.station_signing_key_seed = Some(station_seed);
    let mut identity = coland_test_support::fixture_service_identity(&config);
    let arkret_identity::service_identity::DidCoreIdentityState::Ready { identity: ready } =
        &mut identity
    else {
        panic!("the fixed Direct Station fixture needs a serving identity");
    };
    ready.did = pair.station_did.clone();
    ready.service_id = pair.station.clone();
    let state = coland_test_support::app_state_with_identity(
        config,
        std::sync::Arc::new(PgPersistenceStore::new(pair.pool.clone())),
        identity,
        station_seed,
    );
    let worker = coland_http::state::spawn_call_deadline_worker(state);
    let remaining =
        std::time::Duration::try_from(due - arkret_canonical::Timestamp::now()).unwrap_or_default();
    let terminal = tokio::time::timeout(remaining + std::time::Duration::from_secs(12), async {
        loop {
            let cut = store
                .call_current_cut(realm, &call_id, &peer)
                .await
                .unwrap()
                .unwrap();
            if cut.lifecycle == CallLifecycleState::Missed {
                return cut;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    worker.abort();
    let _ = worker.await;
    let terminal =
        terminal.expect("the genuine Direct governance Station did not accept its due Call");
    assert_eq!(terminal.generation, 0);
    assert_eq!(terminal.head.stream_ref, anchor.stream_ref);
    let accepted = store
        .committed_event_by_commit_id(&terminal.head.commit_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.event.kind, EventKind::CallState);
    assert_eq!(
        accepted.event.actor_id,
        ActorId::service(pair.station.clone())
    );
    assert_eq!(
        accepted.event.scope_ref,
        ScopeRef::Realm {
            realm_id: realm.clone()
        }
    );
    assert_eq!(accepted.event.payload["call_id"], json!(call_id));
    let transition = &accepted.event.payload["state_transition"];
    assert_eq!(transition["from"], "ringing");
    assert_eq!(transition["to"], "missed");
    assert_eq!(
        transition["timeout_basis"]["expected_commit_id"],
        json!(anchor.commit_id)
    );
    assert_eq!(transition["timeout_basis"]["governance_generation"], "0");
    assert!(
        transition["timeout_basis"]
            .get("expected_roster_commit_id")
            .is_none()
    );
    assert_eq!(accepted.commit.governance_generation, 0);
    assert_eq!(accepted.commit.stream_ref, anchor.stream_ref);
    assert_eq!(accepted.commit.previous_commit_ref, Some(anchor.commit_id));
    assert!(accepted.event.created_at >= due);
    assert!(accepted.commit.committed_at >= accepted.event.created_at);

    let signer = store
        .producer_signer_fact(&accepted.event, &accepted.commit)
        .await
        .unwrap()
        .expect("the terminal commit has original Service provenance");
    assert_eq!(
        accepted.commit.producer_signer_fact_digest,
        Some(signer.digest().unwrap())
    );
    let HistoricalProducerSignerFact::CallService(fact) = signer else {
        panic!("the Direct deadline must retain the native Call Service proof");
    };
    assert_eq!(fact.actor, accepted.event.actor_id);
    assert_eq!(
        fact.verification_method,
        accepted.event.producer_proof.unwrap().verification_method
    );
    assert_eq!(fact.accepted_at, accepted.commit.committed_at);
    assert_eq!(fact.key.governance_generation, 0);
    assert!(fact.key.media_assignment_ref.is_none());
}

// Each request runs as a normal Tokio task, as it does at the HTTP boundary.
// This avoids retaining the long scenario's poll frames during a transaction.
async fn commit_participant_request(
    pool: &PgPool,
    request: coland_storage::EventCommitRequest,
) -> coland_storage::PersistenceResult<coland_storage::EventCommitOutcome> {
    let pool = pool.clone();
    tokio::spawn(async move {
        PgEventCommitUnitOfWork::new(pool)
            .commit_event(request)
            .await
    })
    .await
    .expect("participant transaction task")
}

async fn exercise_flat_topics(
    pair: &Pair,
    pool: &PgPool,
    mut head: AuthorityCommitTransaction,
    binding: &arkret_wire::EventId,
    group: &arkret_wire::EventId,
    main: &arkret_wire::StrandId,
) -> AuthorityCommitTransaction {
    use arkret_models_collaboration::events_payloads::{
        SpaceCreatePayload, StrandCreatePayload, StrandPatchPayload,
    };
    use arkret_models_collaboration::objects::space::Space;
    use arkret_models_collaboration::objects::strand::{Strand, StrandTopic};
    #[derive(diesel::QueryableByName)]
    struct ValueRow {
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    async fn current(pool: &PgPool, id: &arkret_wire::StrandId) -> serde_json::Value {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("SELECT value FROM strand_current_states WHERE strand_id=$1")
            .bind::<Text, _>(id.as_str())
            .get_result::<ValueRow>(&mut *conn)
            .await
            .unwrap()
            .value
    }
    async fn structure(pool: &PgPool, realm: &RealmId) -> serde_json::Value {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("SELECT jsonb_build_object('strands',(SELECT jsonb_agg(to_jsonb(s) ORDER BY strand_id) FROM strand_current_states s WHERE realm_id=$1),'spaces',(SELECT jsonb_agg(to_jsonb(s) ORDER BY space_id) FROM space_current_states s WHERE realm_id=$1),'parents',(SELECT jsonb_agg(to_jsonb(s) ORDER BY space_id) FROM space_parent_current_states s WHERE realm_id=$1),'positions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY strand_id) FROM strand_position_current_states s WHERE realm_id=$1)) AS value")
            .bind::<Text,_>(realm.as_str()).get_result::<ValueRow>(&mut *conn).await.unwrap().value
    }
    let founder = &pair.founder_actor();
    let peer = &pair.peer_actor();
    let realm = head.event.require_realm_id().expect("Realm fixture");
    let before_group = count(
        pool,
        "SELECT COUNT(*) AS count FROM mls_group_current_states WHERE realm_id=$1",
        &realm,
    )
    .await;
    #[derive(diesel::QueryableByName)]
    struct CommitRow {
        #[diesel(sql_type = Text)]
        current_commit_id: String,
    }
    let main_commit_id = {
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("SELECT current_commit_id FROM strand_current_states WHERE strand_id=$1")
            .bind::<Text, _>(main.as_str())
            .get_result::<CommitRow>(&mut *conn)
            .await
            .unwrap()
            .current_commit_id
    };
    let (mut head, first, second, second_commit_id, chat_id, space) = boxed_source(|| async {
        let metadata = || {
            let mut envelope = fresh_envelope(1, group);
            envelope.content_type = "application/json".into();
            Some(envelope)
        };
        let mut space = Space::create_object(realm.clone(), "topic", "", founder.clone());
        space.title = None;
        space.encrypted_metadata = metadata();
        space.created_at = Some(head.commit.committed_at);
        space.rank = Some("a0".into());
        for kind in ["list", "board"] {
            let mut other = space.clone();
            other.kind = kind.into();
            let request = boxed_source(|| {
                sourced_cited(
                    pair,
                    &head,
                    EventKind::SpaceCreate,
                    founder.clone(),
                    serde_json::to_value(SpaceCreatePayload::new(other)).unwrap(),
                    Cites::Participant(binding),
                )
            })
            .await;
            let before = dc_footprint(pool, &realm).await;
            let before_structure = structure(pool, &realm).await;
            assert_eq!(
                refusal_code(commit_participant_request(pool, request).await),
                ConflictCode::DirectConversationSpaceForbidden
            );
            assert_eq!(dc_footprint(pool, &realm).await, before);
            assert_eq!(structure(pool, &realm).await, before_structure);
        }
        let create = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceCreate,
                founder.clone(),
                serde_json::to_value(SpaceCreatePayload::new(space.clone())).unwrap(),
                Cites::Participant(binding),
            )
        })
        .await;
        let first = arkret_wire::SpaceId::from_event_id(&create.authority_commit.event.event_id);
        commit_participant_request(pool, create.clone())
            .await
            .unwrap();
        head = create.authority_commit;
        space.created_by = Some(peer.clone());
        space.encrypted_metadata = metadata();
        space.created_at = Some(head.commit.committed_at);
        space.rank = Some("a1".into());
        let create = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceCreate,
                peer.clone(),
                serde_json::to_value(SpaceCreatePayload::new(space.clone())).unwrap(),
                Cites::Participant(binding),
            )
        })
        .await;
        let second = arkret_wire::SpaceId::from_event_id(&create.authority_commit.event.event_id);
        let second_commit_id = create.authority_commit.commit.commit_id.clone();
        commit_participant_request(pool, create.clone())
            .await
            .unwrap();
        head = create.authority_commit;
        let mut chat = Strand::new_create(realm.clone(), "", founder.clone());
        chat.metadata = None;
        chat.encrypted_metadata = metadata();
        chat.tracks.clear();
        chat.tracks.insert(
            "discussion".into(),
            arkret_models_collaboration::objects::profiles::StrandTrack::discussion_primary(),
        );
        chat.created_at = Some(head.commit.committed_at);
        let create = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandCreate,
                founder.clone(),
                serde_json::to_value(StrandCreatePayload {
                    initial_placement: None,
                    object: chat,
                })
                .unwrap(),
                Cites::Participant(binding),
            )
        })
        .await;
        let chat_id = arkret_wire::StrandId::from_event_id(&create.authority_commit.event.event_id);
        commit_participant_request(pool, create.clone())
            .await
            .unwrap();
        head = create.authority_commit;
        (head, first, second, second_commit_id, chat_id, space)
    })
    .await;
    let (mut head, second_commit_id) = boxed_source(|| async {
    let initial = current(pool, &chat_id).await;
    assert!(initial.get("topic").is_none());
    let stale = head.commit.commit_id.clone();
    for (actor, topic, rank) in [(founder, first.clone(), "a0"), (peer, second.clone(), "a1")] {
        let payload = StrandPatchPayload::for_topic(
            chat_id.clone(),
            Some(StrandTopic {
                space_id: topic.clone(),
                rank: rank.into(),
            }),
            head.commit.commit_id.clone(),
        )
        .unwrap();
        let request = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandUpdate,
                actor.clone(),
                serde_json::to_value(payload).unwrap(),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, request.clone()).await.unwrap();
        head = request.authority_commit;
        assert_eq!(
            current(pool, &chat_id).await["topic"],
            serde_json::json!({"space_id":topic,"rank":rank})
        );
    }
    let bad = StrandPatchPayload::for_topic(chat_id.clone(), None, stale).unwrap();
    let request = boxed_source(|| {
        sourced_cited(
            pair,
            &head,
            EventKind::StrandUpdate,
            peer.clone(),
            serde_json::to_value(bad).unwrap(),
            Cites::Participant(binding),
        )
    })
    .await;
    let footprint_before = dc_footprint(pool, &realm).await;
    let structure_before = structure(pool, &realm).await;
    assert!(commit_participant_request(pool, request).await.is_err());
    assert_eq!(dc_footprint(pool, &realm).await, footprint_before);
    assert_eq!(structure(pool, &realm).await, structure_before);
    let invalid = vec![
        (EventKind::SpaceCreate, {
            let mut board = space.clone();
            board.kind = "board".into();
            board.created_by = Some(founder.clone());
            board.created_at = Some(head.commit.committed_at);
            serde_json::to_value(SpaceCreatePayload::new(board)).unwrap()
        }),
        (
            EventKind::SpaceParent,
            serde_json::json!({"space_id":second,"parent_space_id":first,"expected_parent_space_id":null}),
        ),
        (
            EventKind::StrandMove,
            serde_json::json!({"board_space_id":first,"strand_id":chat_id,"target_space_id":second,"rank":"a2"}),
        ),
        (
            EventKind::StrandArchive,
            serde_json::json!({
                "strand_id": main,
                "expected_commit_id": main_commit_id
            }),
        ),
        (
            EventKind::SpaceTombstone,
            serde_json::json!({"space_id":second,"expected_commit_id":second_commit_id}),
        ),
    ];
    for (kind, payload) in invalid {
        let request = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                kind.clone(),
                founder.clone(),
                payload,
                Cites::Participant(binding),
            )
        })
        .await;
        let before = dc_footprint(pool, &realm).await;
        let state = structure(pool, &realm).await;
        assert!(commit_participant_request(pool, request).await.is_err(), "{kind}");
        assert_eq!(dc_footprint(pool, &realm).await, before);
        assert_eq!(structure(pool, &realm).await, state);
    }
    (head, second_commit_id)
    }).await;
    boxed_source(|| async {
        let chat_commit_id = head.commit.commit_id.clone();
        let archive = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandArchive,
                peer.clone(),
                serde_json::json!({
                    "strand_id": chat_id,
                    "expected_commit_id": chat_commit_id
                }),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, archive.clone())
            .await
            .unwrap();
        head = archive.authority_commit;
        let delete = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceTombstone,
                founder.clone(),
                serde_json::json!({"space_id":second,"expected_commit_id":second_commit_id}),
                Cites::Participant(binding),
            )
        })
        .await;
        assert_eq!(
            refusal_code(commit_participant_request(pool, delete).await),
            ConflictCode::SpaceHasLiveDependents
        );
        let archived_chat_commit_id = head.commit.commit_id.clone();
        let restore = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandRestore,
                founder.clone(),
                serde_json::json!({
                    "strand_id": chat_id,
                    "expected_commit_id": archived_chat_commit_id
                }),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, restore.clone())
            .await
            .unwrap();
        let strand_revision = restore.authority_commit.commit.commit_id.clone();
        head = restore.authority_commit;
        let archive = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceArchive,
                peer.clone(),
                serde_json::json!({
                    "space_id": second,
                    "expected_commit_id": second_commit_id
                }),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, archive.clone())
            .await
            .unwrap();
        let archived_second_commit_id = archive.authority_commit.commit.commit_id.clone();
        head = archive.authority_commit;
        assert_eq!(current(pool, &chat_id).await["state"], "active");
        let unset = StrandPatchPayload::for_topic(chat_id.clone(), None, strand_revision).unwrap();
        let clear = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandUpdate,
                peer.clone(),
                serde_json::to_value(unset).unwrap(),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, clear.clone())
            .await
            .unwrap();
        head = clear.authority_commit;
        assert!(current(pool, &chat_id).await.get("topic").is_none());
        let delete = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceTombstone,
                founder.clone(),
                serde_json::json!({
                    "space_id": second,
                    "expected_commit_id": archived_second_commit_id
                }),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, delete.clone())
            .await
            .unwrap();
        head = delete.authority_commit;
        assert_eq!(current(pool, main).await["state"], "active");
        assert_eq!(
            count(
                pool,
                "SELECT COUNT(*) AS count FROM strand_position_current_states WHERE realm_id=$1",
                &realm
            )
            .await,
            0
        );
        assert_eq!(
            count(
                pool,
                "SELECT COUNT(*) AS count FROM mls_group_current_states WHERE realm_id=$1",
                &realm
            )
            .await,
            before_group
        );
        head
    })
    .await
}

fn public_blob(bytes: &[u8]) -> coland_storage::MlsPublicBlob {
    coland_storage::MlsPublicBlob {
        blob_ref: arkret_wire::BlobRef::from_bytes(bytes),
        bytes: bytes.to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn direct_group_add(
    pair: &Pair,
    unit: &DirectConversationFoundingCommitUnit,
    head: &AuthorityCommitTransaction,
    genesis_ref: &arkret_wire::EventId,
    scope: &arkret_wire::ScopeRef,
    encryption_group: &mut arkret_mls::ArkretMlsGroup,
    mut tracker: arkret_mls::MlsPublicGroupTracker,
    package: arkret_models_crypto::MlsKeyPackageRecord,
    issuer_history: &arkret_models_identity::AuthenticatedServiceResolution,
) -> (
    coland_storage::EventCommitRequest,
    arkret_wire::MlsGroupValue,
) {
    let facts = unit.facts().unwrap();
    let create_ref = unit.transactions[0].event.event_id.clone();
    let founder = pair.founder_actor();
    let peer = pair.peer_actor();
    let (peer_package, proof) = claim_peer_package(
        pair,
        scope,
        &facts.pair_key,
        &facts.main_strand_id,
        package,
        issuer_history,
    )
    .await;
    let add_binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        realm_of(unit),
        Some(genesis_ref.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let real_add = encryption_group
        .add_member_with_governance_binding(&peer_package, &add_binding)
        .unwrap();
    let (info, tree) = encryption_group
        .pending_public_group_state_bytes(&real_add.commit, &add_binding)
        .unwrap();
    let transition = tracker
        .process_public_handshake(
            &arkret_canonical::base64url_decode(&real_add.commit.commit).unwrap(),
        )
        .unwrap();
    let groups = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: pair.pool.clone(),
    };
    let accepted_base = coland_storage::MlsGroupCurrentStore::current(&groups, scope)
        .await
        .unwrap()
        .unwrap()
        .value;
    let mut add = with_group(
        boxed_source(|| {
            sourced_cited_at(
                pair,
                head,
                EventKind::MlsCommit,
                founder.clone(),
                serde_json::to_value(
                    coland_test_support::mls_content::commit_payload(
                        encryption_group,
                        genesis_ref.clone(),
                        accepted_base.current_key_access_revision,
                        &real_add.commit,
                        add_binding,
                    )
                    .unwrap(),
                )
                .unwrap(),
                Cites::Bootstrap(&create_ref),
                proof.claimed_at.max(head.commit.committed_at),
            )
        })
        .await,
        Some((genesis_ref, 0)),
        1,
        &[&founder, &peer],
    );
    let material = add.authority_commit.mls_state.as_mut().unwrap();
    material.public_state = tracker.export_state().unwrap();
    material.public_blobs = vec![public_blob(&info), public_blob(&tree)];
    {
        let arkret_mls::MlsPublicHandshakeTransition::Commit {
            consumed_proposals, ..
        } = transition
        else {
            panic!("expected committed Add")
        };
        let leaf =
            |l: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
                leaf_index: l.leaf_index,
                actor_id: l.actor_id,
                signature_key: l.signature_key,
            };
        material.consumed_proposals = consumed_proposals
            .into_iter()
            .map(|p| coland_storage::MlsConsumedProposalInstallation {
                ordinal: p.ordinal,
                proposal_ref: p.proposal_ref,
                proposal_type: p.proposal_type,
                proposal_wire: p.proposal_wire,
                sender_leaf: leaf(p.sender_leaf),
                target_before: p.target_before.map(leaf),
                target_after: p.target_after.map(leaf),
            })
            .collect();
        assert_eq!(
            material.consumed_proposals[0]
                .target_after
                .as_ref()
                .unwrap()
                .signature_key,
            proof.leaf_signature_key_base64url
        );
        let commit = &mut add.authority_commit;
        let mut wire = serde_json::json!({
            "welcome_id":format!("ak:mls_welcome_delivery:{}",uuid::Uuid::now_v7()),
            "effective_scope":scope,"commit_event_id":commit.event.event_id,
            "recipient_actor_id":peer,"recipient_endpoint":proof.endpoint,
            "keypackage_claim_id":real_add.welcome.keypackage_claim_ref,
            "ciphertext_base64url":real_add.welcome.ciphertext_base64url
        });
        let signature = arkret_signatures::detached_object::sign_detached_object(
            &wire,
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            pair.founder_method.clone(),
            commit.event.created_at,
            &ed25519_dalek::SigningKey::from_bytes(&pair.founder_signing_seed),
        )
        .unwrap();
        wire["producer_proof"] = serde_json::to_value(signature).unwrap();
        use coland_storage::MlsKeyPackageStore;
        let claim_source = coland_storage_postgres::PgMlsKeyPackageStore {
            pool: pair.pool.clone(),
        }
        .claim_source_for_add(
            &proof.claim_id,
            &proof.requester_actor_id,
            Some(&proof.request_digest),
        )
        .await
        .unwrap()
        .expect("retained participant Add claim");
        assert_eq!(claim_source.claim_attestation, proof);
        commit.welcomes = vec![coland_storage::VerifiedMlsWelcome {
            delivery: serde_json::from_value(wire).unwrap(),
            claim: Some(coland_storage::MlsWelcomeClaimLedgerKey {
                source_id: proof.source_station_id.to_string(),
                claim_request_token: proof.claim_request_token.to_string(),
                request_digest: proof.request_digest.to_string(),
            }),
            claim_bundle: None,
            claim_source: Some(claim_source),
            applet_device_scope_guard: None,
        }];
        commit.recipient_queue_capacity = 8;
    }
    (add, accepted_base)
}

/// Real stored Device or Agent package and terminal claim, before SDK Add. The claimed
/// SDK state is derived only from the exact durable successful CAS outcome.
async fn claim_peer_package(
    pair: &Pair,
    scope: &arkret_wire::ScopeRef,
    pair_key: &Hash,
    strand_id: &arkret_wire::StrandId,
    mut package: arkret_models_crypto::MlsKeyPackageRecord,
    issuer_history: &arkret_models_identity::AuthenticatedServiceResolution,
) -> (
    arkret_models_crypto::MlsKeyPackageRecord,
    arkret_wire::KeyPackageClaimAttestation,
) {
    use arkret_models_crypto::{
        KeyPackageClaimRecord, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
        MlsEndpointIdentity, PeerKeyPackageClaimReceipt, PeerKeyPackageRequesterAuthorization,
    };
    use coland_storage::MlsKeyPackageStore;
    let guard = pair.peer_guard.as_ref();
    let (endpoint, auth_ref, device, agent_method) = match &package.endpoint {
        MlsEndpointIdentity::RealmDevice { .. } => {
            panic!("direct conversation fixture requires account actors")
        }
        MlsEndpointIdentity::HumanDevice { device_id, .. } => {
            let guard = guard.expect("actual accepted Human peer selector");
            assert_eq!(device_id.as_str(), guard.device_id);
            (
                arkret_wire::EndpointId::Device {
                    device_id: device_id.clone(),
                },
                &guard.authorization_ref.event_id,
                Some(device_id.clone()),
                None,
            )
        }
        MlsEndpointIdentity::AgentRuntime {
            agent_id,
            verification_method,
            agent_key_authorize_event_id,
        } => {
            assert_eq!(agent_id, &pair.peer.principal_id);
            assert_eq!(verification_method, &pair.peer_method);
            (
                arkret_wire::EndpointId::AgentRuntime {
                    verification_method: verification_method.clone(),
                },
                agent_key_authorize_event_id,
                None,
                Some(verification_method.clone()),
            )
        }
    };
    let device_ref = device.as_ref().map(|_| auth_ref);
    let agent_ref = agent_method.as_ref().map(|_| auth_ref);
    let at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap();
    let expires = at + jiff::SignedDuration::from_mins(4);
    assert_eq!(package.actor_id, pair.peer_actor());
    #[derive(diesel::QueryableByName)]
    struct Owner {
        #[diesel(sql_type=BigInt)]
        pk: i64,
    }
    let mut conn = pair.pool.get().await.unwrap();
    let _owner = diesel::sql_query("INSERT INTO accounts(principal_id,station_id) VALUES($1,$2) ON CONFLICT(principal_id,station_id) DO UPDATE SET principal_id=EXCLUDED.principal_id RETURNING pk")
        .bind::<Text,_>(pair.peer.principal_id.as_str()).bind::<Text,_>(pair.peer.station_id.as_str())
        .get_result::<Owner>(&mut conn).await.unwrap().pk;
    drop(conn);
    let store = coland_storage_postgres::PgMlsKeyPackageStore {
        pool: pair.pool.clone(),
    };
    assert!(
        store
            .put(&coland_storage::MlsKeyPackageRow {
                id: package.keypackage_id.clone(),
                keypackage_ref: package.keypackage_ref.to_string(),
                keypackage_digest: package.keypackage_ref.to_string(),
                owner_actor_id: if agent_ref.is_some() {
                    pair.founder_actor()
                } else {
                    pair.peer_actor()
                },
                effective_scope: None,
                actor_id: pair.peer.principal_id.to_string(),
                device_id: device.as_ref().map(ToString::to_string),
                endpoint_verification_method: agent_method.as_ref().map(ToString::to_string),
                key_package_bytes: arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
                capabilities: package.capabilities.clone(),
                capabilities_digest: arkret_canonical::canonical_sha256(&package.capabilities)
                    .unwrap(),
                last_resort: false,
                last_resort_realm_id: None,
                lifetime_not_before: package.created_at.as_second(),
                lifetime_not_after: package.expires_at.unwrap().as_second(),
                claimed_by_mls_group_id: None,
                device_authorize_event_id: device_ref.map(ToString::to_string),
                agent_key_authorize_event_id: agent_ref.map(ToString::to_string),
                claimed_at: None,
                claim_expires_at_unix_ms: None,
                consumed_at: None,
                created_at: package.created_at.as_second(),
            })
            .await
            .unwrap()
    );
    let claim_id = arkret_wire::KeypackageClaimId::new(format!(
        "ak:keypackage_claim:{}",
        uuid::Uuid::now_v7()
    ))
    .unwrap();
    let request_id = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        uuid::Uuid::now_v7().as_bytes(),
    ))
    .unwrap();
    let SelfProducerCommitGuard::HumanDevice(requester_guard) = &pair.founder_guard else {
        panic!("actual Human requester");
    };
    let mut claim = serde_json::json!({
        "claim_request_token":request_id, "requester_account_id":pair.founder,
        "intended_scope":scope, "mls_group_id":scope.canonical_mls_group_id().unwrap(),
        "claim_kind":"direct_conversation", "required_capabilities":package.capabilities,
        "expires_at":arkret_canonical::format_timestamp_canonical(expires),
        "pair_key":pair_key, "strand_id":strand_id, "service_binding":{"source_id":pair.station,"destination_id":pair.station},
        "requester_authorization":{"kind":"device", "verification_method":pair.founder_method,
          "requester_device_id":requester_guard.device_id, "device_authorize_event_id":requester_guard.authorization_ref.event_id,
          "signed_at":arkret_canonical::format_timestamp_canonical(at),
          "signature":{"verification_method": pair.founder_method,"signature":"AA"}}
    });
    if let Some(device) = device.as_ref() {
        claim["target_account_id"] = serde_json::json!(pair.peer);
        claim["target_device_ids"] = serde_json::json!([device]);
    } else {
        claim["target_agent_account_id"] = serde_json::json!(pair.peer);
        claim["target_agent_verification_method"] = serde_json::json!(agent_method);
        claim["target_agent_key_authorize_event_id"] = serde_json::json!(auth_ref);
    }
    let mut request: KeyPackagesClaimRequestBody = serde_json::from_value(claim).unwrap();
    let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )
    .unwrap();
    let PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut request.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &pair.founder_signing_seed,
        pair.founder_method.as_str(),
        &bytes,
    )
    .unwrap();
    request.validate_shape().unwrap();
    let digest = arkret_canonical::canonical_sha256(&request).unwrap();
    let method = format!("{}#authority", pair.station_did);
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(
        &arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
        0,
    )
    .unwrap();
    let record = {
        let claim_attestation = signed_claim::issue(
            arkret_mls::endpoint_bundle_ref_from_key_package_bytes(
                &arkret_canonical::base64url_decode(&package.keypackage).unwrap(),
            )
            .unwrap(),
            &request.intended_scope,
            &ActorId::account(pair.founder.clone()),
            &pair.peer_actor(),
            endpoint,
            auth_ref,
            &request_id,
            Hash::new(digest.clone()).unwrap(),
            &claim_id,
            package.keypackage_ref.as_str(),
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                leaf.signature_key,
            ))
            .unwrap(),
            at,
            expires,
            &method,
            &[83; 32],
        );
        KeyPackageClaimRecord {
            endpoint: claim_attestation.endpoint.clone(),
            authorization_event_id: claim_attestation.authorization_event_ref.clone(),
            claim_attestation,
            claim_id: claim_id.to_string(),
            keypackage_ref: package.keypackage_ref.to_string(),
            actor_id: pair.peer_actor(),
            keypackage: package.keypackage.clone(),
            capabilities: package.capabilities.clone(),
            expires_at: expires,
            revocation_status: Some("active".into()),
            last_resort: None,
        }
    };
    record.validate_shape().unwrap();

    let mut receipt = PeerKeyPackageClaimReceipt {
        claim_authority_ref: None,
        claim_request_token: request_id.clone(),
        request_digest: Hash::new(digest.clone()).unwrap(),
        claims_digest: Hash::new(arkret_canonical::canonical_sha256(&[&record]).unwrap()).unwrap(),
        source_id: pair.station.clone(),
        destination_id: pair.station.clone(),
        claimed_at: at,
        expires_at: expires,
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(method.clone()).unwrap(),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[83; 32],
        &method,
        &arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(&receipt).unwrap(),
    )
    .unwrap();
    let outcome = KeyPackagesClaimResponseBody {
        endpoint_auth_bundles: Vec::new(),
        claims: vec![record],
        claim_receipt: receipt,
    };
    outcome.validate_shape().unwrap();
    let ledger = coland_storage::PeerKeyPackageClaimLedgerRecord {
        source_id: pair.station.to_string(),
        claim_request_token: request_id.to_string(),
        request_digest: digest,
        key_package_use: "single_use".into(),
        keypackage_id: Some(package.keypackage_id.clone()),
        outcome: Some(serde_json::to_value(&outcome).unwrap()),
        terminal_receipt: None,
        consume_receipt: None,
        claim_expires_at_unix_ms: Some(expires.as_millisecond()),
        expires_at: expires.as_second() + 86400,
        state: "claimed".into(),
        updated_at: at.as_second(),
    };
    let admission = Some({
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
            &outcome,
            issuer_history,
        )
        .unwrap();
        std::sync::Arc::new(coland_storage::MlsKeyPackageClaimAdmission {
            request,
            post_join: None,
            requester: None,
            mimi_room_uri: None,
            sign_claim: std::sync::Arc::new(|bytes| {
                let key = ed25519_dalek::SigningKey::from_bytes(
                    &device_authorization_history::STATION_AUTHORITY_SEED,
                );
                ed25519_dalek::Signer::sign(&key, bytes).to_bytes()
            }),
            claim_issuer_resolution: Some(issuer_history.clone()),
        })
    });
    let group = scope.canonical_mls_group_id().unwrap();
    let result = store
        .try_claim_peer(coland_storage::PeerKeyPackageClaimAttempt {
            welcome_queue_capacity: 10_000,
            admission,
            applet_device_scope_guard: None,
            keypackage_id: &package.keypackage_id,
            mls_group_id: group.as_str(),
            device_authorize_event_id: device_ref.map(|x| x.as_str()),
            agent_key_authorize_event_id: agent_ref.map(|x| x.as_str()),
            device_revocation_gate: guard.cloned(),
            claimed_at_unix_ms: at.as_millisecond(),
            claim_expires_at_unix_ms: expires.as_millisecond(),
            ledger: &ledger,
        })
        .await
        .unwrap();
    let coland_storage::PeerKeyPackageClaimAttemptResult::Claimed(row, _) = result else {
        panic!("actual claim must win");
    };
    assert_eq!(row.claimed_by_mls_group_id.as_deref(), Some(group.as_str()));
    let retained = store
        .get_peer_claim_by_claim_id(claim_id.as_str())
        .await
        .unwrap()
        .unwrap();
    let retained_outcome: KeyPackagesClaimResponseBody =
        serde_json::from_value(retained.outcome.unwrap()).unwrap();
    assert_eq!(retained_outcome.claims[0].keypackage, package.keypackage);
    assert_eq!(
        retained_outcome.claims[0].keypackage_ref,
        package.keypackage_ref.to_string()
    );
    package.state = arkret_models_crypto::MlsKeyPackageState::Claimed;
    package.claim_id = Some(retained_outcome.claims[0].claim_id.clone());
    (
        package,
        retained_outcome.claims[0].claim_attestation.clone(),
    )
}

async fn consume_owned_agent_welcome(
    pair: &Pair,
    commit: &AuthorityCommitTransaction,
    identity: arkret_mls::ArkretMlsIdentity,
    package: &arkret_models_crypto::MlsKeyPackageRecord,
    issuer_resolution: &arkret_models_identity::AuthenticatedServiceResolution,
) {
    use arkret_models_crypto::{
        KeyOperationSignature, KeyPackageConsumeReceipt, RecipientMlsDurableReceipt,
    };
    use coland_storage::MlsKeyPackageStore;
    let packages = coland_storage_postgres::PgMlsKeyPackageStore {
        pool: pair.pool.clone(),
    };
    let welcome = &commit.welcomes[0];
    let delivery = &welcome.delivery;
    let fact = &welcome.claim_source.as_ref().unwrap().claim_attestation;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &delivery.producer_proof,
        &arkret_canonical::unsigned_value(delivery, &["producer_proof"]).unwrap(),
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(
                pair.founder_leaf_authority
                    .leaf_signature_key_base64url
                    .as_str(),
            )
            .unwrap(),
        },
    )
    .unwrap();
    let recipient_group = arkret_mls::ArkretMlsGroup::join_from_verified_welcome_delivery(
        identity,
        delivery,
        &arkret_wire::CommittedEventFullView {
            event: commit.event.clone(),
            commit: commit.commit.clone(),
        },
    )
    .unwrap();
    let now = now();
    let group_id = recipient_group.group_id();
    let signature = |method: String| KeyOperationSignature {
        kid: arkret_wire::NonEmptyString::new(method).unwrap(),
        signature_algorithm: None,
        signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
    };
    let durable = recipient_group
        .identity()
        .sign_recipient_mls_durable_receipt(RecipientMlsDurableReceipt {
            claim_id: fact.claim_id.clone(),
            domain: arkret_wire::NonEmptyString::new(
                arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
            )
            .unwrap(),
            claim_request_token: fact.claim_request_token.clone(),
            keypackage_ref: fact.keypackage_ref.clone(),
            recipient_actor_id: arkret_wire::ActorId::account(pair.peer.clone()),
            recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
                verification_method: pair.peer_method.clone().clone(),
            },
            authorization_event_id: fact.authorization_event_ref.clone(),
            recipient_id: pair.station.clone(),
            effective_scope: delivery.effective_scope.clone(),
            mls_epoch: recipient_group.epoch(),
            welcome_ref: delivery.welcome_id.clone(),
            welcome_digest: delivery.durable_receipt_digest().unwrap(),
            durable_at: now,
            signature: signature(pair.peer_method.to_string()),
        })
        .unwrap();
    let consume = durable.clone();
    let station_method = format!("{}#authority", pair.station_did);
    let mut receipt = KeyPackageConsumeReceipt {
        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1,
        )
        .unwrap(),
        request_digest: Hash::new(
            arkret_models_crypto::keypackages_consume_request_digest(&consume).unwrap(),
        )
        .unwrap(),
        recipient_durable_receipt: durable,
        consumed_at: now,
        signature: signature(station_method.clone()),
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[83; 32],
        &station_method,
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    packages
        .consume_claim(
            &package.keypackage_id,
            group_id.as_str(),
            now.as_millisecond(),
            Some(coland_storage::MlsKeyPackageConsumeEvidence {
                request: &consume,
                receipt: &receipt,
                issuer_resolution,
            }),
        )
        .await
        .unwrap()
        .unwrap();
}

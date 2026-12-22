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
    contact_round_id: Hash,
}

impl Pair {
    fn founder_actor(&self) -> ActorId {
        ActorId::account(self.founder.clone())
    }

    fn peer_actor(&self) -> ActorId {
        ActorId::account(self.peer.clone())
    }

    fn guards(&self) -> [SelfProducerCommitGuard; 4] {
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
            initial_contact_round_id: None,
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
    let contact_round_id = contact_round.compute_id().unwrap();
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
            jws: None,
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
        serde_json::json!({"contact_round_id":contact_round_id,"request_event_id":request_event_ref,"request_acceptance_receipt_digest":request_receipt.computed_receipt_digest().unwrap()}),
    );
    let normal = NormalResponseAcceptanceReceipt::sign_with(
        domain.clone(),
        None,
        1,
        None,
        contact_round_id.clone(),
        request_receipt.clone(),
        response_event_ref.clone(),
        producer_signer(responder),
        fixture_hash('5'),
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
        contact_round_id: contact_round_id.clone(),
        contact_round: contact_round.clone(),
        request_receipts: vec![request_receipt.clone()],
        normal_response_receipt: Some(normal.clone()),
        glare_concurrency_attestations: None,
    };
    let proof = |account: &AccountId, peer: ContactPeer, head: &arkret_wire::EventId| {
        ContactCurrentProof::sign_with(
            domain.clone(),
            ContactPeer::Human {
                account_id: account.clone(),
            },
            peer,
            Some(contact_round_id.clone()),
            Some(contact_round_id.clone()),
            account.station_id.clone(),
            head.clone(),
            1,
            vec![ContactScopeInstance {
                contact_scope: ContactScope::DirectMessage,
                grant_event_ref: head.clone(),
            }],
            None,
            at,
            at + jiff::SignedDuration::from_hours(1),
            |bytes| Ok(source_signature(account, bytes)),
        )
        .unwrap()
    };
    let evidence = ContactRoundEvidenceBundle {
        contact_round_id: contact_round_id.clone(),
        contact_round,
        request_receipts: vec![request_receipt],
        normal_response_receipt: Some(normal),
        glare_concurrency_attestations: None,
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
    let contact_round_id = evidence.contact_round_id.clone();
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
            contact_round_id: Some(contact_round_id.clone()),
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
    contact_round_id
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
    let contact_round_id = accept_contact(pool, &peer, &founder, "accepted").await;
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
        contact_round_id,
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
                pair.contact_round_id.to_string(),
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
    let events = [create, founder_join, peer_join, strand];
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
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        });
    }
    let transactions: [AuthorityCommitTransaction; 4] = prepared.try_into().unwrap();
    DirectConversationFoundingCommitUnit {
        submission: DirectConversationFoundingUnitSubmission {
            unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
            idempotency_key,
            events: events.map(arkret_wire::EventAdmissionSubmission::new),
        },
        transactions,
    }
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
                .member_station_bootstrap_floor(&realm, account, &commits[3].commit_id)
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
    .bind::<Text, _>(commits[3].commit_id.as_str())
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
    // of the four slot Commits is not the actual held atomic prefix.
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
async fn founding_unit_commits_four_consecutive_commits_and_exact_retry_replays_them() {
    let (_database, pool) = contract_pool().await;
    let pair = pair(&pool).await;
    let store = pair.store();
    let idempotency_key = key();
    let shape = UnitShape::exact(&pair);
    let at = now();
    let unit = founding_unit(&pair, &shape, idempotency_key, at).await;
    let facts = unit.facts().unwrap();
    let realm_id = realm_of(&unit);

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
    assert_eq!(footprint(&pool, &realm_id).await, [1, 4, 4, 1, 2]);
    assert_eq!(facts.realm_id, realm_id);
    // Both joins belong to the same accepted unit as position zero. The
    // caller scan and snapshot must agree on that original stream-start floor.
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 4,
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
        assert_eq!(page.committed_events.len(), 4);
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
    // An exact retry re-signed later still answers with the original four
    // byte-identical Commits; the fourth committed_at never moves.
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
    assert_eq!(replayed[3].committed_at, at);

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
    assert_eq!(footprint(&pool, &realm_id).await, [1, 4, 4, 1, 2]);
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
    pair.contact_round_id = accept_contact(&pool, &pair.peer, &pair.founder, "accepted").await;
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
    ) = request.unit
    else {
        panic!("the delivery must carry the founding unit");
    };
    for (index, item) in delivered.committed_events.iter().enumerate() {
        assert_eq!(item.event_submission, unit.submission.events[index]);
        assert_eq!(item.source_commit, commits[index]);
    }
    assert_eq!(footprint(&pool, &realm_of(&unit)).await, [1, 4, 4, 1, 2]);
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
    pair.contact_round_id =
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
    let arkret_models_collaboration::authority_commit::PeerRegisteredAtomicUnit::DirectConversationFounding(delivered) = request.unit else {
        panic!("expected direct_conversation_founding");
    };

    // A separate Station database has none of the Contact round required by
    // this unit. Its refusal cannot persist one, two or three source Commits.
    let peer_database = TestDatabase::lease().await;
    let peer_pool = peer_database.pool();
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
    assert_eq!(footprint(&peer_pool, &realm_id).await, [1, 4, 4, 1, 2]);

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
    assert_eq!(footprint(&peer_pool, &realm_id).await, [1, 4, 4, 1, 2]);
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 4,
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
    assert_eq!(page.committed_events.len(), 4);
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
        unit.transactions[3].commit.commit_id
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
    for expected in [&issued_original, &issued_refreshed] {
        let retained = peer_store
            .issued_realm_state_snapshot(
                &realm_id,
                &pair.peer,
                &expected.snapshot_id,
                &peer_station,
            )
            .await
            .unwrap();
        assert_eq!(
            retained.as_ref(),
            Some(expected),
            "every emitted original must retain its exact reference"
        );
    }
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
        panic!("first four-event submission must commit")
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
    let controller_fixture = pcr_genesis::PcrGenesisFixture::new(station_did.clone());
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
    let controller_head = controller_fixture.unit.transactions[1].commit.clone();
    let controller_authority = controller_fixture.unit.transactions[1]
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
            content_backup_source: None,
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
        contact_round_id: fixture_hash('a'),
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
    let unit = founding_unit(&pair, &shape, key(), unit_at).await;
    assert!(matches!(
        store
            .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), unit_at,)
            .await
            .unwrap(),
        DirectConversationFoundingCommitOutcome::Committed(_)
    ));
    assert_eq!(footprint(&pool, &realm_of(&unit)).await, [1, 4, 4, 1, 2]);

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

    // An owned Agent never needs a Contact round. Its provisional Message
    // and peer Add use the current controller/provision branch at the cut.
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
        .agent_session_authority(&content_request, arkret_canonical::Timestamp::now())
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
            .agent_session_authority(&write_request, arkret_canonical::Timestamp::now())
            .await
            .unwrap()
            .granted_scope,
        content_request.requested_scope,
        "pending read authority must not manufacture a settled participant write source"
    );

    let founder = pair.founder_actor();
    let facts = unit.facts().unwrap();
    let create_ref = unit.transactions[0].event.event_id.clone();
    let (genesis, mut encryption_group, tracker, scope) =
        boxed_source(|| direct_group_genesis(&pair, &unit, unit_at)).await;
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(genesis.clone())
        .await
        .unwrap();
    let message = sourced_cited(
        &pair,
        &genesis.authority_commit,
        EventKind::MessageCreate,
        founder.clone(),
        ciphertext(
            &facts.main_strand_id,
            0,
            &genesis.authority_commit.event.event_id,
        ),
        Cites::Bootstrap(&create_ref),
    )
    .await;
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
            arkret_canonical::Timestamp::now(),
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
            &genesis.authority_commit,
            &genesis.authority_commit.event.event_id,
            &scope,
            &mut encryption_group,
            tracker,
            peer_package.clone(),
            Some(&historical_station.history),
            true,
        )
    })
    .await;
    for request in [&message, &add] {
        assert_eq!(
            store
                .direct_conversation_admission(&request.authority_commit.event)
                .await
                .unwrap(),
            coland_storage::DirectConversationAdmissionCut::Passed
        );
    }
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
    let add_ref = add.authority_commit.event.event_id.clone();
    let bound_at = now().max(add.authority_commit.commit.committed_at);
    let bound = sourced_cited_at(
        &pair,
        &add.authority_commit,
        EventKind::DirectConversationBound,
        founder.clone(),
        serde_json::json!({
            "pair_key":facts.pair_key, "unordered_participant_ids":[founder,peer],
            "main_strand_id":facts.main_strand_id,
            "founding_unit_digest":facts.founding_unit_digest,
            "authorization_basis":basis.authorization_basis,
            "initial_exact_pair_group_state_event_id":add_ref,
        }),
        Cites::Bootstrap(&create_ref),
        bound_at,
    )
    .await;
    uow.commit_event(bound.clone()).await.unwrap();
    let signal_scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let signal_at = bound.authority_commit.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let signal = store
        .signal_scope_authority(coland_storage::SignalScopeAuthorityQuery {
            sender_endpoint: None,
            recipient: None,
            include_product_authority: false,
            product_agent: None,

            scope: &signal_scope,
            authority_commit_id: &bound.authority_commit.commit.commit_id,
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
            .agent_session_authority(&content_request, arkret_canonical::Timestamp::now())
            .await
            .unwrap()
            .granted_scope,
        content_request.requested_scope
    );
    let can_write = content_store
        .agent_session_authority(&write_request, arkret_canonical::Timestamp::now())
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
            .agent_session_authority(&content_request, arkret_canonical::Timestamp::now())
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
                authority_commit_id: &bound.authority_commit.commit.commit_id,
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
                authority_commit_id: &bound.authority_commit.commit.commit_id,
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
    let management = arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest {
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
                .install_handoff_with_private_state(&handoff, &heads, &snapshot, &management)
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
    let facts = unit.facts().unwrap();
    let head = unit.transactions[3].clone();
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
        assert_eq!(footprint(&pool, &realm_id).await, [1, 4, 4, 1, 2]);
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
    // The founder's provisional Message has no accepted group Genesis.
    assert_eq!(
        Box::pin(refused(
            EventKind::MessageCreate,
            &pair.founder,
            ordinary_realm::message_payload(&facts.main_strand_id, "hello"),
        ))
        .await,
        ConflictCode::DirectConversationParticipantAuthorityDenied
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
    assert_eq!(
        Box::pin(evaluate(
            EventKind::DirectConversationBound,
            &pair.peer,
            serde_json::json!({
                "pair_key":facts.pair_key,
                "unordered_participant_ids":[pair.founder_actor(), pair.peer_actor()],
                "main_strand_id":facts.main_strand_id,
                "founding_unit_digest":facts.founding_unit_digest,
                "authorization_basis":{"kind":"accepted_contact","event_refs":[
                    unique_event_id("request"), unique_event_id("response")
                ]},
                "initial_exact_pair_group_state_event_id":unique_event_id("group-state"),
            }),
        ))
        .await,
        DirectConversationAdmissionCut::Refused(ConflictCode::DirectConversationBindingInvalid)
    );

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

/// One MLS ciphertext Message body frozen at `epoch` over `group_state_ref`.
fn ciphertext(
    strand_id: &arkret_wire::StrandId,
    epoch: u64,
    group_state_ref: &arkret_wire::EventId,
) -> serde_json::Value {
    serde_json::json!({
        "strand_id": strand_id,
        "track_name": "discussion",
        "encrypted_content": coland_test_support::mls_content::envelope_shape(epoch,&(group_state_ref.clone())),
    })
}

/// The peer's durable acceptance of its Welcome of `commit`, as the claim,
/// Welcome queue and consume services leave it (their own suites cover how):
/// the claim ledger row consumed, bound to the Welcome, queued to the peer.
async fn consume_peer_welcome(
    pool: &PgPool,
    station: &DidCoreId,
    commit: &coland_storage::EventCommitRequest,
    peer: &ActorId,
) {
    let mut conn = pool.get().await.unwrap();
    let changed=diesel::sql_query("UPDATE peer_keypackage_claims c SET state='consumed' FROM keypackage_claim_welcome_bindings b \
        WHERE b.commit_event_ref=$1 AND c.source_id=b.source_id AND c.claim_request_token=b.claim_request_token")
        .bind::<Text,_>(commit.authority_commit.event.event_id.as_str()).execute(&mut *conn).await.unwrap();
    drop(conn);
    if changed == 0 {
        record_peer_welcome(pool, station, commit, peer, "consumed", 0).await;
    }
}

async fn record_peer_welcome(
    pool: &PgPool,
    station: &DidCoreId,
    commit: &coland_storage::EventCommitRequest,
    peer: &ActorId,
    state: &str,
    ordinal: i64,
) -> (String, String, String) {
    let claim_id = format!("ak:keypackage_claim:{}", uuid::Uuid::now_v7());
    let welcome_id = format!("ak:mls_welcome_delivery:{}", uuid::Uuid::now_v7());
    let request_id = uuid::Uuid::now_v7().simple().to_string();
    let now = arkret_canonical::Timestamp::now();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "INSERT INTO peer_keypackage_claims \
         (source_id,claim_request_token,request_digest,key_package_use,keypackage_id,outcome, \
          terminal_receipt,consume_receipt,claim_expires_at_unix_ms,expires_at,state,updated_at) \
         VALUES ($1,$2,$3,'single_use',NULL,'{}'::jsonb,NULL,'{}'::jsonb,$4,$5,$7,$6)",
    )
    .bind::<Text, _>(station.as_str())
    .bind::<Text, _>(&request_id)
    .bind::<Text, _>(format!("sha256:{}", "6".repeat(64)))
    .bind::<BigInt, _>(now.as_millisecond() + 3_600_000)
    .bind::<BigInt, _>(now.as_second() + 86_400)
    .bind::<BigInt, _>(now.as_second())
    .bind::<Text, _>(state)
    .execute(&mut *conn)
    .await
    .unwrap();
    diesel::sql_query(
        "INSERT INTO mls_welcome_deliveries \
         (welcome_id,realm_id,commit_event_pk,recipient,recipient_endpoint_kind,recipient_device_id,\
          recipient_verification_method,recipient_authorization_event_ref,\
          recipient_device_authorization,keypackage_claim_ref,delivery_json,state,delivered_at) \
         SELECT $1,$2,pk,$3,'device','device-1',NULL,$4,'{}'::jsonb,$5,$6,'delivered',now() \
         FROM canonical_events WHERE envelope->>'event_id'=$7",
    )
    .bind::<Text, _>(&welcome_id)
    .bind::<Text, _>(commit.authority_commit.event.require_realm_id().expect("Realm fixture").as_str())
    .bind::<Text, _>(peer.signing_principal_id().unwrap().as_str())
    .bind::<Text, _>(unique_event_id("peer-device").as_str())
    .bind::<Text, _>(&claim_id)
    .bind::<diesel::sql_types::Jsonb, _>(serde_json::json!({ "recipient_actor_id": peer }))
    .bind::<Text, _>(commit.authority_commit.event.event_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    diesel::sql_query(
        "INSERT INTO keypackage_claim_welcome_bindings \
         (claim_id,source_id,claim_request_token,welcome_id,welcome_digest,commit_event_ref) \
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind::<Text, _>(&claim_id)
    .bind::<Text, _>(station.as_str())
    .bind::<Text, _>(&request_id)
    .bind::<Text, _>(&welcome_id)
    .bind::<Text, _>(format!("sha256:{}", "7".repeat(64)))
    .bind::<Text, _>(commit.authority_commit.event.event_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();

    // These admission-cut fixtures seed the storage projection left by the
    // separately verified MLS processor, not synthetic protocol acceptance.
    let event = &commit.authority_commit.event;
    let scope_key =
        String::from_utf8(arkret_canonical::canonical_json_bytes(&event.scope_ref).unwrap())
            .unwrap();
    let epoch = commit.authority_commit.mls_state.as_ref().unwrap().epoch;
    diesel::sql_query(
        "INSERT INTO mls_consumed_proposal_provenance \
         (realm_id,scope_key,commit_event_ref,commit_stream_position,epoch,consumed_proposal_ordinal, \
          proposal_type,proposal_wire,proposal_ref,sender_actor_id,sender_leaf_index,sender_signature_key, \
          target_after_actor_id,target_after_leaf_index,target_after_signature_key,created_at) \
         VALUES ($1,$2,$3,$4,$5,$6,1,decode('01','hex'),decode('01','hex'),$7,0,repeat('a',43),$8,1,repeat('b',43),now())",
    ).bind::<Text,_>(event.require_realm_id().expect("Realm fixture").as_str()).bind::<Text,_>(&scope_key)
     .bind::<Text,_>(event.event_id.as_str())
     .bind::<BigInt,_>(commit.authority_commit.commit.stream_position as i64)
     .bind::<BigInt,_>(epoch as i64).bind::<BigInt,_>(ordinal)
     .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(&event.actor_id).unwrap())
     .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(peer).unwrap())
     .execute(&mut *conn).await.unwrap();
    diesel::sql_query(
        "INSERT INTO mls_welcome_provenance \
         (welcome_id,realm_id,scope_key,commit_event_ref,recipient_station_id,claim_id, \
          delivery_digest,delivery_canonical_json,accepted_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())",
    )
    .bind::<Text, _>(&welcome_id)
    .bind::<Text, _>(event.require_realm_id().expect("Realm fixture").as_str())
    .bind::<Text, _>(&scope_key)
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(
        peer.fixed_route_service_id()
            .expect("Account fixture has a fixed Station")
            .as_str(),
    )
    .bind::<Text, _>(&claim_id)
    .bind::<Text, _>(format!("sha256:{}", "7".repeat(64)))
    .bind::<diesel::sql_types::Binary, _>(
        arkret_canonical::canonical_json_bytes(&serde_json::json!({"recipient_actor_id":peer}))
            .unwrap(),
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    (claim_id, welcome_id, request_id)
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
        endpoint_auth_bundle: Some(
            coland_storage::EndpointAuthorityStore::endpoint_auth_bundle_by_id(
                &PgPersistenceStore::new(pair.pool.clone()),
                transaction
                    .producer_signer_fact
                    .as_ref()
                    .unwrap()
                    .user_bundle_id()
                    .unwrap(),
            )
            .await
            .unwrap(),
        ),
        join_admission_receipt_digest: None,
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
        operation_id: arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1.into(),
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
    use arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest;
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
        let mut tables = serde_json::Map::new();
        for table in [
            "canonical_events",
            "stream_commits",
            "producer_signer_keys",
            "realm_account_device_evidence",
            "forwarded_producer_device_evidence",
            "applet_managed_creation_service_sources",
            "realm_actor_creations",
            "applet_configurations",
            "realm_actor_current_states",
            "realm_actor_private_signer_facts",
            "management_private_handoff_imports",
            "realm_actor_recovery_intents",
            "realm_actor_mls_cleanup",
            "realm_actor_operation_outcomes",
            "realm_actor_device_revoke_results",
            "realm_actor_device_revoke_cleanup",
            "realm_actor_blob_uploads",
            "applet_registration_instances",
            "applet_registration_current_states",
            "applet_grant_registration_sources",
            "applet_managed_identities",
            "applet_namespace_claims",
            "applet_installations",
            "applet_widget_tokens",
            "applet_authoring_previews",
            "applet_authoring_completions",
            "applet_authoring_units",
            "event_approval_private_audit",
            "capability_quota_counters",
            "capability_quota_buckets",
            "capability_quota_consumptions",
            "mls_key_packages",
            "keypackage_claim_sources",
            "realm_keypackage_claim_sources",
            "keypackage_claim_attempts",
            "peer_keypackage_claims",
            "keypackage_claim_welcome_bindings",
            "realm_claim_issuer_histories",
            "mls_roster_add_claims",
            "mls_recipient_claim_winners",
            "mls_welcome_deliveries",
            "sync_cursor_handles",
            "device_message_ack_tokens",
        ] {
            tables.insert(table.into(), serde_json::json!([]));
        }
        // A closed, canonical candidate inventory, never represented as an
        // accepted or exported Direct migration. The immutable gate runs first.
        let bytes = arkret_canonical::canonical_json_bytes(&serde_json::json!({
            "format":"realm-management-postgres-v1","realm_id":realm,"tables":tables}))
        .unwrap();
        let heads = material.visible_stream_heads.clone();
        let manifest = ManagementPrivateHandoffManifest {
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
            .install_handoff_with_private_state(&handoff, &heads, &snapshot, &manifest)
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
/// bootstrap source's provisional phase lets only the founder send and Add the
/// peer; once the peer's Welcome of the first exact-pair Commit is durable,
/// the completion phase admits one immutable participant binding, whose integrity is
/// checked against the founding facts and that Commit; after the first
/// binding both phases exit and every participant write names the binding
/// under the participant source, with the pair's Contact still granting
/// `direct_message`. A request authored against an older cut is re-decided
/// at the current one, and every refusal writes nothing.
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
    let portable_station = prove_direct_call.then(|| {
        historical_control_source::HistoricalControlStation::new(
            "direct-call-generation-zero",
            device_authorization_history::STATION_AUTHORITY_SEED,
        )
    });
    let pair = if let Some(station) = &portable_station {
        Box::pin(pair_with_station(&pool, station.did.clone())).await
    } else {
        pair(&pool).await
    };
    let store = pair.store();
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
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

    let (genesis_ref, add, add_ref, mut encryption_group, scope) = boxed_source(|| async {
        // realm-and-space.md §2.5 row 5: the founding create fixed history.
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) AS count FROM realm_bootstrap_current_states \
             WHERE realm_id=$1 AND state_family='realm_history_access' AND value='\"since_join\"'",
                &realm_id,
            )
            .await,
            1
        );

        // A bootstrap Message before the group Genesis has no provisional phase.
        let early = boxed_source(|| {
            sourced_cited(
                &pair,
                &unit.transactions[3],
                EventKind::MessageCreate,
                founder.clone(),
                ciphertext(&facts.main_strand_id, 0, &create_ref),
                Cites::Bootstrap(&create_ref),
            )
        })
        .await;
        assert_eq!(
            refused(&early).await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );

        let (genesis, mut encryption_group, tracker, scope) =
            boxed_source(|| direct_group_genesis(&pair, &unit, at)).await;
        uow.commit_event(genesis.clone()).await.unwrap();
        let genesis_ref = genesis.authority_commit.event.event_id.clone();
        boxed_source(|| {
            assert_direct_governance_fixed(&pair, &genesis.authority_commit, &create_ref, false)
        })
        .await;
        assert_eq!(group_state(&pool, &realm_id).await, (false, None));

        let head = if prove_direct_call {
            // Establish the actual pair/MLS/Welcome/Binding without mixing in
            // the independent encrypted Message root-package fixture.
            genesis.authority_commit.clone()
        } else {
            // Provisional: the founder alone sends under the bootstrap source.
            let provisional = boxed_source(|| {
                sourced_cited(
                    &pair,
                    &genesis.authority_commit,
                    EventKind::MessageCreate,
                    founder.clone(),
                    ciphertext(&facts.main_strand_id, 0, &genesis_ref),
                    Cites::Bootstrap(&create_ref),
                )
            })
            .await;
            uow.commit_event(provisional.clone()).await.unwrap();
            let head = provisional.authority_commit.clone();
            for denied in [
                boxed_source(|| {
                    sourced_cited(
                        &pair,
                        &head,
                        EventKind::MessageCreate,
                        founder.clone(),
                        ciphertext(&facts.main_strand_id, 0, &genesis_ref),
                        Cites::Nothing,
                    )
                })
                .await,
                boxed_source(|| {
                    sourced_cited(
                        &pair,
                        &head,
                        EventKind::MessageCreate,
                        founder.clone(),
                        ciphertext(&facts.main_strand_id, 0, &genesis_ref),
                        Cites::Bootstrap(&genesis_ref),
                    )
                })
                .await,
                boxed_source(|| {
                    sourced_cited(
                        &pair,
                        &head,
                        EventKind::MessageCreate,
                        peer.clone(),
                        ciphertext(&facts.main_strand_id, 0, &genesis_ref),
                        Cites::Bootstrap(&create_ref),
                    )
                })
                .await,
            ] {
                assert_eq!(
                    refused(&denied).await,
                    ConflictCode::DirectConversationParticipantAuthorityDenied
                );
            }
            head
        };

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
                portable_station.as_ref().map(|station| &station.history),
                prove_direct_call,
            )
        })
        .await;
        uow.commit_event(add.clone()).await.unwrap();
        boxed_source(|| {
            assert_direct_governance_fixed(&pair, &add.authority_commit, &create_ref, false)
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
    let basis = boxed_source(|| async {
        {
            #[derive(diesel::QueryableByName)]
            struct BasisRow {
                #[diesel(sql_type = diesel::sql_types::Jsonb)]
                authorization_basis: serde_json::Value,
            }
            let mut conn = pool.get().await.unwrap();
            diesel::sql_query(
            "SELECT authorization_basis FROM direct_conversation_founding_slots WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<BasisRow>(&mut *conn)
        .await
        .unwrap()
        .authorization_basis
        }
    })
    .await;
    // The canonical basis is the round's accepted request and accept heads.
    assert_eq!(basis["kind"], "accepted_contact");
    assert_eq!(basis["event_refs"].as_array().unwrap().len(), 2);
    let binding_payload = |group_state_ref: &arkret_wire::EventId, _seconds: i64| {
        serde_json::json!({
            "pair_key": facts.pair_key,
            "unordered_participant_ids": [founder.clone(), peer.clone()],
            "main_strand_id": facts.main_strand_id,
            "founding_unit_digest": facts.founding_unit_digest,
            "authorization_basis": basis,
            "initial_exact_pair_group_state_event_id": group_state_ref,
        })
    };
    if prove_direct_call {
        record_peer_welcome(&pool, &pair.station, &add, &peer, "claimed", 0).await;
        consume_peer_welcome(&pool, &pair.station, &add, &peer).await;
        let confirmation = boxed_source(|| {
            sourced_cited(
                &pair,
                &add.authority_commit,
                EventKind::DirectConversationBound,
                peer.clone(),
                binding_payload(&add_ref, 1),
                Cites::Bootstrap(&create_ref),
            )
        })
        .await;
        let head = confirmation.authority_commit.clone();
        assert!(
            commit_participant_request(&pool, confirmation)
                .await
                .unwrap()
                .event_inserted
        );
        boxed_source(|| {
            exercise_bound_direct_call(&pair, &head, &create_ref, &head.event.event_id)
        })
        .await;
        return;
    }
    let (stale_provisional, later_provisional) = boxed_source(|| async {
        record_peer_welcome(&pool, &pair.station, &add, &peer, "claimed", 0).await;
        // Until the peer's Welcome is durable the Realm stays provisional: no
        // binding, while the founder still sends at the new epoch.
        let early_binding = boxed_source(|| {
            sourced_cited(
                &pair,
                &add.authority_commit,
                EventKind::DirectConversationBound,
                peer.clone(),
                binding_payload(&add_ref, 1),
                Cites::Bootstrap(&create_ref),
            )
        })
        .await;
        assert_eq!(
            refused(&early_binding).await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );
        // Distinct real RFC 9420 messages use the actual accepted pair Add above,
        // rather than merging a staged transition or manufacturing a receipt.
        let mut encrypted_request = async |body:&str| {
            use coland_storage::KeyBackupStore as _;
            let content = arkret_models_collaboration::events_payloads::message::ContentBlock::text(body);
            let plaintext_payload = serde_json::json!({"strand_id":facts.main_strand_id,
                "track_name":"discussion","content":content});
            let original = cited(&add.authority_commit,EventKind::MessageCreate,founder.clone(),
                plaintext_payload,Cites::Bootstrap(&create_ref)).authority_commit.event;
            let backups = coland_storage_postgres::PgKeyBackupStore {pool:pool.clone()}.snapshot_all().await.unwrap()
                .into_iter().filter_map(|wire|serde_json::from_value(wire).ok()).collect::<Vec<_>>();
            let material = coland_test_support::mls_content::retained_material(
                &encryption_group,&original,&add_ref,&backups).expect("Direct content requires its native root publication");
            let outer = material.outer_event.clone();
            let header = arkret_models_crypto::EventContentPreEncryptionHeader::reconstruct(
                "1.0","application/vnd.arkret.message+json",arkret_wire::EncryptedPayloadScheme::EpochContentAead,
                scope.clone(),EventKind::MessageCreate.as_str(),encryption_group.epoch(),add_ref.clone(),
                encryption_group.local_content_sender_domain().unwrap(),
                arkret_models_crypto::EventContentRoutingContext::None,material,
            ).unwrap();
            let envelope = encryption_group.encrypt_payload(header,&arkret_canonical::canonical_json_bytes(&content).unwrap())
                .unwrap().to_envelope().unwrap();
            let request = sourced_cited_at(&pair,&add.authority_commit,EventKind::MessageCreate,founder.clone(),
                serde_json::json!({"strand_id":facts.main_strand_id,"track_name":"discussion","encrypted_content":envelope}),
                Cites::Bootstrap(&create_ref),original.created_at).await;
            assert_eq!(arkret_models_crypto::EventContentMaterial::outer_event_for(&request.authority_commit.event).unwrap(),outer);
            request
        };
        let stale_provisional = encrypted_request("older provisional").await;
        let later_provisional = encrypted_request("later provisional").await;
        assert_ne!(stale_provisional.authority_commit.event.event_id,later_provisional.authority_commit.event.event_id);
        uow.commit_event(later_provisional.clone()).await.unwrap();

        (stale_provisional, later_provisional)
    })
    .await;
    let (head, binding_ref, rejected_confirmation) = boxed_source(|| async {
        // Completion: once the peer consumed its Welcome, only an endorsement is
        // admitted. The provisional Message authored at the older cut is re-decided
        // at this one and refused.
        consume_peer_welcome(&pool, &pair.station, &add, &peer).await;
        let head = later_provisional.authority_commit.clone();
        boxed_source(|| assert_direct_governance_fixed(&pair, &head, &create_ref, false)).await;
        let replayed = ordinary_realm::request_for_event(
            &head,
            stale_provisional.authority_commit.event.clone(),
            head.commit.committed_at,
        );
        assert_eq!(
            refused(&replayed).await,
            ConflictCode::DirectConversationParticipantAuthorityDenied
        );
        for (mutated, code) in [
            (
                binding_payload(&genesis_ref, 1),
                ConflictCode::DirectConversationBindingInvalid,
            ),
            (
                {
                    let mut payload = binding_payload(&add_ref, 1);
                    payload["pair_key"] = serde_json::json!(fixture_hash('9'));
                    payload
                },
                ConflictCode::DirectConversationBindingInvalid,
            ),
            (
                {
                    let mut payload = binding_payload(&add_ref, 1);
                    payload["authorization_basis"]["event_refs"][0] =
                        serde_json::json!(unique_event_id("other-head"));
                    payload
                },
                ConflictCode::DirectConversationBindingInvalid,
            ),
        ] {
            let request = boxed_source(|| {
                sourced_cited(
                    &pair,
                    &head,
                    EventKind::DirectConversationBound,
                    peer.clone(),
                    mutated,
                    Cites::Bootstrap(&create_ref),
                )
            })
            .await;
            assert_eq!(refused(&request).await, code);
        }
        // A complete, genuinely accepted pair MLS state is still insufficient
        // for a Signal until the single participant confirmation is accepted.
        let signal_before = dc_footprint(&pool, &realm_id).await;
        let signal_at = head.commit.committed_at + jiff::SignedDuration::from_secs(1);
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
                    authority_commit_id: &head.commit.commit_id,
                    sender: &peer,
                    signal_class: arkret_wire::SignalClass::Session,
                    sent_at: signal_at,
                    at: signal_at,
                })
                .await
                .unwrap()
                .is_none(),
            "accepted Genesis and pair MLS cannot manufacture a binding"
        );
        assert_eq!(dc_footprint(&pool, &realm_id).await, signal_before);
        let accepted_binding = boxed_source(|| {
            sourced_cited(
                &pair,
                &head,
                EventKind::DirectConversationBound,
                peer.clone(),
                binding_payload(&add_ref, 1),
                Cites::Bootstrap(&create_ref),
            )
        })
        .await;
        let founder_endorsement = boxed_source(|| {
            sourced_cited(
                &pair,
                &head,
                EventKind::DirectConversationBound,
                founder.clone(),
                binding_payload(&add_ref, 1),
                Cites::Bootstrap(&create_ref),
            )
        })
        .await;
        assert_ne!(
            accepted_binding.authority_commit.event.event_id,
            founder_endorsement.authority_commit.event.event_id
        );
        assert_eq!(
            accepted_binding.authority_commit.event.payload,
            founder_endorsement.authority_commit.event.payload
        );
        let before = dc_footprint(&pool, &realm_id).await;
        let (peer_result, founder_result) = tokio::join!(
            uow.commit_event(accepted_binding.clone()),
            uow.commit_event(founder_endorsement.clone()),
        );
        assert_ne!(peer_result.is_ok(), founder_result.is_ok());
        let (winner, loser, accepted, refused_result) = if peer_result.is_ok() {
            (
                accepted_binding,
                founder_endorsement,
                peer_result,
                founder_result,
            )
        } else {
            (
                founder_endorsement,
                accepted_binding,
                founder_result,
                peer_result,
            )
        };
        assert!(accepted.unwrap().event_inserted);
        assert_eq!(
            refusal_code(refused_result),
            ConflictCode::DuplicateConflict
        );
        let mut expected = before;
        for index in [1, 2, 6] {
            expected[index] += 1;
        }
        assert_eq!(dc_footprint(&pool, &realm_id).await, expected);
        let binding_ref = winner.authority_commit.event.event_id.clone();
        let original = store.committed_event(&binding_ref).await.unwrap().unwrap();
        assert_eq!(original.event, winner.authority_commit.event);
        assert_eq!(original.commit, winner.authority_commit.commit);
        assert!(
            store
                .committed_event(&loser.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
        let replay = uow.commit_event(winner.clone()).await.unwrap();
        assert!(!replay.event_inserted);
        assert_eq!(replay.projections_inserted, 0);
        assert_eq!(replay.outbox_inserted, 0);
        assert_eq!(dc_footprint(&pool, &realm_id).await, expected);
        assert_eq!(
            store.committed_event(&binding_ref).await.unwrap().unwrap(),
            original
        );
        assert_eq!(refused(&loser).await, ConflictCode::DuplicateConflict);
        (winner.authority_commit, binding_ref, loser)
    })
    .await;
    boxed_source(|| assert_direct_governance_fixed(&pair, &head, &create_ref, true)).await;
    let original_binding = binding_current_row(&pool, &realm_id).await;
    let arkret_wire::CurrentState::Value {
        revision, value, ..
    } = &original_binding;
    assert_eq!(revision.commit_id, head.commit.commit_id);
    assert_eq!(revision.stream_position, head.commit.stream_position);
    let original_value: arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingCurrentValue = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(original_value.binding_event_ref, binding_ref);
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
                } if pair_key == &facts.pair_key => Some(((), value)),
                _ => None,
            })
            .expect("participant Snapshot retains the exact binding current");
        let _ = &realm_id;
        let value: arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingCurrentValue =
            serde_json::from_value(binding.1.clone()).unwrap();
        assert_eq!(value.binding_event_ref,binding_ref);
        assert!(!value.references(&rejected_confirmation.authority_commit.event.event_id));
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
    assert_eq!(durable.binding.unwrap().binding_event_ref,binding_ref);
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
                Cites::Participant(&add_ref),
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
            ConflictCode::FailedPrecondition
        );
        assert_eq!(count(&pool, "SELECT COUNT(*) AS count FROM strand_watch_current_states WHERE realm_id=$1 AND value->>'level'='all'", &realm_id).await, rows_before + 1);
    }

    // Both participants cite the original immutable confirmation.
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
                    serde_json::json!({"member_actor_id":peer,"membership":"join"}),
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
                serde_json::json!({"member_actor_id":peer,"membership":"join"}),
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

// These admission tests vary verified provenance rows independently of transport
// batching. Capacity reservation still needs the actual public group at each cut.
async fn commit_admission_step(
    pair: &Pair,
    history: &arkret_models_identity::AuthenticatedServiceResolution,
    unit: &DirectConversationFoundingCommitUnit,
    head: &AuthorityCommitTransaction,
    group: &mut arkret_mls::ArkretMlsGroup,
    tracker: &mut arkret_mls::MlsPublicGroupTracker,
    cites: Cites<'_>,
) -> coland_storage::EventCommitRequest {
    let founder = pair.founder_actor();
    let peer = pair.peer_actor();
    let peer_device =
        arkret_wire::DeviceId::new(pair.peer_method.as_str().split_once('#').unwrap().1).unwrap();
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

    let scope = &head.event.scope_ref;
    let groups = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: pair.pool.clone(),
    };
    let current = coland_storage::MlsGroupCurrentStore::current(&groups, scope)
        .await
        .unwrap()
        .unwrap()
        .value;
    let base = &current.current_mls_commit_event_ref;
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        head.event.require_realm_id().unwrap(),
        Some(base.clone()),
        current.epoch,
        current.epoch + 1,
        current.current_key_access_revision,
    )
    .unwrap();
    let facts = unit.facts().unwrap();
    let (package, proof) = boxed_source(|| {
        claim_peer_package(
            pair,
            scope,
            &facts.pair_key,
            &facts.main_strand_id,
            peer_identity.key_package_record().unwrap(),
            Some(history),
        )
    })
    .await;
    let add = if current.epoch == 0 {
        group.add_member_with_governance_binding(&package, &binding)
    } else {
        group.replace_member_endpoint(&package, &peer, Some(&binding))
    }
    .unwrap();
    let (info, tree) = group
        .pending_public_group_state_bytes(&add.commit, &binding)
        .unwrap();
    tracker
        .process_public_handshake(&arkret_canonical::base64url_decode(&add.commit.commit).unwrap())
        .unwrap();
    let payload = coland_test_support::mls_content::commit_payload(
        group,
        base.clone(),
        current.current_key_access_revision,
        &add.commit,
        binding,
    )
    .unwrap();
    let mut step = with_group(
        boxed_source(|| {
            sourced_cited_at(
                pair,
                head,
                EventKind::MlsCommit,
                founder.clone(),
                serde_json::to_value(payload).unwrap(),
                cites,
                proof.claimed_at.max(head.commit.committed_at),
            )
        })
        .await,
        Some((base, current.epoch)),
        current.epoch + 1,
        &[&founder, &peer],
    );
    let material = step.authority_commit.mls_state.as_mut().unwrap();
    material.public_state = tracker.export_state().unwrap();
    material.public_blobs = vec![public_blob(&info), public_blob(&tree)];
    PgEventCommitUnitOfWork::new(pair.pool.clone())
        .commit_event(step.clone())
        .await
        .unwrap();
    group
        .install_accepted_commit(
            &arkret_wire::CommittedEventFullView {
                event: step.authority_commit.event.clone(),
                commit: step.authority_commit.commit.clone(),
            },
            &current,
        )
        .unwrap();
    let SelfProducerCommitGuard::HumanDevice(creator) = &pair.founder_guard else {
        unreachable!()
    };
    let bindings = tracker
        .leaves()
        .unwrap()
        .into_iter()
        .map(|leaf| {
            let (endpoint, authorization) = if leaf.actor_id == founder {
                (group.local_endpoint_identity(), &creator.authorization_ref)
            } else {
                assert_eq!(leaf.actor_id, peer);
                (
                    package.endpoint.clone(),
                    &pair.peer_guard.as_ref().unwrap().authorization_ref,
                )
            };
            arkret_mls::MlsVerifiedLeafBinding {
                leaf_index: leaf.leaf_index,
                actor_id: leaf.actor_id,
                endpoint,
                signature_key: leaf.signature_key,
                device_authorize_event_id: Some(authorization.event_id.clone()),
            }
        })
        .collect();
    group.install_verified_leaf_bindings(bindings).unwrap();
    step
}

#[tokio::test]
async fn replicated_peer_welcome_durability_is_independent_of_batch_position() {
    use arkret_models_collaboration::direct_conversation::DirectConversationPeerMlsAdmission as Admission;
    let (_database, pool) = contract_pool().await;
    let issuer = historical_control_source::HistoricalControlStation::new(
        "direct-peer-admission",
        device_authorization_history::STATION_AUTHORITY_SEED,
    );
    let pair = Box::pin(pair_with_station(&pool, issuer.did.clone())).await;
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    pair.store()
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap();
    let realm = realm_of(&unit);
    let peer = pair.peer_actor();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let (genesis, mut group, mut tracker, _) =
        boxed_source(|| direct_group_genesis(&pair, &unit, at)).await;
    uow.commit_event(genesis.clone()).await.unwrap();
    let added = boxed_source(|| {
        commit_admission_step(
            &pair,
            &issuer.history,
            &unit,
            &genesis.authority_commit,
            &mut group,
            &mut tracker,
            Cites::Bootstrap(&unit.transactions[0].event.event_id),
        )
    })
    .await;

    let (claim, welcome, request) =
        record_peer_welcome(&pool, &pair.station, &added, &peer, "consumed", 0).await;
    let recipient = peer.fixed_route_service_id().unwrap().as_str();
    let event = added.authority_commit.event.event_id.as_str();
    let outbox_id = uuid::Uuid::now_v7().to_string();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM keypackage_claim_welcome_bindings WHERE claim_id=$1")
        .bind::<Text, _>(&claim)
        .execute(&mut *conn)
        .await
        .unwrap();
    diesel::sql_query("INSERT INTO federation_outbox (id,peer_id,endpoint,idempotency_key,payload_json,state,next_attempt_at,created_at) VALUES ($1,$2,'/_arkret/peer/events',$1,'{}','delivered',0,0)")
        .bind::<Text,_>(&outbox_id).bind::<Text,_>(recipient).execute(&mut *conn).await.unwrap();
    diesel::sql_query("INSERT INTO federation_outbox (id,peer_id,endpoint,idempotency_key,payload_json,state,next_attempt_at,created_at) VALUES ($1,$2,'/_arkret/peer/keys/keypackages/claim',$3,'{}','delivered',0,0)")
        .bind::<Text,_>(uuid::Uuid::now_v7().to_string())
        .bind::<Text,_>(recipient).bind::<Text,_>(&request)
        .execute(&mut *conn).await.unwrap();
    // Only the already verified storage projections are varied here. This is
    // not a claim-signature or federation HTTP acceptance fixture.
    for (replication_position, welcome_position, claim_position) in
        [(0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)]
    {
        let mut claims = vec![serde_json::json!({"claim_id":"unrelated-claim"}); claim_position];
        claims.push(serde_json::json!({"claim_id":claim}));
        let outcome =
            serde_json::json!({"claims":claims,"claim_receipt":{"destination_id":recipient}});
        let receipt =
            serde_json::json!({"recipient_durable_receipt":{"welcome_delivery_id":welcome}});
        diesel::sql_query("UPDATE peer_keypackage_claims SET outcome=$2,consume_receipt=$3 WHERE claim_request_token=$1")
            .bind::<Text,_>(&request).bind::<diesel::sql_types::Jsonb,_>(&outcome)
            .bind::<diesel::sql_types::Jsonb,_>(&receipt).execute(&mut *conn).await.unwrap();
        let mut welcomes =
            vec![serde_json::json!({"welcome_id":"unrelated-welcome"}); welcome_position];
        welcomes.push(serde_json::json!({"welcome_id":welcome,"keypackage_claim_id":claim}));
        let mut replications = vec![
            serde_json::json!({"source_commit":{"event_id":"unrelated-event"},"welcomes":[]});
            replication_position
        ];
        replications
            .push(serde_json::json!({"source_commit":{"event_id":event},"welcomes":welcomes}));
        let payload = serde_json::json!({"replications":replications}).to_string();
        diesel::sql_query("UPDATE federation_outbox SET payload_json=$2 WHERE id=$1")
            .bind::<Text, _>(&outbox_id)
            .bind::<Text, _>(&payload)
            .execute(&mut *conn)
            .await
            .unwrap();
        diesel::sql_query("UPDATE peer_keypackage_claims SET state='claimed', consume_receipt=NULL WHERE claim_request_token=$1")
            .bind::<Text,_>(&request).execute(&mut *conn).await.unwrap();
        let query = pair
            .store()
            .direct_conversation_pending_peer_claim_query(&realm)
            .await
            .unwrap()
            .expect("the exact pending claim survives transport batching");
        assert_eq!(query.claim_request_token, request);
        assert_eq!(query.peer_id, recipient);
        diesel::sql_query("UPDATE peer_keypackage_claims SET state='consumed', consume_receipt=$2 WHERE claim_request_token=$1")
            .bind::<Text,_>(&request).bind::<diesel::sql_types::Jsonb,_>(&receipt).execute(&mut *conn).await.unwrap();
        assert!(
            pair.store()
                .direct_conversation_pending_peer_claim_query(&realm)
                .await
                .unwrap()
                .is_none()
        );
        let state = PgEventStore { pool: pool.clone() }
            .direct_conversation_durable_state_for_realm(realm.as_str())
            .await
            .unwrap_or_else(|error| panic!("current peer durable receipt must survive transport batching at ({replication_position},{welcome_position},{claim_position}): {error:?}"))
            .unwrap();
        assert_eq!(
            state.provisional_peer_mls_admission,
            Some(Admission::Durable)
        );
        assert_eq!(
            state.group_state_ref,
            Some(added.authority_commit.event.event_id.clone())
        );
    }
    let exact_welcome = serde_json::json!({"welcome_id":welcome,"keypackage_claim_id":claim});
    let exact_replication =
        serde_json::json!({"source_commit":{"event_id":event},"welcomes":[exact_welcome]});
    let exact_payload = serde_json::json!({"replications":[exact_replication]});
    let exact_receipt =
        serde_json::json!({"recipient_durable_receipt":{"welcome_delivery_id":welcome}});
    let exact_outcome = serde_json::json!({"claims":[{"claim_id":claim}],"claim_receipt":{"destination_id":recipient}});
    for invalid in [
        "commit",
        "welcome",
        "claim_binding",
        "obsolete_receipt_alias",
        "cross_replication",
        "destination",
        "endpoint",
        "delivery",
        "receipt",
        "claim",
    ] {
        let mut payload = exact_payload.clone();
        let mut receipt = exact_receipt.clone();
        let mut outcome = exact_outcome.clone();
        let mut destination = recipient;
        let mut endpoint = "/_arkret/peer/events";
        let mut delivery_state = "delivered";
        match invalid {
            "commit" => {
                payload["replications"][0]["source_commit"]["event_id"] = "unrelated-event".into()
            }
            "welcome" => {
                payload["replications"][0]["welcomes"][0]["welcome_id"] = "unrelated-welcome".into()
            }
            "claim_binding" => {
                payload["replications"][0]["welcomes"][0]["keypackage_claim_id"] =
                    "unrelated-claim".into()
            }
            "cross_replication" => {
                payload["replications"][0]["welcomes"] = serde_json::json!([]);
                payload["replications"].as_array_mut().unwrap().push(serde_json::json!({"source_commit":{"event_id":"unrelated-event"},"welcomes":[exact_welcome]}));
            }
            "destination" => destination = "ak:did_core:web:unrelated.example",
            "endpoint" => endpoint = "/_arkret/peer/keys/keypackages/claim",
            "delivery" => delivery_state = "pending",
            "obsolete_receipt_alias" => {
                receipt = serde_json::json!({"recipient_durable_receipt":{"welcome_ref":welcome}});
            }
            "receipt" => {
                receipt["recipient_durable_receipt"]["welcome_delivery_id"] =
                    "unrelated-welcome".into()
            }
            "claim" => outcome["claims"][0]["claim_id"] = "unrelated-claim".into(),
            _ => unreachable!(),
        }
        diesel::sql_query("UPDATE peer_keypackage_claims SET outcome=$2,consume_receipt=$3 WHERE claim_request_token=$1")
            .bind::<Text,_>(&request).bind::<diesel::sql_types::Jsonb,_>(&outcome)
            .bind::<diesel::sql_types::Jsonb,_>(&receipt).execute(&mut *conn).await.unwrap();
        diesel::sql_query("UPDATE federation_outbox SET payload_json=$2,peer_id=$3,endpoint=$4,state=$5 WHERE id=$1")
            .bind::<Text,_>(&outbox_id).bind::<Text,_>(payload.to_string())
            .bind::<Text,_>(destination).bind::<Text,_>(endpoint).bind::<Text,_>(delivery_state)
            .execute(&mut *conn).await.unwrap();
        if !matches!(invalid, "receipt" | "obsolete_receipt_alias") {
            diesel::sql_query("UPDATE peer_keypackage_claims SET state='claimed', consume_receipt=NULL WHERE claim_request_token=$1")
                .bind::<Text,_>(&request).execute(&mut *conn).await.unwrap();
            assert!(
                pair.store()
                    .direct_conversation_pending_peer_claim_query(&realm)
                    .await
                    .unwrap()
                    .is_none(),
                "{invalid}"
            );
            diesel::sql_query("UPDATE peer_keypackage_claims SET state='consumed', consume_receipt=$2 WHERE claim_request_token=$1")
                .bind::<Text,_>(&request).bind::<diesel::sql_types::Jsonb,_>(&receipt).execute(&mut *conn).await.unwrap();
        }
        let result = PgEventStore { pool: pool.clone() }
            .direct_conversation_durable_state_for_realm(realm.as_str())
            .await;
        assert!(
            matches!(result, Err(coland_storage::PersistenceError::Internal(ref message)) if message == "current Direct peer admission evidence unavailable"),
            "unrelated {invalid} evidence must not complete the current peer leaf: {result:?}"
        );
    }
}

#[tokio::test]
async fn terminal_founding_claim_repairs_the_same_group_and_keeps_the_first_binding_ref() {
    use arkret_models_collaboration::direct_conversation::DirectConversationPeerMlsAdmission as Admission;
    let (_database, pool) = contract_pool().await;
    let issuer = historical_control_source::HistoricalControlStation::new(
        "direct-peer-admission",
        device_authorization_history::STATION_AUTHORITY_SEED,
    );
    let pair = Box::pin(pair_with_station(&pool, issuer.did.clone())).await;
    let store = pair.store();
    let at = now();
    let unit = founding_unit(&pair, &UnitShape::exact(&pair), key(), at).await;
    store
        .admit_self_direct_conversation_founding_unit(&unit, &pair.guards(), at)
        .await
        .unwrap();
    let realm = realm_of(&unit);
    let facts = unit.facts().unwrap();
    let create_ref = unit.transactions[0].event.event_id.clone();
    let founder = pair.founder_actor();
    let peer = pair.peer_actor();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let (genesis, mut group, mut tracker, _) =
        boxed_source(|| direct_group_genesis(&pair, &unit, at)).await;
    uow.commit_event(genesis.clone()).await.unwrap();
    let initial = boxed_source(|| {
        commit_admission_step(
            &pair,
            &issuer.history,
            &unit,
            &genesis.authority_commit,
            &mut group,
            &mut tracker,
            Cites::Bootstrap(&create_ref),
        )
    })
    .await;

    record_peer_welcome(&pool, &pair.station, &initial, &peer, "revoked", 0).await;
    let initial_ref = initial.authority_commit.event.event_id.clone();
    let read = async || {
        PgEventStore { pool: pool.clone() }
            .direct_conversation_durable_state_for_realm(realm.as_str())
            .await
            .unwrap()
            .unwrap()
    };
    let first = read().await;
    assert_eq!(
        first.provisional_peer_mls_admission,
        Some(Admission::RepairRequired)
    );
    assert_eq!(
        first.initial_exact_pair_group_state_ref,
        Some(initial_ref.clone())
    );
    let repaired = boxed_source(|| {
        commit_admission_step(
            &pair,
            &issuer.history,
            &unit,
            &initial.authority_commit,
            &mut group,
            &mut tracker,
            Cites::Bootstrap(&create_ref),
        )
    })
    .await;

    seed_peer_remove(&pool, &repaired, &peer).await;
    let (_, _, repaired_token) =
        record_peer_welcome(&pool, &pair.station, &repaired, &peer, "claimed", 0).await;
    let repaired_ref = repaired.authority_commit.event.event_id.clone();
    assert_eq!(
        read().await.provisional_peer_mls_admission,
        Some(Admission::Pending)
    );
    // A timely accepted Add retains its obligation after the first-use
    // deadline. No second Add may be requested merely because time passed.
    let deadline = repaired
        .authority_commit
        .commit
        .committed_at
        .as_millisecond()
        + 1;
    assert!(deadline < now().as_millisecond());
    {
        let mut conn = pool.get().await.unwrap();
        assert_eq!(
            diesel::sql_query("UPDATE peer_keypackage_claims SET claim_expires_at_unix_ms=$1 WHERE claim_request_token=$2")
                .bind::<BigInt, _>(deadline)
                .bind::<Text, _>(&repaired_token)
                .execute(&mut *conn).await.unwrap(),
            1
        );
    }
    assert_eq!(
        read().await.provisional_peer_mls_admission,
        Some(Admission::Pending)
    );
    let payload = |reference: &arkret_wire::EventId| {
        serde_json::json!({
            "pair_key": facts.pair_key, "unordered_participant_ids":[founder,peer],
            "main_strand_id":facts.main_strand_id,
            "founding_unit_digest":facts.founding_unit_digest,
            "authorization_basis": first.founding_slot.authorization_basis,
            "initial_exact_pair_group_state_event_id": reference,
        })
    };
    let bound = cited(
        &repaired.authority_commit,
        EventKind::DirectConversationBound,
        founder.clone(),
        payload(&initial_ref),
        Cites::Bootstrap(&create_ref),
    );
    let before = dc_footprint(&pool, &realm).await;
    assert_eq!(
        refusal_code(uow.commit_event(bound.clone()).await),
        ConflictCode::DirectConversationParticipantAuthorityDenied
    );
    assert_eq!(dc_footprint(&pool, &realm).await, before);
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE peer_keypackage_claims c SET state='consumed' FROM keypackage_claim_welcome_bindings b \
        WHERE b.commit_event_ref=$1 AND c.source_id=b.source_id AND c.claim_request_token=b.claim_request_token")
        .bind::<Text,_>(repaired_ref.as_str()).execute(&mut *conn).await.unwrap();
    drop(conn);
    let current = read().await;
    assert_eq!(
        current.provisional_peer_mls_admission,
        Some(Admission::Durable)
    );
    assert_eq!(current.group_state_ref, Some(repaired_ref.clone()));
    assert_eq!(
        current.initial_exact_pair_group_state_ref,
        Some(initial_ref.clone())
    );
    let wrong = cited(
        &repaired.authority_commit,
        EventKind::DirectConversationBound,
        founder.clone(),
        payload(&repaired_ref),
        Cites::Bootstrap(&create_ref),
    );
    assert_eq!(
        refusal_code(uow.commit_event(wrong).await),
        ConflictCode::DirectConversationBindingInvalid
    );
    uow.commit_event(bound.clone()).await.unwrap();
    let binding_ref = bound.authority_commit.event.event_id.clone();
    Box::pin(assert_direct_handoff_refused(
        &pool,
        &store,
        &realm,
        &pair.station_did,
        at,
    ))
    .await;
    let handoff = cited(
        &bound.authority_commit,
        EventKind::RealmGovernanceStationChange,
        founder.clone(),
        serde_json::json!({"expected_governance_generation":"0",
            "expected_realm_stream_commit_id":bound.authority_commit.commit.commit_id,
            "new_governance_station_id":"ak:did_core:web:other-station.example"}),
        Cites::Participant(&binding_ref),
    );
    let before = dc_footprint(&pool, &realm).await;
    assert_eq!(
        refusal_code(
            store
                .direct_conversation_admission(&handoff.authority_commit.event)
                .await
        ),
        ConflictCode::FailedPrecondition
    );
    assert_eq!(dc_footprint(&pool, &realm).await, before);
    // A participant read after binding uses the new winning state. A local
    // ledger for a later Welcome is not a precondition to reading that state.
    let later = boxed_source(|| {
        commit_admission_step(
            &pair,
            &issuer.history,
            &unit,
            &bound.authority_commit,
            &mut group,
            &mut tracker,
            Cites::Participant(&binding_ref),
        )
    })
    .await;

    seed_peer_remove(&pool, &later, &peer).await;
    let (_, _, request_id) =
        record_peer_welcome(&pool, &pair.station, &later, &peer, "claimed", 0).await;
    let mut conn = pool.get().await.unwrap();
    let removed = diesel::sql_query(
        "DELETE FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_token=$2",
    )
    .bind::<Text, _>(pair.station.as_str())
    .bind::<Text, _>(&request_id)
    .execute(&mut *conn)
    .await
    .unwrap();
    assert_eq!(removed, 1);
    drop(conn);
    let after_binding = read().await;
    assert_eq!(
        after_binding.initial_exact_pair_group_state_ref,
        Some(initial_ref)
    );
    assert_eq!(
        after_binding.group_state_ref.as_ref(),
        Some(&later.authority_commit.event.event_id)
    );
    assert_eq!(after_binding.group_current_exact_pair, Some(true));
    assert_eq!(
        after_binding
            .binding
            .as_ref()
            .map(|binding| &binding.binding_event_ref),
        Some(&binding_ref)
    );
    let by_pair = PgEventStore { pool: pool.clone() }
        .direct_conversation_durable_state(TRUST_DOMAIN, facts.pair_key.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_pair, after_binding);
}

async fn seed_peer_remove(
    pool: &PgPool,
    commit: &coland_storage::EventCommitRequest,
    peer: &ActorId,
) {
    let event = &commit.authority_commit.event;
    let scope_key =
        String::from_utf8(arkret_canonical::canonical_json_bytes(&event.scope_ref).unwrap())
            .unwrap();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO mls_consumed_proposal_provenance \
        (realm_id,scope_key,commit_event_ref,commit_stream_position,epoch,consumed_proposal_ordinal,proposal_type, \
         proposal_wire,proposal_ref,sender_actor_id,sender_leaf_index,sender_signature_key, \
         target_before_actor_id,target_before_leaf_index,target_before_signature_key,created_at) \
        VALUES ($1,$2,$3,$4,$5,2,3,decode('01','hex'),decode('01','hex'),$6,0,repeat('a',43),$7,1,repeat('b',43),now())")
        .bind::<Text,_>(event.require_realm_id().expect("Realm fixture").as_str()).bind::<Text,_>(&scope_key).bind::<Text,_>(event.event_id.as_str())
        .bind::<BigInt,_>(commit.authority_commit.commit.stream_position as i64)
        .bind::<BigInt,_>(commit.authority_commit.mls_state.as_ref().unwrap().epoch as i64)
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(&event.actor_id).unwrap())
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(peer).unwrap())
        .execute(&mut *conn).await.unwrap();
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
    let (mut head, first, second, chat_id, space) = boxed_source(|| async {
        let mut envelope: arkret_models_crypto::EncryptedEnvelope =
            serde_json::from_value(ciphertext(main, 1, group)["encrypted_content"].clone())
                .unwrap();
        envelope.content_type = "application/json".into();
        let mut space = Space::create_object(realm.clone(), "topic", "", founder.clone());
        space.title = None;
        space.encrypted_metadata = Some(envelope.clone());
        space.created_at = head.commit.committed_at;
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
        space.created_by = peer.clone();
        space.created_at = head.commit.committed_at;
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
        commit_participant_request(pool, create.clone())
            .await
            .unwrap();
        head = create.authority_commit;
        let mut chat = Strand::new_create(realm.clone(), "", founder.clone());
        chat.metadata = None;
        chat.encrypted_metadata = Some(envelope);
        chat.tracks.clear();
        chat.tracks.insert(
            "discussion".into(),
            arkret_models_collaboration::objects::profiles::StrandTrack::discussion_primary(),
        );
        chat.created_at = head.commit.committed_at;
        let create = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandCreate,
                founder.clone(),
                serde_json::to_value(StrandCreatePayload {
                    object: chat,
                    participant_authority_digest: None,
                    audience_revision: None,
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
        (head, first, second, chat_id, space)
    })
    .await;
    let digest = |value: &serde_json::Value| {
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            arkret_canonical::canonical_json_bytes(value).unwrap(),
        ))
        .unwrap()
    };
    let mut head = boxed_source(|| async {
    let initial = current(pool, &chat_id).await;
    assert!(initial.get("topic").is_none());
    let stale = digest(&initial);
    for (actor, topic, rank) in [(founder, first.clone(), "a0"), (peer, second.clone(), "a1")] {
        let payload = StrandPatchPayload::for_topic(
            chat_id.clone(),
            Some(StrandTopic {
                space_id: topic.clone(),
                rank: rank.into(),
            }),
            digest(&current(pool, &chat_id).await),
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
            board.created_by = founder.clone();
            board.created_at = head.commit.committed_at;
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
            serde_json::json!({"target_ref":main}),
        ),
        (
            EventKind::SpaceTombstone,
            serde_json::json!({"space_id":second}),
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
    head
    }).await;
    boxed_source(|| async {
        let archive = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandArchive,
                peer.clone(),
                serde_json::json!({"target_ref":chat_id}),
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
                serde_json::json!({"space_id":second}),
                Cites::Participant(binding),
            )
        })
        .await;
        assert_eq!(
            refusal_code(commit_participant_request(pool, delete).await),
            ConflictCode::SpaceHasLiveDependents
        );
        let restore = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::StrandRestore,
                founder.clone(),
                serde_json::json!({"target_ref":chat_id}),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, restore.clone())
            .await
            .unwrap();
        head = restore.authority_commit;
        let archive = boxed_source(|| {
            sourced_cited(
                pair,
                &head,
                EventKind::SpaceArchive,
                peer.clone(),
                serde_json::json!({"space_id":second}),
                Cites::Participant(binding),
            )
        })
        .await;
        commit_participant_request(pool, archive.clone())
            .await
            .unwrap();
        head = archive.authority_commit;
        assert_eq!(current(pool, &chat_id).await["state"], "active");
        let unset = StrandPatchPayload::for_topic(
            chat_id.clone(),
            None,
            digest(&current(pool, &chat_id).await),
        )
        .unwrap();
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
                serde_json::json!({"space_id":second}),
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

async fn direct_group_genesis(
    pair: &Pair,
    unit: &DirectConversationFoundingCommitUnit,
    at: arkret_canonical::Timestamp,
) -> (
    coland_storage::EventCommitRequest,
    arkret_mls::ArkretMlsGroup,
    arkret_mls::MlsPublicGroupTracker,
    arkret_wire::ScopeRef,
) {
    let realm_id = realm_of(unit);
    let founder = pair.founder_actor();
    let SelfProducerCommitGuard::HumanDevice(device) = &pair.founder_guard else {
        unreachable!()
    };
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        founder.clone(),
        arkret_wire::DeviceId::new(device.device_id.clone()).unwrap(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&pair.founder_signing_seed),
        ),
    )
    .unwrap()
    .with_endpoint_auth_bundle(
        coland_storage::EndpointAuthorityStore::endpoint_auth_bundle(
            &coland_storage_postgres::PgPersistenceStore::new(pair.pool.clone()),
            &pair.founder,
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
    // The root's materialization mask admits the scope's one Genesis.
    let mut genesis = with_group(
        boxed_source(|| {
            sourced_cited(
                pair,
                &unit.transactions[3],
                EventKind::MlsGenesis,
                founder.clone(),
                genesis_payload,
                Cites::Nothing,
            )
        })
        .await,
        None,
        0,
        &[&founder],
    );
    let material = genesis.authority_commit.mls_state.as_mut().unwrap();
    material.public_state = tracker.export_state().unwrap();
    material.public_blobs = vec![public_blob(&group_info), public_blob(&ratchet_tree)];
    (genesis, encryption_group, tracker, scope)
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
    issuer_history: Option<&arkret_models_identity::AuthenticatedServiceResolution>,
    publish_group: bool,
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
    let direct_publication = publish_group.then(|| {
        encryption_group
            .pending_public_group_state_bytes(&real_add.commit, &add_binding)
            .unwrap()
    });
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
    material.public_blobs = if let Some((info, tree)) = direct_publication {
        vec![public_blob(&info), public_blob(&tree)]
    } else {
        vec![public_blob(&tracker.ratchet_tree_bytes().unwrap())]
    };
    if matches!(proof.endpoint, arkret_wire::EndpointId::AgentRuntime { .. }) {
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
        .claim_source_for_add(&proof.claim_id)
        .await
        .unwrap()
        .expect("retained Agent Add claim");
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
    issuer_history: Option<&arkret_models_identity::AuthenticatedServiceResolution>,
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
    let expires =
        at + jiff::SignedDuration::from_mins(if issuer_history.is_some() { 4 } else { 30 });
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
        claim["target_agent_id"] = serde_json::json!(pair.peer.principal_id);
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
    let record = KeyPackageClaimRecord {
        claim_attestation: signed_claim::issue(
            arkret_mls::endpoint_bundle_id_from_key_package_bytes(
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
        ),
        claim_id: claim_id.to_string(),
        keypackage_ref: package.keypackage_ref.to_string(),
        actor_id: pair.peer_actor(),
        principal_id: pair.peer.principal_id.clone(),
        device_id: device,
        agent_id: agent_method
            .as_ref()
            .map(|_| pair.peer.principal_id.clone()),
        agent_verification_method: agent_method,
        keypackage: package.keypackage.clone(),
        capabilities: package.capabilities.clone(),
        device_authorize_event_id: device_ref.cloned(),
        agent_key_authorize_event_id: agent_ref.cloned(),
        expires_at: expires,
        revocation_status: Some("active".into()),
        last_resort: None,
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
        claim_request_token: request_id.clone(),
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
    let admission = issuer_history.map(|history| {
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_outcome(
            &outcome, history,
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
            claim_issuer_resolution: Some(history.clone()),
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
        RecipientMlsDurableSigner,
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
            recipient: RecipientMlsDurableSigner::Agent {
                recipient_agent_id: pair.peer.principal_id.clone(),
                recipient_agent_verification_method: pair.peer_method.clone(),
                agent_key_authorize_event_id: fact.authorization_event_ref.clone(),
            },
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

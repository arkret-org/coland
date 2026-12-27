//! An ordinary collaboration Realm admitted through its registered units.
//!
//! Realm-scope Events such as `ak.message.create` are admitted only at a confirmed current cut:
//! the Realm was created through the ordinary bootstrap unit, its author is a
//! confirmed joined member, and a Message names an active discussion Strand.
//! A storage fixture that needs such an Event therefore builds that cut the
//! way production does -- the bootstrap unit, then `ak.strand.create` and
//! `ak.realm.settings.update` through the Event unit of work -- instead of
//! seeding current rows by hand.
//!
//! Signatures are structural-only; these fixtures exercise the storage
//! boundary, not signature verification.

use coland_storage::authority_ports::*;
use coland_storage::{
    AuthorityCommitTransaction, CurrentRealmAuthority, EventCommitRequest, EventCommitUnitOfWork,
    OrdinaryRealmBootstrapCommitUnit,
};
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};

pub use super::human_profile;

/// The founder every fixture Realm is created by.
pub const FOUNDER: &str = "ak:did_core:web:ordinary-founder.example";
/// The Station that governs every fixture Realm.
pub const STATION: &str = "ak:did_core:web:ordinary-station.example";

pub fn founder() -> arkret_wire::DidCoreId {
    arkret_wire::DidCoreId::new(FOUNDER).unwrap()
}

pub fn station() -> arkret_wire::DidCoreId {
    arkret_wire::DidCoreId::new(STATION).unwrap()
}

/// One account-authored Event carrying its structural producer proof.
pub fn event(
    kind: arkret_wire::EventKind,
    scope_ref: arkret_wire::ScopeRef,
    actor: &arkret_wire::DidCoreId,
    station: &arkret_wire::DidCoreId,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let mut event = event_for_actor(
        kind,
        scope_ref,
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(actor.clone(), station.clone())),
        payload,
        at,
    );
    bind_structural_human_device(&mut event);
    event
}

/// A human storage fixture uses the closed device producer grammar. Signature
/// verification and current-device admission remain the ingress suite's job.
pub fn bind_structural_human_device(event: &mut arkret_wire::Event) {
    if let Some(signed) = human_profile::sign_fixture_event(event.clone()) {
        *event = signed;
        return;
    }
    let device =
        arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap();
    let proof = event.producer_proof.as_mut().unwrap();
    let (did, _) = proof.verification_method.as_str().split_once('#').unwrap();
    proof.verification_method = arkret_wire::DidUrl::new(format!("{did}#{device}")).unwrap();
    assert!(event.account_device_producer().unwrap().is_some());
    reseal(event);
}

/// One Event by the exact `actor`, carrying its structural producer proof.
pub fn event_for_actor(
    kind: arkret_wire::EventKind,
    scope_ref: arkret_wire::ScopeRef,
    actor: arkret_wire::ActorId,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let signer = actor.signing_principal_id().unwrap().clone();
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        kind.as_str(),
        scope_ref,
        actor,
        payload,
        at,
    )
    .unwrap();
    let digest = arkret_wire::Hash::new(
        event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    event.producer_proof = Some(arkret_wire::ProducerEventProof {
        verification_method: arkret_wire::DidUrl::new(format!(
            "did:{}#key",
            signer.as_str().strip_prefix("ak:did_core:").unwrap()
        ))
        .unwrap(),
        created_at: arkret_canonical::normalize_timestamp_canonical(at),
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &digest,
        )),
    });
    event
}

/// The current Station's detached signature over a fixture `StreamCommit`.
pub fn signature(
    station: &arkret_wire::DidCoreId,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::DetachedObjectSignature {
    // A did:webvh Core DID keeps only the SCID; any host projects back to it.
    let did = match station.as_str().strip_prefix("ak:did_core:webvh:") {
        Some(scid) => format!("did:webvh:{scid}:station.example"),
        None => station.as_str().replace("ak:did_core:", "did:"),
    };
    signature_for_did(&arkret_wire::Did::new(did).unwrap(), at)
}

pub fn signature_for_did(
    station_did: &arkret_wire::Did,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::DetachedObjectSignature {
    arkret_wire::DetachedObjectSignature {
        verification_method: arkret_wire::DidUrl::new(format!("{station_did}#authority")).unwrap(),
        created_at: at,
        signature: arkret_wire::Base64UrlString::new("c2lnbmF0dXJl".to_owned()).unwrap(),
    }
}

/// The ordinary bootstrap unit for a fresh Realm.
///
/// `seed` becomes the genesis salt, so every seed names its own Realm even
/// when two fixtures are built within one millisecond. The governing Station
/// is declared the Realm's plaintext-visible service because a local
/// plain-text Message needs that policy.
pub fn bootstrap_unit(seed: &str) -> OrdinaryRealmBootstrapCommitUnit {
    bootstrap_unit_with_join_rule(seed, "invite")
}

/// [`bootstrap_unit`] whose initial and typed join rule is `join_rule`.
pub fn bootstrap_unit_with_join_rule(
    seed: &str,
    join_rule: &str,
) -> OrdinaryRealmBootstrapCommitUnit {
    bootstrap_unit_with_join_rule_for_station(
        seed,
        join_rule,
        "since_join",
        None,
        &station(),
        None,
        arkret_canonical::Timestamp::now(),
    )
}

/// A formal ordinary Realm whose founder is the exact accepted Account.
pub fn bootstrap_unit_for_account(
    seed: &str,
    account: &arkret_wire::AccountId,
    governing_did: &arkret_wire::Did,
) -> OrdinaryRealmBootstrapCommitUnit {
    bootstrap_unit_for_account_at(
        seed,
        account,
        governing_did,
        arkret_canonical::Timestamp::now(),
    )
}

/// A signed historical fixture may set its original acceptance time before admission.
pub fn bootstrap_unit_for_account_at(
    seed: &str,
    account: &arkret_wire::AccountId,
    governing_did: &arkret_wire::Did,
    at: arkret_canonical::Timestamp,
) -> OrdinaryRealmBootstrapCommitUnit {
    bootstrap_unit_with_join_rule_for_station(
        seed,
        "public",
        "since_join",
        Some(account),
        &arkret_wire::project_did_to_core_id(governing_did).unwrap(),
        Some(governing_did),
        at,
    )
}

pub fn bootstrap_unit_with_history_for_account(
    seed: &str,
    join_rule: &str,
    history_access: &str,
    account: &arkret_wire::AccountId,
    governing_did: &arkret_wire::Did,
) -> OrdinaryRealmBootstrapCommitUnit {
    bootstrap_unit_with_join_rule_for_station(
        seed,
        join_rule,
        history_access,
        Some(account),
        &arkret_wire::project_did_to_core_id(governing_did).unwrap(),
        Some(governing_did),
        arkret_canonical::Timestamp::now(),
    )
}

fn bootstrap_unit_with_join_rule_for_station(
    seed: &str,
    join_rule: &str,
    history_access: &str,
    founding_account: Option<&arkret_wire::AccountId>,
    governing_station: &arkret_wire::DidCoreId,
    governing_did: Option<&arkret_wire::Did>,
    at: arkret_canonical::Timestamp,
) -> OrdinaryRealmBootstrapCommitUnit {
    use arkret_models_kernel::authority_commit::{
        OrdinaryRealmBootstrapUnitKind, OrdinaryRealmBootstrapUnitSubmission,
        SelfAuthoritySubmitRequestBody,
    };

    let at = arkret_canonical::normalize_timestamp_canonical(at);
    let station = governing_station.clone();
    let actor = arkret_wire::ActorId::account(
        founding_account
            .cloned()
            .unwrap_or_else(|| arkret_wire::AccountId::new(founder(), station.clone())),
    );
    let make_event = |kind, scope, payload| {
        let mut event = event_for_actor(kind, scope, actor.clone(), payload, at);
        bind_structural_human_device(&mut event);
        event
    };
    let genesis_salt =
        arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(seed.as_bytes()));
    let genesis = make_event(
        arkret_wire::EventKind::RealmCreate,
        arkret_wire::ScopeRef::RealmGenesis,
        serde_json::json!({"object":{
            "schema":"ak.schema.realm_genesis.v1",
            "purpose":"collaboration",
            "genesis_salt":genesis_salt,
            "trust_domain":"ak:trust_domain:ordinary.example",
            "security_class":"high_assurance",
            "governance_station_id":station,
            "initial_join_rule":join_rule,
            "initial_history_access":history_access,
            "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1",
            "initial_discoverability":"invite_only"
        }}),
    );
    let realm_id = genesis.require_realm_id().expect("Realm fixture").clone();
    let creator = genesis.actor_id.clone();
    let realm_scope = || arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let mut events = vec![genesis];
    let kinds = vec![
        (
            arkret_wire::EventKind::RealmProfile,
            serde_json::json!({"expected_commit_id":null,"profile":{"schema":"ak.schema.realm_profile.v1","title":"Fixture Realm"}}),
        ),
        (
            arkret_wire::EventKind::RealmSettingsUpdate,
            serde_json::json!({"expected_commit_id":null,"settings":{
                "join_rule":join_rule,"discoverability":{"discoverability":"invite_only"},"history_access":history_access,
                "schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
                "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
                "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
                "read_receipt_policy":{"disclosure":"disabled"},
                "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
                "plaintext_visible_services":[{"service_id":station,"service_kind":"station","data_classes":["message_content"],"purposes":["test"],"visibility":"private_plaintext"}],
                "media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}
            }}),
        ),
        (
            arkret_wire::EventKind::MemberState,
            serde_json::json!({"realm_id":realm_id,"member_actor_id":creator,"membership":"join"}),
        ),
    ];
    for (kind, payload) in kinds {
        events.push(make_event(kind, realm_scope(), payload));
    }
    let authority = CurrentRealmAuthority {
        realm_id: realm_id.clone(),
        generation: 0,
        service_id: station.clone(),
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            events[0].event_id.clone(),
        ),
        last_handoff_ref: None,
    };
    let mut previous = None;
    let transactions = events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let commit_id = arkret_wire::StreamCommitId::from_digest(
                arkret_canonical::sha256_bytes(format!("{}:{index}", event.event_id).as_bytes()),
            );
            let transaction = AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event: event.clone(),
                commit: arkret_wire::StreamCommit {
                    producer_signer_fact_digest: None,
                    commit_id: commit_id.clone(),

                    stream_ref: arkret_wire::StreamRef::Realm {
                        realm_id: realm_id.clone(),
                    },
                    stream_position: index as u64,
                    previous_commit_ref: previous.clone(),
                    event_ref: event.event_id.clone(),
                    governance_generation: 0,
                    authority_ref: authority.authority_ref.clone(),
                    committed_at: at,
                    signature: governing_did
                        .map_or_else(|| signature(&station, at), |did| signature_for_did(did, at)),
                },
                producer_signer_fact: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            };
            previous = Some(commit_id);
            transaction
        })
        .collect();
    let submission = OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7()).unwrap(),
        events: events
            .into_iter()
            .map(arkret_wire::EventAdmissionSubmission::new)
            .collect(),
    };
    let exact_request_body = serde_json::to_vec(
        &SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(submission.clone()).http_body(),
    )
    .unwrap();
    OrdinaryRealmBootstrapCommitUnit {
        event_approvals: Vec::new(),
        submission,
        exact_request_body,
        transactions,
    }
}

/// The next Realm-stream Event after `previous`, as one Event unit of work
/// request that carries its projection record.
///
/// `previous` is either the last bootstrap transaction or the last request
/// this fixture built; both name the stream head the new Event extends.
pub async fn root_revision(
    pool: &PgPool,
    realm: &arkret_wire::RealmId,
) -> arkret_wire::StreamCommitId {
    use diesel::sql_types::Text;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type=Text)]
        current_commit_id: String,
    }
    diesel::sql_query(
        "SELECT current_commit_id FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<Row>(&mut *pool.get().await.unwrap())
    .await
    .unwrap()
    .current_commit_id
    .parse()
    .unwrap()
}

/// Read the exact settings revision when intervening events advanced the stream.
pub async fn current_settings_update(
    pool: &PgPool,
    previous: &AuthorityCommitTransaction,
    field: &str,
    value: serde_json::Value,
) -> serde_json::Value {
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type=Text)]
        current_commit_id: String,
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    let realm = previous.event.require_realm_id().unwrap();
    let row=diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'").bind::<Text,_>(realm.as_str()).get_result::<Row>(&mut *pool.get().await.unwrap()).await.unwrap();
    let mut settings = row.value;
    assert!(settings.get(field).is_some());
    settings[field] = value;
    serde_json::json!({"expected_commit_id":row.current_commit_id,"settings":settings})
}

pub fn settings_update(
    previous: &AuthorityCommitTransaction,
    field: &str,
    value: serde_json::Value,
) -> serde_json::Value {
    let mut settings = previous.event.payload["settings"].clone();
    assert!(
        settings.get(field).is_some(),
        "missing settings field {field}"
    );
    settings[field] = value;
    serde_json::json!({"expected_commit_id":previous.commit.commit_id,"settings":settings})
}

pub fn next_request(
    previous: &AuthorityCommitTransaction,
    kind: arkret_wire::EventKind,
    actor: &arkret_wire::DidCoreId,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> EventCommitRequest {
    if previous.event.actor_id.signing_principal_id().unwrap() == actor {
        return next_request_for_actor(
            previous,
            kind,
            previous.event.actor_id.clone(),
            payload,
            at,
        );
    }
    let event = event(
        kind,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        actor,
        &previous.expected_authority.service_id,
        payload,
        at,
    );
    request_for_event(previous, event, at)
}

/// A structural human-device request preserving the complete ActorId.
pub fn next_human_request_for_actor(
    previous: &AuthorityCommitTransaction,
    kind: arkret_wire::EventKind,
    actor: arkret_wire::ActorId,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> EventCommitRequest {
    let mut event = event_for_actor(
        kind,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        actor,
        payload,
        at,
    );
    bind_structural_human_device(&mut event);
    request_for_event(previous, event, at)
}

/// Construct an explicit Agent or Service producer without inferring a device.
pub fn next_request_for_actor(
    previous: &AuthorityCommitTransaction,
    kind: arkret_wire::EventKind,
    actor: arkret_wire::ActorId,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> EventCommitRequest {
    let event = event_for_actor(
        kind,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        actor,
        payload,
        at,
    );
    let event = if let Some(fact) = previous
        .producer_signer_fact
        .as_ref()
        .and_then(|fact| fact.as_account_device())
        .filter(|fact| fact.actor == event.actor_id)
    {
        human_profile::sign_original_device(event, fact.verification_method.clone())
    } else {
        event
    };
    request_for_event(previous, event, at)
}

/// Re-derive `event`'s content-bound identity and structural producer proof
/// after a caller changed its signed content.
pub fn reseal(event: &mut arkret_wire::Event) {
    event
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let digest = arkret_wire::Hash::new(
        event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    let proof = event.producer_proof.as_mut().unwrap();
    proof.signature = Some(arkret_wire::test_support::structural_only_event_signature(
        &digest,
    ));
}

/// The unit of work request committing the exact `event` on the Realm stream
/// right after `previous`.
pub fn request_for_event(
    previous: &AuthorityCommitTransaction,
    event: arkret_wire::Event,
    at: arkret_canonical::Timestamp,
) -> EventCommitRequest {
    let stream = event.stream_ref().unwrap();
    let continuing = previous.commit.stream_ref == stream;
    let realm_id = &previous.expected_authority.realm_id;
    let station = previous.expected_authority.service_id.clone();
    let mut commit = arkret_wire::StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            format!("{}:{}", event.event_id, previous.commit.stream_position + 1).as_bytes(),
        )),

        stream_ref: stream,
        stream_position: if continuing {
            previous.commit.stream_position + 1
        } else {
            0
        },
        previous_commit_ref: continuing.then(|| previous.commit.commit_id.clone()),
        event_ref: event.event_id.clone(),
        governance_generation: previous.expected_authority.generation,
        authority_ref: previous.expected_authority.authority_ref.clone(),
        committed_at: at,
        signature: signature(&station, at),
    };
    let fact = previous
        .producer_signer_fact
        .as_ref()
        .and_then(|fact| fact.as_account_device())
        .filter(|fact| fact.actor == event.actor_id)
        .cloned()
        .map(|mut fact| {
            fact.event_id = event.event_id.clone();
            arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::AccountDevice(
                fact,
            )
        });
    commit.producer_signer_fact_digest = fact.as_ref().map(|f| f.digest().unwrap());
    seal_final_commit(&mut commit);
    let projection = coland_storage::ProjectionEventRecord {
        event_id: event.event_id.to_string(),
        realm_id: realm_id.to_string(),
        event_kind: event.kind.as_str().to_owned(),
        operation_kind: "create".to_owned(),
        operation_id: None,
        sender: Some(event.actor_id.to_string()),
        payload: serde_json::to_value(&event.payload).unwrap(),
        created_at: event.created_at,
        received_at: at,
    };
    let record = coland_storage::CanonicalEventRecord {
        event_id: event.event_id.to_string(),
        actor_id: event.actor_id.to_string(),
        realm_id: event.realm_id().map(|id| id.to_string()),
        kind: event.kind.as_str().to_owned(),
        schema: arkret_wire::SchemaId::EVENT_V1.to_owned(),
        digest_suite: arkret_canonical::DigestSuite::Sha256,
        canonical_digest: event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
        canonical_bytes: arkret_canonical::canonical_json_bytes(&event.digest_payload().unwrap())
            .unwrap(),
        envelope: serde_json::to_value(&event).unwrap(),
        received_at: at,
    };
    EventCommitRequest {
        owner_transfer_successor: None,
        verified_media_participant: None,
        verified_livekit_stop: None,
        authority_commit: AuthorityCommitTransaction {
            expected_authority: previous.expected_authority.clone(),
            event,
            commit,
            producer_signer_fact: fact,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        },
        self_producer_guard: None,
        applet_producer_guard: None,
        widget_token_gate: None,
        agent_grant_scope_evidence: None,
        forwarded_producer_evidence: None,
        forwarded_agent_producer: None,
        agent_deployment_ceiling:
            arkret_models_kernel::governance::agent_participation::ParticipationBits::ALL,
        event: record,
        verified_join_proofs: None,
        parent_membership_admission: None,
        contact_projection: None,

        device_revocation_transition: None,
        device_revocation_gate: None,
        projections: if matches!(
            projection.event_kind.as_str(),
            "ak.sidecar.create" | "ak.sidecar.context.attach"
        ) {
            Vec::new()
        } else {
            vec![projection]
        },
        idempotency: None,
        outbox: Vec::new(),
        realm_fanout_source: None,
    }
}

/// A plain-text discussion Message payload the bounded Message writer admits.
pub fn message_payload(strand_id: &arkret_wire::StrandId, body: &str) -> serde_json::Value {
    serde_json::json!({
        "strand_id":strand_id,
        "track_name":"discussion",
        "content":{"kind":"ak.content.text","body":body,"format":"plain"}
    })
}

/// An admitted ordinary Realm whose default discussion Strand is active.
pub struct Discussion {
    pub unit: OrdinaryRealmBootstrapCommitUnit,
    pub strand_id: arkret_wire::StrandId,
    /// The Realm-stream head after the default Strand was set.
    pub head: EventCommitRequest,
}

impl Discussion {
    pub fn realm_id(&self) -> arkret_wire::RealmId {
        self.unit.transactions[0]
            .event
            .require_realm_id()
            .expect("Realm fixture")
    }

    pub fn committed_at(&self) -> arkret_canonical::Timestamp {
        self.unit.transactions[0].commit.committed_at
    }

    /// The founder's next plain-text Message after `previous`.
    pub fn message_after(
        &self,
        previous: &AuthorityCommitTransaction,
        body: &str,
        at: arkret_canonical::Timestamp,
    ) -> EventCommitRequest {
        next_request(
            previous,
            arkret_wire::EventKind::MessageCreate,
            self.unit.transactions[0]
                .event
                .actor_id
                .signing_principal_id()
                .unwrap(),
            message_payload(&self.strand_id, body),
            at,
        )
    }
}

/// Prepare each new Human fixture source from the real PG cut before signing
/// its final Commit. This is not acceptance, nor a cached authority result.
pub async fn source_request(pool: &PgPool, request: EventCommitRequest) -> EventCommitRequest {
    let request = signed_source_request(pool, request).await;
    let tx = &request.authority_commit;
    assert_eq!(
        tx.producer_signer_fact.is_some(),
        tx.event.account_device_producer().unwrap().is_some()
    );
    request
}

pub async fn source_pcr_request(pool: &PgPool, request: EventCommitRequest) -> EventCommitRequest {
    let mut request = signed_source_request(pool, request).await;
    let tx = &mut request.authority_commit;
    let realm_id = tx.commit.stream_ref.require_realm_id().unwrap().clone();
    assert_eq!(tx.event.require_realm_id().unwrap(), realm_id);
    assert_ne!(realm_id, tx.expected_authority.realm_id);
    tx.commit.governance_generation = 0;
    tx.commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(realm_id.event_id());
    seal_final_commit(&mut tx.commit);
    assert_eq!(
        tx.producer_signer_fact.is_some(),
        tx.event.account_device_producer().unwrap().is_some(),
        "a Human Sidecar row freezes its original source on its native stream"
    );
    request
}

async fn signed_source_request(
    pool: &PgPool,
    mut request: EventCommitRequest,
) -> EventCommitRequest {
    if let Some(event) = human_profile::sign_fixture_event(request.authority_commit.event.clone()) {
        request.event.event_id = event.event_id.to_string();
        request.event.actor_id = event.actor_id.to_string();
        request.event.envelope = serde_json::to_value(&event).unwrap();
        let suite = event.event_id.digest_suite_code().digest_suite();
        request.event.digest_suite = suite;
        request.event.canonical_bytes =
            arkret_canonical::canonical_json_bytes(&event.digest_payload().unwrap()).unwrap();
        request.event.canonical_digest = event.event_digest_with_digest_suite(suite).unwrap();
        for projection in &mut request.projections {
            projection.event_id = event.event_id.to_string();
        }
        if request.realm_fanout_source.is_some() {
            request.realm_fanout_source =
                Some(arkret_wire::EventAdmissionSubmission::new(event.clone()));
        }
        request.authority_commit.commit.event_ref = event.event_id.clone();
        request.authority_commit.commit.stream_ref = event.stream_ref().unwrap();
        request.authority_commit.event = event;
    }
    let tx = &mut request.authority_commit;
    if tx
        .event
        .actual_signer()
        .as_account_id()
        .is_some_and(|account| account.station_id != tx.expected_authority.service_id)
    {
        request.realm_fanout_source =
            Some(arkret_wire::EventAdmissionSubmission::new(tx.event.clone()));
    }
    if tx.commit.authority_ref != tx.expected_authority.authority_ref
        && let Some(realm_id) = tx.commit.stream_ref.realm_id()
    {
        tx.commit.governance_generation = 0;
        tx.commit.authority_ref =
            arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(realm_id.event_id());
    }
    tx.producer_signer_fact = PgAuthorityCommitStore { pool: pool.clone() }
        .prepare_account_device_signer_fact(&tx.event, tx.commit.committed_at)
        .await
        .unwrap()
        .map(Into::into);
    tx.commit.producer_signer_fact_digest = tx
        .producer_signer_fact
        .as_ref()
        .map(|fact| fact.digest().unwrap());
    seal_final_commit(&mut tx.commit);
    request
}
pub fn seal_final_commit(commit: &mut arkret_wire::StreamCommit) {
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(
            &arkret_canonical::canonical::unsigned_value(commit, &["commit_id", "signature"])
                .unwrap(),
        )
        .unwrap(),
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
}
pub async fn source_bootstrap(
    pool: &PgPool,
    mut unit: OrdinaryRealmBootstrapCommitUnit,
) -> OrdinaryRealmBootstrapCommitUnit {
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let mut previous = None;
    for (index, tx) in unit.transactions.iter_mut().enumerate() {
        tx.event = human_profile::sign_fixture_event(tx.event.clone())
            .expect("bootstrap author has an actual accepted PCR fixture device");
        tx.commit.event_ref = tx.event.event_id.clone();
        tx.producer_signer_fact = store
            .prepare_account_device_signer_fact(&tx.event, tx.commit.committed_at)
            .await
            .unwrap()
            .map(Into::into);
        assert!(tx.producer_signer_fact.is_some());
        tx.commit.producer_signer_fact_digest = tx
            .producer_signer_fact
            .as_ref()
            .map(|fact| fact.digest().unwrap());
        tx.commit.previous_commit_ref = previous;
        seal_final_commit(&mut tx.commit);
        previous = Some(tx.commit.commit_id.clone());
        unit.submission.events[index] =
            arkret_wire::EventAdmissionSubmission::new(tx.event.clone());
    }
    unit.exact_request_body = serde_json::to_vec(&arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit.submission.clone()).http_body()).unwrap();
    unit
}

/// Admit an ordinary Realm, create its discussion Strand and make it the
/// default -- the confirmed cut a local Message or self report needs.
pub async fn open_discussion(pool: &PgPool, seed: &str) -> Discussion {
    Box::pin(open_human_discussion(pool, seed)).await
}

pub async fn open_discussion_with_history(pool: &PgPool, seed: &str, history: &str) -> Discussion {
    let account = Box::pin(human_profile::admit(pool, &station(), "ordinary-founder")).await;
    let unit = bootstrap_unit_with_history_for_account(
        seed,
        "public",
        history,
        &account,
        &arkret_wire::Did::new("did:web:ordinary-station.example").unwrap(),
    );
    Box::pin(open_discussion_unit(pool, unit)).await
}

pub async fn open_discussion_for_station(
    pool: &PgPool,
    seed: &str,
    station: &arkret_wire::DidCoreId,
    did: &arkret_wire::Did,
) -> Discussion {
    let account = Box::pin(human_profile::admit_for_station_did(
        pool,
        did.clone(),
        "ordinary-founder",
    ))
    .await;
    assert_eq!(&account.station_id, station);
    Box::pin(open_discussion_unit(
        pool,
        bootstrap_unit_for_account(seed, &account, did),
    ))
    .await
}

/// Admit the founder's real PCR and Human Profile before opening discussion.
pub async fn open_human_discussion(pool: &PgPool, seed: &str) -> Discussion {
    let account = Box::pin(human_profile::admit(pool, &station(), "ordinary-founder")).await;
    let unit = bootstrap_unit_for_account(seed, &account, &human_profile::station_did(&station()));
    Box::pin(open_discussion_unit(pool, unit)).await
}

pub async fn open_discussion_unit(
    pool: &PgPool,
    unit: OrdinaryRealmBootstrapCommitUnit,
) -> Discussion {
    // The fixture owns separate transactions, not a suspended production
    // transaction. An immediately awaited, cancellation-bound task removes
    // the large scenario's poll frame from those real admission calls.
    let pool = pool.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move { Box::pin(open_discussion_unit_inner(&pool, unit)).await });
    tasks.join_next().await.unwrap().unwrap()
}

async fn open_discussion_unit_inner(
    pool: &PgPool,
    unit: OrdinaryRealmBootstrapCommitUnit,
) -> Discussion {
    let unit = Box::pin(source_bootstrap(pool, unit)).await;
    unit.validate().unwrap();
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .expect("admit ordinary Realm bootstrap");
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let last = unit.transactions.last().unwrap();
    let at = last.commit.committed_at;
    let realm_id = last.event.require_realm_id().expect("Realm fixture");
    let creator = last.event.actor_id.clone();
    let strand = next_request(
        last,
        arkret_wire::EventKind::StrandCreate,
        creator.signing_principal_id().unwrap(),
        serde_json::json!({"object": {
            "schema":"ak.schema.strand.v1",
            "realm_id":realm_id,
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Fixture discussion"},
            "state":"active",
            "created_by":creator,
            "created_at":arkret_canonical::format_timestamp_canonical(at),
        }}),
        at,
    );
    let strand = Box::pin(source_request(pool, strand)).await;
    uow.commit_event(strand.clone())
        .await
        .expect("create the discussion Strand");
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let default = next_request(
        &strand.authority_commit,
        arkret_wire::EventKind::RealmSettingsUpdate,
        creator.signing_principal_id().unwrap(),
        {
            let mut settings = unit.transactions[2].event.payload["settings"].clone();
            settings["default_strand_id"] = serde_json::json!(strand_id);
            serde_json::json!({"expected_commit_id":unit.transactions[2].commit.commit_id,"settings":settings})
        },
        at,
    );
    let default = Box::pin(source_request(pool, default)).await;
    uow.commit_event(default.clone())
        .await
        .expect("make the discussion Strand the Realm default");
    Discussion {
        unit,
        strand_id,
        head: default,
    }
}

#[derive(diesel::QueryableByName)]
struct ParentMembershipRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    current_commit_id: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    current_stream_position: i64,
}

/// The exact typed revision of `actor`'s current parent Realm `member_state`,
/// read from the durable current -- the value a Circle join signs as its
/// `parent_membership_revision` (`circle.md` section 9.1).
pub async fn parent_membership_revision(
    pool: &PgPool,
    realm_id: &arkret_wire::RealmId,
    actor: &arkret_wire::ActorId,
) -> serde_json::Value {
    use diesel_async::RunQueryDsl as _;
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT current_commit_id,current_stream_position FROM member_state_current_states \
         WHERE realm_id=$1 AND member_id=$2",
    )
    .bind::<diesel::sql_types::Text, _>(realm_id.as_str())
    .bind::<diesel::sql_types::Text, _>(actor.to_string())
    .get_result::<ParentMembershipRow>(&mut conn)
    .await
    .expect("the actor has a parent Realm member_state current");
    serde_json::json!({
        "commit_id": row.current_commit_id,
        "stream_position": row.current_stream_position,
    })
}

/// Build a large case future outside the Tokio test wrapper's poll frame.
#[inline(never)]
pub fn case_future<F, Fut>(make: F) -> std::pin::Pin<Box<Fut>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    Box::pin(make())
}

/// Start a native stream at the source project's current authority.
pub async fn private_create(
    _pool: &PgPool,
    project: &AuthorityCommitTransaction,
    owner: &arkret_wire::AccountId,
) -> EventCommitRequest {
    let at = project.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let event = event_for_actor(
        arkret_wire::EventKind::RealmCreate,
        arkret_wire::ScopeRef::RealmGenesis,
        arkret_wire::ActorId::account(owner.clone()),
        serde_json::json!({"object":{
          "schema":"ak.schema.realm_genesis.v1","purpose":"sidecar",
          "genesis_salt":arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(uuid::Uuid::now_v7().as_bytes())),
          "trust_domain":"ak:trust_domain:ordinary.example","security_class":"high_assurance",
          "governance_station_id":owner.station_id,"initial_join_rule":"closed",
          "initial_history_access":"since_join","initial_discoverability":"invite_only",
          "source_realm_id": project.event.require_realm_id().unwrap(),
          "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1"
        }}),
        at,
    );
    request_for_event(project, event, at)
}

pub fn source_realm(create: &EventCommitRequest) -> arkret_wire::RealmId {
    serde_json::from_value(
        create.authority_commit.event.payload["object"]["source_realm_id"].clone(),
    )
    .unwrap()
}

pub async fn sourced_private_create(
    pool: &PgPool,
    project: &AuthorityCommitTransaction,
    owner: &arkret_wire::AccountId,
) -> EventCommitRequest {
    let request = Box::pin(private_create(pool, project, owner)).await;
    Box::pin(source_pcr_request(pool, request)).await
}

pub fn attach_request(
    prior: &EventCommitRequest,
    sidecar_id: &arkret_wire::RealmId,
    source_context_ref: serde_json::Value,
    revision: u64,
    predecessor: Option<&arkret_wire::EventId>,
    create_event_id: &arkret_wire::EventId,
) -> EventCommitRequest {
    let at = prior.authority_commit.commit.committed_at;
    let mut payload = serde_json::json!({
        "source_context_ref": source_context_ref,
        "revision": revision,
    });
    if let Some(predecessor) = predecessor {
        payload["predecessor_event_id"] = serde_json::json!(predecessor);
    }
    let mut event = event_for_actor(
        arkret_wire::EventKind::SidecarContextAttach,
        arkret_wire::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        },
        prior.authority_commit.event.actor_id.clone(),
        payload,
        at,
    );
    event.semantic_refs = vec![arkret_wire::SemanticRef::new(
        create_event_id.to_string(),
        "after",
    )];
    reseal(&mut event);
    request_for_event(&prior.authority_commit, event, at)
}

/// The controller can attach only a real, visible project context.
pub async fn sidecar_project_strand(
    pool: &PgPool,
    project: &AuthorityCommitTransaction,
    controller: &arkret_wire::AccountId,
) -> EventCommitRequest {
    let at = project.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let actor = arkret_wire::ActorId::account(controller.clone());
    let strand = next_request_for_actor(
        project,
        arkret_wire::EventKind::StrandCreate,
        actor.clone(),
        serde_json::json!({"object":{
            "schema":"ak.schema.strand.v1","realm_id":project.event.require_realm_id().unwrap(),
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Sidecar context"},"state":"active","created_by":actor,
            "created_at":arkret_canonical::format_timestamp_canonical(at)
        }}),
        at,
    );
    let strand = Box::pin(source_request(pool, strand)).await;
    PgEventCommitUnitOfWork::new(pool.clone())
        .commit_event(strand.clone())
        .await
        .unwrap();
    strand
}

/// Preserve the signed controller source, independent stream and fresh device guard.
pub fn private_position(request: &EventCommitRequest) -> coland_storage::PrivatePosition {
    let tx = &request.authority_commit;
    let fact = tx
        .producer_signer_fact
        .as_ref()
        .and_then(|f| f.as_account_device())
        .unwrap();
    let owner = fact.actor.as_account_id().unwrap();
    let selector = coland_storage::DeviceRevocationGateSelector {
        principal_id: owner.principal_id.clone(),
        station_id: owner.station_id.clone(),
        device_id: fact.device_id.to_string(),
        authorization_ref: fact.key.authorization_ref.clone(),
    };
    coland_storage::PrivatePosition {
        invitation: None,
        mls_state: tx.mls_state.clone(),
        welcomes: tx.welcomes.clone(),
        recipient_queue_capacity: tx.recipient_queue_capacity,
        original: None,
        commit: tx.commit.clone(),
        guard: coland_storage::SelfProducerCommitGuard::HumanDevice(selector),
        fact: Some(fact.clone()),
    }
}

/// Submit both originals to the native atomic ensure and return its committed main Strand.
pub async fn ensure_private(
    pool: &PgPool,
    create: &EventCommitRequest,
    _strand_id: &arkret_wire::StrandId,
) -> EventCommitRequest {
    Box::pin(ensure_private_unit(pool, create, _strand_id))
        .await
        .genesis
}
pub struct PrivateUnit {
    pub main: EventCommitRequest,
    pub genesis: EventCommitRequest,
    pub group: arkret_mls::ArkretMlsGroup,
}
pub async fn ensure_private_unit(
    pool: &PgPool,
    create: &EventCommitRequest,
    _strand_id: &arkret_wire::StrandId,
) -> PrivateUnit {
    use coland_storage::SidecarEnsureReceipt;
    let main = Box::pin(prepare_private_main(pool, create)).await;
    let (outcome, genesis, group) = Box::pin(submit_ensure(pool, create, &main)).await.unwrap();
    assert!(matches!(
        outcome.unwrap(),
        SidecarEnsureReceipt::Committed { .. }
    ));
    PrivateUnit {
        main,
        genesis,
        group,
    }
}

pub async fn prepare_private_main(
    pool: &PgPool,
    create: &EventCommitRequest,
) -> EventCommitRequest {
    let event = &create.authority_commit.event;
    let realm_id = arkret_wire::RealmId::from_event_id(&event.event_id);
    let at = create.authority_commit.commit.committed_at;
    let main = event_for_actor(
        arkret_wire::EventKind::StrandCreate,
        arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        event.actor_id.clone(),
        serde_json::json!({"object":arkret_models_collaboration::sidecar_operations::main_strand(
            realm_id, event.actor_id.clone(), at
        )}),
        at,
    );
    let main = request_for_event(&create.authority_commit, main, at);
    Box::pin(source_pcr_request(pool, main)).await
}

pub async fn submit_private(
    pool: &PgPool,
    request: &EventCommitRequest,
) -> coland_storage::PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
    let position = private_position(request);
    PgAuthorityCommitStore { pool: pool.clone() }
        .commit_sidecar_control(&request.authority_commit.event, &position)
        .await
}

pub async fn submit_ensure(
    pool: &PgPool,
    create: &EventCommitRequest,
    main: &EventCommitRequest,
) -> coland_storage::PersistenceResult<(
    Option<coland_storage::SidecarEnsureReceipt>,
    EventCommitRequest,
    arkret_mls::ArkretMlsGroup,
)> {
    use coland_storage::EndpointAuthorityStore;
    let head = &main.authority_commit;
    let source = head
        .producer_signer_fact
        .as_ref()
        .unwrap()
        .as_account_device()
        .unwrap();
    let actor = &head.event.actor_id;
    let scope = &head.event.scope_ref;
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        head.event.require_realm_id().unwrap(),
        None,
        0,
        0,
        0,
    )
    .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&human_profile::fixture_signing_seed(actor));
    let at = head.commit.committed_at;
    let authorization = &source.key.authorization_ref.event_id;
    let bundle = coland_storage_postgres::PgPersistenceStore::new(pool.clone())
        .endpoint_auth_bundle(actor.as_account_id().unwrap(), authorization, at)
        .await?;
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        actor.clone(),
        source.device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
    )
    .unwrap()
    .with_endpoint_auth_bundle(bundle)
    .unwrap();
    let group = identity
        .create_group_with_governance_binding(scope, &binding)
        .unwrap();
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        group.group_id().as_str(),
        0,
    )
    .unwrap();
    let event = event_for_actor(
        arkret_wire::EventKind::MlsGenesis,
        scope.clone(),
        actor.clone(),
        serde_json::json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref":arkret_wire::BlobRef::from_bytes(&info),"ratchet_tree_ref":arkret_wire::BlobRef::from_bytes(&tree),
            "creator_leaf_authority":{
                "leaf_signature_key_base64url":arkret_canonical::base64url_encode(key.verifying_key().as_bytes()),
                "endpoint":{"kind":"device","device_id":source.device_id},
                "authorization_event_id":authorization},
            "governance_binding":binding
        }),
        at,
    );
    let mut genesis = Box::pin(source_pcr_request(pool, request_for_event(head, event, at))).await;
    genesis.authority_commit.mls_state = Some(coland_storage::MlsStateInstallation {
        recovery_source: None,
        effective_scope: scope.clone(),
        base: None,
        epoch: 0,
        public_state: tracker.export_state().unwrap(),
        member_principals: [actor.clone()].into_iter().collect(),
        consumed_proposals: vec![],
        public_blobs: [&info, &tree]
            .into_iter()
            .map(|bytes| coland_storage::MlsPublicBlob {
                blob_ref: arkret_wire::BlobRef::from_bytes(bytes),
                bytes: bytes.to_vec(),
            })
            .collect(),
    });
    let outcome = Box::pin(submit_prepared_ensure(pool, create, main, &genesis)).await?;
    Ok((outcome, genesis, group))
}

pub async fn submit_prepared_ensure(
    pool: &PgPool,
    create: &EventCommitRequest,
    main: &EventCommitRequest,
    genesis: &EventCommitRequest,
) -> coland_storage::PersistenceResult<Option<coland_storage::SidecarEnsureReceipt>> {
    use arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry;
    let blobs = &genesis
        .authority_commit
        .mls_state
        .as_ref()
        .unwrap()
        .public_blobs;
    let body = SidecarEnsureJournalEntry {
        idempotency_key: arkret_wire::IdempotencyKey::new(uuid::Uuid::now_v7().to_string())
            .unwrap(),

        body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            create_event: Some(create.authority_commit.event.clone()),
            main_strand_event: Some(main.authority_commit.event.clone()),
            mls_genesis_submission: Some(
                arkret_models_collaboration::sidecar_operations::SidecarMlsGenesisSubmission {
                    event: genesis.authority_commit.event.clone(),
                    mls_group_state_material: arkret_wire::MlsGroupStateMaterial::from_bytes(
                        &blobs[0].bytes,
                        &blobs[1].bytes,
                    ),
                },
            ),
            ..Default::default()
        },
    };
    body.validate_shape().unwrap();
    let positions = [
        private_position(create),
        private_position(main),
        private_position(genesis),
    ];
    let outcome = PgAuthorityCommitStore { pool: pool.clone() }
        .commit_sidecar_ensure(&body, &positions)
        .await?;
    if let Some(receipt) = &outcome {
        let (coland_storage::SidecarEnsureReceipt::Committed {
            committed_event_refs,
        }
        | coland_storage::SidecarEnsureReceipt::Duplicate {
            committed_event_refs,
        }) = receipt;
        assert_eq!(committed_event_refs.len(), positions.len());
        for (reference, position) in committed_event_refs.iter().zip(&positions) {
            assert_eq!(reference.commit_id, position.commit.commit_id);
            assert_eq!(reference.event_id, position.commit.event_ref);
        }
    }
    Ok(outcome)
}
